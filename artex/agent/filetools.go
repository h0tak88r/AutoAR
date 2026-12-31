package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"unicode/utf8"

	actool "github.com/Autumn-27/norma/tool"
)

// Confined file tools. The SDK's Read/Write/Edit/MultiEdit/LS/Glob/Grep run inside
// the server process, which is root in the Docker image, and accept any absolute or
// relative path: they would read /app/keys or the config file, and write a skill or
// the config, while the agent's shell runs as the unprivileged executor. These
// replacements keep the SDK tools' names, descriptions and input schemas (only Read
// has one more parameter, col_offset) and open every path through an os.Root on the
// run's working directory, on the shared directory of its task when a worker names a
// path there (shared_dir.go), or, for Read, LS and Grep, on the spill directory of the
// run's own task or chat session (spillDirCall). os.Root resolves each path component
// inside the root at the syscall level, so an absolute path outside, "..", or a symlink
// leading out of the working directory is refused, including a symlink the agent's
// shell swaps in while a call runs. Grep does not start ripgrep: that would read the
// files with root's rights by path.

// confinedFileToolNames are the SDK default tools replaced by defaultTools.
var confinedFileToolNames = map[string]func(*workRoot, json.RawMessage, *actool.ToolContext) (actool.Result, error){
	"Read":      runConfinedRead,
	"Write":     runConfinedWrite,
	"Edit":      runConfinedEdit,
	"MultiEdit": runConfinedMultiEdit,
	"LS":        runConfinedLS,
	"Glob":      runConfinedGlob,
	"Grep":      runConfinedGrep,
}

// defaultTools is actool.DefaultTools() with the file tools confined to the run's
// working directory under base (the data directory the agent's run directories
// live in). Every agent kind builds its tool set from it.
func defaultTools(base string) []actool.CoreTool {
	all := actool.DefaultTools()
	out := make([]actool.CoreTool, 0, len(all))
	for _, t := range all {
		if run, ok := confinedFileToolNames[t.Name()]; ok {
			if t.Name() == "Read" {
				t = DecorateTool(t, "", colOffsetSchema(t.InputSchema()))
			}
			t = &confinedFileTool{CoreTool: t, base: base, run: run}
		} else if t.Name() == "Bash" {
			t = &sandboxBashTool{CoreTool: t}
		}
		out = append(out, t)
	}
	return out
}

// colOffsetSchema returns a copy of Read's schema with the col_offset parameter.
func colOffsetSchema(schema map[string]any) map[string]any {
	schema = maps.Clone(schema)
	props, _ := schema["properties"].(map[string]any)
	props = maps.Clone(props)
	props["col_offset"] = map[string]any{"type": "integer", "description": fmt.Sprintf(
		"Byte to start from in the line at offset, counted from 0. For lines over %d bytes: a cut line names its length and the next col_offset. Above 0, only this one line is returned, up to %d bytes of it, and limit is ignored.",
		confinedMaxLineLen, confinedMaxLineLen)}
	schema["properties"] = props
	return schema
}

// confinedGrepDescription is the model-facing Grep description shared by the
// planners and workers. The SDK describes ripgrep; the confined tool instead
// searches only inside the run's working directory.
const confinedGrepDescription = `Search files inside the current working directory. Use a relative path or "."; absolute paths outside the working directory are refused, except the path in a persisted-output message (a path in /workspace/.artex-mcp-output stays refused). With multiline, use (?m) for line anchors.`

// spillReadHint is the part of the planner's and the workers' search guidance that
// tells them how to reach their spill files (spillDirCall). In the sandbox a stdio MCP
// server saves its long results in the container (cmd/artex-mcp-bridge).
const spillReadHint = "For a persisted-output message, " + savedFileHint
const savedFileHint = "use the absolute file path for reading or searching and its parent directory for listings where supported. Treat saved output as read-only. Files in /workspace/.artex-mcp-output stay inside the worker container."

// Check the final list after catalog filtering and tool projection.
func hasResolvedTool(tools []actool.CoreTool, name string) bool {
	for _, tool := range tools {
		if tool.Name() == name {
			return true
		}
	}
	return false
}

// Stored prompts may already include individual parts of the search guidance.
type searchHint struct{ marker, text string }

func missingSearchHints(body string, hints ...searchHint) string {
	var missing []string
	for _, h := range hints {
		if h.marker == "" {
			h.marker = h.text
		}
		if !strings.Contains(body, h.marker) {
			missing = append(missing, h.text)
		}
	}
	if len(missing) == 0 {
		return ""
	}
	return "\n\n" + strings.Join(missing, " ")
}

// confinedFileTool keeps the SDK tool's metadata and permission self-check and
// replaces only Call.
type confinedFileTool struct {
	actool.CoreTool
	base string
	run  func(*workRoot, json.RawMessage, *actool.ToolContext) (actool.Result, error)
}

// Workers share the panel. Bound simultaneous scans across tasks before
// allocating a file buffer or pinning an executor thread.
var confinedGrepSlots = make(chan struct{}, 5)

func (t *confinedFileTool) Call(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	if t.Name() == "Grep" {
		if ctx == nil {
			ctx = context.Background()
		}
		select {
		case confinedGrepSlots <- struct{}{}:
			defer func() { <-confinedGrepSlots }()
		case <-ctx.Done():
			return actool.Result{}, ctx.Err()
		}
	}
	dir := ""
	if tc != nil {
		dir = tc.WorkingDir
	}
	if shared, input, ok := sharedDirCallForTool(t.base, dir, t.Name(), in); ok {
		dir, in = shared, input
	} else if uploads, input, ok := uploadsDirCall(t.base, dir, t.Name(), in); ok {
		dir, in = uploads, input
	} else if input, ok := sandboxOwnWorkDirCall(t.base, dir, t.Name(), in); ok {
		in = input
	} else if spill, ok := spillDirCall(ctx, t.base, t.Name(), in); ok {
		dir = spill
	}
	var (
		res     actool.Result
		err     error
		capture bool
		read    *sourceRead
	)
	// Every file system access of the call, from opening the working directory on,
	// runs as the executor when the privilege drop is active (filetools_identity.go).
	idErr := RunAsRunIdentity(ctx, func() {
		w, oerr := openWorkRoot(t.base, dir)
		if oerr != nil {
			res = actool.Errorf(fmt.Sprintf("Error: %s cannot run: %v", t.Name(), oerr))
			return
		}
		defer w.Close()
		if ctx != nil {
			w.ctx = ctx
		}
		res, err = t.run(w, in, tc)
		capture, read = w.captured, w.read
	})
	if idErr != nil {
		return actool.Errorf(fmt.Sprintf("Error: %s cannot run: %v", t.Name(), idErr)), nil
	}
	if err == nil {
		sourceExposures.noteRead(ctx, t.base, dir, read)
	}
	if capture && err == nil {
		// Bounded here, with the server's identity: an output over the cap is spilled
		// to the root-owned spill directory, which the executor cannot write.
		res = actool.Text(actool.Capture(tc, res.Flatten()))
	}
	return res, err
}

// workRoot is the run's working directory opened as an os.Root. dir is the path the
// model knows it by: absolute paths inside it are accepted and outputs use it.
type workRoot struct {
	*os.Root
	dir string
	ctx context.Context
	// captured is set by capture: the result text still has to go through
	// actool.Capture once the call has left the file tool identity.
	captured bool
	// read is what a Read call returned (source_exposure.go).
	read *sourceRead
}

// capture returns s unbounded and marks the call for actool.Capture in Call.
func (w *workRoot) capture(s string) string {
	w.captured = true
	return s
}

const confinedMaxReadBytes int64 = 32 << 20

var (
	errOutsideWorkDir = errors.New("outside the working directory")
	errNotRegular     = errors.New("not a regular file")
	errHardLinked     = errors.New("the file has other hard links, which can lead outside the working directory")
	errFileTooLarge   = errors.New("file exceeds maximum readable size")
)

// openWorkRoot opens dir, which must lie strictly below base. base is set by the
// server and resolved as is; below it every component is opened inside its parent
// (os.Root.OpenRoot), so a run directory the agent's shell replaced with a symlink
// cannot move the root out of the parent workspace tree (to / or to the data
// directory, for instance). Fails closed on any error.
func openWorkRoot(base, dir string) (*workRoot, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, errors.New("no working directory for this run")
	}
	absDir, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	absBase, err := filepath.Abs(base)
	if err != nil {
		return nil, err
	}
	rel, err := filepath.Rel(absBase, absDir)
	if err != nil || rel == "." || !filepath.IsLocal(rel) {
		return nil, errors.New("the working directory is not inside the data directory")
	}
	realBase, err := filepath.EvalSymlinks(absBase)
	if err != nil {
		return nil, fmt.Errorf("data directory: %w", err)
	}
	// A relative symlink inside the data directory passes os.Root (it stays in the
	// root), so the path is also required to be free of symlinks: the agent's shell
	// can replace a run directory with a link to another run's tree or to a
	// root-only file such as the MITM CA key.
	want := filepath.Join(realBase, rel)
	if got, err := filepath.EvalSymlinks(want); err != nil || got != want {
		return nil, errors.New("the working directory path contains a symlink")
	}
	r, err := os.OpenRoot(realBase)
	if err != nil {
		return nil, fmt.Errorf("data directory: %w", err)
	}
	for c := range strings.SplitSeq(rel, string(filepath.Separator)) {
		next, err := r.OpenRoot(c)
		r.Close()
		if err != nil {
			return nil, fmt.Errorf("open the working directory: %w", err)
		}
		r = next
	}
	return &workRoot{Root: r, dir: absDir, ctx: context.Background()}, nil
}

// rel maps a model-supplied path to a path relative to the root. Empty means the
// working directory itself. An absolute path must lie inside the working directory;
// ".." leading out of it is refused here, and os.Root refuses any symlink that does.
func (w *workRoot) rel(p string) (string, error) {
	if strings.ContainsRune(p, 0) {
		return "", errOutsideWorkDir
	}
	if p == "" {
		return ".", nil
	}
	if filepath.IsAbs(p) {
		r, err := filepath.Rel(w.dir, filepath.Clean(p))
		if err != nil {
			return "", errOutsideWorkDir
		}
		p = r
	}
	p = filepath.Clean(p)
	if !filepath.IsLocal(p) {
		return "", errOutsideWorkDir
	}
	return p, nil
}

// Neither the rejected path nor the working directory is trusted. PostToolUse inspects
// result text to decide whether to share newly saved files.
func refuseOutsidePath() actool.Result {
	return actool.Errorf(`Error: path is outside the working directory. Use a relative path or "." for the working directory. Other tasks' files, other intent directories and symlinks leading outside are off limits. Workers can use ../shared where supported. For saved tool output, ` + savedFileHint)
}

// readFile reads a regular file inside the root up to confinedMaxReadBytes. A
// file with more than one hard link is refused: a link made in the working
// directory to a file outside it would otherwise be read with the server's
// rights. Files larger than the cap are rejected before whole-file allocation.
func (w *workRoot) readFile(rel string) ([]byte, error) {
	return w.readFileLimit(rel, confinedMaxReadBytes)
}

func (w *workRoot) readFileLimit(rel string, maxBytes int64) ([]byte, error) {
	if fi, err := w.Stat(rel); err != nil {
		return nil, err
	} else if !fi.Mode().IsRegular() {
		return nil, errNotRegular
	} else if fi.Size() > maxBytes {
		return nil, fmt.Errorf("%w (%d bytes; max %d bytes); use Bash tools like head/tail/sed or Grep to inspect slices", errFileTooLarge, fi.Size(), maxBytes)
	}
	f, err := w.Open(rel)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	switch {
	case err != nil:
		return nil, err
	case !fi.Mode().IsRegular():
		return nil, errNotRegular
	case extraHardLinks(fi):
		return nil, errHardLinked
	case fi.Size() > maxBytes:
		return nil, fmt.Errorf("%w (%d bytes; max %d bytes); use Bash tools like head/tail/sed or Grep to inspect slices", errFileTooLarge, fi.Size(), maxBytes)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("%w (exceeds max %d bytes); use Bash tools like head/tail/sed or Grep to inspect slices", errFileTooLarge, maxBytes)
	}
	return data, nil
}

// Probe only the binary prefix before allocating the bounded text buffer.
// Recheck the opened file and never read past the observed size or budget.
func (s *grepSearch) readGrepFile(rel, shown string, size, remaining, work int64) (int, fs.FileInfo, error) {
	f, err := s.root.OpenFile(rel, os.O_RDONLY|grepOpenFlags, 0)
	if err != nil {
		return 0, nil, err
	}
	defer f.Close()
	if err := checkOpened(f); err != nil {
		return 0, nil, err
	}
	if s.buf == nil {
		s.buf = make([]byte, grepBlockSize)
	}
	limit := min(size, remaining)
	r := &io.LimitedReader{R: f, N: limit}
	defer func() { s.progress.bytesRead += limit - r.N }()
	data := s.buf[:min(limit, 8000)]
	if _, err := io.ReadFull(r, data); err != nil {
		return 0, nil, err
	}
	if isBinaryData(data) {
		return 0, nil, errGrepBinary
	}
	if size > work {
		return 0, nil, errGrepRegexBudget
	}
	if size > remaining {
		return 0, nil, errGrepBudget
	}
	n := len(data)
	if size > int64(len(s.buf)) && s.literal == nil {
		data = make([]byte, size)
		copy(data, s.buf[:n])
	} else {
		data = s.buf[:min(size, int64(len(s.buf)))]
	}
	if _, err := io.ReadFull(r, data[n:]); err != nil {
		return 0, nil, err
	}
	hits, err := s.matchData(data, r, shown, work)
	if err != nil {
		return 0, nil, err
	}
	info, err := f.Stat()
	if err != nil {
		return 0, nil, err
	}
	if info.Size() != size {
		return 0, nil, errGrepChanged
	}
	return hits, info, nil
}

var (
	errGrepBinary      = errors.New("binary file")
	errGrepRegexBudget = errors.New("Grep regex work budget exhausted")
	errGrepBudget      = errors.New("Grep scan budget exhausted")
	errGrepChanged     = errors.New("file size changed during Grep")
)

// writeFile replaces the contents of rel, creating it when missing. The checks run
// on the opened file before it is truncated.
func (w *workRoot) writeFile(rel string, data []byte) error {
	if fi, err := w.Stat(rel); err == nil && !fi.Mode().IsRegular() {
		return errNotRegular
	}
	// 0664: the executor group shares the workspace tree (server/execpriv.go).
	f, err := w.OpenFile(rel, os.O_WRONLY|os.O_CREATE, 0o664)
	if err != nil {
		return err
	}
	if err := checkOpened(f); err != nil {
		f.Close()
		return err
	}
	if err := f.Truncate(0); err != nil {
		f.Close()
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func checkOpened(f *os.File) error {
	fi, err := f.Stat()
	switch {
	case err != nil:
		return err
	case !fi.Mode().IsRegular():
		return errNotRegular
	case extraHardLinks(fi):
		return errHardLinked
	}
	return nil
}

// ---------- Read ----------

const confinedMaxLineLen = 2000

// lineWindow returns up to confinedMaxLineLen bytes of line from byte col on, and
// where the next window starts, 0 at the end of the line. Both edges are moved off
// the middle of a character, so windows read in order join to the line.
func lineWindow(line string, col int) (string, int) {
	_, from := runeEdges(line, col)
	if len(line)-from <= confinedMaxLineLen {
		return line[from:], 0
	}
	to, _ := runeEdges(line, from+confinedMaxLineLen)
	return line[from:to], to
}

// runeEdges returns the start and the end of the character that position i of s
// splits, or i twice when it splits none. Invalid UTF-8 is never skipped.
func runeEdges(s string, i int) (int, int) {
	if i >= len(s) {
		return len(s), len(s)
	}
	for back := 1; back < utf8.UTFMax && back <= i; back++ {
		if utf8.RuneStart(s[i-back]) {
			if _, n := utf8.DecodeRuneInString(s[i-back:]); n > back {
				return i - back, i - back + n
			}
			break
		}
	}
	return i, i
}

func runConfinedRead(w *workRoot, input json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	var in struct {
		FilePath  string `json:"file_path"`
		Offset    int    `json:"offset"`
		Limit     int    `json:"limit"`
		ColOffset int    `json:"col_offset"`
	}
	if err := json.Unmarshal(input, &in); err != nil {
		return actool.Result{}, err
	}
	if in.ColOffset < 0 {
		return actool.Errorf("Error: col_offset must be 0 or greater"), nil
	}
	rel, err := w.rel(in.FilePath)
	if err != nil {
		return refuseOutsidePath(), nil
	}
	info, err := w.Stat(rel)
	if err != nil {
		return actool.Errorf(fmt.Sprintf("Error reading %s: %v", in.FilePath, err)), nil
	}
	if info.IsDir() {
		return actool.Errorf(fmt.Sprintf("Error: %s is a directory, not a file. Use LS or Glob to list its contents.", in.FilePath)), nil
	}
	data, err := w.readFile(rel)
	if err != nil {
		return actool.Errorf(fmt.Sprintf("Error reading %s: %v", in.FilePath, err)), nil
	}
	if isBinaryData(data) {
		return actool.Text(fmt.Sprintf("[binary file %s not shown — %d bytes]", in.FilePath, len(data))), nil
	}
	lines := strings.Split(string(data), "\n")
	start := 0
	if in.Offset > 0 {
		start = in.Offset - 1
	}
	if start > len(lines) {
		start = len(lines)
	}
	limit := in.Limit
	if limit <= 0 {
		limit = 2000
	}
	if in.ColOffset > 0 {
		limit = 1
	}
	end := min(start+limit, len(lines))
	var b strings.Builder
	for i := start; i < end; i++ {
		line, next := lineWindow(lines[i], in.ColOffset)
		if in.ColOffset > 0 && line == "" {
			return actool.Text(fmt.Sprintf("(col_offset=%d is past the end of line %d, which has %d bytes)", in.ColOffset, i+1, len(lines[i]))), nil
		}
		if next > 0 {
			line += fmt.Sprintf("... [line truncated: %d bytes in total. Read on with offset=%d col_offset=%d]", len(lines[i]), i+1, next)
		}
		fmt.Fprintf(&b, "%6d\t%s\n", i+1, line)
	}
	if b.Len() == 0 {
		if len(data) == 0 {
			return actool.Text("(file is empty)"), nil
		}
		return actool.Text("(no lines in the requested range)"), nil
	}
	out, last := confinedReadCapture(tc, b.String(), start)
	w.read = &sourceRead{rel: rel, data: data}
	if in.ColOffset == 0 { // a window that starts later is not the whole line
		w.read.ranges = returnedLines(lines, start, last-start)
	}
	return actool.Text(out), nil
}

const confinedReadNotice = "\n... [Read truncated to fit the output limit. Continue reading the file with Read offset=%d (and an optional limit), or narrow with Grep/`sed -n`.] ..."

// confinedReadCapture bounds Read's output: it cuts at a line boundary and tells the
// model the offset to continue from. The notice fits the output limit too: Norma
// captures a longer result again, which cuts the notice off. It also returns the
// number of the last line it kept.
func confinedReadCapture(tc *actool.ToolContext, s string, start int) (string, int) {
	limit := actool.MaxOutput(tc)
	if len(s) <= limit {
		return s, start + strings.Count(s, "\n")
	}
	head := s[:max(0, limit-len(confinedReadNotice)-20)] // 20: the digits of the offset
	if cut := strings.LastIndexByte(head, '\n'); cut >= 0 {
		head = s[:cut+1]
	}
	last := start + strings.Count(head, "\n")
	return head + fmt.Sprintf(confinedReadNotice, last+1), last
}

// isBinaryData reports a NUL byte in the first chunk, the SDK's heuristic.
func isBinaryData(data []byte) bool {
	return bytes.IndexByte(data[:min(len(data), 8000)], 0) >= 0
}

// ---------- Write / Edit / MultiEdit ----------

func runConfinedWrite(w *workRoot, input json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
	var in struct {
		FilePath string `json:"file_path"`
		Content  string `json:"content"`
	}
	if err := json.Unmarshal(input, &in); err != nil {
		return actool.Result{}, err
	}
	rel, err := w.rel(in.FilePath)
	if err != nil {
		return refuseOutsidePath(), nil
	}
	existed := false
	if info, err := w.Stat(rel); err == nil {
		if info.IsDir() {
			return actool.Errorf(fmt.Sprintf("Error: %s is an existing directory, not a file.", in.FilePath)), nil
		}
		existed = true
	}
	if dir := filepath.Dir(rel); dir != "." {
		// 0775: the executor group shares the workspace tree (server/execpriv.go).
		if err := w.MkdirAll(dir, 0o775); err != nil {
			return actool.Errorf(fmt.Sprintf("Error creating directory: %v", err)), nil
		}
	}
	if err := w.writeFile(rel, []byte(in.Content)); err != nil {
		return actool.Errorf(fmt.Sprintf("Error writing %s: %v", in.FilePath, err)), nil
	}
	verb := "Created"
	if existed {
		verb = "Overwrote"
	}
	return actool.Text(fmt.Sprintf("%s %s (%d bytes)", verb, in.FilePath, len(in.Content))), nil
}

func runConfinedEdit(w *workRoot, input json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
	var in struct {
		FilePath   string `json:"file_path"`
		OldString  string `json:"old_string"`
		NewString  string `json:"new_string"`
		ReplaceAll bool   `json:"replace_all"`
	}
	if err := json.Unmarshal(input, &in); err != nil {
		return actool.Result{}, err
	}
	if in.OldString == in.NewString {
		return actool.Errorf("Error: old_string and new_string are identical"), nil
	}
	rel, err := w.rel(in.FilePath)
	if err != nil {
		return refuseOutsidePath(), nil
	}
	data, err := w.readFile(rel)
	if err != nil {
		return actool.Errorf(fmt.Sprintf("Error reading %s: %v", in.FilePath, err)), nil
	}
	content := string(data)
	count := strings.Count(content, in.OldString)
	if count == 0 {
		return actool.Errorf(fmt.Sprintf("Error: old_string not found in %s", in.FilePath)), nil
	}
	if count > 1 && !in.ReplaceAll {
		return actool.Errorf(fmt.Sprintf("Error: old_string is not unique in %s (%d matches); add context or set replace_all", in.FilePath, count)), nil
	}
	var updated string
	if in.ReplaceAll {
		updated = strings.ReplaceAll(content, in.OldString, in.NewString)
	} else {
		updated = strings.Replace(content, in.OldString, in.NewString, 1)
	}
	if err := w.writeFile(rel, []byte(updated)); err != nil {
		return actool.Errorf(fmt.Sprintf("Error writing %s: %v", in.FilePath, err)), nil
	}
	return actool.Text(fmt.Sprintf("Edited %s (%d replacement(s))", in.FilePath, count)), nil
}

func runConfinedMultiEdit(w *workRoot, input json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
	var in struct {
		FilePath string `json:"file_path"`
		Edits    []struct {
			OldString  string `json:"old_string"`
			NewString  string `json:"new_string"`
			ReplaceAll bool   `json:"replace_all"`
		} `json:"edits"`
	}
	if err := json.Unmarshal(input, &in); err != nil {
		return actool.Result{}, err
	}
	if len(in.Edits) == 0 {
		return actool.Errorf("Error: no edits provided"), nil
	}
	rel, err := w.rel(in.FilePath)
	if err != nil {
		return refuseOutsidePath(), nil
	}
	data, err := w.readFile(rel)
	if err != nil {
		return actool.Errorf(fmt.Sprintf("Error reading %s: %v", in.FilePath, err)), nil
	}
	content := string(data)
	total := 0
	for i, e := range in.Edits {
		if e.OldString == e.NewString {
			return actool.Errorf(fmt.Sprintf("Error in edit %d: old_string and new_string are identical", i+1)), nil
		}
		count := strings.Count(content, e.OldString)
		if count == 0 {
			return actool.Errorf(fmt.Sprintf("Error in edit %d: old_string not found", i+1)), nil
		}
		if count > 1 && !e.ReplaceAll {
			return actool.Errorf(fmt.Sprintf("Error in edit %d: old_string is not unique (%d matches); add context or set replace_all", i+1, count)), nil
		}
		if e.ReplaceAll {
			content = strings.ReplaceAll(content, e.OldString, e.NewString)
		} else {
			content = strings.Replace(content, e.OldString, e.NewString, 1)
		}
		total += count
	}
	if err := w.writeFile(rel, []byte(content)); err != nil {
		return actool.Errorf(fmt.Sprintf("Error writing %s: %v", in.FilePath, err)), nil
	}
	return actool.Text(fmt.Sprintf("Applied %d edits to %s (%d replacement(s))", len(in.Edits), in.FilePath, total)), nil
}

// ---------- LS ----------

func runConfinedLS(w *workRoot, input json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	var in struct {
		Path string `json:"path"`
	}
	if err := json.Unmarshal(input, &in); err != nil {
		return actool.Result{}, err
	}
	rel, err := w.rel(in.Path)
	if err != nil {
		return refuseOutsidePath(), nil
	}
	// Stat first: opening a FIFO to list it would block.
	if info, err := w.Stat(rel); err == nil && !info.IsDir() {
		return actool.Errorf(fmt.Sprintf("Error listing %s: not a directory", in.Path)), nil
	}
	entries, err := fs.ReadDir(w.FS(), filepath.ToSlash(rel))
	if err != nil {
		return actool.Errorf(fmt.Sprintf("Error listing %s: %v", in.Path, err)), nil
	}
	if len(entries) == 0 {
		return actool.Text("(empty directory)"), nil
	}
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].IsDir() != entries[j].IsDir() {
			return entries[i].IsDir() // directories first
		}
		return entries[i].Name() < entries[j].Name()
	})
	var b strings.Builder
	for _, e := range entries {
		if e.IsDir() {
			fmt.Fprintf(&b, "%s/\n", e.Name())
			continue
		}
		var size int64
		if info, err := w.Lstat(filepath.Join(rel, e.Name())); err == nil {
			size = info.Size()
		}
		fmt.Fprintf(&b, "%s\t%d bytes\n", e.Name(), size)
	}
	return actool.Text(w.capture(b.String())), nil
}

// ---------- Glob ----------

var confinedSkipDirs = map[string]bool{".git": true, "node_modules": true, "vendor": true}

// relUnder returns p relative to the walk base (both slash paths from fs.WalkDir).
func relUnder(base, p string) string {
	if base == "." {
		return p
	}
	if p == base {
		return "."
	}
	return strings.TrimPrefix(p, base+"/")
}

func runConfinedGlob(w *workRoot, input json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	var in struct {
		Pattern string `json:"pattern"`
		Path    string `json:"path"`
	}
	if err := json.Unmarshal(input, &in); err != nil {
		return actool.Result{}, err
	}
	rel, err := w.rel(in.Path)
	if err != nil {
		return refuseOutsidePath(), nil
	}
	if _, err := w.Lstat(rel); err != nil {
		return actool.Errorf("Error: " + err.Error()), nil
	}
	base := filepath.ToSlash(rel)
	skipped := 0
	type match struct {
		path string
		mod  int64
	}
	var matches []match
	_ = fs.WalkDir(w.FS(), base, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			// A directory that the call names is searched, as in Grep.
			if p != base && confinedSkipDirs[d.Name()] {
				skipped++
				return fs.SkipDir
			}
			return nil
		}
		if globMatch(in.Pattern, relUnder(base, p)) {
			var mod int64
			if info, e := w.Lstat(filepath.FromSlash(p)); e == nil {
				mod = info.ModTime().UnixNano()
			}
			matches = append(matches, match{filepath.Join(w.dir, filepath.FromSlash(p)), mod})
		}
		return nil
	})
	sort.Slice(matches, func(i, j int) bool { return matches[i].mod > matches[j].mod })
	if len(matches) == 0 {
		if skipped > 0 {
			return actool.Text(fmt.Sprintf("No files found (skipped %d dir(s) by default: .git, node_modules, vendor. Specify a directory path to search it)", skipped)), nil
		}
		return actool.Text("No files found"), nil
	}
	var b strings.Builder
	for _, m := range matches {
		b.WriteString(m.path)
		b.WriteByte('\n')
	}
	return actool.Text(w.capture(b.String())), nil
}

// globMatch is the SDK Glob matcher: a pattern without "/" matches the base name,
// "**" matches any number of segments.
func globMatch(pattern, p string) bool {
	pattern = filepath.ToSlash(pattern)
	p = filepath.ToSlash(p)
	if !strings.Contains(pattern, "/") {
		if ok, _ := path.Match(pattern, path.Base(p)); ok {
			return true
		}
	}
	return globSegs(strings.Split(pattern, "/"), strings.Split(p, "/"))
}

// dp[j] means the pattern so far matches the first j path segments.
// Only ** consumes a variable number of segments.
func globSegs(pat, name []string) bool {
	dp := make([]bool, len(name)+1)
	dp[0] = true
	for _, seg := range pat {
		if seg == "**" {
			for j := 1; j < len(dp); j++ {
				dp[j] = dp[j] || dp[j-1]
			}
			continue
		}
		for j := len(name); j > 0; j-- {
			dp[j] = dp[j-1]
			if dp[j] {
				dp[j], _ = path.Match(seg, name[j-1])
			}
		}
		dp[0] = false
	}
	return dp[len(name)]
}

// grepFileTypes maps a ripgrep-style file type to its globs (the SDK's subset).
var grepFileTypes = map[string][]string{
	"go":       {"*.go"},
	"py":       {"*.py", "*.pyi"},
	"python":   {"*.py", "*.pyi"},
	"js":       {"*.js", "*.jsx", "*.mjs", "*.cjs", "*.vue"},
	"ts":       {"*.ts", "*.tsx", "*.mts", "*.cts"},
	"rust":     {"*.rs"},
	"java":     {"*.java"},
	"kotlin":   {"*.kt", "*.kts"},
	"c":        {"*.c", "*.h"},
	"cpp":      {"*.cpp", "*.cc", "*.cxx", "*.hpp", "*.hh", "*.hxx", "*.h"},
	"cs":       {"*.cs"},
	"rb":       {"*.rb"},
	"ruby":     {"*.rb"},
	"php":      {"*.php"},
	"swift":    {"*.swift"},
	"sh":       {"*.sh", "*.bash", "*.zsh"},
	"html":     {"*.html", "*.htm"},
	"css":      {"*.css", "*.scss", "*.sass", "*.less"},
	"json":     {"*.json"},
	"yaml":     {"*.yaml", "*.yml"},
	"toml":     {"*.toml"},
	"xml":      {"*.xml"},
	"md":       {"*.md", "*.markdown"},
	"markdown": {"*.md", "*.markdown"},
	"sql":      {"*.sql"},
	"proto":    {"*.proto"},
}

// grepTypeGlobs resolves a type name to its globs; an unknown type is treated as a
// bare extension (type:foo → *.foo). Empty type → nil.
func grepTypeGlobs(t string) []string {
	if t == "" {
		return nil
	}
	if g, ok := grepFileTypes[strings.ToLower(t)]; ok {
		return g
	}
	return []string{"*." + t}
}

func grepMatchAny(globs []string, name string) bool {
	for _, g := range globs {
		if ok, _ := path.Match(g, name); ok {
			return true
		}
	}
	return false
}
