package agent

import (
	"bytes"
	"cmp"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"regexp/syntax"
	"sort"
	"strings"
	"unicode/utf8"

	actool "github.com/Autumn-27/norma/tool"
)

const (
	confinedGrepMaxFileSize = 128 << 20
	grepBlockSize           = 64 << 10
	confinedGrepMaxColumns  = 500
	confinedGrepMaxContext  = 200
)

type confinedGrepLimits struct {
	MaxFileSize, MaxScanBytes, MaxMultilineFileSize int64
	MaxRegexWork, MaxGlobWork                       int64
	MaxEntries, MaxDirDepth, MaxMultilineMatch      int
	MaxOutput, MaxPathBytes                         int
}

var defaultConfinedGrepLimits = confinedGrepLimits{
	MaxFileSize: confinedGrepMaxFileSize, MaxScanBytes: 1 << 30, MaxMultilineFileSize: 256 << 10,
	MaxRegexWork: math.MaxInt64, MaxGlobWork: 128 << 20,
	MaxEntries: 100_000, MaxDirDepth: 64, MaxMultilineMatch: 500,
	MaxOutput: 8 << 20, MaxPathBytes: 8 << 20,
}

type grepInput struct {
	Pattern    string `json:"pattern"`
	Path       string `json:"path"`
	Glob       string `json:"glob"`
	Type       string `json:"type"`
	OutputMode string `json:"output_mode"`
	IgnoreCase bool   `json:"-i"`
	LineNums   bool   `json:"-n"`
	After      int    `json:"-A"`
	Before     int    `json:"-B"`
	Context    int    `json:"-C"`
	Multiline  bool   `json:"multiline"`
	HeadLimit  int    `json:"head_limit"`
	Offset     int    `json:"offset"`
}

// A search owns all work counters. Neither traversal nor matching starts
// goroutines, so every file operation keeps the caller's executor identity.
type grepSearch struct {
	root      *workRoot
	limits    confinedGrepLimits
	in        grepInput
	re        *regexp.Regexp
	matchLine func([]byte) bool
	cost      int64
	buf       []byte
	literal   []byte
	required  []byte // necessary for a match, never sufficient for a regex
	filter    grepFilter
	progress  grepProgress
	page      grepCollector
}

func runConfinedGrep(w *workRoot, input json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	return runConfinedGrepWithLimits(w, input, tc, defaultConfinedGrepLimits)
}

func runConfinedGrepWithLimits(w *workRoot, input json.RawMessage, tc *actool.ToolContext, limits confinedGrepLimits) (actool.Result, error) {
	// Normalize disabled budgets once, outside the file loop.
	limits.MaxRegexWork = cmp.Or(limits.MaxRegexWork, math.MaxInt64)
	limits.MaxScanBytes = cmp.Or(limits.MaxScanBytes, math.MaxInt64)
	s := grepSearch{root: w, limits: limits, in: grepInput{HeadLimit: 250, LineNums: true}}
	if err := json.Unmarshal(input, &s.in); err != nil {
		return actool.Result{}, err
	}
	if err := w.ctx.Err(); err != nil {
		return actool.Result{}, err
	}
	if err := s.prepare(); err != nil {
		return actool.Errorf("Error: " + err.Error()), nil
	}
	rel, err := w.rel(s.in.Path)
	if err != nil {
		return w.refuse(s.in.Path), nil
	}
	info, err := w.Lstat(rel)
	if err != nil {
		return actool.Errorf("Error: " + err.Error()), nil
	}
	s.page = grepCollector{offset: s.in.Offset, limit: s.in.HeadLimit, maxBytes: cmp.Or(limits.MaxOutput, math.MaxInt)}
	if tc != nil {
		s.page.maxBytes = min(s.page.maxBytes, actool.MaxOutput(tc))
	}
	base := filepath.ToSlash(rel)
	switch {
	case info.IsDir():
		s.walk(base, base, 0)
	case info.Mode()&fs.ModeSymlink != 0:
		return actool.Errorf("Error: Grep skips symlinks. Specify a regular file in the working directory."), nil
	case !info.Mode().IsRegular() || extraHardLinks(info):
		return actool.Errorf("Error: Grep requires a regular file without other links"), nil
	case s.filter.match(base):
		s.progress.visited = 1
		s.scan(base, path.Base(base), info.Size())
	}
	if err := w.ctx.Err(); err != nil {
		return actool.Result{}, err
	}
	if !info.IsDir() {
		switch p := s.progress; {
		case p.skippedLarge > 0:
			return actool.Errorf(fmt.Sprintf("Error: file is too large to search (limit %d MiB). Choose a smaller file.", s.limits.MaxFileSize>>20)), nil
		case p.skippedMultiline > 0:
			return actool.Errorf(fmt.Sprintf("Error: file is too large for multiline search (limit %d KiB). Drop multiline.", limits.MaxMultilineFileSize>>10)), nil
		case p.changed > 0:
			return actool.Errorf("Error: file size changed during search. Retry when the file is stable."), nil
		case p.incomplete > 0:
			return actool.Errorf("Error: Grep could not read the file"), nil
		}
	}
	return actool.Text(w.capture(s.result())), nil
}

func (s *grepSearch) prepare() error {
	in := &s.in
	switch in.OutputMode {
	case "":
		in.OutputMode = "files_with_matches"
	case "content", "count", "files_with_matches":
	default:
		return fmt.Errorf("output_mode must be content, files_with_matches, or count")
	}
	if min(in.Before, in.After, in.Context) < 0 || max(in.Before, in.After, in.Context) > confinedGrepMaxContext {
		return fmt.Errorf("-A, -B, and -C must be between 0 and %d", confinedGrepMaxContext)
	}
	if in.Context > 0 {
		in.Before, in.After = in.Context, in.Context
	}
	if in.Offset < 0 || in.HeadLimit < 0 {
		return fmt.Errorf("offset and head_limit must be 0 or greater")
	}
	if err := s.filter.init(in.Glob, in.Type, s.limits.MaxGlobWork); err != nil {
		return err
	}
	const maxPattern = 4096
	if len(in.Pattern) > maxPattern {
		return fmt.Errorf("regex exceeds %d bytes. Use a shorter pattern.", maxPattern)
	}
	pat := in.Pattern
	if in.IgnoreCase {
		pat = "(?i)" + pat
	}
	if in.Multiline {
		pat = "(?s)" + pat
	}
	expr, err := syntax.Parse(pat, syntax.Perl)
	if err != nil {
		return fmt.Errorf("invalid regex: %w", err)
	}
	s.cost = grepRegexCost(expr)
	if s.cost > maxPattern {
		return fmt.Errorf("expanded regex too large. Use a simpler pattern.")
	}
	s.re, err = regexp.Compile(pat)
	if err != nil {
		return fmt.Errorf("invalid regex: %w", err)
	}
	s.matchLine = s.re.Match
	if prefix, literal := s.re.LiteralPrefix(); literal {
		s.cost = 1
		// LiteralPrefix also reports anchored expressions such as ^abc$.
		if !in.Multiline && expr.Op == syntax.OpLiteral && prefix != "" && !strings.ContainsAny(prefix, "\n\uFFFD") {
			needle := []byte(prefix)
			s.matchLine = func(line []byte) bool { return bytes.Contains(line, needle) }
			s.literal = needle
			if in.OutputMode == "content" {
				s.required = needle
			}
			return nil
		}
	} else if !in.Multiline {
		if match := grepPaddedLiteral(expr); match != nil {
			s.matchLine, s.cost = match, 1
		}
	}
	// Only direct literal terms of a concatenation are unconditionally
	// required. Keep case folding and invalid UTF-8 semantics with RE2.
	if !in.Multiline && expr.Op == syntax.OpConcat {
		for _, term := range expr.Sub {
			if term.Op == syntax.OpLiteral && term.Flags&syntax.FoldCase == 0 {
				lit := string(term.Rune)
				if len(lit) >= 3 && len(lit) > len(s.required) && !strings.ContainsAny(lit, "\n\uFFFD") {
					s.required = []byte(lit)
				}
			}
		}
	}
	// Arbitrary regexes may need the whole line. Retain their smaller limits.
	s.limits.MaxFileSize = min(s.limits.MaxFileSize, 16<<20)
	s.limits.MaxScanBytes = min(s.limits.MaxScanBytes, 64<<20)
	s.limits.MaxRegexWork = min(s.limits.MaxRegexWork, 128<<20)
	return nil
}

// Estimate the expanded pattern size before compiling counted repetitions.
// Matching is linear in input size for a fixed expression, but a short pattern
// can still expand into a large automaton. This is a work estimate, not a timer.
func grepRegexCost(expr *syntax.Regexp) int64 {
	if expr.Op == syntax.OpLiteral {
		return max(1, int64(len(expr.Rune)))
	}
	var cost int64 = 1
	for _, child := range expr.Sub {
		cost += grepRegexCost(child)
	}
	if expr.Op == syntax.OpRepeat {
		cost *= int64(max(1, expr.Min, expr.Max))
	}
	return cost
}

// Grep reports whole lines. For .{N}literal.{M}, a hit is exactly a literal
// inside the line after trimming N and M runes. Avoid running a large regex
// over minified files. Leave case folding and invalid UTF-8 semantics to RE2.
func grepPaddedLiteral(expr *syntax.Regexp) func([]byte) bool {
	if expr.Op != syntax.OpConcat || len(expr.Sub) != 3 {
		return nil
	}
	left, mid, right := expr.Sub[0], expr.Sub[1], expr.Sub[2]
	dots := func(e *syntax.Regexp) bool {
		return e.Op == syntax.OpRepeat && e.Min == e.Max && e.Sub[0].Op == syntax.OpAnyCharNotNL
	}
	if !dots(left) || !dots(right) || mid.Op != syntax.OpLiteral || mid.Flags&syntax.FoldCase != 0 {
		return nil
	}
	literal := []byte(string(mid.Rune))
	if bytes.ContainsRune(literal, utf8.RuneError) {
		return nil
	}
	return func(line []byte) bool {
		if len(line) < left.Min+len(literal)+right.Min {
			return false
		}
		for range left.Min {
			_, n := utf8.DecodeRune(line)
			line = line[n:]
		}
		for range right.Min {
			_, n := utf8.DecodeLastRune(line)
			line = line[:len(line)-n]
		}
		return bytes.Contains(line, literal)
	}
}

// Read only the remaining entry budget plus one lookahead. Sort the retained
// names before descent, but never offer paging for a partial listing.
func (s *grepSearch) entries(rel string) []string {
	p := &s.progress
	if p.visited >= s.limits.MaxEntries {
		p.partialDir = true
		return nil
	}
	dir, err := s.root.OpenFile(filepath.FromSlash(rel), os.O_RDONLY|grepOpenFlags, 0)
	if err != nil {
		p.incomplete++
		return nil
	}
	defer dir.Close()
	var entries []string
	for s.root.ctx.Err() == nil {
		left := s.limits.MaxEntries - p.visited
		// On Unix, ReadDir on an os.Root would also stat each entry.
		// Only fetch names here and Lstat once just before processing.
		batch, err := dir.Readdirnames(min(128, left+1))
		if len(batch) > left {
			p.partialDir = true
			batch = batch[:left]
		}
		p.visited += len(batch)
		entries = append(entries, batch...)
		if err != nil && err != io.EOF {
			p.incomplete++
		}
		if err != nil || p.partialDir {
			break
		}
	}
	sort.Strings(entries)
	return entries
}

// A false return stops all remaining subtrees, including sibling directories.
func (s *grepSearch) walk(base, rel string, depth int) bool {
	p := &s.progress
	if depth > s.limits.MaxDirDepth {
		p.incomplete++
		return true
	}
	const sep = string(filepath.Separator)
	for entries := s.entries(rel); len(entries) > 0; {
		if s.root.ctx.Err() != nil {
			return false
		}
		name, isDir := strings.CutSuffix(entries[0], sep)
		child := path.Join(rel, name)
		if isDir {
			entries = entries[1:]
			if confinedSkipDirs[name] {
				p.skippedDirs++
			} else if !s.walk(base, child, depth+1) {
				return false
			}
			continue
		}
		fi, err := s.root.Lstat(filepath.FromSlash(child))
		if err != nil {
			p.incomplete++
			entries = entries[1:]
			continue
		}
		if fi.IsDir() {
			// Order subtrees by their displayed prefix so a.txt precedes a/b.
			// Only siblings sharing this prefix can move ahead of it.
			key := name + sep
			i := sort.SearchStrings(entries[1:], key)
			copy(entries[:i], entries[1:i+1])
			entries[i] = key
			continue
		}
		entries = entries[1:]
		shown := relUnder(base, child)
		if !s.filter.match(shown) {
			if s.filter.remaining < 0 {
				return false
			}
			continue
		}
		switch {
		case fi.Mode()&fs.ModeSymlink != 0:
			p.skippedSymlinks++
		case fi.Mode().IsRegular() && extraHardLinks(fi):
			p.skippedHardLinks++
		case fi.Mode().IsRegular() && !s.scan(child, shown, fi.Size()):
			return false
		}
	}
	return true
}

func (s *grepSearch) scan(rel, shown string, size int64) bool {
	p, l := &s.progress, s.limits
	if size > l.MaxFileSize {
		p.skippedLarge++
		return true
	}
	if s.in.Multiline && size > l.MaxMultilineFileSize {
		p.skippedMultiline++
		return true
	}
	remainingWork := (l.MaxRegexWork - p.regexWork) / s.cost
	remaining := l.MaxScanBytes - p.bytesRead
	if remaining <= 0 {
		p.budgetHit = true
		return false
	}
	shown = filepath.FromSlash(shown)
	// Discard any streamed content rows if the final size check fails.
	page := s.page
	hits, fi, err := s.readGrepFile(filepath.FromSlash(rel), shown, size, remaining, remainingWork)
	if err != nil {
		s.page = page
	}
	switch err {
	case nil:
	case errGrepBinary:
		p.skippedBinary++
		return true
	case errGrepRegexBudget:
		p.regexBudgetHit = true
		return remainingWork > 0 // a smaller file may still fit
	case errGrepBudget:
		p.budgetHit = true
		return false
	case errGrepChanged, io.EOF, io.ErrUnexpectedEOF:
		p.changed++
		return true
	default:
		p.incomplete++
		return true
	}
	p.scanned++
	if hits > 0 {
		switch s.in.OutputMode {
		case "files_with_matches":
			s.page.addFile(shown, fi.ModTime(), l.MaxPathBytes)
		case "count":
			s.page.add(fmt.Sprintf("%s: %d", shown, hits))
		}
	}
	return true
}

// Use one line cursor for both regex modes. Multiline hits are ordered and
// non-overlapping, so each span is consumed at most once.
func (s *grepSearch) matchData(data []byte, more *io.LimitedReader, shown string, remainingWork int64) (int, error) {
	if len(data) == 0 || s.root.ctx.Err() != nil {
		return 0, s.root.ctx.Err()
	}
	size := int64(len(data))
	s.progress.regexWork += size * s.cost
	filesOnly := s.in.OutputMode == "files_with_matches"
	var spans [][]int
	omitted := len(data) + 1
	if s.in.Multiline {
		limit := int(min(int64(s.limits.MaxMultilineMatch), remainingWork/size))
		if filesOnly {
			limit = 0
		}
		spans = s.re.FindAllIndex(data, limit+1)
		// A zero-width match after a trailing newline belongs to no line.
		if n := len(spans); n > 0 && spans[n-1][0] == len(data) && data[len(data)-1] == '\n' {
			spans = spans[:n-1]
		}
		if filesOnly || len(spans) == 0 {
			return len(spans), nil
		}
		if len(spans) > limit {
			if limit < s.limits.MaxMultilineMatch {
				s.progress.regexBudgetHit = true
			} else {
				s.progress.matchCapHit = true
			}
			omitted = spans[limit][0]
			spans = spans[:limit]
		}
		s.progress.regexWork += int64(len(spans)-1) * size * s.cost
	}
	emit := grepContentEmitter{shown: shown, showLines: s.in.LineNums, after: s.in.After, page: &s.page}
	if s.in.OutputMode == "content" {
		emit.ring = make([]grepLine, s.in.Before)
	}
	count, no, pos, dropped := 0, 0, 0, 0
	countLiteral := s.in.OutputMode == "count" && s.literal != nil
	prefilter := s.required != nil && s.in.Before == 0 && s.in.After == 0
	nextTry := 0
	var matched bool
	col := -1 // where the first match of a long line starts, known for a literal only
	for len(data) > 0 || more.N > 0 {
		if no%256 == 0 && s.root.ctx.Err() != nil {
			return 0, s.root.ctx.Err()
		}
		// Counts need one hit per line. Jump to the first hit in the block,
		// or keep only a possible split match in the unfinished line.
		if countLiteral && !matched {
			if i := bytes.Index(data, s.literal); i >= 0 {
				data, matched = data[i:], true
			} else if more.N == 0 {
				break
			} else {
				data = data[max(0, len(data)-len(s.literal)+1):]
				data = data[bytes.LastIndexByte(data, '\n')+1:]
			}
		}
		line, rest, newline := data, []byte(nil), false
		// A single-line literal cannot span a newline. For filenames only,
		// search entire blocks even when the file has millions of short lines.
		if !filesOnly || s.literal == nil {
			line, rest, newline = bytes.Cut(data, []byte{'\n'})
		}
		if s.literal != nil && s.in.OutputMode == "content" && col < 0 && dropped+len(line) > confinedGrepMaxColumns {
			if i := bytes.Index(line, s.literal); i >= 0 {
				col = dropped + i
			}
		}
		if !newline && more.N > 0 {
			if err := s.root.ctx.Err(); err != nil {
				return 0, err
			}
			// Only literals stream. Keep enough overlap for a split match
			// and for rendering a short line split across two blocks.
			matched = matched || s.matchLine(line)
			if matched && filesOnly {
				return 1, nil
			}
			keep := min(max(confinedGrepMaxColumns, len(s.literal)-1), len(line))
			dropped += len(line) - keep
			copy(s.buf, line[len(line)-keep:])
			n, err := io.ReadFull(more, s.buf[keep:keep+min(len(s.buf)-keep, int(more.N))])
			s.progress.regexWork += int64(n)
			if err != nil {
				return 0, err
			}
			data = s.buf[:keep+n]
			continue
		}
		var hit bool
		if s.in.Multiline {
			for len(spans) > 0 && spans[0][1] <= pos && spans[0][0] < pos {
				spans = spans[1:]
			}
			end := pos + len(line)
			hit = len(spans) > 0 && spans[0][0] <= end
			// Never label an omitted hit as after-context.
			if !hit && end >= omitted {
				break
			}
		} else {
			hit = matched || s.matchLine(line)
		}
		no++
		pos += len(data) - len(rest)
		data = rest
		if hit {
			if filesOnly {
				return 1, nil
			}
			count++
		} else if prefilter && newline && no >= nextTry && len(data) >= 256 {
			// Skip only complete lines before the candidate. Keep its whole
			// line for verification and any unfinished tail for the next read.
			if err := s.root.ctx.Err(); err != nil {
				return 0, err
			}
			window := data[:min(len(data), grepBlockSize)]
			before, _, _ := bytes.Cut(window, s.required)
			if cut := bytes.LastIndexByte(before, '\n') + 1; cut > 0 {
				if s.in.OutputMode == "content" && s.in.LineNums {
					no += bytes.Count(data[:cut], []byte{'\n'})
				}
				data = data[cut:]
			} else {
				nextTry = no + 32 // avoid rechecking dense candidates on every line
			}
		}
		if s.in.OutputMode == "content" {
			emit.feed(no, grepLine{line, dropped + len(line), col}, hit)
		}
		matched, dropped, col = false, 0, -1
	}
	return count, nil
}
