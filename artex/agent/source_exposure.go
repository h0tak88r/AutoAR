package agent

import (
	"cmp"
	"context"
	"log/slog"
	"math"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/sourceintel"
)

// Source exposure: how much of the application's own source the agents of a task
// have read. It is passive. A read is counted after its result is made, nothing
// of it reaches that result, and graph_overview only shows what is in memory. The
// size of the source is measured in the background, once per working directory.

const (
	maxExposureTasks    = 64
	maxExposureDirs     = 200  // working directories measured per task
	maxExposureFiles    = 4000 // per task
	maxExposureRanges   = 1000 // per file
	maxExposureShown    = 10
	exposureScanTime    = 15 * time.Second
	exposureRescanAfter = time.Minute
)

const sourceExposureNote = "Lines of first-party source the Read tool returned to the agents of this task, each counted once. This is a lower bound: what was read with Bash or Grep, or before the last server restart, is not counted. Tests, generated files, third-party code and files at the top of a working directory are left out. not_inspected lists handlers and parsers whose declaration was not read, those in a file with a dangerous sink first."

// lineRange is a run of lines, both ends included, counted from 1.
type lineRange struct{ from, to int }

// sourcePlace is a handler or a parser in a source file.
type sourcePlace struct {
	kind, name string
	line       int
	rank       int // 0 first
}

type exposedFile struct {
	path     string
	lines    int
	read     []lineRange // sorted, apart from each other
	places   []sourcePlace
	measured bool // seen by a scan
}

type exposureScan struct {
	running bool
	ended   time.Time
}

type taskExposure struct {
	files   map[[16]byte]*exposedFile
	dirs    map[string]*exposureScan
	sources []leadSource
	partial bool // a scan or the file limit left something out
	used    uint64
}

type sourceExposure struct {
	mu    sync.Mutex
	tasks map[int64]*taskExposure
	clock uint64
	slot  chan struct{} // one scan at a time
}

func newSourceExposure() *sourceExposure {
	return &sourceExposure{tasks: map[int64]*taskExposure{}, slot: make(chan struct{}, 1)}
}

var sourceExposures = newSourceExposure()

// task returns the entry of a task, and forgets the one unused for longest when
// there are too many. The caller holds the lock.
func (e *sourceExposure) task(id int64) *taskExposure {
	t := e.tasks[id]
	if t == nil {
		if len(e.tasks) >= maxExposureTasks {
			oldest := int64(0)
			for other, o := range e.tasks {
				if oldest == 0 || o.used < e.tasks[oldest].used {
					oldest = other
				}
			}
			delete(e.tasks, oldest)
		}
		t = &taskExposure{files: map[[16]byte]*exposedFile{}, dirs: map[string]*exposureScan{}}
		e.tasks[id] = t
	}
	e.clock++
	t.used = e.clock
	return t
}

func (t *taskExposure) file(f sourceintel.SourceFile) *exposedFile {
	x := t.files[f.Key]
	if x == nil {
		if len(t.files) >= maxExposureFiles {
			t.partial = true
			return nil
		}
		x = &exposedFile{path: f.File, lines: f.Lines}
		t.files[f.Key] = x
	}
	return x
}

// add merges r into the lines already read.
func (x *exposedFile) add(r lineRange) {
	r.from, r.to = max(r.from, 1), min(r.to, x.lines)
	if r.from > r.to || len(x.read) >= maxExposureRanges {
		return
	}
	x.read = append(x.read, r)
	slices.SortFunc(x.read, func(a, b lineRange) int { return cmp.Compare(a.from, b.from) })
	kept := x.read[:1]
	for _, r := range x.read[1:] {
		if last := &kept[len(kept)-1]; r.from <= last.to+1 {
			last.to = max(last.to, r.to)
		} else {
			kept = append(kept, r)
		}
	}
	x.read = kept
}

func (x *exposedFile) linesRead() int {
	n := 0
	for _, r := range x.read {
		n += r.to - r.from + 1
	}
	return n
}

func (x *exposedFile) sawLine(line int) bool {
	return slices.ContainsFunc(x.read, func(r lineRange) bool { return r.from <= line && line <= r.to })
}

// sourceRead is what one call of the Read tool returned.
type sourceRead struct {
	rel    string
	data   []byte
	ranges []lineRange
}

// returnedLines returns the lines of a result that starts after line start and
// holds n of them. A line the tool cut short was not read.
func returnedLines(lines []string, start, n int) []lineRange {
	var out []lineRange
	for i := start; i < min(start+n, len(lines)); i++ {
		if len(lines[i]) > confinedMaxLineLen {
			continue
		}
		if k := len(out) - 1; k >= 0 && out[k].to == i {
			out[k].to = i + 1
		} else {
			out = append(out, lineRange{i + 1, i + 1})
		}
	}
	return out
}

// noteRead counts a read of a task run. Files at the top of the working directory
// are the agent's own notes and scripts, not the source it was given.
func (e *sourceExposure) noteRead(ctx context.Context, base, dir string, r *sourceRead) {
	if ctx == nil || r == nil || !inSourceTree(r.rel) {
		return
	}
	task := RunInfoFrom(ctx).TaskID
	if task <= 0 {
		return
	}
	// Reading a source map counts no line: the scan looks into it.
	isMap := sourceintel.IsSourceMap(r.rel)
	var f sourceintel.SourceFile
	if !isMap {
		var ok bool
		if len(r.data) > sourceintel.DefaultMaxFileBytes {
			return
		}
		if f, ok = sourceintel.FirstPartySource(filepath.ToSlash(r.rel), r.data); !ok {
			return
		}
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	t := e.task(task)
	measured := false
	if !isMap {
		x := t.file(f)
		if x == nil {
			return
		}
		for _, lines := range r.ranges {
			x.add(lines)
		}
		measured = x.measured
	}
	scan := t.dirs[dir]
	switch {
	case scan == nil && len(t.dirs) < maxExposureDirs:
		scan = &exposureScan{}
		t.dirs[dir] = scan
	case scan == nil || scan.running || measured || time.Since(scan.ended) < exposureRescanAfter:
		return
	}
	scan.running = true
	go e.measure(context.WithoutCancel(ctx), task, base, dir, scan)
}

// inSourceTree reports whether a file is source rather than a note or a script of the
// agent's own. A source map is source wherever it lies; what is in one comes after #.
func inSourceTree(rel string) bool {
	file, _, _ := strings.Cut(rel, "#")
	return sourceintel.IsSourceMap(file) || strings.Contains(strings.Trim(filepath.ToSlash(rel), "/"), "/")
}

// measure sizes the source under a working directory, read as the user of the run in ctx.
// The files can come from a target: a panic on what they hold ends the scan, not the server.
func (e *sourceExposure) measure(ctx context.Context, task int64, base, dir string, scan *exposureScan) {
	e.slot <- struct{}{}
	defer func() {
		if recover() != nil {
			slog.Warn("[agent] source scan panicked", "task", task, "stack", string(debug.Stack()))
		}
		e.mu.Lock()
		scan.running, scan.ended = false, time.Now()
		e.mu.Unlock()
		<-e.slot
	}()
	surf, err := extractSourceDirInBase(ctx, base, dir, ".", sourceintel.ExtractOptions{Deadline: time.Now().Add(exposureScanTime)})
	if err != nil {
		slog.Warn("[agent] source not measured", "task", task, "err", err)
	}
	e.noteSurface(task, surf, inSourceTree)
	e.noteLeads(task, leadSource{key: dir}, surf, inSourceTree)
}

// noteSurface adds the files of an extracted source surface that keep accepts.
func (e *sourceExposure) noteSurface(task int64, surf *sourceintel.Surface, keep func(rel string) bool) {
	if surf == nil || task <= 0 {
		return
	}
	places := map[string][]sourcePlace{}
	risky := map[string]bool{}
	for _, s := range surf.Sinks {
		risky[s.File] = true
	}
	rank := func(file string, behind int) int {
		if risky[file] {
			return behind
		}
		return behind + 2
	}
	for _, r := range surf.Routes {
		p := sourcePlace{kind: "handler", name: strings.TrimSpace(r.Method + " " + r.Path), line: r.Line}
		if r.Handler != "" {
			p.name += " (" + r.Handler + ")"
		}
		if r.AuthHint == sourceintel.AuthHintProtected {
			p.rank = 1
		}
		p.rank = rank(r.File, p.rank)
		places[r.File] = append(places[r.File], p)
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	t := e.task(task)
	t.partial = t.partial || surf.Stats.FilesTruncated
	for _, f := range surf.Files {
		if !keep(f.File) {
			continue
		}
		x := t.file(f)
		if x == nil {
			return
		}
		x.measured, x.places = true, places[f.File]
		for _, p := range f.Parsers {
			x.places = append(x.places, sourcePlace{kind: "parser", name: p.Name, line: p.Line, rank: rank(f.File, 0)})
		}
	}
}

// overview returns what graph_overview shows of a task, nil without source.
func (e *sourceExposure) overview(task int64) map[string]any {
	e.mu.Lock()
	defer e.mu.Unlock()
	t := e.tasks[task]
	if t == nil || len(t.files) == 0 {
		return nil
	}
	type hidden struct {
		path string
		sourcePlace
	}
	var unread []hidden
	filesRead, read, total, measured := 0, 0, 0, false
	for _, x := range t.files {
		total += x.lines
		measured = measured || x.measured
		if n := x.linesRead(); n > 0 {
			filesRead++
			read += n
		}
		for _, p := range x.places {
			if !x.sawLine(p.line) {
				unread = append(unread, hidden{x.path, p})
			}
		}
	}
	out := map[string]any{"files_read": filesRead, "lines_read": read, "note": sourceExposureNote}
	if !measured {
		out["status"] = "the size of the source is being measured"
		return out
	}
	out["files_total"], out["lines_total"] = len(t.files), total
	// Rounded down: 100 means every line.
	out["pct"] = math.Floor(float64(read)*1000/float64(total)) / 10
	if t.partial {
		out["totals_partial"] = true
	}
	slices.SortFunc(unread, func(a, b hidden) int {
		return cmp.Or(cmp.Compare(a.rank, b.rank), cmp.Compare(a.path, b.path), cmp.Compare(a.line, b.line), cmp.Compare(a.name, b.name))
	})
	shown := make([]map[string]any, 0, maxExposureShown)
	for _, h := range unread[:min(len(unread), maxExposureShown)] {
		shown = append(shown, map[string]any{"kind": h.kind, "name": clipRunes(h.name, 120), "at": clipRunes(h.path, 200) + ":" + strconv.Itoa(h.line)})
	}
	out["not_inspected"], out["not_inspected_total"] = shown, len(unread)
	return out
}
