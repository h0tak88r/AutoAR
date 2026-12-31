package codegraph

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/Autumn-27/artex/codegraph/gitobj"
	"github.com/Autumn-27/artex/sourceintel"
)

// How much of each list an answer holds. The totals count everything.
const (
	maxDiffFiles     = 60
	maxDiffFunctions = 60
	maxDiffEntries   = 40
	maxDiffGuards    = 20
	maxDiffPlaces    = 25 // of each other list
	maxDiffSnippets  = 40
	maxDiffNames     = 5
	maxDiffNamed     = 3 // lines that name a check which is gone
	// maxDiffWork bounds the steps of the walk, whatever the graph looks like.
	maxDiffWork = 20_000_000
)

// DiffQuery asks for the surface of a change.
type DiffQuery struct {
	Base, Head string // revisions, Head is HEAD by default. What changed counts from their merge base
	MaxDepth   int    // callers to walk up, 1 to 6, default 4
}

// DiffFile is a file of the change. The lines are counted without regard to their ends.
type DiffFile struct {
	Status  string `json:"status"` // see gitobj.Added and the others
	Path    string `json:"path"`
	OldPath string `json:"old_path,omitempty"`
	Added   int    `json:"added"`
	Removed int    `json:"removed"`
	Note    string `json:"note,omitempty"` // why its lines were not looked at
}

// What happened to a function, besides added and modified.
const (
	DiffRemoved = "removed"
	DiffMoved   = "moved" // the same code stands elsewhere now
)

// DiffFunction is a function that the change touches. A removed one has its place in the
// old tree.
type DiffFunction struct {
	Status      string   `json:"status"`
	Name        string   `json:"name"`
	File        string   `json:"file"`
	Line        int      `json:"line"`
	Added       int      `json:"added"`
	Removed     int      `json:"removed"`
	Guard       bool     `json:"guard,omitempty"`        // named like a check, or a check in it changed or went with it
	MovedFrom   string   `json:"moved_from,omitempty"`   // file:line
	StillCalled []string `json:"still_called,omitempty"` // of a removed one: calls by its name that lead nowhere
}

// What happened to a check.
const (
	DiffGuardRemoved = "removed"
	DiffGuardChanged = "changed"
	DiffGuardMoved   = "moved"  // the same line stands elsewhere in the function
	DiffGuardOpened  = "opened" // the new line takes a check away, such as permitAll
)

// DiffGuard is a line that calls, declares or hands over something named like a check.
type DiffGuard struct {
	Change   string   `json:"change"`
	Names    []string `json:"names"`
	Function string   `json:"function,omitempty"`
	File     string   `json:"file"`
	Line     int      `json:"line"`               // in the new file; of a removed one the line in front of it
	OldLine  int      `json:"old_line,omitempty"` // in the old file
	Was      string   `json:"was,omitempty"`
	// The line now. Of a removed check the line when others on it are still there, then as
	// file:line where else the change puts its name, or the class around the function has it.
	Now string `json:"now,omitempty"`
}

// DiffStep is a call on the way from an entry point to the change. The last one is the
// changed function or line itself.
type DiffStep struct {
	At string `json:"at"` // file:line
	In string `json:"in"`
}

// DiffEntry is a route, or another function that something outside calls, from which the
// change can be reached.
type DiffEntry struct {
	Kind         string     `json:"kind"` // route, or a kind of sourceintel.Entrypoint
	Method       string     `json:"method,omitempty"`
	Path         string     `json:"path,omitempty"`
	Handler      string     `json:"handler,omitempty"`
	File         string     `json:"file"` // of the declaration
	Line         int        `json:"line"`
	Auth         string     `json:"auth,omitempty"`  // see sourceintel.SourceRoute
	New          bool       `json:"new,omitempty"`   // the old side of the changed files does not declare it
	Guard        bool       `json:"guard,omitempty"` // a check on the way changed
	Distance     int        `json:"distance"`        // calls between the handler and the change
	Certainty    string     `json:"certainty"`       // of the weakest call
	Steps        []DiffStep `json:"steps"`
	Changed      []string   `json:"changed,omitempty"` // functions of the change that it reaches
	ChangedTotal int        `json:"changed_total"`
}

// DiffSink is a dangerous call on an added or changed line.
type DiffSink struct {
	Kind     string `json:"kind"`
	Symbol   string `json:"symbol,omitempty"`
	Function string `json:"function,omitempty"`
	File     string `json:"file"`
	Line     int    `json:"line"`
	Snippet  string `json:"snippet,omitempty"`
}

// DiffConfig is a changed file that is no source but decides what runs, and how.
type DiffConfig struct {
	Path   string `json:"path"`
	Kind   string `json:"kind"`
	Status string `json:"status"`
}

// DiffPlace is changed code outside of functions. The routes that it declares or stands
// before are entry points; who uses a constant or a type is not followed. An import, or
// the heading of a type, counts when its name stands for something else now, and not when
// it is new or gone.
type DiffPlace struct {
	File    string `json:"file"`
	Line    int    `json:"line"`
	Added   int    `json:"added"`
	Removed int    `json:"removed"`
	Snippet string `json:"snippet,omitempty"`
}

// DiffMiddleware is a place that puts a function of the way in front of routes. The ones
// it is known to stand before are entry points; there can be more in other files. With 0
// Routes nothing is known but the place, which can also be a call of a function that
// returns an http.Handler.
type DiffMiddleware struct {
	Function string `json:"function"`
	File     string `json:"file"`
	Line     int    `json:"line"`
	Routes   int    `json:"routes"`
}

// DiffResult says what a change touches, and from where that is reached. A list without
// a total is complete.
type DiffResult struct {
	Base      string `json:"base,omitempty"` // short ids
	Head      string `json:"head,omitempty"`
	MergeBase string `json:"merge_base,omitempty"`

	Files          []DiffFile       `json:"files"`
	FilesTotal     int              `json:"files_total"`
	FilesByStatus  map[string]int   `json:"files_by_status,omitempty"`
	GuardChanges   []DiffGuard      `json:"guard_changes"`
	GuardsTotal    int              `json:"guard_changes_total"`
	EntryPoints    []DiffEntry      `json:"entry_points"`
	EntriesTotal   int              `json:"entry_points_total"`
	Functions      []DiffFunction   `json:"functions"`
	FunctionsTotal int              `json:"functions_total"`
	CommentsOnly   int              `json:"functions_comments_only"` // left out: only comments or blanks changed
	InTests        int              `json:"functions_in_tests"`      // left out
	Sinks          []DiffSink       `json:"sinks"`
	SinksTotal     int              `json:"sinks_total"`
	Config         []DiffConfig     `json:"config"`
	ConfigTotal    int              `json:"config_total"`
	Unmapped       []DiffPlace      `json:"unmapped"`
	UnmappedTotal  int              `json:"unmapped_total"`
	Middleware     []DiffMiddleware `json:"middleware,omitempty"`
	MiddleTotal    int              `json:"middleware_total,omitempty"`

	// Surface holds the reached entry points and the sinks of the touched functions, for
	// the ingest of a source surface.
	Surface *sourceintel.Surface `json:"surface"`

	Truncated []string `json:"truncated,omitempty"` // what was not looked at or left out, and why
	Partial   bool     `json:"partial,omitempty"`   // so there can be more than the answer says
}

// diffChange is a file of the change with both of its sides.
type diffChange struct {
	DiffFile
	oldPath  string
	old, now string // the content; see diffText
	code     bool   // source of which both sides are known
	hunks    []gitobj.Hunk
	was, is  diffSide
}

// diffSpot is a line of the old file, which goes by its name now.
type diffSpot struct {
	file string
	line int
}

// diffRun is one query.
type diffRun struct {
	ctx     context.Context
	lim     Limits
	depth   int
	res     *DiffResult
	files   []*diffChange
	head    *diffGraph
	base    *diffGraph // of the changed files alone
	touched []*diffTouched
	places  []diffLine
	unread  map[string][]string // reason -> changed source files
	reached map[int]*diffReach
	gone    map[diffSpot]*Symbol // the class around a check that is gone
	mounts  map[DiffMiddleware]bool
	work    int
	check   int // when to look at the clock again
	halted  bool
}

// DiffSurface compares two commits of a repository. It reads the repository, and finish
// walks from the functions that changed up to the routes and other entry points: only the
// walk starts goroutines, so that a caller can read on a thread that has another user id.
func DiffSurface(ctx context.Context, repo *gitobj.Repo, q DiffQuery, lim Limits) (finish func() *DiffResult, err error) {
	d := newDiffRun(ctx, q, lim)
	base, err := repo.Resolve(q.Base)
	if err != nil {
		return nil, fmt.Errorf("base: %w", err)
	}
	head, err := repo.Resolve(cmp.Or(q.Head, "HEAD"))
	if err != nil {
		return nil, fmt.Errorf("head: %w", err)
	}
	from, found, err := repo.MergeBase(base, head)
	if err != nil {
		return nil, fmt.Errorf("merge base: %w", err)
	}
	if found && from.ID == head.ID && head.ID != base.ID {
		return nil, errors.New("head is older than base, which has all of its commits, so nothing changed towards head: give the older one as base")
	}
	short := func(c gitobj.Commit) string { return c.ID.String()[:12] }
	d.res.Base, d.res.Head = short(base), short(head)
	if found {
		d.res.MergeBase = short(from)
	} else {
		from = base
		d.missing("no common commit was found (a shallow clone, or unrelated histories): compared with the base itself, so newer work on the base looks removed")
	}
	src, err := d.readCommits(repo, from, head)
	if err != nil {
		return nil, err
	}
	return func() *DiffResult {
		d.run(src)
		return d.res
	}, nil
}

// PatchSurface does the same for a unified diff. src is the tree with the patch applied.
func PatchSurface(ctx context.Context, src *Source, patch []byte, q DiffQuery, lim Limits) (*DiffResult, error) {
	d := newDiffRun(ctx, q, lim)
	src, err := d.readPatch(src, patch)
	if err != nil {
		return nil, err
	}
	d.run(src)
	return d.res, nil
}

func newDiffRun(ctx context.Context, q DiffQuery, lim Limits) *diffRun {
	depth := q.MaxDepth
	if depth <= 0 {
		depth = 4
	}
	return &diffRun{ctx: ctx, lim: lim.withDefaults(), depth: min(depth, 6), unread: map[string][]string{}, reached: map[int]*diffReach{}, gone: map[diffSpot]*Symbol{}, mounts: map[DiffMiddleware]bool{},
		res: &DiffResult{Files: []DiffFile{}, GuardChanges: []DiffGuard{}, EntryPoints: []DiffEntry{}, Functions: []DiffFunction{}, Sinks: []DiffSink{},
			Config: []DiffConfig{}, Unmapped: []DiffPlace{}, Surface: &sourceintel.Surface{Schema: sourceintel.SchemaVersion}}}
}

// missing notes something without which the answer can be incomplete.
func (d *diffRun) missing(what string) {
	d.res.Truncated = append(d.res.Truncated, what)
	d.res.Partial = true
}

func (d *diffRun) late() bool { return d.lim.late(d.ctx) }

// stop counts a step of the walk, and reports whether there is no more time or work left.
func (d *diffRun) stop() bool {
	if d.work++; d.halted || d.work < d.check {
		return d.halted
	}
	d.check = d.work + 1024
	if d.halted = d.work > maxDiffWork || d.late(); d.halted {
		d.missing("the walk to the entry points was stopped before its end: time or work limit")
	}
	return d.halted
}

func (d *diffRun) run(src *Source) {
	for note, paths := range d.unread {
		d.missing(fmt.Sprintf("%d changed source files are left out, the first is %s: %s", len(paths), clip(paths[0], maxNameBytes), note))
	}
	d.pairRenames()
	src.Files = slices.DeleteFunc(src.Files, func(f File) bool { return f.Content == "" })
	old := &Source{}
	for _, f := range src.Files {
		if strings.HasSuffix(f.Path, goModFile) {
			old.Files = append(old.Files, f)
		}
	}
	changed := false
	for _, c := range d.files {
		if c.code {
			changed = true
			if c.old != "" {
				old.Files = append(old.Files, File{c.oldPath, c.old})
			}
		}
	}
	if changed {
		d.head, d.base = newDiffGraph(Build(d.ctx, src, d.lim), true, d.late), newDiffGraph(Build(d.ctx, old, d.lim), false, d.late)
		d.compare()
		for _, note := range d.head.ix.Truncated {
			d.missing(note)
		}
		for _, note := range d.base.ix.Truncated {
			d.missing("old side: " + note)
		}
		d.walk()
		d.surface()
	}
	d.listFiles()
	slices.Sort(d.res.Truncated)
}

// diffName is Symbol.Qualified, for Go with the last part of the package only.
func diffName(s *Symbol) string {
	name := s.Qualified()
	if s.Lang == "go" {
		name = strings.TrimPrefix(name, s.Package[:strings.LastIndexByte(s.Package, '/')+1])
	}
	return clip(name, maxNameBytes)
}

// diffHead cuts a list for the answer.
func diffHead[T any](list []T, limit int) []T { return slices.Clip(list[:min(len(list), limit)]) }

func (d *diffRun) listFiles() {
	res := d.res
	res.FilesByStatus = map[string]int{}
	for _, c := range d.files {
		res.FilesByStatus[c.Status]++
		if kind := diffConfigKind(c.Path); kind != "" {
			res.Config = append(res.Config, DiffConfig{clip(c.Path, maxNameBytes), kind, c.Status})
		}
		f := c.DiffFile
		f.Path, f.OldPath = clip(f.Path, maxNameBytes), clip(f.OldPath, maxNameBytes)
		res.Files = append(res.Files, f)
	}
	res.FilesTotal, res.ConfigTotal = len(res.Files), len(res.Config)
	res.Files, res.Config = diffHead(res.Files, maxDiffFiles), diffHead(res.Config, maxDiffPlaces)
}
