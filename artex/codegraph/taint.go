package codegraph

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/Autumn-27/artex/sourceintel"
)

// Limits of a slice.
const (
	maxTaintPatterns     = 20
	maxTaintPatternBytes = 200
	maxTaintDepth        = 5
	maxTaintPaths        = 50
	maxTaintBlocked      = 10
	maxTaintStatements   = 5000      // of one function
	maxTaintTokens       = 4000      // of one statement
	maxTaintWork         = 10000000  // statements that are looked at and values in them, all runs together
	maxTaintPlaces       = 200000    // of all patterns together
	maxTaintSearch       = 100000000 // KB of text that regular expressions get, times their instructions
	maxTaintFound        = 5000      // pairs of a source and a sink
	maxTaintSteps        = 40        // of a path in the answer
	maxTaintChecks       = 5         // of one step
	taintTextRunes       = 160
)

// SliceQuery asks on which ways a value gets from a source to a sink. A pattern is the
// name of a call or an access as a whole, such as exec.Command or request.args, or with
// re: in front a regular expression that is matched against one statement.
type SliceQuery struct {
	Sources, Sinks, Sanitizers []string // at most 20 each, each at most 200 bytes. No Sinks: those that sourceintel finds
	MaxDepth                   int      // calls inside of each other, 1 to 5, default 3
	Limit                      int      // paths, default 20, at most 50
	Under                      string   // only sources in files below this path
}

// What a SliceStep does with the value.
const (
	StepSource   = "source"
	StepAssigned = "assigned"
	StepPassed   = "passed"
	StepReturned = "returned"
	StepField    = "field" // kept in the object, and read by another method of its class
	StepSink     = "sink"
)

// SliceStep is one place on a path.
type SliceStep struct {
	File      string       `json:"file"`
	Line      int          `json:"line"`
	Function  string       `json:"function,omitempty"` // Symbol.Qualified, "" for code outside of functions
	What      string       `json:"what"`
	Var       string       `json:"var,omitempty"`      // the name that holds the value
	Callee    string       `json:"callee,omitempty"`   // passed: to this function
	Param     string       `json:"param,omitempty"`    // passed: as this parameter
	Argument  int          `json:"argument,omitempty"` // sink: which one, from 1
	Receiver  bool         `json:"receiver,omitempty"` // sink: it is called on the value
	Text      string       `json:"text,omitempty"`
	Certainty string       `json:"certainty,omitempty"` // of the call, or name for a guess about an object
	Checks    []SliceCheck `json:"checks,omitempty"`    // between the step before and this one
}

// SliceCheck is a call or a condition on the value that can be a check of it.
type SliceCheck struct {
	File string `json:"file"`
	Line int    `json:"line"`
	Name string `json:"name,omitempty"` // of the call, "" for a condition
	Text string `json:"text"`
}

// SlicePath is a way from a source to a sink.
type SlicePath struct {
	Source    string      `json:"source"` // the pattern
	Sink      string      `json:"sink"`
	Kind      string      `json:"kind,omitempty"` // of the sink, when sourceintel knows it
	Certainty string      `json:"certainty"`      // that of its weakest step
	Sanitized bool        `json:"sanitized"`
	Sanitizer *SliceCheck `json:"sanitizer,omitempty"`
	Steps     []SliceStep `json:"steps"`
	StepsCut  int         `json:"steps_cut,omitempty"` // left out in the middle
}

// SliceMatch says how many places a pattern has.
type SliceMatch struct {
	Pattern string `json:"pattern"`
	Places  int    `json:"places"`
}

// SliceResult is the answer. The exact paths come first, then the short ones.
type SliceResult struct {
	Paths        []SlicePath  `json:"paths"`
	PathsTotal   int          `json:"paths_total"`
	Blocked      []SlicePath  `json:"blocked,omitempty"` // at most 10 that a sanitizer is on
	BlockedTotal int          `json:"blocked_total"`
	Sources      []SliceMatch `json:"sources"`
	Sinks        []SliceMatch `json:"sinks"`
	Sanitizers   []SliceMatch `json:"sanitizers,omitempty"`
	Unmatched    []string     `json:"unmatched,omitempty"`   // patterns without a place
	Functions    int          `json:"functions"`             // looked at
	NotEntered   int          `json:"not_entered,omitempty"` // calls with the value that MaxDepth kept closed, and callers that get it
	Truncated    []string     `json:"truncated,omitempty"`
	Partial      string       `json:"partial,omitempty"` // why it stopped before the end
	Note         string       `json:"note"`
}

const taintNote = "Read from the text, nothing was run: inside a statement every value counts that goes into it, and a call of a library passes its arguments on. A path is a place to read and test, no proof; no path proves nothing."

// taintKnownSinks stands for the sinks that sourceintel finds itself.
const taintKnownSinks = "(known dangerous calls)"

// taintSlicer is one run of Slice.
type taintSlicer struct {
	ix      *Index
	ctx     context.Context
	files   map[string]*taintFile
	units   map[int]*taintUnit
	memo    map[taintKey][]taintFlow
	brings  map[int]bool               // functions out of which a source gets to their callers
	classes map[int32]map[string][]int // the methods of a class by the words in them
	paths   map[taintPair]*taintFlow
	seen    map[int]bool // functions that were run
	skipped map[[2]int]bool
	notes   map[string]bool
	long    []string // functions of which only the first statements are read
	partial string

	work, searched int // see maxTaintWork and maxTaintSearch
}

// taintPair names a path: the best one is kept for each.
type taintPair struct {
	source, sink taintPlace
	kind         string
	cut          taintPlace
}

// taintPlace is a token of a file.
type taintPlace struct {
	file string
	at   int32 // offset, from 1
}

// Slice follows values from the sources to the sinks, forward and through calls.
func (ix *Index) Slice(ctx context.Context, q SliceQuery) (SliceResult, error) {
	res := SliceResult{Paths: []SlicePath{}, Note: taintNote, Truncated: slices.Clone(ix.Truncated)}
	var patterns [taintRoles][]taintPattern
	for role, texts := range [taintRoles][]string{q.Sources, q.Sinks, q.Sanitizers} {
		found, err := newTaintPatterns(taintRoleNames[role], texts)
		if err != nil {
			return res, err
		}
		patterns[role] = found
	}
	if len(q.Sources) == 0 {
		return res, errors.New("sources is empty: name what brings input into this project, for example r.FormValue, request.args, req.body, getParameter or $_GET")
	}
	depth := q.MaxDepth
	if depth <= 0 {
		depth = 3
	}
	depth = min(depth, maxTaintDepth)
	limit := q.Limit
	if limit <= 0 {
		limit = 20
	}
	limit = min(limit, maxTaintPaths)

	sl := &taintSlicer{ix: ix, ctx: ctx, files: map[string]*taintFile{}, units: map[int]*taintUnit{}, memo: map[taintKey][]taintFlow{}, brings: map[int]bool{},
		classes: map[int32]map[string][]int{}, paths: map[taintPair]*taintFlow{}, seen: map[int]bool{}, skipped: map[[2]int]bool{}, notes: map[string]bool{}}
	places, err := sl.findPlaces(patterns, strings.TrimPrefix(q.Under, "./"))
	if err != nil {
		return res, err
	}
	searched := sl.partial == ""
	if searched {
		sl.try(func() { sl.follow(depth) })
	}

	count := func(role int) []SliceMatch {
		out := []SliceMatch{}
		for i, p := range patterns[role] {
			out = append(out, SliceMatch{clip(p.text, maxTaintPatternBytes), places[role][i]})
		}
		if role == taintSinks && len(out) == 0 {
			out = append(out, SliceMatch{taintKnownSinks, places[role][0]})
		}
		for _, m := range out {
			if searched && m.Places == 0 && !slices.Contains(res.Unmatched, m.Pattern) {
				res.Unmatched = append(res.Unmatched, m.Pattern)
			}
		}
		return out
	}
	res.Sources, res.Sinks, res.Sanitizers = count(taintSources), count(taintSinks), count(taintSanitizers)

	var open, blocked []*taintFlow
	for _, f := range sl.paths {
		if f.fact.cut == nil {
			open = append(open, f)
		} else {
			blocked = append(blocked, f)
		}
	}
	res.PathsTotal, res.BlockedTotal = len(open), len(blocked)
	sl.try(func() {
		res.Paths = append(res.Paths, sl.write(open, limit, patterns)...)
		res.Blocked = sl.write(blocked, maxTaintBlocked, patterns)
	})
	if len(open) > limit {
		sl.note(fmt.Sprintf("%d of %d paths are shown", limit, len(open)))
	}
	if len(blocked) > maxTaintBlocked {
		sl.note(fmt.Sprintf("%d of %d blocked paths are shown", maxTaintBlocked, len(blocked)))
	}
	res.Functions, res.NotEntered, res.Partial = len(sl.seen), len(sl.skipped), sl.partial
	if len(sl.long) > 0 {
		sl.note(fmt.Sprintf("only the first statements of %d long functions are read, as in %s", len(sl.long), slices.Min(sl.long)))
	}
	for n := range sl.notes {
		res.Truncated = append(res.Truncated, n)
	}
	slices.Sort(res.Truncated)
	return res, nil
}

func (sl *taintSlicer) note(what string) { sl.notes[what] = true }

// try runs a part of the work. Files are hostile, and one that finds a mistake in here
// must not end the server.
func (sl *taintSlicer) try(work func()) {
	defer func() {
		if recover() != nil {
			sl.partial = "failed: stopped before the end"
		}
	}()
	work()
}

// tick counts work and reports whether the run has to end.
func (sl *taintSlicer) tick(n int) bool {
	before := sl.work
	sl.work += n
	switch {
	case sl.partial != "":
	case sl.work > maxTaintWork:
		sl.partial = "work limit: stopped before the end"
	case before>>8 != sl.work>>8:
		return sl.late()
	}
	return sl.partial != ""
}

// late reports whether the run has to end because its time is over, or something else.
func (sl *taintSlicer) late() bool {
	if sl.partial == "" && sl.ctx.Err() != nil {
		sl.partial = "time: stopped before the end"
	}
	return sl.partial != ""
}

// follow runs the functions that have a source, then the callers of those that hand one
// on, for as many calls as are allowed.
func (sl *taintSlicer) follow(depth int) {
	next := map[int]bool{}
	tests := false
	for _, f := range sl.ix.Files {
		tf := sl.files[f.Path]
		if tf == nil {
			continue
		}
		for _, h := range tf.hits[taintSources] {
			tests = tests || f.Test
			at := (&resolver{tables: sl.ix.tables}).caller(f, tf.t[h.from].start)
			next[sl.unitID(f, at)] = true
			for at >= 0 { // it sees the variables of the functions around it, and they see it
				if at = int(sl.ix.Symbols[at].parent); at >= 0 && sl.ix.Symbols[at].callable() {
					next[at] = true
				}
			}
		}
	}
	for range depth + 1 {
		// What the last round learned about callees changes what a function hands on.
		for k := range sl.memo {
			if k.seed.kind == taintSeedSources {
				delete(sl.memo, k)
			}
		}
		ids := make([]int, 0, len(next))
		for id := range next {
			ids = append(ids, id)
		}
		slices.Sort(ids)
		next = map[int]bool{}
		for _, id := range ids {
			handsOn := false
			for _, fl := range sl.run(id, taintSeed{kind: taintSeedSources}, depth) {
				if fl.kind == taintToSink {
					sl.keep(fl)
				} else {
					handsOn = true
				}
			}
			if sl.partial != "" {
				return
			}
			if handsOn && id >= 0 {
				sl.brings[id] = true
				for _, c := range sl.ix.CallsTo(id) {
					if f := sl.ix.File(c.File); tests || !f.Test {
						next[sl.unitID(f, c.Caller)] = true
					}
				}
			}
		}
		if len(next) == 0 {
			return
		}
	}
	for id := range next {
		sl.skipped[[2]int{id, -1}] = true
	}
}

// keep notes a path from a source to a sink, unless a better one is known.
func (sl *taintSlicer) keep(fl taintFlow) {
	o := fl.fact.origin
	pair := taintPair{source: o.file.place(o.hit.from), sink: fl.sink.unit.file.place(fl.sink.hit.from), kind: fl.sink.hit.kind}
	if cut := fl.fact.cut; cut != nil {
		pair.cut = cut.unit.file.place(cut.at)
	}
	old, ok := sl.paths[pair]
	if !ok && len(sl.paths) >= maxTaintFound {
		sl.note(fmt.Sprintf("more than %d pairs of a source and a sink", maxTaintFound))
		return
	}
	if !ok || fl.fact.sure && !old.fact.sure || fl.fact.sure == old.fact.sure && fl.fact.node.size() < old.fact.node.size() {
		sl.paths[pair] = &fl
	}
}

// unitID names the unit of a function, or of what stands outside of the functions of a file.
func (sl *taintSlicer) unitID(f *FileInfo, caller int) int {
	if caller >= 0 {
		return caller
	}
	return -1 - int(sl.ix.tables.files[f.Path])
}

// write turns the best paths into the answer.
func (sl *taintSlicer) write(flows []*taintFlow, limit int, patterns [taintRoles][]taintPattern) []SlicePath {
	slices.SortFunc(flows, func(a, b *taintFlow) int {
		if a.fact.sure != b.fact.sure {
			if a.fact.sure {
				return -1
			}
			return 1
		}
		return cmp.Or(a.fact.node.size()-b.fact.node.size(), a.fact.origin.compare(b.fact.origin), taintComparePlace(a.sink.unit.file.place(a.sink.hit.from), b.sink.unit.file.place(b.sink.hit.from)),
			strings.Compare(a.sink.hit.kind, b.sink.hit.kind), taintCompareCut(a.fact.cut, b.fact.cut))
	})
	var out []SlicePath
	for _, fl := range flows[:min(len(flows), limit)] {
		p := SlicePath{Source: clip(patterns[taintSources][fl.fact.origin.hit.pattern].text, maxTaintPatternBytes), Sink: taintKnownSinks, Kind: fl.sink.hit.kind, Certainty: howSure(fl.fact.sure)}
		if len(patterns[taintSinks]) > 0 {
			p.Sink = clip(patterns[taintSinks][fl.sink.hit.pattern].text, maxTaintPatternBytes)
		}
		if cut := fl.fact.cut; cut != nil {
			p.Sanitized = true
			p.Sanitizer = cut.unit.check(cut.at, cut.name)
		}
		p.Steps, p.StepsCut = sl.writeTaintPath(fl)
		out = append(out, p)
	}
	return out
}

func taintComparePlace(a, b taintPlace) int {
	return cmp.Or(strings.Compare(a.file, b.file), cmp.Compare(a.at, b.at))
}

func taintCompareCut(a, b *taintCut) int {
	if a == nil || b == nil {
		return 0
	}
	return taintComparePlace(a.unit.file.place(a.at), b.unit.file.place(b.at))
}

// snippet returns a line for the answer. Many steps can be on the same one.
func (tf *taintFile) snippet(line int) string {
	if s, ok := tf.snippets[line]; ok {
		return s
	}
	f := tf.f
	text := f.Content[min(int(f.offset(line)), len(f.Content)):min(int(f.offset(line+1)), len(f.Content))]
	if tf.snippets == nil {
		tf.snippets = map[int]string{}
	}
	tf.snippets[line] = sourceintel.BoundSnippet(clip(text, 4000), taintTextRunes)
	return tf.snippets[line]
}

// reTaintGuard finds the names of what looks like a check of a value.
var reTaintGuard = regexp.MustCompile(`(?i)valid|check|verif|allow|deny|permit|auth|escap|saniti|clean|quote|safe|whitelist|filter`)
