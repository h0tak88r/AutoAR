package codegraph

import (
	"fmt"
	"slices"
	"strings"
)

// taintWriter turns the nodes of a path into its steps.
type taintWriter struct {
	sl    *taintSlicer
	steps []SliceStep
	total int // how many steps there will be, 0 while they are only counted
	last  map[*taintUnit]*taintTrail
	cut   *taintCut // is no check beside the path
}

// taintTrail is how far the path is in a function, and under which names it came there.
type taintTrail struct {
	stmt, at int32
	names    []string
}

// maxTaintWritten is where the writing of a path ends: functions share their parts, so a
// short graph can be a long path.
const maxTaintWritten = 5000

// maxTaintNames is how many names of the value a check is looked for, the last ones.
const maxTaintNames = 20

// writeTaintPath returns the steps of a path, and how many are left out in its middle.
func (sl *taintSlicer) writeTaintPath(fl *taintFlow) (steps []SliceStep, left int) {
	var w taintWriter
	for range 2 {
		w = taintWriter{sl: sl, last: map[*taintUnit]*taintTrail{}, cut: fl.fact.cut, total: len(w.steps)}
		w.walk(fl.fact.node)
		w.sink(fl)
	}
	if left = w.total - maxTaintSteps; left <= 0 {
		return w.steps, 0
	}
	return slices.Concat(w.steps[:maxTaintSteps/2], w.steps[w.total-maxTaintSteps/2:]), left
}

// walk writes the steps up to a node. Functions are at most maxTaintDepth calls deep.
func (w *taintWriter) walk(node *taintNode) {
	var chain []*taintNode
	for n := node; n != nil; n = n.prev {
		chain = append(chain, n)
	}
	slices.Reverse(chain)
	for i, n := range chain {
		if len(w.steps) >= maxTaintWritten {
			return
		}
		if i == 0 { // a function can be on the path more than once
			w.last[n.unit] = &taintTrail{stmt: -1, at: -1}
		}
		switch {
		case n.what == taintStart:
		case n.what == StepPassed && n.prev == nil: // the callee has the source
			w.walk(n.sub)
			if len(w.steps) > 0 {
				w.steps[len(w.steps)-1].Certainty = howSure(n.sure)
			}
		default:
			s := w.step(n.unit, n.stmt, n.at, n.what, n.name)
			if n.sub != nil {
				s.Callee, s.Param, s.Certainty = clip(n.callee.Qualified(), maxNameBytes), clip(n.param, maxNameBytes), howSure(n.sure)
			}
			w.steps = append(w.steps, s)
			if n.sub != nil {
				trail := w.last[n.unit]
				w.walk(n.sub)
				w.last[n.unit] = trail
			}
		}
		t := w.last[n.unit]
		t.stmt, t.at = n.stmt, n.at
		if n.path != "" && !slices.Contains(t.names, n.path) {
			t.names = append(t.names[max(len(t.names)-maxTaintNames, 0):], n.path)
		}
	}
}

func (w *taintWriter) sink(fl *taintFlow) {
	at := fl.sink
	s := w.step(at.unit, at.stmt, at.hit.from, StepSink, at.name)
	s.Argument, s.Receiver = at.argument, at.receiver
	w.steps = append(w.steps, s)
}

func (w *taintWriter) step(u *taintUnit, stmt, at int32, what, name string) SliceStep {
	if n := len(w.steps); n >= maxTaintSteps/2 && n < w.total-maxTaintSteps/2 || w.total == 0 {
		return SliceStep{} // is left out
	}
	f := u.file.f
	offset := u.file.t[at].start
	s := SliceStep{File: f.Path, Line: f.line(int(offset)), What: what, Var: name}
	s.Text = u.file.snippet(s.Line)
	if id := (&resolver{tables: w.sl.ix.tables}).caller(f, offset); id >= 0 {
		s.Function = clip(w.sl.ix.Symbols[id].Qualified(), maxNameBytes)
	}
	if t := w.last[u]; t != nil {
		u.narrow(t, stmt)
		if s.Checks = u.checks(t, stmt, at, w.cut); len(s.Checks) > maxTaintChecks {
			s.Checks = s.Checks[:maxTaintChecks]
			w.sl.note(fmt.Sprintf("only the first %d checks in front of a step are shown", maxTaintChecks))
		}
	}
	return s
}

func (u *taintUnit) check(at int32, name string) *SliceCheck {
	line := u.file.f.line(int(u.file.t[at].start))
	return &SliceCheck{File: u.file.f.Path, Line: line, Name: name, Text: u.file.snippet(line)}
}

// narrow turns a name into the fields of it that the next statement reads: a check of
// a.size is none of a.name.
func (u *taintUnit) narrow(t *taintTrail, stmt int32) {
	var names []string
	for _, name := range t.names {
		n, whole := len(names), false
		for _, use := range u.parse(max(stmt, 0)).uses {
			whole = whole || use.path == name
			if strings.HasPrefix(use.path, name+".") && !slices.Contains(names, use.path) {
				names = append(names, use.path)
			}
		}
		if whole || n == len(names) {
			names = append(names, name)
		}
	}
	t.names = names
}

// checks returns what stands between two steps in a function and can be a check of one of
// the names of the value, at most one more than are shown.
func (u *taintUnit) checks(from *taintTrail, stmt, at int32, cut *taintCut) []SliceCheck {
	var out []SliceCheck
	add := func(tok int32, name string) {
		c := *u.check(tok, name)
		if len(out) <= maxTaintChecks && !slices.Contains(out, c) {
			out = append(out, c)
		}
	}
	for n := max(from.stmt, 0); n <= stmt; n++ {
		s := u.parse(n)
		found := false
		for i := range s.calls {
			c := &s.calls[i]
			tok := s.toks[c.name]
			if tok <= from.at || tok >= at || cut != nil && cut.unit == u && cut.at == tok || !u.mentions(s, c.from, c.close+1, from.names) {
				continue
			}
			if name := u.file.text(int(tok)); c.clean != nil || reTaintGuard.MatchString(name) {
				add(tok, clip(name, maxNameBytes))
				found = true
			}
		}
		if n == stmt || n == from.stmt || found || !u.mentions(s, 0, int32(len(s.toks)), from.names) {
			continue
		}
		if s.lead == "assert" || u.conditional(s) && (u.encloses(n, stmt) || u.exits(n)) {
			add(s.toks[0], "")
		}
	}
	return out
}

// mentions reports whether one of the names is read between two places.
func (u *taintUnit) mentions(s *taintStmt, from, to int32, names []string) bool {
	return slices.ContainsFunc(s.uses, func(use taintUse) bool {
		return use.from >= from && use.to <= to && slices.ContainsFunc(names, func(name string) bool {
			return use.path == name || strings.HasPrefix(use.path, name+".") || strings.HasPrefix(name, use.path+".")
		})
	})
}

// conditional reports whether a statement only runs a part of the code sometimes.
func (u *taintUnit) conditional(s *taintStmt) bool {
	return taintBranches[s.lead] || s.lead == "guard" || s.lead == "switch" || s.lead == "match" || s.lead == "case" || s.lead == "while" ||
		u.modified(s)
}

// encloses reports whether a statement stands in a block of another one.
func (u *taintUnit) encloses(outer, n int32) bool {
	for n >= 0 && n != outer {
		n = u.blocks[u.stmts[n].block].header
	}
	return n == outer
}

// exits reports whether the block of a condition leaves the function or the loop.
func (u *taintUnit) exits(n int32) bool {
	s := &u.stmts[n]
	for _, t := range s.toks { // if (a) return b
		if w := u.file.word(int(t)); taintLeaves[w] || w == "continue" || w == "break" {
			return true
		}
	}
	for _, k := range s.kids {
		for _, m := range u.blocks[k].stmts {
			if s := &u.stmts[m]; taintLeaves[s.lead] || s.lead == "continue" || s.lead == "break" || slices.ContainsFunc(s.toks, func(t int32) bool { return taintAborts[u.file.word(int(t))] }) {
				return true
			}
		}
	}
	return false
}

// taintAborts are names of functions that do not come back, or that send an error.
var taintAborts = words("exit Exit abort Abort Fatal Fatalf die throw raise panic bail http_response_code")
