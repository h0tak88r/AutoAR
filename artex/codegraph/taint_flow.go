package codegraph

import (
	"cmp"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Where a flow through a function starts.
const (
	taintSeedSources = iota // at the sources in it, and in what it calls
	taintSeedParam          // at a parameter
	taintSeedThis           // at the object of the method
	taintSeedField          // at a field of the object
)

// taintSeed is what is known to be bad when a function starts.
type taintSeed struct {
	kind  byte
	param int
	field string
}

// taintKey names a run. A function is run once for each seed and each number of calls
// that are still allowed below it, so recursion ends.
type taintKey struct {
	unit int
	seed taintSeed
	left int
}

// Where a flow through a function ends.
const (
	taintToSink   = iota
	taintToResult // param is the place in the list of results, -1 for the only one
	taintToParam  // the function writes it into what it was given, or into a field of that
	taintToField  // or into a field of the object
)

// taintFlow is a way through a function.
type taintFlow struct {
	kind  byte
	param int
	field string
	fact  taintFact
	sink  *taintSinkAt
}

type taintSinkAt struct {
	unit     *taintUnit
	stmt     int32
	hit      *taintHit
	name     string // of the value
	argument int    // from 1
	receiver bool
}

// taintFact says that a value comes from a source, and how.
type taintFact struct {
	node   *taintNode
	origin *taintOrigin // nil for the seed of a run
	cut    *taintCut    // the sanitizer it went through
	sure   bool         // all calls on the way are exact
}

// taintOrigin is a place of a source.
type taintOrigin struct {
	file *taintFile
	hit  *taintHit
}

func (o *taintOrigin) compare(b *taintOrigin) int {
	return cmp.Or(taintComparePlace(o.file.place(o.hit.from), b.file.place(b.hit.from)), cmp.Compare(o.hit.pattern, b.hit.pattern))
}

// taintCut is a place of a sanitizer.
type taintCut struct {
	unit *taintUnit
	at   int32 // token
	name string
}

// taintNode is a step of a way. A step into a function has the way through it in sub,
// which others share.
type taintNode struct {
	prev, sub *taintNode
	unit      *taintUnit
	stmt      int32 // -1 where a function starts
	at        int32 // token
	what      string
	name      string // that holds the value
	path      string // the same as the state has it, when it is one that is filled here
	param     string
	callee    *Symbol
	sure      bool
	steps     int
}

// taintStart is the what of the node a run starts with.
const taintStart = "start"

func (n *taintNode) size() int {
	if n == nil {
		return 0
	}
	return n.steps
}

// taintFacts is never changed once a state has it. A name keeps one fact for each source
// and each of clean and not.
type taintFacts []taintFact

// maxTaintFacts is how many sources one name can have at once.
const maxTaintFacts = 12

// with adds a fact. One that is known gives way only to a surer one.
func (fs taintFacts) with(f taintFact, sl *taintSlicer) taintFacts {
	for i, old := range fs {
		if old.origin == f.origin && (old.cut == nil) == (f.cut == nil) {
			if f.sure && !old.sure {
				fs = slices.Clone(fs)
				fs[i] = f
			}
			return fs
		}
	}
	if len(fs) >= maxTaintFacts {
		sl.note("a value has more sources than are followed at once")
		return fs
	}
	return append(slices.Clip(fs), f)
}

func (fs taintFacts) and(more taintFacts, sl *taintSlicer) taintFacts {
	for _, f := range more {
		fs = fs.with(f, sl)
	}
	return fs
}

// same reports whether facts that got more are still the same.
func (fs taintFacts) same(more taintFacts) bool {
	return slices.EqualFunc(fs, more, func(a, b taintFact) bool { return a.sure == b.sure })
}

// taintState is what the names hold: a.b under a.b, and under a.* what is in a field of a,
// which a as a whole has too. A name that is declared once more in a block has its outer
// value under the block and the name, see hide.
type taintState map[string]taintFacts

// join adds what another state knows, and reports whether that was more.
func (st taintState) join(b taintState, sl *taintSlicer) (grown bool) {
	for k, fs := range b {
		old, ok := st[k]
		all := old.and(fs, sl) // which keeps the order
		if ok && old.same(all) {
			continue
		}
		st[k] = all
		grown = true
	}
	return grown
}

func (st taintState) clear(path string) {
	delete(st, path)
	for k := range st {
		if strings.HasPrefix(k, path) && k[len(path)] == '.' {
			delete(st, k)
		}
	}
}

// hide puts what a name holds aside when a block or a statement declares the name again.
func (st taintState) hide(scope, name string) {
	if _, ok := st[scope+name]; ok {
		return // it is the one of this block
	}
	st[scope+name] = nil
	for k, fs := range st {
		if k == name || strings.HasPrefix(k, name+".") {
			st[scope+k] = fs
			delete(st, k)
		}
	}
}

// leave ends a block or a statement: the names that it declared get their outer value back.
func (st taintState) leave(scope string) {
	names := map[string]bool{}
	for k := range st {
		if name, ok := strings.CutPrefix(k, scope); ok && !strings.Contains(name, ".") {
			names[name] = true
		}
	}
	if len(names) == 0 {
		return
	}
	for k := range st {
		if root, _, _ := strings.Cut(k, "."); names[root] {
			delete(st, k)
		}
	}
	for k, fs := range st {
		if name, ok := strings.CutPrefix(k, scope); ok {
			delete(st, k)
			if len(fs) > 0 {
				st[name] = fs
			}
		}
	}
}

// hidden reports whether a name is one that a block declared.
func (st taintState) hidden(name string) bool {
	for k := range st {
		if strings.HasSuffix(k, ":"+name) {
			return true
		}
	}
	return false
}

// add notes that a name holds a value.
func (st taintState) add(path string, fs taintFacts, sl *taintSlicer) {
	st[path] = st[path].and(fs, sl)
	for i := strings.LastIndexByte(path, '.'); i > 0; i = strings.LastIndexByte(path[:i], '.') {
		if owner := path[:i]; owner != "this" { // the object of a method always holds something
			st[owner+".*"] = st[owner+".*"].and(taintDoubt(fs), sl)
		}
	}
}

// taintDoubt returns facts that are only by name.
func taintDoubt(fs taintFacts) taintFacts {
	out := slices.Clone(fs)
	for i := range out {
		out[i].sure = false
	}
	return out
}

// read returns what a name holds.
func (st taintState) read(use *taintUse, sl *taintSlicer) taintFacts {
	fs := st[use.path]
	for i := strings.LastIndexByte(use.path, '.'); i > 0; i = strings.LastIndexByte(use.path[:i], '.') {
		fs = fs.and(st[use.path[:i]], sl)
	}
	return fs.and(st[use.whole], sl)
}

// taintRun follows one seed through one unit.
type taintRun struct {
	sl    *taintSlicer
	u     *taintUnit
	seed  taintSeed
	left  int
	flows []taintFlow
	known map[taintFlowKey]int
	tries int  // statements so far
	holds int  // how deep hold is in itself
	taken bool // the condition in the statement is true: if (a) b = c
	// What the calls of a function that a variable holds gave to its parameters.
	called map[taintBound][]taintFacts
}

type taintFlowKey struct {
	kind   byte
	param  int
	field  string
	sink   *taintHit
	origin *taintOrigin
	cut    bool
}

const (
	maxTaintFlows = 300    // out of one run
	maxTaintTries = 100000 // statements of one run, with the rounds of its loops
	maxTaintLoops = 10     // rounds
	maxTaintUsers = 50     // methods that use one field
	maxTaintHolds = 50     // functions in variables that call each other
)

// run returns the flows of a unit.
func (sl *taintSlicer) run(id int, seed taintSeed, left int) []taintFlow {
	k := taintKey{id, seed, left}
	if fl, ok := sl.memo[k]; ok {
		return fl
	}
	if sl.tick(1) {
		return nil
	}
	sl.seen[id] = true
	u := sl.unit(id)
	u.nameFields()
	r := &taintRun{sl: sl, u: u, seed: seed, left: left, known: map[taintFlowKey]int{}, called: map[taintBound][]taintFacts{}}
	st := taintState{}
	start := func(path string) {
		st.add(path, taintFacts{{node: &taintNode{unit: u, stmt: -1, what: taintStart, path: path}, sure: true}}, sl)
	}
	switch seed.kind {
	case taintSeedParam:
		for _, name := range u.params[seed.param] {
			start(name)
		}
	case taintSeedThis:
		start("this")
	case taintSeedField:
		start("this." + seed.field)
	}
	r.block(0, st)
	if sl.partial == "" {
		sl.memo[k] = r.flows
	}
	return r.flows
}

// bareFields reports whether a method can name a field without the object.
func (u *taintUnit) bareFields() bool {
	return u.sym != nil && u.sym.Owner != "" && (u.file.f.Lang == "java" || u.file.f.Lang == "csharp" || u.file.f.Lang == "cpp")
}

// stop counts a statement and reports whether the run has to end. An assignment and a
// branch go over all that the state holds.
func (r *taintRun) stop(st taintState) bool {
	if r.tries++; r.tries > maxTaintTries {
		r.sl.note("a function was left before its loops were settled")
		return true
	}
	return r.sl.tick(1 + len(st)/64)
}

// emit notes the end of a flow.
func (r *taintRun) emit(fl taintFlow) {
	k := taintFlowKey{fl.kind, fl.param, fl.field, nil, fl.fact.origin, fl.fact.cut != nil}
	if fl.sink != nil {
		k.sink = fl.sink.hit
	}
	if n, ok := r.known[k]; ok {
		if fl.fact.sure && !r.flows[n].fact.sure {
			r.flows[n] = fl
		}
		return
	}
	if len(r.flows) >= maxTaintFlows {
		r.sl.note("a function has more flows than are followed")
		return
	}
	r.known[k] = len(r.flows)
	r.flows = append(r.flows, fl)
}

var (
	taintLoops    = words("for foreach while until loop do")
	taintStraight = words("try begin finally ensure with using unsafe synchronized lock fixed checked switch select match")
	taintBranches = words("if unless elif elsif elseif else")
	// taintHolds are words whose names are good up to the end of their statement, and of its else.
	taintHolds  = words("if else for foreach while switch select match catch using try fixed")
	taintLeaves = words("return throw raise die exit abort panic bail fail co_return")
)

// taintFalls are the languages in which a case goes on into the next one.
var taintFalls = map[string]bool{"c": true, "cpp": true, "java": true, "javascript": true, "typescript": true, "php": true}

// block runs the statements of a block on a state, which it changes, and returns the one
// at its end. Behind a return the state is empty.
func (r *taintRun) block(b int32, st taintState) taintState {
	u, sl := r.u, r.sl
	entry := cloneTaint(st)
	scope := taintScope(b)
	var heads []string // scopes of the last if and its else
	leave := func() {
		for _, h := range slices.Backward(heads) {
			st.leave(h)
		}
		heads = nil
	}
	// The state in front of the last if, and what comes out of its branches so far.
	var before, after taintState
	// What comes out of the cases that are over. missed says that none has to be true.
	var cases taintState
	missed := false
	prev := ""
	for _, n := range u.blocks[b].stmts {
		if r.stop(st) {
			break
		}
		s := u.parse(n)
		lead := s.lead
		body := r.branch(s)
		alternative := before != nil && taintAlternative[lead]
		if !alternative {
			leave()
		}
		if taintHolds[lead] || s.arm {
			heads = append(heads, taintScope(-1-n))
		}
		in := st
		switch {
		case alternative:
			in = cloneTaint(before)
		case u.blocks[b].arms || (lead == "case" || lead == "default") && u.file.f.Lang != "ruby":
			if in = cloneTaint(entry); body < 0 && taintFalls[u.file.f.Lang] && prev != "break" {
				in.join(st, sl)
			}
			if cases == nil {
				cases, missed = taintState{}, true
			} else {
				st.leave(scope)
				cases.join(st, sl)
			}
			missed = missed && lead != "default" && !u.blocks[b].arms
		}
		prev = lead
		pass := in // when its condition is false
		if body < 0 && taintBranches[lead] {
			pass = cloneTaint(in)
			r.statement(n, s, pass)
			r.taken = true
		}
		r.statement(n, s, in)
		r.taken = false
		if body < 0 && !alternative && !taintBranches[lead] && !(lead == "case" && u.file.f.Lang == "ruby") {
			before = nil
			if st = in; taintLeaves[lead] && !u.modified(s) {
				st = taintState{}
			}
			continue
		}
		out := in
		switch {
		case body < 0:
			if taintLeaves[r.guarded(s)] {
				out = taintState{}
			}
		case taintLoops[lead]:
			out = r.loop(n, s, body, in)
		default:
			out = r.block(body, cloneTaint(in))
		}
		switch {
		case alternative:
			after.join(out, sl)
			st = cloneTaint(after)
			if lead != "else" || u.wordAt(s, 1) == "if" {
				st.join(pass, sl)
			}
			before = pass
		case body >= 0 && (taintStraight[lead] || lead == ""):
			// It runs in any case, but can stop in the middle.
			before, after, st = in, cloneTaint(out), out
			before.join(out, sl)
		case cases != nil && (lead == "case" || lead == "default" || u.blocks[b].arms):
			before, st = nil, out
		default:
			before, after = pass, out
			st = cloneTaint(pass)
			st.join(out, sl)
		}
	}
	leave()
	st.leave(scope)
	if cases != nil {
		st.join(cases, sl)
		if missed {
			st.join(entry, sl)
		}
	}
	return st
}

// taintScope names the scope of a block, or with -1-n the one of the statement n.
func taintScope(n int32) string { return strconv.Itoa(int(n)) + ":" }

// scope returns the scope of a name that a statement declares, "" for the whole function.
func (u *taintUnit) scope(n int32, s *taintStmt, t *taintTarget) string {
	lang, b := u.file.f.Lang, s.block
	switch {
	case !t.declared, lang == "python", lang == "ruby", lang == "php":
		return ""
	case t.whole:
		for u.blocks[b].closure < 0 && u.blocks[b].header >= 0 {
			b = u.stmts[u.blocks[b].header].block
		}
	case s.arm && s.lead != "case", taintHolds[s.lead] && (s.lead != "using" && s.lead != "try" || u.kindAt(s, 1) == '('):
		return taintScope(-1 - n)
	}
	if b == 0 {
		return ""
	}
	return taintScope(b)
}

func cloneTaint(st taintState) taintState {
	out := make(taintState, len(st)+4)
	for k, fs := range st {
		out[k] = fs
	}
	return out
}

// branch returns the block of a statement that is no function, or -1.
func (r *taintRun) branch(s *taintStmt) int32 {
	for _, k := range s.kids {
		if r.u.blocks[k].closure < 0 {
			return k
		}
	}
	return -1
}

// modified reports whether a statement of Ruby ends with a condition.
func (u *taintUnit) modified(s *taintStmt) bool {
	return u.file.f.Lang == "ruby" && slices.ContainsFunc(s.toks, func(t int32) bool { w := u.file.word(int(t)); return w == "if" || w == "unless" })
}

// guarded returns the keyword behind the condition of if (a) return b.
func (r *taintRun) guarded(s *taintStmt) string {
	p := int32(1)
	if r.u.wordAt(s, p) == "if" {
		p++
	}
	if r.u.kindAt(s, p) == '(' {
		p = r.u.other(s, p) + 1
	}
	return r.u.file.lead(r.u.tok(s, p))
}

// maybe reports whether a statement can run without what stands behind its condition.
func (r *taintRun) maybe(s *taintStmt) bool {
	return !r.taken && len(s.kids) == 0 && (taintBranches[s.lead] || taintLoops[s.lead]) || r.u.modified(s)
}

// loop runs a body until nothing changes.
func (r *taintRun) loop(n int32, s *taintStmt, body int32, in taintState) taintState {
	once := r.u.find(s, 0, int32(len(s.toks)), ';') > 0 || r.u.kindAt(s, 1) == '(' && r.u.file.semi[s.toks[1]] // for (i = 0; ...
	all := cloneTaint(in)
	for range maxTaintLoops {
		out := r.block(body, cloneTaint(all))
		next := cloneTaint(all)
		next.join(out, r.sl)
		if once {
			out = cloneTaint(next)
		}
		r.statement(n, s, next) // its head runs again
		if once {
			next.join(out, r.sl)
		}
		if !all.join(next, r.sl) || r.sl.partial != "" {
			return all
		}
	}
	r.sl.note("a loop was left before it was settled")
	return all
}

// taintCarry is a part of a statement that has a value from a source.
type taintCarry struct {
	from, to int32
	facts    taintFacts
	name     string
	result   int      // of a call with several, -1 for the only one
	only     [2]int32 // see taintStmt.only
}

// taintBox holds the carriers of a statement while its calls are looked at.
type taintBox []taintCarry

// within reports whether a carrier is a part of the value between two places.
func (c *taintCarry) within(from, to int32) bool {
	return c.from >= from && c.to <= to && from >= c.only[0] && to <= c.only[1]
}

// in returns the facts between two places, and the name of the first.
func (b taintBox) in(from, to int32, sl *taintSlicer) (fs taintFacts, name string) {
	for _, c := range b {
		if c.within(from, to) {
			if fs = fs.and(c.facts, sl); name == "" {
				name = c.name
			}
		}
	}
	return fs, name
}

// each calls f with the facts between two places, one carrier after the other.
func (b taintBox) each(from, to int32, f func(taintCarry)) {
	for _, c := range b {
		if c.within(from, to) {
			f(c)
		}
	}
}

// statement runs a statement without its block. Functions in it run behind it.
func (r *taintRun) statement(n int32, s *taintStmt, st taintState) {
	u, sl := r.u, r.sl
	if len(st) > 0 || r.seed.kind == taintSeedSources {
		r.effects(n, s, st)
	}
	for _, k := range s.kids {
		c := u.blocks[k].closure
		if c < 0 {
			continue
		}
		cl := &s.closures[c]
		given := r.given(n, s, c, st)
		inner := cloneTaint(st)
		r.enter(n, s, k, cl, inner, given)
		out := r.block(k, cloneTaint(inner))
		if grown := false; cl.loops {
			for range maxTaintLoops {
				r.enter(n, s, k, cl, out, given)
				if grown = inner.join(out, sl); !grown || sl.partial != "" {
					break
				}
				out = r.block(k, cloneTaint(inner))
			}
			if grown {
				sl.note("a loop was left before it was settled")
			}
		}
		st.join(out, sl)
	}
}

// given returns what each parameter of a function in a statement gets: the arguments when
// it is called, there or through a variable, else all that the call around it has beside it.
func (r *taintRun) given(n int32, s *taintStmt, closure int32, st taintState) []taintFacts {
	c := &s.closures[closure]
	if len(c.params) == 0 {
		return nil
	}
	out := make([]taintFacts, len(c.params))
	box := r.carriers(n, s, st, true)
	for i, a := range c.args {
		fs, _ := box.in(a.from, a.to, r.sl)
		p := c.parameter(i, a.key)
		out[p] = out[p].and(fs, r.sl)
	}
	around, _ := box.in(c.from, c.to, r.sl)
	more, _ := box.in(c.after, c.last, r.sl)
	around = around.and(more, r.sl)
	called := r.called[taintBound{n, closure}]
	for i := range out {
		out[i] = out[i].and(around, r.sl)
		if called != nil {
			out[i] = out[i].and(called[i], r.sl)
		}
	}
	return out
}

// enter gives the parameters of a function in a statement what they get. Its body is the
// block k, 0 for an expression.
func (r *taintRun) enter(n int32, s *taintStmt, k int32, cl *taintClosure, st taintState, given []taintFacts) {
	for i, names := range cl.params {
		for _, name := range names {
			st.hide(taintScope(k), name)
			st.clear(name)
			if len(given[i]) > 0 && !r.u.dull(s, name) {
				st.add(name, r.step(given[i], StepAssigned, n, s.toks[max(min(cl.to, int32(len(s.toks))-1), 0)], name, name), r.sl)
			}
		}
	}
}

// taintInvokes are the methods that call the function that they are called on.
var taintInvokes = words("call accept apply run test get invoke Invoke")

// hold follows the arguments of a call into the functions that a variable holds. They are
// read again where they stand, with what the calls so far gave them.
func (r *taintRun) hold(n int32, s *taintStmt, c *taintCall, st taintState, args []taintCarry) {
	name, w := c.recv, r.u.wordAt(s, c.name)
	if c.from == c.name {
		name = r.u.root(w)
	} else if !taintInvokes[w] {
		return
	}
	for _, b := range r.u.functions(name) {
		def := r.u.parse(b.stmt)
		cl := &def.closures[b.closure]
		if len(cl.params) == 0 {
			continue
		}
		known := r.called[b]
		if known == nil {
			known = make([]taintFacts, len(cl.params))
			r.called[b] = known
		}
		grown := false
		for i, a := range args {
			p := cl.parameter(i, c.args[i].key)
			more := known[p].and(r.step(a.facts, StepPassed, n, s.toks[c.name], a.name, ""), r.sl)
			grown = grown || !known[p].same(more)
			known[p] = more
		}
		switch {
		case !grown || r.stop(st):
		case r.holds == maxTaintHolds:
			r.sl.note(fmt.Sprintf("functions in variables that call each other are followed for %d calls", maxTaintHolds))
		default:
			r.holds++
			out := cloneTaint(st)
			r.statement(b.stmt, def, out)
			st.join(out, r.sl)
			r.holds--
		}
	}
}

// step adds a step to each fact.
func (r *taintRun) step(fs taintFacts, what string, n, at int32, name, path string) taintFacts {
	out := make(taintFacts, len(fs))
	for i, f := range fs {
		f.node = &taintNode{prev: f.node, unit: r.u, stmt: n, at: at, what: what, name: name, path: path, sure: true, steps: f.node.size() + 1}
		out[i] = f
	}
	return out
}

// carriers returns the names and the sources of a statement that count. With narrow a
// source is its name alone, without the arguments behind it.
func (r *taintRun) carriers(n int32, s *taintStmt, st taintState, narrow bool) taintBox {
	var box taintBox
	if len(st) > 0 {
		for i := range s.uses {
			use := &s.uses[i]
			if fs := st.read(use, r.sl); len(fs) > 0 {
				box = append(box, taintCarry{use.from, use.to, fs, r.name(s, use.from, use.to), -1, use.only})
			}
		}
	}
	if r.seed.kind == taintSeedSources {
		for _, src := range s.sources {
			to, name := src.to, r.name(s, src.from, src.from+int32(src.hit.to-src.hit.from))
			if narrow {
				to = src.from + 1
			}
			node := &taintNode{unit: r.u, stmt: n, at: s.toks[src.at], what: StepSource, name: name, sure: true, steps: 1}
			box = append(box, taintCarry{src.from, to, taintFacts{{node: node, origin: r.u.file.origin(src.hit), sure: true}}, name, -1, s.only(src.from)})
		}
	}
	r.sl.tick(len(box) / 4)
	return box
}

// origin returns one and the same origin for a hit.
func (tf *taintFile) origin(h *taintHit) *taintOrigin {
	if tf.origins == nil {
		tf.origins = map[*taintHit]*taintOrigin{}
	}
	if tf.origins[h] == nil {
		tf.origins[h] = &taintOrigin{tf, h}
	}
	return tf.origins[h]
}

// name returns the text of a range for the answer.
func (r *taintRun) name(s *taintStmt, from, to int32) string {
	to = min(max(to, from+1), int32(len(s.toks)))
	tf := r.u.file
	return clip(strings.Join(strings.Fields(tf.src[tf.t[s.toks[from]].start:tf.t[s.toks[to-1]].end]), " "), 100)
}

// effects follows the values through the calls of a statement and into what it writes.
func (r *taintRun) effects(n int32, s *taintStmt, st taintState) {
	sl := r.sl
	box := r.carriers(n, s, st, false)
	if len(box) > 0 {
		sl.tick(len(box) * (len(s.calls) + len(s.assigns) + len(s.places)) / 64)
	}
	if len(box) > 0 || s.arm || r.calls(n, s) {
		box = r.arrows(n, s, st, box)
	}
	for i := range s.calls {
		box = r.call(n, s, &s.calls[i], st, box)
	}
	for _, c := range s.cleans {
		for i := range box {
			box[i].facts = r.cut(box[i].facts, s, c.at)
		}
	}
	r.reach(n, s, box)
	for i := range s.assigns {
		if a := &s.assigns[i]; !a.inside && a.from >= 0 {
			r.assign(n, s, &s.assigns[i], st, box)
		}
	}
	for i, res := range s.results {
		place := -1
		if len(s.results) > 1 {
			place = i
		}
		box.each(res[0], res[1], func(c taintCarry) {
			at := place
			if at < 0 { // return f() hands on all results of f
				at = c.result
			}
			for _, f := range r.step(c.facts, StepReturned, n, s.toks[c.from], c.name, "") {
				r.emit(taintFlow{kind: taintToResult, param: at, fact: f})
			}
		})
	}
}

// calls reports whether a function in the statement was called through a variable.
func (r *taintRun) calls(n int32, s *taintStmt) bool {
	for i := range s.closures {
		if r.called[taintBound{n, int32(i)}] != nil {
			return true
		}
	}
	return false
}

// arrows fills the names that are only good in the statement, of a comprehension or a
// function whose body is an expression, and reads the statement again with them.
func (r *taintRun) arrows(n int32, s *taintStmt, st taintState, box taintBox) taintBox {
	local := st
	change := func() {
		if len(local) == len(st) {
			local = cloneTaint(st)
		}
	}
	for i := range s.assigns {
		a := &s.assigns[i]
		if !a.first {
			continue
		}
		if a.from < 0 { // the arm of a match gets what is matched
			h := r.u.blocks[s.block].header
			hs := r.u.parse(h)
			over := r.carriers(h, hs, st, false)
			if fs, _ := over.in(0, int32(len(hs.toks)), r.sl); len(fs) > 0 || len(st) > 0 {
				for _, t := range a.targets {
					if t.path == "" {
						continue
					}
					if scope := r.u.scope(n, s, &t); scope != "" {
						st.hide(scope, t.path)
					}
					st.clear(t.path)
					st.add(t.path, r.step(fs, StepAssigned, n, s.toks[t.from], t.path, t.path), r.sl)
				}
			}
			continue
		}
		change()
		r.assign(n, s, a, local, box)
	}
	for i := range s.closures {
		c := &s.closures[i]
		if c.block {
			continue
		}
		change()
		r.enter(n, s, 0, c, local, r.given(n, s, int32(i), st))
	}
	return r.carriers(n, s, local, false)
}

// cut marks facts that went through a sanitizer.
func (r *taintRun) cut(fs taintFacts, s *taintStmt, at int32) taintFacts {
	var out taintFacts
	for _, f := range fs {
		if f.cut == nil {
			f.cut = &taintCut{r.u, s.toks[at], r.name(s, at, at+1)}
		}
		out = out.with(f, r.sl)
	}
	return out
}

func (r *taintRun) sink(n int32, s *taintStmt, h *taintHit, c taintCarry, argument int, receiver bool) {
	for _, f := range c.facts {
		r.emit(taintFlow{kind: taintToSink, fact: f, sink: &taintSinkAt{unit: r.u, stmt: n, hit: h, name: c.name, argument: argument, receiver: receiver}})
	}
}

// reach follows values into the sinks of a statement that are no call. When only the line
// of a sink is known, it can be a call in a comparison: if (query(a) == null).
func (r *taintRun) reach(n int32, s *taintStmt, box taintBox) {
	for _, p := range s.places {
		for _, c := range box {
			if c.within(p.from, p.to) || p.hit.line && slices.ContainsFunc(s.calls, func(k taintCall) bool { return c.within(k.name, k.close) }) {
				r.sink(n, s, p.hit, c, 0, false)
			}
		}
	}
}

// taintMeasures are functions that only tell something about a value.
var taintMeasures = words("len cap sizeof strlen count isset empty isinstance is_array is_string is_numeric in_array defined")

// taintLookups are functions of databases: what they return is chosen by the arguments,
// but not made of them.
var taintLookups = words("Query QueryContext QueryRow QueryRowContext executeQuery")

// reTaintFills finds the methods of libraries that put an argument into their object.
var reTaintFills = regexp.MustCompile(`^(?:[aA]dd|[aA]ppend|[pP]ush|[pP]ut|[iI]nsert|[eE]xtend|[sS]et|[wW]rite|[uU]pdate|[mM]erge|[aA]ssign|[eE]nqueue|[oO]ffer|[eE]mplace|[uU]nshift|[cC]opy|setdefault|writelines)(?:[^a-z]|$)`)

// reTaintFillsFirst finds the functions that put their arguments into the first one.
var reTaintFillsFirst = regexp.MustCompile(`^(?:[a-z_]*_)?(?:assign|addAll|extend|merge|[cC]opy|push|heappush|append|insert|add|unshift)$`)

// taintCopies are parts of the names of C functions that write into an argument.
var taintCopies = []string{"cpy", "copy", "cat", "printf", "move", "scanf", "get", "read", "recv", "dup"}

// taintWrites are those of them that replace what their first argument holds.
var taintWrites = words("strcpy strncpy sprintf snprintf memcpy")

// call follows the values into a call, and puts what comes out in the place of what went in.
func (r *taintRun) call(n int32, s *taintStmt, c *taintCall, st taintState, box taintBox) taintBox {
	u, sl := r.u, r.sl
	object, objectName := box.in(c.from, c.name, sl)
	args := make([]taintCarry, len(c.args))
	any := false
	for i, a := range c.args {
		fs, name := box.in(a.from, a.to, sl)
		args[i] = taintCarry{from: a.from, to: a.to, facts: fs, name: name, result: -1}
		any = any || len(fs) > 0
	}
	if c.clean != nil {
		for i := range box {
			if box[i].from >= c.from && box[i].to <= c.close+1 {
				box[i].facts = r.cut(box[i].facts, s, c.name)
			}
		}
		return box
	}
	if c.sink != nil {
		for i, a := range args {
			r.sink(n, s, c.sink, a, i+1, false)
		}
		if len(object) > 0 {
			r.sink(n, s, c.sink, taintCarry{facts: object, name: objectName}, 0, true)
		}
	}
	targets := r.targets(c)
	if any && len(targets) == 0 {
		r.hold(n, s, c, st, args)
	}
	if name := u.wordAt(s, c.name); len(targets) == 0 && (taintMeasures[name] || taintLookups[name] && any) {
		from := c.from
		if taintLookups[name] {
			r.reach(n, s, box)
			from = c.name
		}
		return slices.DeleteFunc(box, func(b taintCarry) bool { return b.from >= from && b.to <= c.close+1 })
	}
	source := r.seed.kind == taintSeedSources && slices.ContainsFunc(targets, func(t int) bool { return sl.brings[t] })
	inside := c.recv == "this" || c.recv == "" && u.bareFields() // a method of the same object
	fields := r.fields(c, st)
	if len(targets) == 0 || !any && len(object) == 0 && !source && len(fields) == 0 {
		if (any || len(object) > 0 || r.isSource(s, c)) && len(targets) == 0 {
			r.library(n, s, c, st, args, object, box)
		}
		return box
	}
	if r.left == 0 {
		sl.skipped[[2]int{u.id, int(s.toks[c.name])}] = true
		return box // as one of a library
	}
	sure := len(targets) == 1 && c.call.Certainty == Exact
	var results []taintCarry
	result := func(place int, f taintFact) {
		i := slices.IndexFunc(results, func(c taintCarry) bool { return c.result == place })
		if i < 0 {
			i = len(results)
			results = append(results, taintCarry{c.from, c.close + 1, nil, r.name(s, c.from, c.name+1), place, s.only(c.from)})
		}
		results[i].facts = results[i].facts.with(f, sl)
	}
	// through adds the flows of a function to what goes into it.
	through := func(t int, seed taintSeed, given taintCarry, param string) {
		if len(given.facts) == 0 && seed.kind != taintSeedSources {
			return
		}
		callee := sl.ix.Symbols[t]
		flows := sl.run(t, seed, r.left-1)
		sl.tick(len(flows) * len(given.facts) / 4)
		for _, fl := range flows {
			if seed.kind == taintSeedSources {
				given.facts = taintFacts{{sure: true}}
			}
			for _, f := range given.facts {
				out := taintFact{origin: f.origin, cut: f.cut, sure: f.sure && sure && fl.fact.sure}
				if seed.kind == taintSeedSources {
					out.origin = fl.fact.origin
				}
				if out.cut == nil {
					out.cut = fl.fact.cut
				}
				out.node = &taintNode{prev: f.node, sub: fl.fact.node, unit: u, stmt: n, at: s.toks[c.name], what: StepPassed, name: given.name, param: param, callee: callee, sure: sure,
					steps: f.node.size() + fl.fact.node.size() + 1}
				switch fl.kind {
				case taintToSink:
					if seed.kind != taintSeedSources { // else the callee has it for itself
						r.emit(taintFlow{kind: taintToSink, fact: out, sink: fl.sink})
					}
				case taintToResult:
					result(fl.param, out)
				case taintToParam:
					for i, a := range c.args {
						if path := a.path; path != "" && r.parameter(callee, c, i) == fl.param {
							if fl.field != "" {
								path += "." + fl.field
							}
							r.into(n, s, path, taintFacts{out}, st, s.toks[a.from])
						}
					}
				case taintToField:
					switch {
					case u.wordAt(s, c.from) == "new" || c.call.Name == callee.Owner:
						out.sure = false
						result(-1, out)
					case inside:
						r.into(n, s, "this."+fl.field, taintFacts{out}, st, s.toks[c.name])
					case c.recv != "":
						r.into(n, s, c.recv+"."+fl.field, taintFacts{out}, st, s.toks[c.name])
					}
				}
			}
		}
	}
	for _, t := range targets {
		callee := sl.ix.Symbols[t]
		if source && sl.brings[t] {
			through(t, taintSeed{kind: taintSeedSources}, taintCarry{}, "")
		}
		for i := range args {
			first := r.parameter(callee, c, i)
			last := first
			if c.args[i].spread {
				last = len(callee.Params) - 1
			}
			for p := first; p >= 0 && p <= last; p++ {
				through(t, taintSeed{kind: taintSeedParam, param: p}, args[i], callee.Params[p])
			}
		}
		if callee.Owner != "" {
			through(t, taintSeed{kind: taintSeedThis}, taintCarry{facts: r.strong(c, st, object), name: objectName}, "this")
			for _, f := range fields {
				through(t, taintSeed{kind: taintSeedField, field: f.name}, f, f.name)
			}
		}
	}
	box = slices.DeleteFunc(box, func(b taintCarry) bool { return b.from >= c.from && b.to <= c.close+1 })
	return append(box, results...)
}

// strong returns what the object of a call holds itself. What only a field has goes into
// the method with the name of the field.
func (r *taintRun) strong(c *taintCall, st taintState, object taintFacts) taintFacts {
	if c.recv == "" {
		return object
	}
	return st.read(&taintUse{path: c.recv}, r.sl)
}

// fields returns the fields of the object of a call that hold something.
func (r *taintRun) fields(c *taintCall, st taintState) []taintCarry {
	object := c.recv
	if object == "" && r.u.bareFields() {
		object = "this"
	}
	if object == "" || object != "this" && len(st[object+".*"]) == 0 {
		return nil
	}
	var out []taintCarry
	for k, fs := range st {
		if name, ok := strings.CutPrefix(k, object+"."); ok && name != "" && !strings.Contains(name, ".") && name != "*" {
			out = append(out, taintCarry{facts: fs, name: name})
		}
	}
	slices.SortFunc(out, func(a, b taintCarry) int { return strings.Compare(a.name, b.name) })
	return out
}

// targets returns the functions that a call can enter.
func (r *taintRun) targets(c *taintCall) []int {
	if c.call == nil || len(c.call.Targets) > 3 {
		return nil
	}
	for _, t := range c.call.Targets {
		if !r.sl.ix.Symbols[t].callable() {
			return nil
		}
	}
	return c.call.Targets
}

// parameter returns the parameter of a function that an argument is for, -1 for none.
func (r *taintRun) parameter(callee *Symbol, c *taintCall, i int) int {
	if key := c.args[i].key; key != "" {
		return slices.Index(callee.Params, key)
	}
	if callee.Lang == "rust" && callee.Owner != "" && strings.HasSuffix(c.call.Recv, "::") && len(c.args) == len(callee.Params)+1 {
		i-- // Type::method(object, a)
	}
	if callee.maxArgs < 0 {
		i = min(i, r.sl.unit(callee.ID).rest)
	}
	if i >= len(callee.Params) {
		return -1
	}
	return i
}

func (r *taintRun) isSource(s *taintStmt, c *taintCall) bool {
	return r.seed.kind == taintSeedSources && slices.ContainsFunc(s.sources, func(a taintAt) bool { return a.at <= c.name && c.name < a.to && a.to == c.close+1 })
}

// library follows a value through a call whose code is not there: what it writes to gets
// what it is given.
func (r *taintRun) library(n int32, s *taintStmt, c *taintCall, st taintState, args []taintCarry, object taintFacts, box taintBox) {
	sl := r.sl
	lang := r.u.file.f.Lang
	name := r.u.wordAt(s, c.name)
	at := s.toks[c.name]
	given := object
	writes := (lang == "c" || lang == "cpp") && taintWrites[name] && len(args) > 0 && !c.args[0].out && !strings.Contains(c.args[0].path, ".")
	for i, a := range args {
		if !(writes && i == 0) && (lang != "go" || !c.args[i].out) { // &a is only written to
			given = given.and(a.facts, sl)
		}
	}
	source := taintFacts(nil)
	if r.isSource(s, c) {
		source, _ = box.in(c.from, c.close+1, sl)
	}
	if c.fills != "" {
		for _, a := range args {
			r.into(n, s, c.fills, a.facts, st, at)
		}
	}
	copies := (lang == "c" || lang == "cpp") && slices.ContainsFunc(taintCopies, func(p string) bool { return strings.Contains(strings.ToLower(name), p) })
	fills := c.plain && reTaintFillsFirst.MatchString(name) && lang != "go" || lang == "go" && (name == "copy" || name == "Copy")
	for i, a := range c.args {
		if a.path == "" {
			continue
		}
		in := given
		if writes && i == 0 {
			if args[0].facts = nil; !r.maybe(s) {
				st.clear(a.path)
			}
		}
		switch {
		case len(source) > 0 && (a.out || lang == "c" || lang == "cpp"): // recv(s, buf, n, 0)
			in = source
		case a.out:
		case i == 0 && (copies || fills):
		default:
			continue
		}
		if len(args[i].facts) == 0 {
			r.into(n, s, a.path, in, st, s.toks[a.from])
		}
	}
}

// into notes that something is put into a name that keeps what it has.
func (r *taintRun) into(n int32, s *taintStmt, path string, fs taintFacts, st taintState, at int32) {
	if len(fs) == 0 {
		return
	}
	fs = r.step(fs, StepAssigned, n, at, path, path)
	st.add(path, fs, r.sl)
	r.outward(path, fs, st, true)
}

// outward tells the caller, and the other methods of the object, about a write.
func (r *taintRun) outward(path string, fs taintFacts, st taintState, into bool) {
	root, field, _ := strings.Cut(path, ".")
	if root == "this" && field != "" {
		field, _, _ = strings.Cut(field, ".")
		for _, f := range fs {
			r.emit(taintFlow{kind: taintToField, field: field, fact: f})
		}
		r.others(field, fs)
		return
	}
	if field == "" && !into && !r.u.refs[root] {
		return // a name of its own
	}
	for i, names := range r.u.params {
		if slices.Contains(names, root) && !(r.seed.kind == taintSeedParam && r.seed.param == i) && !st.hidden(root) {
			for _, f := range fs {
				r.emit(taintFlow{kind: taintToParam, param: i, field: field, fact: f})
			}
		}
	}
}

// others follows a field into the other methods of the class. Nothing says in which order
// they are called, so this is only a guess, and it goes one step far.
func (r *taintRun) others(field string, fs taintFacts) {
	if r.seed.kind == taintSeedField {
		return
	}
	for _, m := range r.sl.users(r.u, field) {
		if m == r.u.id {
			continue
		}
		if r.left == 0 {
			r.sl.skipped[[2]int{r.u.id, -2 - m}] = true
			continue
		}
		for _, fl := range r.sl.run(m, taintSeed{kind: taintSeedField, field: field}, r.left-1) {
			if fl.kind != taintToSink {
				continue
			}
			for _, f := range fs {
				out := taintFact{origin: f.origin, cut: f.cut}
				if out.cut == nil {
					out.cut = fl.fact.cut
				}
				out.node = &taintNode{prev: f.node, sub: fl.fact.node, unit: r.u, stmt: f.node.stmt, at: f.node.at, what: StepField, name: field, callee: r.sl.ix.Symbols[m], steps: f.node.size() + fl.fact.node.size() + 1}
				r.emit(taintFlow{kind: taintToSink, fact: out, sink: fl.sink})
			}
		}
	}
}

// users returns the methods of the class of a function that have the name of a field.
func (sl *taintSlicer) users(u *taintUnit, field string) []int {
	owner := int32(-1)
	for s := u.sym; s != nil && owner < 0; {
		if owner = s.owner; s.parent < 0 {
			break
		}
		s = sl.ix.Symbols[s.parent]
	}
	if owner < 0 {
		return nil
	}
	if sl.classes[owner] == nil { // the words of all methods of the class
		all := map[string][]int{}
		for _, members := range sl.ix.tables.classes[owner].members {
			for _, id := range members {
				f, body := sl.ix.Body(int(id))
				for word := range strings.FieldsFuncSeq(f.Masked[body.Start:body.End], func(r rune) bool { return r < 0x80 && !isWordByte(byte(r)) }) {
					if ids := all[word]; len(ids) == 0 || ids[len(ids)-1] != int(id) {
						all[word] = append(ids, int(id))
					}
				}
			}
		}
		for _, ids := range all {
			slices.Sort(ids)
		}
		sl.classes[owner] = all
	}
	ids := sl.classes[owner][field]
	if len(ids) > maxTaintUsers {
		sl.note(fmt.Sprintf("a field that more than %d methods use is not followed into them", maxTaintUsers))
		return nil
	}
	return ids
}

// assign writes the value of an assignment into its targets.
func (r *taintRun) assign(n int32, s *taintStmt, a *taintAssign, st taintState, box taintBox) {
	conditional := r.maybe(s) ||
		taintLoops[s.lead] && slices.ContainsFunc(s.toks[:a.from], func(t int32) bool { return r.u.file.kind(int(t)) == ';' }) // for a = b; c; a = d
	for i, t := range a.targets {
		if t.path == "" {
			continue
		}
		var fs taintFacts
		box.each(a.from, a.to, func(c taintCarry) {
			if len(a.targets) > 1 {
				if c.from == a.from && c.to == a.to && c.result >= 0 {
					if c.result != i {
						return
					}
				} else if t.path == "ok" {
					return
				}
			}
			fs = fs.and(c.facts, r.sl)
		})
		if scope := r.u.scope(n, s, &t); scope != "" {
			st.hide(scope, t.path)
		}
		if !t.into && !a.keeps && !conditional {
			st.clear(t.path)
		}
		if len(fs) == 0 || r.u.dull(s, t.path) || i == 0 && len(a.targets) == 2 && taintLoops[s.lead] && taintCounts[t.path] {
			continue
		}
		fs = r.step(fs, StepAssigned, n, s.toks[t.from], r.name(s, t.from, t.to), t.path)
		st.add(t.path, fs, r.sl)
		r.outward(t.path, fs, st, t.into)
	}
}

// taintCounts are names that a loop over a list and its places has for the place.
var taintCounts = words("i j n idx index")

// dull reports whether a name of Go never holds the value: an error or a context, unless
// the statement makes it out of the value.
func (u *taintUnit) dull(s *taintStmt, name string) bool {
	if u.file.f.Lang != "go" || name != "err" && name != "ctx" && !strings.HasSuffix(name, "Ctx") {
		return false
	}
	return !slices.ContainsFunc(s.toks, func(t int32) bool {
		w := u.file.word(int(t))
		return w == "Errorf" || w == "errors" || w == "WithValue"
	})
}

// nameFields writes the names of a method that are fields of its object as such, in the
// languages where the object can be left out. All others are declared in the function.
func (u *taintUnit) nameFields() {
	if u.named || !u.bareFields() {
		return
	}
	u.named = true
	local := map[string]bool{"this": true}
	for _, names := range u.params {
		for _, name := range names {
			local[name] = true
		}
	}
	for n := range u.stmts {
		s := u.parse(int32(n))
		for _, a := range s.assigns {
			for _, t := range a.targets {
				local[t.path] = local[t.path] || t.declared
			}
		}
		for _, c := range s.closures {
			for _, name := range slices.Concat(c.params...) {
				local[name] = true
			}
		}
		for p := int32(1); int(p) < len(s.toks); p++ { // String a; has no value
			if w := u.wordAt(s, p-1); w != "" && w != "new" && !taintControl[w] && u.kindAt(s, p) == tokWord {
				local[u.wordAt(s, p)] = true
			}
		}
	}
	field := func(path *string) {
		if root, _, _ := strings.Cut(*path, "."); root != "" && !local[root] {
			*path = "this." + *path
		}
	}
	for n := range u.stmts {
		s := &u.stmts[n]
		for i := range s.uses {
			field(&s.uses[i].path)
			s.uses[i].whole = s.uses[i].path + ".*"
		}
		for i := range s.calls {
			field(&s.calls[i].recv)
			field(&s.calls[i].fills)
			for j := range s.calls[i].args {
				field(&s.calls[i].args[j].path)
			}
		}
		for i := range s.assigns {
			for j := range s.assigns[i].targets {
				field(&s.assigns[i].targets[j].path)
			}
		}
	}
}
