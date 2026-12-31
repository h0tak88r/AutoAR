package codegraph

import (
	"cmp"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/Autumn-27/artex/codegraph/gitobj"
	"github.com/Autumn-27/artex/sourceintel"
)

// diffRoute is a route with what its declaration covers.
type diffRoute struct {
	sourceintel.SourceRoute
	f       *FileInfo
	handler int // function or class, -1 when it is not known
	sure    bool
	span    Span   // of the call that declares it, or its line
	caller  int    // the function that the declaration stands in, -1 for none
	router  string // the object that it is declared on
}

// diffGraph is an index with its routes.
type diffGraph struct {
	ix      *Index
	routes  []diffRoute
	byFile  map[string][]int
	handled map[int][]int   // handler -> routes
	inClass map[int32][]int // class -> routes whose handler is one of its methods
	entries map[int]string  // function -> kind, of what is no route
	stacks  map[string][]*Call
	uses    map[string][]diffUse
	wide    map[string]map[int]*Call // see widest, by file and line
	late    func() bool
	stopped bool
}

// classOf returns the class in the file of a function that has it as a member, or nil.
func (g *diffGraph) classOf(id int) *Symbol {
	s := g.ix.Symbols[id]
	if s.owner >= 0 {
		for _, n := range g.ix.tables.classes[s.owner].syms {
			if class := g.ix.Symbols[n]; class.File == s.File {
				return class
			}
		}
	}
	return nil
}

// newDiffGraph finds the routes of an index. With whole unset it holds a part of the tree,
// in which not every handler can be found.
func newDiffGraph(ix *Index, whole bool, late func() bool) *diffGraph {
	g := &diffGraph{ix: ix, late: late, wide: map[string]map[int]*Call{}, byFile: map[string][]int{}, handled: map[int][]int{}, inClass: map[int32][]int{}, entries: map[int]string{}, stacks: map[string][]*Call{}, uses: map[string][]diffUse{}}
	r := &resolver{tables: ix.tables}
	for n, f := range ix.Files {
		if f.Test {
			continue
		}
		routes := g.ownRoutes(f, whole)
		for _, route := range f.Scan.Routes {
			id, how := r.handler(f, route)
			routes = append(routes, diffRoute{SourceRoute: route, handler: id, sure: how == Exact})
		}
		for _, dr := range routes {
			if g.stop() {
				break
			}
			line := max(dr.Line, 1)
			dr.f, dr.span = f, Span{int(f.offset(line)), min(int(f.offset(line+1)), len(f.Content)+1) - 1}
			start := dr.span.Start
			first := g.widest(f, line)
			if first != nil {
				dr.span = Span{min(start, first.Pos.Start), max(dr.span.End, first.Pos.End)}
				dr.caller, dr.router = first.Caller, diffRouter(f, first.Pos.Start)
			} else if dr.caller = -1; ix.FuncAt(f.Path, line) != nil {
				dr.caller = ix.FuncAt(f.Path, line).ID
			}
			if d, ok := f.declared[line]; ok {
				dr.span.Start = min(start, d.Start) // without the routes before it in a chain
			}
			if text := f.Masked[dr.span.Start:min(dr.span.Start+maxDiffBlock, len(f.Masked))]; f.Lang == "ruby" && dr.handler < 0 {
				m := reDiffBlock.FindStringSubmatch(text)
				if m == nil {
				} else if i := strings.Index(text, "\n"+m[1]+"end"); i >= 0 {
					dr.span.End = max(dr.span.End, dr.span.Start+i)
				}
			}
			id := len(g.routes)
			g.routes = append(g.routes, dr)
			g.byFile[f.Path] = append(g.byFile[f.Path], id)
			class := r.classAt(int32(n), int32(dr.span.Start))
			if dr.handler >= 0 {
				g.handled[dr.handler] = append(g.handled[dr.handler], id)
				if s := ix.Symbols[dr.handler]; s.class >= 0 {
					class = s.class
				} else {
					class = s.owner
				}
			}
			if class >= 0 {
				g.inClass[class] = append(g.inClass[class], id)
			}
		}
	}
	for _, v := range ix.entries() {
		if v.EntryKind != "" {
			g.entries[v.ID] = v.EntryKind
		}
	}
	for i := range ix.Calls {
		c := &ix.Calls[i]
		if name := strings.ToLower(c.Name); c.Kind == KindCall && diffStacks[name] && (name != "route" || diffTakesClosure(ix.File(c.File), c)) {
			g.stacks[c.File] = append(g.stacks[c.File], c)
		}
	}
	return g
}

// The handler of Sinatra is the block below the route.
var reDiffBlock = regexp.MustCompile(`^([ \t]*)[^\n]*\bdo\b[^\n]*\n`)

const maxDiffBlock = 20_000 // bytes

var reDiffPattern = regexp.MustCompile(`^"(?:GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS) /[^"\\\s]*"$`)

// ownRoutes finds the routes that a Go project declares with a function of its own, as in
// s.handle(mux, "GET /users", perm, s.users): a pattern of net/http next to a function.
func (g *diffGraph) ownRoutes(f *FileInfo, whole bool) []diffRoute {
	var routes []diffRoute
	if f.Lang != "go" {
		return nil
	}
	calls := g.calls(f, 0, len(f.Content)+1)
	for i := range calls {
		c := &calls[i]
		n := slices.IndexFunc(c.Args, func(arg Span) bool { return reDiffPattern.MatchString(f.Content[arg.Start:arg.End]) })
		if c.Kind != KindCall || n < 0 || slices.ContainsFunc(f.Scan.Routes, func(r sourceintel.SourceRoute) bool { return r.Line == c.Line }) {
			continue
		}
		name, dr := "handler", diffRoute{handler: -1}
		for k := i + 1; k < len(calls) && calls[k].Pos.Start < c.Pos.End; k++ {
			if h := &calls[k]; h.Kind == KindRef {
				name, dr.handler, dr.sure = h.Name, h.Targets[0], h.Certainty == Exact
			}
		}
		if whole && dr.handler < 0 {
			continue
		}
		// The line that says the same with net/http gives the route its hints.
		scan := sourceintel.ScanFile("route.go", "mux.HandleFunc("+f.Content[c.Args[n].Start:c.Args[n].End]+", "+name+")")
		for _, r := range scan.Routes {
			r.File, r.Line = f.Path, c.Line
			dr.SourceRoute = r
			routes = append(routes, dr)
		}
	}
	return routes
}

// calls returns the calls of a file whose places start in a range.
func (g *diffGraph) calls(f *FileInfo, from, to int) []Call {
	find := func(at int) int {
		i, _ := slices.BinarySearchFunc(g.ix.Calls, at, func(c Call, at int) int {
			return cmp.Or(strings.Compare(c.File, f.Path), c.Pos.Start-at)
		})
		return i
	}
	first := find(from)
	return g.ix.Calls[first:max(find(to), first)]
}

// widest returns the call that starts on a line and goes the furthest. Of a chain that
// starts above it is the one on the line, and so it is of a chain of routes in JavaScript.
func (g *diffGraph) widest(f *FileInfo, line int) *Call {
	if wide, ok := g.wide[f.Path]; ok {
		return wide[line]
	}
	wide := map[int]*Call{}
	g.wide[f.Path] = wide
	calls := g.calls(f, 0, len(f.Content)+1)
	for i := range calls {
		c := &calls[i]
		if c.Kind != KindCall || g.stop() {
			continue
		}
		on := func(line int) {
			if best := wide[line]; best == nil || c.Pos.End > best.Pos.End {
				wide[line] = c
			}
		}
		at := f.line(c.Pos.Start)
		_, routes := f.declared[at]
		if c.Line == at || !routes || f.Lang != "javascript" && f.Lang != "typescript" {
			on(at)
		}
		if d, ok := f.declared[c.Line]; ok && at < c.Line && c.Pos.Start >= d.root {
			on(c.Line)
		}
	}
	return wide[line]
}

// stop reports whether there is no more time for what the graph needs, and notes it.
func (g *diffGraph) stop() bool {
	if !g.stopped && g.late() {
		g.stopped = true
		if note := "time: stopped before the end"; !slices.Contains(g.ix.Truncated, note) {
			g.ix.Truncated = append(g.ix.Truncated, note)
		}
	}
	return g.stopped
}

func (g *diffGraph) lastLine(f *FileInfo, line int) int {
	if c := g.widest(f, line); c != nil {
		return max(line, f.line(max(c.Pos.End-1, 0)))
	}
	return line
}

// diffRouter returns the object of the first call of a chain: r of r.With(a).Get("/").
func diffRouter(f *FileInfo, at int) string {
	text := f.Masked[at:min(at+maxNameBytes, len(f.Masked))]
	text, _, _ = strings.Cut(text, "(")
	text = strings.Join(strings.Fields(text), "")
	return strings.TrimRight(text[:max(strings.LastIndexAny(text, ".:>"), 0)], ".:->?")
}

var (
	// Calls that put functions in front of routes, by name in small letters.
	diffStacks = words(`use usemiddleware add_middleware useglobalguards before_request pre group route mount include_router register_blueprint
		register layer route_layer wrap middleware with scope`)
	// Those that put them in front of everything that comes later on the same router.
	diffFollows   = words("use usemiddleware add_middleware useglobalguards before_request pre")
	reDiffAssign  = regexp.MustCompile(`([\w$.]+)\s*(?::=|=)\s*(?:await\s+)?$`)
	reDiffHook    = regexp.MustCompile(`@\s*([\w.]+)\.(?:before_request|before_app_request|middleware)\b`)
	reDiffClosure = regexp.MustCompile(`\{|=>|\bdo\b|\bfunction\b|\blambda\b`)
)

func diffTakesClosure(f *FileInfo, c *Call) bool {
	return slices.ContainsFunc(c.Args, func(arg Span) bool { return reDiffClosure.MatchString(f.Masked[arg.Start:arg.End]) })
}

// stackAt returns the innermost call that puts what stands at a place in front of routes.
func (g *diffGraph) stackAt(d *diffRun, f *FileInfo, at int) *Call {
	var best *Call
	for _, c := range g.stacks[f.Path] {
		if d.stop() || c.Pos.Start > at {
			break
		}
		for _, arg := range c.Args {
			if arg.Start <= at && at < arg.End && (best == nil || c.Pos.End-c.Pos.Start <= best.Pos.End-best.Pos.Start) {
				d.work += (at - arg.Start) / 64
				if best = c; !diffFollows[strings.ToLower(c.Name)] && reDiffClosure.MatchString(f.Masked[arg.Start:at]) {
					best = nil // in the function that declares the routes of a group
				}
			}
		}
	}
	return best
}

// diffCover is a route that something stands in front of.
type diffCover struct {
	route int
	sure  bool
}

// behind returns the routes that stand behind a call of diffStacks, as far as the file
// shows it: in the same chain, or later on the same router. Routes in another file count
// when the call names the module, or gives the router to a function.
func (g *diffGraph) behind(d *diffRun, c *Call) []diffCover {
	f := g.ix.File(c.File)
	chain := c.Pos
	if name := strings.ToLower(c.Name); name != "layer" && name != "route_layer" { // these only cover what stands before them
		near := g.calls(f, c.Pos.Start, c.Pos.Start+1)
		for i := range near {
			chain.End = max(chain.End, near[i].Pos.End)
		}
	}
	routers := map[string]bool{}
	if m := reDiffAssign.FindStringSubmatch(diffLineBefore(f, chain.Start)); m != nil {
		routers[m[1]] = true
	} else if router := diffRouter(f, chain.Start); router != "" && diffFollows[strings.ToLower(c.Name)] {
		routers[router] = true
	}
	// app.use("/admin", check) stands before the paths below /admin alone.
	prefix := ""
	if diffFollows[strings.ToLower(c.Name)] {
		prefix = diffPrefix(f, c)
	}
	apart := func(p string) bool { return !strings.HasPrefix(p, prefix) && !strings.HasPrefix(prefix, p) }
	scope := g.scope(d, f, chain)
	spans := []Span{chain}
	covers := g.modules(f, *c)
	calls := g.calls(f, chain.End, scope.End)
	for i := range calls {
		if len(routers) == 0 || d.stop() {
			break
		}
		later := &calls[i]
		if later.Kind != KindCall {
			continue
		}
		if !routers[diffRouter(f, later.Pos.Start)] {
			for _, arg := range later.Args {
				if routers[strings.TrimLeft(strings.TrimSpace(f.Masked[arg.Start:arg.End]), "&*")] {
					for _, t := range later.Targets {
						s := g.ix.Symbols[t]
						for _, id := range g.byFile[s.File] {
							if at := g.routes[id].span.Start; int(s.from) <= at && at < int(s.to) {
								covers = append(covers, diffCover{id, false})
							}
						}
					}
				}
			}
			continue
		}
		d.work += 20 // about the time of the patterns below
		if apart(diffPrefix(f, later)) {
			continue
		}
		if m := reDiffAssign.FindStringSubmatch(diffLineBefore(f, later.Pos.Start)); m != nil {
			routers[m[1]] = true
		}
		if diffStacks[strings.ToLower(later.Name)] {
			spans = append(spans, later.Pos)
			covers = append(covers, g.modules(f, *later)...)
		}
	}
	for _, id := range g.byFile[f.Path] {
		r := &g.routes[id]
		at := r.span.Start
		if routers[r.router] && at >= chain.End && at < scope.End && strings.Contains(r.Path, prefix) || slices.ContainsFunc(spans, func(s Span) bool { return s.Start <= at && at < s.End }) {
			covers = append(covers, diffCover{id, true})
		}
	}
	return covers
}

// diffPrefix returns the path that a call names first, up to its first parameter.
func diffPrefix(f *FileInfo, c *Call) string {
	if len(c.Args) == 0 {
		return ""
	}
	text := strings.TrimSpace(f.Content[c.Args[0].Start:c.Args[0].End])
	if len(text) < 3 || strings.IndexByte("\"'`", text[0]) < 0 || text[1] != '/' {
		return ""
	}
	text = text[1 : len(text)-1]
	return strings.TrimRight(text[:cmp.Or(max(strings.IndexAny(text, "*:{<("), 0), len(text))], "/")
}

// diffLineBefore is the code on a line in front of a place.
func diffLineBefore(f *FileInfo, at int) string {
	return f.Masked[max(int(f.offset(f.line(at))), at-maxNameBytes):at]
}

// scope is the function that a place is in: a literal that is an argument, one with a
// name, or the file.
func (g *diffGraph) scope(d *diffRun, f *FileInfo, at Span) Span {
	scope := Span{0, len(f.Content)}
	if n := g.ix.tables.symbolAt(f, int32(at.Start)); n >= 0 && g.ix.Symbols[n].callable() {
		scope = Span{int(g.ix.Symbols[n].from), int(g.ix.Symbols[n].to)}
	}
	for _, c := range g.stacks[f.Path] {
		if d.stop() || c.Pos.Start >= at.Start {
			break
		}
		if c.Pos.End <= at.End || c.Pos.Start < scope.Start || c.Pos.End > scope.End {
			continue
		}
		for _, arg := range c.Args {
			if d.work += max(at.Start-arg.Start, 0) / 64; arg.Start <= at.Start && at.End <= arg.End && reDiffClosure.MatchString(f.Masked[arg.Start:at.Start]) {
				scope = arg
			}
		}
	}
	return scope
}

// modules returns the routes of the files that a call names in its arguments.
func (g *diffGraph) modules(f *FileInfo, c Call) []diffCover {
	var covers []diffCover
	for _, arg := range c.Args {
		name := diffFirstWord(f.Masked[arg.Start:arg.End])
		for _, im := range f.Imports {
			if name == "" || im.Alias != name || im.Target == "" {
				continue
			}
			for _, id := range g.byFile[im.Target] {
				covers = append(covers, diffCover{id, false})
			}
		}
	}
	return covers
}

// behindClass returns the routes whose handlers are methods of a class or of one that is
// derived from it.
func (g *diffGraph) behindClass(d *diffRun, class int32) []diffCover {
	var covers []diffCover
	seen := map[int32]bool{class: true}
	for todo := []int32{class}; len(todo) > 0 && !d.stop(); todo = todo[1:] {
		for _, id := range g.inClass[todo[0]] {
			covers = append(covers, diffCover{id, todo[0] == class})
		}
		for _, sub := range g.ix.tables.classes[todo[0]].subs {
			if !seen[sub] {
				seen[sub] = true
				todo = append(todo, sub)
			}
		}
	}
	return covers
}

// diffVerbs are the methods of a view that answer a request.
var diffVerbs = words("get post put patch delete head options any dispatch handle")

var reDiffRails = regexp.MustCompile(`\b(only|except):?\s*(?:=>)?\s*(\[[^\]]*\]|%i\[[^\]]*\]|:\w+)`)

// railsLimit leaves out the actions that before_action does not name with only, or names
// with except.
func (g *diffGraph) railsLimit(line string, covers []diffCover) []diffCover {
	m := reDiffRails.FindStringSubmatch(line)
	if m == nil {
		return covers
	}
	actions := strings.FieldsFunc(m[2], func(r rune) bool { return !diffLetter(r) })
	return slices.DeleteFunc(covers, func(c diffCover) bool {
		h := g.routes[c.route].handler
		return h >= 0 && slices.Contains(actions, g.ix.Symbols[h].Name) != (m[1] == "only")
	})
}

// diffUse is a place that calls a function, or names it.
type diffUse struct {
	f         *FileInfo
	at        int
	line      int
	caller    int
	certainty string
	ref       bool
	class     bool // it names the class of the function
}

// usesOf returns who calls a function. When nobody does and it is a method, these are the
// places outside of functions that name its class: a framework calls it.
func (g *diffGraph) usesOf(d *diffRun, id int) []diffUse {
	var uses []diffUse
	for _, c := range g.ix.CallsTo(id) {
		uses = append(uses, g.use(c))
	}
	s := g.ix.Symbols[id]
	if len(uses) > 0 || s.owner < 0 || len(g.handled[id]) > 0 {
		return uses
	}
	class := g.ix.tables.classes[s.owner]
	name := class.name[strings.LastIndexByte(class.name, '.')+1:]
	if uses, ok := g.uses[s.Lang+" "+name]; ok || len(name) < 3 {
		return uses
	}
	for _, f := range g.ix.Files {
		if f.Test || family(f.Lang) != class.lang || d.stop() {
			continue
		}
		d.work += len(f.Masked) / 64
		for from := 0; ; {
			i := strings.Index(f.Masked[from:], name)
			if i < 0 {
				break
			}
			at := from + i
			from = at + len(name)
			if at > 0 && isWordByte(f.Masked[at-1]) || from < len(f.Masked) && isWordByte(f.Masked[from]) {
				continue
			}
			if (&resolver{tables: g.ix.tables}).classAt(g.ix.tables.files[f.Path], int32(at)) == s.owner {
				continue
			}
			// In a list or an annotation it is no type of a field or a parameter.
			before := strings.TrimRight(diffLineBefore(f, at), " \t")
			u := diffUse{f: f, at: at, line: f.line(at), caller: -1, certainty: ByName, ref: before != "" && strings.IndexByte("([,@", before[len(before)-1]) >= 0, class: true}
			if in := g.ix.tables.symbolAt(f, int32(at)); in >= 0 && g.ix.Symbols[in].callable() {
				u.caller = int(in)
			}
			uses = append(uses, u)
		}
	}
	g.uses[s.Lang+" "+name] = uses
	return uses
}

func (g *diffGraph) use(c *Call) diffUse {
	return diffUse{f: g.ix.File(c.File), at: c.Pos.Start, line: c.Line, caller: c.Caller, certainty: c.Certainty, ref: c.Kind == KindRef}
}

// diffNode is a function on the way up. next is the one that it calls.
type diffNode struct {
	id   int // -1 for a function that is gone
	name string
	next *diffNode
	at   string // where it calls next, or the place of the change
	sure bool
	dist int
}

// diffReach is how an entry point gets to the change, on the best way found.
type diffReach struct {
	node    *diffNode
	sure    bool
	via     *DiffStep // the declaration that names node, when it is not the handler
	guard   bool
	changed []string
}

// direct reports whether the change is in the handler or what it calls.
func (a *diffReach) direct() bool { return a.via == nil && a.node.id >= 0 }

func (a *diffReach) compare(b *diffReach) int {
	return cmp.Or(a.node.dist-b.node.dist, diffRank(a.sure)-diffRank(b.sure), diffRank(a.direct())-diffRank(b.direct()))
}

// diffRank puts true first.
func diffRank(b bool) int {
	if b {
		return 0
	}
	return 1
}

// reach notes a way to an entry point: a route, or -1-id of a function.
func (d *diffRun) reach(key int, r diffReach, changed string, guard bool) {
	old := d.reached[key]
	if old == nil {
		old = &r
		d.reached[key] = old
	} else if r.compare(old) < 0 {
		old.node, old.sure, old.via = r.node, r.sure, r.via
	}
	old.guard = old.guard || guard
	if changed != "" && !slices.Contains(old.changed, changed) {
		old.changed = append(old.changed, changed)
	}
}

func (d *diffRun) walk() {
	for _, p := range d.places {
		if d.stop() {
			break
		}
		d.walkLine(p)
	}
	tooFar := false
	for _, t := range d.touched {
		if t.Status != DiffMoved {
			tooFar = d.walkUp(t) || tooFar
		}
	}
	if tooFar {
		d.res.Truncated = append(d.res.Truncated, "there are callers further away than max_depth, which were not followed")
	}
	for m := range d.mounts {
		d.res.Middleware = append(d.res.Middleware, m)
	}
	slices.SortFunc(d.res.Middleware, func(a, b DiffMiddleware) int {
		return cmp.Or(strings.Compare(a.File, b.File), a.Line-b.Line, strings.Compare(a.Function, b.Function))
	})
	d.res.MiddleTotal, d.res.Middleware = len(d.res.Middleware), diffHead(d.res.Middleware, maxDiffPlaces)
}

// walkUp follows the callers of a function, breadth first.
func (d *diffRun) walkUp(t *diffTouched) (tooFar bool) {
	g := d.head
	start := &diffNode{id: t.id, name: t.Name, at: diffAt(t.File, t.Line), sure: true}
	seen := map[int]bool{t.id: true}
	level := []*diffNode{start}
	for len(level) > 0 {
		var next []*diffNode
		found := map[int]int{} // function -> place in next
		for _, node := range level {
			var uses []diffUse
			if node.id < 0 {
				for _, c := range t.callers {
					u := g.use(c)
					u.certainty = ByName
					uses = append(uses, u)
				}
			} else {
				d.atEntry(node, t)
				uses = g.usesOf(d, node.id)
			}
			for _, u := range uses {
				if d.stop() {
					return tooFar
				}
				if node.id >= 0 && !u.ref && !u.f.Test && u.f.Lang == "go" && strings.Contains(g.ix.Symbols[node.id].results, "http.Handler") && !d.inDeclaration(node, u, t) {
					d.mounts[DiffMiddleware{node.name, clip(u.f.Path, maxNameBytes), u.line, 0}] = true
				}
				if u.f.Test || u.caller >= 0 && g.ix.Symbols[u.caller].Test || d.inDeclaration(node, u, t) || u.caller < 0 || seen[u.caller] {
					continue
				}
				if u.class && (!u.ref || u.line >= g.ix.Symbols[u.caller].Line) {
					continue // not in the annotations of the function
				}
				if node.dist == d.depth {
					tooFar = true
					continue
				}
				up := &diffNode{id: u.caller, name: diffName(g.ix.Symbols[u.caller]), next: node, at: diffAt(u.f.Path, u.line), sure: node.sure && u.certainty == Exact, dist: node.dist + 1}
				if n, ok := found[u.caller]; !ok {
					found[u.caller] = len(next)
					next = append(next, up)
				} else if up.sure && !next[n].sure {
					next[n] = up
				}
			}
		}
		for _, node := range next {
			seen[node.id] = true
		}
		level = next
	}
	return tooFar
}

// atEntry notes the entry points that a function is.
func (d *diffRun) atEntry(node *diffNode, t *diffTouched) {
	g := d.head
	for _, id := range g.handled[node.id] {
		d.reach(id, diffReach{node: node, sure: node.sure && g.routes[id].sure}, t.Name, t.Guard)
	}
	if _, ok := g.entries[node.id]; ok {
		d.reach(-1-node.id, diffReach{node: node, sure: node.sure}, t.Name, t.Guard)
	}
	s := g.ix.Symbols[node.id]
	f := g.ix.File(s.File)
	if m := reDiffHook.FindStringSubmatch(f.Masked[f.offset(s.Decl):f.offset(s.Line)]); m != nil {
		n := 0
		for _, id := range g.byFile[s.File] {
			if g.routes[id].router == m[1] {
				n++
				d.reach(id, diffReach{node: node, sure: node.sure, via: &DiffStep{diffAt(s.File, s.Decl), "declaration"}}, t.Name, t.Guard)
			}
		}
		d.mounts[DiffMiddleware{node.name, clip(s.File, maxNameBytes), s.Decl, n}] = true
	}
	// The handler is a class: the framework picks the method.
	if s.owner < 0 {
		return
	}
	for _, c := range g.behindClass(d, s.owner) {
		r := &g.routes[c.route]
		if r.handler >= 0 && g.ix.Symbols[r.handler].class >= 0 {
			byVerb := diffVerbs[strings.ToLower(s.Name)]
			d.reach(c.route, diffReach{node: node, sure: node.sure && c.sure && byVerb}, t.Name, t.Guard)
		}
	}
}

// inDeclaration notes the routes that a function stands before when it is named in their
// declaration, in a list of middleware or in a class of handlers. It reports whether the
// place is one of these: then there is no caller to follow.
func (d *diffRun) inDeclaration(node *diffNode, u diffUse, t *diffTouched) bool {
	g := d.head
	reach := func(id int, sure bool) {
		via := &DiffStep{diffAt(u.f.Path, u.line), "declaration"}
		d.reach(id, diffReach{node: node, sure: node.sure && sure && u.certainty == Exact, via: via}, t.Name, t.Guard)
	}
	var here []int
	size := 0
	for _, id := range g.byFile[u.f.Path] {
		r := &g.routes[id]
		if d.stop() || u.at < r.span.Start || u.at >= r.span.End || u.caller != r.caller || u.caller >= 0 && u.caller == r.handler {
			continue
		}
		if n := r.span.End - r.span.Start; len(here) == 0 || n < size {
			here, size = []int{id}, n
		} else if n == size {
			here = append(here, id)
		}
	}
	if len(here) > 0 {
		for _, id := range here {
			if g.routes[id].handler != node.id {
				reach(id, true)
			}
		}
		return true
	}
	if c := g.stackAt(d, u.f, u.at); c != nil && c.Caller == u.caller {
		routes := map[int]bool{}
		for _, r := range g.behind(d, c) {
			reach(r.route, r.sure)
			routes[r.route] = true
		}
		if len(routes) > 0 || diffFollows[strings.ToLower(c.Name)] {
			d.mounts[DiffMiddleware{node.name, clip(u.f.Path, maxNameBytes), u.line, len(routes)}] = true
			return true
		}
	}
	if u.caller < 0 && u.ref {
		if class := (&resolver{tables: g.ix.tables}).classAt(g.ix.tables.files[u.f.Path], int32(u.at)); class >= 0 {
			line := u.f.Content[u.f.offset(u.line):min(int(u.f.offset(u.line+1)), len(u.f.Content))]
			for _, r := range g.railsLimit(line, g.behindClass(d, class)) {
				reach(r.route, r.sure || u.f.Lang == "ruby")
			}
			return true
		}
	}
	return false
}

// walkLine notes the routes that a changed line declares or stands before. Those of an
// old line are looked up in the new tree by method and path.
func (d *diffRun) walkLine(p diffLine) {
	g := d.head
	if p.side.ix != g.ix {
		g = d.base
	}
	f := p.side.f
	at := diffAt(p.path, p.at)
	reach := func(c diffCover) {
		id := c.route
		if g != d.head {
			if id = d.sameRoute(&g.routes[c.route], p.path); id < 0 {
				return
			}
		}
		node := &diffNode{id: -1, name: "declaration", at: at, sure: c.sure}
		d.reach(id, diffReach{node: node, sure: c.sure}, "", p.guard)
	}
	owner := p.side.owner[p.line]
	for _, id := range g.byFile[f.Path] {
		r := &g.routes[id]
		if d.stop() {
			return
		}
		if owner == r.caller && f.line(r.span.Start) <= p.line && p.line <= f.line(max(r.span.End-1, 0)) {
			reach(diffCover{id, true})
		}
	}
	for _, c := range g.stacks[f.Path] {
		if d.stop() || c.Line > p.line {
			break
		}
		if c.Caller != owner || p.line > f.line(max(c.Pos.End-1, 0)) {
			continue
		}
		start, end := int(f.offset(p.line)), min(int(f.offset(p.line+1)), len(f.Masked))
		name := max(c.Pos.Start, int(f.offset(c.Line)))
		if start > name && reDiffClosure.MatchString(f.Masked[name:start]) || end <= name {
			continue
		}
		for _, r := range g.behind(d, c) {
			reach(r)
		}
	}
	if owner < 0 {
		d.classLine(p, reach)
	}
}

// classLine handles an annotation of a class of handlers, what it is derived from, and a
// check in its body.
func (d *diffRun) classLine(p diffLine, reach func(diffCover)) {
	var class *Symbol
	for _, s := range p.side.ix.Symbols[p.side.f.first:p.side.f.last] {
		if s.class >= 0 && s.Decl <= p.line && p.line <= s.EndLine {
			class = s // the last one is the innermost
		}
	}
	if class == nil || !p.guard && (p.line > class.Line || p.line == class.Line && class.Kind != KindClass) {
		return
	}
	now := d.head.ix.File(p.path)
	if now == nil {
		return
	}
	for _, s := range d.head.ix.Symbols[now.first:now.last] {
		if s.class >= 0 && s.Name == class.Name && s.Owner == class.Owner {
			line := p.side.f.Content[p.side.f.offset(p.line):min(int(p.side.f.offset(p.line+1)), len(p.side.f.Content))]
			for _, c := range d.head.railsLimit(line, d.head.behindClass(d, s.class)) {
				d.reach(c.route, diffReach{node: &diffNode{id: -1, name: "declaration of " + clip(s.Name, maxNameBytes), at: diffAt(p.path, p.at), sure: true}, sure: true}, "", p.guard)
			}
			return
		}
	}
}

// sameRoute finds a route of the old side in the new tree, -1 for none.
func (d *diffRun) sameRoute(r *diffRoute, path string) int {
	best := -1
	for id := range d.head.routes {
		now := &d.head.routes[id]
		if d.stop() {
			return -1
		}
		if now.Method == r.Method && now.Path == r.Path {
			if now.f.Path == path {
				return id
			}
			if best < 0 {
				best = id
			}
		}
	}
	return best
}

// surface writes what was found into the answer, the most urgent first.
func (d *diffRun) surface() {
	res, g := d.res, d.head
	declared := map[[2]string]bool{}
	for i := range d.base.routes {
		declared[[2]string{d.base.routes[i].Method, d.base.routes[i].Path}] = true
	}
	inChange := map[string]bool{}
	for _, c := range d.files {
		inChange[c.Path] = c.code
	}
	for key, r := range d.reached {
		e := DiffEntry{Guard: r.guard, Distance: r.node.dist, Certainty: howSure(r.sure), ChangedTotal: len(r.changed), Changed: diffHead(r.changed, maxDiffNames)}
		if key >= 0 {
			route := &g.routes[key]
			e.Kind, e.Method, e.Path, e.File, e.Line, e.Auth = "route", route.Method, clip(sourceintel.RedactSecrets(route.Path), maxNameBytes), route.f.Path, route.Line, route.AuthHint
			if route.handler >= 0 {
				e.Handler = diffName(g.ix.Symbols[route.handler])
			}
			e.New = inChange[route.f.Path] && !declared[[2]string{route.Method, route.Path}]
			res.Surface.Routes = append(res.Surface.Routes, route.SourceRoute)
		} else {
			s := g.ix.Symbols[-1-key]
			e.Kind, e.Handler, e.File, e.Line = g.entries[s.ID], diffName(s), s.File, s.Line
			res.Surface.Entrypoints = append(res.Surface.Entrypoints, sourceintel.Entrypoint{Kind: e.Kind, Name: s.Name, File: s.File, Line: s.Line})
		}
		if r.via != nil {
			e.Steps = append(e.Steps, *r.via)
		}
		for n := r.node; n != nil; n = n.next {
			e.Steps = append(e.Steps, DiffStep{n.at, n.name})
		}
		res.EntryPoints = append(res.EntryPoints, e)
	}
	slices.SortFunc(res.EntryPoints, func(a, b DiffEntry) int {
		reads := func(e DiffEntry) bool {
			return e.Kind != "route" || e.Method == "GET" || e.Method == "HEAD" || e.Method == "OPTIONS"
		}
		return cmp.Or(diffRank(a.Guard)-diffRank(b.Guard), diffRank(reads(b))-diffRank(reads(a)), a.Distance-b.Distance,
			diffRank(a.Certainty == Exact)-diffRank(b.Certainty == Exact), strings.Compare(a.Path, b.Path), strings.Compare(a.Method, b.Method),
			strings.Compare(a.File, b.File), a.Line-b.Line, strings.Compare(a.Kind, b.Kind), strings.Compare(a.Handler, b.Handler))
	})
	for i := range res.EntryPoints {
		res.EntryPoints[i].File = clip(res.EntryPoints[i].File, maxNameBytes)
	}

	touched := map[string]map[int]bool{} // file -> functions
	langs := map[string]bool{}
	for _, t := range d.touched {
		if t.Status != DiffMoved && t.id >= 0 {
			if touched[t.symbol.File] == nil {
				touched[t.symbol.File] = map[int]bool{}
			}
			touched[t.symbol.File][t.id] = true
		}
		f := t.DiffFunction
		f.File = clip(f.File, maxNameBytes)
		res.Functions = append(res.Functions, f)
	}
	rank := map[string]int{DiffRemoved: 0, gitobj.Modified: 1, gitobj.Added: 1, DiffMoved: 2}
	slices.SortFunc(res.Functions, func(a, b DiffFunction) int {
		return cmp.Or(diffRank(a.Guard)-diffRank(b.Guard), diffRank(len(a.StillCalled) > 0)-diffRank(len(b.StillCalled) > 0), rank[a.Status]-rank[b.Status],
			strings.Compare(a.File, b.File), a.Line-b.Line, strings.Compare(a.Name, b.Name))
	})
	outside := map[string]map[int]bool{}
	for _, s := range res.Sinks {
		if outside[s.File] == nil {
			outside[s.File] = map[int]bool{}
		}
		outside[s.File][s.Line] = true
	}
	for _, c := range d.files {
		if c.is.f == nil {
			continue
		}
		langs[c.is.f.Lang] = true
		for _, s := range c.is.f.Scan.Sinks {
			if s.Line >= 1 && s.Line < len(c.is.owner) && (outside[c.Path][s.Line] || touched[c.Path][c.is.owner[s.Line]]) {
				res.Surface.Sinks = append(res.Surface.Sinks, s)
			}
		}
	}
	for lang := range langs {
		res.Surface.Languages = append(res.Surface.Languages, lang)
	}
	res.Surface.Stats.FilesScanned = len(g.ix.Files)
	res.Surface.Normalize(0, 0, 0)

	guards := map[string]int{DiffGuardRemoved: 0, DiffGuardOpened: 1, DiffGuardChanged: 2, DiffGuardMoved: 3}
	slices.SortStableFunc(res.GuardChanges, func(a, b DiffGuard) int { return guards[a.Change] - guards[b.Change] })
	res.EntriesTotal, res.FunctionsTotal, res.GuardsTotal = len(res.EntryPoints), len(res.Functions), len(res.GuardChanges)
	res.SinksTotal, res.UnmappedTotal = len(res.Sinks), len(res.Unmapped)
	res.EntryPoints, res.Functions = diffHead(res.EntryPoints, maxDiffEntries), diffHead(res.Functions, maxDiffFunctions)
	res.GuardChanges = diffHead(res.GuardChanges, maxDiffGuards)
	d.findNamed()
	res.Sinks, res.Unmapped = diffHead(res.Sinks, maxDiffPlaces), diffHead(res.Unmapped, maxDiffPlaces)
	d.snippets()
}

// snippets clips and redacts the lines of source in the answer, and leaves out the ones
// over the limit.
func (d *diffRun) snippets() {
	left := maxDiffSnippets
	bound := func(s *string) {
		if *s == "" {
			return
		}
		if left--; left < 0 {
			*s = ""
			return
		}
		*s = sourceintel.BoundSnippet(*s, sourceintel.DefaultMaxSnippetRunes)
	}
	defer func() {
		if left < 0 {
			d.res.Truncated = append(d.res.Truncated, fmt.Sprintf("only the first %d lines of source are in the answer", maxDiffSnippets))
		}
	}()
	for i := range d.res.GuardChanges {
		g := &d.res.GuardChanges[i]
		bound(&g.Was)
		own, named, _ := strings.Cut(g.Now, "\n") // those of findNamed are in addition to the limit
		bound(&own)
		g.Now = strings.Trim(own+"\n"+named, "\n")
		g.File = clip(g.File, maxNameBytes)
	}
	for i := range d.res.Sinks {
		bound(&d.res.Sinks[i].Snippet)
		d.res.Sinks[i].File = clip(d.res.Sinks[i].File, maxNameBytes)
	}
	for i := range d.res.Unmapped {
		bound(&d.res.Unmapped[i].Snippet)
		d.res.Unmapped[i].File = clip(d.res.Unmapped[i].File, maxNameBytes)
	}
}
