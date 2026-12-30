package codegraph

import (
	"cmp"
	"context"
	"regexp"
	"slices"
	"strings"

	"github.com/Autumn-27/artex/sourceintel"
)

// Bounds of the search for the guards of one route.
const (
	matrixDepth     = 8    // routers in routers, and functions that register routes
	matrixVisits    = 300  // places that are looked at for one route
	matrixLinks     = 1000 // calls of one chain
	matrixUses      = 100  // of router.use on one router
	matrixPlaces    = 20   // where a router is handed on
	matrixRequires  = 2000 // require or include calls of one file that are followed
	matrixCallers   = 8    // of a function that registers routes; more tell nothing
	matrixCalls     = 40   // of a handler
	matrixHelpers   = 5    // functions a handler calls first that are looked into
	matrixGuards    = 20   // of one route
	matrixArgTokens = 2000
	matrixParents   = 10   // classes above one
	matrixSigned    = 8000 // bytes behind a signature that is read, in which it is compared
	matrixIfLines   = 40   // lines or brackets between a redirect and its condition
)

// RouteGuard is something that runs in front of the work of a route.
type RouteGuard struct {
	Name string `json:"name"`
	Kind string `json:"kind"`
	// Way is how it gets there: registration, router, decorator, class, parameter,
	// handler, or helper for a check in a function that the handler calls.
	Way  string `json:"way"`
	File string `json:"file"`
	Line int    `json:"line"`
}

// guardsFound is what a search returns.
type guardsFound struct {
	guards []RouteGuard
	public string // the mark that opens a route to everybody
	signed bool   // a signature is checked
	mount  string // path in front of the one of the route
	some   string // a guard that holds for some requests only, and the text does not say for which
}

func (g *guardsFound) add(all ...RouteGuard) {
	for _, n := range all {
		if len(g.guards) < matrixGuards && !slices.ContainsFunc(g.guards, func(o RouteGuard) bool { return o.Name == n.Name && o.Kind == n.Kind }) {
			g.guards = append(g.guards, n)
		}
	}
}

func (g *guardsFound) merge(o guardsFound) {
	g.add(o.guards...)
	if g.public == "" {
		g.public = o.public
	}
	g.signed = g.signed || o.signed
	g.mount = o.mount + g.mount
	if g.some == "" {
		g.some = o.some
	}
}

// markPublic notes the name of a router or of a function that says what its routes are.
func (g *guardsFound) markPublic(name string) {
	if g.public == "" && readGuardName(name).public {
		g.public = clip(name, 60)
	}
}

// guardsInAll returns what each of several places has: a router that is mounted twice is only
// guarded when both places guard it.
func guardsInAll(all []guardsFound) guardsFound {
	if len(all) == 0 {
		return guardsFound{}
	}
	out := all[0]
	for _, o := range all[1:] {
		out.guards = slices.DeleteFunc(slices.Clone(out.guards), func(g RouteGuard) bool {
			return !slices.ContainsFunc(o.guards, func(n RouteGuard) bool { return n.Kind == g.Kind })
		})
		if o.public == "" {
			out.public = ""
		}
		out.signed = out.signed && o.signed
		out.some = cmp.Or(out.some, o.some)
		if o.mount != out.mount {
			out.mount = ""
		}
	}
	return out
}

// matrixFile is a file as its tokens, with the places where it puts something in front of
// the routes of a router.
type matrixFile struct {
	*reader
	n        int32            // place in Index.Files
	code     string           // the source without comments
	uses     map[string][]int // router -> calls such as router.use
	defs     map[string][]int // name -> the = behind it
	passed   map[string][]int // name -> where it is an argument
	locals   map[matrixPlace]bool
	argsSeen map[int]guardsFound
	unless   map[int]matrixUnless // by the bracket of the arguments
}

// matrixBuild collects the rows of one matrix.
type matrixBuild struct {
	ix        *Index
	r         *resolver
	stop      func() bool
	files     map[string]*matrixFile
	bodies    map[[2]int]guardBody // by symbol and depth
	classes   map[int32]guardsFound
	filtered  map[int32][]matrixFilter // see filtersOf
	called    map[int][]*Call
	importers map[string][]matrixImporter
	includes  map[string][]matrixInclude  // Django: file with routes -> where another one includes it
	follows   bool                        // the value of a name is read: no name in it is followed
	failed    int                         // routes that no guards could be read of
	partial   int                         // routes with a limit reached: a guard may be missing
	long      int                         // routes whose handler has more calls than are read
	cut       bool                        // a limit was reached for the route that is looked at
	linked    int                         // files with more require or include calls than are followed
	unread    int                         // routes with a path that is put together
	checked   map[int]bool                // see checks
	checking  int                         // how many functions checks is in
	seen      map[matrixPlace]guardsFound // of the route that is looked at
}

// matrixImporter is an import of a file: the name there, and what it stands for, "" for
// the module.
type matrixImporter struct {
	file        *FileInfo
	alias, name string
}

type matrixInclude struct {
	file *FileInfo
	at   int
}

var reMatrixInclude = regexp.MustCompile(`\binclude\(\s*["']([\w.]{1,200})["']`)

var reMatrixRequire = regexp.MustCompile(`\brequire\(\s*["'\x60]([^"'\x60\n]{1,200})["'\x60]`)

func newMatrixBuild(ctx context.Context, ix *Index) *matrixBuild {
	m := &matrixBuild{
		ix: ix, r: &resolver{tables: ix.tables}, stop: func() bool { return ctx.Err() != nil },
		files: map[string]*matrixFile{}, bodies: map[[2]int]guardBody{}, called: map[int][]*Call{}, classes: map[int32]guardsFound{}, importers: map[string][]matrixImporter{},
		filtered: map[int32][]matrixFilter{}, includes: map[string][]matrixInclude{}, checked: map[int]bool{},
	}
	m.imports()
	return m
}

// imports notes who imports each file.
func (m *matrixBuild) imports() {
	add := func(to string, by matrixImporter) {
		if to != "" && !by.file.Test {
			m.importers[to] = append(m.importers[to], by)
		}
	}
	for _, f := range m.ix.Files {
		for _, im := range f.Imports {
			if im.module || im.Name == "default" {
				im.Name = ""
			}
			if im.Alias != "" {
				add(im.Target, matrixImporter{f, im.Alias, im.Name})
			}
		}
		calls := 0
		if family(f.Lang) == "javascript" { // app.use("/a", require("./a"))
			for _, p := range reMatrixRequire.FindAllStringSubmatch(f.Content, matrixRequires) {
				calls++
				add(m.r.scriptFile(f, p[1]), matrixImporter{f, "require " + p[1], ""})
			}
		}
		if f.Lang == "python" && !f.Test { // path("library/", include("library.urls"))
			for _, p := range reMatrixInclude.FindAllStringSubmatchIndex(f.Content, matrixRequires) {
				calls++
				im := Import{Path: f.Content[p[2]:p[3]]}
				if m.r.locatePython(f, &im); im.Target != "" {
					m.includes[im.Target] = append(m.includes[im.Target], matrixInclude{f, p[0]})
				}
			}
		}
		if calls == matrixRequires {
			m.linked++
		}
	}
}

type matrixPlace struct {
	x    *matrixFile
	at   int
	what string
}

// In srv.Handler() the object in front is no router.
const matrixCalled = "called"

// Calls that put a function in front of the routes of an object.
var matrixUse = words("use useguards before_request beforerequest before_app_request add_middleware addmiddleware usemiddleware addhook pre all")

// Calls in the chain of a route or of a router that guard it. Those of the second list
// only count for what stands behind them, those of the third for what stands in front.
var (
	matrixChain   = words("with use middleware withmiddleware wrap wrap_fn layer route_layer requireauthorization allowanonymous addendpointfilter before filter all withguard")
	matrixBehind  = words("with use all")
	matrixInFront = words("layer route_layer")
	// Calls that hand a router on, with what guards it there.
	matrixMount = words("use include_router register_blueprint mount nest nest_service merge route handle handlefunc register configure service scope group add_url_rule stripprefix")
	// Calls that declare routes: what is in them belongs to these alone.
	matrixVerbs = words("get post put patch delete head options any route handle handlefunc service nest merge mount resource to configure register")
)

// declares reports whether a call that i is an argument of, but not the last one, declares
// a route on it, as handle(mux, "/x", auth, h) does.
func (x *matrixFile) declares(i int) bool {
	up := int(x.t[i].up)
	return up > 0 && x.kind(up) == '(' && x.lang != "python" && matrixMount[strings.ToLower(x.word(up-1))]
}

func (m *matrixBuild) file(path string) *matrixFile {
	if x, ok := m.files[path]; ok {
		return x
	}
	f := m.ix.File(path)
	if f == nil {
		return nil
	}
	x := &matrixFile{
		reader: &reader{f: f, lang: f.Lang, src: f.Masked, t: lex(f.Lang, f.Masked, m.stop).t}, n: m.r.files[path], code: sourceintel.Mask(f.Lang, f.Content, false),
		uses: map[string][]int{}, defs: map[string][]int{}, passed: map[string][]int{}, argsSeen: map[int]guardsFound{}, locals: map[matrixPlace]bool{}, unless: map[int]matrixUnless{},
	}
	x.js = f.Lang == "javascript" || f.Lang == "typescript"
	x.c = f.Lang == "c" || f.Lang == "cpp"
	m.files[path] = x
	for i := range x.t {
		if x.kind(i) != tokWord {
			continue
		}
		prev, next := x.kind(i-1), x.kind(i+1)
		if (prev == tokMember || prev == tokScope) && matrixUse[strings.ToLower(x.word(i))] {
			if root := x.rootBefore(i); root != "" {
				x.uses[root] = append(x.uses[root], i)
			}
		}
		if prev == '(' || prev == ',' || prev == '[' {
			if end := x.nameEnd(i); x.kind(end) == ')' || x.kind(end) == ']' || x.kind(end) == ',' && !x.declares(i) {
				x.passed[x.nameText(i, end)] = append(x.passed[x.nameText(i, end)], i)
			} else if x.lang == "rust" && x.kind(end) == '(' && end == i+3 { // merge(api.layer(auth))
				x.passed[x.word(i)] = append(x.passed[x.word(i)], i)
			}
			if x.js && x.word(i) == "require" && next == '(' {
				name := "require " + x.string(i+2)
				x.passed[name] = append(x.passed[name], i)
			}
		}
		eq := i + 1
		if next == ':' && x.lang == "typescript" {
			for eq < i+8 && x.kind(eq) != '=' {
				eq++
			}
		}
		if x.kind(eq) == '=' || x.kind(eq) == tokOther && x.text(eq, eq+1) == ":=" {
			name := x.word(i)
			if root := x.rootBefore(i); root != "" {
				name = root + "." + name
			}
			x.defs[name] = append(x.defs[name], eq)
		}
	}
	return x
}

// nameEnd returns the token behind the names that start at i and are joined by dots.
func (x *matrixFile) nameEnd(i int) int {
	for i++; (x.kind(i) == tokMember || x.kind(i) == tokScope) && x.kind(i+1) == tokWord; i += 2 {
	}
	return i
}

func (x *matrixFile) nameText(i, end int) string {
	name := x.word(i)
	for n := i + 2; n < end; n += 2 {
		name += "." + x.word(n)
	}
	return clip(name, maxNameBytes)
}

// rootBefore returns the names in front of the member at i, "" when there is more.
func (x *matrixFile) rootBefore(i int) string {
	start := i
	for (x.kind(start-1) == tokMember || x.kind(start-1) == tokScope) && x.kind(start-2) == tokWord && i-start < 2*maxSteps {
		start -= 2
	}
	if start == i || x.kind(start-1) == tokMember {
		return ""
	}
	return x.nameText(start, i-1)
}

// string returns the text of the literal that starts at i, "" when none does.
func (x *matrixFile) string(i int) string {
	if x.kind(i) != tokQuote || x.kind(i+1) != tokQuote {
		return ""
	}
	return x.f.Content[x.t[i].end:x.t[i+1].start]
}

func (x *matrixFile) tokenAt(offset int) int {
	i, _ := slices.BinarySearchFunc(x.t, int32(offset), func(t token, at int32) int { return int(t.start - at) })
	return i
}

// opens returns the bracket with the arguments of the name at i, -1 when it is not called.
func (x *matrixFile) opens(i int) int {
	i++
	if x.kind(i) == tokScope && x.kind(i+1) == '<' {
		i++
	}
	if x.kind(i) == '<' {
		i = x.angles(i, len(x.t))
	}
	if x.kind(i) == '(' && x.t[i].match > int32(i) {
		return i
	}
	return -1
}

// argTokens returns the tokens of each argument of the bracket at open.
func (x *matrixFile) argTokens(open int) [][2]int {
	if open < 0 {
		return nil
	}
	return x.split(open+1, int(x.t[open].match))
}

// valueEnd returns the token behind the expression that starts at i.
func (x *matrixFile) valueEnd(i int) int {
	from := i
	for ; i < len(x.t) && i < from+matrixArgTokens; i++ {
		switch k := x.kind(i); {
		case strings.IndexByte(")]},;", k) >= 0, i > from && x.t[i].first && k != tokMember && k != tokOther && strings.IndexByte("=\x00", x.kind(i-1)) < 0 && x.kind(i-1) != tokOther && x.kind(i-1) != tokFat:
			return i
		case k == '(' || k == '[' || k == '{':
			i = x.after(i) - 1
		}
	}
	return i
}

// chainAt returns the names of the calls and members of the chain that i is a part of.
func (x *matrixFile) chainAt(i int) []int {
	start, _ := x.chainStart(i)
	for n := 0; n < matrixLinks/maxSteps && x.kind(start-1) == tokMember && x.kind(start) == tokWord; n++ {
		more, _ := x.chainStart(start)
		if more == start {
			break
		}
		start = more
	}
	if x.kind(start) == tokScope {
		start++
	}
	links := []int{start}
	for n := start; len(links) < matrixLinks; {
		next := n + 1
		if open := x.opens(n); open >= 0 {
			next = x.after(open)
		}
		for x.kind(next) == '?' && x.lang == "rust" || x.kind(next) == '!' && x.js {
			next++
		}
		if x.kind(next) != tokMember && x.kind(next) != tokScope || x.kind(next+1) != tokWord {
			break
		}
		n = next + 1
		links = append(links, n)
	}
	return links
}

// rootOf returns the names at the start of a chain that are not called: the router.
func (x *matrixFile) rootOf(links []int) string {
	n := 0
	for n < len(links) && x.opens(links[n]) < 0 && n < maxSteps {
		n++
	}
	if n == 0 || n == len(links) && n > 1 && x.kind(links[n-1]+1) == '(' {
		return ""
	}
	return x.nameText(links[0], links[n-1]+1)
}

// assigned returns the variable that gets the value of the expression at i, "" when none does.
func (x *matrixFile) assigned(i int) string {
	if x.kind(i-1) != '=' && (x.kind(i-1) != tokOther || x.text(i-1, i) != ":=") || x.kind(i-2) != tokWord {
		return ""
	}
	for n := i - 3; n > i-10; n-- { // var h http.Handler = ...
		if w := x.word(n); w == "var" || w == "const" || w == "let" {
			if x.word(n+1) == "mut" {
				n++
			}
			return x.word(n + 1)
		}
	}
	if root := x.rootBefore(i - 2); root != "" {
		return root + "." + x.word(i-2)
	}
	return x.word(i - 2)
}

// around returns the function that an offset is in the body of.
func (m *matrixBuild) around(f *FileInfo, offset int) *Symbol {
	n := m.r.symbolAt(f, int32(offset))
	for n >= 0 {
		s := m.ix.Symbols[n]
		if s.callable() && offset >= s.body.Start && offset < s.body.End {
			return s
		}
		n = s.parent
	}
	return nil
}

// covers reports whether what the statement at u does also counts at i: it is in a block
// around i, or sets up a member of an object in another function.
func (m *matrixBuild) covers(x *matrixFile, u, i int, root string) bool {
	mine, other := m.around(x.f, int(x.t[i].start)), m.around(x.f, int(x.t[u].start))
	if x.lang == "python" || x.lang == "ruby" {
		return other == nil || other == mine
	}
	block := int(x.t[u].up)
	for block >= 0 && x.kind(block) != '{' {
		block = int(x.t[block].up)
	}
	if block < 0 || i > block && int32(i) < x.t[block].match {
		return true
	}
	return strings.Contains(root, ".") && mine != other && other != nil && other.body.Start == int(x.t[block].end)
}

// context returns what guards the call or the name at i because of the place it has: the
// chain and the router it is a part of, and the calls and functions around it.
func (m *matrixBuild) context(x *matrixFile, i int, what, path string, depth int) guardsFound {
	if depth > matrixDepth {
		m.cut = true
		return guardsFound{}
	}
	return m.once(x, i, what, func() guardsFound {
		var g guardsFound
		links := x.chainAt(i)
		at := max(slices.Index(links, i), 0)
		var off guardsFound
		for n, l := range links {
			name := strings.ToLower(x.word(l))
			if x.lang == "php" && x.opens(l) >= 0 {
				if name == "prefix" && n < at { // Route::prefix("admin")->group(...)
					g.mount += "/" + strings.Trim(x.string(x.opens(l)+1), "/")
				} else if name == "withoutmiddleware" {
					off.merge(m.arguments(x, x.opens(l)))
				} else if name == "can" { // Route::put(...)->can("update", "post")
					m.name(&g, x, l, "registration", false)
				}
			}
			if n == at || !matrixChain[name] || matrixBehind[name] && n > at || matrixInFront[name] && n < at {
				continue
			}
			m.link(&g, x, l)
		}
		if what == matrixCalled && x.lang == "csharp" { // app.MapGroup("/orders").MapOrders(): the object is the router
			g.mount = m.groupPath(x, links[:at])
		}
		if what != matrixCalled || x.lang == "csharp" {
			g.merge(m.router(x, x.rootOf(links), links[0], path, depth))
		}
		if name := x.assigned(links[0]); name != "" && x.lang == "rust" { // let api = Router::new().route(...)
			g.markPublic(name)
			g.merge(m.mounts(x, name, links[0], path, depth))
		}
		g.merge(m.outside(x, links[0], g.mount+path, depth))
		for _, o := range off.guards {
			g.guards = slices.DeleteFunc(slices.Clone(g.guards), func(have RouteGuard) bool { return have.Name == o.Name })
		}
		return g
	})
}

// groupPath returns the paths of the groups in a chain of C#, and in the value of the
// variable that it starts with.
func (m *matrixBuild) groupPath(x *matrixFile, links []int) string {
	if len(links) == 0 {
		return ""
	}
	out := ""
	if y, d := m.definition(x, x.word(links[0]), links[0]); y != nil && x.opens(links[0]) < 0 {
		links = append(y.chainAt(d+1), links...)
	}
	for _, l := range links {
		if open := x.opens(l); open >= 0 && x.word(l) == "MapGroup" {
			out += "/" + strings.Trim(x.string(open+1), "/")
		}
	}
	return out
}

// link adds a call in a chain and its arguments.
func (m *matrixBuild) link(g *guardsFound, x *matrixFile, l int) {
	m.name(g, x, l, "registration", false)
	if open := x.opens(l); open >= 0 {
		g.merge(m.arguments(x, open))
	}
}

// once looks at a place one time for each route. What leads back to a place that is
// still looked at finds nothing there.
func (m *matrixBuild) once(x *matrixFile, i int, what string, look func() guardsFound) guardsFound {
	p := matrixPlace{x, i, what}
	g, ok := m.seen[p]
	if ok || len(m.seen) >= matrixVisits || m.stop() {
		return g
	}
	m.seen[p] = g
	g = look()
	m.seen[p] = g
	return g
}

// arguments returns the guards among the arguments of a call.
func (m *matrixBuild) arguments(x *matrixFile, open int) guardsFound {
	if g, ok := x.argsSeen[open]; ok {
		return g
	}
	var g guardsFound
	for _, a := range x.argTokens(open) {
		m.names(&g, x, a[0], a[1], "router")
		for _, l := range x.chainAt(a[0]) { // jwt(...).unless({ path: ["/login"] })
			if from := x.opens(l); x.word(l) == "unless" && from >= 0 {
				var but matrixUnless
				for n := from + 1; n < min(x.after(from), from+matrixArgTokens); n++ {
					if x.word(n) == "path" && x.kind(n+1) == ':' {
						but.paths, but.sure = m.paths(x, [2]int{n + 2, x.valueEnd(n + 2)}, true)
						break
					}
				}
				x.unless[open] = but
				break
			}
		}
	}
	x.argsSeen[open] = g
	return g
}

// matrixUnless is what a guard leaves out. sure is false when there can be more.
type matrixUnless struct {
	paths []string
	sure  bool
}

// prefix returns the path that a router gets in a call. In the languages that are left
// out the routes have it already.
func (x *matrixFile) prefix(open int) string {
	if open < 0 {
		return ""
	}
	switch x.lang {
	case "go", "javascript", "typescript":
		if s := x.string(open + 1); strings.HasPrefix(s, "/") {
			return strings.TrimRight(s, "/*")
		}
		if x.js && x.word(open-1) == "register" { // fastify.register(plugin, { prefix: "/orders" })
			for _, a := range x.argTokens(open) {
				for n := a[0] + 1; x.kind(a[0]) == '{' && n < a[1] && n < open+matrixArgTokens; n++ {
					if x.word(n) == "prefix" && x.kind(n+1) == ':' {
						return strings.TrimRight(x.string(n+2), "/")
					} else if x.kind(n) == '{' {
						n = x.after(n) - 1
					}
				}
			}
		}
	case "python", "php":
		if w := x.word(open - 1); x.lang == "python" && (w == "path" || w == "re_path" || w == "url") { // of Django
			if x.word(open+1) == "r" {
				open++
			}
			if s := strings.Trim(x.string(open+1), "^/$"); s != "" {
				return "/" + s
			}
			return ""
		}
		for n := open + 1; n < int(x.t[open].match) && n < open+matrixArgTokens; n++ {
			if w := x.word(n); (w == "prefix" || w == "url_prefix") && x.kind(n+1) == '=' {
				return strings.TrimRight(x.string(n+2), "/")
			} else if x.kind(n) == '{' {
				n = x.after(n) - 1
			} else if x.string(n) == "prefix" && x.kind(n+2) == tokFat {
				return "/" + strings.Trim(x.string(n+3), "/")
			}
		}
	}
	return ""
}

// outside follows the brackets around i, and then the function around it to its callers.
func (m *matrixBuild) outside(x *matrixFile, i int, path string, depth int) guardsFound {
	var g guardsFound
	if i >= len(x.t) {
		return g
	}
	fn := m.around(x.f, int(x.t[i].start))
	for up := int(x.t[i].up); up >= 0 && (fn == nil || int(x.t[up].start) >= fn.body.Start); up = int(x.t[up].up) {
		callee := up - 1
		if x.kind(up) != '(' || x.kind(callee) != tokWord || notCalled[x.lang][x.word(callee)] {
			continue
		}
		args := x.argTokens(up)
		for _, a := range args {
			if i < a[0] || i >= a[1] {
				m.names(&g, x, a[0], a[1], "router")
			}
		}
		m.name(&g, x, callee, "router", false)
		g.mount = x.prefix(up)
		g.merge(m.context(x, callee, "", g.mount+path, depth+1))
		return g
	}
	var all []guardsFound
	if fn == nil {
		for _, in := range m.includes[x.f.Path][:min(len(m.includes[x.f.Path]), matrixPlaces)] {
			y := m.file(in.file.Path)
			all = append(all, m.context(y, y.tokenAt(in.at), "", path, depth+1))
		}
		return guardsInAll(all)
	}
	g.markPublic(fn.Name)
	for _, c := range m.callers(fn) {
		y := m.file(c.File)
		at := y.tokenAt(c.Pos.Start)
		for _, l := range y.chainAt(at) {
			if y.word(l) == c.Name {
				at = l
			}
		}
		all = append(all, m.context(y, at, matrixCalled, path, depth+1))
	}
	g.merge(guardsInAll(all))
	return g
}

// callers returns the places that call a function or hand it on, when they are few.
func (m *matrixBuild) callers(s *Symbol) []*Call {
	calls, ok := m.called[s.ID]
	if !ok {
		calls = slices.DeleteFunc(m.ix.CallsTo(s.ID), func(c *Call) bool { return len(c.Targets) != 1 || m.ix.File(c.File).Test })
		m.called[s.ID] = calls
	}
	if len(calls) > matrixCallers {
		m.cut = true
		return nil
	}
	return calls
}

// router returns what stands in front of all routes of the object with this name.
func (m *matrixBuild) router(x *matrixFile, name string, i int, path string, depth int) guardsFound {
	m.cut = m.cut || depth > matrixDepth
	if name == "" || depth > matrixDepth {
		return guardsFound{}
	}
	return m.once(x, i, name, func() guardsFound { return m.readRouter(x, name, i, path, depth) })
}

func (m *matrixBuild) readRouter(x *matrixFile, name string, i int, path string, depth int) guardsFound {
	var g guardsFound
	g.markPublic(name)
	fn := m.around(x.f, int(x.t[i].start))
	uses := x.uses[name]
	m.cut = m.cut || len(uses) > matrixUses || len(x.defs[name]) > matrixUses
	for _, u := range uses[:min(len(uses), matrixUses)] {
		// In Go and JavaScript it counts for the routes that follow. Two functions tell no order.
		inOrder := (x.js || x.lang == "go") && m.around(x.f, int(x.t[u].start)) == fn
		if (u < i || !inOrder) && m.covers(x, u, i, name) {
			g.merge(m.use(x, u, path))
		}
	}
	defined := -1
	defs := x.defs[name]
	for n := len(defs) - 1; n >= max(0, len(defs)-matrixUses) && defined < 0; n-- {
		if d := defs[n]; d < i && m.covers(x, d, i, name) || strings.Contains(name, ".") {
			defined = d
		}
	}
	if defined >= 0 {
		g.merge(m.value(x, defined+1, path, depth+1))
		path = g.mount + path
	} else if fn != nil {
		if k := slices.Index(fn.Params, strings.TrimPrefix(name, "$")); k >= 0 {
			var all []guardsFound
			for _, c := range m.callers(fn) {
				if y := m.file(c.File); k < len(c.Args) {
					all = append(all, m.value(y, y.tokenAt(c.Args[k].Start), path, depth+1))
				}
			}
			if len(all) == 0 && x.js { // a plugin that is registered
				all = append(all, m.mounts(x, fn.Name, i, path, depth+1))
			}
			g.merge(guardsInAll(all))
			return g
		}
	} else if im := m.imported(x, name); im != nil {
		if y := m.file(im.Target); y != nil && len(y.t) > 0 {
			g.merge(m.router(y, im.Name, len(y.t)-1, path, depth+1))
			return g
		}
	}
	if im := m.aliasOf(x, name); im == nil || im.Target != "" { // express of express.Router() is no router of this file
		g.merge(m.mounts(x, name, i, path, depth))
	}
	return g
}

// imported returns the import that a name of a file comes from.
func (m *matrixBuild) imported(x *matrixFile, name string) *Import {
	for n := range x.f.Imports {
		if im := &x.f.Imports[n]; im.Alias == name && im.Name != "" && im.Target != "" && x.lang != "go" {
			return im
		}
	}
	return nil
}

// use returns what a call such as router.use(auth) puts in front of the routes at path.
func (m *matrixBuild) use(x *matrixFile, u int, path string) guardsFound {
	var g guardsFound
	open := x.opens(u)
	if open >= 0 {
		under, sure, exact := []string{x.prefix(open)}, true, false
		if args := x.argTokens(open); (x.js || x.lang == "go") && len(args) > 1 {
			if x.js {
				under, sure = m.paths(x, args[0], true)
			}
			exact = strings.EqualFold(x.word(u), "all") && x.kind(args[0][0]) == tokQuote && !strings.Contains(x.string(args[0][0]), "*") // not what is below it
		}
		all := m.arguments(x, open)
		same := func(p string) bool { return matrixUnder(path, p) && matrixUnder(p, path) }
		switch but, ok := x.unless[open]; {
		case ok && len(all.guards) > 0 && (!but.sure || slices.ContainsFunc(but.paths, same)):
			g.some = all.guards[0].Name
		case len(under) == 0 && sure, slices.ContainsFunc(under, func(p string) bool {
			if front, ok := strings.CutSuffix(p, "*"); ok { // /api* is also /apis/x
				return strings.HasPrefix(path, front)
			}
			return p == "" || matrixUnder(path, p) && (!exact || same(p))
		}):
			return all
		case !sure && len(all.guards) > 0:
			g.some = all.guards[0].Name
		}
		return g
	}
	// @app.before_request, with the function below it.
	if n := m.r.symbolAt(x.f, x.t[u].start); n >= 0 && m.ix.Symbols[n].callable() && int(x.t[u].start) < m.ix.Symbols[n].body.Start {
		m.function(&g, int(n), "router")
	}
	return g
}

var (
	reMatrixPath = regexp.MustCompile(`(?i)(?:path|prefix|route|url|base|pattern)s?$`)
	reMatrixRest = regexp.MustCompile(`(?:/+(?:\*\w*|\{\*\w+\}|\(\.\*\))?)+$`) // /*, /*rest, /{*rest}, /(.*)
)

// paths returns the paths that the first argument of app.use names, none when it is a
// function like the others. sure is false when there can be more: a regular expression, or
// a name whose value is not in sight.
func (m *matrixBuild) paths(x *matrixFile, a [2]int, follow bool) (paths []string, sure bool) {
	i := a[0]
	switch k := x.kind(i); {
	case k == tokQuote:
		if s := x.string(i); strings.HasPrefix(s, "/") {
			return []string{reMatrixRest.ReplaceAllString(s, "")}, true
		}
	case k == '{', k == tokOther && x.text(i, i+1) == "/", x.word(i) == "new" && x.word(i+1) == "RegExp":
		return nil, false
	case k == '[':
		sure = true
		for _, e := range x.argTokens(i) {
			p, known := m.paths(x, e, follow)
			paths, sure = append(paths, p...), sure && known
		}
		return paths, sure
	case k == tokWord && a[1] == i+1:
		if y, d := m.definition(x, x.word(i), i); follow && y != nil {
			return m.paths(y, [2]int{d + 1, y.valueEnd(d + 1)}, false)
		}
		return nil, !reMatrixPath.MatchString(x.word(i))
	}
	return nil, true
}

// definition returns the = behind a name that a file gives a value once for all code, or
// in front of the token i, with its file. A name of another file is looked up there.
func (m *matrixBuild) definition(x *matrixFile, name string, i int) (*matrixFile, int) {
	defs := x.defs[name]
	for _, d := range slices.Backward(defs[max(0, len(defs)-matrixUses):]) {
		if d < i && m.covers(x, d, i, name) {
			return x, d
		}
	}
	if im := m.imported(x, name); im != nil && len(defs) == 0 {
		if y := m.file(im.Target); y != nil && len(y.defs[im.Name]) == 1 {
			return y, y.defs[im.Name][0]
		}
	}
	return nil, 0
}

// constant returns the = behind the name at i, or behind the member of a module there: mw.gate.
func (m *matrixBuild) constant(x *matrixFile, i int) (*matrixFile, int) {
	if x.kind(i-1) != tokMember {
		return m.definition(x, x.word(i), i)
	}
	if im := m.aliasOf(x, x.word(i-2)); im != nil && x.kind(i-3) != tokMember {
		if y := m.file(im.Target); y != nil {
			for _, name := range []string{x.word(i), "exports." + x.word(i), "module.exports." + x.word(i)} {
				if len(y.defs[name]) == 1 {
					return y, y.defs[name][0]
				}
			}
		}
	}
	return nil, 0
}

// value returns the guards of the router that the expression at i makes or names.
func (m *matrixBuild) value(x *matrixFile, i int, path string, depth int) guardsFound {
	var g guardsFound
	for w := x.word(i); w == "new" || w == "await" || w == "mut" || x.kind(i) == '&' || x.kind(i) == '*'; w = x.word(i) {
		i++
	}
	if x.kind(i) != tokWord {
		return g
	}
	links := x.chainAt(i)
	for _, l := range links {
		if open := x.opens(l); open >= 0 && !matrixVerbs[strings.ToLower(x.word(l))] {
			m.link(&g, x, l)
			g.mount += x.prefix(open)
		}
	}
	g.merge(m.router(x, x.rootOf(links), links[0], g.mount+path, depth))
	return g
}

// mounts returns what guards a router where it is handed to another one, in its own file
// and in those that import it.
func (m *matrixBuild) mounts(x *matrixFile, name string, i int, path string, depth int) guardsFound {
	if depth > matrixDepth {
		m.cut = true
		return guardsFound{}
	}
	fn := m.around(x.f, int(x.t[i].start))
	id := -1
	if fn != nil {
		id = -2 - fn.ID
	}
	return m.once(x, id, name, func() guardsFound { return m.readMounts(x, name, fn, path, depth) })
}

// sameName reports whether a name in the functions a and b is one variable: neither has
// one of its own that the other does not see. nil is the top of the file.
func (x *matrixFile) sameName(name string, a, b *Symbol) bool {
	if a == b || strings.ContainsAny(name, ". ") {
		return true
	}
	within := func(in, out *Symbol) bool { return in != nil && in.from >= out.from && in.to <= out.to }
	return (a == nil || within(b, a) || !x.local(name, a)) && (b == nil || within(a, b) || !x.local(name, b))
}

// local reports whether a function has a parameter, a receiver or a variable of the name.
func (x *matrixFile) local(name string, fn *Symbol) bool {
	key := matrixPlace{x, fn.ID, name}
	is, ok := x.locals[key]
	if !ok {
		is = slices.Contains(fn.Params, strings.TrimPrefix(name, "$")) || x.lang == "go" && x.word(x.tokenAt(int(fn.from))+2) == name ||
			slices.ContainsFunc(x.defs[name], func(d int) bool { at := int(x.t[d].start); return at >= fn.body.Start && at < fn.body.End })
		x.locals[key] = is
	}
	return is
}

func (m *matrixBuild) readMounts(x *matrixFile, name string, fn *Symbol, path string, depth int) guardsFound {
	var all []guardsFound
	var wrapped guardsFound
	look := func(y *matrixFile, name string, fn *Symbol) {
		n := 0
		for _, p := range y.passed[name] {
			if !y.sameName(name, fn, m.around(y.f, int(y.t[p].start))) {
				continue
			}
			if n++; n > matrixPlaces {
				m.cut = true
				break
			}
			callee := int(y.t[p].up) - 1
			if y.kind(callee+1) == '[' { // app.use("/a", [auth, router])
				callee = int(y.t[callee+1].up) - 1
			}
			if y.kind(callee) != tokWord || y.kind(callee+1) != '(' {
				continue
			}
			if matrixMount[strings.ToLower(y.word(callee))] {
				g := m.outside(y, p, path, depth+1)
				for _, l := range y.chainAt(p)[1:] {
					if matrixInFront[strings.ToLower(y.word(l))] {
						m.link(&g, y, l)
					}
				}
				all = append(all, g)
				continue
			}
			// h := logging(router), and return auth(router)
			start := y.chainAt(callee)[0]
			h := y.assigned(start)
			if h == "" && y.word(start-1) != "return" && strings.IndexByte("(,:", max(y.kind(start-1), 1)) < 0 {
				continue
			}
			g := m.outside(y, p, path, depth+1)
			switch {
			case h == name: // h = auth(h)
				wrapped.merge(g)
				continue
			case h != "" && !matrixOutcome[h]: // not of err := serve(router)
				g.merge(m.mounts(y, h, start, path, depth+1))
			}
			all = append(all, g)
		}
	}
	look(x, name, fn)
	if x.lang != "go" {
		for _, by := range m.importers[x.f.Path] {
			if len(all) > matrixPlaces {
				break
			}
			if by.name == name {
				look(m.file(by.file.Path), by.alias, nil)
			} else if by.name == "" {
				look(m.file(by.file.Path), by.alias, nil)
				look(m.file(by.file.Path), by.alias+"."+name, nil)
			}
		}
	}
	wrapped.merge(guardsInAll(all))
	return wrapped
}

// names adds the guards that are named in the tokens i to end. Functions that are
// written there are only looked at for a refusal.
func (m *matrixBuild) names(g *guardsFound, x *matrixFile, i, end int, way string) {
	aliases := x.lang == "php" || x.lang == "cpp"
	end = min(end, i+matrixArgTokens, len(x.t))
	for ; i < end; i++ {
		switch k := x.kind(i); {
		case k == '{' && x.lang != "ruby" && strings.IndexByte("(,:[=", x.kind(i-1)) < 0:
			body := Span{int(x.t[i].start), int(x.t[max(int(x.t[i].match), i)].end)}
			if kind := guardOf(x.refuses(body, "")); kind != "" {
				g.add(RouteGuard{Name: "(inline)", Kind: kind, Way: way, File: x.f.Path, Line: x.f.line(body.Start)})
			}
			i = x.after(i) - 1
		case k == tokQuote && aliases:
			if s := x.string(i); s != "" && !strings.ContainsAny(s, "/ ") { // auth:api, can:update,post
				s, _, _ = strings.Cut(s, ":")
				m.judge(g, x, i, matrixClip(s, 100), way, true)
			}
			i++
		case k == tokWord && x.lang != "cpp":
			if next := x.kind(i + 1); next == '=' || next == ':' && x.kind(i-1) != tokMember && x.lang != "php" { // the name of an option
				if w := x.word(i); next == '=' && (x.lang == "csharp" || x.lang == "java" || x.lang == "python" && !guardOptions[w]) || next == ':' && x.js && guardNoOptions[w] {
					for i += 2; i < end && x.kind(i) != ','; i++ {
						i = x.after(i) - 1
					}
				}
				continue
			}
			if w := x.word(i); x.lang == "csharp" && (w == "typeof" || w == "nameof") && x.opens(i) >= 0 && !reMatrixFilterType.MatchString(x.word(int(x.t[i].up)-1)) {
				i = x.after(x.opens(i)) - 1
				continue
			}
			if (x.kind(i+1) == tokMember || x.kind(i+1) == tokScope) && x.kind(i+2) == tokWord {
				continue // the last part counts
			}
			m.name(g, x, i, way, x.word(int(x.t[i].up)-1) == "Depends" || x.word(int(x.t[i].up)-1) == "Security")
		}
	}
}

// name adds the guard that the name at i is, if it is one.
func (m *matrixBuild) name(g *guardsFound, x *matrixFile, i int, way string, weak bool) {
	name := x.word(i)
	if x.lang == "php" && name == "class" && x.kind(i-1) == tokScope { // EnsureTokenIsValid::class
		i -= 2
		name = x.word(i)
		name = name[strings.LastIndexByte(name, '\\')+1:]
	}
	if len(name) > maxNameBytes || name == "" {
		return
	}
	if guardGeneric[strings.ToLower(name)] && (x.kind(i-1) == tokMember || x.kind(i-1) == tokScope) && x.kind(i-2) == tokWord {
		name = x.word(i-2) + "." + name
	}
	m.judge(g, x, i, strings.TrimLeft(name, "$@"), way, weak)
}

func (m *matrixBuild) judge(g *guardsFound, x *matrixFile, i int, name, way string, weak bool) {
	n := readGuardName(name)
	weak = weak && !slices.Contains(n.words, "session") // Depends(get_session) is the database
	if n.public {
		if g.public == "" {
			g.public = name
		}
		return
	}
	if n.nothing {
		return
	}
	g.signed = g.signed || reMatrixSign.MatchString(name)
	if kind := n.inFront(weak); kind != "" {
		if x.kind(i) == tokWord && n.vague(kind) && !m.checks(m.target(x, i)) {
			return
		}
		if kind == guardAuthorization && x.onlyLogin(i) {
			kind = guardAuthentication
		}
		if im := m.aliasOf(x, name); im != nil && im.Target != "" && m.ix.File(im.Target) != nil && len(m.ix.File(im.Target).Scan.Routes) > 0 && im.Name == "" {
			return // a router that is called auth
		}
		g.add(RouteGuard{Name: name, Kind: kind, Way: way, File: x.f.Path, Line: x.f.line(int(x.t[i].start))})
		return
	}
	// The name says nothing: the function may refuse requests all the same.
	if x.kind(i) == tokWord && !n.has(matrixAnswers) {
		if t := m.target(x, i); t >= 0 {
			if b := m.body(t, 0); b.denies != "" {
				g.add(RouteGuard{Name: name, Kind: b.denies, Way: way, File: x.f.Path, Line: x.f.line(int(x.t[i].start))})
			}
		} else if y, d := m.constant(x, i); y != nil && !m.follows {
			m.follows = true // const gate = [requireAuth, csrf]
			m.names(g, y, d+1, y.valueEnd(d+1), way)
			m.follows = false
		}
	}
}

// Attributes of C# that run the class that they name: [ServiceFilter(typeof(RequireLogin))].
var reMatrixFilterType = regexp.MustCompile(`(?i)auth|filter|permission|policy`)

var reMatrixLoginOnly = regexp.MustCompile(`^\(\s*(?:value\s*=\s*)?["'](?:is(?:Fully)?Authenticated\(\)|IS_AUTHENTICATED_\w+)["']\s*\)$`)

// onlyLogin reports whether an attribute that can ask for a role asks for none:
// [Authorize] and RequireAuthorization() of C#, @PreAuthorize("isAuthenticated()") of Spring.
func (x *matrixFile) onlyLogin(i int) bool {
	open := x.opens(i)
	switch w := x.word(i); {
	case x.lang == "csharp" && (w == "Authorize" || w == "RequireAuthorization"):
		return !slices.ContainsFunc(x.argTokens(open), func(a [2]int) bool { return x.word(a[0]) != "AuthenticationSchemes" })
	case x.lang == "java" && open >= 0:
		return reMatrixLoginOnly.MatchString(x.code[x.t[open].start:x.t[x.t[open].match].end])
	}
	return false
}

func (m *matrixBuild) aliasOf(x *matrixFile, name string) *Import {
	for _, n := range m.r.aliases[x.n][name] {
		return &x.f.Imports[n]
	}
	return nil
}

// checks reports whether a function refuses requests or has a guard that does, true for one
// that is not in the tree: nothing speaks against its name then.
func (m *matrixBuild) checks(id int) bool {
	f, span := m.ix.Body(id)
	if f == nil || span.End <= span.Start || m.checking > matrixDepth {
		return true
	}
	if s := m.ix.Symbols[id]; s.owner >= 0 && s.Name == constructorName(m.r.classes[s.owner]) { // the check is another method
		return true
	}
	is, ok := m.checked[id]
	if !ok {
		m.checked[id] = false // for functions that need each other
		m.checking++
		defer func() { m.checking-- }()
		x, s := m.file(f.Path), m.ix.Symbols[id]
		g, head := m.header(x, s, "decorator", 0)
		m.params(&g, x, s, head)
		b := m.body(id, 0)
		is = b.denies != "" || len(b.guards)+len(g.guards) > 0 || reGuardAsks.MatchString(x.code[span.Start:span.End])
		m.checked[id] = is
	}
	return is
}

// function adds a function that runs in front of routes: its name, or what it does.
func (m *matrixBuild) function(g *guardsFound, id int, way string) {
	s := m.ix.Symbols[id]
	own, _ := m.header(m.file(s.File), s, way, 0) // @login_required
	g.merge(own)
	n := readGuardName(s.Name)
	kind := n.inFront(false)
	if kind == "" || n.vague(kind) && !m.checks(id) {
		b := m.body(id, 0)
		if kind = b.denies; kind == "" && len(b.guards) > 0 {
			kind = b.guards[0].Kind
		}
	}
	if kind != "" {
		g.add(RouteGuard{Name: s.Name, Kind: kind, Way: way, File: s.File, Line: s.Line})
	}
}

// target returns the function that the name at token i means, -1 when that is not sure.
func (m *matrixBuild) target(x *matrixFile, i int) int {
	start := i
	for (x.kind(start-1) == tokMember || x.kind(start-1) == tokScope) && x.kind(start-2) == tokWord {
		start -= 2
	}
	if x.lang == "php" && x.word(i+2) == "class" && x.kind(i+1) == tokScope { // a class of middleware
		m.r.work = maxWork
		if class := m.r.findClass(x.n, x.word(i), 0); class >= 0 {
			if found := m.r.member(class, "handle", false); len(found) > 0 {
				return int(found[0])
			}
		}
		return -1
	}
	return m.call(x.f, x.t[start].start, x.t[i].start+1, x.word(i))
}

// call returns the only target of the first call or reference of this name between two
// offsets.
func (m *matrixBuild) call(f *FileInfo, from, to int32, name string) int {
	n, _ := slices.BinarySearchFunc(m.ix.Calls, int(from), func(c Call, at int) int {
		if d := strings.Compare(c.File, f.Path); d != 0 {
			return d
		}
		return c.Pos.Start - at
	})
	for ; n < len(m.ix.Calls) && m.ix.Calls[n].File == f.Path && m.ix.Calls[n].Pos.Start < int(to); n++ {
		if c := &m.ix.Calls[n]; (name == "" || c.Name == strings.TrimLeft(name, "$")) && len(c.Targets) == 1 && m.ix.Symbols[c.Targets[0]].callable() {
			return c.Targets[0]
		}
	}
	return -1
}

// refusals reports whether code answers itself that there is no login, and no right.
func (x *matrixFile) refusals(s Span) (login, right bool) {
	for _, at := range reGuardDenied.FindAllStringIndex(x.code[s.Start:s.End], matrixCalls) {
		from, to := s.Start+at[0], s.Start+at[1]
		before := x.code[max(from-100, s.Start):from]
		if reGuardCompared.MatchString(before) {
			continue
		}
		if c := x.code[from]; (c < '0' || c > '9') && !reGuardCode.MatchString(before) { // "forbidden path" with a 400
			behind := x.code[to:min(to+100, s.End)]
			if n := strings.IndexAny(behind, "\n;"); n >= 0 {
				behind = behind[:n]
			}
			if reGuardStatus.MatchString(before[strings.LastIndexAny(before, "\n;")+1:]) || reGuardStatus.MatchString(behind) {
				continue
			}
		}
		if reGuardLogin.MatchString(x.code[from:to]) {
			login = true
		} else {
			right = true
		}
	}
	return login || x.sendsToLogin(s), right
}

// refuses is refusals for a whole function: a 403 only counts when the code speaks of the
// one who asks. about are the words of its name and of its parameters.
func (x *matrixFile) refuses(s Span, about string) (login, right bool) {
	login, right = x.refusals(s)
	if who := reGuardWho; right {
		if reGuardFile.MatchString(about) {
			who, about = reGuardWhose, ""
		}
		right = who.MatchString(about) || who.MatchString(x.code[s.Start:s.End])
	}
	return login, right
}

// sendsToLogin reports whether code redirects to the login because nobody is logged in.
func (x *matrixFile) sendsToLogin(s Span) bool {
	for _, at := range reGuardRedirect.FindAllStringIndex(x.code[s.Start:s.End], matrixCalls) {
		if from := s.Start + at[0]; x.asksWho(x.condition(s.Start, from), Span{s.Start, from}) {
			return true
		}
	}
	return false
}

// condition returns the one that the code at an offset runs under, or that its else belongs
// to, "" when there is none behind start.
func (x *matrixFile) condition(start, at int) string {
	head := x.code[start:at]
	if x.lang == "python" || x.lang == "ruby" {
		n := strings.LastIndexByte(head, '\n') + 1
		if reGuardIf.MatchString(head[n:]) {
			return head[n:]
		}
		indent, other := matrixIndent(x.code, start+n), false
		for range matrixIfLines {
			if n == 0 {
				return ""
			}
			end := n - 1
			n = strings.LastIndexByte(head[:end], '\n') + 1
			line, in := strings.TrimSpace(head[n:end]), matrixIndent(x.code, start+n)
			switch {
			case in > indent, in == indent && !other:
			case reGuardIf.MatchString(line):
				return line
			default:
				indent, other = in, strings.HasPrefix(line, "else")
			}
		}
		return ""
	}
	if s := head[strings.LastIndexAny(head, ";{}")+1:]; reGuardIf.MatchString(s) { // if (x) return
		return s
	}
	for up, n := x.tokenAt(at), 0; up < len(x.t) && n < matrixIfLines; n++ {
		if up = int(x.t[up].up); up < 0 || int(x.t[up].start) < start {
			return ""
		}
		if x.kind(up) != '{' {
			continue
		}
		if x.word(up-1) == "else" && x.kind(up-2) == '}' {
			up = x.before(up - 2)
		}
		from := int(x.t[up].start)
		if x.kind(up-1) == ')' {
			from = int(x.t[x.before(up-1)].start)
		}
		if from = start + strings.LastIndexAny(x.code[start:max(from, start)], "\n{}") + 1; reGuardIf.MatchString(x.code[from:x.t[up].start]) {
			return x.code[from:x.t[up].start]
		}
		if x.word(up-1) != "try" {
			return ""
		}
	}
	return ""
}

// asksWho reports whether a condition is about the one who is logged in, and not about
// what somebody typed: a name in it counts for the value that it got in s.
func (x *matrixFile) asksWho(condition string, s Span) bool {
	switch {
	case condition == "" || reGuardLookup.MatchString(condition):
		return false
	case reGuardAsker.MatchString(condition):
		return true
	}
	for _, name := range reGuardWord.FindAllString(condition, 8) {
		defs := x.defs[name]
		if x.lang == "php" {
			defs = x.defs["$"+name]
		}
		for _, d := range slices.Backward(defs) {
			if at := int(x.t[d].start); at >= s.Start && at < s.End {
				value := x.code[at:min(at+200, s.End)]
				value, _, _ = strings.Cut(value, "\n")
				if reGuardAsker.MatchString(value) && !reGuardLookup.MatchString(value) {
					return true
				}
				break
			}
		}
	}
	return false
}

// denies returns the kind of guard that a branch with a refusal makes of its condition.
func (x *matrixFile) denies(s Span) string { return guardOf(x.refusals(s)) }

// guardOf returns the kind of guard that a refusal is.
func guardOf(login, right bool) string {
	switch {
	case login:
		return guardAuthentication
	case right:
		return guardAuthorization
	}
	return ""
}

// guardBody is what a function checks.
type guardBody struct {
	guardsFound
	login  bool        // it refuses because there is no login
	right  bool        // and because the login has no right
	denies string      // the kind of these two
	first  *RouteGuard // the first call that ends the function when it fails and has no known name
}

// Calls that end a handler when they fail and check no right.
var matrixNoCheck = words(`parse decode bind read unmarshal marshal scan get find load fetch query list select new open create make json atoi int str uuid to from
	len validate valid insert update delete save write send render encode copy close begin commit exec execute do run each map filter len max min format sprintf printf`)

// Words of functions that only answer for a check that is made elsewhere.
var matrixAnswers = words("error errors err fail failed failure respond response reply status exception")

// body returns the guards in a function, and below it in the functions it calls first.
func (m *matrixBuild) body(id, depth int) guardBody {
	key := [2]int{id, depth}
	if b, ok := m.bodies[key]; ok {
		return b
	}
	var b guardBody
	f, span := m.ix.Body(id)
	if f == nil || span.End <= span.Start {
		return b
	}
	m.bodies[key] = b // for functions that call each other
	x := m.file(f.Path)
	calls := m.ix.CallsFrom(id)
	helpers := 0
	for _, c := range calls[:min(len(calls), matrixCalls)] {
		if c.Kind != KindCall || c.Pos.Start < span.Start {
			continue
		}
		n := readGuardName(c.Name)
		b.signed = b.signed || reMatrixSign.MatchString(c.Name) || c.Name == "Equal" && c.Recv == "hmac"
		returns, denied, value := x.failure(c)
		guard := RouteGuard{Name: clip(c.Name, 100), Kind: n.inHandler(x.asksForRequest(c), x.aboutCaller(c), returns, denied), Way: "handler", File: f.Path, Line: c.Line}
		switch {
		case guard.Kind != "":
			b.add(guard)
		case returns && !value && b.first == nil && !n.nothing && len(n.words) > 0 && !matrixNoCheck[n.words[0]] && len(c.Targets) == 1:
			first := guard
			first.Kind = guardOther
			b.first = &first
		}
		// It may also answer 401 or 403 itself.
		refuses := guard.Kind == "" && len(n.words) > 0 && !n.has(matrixAnswers) && (returns || f.Lang != "go")
		if depth == 0 && helpers < matrixHelpers && c.Certainty == Exact && len(c.Targets) == 1 && c.Targets[0] != id && m.ix.Symbols[c.Targets[0]].callable() {
			helpers++
			h := m.body(c.Targets[0], 1)
			b.signed = b.signed || h.signed
			if refuses && (h.login || h.right && !guardActions[n.words[0]]) { // load_actor() that aborts with 401
				h.add(RouteGuard{Name: guard.Name, Kind: h.denies, File: f.Path, Line: c.Line})
			}
			for _, g := range h.guards {
				g.Way = "helper"
				b.add(g)
			}
		}
	}
	s := m.ix.Symbols[id]
	about := strings.Join(nameWords(s.Name), " ")
	for _, p := range s.Params {
		about += " " + strings.Join(nameWords(p), " ")
	}
	b.login, b.right = x.refuses(span, about)
	b.denies = guardOf(b.login, b.right)
	b.signed = b.signed || x.comparesSignature(span)
	m.bodies[key] = b
	return b
}

// comparesSignature reports whether code reads a header with a signature and compares it.
func (x *matrixFile) comparesSignature(s Span) bool {
	code := x.code[s.Start:s.End]
	same := func(text, name string) bool {
		for _, p := range reMatrixSame.FindAllStringSubmatch(text, matrixCalls) {
			for i, side := range p[1:] {
				if other := strings.ToLower(p[2-i]); side == name && other != "null" && other != "nil" && other != "none" && other != "undefined" {
					return true
				}
			}
		}
		return slices.ContainsFunc(reMatrixEqual.FindAllString(text, matrixCalls), func(call string) bool { return guardHasName(call, name) })
	}
	for _, at := range reMatrixSignRead.FindAllStringSubmatchIndex(code, matrixCalls) {
		line := code[at[0]:at[1]]
		if at[2] < 0 || !strings.Contains(line, "=") {
			line = code[strings.LastIndexAny(code[:at[0]], "\n;")+1 : at[1]]
			if strings.Contains(line, "==") || strings.Contains(line, "!=") || reMatrixEqual.MatchString(line) {
				return true
			}
		} else if same(code[at[1]:min(at[1]+matrixSigned, len(code))], code[at[2]:at[3]]) {
			return true
		}
	}
	return false
}

var (
	reGuardCaller = regexp.MustCompile(`(?i)(?:user|principal|session|identity|claims|account|headers?|cookies?|authorization|request|req|ctx|context)\b|^[&*$]*(?:u|r|c)$`)
	reGuardTyped  = regexp.MustCompile(`(?i)\b(?:body|query|params?|form|input|json)\b`)
)

// aboutCaller reports whether a call gets the request or the user who makes it, and not
// only a value that was sent.
func (x *matrixFile) aboutCaller(c *Call) bool {
	return slices.ContainsFunc(c.Args, func(a Span) bool {
		text := x.src[a.Start:a.End]
		return reGuardCaller.MatchString(text) && !reGuardTyped.MatchString(text)
	})
}

// asksForRequest reports whether a call only gets the request: user(req) and not user(id).
func (x *matrixFile) asksForRequest(c *Call) bool {
	for _, a := range c.Args {
		switch strings.ToLower(strings.TrimLeft(x.src[a.Start:a.End], "$&*")) {
		case "r", "c", "w", "req", "res", "request", "response", "ctx", "context", "headers", "event", "r.context()", "c.request", "request.headers", "req.headers", "authoptions":
		default:
			return false
		}
	}
	return true
}

var (
	reGuardIf     = regexp.MustCompile(`\b(?:if|unless|elif|elsif|guard|while)\b`)
	reGuardNextIf = regexp.MustCompile(`^[\s;]*(?:if|unless|guard|match)\b[^\n{]*`)
	reGuardSet    = regexp.MustCompile(`([\w$@, .()]+?)\s*:?=\s*(?:await\s+|\(\s*)*(?:[\w$.:@\\]|->)*$`)
	reGuardOr     = regexp.MustCompile(`^[\s)]*(?:\|\||\?\?|or\b)[^\n]*`)
	reGuardTry    = regexp.MustCompile(`^(?:\.await)?\s*(?:\.\w+\([^()\n]*\)\s*)?\?`) // Rust
	reGuardWord   = regexp.MustCompile(`[A-Za-z_]\w*`)
)

// Names for the outcome of a check, and what stands in front of them.
var matrixOutcome = words("err error e ok allowed denied valid passed res result ret response resp reply let const var auto bool int final mut _")

// failure reports whether a function ends when a call in it fails, and whether it then
// refuses the request. value: it also uses what the call returns, as one that loads
// something does.
func (x *matrixFile) failure(c *Call) (returns, denied, value bool) {
	const window = 400
	line := strings.LastIndexAny(x.src[max(0, c.Pos.Start-window):c.Pos.Start], "\n{}")
	head := x.src[max(0, c.Pos.Start-window)+line+1 : c.Pos.Start]
	if x.lang != "go" {
		head = head[strings.LastIndexByte(head, ';')+1:]
	}
	end := min(c.Pos.End, len(x.src))
	judge := func(s Span) (bool, bool) {
		denied := x.denies(s) != ""
		return denied || reGuardLeaves.MatchString(x.src[s.Start:s.End]), denied
	}
	if at := reGuardIf.FindStringIndex(head); at != nil {
		if (x.lang == "ruby" || x.lang == "python") && reGuardLeaves.MatchString(head[:at[0]]) { // return unless admin?
			returns, denied = judge(Span{c.Pos.Start - len(head), end})
			return returns && guardFails(head, ""), denied, false
		}
		to := x.branch(end)
		returns, denied = judge(to)
		return denied || returns && guardFails(head[at[0]:], x.src[end:min(end+window, to.End)]), denied, false
	}
	for up, n := x.tokenAt(c.Pos.Start), 0; n < maxSteps; n++ { // if ( over several lines
		if up >= len(x.t) || x.t[up].up < 0 {
			break
		}
		up = int(x.t[up].up)
		if x.kind(up) == '(' && (x.word(up-1) == "if" || x.word(up-1) == "elseif") {
			closes := int(x.t[max(int(x.t[up].match), up)].end)
			returns, denied = judge(x.branch(closes))
			return denied || returns && guardFails(x.src[x.t[up].start:c.Pos.Start], x.src[min(end, closes):closes]), denied, false
		}
	}
	rest := x.src[end:min(end+window, len(x.src))]
	set := reGuardSet.FindStringSubmatch(head)
	if set != nil {
		for _, name := range reGuardWord.FindAllString(set[1], 8) {
			value = value || !matrixOutcome[strings.ToLower(name)]
		}
	}
	if x.lang == "rust" && reGuardTry.MatchString(rest) {
		return true, false, value
	}
	if at := reGuardOr.FindStringIndex(rest); at != nil { // current_user or abort(401)
		returns, denied = judge(Span{end, end + at[1]})
		return returns, denied, value
	}
	if set == nil {
		return false, false, false
	}
	next := reGuardNextIf.FindStringIndex(strings.TrimLeft(rest, ")"))
	if next == nil {
		return false, false, value
	}
	start := end + len(rest) - len(strings.TrimLeft(rest, ")"))
	test := x.src[start : start+next[1]]
	for _, name := range reGuardWord.FindAllString(set[1], 8) {
		if guardHasName(test, name) {
			returns, denied = judge(x.branch(start + next[1]))
			return denied || returns && guardFails(test, ""), denied, value
		}
	}
	return false, false, value
}

var reGuardFails = regexp.MustCompile(`!|\bnot\b|\bunless\b|\bguard\b|\belse\b|[=!]=|\bis\b|\berr\w*\b|\?\.`)

// guardFails reports whether a condition around a call is true when the check fails: the
// text in front of the call, and the one between it and the branch. In
// if isAdmin(u) { return all } it is not.
func guardFails(before, behind string) bool {
	behind, _, _ = strings.Cut(behind, "{")
	return reGuardFails.MatchString(before) || reGuardFails.MatchString(behind)
}

// guardHasName reports whether a text has a name as a whole word.
func guardHasName(text, name string) bool {
	for i := 0; ; {
		n := strings.Index(text[i:], name)
		if n < 0 {
			return false
		}
		n += i
		if i = n + len(name); (n == 0 || !isWordByte(text[n-1])) && (i == len(text) || !isWordByte(text[i])) {
			return true
		}
	}
}

// branch returns the code that runs when the condition that ends at an offset is true.
func (x *matrixFile) branch(at int) Span {
	at = min(at, len(x.src))
	if x.lang == "python" || x.lang == "ruby" {
		line := x.f.line(max(at-1, 0))
		indent := matrixIndent(x.src, int(x.f.offset(line)))
		to := line + 1
		for ; to <= line+6 && to <= len(x.f.lines) && matrixIndent(x.src, int(x.f.offset(to))) > indent; to++ {
		}
		return Span{at, max(at, min(int(x.f.offset(to)), len(x.src)))}
	}
	for i := x.tokenAt(at); i < len(x.t) && i < x.tokenAt(at)+60; i++ {
		switch x.kind(i) {
		case '(', '[':
			i = x.after(i) - 1
		case ';':
			if x.lang != "go" {
				return Span{at, int(x.t[i].end)}
			}
		case '}':
			return Span{at, int(x.t[i].start)}
		case '{':
			return Span{at, int(x.t[max(int(x.t[i].match), i)].end)}
		}
		if x.js && i > x.tokenAt(at) && x.t[i].first && x.kind(i) != ')' && x.kind(i-1) != ')' { // no semicolon
			return Span{at, int(x.t[i].start)}
		}
	}
	return Span{at, at}
}

// matrixIndent returns the column of the first character of a line, a large one for an
// empty line.
func matrixIndent(src string, at int) int {
	for i := at; i < len(src) && src[i] != '\n'; i++ {
		if src[i] != ' ' && src[i] != '\t' && src[i] != '\r' {
			return i - at
		}
	}
	return 1 << 20
}
