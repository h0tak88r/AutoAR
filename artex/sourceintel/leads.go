package sourceintel

import (
	"cmp"
	"maps"
	"path"
	"regexp"
	"slices"
	"strings"
)

// LeadMissingGuard is the kind of a lead about a route without the login or role
// check that most routes of its file have.
const LeadMissingGuard = "missing_guard"

// leadKinds are the kinds worth a lead, the most severe first.
var leadKinds = []string{
	SinkRCE, SinkDeserialization, SinkSSTI, SinkSQLi, SinkPathTraversal, SinkSSRF, SinkXSS, SinkOpenRedirect, LeadMissingGuard,
}

// Lead is a route of the source that reaches a dangerous call, or that lacks the
// guard of its neighbours. Nothing was observed: it says what to confirm on the
// running application, and where to read first.
type Lead struct {
	Kind   string // a sink kind, or LeadMissingGuard
	Method string // "GET", "GET,POST" or "ANY"
	Path   string
	// Router is what the path is likely mounted under, when it has no word of its
	// own: orders for /:id in routes/orders.js.
	Router   string
	Param    string // the request parameter that reaches the call, "" when unknown
	File     string // of the call, or of the route without a guard
	Line     int
	AuthHint string
	// Unsure: the source does not tie the call to the route by a name of its own. It is
	// in a file that declares this path only, right under the route in a document that
	// names no function, or in a function of another file that only shares the name of
	// the handler.
	Unsure bool
}

// CompareLeads puts the lead to confirm first in front: the ones whose call is in
// the handler, then those with a known parameter, then the most severe.
func CompareLeads(a, b Lead) int {
	rank := func(l Lead) int {
		n := 0
		if l.Param == "" {
			n++
		}
		if l.Unsure {
			n += 2
		}
		if l.Kind == LeadMissingGuard {
			n += 4
		}
		return n
	}
	return cmp.Or(
		cmp.Compare(rank(a), rank(b)),
		cmp.Compare(slices.Index(leadKinds, a.Kind), slices.Index(leadKinds, b.Kind)),
		cmp.Compare(a.Router, b.Router), cmp.Compare(a.Path, b.Path), cmp.Compare(a.Method, b.Method),
		cmp.Compare(a.File, b.File), cmp.Compare(a.Line, b.Line),
	)
}

// Leads links the sinks of the application's own source to the routes that reach
// them, at most one lead per kind, route and parameter. A sink that no route is known
// for gives none.
func (s *Surface) Leads() []Lead {
	x := newLeadIndex(s)
	var all []Lead
	for _, sk := range s.Sinks {
		if !slices.Contains(leadKinds, sk.Kind) || sk.seen.text || !x.own(sk.File) || inBrowser(sk) {
			continue
		}
		routes, unsure := x.routesOf(sk)
		if len(routes) == 0 && path.Ext(sk.File) == ".php" && sk.Function == "" && sk.Param != "" {
			routes = []leadRoute{{SourceRoute: SourceRoute{Method: "ANY", Path: pagePath(sk.File), AuthHint: AuthHintUnknown}}}
		}
		for _, r := range fewPaths(routes) {
			if sk.seen.body && !takesBody(r) && slices.ContainsFunc(routes, func(o leadRoute) bool { return o.Path == r.Path && takesBody(o) }) {
				continue
			}
			all = append(all, Lead{Kind: sk.Kind, Method: methodOf(r, sk), Path: r.Path, Router: r.router, Param: sk.Param, File: sk.File, Line: sk.Line, AuthHint: r.AuthHint, Unsure: unsure})
		}
	}
	for _, r := range x.unguarded() {
		all = append(all, Lead{Kind: LeadMissingGuard, Method: r.Method, Path: r.Path, Router: r.router, File: r.File, Line: r.Line, AuthHint: r.AuthHint})
	}
	slices.SortStableFunc(all, CompareLeads)
	var leads []Lead
	first := map[[4]string]int{}
	for _, l := range all {
		k := [4]string{l.Kind, l.Router, l.Path, l.Param}
		i, ok := first[k]
		if !ok {
			first[k] = len(leads)
			leads = append(leads, l)
			continue
		}
		leads[i].Method = joinMethods(leads[i].Method, l.Method)
		if leads[i].AuthHint != l.AuthHint {
			leads[i].AuthHint = AuthHintUnknown
		}
	}
	return leads
}

func takesBody(r leadRoute) bool {
	return r.Method == "POST" || r.Method == "PUT" || r.Method == "PATCH"
}

// Paths returns the paths that the files that keep accepts serve: their routes, each
// after its router, and the place of the PHP scripts when none declares a route.
func (s *Surface) Paths(keep func(file string) bool) []string {
	paths := map[string]bool{}
	php := false
	for file, routes := range newLeadIndex(s).byFile {
		if !keep(file) {
			continue
		}
		php = php || path.Ext(file) == ".php"
		for _, r := range routes {
			paths[path.Join("/", r.router, r.Path)] = true
		}
	}
	for _, f := range s.Files {
		if !php && path.Ext(f.File) == ".php" && keep(f.File) {
			paths[pagePath(f.File)] = true
		}
	}
	return slices.Sorted(maps.Keys(paths))
}

func joinMethods(a, b string) string {
	if a == "ANY" || b == "ANY" {
		return "ANY"
	}
	methods := strings.Split(a, ",")
	for _, m := range strings.Split(b, ",") {
		if !slices.Contains(methods, m) {
			methods = append(methods, m)
		}
	}
	return strings.Join(methods, ",")
}

// methodOf returns the method a route answers for a sink. The one of a class view is
// the name of the function.
func methodOf(r leadRoute, sk SourceSink) string {
	method := r.Method
	if owner, name := splitFunction(sk.Function); method == "ANY" && owner != "" && r.handler.name == owner {
		method = normalizeHTTPMethod(name)
	}
	if method == "ANY" && sk.seen.body {
		return "POST"
	}
	return method
}

// inBrowser reports whether a script sink may just as well run in the browser, where
// a fetch is no server-side request and eval no command. A request parameter in it
// says that it does not.
func inBrowser(sk SourceSink) bool {
	switch languageForExt(path.Ext(sk.File)) {
	case "javascript", "typescript":
		return sk.Param == "" && (sk.Kind == SinkSSRF || sk.Kind == SinkRCE && !strings.Contains(sk.Snippet, "exec"))
	}
	return false
}

// handler is what the declaration of a route says about its function.
type handler struct {
	owner, name string // owner is the object, module or class in front of the name
	inline      bool   // written in the declaration; name is then the method and path
}

var (
	reActionRef  = regexp.MustCompile(`(\w+)@(\w+)`)
	reQuotedRef  = regexp.MustCompile(`^["'](\w+)["']`)
	reHandlerRef = regexp.MustCompile(`(?:([A-Za-z_$][\w$]*)\.)?([A-Za-z_$][\w$]*)$`)
	// A part of a path that is no parameter.
	rePathWord = regexp.MustCompile(`/[^/:{}<>()\[\]*]+(?:/|$)`)
)

func handlerOf(r SourceRoute) handler {
	h, _, _ := strings.Cut(strings.TrimSpace(r.Handler), ".bind(")
	if controller, action, ok := strings.Cut(h, "@"); ok && path.Ext(r.File) == ".rb" {
		return handler{owner: railsClass(controller), name: action}
	}
	if m := reActionRef.FindStringSubmatch(h); m != nil {
		return handler{owner: m[1], name: m[2]}
	}
	if m := reQuotedRef.FindStringSubmatch(h); m != nil {
		return handler{name: m[1]}
	}
	if h == "" || h == "inline" || strings.Contains(h, "{") || strings.Contains(h, "=>") || strings.HasPrefix(h, "func(") || strings.HasPrefix(h, "function") {
		return handler{name: BoundSnippet(r.Method+" "+r.Path, maxFunctionName), inline: true}
	}
	// A class stands for its methods. A wrapper leaves what it wraps at the end.
	h = strings.TrimSuffix(strings.TrimSuffix(strings.TrimRight(h, "()"), ".as_view"), "::class")
	if m := reHandlerRef.FindStringSubmatch(h); m != nil {
		return handler{owner: m[1], name: m[2]}
	}
	return handler{}
}

// leadRoute is a route with what its declaration says about its handler.
type leadRoute struct {
	SourceRoute
	handler handler
	router  string // see Lead.Router
}

// Names of files and directories that say nothing about what is in them.
var commonFiles = map[string]bool{
	"": true, ".": true, "/": true, "index": true, "__init__": true, "main": true, "app": true, "server": true, "src": true, "lib": true, "api": true,
	"route": true, "routes": true, "router": true, "routers": true, "controller": true, "controllers": true, "handler": true, "handlers": true,
	"view": true, "views": true, "urls": true, "endpoints": true, "http": true, "web": true, "www": true, "public": true,
}

// Files that start an application, and what it is called there.
var (
	entryFiles = map[string]bool{"app": true, "main": true, "server": true}
	appObjects = map[string]bool{"app": true, "application": true, "server": true, "http": true, "mux": true}
)

// routerOf names the router of a path without a word of its own after the file that
// declares it, or after its directory. A route of the application itself has none,
// and in Java the class holds the whole path.
func routerOf(r SourceRoute) string {
	file, ok := splitMapSource(r.File)
	if !ok {
		file = r.File
	}
	name, _, _ := strings.Cut(path.Base(file), ".")
	ext := path.Ext(file)
	if r.seen.whole || rePathWord.MatchString(r.Path) || entryFiles[strings.ToLower(name)] || ext == ".java" || ext == ".cs" && (name == "Program" || name == "Startup") ||
		strings.HasSuffix("/"+file, "/config/routes.rb") { // the routes of all of Rails
		return ""
	}
	if ext == ".cs" {
		name = strings.TrimSuffix(name, "Endpoints") // MapGroup("/orders").MapOrdersEndpoints()
	}
	if commonFiles[strings.ToLower(name)] || ext == ".rs" && name == "mod" {
		name = path.Base(path.Dir(file))
	}
	if commonFiles[strings.ToLower(name)] {
		return ""
	}
	return name
}

// leadIndex finds the routes of a sink.
type leadIndex struct {
	own       func(file string) bool // whether a file is the application's own source
	byFile    map[string][]leadRoute
	byHandler map[string][]leadRoute
	files     map[string]map[string]bool // function -> files with a sink in it
	functions bool                       // the functions of the sinks are known
}

func newLeadIndex(s *Surface) *leadIndex {
	known := map[string]bool{}
	for _, f := range s.Files {
		known[f.File] = true
	}
	x := &leadIndex{
		byFile: map[string][]leadRoute{}, byHandler: map[string][]leadRoute{}, files: map[string]map[string]bool{},
		functions: len(known) > 0, // a document says nothing about its files, and old ones name no function
	}
	x.own = func(file string) bool {
		if source, ok := splitMapSource(file); ok {
			return firstPartyPath(source)
		}
		return known[file] || len(known) == 0 && firstPartyPath(file)
	}
	for _, r := range s.Routes {
		if r.seen.text || !x.own(r.File) {
			continue
		}
		lr := leadRoute{r, handlerOf(r), routerOf(r)}
		x.byFile[r.File] = append(x.byFile[r.File], lr)
		if name := lr.handler.name; name != "" && !lr.handler.inline {
			x.byHandler[name] = append(x.byHandler[name], lr)
		}
	}
	for _, sk := range s.Sinks {
		if _, name := splitFunction(sk.Function); name != "" {
			x.functions = true
			if x.files[name] == nil {
				x.files[name] = map[string]bool{}
			}
			x.files[name][sk.File] = true
		}
	}
	return x
}

// splitFunction splits Class.method. The name of a handler written in place, as in
// "GET /v1.0/users", has no class.
func splitFunction(function string) (owner, name string) {
	if i := strings.LastIndexByte(function, '.'); i >= 0 && !strings.Contains(function, " ") {
		return function[:i], function[i+1:]
	}
	return "", function
}

// routesOf returns the routes that reach a sink, see Lead.Unsure.
func (x *leadIndex) routesOf(sk SourceSink) (routes []leadRoute, unsure bool) {
	local := x.byFile[sk.File]
	if owner, name := splitFunction(sk.Function); name != "" {
		routes = keepRoutes(local, func(r leadRoute) bool { return r.seen.at > 0 && r.seen.at == sk.seen.at })
		if len(routes) > 0 {
			return routes, false
		}
		routes, sure := named(keepRoutes(local, func(r leadRoute) bool {
			return r.seen.at == 0 && (r.handler.name == name || r.handler.name == owner && owner != "")
		}), owner, sk.File)
		if n := countPaths(routes); n > 1 && !sure && slices.ContainsFunc(routes, func(r leadRoute) bool { return r.handler != routes[0].handler }) {
			return nil, false
		} else if n > 0 {
			return routes, false
		}
		if routes, sure = x.elsewhere(owner, name, sk.File); len(routes) > 0 {
			return routes, !sure
		}
	}
	if countPaths(local) == 1 {
		return local, true
	}
	if !x.functions {
		return routesAbove(local, sk), true
	}
	return nil, false
}

func keepRoutes(routes []leadRoute, keep func(r leadRoute) bool) []leadRoute {
	var out []leadRoute
	for _, r := range routes {
		if keep(r) {
			out = append(out, r)
		}
	}
	return out
}

const maxPathsPerCall = 3

// fewPaths returns the routes of the first maxPathsPerCall paths: a flaw that many
// routes reach is confirmed on some of them.
func fewPaths(routes []leadRoute) []leadRoute {
	paths := map[[2]string]bool{}
	return keepRoutes(routes, func(r leadRoute) bool {
		k := [2]string{r.router, r.Path}
		if len(paths) < maxPathsPerCall {
			paths[k] = true
		}
		return paths[k]
	})
}

func countPaths(routes []leadRoute) int {
	paths := map[[2]string]bool{}
	for _, r := range routes {
		paths[[2]string{r.router, r.Path}] = true
	}
	return len(paths)
}

// Names that say nothing about which function a route in another file means.
var commonHandlers = map[string]bool{
	"handler": true, "handle": true, "route": true, "index": true, "main": true, "run": true, "execute": true, "process": true,
	"get": true, "post": true, "put": true, "patch": true, "delete": true, "GET": true, "POST": true, "PUT": true, "PATCH": true, "DELETE": true,
}

// elsewhere finds the routes of a function that other files declare. Several
// functions can have its name: what stands in front of the handler and then the
// directory choose between the routes, and in doubt there are none. sure is false
// when the names did not settle it.
func (x *leadIndex) elsewhere(owner, name, file string) (routes []leadRoute, sure bool) {
	if controller := railsControllerOf(file); controller != "" { // Rails finds it by its path
		return keepRoutes(x.byHandler[name], func(r leadRoute) bool { return r.Handler == controller+"@"+name }), true
	}
	routes = slices.Clone(x.byHandler[name])
	if owner != "" {
		routes = append(routes, x.byHandler[owner]...)
	}
	routes, sure = named(keepRoutes(routes, func(r leadRoute) bool { return r.File != file && r.seen.at == 0 }), owner, file)
	if beside := keepRoutes(routes, func(r leadRoute) bool { return path.Dir(r.File) == path.Dir(file) }); len(beside) > 0 {
		routes = beside
	}
	if !sure && (countPaths(routes) > 1 || commonHandlers[name] || len(x.files[name]) > 1) {
		return nil, false
	}
	return routes, sure
}

// named keeps the routes whose handler names the class of a function, else those that
// name its file or directory. When none does it returns all of them, and false.
func named(routes []leadRoute, owner, file string) ([]leadRoute, bool) {
	some := keepRoutes(routes, func(r leadRoute) bool {
		if owner == "" { // no class: a name alone means the function of this file
			return r.handler.owner == "" && !r.handler.inline && r.File == file
		}
		return r.handler.name == owner || refersTo(r.handler.owner, owner)
	})
	if len(some) == 0 {
		base := path.Base(file)
		first, _, _ := strings.Cut(base, ".")
		some = keepRoutes(routes, func(r leadRoute) bool {
			return refersTo(r.handler.owner, first, strings.TrimSuffix(base, path.Ext(base)), path.Base(path.Dir(file)))
		})
	}
	if len(some) == 0 {
		return routes, false
	}
	return some, true
}

// refersTo reports whether what stands in front of a handler can be the class, the
// file or the directory of one of these names.
func refersTo(ref string, names ...string) bool {
	return ref != "" && slices.ContainsFunc(names, func(s string) bool { return plainName(s) == plainName(ref) })
}

var nameSeparators = strings.NewReplacer("_", "", "-", "", ".", "")

// plainName writes users, UserHandler and usersController in one way.
func plainName(s string) string {
	s = strings.ToLower(nameSeparators.Replace(s))
	short := strings.TrimSuffix(s, "s")
	for _, end := range []string{"controller", "handler", "resource", "service", "view", "api"} {
		if cut, ok := strings.CutSuffix(short, end); ok {
			short = strings.TrimSuffix(cut, "s")
			break
		}
	}
	return cmp.Or(short, s) // a class can be called Handler
}

// routesAbove returns the routes declared last before a sink, when their handler is
// written right there.
func routesAbove(local []leadRoute, sk SourceSink) []leadRoute {
	line := 0
	for _, r := range local {
		ext := path.Ext(r.File)
		if r.Line <= sk.Line && r.Line > line && (ext == ".py" || ext == ".java" || r.handler.inline) {
			line = r.Line
		}
	}
	return keepRoutes(local, func(r leadRoute) bool { return line > 0 && r.Line == line })
}

// unguarded returns the routes to an object or to a sensitive place that show no
// login or role check, in a file where most routes that are not public do.
func (x *leadIndex) unguarded() []leadRoute {
	var out []leadRoute
	for _, routes := range x.byFile {
		guarded := keepRoutes(routes, func(r leadRoute) bool { return r.AuthHint == AuthHintProtected })
		open := keepRoutes(routes, func(r leadRoute) bool { return r.AuthHint == AuthHintUnknown })
		if len(guarded) <= len(open) {
			continue
		}
		out = append(out, keepRoutes(open, func(r leadRoute) bool {
			return slices.Contains(r.RiskHints, "authn_authz") || slices.Contains(r.RiskHints, "idor_bola")
		})...)
	}
	return out
}

var webRoots = map[string]bool{
	"html": true, "htdocs": true, "public": true, "public_html": true, "web": true, "webroot": true, "www": true, "wwwroot": true, "docroot": true,
}

// pagePath returns the path a server serves a script at: from the web root when the
// source names one.
func pagePath(file string) string {
	parts := strings.Split(file, "/")
	for i := len(parts) - 2; i >= 0; i-- {
		if webRoots[strings.ToLower(parts[i])] {
			parts = parts[i+1:]
			break
		}
	}
	return "/" + strings.Join(parts, "/")
}
