package codegraph

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/Autumn-27/artex/sourceintel"
)

// InvariantSchema names the contract of MatrixResult.
const InvariantSchema = "artex.code_invariant.v1"

const (
	defaultInvariants = 20
	maxInvariants     = 50
	maxMatrixRoutes   = 5000
	maxMatrixGroups   = 30
	maxUnguarded      = 30
	maxMatrixNotes    = 20
	maxMatrixSegments = 8 // of a path, for groups
	maxMatrixBytes    = 24000

	// A guard is a rule of a group when three of four routes have it, and at least three.
	minMatrixRoutes = 4
	minMatrixHolds  = 3
	maxOutliers     = 5
)

// MatrixQuery asks for the guards in front of the routes. Under is the beginning of a
// file path or, with a slash in front, of the path of a route.
type MatrixQuery struct {
	Under string
	Limit int  // invariants, default 20, at most 50
	All   bool // every invariant, however long the result gets: for a caller that keeps them
}

// MatrixRoute is a route with the guards that were seen in front of it.
type MatrixRoute struct {
	Method string `json:"method"`
	Path   string `json:"path"`            // as it is declared
	Mount  string `json:"mount,omitempty"` // path of the router that has the route, where that was found
	// Handler is the function, or what the declaration says when that is not found.
	Handler string       `json:"handler,omitempty"`
	Unknown bool         `json:"handler_unknown,omitempty"`
	File    string       `json:"file"`
	Line    int          `json:"line"`
	Guards  []RouteGuard `json:"guards,omitempty"`
}

// MatrixOutlier is a route without a guard that its neighbours have.
type MatrixOutlier struct {
	ID string `json:"id"` // of group, kind of guard and route
	MatrixRoute
	Explained  string `json:"explained,omitempty"` // what accounts for the difference
	Confidence string `json:"confidence"`          // high, medium, low
	Reason     string `json:"reason"`
}

// Invariant is a guard that nearly all routes of a group have. It is a lead for a
// reviewer: the check may stand at a place that was not read.
type Invariant struct {
	ID         string          `json:"id"` // of group and kind of guard
	Group      string          `json:"group"`
	Guard      []string        `json:"guard"` // names that count as one, the most frequent first
	Kind       string          `json:"kind"`
	Holds      int             `json:"holds"` // of so many routes. Those with an explanation do not count
	Of         int             `json:"of"`
	Confidence string          `json:"confidence"` // of the first outlier
	Outliers   []MatrixOutlier `json:"outliers"`
	Examples   []MatrixRoute   `json:"examples"`                  // that have the guard
	Explained  int             `json:"explained_total,omitempty"` // routes without it that have an explanation, at most five are among the outliers
}

// MatrixGroup is a set of routes with their guards.
type MatrixGroup struct {
	Key    string       `json:"key"`
	Routes int          `json:"routes"`
	Guards []GuardCount `json:"guards,omitempty"` // the most frequent ones
}

// GuardCount tells how many routes have a guard.
type GuardCount struct {
	Name   string `json:"name"`
	Kind   string `json:"kind"`
	Routes int    `json:"routes"`
}

// MatrixResult is the matrix of routes and guards.
type MatrixResult struct {
	Schema          string        `json:"schema"`
	RoutesTotal     int           `json:"routes_total"`
	GroupsTotal     int           `json:"groups_total"`
	Groups          []MatrixGroup `json:"groups"` // the largest ones
	InvariantsTotal int           `json:"invariants_total"`
	Invariants      []Invariant   `json:"invariants"`
	UnguardedTotal  int           `json:"unguarded_total"`
	Unguarded       []MatrixRoute `json:"unguarded_routes"` // that write or name an object, in an application that has guards
	Notes           []string      `json:"notes,omitempty"`
	Truncated       []string      `json:"truncated,omitempty"`
	Routes          []MatrixRoute `json:"-"` // all of them
}

// matrixRow is a route while its group is looked for.
type matrixRow struct {
	MatrixRoute
	family        string
	root          string   // directory of the package that it is in, "" when no manifest says
	class         string   // of the handler
	does          string   // words of the name of the handler
	partial       bool     // see matrixBuild.partial
	some          string   // see guardsFound.some
	segments      []string // of the whole path, parameters as {}
	write, object bool
	explained     string
	first         *RouteGuard // see guardBody.first
	kinds         map[string]bool
	ruled         map[string]bool // kinds that the routes next to it do not have either
	reported      map[string]matrixReport
}

// matrixReport is where a route was named already.
type matrixReport struct {
	kind    string
	outlier *MatrixOutlier
}

// Matrix pairs every route with the guards in front of it and names the routes that
// differ from their neighbours.
func (ix *Index) Matrix(ctx context.Context, q MatrixQuery) MatrixResult {
	res := MatrixResult{Schema: InvariantSchema, Groups: []MatrixGroup{}, Invariants: []Invariant{}, Unguarded: []MatrixRoute{}, Truncated: slices.Clone(ix.Truncated)}
	m := newMatrixBuild(ctx, ix)
	rows, cut := m.rows(q.Under)
	if cut != "" {
		res.Truncated = append(res.Truncated, cut)
	}
	if m.partial > 0 {
		res.Truncated = append(res.Truncated, fmt.Sprintf("the routers of %d routes are used or handed on too often to follow them all", m.partial))
	}
	if m.long > 0 {
		res.Truncated = append(res.Truncated, fmt.Sprintf("the handlers of %d routes have more than %d calls: only the first ones are read", m.long, matrixCalls))
	}
	if m.linked > 0 {
		res.Truncated = append(res.Truncated, fmt.Sprintf("%d files have more than %d require or include calls: the routers behind them can lack their path and guards", m.linked, matrixRequires))
	}
	if m.failed > 0 {
		res.Truncated = append(res.Truncated, fmt.Sprintf("%d routes could not be read", m.failed))
	}
	res.RoutesTotal = len(rows)
	unknown := 0
	guarded := map[string]bool{}
	for _, r := range rows {
		if r.Unknown {
			unknown++
		}
		guarded[r.family] = guarded[r.family] || r.guardedBy(guardAuthentication)
	}
	if m.unread > 0 {
		res.Notes = append(res.Notes, fmt.Sprintf("%d routes are declared with a path that is not a plain text: they are left out", m.unread))
	}
	if unknown > 0 {
		res.Notes = append(res.Notes, fmt.Sprintf("the handlers of %d routes were not found: checks inside of them are not seen", unknown))
	}
	if len(rows) > 0 && !slices.Contains(slices.Collect(maps.Values(guarded)), true) {
		res.Notes = append(res.Notes, "no route has a guard that is known by its name or its answer: there is no rule to compare with")
	}
	res.compare(rows)
	for _, r := range rows {
		res.Routes = append(res.Routes, r.MatrixRoute)
		if (r.write || r.object) && guarded[r.family] && r.explained == "" && !r.guardedBy(guardAuthentication) {
			res.UnguardedTotal++
			res.Unguarded = append(res.Unguarded, r.MatrixRoute)
		}
	}
	slices.SortStableFunc(res.Unguarded, func(a, b MatrixRoute) int {
		return cmp.Or(matrixFalseFirst(a.Unknown, b.Unknown), matrixFalseFirst(!matrixWrites(a.Method), !matrixWrites(b.Method)))
	})
	res.Unguarded = res.Unguarded[:min(len(res.Unguarded), maxUnguarded)]
	if !q.All {
		return res.Short(q.Limit)
	}
	return res
}

// Short returns a result with so many invariants at most, 0 for the default, and in a size
// that can be shown. The one it is taken from stays as it is.
func (res MatrixResult) Short(limit int) MatrixResult {
	if limit <= 0 {
		limit = defaultInvariants
	}
	res.Invariants = slices.Clone(res.Invariants[:min(len(res.Invariants), limit, maxInvariants)])
	for i := range res.Invariants {
		res.Invariants[i].Outliers = slices.Clone(res.Invariants[i].Outliers)
	}
	res.shrink()
	return res
}

func matrixFalseFirst(a, b bool) int {
	switch {
	case a == b:
		return 0
	case b:
		return -1
	}
	return 1
}

// shrink takes entries from the end of the lists until the result is short enough.
func (res *MatrixResult) shrink() {
	for cut := false; ; cut = true {
		text, _ := json.Marshal(res)
		if len(text) <= maxMatrixBytes {
			return
		}
		if !cut {
			res.Truncated = append(res.Truncated, "size: the lists do not hold all, see the totals")
		}
		half := func(n int) int { return n - (n+3)/4 }
		switch {
		case len(res.Groups) > 5:
			res.Groups = res.Groups[:half(len(res.Groups))]
		case len(res.Unguarded) > 10:
			res.Unguarded = res.Unguarded[:half(len(res.Unguarded))]
		case len(res.Notes) > 5:
			res.Notes = res.Notes[:half(len(res.Notes))]
		case len(res.Invariants) > 1:
			res.Invariants = res.Invariants[:half(len(res.Invariants))]
		case len(res.Groups)+len(res.Unguarded) > 0:
			res.Groups, res.Unguarded = res.Groups[:len(res.Groups)/2], res.Unguarded[:len(res.Unguarded)/2]
		case !res.thin():
			return
		}
	}
}

// thin takes the largest parts out of the invariants, false when nothing is left to take.
func (res *MatrixResult) thin() bool {
	did := false
	for i := range res.Invariants {
		inv := &res.Invariants[i]
		for n := range inv.Outliers {
			did = did || len(inv.Outliers[n].Guards) > 0
			inv.Outliers[n].Guards = nil
		}
		if !did && len(inv.Examples)+len(inv.Outliers) > 1 {
			did, inv.Examples, inv.Outliers = true, []MatrixRoute{}, inv.Outliers[:1]
		}
	}
	return did
}

func matrixWrites(method string) bool {
	for m := range strings.SplitSeq(method, "|") {
		if m == "POST" || m == "PUT" || m == "PATCH" || m == "DELETE" {
			return true
		}
	}
	return false
}

// guardedBy reports whether a route has a guard of a kind. One that asks for a role or a
// member asks for a login as well.
func (r *matrixRow) guardedBy(kind string) bool {
	return r.kinds[kind] || kind == guardAuthentication && (r.kinds[guardAuthorization] || r.kinds[guardTenant])
}

const matrixLate = "time: not all routes were read"

// rows returns the routes of the application itself, in the order of their files.
func (m *matrixBuild) rows(under string) (rows []*matrixRow, cut string) {
	under = strings.TrimSpace(under)
	add := func(r *matrixRow) bool {
		if r == nil || strings.HasPrefix(under, "/") && !matrixUnder(r.Mount+r.Path, under) && !matrixUnder(r.Path, under) {
			return true
		}
		if n := len(rows) - 1; n >= 0 && rows[n].File == r.File && rows[n].Line == r.Line && rows[n].Path == r.Path && rows[n].Handler == r.Handler && slices.Equal(rows[n].Guards, r.Guards) {
			if last := rows[n]; !slices.Contains(strings.Split(last.Method, "|"), r.Method) { // one function for several methods
				last.Method += "|" + r.Method
				last.write = last.write || r.write
				if r.explained == "" {
					last.explained = ""
				}
			}
			return true
		}
		if len(rows) == maxMatrixRoutes {
			cut = fmt.Sprintf("limit of %d routes", maxMatrixRoutes)
			return false
		}
		rows = append(rows, r)
		return true
	}
	helpers := m.helpers()
	if m.stop() {
		return nil, matrixLate
	}
	for _, f := range m.ix.Files {
		if len(f.Scan.Routes) == 0 && len(helpers[f.Path]) == 0 || !strings.HasPrefix(under, "/") && !matrixUnder(f.Path, path.Clean("./"+under)) {
			continue
		}
		if _, own := sourceintel.FirstPartySource(f.Path, []byte(f.Content)); !own {
			continue
		}
		routes := slices.Clone(f.Scan.Routes)
		slices.SortStableFunc(routes, func(a, b sourceintel.SourceRoute) int {
			return cmp.Or(cmp.Compare(a.Line, b.Line), strings.Compare(a.Path, b.Path), strings.Compare(a.Handler, b.Handler), strings.Compare(a.Method, b.Method))
		})
		for _, r := range routes {
			row := m.safeRow(f, r, nil)
			if m.stop() { // it is not complete
				return rows, matrixLate
			}
			if !add(row) {
				return rows, cut
			}
		}
		for _, h := range helpers[f.Path] {
			row := m.safeRow(f, h.route, h.call)
			if m.stop() {
				return rows, matrixLate
			}
			if !add(row) {
				return rows, cut
			}
		}
	}
	return rows, cut
}

// matrixUnder reports whether a path is another one or below it. All ways to write a
// parameter are the same.
func matrixUnder(p, under string) bool {
	if under == "." {
		return true
	}
	a, b := matrixSegments(p), matrixSegments(under)
	return len(a) >= len(b) && slices.Equal(a[:len(b)], b)
}

var reMatrixParam = regexp.MustCompile(`^(?:[:*{<\[(]|.*[{<])`)

func matrixSegments(p string) []string {
	var out []string
	for s := range strings.SplitSeq(p, "/") {
		if s == "" || s == "." || s == "{$}" { // Go: the end of the path
			continue
		}
		if reMatrixParam.MatchString(s) {
			s = "{}"
		}
		out = append(out, s)
	}
	return out
}

// matrixHelperRoute is a route that is declared with a function of the project.
type matrixHelperRoute struct {
	route sourceintel.SourceRoute
	call  *Call
}

var reMatrixPattern = regexp.MustCompile("^[\"`](?:(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS) )?(/[^\"`\\s]*)[\"`]$")

// helpers finds the routes of Go programs that call mux.HandleFunc in a function of their
// own, which gets the pattern: s.handle(mux, "GET /api/x", permission, s.getX).
func (m *matrixBuild) helpers() map[string][]matrixHelperRoute {
	found := map[string][]matrixHelperRoute{}
	seen := map[int]bool{}
	for i := range m.ix.Calls {
		c := &m.ix.Calls[i]
		if (c.Name != "HandleFunc" && c.Name != "Handle") || c.Caller < 0 || seen[c.Caller] || len(c.Args) < 2 {
			continue
		}
		s := m.ix.Symbols[c.Caller]
		f := m.ix.File(c.File)
		k := slices.Index(s.Params, f.Content[c.Args[0].Start:c.Args[0].End])
		if s.Lang != "go" || s.Test || k < 0 {
			continue
		}
		seen[c.Caller] = true
		for _, at := range m.ix.CallsTo(c.Caller) {
			g := m.ix.File(at.File)
			if g.Test || at.Kind != KindCall || at.Certainty != Exact || k >= len(at.Args) {
				continue
			}
			p := reMatrixPattern.FindStringSubmatch(g.Content[at.Args[k].Start:at.Args[k].End])
			if p == nil {
				m.unread++
			} else {
				last := at.Args[len(at.Args)-1]
				found[at.File] = append(found[at.File], matrixHelperRoute{sourceintel.SourceRoute{
					Method: cmp.Or(p[1], "ANY"), Path: p[2], File: at.File, Line: at.Line, Handler: g.Content[last.Start:min(last.End, last.Start+maxNameBytes)],
				}, at})
			}
		}
	}
	return found
}

// safeRow is the one place that survives a source file that a reader does not expect.
func (m *matrixBuild) safeRow(f *FileInfo, route sourceintel.SourceRoute, helper *Call) (r *matrixRow) {
	defer func() {
		if recover() != nil {
			m.failed++
		}
	}()
	return m.row(f, route, helper)
}

// row reads the guards of a route, nil when it is none.
func (m *matrixBuild) row(f *FileInfo, route sourceintel.SourceRoute, helper *Call) *matrixRow {
	x := m.file(f.Path)
	at := f.offset(route.Line)
	if route.Line > 1 && int(at) < len(f.Masked) && helper == nil {
		end := min(int(f.offset(route.Line+1)), len(f.Masked))
		if strings.TrimSpace(f.Masked[at:end]) == "" { // in a comment or a text
			return nil
		}
	}
	m.seen, m.cut = map[matrixPlace]guardsFound{}, false
	r := &matrixRow{family: family(f.Lang), kinds: map[string]bool{}, ruled: map[string]bool{}, reported: map[string]matrixReport{}}
	r.MatrixRoute = MatrixRoute{Method: route.Method, Path: route.Path, File: f.Path, Line: route.Line, Unknown: true}

	var g guardsFound
	id, reg := -1, -1
	if helper == nil {
		if id, _ = m.r.handler(f, route); id < 0 && f.Lang == "python" { // views.OrderView.as_view()
			h := route.HandlerRef()
			if class := m.r.findClass(m.r.files[f.Path], joinName(h.Owner, h.Name), 0); class >= 0 && len(m.r.classes[class].syms) > 0 {
				id = int(m.r.classes[class].syms[0])
			}
		}
		if reg = x.registration(route); reg < 0 && x.js {
			g, id = m.exported(x, route, id)
		}
		if f.Lang == "ruby" {
			class := m.controller(route)
			if class >= 0 {
				action := m.r.member(class, route.HandlerRef().Name, false)
				if len(action) == 0 { // resources declares more than there is
					return nil
				}
				id = int(action[0])
			} else if route.HandlerRef().Owner != "" {
				id = -1
			}
		}
		if id < 0 && f.Lang == "java" { // a method without a modifier
			line := f.Masked[at:]
			if n := m.r.symbolAt(f, at+int32(len(line)-len(strings.TrimLeft(line, " \t")))); n >= 0 && m.ix.Symbols[n].callable() && int(at) < m.ix.Symbols[n].body.Start {
				id = int(n)
			}
		}
	} else {
		reg = x.tokenAt(helper.Pos.Start)
		for _, l := range x.chainAt(reg) {
			if x.word(l) == helper.Name {
				reg = l
			}
		}
	}
	if reg >= 0 {
		args := x.argTokens(x.opens(reg))
		routed := x.routed(reg) >= 0
		if len(args) < 2 && !routed && (f.Lang == "go" || x.js) {
			return nil // a request to somebody else
		}
		if x.word(reg) == "all" && len(args) > 0 {
			last := x.nameEnd(args[len(args)-1][0]) - 1
			if routed && x.kind(x.after(x.opens(reg))) == tokMember || readGuardName(x.word(last)).inFront(false) != "" && m.handsOn(m.target(x, last)) {
				return nil // app.all("/x", requireAuth) only stands in front of others
			}
		}
		if f.Lang == "python" && len(args) > 1 && x.word(args[1][0]) == "include" {
			return nil // it only puts a path in front of other routes
		}
		handler := len(args) - 1
		if x.lang == "go" && slices.ContainsFunc(f.Imports, func(im Import) bool { return strings.Contains(im.Path, "/echo") }) { // it comes first
			for handler = 0; handler < len(args)-1 && x.kind(args[handler][0]) == tokQuote; handler++ {
			}
		}
		if len(args) > 0 {
			from, to := x.t[args[handler][0]].start, x.t[args[handler][1]-1].end
			if id < 0 || handler < len(args)-1 {
				if id = m.inline(f, from, to); id < 0 {
					id = m.call(f, from, to, "")
				}
			} else if s := m.ix.Symbols[id]; s.inline && s.File == f.Path && s.to <= from { // the one of another argument or route
				id = m.inline(f, from, to)
			}
		}
		if id < 0 && x.js && x.requests(reg, args) {
			return nil
		}
		g = m.declared(x, reg, args, handler, route.Path)
	}
	if id >= 0 && m.ix.Symbols[id].Test {
		return nil
	}
	if m.cut || len(m.seen) >= matrixVisits || len(g.guards) >= matrixGuards {
		r.partial = true
		m.partial++
	}
	does := route.HandlerRef().Name
	if id >= 0 {
		s := m.ix.Symbols[id]
		if len(m.ix.CallsFrom(id)) > matrixCalls {
			m.long++
		}
		r.Unknown, r.Handler = false, clip(s.Qualified(), maxNameBytes)
		if s.owner >= 0 && !s.inline {
			r.class = m.r.classes[s.owner].name
		}
		if does = s.Name; s.inline {
			does = ""
		}
		line := 0
		if s.Lang == "python" && s.File == f.Path && at >= s.from && int(at) < s.body.Start {
			line = route.Line
		}
		if f.Lang == "csharp" && reg < 0 && s.owner >= 0 {
			g.mount = m.baseRoute(s, route.Path)
		}
		h := m.handler(id, line)
		if h.public != "" { // it counts more than what the router says
			g.guards = nil
		}
		g.merge(h)
		if r.first = m.body(id, 0).first; r.first != nil {
			r.kinds[guardOther] = true
		}
	} else {
		text := route.Handler
		if n := strings.IndexByte(text, ')'); n >= 0 && !strings.Contains(text[:n], "(") { // 'show')->middleware('auth')
			text = text[:n]
		}
		r.Handler = sourceintel.BoundSnippet(text, 100)
	}
	r.does = strings.Join(nameWords(does), " ")
	if class := strings.ToLower(r.class[strings.LastIndexByte(r.class, '.')+1:]); class == "sessionscontroller" || class == "sessioncontroller" {
		r.does += " session"
	}
	// What the reader of the declaration saw, in the languages that it reads without comments.
	if route.AuthHint == sourceintel.AuthHintProtected && len(g.guards) == 0 {
		switch f.Lang {
		case "ruby", "rust", "c", "cpp", "csharp":
			g.add(RouteGuard{Name: "login check", Kind: guardAuthentication, Way: "registration", File: f.Path, Line: route.Line})
		}
	}
	for i := range g.guards {
		g.guards[i].Name, g.guards[i].File = matrixClip(g.guards[i].Name, 100), matrixClip(g.guards[i].File, maxNameBytes)
		if g.guards[i].Name != "" {
			r.kinds[g.guards[i].Kind] = true
		}
	}
	r.Guards = g.guards
	r.Mount, r.some = matrixClip(g.mount, maxNameBytes), g.some
	r.segments = matrixSegments(g.mount + route.Path)
	for _, s := range r.segments {
		r.object = r.object || s == "{}"
	}
	r.write = matrixWrites(route.Method)
	r.Path, r.File, r.root = matrixClip(route.Path, maxNameBytes), matrixClip(f.Path, maxNameBytes), m.root(f.Path)
	r.explained = r.explain(g)
	if r.explained == "" && len(r.segments) == 0 && !r.write && (f.Lang == "java" || f.Lang == "ruby" || reg >= 0 && (f.Lang == "go" && r.Method == "ANY" || matrixApp[strings.ToLower(x.rootOf(x.chainAt(reg)))])) {
		r.explained = "start page"
	}
	return r
}

// next(), and lib(req, res, next). The next of (req, res, next) => is a parameter, and
// next(err) is for an error.
var reMatrixNext = regexp.MustCompile(`\bnext\s*\(\s*\)|[(,]\s*next\s*\)\s*(?:[;,)\n}]|$)`)

// handsOn reports whether a function of JavaScript lets the next one answer, true for one
// that is not in the tree.
func (m *matrixBuild) handsOn(id int) bool {
	f, span := m.ix.Body(id)
	return f == nil || span.End <= span.Start || reMatrixNext.MatchString(m.file(f.Path).code[span.Start:span.End])
}

// inline returns the first function that is written between two offsets, -1 for none.
func (m *matrixBuild) inline(f *FileInfo, from, to int32) int {
	syms := m.ix.Symbols[f.first:f.last]
	n, _ := slices.BinarySearchFunc(syms, from, func(s *Symbol, at int32) int { return int(s.from - at) })
	for ; n < len(syms) && syms[n].from < to; n++ {
		if syms[n].to <= to && syms[n].callable() {
			return syms[n].ID
		}
	}
	return -1
}

// root returns the directory of the package that a file is in, "" when there is none.
func (m *matrixBuild) root(file string) string {
	best := ""
	for _, r := range m.ix.roots {
		if r == "." && best == "" || strings.HasPrefix(file, r+"/") && (best == "." || len(r) > len(best)) {
			best = r
		}
	}
	return best
}

// A file of Next.js is a route itself: it exports its handlers.
var reMatrixRouteFile = regexp.MustCompile(`^(?:src/)?(?:app/api/(?:.*/)?route\.\w+|pages/api/.+)$`)

// exported returns the guards around the handler that such a file exports, as in
// export const GET = withAuth(handler), and the handler if id is none yet.
func (m *matrixBuild) exported(x *matrixFile, route sourceintel.SourceRoute, id int) (guardsFound, int) {
	var g guardsFound
	from := -1
	for _, name := range []string{route.Method, "module.exports"} {
		if defs := x.defs[name]; len(defs) > 0 && from < 0 {
			from = defs[0] + 1
		}
	}
	for i := 0; i < len(x.t) && from < 0; i++ {
		if x.t[i].first && x.word(i) == "export" && x.word(i+1) == "default" {
			from = i + 2
		}
	}
	if from < 0 || from >= len(x.t) {
		return g, id
	}
	end := x.valueEnd(from)
	if defs := x.defs[x.word(from)]; end == from+1 && len(defs) > 0 { // const secured = withAuth(handler)
		from = defs[0] + 1
		end = x.valueEnd(from)
	}
	if x.word(from) != "function" && x.word(from) != "async" && end > from {
		m.wrappers(&g, x, from, end, route.Path)
		if id < 0 {
			id = m.inline(x.f, x.t[from].start, x.t[end-1].end)
		}
	}
	return g, id
}

// requests reports whether a call of JavaScript with a path asks another server: its
// result is used, or it hands over data.
func (x *matrixFile) requests(reg int, args [][2]int) bool {
	links := x.chainAt(reg)
	switch w := x.word(links[0] - 1); {
	case w == "await", w == "return", x.kind(links[0]-1) == '=', x.kind(links[0]-1) == tokFat:
		return true
	}
	return x.kind(args[len(args)-1][0]) == '{' || strings.EqualFold(x.rootOf(links), "api") || slices.ContainsFunc(links, func(l int) bool { return x.word(l) == "then" })
}

// controller returns the class of a route of Rails, with the module that it is in.
func (m *matrixBuild) controller(route sourceintel.SourceRoute) int32 {
	owner := strings.ReplaceAll(route.HandlerRef().Owner, "::", ".")
	name := strings.ToLower(owner[strings.LastIndexByte(owner, '.')+1:])
	for _, id := range m.r.controllers[key{"ruby", name}] {
		if syms := m.r.classes[id].syms; len(syms) > 0 && strings.EqualFold(strings.ReplaceAll(m.ix.Symbols[syms[0]].Qualified(), "::", "."), owner) {
			return id
		}
	}
	return -1
}

// registration returns the call that declares a route, -1 when there is none. Of several in
// a line it is the one with the name of the method and with the longest part of the path.
func (x *matrixFile) registration(route sourceintel.SourceRoute) int {
	if x.lang == "java" || x.lang == "ruby" {
		return -1 // the guards stand at the function
	}
	called, best, rank := -1, -1, 0
	for i := x.tokenAt(int(x.f.offset(route.Line))); i < len(x.t) && x.t[i].start < x.f.offset(route.Line+1); i++ {
		if x.kind(i) != tokWord || x.opens(i) < 0 || x.lang == "csharp" && x.kind(i-1) != tokMember { // not [HttpGet("x")]
			continue
		}
		if called < 0 {
			called = i
		}
		n := x.pathIn(i, route.Path)
		if r := x.routed(i); n == 0 && r >= 0 {
			n = x.pathIn(r, route.Path)
		}
		if name := x.word(i); n > 0 && (strings.EqualFold(name, route.Method) || name == "all" && route.Method == "ANY") {
			n += len(route.Path) + 1
		}
		if n > rank {
			best, rank = i, n
		}
	}
	if best < 0 && x.lang != "python" && (!x.js || !reMatrixRouteFile.MatchString(x.f.Path)) {
		return called
	}
	return best
}

// pathIn returns how much of the end of a path stands in the arguments of the call at i, 0
// when it is not there. The blank in front counts too: get("") is the path of a router.
func (x *matrixFile) pathIn(i int, path string) int {
	for n, a := range x.argTokens(x.opens(i)) {
		at := a[0]
		if x.lang == "python" && x.kind(at+1) == '=' { // path="/x"
			at += 2
		}
		s := x.string(at)
		if s == "" && (n > 0 || x.kind(at) != tokQuote || !strings.HasSuffix(path, "/")) {
			continue
		}
		s = strings.TrimPrefix(s[strings.LastIndexByte(s, ' ')+1:], "^")
		if n < 2 && strings.HasSuffix(path, s) {
			return len(s) + 1
		}
	}
	return 0
}

// routed returns the call of route that the call at i goes on from, as in
// router.route("/x").get(a).post(b), -1 when there is none.
func (x *matrixFile) routed(i int) int {
	for n := 0; n < 2*maxSteps && x.kind(i-1) == tokMember && x.kind(i-2) == ')' && x.t[i-2].match > 0; n++ {
		if i = int(x.t[i-2].match) - 1; x.word(i) == "route" {
			return i
		}
	}
	return -1
}

// declared returns the guards of a route that stand around its declaration. handler is the
// place of its handler among the arguments.
func (m *matrixBuild) declared(x *matrixFile, reg int, args [][2]int, handler int, path string) guardsFound {
	g := m.context(x, reg, "", path, 0)
	for n, a := range args {
		switch {
		case x.kind(a[0]) == tokQuote && a[0]+2 >= a[1]: // the path
		case n != handler || x.lang == "python" && x.kind(a[0]+1) == '=' || x.lang == "cpp":
			m.names(&g, x, a[0], a[1], "registration")
		case x.js && x.kind(a[0]) == '[': // the last one is the handler
			parts := x.split(a[0]+1, max(int(x.t[a[0]].match), a[0]+1))
			for _, p := range parts[:max(len(parts)-1, 0)] {
				m.names(&g, x, p[0], p[1], "registration")
			}
		default:
			m.wrappers(&g, x, a[0], a[1], path)
		}
	}
	return g
}

// wrappers adds the functions that are called with the handler: auth(admin(handler)), and
// what hangs on it: get(list).layer(auth).
func (m *matrixBuild) wrappers(g *guardsFound, x *matrixFile, i, end int, path string) {
	for _, l := range x.chainAt(i) {
		if l < end && matrixInFront[strings.ToLower(x.word(l))] {
			m.link(g, x, l)
		}
	}
	for ; i < end; i++ {
		if k := x.kind(i); k == '{' || k == '[' {
			i = x.after(i) - 1
			continue
		}
		open := x.opens(i)
		if x.kind(i) != tokWord || open < 0 || x.after(open) == open+2 || matrixInFront[strings.ToLower(x.word(i))] || notCalled[x.lang][x.word(i)] {
			continue
		}
		if w := strings.ToLower(x.word(i)); (w == "then" || w == "thenfunc") && i >= 2 { // chain.Then(handler)
			g.merge(m.router(x, x.word(i-2), i, path, 1))
		}
		m.name(g, x, i, "registration", false)
	}
}

// The path of a route of these is the whole one.
var matrixApp = words("app server fastify application")

// explain says why a route may be open, "" when nothing does.
func (r *matrixRow) explain(g guardsFound) string {
	hook := false
	lead := true
	of := false // the path is about an object of somebody
	for i, s := range r.segments {
		hook = hook || reMatrixHook.MatchString(s)
		before := ""
		if i > 0 {
			before = r.segments[i-1]
		}
		person := lead || reMatrixPerson.MatchString(before)
		switch {
		case reMatrixLogin.MatchString(s),
			reMatrixFlow.MatchString(s) && (!r.write || r.Method == "POST" && !of && !matrixObjects(r.segments[i+1:])),
			reMatrixJoin.MatchString(s) && before != "{}" && (!r.write || !of && (person || reMatrixAuth.MatchString(before) || strings.Contains(strings.ToLower(s), "password"))),
			reMatrixAgain.MatchString(s) && person,
			r.Method == "POST" && !of && i == len(r.segments)-1 && reMatrixGrant.MatchString(s) && (lead || reMatrixAuth.MatchString(before)),
			(!r.write || r.Method == "POST") && !of && i == len(r.segments)-1 && reMatrixWith.MatchString(before+"/"+s):
			return "public path: " + matrixClip(s, 40)
		case lead && (reMatrixOpen.MatchString(s) || !r.write && reMatrixAbout.MatchString(s)) && (i == len(r.segments)-1 || !r.object):
			return "public path: " + matrixClip(s, 40)
		case i == 0 && !r.write && reMatrixStatic.MatchString(s):
			return "static files: " + matrixClip(s, 40)
		}
		of = of || s == "{}" && !reMatrixAuth.MatchString(before)
		lead = lead && reMatrixLead.MatchString(s)
	}
	switch {
	case g.public != "":
		return "marked as open: " + matrixClip(g.public, 60)
	case g.signed:
		if hook {
			return "webhook that checks a signature"
		}
		return "checks a signature"
	case r.enters():
		return "its handler belongs to the login: " + clip(r.does, 60)
	case strings.HasSuffix(r.Path, "/[...nextauth]"):
		return "the login of next-auth"
	case r.Method == "OPTIONS":
		return "OPTIONS"
	case r.Unknown && r.Method == "ANY" && r.family == "go" && strings.HasSuffix(r.Path, "/"):
		return "hands on to other handlers"
	}
	return ""
}

// enters reports whether the handler has the name of one that lets people in, as login, and
// the path is not about an account or a session of another thing.
func (r *matrixRow) enters() bool {
	session := reMatrixSession.MatchString(r.does)
	if !session && !reMatrixEnter.MatchString(r.does) {
		return false
	}
	for i, s := range r.segments {
		last := i == len(r.segments)-1
		if s == "{}" && (!last || r.write && r.Method != "POST" || i > 0 && reMatrixPerson.MatchString(r.segments[i-1])) ||
			session && !last && !reMatrixLead.MatchString(s) && !reMatrixAuth.MatchString(s) && !reMatrixPerson.MatchString(s) {
			return false
		}
	}
	return true
}

// matrixObjects reports whether the parts of a path behind a word such as oauth name
// things that somebody has: /clients, or /client/{id}.
func matrixObjects(parts []string) bool {
	for i, s := range parts {
		if s != "{}" && !reMatrixAuth.MatchString(s) && (reMatrixObject.MatchString(s) || i+1 < len(parts) && parts[i+1] == "{}") {
			return true
		}
	}
	return false
}

// matrixClip cuts a text of the repository that can hold a secret. The cut must not leave
// a part of one that nothing recognises any more.
func matrixClip(s string, n int) string {
	if len(s) > n {
		s = sourceintel.RedactSecrets(s)
	}
	return clip(s, n)
}

// matrixSet is a group of routes. The rows are places in a list, in their order.
type matrixSet struct {
	key   string
	rank  int // of keys for the same routes the lowest one counts
	depth int // segments of the prefix
	rows  []int
}

// matrixSets groups the routes by file, by class and in the whole application, and there
// by each beginning of their paths. The smallest groups come first.
func matrixSets(rows []*matrixRow) []*matrixSet {
	all := map[string]*matrixSet{}
	add := func(row int, where string, rank, depth int) {
		prefix := "/" + strings.Join(rows[row].segments[:depth], "/")
		key := matrixClip(prefix, maxNameBytes) + where
		s := all[key]
		if s == nil {
			s = &matrixSet{key: key, rank: rank, depth: depth}
			all[key] = s
		}
		s.rows = append(s.rows, row)
	}
	for i, r := range rows {
		application := " in the " + r.family + " application"
		if r.root != "" && r.root != "." {
			application += " in " + r.root
		}
		for depth := range min(len(r.segments), maxMatrixSegments) + 1 {
			add(i, " in "+r.File, 0, depth)
			add(i, application, 2, depth)
		}
		if r.class != "" {
			add(i, " in class "+clip(r.class, 100), 1, 0)
		}
	}
	best := map[string]*matrixSet{} // members -> group
	for _, s := range all {
		if len(s.rows) < minMatrixRoutes {
			continue
		}
		members := fmt.Sprint(s.rows)
		if o := best[members]; o == nil || cmp.Or(o.depth-s.depth, s.rank-o.rank) < 0 {
			best[members] = s
		}
	}
	return slices.SortedFunc(maps.Values(best), func(a, b *matrixSet) int {
		return cmp.Or(len(a.rows)-len(b.rows), b.depth-a.depth, a.rank-b.rank, strings.Compare(a.key, b.key))
	})
}

// compare fills groups, invariants and notes.
func (res *MatrixResult) compare(rows []*matrixRow) {
	sets := matrixSets(rows)
	notes := map[string]string{} // the widest group says it last
	var found []*Invariant
	for _, s := range sets {
		var members, writes []*matrixRow
		for _, n := range s.rows {
			members = append(members, rows[n])
			if rows[n].write {
				writes = append(writes, rows[n])
			}
		}
		for _, kind := range []string{guardAuthentication, guardAuthorization, guardTenant, guardOther, guardCSRF, guardRateLimit} {
			inv := invariantOf(s.key, members, kind, notes)
			if inv == nil && len(writes) < len(members) { // everybody may read
				inv = invariantOf(s.key+" (writes)", writes, kind, nil)
			}
			if inv != nil {
				found = append(found, inv)
			}
			matrixRuleOf(members, kind)
		}
	}
	for _, inv := range found {
		slices.SortStableFunc(inv.Outliers, matrixCompareOutliers)
		inv.Confidence = inv.Outliers[0].Confidence
		res.Invariants = append(res.Invariants, *inv)
	}
	res.InvariantsTotal = len(res.Invariants)
	slices.SortStableFunc(res.Invariants, func(a, b Invariant) int {
		return cmp.Or(matrixCompareOutliers(a.Outliers[0], b.Outliers[0]), strings.Compare(a.Group, b.Group), strings.Compare(a.Kind, b.Kind))
	})

	res.GroupsTotal = len(sets)
	slices.Reverse(sets)
	for _, s := range sets[:min(len(sets), maxMatrixGroups)] {
		g := MatrixGroup{Key: s.key, Routes: len(s.rows)}
		counts := map[GuardCount]int{}
		for _, n := range s.rows {
			for _, o := range rows[n].Guards {
				counts[GuardCount{Name: o.Name, Kind: o.Kind}]++
			}
		}
		for c, n := range counts {
			c.Routes = n
			g.Guards = append(g.Guards, c)
		}
		slices.SortFunc(g.Guards, func(a, b GuardCount) int {
			return cmp.Or(b.Routes-a.Routes, strings.Compare(a.Name, b.Name), strings.Compare(a.Kind, b.Kind))
		})
		g.Guards = g.Guards[:min(len(g.Guards), 6)]
		res.Groups = append(res.Groups, g)
	}
	keys := slices.Sorted(maps.Keys(notes))
	for _, k := range keys[:min(len(keys), maxMatrixNotes)] {
		res.Notes = append(res.Notes, notes[k])
	}
}

var matrixConfidence = map[string]int{"high": 0, "medium": 1, "low": 2}

func matrixCompareOutliers(a, b MatrixOutlier) int {
	return cmp.Or(
		matrixConfidence[a.Confidence]-matrixConfidence[b.Confidence],
		matrixFalseFirst(!matrixWrites(a.Method), !matrixWrites(b.Method)),
		strings.Compare(a.Path, b.Path), strings.Compare(a.Method, b.Method), strings.Compare(a.File, b.File), a.Line-b.Line,
	)
}

// matrixRuleOf marks the routes without a guard in a group where hardly any has it: this area
// has another rule than the ones around it.
func matrixRuleOf(rows []*matrixRow, kind string) {
	var lack []*matrixRow
	for _, r := range rows {
		if !r.guardedBy(kind) && r.explained == "" {
			lack = append(lack, r)
		}
	}
	if 4*len(lack) >= 3*len(rows) {
		for _, r := range lack {
			r.ruled[kind] = true
		}
	}
}

// invariantOf returns the rule of a group for one kind of guard when a route breaks it.
// It notes in the routes what was found, for the wider groups that come later.
func invariantOf(key string, rows []*matrixRow, kind string, notes map[string]string) *Invariant {
	names := map[string]int{}
	own := 0
	for _, r := range rows {
		if r.kinds[kind] {
			own++
		}
		if kind == guardOther && r.first != nil {
			names[r.first.Name]++
		}
		for _, g := range r.Guards {
			// Where a route only has a check of the role, that is the one of its login too.
			if g.Kind == kind || !r.kinds[kind] && r.guardedBy(kind) && (g.Kind == guardAuthorization || g.Kind == guardTenant) {
				names[g.Name]++
			}
		}
	}
	if kind == guardOther { // each name of a project stands for itself
		top := ""
		for _, n := range slices.Sorted(maps.Keys(names)) {
			if names[n] > names[top] {
				top = n
			}
		}
		names = map[string]int{top: names[top]}
	}
	var have, lack, excused []*matrixRow
	ruled := 0
	for _, r := range rows {
		switch {
		case kind == guardCSRF && !r.write, r.explained != "" && r.guardedBy(kind):
		case kind == guardOther && r.first != nil && names[r.first.Name] > 0, kind != guardOther && r.guardedBy(kind):
			have = append(have, r)
		case r.explained != "":
			excused = append(excused, r)
		case r.ruled[kind]:
			ruled++
		default:
			lack = append(lack, r)
		}
	}
	order := slices.SortedFunc(maps.Keys(names), func(a, b string) int { return cmp.Or(names[b]-names[a], strings.Compare(a, b)) })
	order = order[:min(len(order), maxOutliers)]
	if len(have) < max(minMatrixHolds, ruled) || len(order) == 0 || order[0] == "" || 3*own < len(have) {
		return nil
	}
	// Another guard that the others do not have can do the same work.
	common := map[string]int{}
	for _, r := range have {
		for _, g := range r.Guards {
			common[g.Name]++
		}
	}
	total := len(have) + len(lack)
	instead := ""
	lack = slices.DeleteFunc(lack, func(r *matrixRow) bool {
		for _, g := range r.Guards {
			if (g.Kind == guardAuthorization || g.Kind == guardTenant || kind == guardOther && g.Kind == guardAuthentication) && kind != guardCSRF && kind != guardRateLimit && 2*common[g.Name] < len(have) {
				instead = fmt.Sprintf("%s %s has %s instead", r.Method, r.Path, g.Name)
				return true
			}
		}
		return false
	})
	holds := fmt.Sprintf("%s: %d of %d routes have %s", key, len(have), total, strings.Join(order, " or "))
	if len(lack) == 0 {
		note := ""
		switch {
		case instead != "":
			note = holds + ", " + instead
		case len(excused) > 0:
			note = fmt.Sprintf("%s, %d more need none: %s %s, %s", holds, len(excused), excused[0].Method, excused[0].Path, excused[0].explained)
		case len(order) > 1 && names[order[0]] < len(have) && kind != guardOther:
			note = holds
		}
		if note != "" && notes != nil {
			notes[kind+" "+strings.Join(order, " ")] = note
		}
		return nil
	}
	total = len(have) + len(lack)
	if 4*len(have) < 3*total || len(lack) > maxOutliers {
		if 4*len(have) >= 3*total && notes != nil && slices.ContainsFunc(lack, func(r *matrixRow) bool { return r.reported[matrixClass(kind)].outlier == nil }) {
			note := fmt.Sprintf("%s: %d of %d routes have %s, %d do not: too many for outliers", key, len(have), total, strings.Join(order, " or "), len(lack))
			if kind == guardAuthentication {
				note += ", see unguarded_routes"
			}
			notes[kind+" "+strings.Join(order, " ")] = note
		}
		return nil
	}
	readers := slices.ContainsFunc(have, func(r *matrixRow) bool { return !r.write })
	// POST /teams has no team yet that somebody could be a member of.
	ofObject := (kind == guardAuthorization || kind == guardTenant) && !slices.ContainsFunc(have, func(r *matrixRow) bool { return !r.object })
	count := len(lack)
	rate := func(r *matrixRow) (level, reason string) {
		if ofObject && !r.object && r.guardedBy(guardAuthentication) {
			return "low", "the others are about one object, this one is not"
		}
		if level, reason = r.confidence(kind, len(have), count); level == "high" && !r.write && !readers {
			level, reason = "medium", reason+"; only routes that write have it"
		}
		return level, reason
	}
	class := matrixClass(kind)
	lack = slices.DeleteFunc(lack, func(r *matrixRow) bool {
		o := r.reported[class].outlier
		if o != nil && r.reported[class].kind == kind { // the wider group can say it with more certainty
			if level, reason := rate(r); matrixConfidence[level] < matrixConfidence[o.Confidence] {
				o.Confidence, o.Reason = level, reason+", in "+key
			}
		}
		return o != nil
	})
	if len(lack) == 0 {
		return nil
	}
	inv := &Invariant{ID: matrixID(key, kind), Group: key, Guard: order, Kind: kind, Holds: len(have), Of: total, Explained: len(excused)}
	for _, r := range lack {
		o := MatrixOutlier{ID: matrixID(key, kind, r.Method, r.Path, r.File), MatrixRoute: r.MatrixRoute}
		o.Confidence, o.Reason = rate(r)
		inv.Outliers = append(inv.Outliers, o)
	}
	for _, r := range excused[:min(len(excused), maxOutliers)] {
		inv.Outliers = append(inv.Outliers, MatrixOutlier{
			ID: matrixID(key, kind, r.Method, r.Path, r.File), MatrixRoute: r.MatrixRoute, Explained: r.explained, Confidence: "low", Reason: "the difference has an explanation",
		})
	}
	for i, r := range lack {
		r.reported[class] = matrixReport{kind, &inv.Outliers[i]}
	}
	slices.SortStableFunc(have, func(a, b *matrixRow) int { // those like the first outlier
		return matrixFalseFirst(a.write != lack[0].write, b.write != lack[0].write)
	})
	for _, r := range have[:minMatrixHolds] {
		e := r.MatrixRoute
		e.Guards = nil
		for _, g := range r.Guards {
			if names[g.Name] > 0 {
				e.Guards = append(e.Guards, g)
			}
		}
		if kind == guardOther {
			e.Guards = []RouteGuard{*r.first}
		}
		inv.Examples = append(inv.Examples, e)
	}
	return inv
}

// matrixClass returns what a route is reported under: one without any check of a right is
// reported once.
func matrixClass(kind string) string {
	if kind != guardCSRF && kind != guardRateLimit {
		return "right"
	}
	return kind
}

// confidence judges a route without a guard that so many others have.
func (r *matrixRow) confidence(kind string, have, lack int) (level, reason string) {
	does := "reads a list"
	switch {
	case r.write && r.object:
		does = "changes an object"
	case r.write:
		does = "writes"
	case r.object:
		does = "reads an object"
	}
	if r.some != "" {
		does += "; " + r.some + " is only asked for some requests"
	}
	few := lack == 1 || 10*lack <= have+lack
	switch {
	case r.Unknown:
		return "low", "its handler was not found, so a check inside of it is not seen"
	case r.partial:
		return "low", "not all routers around it were read"
	case kind == guardRateLimit:
		return "low", "a limit is often set only where it is needed"
	case kind == guardOther:
		if have >= 5 && few {
			return "medium", "the guard is known only by the place it has in the other handlers; the route " + does
		}
		return "low", "the guard is known only by the place it has in the other handlers"
	case !few && !r.write && !r.object:
		return "low", fmt.Sprintf("%d routes differ, and this one %s", lack, does)
	case have >= 5 && few && (r.write || r.object) && kind != guardCSRF && r.some == "":
		return "high", fmt.Sprintf("%d others have it, and the route %s", have, does)
	}
	return "medium", fmt.Sprintf("%d others have it, %d do not; the route %s", have, lack, does)
}

func matrixID(parts ...string) string {
	sum := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return hex.EncodeToString(sum[:8])
}
