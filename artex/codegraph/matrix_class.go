package codegraph

import (
	"regexp"
	"slices"
	"strings"
	"unicode"

	"github.com/Autumn-27/artex/sourceintel"
)

// handler returns what the function or class of a route says and does itself, and what its
// class says for all of its functions.
// line is that of the decorator that declares the route, 0 when none does.
func (m *matrixBuild) handler(id, line int) guardsFound {
	s := m.ix.Symbols[id]
	x := m.file(s.File)
	g, head := m.header(x, s, "decorator", line)
	if s.callable() {
		m.params(&g, x, s, head)
	}
	class := s.owner
	if s.class >= 0 {
		class = s.class
	}
	if class >= 0 && g.public == "" { // a mark on the function counts more than its class
		g.merge(m.class(class, 0))
		if s.Lang == "ruby" || s.Lang == "php" {
			g.merge(m.filters(class, s.Name))
		}
	}
	b := m.body(id, 0)
	g.merge(b.guardsFound)
	has := func(kind string) bool {
		return slices.ContainsFunc(b.guards, func(o RouteGuard) bool { return o.Kind == kind })
	}
	if b.denies == "" || has(guardAuthorization) || has(guardTenant) {
		return g
	}
	if b.right {
		g.add(RouteGuard{Name: "own check", Kind: guardAuthorization, Way: "handler", File: s.File, Line: s.Line})
	}
	if b.login && !has(guardAuthentication) {
		g.add(RouteGuard{Name: "own check", Kind: guardAuthentication, Way: "handler", File: s.File, Line: s.Line})
	}
	return g
}

// header reads the annotations, attributes and decorators of a symbol, and returns the
// token behind them. For a route that one of them declares in line, those above it do not
// count: it was declared before they had a say. Nor do those that declare other routes.
func (m *matrixBuild) header(x *matrixFile, s *Symbol, way string, line int) (g guardsFound, i int) {
	i = x.tokenAt(int(s.from))
	for i < len(x.t) && int(x.t[i].start) < s.body.Start {
		end := i
		switch k := x.kind(i); {
		case k == '@' && x.kind(i+1) == tokWord:
			end = x.nameEnd(i + 1)
			if x.kind(end) == '(' {
				end = x.after(end)
			}
			i++
		case k == '#' && x.kind(i+1) == '[':
			end = x.after(i + 1)
			i += 2
		case k == '[' && x.lang == "csharp":
			end = x.after(i)
			i++
		default:
			return g, i
		}
		if i >= end { // nothing closes the bracket
			continue
		}
		if at := x.f.line(int(x.t[i].start)); line > 0 && at != line && (at < line || slices.ContainsFunc(x.f.Scan.Routes, func(r sourceintel.SourceRoute) bool { return r.Line == at })) {
			i = end
			continue
		}
		var one guardsFound
		m.names(&one, x, i, end, way)
		if reMatrixOpenRule.MatchString(x.code[x.t[i].start:x.t[end-1].end]) {
			one.public = "permitAll"
		}
		if one.public != "" {
			one.guards = nil
		}
		g.merge(one)
		i = end
	}
	return g, i
}

var reMatrixOpenRule = regexp.MustCompile(`["'(]\s*(?:permitAll|isAnonymous)\b`) // @PreAuthorize("permitAll()")

// Types that a framework only fills for a request with a login.
var matrixParams = words("auth authn authenticated authentication principal claims identity current admin jwt bearer loggedin")

// params adds the parameters that only exist after a check.
func (m *matrixBuild) params(g *guardsFound, x *matrixFile, s *Symbol, i int) {
	for x.kind(i) != '(' {
		if i++; i >= len(x.t) || int(x.t[i].start) >= s.body.Start {
			return
		}
	}
	switch x.lang {
	case "python", "java", "csharp", "rust":
	default:
		return
	}
	for _, a := range x.argTokens(i) {
		sent := false // def f(body: AdminUser = Body()): it is what was sent
		for n := a[0]; n < a[1] && !sent; n++ {
			sent = matrixInput[x.word(n)] && (x.opens(n) >= 0 || x.kind(n+1) == '<' || x.kind(n-1) == '@' || x.lang == "csharp" && x.kind(n-1) == '[')
		}
		for n := a[0]; n < a[1] && !sent; n++ {
			w := x.word(n)
			if w == "" {
				continue
			}
			open := x.opens(n)
			if x.lang == "python" && (w == "Depends" || w == "Security") && open >= 0 {
				m.names(g, x, open+1, x.after(open)-1, "parameter")
				n = x.after(open) - 1
				continue
			}
			if x.lang == "python" {
				if y, d := m.definition(x, w, n); y != nil { // UserDep = Annotated[User, Depends(current_user)]
					for l, end := d+1, min(y.valueEnd(d+1), d+matrixVisits); l < end; l++ {
						if open := y.opens(l); open >= 0 && (y.word(l) == "Depends" || y.word(l) == "Security") {
							m.names(g, y, open+1, y.after(open)-1, "parameter")
						}
					}
					continue
				}
			}
			full := w
			if x.kind(n-1) == tokScope && x.word(n-2) != "" { // auth::Session
				full = x.word(n-2) + "." + w
			}
			name := readGuardName(full)
			if !unicode.IsUpper(rune(w[0])) || name.nothing || len(name.words) == 0 || guardThings[name.words[len(name.words)-1]] || matrixBody[name.words[len(name.words)-1]] {
				continue
			}
			if name.kind == "" || !name.has(matrixParams) && !(x.lang == "rust" && w == "User") { // a request guard of Rocket
				continue
			}
			if x.lang != "rust" && x.kind(n-1) != '@' && m.owns(x, w) { // a class of the project is filled from the request
				continue
			}
			g.add(RouteGuard{Name: full, Kind: name.kind, Way: "parameter", File: s.File, Line: x.f.line(int(x.t[n].start))})
		}
	}
}

// Where a framework puts what was sent, and how the types of that are called.
var (
	matrixInput = words(`Json Form Query Path Body File Header Cookie Multipart Option Optional RequestBody RequestParam RequestPart RequestHeader PathVariable ModelAttribute
		FromBody FromQuery FromRoute FromForm FromHeader`)
	matrixBody = words("create update patch request dto in out input payload")
)

// owns reports whether a name is a class of the project.
func (m *matrixBuild) owns(x *matrixFile, name string) bool {
	m.r.work = maxWork
	id := m.r.findClass(x.n, name, 0)
	return id >= 0 && len(m.r.classes[id].syms) > 0
}

// class returns what a class and its parents say for all of their functions.
func (m *matrixBuild) class(id int32, depth int) guardsFound {
	if g, ok := m.classes[id]; ok {
		return g
	}
	var g guardsFound
	m.classes[id] = g // for classes that are parents of each other
	c := m.r.classes[id]
	for _, n := range c.syms[:min(len(c.syms), matrixParents)] {
		s := m.ix.Symbols[n]
		x := m.file(s.File)
		own, head := m.header(x, s, "class", 0)
		if s.Lang == "python" {
			body := x.tokenAt(s.body.Start)
			m.names(&own, x, head, body, "class") // class A(LoginRequiredMixin, View)
			for i := body; i < len(x.t) && int(x.t[i].start) < s.body.End; i++ {
				if w := x.word(i); (w == "permission_classes" || w == "decorators") && x.t[i].first && x.kind(i+1) == '=' && x.t[i].up < 0 {
					m.names(&own, x, i+2, x.after(i+2), "class")
				}
			}
		}
		g.merge(own)
	}
	if found := c.members["get_permissions"]; c.lang == "python" && len(found) > 0 {
		g.merge(m.permissions(int(found[0])))
	}
	if g.public == "" && depth < matrixParents {
		for _, p := range c.parents {
			g.merge(m.class(p, depth+1))
		}
	}
	m.classes[id] = g
	return g
}

// permissions returns what a get_permissions of the Django REST framework names. When it
// gives another answer for each action, that holds for some requests only.
func (m *matrixBuild) permissions(id int) guardsFound {
	var g guardsFound
	f, span := m.ix.Body(id)
	x := m.file(f.Path)
	asks := false
	from, end := x.tokenAt(span.Start), x.tokenAt(span.End)
	for i := from; i < end; i++ {
		asks = asks || x.word(i) == "if" || x.word(i) == "match"
		if x.kind(i) == '=' { // allowed = [IsAdminUser]
			m.names(&g, x, from, i-1, "class")
			from = i + 1
		}
	}
	m.names(&g, x, from, end, "class")
	g.guards = slices.DeleteFunc(g.guards, func(o RouteGuard) bool { return !unicode.IsUpper(rune(o.Name[0])) }) // not the variables
	if len(g.guards) > 0 && (asks || g.public != "") {
		return guardsFound{some: g.guards[0].Name}
	} else if asks {
		return guardsFound{}
	}
	return g
}

var (
	reMatrixRoute    = regexp.MustCompile(`\bRoute(?:Attribute)?\(\s*"([^"\n]{0,200})"`)
	reMatrixAbsolute = regexp.MustCompile(`\bHttp\w+\(\s*"~?/`)
)

// baseRoute returns the [Route] that the class of an action of C# has from a parent or in
// another file, "" when the path starts with it already.
func (m *matrixBuild) baseRoute(action *Symbol, path string) string {
	if reMatrixAbsolute.MatchString(m.file(action.File).code[action.from:action.body.Start]) {
		return ""
	}
	class := action.owner
	name := m.r.classes[class].name
	for range matrixParents {
		c := m.r.classes[class]
		for _, n := range c.syms[:min(len(c.syms), matrixParents)] {
			s := m.ix.Symbols[n]
			if p := reMatrixRoute.FindStringSubmatch(m.file(s.File).code[s.from:max(s.from, int32(s.body.Start))]); p != nil {
				name = strings.TrimSuffix(name[strings.LastIndexByte(name, '.')+1:], "Controller")
				if base := "/" + strings.Trim(strings.ReplaceAll(p[1], "[controller]", name), "/"); !matrixUnder(path, base) {
					return base
				}
				return ""
			}
		}
		if len(c.parents) == 0 {
			break
		}
		class = c.parents[0]
	}
	return ""
}

// matrixFilter is a before_action or a $this->middleware of a controller.
type matrixFilter struct {
	only, except []string // actions
	limited      bool     // only is there
	guards       guardsFound
	skips        []string // names of filters that it takes away
	word         string   // for the mark that opens a route
	opens        bool     // it takes all away
}

// filters returns the guards that a controller of Rails or Laravel puts in front of one
// of its functions.
func (m *matrixBuild) filters(class int32, action string) guardsFound {
	list, ok := m.filtered[class]
	if !ok {
		list = m.filtersOf(class)
		m.filtered[class] = list
	}
	var g guardsFound
	for i := range list {
		f := &list[i]
		if f.limited && !slices.Contains(f.only, action) || slices.Contains(f.except, action) {
			continue
		}
		if f.opens {
			g.guards, g.public = nil, f.word
		}
		if len(f.skips) > 0 {
			before := len(g.guards)
			g.guards = slices.DeleteFunc(slices.Clone(g.guards), func(o RouteGuard) bool { return slices.Contains(f.skips, o.Name) })
			if len(g.guards) < before && len(g.guards) == 0 {
				g.public = f.word
			}
		}
		g.merge(f.guards)
	}
	return g
}

// filtersOf reads the filters of a class and of its parents once for all functions.
func (m *matrixBuild) filtersOf(class int32) []matrixFilter {
	var out []matrixFilter
	chain := []int32{class} // the parents come first
	for i := 0; i < len(chain) && len(chain) < 5*matrixParents; i++ {
		for _, p := range m.r.classes[chain[i]].parents {
			if !slices.Contains(chain, p) {
				chain = append(chain, p)
			}
		}
	}
	slices.Reverse(chain)
	for _, id := range chain {
		c := m.r.classes[id]
		for _, n := range c.syms[:min(len(c.syms), matrixParents)] {
			if s := m.ix.Symbols[n]; s.Lang == "ruby" {
				out = append(out, m.rubyFilters(s, class)...)
			} else if s.Lang == "php" {
				out = append(out, m.phpFilters(s)...)
			}
		}
	}
	return slices.DeleteFunc(out, func(f matrixFilter) bool {
		return len(f.guards.guards) == 0 && f.guards.public == "" && f.guards.some == "" && !f.guards.signed && len(f.skips) == 0 && !f.opens
	})
}

var (
	reMatrixFilter = regexp.MustCompile(`^(?:(?:prepend_|append_)?before_(?:action|filter)|skip_before_(?:action|filter)|allow_unauthenticated_access|http_basic_authenticate_with|protect_from_forgery|(?:load_and_)?authorize_resource)$`)
	reMatrixOption = regexp.MustCompile(`^\s*(?::(\w+)\s*=>|(\w+):\s)`)
	reMatrixWord   = regexp.MustCompile(`\w+`)
)

// rubyFilters returns the filters in the body of a class. The functions that they name are
// those of class, which may be another one below it.
func (m *matrixBuild) rubyFilters(s *Symbol, class int32) (out []matrixFilter) {
	x := m.file(s.File)
	for i := x.tokenAt(s.body.Start); i < len(x.t) && int(x.t[i].start) < s.body.End; i++ {
		w := x.word(i)
		if !x.t[i].first || !reMatrixFilter.MatchString(w) || m.around(x.f, int(x.t[i].start)) != nil {
			continue
		}
		f := matrixFilter{word: w}
		g := &f.guards
		some := false
		var names []Span
		for _, a := range x.filterArgs(i) {
			text := x.code[a.Start:a.End]
			o := reMatrixOption.FindStringSubmatch(text)
			if o == nil {
				names = append(names, a)
				continue
			}
			list := reMatrixWord.FindAllString(strings.TrimPrefix(strings.TrimSpace(text[len(o[0]):]), "%i"), -1)
			switch o[1] + o[2] {
			case "only":
				f.only, f.limited = list, true
			case "except":
				f.except = list
			case "if", "unless": // the pages of Devise are its own controllers
				some = some || !strings.Contains(text, "devise_controller?")
			}
		}
		if !strings.Contains(w, "before_") {
			if f.opens = strings.HasPrefix(w, "allow"); !f.opens {
				m.name(g, x, i, "class", false)
			}
		} else if block := x.filterBlock(i); block.End > block.Start { // before_action do
			if kind := guardOf(x.refuses(block, "")); kind != "" {
				g.add(RouteGuard{Name: w, Kind: kind, Way: "class", File: s.File, Line: x.f.line(int(x.t[i].start))})
			}
			for n := x.tokenAt(block.Start); n < len(x.t) && int(x.t[n].start) < block.End; n++ {
				if x.t[n].first {
					m.name(g, x, n, "class", false)
				}
			}
		}
		for _, a := range names {
			at := x.tokenAt(a.Start)
			name, symbol := strings.CutPrefix(x.code[a.Start:a.End], ":")
			switch {
			case !strings.Contains(w, "before_"):
			case strings.HasPrefix(w, "skip"):
				if !some {
					f.skips = append(f.skips, name)
				}
			case symbol:
				n := readGuardName(name)
				kind := n.inFront(false)
				if found := m.r.member(class, name, false); len(found) > 0 && (kind == "" || n.vague(kind) && !m.checks(int(found[0]))) {
					kind = m.body(int(found[0]), 0).denies
				}
				if kind != "" {
					g.add(RouteGuard{Name: clip(name, 100), Kind: kind, Way: "class", File: s.File, Line: x.f.line(a.Start)})
				}
			default: // -> { require_role(:admin) }
				m.names(g, x, at, x.tokenAt(a.End), "class")
			}
		}
		if some && len(g.guards) > 0 {
			f.guards = guardsFound{some: g.guards[0].Name}
		}
		out = append(out, f)
	}
	return out
}

// filterArgs returns the arguments of the filter at i. An if with a colon is one of them, and
// not the end of the statement.
func (x *matrixFile) filterArgs(i int) (args []Span) {
	from, end := i+1, i+1
	if open := x.opens(i); open >= 0 {
		from, end = open+1, int(x.t[open].match)
	} else {
		for ; end < min(len(x.t), i+maxHeadTokens) && (!x.t[end].first || x.kind(end-1) == ','); end = x.after(end) {
			if x.kind(end) == ';' || endsArgs[x.word(end)] && x.kind(end+1) != ':' && x.kind(end-1) != ':' {
				break
			}
		}
	}
	for _, a := range x.split(from, min(end, len(x.t))) {
		if a[0] < a[1] {
			args = append(args, Span{int(x.t[a[0]].start), int(x.t[a[1]-1].end)})
		}
	}
	return args
}

// filterBlock returns the code between do and end, or between braces, that the filter at i
// is written with.
func (x *matrixFile) filterBlock(i int) Span {
	n := i + 1
	if open := x.opens(i); open >= 0 {
		n = x.after(open)
	}
	if x.kind(n) == '{' && x.after(n) > n+1 {
		return Span{int(x.t[n].end), int(x.t[x.t[n].match].start)}
	}
	for ; n < len(x.t) && !x.t[n].first; n++ {
		if x.word(n) == "do" {
			return x.branch(int(x.t[n].end))
		}
	}
	return Span{}
}

// phpFilters returns each $this->middleware('auth')->only('show') in a class.
func (m *matrixBuild) phpFilters(s *Symbol) (out []matrixFilter) {
	x := m.file(s.File)
	for i := x.tokenAt(s.body.Start); i < len(x.t) && int(x.t[i].start) < s.body.End; i++ {
		if x.word(i) != "middleware" || x.word(i-2) != "$this" {
			continue
		}
		var f matrixFilter
		for _, l := range x.chainAt(i) {
			open := x.opens(l)
			if w := x.word(l); open >= 0 && (w == "only" || w == "except") {
				list := reMatrixWord.FindAllString(x.code[x.t[open].start:x.t[x.t[open].match].end], -1)
				if w == "only" {
					f.only, f.limited = append(f.only, list...), true
				} else {
					f.except = append(f.except, list...)
				}
			}
		}
		for _, a := range x.argTokens(x.opens(i)) {
			m.names(&f.guards, x, a[0], a[1], "class")
		}
		out = append(out, f)
	}
	return out
}
