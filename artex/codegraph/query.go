package codegraph

import (
	"cmp"
	"errors"
	"fmt"
	"maps"
	"path"
	"slices"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/sourceintel"
)

const (
	maxGraphNodes  = 200
	maxGraphEdges  = 400
	maxCandidates  = 20
	maxQueryBytes  = 400
	defaultSymbols = 50
	maxSymbols     = 200
)

// SymbolView is a symbol in the answer to a query. It holds no source but names.
type SymbolView struct {
	ID        int      `json:"id"`
	Name      string   `json:"name"` // Symbol.Qualified
	Kind      string   `json:"kind"`
	Lang      string   `json:"lang"`
	File      string   `json:"file"`
	Line      int      `json:"line"`
	EndLine   int      `json:"end_line"`
	Params    []string `json:"params,omitempty"`
	Test      bool     `json:"test,omitempty"`
	Callers   int      `json:"callers,omitempty"` // calls and references that can mean it
	EntryKind string   `json:"entry_kind,omitempty"`
	Route     string   `json:"route,omitempty"` // of a handler: method and path
}

func (ix *Index) view(id int) SymbolView {
	s := ix.Symbols[id]
	v := SymbolView{ID: id, Name: clip(s.Qualified(), maxNameBytes), Kind: s.Kind, Lang: s.Lang, File: clip(s.File, maxNameBytes), Line: s.Line, EndLine: s.EndLine, Test: s.Test, Callers: len(ix.to[id])}
	for _, p := range s.Params[:min(len(s.Params), maxCandidates)] {
		v.Params = append(v.Params, clip(p, 40))
	}
	return v
}

// SymbolQuery asks for symbols. Query is a part of a name, Owner.Name, file:Name or
// file:line; an empty one asks for a summary of the tree.
type SymbolQuery struct {
	Query, Lang, Kind string
	Limit             int // default 50, at most 200
}

// SymbolResult is the answer. Total counts what fits, Symbols holds the best of it.
type SymbolResult struct {
	Total     int            `json:"total"`
	Symbols   []SymbolView   `json:"symbols"`
	ByLang    map[string]int `json:"by_lang,omitempty"` // of what fits
	ByKind    map[string]int `json:"by_kind,omitempty"`
	Files     int            `json:"files"` // of the index
	Calls     int            `json:"calls"`
	Cut       bool           `json:"cut,omitempty"`       // Symbols does not hold all
	Note      string         `json:"note,omitempty"`      // what there is instead, when nothing has this language and kind
	Truncated []string       `json:"truncated,omitempty"` // see Index.Truncated
}

// FindSymbols finds symbols by their name, those that are named exactly so first. Without
// a query it returns the entry points and the handlers of routes.
func (ix *Index) FindSymbols(q SymbolQuery) SymbolResult {
	res := ix.findSymbols(q)
	if res.Total == 0 {
		if all := ix.findSymbols(SymbolQuery{Query: q.Query, Limit: 1}); all.Total > 0 {
			res.Note = fmt.Sprintf("nothing here has this lang and kind. Without them %d symbols fit: %s; %s", all.Total, counted(all.ByLang), counted(all.ByKind))
		}
	}
	return res
}

// counted writes numbers by name: "class 3, function 12".
func counted(n map[string]int) string {
	var list []string
	for _, name := range slices.Sorted(maps.Keys(n)) {
		list = append(list, fmt.Sprintf("%s %d", name, n[name]))
	}
	return strings.Join(list, ", ")
}

func (ix *Index) findSymbols(q SymbolQuery) SymbolResult {
	res := SymbolResult{Symbols: []SymbolView{}, ByLang: map[string]int{}, ByKind: map[string]int{}, Files: len(ix.Files), Calls: len(ix.Calls), Truncated: ix.Truncated}
	limit := q.Limit
	if limit <= 0 {
		limit = defaultSymbols
	}
	limit = min(limit, maxSymbols)
	keep := func(s *Symbol) bool {
		return (q.Lang == "" || strings.EqualFold(q.Lang, s.Lang)) && (q.Kind == "" || strings.EqualFold(q.Kind, s.Kind))
	}
	query := strings.TrimSpace(q.Query)
	if query == "" {
		for _, s := range ix.Symbols {
			if keep(s) {
				res.Total++
				res.ByLang[s.Lang]++
				res.ByKind[s.Kind]++
			}
		}
		for _, v := range ix.entries() {
			if !keep(ix.Symbols[v.ID]) {
				continue
			}
			if len(res.Symbols) == limit {
				res.Cut = true
				break
			}
			res.Symbols = append(res.Symbols, v)
		}
		return res
	}
	found := ix.match(query, keep)
	res.Total, res.Cut = len(found), len(found) > limit
	for i, id := range found {
		s := ix.Symbols[id]
		res.ByLang[s.Lang]++
		res.ByKind[s.Kind]++
		if i < limit {
			res.Symbols = append(res.Symbols, ix.view(id))
		}
	}
	return res
}

// entries returns the functions that something outside of the program calls.
func (ix *Index) entries() []SymbolView {
	var views []SymbolView
	seen := map[int]int{} // symbol -> place in views
	add := func(id int) *SymbolView {
		n, ok := seen[id]
		if !ok {
			n = len(views)
			seen[id] = n
			views = append(views, ix.view(id))
		}
		return &views[n]
	}
	r := &resolver{tables: ix.tables}
	for _, f := range ix.Files {
		for _, e := range f.Scan.Entrypoints {
			if s := ix.FuncAt(f.Path, e.Line); s != nil && s.Name == e.Name {
				add(s.ID).EntryKind = e.Kind
			}
		}
		for _, s := range ix.Symbols[f.first:f.last] {
			if s.Name == "main" && s.Kind == KindFunction && !s.Test && (f.Lang != "go" || f.module == "main") {
				if v := add(s.ID); v.EntryKind == "" {
					v.EntryKind = sourceintel.EntryMain
				}
			}
		}
		for _, route := range f.Scan.Routes {
			if id, _ := r.handler(f, route); id >= 0 {
				if v := add(id); v.Route == "" {
					v.Route = clip(route.Method+" "+sourceintel.RedactSecrets(route.Path), maxNameBytes)
				}
			}
		}
	}
	return views
}

// match returns the symbols that a query means, the best ones first: the exact name,
// then its beginning, then any part of it.
func (ix *Index) match(query string, keep func(*Symbol) bool) []int {
	if len(query) > maxQueryBytes {
		return nil
	}
	file := ""
	if i := strings.LastIndexByte(query, ':'); i > 0 && query[i-1] != ':' {
		file, query = query[:i], query[i+1:]
		if line, err := strconv.Atoi(query); err == nil {
			var ids []int
			for _, f := range ix.Files {
				if !pathEnds(f.Path, file) {
					continue
				}
				if s := ix.FuncAt(f.Path, line); s != nil && keep(s) {
					ids = append(ids, s.ID)
				}
			}
			return ids
		}
	}
	query = strings.ToLower(strings.TrimSuffix(dotted(query), "()"))
	type hit struct{ rank, id int }
	var hits []hit
	for id, s := range ix.Symbols {
		if !keep(s) || file != "" && !pathEnds(s.File, file) {
			continue
		}
		name, full := strings.ToLower(s.Name), strings.ToLower(s.Qualified())
		h := hit{4, id}
		switch {
		case name == query || full == query:
			h.rank = 0
		case strings.HasSuffix(full, "."+query) || strings.HasSuffix(full, "/"+query):
			h.rank = 1
		case strings.HasPrefix(name, query):
			h.rank = 2
		case strings.Contains(name, query):
			h.rank = 3
		case !strings.Contains(full, query):
			continue
		}
		h.rank *= 2
		if s.Test {
			h.rank++
		}
		hits = append(hits, h)
	}
	slices.SortFunc(hits, func(a, b hit) int { return cmp.Or(a.rank-b.rank, a.id-b.id) })
	ids := make([]int, len(hits))
	for i, h := range hits {
		ids[i] = h.id
	}
	return ids
}

// pathEnds reports whether a path ends with the parts of another one.
func pathEnds(p, end string) bool {
	end = strings.TrimPrefix(end, "./")
	return p == end || strings.HasSuffix(p, "/"+end)
}

// named returns the functions and classes that a name means exactly: with its case and
// its owner, as far as they are given.
func (ix *Index) named(query string) []int {
	name := query
	if i := strings.LastIndexByte(query, ':'); i > 0 && query[i-1] != ':' {
		if _, err := strconv.Atoi(query[i+1:]); err == nil {
			return ix.match(query, func(*Symbol) bool { return true })
		}
		name = query[i+1:]
	}
	name = strings.TrimSuffix(dotted(name), "()")
	var ids []int
	for _, id := range ix.match(query, func(s *Symbol) bool {
		full := s.Qualified()
		return s.Name == name || full == name || strings.HasSuffix(full, "."+name) || strings.HasSuffix(full, "/"+name)
	}) {
		ids = append(ids, id)
	}
	// A class stands for its members only when no function has the name.
	if funcs := slices.DeleteFunc(slices.Clone(ids), func(id int) bool { return !ix.Symbols[id].callable() }); len(funcs) > 0 {
		return funcs
	}
	return ids
}

// GraphQuery asks who calls a function, or what it calls.
type GraphQuery struct {
	Symbol    string // as SymbolQuery.Query, but the whole name
	Direction string // "callers" (default) or "callees"
	MaxDepth  int    // 1 to 4, default 2
}

// GraphEdge is a call. From and To are SymbolView.ID; From is -1 for code outside of
// functions, To for a function that was not found in the tree.
type GraphEdge struct {
	From      int    `json:"from"`
	To        int    `json:"to"`
	File      string `json:"file"`
	Line      int    `json:"line"`
	Kind      string `json:"kind"` // call, ref
	Certainty string `json:"certainty,omitempty"`
	Name      string `json:"name,omitempty"`       // what is called, when To is -1
	Count     int    `json:"count,omitempty"`      // more calls like it, when there are any
	Fits      int    `json:"candidates,omitempty"` // functions with this name, when they are too many
}

// GraphResult is the part of the graph around a function.
type GraphResult struct {
	Symbol     *SymbolView  `json:"symbol,omitempty"`
	Direction  string       `json:"direction"`
	Nodes      []SymbolView `json:"nodes,omitempty"` // by distance, without Symbol
	Edges      []GraphEdge  `json:"edges,omitempty"`
	Cut        bool         `json:"cut,omitempty"`        // there is more than nodes and edges hold
	Ambiguous  bool         `json:"ambiguous,omitempty"`  // the name means each of Candidates: ask for one with file:line
	Unknown    bool         `json:"unknown,omitempty"`    // no symbol has the name: Candidates are near to it
	Candidates []SymbolView `json:"candidates,omitempty"` // at most 20
	Total      int          `json:"candidates_total,omitempty"`
	Note       string       `json:"note,omitempty"`      // how to ask, when there is nothing to show
	Truncated  []string     `json:"truncated,omitempty"` // see Index.Truncated
}

// Graph follows the calls from a function, breadth first.
func (ix *Index) Graph(q GraphQuery) (GraphResult, error) {
	res := GraphResult{Direction: cmp.Or(q.Direction, "callers"), Truncated: ix.Truncated}
	if res.Direction != "callers" && res.Direction != "callees" {
		return res, fmt.Errorf("direction must be callers or callees")
	}
	symbol := strings.TrimSpace(q.Symbol)
	if symbol == "" || len(symbol) > maxQueryBytes {
		return res, errors.New("symbol must be the name of a function")
	}
	depth := q.MaxDepth
	if depth <= 0 {
		depth = 2
	}
	depth = min(depth, 4)
	ids := ix.named(symbol)
	if len(ids) != 1 {
		res.Ambiguous, res.Unknown = len(ids) > 1, len(ids) == 0
		if res.Unknown {
			ids = ix.near(symbol)
		}
		res.Total = len(ids)
		for _, id := range ids[:min(len(ids), maxCandidates)] {
			res.Candidates = append(res.Candidates, ix.view(id))
		}
		if res.Unknown {
			res.Note = "no function of this tree has the name. For one of a library ask with the file:line of a call to it"
		}
		return res, nil
	}
	start := ix.view(ids[0])
	res.Symbol = &start
	ix.follow(&res, ids[0], depth)
	return res, nil
}

func (ix *Index) follow(res *GraphResult, start, depth int) {
	type link struct {
		from, to int
		name     string
		kind     string
	}
	edges := map[link]int{}
	seen := map[int]bool{start: true}
	level := []int{start}
	// add notes an edge, and reports whether there was room.
	add := func(c *Call, from, to int) bool {
		l := link{from, to, "", c.Kind}
		if to < 0 {
			l.name = c.external()
		}
		if from < 0 {
			l.name = c.File // each file has its own
		}
		if n, ok := edges[l]; ok {
			res.Edges[n].Count++
			return true
		}
		if len(res.Edges) == maxGraphEdges {
			res.Cut = true
			return false
		}
		e := GraphEdge{From: from, To: to, File: clip(c.File, maxNameBytes), Line: c.Line, Kind: c.Kind, Certainty: c.Certainty, Fits: c.Candidates}
		if to < 0 {
			e.Name = l.name
		}
		edges[l] = len(res.Edges)
		res.Edges = append(res.Edges, e)
		return true
	}
	visit := func(id int, next []int) ([]int, bool) {
		if id < 0 || seen[id] {
			return next, true
		}
		if len(res.Nodes) == maxGraphNodes {
			res.Cut = true
			return next, false
		}
		seen[id] = true
		res.Nodes = append(res.Nodes, ix.view(id))
		return append(next, id), true
	}
	for d := range depth {
		var next []int
		var ok bool
		for _, id := range level {
			if res.Direction == "callers" {
				for _, c := range ix.CallsTo(id) {
					if next, ok = visit(c.Caller, next); ok {
						add(c, c.Caller, id)
					}
				}
				continue
			}
			for _, c := range ix.CallsFrom(id) {
				for _, t := range c.Targets {
					if next, ok = visit(t, next); ok {
						add(c, id, t)
					}
				}
				if len(c.Targets) == 0 && d == 0 {
					add(c, id, -1)
				}
			}
		}
		level = next
	}
}

// external names what a call means that leaves the tree. Only names are shown: the text
// before a name can hold more.
func (c *Call) external() string {
	recv := c.Recv
	for i := 0; i < len(recv); i++ {
		if b := recv[i]; !isWordByte(b) && strings.IndexByte(".$:>-@\\", b) < 0 {
			recv = "..."
			break
		}
	}
	if recv != "" && recv != "..." && !strings.HasSuffix(recv, "::") && !strings.HasSuffix(recv, `\`) {
		recv += "."
	}
	return clip(recv+c.Name, maxNameBytes)
}

// near returns symbols whose names look like one that is unknown: those that have it as
// a part, then those that differ in a few letters.
func (ix *Index) near(symbol string) []int {
	every := func(*Symbol) bool { return true }
	if ids := ix.match(symbol, every); len(ids) > 0 {
		return ids
	}
	name := symbol[strings.LastIndexAny(symbol, ".:\\/")+1:]
	if ids := ix.match(name, every); name != "" && len(ids) > 0 {
		return ids
	}
	if len(name) < 4 || len(name) > 60 {
		return nil
	}
	name = strings.ToLower(name)
	type hit struct{ distance, id int }
	var hits []hit
	for id, s := range ix.Symbols {
		if d := distance(name, strings.ToLower(s.Name)); d <= max(1, len(name)/4) {
			hits = append(hits, hit{d, id})
		}
	}
	slices.SortFunc(hits, func(a, b hit) int { return cmp.Or(a.distance-b.distance, a.id-b.id) })
	ids := make([]int, len(hits))
	for i, h := range hits {
		ids[i] = h.id
	}
	return ids
}

// distance is how many bytes have to be added, taken out or changed between two short
// names; names of a very different length are far from each other.
func distance(a, b string) int {
	if d := len(a) - len(b); d > 15 || d < -15 {
		return 100
	}
	row := make([]int, len(b)+1)
	for j := range row {
		row[j] = j
	}
	for i := range len(a) {
		diagonal := row[0]
		row[0] = i + 1
		for j := range len(b) {
			change := diagonal
			if a[i] != b[j] {
				change++
			}
			diagonal = row[j+1]
			row[j+1] = min(change, row[j]+1, row[j+1]+1)
		}
	}
	return row[len(b)]
}

// Handler returns the function behind a route of a file and how that is known. For a view
// that is a class, and a route that does not say which of its methods is meant, that is the
// class. It is -1 when nothing is found.
func (ix *Index) Handler(f *FileInfo, route sourceintel.SourceRoute) (id int, certainty string) {
	return (&resolver{tables: ix.tables}).handler(f, route)
}

func (r *resolver) handler(f *FileInfo, route sourceintel.SourceRoute) (id int, certainty string) {
	ix, h := r.ix, route.HandlerRef()
	r.work = maxWork
	syms := ix.Symbols[f.first:f.last]
	behind := max(maxBehind, f.line(f.declared[route.Line].End)-route.Line) + 1
	if h.Line > 0 || h.Inline {
		best := -1
		// The last ones that start in front of the end of the declaration.
		end, _ := slices.BinarySearchFunc(syms, f.offset(max(h.Line, route.Line)+behind), func(s *Symbol, at int32) int { return int(s.from - at) })
		for n := end - 1; n >= max(end-500, 0); n-- {
			if s := syms[n]; s.callable() && s.Name == h.Name && s.EndLine >= route.Line &&
				(best < 0 || abs(s.Line-h.Line) <= abs(ix.Symbols[best].Line-h.Line)) {
				best = s.ID
			}
		}
		if best >= 0 {
			return best, Exact
		}
		if h.Inline {
			return -1, ""
		}
	}
	if h.Name == "" {
		return -1, ""
	}
	// The declaration names it: the reader found what the name means there.
	i, _ := slices.BinarySearchFunc(ix.Calls, int(f.offset(route.Line)), func(c Call, at int) int {
		return cmp.Or(strings.Compare(c.File, f.Path), c.Pos.Start-at)
	})
	for end := int(f.offset(route.Line + behind)); i < len(ix.Calls) && ix.Calls[i].File == f.Path && ix.Calls[i].Pos.Start < end; i++ {
		if c := &ix.Calls[i]; c.Name == h.Name && len(c.Targets) > 0 {
			return c.Targets[0], c.Certainty
		}
	}
	n := ix.tables.files[f.Path]
	class := int32(-1)
	if h.Owner != "" {
		if class = r.findClass(n, h.Owner, 0); class < 0 {
			class = r.controller(f, h.Owner)
		}
	} else if class = r.findClass(n, h.Name, 0); class >= 0 { // a view that is a class
		if found := r.member(class, strings.ToLower(route.Method), false); len(found) > 0 {
			return int(found[0]), Exact
		}
		if own := r.classes[class].syms; route.Method == "ANY" && len(own) > 0 {
			return int(own[0]), Exact
		}
	}
	if class >= 0 {
		if found := r.member(class, h.Name, false); len(found) > 0 {
			return int(found[0]), howSure(len(found) == 1)
		}
		if h.Owner != "" {
			return -1, ""
		}
	}
	var found []int32
	for _, s := range syms {
		if s.callable() && s.Name == h.Name && (h.Owner == "" || s.Owner == "" || strings.HasSuffix(s.Owner, h.Owner)) {
			if found = append(found, int32(s.ID)); len(found) == 2 {
				return -1, ""
			}
		}
	}
	if len(found) == 1 && h.Owner == "" {
		return int(found[0]), Exact
	}
	if len(found) == 0 {
		found = r.pick(f, "handler", h.Name, func(*Symbol) bool { return true })
	}
	if len(found) == 1 {
		return int(found[0]), ByName
	}
	return -1, ""
}

// maxBehind is how many lines the name of a handler can stand behind the start of the
// declaration of its route, when scanRoutes does not know more.
const maxBehind = 6

func abs(n int) int { return max(n, -n) }

// controller finds the class that Rails and others name by a part of its name: users is
// UsersController, admin/users Admin::UsersController.
func (r *resolver) controller(f *FileInfo, owner string) int32 {
	want := strings.ReplaceAll(strings.ToLower(path.Base(owner)), "_", "") + "controller"
	if found := r.controllers[key{family(f.Lang), want}]; len(found) == 1 {
		return found[0]
	}
	return -1
}
