package adgraph

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"math"
	"slices"
	"strings"
)

// Query asks for the shortest ways from some principals to an object.
type Query struct {
	From       []string   // names or SIDs; empty: the groups that hold every ordinary account
	To         string     // empty: every tier zero object
	Categories []Category // the edges that may be used; empty: all. Memberships always count
	Complete   bool       // leave out edges with an open point
	Limit      int        // of paths, 10 by default, at most 50
}

// Step is one edge of a path.
type Step struct {
	From string   `json:"from"`
	Edge string   `json:"edge"`
	To   string   `json:"to"`
	Via  []string `json:"via,omitempty"`
}

// Path is one way to a target.
type Path struct {
	Start    string   `json:"start"`
	Member   string   `json:"member,omitempty"` // the principal of the query that is in start, when it is not start itself
	Target   string   `json:"target"`
	Weight   int      `json:"weight"` // the lower, the more direct
	Status   string   `json:"status"` // complete, or conditional when Needs has something
	Needs    []string `json:"needs,omitempty"`
	Accounts int      `json:"accounts,omitempty"` // that have the start by membership and are not known to be disabled
	Others   int      `json:"others,omitempty"`   // ways that differ only in the template, CA or policy
	Steps    []Step   `json:"steps"`
}

// Paths is the answer to a Query.
type Paths struct {
	Paths []Path              `json:"paths"`
	Total int                 `json:"total"`           // ways found before Limit
	Edges map[string]EdgeText `json:"edges,omitempty"` // what each edge of the paths allows and how to fix it
	Notes []string            `json:"notes,omitempty"`
}

const (
	defaultPaths = 10
	maxPaths     = 50
	maxSteps     = 32
	maxLookBack  = 50_000_000 // steps to leave out ways that lead back to their holder
	checkEvery   = 4096       // steps between two looks at the context
)

const (
	noteElsewhere = "no such way to this object itself was found; these ways lead to tier zero objects, which control their domain"
	noteIsTarget  = "a start is the target itself, or tier zero by what it is"
	noteNoStart   = "the exports have no group that holds every ordinary account: name the principals to start from"
	noteLong      = "a path has more than 32 steps: only the first 31 and the last one are shown"
	noteLookBack  = "there are too many nested groups to check every principal, so some of them are missing"
	noteCut       = "a limit cut the data, so ways can be missing: "
)

// Paths gives the shortest ways from the principals of q to its target. Each way begins
// with another step, so all of them have to be closed.
func (g *Graph) Paths(ctx context.Context, q Query) (Paths, error) {
	return g.answer(ctx, q, (*search).ways)
}

// Exposed gives the principals outside of the starts of q that hold a way to the target
// themselves, each one with its shortest way that does not lead through the starts.
func (g *Graph) Exposed(ctx context.Context, q Query) (Paths, error) {
	return g.answer(ctx, q, (*search).exposed)
}

func (g *Graph) answer(ctx context.Context, q Query, find func(*search) ([]way, error)) (Paths, error) {
	s, err := g.search(ctx, q)
	if err != nil {
		return Paths{}, err
	}
	ways, err := find(s)
	if err != nil {
		return Paths{}, err
	}
	if len(ways) == 0 && q.To != "" && !s.note[noteIsTarget] {
		q.To = ""
		other, err := g.answer(ctx, q, find)
		if err != nil {
			return Paths{}, err
		}
		if other.Total > 0 {
			other.Notes = append(other.Notes, noteElsewhere)
			return other, nil
		}
	}
	if q.Limit <= 0 {
		q.Limit = defaultPaths
	}
	return s.show(ways, min(q.Limit, maxPaths))
}

// distance has the weight of a way in the upper half and its steps in the lower one, so
// that of two ways with the same weight the one with fewer steps is shorter.
type distance uint64

const never distance = math.MaxUint64

func (e *edge) length() distance { return distance(e.kind.cost(e.open))<<32 + 1 }

// search is one query with what its answers are made of.
type search struct {
	g        *Graph
	ctx      context.Context
	kinds    [edgeCount]bool // that may be used
	complete bool
	anyTier  bool   // the target is all of tier zero
	zero     []bool // tier zero, by what it is or as a member
	target   []bool
	depth    []int32    // memberships from a start to this node; -1 when no start has it
	came     []int32    // the last edge of that way, -1 at a start
	far      []distance // to the closest target
	next     []int32    // the first edge of that way
	note     map[string]bool
}

func (g *Graph) search(ctx context.Context, q Query) (*search, error) {
	n := len(g.nodes)
	s := &search{
		g: g, ctx: ctx, complete: q.Complete, anyTier: q.To == "", zero: g.tierMembers(), target: make([]bool, n), depth: make([]int32, n),
		came: make([]int32, n), far: make([]distance, n), next: make([]int32, n), note: map[string]bool{},
	}
	for kind := range kinds {
		category := kinds[kind].category
		s.kinds[kind] = len(q.Categories) == 0 || category == Membership || slices.Contains(q.Categories, category)
	}
	if s.anyTier {
		for i, tier := range g.tier {
			s.target[i] = tier && s.zero[i]
		}
	} else {
		to, err := g.Find(q.To)
		if err != nil {
			return nil, err
		}
		s.target[to] = true
	}
	var starts []int32
	for _, name := range q.From {
		i, err := g.Find(name)
		if err != nil {
			return nil, err
		}
		starts = append(starts, i)
	}
	if len(q.From) == 0 {
		for i, o := range g.nodes {
			if o.broad() {
				starts = append(starts, int32(i))
			}
		}
		s.note[noteNoStart] = len(starts) == 0
	}
	for _, i := range starts {
		s.note[noteIsTarget] = s.note[noteIsTarget] || s.target[i]
	}
	s.climb(starts)
	return s, s.measure()
}

// broad tells whether every ordinary account is in this group, or everybody.
func (o *Object) broad() bool { return broadRoles[role(o.ID)] || o.ID == networkID }

// tierMembers gives what is tier zero, by what it is or as a member. A broad group never
// is: that it is a member of tier zero is a finding, and says nothing about its members.
func (g *Graph) tierMembers() []bool {
	zero := make([]bool, len(g.nodes))
	var next []int32
	mark := func(i int32) {
		if !zero[i] && !g.nodes[i].broad() {
			zero[i] = true
			next = append(next, i)
		}
	}
	for i, tier := range g.tier {
		if tier {
			mark(int32(i))
		}
	}
	for len(next) > 0 {
		i := next[len(next)-1]
		next = next[:len(next)-1]
		for _, at := range g.into(i) {
			if e := &g.edges[at]; e.kind == EdgeMemberOf {
				mark(e.from)
			}
		}
	}
	return zero
}

// into gives the positions of the edges to a node.
func (g *Graph) into(i int32) []int32 { return g.inward[g.in[i]:g.in[i+1]] }

// compare orders nodes by what is shown of them, and not by their position, which depends
// on the order of the exports.
func (g *Graph) compare(i, j int32) int {
	if i == j || i < 0 || j < 0 {
		return cmp.Compare(min(i, 0), min(j, 0))
	}
	x, y := g.nodes[i], g.nodes[j]
	return cmp.Or(strings.Compare(x.label(), y.label()), strings.Compare(x.ID, y.ID))
}

// compareEdges orders the edges from one node.
func (g *Graph) compareEdges(a, b int32) int {
	x, y := &g.edges[a], &g.edges[b]
	return cmp.Or(cmp.Compare(x.kind, y.kind), g.compare(x.to, y.to), g.compare(x.via, y.via), g.compare(x.at, y.at))
}

// climb finds the groups that the starts are in, level by level. It does not go on behind a
// target: nothing is left to find there.
func (s *search) climb(starts []int32) {
	for i := range s.depth {
		s.depth[i], s.came[i] = -1, -1
	}
	var level []int32
	reach := func(i, edge, depth int32) {
		if s.depth[i] < 0 {
			s.depth[i], s.came[i] = depth, edge
			level = append(level, i)
		}
	}
	for _, i := range starts {
		reach(i, -1, 0)
	}
	for depth := int32(1); len(level) > 0; depth++ {
		below := level
		level = nil
		slices.SortFunc(below, s.g.compare)
		for _, i := range below {
			if s.target[i] {
				continue
			}
			for at := s.g.out[i]; at < s.g.out[i+1]; at++ {
				if e := &s.g.edges[at]; e.kind == EdgeMemberOf {
					reach(e.to, at, depth)
				}
			}
		}
	}
}

func (s *search) allows(e *edge) bool { return s.kinds[e.kind] && (!s.complete || e.open == 0) }

// measure computes the distance of every node to its closest target (Dijkstra, backwards
// from the targets). A way through a group that the starts have already would be a detour
// for them, so such a group gets no distance unless it is a target.
func (s *search) measure() error {
	var q queue
	for i, target := range s.target {
		if s.far[i] = never; target {
			s.far[i] = 0
			q.push(item{0, int32(i)})
		}
	}
	for n := 0; len(q) > 0; n++ {
		if n%checkEvery == 0 && s.ctx.Err() != nil {
			return s.ctx.Err()
		}
		it := q.pop()
		if it.far > s.far[it.node] { // a shorter way was found since
			continue
		}
		for _, at := range s.g.into(it.node) {
			e := &s.g.edges[at]
			if !s.allows(e) || s.depth[e.from] >= 0 {
				continue
			}
			far, have := it.far+e.length(), s.far[e.from]
			if far < have {
				q.push(item{far, e.from})
			} else if far > have || s.g.compareEdges(at, s.next[e.from]) > 0 {
				continue
			}
			s.far[e.from], s.next[e.from] = far, at
		}
	}
	return s.ctx.Err()
}

type item struct {
	far  distance
	node int32
}

// queue is a binary heap with the shortest distance first.
type queue []item

func (q *queue) push(it item) {
	h := append(*q, it)
	for i := len(h) - 1; i > 0 && h[i].far < h[(i-1)/2].far; i = (i - 1) / 2 {
		h[i], h[(i-1)/2] = h[(i-1)/2], h[i]
	}
	*q = h
}

func (q *queue) pop() item {
	h := *q
	top, last := h[0], len(h)-1
	h[0] = h[last]
	h = h[:last]
	for i, child := 0, 1; child < last; child = 2*i + 1 {
		if child+1 < last && h[child+1].far < h[child].far {
			child++
		}
		if h[i].far <= h[child].far {
			break
		}
		h[i], h[child] = h[child], h[i]
		i = child
	}
	*q = h
	return top
}

// way is a way to a target, given by its first step that is more than a membership. When
// all steps are memberships it is the last one.
type way struct {
	far    distance
	edge   int32
	others int
}

func (s *search) compareWays(x, y way) int {
	if x.far != y.far {
		return cmp.Compare(x.far, y.far)
	}
	return cmp.Or(s.g.compare(s.g.edges[x.edge].from, s.g.edges[y.edge].from), s.g.compareEdges(x.edge, y.edge))
}

// ways gives every way of the starts, the shortest first.
func (s *search) ways() ([]way, error) {
	var out []way
	for i, depth := range s.depth {
		if i%checkEvery == 0 && s.ctx.Err() != nil {
			return nil, s.ctx.Err()
		}
		if depth < 0 || s.target[i] {
			continue
		}
		i, first := int32(i), len(out)
		if !s.anyTier || !s.zero[i] || depth == 0 { // otherwise the way to i is the finding
			out = s.leaving(i, out)
		}
		if s.fromStart(i) {
			for k := range out[first:] {
				out[first+k].far += distance(depth)
			}
		}
		for at := s.g.out[i]; at < s.g.out[i+1]; at++ {
			if e := &s.g.edges[at]; e.kind == EdgeMemberOf && s.target[e.to] {
				out = append(out, way{far: distance(depth) + 1, edge: at})
			}
		}
	}
	slices.SortFunc(out, s.compareWays)
	return out, s.ctx.Err()
}

// fromStart tells whether a way of this holder is shown from the start on. The memberships
// before the first other step are left out, but not when they lead into tier zero: then
// they are what has to be fixed.
func (s *search) fromStart(holder int32) bool { return s.zero[holder] }

// leaving adds the ways that begin at i with something else than a membership. Edges that
// differ only in what they go through stand together and are one way.
func (s *search) leaving(i int32, out []way) []way {
	first := len(out)
	for at := s.g.out[i]; at < s.g.out[i+1]; at++ {
		e := &s.g.edges[at]
		if e.kind == EdgeMemberOf || !s.allows(e) || s.far[e.to] == never {
			continue
		}
		w := way{far: s.far[e.to] + e.length(), edge: at}
		if last := len(out) - 1; last >= first && s.g.edges[out[last].edge].kind == e.kind && s.g.edges[out[last].edge].to == e.to {
			w.others = out[last].others + 1
			if s.compareWays(out[last], w) < 0 {
				w.far, w.edge = out[last].far, out[last].edge
			}
			out[last] = w
			continue
		}
		out = append(out, w)
	}
	return out
}

// exposed gives the shortest way of each principal that no start has and that is neither
// tier zero nor broad, the shortest first. Nobody can log on with a disabled account, and who
// can enable one has a way through it.
func (s *search) exposed() ([]way, error) {
	var out, own, best []way
	for i, o := range s.g.nodes {
		if i%checkEvery == 0 && s.ctx.Err() != nil {
			return nil, s.ctx.Err()
		}
		if s.depth[i] >= 0 || s.zero[i] || s.target[i] || o.broad() || !o.principal() || !o.usable() {
			continue
		}
		if own = s.leaving(int32(i), own[:0]); len(own) > 0 {
			best = append(best, slices.MinFunc(own, s.compareWays))
		}
	}
	// The shortest ones are checked first, so when the work is cut they are there.
	slices.SortFunc(best, s.compareWays)
	groups := make([]int32, len(s.g.nodes)) // the last holder that is in this group, plus 1
	work := maxLookBack
	for n, first := range best {
		if n%checkEvery == 0 && s.ctx.Err() != nil {
			return nil, s.ctx.Err()
		}
		holder := s.g.edges[first.edge].from
		own = s.leaving(holder, own[:0])
		slices.SortFunc(own, s.compareWays)
		for _, w := range own {
			if w.far > s.far[holder] && s.leadsBack(w, groups, &work) {
				continue
			}
			out = append(out, w)
			break
		}
	}
	s.note[noteLookBack] = work < 0
	slices.SortFunc(out, s.compareWays)
	return out, s.ctx.Err()
}

// principal tells whether o is an account or a group, or may be one.
func (o *Object) principal() bool {
	switch o.Kind {
	case KindUser, KindGroup, KindComputer:
		return true
	case KindUnknown: // the graph adds nodes for what a policy applies to, and a GUID is never that of an account
		return !strings.HasPrefix(o.ID, scopeOf) && !strings.HasPrefix(o.ID, enforcedOn) && guidID(o.ID) == ""
	}
	return false
}

// leadsBack tells whether a way comes back to its holder or to a group that the holder is
// in. Then its first step gives nothing that the holder does not have. Only the shortest way
// behind that step is looked at.
func (s *search) leadsBack(w way, groups []int32, work *int) bool {
	holder := s.g.edges[w.edge].from
	if groups[holder] != holder+1 {
		groups[holder] = holder + 1
		for next := []int32{holder}; len(next) > 0; {
			i := next[len(next)-1]
			next = next[:len(next)-1]
			for at := s.g.out[i]; at < s.g.out[i+1]; at++ {
				*work--
				if e := &s.g.edges[at]; e.kind == EdgeMemberOf && groups[e.to] != holder+1 && *work > 0 {
					groups[e.to] = holder + 1
					next = append(next, e.to)
				}
			}
		}
	}
	for i := s.g.edges[w.edge].to; ; i = s.g.edges[s.next[i]].to {
		if *work--; groups[i] == holder+1 || *work < 0 {
			return true
		}
		if s.target[i] {
			return false
		}
	}
}

// show writes out the first ways.
func (s *search) show(ways []way, limit int) (Paths, error) {
	out := Paths{Paths: []Path{}, Total: len(ways), Edges: map[string]EdgeText{}}
	accounts := map[int32]int{}
	for _, w := range ways[:min(limit, len(ways))] {
		if err := s.ctx.Err(); err != nil {
			return Paths{}, err
		}
		edges := s.edges(w)
		start := s.g.edges[edges[0]].from
		if _, ok := accounts[start]; !ok {
			accounts[start] = s.g.accounts(start)
		}
		p := Path{
			Start: s.g.nodes[start].label(), Target: s.g.nodes[s.g.edges[edges[len(edges)-1]].to].label(),
			Weight: int(w.far >> 32), Status: "complete", Accounts: accounts[start], Others: w.others,
		}
		member := start
		for at := s.came[member]; at >= 0; at = s.came[member] {
			member = s.g.edges[at].from
		}
		if member != start {
			p.Member = s.g.nodes[member].label()
		}
		var open Open
		for _, at := range edges {
			open |= s.g.edges[at].open
		}
		if p.Needs = open.Texts(); open != 0 {
			p.Status = "conditional"
		}
		if len(edges) > maxSteps {
			edges = append(edges[:maxSteps-1], edges[len(edges)-1])
			s.note[noteLong] = true
		}
		for _, at := range edges {
			e := &s.g.edges[at]
			p.Steps = append(p.Steps, Step{From: s.g.nodes[e.from].label(), Edge: e.kind.String(), To: s.g.nodes[e.to].label(), Via: s.g.through(e)})
			out.Edges[e.kind.String()] = e.kind.text()
		}
		out.Paths = append(out.Paths, p)
	}
	for note, on := range s.note {
		if !on {
			delete(s.note, note)
		}
	}
	out.Notes = slices.Sorted(maps.Keys(s.note))
	if len(s.g.full) > 0 {
		out.Notes = append(out.Notes, noteCut+strings.Join(s.g.full, ", "))
	}
	return out, nil
}

// edges gives all edges of a way that are shown.
func (s *search) edges(w way) []int32 {
	first := &s.g.edges[w.edge]
	var out []int32
	if first.kind == EdgeMemberOf || s.fromStart(first.from) {
		for at := s.came[first.from]; at >= 0; at = s.came[s.g.edges[at].from] {
			out = append(out, at)
		}
		slices.Reverse(out)
	}
	out = append(out, w.edge)
	for i := first.to; !s.target[i]; i = s.g.edges[s.next[i]].to {
		out = append(out, s.next[i])
	}
	return out
}

// accounts counts the users and computers that are the principal i or in it, without those
// that are known to be disabled.
func (g *Graph) accounts(i int32) int {
	n := 0
	seen := make([]bool, len(g.nodes))
	seen[i] = true
	for next := []int32{i}; len(next) > 0; {
		i := next[len(next)-1]
		next = next[:len(next)-1]
		if o := g.nodes[i]; o.account() && o.usable() {
			n++
		}
		for _, at := range g.into(i) {
			if e := &g.edges[at]; e.kind == EdgeMemberOf && !seen[e.from] {
				seen[e.from] = true
				next = append(next, e.from)
			}
		}
	}
	return n
}

func (o *Object) account() bool { return o.Kind == KindUser || o.Kind == KindComputer }

// through names what an edge goes through, such as a template and its CA.
func (g *Graph) through(e *edge) []string {
	var out []string
	for _, i := range []int32{e.via, e.at} {
		if i >= 0 {
			out = append(out, g.nodes[i].label())
		}
	}
	return out
}

// Find gives the node that a caller names: by its ID, NAME@DOMAIN, DOMAIN\name with the DNS
// name of the domain or its first label, host name or DN; or by the bare name when only one
// node has it.
func (g *Graph) Find(name string) (int32, error) {
	name = upper(name, maxDN)
	if name == "" {
		return -1, fmt.Errorf("no object has an empty name")
	}
	for _, prefix := range []string{"", byName, byDN, byHost, byDomain} {
		if i, ok := g.index[prefix+name]; ok {
			return i, nil
		}
	}
	var found, bare []int32
	for i, o := range g.nodes {
		if o.named(name) {
			found = append(found, int32(i))
		} else if o.called(name) {
			bare = append(bare, int32(i))
		}
	}
	if len(found) == 0 {
		found = bare
	}
	switch len(found) {
	case 0:
		return -1, fmt.Errorf("no object %q in the exports", name)
	case 1:
		return found[0], nil
	}
	slices.SortFunc(found, g.compare)
	var labels []string
	for _, i := range found[:min(5, len(found))] { // a CA and its root often have the same name
		labels = append(labels, fmt.Sprintf("%s (%s %s)", g.nodes[i].label(), g.nodes[i].Kind, g.nodes[i].ID))
	}
	return -1, fmt.Errorf("%q fits more than one object: %s", name, strings.Join(labels, ", "))
}

// Account gives the ID and the name of the one user or computer that has this name.
func (g *Graph) Account(name string) (id, label string, ok bool) {
	i, err := g.Find(name)
	if err != nil || !g.nodes[i].account() {
		return "", "", false
	}
	return g.nodes[i].ID, g.nodes[i].label(), true
}

// Disabled tells whether the exports show the account with this ID as disabled.
func (g *Graph) Disabled(id string) bool {
	i, err := g.Find(id)
	return err == nil && !g.nodes[i].usable()
}

// named tells whether this is a full name of o.
func (o *Object) named(name string) bool {
	if strings.EqualFold(name, o.Name) || strings.EqualFold(name, o.DN) || o.Kind != KindCA && strings.EqualFold(name, o.Host) {
		return true
	}
	if strings.HasPrefix(name, "S-1-") { // a well-known SID, without its domain
		return role(o.ID) == name
	}
	domain, name, ok := strings.Cut(name, `\`)
	short, _, _ := strings.Cut(o.Domain, ".")
	return ok && (strings.EqualFold(domain, o.Domain) || strings.EqualFold(domain, short)) && o.called(name)
}

// called tells whether this is the name of o without its domain.
func (o *Object) called(name string) bool {
	if name == "" {
		return false
	}
	short, _, _ := strings.Cut(o.Name, "@")
	if o.Kind == KindComputer {
		short, _, _ = strings.Cut(cmp.Or(o.Host, o.Name), ".")
	}
	return strings.EqualFold(name, short) || strings.EqualFold(name, o.Account)
}
