package cloudgraph

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"math"
	"slices"
	"strings"
)

// Query asks for the shortest ways to the control of an account, a project, a cluster or
// an identity.
type Query struct {
	From     []string // names or IDs; empty: whoever made the exports, and everyone outside
	To       string   // empty: every administrator
	Provider Provider // of the administrators when To is empty; Cross: the target is of another provider than the start; empty: all
	Complete bool     // leave out what the exports cannot decide
	Limit    int      // of paths, 10 by default, at most 50
}

// Step is one edge of a path.
type Step struct {
	From    string   `json:"from"`
	Edge    string   `json:"edge"`
	To      string   `json:"to"`
	Of      string   `json:"of,omitempty"` // the workload that To is one of several pods of
	Status  string   `json:"status"`
	Because []string `json:"because,omitempty"` // the statements, bindings and settings that it rests on
	Check   []string `json:"check,omitempty"`   // what the exports cannot decide
}

// Path is one way to a target.
type Path struct {
	Start  string `json:"start"`
	Target string `json:"target"`
	Weight int    `json:"weight"`           // the lower, the more direct
	Status string `json:"status"`           // of its least certain step, without those of weight 0 that are certain
	Others int    `json:"others,omitempty"` // more starts that have this way too, from Exposed each because of its own policies
	Steps  []Step `json:"steps"`
}

// Blocked is a step that a deny or another limit takes away.
type Blocked struct {
	From string `json:"from"`
	Edge string `json:"edge"`
	To   string `json:"to"`
	By   string `json:"by"`
}

// Paths is the answer to a Query.
type Paths struct {
	Paths        []Path              `json:"paths"`
	Total        int                 `json:"total"`                   // ways found before Limit
	Blocked      []Blocked           `json:"blocked,omitempty"`       // of the starts that a query names, the closest to the target first
	BlockedTotal int                 `json:"blocked_total,omitempty"` // of these
	Edges        map[string]EdgeText `json:"edges,omitempty"`         // what each edge of the paths allows and how to fix it
	Notes        []string            `json:"notes,omitempty"`
}

const (
	defaultPaths = 10
	maxPaths     = 50
	maxSteps     = 32
	maxExplained = 10   // blocked steps
	maxNested    = 8    // memberships in memberships, real ones have fewer
	maxShownID   = 512  // bytes of an ID that tells two names apart
	checkEvery   = 4096 // steps between two looks at the context
)

const (
	noteIsTarget = "a start is the target itself, or an administrator by what it is"
	noteNoCaller = "the exports do not say who made them: name the identities to start from"
	noteLong     = "a path has more than 32 steps: only the first 31 and the last one are shown"
	noteCovered  = "an identity that lies on the way of another one is not listed by itself"
	noteNoTarget = "the exports have no administrator to look for here, so that there is no path says nothing"
	noteMembers  = "an identity that has the target or the rights of an administrator by a membership is not listed: the edges into the target show it"
	noteCut      = "a limit cut the data, so ways or blocked steps can be missing: "
)

// Paths gives the shortest ways from the starts of q to its target. Each way begins with
// another step, so all of them have to be closed. A way ends at the first administrator, not
// at what this one reaches in turn. From one provider into another it is the shortest way of
// each identity and workload, unless q names the starts.
func (g *Graph) Paths(ctx context.Context, q Query) (Paths, error) {
	if q.Provider == Cross && len(q.From) == 0 {
		return g.answer(ctx, q, nil, true)
	}
	starts, err := g.starts(ctx, q)
	if err != nil {
		return Paths{}, err
	}
	return g.answer(ctx, q, starts, false)
}

// Exposed gives the shortest way of each identity and workload that is neither a start of q
// nor an administrator by what it is. Several with the same first step stand together.
func (g *Graph) Exposed(ctx context.Context, q Query) (Paths, error) {
	starts, err := g.starts(ctx, q)
	if err != nil {
		return Paths{}, err
	}
	return g.answer(ctx, q, starts, true)
}

func (g *Graph) starts(ctx context.Context, q Query) ([]int32, error) {
	var out []int32
	for _, name := range q.From {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		i, err := g.Find(name)
		if err != nil {
			return nil, err
		}
		out = append(out, i)
	}
	if len(q.From) == 0 {
		for i, n := range g.nodes {
			if n.first() {
				out = append(out, int32(i))
			}
		}
	}
	return out, nil
}

// first tells whether a way that begins here is of most interest: whoever made the exports, and
// everyone outside.
func (n *node) first() bool { return n.caller || n.start == startPublic || n.start == startOutside }

// answer looks for the ways of the starts, or for one of each identity and workload that is
// none of them.
func (g *Graph) answer(ctx context.Context, q Query, starts []int32, each bool) (Paths, error) {
	to := int32(-1)
	if q.To != "" {
		var err error
		if to, err = g.Find(q.To); err != nil {
			return Paths{}, err
		}
	}
	r := &result{g: g, ctx: ctx, note: map[string]bool{}}
	if len(q.From) == 0 && q.Provider != Cross && !slices.ContainsFunc(g.nodes, func(n node) bool { return n.caller }) {
		r.note[noteNoCaller] = true
	}
	targets := []Provider{q.Provider}
	if q.Provider == Cross {
		targets = []Provider{AWS, GCP, Azure, Kubernetes}
	}
	var ways []way
	blocks := map[int]distance{} // positions in g.blocked, with what would be left of the way
	found := false
	for _, p := range targets {
		s := g.search(ctx, q, p, to)
		if s == nil {
			continue
		}
		found, s.note = true, r.note
		if each {
			ways = append(ways, s.each(starts)...)
		} else {
			ways = append(ways, s.ways(starts)...)
			if len(q.From) > 0 {
				s.missed(blocks)
			}
		}
		if err := ctx.Err(); err != nil {
			return Paths{}, err
		}
	}
	if !found {
		r.note[noteNoTarget] = true
	}
	slices.SortFunc(ways, compareWays)
	for _, w := range ways {
		r.Total += 1 + len(w.like)
	}
	if q.Limit <= 0 {
		q.Limit = defaultPaths
	}
	return r.show(r.choose(ways, min(q.Limit, maxPaths)), blocks)
}

// distance has the weight of a way in the upper half and its steps in the lower one, so
// that of two ways with the same weight the one with fewer steps is shorter.
type distance uint64

const never distance = math.MaxUint64

func (e *edge) length() distance { return distance(e.cost())<<32 + 1 }

// free tells whether whoever controls the start of the edge has its end already: a
// membership, or the identity that something runs with.
func (e *edge) free() bool { return e.cost() == 0 }

// search looks for ways to one set of targets.
type search struct {
	g        *Graph
	ctx      context.Context
	note     map[string]bool // of the answer
	complete bool
	cross    Provider // the starts are not of this one
	target   []bool
	depth    []int32    // free edges from a start to this node; -1 when no start has it
	came     []int32    // the last edge of that way, -1 at a start
	far      []distance // to the closest target
	next     []int32    // the first edge of that way
}

// search is nil when there is nothing to look for. The target is to, or every administrator
// of the provider p when to is -1.
func (g *Graph) search(ctx context.Context, q Query, p Provider, to int32) *search {
	n := len(g.nodes)
	s := &search{g: g, ctx: ctx, complete: q.Complete, target: make([]bool, n), depth: make([]int32, n), came: make([]int32, n), far: make([]distance, n), next: make([]int32, n)}
	if q.Provider == Cross {
		s.cross = p
	}
	some, twin := false, int32(-1)
	if to >= 0 { // who acts as a service account at the API server controls it too, and the other way round
		twin = max(g.atAPI(to), g.whole(to)) // it has one of them at most
	}
	for i, one := range g.nodes {
		s.depth[i], s.came[i], s.far[i] = -1, -1, never
		s.target[i] = int32(i) == to || int32(i) == twin && twin >= 0 || to < 0 && one.target
		s.target[i] = s.target[i] && (p == "" || to >= 0 && s.cross == "" || one.provider == p)
		some = some || s.target[i]
	}
	if to >= 0 { // whoever gets into one of its pods is in the workload
		for _, pod := range g.podsOf(to) {
			s.target[pod] = s.target[to]
		}
	}
	if !some {
		return nil
	}
	return s
}

// stop tells in the n-th step of a loop whether nobody waits for the answer any more. What
// was found until then is worth nothing, so answer looks at the context after each search.
func (s *search) stop(n int) bool { return n%checkEvery == 0 && s.ctx.Err() != nil }

func (s *search) allows(e *edge) bool { return !s.complete || e.status != statusConditional }

// climb finds what the starts have through free edges, level by level. It does not go on
// behind a target, where a way ends.
func (s *search) climb(starts []int32) {
	var level []int32
	reach := func(i, edge, depth int32) {
		if s.depth[i] < 0 {
			s.depth[i], s.came[i] = depth, edge
			level = append(level, i)
		}
	}
	for _, i := range starts {
		if s.cross == "" || s.g.nodes[i].provider != s.cross {
			if s.target[i] {
				s.note[noteIsTarget] = true
			}
			reach(i, -1, 0)
		}
	}
	for depth := int32(1); len(level) > 0 && s.ctx.Err() == nil; depth++ {
		below := level
		level = nil
		for _, i := range below {
			if s.target[i] {
				continue
			}
			for at := s.g.out[i]; at < s.g.out[i+1]; at++ {
				if e := &s.g.edges[at]; e.free() {
					reach(e.to, at, depth)
				}
			}
		}
	}
}

// measure computes the distance of every node to its closest target (Dijkstra, backwards
// from the targets). A way through something that the starts have already would be a detour
// for them, so that gets no distance unless it is a target.
func (s *search) measure() {
	var q queue
	for i, target := range s.target {
		if target {
			s.far[i] = 0
			q.push(item{0, int32(i)})
		}
	}
	for n := 0; len(q) > 0 && !s.stop(n); n++ {
		it := q.pop()
		if it.far > s.far[it.node] { // a shorter way was found since
			continue
		}
		for _, at := range s.g.inward[s.g.in[it.node]:s.g.in[it.node+1]] {
			e := &s.g.edges[at]
			if !s.allows(e) || s.depth[e.from] >= 0 {
				continue
			}
			if far := it.far + e.length(); far < s.far[e.from] {
				s.far[e.from], s.next[e.from] = far, at
				q.push(item{far, e.from})
			} else if far == s.far[e.from] && s.before(at, s.next[e.from]) {
				s.next[e.from] = at
			}
		}
	}
}

// before chooses between two edges of a node with the same distance, by what they lead to. Pods
// get other names all the time: the workload counts in their place, and then what follows, so that
// the way that is shown stays the same one.
func (s *search) before(x, y int32) bool {
	id := func(i int32) string {
		if of := s.g.podOf(i); of >= 0 {
			i = of
		}
		return s.g.nodes[i].id
	}
	for {
		one, two := &s.g.edges[x], &s.g.edges[y]
		c := cmp.Or(cmp.Compare(id(one.to), id(two.to)), cmp.Compare(one.kind.name, two.kind.name))
		if c != 0 || one.to == two.to || s.target[one.to] {
			return c < 0
		}
		x, y = s.next[one.to], s.next[two.to]
	}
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

// way is a way to a target, given by one of its edges: the first one that is not free, or
// the first one of all when it is the way of one node.
type way struct {
	s     *search
	far   distance
	edge  int32
	class start   // of the node whose way it is; startNone for the ways of the starts of a query
	like  []int32 // the first edges of the other nodes of this class with the same step
}

func compareWays(x, y way) int {
	return cmp.Or(cmp.Compare(x.far, y.far), cmp.Compare(x.edge, y.edge), cmp.Compare(x.s.cross, y.s.cross))
}

// workload gives the start that has this node as one of its pods, or else the node itself.
func (s *search) workload(i int32) int32 {
	if at := s.came[i]; at >= 0 && s.g.edges[at].kind == &kubeOneOf {
		return s.g.edges[at].from
	}
	return i
}

// alike gives the workload of a pod on a way when its own way goes on with the same step as the
// one of this pod, or else -1. A workload with several pods has no steps but those to them.
func (s *search) alike(pod int32) int32 {
	of := s.g.podOf(pod)
	if of < 0 {
		return -1
	}
	first := s.g.edges[s.next[of]].to
	if first != pod && (s.target[first] || s.g.step(&s.g.edges[s.next[first]]) != s.g.step(&s.g.edges[s.next[pod]])) {
		return -1
	}
	return of
}

// step is what makes the first steps of several nodes alike.
type step struct {
	class  start // of the nodes
	from   int32 // or their workload
	kind   *kind
	to     int32
	status status
	open   [maxGrounds]int32
}

func (g *Graph) step(e *edge) step {
	out := step{kind: e.kind, to: e.to, status: e.status}
	for i, at := range e.grounds {
		if g.grounds[at].open {
			out.open[i] = at
		}
	}
	return out
}

// ways gives every way of the starts. What a policy of a group allows can show at its members
// as well. That is one way, and the one that names the group is given. So is a step that several
// pods of a workload have.
func (s *search) ways(starts []int32) []way {
	s.climb(starts)
	s.measure()
	admin := s.administrators()
	var out []way
	twice, pods := map[int32]bool{}, map[step]bool{}
	for i, depth := range s.depth {
		if s.stop(i) {
			break
		}
		if depth < 0 || s.target[i] {
			continue
		}
		for at := s.g.out[i]; at < s.g.out[i+1]; at++ {
			e := &s.g.edges[at]
			if !s.allows(e) || s.far[e.to] == never {
				continue
			}
			of := s.workload(int32(i))
			if admin[i] && s.depth[of] > 0 && !(e.free() && s.target[e.to]) { // the way to i is the finding
				continue
			}
			if of != int32(i) {
				one := s.g.step(e)
				if one.from = of; pods[one] {
					continue
				}
				pods[one] = true
			}
			out = append(out, way{s: s, far: s.far[e.to] + e.length() + distance(depth), edge: at})
			for j, n := s.came[i], 0; j >= 0 && n < maxNested; n++ {
				member := s.g.edges[j].from
				if same := s.g.same(member, e); same >= 0 {
					twice[same] = true
				}
				j = s.came[member]
			}
		}
	}
	return slices.DeleteFunc(out, func(w way) bool { return twice[w.edge] })
}

// same gives the edge of a node that says the same as e does for another one, or -1.
func (g *Graph) same(from int32, e *edge) int32 {
	edges := g.edges[g.out[from]:g.out[from+1]]
	i, _ := slices.BinarySearchFunc(edges, e.to, func(one edge, to int32) int { return cmp.Compare(one.to, to) })
	for ; i < len(edges) && edges[i].to == e.to; i++ {
		if one := edges[i]; one.kind == e.kind && one.status == e.status && one.grounds == e.grounds {
			return g.out[from] + int32(i)
		}
	}
	return -1
}

// sharing counts the starts that have this node through free edges.
func (s *search) sharing(node int32) int {
	from := make([]bool, len(s.depth))
	from[node] = true
	count := 0
	for i, has := range s.flood(from, func(i int32, reach func(int32)) {
		for _, at := range s.g.inward[s.g.in[i]:s.g.in[i+1]] {
			if e := &s.g.edges[at]; e.free() && !s.target[e.from] {
				reach(e.from)
			}
		}
	}) {
		if has && s.depth[i] == 0 {
			count++
		}
	}
	return count
}

// flood gives the nodes of from and all that next reaches from them, step by step.
func (s *search) flood(from []bool, next func(i int32, reach func(int32))) []bool {
	out := slices.Clone(from)
	var waiting []int32
	for i, is := range out {
		if is {
			waiting = append(waiting, int32(i))
		}
	}
	reach := func(i int32) {
		if !out[i] {
			out[i] = true
			waiting = append(waiting, i)
		}
	}
	for n := 0; len(waiting) > 0 && !s.stop(n); n++ {
		i := waiting[len(waiting)-1]
		waiting = waiting[:len(waiting)-1]
		next(i, reach)
	}
	return out
}

// administrators gives the targets and everything that has one through free edges.
func (s *search) administrators() []bool {
	return s.flood(s.target, func(i int32, reach func(int32)) {
		for _, at := range s.g.inward[s.g.in[i]:s.g.in[i+1]] {
			if e := &s.g.edges[at]; e.free() {
				reach(e.from)
			}
		}
	})
}

// missed adds the blocked steps that would help the starts of ways: those that lead to a
// target, through something that the starts do not get for certain in another way.
func (s *search) missed(blocks map[int]distance) {
	have := make([]bool, len(s.depth))
	for i, depth := range s.depth {
		have[i] = depth >= 0
	}
	sure := s.flood(have, func(i int32, reach func(int32)) {
		for at := s.g.out[i]; at < s.g.out[i+1]; at++ {
			if e := &s.g.edges[at]; e.status != statusConditional {
				reach(e.to)
			}
		}
	})
	type denied struct {
		of, to, by int32
		kind       *kind
	}
	pods := map[denied]bool{}
	for i, b := range s.g.blocked {
		from, whole := b.from, s.g.whole(b.to)
		if at := s.g.atAPI(from); !have[from] && at >= 0 { // it is denied to who acts as the account too
			from = at
		}
		if !have[from] || s.target[from] || sure[b.to] || whole >= 0 && sure[whole] || s.far[b.to] == never {
			continue
		}
		if of := s.workload(from); of != from { // once for all of its pods
			one := denied{of, b.to, b.by, b.kind}
			if pods[one] {
				continue
			}
			pods[one] = true
		}
		if far, ok := blocks[i]; !ok || s.far[b.to] < far {
			blocks[i] = s.far[b.to]
		}
	}
}

// each gives the shortest way of every identity and workload that the starts do not have,
// also when it leads through the starts. Those of one class with the same first step, as
// certain and with the same open points, are one. For a workload it is the step of its pod.
func (s *search) each(starts []int32) []way {
	s.measure()
	s.climb(starts)
	admin := s.administrators()
	var all []way
	for i, n := range s.g.nodes {
		if s.stop(i) {
			return nil
		}
		if n.start == startNone || s.depth[i] >= 0 || s.target[i] || s.far[i] == never || s.cross != "" && n.provider == s.cross {
			continue
		}
		// In another provider it is no membership that is known there.
		if s.cross == "" && admin[i] && (n.start == startPerson || n.start == startRobot) {
			s.note[noteMembers] = true
			continue
		}
		all = append(all, way{s: s, far: s.far[i], edge: s.next[i], class: n.start})
	}
	slices.SortFunc(all, compareWays)
	first := map[step]int{}
	var out []way
	for _, w := range all {
		e := &s.g.edges[w.edge]
		if e.kind == &kubeOneOf && !s.target[e.to] {
			e = &s.g.edges[s.next[e.to]]
		}
		key := s.g.step(e)
		key.class = w.class
		if at, ok := first[key]; ok {
			out[at].like = append(out[at].like, w.edge)
			continue
		}
		first[key] = len(out)
		out = append(out, w)
	}
	return out
}

// result is an answer in the making.
type result struct {
	Paths
	g    *Graph
	ctx  context.Context
	note map[string]bool
}

// choose picks the ways to show. Those of the starts of a query are taken as they come. Of
// the others every class has its turn: the shortest way of each, then the second one of each.
// One that is only the rest of another one is left out.
func (r *result) choose(ways []way, limit int) []way {
	if len(ways) > 0 && ways[0].class == startNone {
		return ways[:min(limit, len(ways))]
	}
	var classes [startRobot + 1][]way
	for _, w := range ways {
		classes[w.class] = append(classes[w.class], w)
	}
	type place struct {
		s    *search
		node int32
	}
	start := func(s *search, edge int32) place { return place{s, r.g.edges[edge].from} }
	covered := map[place]bool{}
	var out []way
	for more := true; more; {
		more = false
		for class := range classes {
			for len(classes[class]) > 0 && len(out) < limit {
				w := classes[class][0]
				classes[class] = classes[class][1:]
				edges := append([]int32{w.edge}, w.like...)
				i := slices.IndexFunc(edges, func(edge int32) bool { return !covered[start(w.s, edge)] })
				if i < 0 {
					r.note[noteCovered] = true
					continue
				}
				w.edge = edges[i]
				at := start(w.s, w.edge)
				var met []place
				for !w.s.target[at.node] {
					if of := (place{w.s, w.s.alike(at.node)}); of.node >= 0 {
						if covered[of] {
							met = append(met, of)
						}
						covered[of] = true
					}
					if covered[at] {
						break
					}
					covered[at] = true
					at.node = r.g.edges[w.s.next[at.node]].to
				}
				met = append(met, at)
				// From there it goes on like a way before, which can be only the rest of this one.
				if rest := slices.IndexFunc(out, func(o way) bool { return len(o.like) == 0 && slices.Contains(met, start(o.s, o.edge)) }); rest >= 0 {
					out = slices.Delete(out, rest, rest+1)
					r.note[noteCovered] = true
				}
				out, more = append(out, w), true
				break
			}
		}
	}
	return out
}

// edges gives all edges of a way.
func (w way) edges() []int32 {
	g := w.s.g
	var out []int32
	for at := w.s.came[g.edges[w.edge].from]; at >= 0; at = w.s.came[g.edges[at].from] {
		out = append(out, at)
	}
	slices.Reverse(out)
	out = append(out, w.edge)
	for i := g.edges[w.edge].to; !w.s.target[i]; i = g.edges[w.s.next[i]].to {
		out = append(out, w.s.next[i])
	}
	return out
}

// show writes out the chosen ways and the blocked steps.
func (r *result) show(ways []way, blocks map[int]distance) (Paths, error) {
	r.Paths.Paths, r.Edges = []Path{}, map[string]EdgeText{}
	steps := make([][]int32, len(ways))
	var nodes []int32
	for i, w := range ways {
		if err := r.ctx.Err(); err != nil {
			return Paths{}, err
		}
		edges, others := w.edges(), len(w.like)
		if w.class == startNone {
			others = w.s.sharing(r.g.edges[w.edge].from) - 1
		}
		r.Paths.Paths = append(r.Paths.Paths, Path{Weight: int(w.far >> 32), Status: r.g.status(edges).String(), Others: others})
		if len(edges) > maxSteps {
			edges = append(edges[:maxSteps-1:maxSteps-1], edges[len(edges)-1])
			r.note[noteLong] = true
		}
		for _, at := range edges {
			nodes = append(nodes, r.g.edges[at].from, r.g.edges[at].to)
			if of := r.g.podOf(r.g.edges[at].to); of >= 0 {
				nodes = append(nodes, of)
			}
		}
		steps[i] = edges
	}
	order := slices.SortedFunc(maps.Keys(blocks), func(x, y int) int { return cmp.Or(cmp.Compare(blocks[x], blocks[y]), cmp.Compare(x, y)) })
	r.BlockedTotal = len(order)
	order = order[:min(maxExplained, len(order))]
	for _, i := range order {
		nodes = append(nodes, r.g.blocked[i].from, r.g.blocked[i].to)
	}
	names := r.g.names(nodes)
	for i, edges := range steps {
		p := &r.Paths.Paths[i]
		for _, at := range edges {
			e := &r.g.edges[at]
			step := Step{From: names[e.from], Edge: e.kind.name, To: names[e.to], Status: e.status.String()}
			if of := r.g.podOf(e.to); of >= 0 {
				step.Of = names[of]
			}
			step.Because, step.Check = r.g.reasons(e)
			p.Steps = append(p.Steps, step)
			r.Edges[e.kind.name] = e.kind.text()
		}
		p.Start, p.Target = p.Steps[0].From, p.Steps[len(p.Steps)-1].To
	}
	for _, i := range order {
		r.Blocked = append(r.Blocked, r.g.explained(&r.g.blocked[i], names))
	}
	r.Notes = slices.Sorted(maps.Keys(r.note))
	if len(r.g.full) > 0 {
		r.Notes = append(r.Notes, noteCut+strings.Join(listed(r.g.full), ", "))
	}
	return r.Paths, nil
}

func (g *Graph) explained(b *blocked, names map[int32]string) Blocked {
	return Blocked{From: names[b.from], Edge: b.kind.name, To: names[b.to], By: g.grounds[b.by].text}
}

// status of a way: conditional when a step is, and verified when the provider confirmed
// every step that is more than a membership or an identity that something runs with.
func (g *Graph) status(edges []int32) status {
	out := statusVerified
	policies := 0
	for _, at := range edges {
		e := &g.edges[at]
		if e.status == statusConditional {
			return statusConditional
		}
		if e.kind.weight > 0 {
			if policies++; e.status != statusVerified {
				out = statusStatic
			}
		}
	}
	if policies == 0 {
		return statusStatic
	}
	return out
}

// reasons gives what an edge rests on, and what of it the exports cannot decide.
func (g *Graph) reasons(e *edge) (because, check []string) {
	for _, i := range e.grounds {
		if i == 0 {
			break
		}
		if one := g.grounds[i]; one.open {
			check = append(check, one.text)
		} else {
			because = append(because, one.text)
		}
	}
	return because, check
}

// label is how a node is shown. The names of what the exports list were chosen by somebody
// and can look like anything, so these have their kind and their place always. The names of
// the others are phrases of this package, most of which say both.
func (n *node) label() string {
	chosen := n.start >= startWorkload || n.isPod()
	out := n.name
	if chosen || !strings.Contains(n.name, n.kind) && (n.provider == Azure || !strings.Contains(n.name, " ")) {
		out = n.kind + " " + out
	}
	told := !chosen && n.provider != Kubernetes && strings.Contains(n.name, n.place) ||
		strings.HasSuffix(n.name, " of "+n.place) || strings.Contains(n.name, "@"+n.place+".") // the address of a service account
	if n.place != "" && !told {
		out += " (" + n.place + ")"
	}
	return out
}

// names gives the labels of these nodes. Where several nodes of the graph have the same one,
// such as two applications with one name, the ID follows. Find knows both forms.
func (g *Graph) names(nodes []int32) map[int32]string {
	out, count := map[int32]string{}, map[string]int{}
	for _, i := range nodes {
		if _, ok := out[i]; !ok {
			out[i] = g.nodes[i].label()
			count[out[i]] = 0
		}
	}
	if len(out) == 0 {
		return out
	}
	for i := range g.nodes {
		label := g.nodes[i].label()
		if n, ok := count[label]; ok {
			count[label] = n + 1
		}
	}
	for i, label := range out {
		if count[label] > 1 {
			out[i] = label + " [" + clean(g.nodes[i].id, maxShownID) + "]"
		}
	}
	return out
}

// Find gives the node that a caller names: by its ID, such as an ARN; by its name as the
// paths show it; or, when only one node fits, by an email address, the ID of an object, an
// account, a project or a cluster, or the bare name.
func (g *Graph) Find(name string) (int32, error) {
	name = clean(name, maxKey)
	if name == "" {
		return -1, fmt.Errorf("nothing has an empty name")
	}
	if i, ok := g.index[name]; ok {
		return i, nil
	}
	low := strings.ToLower(name)
	var known []int32
	for _, id := range []string{
		awsAdminID(name), gcpMemberID(name), gcpMemberID("serviceAccount:" + low), gcpMemberID("user:" + low), gcpMemberID("group:" + low),
		gcpControlID(name), gcpControlID("projects/" + name), azureSubjectID(low), azureControlID(low), azureControlID("/subscriptions/" + low), kubeAdminID(name),
	} {
		if i, ok := g.index[id]; ok {
			known = append(known, i)
		}
	}
	account := strings.Replace(strings.TrimPrefix(name, "system:serviceaccount:"), ":", "/", 1)
	var exact, full, bare []int32
	for i := range g.nodes {
		n := &g.nodes[i]
		switch label := n.label(); {
		case name == label:
			exact = append(exact, int32(i))
		case strings.EqualFold(name, label) || strings.EqualFold(name, n.id):
			full = append(full, int32(i))
		case slices.Contains(known, int32(i)) || strings.EqualFold(name, n.name) || strings.EqualFold(name, n.kind+" "+n.name) ||
			account != name && n.kind == "service account" && n.name == account:
			bare = append(bare, int32(i))
		}
	}
	for _, fit := range [][]int32{exact, full, bare} {
		switch len(fit) {
		case 0:
			continue
		case 1:
			return fit[0], nil
		}
		return -1, g.several(name, fit)
	}
	// The ID as answers show it, also behind a name.
	id := name
	if at := strings.LastIndex(name, " ["); at >= 0 && strings.HasSuffix(name, "]") {
		id = name[at+2 : len(name)-1]
	}
	var shown []int32
	for i := range g.nodes {
		if full := g.nodes[i].id; clean(full, maxKey) == id || clean(full, maxShownID) == id {
			shown = append(shown, int32(i))
		}
	}
	if len(shown) == 1 {
		return shown[0], nil
	}
	return -1, fmt.Errorf("nothing with the name %q in the exports", clean(name, maxLabel))
}

func (g *Graph) several(name string, fit []int32) error {
	const shown = 5
	var labels []string
	for _, i := range fit[:min(shown, len(fit))] {
		labels = append(labels, fmt.Sprintf("%s (ID %s)", g.nodes[i].label(), clean(g.nodes[i].id, maxShownID)))
	}
	if more := len(fit) - shown; more > 0 {
		labels = append(labels, fmt.Sprintf("and %d more", more))
	}
	return fmt.Errorf("%q fits more than one: %s", clean(name, maxLabel), strings.Join(labels, ", "))
}
