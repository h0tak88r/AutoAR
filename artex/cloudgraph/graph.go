package cloudgraph

import (
	"cmp"
	"context"
	"maps"
	"slices"
)

// node is a principal, something that runs, or the control of a whole: an account, a
// project, a namespace, a cluster.
type node struct {
	id       string
	provider Provider
	kind     string // shown, such as "role" or "pod"
	name     string // shown, and what a caller asks for
	place    string // the account, project, subscription or cluster
	start    start
	target   bool // its control is the control of an account, an organization or a cluster
	caller   bool // the exports were made with it
}

// start says who can begin a way at a node.
type start uint8

const (
	startNone     start = iota // nobody: it only stands for the control of something
	startPublic                // anyone, also without an account
	startOutside               // an identity of another account, tenant or token issuer
	startWorkload              // whoever gets control of code that runs there
	startPerson                // a user or a group
	startRobot                 // a role or a service account
)

// kind is a way to get from the control of one node to the control of another.
type kind struct {
	name     string // the permission or setting, such as iam:CreateAccessKey
	provider Provider
	weight   uint8  // 0 for a membership, 1 to 5 for the effort
	allows   string // what it allows
	needs    string // what has to be true as well and no export shows
	fix      string
}

// status says how sure an edge is.
type status uint8

const (
	statusStatic      status = iota // follows from the exports
	statusVerified                  // and the provider itself said so: policy simulation or access review
	statusConditional               // depends on something that the exports leave open
)

var statusNames = [...]string{"static_snapshot", "verified_by_policy_sim", "conditional"}

func (s status) String() string { return statusNames[s] }

// ground is what an edge rests on: a statement, a binding, a setting.
type ground struct {
	text string
	open bool // the exports cannot decide it, so the edge is conditional
}

// maxGrounds is the number of grounds that an edge has room for.
const maxGrounds = 6

type edge struct {
	from, to int32
	kind     *kind
	status   status
	grounds  [maxGrounds]int32 // positions in the list of grounds; 0 is none
}

// openWeight is what an open point adds to the weight of an edge.
const openWeight = 6

func (e *edge) cost() int {
	if e.status == statusConditional {
		return int(e.kind.weight) + openWeight
	}
	return int(e.kind.weight)
}

// blocked is an edge that would be there without a deny, a boundary or another limit.
type blocked struct {
	from, to int32
	kind     *kind
	by       int32 // the ground that takes it away
}

// exposure is a setting that is worth a look by itself, on a way or not.
type exposure struct {
	title, fix string
}

type exposed struct {
	*exposure
	count int
	names []string // the first ones
}

// Graph is what the collected records mean: who can get control of what.
type Graph struct {
	nodes   []node
	index   map[string]int32 // by ID
	edges   []edge           // by from
	out     []int32          // the edges of node i are edges[out[i]:out[i+1]]
	inward  []int32          // positions in edges, by to
	in      []int32          // the edges to node i are at inward[in[i]:in[i+1]]
	pods    map[int32]int32  // of workloads that have several, with their workload
	grounds []ground
	blocked []blocked // by from
	exposed []exposed
	notes   []string // what was not assessed
	full    []string
	src     *Collector
}

// builder turns records into nodes and edges.
type builder struct {
	*Collector
	ctx     context.Context
	work    int
	cut     map[string]bool
	nodes   []node
	index   map[string]int32
	edges   []edge
	grounds []ground
	known   map[ground]int32
	blocks  []blocked
	exposed map[*exposure]*exposed
	order   []*exposure
	notes   map[string]bool

	// What each provider knows, for the ways from one to another.
	awsView   *awsView
	gcpView   *gcpView
	azureView *azureView
	kubeView  *kubeView
}

func newBuilder(ctx context.Context, c *Collector) *builder {
	return &builder{
		Collector: c, ctx: ctx, work: c.lim.Work, cut: maps.Clone(c.full), index: map[string]int32{},
		grounds: []ground{{}}, known: map[ground]int32{}, exposed: map[*exposure]*exposed{}, notes: map[string]bool{},
		awsView: &awsView{}, gcpView: &gcpView{}, azureView: &azureView{},
	}
}

// Graph computes who can get control of what. It leaves the collector as it is.
func (c *Collector) Graph(ctx context.Context) (*Graph, error) {
	b := newBuilder(ctx, c)
	for _, step := range []func(){b.aws, b.gcp, b.azure, b.kube, b.bridges} {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		b.work = c.lim.Work // each has its own, so that a hostile export of one provider does not hide the others
		step()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return b.finish(), nil
}

// spend takes n steps from the budget. After false the evaluation has to end: the budget is
// used up, or nobody waits for the result any more. No edge is taken after that, because
// what would forbid it may not have been looked at.
func (b *builder) spend(n int) bool {
	before := b.work >> 20
	if b.work >= 0 {
		b.work -= n
	}
	if b.work >= 0 && b.work>>20 != before && b.ctx.Err() != nil {
		b.work = -1
	}
	if b.work < 0 {
		b.cut[fullWork] = true
		return false
	}
	return true
}

// maxPairs is how many steps one pattern may need. No real pattern and name come near it, and
// nothing could stop the comparison. A guess would be wrong for a deny or for an allow, so
// one that is larger uses up the budget.
const maxPairs = 1 << 28

// like tells whether s fits a pattern with "*" and "?".
func (b *builder) like(pattern, s string) bool {
	if b.work < 0 || len(pattern)*len(s) > maxPairs {
		b.spend(b.work + 1)
		return false
	}
	ok, steps := like(pattern, s)
	return b.spend(1+steps/16) && ok
}

// node gives the node with this ID, made when it is new. It is -1 when there is no room, and
// every method of the builder ignores that number.
func (b *builder) node(n node) int32 {
	if i, ok := b.index[n.id]; ok {
		return i
	}
	if n.id == "" {
		return -1
	}
	if len(b.nodes) >= 2*b.lim.Objects {
		b.cut[fullObjects] = true
		return -1
	}
	i := int32(len(b.nodes))
	b.index[n.id] = i
	n.kind, n.name, n.place = clean(n.kind, maxLabel), clean(n.name, maxLabel), clean(n.place, maxLabel)
	b.nodes = append(b.nodes, n)
	return i
}

// find gives the node with this ID, or -1.
func (b *builder) find(id string) int32 {
	if i, ok := b.index[id]; ok {
		return i
	}
	return -1
}

// target marks a principal that has the control of an account, an organization or a cluster
// itself. A way ends there. Not for a principal that stands for many, such as all signed-in
// users: that is the start of a way, so it gets an edge to the control.
func (b *builder) target(n int32) {
	if n >= 0 {
		b.nodes[n].target = true
	}
}

// caller marks the identity that made the exports, whose ways are of most interest.
func (b *builder) caller(n int32) {
	if n >= 0 {
		b.nodes[n].caller = true
	}
}

// ground gives the number of a text that an edge rests on. The same text has one number.
func (b *builder) ground(text string) int32 { return b.addGround(ground{text: text}) }

// open is a ground that the exports cannot decide.
func (b *builder) open(text string) int32 { return b.addGround(ground{text: text, open: true}) }

func (b *builder) addGround(g ground) int32 {
	g.text = clean(g.text, 2*maxLabel)
	if g.text == "" || b.work < 0 {
		return 0
	}
	i, ok := b.known[g]
	if !ok {
		if len(b.grounds) > 4*b.lim.Objects { // an edge without its open point would look certain
			b.spend(b.work + 1)
			return 0
		}
		i = int32(len(b.grounds))
		b.known[g] = i
		b.grounds = append(b.grounds, g)
	}
	return i
}

// edge adds an edge. An open ground makes it conditional; verified says that the provider
// itself confirmed what it needs. Room for grounds is limited, so the ones that decide come
// first.
func (b *builder) edge(from, to int32, k *kind, verified bool, grounds ...int32) {
	if from < 0 || to < 0 || from == to && k != &kubeIssue || b.work < 0 { // see apart
		return
	}
	if len(b.edges) >= b.lim.Edges {
		b.cut[fullEdges] = true
		return
	}
	e := edge{from: from, to: to, kind: k}
	if verified {
		e.status = statusVerified
	}
	n := 0
	for _, g := range grounds {
		if g == 0 || slices.Contains(e.grounds[:n], g) {
			continue
		}
		if b.grounds[g].open {
			e.status = statusConditional
		}
		if n < maxGrounds {
			e.grounds[n] = g
			n++
		} else if b.grounds[g].open { // what has to be checked is worth more than one more reason
			e.grounds[n-1] = g
		}
	}
	b.edges = append(b.edges, e)
}

// maxBlocked bounds the edges that are kept only to explain why they are not there.
const maxBlocked = 100_000

func (b *builder) block(from, to int32, k *kind, by int32) {
	if from < 0 || to < 0 || from == to || b.work < 0 {
		return
	}
	if len(b.blocks) >= maxBlocked {
		b.cut[fullBlocked] = true
		return
	}
	b.blocks = append(b.blocks, blocked{from, to, k, by})
}

// maxExposed is how many names an exposure shows.
const maxExposed = 10

func (b *builder) expose(e *exposure, name string) {
	x := b.exposed[e]
	if x == nil {
		x = &exposed{exposure: e}
		b.exposed[e] = x
		b.order = append(b.order, e)
	}
	if x.count++; len(x.names) < maxExposed {
		x.names = append(x.names, clean(name, maxLabel))
	}
}

// note says what was not assessed, in a fixed text.
func (b *builder) note(text string) { b.notes[text] = true }

// finish sorts the edges. Of several with the same nodes and name the surest one stays.
func (b *builder) finish() *Graph {
	slices.SortStableFunc(b.edges, func(x, y edge) int {
		return cmp.Or(cmp.Compare(x.from, y.from), cmp.Compare(x.to, y.to), cmp.Compare(x.kind.name, y.kind.name), cmp.Compare(x.cost(), y.cost()),
			cmp.Compare(y.status, x.status))
	})
	b.edges = slices.CompactFunc(b.edges, func(x, y edge) bool { return x.from == y.from && x.to == y.to && x.kind.name == y.kind.name })
	slices.SortStableFunc(b.blocks, func(x, y blocked) int {
		return cmp.Or(cmp.Compare(x.from, y.from), cmp.Compare(x.to, y.to), cmp.Compare(x.kind.name, y.kind.name))
	})
	b.blocks = slices.CompactFunc(b.blocks, func(x, y blocked) bool { return x.from == y.from && x.to == y.to && x.kind.name == y.kind.name })
	n := len(b.nodes)
	g := &Graph{
		nodes: b.nodes, index: b.index, edges: b.edges, out: make([]int32, n+1), inward: make([]int32, len(b.edges)), in: make([]int32, n+1),
		grounds: b.grounds, blocked: b.blocks, notes: slices.Sorted(maps.Keys(b.notes)), full: slices.Sorted(maps.Keys(b.cut)),
		pods: map[int32]int32{}, src: b.Collector,
	}
	for _, e := range b.order {
		g.exposed = append(g.exposed, *b.exposed[e])
	}
	for _, e := range b.edges {
		g.out[e.from+1]++
		g.in[e.to+1]++
		if e.kind == &kubeOneOf {
			g.pods[e.to] = e.from
		}
	}
	for i := range n {
		g.out[i+1] += g.out[i]
		g.in[i+1] += g.in[i]
	}
	next := slices.Clone(g.in)
	for i, e := range b.edges {
		g.inward[next[e.to]] = int32(i)
		next[e.to]++
	}
	return g
}

// IDs of the nodes that more than one part of the package knows. An AWS identity or
// resource has its ARN, all others have the prefix of their provider.
func awsAdminID(account string) string       { return "aws:" + account + ":administrator" }
func gcpMemberID(member string) string       { return "gcp:" + member } // a normalized member string, such as serviceAccount:EMAIL
func gcpControlID(resource string) string    { return "gcp:control:" + resource }
func azureSubjectID(object string) string    { return "azure:" + object }
func azureControlID(scope string) string     { return "azure:control:" + scope }
func kubeUserID(cluster, user string) string { return "k8s:" + cluster + ":user:" + user }
func kubeGroupID(cluster, group string) string {
	return "k8s:" + cluster + ":group:" + group
}
func kubeAccountID(cluster, space, name string) string {
	return "k8s:" + cluster + ":account:" + space + "/" + name
}
func kubeWorkloadID(cluster, space, kind, name string) string {
	return "k8s:" + cluster + ":workload:" + space + "/" + kind + "/" + name
}
func kubeNodeID(cluster, name string) string { return "k8s:" + cluster + ":node:" + name }
func kubeAdminID(cluster string) string      { return "k8s:" + cluster + ":administrator" }
