package db

import (
	"cmp"
	"math"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"unicode"
)

// The order in which ready work is taken when something is known about it: what
// earlier runs on a host or a route gained, and what the traffic, the source or the
// world model says about them. Work is placed in a tree task -> host -> route -> leaf,
// and on each level the branch with the best PUCT score is followed. The score needs
// no model call, and the same input always gives the same order.

// PuctSchedulerEnv turns the order off: intents and cells are then taken by priority
// and age alone.
const PuctSchedulerEnv = "ARTEX_PUCT_SCHEDULER"

const (
	puctExplore    = 1.25  // weight of the prior against what was gained
	puctStagnation = 0.15  // cost of runs without a gain
	puctDeadEnds   = 0.25  // cost of dead ends, on top of it
	puctWindow     = 3     // runs after which these two costs are full
	puctMaxParent  = 64    // runs of a parent that count, which bounds the score
	puctMaxBonus   = 1.5   // most that signals add to a prior
	puctMinReward  = -0.35 // a dead end
	puctMaxKey     = 200   // bytes of a key
)

// PuctSchedulerEnabled reports whether ready work is ranked (default on; disabled only
// by ARTEX_PUCT_SCHEDULER=off|false|0|no, case-insensitive).
func PuctSchedulerEnabled() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(PuctSchedulerEnv))) {
	case "0", "false", "off", "no":
		return false
	}
	return true
}

// PuctPath is the place of an intent or a coverage cell in the tree. Its parts come from
// PuctHost, PuctRoute and PuctLeaf on every side: what is written in two ways does not
// meet. An empty part means that it is not known, or that the whole host is meant.
type PuctPath struct {
	Host  string `json:"host,omitempty"`
	Route string `json:"route,omitempty"`
	Leaf  string `json:"leaf,omitempty"` // risk area, vector and actor
}

// PuctOutcome is one finished run.
type PuctOutcome struct {
	PuctPath
	Reward float64
}

// PuctSignal is a sign that a host or a route is worth a look. An empty route stands for
// the whole host.
type PuctSignal struct {
	Host, Route, Kind string
	Weight            float64
}

// PuctItem is one piece of ready work.
type PuctItem struct {
	Path     PuctPath
	Priority int // 0 to 10; more counts as 10
	Visits   int // its own runs without a gain
	Cuts     int // times its branch spent its budget of turns without a gain: each halves its prior
}

// weight is the logit that the item itself gives.
func (it PuctItem) weight() float64 {
	return float64(min(max(it.Priority, 0), 10))/2 - math.Ln2*float64(it.Cuts)
}

// PuctState is what is known about the tree.
type PuctState struct {
	Outcomes []PuctOutcome // newest first
	Running  []PuctPath    // work in progress
	Signals  []PuctSignal
	Pressure map[string]bool // hosts that cost much and gave little
}

// PuctHost is the key of a host: lower case, without port, brackets and final dot.
func PuctHost(host string) string {
	h := strings.ToLower(strings.TrimSpace(host))
	// The colons of a bare IPv6 address start no port.
	if i := strings.LastIndexByte(h, ':'); i > 0 && reNumeric.MatchString(h[i+1:]) && (strings.IndexByte(h, ':') == i || h[i-1] == ']') {
		h = h[:i]
	}
	return puctKey(strings.TrimSuffix(strings.Trim(h, "[]"), "."))
}

// puctIDRe matches what the route templates of the agents fold to an id and TemplatePath
// does not.
var puctIDRe = regexp.MustCompile(`^[0-9a-f-]{8,}$`)

// PuctRoute is the key of a URL path. Ids and placeholders of every notation ({id},
// {uuid}, :id, [redacted]) become {id}; case, percent-encoding, query and a trailing slash
// do not count.
func PuctRoute(path string) string {
	if p, err := url.PathUnescape(path); err == nil {
		path = p
	}
	if i := strings.IndexAny(path, "?#"); i >= 0 {
		path = path[:i]
	}
	if path = strings.TrimSpace(path); path == "" {
		return ""
	}
	var route strings.Builder
	for seg := range strings.SplitSeq(strings.ToLower(TemplatePath(path)), "/") {
		if seg == "" {
			continue
		}
		if strings.IndexByte(":{[<", seg[0]) >= 0 || puctIDRe.MatchString(seg) {
			seg = "{id}"
		}
		route.WriteString("/" + seg)
	}
	return puctKey(cmp.Or(route.String(), "/"))
}

// PuctLeaf is the key of a risk area, vector and actor.
func PuctLeaf(risk, vector, actor string) string {
	parts := []string{risk, vector, actor}
	for i, p := range parts {
		parts[i] = strings.ToLower(strings.TrimSpace(p))
	}
	if risk = strings.Join(parts, "|"); risk == "||" {
		return ""
	}
	return puctKey(risk)
}

// PuctSurface returns the host and route keys of an asset label or a coverage surface: a
// URL, or a bare host with or without a path.
func PuctSurface(surface string) (host, route string) {
	s := strings.TrimSpace(surface)
	if u, err := url.Parse(s); err == nil && u.Host != "" {
		return PuctHost(u.Host), PuctRoute(u.Path)
	}
	if _, rest, ok := strings.Cut(s, "://"); ok {
		s = rest
	}
	if i := strings.IndexByte(s, '/'); i >= 0 {
		s, route = s[:i], PuctRoute(s[i:])
	}
	return PuctHost(s), route
}

// puctKey bounds a key and drops what JSONB cannot store or a log should not show.
func puctKey(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, s)
	if len(s) > puctMaxKey {
		s = strings.ToValidUTF8(s[:puctMaxKey], "")
	}
	return s
}

// puctNode is one node of the tree. Only nodes with waiting items below them exist.
type puctNode struct {
	index map[string]*puctNode
	kids  []*puctNode // in order of first appearance, so that no map order reaches the result
	items []int       // of a leaf: the waiting items, the next one in front

	runs    int     // finished and running ones, and items already ranked
	won     float64 // sum of the rewards
	stale   int     // runs since the last gain
	dead    int     // dead ends among them
	gained  bool
	pressed bool

	// The next item below: its logit, priority, index and own visits.
	bonus       float64
	logit       float64
	prio, first int
	visits      int
}

func (n *puctNode) kid(key string) *puctNode {
	k := n.index[key]
	if k == nil {
		if n.index == nil {
			n.index = map[string]*puctNode{}
		}
		k = &puctNode{}
		n.index[key], n.kids = k, append(n.kids, k)
	}
	return k
}

// along returns the nodes on p, n first, as far as they exist.
func (n *puctNode) along(p PuctPath) []*puctNode {
	path := []*puctNode{n}
	for _, key := range []string{p.Host, p.Route, p.Leaf} {
		if n = n.index[key]; n == nil {
			break
		}
		path = append(path, n)
	}
	return path
}

// record adds a finished run. Runs come newest first, so the ones before the first gain
// are the ones since the last gain.
func (n *puctNode) record(reward float64) {
	n.runs++
	n.won += reward
	switch {
	case n.gained:
	case reward > 0:
		n.gained = true
	default:
		n.stale++
		if reward <= puctMinReward {
			n.dead++
		}
	}
}

// ahead reports whether the next item of n comes before the one of o without any score.
func (n *puctNode) ahead(o *puctNode) bool {
	return cmp.Or(cmp.Compare(o.prio, n.prio), cmp.Compare(n.first, o.first)) < 0
}

// refresh reads the next item of n again.
func (n *puctNode) refresh(items []PuctItem) {
	if len(n.items) > 0 {
		it := items[n.items[0]]
		n.prio, n.first, n.visits = it.Priority, n.items[0], max(it.Visits, 0)
		n.logit = it.weight() + n.bonus
		return
	}
	for i, k := range n.kids {
		if i == 0 || k.ahead(n) {
			n.prio, n.first = k.prio, k.first
		}
		if i == 0 || k.logit > n.logit {
			n.logit = k.logit
		}
	}
}

// score is the PUCT score of n for its share of the prior among its siblings. reach is
// sqrt(runs of the parent + 1).
func (n *puctNode) score(prior, reach float64) float64 {
	stale := min(float64(n.stale)+float64(n.visits), puctWindow) / puctWindow
	if n.pressed {
		stale = 1
	}
	dead := float64(min(n.dead, puctWindow)) / puctWindow
	runs := float64(n.runs)
	return n.won/(runs+1) + puctExplore*prior*reach/(1+runs) - puctStagnation*stale - puctDeadEnds*dead
}

// best returns the child with the best score. The prior is a softmax over the children.
func (n *puctNode) best() *puctNode {
	top, sum := math.Inf(-1), 0.0
	for _, k := range n.kids {
		top = max(top, k.logit)
	}
	for _, k := range n.kids {
		sum += math.Exp(k.logit - top)
	}
	reach := math.Sqrt(float64(min(n.runs, puctMaxParent)) + 1)
	var best *puctNode
	var bestScore float64
	for _, k := range n.kids {
		// Rounded, so that a rounding error does not decide between equals.
		score := math.Round(k.score(math.Exp(k.logit-top)/sum, reach)*1e9) / 1e9
		if best == nil || score > bestScore || score == bestScore && k.ahead(best) {
			best, bestScore = k, score
		}
	}
	return best
}

// puctTree builds the tree of items and reports whether state knows anything about them:
// an outcome on one of their hosts, or a signal for one of their routes. Items without a
// known host have none in common.
func puctTree(items []PuctItem, state PuctState) (root *puctNode, known bool) {
	root = &puctNode{}
	for i, it := range items {
		leaf := root.kid(it.Path.Host).kid(it.Path.Route).kid(it.Path.Leaf)
		leaf.items = append(leaf.items, i)
	}
	for _, o := range state.Outcomes {
		reward := min(max(o.Reward, puctMinReward), 1)
		if math.IsNaN(reward) {
			reward = 0
		}
		path := root.along(o.PuctPath)
		known = known || o.Host != "" && len(path) > 1
		for _, n := range path {
			n.record(reward)
		}
	}
	for _, p := range state.Running {
		for _, n := range root.along(p) {
			n.runs++
		}
	}
	signals := map[string][]PuctSignal{}
	for _, s := range state.Signals {
		if s.Host != "" && s.Weight > 0 && !math.IsInf(s.Weight, 1) {
			signals[s.Host] = append(signals[s.Host], s)
		}
	}
	for host, h := range root.index {
		h.pressed = state.Pressure[host]
		for route, r := range h.index {
			bonus := puctBonus(signals[host], route)
			known = known || bonus > 0
			for _, leaf := range r.kids {
				slices.SortStableFunc(leaf.items, func(a, b int) int {
					return cmp.Or(cmp.Compare(items[b].weight(), items[a].weight()), cmp.Compare(items[b].Priority, items[a].Priority))
				})
				leaf.bonus = bonus
				leaf.refresh(items)
			}
			r.refresh(items)
		}
		h.refresh(items)
	}
	return root, known
}

// PuctOrder ranks items, given in the order they are taken without it, and returns the
// indexes of the first limit ones, best first. An item that was ranked counts as a run
// from then on, so the next ones spread over the tree. It returns nil when state knows
// nothing about them and none was cut. Work in progress and pressure alone are no reason
// to rank.
func PuctOrder(items []PuctItem, state PuctState, limit int) []int {
	root, known := puctTree(items, state)
	if !known && !slices.ContainsFunc(items, func(it PuctItem) bool { return it.Cuts > 0 }) {
		return nil
	}
	var order []int
	for len(order) < limit && len(root.kids) > 0 {
		host := root.best()
		route := host.best()
		leaf := route.best()
		order = append(order, leaf.items[0])
		leaf.items = leaf.items[1:]
		root.runs++
		child := (*puctNode)(nil)
		for _, n := range []*puctNode{leaf, route, host} {
			n.runs++
			n.drop(child)
			n.refresh(items)
			child = n
		}
		root.drop(host)
	}
	return order
}

// drop removes child when no item is left below it.
func (n *puctNode) drop(child *puctNode) {
	if child != nil && len(child.kids)+len(child.items) == 0 {
		n.kids = slices.DeleteFunc(n.kids, func(k *puctNode) bool { return k == child })
	}
}

// puctBonus is what the signals of a host add to the prior of one of its routes. Each
// kind counts once, however often it was seen.
func puctBonus(signals []PuctSignal, route string) float64 {
	kinds := map[string]float64{}
	for _, s := range signals {
		if s.Route == "" || s.Route == route {
			kinds[s.Kind] = max(kinds[s.Kind], s.Weight)
		}
	}
	weights := make([]float64, 0, len(kinds))
	for _, w := range kinds {
		weights = append(weights, w)
	}
	slices.Sort(weights) // a float sum depends on its order
	sum := 0.0
	for _, w := range weights {
		sum += w
	}
	return min(sum, puctMaxBonus)
}
