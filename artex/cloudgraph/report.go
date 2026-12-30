package cloudgraph

import (
	"cmp"
	"context"
	"fmt"
	"iter"
	"maps"
	"slices"
)

// EdgeText says what an edge allows, what else it needs and how to fix it.
type EdgeText struct {
	Provider Provider `json:"provider"`
	Allows   string   `json:"allows"`
	Needs    string   `json:"needs,omitempty"` // no export shows it
	Fix      string   `json:"fix"`
}

func (k *kind) text() EdgeText {
	return EdgeText{Provider: k.provider, Allows: k.allows, Needs: k.needs, Fix: k.fix}
}

// NodeView is one identity, workload or control of a whole, with its edges.
type NodeView struct {
	Name          string     `json:"name"`
	Provider      Provider   `json:"provider"`
	Kind          string     `json:"kind"`
	ID            string     `json:"id"`
	Administrator bool       `json:"administrator"`
	AtAPI         string     `json:"at_api_server,omitempty"` // the node of who only acts as it there
	In            []NodeEdge `json:"in,omitempty"`
	Out           []NodeEdge `json:"out,omitempty"`
	InTotal       int        `json:"in_total"`
	OutTotal      int        `json:"out_total"`
	Blocked       []Blocked  `json:"blocked,omitempty"` // what a deny or another limit takes away from it
	BlockedTotal  int        `json:"blocked_total"`
}

// NodeEdge is an edge as one of its two ends sees it.
type NodeEdge struct {
	Node    string   `json:"node"`
	Edge    string   `json:"edge"`
	Status  string   `json:"status"`
	Because []string `json:"because,omitempty"`
	Check   []string `json:"check,omitempty"`
}

const (
	defaultNodeEdges = 50
	maxNodeEdges     = 200
)

// Node shows one node with its edges; direction is in, out, or empty for both. No provider
// means the permissions of all.
func (g *Graph) Node(ctx context.Context, name, direction string, p Provider, limit int) (NodeView, error) {
	if direction != "" && direction != "in" && direction != "out" {
		return NodeView{}, fmt.Errorf("the direction has to be in or out, or empty for both")
	}
	i, err := g.Find(name)
	if err != nil {
		return NodeView{}, err
	}
	if limit <= 0 {
		limit = defaultNodeEdges
	}
	limit = min(limit, maxNodeEdges)
	n := &g.nodes[i]
	v := NodeView{Name: g.names([]int32{i})[i], Provider: n.provider, Kind: n.kind, ID: clean(n.id, maxKey), Administrator: n.target}
	if at := g.atAPI(i); at >= 0 {
		v.AtAPI = g.names([]int32{at})[at]
	}
	pods := g.podsOf(i)
	if direction != "out" {
		into := g.inward[g.in[i]:g.in[i+1]]
		if len(pods) > 0 { // whoever gets into one of its pods is in the workload
			into = slices.Clone(into)
			known := map[edge]bool{} // without the pod
			for _, pod := range pods {
				for _, at := range g.inward[g.in[pod]:g.in[pod+1]] {
					e := &g.edges[at]
					one := edge{from: e.from, kind: e.kind, status: e.status}
					if e.from != i && !known[one] {
						known[one] = true
						into = append(into, at)
					}
				}
			}
		}
		v.In, v.InTotal = g.nodeEdges(slices.Values(into), func(e *edge) int32 { return e.from }, p, limit)
	}
	if direction != "in" {
		v.Out, v.OutTotal = g.nodeEdges(func(yield func(int32) bool) {
			for at := g.out[i]; at < g.out[i+1] && yield(at); at++ {
			}
		}, func(e *edge) int32 { return e.to }, p, limit)
		var first []*blocked
		nodes, whole := []int32(nil), g.whole(i) // what is denied to an account is denied to who acts as it
		said := map[blocked]bool{}
		for at := range g.blocked {
			b := &g.blocked[at]
			mine := b.from == i || b.from == whole
			if len(pods) > 0 && g.podOf(b.from) == i { // once for all of its pods
				one := blocked{i, b.to, b.kind, b.by}
				mine, said[one] = !said[one], true
			}
			if mine && (p == "" || b.kind.provider == p) {
				if v.BlockedTotal++; len(first) < limit {
					first, nodes = append(first, b), append(nodes, b.from, b.to)
				}
			}
		}
		names := g.names(nodes)
		for _, b := range first {
			v.Blocked = append(v.Blocked, g.explained(b, names))
		}
	}
	return v, ctx.Err()
}

// nodeEdges shows the first of these edges by their cost, and counts all of the provider.
func (g *Graph) nodeEdges(edges iter.Seq[int32], end func(*edge) int32, p Provider, limit int) ([]NodeEdge, int) {
	order := func(a, b int32) int {
		return cmp.Or(cmp.Compare(g.edges[a].cost(), g.edges[b].cost()), cmp.Compare(a, b))
	}
	var first []int32 // to sort all takes long when they are very many
	total := 0
	for at := range edges {
		if p != "" && g.edges[at].kind.provider != p {
			continue
		}
		total++
		if i, _ := slices.BinarySearchFunc(first, at, order); i < limit {
			first = slices.Insert(first[:min(len(first), limit-1)], i, at)
		}
	}
	var nodes []int32
	for _, at := range first {
		nodes = append(nodes, end(&g.edges[at]))
	}
	names := g.names(nodes)
	var out []NodeEdge
	for i, at := range first {
		e := &g.edges[at]
		one := NodeEdge{Node: names[nodes[i]], Edge: e.kind.name, Status: e.status.String()}
		one.Because, one.Check = g.reasons(e)
		out = append(out, one)
	}
	return out, total
}

// Surface is the summary of all exports.
type Surface struct {
	Schema         string              `json:"schema"`
	Sources        []Source            `json:"sources"`
	Objects        map[string]int      `json:"objects"` // by provider and kind, at most 100 and "others"
	Administrators Administrators      `json:"administrators"`
	Exposures      []Exposure          `json:"exposures"`
	Paths          []Path              `json:"paths"` // from whoever made the exports, and from outside
	PathsTotal     int                 `json:"paths_total"`
	Exposed        []Path              `json:"exposed"` // from the other identities and workloads
	ExposedTotal   int                 `json:"exposed_total"`
	Cross          []Path              `json:"cross_boundary"` // from one provider into another
	CrossTotal     int                 `json:"cross_boundary_total"`
	BlockedTotal   int                 `json:"blocked_total"` // steps that a deny or another limit takes away
	Edges          map[string]EdgeText `json:"edges,omitempty"`
	Notes          []string            `json:"notes,omitempty"`
	NotAssessed    []string            `json:"not_assessed"`
	LeftOut        map[string]int      `json:"left_out,omitempty"` // on purpose, by the reason
	Cut            []string            `json:"cut,omitempty"`      // the limits that cut something
}

// Administrators are the identities that have the rights of an administrator themselves.
type Administrators struct {
	Count      int              `json:"count"`
	ByProvider map[Provider]int `json:"by_provider,omitempty"`
	Names      []string         `json:"names"` // the first ones, before all others whoever made the exports and everyone outside
}

// Exposure is a setting that is worth a look by itself, with what has it.
type Exposure struct {
	Title string   `json:"title"`
	Count int      `json:"count"`
	Names []string `json:"names"` // the first ones
	Fix   string   `json:"fix"`
}

const (
	surfaceSchema = "artex.cloud_surface.v1"
	shownExposed  = 5   // paths of Exposed and of Cross
	maxListed     = 100 // sources and kinds of objects
	noteListed    = "only the first 100 sources are shown"
)

// listed bounds a list that is short in every real export. A snapshot that somebody changed
// can have any.
func listed(list []string) []string { return list[:min(len(list), maxListed)] }

// Surface sums up what the exports show: settings, administrators, the ways to them, also
// from one provider into another, and what cannot be told from the exports.
func (g *Graph) Surface(ctx context.Context) (Surface, error) {
	out := Surface{
		Schema: surfaceSchema, Sources: []Source{}, Objects: map[string]int{}, Administrators: Administrators{ByProvider: map[Provider]int{}, Names: []string{}},
		Exposures: []Exposure{}, Edges: map[string]EdgeText{}, NotAssessed: append([]string{}, g.notes...),
		LeftOut: map[string]int{}, Cut: listed(g.full),
	}
	notes := map[string]bool{}
	for _, s := range g.src.Sources {
		if len(out.Sources) == maxListed {
			notes[noteListed] = true
			break
		}
		s.Kinds = listed(s.Kinds)
		out.Sources = append(out.Sources, s)
	}
	for _, reason := range listed(slices.Sorted(maps.Keys(g.src.left))) {
		out.LeftOut[reason] = g.src.left[reason]
	}
	said := map[blocked]bool{}
	for _, b := range g.blocked {
		if of := g.podOf(b.from); of >= 0 { // a workload is counted once
			b.from = of
		}
		said[b] = true
	}
	out.BlockedTotal = len(said)
	var admins, more []int32
	for i := range g.nodes {
		n := &g.nodes[i]
		if kind := string(n.provider) + " " + n.kind; !abstract[kind] && !n.isPod() { // a workload is counted once
			if _, ok := out.Objects[kind]; !ok && len(out.Objects) >= maxListed {
				kind = "others"
			}
			out.Objects[kind]++
		}
		if n.target && n.start != startNone {
			out.Administrators.Count++
			out.Administrators.ByProvider[n.provider]++
			if n.first() {
				admins = append(admins, int32(i))
			} else if len(more) < maxExposed {
				more = append(more, int32(i))
			}
		}
	}
	admins = append(admins, more...)
	admins = admins[:min(maxExposed, len(admins))]
	names := g.names(admins)
	for _, i := range admins {
		out.Administrators.Names = append(out.Administrators.Names, names[i])
	}
	for _, e := range g.exposed {
		out.Exposures = append(out.Exposures, Exposure{e.title, e.count, e.names, e.fix})
	}
	for _, part := range []struct {
		find  func(context.Context, Query) (Paths, error)
		q     Query
		paths *[]Path
		total *int
	}{
		{g.Paths, Query{}, &out.Paths, &out.PathsTotal},
		{g.Exposed, Query{Limit: shownExposed}, &out.Exposed, &out.ExposedTotal},
		{g.Paths, Query{Provider: Cross, Limit: shownExposed}, &out.Cross, &out.CrossTotal},
	} {
		found, err := part.find(ctx, part.q)
		if err != nil {
			return Surface{}, err
		}
		*part.paths, *part.total = found.Paths, found.Total
		maps.Copy(out.Edges, found.Edges)
		for _, note := range found.Notes {
			notes[note] = true
		}
	}
	out.Notes = slices.Sorted(maps.Keys(notes))
	return out, ctx.Err()
}

// abstract are the nodes that only stand for others.
var abstract = map[string]bool{
	"aws class": true, "aws everyone": true, "gcp everyone": true, "gcp group of resources": true, "gcp members of both": true, "azure group of resources": true, "azure group of objects": true,
	"k8s class": true, "k8s role": true,
}
