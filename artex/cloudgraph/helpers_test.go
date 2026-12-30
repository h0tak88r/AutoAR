package cloudgraph

import (
	"bytes"
	"context"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

// marker stands in the test exports for a key, a token or other text that must not be kept.
const marker = "FAKE-SECRET-MARKER"

// export is one file of a test.
type export struct {
	Origin
	data string
}

// collect reads exports, each of which has to be known.
func collect(t testing.TB, exports ...export) *Collector {
	t.Helper()
	c := NewCollector(Limits{})
	for i, e := range exports {
		if src, err := c.Read(context.Background(), e.Origin, strings.NewReader(e.data)); err != nil {
			t.Fatalf("export %d %s: %v", i, e.Name, err)
		} else if src.Records == 0 {
			t.Fatalf("export %d %s: nothing was kept: %+v", i, e.Name, src)
		}
	}
	checkKept(t, c)
	return c
}

// saved gives the snapshot of c.
func saved(t testing.TB, c *Collector) string {
	t.Helper()
	var b bytes.Buffer
	if err := c.Save(&b); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

// checkKept fails when a secret went into the snapshot, or when the snapshot does not give
// the same data back.
func checkKept(t testing.TB, c *Collector) {
	t.Helper()
	text := saved(t, c)
	if strings.Contains(strings.ToUpper(text), marker) {
		t.Errorf("a secret was kept: %s", text)
	}
	again := NewCollector(c.lim)
	if err := again.Restore(context.Background(), strings.NewReader(text)); err != nil {
		t.Fatalf("the snapshot is refused: %v", err)
	}
	if saved(t, again) != text {
		t.Error("the snapshot changes when it is read again")
	}
}

// kept gives the record under this key, or fails.
func kept[T any](t testing.TB, c *Collector, kind, key string) T {
	t.Helper()
	var v T
	if !c.get(kind, key, &v) {
		t.Fatalf("there is no %s %q", kind, key)
	}
	return v
}

// graphOf computes the graph of c, twice: the result must not depend on chance.
func graphOf(t testing.TB, c *Collector) *Graph {
	t.Helper()
	g, err := c.Graph(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if again, err := c.Graph(context.Background()); err != nil || !reflect.DeepEqual(g, again) {
		t.Errorf("the graph is not the same the second time: %v", err)
	}
	return g
}

// edgeList writes every edge as "FROM [NAME] TO (STATUS): GROUND; GROUND".
func edgeList(g *Graph) []string {
	out := make([]string, 0, len(g.edges))
	for _, e := range g.edges {
		var grounds []string
		for _, i := range e.grounds {
			if i != 0 {
				grounds = append(grounds, g.grounds[i].text)
			}
		}
		out = append(out, fmt.Sprintf("%s [%s] %s (%s): %s", g.nodes[e.from].id, e.kind.name, g.nodes[e.to].id, e.status, strings.Join(grounds, "; ")))
	}
	return out
}

// related gives the status of the edge with this name, or "" when there is none.
func related(g *Graph, from, name, to string) string {
	f, ok := g.index[from]
	t, ok2 := g.index[to]
	if !ok || !ok2 {
		return ""
	}
	for _, e := range g.edges[g.out[f]:g.out[f+1]] {
		if e.to == t && e.kind.name == name {
			return e.status.String()
		}
	}
	return ""
}

// blockedBy gives what takes the edge with this name away, or "".
func blockedBy(g *Graph, from, name, to string) string {
	for _, x := range g.blocked {
		if g.nodes[x.from].id == from && g.nodes[x.to].id == to && x.kind.name == name {
			return g.grounds[x.by].text
		}
	}
	return ""
}

// reaches tells whether there is any way from one node to another.
func reaches(g *Graph, from, to string) bool {
	f, ok := g.index[from]
	t, ok2 := g.index[to]
	if !ok || !ok2 {
		return false
	}
	seen, next := map[int32]bool{f: true}, []int32{f}
	for len(next) > 0 {
		i := next[0]
		next = next[1:]
		if i == t {
			return true
		}
		for _, e := range g.edges[g.out[i]:g.out[i+1]] {
			if !seen[e.to] {
				seen[e.to] = true
				next = append(next, e.to)
			}
		}
	}
	return false
}
