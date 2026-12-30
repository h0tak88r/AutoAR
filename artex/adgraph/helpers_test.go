package adgraph

import (
	"bytes"
	"context"
	"strings"
	"testing"
)

// marker stands in the test exports for a password, a hash or other text that must not be kept.
const marker = "FAKE-SECRET-MARKER"

// collect reads the exports, which are given as name and content in turn.
func collect(t testing.TB, exports ...string) *Collector {
	t.Helper()
	c := NewCollector(Limits{})
	for i := 0; i+1 < len(exports); i += 2 {
		if _, err := c.Read(context.Background(), exports[i], strings.NewReader(exports[i+1])); err != nil {
			t.Fatalf("%s: %v", exports[i], err)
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

// find gives the object with this ID, or fails.
func find(t testing.TB, c *Collector, id string) *Object {
	t.Helper()
	i, ok := c.index[id]
	if !ok {
		t.Fatalf("there is no object %q", id)
	}
	return c.objects[i]
}

// related tells whether this relation was recorded.
func related(c *Collector, from string, rel Rel, to string) bool {
	f, ok := c.index[from]
	t, ok2 := c.index[to]
	if !ok || !ok2 {
		return false
	}
	for _, r := range c.rels {
		if r.from == f && r.to == t && r.rel == rel {
			return true
		}
	}
	return false
}

// relations gives all relations as text, for a comparison or a message.
func relations(c *Collector) []string {
	out := make([]string, 0, len(c.rels))
	for _, r := range c.rels {
		out = append(out, c.objects[r.from].ID+" "+r.rel.String()+" "+c.objects[r.to].ID)
	}
	return out
}
