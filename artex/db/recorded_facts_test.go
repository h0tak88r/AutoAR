package db

import (
	"slices"
	"testing"
)

// RecordedFactsBefore returns the newest facts of one graph that the server tied to
// recorded work or to the operator, and no other row.
func TestRecordedFactsBefore(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })
	graph := func() *ExplorationStore {
		id, err := d.CreateExploration("recorded facts", "goal")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { cleanupExec(t, d, `DELETE FROM explorations WHERE id=$1`, id) })
		return d.Exploration(id)
	}
	s, other := graph(), graph()
	add := func(s *ExplorationStore, kind string, payload map[string]any) int64 {
		t.Helper()
		id, err := s.AddNode(kind, payload, 0, "confirmed", "worker-1", nil)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	const recorded = "recorded_activity"
	seen := add(s, KindFact, map[string]any{"summary": "seen", "provenance": recorded, "source": "tool_output", "confidence": "observed"})
	told := add(s, KindFact, map[string]any{"summary": "told", "provenance": "operator_input"})
	rule := add(s, KindFact, map[string]any{"summary": "rule", "provenance": recorded, "subtype": FactSubtypeProjectInvariant})
	gadget := add(s, KindFact, map[string]any{"summary": "gadget", "provenance": recorded, "subtype": FactSubtypeFunctionalGadget})
	for _, p := range []map[string]any{
		{"summary": "unverified", "provenance": "unverified"},
		{"summary": "no provenance"},
		{"summary": "what the target said", "provenance": recorded, "source": " Target_Response"},
		{"summary": "a guess", "provenance": recorded, "confidence": "Inferred "},
		{"summary": "a ledger entry", "provenance": recorded, "subtype": FactSubtypeCapability},
	} {
		add(s, KindFact, p)
	}
	add(s, KindFinding, map[string]any{"summary": "a finding", "provenance": recorded})
	add(other, KindFact, map[string]any{"summary": "another graph", "provenance": recorded})
	last := add(s, KindFact, map[string]any{"summary": "last", "provenance": recorded})

	for _, tc := range []struct {
		before int64
		limit  int
		want   []int64
	}{
		{last, 10, []int64{gadget, rule, told, seen}},
		{last, 2, []int64{gadget, rule}},
		{last + 1, 1, []int64{last}},
		{seen, 10, nil},
	} {
		nodes, err := s.RecordedFactsBefore(tc.before, tc.limit)
		if err != nil {
			t.Fatal(err)
		}
		var got []int64
		for _, n := range nodes {
			got = append(got, n.ID)
		}
		if !slices.Equal(got, tc.want) {
			t.Errorf("before %d, at most %d: got %v, want %v", tc.before, tc.limit, got, tc.want)
		}
	}
}
