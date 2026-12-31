package db

import (
	"slices"
	"testing"
)

func TestFactsBySummaryBefore(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })
	graph := func() *ExplorationStore {
		id, err := d.CreateExploration("facts by summary", "goal")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { cleanupExec(t, d, `DELETE FROM explorations WHERE id=$1`, id) })
		return d.Exploration(id)
	}
	s, other := graph(), graph()
	add := func(s *ExplorationStore, kind, summary string) int64 {
		t.Helper()
		id, err := s.AddNode(kind, map[string]any{"summary": summary}, 0, "confirmed", "worker-1", nil)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	first := add(s, KindFact, "report_a: one")
	second := add(s, KindFact, "report_b: two")
	for _, summary := range []string{"", "about report_a: one", "report_c: one", "Report_a: one"} {
		add(s, KindFact, summary)
	}
	add(s, KindFinding, "report_a: a finding")
	add(other, KindFact, "report_a: another graph")
	third := add(s, KindFact, "report_a: three")
	for _, tc := range []struct {
		pattern string
		before  int64
		limit   int
		want    []int64
	}{
		{"^report_(a|b):", third + 1, 10, []int64{third, second, first}},
		{"^report_(a|b):", third, 10, []int64{second, first}},
		{"^report_(a|b):", third, 1, []int64{second}},
		{"^report_a:", third, 10, []int64{first}},
		{"^nothing:", third, 10, nil},
	} {
		nodes, err := s.FactsBySummaryBefore(tc.pattern, tc.before, tc.limit)
		if err != nil {
			t.Fatal(err)
		}
		var got []int64
		for _, n := range nodes {
			got = append(got, n.ID)
		}
		if !slices.Equal(got, tc.want) {
			t.Errorf("%q before %d, at most %d: got %v, want %v", tc.pattern, tc.before, tc.limit, got, tc.want)
		}
	}
}
