package db

import (
	"fmt"
	"testing"
)

// A change of the tunnels of a task reaches no node of another one, and one that names an
// intent of another task stores nothing.
func TestChangePivotsStaysInItsExploration(t *testing.T) {
	d, task := dreamerTestTask(t)
	other, err := d.CreateTask(t.Name()+"-other", "review records", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.DeleteTask(other.ID) })
	payload := func(port int) map[string]any {
		return map[string]any{"subtype": FactSubtypeNetworkPivot, "note": "kept", "tunnel": map[string]any{"port": port, "routed": false}}
	}
	var ids []int64
	for i, s := range []*ExplorationStore{d.Exploration(task.ExplorationID), d.Exploration(task.ExplorationID), d.Exploration(other.ExplorationID), d.Exploration(other.ExplorationID)} {
		id, err := s.ChangePivots(t.Context(), PivotChange{New: payload(1080 + i), Origin: "worker"})
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	foreign, err := d.Exploration(other.ExplorationID).AddIntent(map[string]any{"summary": "look"}, 5, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	state := func() (out string) {
		t.Helper()
		if err := d.QueryRow(`SELECT string_agg(concat_ws(' ', id, kind, state, priority, origin, payload->>'note', payload->'tunnel'->>'port', payload->'tunnel'->>'routed', content_version), ', ' ORDER BY id)
FROM exploration_nodes WHERE exploration_id=ANY($1::bigint[]) AND payload->>'subtype'='network_pivot'`, []int64{task.ExplorationID, other.ExplorationID}).Scan(&out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	before := state()
	s := d.Exploration(task.ExplorationID)
	for _, intent := range []int64{foreign, 1 << 60} {
		if id, err := s.ChangePivots(t.Context(), PivotChange{New: payload(1090), Intent: intent, End: ids[:1], Keep: ids[1:2], Routed: true}); err == nil || id != 0 || state() != before {
			t.Errorf("intent %d: id %d, %v\n%s\nbefore: %s", intent, id, err, state(), before)
		}
	}
	if id, err := s.ChangePivots(t.Context(), PivotChange{End: []int64{ids[0], ids[2]}, Keep: []int64{ids[1], ids[3]}, Routed: true}); err != nil || id != 0 {
		t.Errorf("id %d, %v", id, err)
	}
	want := fmt.Sprintf("%d fact dismissed 5 worker kept 1080 false 1, %d fact confirmed 5 worker kept 1081 true 1, %d fact confirmed 5 worker kept 1082 false 0, %d fact confirmed 5 worker kept 1083 false 0", ids[0], ids[1], ids[2], ids[3])
	if got := state(); got != want {
		t.Errorf("%s\nwant %s", got, want)
	}
}
