package db

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"
)

// publishDreamer runs one publication with a batch of its own.
func publishDreamer(ctx context.Context, t *testing.T, d *DB, task *Task, hash string, writebacks []DreamerWriteback) {
	t.Helper()
	if _, err := d.Exploration(task.ExplorationID).AppendActivity(Activity{Kind: "tool_result", Summary: "record " + hash}); err != nil {
		t.Fatal(err)
	}
	if err := d.SetDreamerEnabled(ctx, task.ID, true); err != nil {
		t.Fatal(err)
	}
	if err := d.SetStatus(task.ID, "running"); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE task_dreamer_state SET next_at=now()-interval '1 minute' WHERE task_id=$1`, task.ID); err != nil {
		t.Fatal(err)
	}
	claim, err := d.ClaimDreamerPass(ctx, task.ID)
	if err != nil || claim == nil {
		t.Fatal(claim, err)
	}
	proposals := make([]map[string]any, len(writebacks))
	for i, wb := range writebacks {
		proposals[i] = map[string]any{"text": wb.Payload["summary"]}
	}
	payload, err := json.Marshal(map[string]any{"task_id": task.ID, "origin": "dreamer", "status": "candidate", "proposals": proposals})
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := d.PublishDreamerPass(ctx, *claim, 0, strings.Repeat(hash, 64), payload, writebacks); err != nil || !ok {
		t.Fatal("publication", ok, err)
	}
}

func relationWriteback(facts ...int64) DreamerWriteback {
	return DreamerWriteback{Kind: KindFact, Relates: facts, Payload: map[string]any{"summary": "a link", "relation": "supports"}}
}

func TestDreamerRelationLinks(t *testing.T) {
	d, task := dreamerTestTask(t)
	other, err := d.CreateTask(t.Name()+" other", "review records", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.DeleteTask(other.ID) })
	es := d.Exploration(task.ExplorationID)
	a, b := mustNode(t, es, KindFact, "a"), mustNode(t, es, KindFact, "b")
	deleted, deleting := mustNode(t, es, KindFact, "deleted"), mustNode(t, es, KindFact, "deleting")
	intent := mustIntent(t, es, "a direction")
	foreign := mustNode(t, d.Exploration(other.ExplorationID), KindFact, "foreign")
	if _, err := d.Exec(`DELETE FROM exploration_nodes WHERE id=$1`, deleted); err != nil {
		t.Fatal(err)
	}
	// A deletion that is not committed yet: the pass neither waits nor fails.
	tx, err := d.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`DELETE FROM exploration_nodes WHERE id=$1`, deleting); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		ends, linked []int64
	}{
		{[]int64{a, b}, []int64{a, b}},
		{[]int64{b, a}, []int64{a, b}},
		{[]int64{a, foreign}, []int64{a}},
		{[]int64{deleted, b}, []int64{b}},
		{[]int64{deleting, a}, []int64{a}},
		{[]int64{a, intent}, []int64{a}},
		{nil, nil},
	}
	writebacks := []DreamerWriteback{{Kind: KindIntent, Payload: map[string]any{"summary": "a  direction"}}}
	for _, c := range cases {
		writebacks = append(writebacks, relationWriteback(c.ends...))
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	publishDreamer(ctx, t, d, task, "a", writebacks)
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	batches, _, err := d.DreamerBatches(ctx, task.ID, 0, 10)
	if err != nil || len(batches) != 1 {
		t.Fatal(batches, err)
	}
	if writebacks[0].NodeID != 0 {
		t.Fatalf("a duplicate direction reports the new node %d", writebacks[0].NodeID)
	}
	for i, c := range cases {
		id := writebacks[i+1].NodeID
		node, err := es.GetNode(id)
		if err != nil || node == nil || node.Kind != KindFact || batches[0].RecordIDs[i+1] != id {
			t.Fatalf("relation %d: node %+v, record %d (%v)", i, node, batches[0].RecordIDs[i+1], err)
		}
		// Read from the table, because a wrong edge could be in the other exploration.
		rows, err := d.Query(`SELECT exploration_id, src_id, rel, dst_id FROM exploration_edges WHERE src_id=$1 OR dst_id=$1 ORDER BY src_id`, id)
		if err != nil {
			t.Fatal(err)
		}
		var linked []int64
		for rows.Next() {
			var exp, src, dst int64
			var rel string
			if err := rows.Scan(&exp, &src, &rel, &dst); err != nil {
				t.Fatal(err)
			}
			if exp != task.ExplorationID || rel != RelDerivedFrom || dst != id {
				t.Fatalf("relation %d: edge %d -%s-> %d of exploration %d", i, src, rel, dst, exp)
			}
			linked = append(linked, src)
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(linked, c.linked) {
			t.Fatalf("relation of %v is linked to %v, want %v", c.ends, linked, c.linked)
		}
	}
}

// A relation goes with its facts, and only once both are gone.
func TestDreamerRelationIsDeletedWithItsFacts(t *testing.T) {
	d, task := dreamerTestTask(t)
	es := d.Exploration(task.ExplorationID)
	yield := func(direction string) (intent, fact int64) {
		intent, fact = mustIntent(t, es, direction), mustNode(t, es, KindFact, "fact of "+direction)
		mustLink(t, es, intent, RelYields, fact)
		return intent, fact
	}
	first, a := yield("first direction")
	second, b := yield("second direction")
	inside := mustNode(t, es, KindFact, "sibling")
	mustLink(t, es, first, RelYields, inside)
	writebacks := []DreamerWriteback{relationWriteback(a, b), relationWriteback(a, inside)}
	publishDreamer(t.Context(), t, d, task, "a", writebacks)
	across, within := writebacks[0].NodeID, writebacks[1].NodeID

	if _, err := es.CancelIntent(first); err != nil {
		t.Fatal(err)
	}
	if !gone(t, es, within) || gone(t, es, across) || gone(t, es, b) {
		t.Fatal("deleting one direction must delete its own relation only")
	}
	if _, err := es.CancelIntent(second); err != nil {
		t.Fatal(err)
	}
	if !gone(t, es, across) {
		t.Fatal("a relation outlived both of its facts")
	}
}

// Work that was opened from a relation is not deleted with the facts behind it: the
// link is a guess, and the deletion cannot be undone.
func TestDreamerRelationWithWorkStopsTheDeletion(t *testing.T) {
	d, task := dreamerTestTask(t)
	es := d.Exploration(task.ExplorationID)
	first := mustIntent(t, es, "a direction")
	a, b := mustNode(t, es, KindFact, "a"), mustNode(t, es, KindFact, "b")
	mustLink(t, es, first, RelYields, a)
	mustLink(t, es, first, RelYields, b)
	writebacks := []DreamerWriteback{relationWriteback(a, b)}
	publishDreamer(t.Context(), t, d, task, "a", writebacks)
	relation := writebacks[0].NodeID
	next := mustIntent(t, es, "settle the relation")
	mustLink(t, es, relation, RelDerivedFrom, next)
	finding := mustNode(t, es, KindFinding, "a finding")
	mustLink(t, es, next, RelYields, finding)
	// Its own direction goes with the fact that it was opened from, like any other.
	idea, below := mustIntent(t, es, "a direction from Dreamer"), mustNode(t, es, KindFact, "below it")
	mustLink(t, es, a, RelDerivedFrom, idea)
	mustLink(t, es, idea, RelYields, below)
	// Old nodes have no origin.
	if _, err := d.Exec(`UPDATE exploration_nodes SET origin=CASE id WHEN $1 THEN 'dreamer' END WHERE id IN ($1,$2)`, idea, a); err != nil {
		t.Fatal(err)
	}

	out, err := es.CancelIntent(first)
	if err != nil {
		t.Fatal(err)
	}
	if !gone(t, es, a) || !gone(t, es, b) || !gone(t, es, idea) || !gone(t, es, below) {
		t.Errorf("a part of the deleted direction is still there: %+v", out)
	}
	if gone(t, es, relation) || gone(t, es, next) || gone(t, es, finding) {
		t.Errorf("work behind a relation was deleted: %+v", out)
	}
}
