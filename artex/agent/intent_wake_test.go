package agent

import (
	"fmt"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// add_intent wakes the workers once, after the whole batch is linked: a worker reads
// the upstream facts of its intent when it starts.
func TestAddIntentWakesWorkersAfterLinks(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	exp, err := d.CreateExploration("wake", "wake")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM explorations WHERE id=$1`, exp)
	store := d.Exploration(exp)
	fact := addGuardNode(t, store, db.KindFact, map[string]any{"summary": "the login answers"}, "confirmed")
	woken := func(wake <-chan struct{}) bool {
		select {
		case <-wake:
			return true
		default:
			return false
		}
	}
	tools := NewToolSet(store, "planner")

	wake := store.IntentWake()
	if res := callGuardTool(t, tools.addIntent(), `{"intents":[{"summary":" "}]}`); woken(wake) {
		t.Fatalf("woken without a new intent: %s", res.Flatten())
	}

	// The lock on the fact stops the call at the edge of the second intent.
	hold, err := d.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer hold.Rollback() //nolint:errcheck // a no-op after the rollback below
	if _, err := hold.Exec(`SELECT 1 FROM exploration_nodes WHERE id=$1 FOR UPDATE`, fact); err != nil {
		t.Fatal(err)
	}
	early := make(chan bool, 1)
	tools.SetResumeTask(func() { early <- woken(wake) })
	done := make(chan string, 1)
	go func() {
		res := callGuardTool(t, tools.addIntent(), fmt.Sprintf(`{"intents":[{"summary":"Read the robots file"},{"summary":"Test the login form","parent_ids":[%d]}]}`, fact))
		done <- res.Flatten()
	}()
	for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		var blocked bool
		if err := d.QueryRow(`SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE datname=current_database()
 AND wait_event_type='Lock' AND query LIKE '%INSERT INTO exploration_edges%')`).Scan(&blocked); err != nil {
			t.Fatal(err)
		}
		if blocked {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the call did not reach the edge of the second intent")
		}
	}
	if woken(wake) {
		t.Fatal("woken before the batch was linked")
	}
	hold.Rollback()
	select {
	case out := <-done:
		if !woken(wake) {
			t.Fatalf("not woken after %s", out)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("add_intent did not return")
	}
	if <-early {
		t.Fatal("woken before the finished task was revived")
	}
	var linked int
	if err := d.QueryRow(`SELECT count(*) FROM exploration_edges WHERE exploration_id=$1 AND src_id=$2 AND rel='derived_from'`, exp, fact).Scan(&linked); err != nil || linked != 1 {
		t.Fatalf("%d edges from the fact, %v", linked, err)
	}
}
