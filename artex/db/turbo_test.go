package db

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"testing"
	"time"
)

// turboActivity returns the metadata of the turbo_changed activities of an
// exploration, oldest first, as one JSON array.
func turboActivity(t *testing.T, d *DB, explorationID int64) string {
	t.Helper()
	var got string
	if err := d.QueryRow(`SELECT COALESCE(jsonb_agg(metadata ORDER BY id), '[]')::text
		FROM activity WHERE exploration_id=$1 AND kind='turbo_changed'`, explorationID).Scan(&got); err != nil {
		t.Fatal(err)
	}
	return got
}

func normJSON(t *testing.T, d *DB, raw string) string {
	t.Helper()
	var out string
	if err := d.QueryRow(`SELECT $1::jsonb::text`, raw).Scan(&out); err != nil {
		t.Fatal(err)
	}
	return out
}

func gateColumns(t *testing.T, d *DB, id int64) string {
	t.Helper()
	var gate, optOut, turbo bool
	if err := d.QueryRow(`SELECT target_gate, target_gate_opt_out, turbo FROM tasks WHERE id=$1`, id).Scan(&gate, &optOut, &turbo); err != nil {
		t.Fatal(err)
	}
	return fmt.Sprintf("target_gate=%v opt_out=%v turbo=%v", gate, optOut, turbo)
}

// K. UpdateTask records one turbo_changed activity per real switch, none for a
// repeat or another field, and never touches the gate columns. A task created
// in Turbo mode stores it and records the activity; the default is off.
func TestTurboSwitchActivity(t *testing.T) {
	d, err := Open(scratchDSN(t, "turbo_activity"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()

	plain, err := d.CreateTaskWithOptions("turbo default", "goal", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if plain.Turbo {
		t.Fatal("a new task starts in Turbo mode")
	}
	if stored, err := d.GetTask(plain.ID); err != nil || stored == nil || stored.Turbo {
		t.Fatalf("stored default = %+v, %v; want turbo false", stored, err)
	}
	if got := turboActivity(t, d, plain.ExplorationID); got != "[]" {
		t.Fatalf("activity of a default task = %s, want none", got)
	}

	on, off, gateOn := true, false, true
	if _, err := d.UpdateTask(plain.ID, TaskPatch{TargetGate: &gateOn, ChangedBy: "alice", ClientIP: "192.0.2.5"}); err != nil {
		t.Fatal(err)
	}
	gateBefore := gateColumns(t, d, plain.ID)
	name := "renamed"
	for _, patch := range []TaskPatch{
		{Turbo: &on, ChangedBy: "alice", ClientIP: "192.0.2.5"},
		{Turbo: &on, ChangedBy: "alice", ClientIP: "192.0.2.5"},
		{Name: &name},
		{Turbo: &off, ChangedBy: "bob", ClientIP: "192.0.2.6"},
	} {
		task, err := d.UpdateTask(plain.ID, patch)
		if err != nil || task == nil {
			t.Fatalf("patch %+v: %+v, %v", patch, task, err)
		}
		if patch.Turbo != nil && task.Turbo != *patch.Turbo {
			t.Fatalf("patch %+v returned turbo=%v", patch, task.Turbo)
		}
		if task.TargetGate != true {
			t.Fatalf("patch %+v changed the gate: %+v", patch, task)
		}
	}
	want := normJSON(t, d, fmt.Sprintf(`[
		{"task_id":%[1]d,"changed_by":"alice","client_ip":"192.0.2.5","before":false,"after":true},
		{"task_id":%[1]d,"changed_by":"bob","client_ip":"192.0.2.6","before":true,"after":false}
	]`, plain.ID))
	if got := turboActivity(t, d, plain.ExplorationID); got != want {
		t.Fatalf("turbo activity = %s, want %s", got, want)
	}
	if after := gateColumns(t, d, plain.ID); after != gateBefore {
		t.Fatalf("gate columns = %s, want %s", after, gateBefore)
	}
	var gateChanges int
	if err := d.QueryRow(`SELECT count(*) FROM activity WHERE exploration_id=$1 AND kind='target_gate_changed'`, plain.ExplorationID).Scan(&gateChanges); err != nil || gateChanges != 1 {
		t.Fatalf("target_gate_changed activities = %d, %v; want the one gate switch", gateChanges, err)
	}

	created, err := d.CreateTaskWithOptions("turbo at creation", "goal", TaskCreateOptions{Turbo: true, TurboChangedBy: "carol", TurboClientIP: "192.0.2.7"})
	if err != nil {
		t.Fatal(err)
	}
	if !created.Turbo {
		t.Fatal("the created task does not report Turbo")
	}
	if stored, err := d.GetTask(created.ID); err != nil || stored == nil || !stored.Turbo {
		t.Fatalf("stored = %+v, %v; want turbo true", stored, err)
	}
	want = normJSON(t, d, fmt.Sprintf(`[{"task_id":%d,"changed_by":"carol","client_ip":"192.0.2.7","before":false,"after":true}]`, created.ID))
	if got := turboActivity(t, d, created.ExplorationID); got != want {
		t.Fatalf("creation activity = %s, want %s", got, want)
	}
}

// L. Posture: a Turbo task with the gate on is neither ungated nor an opt-out;
// with the gate explicitly off it is in all three counts; finished and deleted
// Turbo tasks are not counted.
func TestTurboPosture(t *testing.T) {
	d, err := Open(scratchDSN(t, "turbo_posture"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	check := func(label string, ungated, optOut, turbo int) {
		t.Helper()
		got, err := d.GetTargetGatePosture(context.Background())
		if err != nil {
			t.Fatalf("%s: %v", label, err)
		}
		if got.UngatedUnfinishedTasks != ungated || got.ExplicitOptOutTasks != optOut || got.TurboUnfinishedTasks != turbo {
			t.Fatalf("%s: posture = (%d, %d, %d), want (%d, %d, %d)", label,
				got.UngatedUnfinishedTasks, got.ExplicitOptOutTasks, got.TurboUnfinishedTasks, ungated, optOut, turbo)
		}
	}
	on, off := true, false
	check("empty", 0, 0, 0)
	gated, err := d.CreateTaskWithOptions("turbo gated", "goal", TaskCreateOptions{TargetGate: &on, Turbo: true})
	if err != nil {
		t.Fatal(err)
	}
	check("turbo, gate on", 0, 0, 1)
	ungated, err := d.CreateTaskWithOptions("turbo ungated", "goal", TaskCreateOptions{TargetGate: &off, Turbo: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.UpdateTask(ungated.ID, TaskPatch{TargetGate: &off}); err != nil {
		t.Fatal(err)
	}
	check("turbo, gate explicitly off", 1, 1, 2)
	if err := d.SetStatus(gated.ID, "done"); err != nil {
		t.Fatal(err)
	}
	check("finished turbo task", 1, 1, 1)
	if _, err := d.Exec(`UPDATE tasks SET deleted_at=now() WHERE id=$1`, ungated.ID); err != nil {
		t.Fatal(err)
	}
	check("deleted turbo task", 0, 0, 0)
}

// The two deciding functions accept only a pending request of a task whose
// row says Turbo, never a human-only one, and record turbo with no approver.
func TestTurboResolveFunctions(t *testing.T) {
	d, err := Open(scratchDSN(t, "turbo_resolve"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	on := true
	newTask := func(turbo bool) (int64, string) {
		t.Helper()
		task, err := d.CreateTaskWithOptions("turbo resolve", "goal", TaskCreateOptions{TargetGate: &on, Turbo: turbo})
		if err != nil {
			t.Fatal(err)
		}
		return task.ID, strconv.FormatInt(task.ID, 10)
	}
	classic := func(taskID string, humanOnly bool) int64 {
		t.Helper()
		id, err := d.CreateInterceptPending(0, 0, taskID, "worker", "Bash", []byte(`{"command":"id"}`), "ask",
			&InterceptAudit{Correlation: "unavailable", InitialAction: "ask", ExecutionStatus: "not_started", HumanOnly: humanOnly})
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	targetRow := func(taskID int64, host string, humanOnly bool) int64 {
		t.Helper()
		id, created, err := d.FindOrCreateTargetRequest(TargetRequest{
			Scope: TargetScopeRef{TaskID: taskID}, Host: host, Port: 443, AgentName: "worker", ToolName: "WebFetch", Reason: "target",
			Audit: &InterceptAudit{Correlation: "unavailable", InitialAction: "ask", ExecutionStatus: "not_started", HumanOnly: humanOnly,
				Targets: []InterceptTarget{{Host: host, Port: 443, ResolvedIPs: []string{"203.0.113.7"}, Resolver: "system", ResolvedAt: time.Now().UTC(), Outcome: "requested"}}},
		})
		if err != nil || !created {
			t.Fatalf("target row: %d %v %v", id, created, err)
		}
		return id
	}
	pending := func(id int64) {
		t.Helper()
		row, err := d.GetInterceptPending(id)
		if err != nil || row == nil || row.Status != "pending" || row.DecidedBy != "" {
			t.Fatalf("row %d = %+v, %v; want pending", id, row, err)
		}
	}

	offID, off := newTask(false)
	for _, id := range []int64{classic(off, false)} {
		if covers, err := d.TurboCovers(id); err != nil || covers {
			t.Fatalf("TurboCovers off task = %v, %v", covers, err)
		}
		if _, err := d.ResolveInterceptTurbo(id); !errors.Is(err, ErrTurboNotApplied) {
			t.Fatalf("ResolveInterceptTurbo off task = %v", err)
		}
		pending(id)
	}
	offTarget := targetRow(offID, "off.example.com", false)
	if _, _, err := d.ResolveTargetRequestTurbo(offTarget, nil); !errors.Is(err, ErrTurboNotApplied) {
		t.Fatalf("ResolveTargetRequestTurbo off task = %v", err)
	}
	pending(offTarget)

	onID, onTask := newTask(true)
	human := classic(onTask, true)
	if covers, err := d.TurboCovers(human); err != nil || covers {
		t.Fatalf("TurboCovers human-only = %v, %v", covers, err)
	}
	if _, err := d.ResolveInterceptTurbo(human); !errors.Is(err, ErrTurboNotApplied) {
		t.Fatalf("ResolveInterceptTurbo human-only = %v", err)
	}
	pending(human)
	humanTarget := targetRow(onID, "human.example.com", true)
	if _, _, err := d.ResolveTargetRequestTurbo(humanTarget, nil); !errors.Is(err, ErrTurboNotApplied) {
		t.Fatalf("ResolveTargetRequestTurbo human-only = %v", err)
	}
	pending(humanTarget)

	plain := classic(onTask, false)
	if covers, err := d.TurboCovers(plain); err != nil || !covers {
		t.Fatalf("TurboCovers turbo task = %v, %v", covers, err)
	}
	if ok, err := d.ResolveInterceptTurbo(plain); err != nil || !ok {
		t.Fatalf("ResolveInterceptTurbo = %v, %v", ok, err)
	}
	if ok, err := d.ResolveInterceptTurbo(plain); err != nil || ok {
		t.Fatalf("second ResolveInterceptTurbo = %v, %v; want not open", ok, err)
	}
	if row, err := d.GetInterceptDetail(plain); err != nil || row == nil || row.Status != "allowed" || row.DecidedBy != DecidedByTurbo ||
		row.Audit.Approver != "" || row.Audit.ApproverAddr != "" || row.Audit.DecisionReason != "Turbo approved execution" {
		t.Fatalf("classic row = %+v, %v", row, err)
	}
	tgt := targetRow(onID, "turbo.example.com", false)
	pin, ok, err := d.ResolveTargetRequestTurbo(tgt, nil)
	if err != nil || !ok || pin == nil || pin.DecidedBy != DecidedByTurbo || pin.DecidedFrom != "" {
		t.Fatalf("ResolveTargetRequestTurbo = %+v, %v, %v", pin, ok, err)
	}
	if row, err := d.GetInterceptDetail(tgt); err != nil || row == nil || row.Status != "allowed" || row.DecidedBy != DecidedByTurbo ||
		row.Audit.Approver != "" || row.Audit.ApproverAddr != "" || len(row.Audit.Targets) != 1 || row.Audit.Targets[0].Outcome != "pinned" {
		t.Fatalf("target row = %+v, %v", row, err)
	}
	// The human path refuses the turbo actor class.
	if _, err := d.ResolveInterceptBy(classic(onTask, false), "allowed", "allow", "x", DecidedByTurbo, "", ""); err == nil {
		t.Fatal("ResolveInterceptBy accepted decided_by turbo")
	}

	// A deleted task: nothing is decided.
	late := classic(onTask, false)
	if _, err := d.Exec(`UPDATE tasks SET deleted_at=now() WHERE id=$1`, onID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.ResolveInterceptTurbo(late); !errors.Is(err, ErrTurboNotApplied) {
		t.Fatalf("ResolveInterceptTurbo deleted task = %v", err)
	}
	pending(late)
}
