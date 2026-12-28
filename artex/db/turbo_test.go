package db

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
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

func TestConversationTurboResolveFunctions(t *testing.T) {
	d, err := Open(scratchDSN(t, "conv_turbo"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()

	// Default conversation has Turbo ON.
	convOn, err := d.CreateConversation("auto", "turbo on chat", nil)
	if err != nil {
		t.Fatal(err)
	}
	if !convOn.Turbo {
		t.Fatal("default conversation should have turbo=true")
	}
	// Explicit turbo=false conversation.
	convOff, err := d.CreateConversationWithOptions("auto", "turbo off chat", nil, true, false)
	if err != nil {
		t.Fatal(err)
	}
	if convOff.Turbo || !convOff.TargetGate {
		t.Fatalf("convOff = %+v, want turbo=false target_gate=true", convOff)
	}

	classic := func(convID int64, humanOnly bool) int64 {
		t.Helper()
		id, err := d.CreateInterceptPending(0, convID, "", "auto", "Bash", []byte(`{"command":"id"}`), "ask",
			&InterceptAudit{Correlation: "unavailable", InitialAction: "ask", ExecutionStatus: "not_started", HumanOnly: humanOnly})
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	targetRow := func(convID int64, host string, humanOnly bool) int64 {
		t.Helper()
		id, created, err := d.FindOrCreateTargetRequest(TargetRequest{
			Scope: TargetScopeRef{ConversationID: convID}, Host: host, Port: 443, AgentName: "auto", ToolName: "WebFetch", Reason: "target",
			Audit: &InterceptAudit{Correlation: "unavailable", InitialAction: "ask", ExecutionStatus: "not_started", HumanOnly: humanOnly,
				Targets: []InterceptTarget{{Host: host, Port: 443, ResolvedIPs: []string{"203.0.113.7"}, Resolver: "system", ResolvedAt: time.Now().UTC(), Outcome: "requested"}}},
		})
		if err != nil || !created {
			t.Fatalf("target row: %d %v %v", id, created, err)
		}
		return id
	}

	// Turbo-off conversation: refuses both classic and target requests.
	offClassic := classic(convOff.ID, false)
	if covers, err := d.TurboCovers(offClassic); err != nil || covers {
		t.Fatalf("TurboCovers off conv = %v, %v", covers, err)
	}
	if _, err := d.ResolveInterceptTurbo(offClassic); !errors.Is(err, ErrTurboNotApplied) {
		t.Fatalf("ResolveInterceptTurbo off conv = %v, want ErrTurboNotApplied", err)
	}
	offTarget := targetRow(convOff.ID, "off.example.com", false)
	if _, _, err := d.ResolveTargetRequestTurbo(offTarget, nil); !errors.Is(err, ErrTurboNotApplied) {
		t.Fatalf("ResolveTargetRequestTurbo off conv = %v, want ErrTurboNotApplied", err)
	}

	// Turbo-on conversation: human-only stays pending; plain classic & target accept.
	humanClassic := classic(convOn.ID, true)
	if covers, err := d.TurboCovers(humanClassic); err != nil || covers {
		t.Fatalf("TurboCovers human-only conv = %v, %v", covers, err)
	}
	if _, err := d.ResolveInterceptTurbo(humanClassic); !errors.Is(err, ErrTurboNotApplied) {
		t.Fatalf("ResolveInterceptTurbo human-only conv = %v", err)
	}
	plainClassic := classic(convOn.ID, false)
	if covers, err := d.TurboCovers(plainClassic); err != nil || !covers {
		t.Fatalf("TurboCovers on conv = %v, %v", covers, err)
	}
	if ok, err := d.ResolveInterceptTurbo(plainClassic); err != nil || !ok {
		t.Fatalf("ResolveInterceptTurbo on conv = %v, %v", ok, err)
	}
	if row, err := d.GetInterceptDetail(plainClassic); err != nil || row == nil || row.Status != "allowed" || row.DecidedBy != DecidedByTurbo {
		t.Fatalf("conv classic row = %+v, %v", row, err)
	}
	onTarget := targetRow(convOn.ID, "chat.example.com", false)
	pin, ok, err := d.ResolveTargetRequestTurbo(onTarget, nil)
	if err != nil || !ok || pin == nil || pin.DecidedBy != DecidedByTurbo || pin.ConversationID == nil || *pin.ConversationID != convOn.ID {
		t.Fatalf("ResolveTargetRequestTurbo conv = %+v, %v, %v", pin, ok, err)
	}

	// Toggle convOff -> turbo=true via UpdateConversationTurbo and verify it accepts now.
	updated, err := d.UpdateConversationTurbo(convOff.ID, true)
	if err != nil || updated == nil || !updated.Turbo {
		t.Fatalf("UpdateConversationTurbo = %+v, %v", updated, err)
	}
	if ok, err := d.ResolveInterceptTurbo(offClassic); err != nil || !ok {
		t.Fatalf("ResolveInterceptTurbo after toggle on = %v, %v", ok, err)
	}
}

func TestTurboScopeAutoPromotionAndHardDenies(t *testing.T) {
	d, err := Open(scratchDSN(t, "turbo_scope_auto"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()

	on := true
	turboTask, err := d.CreateTaskWithOptions("turbo scope task", "goal", TaskCreateOptions{TargetGate: &on, Turbo: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Assets().CreateTaskInterceptRule(turboTask.ID, "block", "exact_domain", "blocked.example.com", "blocked", true); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Assets().CreateTaskInterceptRule(turboTask.ID, "block", "cidr", "198.51.100.0/24", "blocked range", true); err != nil {
		t.Fatal(err)
	}

	// The operator's own scope: Turbo may approve only what falls inside it.
	for _, op := range []struct{ kind, val string }{
		{"root_domain", "example.com"},
		{"cidr", "203.0.113.0/24"},
		{"cidr", "10.20.30.0/24"},
	} {
		if _, err := d.Assets().AddOperatorScope(turboTask.ID, op.kind, op.val, "operator"); err != nil {
			t.Fatal(err)
		}
	}

	// 1. AddAgentScope on a Turbo task promotes targets inside the operator's scope to approved_by_operator=true, source='turbo'.
	if ts, err := d.Assets().AddAgentScope(turboTask.ID, "subdomain", "app.example.com", "agent", "agent"); err != nil || !ts.ApprovedByOperator || ts.Source != DecidedByTurbo {
		t.Fatalf("AddAgentScope domain on turbo task = %+v, %v; want approved source=turbo", ts, err)
	}
	if ts, err := d.Assets().AddAgentScope(turboTask.ID, "ip", "203.0.113.10", "agent", "agent"); err != nil || !ts.ApprovedByOperator || ts.Source != DecidedByTurbo || ts.Kind != "ip" {
		t.Fatalf("AddAgentScope ip on turbo task = %+v, %v; want approved ip source=turbo", ts, err)
	}
	if ts, err := d.Assets().AddAgentScope(turboTask.ID, "ip", "10.20.30.40", "lab target", "agent"); err != nil || !ts.ApprovedByOperator || ts.Source != DecidedByTurbo {
		t.Fatalf("AddAgentScope rfc1918 lab ip on turbo task = %+v, %v; want approved source=turbo", ts, err)
	}

	// 2. AddAutoScope on a Turbo task approves egress while preserving source='auto'.
	if err := d.Assets().AddAutoScope(turboTask.ID, "subdomain", "auto.example.com", "", ""); err != nil {
		t.Fatalf("AddAutoScope: %v", err)
	}
	var autoSrc string
	var autoApproved bool
	if err := d.QueryRow(`SELECT source, approved_by_operator FROM task_scope WHERE task_id=$1 AND domain='auto.example.com'`, turboTask.ID).Scan(&autoSrc, &autoApproved); err != nil {
		t.Fatalf("read auto scope row: %v", err)
	}
	if autoSrc != "auto" || !autoApproved {
		t.Fatalf("AddAutoScope on turbo task = (source=%q, approved=%v), want (auto, true)", autoSrc, autoApproved)
	}

	// 2b. Turbo never widens the scope: a host or range outside what the
	// operator approved stays a proposal for the operator, on every path.
	for _, tc := range []struct{ kind, val string }{
		{"subdomain", "api.other-company.example"},
		{"root_domain", "example.org"},
		{"subdomain", "example.com.evil.example"},
		{"ip", "192.0.2.10"},
		{"cidr", "203.0.112.0/23"},
		{"cidr", "10.20.0.0/16"},
	} {
		ts, err := d.Assets().AddAgentScope(turboTask.ID, tc.kind, tc.val, "injected", "agent")
		if err != nil {
			t.Fatalf("AddAgentScope(%s, %s): %v", tc.kind, tc.val, err)
		}
		if ts.ApprovedByOperator {
			t.Fatalf("AddAgentScope(%s, %s) outside the operator's scope was auto-promoted: %+v", tc.kind, tc.val, ts)
		}
	}
	// Over-broad CIDRs (wider than IPv4 /16 or IPv6 /32) are rejected at parse time.
	for _, broad := range []string{"10.0.0.0/8", "0.0.0.0/0", "::/0"} {
		if ts, err := d.Assets().AddAgentScope(turboTask.ID, "cidr", broad, "too broad", "agent"); err == nil || !strings.Contains(err.Error(), "network too broad") {
			t.Fatalf("AddAgentScope(cidr, %s) = (%+v, %v), want network too broad error", broad, ts, err)
		}
	}
	if err := d.Assets().AddAutoScope(turboTask.ID, "subdomain", "placeholder.example.net", "", ""); err != nil {
		t.Fatalf("AddAutoScope: %v", err)
	}
	var outAutoApproved bool
	if err := d.QueryRow(`SELECT approved_by_operator FROM task_scope WHERE task_id=$1 AND domain='placeholder.example.net'`, turboTask.ID).Scan(&outAutoApproved); err != nil {
		t.Fatalf("read auto scope row: %v", err)
	}
	if outAutoApproved {
		t.Fatal("AddAutoScope outside the operator's scope was auto-promoted")
	}

	// 3. Hard-denied prefixes (loopback, IMDS, managementnet) and block rules (.gov, task block) MUST NOT be promoted.
	for _, tc := range []struct{ kind, val string }{
		{"ip", "127.0.0.1"},
		{"ip", "169.254.169.254"},
		{"ip", "::1"},
		{"ip", "100.64.1.2"},
		{"subdomain", "portal.gov"},
		{"subdomain", "blocked.example.com"},
		{"ip", "198.51.100.42"},
	} {
		ts, err := d.Assets().AddAgentScope(turboTask.ID, tc.kind, tc.val, "should not promote", "agent")
		if err != nil {
			t.Fatalf("AddAgentScope(%s, %s): %v", tc.kind, tc.val, err)
		}
		if ts.ApprovedByOperator {
			t.Fatalf("AddAgentScope(%s, %s) was auto-promoted despite hard-deny/block rule: %+v", tc.kind, tc.val, ts)
		}
	}

	// 4. ResolveTargetRequestTurbo promotes normal target into task_scope and refuses loopback.
	openTgt := func(host string, ips []string) int64 {
		id, created, err := d.FindOrCreateTargetRequest(TargetRequest{
			Scope: TargetScopeRef{TaskID: turboTask.ID}, Host: host, Port: 443, AgentName: "worker", ToolName: "WebFetch", Reason: "target",
			Audit: &InterceptAudit{Correlation: "unavailable", InitialAction: "ask", ExecutionStatus: "not_started",
				Targets: []InterceptTarget{{Host: host, Port: 443, ResolvedIPs: ips, Resolver: "system", ResolvedAt: time.Now().UTC(), Outcome: "requested"}}},
		})
		if err != nil || !created {
			t.Fatalf("FindOrCreateTargetRequest(%s): id=%d created=%v err=%v", host, id, created, err)
		}
		return id
	}
	if _, ok, err := d.ResolveTargetRequestTurbo(openTgt("pin.example.com", []string{"203.0.113.20"}), nil); err != nil || !ok {
		t.Fatalf("ResolveTargetRequestTurbo domain: ok=%v err=%v", ok, err)
	}
	if _, ok, err := d.ResolveTargetRequestTurbo(openTgt("203.0.113.21", []string{"203.0.113.21"}), nil); err != nil || !ok {
		t.Fatalf("ResolveTargetRequestTurbo ip: ok=%v err=%v", ok, err)
	}
	if _, ok, err := d.ResolveTargetRequestTurbo(openTgt("127.0.0.1", []string{"127.0.0.1"}), nil); err != nil || !ok {
		t.Fatalf("ResolveTargetRequestTurbo loopback: ok=%v err=%v", ok, err)
	}
	if _, ok, err := d.ResolveTargetRequestTurbo(openTgt("api.other-company.example", []string{"192.0.2.30"}), nil); err != nil || !ok {
		t.Fatalf("ResolveTargetRequestTurbo out of scope: ok=%v err=%v", ok, err)
	}

	grants, err := d.TaskEgressGrants(turboTask.ID)
	if err != nil {
		t.Fatal(err)
	}
	grantSet := map[string]bool{}
	for _, g := range grants {
		grantSet[g.Kind+":"+g.Value] = true
	}
	for _, want := range []string{
		"domain:app.example.com",
		"domain:auto.example.com",
		"domain:pin.example.com",
		"cidr:203.0.113.10/32",
		"cidr:10.20.30.40/32",
		"cidr:203.0.113.21/32",
	} {
		if !grantSet[want] {
			t.Fatalf("missing expected Turbo grant %q in %+v", want, grants)
		}
	}
	for _, forbid := range []string{
		"cidr:127.0.0.1/32",
		"cidr:169.254.169.254/32",
		"cidr:::1/128",
		"cidr:100.64.1.2/32",
		"cidr:0.0.0.0/0",
		"domain:portal.gov",
		"domain:blocked.example.com",
		"cidr:198.51.100.42/32",
		"domain:api.other-company.example",
		"domain:example.org",
		"domain:example.com.evil.example",
		"domain:placeholder.example.net",
		"cidr:192.0.2.10/32",
		"cidr:203.0.112.0/23",
		"cidr:10.20.0.0/16",
		"cidr:10.0.0.0/8",
	} {
		if grantSet[forbid] {
			t.Fatalf("forbidden grant %q leaked into Turbo egress grants: %+v", forbid, grants)
		}
	}

	// 5. Non-Turbo task toggled to Turbo promotes existing unapproved safe rows while keeping blocked/hard-denied rows unapproved and preserving manual source.
	plainTask, err := d.CreateTaskWithOptions("toggle turbo", "goal", TaskCreateOptions{TargetGate: &on, Turbo: false})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Assets().CreateTaskInterceptRule(plainTask.ID, "block", "exact_domain", "nope.example.com", "blocked", true); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Assets().AddOperatorScope(plainTask.ID, "subdomain", "manual.example.com", "operator"); err != nil {
		t.Fatal(err)
	}
	if ts, err := d.Assets().AddAgentScope(plainTask.ID, "subdomain", "pending.manual.example.com", "agent", "agent"); err != nil || ts.ApprovedByOperator {
		t.Fatalf("non-turbo AddAgentScope = %+v, %v; want unapproved", ts, err)
	}
	if _, err := d.Assets().AddAgentScope(plainTask.ID, "subdomain", "outside.example.org", "agent", "agent"); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Assets().AddAgentScope(plainTask.ID, "subdomain", "nope.example.com", "agent", "agent"); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Assets().AddAgentScope(plainTask.ID, "ip", "127.0.0.1", "agent", "agent"); err != nil {
		t.Fatal(err)
	}
	if _, err := d.UpdateTask(plainTask.ID, TaskPatch{Turbo: &on, ChangedBy: "tester"}); err != nil {
		t.Fatal(err)
	}
	rows, err := d.Assets().ListTaskScope(plainTask.ID)
	if err != nil {
		t.Fatal(err)
	}
	byKey := map[string]TaskScope{}
	for _, r := range rows {
		if r.Domain != "" {
			byKey[r.Domain] = r
		} else if r.Net != "" {
			byKey[r.Net] = r
		}
	}
	if r := byKey["manual.example.com"]; !r.ApprovedByOperator || r.Source != "manual" {
		t.Fatalf("manual row altered: %+v", r)
	}
	if r := byKey["pending.manual.example.com"]; !r.ApprovedByOperator || r.Source != DecidedByTurbo || r.Expanded {
		t.Fatalf("pending row inside the operator's scope not promoted on turbo toggle: %+v", r)
	}
	if r := byKey["outside.example.org"]; r.ApprovedByOperator {
		t.Fatalf("pending row outside the operator's scope promoted on turbo toggle: %+v", r)
	}
	if r := byKey["nope.example.com"]; r.ApprovedByOperator {
		t.Fatalf("blocked domain promoted on turbo toggle: %+v", r)
	}
	if r := byKey["127.0.0.1/32"]; r.ApprovedByOperator {
		t.Fatalf("loopback IP promoted on turbo toggle: %+v", r)
	}
}

func TestTurboAutoScopePreservesSourceAndExcludesOutOfRootCoverage(t *testing.T) {
	d, err := Open(scratchDSN(t, "turbo_auto_cov"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()

	on := true
	task, err := d.CreateTaskWithOptions("turbo coverage", "goal", TaskCreateOptions{
		TargetGate:          &on,
		Turbo:               true,
		TaskMode:            TaskModeCoverage,
		CoverageRiskClasses: []string{"injection"},
	})
	if err != nil {
		t.Fatal(err)
	}
	as := d.Assets()
	if _, err := as.AddOperatorScope(task.ID, "root_domain", "example.test", "declared root"); err != nil {
		t.Fatal(err)
	}
	inID, err := as.UpsertEndpoint(UpsertEndpointReq{URL: "https://api.example.test/in", Method: "GET", TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	outID, err := as.UpsertEndpoint(UpsertEndpointReq{URL: "https://outside.example.org/out", Method: "GET", TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	if err := as.AddAutoScope(task.ID, "subdomain", "api.example.test", "", ""); err != nil {
		t.Fatal(err)
	}
	if err := as.AddAutoScope(task.ID, "subdomain", "outside.example.org", "", ""); err != nil {
		t.Fatal(err)
	}

	// Both auto rows keep source='auto'; Turbo approves egress only for the one
	// inside the declared root, the other stays a proposal for the operator.
	for _, tc := range []struct {
		dom      string
		approved bool
	}{{"api.example.test", true}, {"outside.example.org", false}} {
		var src string
		var approved bool
		if err := d.QueryRow(`SELECT source, approved_by_operator FROM task_scope WHERE task_id=$1 AND domain=$2`, task.ID, tc.dom).Scan(&src, &approved); err != nil {
			t.Fatalf("read %s: %v", tc.dom, err)
		}
		if src != "auto" || approved != tc.approved {
			t.Fatalf("%s: got (source=%q, approved=%v), want (auto, %v)", tc.dom, src, approved, tc.approved)
		}
	}

	// Out-of-root auto row must NOT enter declared coverage / frontier seeding.
	added, _, err := as.SeedFrontierAssetsInDeclaredScope(task.ID, []int64{inID, outID})
	if err != nil {
		t.Fatal(err)
	}
	if added != 1 {
		t.Fatalf("SeedFrontierAssetsInDeclaredScope added=%d, want 1 (only in-root asset)", added)
	}
	rep, err := as.CoverageFrontierSummary(task.ID, 20)
	if err != nil {
		t.Fatal(err)
	}
	if rep.OpenCount != 1 || len(rep.TopUncovered) != 1 || rep.TopUncovered[0].Surface != "https://api.example.test/in" {
		t.Fatalf("frontier = %+v, want only https://api.example.test/in", rep.TopUncovered)
	}

	// Toggling a non-Turbo task with an existing auto row to Turbo must preserve source='auto'.
	plain, err := d.CreateTaskWithOptions("toggle auto", "goal", TaskCreateOptions{TargetGate: &on, Turbo: false})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := as.AddOperatorScope(plain.ID, "root_domain", "example.org", "declared root"); err != nil {
		t.Fatal(err)
	}
	if err := as.AddAutoScope(plain.ID, "subdomain", "pre-auto.example.org", "", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := d.UpdateTask(plain.ID, TaskPatch{Turbo: &on, ChangedBy: "tester"}); err != nil {
		t.Fatal(err)
	}
	var src string
	var approved bool
	if err := d.QueryRow(`SELECT source, approved_by_operator FROM task_scope WHERE task_id=$1 AND domain='pre-auto.example.org'`, plain.ID).Scan(&src, &approved); err != nil {
		t.Fatal(err)
	}
	if src != "auto" || !approved {
		t.Fatalf("toggled auto row = (source=%q, approved=%v), want (auto, true)", src, approved)
	}
}

func TestTurboPromoteSingleHostIPPreservesManualCIDRAndReturnSource(t *testing.T) {
	d, err := Open(scratchDSN(t, "turbo_manual_preserve"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()

	on := true
	task, err := d.CreateTaskWithOptions("manual preserve", "goal", TaskCreateOptions{TargetGate: &on, Turbo: true})
	if err != nil {
		t.Fatal(err)
	}
	as := d.Assets()

	// Seed a legacy single-host cidr row with source='manual' + reason alongside an agent ip twin.
	if _, err := d.Exec(`INSERT INTO task_scope(task_id, kind, net, source, reason, approved_by_operator) VALUES ($1, 'cidr', '198.51.100.7/32'::cidr, 'manual', 'operator approved host', TRUE)`, task.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`INSERT INTO task_scope(task_id, kind, net, source, reason, approved_by_operator) VALUES ($1, 'ip', '198.51.100.7/32'::cidr, 'agent', 'agent note', FALSE)`, task.ID); err != nil {
		t.Fatal(err)
	}
	ts, err := as.AddAgentScope(task.ID, "ip", "198.51.100.7", "agent retry", "agent")
	if err != nil {
		t.Fatalf("AddAgentScope ip conflict: %v", err)
	}
	if ts.Source != "manual" || !ts.ApprovedByOperator || ts.Kind != "ip" {
		t.Fatalf("AddAgentScope returned %+v, want kind=ip source=manual approved=true", ts)
	}
	rows, err := as.ListTaskScope(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 {
		t.Fatalf("expected 1 collapsed ip row, got %+v", rows)
	}
	if rows[0].Kind != "ip" || rows[0].Source != "manual" || rows[0].Reason != "operator approved host" || !rows[0].ApprovedByOperator {
		t.Fatalf("surviving ip row = %+v, want manual provenance and reason preserved", rows[0])
	}

	// Conflicting domain row with source='manual' must also return source='manual', not 'turbo'.
	if _, err := as.AddOperatorScope(task.ID, "subdomain", "keepmanual.example.test", "op"); err != nil {
		t.Fatal(err)
	}
	domTS, err := as.AddAgentScope(task.ID, "subdomain", "keepmanual.example.test", "agent repeat", "agent")
	if err != nil {
		t.Fatalf("AddAgentScope domain conflict: %v", err)
	}
	if domTS.Source != "manual" || !domTS.ApprovedByOperator {
		t.Fatalf("AddAgentScope domain conflict returned %+v, want source=manual approved=true", domTS)
	}
}

func TestTurboAgentRepeatDoesNotRefreshManualCompanySnapshot(t *testing.T) {
	d, err := Open(scratchDSN(t, "turbo_company_snapshot"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()

	coID, _, _, _, _, err := d.Companies().CreateCompanyWithScope("Frozen Co", "", []ScopeInput{{Kind: "domain", Value: "initial.example.test"}}, "test", true)
	if err != nil {
		t.Fatal(err)
	}
	newCoID, _, _, _, _, err := d.Companies().CreateCompanyWithScope("Fresh Co", "", []ScopeInput{{Kind: "domain", Value: "fresh.example.test"}}, "test", true)
	if err != nil {
		t.Fatal(err)
	}
	on := true
	task, err := d.CreateTaskWithOptions("turbo frozen co", "goal", TaskCreateOptions{TargetGate: &on, Turbo: true})
	if err != nil {
		t.Fatal(err)
	}
	as := d.Assets()
	if _, err := as.AddOperatorScope(task.ID, "company", strconv.FormatInt(coID, 10), "operator grant"); err != nil {
		t.Fatal(err)
	}

	// Add a second operator-approved domain to the company AFTER task approval.
	if _, err := d.Exec(`INSERT INTO company_scope(company_id, kind, domain, raw, approved_by_operator) VALUES ($1, 'domain', 'later.example.test', 'later.example.test', TRUE)`, coID); err != nil {
		t.Fatal(err)
	}

	// Agent repeats the already manually approved company in Turbo mode.
	ts, err := as.AddAgentScope(task.ID, "company", strconv.FormatInt(coID, 10), "agent repeat", "agent")
	if err != nil {
		t.Fatalf("AddAgentScope manual company repeat: %v", err)
	}
	if ts.Source != "manual" || !ts.ApprovedByOperator {
		t.Fatalf("manual company repeat returned %+v, want source=manual approved=true", ts)
	}
	grants, err := d.CompanyEgressForTask(task.ID, coID)
	if err != nil {
		t.Fatal(err)
	}
	if len(grants) != 1 || grants[0].Value != "initial.example.test" {
		t.Fatalf("manual company snapshot was refreshed on agent repeat: got %+v, want only initial.example.test", grants)
	}

	// A company the operator did not grant stays a proposal even in Turbo mode:
	// approving it would open all of its assets.
	freshTS, err := as.AddAgentScope(task.ID, "company", strconv.FormatInt(newCoID, 10), "agent new", "agent")
	if err != nil {
		t.Fatalf("AddAgentScope fresh company: %v", err)
	}
	if freshTS.ApprovedByOperator {
		t.Fatalf("fresh company returned %+v, want it left for the operator", freshTS)
	}
	freshGrants, err := d.CompanyEgressForTask(task.ID, newCoID)
	if err != nil {
		t.Fatal(err)
	}
	if len(freshGrants) != 0 {
		t.Fatalf("fresh company snapshot = %+v, want none", freshGrants)
	}
}

func TestSpawnDoesNotInheritTurboPromotedCompanyGrant(t *testing.T) {
	d, err := Open(scratchDSN(t, "turbo_no_inherit"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()

	coID, _, _, _, _, err := d.Companies().CreateCompanyWithScope("TurboParent Co", "", []ScopeInput{{Kind: "domain", Value: "inherit-guard.example.test"}}, "test", true)
	if err != nil {
		t.Fatal(err)
	}
	// Parent 1: company was only Turbo-promoted (source='turbo', approved_by_operator=true).
	turboParent, err := d.CreateTaskWithOptions("turbo parent", "goal", TaskCreateOptions{
		CompanyIDs:          []int64{coID},
		CompanyScopeByAgent: true,
		Turbo:               true,
	})
	if err != nil {
		t.Fatal(err)
	}
	// Turbo no longer approves a company the operator did not grant; a row it
	// promoted before that change is still in older databases, so write one.
	var parentApproved bool
	if err := d.QueryRow(`SELECT approved_by_operator FROM task_scope WHERE task_id=$1 AND kind='company' AND company_id=$2`, turboParent.ID, coID).Scan(&parentApproved); err != nil {
		t.Fatal(err)
	}
	if parentApproved {
		t.Fatal("Turbo approved a company the operator did not grant")
	}
	if _, err := d.Exec(`UPDATE task_scope SET source='turbo', approved_by_operator=TRUE WHERE task_id=$1 AND kind='company' AND company_id=$2`, turboParent.ID, coID); err != nil {
		t.Fatal(err)
	}
	if err := snapshotCompanyEgress(d, turboParent.ID, []int64{coID}); err != nil {
		t.Fatal(err)
	}

	// Non-Turbo child spawned from turboParent MUST NOT inherit the Turbo-promoted grant.
	childFromTurbo, err := d.CreateTaskWithOptions("non-turbo child", "goal", TaskCreateOptions{
		CompanyIDs:           []int64{coID},
		CompanyScopeByAgent:  true,
		CompanyScopeCallerID: turboParent.ID,
		Turbo:                false,
	})
	if err != nil {
		t.Fatal(err)
	}
	var childApproved bool
	if err := d.QueryRow(`SELECT approved_by_operator FROM task_scope WHERE task_id=$1 AND kind='company' AND company_id=$2`, childFromTurbo.ID, coID).Scan(&childApproved); err != nil {
		t.Fatal(err)
	}
	if childApproved {
		t.Fatal("non-Turbo child inherited a Turbo-promoted company grant from parent")
	}
	if grants, err := d.CompanyEgressForTask(childFromTurbo.ID, coID); err != nil || len(grants) != 0 {
		t.Fatalf("non-Turbo child egress = %+v (%v), want none", grants, err)
	}

	// Parent 2: operator-approved manual parent still allows inheritance.
	manualParent, err := d.CreateTaskWithOptions("manual parent", "goal", TaskCreateOptions{
		CompanyIDs: []int64{coID},
	})
	if err != nil {
		t.Fatal(err)
	}
	childFromManual, err := d.CreateTaskWithOptions("child from manual", "goal", TaskCreateOptions{
		CompanyIDs:           []int64{coID},
		CompanyScopeByAgent:  true,
		CompanyScopeCallerID: manualParent.ID,
		Turbo:                false,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`SELECT approved_by_operator FROM task_scope WHERE task_id=$1 AND kind='company' AND company_id=$2`, childFromManual.ID, coID).Scan(&childApproved); err != nil {
		t.Fatal(err)
	}
	if !childApproved {
		t.Fatal("non-Turbo child failed to inherit manual operator-approved company grant")
	}
}

func TestDeleteConversationConcurrentWithResolveTargetRequestTurbo(t *testing.T) {
	d, err := Open(scratchDSN(t, "conv_delete_lock_order"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()

	for i := 0; i < 15; i++ {
		conv, err := d.CreateConversation("auto", fmt.Sprintf("race-conv-%d", i), nil)
		if err != nil {
			t.Fatal(err)
		}
		// Seed an active pin so DeleteConversation touches target_pins.
		req1, created, err := d.FindOrCreateTargetRequest(TargetRequest{
			Scope: TargetScopeRef{ConversationID: conv.ID}, Host: "seed.example.test", Port: 443, AgentName: "auto", ToolName: "WebFetch", Reason: "target",
			Audit: &InterceptAudit{Correlation: "unavailable", InitialAction: "ask", ExecutionStatus: "not_started",
				Targets: []InterceptTarget{{Host: "seed.example.test", Port: 443, ResolvedIPs: []string{"203.0.113.7"}, Resolver: "system", ResolvedAt: time.Now().UTC(), Outcome: "requested"}}},
		})
		if err != nil || !created {
			t.Fatalf("iter %d seed req: %d %v %v", i, req1, created, err)
		}
		if _, ok, err := d.ResolveTargetRequestTurbo(req1, nil); err != nil || !ok {
			t.Fatalf("iter %d seed pin: ok=%v err=%v", i, ok, err)
		}
		// Open a second target request to race with DeleteConversation.
		req2, created, err := d.FindOrCreateTargetRequest(TargetRequest{
			Scope: TargetScopeRef{ConversationID: conv.ID}, Host: "race.example.test", Port: 443, AgentName: "auto", ToolName: "WebFetch", Reason: "target",
			Audit: &InterceptAudit{Correlation: "unavailable", InitialAction: "ask", ExecutionStatus: "not_started",
				Targets: []InterceptTarget{{Host: "race.example.test", Port: 443, ResolvedIPs: []string{"203.0.113.8"}, Resolver: "system", ResolvedAt: time.Now().UTC(), Outcome: "requested"}}},
		})
		if err != nil || !created {
			t.Fatalf("iter %d race req: %d %v %v", i, req2, created, err)
		}

		start := make(chan struct{})
		var wg sync.WaitGroup
		var delErr, resErr error
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			delErr = d.DeleteConversation(conv.ID)
		}()
		go func() {
			defer wg.Done()
			<-start
			_, _, resErr = d.ResolveTargetRequestTurbo(req2, nil)
		}()
		close(start)
		wg.Wait()

		if delErr != nil {
			t.Fatalf("iter %d DeleteConversation error (possible deadlock): %v", i, delErr)
		}
		if resErr != nil && !errors.Is(resErr, ErrTurboNotApplied) {
			t.Fatalf("iter %d ResolveTargetRequestTurbo unexpected error: %v", i, resErr)
		}
		var activePins int
		if err := d.QueryRow(`SELECT count(*) FROM target_pins WHERE conversation_id=$1 AND status='active'`, conv.ID).Scan(&activePins); err != nil {
			t.Fatal(err)
		}
		if activePins != 0 {
			t.Fatalf("iter %d deleted conversation still has %d active pins", i, activePins)
		}
	}
}

// A row Turbo approves never becomes ground for the next Turbo approval, even
// when it carried source='manual' without the operator's approval (a row
// restored from an archive older than approved_by_operator).
func TestTurboApprovedRowIsNotAnOperatorAnchor(t *testing.T) {
	d, err := Open(scratchDSN(t, "turbo_no_cascade"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()

	plain, err := d.CreateTaskWithOptions("no cascade", "goal", TaskCreateOptions{Turbo: false})
	if err != nil {
		t.Fatal(err)
	}
	as := d.Assets()
	if _, err := as.AddOperatorScope(plain.ID, "root_domain", "example.com", "operator"); err != nil {
		t.Fatal(err)
	}
	var rootID int64
	if err := d.QueryRow(`SELECT id FROM task_scope WHERE task_id=$1 AND kind='root_domain' AND domain='example.com'`, plain.ID).Scan(&rootID); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`INSERT INTO task_scope(task_id, kind, domain, source, approved_by_operator) VALUES ($1, 'subdomain', 'api.example.com', 'manual', FALSE)`,
		`INSERT INTO task_scope(task_id, kind, net, source, approved_by_operator) VALUES ($1, 'cidr', '192.0.2.0/24'::cidr, 'manual', FALSE)`,
		`INSERT INTO task_scope(task_id, kind, net, source, approved_by_operator) VALUES ($1, 'ip', '192.0.2.9/32'::cidr, 'agent', FALSE)`,
	} {
		if _, err := d.Exec(q, plain.ID); err != nil {
			t.Fatal(err)
		}
	}
	on := true
	if _, err := d.UpdateTask(plain.ID, TaskPatch{Turbo: &on, ChangedBy: "tester"}); err != nil {
		t.Fatal(err)
	}
	var src string
	var approved bool
	if err := d.QueryRow(`SELECT source, approved_by_operator FROM task_scope WHERE task_id=$1 AND domain='api.example.com'`, plain.ID).Scan(&src, &approved); err != nil {
		t.Fatal(err)
	}
	if src != DecidedByTurbo || !approved {
		t.Fatalf("covered pending manual row after the Turbo switch = (source=%q, approved=%v), want (turbo, true)", src, approved)
	}
	// The pending manual /24 is not covered, so the agent ip inside it stays pending too.
	if err := d.QueryRow(`SELECT approved_by_operator FROM task_scope WHERE task_id=$1 AND net='192.0.2.9/32'::cidr`, plain.ID).Scan(&approved); err != nil {
		t.Fatal(err)
	}
	if approved {
		t.Fatal("an agent ip inside an unapproved manual range was approved by Turbo")
	}

	// The operator removes example.com: api.example.com, approved by Turbo,
	// must not let Turbo approve what lies under it.
	if ok, err := as.DeleteTaskScope(plain.ID, rootID); err != nil || !ok {
		t.Fatalf("DeleteTaskScope: %v %v", ok, err)
	}
	ts, err := as.AddAgentScope(plain.ID, "subdomain", "x.api.example.com", "agent", "agent")
	if err != nil {
		t.Fatal(err)
	}
	if ts.ApprovedByOperator {
		t.Fatalf("Turbo approved %+v on the ground of a row Turbo itself approved", ts)
	}
}

// icp, keyword and app entries steer which assets count as in scope, so
// Turbo approves them only when the operator approved the same entry.
func TestTurboValueScopeNeedsOperatorEntry(t *testing.T) {
	d, err := Open(scratchDSN(t, "turbo_value_scope"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()

	task, err := d.CreateTaskWithOptions("value scope", "goal", TaskCreateOptions{Turbo: true})
	if err != nil {
		t.Fatal(err)
	}
	as := d.Assets()
	for _, tc := range []struct{ kind, val string }{{"icp", "beian-0001"}, {"keyword", "acme"}, {"app", "com.acme.mobile"}} {
		ts, err := as.AddAgentScope(task.ID, tc.kind, tc.val, "agent", "agent")
		if err != nil {
			t.Fatalf("AddAgentScope(%s): %v", tc.kind, err)
		}
		if ts.ApprovedByOperator {
			t.Fatalf("Turbo approved %s %q with no operator entry: %+v", tc.kind, tc.val, ts)
		}
	}
	if _, err := as.AddOperatorScope(task.ID, "keyword", "acme-ops", "operator"); err != nil {
		t.Fatal(err)
	}
	ts, err := as.AddAgentScope(task.ID, "keyword", "acme-ops", "agent repeat", "agent")
	if err != nil {
		t.Fatal(err)
	}
	if !ts.ApprovedByOperator || ts.Source != "manual" {
		t.Fatalf("repeat of an operator keyword = %+v, want source=manual approved=true", ts)
	}
}

// Entries migration 0024 froze from company assets (or from company_scope
// rules nobody approved) keep their egress, but Turbo does not approve new
// entries on their ground: only snapshot entries that still match an
// operator-approved company_scope rule anchor a Turbo approval.
func TestTurboGrandfatheredCompanyEgressIsNotAnAnchor(t *testing.T) {
	d, err := Open(scratchDSN(t, "turbo_grandfathered_egress"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()

	coID, _, _, _, _, err := d.Companies().CreateCompanyWithScope("Legacy Co", "", []ScopeInput{{Kind: "domain", Value: "acme.example.test"}}, "test", true)
	if err != nil {
		t.Fatal(err)
	}
	task, err := d.CreateTaskWithOptions("turbo legacy egress", "goal", TaskCreateOptions{Turbo: true})
	if err != nil {
		t.Fatal(err)
	}
	as := d.Assets()
	if _, err := as.AddOperatorScope(task.ID, "company", strconv.FormatInt(coID, 10), "operator grant"); err != nil {
		t.Fatal(err)
	}
	// What the 0024 backfill wrote from company assets: an egress entry with no
	// approved company_scope rule behind it.
	for _, q := range []string{
		`INSERT INTO task_scope_egress(task_id, kind, value, company_id) VALUES ($1, 'domain', 'legacy.example.test', $2)`,
		`INSERT INTO task_scope_egress(task_id, kind, value, company_id) VALUES ($1, 'cidr', '198.51.100.0/24', $2)`,
	} {
		if _, err := d.Exec(q, task.ID, coID); err != nil {
			t.Fatal(err)
		}
	}

	covered, err := as.AddAgentScope(task.ID, "subdomain", "api.acme.example.test", "agent", "agent")
	if err != nil {
		t.Fatal(err)
	}
	if !covered.ApprovedByOperator || covered.Source != DecidedByTurbo {
		t.Fatalf("subdomain under an approved company rule = %+v, want approved by Turbo", covered)
	}
	for _, c := range []struct{ kind, value string }{
		{"subdomain", "api.legacy.example.test"},
		{"ip", "198.51.100.7"},
	} {
		ts, err := as.AddAgentScope(task.ID, c.kind, c.value, "agent", "agent")
		if err != nil {
			t.Fatal(err)
		}
		if ts.ApprovedByOperator {
			t.Fatalf("Turbo approved %s %s on the ground of a grandfathered egress entry: %+v", c.kind, c.value, ts)
		}
	}
}

// Turbo decides under the per-task decision lock and publishes its approval in
// the same transaction. An operator deleting a grant meanwhile waits for that
// transaction, so Turbo never commits an approval on a grant whose deletion
// has already been reported; upserts on the same grant row do not wait.
func TestTurboGrantReadHoldsOffOperatorDelete(t *testing.T) {
	d, err := Open(scratchDSN(t, "turbo_grant_delete_race"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()

	task, err := d.CreateTaskWithOptions("turbo grant race", "goal", TaskCreateOptions{Turbo: true})
	if err != nil {
		t.Fatal(err)
	}
	as := d.Assets()
	if _, err := as.AddOperatorScope(task.ID, "root_domain", "example.com", "operator"); err != nil {
		t.Fatal(err)
	}
	var rootID int64
	if err := d.QueryRow(`SELECT id FROM task_scope WHERE task_id=$1 AND kind='root_domain' AND domain='example.com'`, task.ID).Scan(&rootID); err != nil {
		t.Fatal(err)
	}

	tx, err := d.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback() //nolint:errcheck
	if ok, err := turboCovers(tx, task.ID, TaskScope{Kind: "subdomain", Domain: "api.example.com"}, nil); err != nil || !ok {
		t.Fatal("Turbo does not cover api.example.com under the operator's example.com")
	}

	// The operator re-saving the same grant is not held off.
	upserted := make(chan error, 1)
	go func() {
		_, err := as.AddOperatorScope(task.ID, "root_domain", "example.com", "operator again")
		upserted <- err
	}()
	select {
	case err := <-upserted:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("an operator upsert of the grant waited for Turbo's grant read")
	}

	deleted := make(chan error, 1)
	go func() {
		ok, err := as.DeleteTaskScope(task.ID, rootID)
		if err == nil && !ok {
			err = errors.New("grant row not found")
		}
		deleted <- err
	}()
	select {
	case err := <-deleted:
		t.Fatalf("the grant was deleted while Turbo's decision on it was open (err=%v)", err)
	case <-time.After(500 * time.Millisecond):
	}
	if _, err := tx.Exec(`INSERT INTO task_scope(task_id, kind, domain, source, approved_by_operator) VALUES ($1, 'subdomain', 'api.example.com', 'turbo', TRUE)`, task.ID); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-deleted:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the operator delete did not proceed after Turbo committed")
	}

	// With the grant gone, a fresh read no longer covers the subdomain.
	grants, err := operatorScopeGrants(d, task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if grantsCoverScope(grants, "subdomain", 0, "www.example.com", "", "") {
		t.Fatalf("grants after the delete = %+v, want example.com gone", grants)
	}
}

// A scope write that holds a transaction reads the declared scope through it:
// with a one-connection pool, an agent proposal on a task with declared scope
// must still finish instead of waiting for a second connection.
func TestAgentScopeWriteNeedsOneConnection(t *testing.T) {
	d, err := Open(scratchDSN(t, "scope_one_conn"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()

	task, err := d.CreateTaskWithOptions("one conn", "goal", TaskCreateOptions{Turbo: false})
	if err != nil {
		t.Fatal(err)
	}
	as := d.Assets()
	if _, err := as.AddOperatorScope(task.ID, "root_domain", "example.com", "operator"); err != nil {
		t.Fatal(err)
	}
	d.SetMaxOpenConns(1)
	done := make(chan error, 1)
	go func() {
		_, err := as.AddAgentScope(task.ID, "subdomain", "elsewhere.example.org", "agent", "agent")
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("AddAgentScope waited for a second pool connection while holding its transaction")
	}
}

// The company rule that qualifies a snapshot entry is held with the grant: an
// operator replacing the company's rules waits for Turbo's decision to commit.
func TestTurboGrantReadHoldsOffCompanyRuleReplacement(t *testing.T) {
	d, err := Open(scratchDSN(t, "turbo_company_rule_race"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()

	coID, _, _, _, _, err := d.Companies().CreateCompanyWithScope("Race Co", "", []ScopeInput{{Kind: "domain", Value: "acme.example.test"}}, "test", true)
	if err != nil {
		t.Fatal(err)
	}
	task, err := d.CreateTaskWithOptions("turbo company race", "goal", TaskCreateOptions{Turbo: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Assets().AddOperatorScope(task.ID, "company", strconv.FormatInt(coID, 10), "operator grant"); err != nil {
		t.Fatal(err)
	}

	tx, err := d.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback() //nolint:errcheck
	grants, err := operatorScopeGrants(tx, task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !grantsCoverScope(grants, "subdomain", 0, "api.acme.example.test", "", "") {
		t.Fatalf("grants %+v do not cover api.acme.example.test", grants)
	}
	replaced := make(chan error, 1)
	go func() {
		_, _, _, err := d.Companies().UpdateScopeInputsChecked(coID, []ScopeInput{{Kind: "domain", Value: "other.example.test"}}, "operator", true)
		replaced <- err
	}()
	select {
	case err := <-replaced:
		t.Fatalf("the company rule was replaced while Turbo's decision on it was open (err=%v)", err)
	case <-time.After(500 * time.Millisecond):
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-replaced:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the company rule replacement did not proceed after Turbo committed")
	}
	grants, err = operatorScopeGrants(d, task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if grantsCoverScope(grants, "subdomain", 0, "api.acme.example.test", "", "") {
		t.Fatalf("grants after the replacement = %+v, want acme.example.test gone", grants)
	}
}

// Turbo scope decisions on one task run one at a time: a writer waits while
// another holds the decision lock, a writer on another task does not, and a
// Turbo switch waits as well, so a switch-off is never followed by a decision
// that read the old flag.
func TestTurboScopeDecisionsSerializePerTask(t *testing.T) {
	d, err := Open(scratchDSN(t, "turbo_decision_lock"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()

	as := d.Assets()
	var tasks [2]*Task
	for i := range tasks {
		task, err := d.CreateTaskWithOptions(fmt.Sprintf("turbo lock %d", i), "goal", TaskCreateOptions{Turbo: true})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := as.AddOperatorScope(task.ID, "root_domain", "example.com", "operator"); err != nil {
			t.Fatal(err)
		}
		tasks[i] = task
	}

	tx, err := d.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback() //nolint:errcheck
	if ok, err := turboCovers(tx, tasks[0].ID, TaskScope{Kind: "subdomain", Domain: "held.example.com"}, nil); err != nil || !ok {
		t.Fatal("the held decision does not cover held.example.com")
	}

	other := make(chan error, 1)
	go func() {
		_, err := as.AddAgentScope(tasks[1].ID, "subdomain", "other.example.com", "agent", "agent")
		other <- err
	}()
	select {
	case err := <-other:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a Turbo write on another task waited for this task's decision lock")
	}

	same := make(chan TaskScope, 1)
	sameErr := make(chan error, 1)
	go func() {
		ts, err := as.AddAgentScope(tasks[0].ID, "subdomain", "same.example.com", "agent", "agent")
		sameErr <- err
		same <- ts
	}()
	off := false
	switched := make(chan error, 1)
	go func() {
		time.Sleep(200 * time.Millisecond)
		_, err := d.UpdateTask(tasks[0].ID, TaskPatch{Turbo: &off, ChangedBy: "tester"})
		switched <- err
	}()
	select {
	case err := <-sameErr:
		t.Fatalf("a Turbo write on the same task did not wait for the decision lock (err=%v)", err)
	case err := <-switched:
		t.Fatalf("a Turbo switch-off did not wait for the decision lock (err=%v)", err)
	case <-time.After(700 * time.Millisecond):
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	for _, ch := range []chan error{sameErr, switched} {
		select {
		case err := <-ch:
			if err != nil {
				t.Fatal(err)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("a waiting writer did not proceed after the decision committed")
		}
	}
	// Whichever of the write and the switch-off ran first, the write's Turbo
	// decision matches the flag it saw under the lock.
	ts := <-same
	var turbo bool
	if err := d.QueryRow(`SELECT turbo FROM tasks WHERE id=$1`, tasks[0].ID).Scan(&turbo); err != nil {
		t.Fatal(err)
	}
	if turbo {
		t.Fatal("the switch-off did not commit")
	}
	if ts.ApprovedByOperator && ts.Source != DecidedByTurbo {
		t.Fatalf("same.example.com = %+v", ts)
	}
}

// Two Turbo writers confirming different hosts, each with a legacy approved
// cidr /32 twin of a pending ip row, both complete: each deletes its own twin
// and neither holds a lock the other one needs.
func TestTurboWritersOnLegacyTwinsDoNotDeadlock(t *testing.T) {
	d, err := Open(scratchDSN(t, "turbo_twin_pairs"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()

	for round := 0; round < 5; round++ {
		task, err := d.CreateTaskWithOptions(fmt.Sprintf("twin pairs %d", round), "goal", TaskCreateOptions{Turbo: true})
		if err != nil {
			t.Fatal(err)
		}
		hosts := []string{"192.0.2.21", "192.0.2.22"}
		for _, h := range hosts {
			for _, q := range []string{
				`INSERT INTO task_scope(task_id, kind, net, source, approved_by_operator) VALUES ($1, 'cidr', ($2 || '/32')::cidr, 'manual', TRUE)`,
				`INSERT INTO task_scope(task_id, kind, net, source, approved_by_operator) VALUES ($1, 'ip', ($2 || '/32')::cidr, 'agent', FALSE)`,
			} {
				if _, err := d.Exec(q, task.ID, h); err != nil {
					t.Fatal(err)
				}
			}
		}
		var wg sync.WaitGroup
		errs := make(chan error, len(hosts))
		for _, h := range hosts {
			wg.Add(1)
			go func(h string) {
				defer wg.Done()
				_, err := d.Assets().AddAgentScope(task.ID, "ip", h, "agent", "agent")
				errs <- err
			}(h)
		}
		wg.Wait()
		close(errs)
		for err := range errs {
			if err != nil {
				t.Fatalf("round %d: %v", round, err)
			}
		}
		var pending int
		if err := d.QueryRow(`SELECT count(*) FROM task_scope WHERE task_id=$1 AND NOT approved_by_operator`, task.ID).Scan(&pending); err != nil {
			t.Fatal(err)
		}
		if pending != 0 {
			t.Fatalf("round %d: %d host rows left pending", round, pending)
		}
	}
}

// A failed read inside the Turbo decision (here the company rules cannot be
// read) is rolled back to the decision's savepoint: Turbo approves nothing and
// the caller's transaction stays usable for the pending write.
func TestTurboFailedDecisionLeavesTransactionUsable(t *testing.T) {
	d, err := Open(scratchDSN(t, "turbo_decision_savepoint"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()

	task, err := d.CreateTaskWithOptions("turbo savepoint", "goal", TaskCreateOptions{Turbo: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Assets().AddOperatorScope(task.ID, "root_domain", "example.com", "operator"); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`ALTER TABLE company_scope RENAME TO company_scope_unavailable`); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if _, err := d.Exec(`ALTER TABLE company_scope_unavailable RENAME TO company_scope`); err != nil {
			t.Errorf("restore company_scope: %v", err)
		}
	}()
	ts, err := d.Assets().AddAgentScope(task.ID, "subdomain", "api.example.com", "agent", "agent")
	if err != nil {
		t.Fatalf("the pending write failed after a failed Turbo decision: %v", err)
	}
	if ts.ApprovedByOperator {
		t.Fatalf("Turbo approved %+v without reading the grants", ts)
	}
	var n int
	if err := d.QueryRow(`SELECT count(*) FROM task_scope WHERE task_id=$1 AND domain='api.example.com' AND NOT approved_by_operator`, task.ID).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("pending rows for api.example.com = %d, want 1", n)
	}
}

// When the company rules cannot be read for the expansion check, an agent
// proposal on a task without Turbo is still stored, marked expanded.
func TestAgentScopeCompanyCoverageErrorMarksExpanded(t *testing.T) {
	d, err := Open(scratchDSN(t, "scope_company_cov_err"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()

	coID, _, _, _, _, err := d.Companies().CreateCompanyWithScope("Cov Co", "", []ScopeInput{{Kind: "domain", Value: "cov.example.test"}}, "test", true)
	if err != nil {
		t.Fatal(err)
	}
	task, err := d.CreateTaskWithOptions("company coverage error", "goal", TaskCreateOptions{Turbo: false})
	if err != nil {
		t.Fatal(err)
	}
	as := d.Assets()
	if _, err := as.AddOperatorScope(task.ID, "company", strconv.FormatInt(coID, 10), "operator grant"); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`ALTER TABLE company_scope RENAME TO company_scope_unavailable`); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if _, err := d.Exec(`ALTER TABLE company_scope_unavailable RENAME TO company_scope`); err != nil {
			t.Errorf("restore company_scope: %v", err)
		}
	}()
	ts, err := as.AddAgentScope(task.ID, "subdomain", "api.elsewhere.example.test", "agent", "agent")
	if err != nil {
		t.Fatalf("the proposal was not stored after a failed coverage read: %v", err)
	}
	if !ts.Expanded || ts.ApprovedByOperator {
		t.Fatalf("proposal = %+v, want stored as an unapproved expansion", ts)
	}
}

// A repeat of an entry Turbo approved earlier reports the stored row, even
// when Turbo no longer covers it and the repeat writes nothing.
func TestAgentRepeatReportsStoredTurboRow(t *testing.T) {
	d, err := Open(scratchDSN(t, "turbo_repeat_readback"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()

	task, err := d.CreateTaskWithOptions("turbo repeat", "goal", TaskCreateOptions{Turbo: true})
	if err != nil {
		t.Fatal(err)
	}
	as := d.Assets()
	if _, err := as.AddOperatorScope(task.ID, "root_domain", "example.com", "operator"); err != nil {
		t.Fatal(err)
	}
	first, err := as.AddAgentScope(task.ID, "subdomain", "api.example.com", "agent", "agent")
	if err != nil {
		t.Fatal(err)
	}
	if !first.ApprovedByOperator || first.Source != DecidedByTurbo {
		t.Fatalf("first = %+v, want approved by Turbo", first)
	}
	var rootID int64
	if err := d.QueryRow(`SELECT id FROM task_scope WHERE task_id=$1 AND kind='root_domain' AND domain='example.com'`, task.ID).Scan(&rootID); err != nil {
		t.Fatal(err)
	}
	if ok, err := as.DeleteTaskScope(task.ID, rootID); err != nil || !ok {
		t.Fatalf("DeleteTaskScope: %v %v", ok, err)
	}
	again, err := as.AddAgentScope(task.ID, "subdomain", "api.example.com", "agent", "agent")
	if err != nil {
		t.Fatal(err)
	}
	if !again.ApprovedByOperator || again.Source != DecidedByTurbo {
		t.Fatalf("repeat = %+v, want the stored row (source turbo, approved)", again)
	}
	fresh, err := as.AddAgentScope(task.ID, "subdomain", "x.api.example.com", "agent", "agent")
	if err != nil {
		t.Fatal(err)
	}
	if fresh.ApprovedByOperator {
		t.Fatalf("a fresh host under the Turbo row = %+v, want pending", fresh)
	}
}

// A Turbo writer holds no lock on the operator's grants while it waits for a
// pending row, so a transaction holding that pending row (as the bulk
// promotion does) can still delete the legacy cidr twin.
func TestTurboWriterLocksPendingRowBeforeGrants(t *testing.T) {
	d, err := Open(scratchDSN(t, "turbo_twin_order"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()

	task, err := d.CreateTaskWithOptions("turbo twin order", "goal", TaskCreateOptions{Turbo: true})
	if err != nil {
		t.Fatal(err)
	}
	var twinID, pendingID int64
	if err := d.QueryRow(`INSERT INTO task_scope(task_id, kind, net, source, approved_by_operator) VALUES ($1, 'cidr', '192.0.2.10/32'::cidr, 'manual', TRUE) RETURNING id`, task.ID).Scan(&twinID); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`INSERT INTO task_scope(task_id, kind, net, source, approved_by_operator) VALUES ($1, 'ip', '192.0.2.10/32'::cidr, 'agent', FALSE) RETURNING id`, task.ID).Scan(&pendingID); err != nil {
		t.Fatal(err)
	}

	// What promoteTaskScopeForTurboTx holds when it reaches the twin.
	bulk, err := d.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer bulk.Rollback() //nolint:errcheck
	if _, err := bulk.Exec(`SET LOCAL lock_timeout = '3s'`); err != nil {
		t.Fatal(err)
	}
	if _, err := bulk.Exec(`SELECT id FROM task_scope WHERE id=$1 FOR UPDATE`, pendingID); err != nil {
		t.Fatal(err)
	}

	agentDone := make(chan error, 1)
	go func() {
		_, err := d.Assets().AddAgentScope(task.ID, "ip", "192.0.2.10", "agent", "agent")
		agentDone <- err
	}()
	time.Sleep(500 * time.Millisecond)
	if _, err := bulk.Exec(`DELETE FROM task_scope WHERE id=$1`, twinID); err != nil {
		t.Fatalf("the bulk promotion could not delete the twin while a Turbo writer waited: %v", err)
	}
	if err := bulk.Commit(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-agentDone:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the Turbo writer did not finish after the bulk promotion committed")
	}
}

// The hard-deny ranges and block rules refuse an entry even when the
// operator's scope covers it, on the agent, auto, target and switch-on paths.
// A covered entry outside them is approved, so each control fails on its own.
func TestTurboHardDeniesApplyInsideOperatorScope(t *testing.T) {
	d, err := Open(scratchDSN(t, "turbo_deny_inside_scope"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()

	// Operator scope that covers the hard-denied test targets and control IP
	// using permitted prefix lengths (IPv4 >= /16, IPv6 >= /32 without covering
	// ::ffff:0:0/96); over-broad /0 ranges must be rejected outright.
	coverAll := []struct{ kind, val string }{
		{"cidr", "127.0.0.0/16"},
		{"cidr", "169.254.0.0/16"},
		{"cidr", "203.0.113.0/24"},
		{"cidr", "::/120"},
		{"root_domain", "example.com"},
	}
	newTask := func(name string, turbo bool) *Task {
		task, err := d.CreateTaskWithOptions(name, "goal", TaskCreateOptions{Turbo: turbo})
		if err != nil {
			t.Fatal(err)
		}
		for _, broad := range []string{"0.0.0.0/0", "::/0"} {
			if _, err := d.Assets().AddOperatorScope(task.ID, "cidr", broad, "operator"); err == nil || !strings.Contains(err.Error(), "network too broad") {
				t.Fatalf("AddOperatorScope(cidr, %s) = %v, want network too broad error", broad, err)
			}
		}
		for _, c := range coverAll {
			if _, err := d.Assets().AddOperatorScope(task.ID, c.kind, c.val, "operator"); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := d.Assets().CreateTaskInterceptRule(task.ID, "block", "exact_domain", "blocked.example.com", "blocked", true); err != nil {
			t.Fatal(err)
		}
		return task
	}
	denied := []struct{ kind, val string }{
		{"ip", "127.0.0.1"},
		{"ip", "169.254.169.254"},
		{"ip", "::1"},
		{"subdomain", "blocked.example.com"},
	}
	approved := func(taskID int64, kind, val string) bool {
		t.Helper()
		var ok bool
		col, arg := "domain", val
		if kind == "ip" {
			col, arg = "net", ipToHostCIDR(val)
		}
		if err := d.QueryRow(`SELECT COALESCE(bool_or(approved_by_operator), false) FROM task_scope WHERE task_id=$1 AND `+col+`::text=$2`, taskID, arg).Scan(&ok); err != nil {
			t.Fatal(err)
		}
		return ok
	}

	agent := newTask("deny agent", true)
	for _, c := range denied {
		ts, err := d.Assets().AddAgentScope(agent.ID, c.kind, c.val, "agent", "agent")
		if err != nil {
			t.Fatal(err)
		}
		if ts.ApprovedByOperator {
			t.Fatalf("agent path: Turbo approved %s %s inside the operator's scope", c.kind, c.val)
		}
	}
	if ts, err := d.Assets().AddAgentScope(agent.ID, "ip", "203.0.113.7", "agent", "agent"); err != nil || !ts.ApprovedByOperator {
		t.Fatalf("agent path control = %+v, %v; want approved", ts, err)
	}

	auto := newTask("deny auto", true)
	for _, ip := range []string{"127.0.0.1", "169.254.169.254"} {
		if err := d.Assets().AddAutoScope(auto.ID, "ip", "", "", ip); err != nil {
			t.Fatal(err)
		}
		if approved(auto.ID, "ip", ip) {
			t.Fatalf("auto path: Turbo approved %s inside the operator's scope", ip)
		}
	}

	target := newTask("deny target", true)
	for _, host := range []string{"127.0.0.1", "169.254.169.254", "blocked.example.com"} {
		tx, err := d.Begin()
		if err != nil {
			t.Fatal(err)
		}
		if err := promoteTargetForTurboTx(tx, target.ID, &InterceptTarget{Host: host}); err != nil {
			tx.Rollback() //nolint:errcheck
			t.Fatal(err)
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
		kind := "ip"
		if host == "blocked.example.com" {
			kind = "subdomain"
		}
		if approved(target.ID, kind, host) {
			t.Fatalf("target path: Turbo approved %s inside the operator's scope", host)
		}
	}

	switchOn := newTask("deny switch", false)
	for _, c := range denied {
		if _, err := d.Assets().AddAgentScope(switchOn.ID, c.kind, c.val, "agent", "agent"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := d.Assets().AddAgentScope(switchOn.ID, "ip", "203.0.113.7", "agent", "agent"); err != nil {
		t.Fatal(err)
	}
	on := true
	if _, err := d.UpdateTask(switchOn.ID, TaskPatch{Turbo: &on, ChangedBy: "tester"}); err != nil {
		t.Fatal(err)
	}
	for _, c := range denied {
		if approved(switchOn.ID, c.kind, c.val) {
			t.Fatalf("switch-on: Turbo approved %s %s inside the operator's scope", c.kind, c.val)
		}
	}
	if !approved(switchOn.ID, "ip", "203.0.113.7") {
		t.Fatal("switch-on control: 203.0.113.7 inside the operator's scope was not approved")
	}
}

// A write that reads Turbo off keeps the tasks row until it commits, so a
// switch-on waits for it and its bulk promotion then approves the row.
func TestTurboSwitchOnWaitsForPendingWrite(t *testing.T) {
	d, err := Open(scratchDSN(t, "turbo_switch_on_race"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()

	task, err := d.CreateTaskWithOptions("switch on race", "goal", TaskCreateOptions{Turbo: false})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Assets().AddOperatorScope(task.ID, "root_domain", "example.com", "operator"); err != nil {
		t.Fatal(err)
	}
	tx, err := d.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback() //nolint:errcheck
	scoped := &AssetStore{db: d, company: d.Companies(), tx: tx}
	// The window: the write has read Turbo off but has not inserted its row
	// yet, so the row's foreign key does not hold the tasks row either.
	promote, err := scoped.shouldTurboPromote(task.ID, TaskScope{TaskID: task.ID, Kind: "subdomain", Domain: "late.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if promote {
		t.Fatal("Turbo decision on a task without Turbo = true")
	}
	on := true
	switched := make(chan error, 1)
	go func() {
		_, err := d.UpdateTask(task.ID, TaskPatch{Turbo: &on, ChangedBy: "tester"})
		switched <- err
	}()
	select {
	case err := <-switched:
		t.Fatalf("the switch-on did not wait for the open scope write (err=%v)", err)
	case <-time.After(500 * time.Millisecond):
	}
	ts, err := scoped.AddAgentScope(task.ID, "subdomain", "late.example.com", "agent", "agent")
	if err != nil {
		t.Fatal(err)
	}
	if ts.ApprovedByOperator {
		t.Fatalf("write on a task without Turbo = %+v, want pending", ts)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-switched:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the switch-on did not proceed after the write committed")
	}
	var src string
	var approved bool
	if err := d.QueryRow(`SELECT source, approved_by_operator FROM task_scope WHERE task_id=$1 AND domain='late.example.com'`, task.ID).Scan(&src, &approved); err != nil {
		t.Fatal(err)
	}
	if !approved || src != DecidedByTurbo {
		t.Fatalf("late.example.com after the switch-on = (%s, %v), want (turbo, true)", src, approved)
	}
}

// A retarget waiting for the decision lock returns when its context ends.
func TestRetargetDecisionLockWaitHonorsContext(t *testing.T) {
	d, err := Open(scratchDSN(t, "retarget_lock_ctx"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()

	task, err := d.CreateTaskWithOptions("retarget ctx", "goal https://old.example.com", TaskCreateOptions{Turbo: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Assets().AddOperatorScope(task.ID, "root_domain", "example.com", "operator"); err != nil {
		t.Fatal(err)
	}
	tx, err := d.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback() //nolint:errcheck
	if ok, err := turboCovers(tx, task.ID, TaskScope{Kind: "subdomain", Domain: "held.example.com"}, nil); err != nil || !ok {
		t.Fatalf("held decision = %v, %v", ok, err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := d.RetargetTask(ctx, task.ID, "old.example.com", "https://new.example.com")
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("the retarget went through while a Turbo decision held the lock")
		}
		if ctx.Err() == nil {
			t.Fatalf("the retarget failed before its context ended: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the retarget kept waiting for the decision lock after its context ended")
	}
}

// An operator approving a pending company takes the tasks row before any
// task_scope row, so a deletion holding the decision lock is not left waiting
// for that company row while a retarget or Turbo switch holds the tasks row.
func TestOperatorCompanyApprovalLocksTaskFirst(t *testing.T) {
	d, err := Open(scratchDSN(t, "operator_company_lock_order"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()

	coID, _, _, _, _, err := d.Companies().CreateCompanyWithScope("Order Co", "", []ScopeInput{{Kind: "domain", Value: "order.example.test"}}, "test", true)
	if err != nil {
		t.Fatal(err)
	}
	task, err := d.CreateTaskWithOptions("company lock order", "goal", TaskCreateOptions{Turbo: false})
	if err != nil {
		t.Fatal(err)
	}
	as := d.Assets()
	if _, err := as.AddAgentScope(task.ID, "company", strconv.FormatInt(coID, 10), "agent", "agent"); err != nil {
		t.Fatal(err)
	}
	var linkID int64
	if err := d.QueryRow(`SELECT id FROM task_scope WHERE task_id=$1 AND kind='company'`, task.ID).Scan(&linkID); err != nil {
		t.Fatal(err)
	}

	// What a retarget or a Turbo switch holds while it waits for the decision lock.
	holder, err := d.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer holder.Rollback() //nolint:errcheck
	if _, err := holder.Exec(`SELECT 1 FROM tasks WHERE id=$1 FOR UPDATE`, task.ID); err != nil {
		t.Fatal(err)
	}
	approvedCh := make(chan error, 1)
	go func() {
		_, err := as.AddOperatorScope(task.ID, "company", strconv.FormatInt(coID, 10), "operator")
		approvedCh <- err
	}()
	time.Sleep(300 * time.Millisecond)
	deleted := make(chan error, 1)
	go func() {
		_, err := as.DeleteTaskScope(task.ID, linkID)
		deleted <- err
	}()
	select {
	case err := <-deleted:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the deletion waited for a company row held by an approval that waits for the tasks row")
	}
	if err := holder.Commit(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-approvedCh:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the approval did not proceed after the tasks row was released")
	}
}
