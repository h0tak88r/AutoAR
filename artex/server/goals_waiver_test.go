package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// TestWaiveGoalSettlesOpenGoalAndKeepsRecord verifies the store-level waiver:
// the goal flips open→abandoned (settled, like met), the payload keeps its
// text and gains the operator sign-off marker + reason, and the node still
// exists afterwards (unlike DeleteGoal, which destroys it).
func TestWaiveGoalSettlesOpenGoalAndKeepsRecord(t *testing.T) {
	skipWithoutDSN(t)
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	task, err := m.CreateTaskWithOptions("waiver store test", "Keep one goal open until waived", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })

	gid, err := task.Store.AddGoal(map[string]any{"text": "Sweep the residual subdomain surface", "vulnclass": "information disclosure"}, "human")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := task.Store.WaiveGoal(gid, "work complete; evidence lives in facts 9525/9526 and finding 9528", "ops@example.com"); err != nil {
		t.Fatalf("WaiveGoal: %v", err)
	}
	node, err := task.Store.GetNode(gid)
	if err != nil || node == nil {
		t.Fatalf("goal node gone after waiver: %v %v", node, err)
	}
	if node.State != "abandoned" {
		t.Fatalf("waived goal state = %q, want %q", node.State, "abandoned")
	}
	var p map[string]any
	if err := json.Unmarshal(node.Payload, &p); err != nil {
		t.Fatal(err)
	}
	if p["text"] != "Sweep the residual subdomain surface" {
		t.Fatalf("waiver must preserve the goal text, got payload %v", p)
	}
	if p["vulnclass"] != "information disclosure" {
		t.Fatalf("waiver must preserve the goal vulnclass, got payload %v", p)
	}
	if v, _ := p["waived_by_operator"].(bool); !v {
		t.Fatalf("waiver marker missing from payload: %v", p)
	}
	if r, _ := p["waiver_reason"].(string); r != "work complete; evidence lives in facts 9525/9526 and finding 9528" {
		t.Fatalf("waiver reason not recorded: %v", p)
	}
	// The sign-off must name who settled the goal and when, not only that some
	// operator did: the completion trail has to survive an audit.
	if w, _ := p["waived_by"].(string); w != "ops@example.com" {
		t.Fatalf("waiver must record the operator identity, got %v", p["waived_by"])
	}
	if at, _ := p["waived_at"].(string); at == "" {
		t.Fatalf("waiver must record the sign-off time, got %v", p)
	} else if _, err := time.Parse(time.RFC3339, at); err != nil {
		t.Fatalf("waived_at is not RFC3339: %q (%v)", at, err)
	}
	// Settled: HasOpenGoal must now report none, so the task can complete.
	open, err := task.Store.HasOpenGoal()
	if err != nil {
		t.Fatal(err)
	}
	if open {
		t.Fatal("an abandoned goal must count as settled (HasOpenGoal=false)")
	}
	// The completion message reads this count so a waived goal is not reported as
	// met.
	if n, err := task.Store.CountAbandonedGoals(); err != nil || n != 1 {
		t.Fatalf("CountAbandonedGoals = %d, %v; want 1, nil", n, err)
	}
}

// TestWaiveGoalOnlyOpenGoals verifies the state guard: a met goal and a
// non-goal node cannot be waived, and waiving an already-abandoned goal fails.
func TestWaiveGoalOnlyOpenGoals(t *testing.T) {
	skipWithoutDSN(t)
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	task, err := m.CreateTaskWithOptions("waiver guard test", "Guard the waiver state transitions", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })

	gid, err := task.Store.AddGoal(map[string]any{"text": "prove the login flow"}, "human")
	if err != nil {
		t.Fatal(err)
	}
	if err := task.Store.SetNodeState(gid, "met"); err != nil {
		t.Fatal(err)
	}
	if _, err := task.Store.WaiveGoal(gid, "already met, cannot waive", ""); err == nil {
		t.Fatal("waiving a met goal must fail")
	}
	if _, err := task.Store.WaiveGoal(gid+9999, "no such goal", ""); err == nil {
		t.Fatal("waiving a nonexistent goal must fail")
	}
	// A fact node id must not be waivable as a goal.
	fid, err := task.Store.AddNode("fact", map[string]any{"summary": "plain fact"}, 0, "confirmed", "human", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := task.Store.WaiveGoal(fid, "not a goal", ""); err == nil {
		t.Fatal("waiving a fact node must fail")
	}
	// Open → abandoned works, and a second waiver of the abandoned goal fails.
	gid2, err := task.Store.AddGoal(map[string]any{"text": "second goal"}, "human")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := task.Store.WaiveGoal(gid2, "settled by operator review", ""); err != nil {
		t.Fatalf("waiving an open goal must succeed: %v", err)
	}
	if _, err := task.Store.WaiveGoal(gid2, "waive again", ""); err == nil {
		t.Fatal("waiving an already-abandoned goal must fail")
	}
}

// TestEditGoalWaiverRequest verifies the HTTP handler contract: the waiver
// branch requires a reason, refuses to mix with a text edit, refuses unknown
// states and the agent-gated "met" state, and only accepts an open goal.
func TestEditGoalWaiverRequest(t *testing.T) {
	skipWithoutDSN(t)
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	if m.pg == nil {
		db.SkipNoPG(t)
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := New(ctx, m, "", m.dir, m.dir)
	t.Cleanup(func() { stopTestServer(t, s, cancel) })

	task, err := m.CreateTaskWithOptions("waiver handler test", "Exercise the waiver endpoint contract", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })
	if err := m.SetTaskStatus(task.ID, "running"); err != nil {
		t.Fatal(err)
	}

	gid, err := task.Store.AddGoal(map[string]any{"text": "residual surface sweep"}, "human")
	if err != nil {
		t.Fatal(err)
	}

	send := func(body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPatch, "/api/tasks/"+task.ID+"/goals/"+i64s(gid), strings.NewReader(body))
		req.SetPathValue("id", task.ID)
		req.SetPathValue("gid", i64s(gid))
		rec := httptest.NewRecorder()
		s.editGoal(rec, req)
		return rec
	}

	// Missing reason → 400.
	if rec := send(`{"state":"abandoned"}`); rec.Code != 400 {
		t.Fatalf("waiver without reason: code=%d body=%s", rec.Code, rec.Body.String())
	}
	// The reason is copied into the planner prompt, so it is bounded...
	if rec := send(fmt.Sprintf(`{"state":"abandoned","reason":%q}`, strings.Repeat("a", maxWaiverReasonRunes+1))); rec.Code != 400 {
		t.Fatalf("over-long waiver reason: code=%d body=%s", rec.Code, rec.Body.String())
	}
	// ...and printable: control characters (here ESC) are refused with a 400.
	if rec := send(`{"state":"abandoned","reason":"done\u001b[31m"}`); rec.Code != 400 {
		t.Fatalf("control characters in waiver reason: code=%d body=%s", rec.Code, rec.Body.String())
	}
	// C1 controls (U+0080-U+009F) are control characters too and must be refused.
	if rec := send(`{"state":"abandoned","reason":"done\u009b31m"}`); rec.Code != 400 {
		t.Fatalf("C1 control character in waiver reason: code=%d body=%s", rec.Code, rec.Body.String())
	}
	// Mixing waiver with a text edit → 400.
	if rec := send(`{"state":"abandoned","reason":"ok","text":"new text"}`); rec.Code != 400 {
		t.Fatalf("waiver with text edit: code=%d body=%s", rec.Code, rec.Body.String())
	}
	// Unknown state → 400.
	if rec := send(`{"state":"paused"}`); rec.Code != 400 {
		t.Fatalf("unknown state: code=%d body=%s", rec.Code, rec.Body.String())
	}
	// "met" is agent-gated (prove_goal with verified evidence) → 400.
	if rec := send(`{"state":"met","reason":"trust me"}`); rec.Code != 400 {
		t.Fatalf("operator-set met: code=%d body=%s", rec.Code, rec.Body.String())
	}
	// Stop the planner loops before the waiver: the handler revives the task, and a
	// planner that drains the goal_waived trigger before the assertion below would
	// make this test flaky. The handler path under test does not need the loop.
	cancel()
	time.Sleep(100 * time.Millisecond)
	// Valid waiver → 200, state abandoned.
	rec := send(`{"state":"abandoned","reason":"evidence lives in fact 9547"}`)
	if rec.Code != 200 {
		t.Fatalf("valid waiver: code=%d body=%s", rec.Code, rec.Body.String())
	}
	var got struct {
		State        string `json:"state"`
		WaiverReason string `json:"waiver_reason"`
		WaivedAt     string `json:"waived_at"`
		WaivedByOp   bool   `json:"waived_by_operator"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.State != "abandoned" {
		t.Fatalf("waived goal state = %q, want abandoned", got.State)
	}
	// The API must expose the sign-off it recorded, not only its effect on the
	// goal state: reason, marker and time travel back in the DTO.
	if got.WaiverReason != "evidence lives in fact 9547" || !got.WaivedByOp {
		t.Fatalf("waiver not visible in the DTO: %+v", got)
	}
	if _, err := time.Parse(time.RFC3339, got.WaivedAt); err != nil {
		t.Fatalf("waived_at missing or not RFC3339 in DTO: %q (%v)", got.WaivedAt, err)
	}
	// Second waiver of the now-abandoned goal → 409.
	if rec := send(`{"state":"abandoned","reason":"again"}`); rec.Code != 409 {
		t.Fatalf("double waiver: code=%d body=%s", rec.Code, rec.Body.String())
	}
	// A plain text edit of the waived goal must be refused: the update replaces
	// the whole payload, so allowing it would erase who waived it, when and why.
	if rec := send(`{"text":"rewritten goal"}`); rec.Code != 409 {
		t.Fatalf("editing a waived goal: code=%d body=%s", rec.Code, rec.Body.String())
	}
	node, err := task.Store.GetNode(gid)
	if err != nil || node == nil {
		t.Fatalf("goal gone after refused edit: %v %v", node, err)
	}
	var after map[string]any
	if err := json.Unmarshal(node.Payload, &after); err != nil {
		t.Fatal(err)
	}
	if after["waiver_reason"] != "evidence lives in fact 9547" || after["waived_at"] == nil {
		t.Fatalf("the refused edit must leave the sign-off untouched, payload %v", after)
	}
	if after["text"] != "residual surface sweep" {
		t.Fatalf("the refused edit must leave the goal text untouched, payload %v", after)
	}
	// The waiver queued a goal_waived trigger to wake the planner.
	task.trigMu.Lock()
	pending := len(task.pendingTriggers)
	kind := ""
	if pending > 0 {
		kind = task.pendingTriggers[0].Kind
	}
	task.trigMu.Unlock()
	if pending == 0 || kind != "goal_waived" {
		t.Fatalf("expected a pending goal_waived trigger after waiver, got %d pending (first kind %q)", pending, kind)
	}
}

// TestUpdateGoalPayloadRefusesSettledGoal verifies the store-level guard behind
// the handler check: payload updates are scoped to open goals, so a request that
// races the handler's state check cannot erase a recorded sign-off.
func TestUpdateGoalPayloadRefusesSettledGoal(t *testing.T) {
	skipWithoutDSN(t)
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	task, err := m.CreateTaskWithOptions("waiver edit guard test", "Keep a settled goal's sign-off", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })

	gid, err := task.Store.AddGoal(map[string]any{"text": "original goal text"}, "human")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := task.Store.WaiveGoal(gid, "settled by review", "ops@example.com"); err != nil {
		t.Fatalf("WaiveGoal: %v", err)
	}
	if err := task.Store.UpdateGoalPayload(gid, "rewritten", ""); err == nil {
		t.Fatal("updating the payload of a settled goal must fail")
	}
	node, err := task.Store.GetNode(gid)
	if err != nil || node == nil {
		t.Fatalf("goal gone: %v %v", node, err)
	}
	var p map[string]any
	if err := json.Unmarshal(node.Payload, &p); err != nil {
		t.Fatal(err)
	}
	if p["text"] != "original goal text" || p["waiver_reason"] != "settled by review" || p["waived_by"] != "ops@example.com" {
		t.Fatalf("the refused store update must leave the payload untouched, got %v", p)
	}
}
