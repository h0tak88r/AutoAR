package api

import (
	"net/http"
	"strings"
	"testing"

	"github.com/h0tak88r/AutoAR/internal/db"
)

// A step's status, priority, owner and note change in place; done follows the
// status; steps reorder; and a later checklist save keeps what it does not send.
func TestEngagementStepUpdateAndMove(t *testing.T) {
	withTestSQLite(t)
	name, plat := "Acme", "h1"
	e, err := taskCreate(taskPatch{Name: &name, Platform: &plat})
	if err != nil {
		t.Fatal(err)
	}
	r := engagementsRouter("member")
	r.POST("/api/engagements/step/update", apiUpdateEngagementStep)
	r.POST("/api/engagements/step/move", apiMoveEngagementStep)
	r.POST("/api/tasks/:id", apiUpdateTask)
	first, last := e.Checklist[0].ID, e.Checklist[len(e.Checklist)-1].ID

	code, out := coverageDo(t, r, http.MethodPost, "/api/engagements/step/update", map[string]any{
		"id": e.ID, "item": first, "status": "blocked", "priority": "high", "who": "claude", "note": "waiting on a second org account"})
	if code != http.StatusOK || out["card"] == nil {
		t.Fatalf("update: %d %v", code, out)
	}
	list, _ := loadTasks()
	it := list[taskFind(list, e.ID)].Checklist[0]
	if it.Status != "blocked" || it.Priority != "high" || it.Who != "claude" || it.Note != "waiting on a second org account" || it.Done {
		t.Fatalf("step after update: %+v", it)
	}
	if code, _ := coverageDo(t, r, http.MethodPost, "/api/engagements/step/update", map[string]any{"id": e.ID, "item": first, "status": "done"}); code != http.StatusOK {
		t.Fatalf("done: %d", code)
	}
	list, _ = loadTasks()
	if it = list[taskFind(list, e.ID)].Checklist[0]; !it.Done || it.Status != "done" || it.Who != "claude" {
		t.Fatalf("status done must tick the step and keep the rest: %+v", it)
	}
	for _, bad := range []map[string]any{
		{"id": e.ID, "item": first, "status": "someday"},
		{"id": e.ID, "item": first, "priority": "urgent"},
		{"id": e.ID, "item": "nope", "status": "doing"},
		{"id": e.ID, "item": first, "finding_ids": []int64{999999}},
	} {
		if code, _ := coverageDo(t, r, http.MethodPost, "/api/engagements/step/update", bad); code != http.StatusBadRequest {
			t.Errorf("update %v = %d, want 400", bad, code)
		}
	}

	if code, out := coverageDo(t, r, http.MethodPost, "/api/engagements/step/move", map[string]any{"id": e.ID, "item": last, "to": 0}); code != http.StatusOK {
		t.Fatalf("move: %d %v", code, out)
	}
	list, _ = loadTasks()
	steps := list[taskFind(list, e.ID)].Checklist
	if steps[0].ID != last || steps[1].ID != first {
		t.Fatalf("order after move: %s, %s", steps[0].ID, steps[1].ID)
	}

	// The Tasks board saves the whole checklist without the new fields: they stay.
	plain := make([]map[string]any, 0, len(steps))
	for _, s := range steps {
		plain = append(plain, map[string]any{"id": s.ID, "text": s.Text, "done": s.Done})
	}
	plain[1]["done"] = false // untick on the board
	if code, out := coverageDo(t, r, http.MethodPost, "/api/tasks/"+e.ID, map[string]any{"checklist": plain}); code != http.StatusOK {
		t.Fatalf("board save: %d %v", code, out)
	}
	list, _ = loadTasks()
	it = list[taskFind(list, e.ID)].Checklist[1]
	if it.Who != "claude" || it.Priority != "high" || it.Note == "" || it.Done || it.Status != "" {
		t.Fatalf("a board save dropped the step's fields or kept done: %+v", it)
	}
}

// Won't do closes an open test for good; a later block from an agent does not
// reopen it, and a concluded test cannot be skipped.
func TestCoverageSkip(t *testing.T) {
	withTestSQLite(t)
	blocked := seedCoverage(t)
	r := coverageRouter()
	r.POST("/api/coverage/cells/:id/skip", apiCoverageSkip)
	code, out := coverageDo(t, r, http.MethodPost, "/api/coverage/cells/"+itoa64(blocked)+"/skip", map[string]any{"note": "no second org on this plan"})
	if code != http.StatusOK {
		t.Fatalf("skip: %d %v", code, out)
	}
	cell, _ := db.GetHuntCoverage(blocked)
	if cell.Result != db.CoverageSkipped || !strings.Contains(cell.Detail, "Won't do — alice: no second org on this plan") || !strings.Contains(cell.Detail, "needs a second account") || cell.Reason != "" {
		t.Fatalf("skipped cell: %+v", cell)
	}
	if row, _, _ := db.RecordHuntCoverage(db.HuntCoverage{Host: cell.Host, Class: cell.Class, Result: db.CoverageBlocked, Reason: "second-account"}); row.Result != db.CoverageSkipped {
		t.Fatalf("an agent's block reopened a won't-do: %+v", row)
	}
	if code, _ := coverageDo(t, r, http.MethodPost, "/api/coverage/cells/"+itoa64(blocked)+"/skip", nil); code != http.StatusBadRequest {
		t.Fatalf("skip a skipped cell: %d", code)
	}
	if code, _ := coverageDo(t, r, http.MethodPost, "/api/coverage/cells/999999/skip", nil); code != http.StatusNotFound {
		t.Fatalf("skip an unknown cell: %d", code)
	}
}

// An agent that records coverage on a program gets the program's engagement
// card made for it, and a blocked row with no reason is refused.
func TestMCPCoverageMakesTheEngagementCard(t *testing.T) {
	withTestSQLite(t)
	var rec coverageRecordResult
	mcpToolJSON(t, "coverage", map[string]any{
		"action":   "record",
		"defaults": map[string]any{"platform": "ywh", "program": "example-bbp", "agent": "model-a"},
		"rows": []any{
			map[string]any{"host": "app.example.com", "class": "xss", "result": "clean"},
			map[string]any{"host": "app.example.com", "class": "idor", "result": "blocked", "detail": "needs another org"},
			map[string]any{"host": "api.example.com", "class": "idor", "result": "blocked", "reason": "2nd-account"},
		},
	}, &rec)
	if rec.Created != 2 || rec.Errors != 1 || !strings.Contains(rec.Rows[1].Error, "reason") {
		t.Fatalf("record: %+v", rec)
	}
	if rec.Rows[2].Reason != "second-account" {
		t.Fatalf("reason not normalized: %+v", rec.Rows[2])
	}
	list, _ := loadTasks()
	n := 0
	for _, e := range list {
		if e.Kind == "engagement" && strings.EqualFold(e.Platform, "ywh") {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("%d engagement cards for ywh|example-bbp, want 1", n)
	}
	// Recording again does not make a second card.
	mcpToolJSON(t, "coverage", map[string]any{"action": "record", "defaults": map[string]any{"platform": "ywh", "program": "example-bbp"},
		"rows": []any{map[string]any{"host": "app.example.com", "class": "sqli", "result": "partial"}}}, &rec)
	list, _ = loadTasks()
	n = 0
	for _, e := range list {
		if e.Kind == "engagement" {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("%d engagement cards after a second record, want 1", n)
	}
}

// The list says what blocked tests wait on and how many test accounts the
// program has.
func TestEngagementRowsCountBlockedAndAccounts(t *testing.T) {
	withTestSQLite(t)
	seedCoverage(t) // h1|acme: one blocked on a second account
	if _, _, err := db.SaveTargetTestAccount(db.TargetTestAccount{Host: "app.acme-corp.com", Program: "ACME", Platform: "h1", Login: "attacker@example.com"}); err != nil {
		t.Fatal(err)
	}
	r := engagementsRouter("member")
	rows := engagementList(t, r)
	if len(rows) != 1 {
		t.Fatalf("rows: %v", rows)
	}
	b, _ := rows[0]["blocked"].(map[string]any)
	if b["second-account"] != float64(1) || rows[0]["accounts"] != float64(1) {
		t.Fatalf("row: blocked=%v accounts=%v", rows[0]["blocked"], rows[0]["accounts"])
	}
	_, out := coverageDo(t, r, http.MethodGet, "/api/engagements", nil)
	if reasons, _ := out["block_reasons"].([]any); len(reasons) != len(db.CoverageBlockReasons) {
		t.Fatalf("block_reasons: %v", out["block_reasons"])
	}
}
