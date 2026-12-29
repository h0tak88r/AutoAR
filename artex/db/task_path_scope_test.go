package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
)

func allowPathReview(*sql.Tx) (bool, error) { return true, nil }

func TestTaskPathScopeRejectsNULBeforeTransaction(t *testing.T) {
	t.Parallel()
	// A cancelled context would return context.Canceled on entering the transaction.
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	store := &AssetStore{}
	const note = "bad\x00note"
	_, request := store.AddAgentPathScopeContext(ctx, 1, "/srv/example", "read", note)
	_, _, claim := store.ClaimAgentPathScopeReview(ctx, 1, "/srv/example", "read", note, "claim")
	_, manual := store.AddOperatorPathScopeContext(ctx, 1, "/srv/example", "read", note)
	for label, err := range map[string]error{"request": request, "claim": claim, "manual": manual} {
		if !errors.Is(err, ErrPathScopeInvalid) {
			t.Errorf("%s: want invalid input before transaction, got %v", label, err)
		}
	}
}

func TestTaskPathScopeReviewCleansModelText(t *testing.T) {
	d, store, _ := testSetup(t)
	t.Cleanup(func() { d.Close() })
	task, err := d.CreateTask("audit text", "test", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupErr(t, "task", d.DeleteTask(task.ID)) })

	for _, note := range []string{"review\x00 note", "review note"} {
		path := "/srv/example"
		if _, claimed, err := store.ClaimAgentPathScopeReview(t.Context(), task.ID, path, "read", "fixture", "claim"); err != nil || !claimed {
			t.Fatalf("claim: %v, %v", claimed, err)
		}
		audit := &PathDecisionAudit{Action: "ask", Message: note, JudgeAnswers: []JudgeAnswer{{Evidence: "a\x00b\\u0000"}}}
		row, err := store.FinishAgentPathScopeReview(t.Context(), task.ID, path, "read", "claim", false, note, audit, nil)
		if err != nil {
			t.Fatal(err)
		}
		if row.Approved() || row.DecisionReason != "review note" || row.DecisionAudit == nil ||
			row.DecisionAudit.Message != "review note" || len(row.DecisionAudit.JudgeAnswers) != 1 ||
			row.DecisionAudit.JudgeAnswers[0].Evidence != "ab\\u0000" {
			t.Fatalf("unexpected stored review: %+v", row)
		}
		if ok, err := store.DeleteTaskPathScope(task.ID, row.ID); err != nil || !ok {
			t.Fatalf("delete: %v, %v", ok, err)
		}
	}
}

func TestTaskPathScopeNotes(t *testing.T) {
	d, store, _ := testSetup(t)
	t.Cleanup(func() { d.Close() })
	task, err := d.CreateTask("record notes", "test", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupErr(t, "task", d.DeleteTask(task.ID)) })

	const path = "/srv/example"
	for _, manualFirst := range []bool{false, true} {
		request := func(note string) TaskPathScope {
			t.Helper()
			row, err := store.AddAgentPathScope(task.ID, path, "read", note)
			if err != nil {
				t.Fatal(err)
			}
			return row
		}
		if !manualFirst {
			if r := request("original"); r.Source != "agent" || r.Reason != "original" || r.ApprovedByOperator {
				t.Fatalf("pending record = %+v", r)
			}
		}
		decision, err := store.AddOperatorPathScope(task.ID, path, "read", "operator note")
		if err != nil {
			t.Fatal(err)
		}
		if manualFirst {
			if decision.RequestReason != nil {
				t.Fatal("unexpected prior request")
			}
		} else if decision.RequestReason == nil || *decision.RequestReason != "original" {
			t.Fatal("decision lost the request note")
		}
		request("new request")
		request("")
		rows, err := store.ListTaskPathScope(task.ID)
		if err != nil || len(rows) != 1 {
			t.Fatalf("records = %v, err = %v", rows, err)
		}
		r := rows[0]
		if r.ID != decision.ID || r.Source != "manual" || r.Reason != "operator note" ||
			!r.ApprovedByOperator || r.RequestReason == nil || *r.RequestReason != "new request" {
			t.Fatalf("repeated request changed decision or lost notes: %+v", r)
		}
		if ok, err := store.DeleteTaskPathScope(task.ID, r.ID); err != nil || !ok {
			t.Fatalf("delete = %v, err = %v", ok, err)
		}
		if rows, err := store.ListTaskPathScope(task.ID); err != nil || rows == nil || len(rows) != 0 {
			t.Fatalf("want an empty list, got %#v, err = %v", rows, err)
		}
	}
}

func TestTaskPathScopeAutomaticReview(t *testing.T) {
	ctx := context.Background()
	d, store, _ := testSetup(t)
	t.Cleanup(func() { d.Close() })
	task, err := d.CreateTask("automatic review", "test", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupErr(t, "task", d.DeleteTask(task.ID)) })

	audit := &PathDecisionAudit{
		Action:       "allow",
		Message:      "[model] allow read",
		ProfileID:    3,
		ConfigDigest: "cfg",
		ModelInput:   json.RawMessage(`{"tool_name":"path_access"}`),
		JudgeAnswers: []JudgeAnswer{{ID: "read_only", Answer: "yes", Evidence: "declares read"}},
	}
	claimedRow, claimed, err := store.ClaimAgentPathScopeReview(ctx, task.ID, "/srv/auto", "read", "dataset", "tok-1")
	if err != nil {
		t.Fatal(err)
	}
	if !claimed || claimedRow.Approved() || claimedRow.DecidedBy != "" {
		t.Fatalf("claim = %+v, claimed=%v", claimedRow, claimed)
	}
	row, err := store.FinishAgentPathScopeReview(ctx, task.ID, "/srv/auto", "read", "tok-1", true, "[model] allow read", audit, allowPathReview)
	if err != nil {
		t.Fatal(err)
	}
	if row.DecidedBy != PathDecidedByModel || row.ApprovedByOperator || row.DecisionReason != "[model] allow read" {
		t.Fatalf("auto-approved row = %+v", row)
	}
	if row.DecisionAudit == nil || row.DecisionAudit.Action != "allow" || row.DecisionAudit.ProfileID != 3 ||
		row.DecisionAudit.ConfigDigest != "cfg" || len(row.DecisionAudit.JudgeAnswers) != 1 {
		t.Fatalf("auto-approved audit = %+v", row.DecisionAudit)
	}
	approved, err := store.ApprovedTaskPathScope(task.ID)
	if err != nil || len(approved) != 1 || approved[0].Path != "/srv/auto" || approved[0].DecidedBy != PathDecidedByModel {
		t.Fatalf("approved after model review = %+v, err = %v", approved, err)
	}
	// A later request for the same row must not downgrade or re-review it.
	if got, err := store.AddAgentPathScope(task.ID, "/srv/auto", "read", "retry"); err != nil || got.DecidedBy != PathDecidedByModel {
		t.Fatalf("downgraded auto-approved row = %+v, err = %v", got, err)
	}
	if got, claimed, err := store.ClaimAgentPathScopeReview(ctx, task.ID, "/srv/auto", "read", "retry", "tok-2"); err != nil || claimed || !got.Approved() {
		t.Fatalf("re-claimed approved row = %+v claimed=%v err=%v", got, claimed, err)
	}

	// A non-allow review stays pending for an operator and keeps its audit.
	pendingAudit := &PathDecisionAudit{Action: "ask", Message: "[model] ask reason"}
	if _, claimed, err := store.ClaimAgentPathScopeReview(ctx, task.ID, "/srv/pending2", "write", "cache", "tok-3"); err != nil || !claimed {
		t.Fatalf("claim pending = %v, err=%v", claimed, err)
	}
	pending, err := store.FinishAgentPathScopeReview(ctx, task.ID, "/srv/pending2", "write", "tok-3", false, "[model] ask reason", pendingAudit, allowPathReview)
	if err != nil {
		t.Fatal(err)
	}
	if pending.DecidedBy != "" || pending.ApprovedByOperator || pending.DecisionAudit == nil || pending.DecisionAudit.Action != "ask" {
		t.Fatalf("pending row = %+v", pending)
	}
	if got, claimed, err := store.ClaimAgentPathScopeReview(ctx, task.ID, "/srv/pending2", "write", "again", "tok-4"); err != nil || claimed || got.DecidedBy != "" {
		t.Fatalf("reviewed pending row was claimed again: %+v claimed=%v err=%v", got, claimed, err)
	}
	approved, err = store.ApprovedTaskPathScope(task.ID)
	if err != nil || len(approved) != 1 {
		t.Fatalf("pending row leaked into approved grants: %+v, err = %v", approved, err)
	}
	decided, err := store.AddOperatorPathScope(task.ID, "/srv/pending2", "write", "operator note")
	if err != nil {
		t.Fatal(err)
	}
	if decided.DecidedBy != PathDecidedByHuman || !decided.ApprovedByOperator || decided.Reason != "operator note" ||
		decided.RequestReason == nil || *decided.RequestReason != "cache" ||
		decided.DecisionReason != "[model] ask reason" ||
		decided.DecisionAudit == nil || decided.DecisionAudit.Action != "ask" {
		t.Fatalf("operator decision = %+v", decided)
	}
	approved, err = store.ApprovedTaskPathScope(task.ID)
	if err != nil || len(approved) != 2 {
		t.Fatalf("approved after operator decision = %+v, err = %v", approved, err)
	}
}

func TestTaskPathScopeReviewConcurrentClaimAndSettle(t *testing.T) {
	ctx := context.Background()
	d, store, _ := testSetup(t)
	t.Cleanup(func() { d.Close() })
	task, err := d.CreateTask("review race", "test", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupErr(t, "task", d.DeleteTask(task.ID)) })

	type claimedResult struct {
		token   string
		claimed bool
		row     TaskPathScope
		err     error
	}
	start := make(chan struct{})
	results := make(chan claimedResult, 2)
	for _, token := range []string{"tok-a", "tok-b"} {
		go func(token string) {
			<-start
			row, claimed, err := store.ClaimAgentPathScopeReview(ctx, task.ID, "/srv/race", "read", "dataset", token)
			results <- claimedResult{token: token, claimed: claimed, row: row, err: err}
		}(token)
	}
	close(start)
	var winner string
	var claimedCount int
	for i := 0; i < 2; i++ {
		r := <-results
		if r.err != nil {
			t.Fatal(r.err)
		}
		if r.claimed {
			claimedCount++
			winner = r.token
		}
	}
	if claimedCount != 1 {
		t.Fatalf("claimed by %d callers, want exactly 1", claimedCount)
	}
	// Winner approves; the loser's late finish must not overwrite anything.
	approvedRow, err := store.FinishAgentPathScopeReview(ctx, task.ID, "/srv/race", "read", winner, true, "[model] allow", &PathDecisionAudit{Action: "allow"}, allowPathReview)
	if err != nil || approvedRow.DecidedBy != PathDecidedByModel {
		t.Fatalf("winner finish = %+v, err=%v", approvedRow, err)
	}
	loser := "tok-a"
	if winner == loser {
		loser = "tok-b"
	}
	late, err := store.FinishAgentPathScopeReview(ctx, task.ID, "/srv/race", "read", loser, false, "[model] late deny", &PathDecisionAudit{Action: "deny"}, allowPathReview)
	if err != nil || late.DecidedBy != PathDecidedByModel || late.DecisionAudit == nil || late.DecisionAudit.Action != "allow" {
		t.Fatalf("late loser overwrote winner: %+v, err=%v", late, err)
	}
}

func TestTaskPathScopeReviewCannotOverwriteHumanDecision(t *testing.T) {
	ctx := context.Background()
	d, store, _ := testSetup(t)
	t.Cleanup(func() { d.Close() })
	task, err := d.CreateTask("human interleave", "test", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupErr(t, "task", d.DeleteTask(task.ID)) })

	for _, tc := range []struct {
		path   string
		allow  bool
		action string
	}{
		{path: "/srv/interleave-allow", allow: true, action: "allow"},
		{path: "/srv/interleave-ask", allow: false, action: "ask"},
	} {
		if _, claimed, err := store.ClaimAgentPathScopeReview(ctx, task.ID, tc.path, "read", "dataset", "tok-"+tc.action); err != nil || !claimed {
			t.Fatalf("%s claim = %v, err=%v", tc.path, claimed, err)
		}
		decided, err := store.AddOperatorPathScopeContext(ctx, task.ID, tc.path, "read", "operator note")
		if err != nil {
			t.Fatal(err)
		}
		if decided.DecidedBy != PathDecidedByHuman || !decided.ApprovedByOperator {
			t.Fatalf("%s operator decision = %+v", tc.path, decided)
		}
		finished, err := store.FinishAgentPathScopeReview(ctx, task.ID, tc.path, "read", "tok-"+tc.action, tc.allow, "[model] late", &PathDecisionAudit{Action: tc.action}, allowPathReview)
		if err != nil {
			t.Fatal(err)
		}
		if finished.DecidedBy != PathDecidedByHuman || !finished.ApprovedByOperator || finished.Reason != "operator note" || finished.DecisionAudit != nil {
			t.Fatalf("%s late model result changed human decision: %+v", tc.path, finished)
		}
	}
}

func TestTaskPathScopeGrantLimit(t *testing.T) {
	ctx := context.Background()
	d, store, _ := testSetup(t)
	t.Cleanup(func() { d.Close() })
	task, err := d.CreateTask("grant limit", "test", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupErr(t, "task", d.DeleteTask(task.ID)) })

	for i := 0; i < 15; i++ {
		path := "/srv/limit-" + string(rune('a'+i))
		if _, err := store.AddOperatorPathScopeContext(ctx, task.ID, path, "read", "seed"); err != nil {
			t.Fatalf("seed %d: %v", i, err)
		}
	}
	// 16th grant fits exactly.
	if _, claimed, err := store.ClaimAgentPathScopeReview(ctx, task.ID, "/srv/sixteenth", "read", "needed", "tok-16"); err != nil || !claimed {
		t.Fatalf("16th claim = %v, err=%v", claimed, err)
	}
	row, err := store.FinishAgentPathScopeReview(ctx, task.ID, "/srv/sixteenth", "read", "tok-16", true, "[model] allow", &PathDecisionAudit{Action: "allow"}, allowPathReview)
	if err != nil || row.DecidedBy != PathDecidedByModel {
		t.Fatalf("16th approval = %+v, err=%v", row, err)
	}
	// 17th automatic approval must stay pending and tell the operator why.
	if _, claimed, err := store.ClaimAgentPathScopeReview(ctx, task.ID, "/srv/seventeenth", "read", "needed", "tok-17"); err != nil || !claimed {
		t.Fatalf("17th claim = %v, err=%v", claimed, err)
	}
	row, err = store.FinishAgentPathScopeReview(ctx, task.ID, "/srv/seventeenth", "read", "tok-17", true, "[model] allow", &PathDecisionAudit{Action: "allow"}, allowPathReview)
	if err != nil {
		t.Fatal(err)
	}
	if row.DecidedBy != "" || !strings.Contains(row.DecisionReason, "16") {
		t.Fatalf("17th row = %+v, want pending with grant-limit reason", row)
	}
	approved, err := store.ApprovedTaskPathScope(task.ID)
	if err != nil || len(approved) != 16 {
		t.Fatalf("approved count = %d, err=%v, want 16", len(approved), err)
	}
	if _, err := store.AddOperatorPathScopeContext(ctx, task.ID, "/srv/operator-17", "read", "too many"); !errors.Is(err, ErrPathScopeInvalid) || !strings.Contains(err.Error(), "16") {
		t.Fatalf("operator 17th grant err = %v, want limit error", err)
	}
	// Two automatic approvals racing for the last slot: exactly one wins.
	if ok, err := store.DeleteTaskPathScope(task.ID, approved[0].ID); err != nil || !ok {
		t.Fatalf("delete for race setup = %v, err=%v", ok, err)
	}
	for _, p := range []string{"/srv/race-limit-a", "/srv/race-limit-b"} {
		if _, claimed, err := store.ClaimAgentPathScopeReview(ctx, task.ID, p, "read", "needed", "tok"+p); err != nil || !claimed {
			t.Fatalf("claim %s = %v, err=%v", p, claimed, err)
		}
	}
	var wg sync.WaitGroup
	errs := make(chan error, 2)
	for _, p := range []string{"/srv/race-limit-a", "/srv/race-limit-b"} {
		wg.Add(1)
		go func(p string) {
			defer wg.Done()
			_, err := store.FinishAgentPathScopeReview(ctx, task.ID, p, "read", "tok"+p, true, "[model] allow", &PathDecisionAudit{Action: "allow"}, allowPathReview)
			errs <- err
		}(p)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	approved, err = store.ApprovedTaskPathScope(task.ID)
	if err != nil || len(approved) != 16 {
		t.Fatalf("racing approvals exceeded cap: count=%d err=%v", len(approved), err)
	}
}

func TestTaskPathScopeExpiredClaimCannotApprove(t *testing.T) {
	ctx := context.Background()
	d, store, _ := testSetup(t)
	t.Cleanup(func() { d.Close() })
	task, err := d.CreateTask("expired claim", "test", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupErr(t, "task", d.DeleteTask(task.ID)) })
	if _, claimed, err := store.ClaimAgentPathScopeReview(ctx, task.ID, "/srv/expired", "read", "dataset", "tok-old"); err != nil || !claimed {
		t.Fatalf("claim = %v, err=%v", claimed, err)
	}
	if _, err := d.Exec(`UPDATE task_path_scope SET review_claimed_at = NOW() - INTERVAL '10 minutes' WHERE task_id=$1 AND path=$2`, task.ID, "/srv/expired"); err != nil {
		t.Fatal(err)
	}
	row, err := store.FinishAgentPathScopeReview(ctx, task.ID, "/srv/expired", "read", "tok-old", true, "[model] late allow", &PathDecisionAudit{Action: "allow"}, allowPathReview)
	if err != nil {
		t.Fatal(err)
	}
	if row.Approved() || row.DecidedBy != "" {
		t.Fatalf("expired claim approved: %+v", row)
	}
	// The stale claim was cleared, so a fresh request can claim and review.
	if _, claimed, err := store.ClaimAgentPathScopeReview(ctx, task.ID, "/srv/expired", "read", "dataset", "tok-new"); err != nil || !claimed {
		t.Fatalf("fresh claim after expiry = %v, err=%v", claimed, err)
	}
}

func TestTaskPathScopeSettlementChecksCurrentConfig(t *testing.T) {
	ctx := context.Background()
	d, store, _ := testSetup(t)
	t.Cleanup(func() { d.Close() })
	task, err := d.CreateTask("settlement config check", "test", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupErr(t, "task", d.DeleteTask(task.ID)) })
	if _, claimed, err := store.ClaimAgentPathScopeReview(ctx, task.ID, "/srv/config-check", "read", "dataset", "tok-cfg"); err != nil || !claimed {
		t.Fatalf("claim = %v, err=%v", claimed, err)
	}
	row, err := store.FinishAgentPathScopeReview(ctx, task.ID, "/srv/config-check", "read", "tok-cfg", true, "[model] allow", &PathDecisionAudit{Action: "allow"}, func(*sql.Tx) (bool, error) { return false, nil })
	if err != nil {
		t.Fatal(err)
	}
	if row.Approved() || row.DecidedBy != "" || !strings.Contains(row.DecisionReason, "configuration") {
		t.Fatalf("declined settlement row = %+v", row)
	}
	if row.DecisionAudit == nil || row.DecisionAudit.Action != "allow" {
		t.Fatalf("declined settlement lost model audit: %+v", row.DecisionAudit)
	}
}

func TestTaskPathScopePinCapacity(t *testing.T) {
	d, store, _ := testSetup(t)
	t.Cleanup(func() { d.Close() })
	task, err := d.CreateTask("grant capacity", "test", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupErr(t, "task", d.DeleteTask(task.ID)) })
	grant, err := store.AddOperatorPathScope(task.ID, "/srv/example", "read", "fixture")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	for range cap(pathGrantSlots) {
		grants, release, err := d.PinTaskPathGrants(ctx, task.ID)
		if err != nil || len(grants) != 1 || release == nil {
			t.Fatalf("pin: %v, %v", grants, err)
		}
		defer release()
	}
	// A grantless lookup skips the queue even when all pins are busy.
	if g, release, err := d.PinTaskPathGrants(ctx, -1); err != nil || len(g) != 0 || release != nil {
		t.Fatalf("grantless lookup: %v, %v", g, err)
	}
	wait, stop := context.WithTimeout(ctx, 250*time.Millisecond)
	defer stop()
	if _, release, err := d.PinTaskPathGrants(wait, task.ID); release != nil || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("slot wait: %v", err)
	}
	if removed, err := store.DeleteTaskPathScopeContext(ctx, task.ID, grant.ID); removed || !errors.Is(err, ErrPathScopeBusy) {
		t.Fatalf("active approvals must remain locked: deleted=%v err=%v", removed, err)
	}
}
