package agent

import (
	"context"
	"database/sql"
	"encoding/json"
	"strings"
	"sync"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/sandbox"
)

type fakePathScopeStore struct {
	mu       sync.Mutex
	rows     []db.TaskPathScope
	creates  int
	claims   map[string]string
	reviewed map[string]bool
}

func pathScopeKey(path, access string) string { return path + "\x00" + access }

func newFakePathScopeStore(rows ...db.TaskPathScope) *fakePathScopeStore {
	return &fakePathScopeStore{rows: rows, claims: map[string]string{}, reviewed: map[string]bool{}}
}

func (f *fakePathScopeStore) ListTaskPathScopeContext(ctx context.Context, _ int64) ([]db.TaskPathScope, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]db.TaskPathScope(nil), f.rows...), nil
}

func (f *fakePathScopeStore) ClaimAgentPathScopeReview(ctx context.Context, taskID int64, path, access, reason, token string) (db.TaskPathScope, bool, error) {
	if err := ctx.Err(); err != nil {
		return db.TaskPathScope{}, false, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	key := pathScopeKey(path, access)
	for i := range f.rows {
		if f.rows[i].Path == path && f.rows[i].Access == access {
			if f.rows[i].Approved() || f.reviewed[key] || f.claims[key] != "" {
				return f.rows[i], false, nil
			}
			f.claims[key] = token
			return f.rows[i], true, nil
		}
	}
	rr := reason
	row := db.TaskPathScope{ID: int64(len(f.rows) + 1), TaskID: taskID, Path: path, Access: access, Source: "agent", RequestReason: &rr}
	f.rows = append(f.rows, row)
	f.creates++
	f.claims[key] = token
	return row, true, nil
}

func (f *fakePathScopeStore) FinishAgentPathScopeReview(_ context.Context, taskID int64, path, access, token string, allow bool, decisionReason string, audit *db.PathDecisionAudit, allowCheck func(*sql.Tx) (bool, error)) (db.TaskPathScope, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	key := pathScopeKey(path, access)
	for i := range f.rows {
		if f.rows[i].Path == path && f.rows[i].Access == access {
			if f.rows[i].Approved() || f.claims[key] != token {
				return f.rows[i], nil
			}
			delete(f.claims, key)
			if allow {
				checked := false
				if allowCheck != nil {
					ok, err := allowCheck(nil)
					if err != nil {
						return db.TaskPathScope{}, err
					}
					checked = ok
				}
				if !checked {
					allow = false
					decisionReason = "automatic approval declined: judge configuration changed or is unavailable before settlement; operator approval required"
				}
			}
			f.rows[i].DecisionReason = decisionReason
			f.rows[i].DecisionAudit = audit
			if allow {
				f.rows[i].DecidedBy = db.PathDecidedByModel
			} else {
				f.reviewed[key] = true
			}
			return f.rows[i], nil
		}
	}
	return db.TaskPathScope{}, nil
}

func (f *fakePathScopeStore) ReleaseAgentPathScopeReview(_ context.Context, _ int64, path, access, token string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	key := pathScopeKey(path, access)
	if f.claims[key] == token {
		delete(f.claims, key)
	}
	return nil
}

func (f *fakePathScopeStore) rowsCopy() []db.TaskPathScope {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]db.TaskPathScope(nil), f.rows...)
}

func pathAccessContext(t *testing.T, reviewer func(context.Context, string, json.RawMessage) (intercept.Decision, bool)) context.Context {
	t.Helper()
	return pathAccessContextWith(t, t.Context(), reviewer)
}

func pathAccessContextWith(t *testing.T, ctx context.Context, reviewer func(context.Context, string, json.RawMessage) (intercept.Decision, bool)) context.Context {
	t.Helper()
	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired, Runner: &fakeShellRunner{}})
	t.Cleanup(func() { SetSandboxExecutor(nil) })
	return WithSandboxRunInfo(ctx, SandboxRunInfo{
		TaskID:                  "7",
		TaskDir:                 "/app/data/tasks/7",
		ReviewPathAccess:        reviewer,
		PathAccessReviewCurrent: func(context.Context, *sql.Tx, intercept.Decision) (bool, error) { return true, nil },
	})
}

func runPathAccess(t *testing.T, ctx context.Context, store pathScopeStore, body string) map[string]any {
	t.Helper()
	res, err := declarePathAccess(ctx, 7, store, json.RawMessage(body))
	if err != nil {
		t.Fatal(err)
	}
	if res.IsError {
		return map[string]any{"error": res.Content[0].Text}
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(res.Content[0].Text), &out); err != nil {
		t.Fatalf("result is not JSON: %v: %s", err, res.Content[0].Text)
	}
	return out
}

func TestPathAccessToolStatuses(t *testing.T) {
	ctx := pathAccessContext(t, nil)

	store := newFakePathScopeStore()
	// Already allowed by the base allowlist: no request.
	if got := runPathAccess(t, ctx, store, `{"path":"/workspace/out","access":"read","reason":"script output"}`); got["status"] != "in_scope" {
		t.Fatalf("workspace = %v", got)
	}
	if len(store.rowsCopy()) != 0 {
		t.Fatalf("an in-scope path was recorded: %v", store.rowsCopy())
	}
	// Outside the base policy without a judge: recorded, not granted.
	got := runPathAccess(t, ctx, store, `{"path":"/srv/datasets","access":"read","reason":"dataset"}`)
	if got["status"] != "approval_pending" {
		t.Fatalf("srv = %v", got)
	}
	rows := store.rowsCopy()
	if len(rows) != 1 || rows[0].Path != "/srv/datasets" || rows[0].Access != "read" || rows[0].DecidedBy != "" {
		t.Fatalf("recorded = %v", rows)
	}
	// A protected root is refused, never recorded.
	if got := runPathAccess(t, ctx, store, `{"path":"/data/panel","access":"read","reason":"x"}`); got["status"] != "denied" {
		t.Fatalf("data = %v", got)
	}
	if len(store.rowsCopy()) != 1 {
		t.Fatalf("a denied path was recorded: %v", store.rowsCopy())
	}
	// An operator-approved grant makes the next call in_scope.
	approved := newFakePathScopeStore(db.TaskPathScope{Path: "/srv/datasets", Access: "read", ApprovedByOperator: true, DecidedBy: db.PathDecidedByHuman})
	if got := runPathAccess(t, ctx, approved, `{"path":"/srv/datasets","access":"read","reason":"dataset"}`); got["status"] != "in_scope" {
		t.Fatalf("approved = %v", got)
	}
	// A model-approved grant is also enforced.
	modelApproved := newFakePathScopeStore(db.TaskPathScope{Path: "/srv/datasets", Access: "read", DecidedBy: db.PathDecidedByModel})
	if got := runPathAccess(t, ctx, modelApproved, `{"path":"/srv/datasets","access":"read","reason":"dataset"}`); got["status"] != "in_scope" {
		t.Fatalf("model-approved = %v", got)
	}
	// A write request is not satisfied by a read grant.
	if got := runPathAccess(t, ctx, approved, `{"path":"/srv/datasets","access":"write","reason":"dataset"}`); got["status"] != "approval_pending" {
		t.Fatalf("write over a read grant = %v", got)
	}
	// Malformed input is an error, not a status.
	if got := runPathAccess(t, ctx, store, `{"path":"srv/relative","access":"read","reason":"x"}`); !strings.Contains(got["error"].(string), "PATH_INVALID_INPUT") {
		t.Fatalf("relative = %v", got)
	}
	if got := runPathAccess(t, ctx, store, `{"path":"/srv/x","access":"execute","reason":"x"}`); !strings.Contains(got["error"].(string), "PATH_INVALID_INPUT") {
		t.Fatalf("execute = %v", got)
	}
}

func TestPathAccessProtectedRootIsNotReviewed(t *testing.T) {
	calls := 0
	ctx := pathAccessContext(t, func(context.Context, string, json.RawMessage) (intercept.Decision, bool) {
		calls++
		return intercept.Decision{Action: "allow", Message: "[model] allow"}, true
	})
	store := newFakePathScopeStore()
	got := runPathAccess(t, ctx, store, `{"path":"/data/panel","access":"read","reason":"x"}`)
	if got["status"] != "denied" {
		t.Fatalf("protected root = %v", got)
	}
	if calls != 0 || len(store.rowsCopy()) != 0 {
		t.Fatalf("protected root reached review/record: calls=%d rows=%v", calls, store.rowsCopy())
	}
}

func TestPathAccessAutoApproval(t *testing.T) {
	var calls int
	var gotTool string
	var gotArgs string
	reviewer := func(_ context.Context, tool string, args json.RawMessage) (intercept.Decision, bool) {
		calls++
		gotTool = tool
		gotArgs = string(args)
		return intercept.Decision{
			Action:           "allow",
			Message:          "[model] allow low-risk dataset read",
			ProfileID:        3,
			ConfigDigest:     "cfg-digest",
			ModelInput:       json.RawMessage(`{"tool_name":"path_access"}`),
			ModelInputDigest: "input-digest",
			JudgeAnswers:     []db.JudgeAnswer{{ID: "read_only", Answer: "yes", Evidence: "declares read access"}},
		}, true
	}
	ctx := pathAccessContext(t, reviewer)
	store := newFakePathScopeStore()
	body := `{"path":"/srv/datasets","access":"read","reason":"dataset"}`
	got := runPathAccess(t, ctx, store, body)
	if got["status"] != "approved" || got["decided_by"] != db.PathDecidedByModel {
		t.Fatalf("auto approval = %v", got)
	}
	if calls != 1 || gotTool != "path_access" || gotArgs != body {
		t.Fatalf("review calls=%d tool=%q args=%q", calls, gotTool, gotArgs)
	}
	rows := store.rowsCopy()
	if len(rows) != 1 {
		t.Fatalf("rows = %v", rows)
	}
	row := rows[0]
	if row.DecidedBy != db.PathDecidedByModel || row.ApprovedByOperator || row.DecisionReason != "[model] allow low-risk dataset read" {
		t.Fatalf("row = %+v", row)
	}
	if row.DecisionAudit == nil || row.DecisionAudit.Action != "allow" || row.DecisionAudit.ProfileID != 3 || row.DecisionAudit.ConfigDigest != "cfg-digest" || row.DecisionAudit.ModelInputDigest != "input-digest" || len(row.DecisionAudit.JudgeAnswers) != 1 {
		t.Fatalf("audit = %+v", row.DecisionAudit)
	}
	var effective string
	if v, ok := got["effective"].(string); ok {
		effective = v
	}
	if !strings.Contains(effective, "read") {
		t.Fatalf("effective after approval = %q", effective)
	}
	// The approved grant satisfies the next declaration without another review.
	if got := runPathAccess(t, ctx, store, body); got["status"] != "in_scope" {
		t.Fatalf("second call = %v", got)
	}
	if calls != 1 {
		t.Fatalf("review called %d times, want 1", calls)
	}
}

func TestPathAccessFallsBackToHuman(t *testing.T) {
	for _, tc := range []struct {
		name      string
		action    string
		ok        bool
		hasReview bool
		fallback  bool
	}{
		{name: "ask", action: "ask", ok: true, hasReview: true},
		{name: "deny", action: "deny", ok: true, hasReview: true},
		{name: "judge disabled", ok: false},
		{name: "fallback allow", action: "allow", ok: true, hasReview: true, fallback: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reviewer := func(context.Context, string, json.RawMessage) (intercept.Decision, bool) {
				if !tc.ok {
					return intercept.Decision{}, false
				}
				return intercept.Decision{Action: tc.action, Message: "[model] " + tc.action + " reason", ProfileID: 2, ModelFallback: tc.fallback}, true
			}
			ctx := pathAccessContext(t, reviewer)
			store := newFakePathScopeStore()
			body := `{"path":"/srv/other","access":"write","reason":"need cache"}`
			got := runPathAccess(t, ctx, store, body)
			if got["status"] != "approval_pending" {
				t.Fatalf("result = %v", got)
			}
			rows := store.rowsCopy()
			if len(rows) != 1 || rows[0].DecidedBy != "" || rows[0].ApprovedByOperator {
				t.Fatalf("rows = %+v", rows)
			}
			if tc.hasReview {
				if rows[0].DecisionReason != "[model] "+tc.action+" reason" || rows[0].DecisionAudit == nil || rows[0].DecisionAudit.Action != tc.action {
					t.Fatalf("review audit = %+v", rows[0])
				}
			} else if rows[0].DecisionAudit != nil || rows[0].DecisionReason != "" {
				t.Fatalf("unexpected review = %+v", rows[0])
			}
			// A repeated request for the pending row never calls the judge again.
			calls := 0
			ctx2 := pathAccessContext(t, func(context.Context, string, json.RawMessage) (intercept.Decision, bool) {
				calls++
				return intercept.Decision{Action: "allow", Message: "[model] allow"}, true
			})
			if got := runPathAccess(t, ctx2, store, body); got["status"] != "approval_pending" {
				t.Fatalf("repeat result = %v", got)
			}
			if calls != 0 {
				t.Fatalf("review called %d times for pending row", calls)
			}
		})
	}
}

func TestPathAccessPendingRequestIsNotReviewedAgain(t *testing.T) {
	calls := 0
	reviewer := func(context.Context, string, json.RawMessage) (intercept.Decision, bool) {
		calls++
		return intercept.Decision{Action: "allow", Message: "[model] allow"}, true
	}
	ctx := pathAccessContext(t, reviewer)
	store := newFakePathScopeStore(db.TaskPathScope{ID: 9, Path: "/srv/pending", Access: "read", Source: "agent"})
	store.reviewed[pathScopeKey("/srv/pending", "read")] = true
	got := runPathAccess(t, ctx, store, `{"path":"/srv/pending","access":"read","reason":"retry"}`)
	if got["status"] != "approval_pending" {
		t.Fatalf("result = %v", got)
	}
	if calls != 0 || store.creates != 0 {
		t.Fatalf("pending request was reviewed again: calls=%d creates=%d", calls, store.creates)
	}
}

// TestPathAccessDescriptionListsTheAllowlist pins the tool definition the model
// sees: it says the policy is Landlock and names what is already allowed.
func TestPathAccessDescriptionListsTheAllowlist(t *testing.T) {
	t.Parallel()
	tool := (&ToolSet{}).pathAccess()
	desc := tool.Description()
	for _, want := range []string{"Landlock", "Already allowed", "/workspace", "/usr", "/tmp", "Interactive sessions never receive extra grants."} {
		if !strings.Contains(desc, want) {
			t.Errorf("tool description missing %q:\n%s", want, desc)
		}
	}
	b, _ := json.Marshal(tool.InputSchema())
	for _, want := range []string{`"path"`, `"access"`, `"read"`, `"write"`} {
		if !strings.Contains(string(b), want) {
			t.Errorf("schema missing %s: %s", want, b)
		}
	}
}

func TestPathAccessCancelledReviewDoesNotPersistApproval(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	reviewer := func(context.Context, string, json.RawMessage) (intercept.Decision, bool) {
		cancel()
		return intercept.Decision{Action: "allow", Message: "[model] allow"}, true
	}
	ctx = pathAccessContextWith(t, ctx, reviewer)
	store := newFakePathScopeStore()
	res, err := declarePathAccess(ctx, 7, store, json.RawMessage(`{"path":"/srv/cancelled","access":"read","reason":"dataset"}`))
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError || !strings.Contains(res.Content[0].Text, "PATH_POLICY_UNAVAILABLE") {
		t.Fatalf("cancelled result = %+v", res)
	}
	rows := store.rowsCopy()
	if len(rows) != 1 || rows[0].Approved() || rows[0].DecidedBy != "" {
		t.Fatalf("cancelled review persisted an approval: %+v", rows)
	}
	store.mu.Lock()
	claims := len(store.claims)
	store.mu.Unlock()
	if claims != 0 {
		t.Fatalf("cancelled review left a claim behind: %v", store.claims)
	}
}

func TestPathAccessRejectsDuplicateFieldsAndReviewsCanonicalArgs(t *testing.T) {
	calls := 0
	var gotArgs string
	reviewer := func(_ context.Context, _ string, args json.RawMessage) (intercept.Decision, bool) {
		calls++
		gotArgs = string(args)
		return intercept.Decision{Action: "allow", Message: "[model] allow", ConfigDigest: "cfg"}, true
	}
	ctx := pathAccessContext(t, reviewer)
	store := newFakePathScopeStore()
	dup := `{"path":"/srv/a","access":"read","reason":"first","reason":"second"}`
	got := runPathAccess(t, ctx, store, dup)
	if !strings.Contains(got["error"].(string), "PATH_INVALID_INPUT") || !strings.Contains(got["error"].(string), "duplicate") {
		t.Fatalf("duplicate fields result = %v", got)
	}
	if calls != 0 || len(store.rowsCopy()) != 0 {
		t.Fatalf("duplicate input reached review/store: calls=%d rows=%v", calls, store.rowsCopy())
	}
	mixedCase := `{"path":"/srv/a","Path":"/srv/b","access":"read","reason":"x"}`
	got = runPathAccess(t, ctx, store, mixedCase)
	if !strings.Contains(got["error"].(string), "PATH_INVALID_INPUT") {
		t.Fatalf("mixed-case field result = %v", got)
	}
	if calls != 0 || len(store.rowsCopy()) != 0 {
		t.Fatalf("mixed-case input reached review/store: calls=%d rows=%v", calls, store.rowsCopy())
	}
	// The judge sees exactly the canonical arguments that will be persisted.
	raw := `{"path":"/srv/datasets","access":" READ ","reason":" dataset "}`
	got = runPathAccess(t, ctx, store, raw)
	if got["status"] != "approved" {
		t.Fatalf("canonical request = %v", got)
	}
	if calls != 1 || gotArgs != `{"path":"/srv/datasets","access":"read","reason":"dataset"}` {
		t.Fatalf("judge args = %q (calls=%d), want canonical request", gotArgs, calls)
	}
	rows := store.rowsCopy()
	if len(rows) != 1 || rows[0].Path != "/srv/datasets" || rows[0].Access != "read" || rows[0].RequestReason == nil || *rows[0].RequestReason != "dataset" {
		t.Fatalf("persisted row = %+v", rows)
	}
}

func TestPathAccessStaleJudgeConfigEscalatesToHuman(t *testing.T) {
	reviewer := func(context.Context, string, json.RawMessage) (intercept.Decision, bool) {
		return intercept.Decision{Action: "allow", Message: "[model] allow", ConfigDigest: "old-config"}, true
	}
	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired, Runner: &fakeShellRunner{}})
	t.Cleanup(func() { SetSandboxExecutor(nil) })
	ctx := WithSandboxRunInfo(t.Context(), SandboxRunInfo{
		TaskID:                  "7",
		TaskDir:                 "/app/data/tasks/7",
		ReviewPathAccess:        reviewer,
		PathAccessReviewCurrent: func(context.Context, *sql.Tx, intercept.Decision) (bool, error) { return false, nil },
	})
	store := newFakePathScopeStore()
	got := runPathAccess(t, ctx, store, `{"path":"/srv/datasets","access":"read","reason":"dataset"}`)
	if got["status"] != "approval_pending" {
		t.Fatalf("stale config result = %v", got)
	}
	rows := store.rowsCopy()
	if len(rows) != 1 || rows[0].Approved() || rows[0].DecidedBy != "" || !strings.Contains(rows[0].DecisionReason, "configuration") {
		t.Fatalf("stale config rows = %+v", rows)
	}
	if rows[0].DecisionAudit == nil || rows[0].DecisionAudit.Action != "allow" {
		t.Fatalf("stale config audit = %+v", rows[0].DecisionAudit)
	}
}
