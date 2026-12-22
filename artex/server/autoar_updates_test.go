package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

func TestAutoarUpdates(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { m.Close() })
	s := &Server{m: m, engine: NewEngine(m), autoar: testAutoARMode("")}
	task, id := resumeTestTask(t, m)
	type answer struct {
		Coverage  []db.CoverageUpdate   `json:"coverage"`
		Secrets   []db.LeakedSecret     `json:"secrets"`
		Next      int64                 `json:"coverage_next"`
		Questions []db.OperatorQuestion `json:"questions"`
	}
	get := func(after int64) (out answer) {
		t.Helper()
		rec := httptest.NewRecorder()
		s.autoarUpdates(rec, httptest.NewRequest("GET", fmt.Sprintf("/api/autoar/updates?coverage_after=%d", after), nil))
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || rec.Code != 200 {
			t.Fatalf("%d %s", rec.Code, rec.Body)
		}
		return out
	}
	start := get(0).Next

	intent := insertNode(t, m, id, "intent", "paused", "")
	var asset int64
	if err := m.pg.QueryRow(`INSERT INTO assets(type,domain,root_domain) VALUES ('subdomain',$1,'example.test') RETURNING id`,
		fmt.Sprintf("u%d.example.test", intent)).Scan(&asset); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.pg.Exec(`DELETE FROM assets WHERE id=$1`, asset) })
	if _, err := m.pg.Exec(`INSERT INTO exploration_anchors VALUES ($1,$2)`, intent, asset); err != nil {
		t.Fatal(err)
	}
	for _, o := range []string{db.OutcomeNeedsFollowUp, db.OutcomeNoIssueFound} {
		if err := m.assets.RecordCoverage(id, db.CoverageEntry{Surface: "GET /api/orders/{id}", RiskArea: "IDOR", Outcome: o, Evidence: "fact 1", IntentID: intent}); err != nil {
			t.Fatal(err)
		}
	}
	if got := get(start); len(got.Coverage) != 0 || got.Next != start {
		t.Fatalf("rows of the last seconds were given out: %+v", got)
	}
	if _, err := m.pg.Exec(`UPDATE coverage_ledger_history SET recorded_at=now()-interval '1 minute' WHERE task_id=$1`, id); err != nil {
		t.Fatal(err)
	}
	got := get(start)
	if len(got.Coverage) != 2 || got.Coverage[1].Outcome != db.OutcomeNoIssueFound || got.Coverage[1].RiskArea != "idor" ||
		fmt.Sprint(got.Coverage[0].Hosts) != fmt.Sprintf("[u%d.example.test]", intent) || got.Next != got.Coverage[1].ID {
		t.Fatalf("%+v", got)
	}
	if again := get(got.Next); len(again.Coverage) != 0 || again.Next != got.Next {
		t.Errorf("a row came twice: %+v", again)
	}
	// The id of another database is ahead of this one.
	if again := get(got.Next + 1_000_000); len(again.Coverage) == 0 {
		t.Error("nothing is read after the database was replaced")
	}

	tool := s.toolRecordLeakedSecret()
	record := func(ctx context.Context) string {
		res, err := tool.Call(ctx, json.RawMessage(`{"kind":"api_key","name":"key in app.js","location":"https://app.example.test/app.js","secret":"leaked-value-1234","reach":"not_tried"}`), nil)
		if err != nil {
			t.Fatal(err)
		}
		return fmt.Sprint(res)
	}
	if out := record(context.Background()); !strings.Contains(out, "only available inside a task") {
		t.Errorf("outside a task: %s", out)
	}
	if out := record(agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: id})); !strings.Contains(out, "stored") || strings.Contains(out, "leaked-value") {
		t.Fatalf("record_leaked_secret: %s", out)
	}
	if _, err := m.pg.Exec(`UPDATE leaked_secrets SET created_at=now()-interval '1 minute' WHERE task_id=$1`, id); err != nil {
		t.Fatal(err)
	}
	if l := get(0).Secrets; len(l) == 0 || l[len(l)-1].Secret != "leaked-value-1234" || l[len(l)-1].TaskID != id {
		t.Errorf("secrets: %+v", l)
	}
	// A member who opens the hunt's transcript does not see it.
	member := withPrincipal(httptest.NewRequest("GET", "/x", nil), Principal{Username: "bob", Method: AuthAutoAR, Role: roleMember})
	if got := s.secretMasker(member, strconv.FormatInt(id, 10)).Replace("found leaked-value-1234 in app.js"); strings.Contains(got, "leaked-value") {
		t.Errorf("a member reads %q", got)
	}

	ask := func(q string) {
		a := userActivityWithAttachments("worker", operatorQuestionLead+q+" (this intent is pausing; reply here to resume it with your answer)", nil)
		a.NodeID = &intent
		if _, err := task.Store.AppendActivity(a); err != nil {
			t.Fatal(err)
		}
	}
	mine := func() (out []db.OperatorQuestion) {
		for _, q := range get(0).Questions {
			if q.TaskID == id {
				out = append(out, q)
			}
		}
		return out
	}
	ask("Enter the first code")
	ask("Enter the code sent to a@example.test")
	q := mine()
	if len(q) != 1 || q[0].Question != "Enter the code sent to a@example.test" || q[0].IntentID != intent || q[0].ID == "" {
		t.Fatalf("questions: %+v", q)
	}
	if _, err := m.pg.Exec(`UPDATE exploration_nodes SET state='open' WHERE id=$1`, intent); err != nil {
		t.Fatal(err)
	}
	if q := mine(); len(q) != 0 {
		t.Errorf("an answered question is still listed: %+v", q)
	}
}

// One row per value and host, and what the value opens is stated.
func TestRecordLeakedSecretOnce(t *testing.T) {
	s, f, _ := verificationFixture(t, "proof")
	ctx := findingTaskContext(t, s, f.NodeID)
	a, err := s.m.pg.GetFinding(f.FindingID)
	if err != nil {
		t.Fatal(err)
	}
	record := func(location, reach, opened string) string {
		t.Helper()
		raw, _ := json.Marshal(map[string]string{"kind": "api_key", "name": "key in app.js", "location": location, "secret": "leaked-value-1234", "reach": reach, "opened": opened})
		res, err := s.toolRecordLeakedSecret().Call(ctx, raw, nil)
		if err != nil {
			t.Fatal(err)
		}
		return res.Flatten()
	}
	rows := func() (out []db.LeakedSecret) {
		t.Helper()
		all, _, err := s.m.pg.LeakedSecrets(t.Context(), 0, 0, 10000)
		if err != nil {
			t.Fatal(err)
		}
		for _, l := range all {
			if l.TaskID == *a.TaskID {
				out = append(out, l)
			}
		}
		return out
	}
	for _, step := range []struct {
		location, reach, opened, want string
		rows                          int
	}{
		{"https://shop.example.test/app.js", "public", "", "no leak", 0},
		{"https://shop.example.test/app.js", "opens", "", "needs opened", 0},
		{"https://shop.example.test/app.js", "maybe", "", "reach must be", 0},
		{"https://shop.example.test/app.js", "not_tried", "", "stored for the operator", 1},
		{"line 3 of https://SHOP.example.test/config.json", "not_tried", "", "already stored", 1},
		{"https://shop.example.test/app.js", "opens", "GET /v1/orders returned all orders", "what it opens is added", 1},
		{"https://shop.example.test/app.js", "refused", "", "already stored", 1},
		{"https://other.example.test/app.js", "not_tried", "", "stored for the operator", 2},
	} {
		var first int64
		if r := rows(); len(r) > 0 {
			first = r[0].ID
		}
		if out := record(step.location, step.reach, step.opened); !strings.Contains(out, step.want) {
			t.Errorf("%s at %s: %s", step.reach, step.location, out)
		}
		got := rows()
		if len(got) != step.rows {
			t.Fatalf("%s at %s: %d rows, want %d", step.reach, step.location, len(got), step.rows)
		}
		if step.opened != "" && step.reach == "opens" && (got[0].Opened != step.opened || got[0].ID <= first) {
			t.Errorf("AutoAR does not read it again: %+v", got[0])
		}
	}
	// One value that cannot be decrypted does not hold up the others.
	both := rows()
	if _, err := s.m.pg.Exec(`UPDATE leaked_secrets SET secret=left(secret,-6)||'AAAAAA' WHERE id=$1`, both[0].ID); err != nil {
		t.Fatal(err)
	}
	if left := rows(); len(left) != 1 || left[0].ID != both[1].ID {
		t.Errorf("after one value broke: %+v", left)
	}
}

// AutoAR's database takes no text with a NUL byte, so the worker hears it at once.
func TestLeakedSecretWithNULIsRefused(t *testing.T) {
	s, f, _ := verificationFixture(t, "proof")
	ctx := findingTaskContext(t, s, f.NodeID)
	res, err := s.toolRecordLeakedSecret().Call(ctx, json.RawMessage(`{"kind":"other","name":"key in backup.bin","location":"https://shop.example.test/backup.bin","secret":"abc\u0000defghi","reach":"not_tried"}`), nil)
	if err != nil || !strings.Contains(res.Flatten(), "base64") {
		t.Errorf("%s %v", res.Flatten(), err)
	}
}

// The value is stored encrypted, so the words beside it must not hold it: they are
// kept in clear, in the engine and in AutoAR.
func TestLeakedSecretIsOnlyInItsColumn(t *testing.T) {
	s, f, _ := verificationFixture(t, "proof")
	ctx := findingTaskContext(t, s, f.NodeID)
	raw := json.RawMessage(`{"kind":"api_key","name":"key leaked-value-9876","location":"https://shop.example.test/app.js?k=leaked-value-9876","secret":"leaked-value-9876",
"note":"const key = 'leaked-value-9876'","reach":"opens","opened":"GET /v1/orders with X-Api-Key: leaked-value-9876 returned all orders"}`)
	if res, err := s.toolRecordLeakedSecret().Call(ctx, raw, nil); err != nil || res.IsError {
		t.Fatal(err, res.Flatten())
	}
	var row string
	if err := s.m.pg.QueryRow(`SELECT to_jsonb(l)::text FROM leaked_secrets l ORDER BY id DESC LIMIT 1`).Scan(&row); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(row, "leaked-value-9876") || !strings.Contains(row, "returned all orders") {
		t.Errorf("the value stands in clear: %s", row)
	}
}
