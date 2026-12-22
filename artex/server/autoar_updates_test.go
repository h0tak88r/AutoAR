package server

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

func TestAutoarUpdates(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { m.Close() })
	s := &Server{m: m, engine: NewEngine(m), autoar: testAutoARMode(""), skillDir: t.TempDir()}
	task, id := resumeTestTask(t, m)
	// Members read the texts in AutoAR, so a key an admin typed into a skill is hidden in them.
	if err := os.WriteFile(filepath.Join(s.skillDir, "SKILL.md"), []byte("Send the header X-Acme-Token: k1a2b3c4d5"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.pg.Exec(`DELETE FROM settings WHERE key=$1`, settingTypedKeys) })
	type answer struct {
		Coverage  []db.CoverageUpdate   `json:"coverage"`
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
		if err := m.assets.RecordCoverage(id, db.CoverageEntry{Surface: "GET /api/orders/{id}", RiskArea: "IDOR", Outcome: o, Evidence: "sent k1a2b3c4d5", IntentID: intent}); err != nil {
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
	if len(got.Coverage) != 2 || got.Coverage[1].Outcome != db.OutcomeNoIssueFound || got.Coverage[1].RiskArea != "idor_bola" ||
		got.Coverage[1].Evidence != "sent [hidden]" ||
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
	ask("Is k1a2b3c4d5 right? Enter the code sent to a@example.test")
	q := mine()
	if len(q) != 1 || q[0].Question != "Is [hidden] right? Enter the code sent to a@example.test" || q[0].IntentID != intent || q[0].ID == "" {
		t.Fatalf("questions: %+v", q)
	}
	if _, err := m.pg.Exec(`UPDATE exploration_nodes SET state='open' WHERE id=$1`, intent); err != nil {
		t.Fatal(err)
	}
	if q := mine(); len(q) != 0 {
		t.Errorf("an answered question is still listed: %+v", q)
	}
}

// The credentials an agent wrote on an asset reach AutoAR, those of the task's own
// test accounts do not, and an asset is read again only after it changed.
func TestAutoarUpdatesTellOfLeakedSecrets(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { m.Close() })
	s := &Server{m: m, engine: NewEngine(m), autoar: testAutoARMode("")}
	_, id := resumeTestTask(t, m)
	if _, err := m.pg.UpsertTaskCredential(id, db.TaskCredentialInput{Domain: "shop.acme.test", Username: "alice", Password: "own-pass-1234", Source: "user"}); err != nil {
		t.Fatal(err)
	}
	host := fmt.Sprintf("leak%d.acme.test", id)
	in := fmt.Sprintf(`{"assets":[{"type":"service","url":"https://%s/","domain":%q,"port":443,"service":"https","auth":[
{"type":"api_key","username":"svc","password":"leaked-value-1234"},{"type":"bearer","token":"leaked-token-5678"},{"type":"test account","username":"alice","password":"own-pass-1234"},{"type":"basic","username":"nobody"}]}]}`, host, host)
	tools := agent.NewToolSet(nil, "worker")
	tools.SetAssetStore(m.assets, m.pg.Companies())
	tools.SetTaskID(id)
	list := tools.WorkerTools()
	i := slices.IndexFunc(list, func(tool actool.CoreTool) bool { return tool.Name() == "insert_assets" })
	if res, err := list[i].Call(t.Context(), json.RawMessage(in), nil); err != nil || res.IsError {
		t.Fatal(err, res.Flatten())
	}
	t.Cleanup(func() { _, _ = m.pg.Exec(`DELETE FROM assets WHERE domain=$1`, host) })
	type answer struct {
		Secrets []db.LeakedSecret `json:"secrets"`
		Next    int64             `json:"secrets_next"`
	}
	get := func(after int64) (out answer) {
		t.Helper()
		rec := httptest.NewRecorder()
		s.autoarUpdates(rec, httptest.NewRequest("GET", fmt.Sprintf("/api/autoar/updates?secrets_after=%d", after), nil))
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || rec.Code != 200 {
			t.Fatalf("%d %s", rec.Code, rec.Body)
		}
		out.Secrets = slices.DeleteFunc(out.Secrets, func(l db.LeakedSecret) bool { return l.TaskID != id })
		return out
	}
	if got := get(0); len(got.Secrets) != 0 {
		t.Fatalf("rows of the last seconds were given out: %+v", got)
	}
	// A trigger sets updated_at on every other update.
	if _, err := m.pg.Exec(fmt.Sprintf(`BEGIN; SET LOCAL session_replication_role=replica; UPDATE assets SET updated_at=now()-interval '1 minute' WHERE domain='%s'; COMMIT`, host)); err != nil {
		t.Fatal(err)
	}
	got := get(0)
	want := []db.LeakedSecret{{TaskID: id, Kind: "api_key", Location: "https://" + host, Login: "svc", Secret: "leaked-value-1234"},
		{TaskID: id, Kind: "bearer", Location: "https://" + host, Secret: "leaked-token-5678"}}
	if !slices.Equal(got.Secrets, want) {
		t.Fatalf("got %+v", got.Secrets)
	}
	if again := get(got.Next); len(again.Secrets) != 0 {
		t.Errorf("an asset that did not change came twice: %+v", again)
	}
}
