package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

// byAutoAR is r as AutoAR itself sends it.
func byAutoAR(r *http.Request) *http.Request {
	return withPrincipal(r, Principal{Username: "autoar", Method: AuthAutoAR, Role: roleService})
}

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
		s.autoarUpdates(rec, byAutoAR(httptest.NewRequest("GET", fmt.Sprintf("/api/autoar/updates?coverage_after=%d", after), nil)))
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
		if err := m.assets.RecordCoverage(id, db.CoverageEntry{Surface: "GET /api/orders/{id}", RiskArea: "IDOR", Outcome: o, Evidence: "sent k1a2b3c4d5", Actor: "a@example.test with k1a2b3c4d5", IntentID: intent}); err != nil {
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
		got.Coverage[1].Evidence != "sent [hidden]" || got.Coverage[1].Actor != "a@example.test with [hidden]" ||
		fmt.Sprint(got.Coverage[0].Hosts) != fmt.Sprintf("[u%d.example.test]", intent) || got.Next != got.Coverage[1].ID {
		t.Fatalf("%+v", got)
	}
	if again := get(got.Next); len(again.Coverage) != 0 || again.Next != got.Next {
		t.Errorf("a row came twice: %+v", again)
	}
	// In coverage mode a result needs a proof from the records. In goal mode nothing checks it.
	if slices.ContainsFunc(got.Coverage, func(u db.CoverageUpdate) bool { return u.Unproven }) {
		t.Errorf("a hunt for goals is asked for the proof of its coverage: %+v", got.Coverage)
	}
	if _, err := m.pg.Exec(`UPDATE tasks SET task_mode='coverage' WHERE id=$1`, id); err != nil {
		t.Fatal(err)
	}
	record := func(entries ...db.CoverageEntry) {
		t.Helper()
		for _, e := range entries {
			e.Surface, e.RiskArea = "https://a.example.test/"+e.Surface, "ssrf"
			if err := m.assets.RecordCoverage(id, e); err != nil {
				t.Fatal(err)
			}
		}
	}
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := m.pg.Exec(q, args...); err != nil {
			t.Fatal(err)
		}
	}
	unproven := func() string {
		t.Helper()
		var names []string
		for _, u := range get(got.Next).Coverage {
			if u.TaskID == id && u.Unproven {
				names = append(names, path.Base(u.Surface))
			}
		}
		return fmt.Sprint(names)
	}
	exec(`INSERT INTO coverage_frontier(task_id, surface, risk_area, state, waiver_reason, waived_by)
SELECT $1, 'https://a.example.test/' || s, 'ssrf', 'waived', 'accepted', 'tester' FROM unnest(ARRAY['waived','waived-shown']) s`, id)
	record(
		db.CoverageEntry{Surface: "one", Outcome: db.OutcomeNoIssueFound, Evidence: "looked at it"},
		db.CoverageEntry{Surface: "two", Outcome: db.OutcomeNoIssueFound, Evidence: "traffic 7", Proven: true},
		db.CoverageEntry{Surface: "two", Outcome: db.OutcomeNoIssueFound, Evidence: "as before"},
		db.CoverageEntry{Surface: "three", Outcome: db.OutcomeNeedsFollowUp},
		db.CoverageEntry{Surface: "four", Outcome: db.OutcomeReported, Evidence: "a finding"},
		db.CoverageEntry{Surface: "waived", Outcome: db.OutcomeNoIssueFound, Evidence: "looked at it"},
		db.CoverageEntry{Surface: "waived-shown", Outcome: db.OutcomeNoIssueFound, Evidence: "traffic 7", Proven: true})
	// Past the cap a result gets no cell of its own.
	exec(`INSERT INTO coverage_frontier(task_id, surface, risk_area) SELECT $1, 'fill ' || g, 'ssrf' FROM generate_series(1,$2::int) g`, id, db.MaxFrontierCellsPerTask)
	record(
		db.CoverageEntry{Surface: "late", Outcome: db.OutcomeNoIssueFound, Evidence: "looked at it"},
		db.CoverageEntry{Surface: "late-shown", Outcome: db.OutcomeReported, Evidence: "finding 9", Proven: true})
	exec(`UPDATE coverage_ledger_history SET recorded_at=now()-interval '1 minute' WHERE task_id=$1`, id)
	if names := unproven(); names != "[one four waived late]" {
		t.Errorf("results without a proof: %v", names)
	}
	// Rows from an older engine do not say: their cell is all there is to go by.
	exec(`UPDATE coverage_ledger_history SET proven=NULL WHERE task_id=$1`, id)
	if names := unproven(); names != "[one four late late-shown]" {
		t.Errorf("old results without a proof: %v", names)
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
		s.autoarUpdates(rec, byAutoAR(httptest.NewRequest("GET", fmt.Sprintf("/api/autoar/updates?secrets_after=%d", after), nil)))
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

// An account an agent saved reaches AutoAR with its password, also when the hunt is
// deleted before AutoAR asks. One a person typed in does not, until an agent registered
// it. The passwords are for AutoAR alone and stay sealed in the database.
func TestAutoarUpdatesTellOfSavedAccounts(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { m.Close() })
	s := &Server{m: m, engine: NewEngine(m), autoar: testAutoARMode("")}
	task, id := resumeTestTask(t, m)
	t.Cleanup(func() { _, _ = m.pg.Exec(`DELETE FROM task_credential_history WHERE task_id=$1`, id) })
	byPerson := func(login, password string) {
		t.Helper()
		if _, err := m.pg.UpsertTaskCredential(id, db.TaskCredentialInput{Domain: "shop.acme.test", Username: login, Password: password, Source: "user", Note: "typed in"}); err != nil {
			t.Fatal(err)
		}
	}
	tools := agent.NewToolSet(task.Store, "worker")
	tools.SetTaskID(id)
	list := tools.WorkerTools()
	save := list[slices.IndexFunc(list, func(tool actool.CoreTool) bool { return tool.Name() == "save_task_credential" })]
	byAgent := func(login, password, note string) {
		t.Helper()
		in, _ := json.Marshal(map[string]string{"domain": "shop.acme.test", "username": login, "password": password, "note": note})
		if res, err := save.Call(t.Context(), in, nil); err != nil || res.IsError {
			t.Fatal(err, res.Flatten())
		}
	}
	type answer struct {
		Accounts []db.SavedAccount `json:"accounts"`
		Next     int64             `json:"accounts_next"`
	}
	get := func(after int64) (out answer) {
		t.Helper()
		rec := httptest.NewRecorder()
		s.autoarUpdates(rec, byAutoAR(httptest.NewRequest("GET", fmt.Sprintf("/api/autoar/updates?accounts_after=%d", after), nil)))
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || rec.Code != 200 {
			t.Fatalf("%d %s", rec.Code, rec.Body)
		}
		out.Accounts = slices.DeleteFunc(out.Accounts, func(a db.SavedAccount) bool { return a.TaskID != id })
		return out
	}

	byPerson("typed@example.test", "typed-pass-1")
	byPerson("given@example.test", "given-pass-1")
	byPerson("declared@example.test", "") // an agent is to register it
	byAgent("attacker@example.test", "agent-pass-1", "attacker account, made at /signup")
	byAgent("declared@example.test", "agent-pass-2", "")
	byAgent("attacker@example.test", "agent-pass-1", "holds order 7") // the password it has
	byAgent("given@example.test", "given-pass-1", "")
	byAgent("attacker@example.test", "agent-pass-3", "") // a new one
	if got := get(0); len(got.Accounts) != 0 {
		t.Fatalf("rows of the last seconds were given out: %+v", got)
	}
	var clear int
	if err := m.pg.QueryRow(`SELECT count(*) FROM task_credential_history WHERE task_id=$1 AND password NOT LIKE 'enc:v1:%'`, id).Scan(&clear); err != nil || clear != 0 {
		t.Errorf("%d passwords are stored in clear text (%v)", clear, err)
	}
	if err := m.pg.DeleteTask(id); err != nil {
		t.Fatal(err)
	}
	if _, err := m.pg.Exec(`UPDATE task_credential_history SET created_at=created_at-interval '1 minute' WHERE task_id=$1`, id); err != nil {
		t.Fatal(err)
	}

	got := get(0)
	var have []string
	for _, a := range got.Accounts {
		if a.Domain != "shop.acme.test" || a.At == 0 {
			t.Errorf("%+v", a)
		}
		have = append(have, fmt.Sprintf("%s %s %q %v", a.Username, a.Password, a.Note, a.Again))
	}
	if want := []string{
		`attacker@example.test agent-pass-1 "Saved by a hunt: attacker account, made at /signup" false`,
		`declared@example.test agent-pass-2 "" false`,
		`attacker@example.test agent-pass-1 "Saved by a hunt: holds order 7" true`,
		`given@example.test given-pass-1 "" true`,
		`attacker@example.test agent-pass-3 "" false`,
	}; !slices.Equal(have, want) {
		t.Fatalf("got %q\nwant %q", have, want)
	}
	if again := get(got.Next); len(again.Accounts) != 0 {
		t.Errorf("an account came twice: %+v", again)
	}
	if part := get(got.Accounts[3].At); len(part.Accounts) != 1 || part.Accounts[0].Password != "agent-pass-3" {
		t.Errorf("after the fourth: %+v", part)
	}

	for _, role := range []string{roleAdmin, roleMember} {
		rec := httptest.NewRecorder()
		s.autoarUpdates(rec, withPrincipal(httptest.NewRequest("GET", "/api/autoar/updates", nil), Principal{Username: "ann", Method: AuthAutoAR, Role: role}))
		if rec.Code != 403 || strings.Contains(rec.Body.String(), "agent-pass") {
			t.Errorf("%s gets %d %s", role, rec.Code, rec.Body)
		}
	}
}

// A result that a check calls clean comes with what its own facts say: those it names as
// evidence, else all of the check's when none has a result.
func TestAutoarUpdatesTellWhatTheCheckSaid(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { m.Close() })
	_, id := resumeTestTask(t, m)
	_, start, err := m.pg.CoverageUpdates(t.Context(), 0, 100000)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{}
	for i, c := range []struct {
		facts   []string // outcomes
		named   []int    // of them, in the evidence
		outcome string
		check   string
	}{
		{[]string{"negative", "blocked"}, []int{1}, db.OutcomeNoIssueFound, "blocked"},
		{[]string{"negative", "blocked"}, []int{0}, db.OutcomeNoIssueFound, ""},
		{[]string{"negative", "blocked"}, []int{0, 1}, db.OutcomeRuledOut, "incomplete"},
		{[]string{"negative", "blocked"}, nil, db.OutcomeNoIssueFound, ""},
		{[]string{"blocked"}, nil, db.OutcomeNoIssueFound, "blocked"},
		{[]string{"incomplete", "blocked"}, nil, db.OutcomeNoIssueFound, "incomplete"},
		{[]string{"", "incomplete"}, []int{1}, db.OutcomeNoIssueFound, "incomplete"},
		{[]string{"blocked"}, []int{0}, db.OutcomeNeedsFollowUp, ""},
		{nil, nil, db.OutcomeNoIssueFound, ""},
	} {
		intent := insertNode(t, m, id, "intent", "done", "")
		var ids []int64
		for _, o := range c.facts {
			f := insertNode(t, m, id, "fact", "confirmed", "")
			if _, err := m.pg.Exec(`UPDATE exploration_nodes SET payload=jsonb_strip_nulls(jsonb_build_object('summary','x','outcome',NULLIF($2::text,''))) WHERE id=$1`, f, o); err != nil {
				t.Fatal(err)
			}
			if _, err := m.pg.Exec(`INSERT INTO exploration_edges(exploration_id,src_id,dst_id,rel) SELECT exploration_id,$1,$2,'yields' FROM exploration_nodes WHERE id=$1`, intent, f); err != nil {
				t.Fatal(err)
			}
			ids = append(ids, f)
		}
		e := db.CoverageEntry{Surface: fmt.Sprintf("https://a.example.test/%d", i), RiskArea: "ssrf", Outcome: c.outcome, Evidence: "traffic 12-3", IntentID: intent}
		for _, n := range c.named {
			e.Evidence += fmt.Sprintf(", fact %d", ids[n])
		}
		if err := m.assets.RecordCoverage(id, e); err != nil {
			t.Fatal(err)
		}
		want[e.Surface] = c.check
	}
	if _, err := m.pg.Exec(`UPDATE coverage_ledger_history SET recorded_at=now()-interval '1 minute' WHERE task_id=$1`, id); err != nil {
		t.Fatal(err)
	}
	list, _, err := m.pg.CoverageUpdates(t.Context(), start, 500)
	if err != nil || len(list) != len(want) {
		t.Fatalf("%d rows: %v", len(list), err)
	}
	for _, u := range list {
		if u.Check != want[u.Surface] {
			t.Errorf("%s: %q, want %q", u.Surface, u.Check, want[u.Surface])
		}
	}
}
