package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/evidence"
	"github.com/Autumn-27/artex/traffic"
)

type decoyRecorder struct {
	suspected map[string]string
	err       error
	asked     []string
	task      int64
}

func (*decoyRecorder) Record(context.Context, db.RecordFindingInput, []db.TrafficRef) (*db.RecordedFinding, error) {
	return nil, errors.New("not used")
}

func (r *decoyRecorder) SuspectedDecoys(_ context.Context, taskID int64, ids []string) (map[string]string, error) {
	r.task, r.asked = taskID, ids
	return r.suspected, r.err
}

func TestFindingOnDecoysOnly(t *testing.T) {
	t.Parallel()
	ref := func(id, role string) db.TrafficRef { return db.TrafficRef{TrafficID: id, Role: role} }
	for _, tc := range []struct {
		name  string
		refs  []db.TrafficRef
		err   error
		asked string
		want  string
	}{
		{"every proof", []db.TrafficRef{ref("d1", "proof"), ref("d2", "verification")}, nil, "[d1 d2]", "(fake env; fake api)"},
		{"same reason once", []db.TrafficRef{ref("d1", "proof"), ref("d3", "proof")}, nil, "[d1 d3]", "(fake env)"},
		{"a real control does not help", []db.TrafficRef{ref("d1", "proof"), ref("ok", "baseline")}, nil, "[d1]", "(fake env)"},
		{"nor does a supporting page", []db.TrafficRef{ref("d1", "proof"), ref("ok", "supporting")}, nil, "[d1]", "(fake env)"},
		{"supporting only", []db.TrafficRef{ref("d1", "supporting"), ref("ok", "baseline")}, nil, "[d1]", "(fake env)"},
		{"one proof elsewhere", []db.TrafficRef{ref("d1", "proof"), ref("ok", "proof")}, nil, "[d1 ok]", ""},
		{"baseline only", []db.TrafficRef{ref("d1", "baseline")}, nil, "[]", ""},
		{"no traffic", nil, nil, "[]", ""},
		{"lookup fails", []db.TrafficRef{ref("d1", "proof")}, errors.New("down"), "[d1]", ""},
	} {
		rec := &decoyRecorder{suspected: map[string]string{"d1": "fake env", "d2": "fake api", "d3": "fake env"}, err: tc.err}
		ts := &ToolSet{taskID: 9, findingRecorder: rec}
		got := ts.checkFindingDecoys(context.Background(), "x", tc.refs)
		if (tc.want == "") != (got == "") || !strings.Contains(got, tc.want) || fmt.Sprint(rec.asked) != tc.asked {
			t.Errorf("%s: %q, asked %v", tc.name, got, rec.asked)
		}
		if got != "" && (rec.task != 9 || !strings.Contains(got, "cannot close a goal") || !strings.Contains(got, "out-of-band")) {
			t.Errorf("%s: task %d, %q", tc.name, rec.task, got)
		}
	}
	if got := (&ToolSet{}).checkFindingDecoys(context.Background(), "x", []db.TrafficRef{ref("d1", "proof")}); got != "" {
		t.Errorf("no recorder: %q", got)
	}
}

func TestDecoyGoalRefusal(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	rec := &decoyRecorder{suspected: map[string]string{"d1": "fake env", "d2": "fake api"}}
	ts := &ToolSet{taskID: 9, findingRecorder: rec}
	if got := ts.decoyGoalRefusal(ctx, 3, 4, []string{"d1", "d2"}); !strings.HasPrefix(got, "prove_goal refused: all the proof bound to finding 4") || !strings.Contains(got, "(fake env; fake api)") || !strings.Contains(got, "Goal 3 stays open") || !strings.Contains(got, "PATCH /api/exploration/findings/{id}/traffic/{binding_id}") || rec.task != 9 {
		t.Errorf("decoys only: %q", got)
	}
	if got := ts.decoyGoalRefusal(ctx, 3, 4, []string{"d1", "ok"}); got != "" {
		t.Errorf("one proof elsewhere: %q", got)
	}
	if got := ts.decoyGoalRefusal(ctx, 3, 4, nil); got != "" {
		t.Errorf("no traffic: %q", got)
	}
	rec.err = errors.New("down")
	if got := ts.decoyGoalRefusal(ctx, 3, 4, []string{"ok"}); !strings.Contains(got, "fail-closed") || !strings.Contains(got, "down") {
		t.Errorf("lookup fails: %q", got)
	}
	if got := (&ToolSet{}).decoyGoalRefusal(ctx, 3, 4, []string{"d1"}); got != "" {
		t.Errorf("no recorder: %q", got)
	}
}

type duplicateBinderStub struct {
	decoyRecorder
	bindings []db.FindingTrafficBinding
}

func (s *duplicateBinderStub) BindForTask(_ context.Context, _, findingID int64, _ []db.TrafficRef) (*db.FindingTraffic, error) {
	return &db.FindingTraffic{FindingID: findingID, Bindings: s.bindings}, nil
}

func TestBindDuplicateTrafficReportsUnchangedRole(t *testing.T) {
	t.Parallel()
	stub := &duplicateBinderStub{
		bindings: []db.FindingTrafficBinding{
			{ID: 1, Role: "supporting", Snapshot: db.TrafficEvidenceSnapshot{SourceTrafficID: "tx-clean"}},
		},
	}
	ts := &ToolSet{taskID: 7, findingRecorder: stub}
	res := map[string]any{}
	ts.bindDuplicateTraffic(context.Background(), res, 42, 0, "summary", []db.TrafficRef{{TrafficID: "tx-clean", Role: "proof"}}, "", "")

	raw, _ := json.Marshal(res)
	out := string(raw)
	if !strings.Contains(out, `"existing_role":"supporting"`) || !strings.Contains(out, `"requested_role":"proof"`) ||
		!strings.Contains(out, "role was not changed") || !strings.Contains(out, "PATCH /api/exploration/findings/{id}/traffic/{binding_id}") {
		t.Fatalf("duplicate bind response did not report unchanged role: %s", out)
	}
}

// The whole way: a finding on a decoy is kept with the doubt on record and
// closes no goal until a proof from the application is bound to it.
func TestDecoyFindingDoesNotCloseGoalPG(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	ensureTestSecrets(t, d)
	task, err := d.CreateTask("decoy evidence", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = d.DeleteFindingsByTask(task.ID)
		_ = d.DeleteTask(task.ID)
	}()
	previous := FindingTrafficBindingEnabled()
	SetFindingTrafficBindingEnabled(func() bool { return true })
	t.Cleanup(func() { SetFindingTrafficBindingEnabled(previous) })
	tr, err := openTestTraffic(t, t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	record := func(path, headers, body string) string {
		t.Helper()
		id, err := tr.RecordWireExchange(traffic.WireExchange{TaskID: strconv.FormatInt(task.ID, 10), Method: http.MethodGet, URL: "https://decoy.example.test" + path,
			RequestHead: []byte("GET " + path + " HTTP/1.1\r\nHost: decoy.example.test\r\n\r\n"), ResponseHead: []byte("HTTP/1.1 200 OK\r\n" + headers + "\r\n"), ResponseBody: []byte(body)})
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	const app = "Content-Type: text/html\r\nServer: Apache\r\nX-Powered-By: PHP\r\n"
	record("/", app, `<a href="/a">a</a><a href="/b">b</a><a href="/c">c</a><a href="/d">d</a>`)
	for _, p := range []string{"/b", "/c", "/d"} {
		record(p, app, "<p>"+p+"</p>")
	}
	page := record("/a", app, "<p>uid=0(root)</p>")
	decoy := record("/api/v1/storage/export", "Content-Type: application/json\r\n", `{"password":"hunter2"}`)

	store := d.Exploration(task.ExplorationID)
	asset := seedFindingAsset(t, d, task, "https://decoy.example.test/api")
	goal := addGuardNode(t, store, db.KindGoal, map[string]any{"text": "review the storage API"}, "open")
	rec := evidence.New(d, tr, t.TempDir())
	ts := NewToolSet(store, "planner")
	ts.SetTaskID(task.ID)
	ts.SetAssetStore(d.Assets(), d.Companies())
	ts.SetFindingRecorder(rec)
	ts.SetTrafficProofChecker(rec.TrafficExists)
	report := func(id string) string {
		t.Helper()
		res := callGuardTool(t, ts.addFinding(), fmt.Sprintf(`{"vulnclass":"information_disclosure","name":"Storage export","severity":"high","summary":"GET https://decoy.example.test/api/v1/storage/export","asset_ids":[%d],"traffic_refs":[{"traffic_id":%q,"role":"proof"}]}`, asset, id))
		if res.IsError {
			t.Fatal(res.Flatten())
		}
		return res.Flatten()
	}
	out := report(decoy)
	var saved db.RecordedFinding
	if err := json.Unmarshal([]byte(strings.SplitN(out, "\n", 2)[1]), &saved); err != nil {
		t.Fatal(err)
	}
	f, err := d.GetFinding(saved.FindingID)
	if err != nil || !strings.Contains(out, `"decoy_check":"every exchange cited as proof`) || !strings.HasPrefix(f.Counterevidence, "Decoy check: every exchange") || f.Severity != "high" {
		t.Fatalf("report on a decoy: %s; stored %+v, %v", out, f, err)
	}
	prove := func() (bool, string) {
		res := callGuardTool(t, ts.proveGoal(), fmt.Sprintf(`{"goal_id":%d,"evidence_id":%d,"reason":"x"}`, goal, saved.NodeID))
		return !res.IsError, res.Flatten()
	}
	if ok, msg := prove(); ok || !strings.Contains(msg, "suspected to be a decoy") || nodeState(t, store, goal) != "open" {
		t.Fatalf("a decoy closed the goal: %s", msg)
	}
	// A page of the application bound as proof is the corroboration asked for.
	if out = report(page); !strings.Contains(out, `"bound_to_existing_finding"`) || strings.Contains(out, "decoy_check") {
		t.Fatalf("second report: %s", out)
	}
	if ok, msg := prove(); !ok || nodeState(t, store, goal) != "met" {
		t.Fatalf("a proof from the application was refused: %s", msg)
	}

	// Changing the clean proof to supporting removes it from effective proof
	// selection while the decoy proof remains, so the met goal must reopen.
	list, err := d.GetFindingTraffic(context.Background(), saved.FindingID)
	if err != nil {
		t.Fatal(err)
	}
	var cleanBindingID int64
	for _, b := range list.Bindings {
		if b.Snapshot.SourceTrafficID == page {
			cleanBindingID = b.ID
			break
		}
	}
	if cleanBindingID == 0 {
		t.Fatalf("clean binding not found in %+v", list.Bindings)
	}
	supporting := "supporting"
	if err := d.EditFindingTraffic(context.Background(), saved.FindingID, cleanBindingID, list.Version, &supporting, nil, false, nil); err != nil {
		t.Fatalf("demote clean proof to supporting: %v", err)
	}
	if got := nodeState(t, store, goal); got != "open" {
		t.Fatalf("goal stayed %q after demoting clean proof to supporting while decoy proof remained", got)
	}

	// Re-promoting the clean binding back to proof allows prove_goal again;
	// then deleting it must also reopen the goal because only the decoy remains.
	list, err = d.GetFindingTraffic(context.Background(), saved.FindingID)
	if err != nil {
		t.Fatal(err)
	}
	proofRole := "proof"
	if err := d.EditFindingTraffic(context.Background(), saved.FindingID, cleanBindingID, list.Version, &proofRole, nil, false, nil); err != nil {
		t.Fatalf("re-promote clean binding to proof: %v", err)
	}
	if ok, msg := prove(); !ok || nodeState(t, store, goal) != "met" {
		t.Fatalf("re-proving with clean proof failed: %s", msg)
	}
	list, err = d.GetFindingTraffic(context.Background(), saved.FindingID)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.EditFindingTraffic(context.Background(), saved.FindingID, cleanBindingID, list.Version, nil, nil, true, nil); err != nil {
		t.Fatalf("remove clean proof binding: %v", err)
	}
	if got := nodeState(t, store, goal); got != "open" {
		t.Fatalf("goal stayed %q after deleting clean proof binding while only decoy proof remained", got)
	}

	// Filtered explicit proof (wrong host) must not fall back to a matching supporting binding.
	otherHost := func(path, headers, body string) string {
		t.Helper()
		id, err := tr.RecordWireExchange(traffic.WireExchange{TaskID: strconv.FormatInt(task.ID, 10), Method: http.MethodGet, URL: "https://other.example.test" + path,
			RequestHead: []byte("GET " + path + " HTTP/1.1\r\nHost: other.example.test\r\n\r\n"), ResponseHead: []byte("HTTP/1.1 200 OK\r\n" + headers + "\r\n"), ResponseBody: []byte(body)})
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	foreignProof := otherHost("/.env", "Content-Type: text/plain\r\n", "SECRET=1")
	res := callGuardTool(t, ts.addFinding(), fmt.Sprintf(`{"vulnclass":"xss","name":"Separate finding","severity":"high","summary":"GET https://decoy.example.test/a","asset_ids":[%d],"force_register":true,"traffic_refs":[{"traffic_id":%q,"role":"proof"},{"traffic_id":%q,"role":"supporting"}]}`, asset, foreignProof, page))
	if res.IsError {
		t.Fatal(res.Flatten())
	}
	var saved2 db.RecordedFinding
	if err := json.Unmarshal([]byte(strings.SplitN(res.Flatten(), "\n", 2)[1]), &saved2); err != nil {
		t.Fatal(err)
	}
	resProve := callGuardTool(t, ts.proveGoal(), fmt.Sprintf(`{"goal_id":%d,"evidence_id":%d,"reason":"x"}`, goal, saved2.NodeID))
	if !resProve.IsError || nodeState(t, store, goal) != "open" {
		t.Fatalf("filtered explicit proof fell back to supporting traffic and closed goal: %s", resProve.Flatten())
	}

	// A goal met on a clean supporting binding must reopen when an operator or
	// duplicate bind appends an explicit proof binding that fails host or decoy checks.
	res3 := callGuardTool(t, ts.addFinding(), fmt.Sprintf(`{"vulnclass":"xss","name":"Supporting-only finding","severity":"high","summary":"GET https://decoy.example.test/a","asset_ids":[%d],"force_register":true,"traffic_refs":[{"traffic_id":%q,"role":"supporting"}]}`, asset, page))
	if res3.IsError {
		t.Fatal(res3.Flatten())
	}
	var saved3 db.RecordedFinding
	if err := json.Unmarshal([]byte(strings.SplitN(res3.Flatten(), "\n", 2)[1]), &saved3); err != nil {
		t.Fatal(err)
	}
	resProve3 := callGuardTool(t, ts.proveGoal(), fmt.Sprintf(`{"goal_id":%d,"evidence_id":%d,"reason":"x"}`, goal, saved3.NodeID))
	if resProve3.IsError || nodeState(t, store, goal) != "met" {
		t.Fatalf("clean supporting finding did not close goal: %s", resProve3.Flatten())
	}
	if _, err := rec.BindAllowUnowned(context.Background(), saved3.FindingID, []db.TrafficRef{{TrafficID: foreignProof, Role: "proof"}}); err != nil {
		t.Fatalf("BindAllowUnowned(foreign proof): %v", err)
	}
	if got := nodeState(t, store, goal); got != "open" {
		t.Fatalf("goal stayed %q after appending wrong-host explicit proof displaced supporting proof", got)
	}
}
