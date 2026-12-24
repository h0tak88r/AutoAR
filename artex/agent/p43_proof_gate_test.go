package agent

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestProveGoalFindingProofGatePG(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	ensureTestSecrets(t, d)
	task, err := d.CreateTaskWithOptions("p43-proof-gate", "verify server-side finding proof gate", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	assetID, err := d.Assets().UpsertHTTPService(db.UpsertHTTPServiceReq{
		URL:    "https://app.p43-proof.example.test/login",
		TaskID: task.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = d.DeleteTask(task.ID)
		_, _ = d.Exec(`DELETE FROM assets WHERE id=$1 OR domain LIKE '%p43-proof.example.test'`, assetID)
	})

	store := d.Exploration(task.ExplorationID)
	goalHTTP := addGuardNode(t, store, db.KindGoal, map[string]any{"text": "prove auth bypass on app.p43-proof.example.test"}, "open")
	goalTCP := addGuardNode(t, store, db.KindGoal, map[string]any{"text": "verify non-HTTP TCP service"}, "open")

	// Planner toolset has both report_finding and prove_goal in PlannerTools().
	planner := NewToolSet(store, "planner")
	planner.SetTaskID(task.ID)
	planner.SetAssetStore(d.Assets(), d.Companies())

	// 1. Planner reports a finding without traffic: saved & visible, but cannot close goalHTTP.
	repIn, _ := json.Marshal(map[string]any{
		"vulnclass": "auth_bypass",
		"name":      "Planted finding without traffic",
		"severity":  "high",
		"summary":   "target page claimed auth bypass",
		"asset_ids": []int64{assetID},
	})
	repRes := callGuardTool(t, planner.addFinding(), string(repIn))
	if repRes.IsError {
		t.Fatalf("report_finding failed: %s", repRes.Flatten())
	}
	lines := strings.SplitN(repRes.Flatten(), "\n", 2)
	var rec struct {
		FindingID int64 `json:"finding_id,string"`
		NodeID    int64 `json:"finding_node_id,string"`
	}
	if err := json.Unmarshal([]byte(lines[1]), &rec); err != nil {
		t.Fatalf("parse report_finding JSON: %v (%s)", err, repRes.Flatten())
	}
	if rec.FindingID <= 0 || rec.NodeID <= 0 {
		t.Fatalf("unexpected finding ids: %+v", rec)
	}

	prove := func(goalID, evID int64) (bool, string) {
		in, _ := json.Marshal(map[string]any{"goal_id": goalID, "evidence_id": evID, "reason": "test"})
		res := callGuardTool(t, planner.proveGoal(), string(in))
		return res.IsError, res.Flatten()
	}

	if isErr, msg := prove(goalHTTP, rec.NodeID); !isErr || !strings.Contains(msg, "no bound traffic_ref") {
		t.Fatalf("unbound finding must be refused: isErr=%v msg=%q", isErr, msg)
	}
	if st := nodeState(t, store, goalHTTP); st != "open" || planner.GoalMet {
		t.Fatalf("goalHTTP should stay open and GoalMet=false, got state=%q GoalMet=%v", st, planner.GoalMet)
	}

	// 2. Bind traffic from an unrelated host: still refused because host does not match asset.
	err = d.WithEvidenceTx(context.Background(), func(tx *sql.Tx) error {
		return db.AddFindingTrafficTx(tx, rec.FindingID, []db.PreparedTrafficEvidence{{
			Ref:      db.TrafficRef{TrafficID: "ex-wrong-host", Role: "proof", Note: "wrong host"},
			Snapshot: seedTestTrafficSnapshot("ex-wrong-host", "https://other.unrelated.test/login", "rh-wrong", "sh-wrong"),
		}})
	})
	if err != nil {
		t.Fatal(err)
	}
	// The exchange is in the capture, so only the host mismatch refuses it.
	planner.SetTrafficProofChecker(func(_ context.Context, tid string) (bool, error) {
		return tid == "ex-wrong-host", nil
	})
	if isErr, msg := prove(goalHTTP, rec.NodeID); !isErr || !strings.Contains(msg, "does not match any asset") {
		t.Fatalf("wrong-host finding must be refused: isErr=%v msg=%q", isErr, msg)
	}

	// 3. Fail-closed when traffic capture verification errors.
	planner.SetTrafficProofChecker(func(context.Context, string) (bool, error) {
		return false, errors.New("capture index unavailable")
	})
	if isErr, msg := prove(goalHTTP, rec.NodeID); !isErr || !strings.Contains(msg, "fail-closed") {
		t.Fatalf("lookup error must fail closed: isErr=%v msg=%q", isErr, msg)
	}

	// 4. Late bind_finding_traffic with real captured exchange matching asset host -> closes goalHTTP.
	captured := map[string]bool{"ex-real-match": true}
	planner.SetTrafficProofChecker(func(_ context.Context, tid string) (bool, error) {
		return captured[tid], nil
	})
	err = d.WithEvidenceTx(context.Background(), func(tx *sql.Tx) error {
		return db.AddFindingTrafficTx(tx, rec.FindingID, []db.PreparedTrafficEvidence{{
			Ref:      db.TrafficRef{TrafficID: "ex-real-match", Role: "proof", Note: "matching host"},
			Snapshot: seedTestTrafficSnapshot("ex-real-match", "https://app.p43-proof.example.test/admin", "rh-ok", "sh-ok"),
		}})
	})
	if err != nil {
		t.Fatal(err)
	}
	if isErr, msg := prove(goalHTTP, rec.NodeID); isErr || nodeState(t, store, goalHTTP) != "met" {
		t.Fatalf("verified bound finding should close goalHTTP: isErr=%v state=%q msg=%q", isErr, nodeState(t, store, goalHTTP), msg)
	}

	// 5. Non-HTTP goal closes via a task-scoped observed tool_output fact tied to recorded tool_result activity.
	tcpIntent := addGuardNode(t, store, db.KindIntent, map[string]any{"text": "probe redis tcp 6379"}, "running")
	tcpStep, err := store.AppendActivity(db.Activity{NodeID: &tcpIntent, Worker: "worker-1", Kind: "tool_result", Tool: "Bash", Detail: "6379/tcp open redis redis_version:7.2.4"})
	if err != nil {
		t.Fatal(err)
	}
	nonHTTPFact := addGuardNode(t, store, db.KindFact, map[string]any{
		"summary":                "nmap confirmed port 6379 open with unauthenticated Redis INFO",
		"evidence":               "6379/tcp open redis redis_version:7.2.4",
		"source":                 "tool_output",
		"confidence":             "observed",
		"provenance":             factProvenanceRecorded,
		"provenance_activity_id": tcpStep,
	}, "confirmed")
	if isErr, msg := prove(goalTCP, nonHTTPFact); isErr || nodeState(t, store, goalTCP) != "met" || !planner.GoalMet {
		t.Fatalf("non-HTTP observed tool_output fact should close goalTCP and task: isErr=%v state=%q GoalMet=%v msg=%q",
			isErr, nodeState(t, store, goalTCP), planner.GoalMet, msg)
	}
}

// A baseline binding is the normal control exchange. It is bound evidence,
// but it must not prove a finding on its own: the control showing ordinary
// behaviour says nothing about the claimed vulnerability. A proof-bearing
// binding on the same finding proves it, and the baseline exchange is not
// reported among the matched proof traffic.
func TestProveGoalBaselineTrafficDoesNotProvePG(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	ensureTestSecrets(t, d)
	task, err := d.CreateTaskWithOptions("p43-proof-role", "verify baseline traffic cannot prove a finding", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	assetID, err := d.Assets().UpsertHTTPService(db.UpsertHTTPServiceReq{
		URL:    "https://app.p43-role.example.test/login",
		TaskID: task.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = d.DeleteTask(task.ID)
		_, _ = d.Exec(`DELETE FROM assets WHERE id=$1 OR domain LIKE '%p43-role.example.test'`, assetID)
	})

	store := d.Exploration(task.ExplorationID)
	goal := addGuardNode(t, store, db.KindGoal, map[string]any{"text": "prove the finding on app.p43-role.example.test"}, "open")

	planner := NewToolSet(store, "planner")
	planner.SetTaskID(task.ID)
	planner.SetAssetStore(d.Assets(), d.Companies())
	planner.SetTrafficProofChecker(func(_ context.Context, tid string) (bool, error) {
		return tid == "ex-role-baseline" || tid == "ex-role-supporting", nil
	})

	repIn, _ := json.Marshal(map[string]any{
		"vulnclass": "auth_bypass",
		"name":      "Finding with only a control exchange bound",
		"severity":  "high",
		"summary":   "claimed auth bypass",
		"asset_ids": []int64{assetID},
	})
	repRes := callGuardTool(t, planner.addFinding(), string(repIn))
	if repRes.IsError {
		t.Fatalf("report_finding failed: %s", repRes.Flatten())
	}
	lines := strings.SplitN(repRes.Flatten(), "\n", 2)
	var rec struct {
		FindingID int64 `json:"finding_id,string"`
		NodeID    int64 `json:"finding_node_id,string"`
	}
	if err := json.Unmarshal([]byte(lines[1]), &rec); err != nil {
		t.Fatalf("parse report_finding JSON: %v (%s)", err, repRes.Flatten())
	}

	bind := func(trafficID, role, rawURL string) {
		t.Helper()
		err := d.WithEvidenceTx(context.Background(), func(tx *sql.Tx) error {
			return db.AddFindingTrafficTx(tx, rec.FindingID, []db.PreparedTrafficEvidence{{
				Ref:      db.TrafficRef{TrafficID: trafficID, Role: role},
				Snapshot: seedTestTrafficSnapshot(trafficID, rawURL, "rh-"+trafficID, "sh-"+trafficID),
			}})
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	prove := func() (bool, string) {
		in, _ := json.Marshal(map[string]any{"goal_id": goal, "evidence_id": rec.NodeID, "reason": "test"})
		res := callGuardTool(t, planner.proveGoal(), string(in))
		return res.IsError, res.Flatten()
	}

	// Only the normal control exchange is bound, on the matching host and
	// present in the capture. That still does not prove the finding.
	bind("ex-role-baseline", "baseline", "https://app.p43-role.example.test/login")
	check, err := store.VerifyFindingProofForNode(context.Background(), rec.NodeID, planner.trafficProofChecker)
	if err != nil {
		t.Fatal(err)
	}
	if check.Proven || len(check.MatchedTrafficIDs) != 0 || !strings.Contains(check.Reason, "baseline") {
		t.Fatalf("baseline-only finding must not prove: %+v", check)
	}
	if isErr, msg := prove(); !isErr || !strings.Contains(msg, "baseline") {
		t.Fatalf("prove_goal must refuse a baseline-only finding: isErr=%v msg=%q", isErr, msg)
	}
	if st := nodeState(t, store, goal); st != "open" || planner.GoalMet {
		t.Fatalf("goal should stay open and GoalMet=false, got state=%q GoalMet=%v", st, planner.GoalMet)
	}

	// A proof-bearing binding proves the finding. The baseline exchange is
	// not cited as matched proof traffic.
	bind("ex-role-supporting", "supporting", "https://app.p43-role.example.test/admin")
	check, err = store.VerifyFindingProofForNode(context.Background(), rec.NodeID, planner.trafficProofChecker)
	if err != nil {
		t.Fatal(err)
	}
	if !check.Proven || len(check.MatchedTrafficIDs) != 1 || check.MatchedTrafficIDs[0] != "ex-role-supporting" {
		t.Fatalf("supporting binding should prove without citing the baseline: %+v", check)
	}
	if isErr, msg := prove(); isErr || nodeState(t, store, goal) != "met" {
		t.Fatalf("proof-bearing finding should close the goal: isErr=%v state=%q msg=%q", isErr, nodeState(t, store, goal), msg)
	}
}

func TestScopeExpansionClassificationPG(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	ensureTestSecrets(t, d)
	task, err := d.CreateTaskWithOptions("p43-scope-expand", "test scope expansion logging", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })

	store := d.Exploration(task.ExplorationID)
	tsx := NewToolSet(store, "planner")
	tsx.SetTaskID(task.ID)
	tsx.SetAssetStore(d.Assets(), d.Companies())

	callScope := func(kind, value, reason string) map[string]any {
		t.Helper()
		in, _ := json.Marshal(map[string]any{"kind": kind, "value": value, "reason": reason})
		res := callGuardTool(t, tsx.addTaskScope(), string(in))
		if res.IsError {
			t.Fatalf("add_task_scope(%s, %s) failed: %s", kind, value, res.Flatten())
		}
		var out map[string]any
		if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
			t.Fatalf("unmarshal add_task_scope: %v", err)
		}
		added, _ := out["added"].([]any)
		if len(added) != 1 {
			t.Fatalf("expected 1 added scope row, got %+v", out)
		}
		return added[0].(map[string]any)
	}

	// Initial declared scope: not an expansion.
	r1 := callScope("root_domain", "p43-scope.example.test", "operator goal target")
	if r1["expanded"] != false {
		t.Fatalf("initial root_domain should have expanded=false, got %+v", r1)
	}
	r2 := callScope("cidr", "10.43.0.0/16", "operator CIDR")
	// Note: adding a second unrelated root CIDR after an initial root_domain IS an expansion.
	if r2["expanded"] != true {
		t.Fatalf("new CIDR outside root_domain should be recorded as expanded=true, got %+v", r2)
	}

	// Covered by existing root_domain / CIDR: automatic, expanded=false.
	r3 := callScope("subdomain", "api.p43-scope.example.test", "subdomain under declared root")
	if r3["expanded"] != false {
		t.Fatalf("subdomain under root_domain should have expanded=false, got %+v", r3)
	}
	r4 := callScope("ip", "10.43.1.9", "host inside declared CIDR")
	if r4["expanded"] != false {
		t.Fatalf("IP inside declared CIDR should have expanded=false, got %+v", r4)
	}

	// Out-of-scope expansion: allowed without approval, recorded with source, reason, and expanded=true.
	r5 := callScope("root_domain", "external.other.test", "SSO redirect target")
	if r5["expanded"] != true || r5["source"] != "agent" || r5["reason"] != "SSO redirect target" {
		t.Fatalf("out-of-scope addition should record expansion metadata, got %+v", r5)
	}

	rows, err := d.Assets().ListTaskScope(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	foundExpanded := false
	for _, row := range rows {
		if row.Domain == "other.test" {
			foundExpanded = row.Expanded && row.Source == "agent" && row.Reason == "SSO redirect target"
		}
	}
	if !foundExpanded {
		t.Fatalf("ListTaskScope did not persist expanded=true + source + reason for external.other.test: %+v", rows)
	}
	_ = strconv.Itoa(0)
}

// The proof check and the goal write must be fenced by the evidence version
// that passed verification. If an editor corrects the sole qualifying
// binding to baseline after the verification read but before the goal
// write, prove_goal must refuse and leave the goal open instead of marking
// it met on evidence that no longer qualifies.
func TestProveGoalEvidenceVersionFencePG(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	ensureTestSecrets(t, d)
	task, err := d.CreateTaskWithOptions("p43-proof-fence", "verify goal write is fenced by evidence version", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	assetID, err := d.Assets().UpsertHTTPService(db.UpsertHTTPServiceReq{
		URL:    "https://app.p43-fence.example.test/login",
		TaskID: task.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = d.DeleteTask(task.ID)
		_, _ = d.Exec(`DELETE FROM assets WHERE id=$1 OR domain LIKE '%p43-fence.example.test'`, assetID)
	})

	store := d.Exploration(task.ExplorationID)
	goal := addGuardNode(t, store, db.KindGoal, map[string]any{"text": "prove the finding on app.p43-fence.example.test"}, "open")

	planner := NewToolSet(store, "planner")
	planner.SetTaskID(task.ID)
	planner.SetAssetStore(d.Assets(), d.Companies())

	repIn, _ := json.Marshal(map[string]any{
		"vulnclass": "auth_bypass",
		"name":      "Finding whose proof is corrected mid-verification",
		"severity":  "high",
		"summary":   "claimed auth bypass",
		"asset_ids": []int64{assetID},
	})
	repRes := callGuardTool(t, planner.addFinding(), string(repIn))
	if repRes.IsError {
		t.Fatalf("report_finding failed: %s", repRes.Flatten())
	}
	lines := strings.SplitN(repRes.Flatten(), "\n", 2)
	var rec struct {
		FindingID int64 `json:"finding_id,string"`
		NodeID    int64 `json:"finding_node_id,string"`
	}
	if err := json.Unmarshal([]byte(lines[1]), &rec); err != nil {
		t.Fatalf("parse report_finding JSON: %v (%s)", err, repRes.Flatten())
	}
	err = d.WithEvidenceTx(context.Background(), func(tx *sql.Tx) error {
		return db.AddFindingTrafficTx(tx, rec.FindingID, []db.PreparedTrafficEvidence{{
			Ref:      db.TrafficRef{TrafficID: "ex-fence-proof", Role: "proof"},
			Snapshot: seedTestTrafficSnapshot("ex-fence-proof", "https://app.p43-fence.example.test/admin", "rh-fence", "sh-fence"),
		}})
	})
	if err != nil {
		t.Fatal(err)
	}
	traffic, err := d.GetFindingTraffic(context.Background(), rec.FindingID)
	if err != nil || len(traffic.Bindings) != 1 {
		t.Fatalf("GetFindingTraffic: %+v err=%v", traffic, err)
	}
	bindingID := traffic.Bindings[0].ID

	// Simulate the editor landing between the verification read and the
	// goal write: the capture checker runs inside verification, after the
	// bindings (with the proof role) have been read.
	edited := false
	baseline := "baseline"
	planner.SetTrafficProofChecker(func(_ context.Context, tid string) (bool, error) {
		if tid == "ex-fence-proof" && !edited {
			edited = true
			current, err := d.GetFindingTraffic(context.Background(), rec.FindingID)
			if err != nil {
				return false, err
			}
			if err := d.EditFindingTraffic(context.Background(), rec.FindingID, bindingID, current.Version, &baseline, nil, false, nil); err != nil {
				return false, err
			}
		}
		return tid == "ex-fence-proof", nil
	})
	prove := func() (bool, string) {
		in, _ := json.Marshal(map[string]any{"goal_id": goal, "evidence_id": rec.NodeID, "reason": "test"})
		res := callGuardTool(t, planner.proveGoal(), string(in))
		return res.IsError, res.Flatten()
	}
	if isErr, msg := prove(); !isErr {
		t.Fatalf("prove_goal must refuse when the qualifying binding was corrected to baseline during verification: msg=%q", msg)
	}
	if st := nodeState(t, store, goal); st != "open" || planner.GoalMet {
		t.Fatalf("goal should stay open and GoalMet=false, got state=%q GoalMet=%v", st, planner.GoalMet)
	}

	// Restoring the proof role makes the same finding provable again: the
	// fence refuses the stale write, it does not poison the finding.
	current, err := d.GetFindingTraffic(context.Background(), rec.FindingID)
	if err != nil {
		t.Fatal(err)
	}
	proof := "proof"
	if err := d.EditFindingTraffic(context.Background(), rec.FindingID, bindingID, current.Version, &proof, nil, false, nil); err != nil {
		t.Fatal(err)
	}
	if isErr, msg := prove(); isErr || nodeState(t, store, goal) != "met" {
		t.Fatalf("restored proof binding should close the goal: isErr=%v state=%q msg=%q", isErr, nodeState(t, store, goal), msg)
	}

	// Correcting the sole proof-bearing binding to baseline after the goal
	// is met withdraws the evidence the goal rests on, so the goal reopens
	// instead of staying met on a control exchange.
	current, err = d.GetFindingTraffic(context.Background(), rec.FindingID)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.EditFindingTraffic(context.Background(), rec.FindingID, bindingID, current.Version, &baseline, nil, false, nil); err != nil {
		t.Fatal(err)
	}
	if st := nodeState(t, store, goal); st != "open" {
		t.Fatalf("goal should reopen when its sole proof binding is corrected to baseline, got state=%q", st)
	}
}
