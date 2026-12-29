package agent

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// TestTaskScopeLabelIsHonest pins the task_scope wording while the RoE is not
// back: the tool text and the goals tail call it coverage scope, not enforced, and
// no longer claim an authorization boundary.
func TestTaskScopeLabelIsHonest(t *testing.T) {
	t.Parallel()
	texts := map[string]string{
		"add_task_scope": NewToolSet(nil, "").addTaskScope().Description(),
		"goalsScopeTail": goalsScopeTail,
	}
	for name, text := range texts {
		if !strings.Contains(text, taskScopeLabel) {
			t.Errorf("%s lacks %q", name, taskScopeLabel)
		}
		if strings.Contains(text, "authorization boundary") {
			t.Errorf("%s still claims an authorization boundary", name)
		}
	}
}

// TestAutoScopeOutsideDeclaredRootExcluded: a worker inserts one host under the
// declared root and one host outside it. Both get an auto scope row and an intent
// anchor, but only the host under the declared root enters the coverage
// denominator and list_untested_assets.
func TestAutoScopeOutsideDeclaredRootExcluded(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })

	stamp := time.Now().UnixNano()
	declared := fmt.Sprintf("app.f8-%d.invalid", stamp)
	inside := "v1." + declared
	outsideRoot := fmt.Sprintf("f8-planted-%d.invalid", stamp)
	outside := "x." + outsideRoot

	task, err := d.CreateTask("auto scope hygiene", "test "+declared, nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	assets := d.Assets()
	t.Cleanup(func() {
		_ = d.DeleteTask(task.ID)
		_, _ = d.Exec(`DELETE FROM assets WHERE domain IN ($1,$2,$3) OR root_domain IN ($4,$5)`,
			declared, inside, outside, fmt.Sprintf("f8-%d.invalid", stamp), outsideRoot)
	})
	// The goal target, as the goal decomposer registers it through add_task_scope.
	if _, err := assets.AddAgentScope(task.ID, "subdomain", declared, "goal target", "agent"); err != nil {
		t.Fatal(err)
	}
	store := d.Exploration(task.ExplorationID)
	intentID, err := store.AddNode(db.KindIntent, map[string]any{"summary": "recon"}, 0, "open", "planner", nil)
	if err != nil {
		t.Fatal(err)
	}

	worker := NewToolSet(store, "worker")
	worker.SetTaskID(task.ID)
	worker.SetAssetStore(assets, d.Companies())
	worker.SetOwnerNode(intentID)
	out := callInsertAssets(t, worker, map[string]any{"assets": []any{
		map[string]any{"type": "subdomain", "domain": inside},
		map[string]any{"type": "subdomain", "domain": outside},
	}})
	if errs, _ := out["errors"].([]any); len(errs) > 0 {
		t.Fatalf("insert_assets errors: %v", errs)
	}
	scope, err := assets.ListTaskScope(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	autoRows := map[string]bool{}
	for _, row := range scope {
		if row.Source == "auto" {
			autoRows[row.Domain] = true
		}
	}
	if !autoRows[inside] || !autoRows[outside] {
		t.Fatalf("both hosts should be auto-scoped: %+v", scope)
	}

	planner := NewToolSet(store, "planner")
	planner.SetTaskID(task.ID)
	planner.SetAssetStore(assets, d.Companies())
	coverage, ok := planner.graphOverviewData()["coverage"].(map[string]any)
	if !ok {
		t.Fatal("coverage block missing from graph overview")
	}
	if got := coverage["denominator"]; got != 1 {
		t.Fatalf("coverage denominator = %v, want 1 (only %s)", got, inside)
	}
	untested := fmt.Sprint(callReadJSON(t, planner.listUntestedAssets(), `{"page":1,"page_size":50}`))
	if !strings.Contains(untested, inside) {
		t.Fatalf("host under the declared root missing from list_untested_assets: %s", untested)
	}
	if strings.Contains(untested, outsideRoot) {
		t.Fatalf("host outside the declared root listed as untested: %s", untested)
	}
}

// TestAutoScopeReasonNamesAssetAndIntent pins the wording of the reason stored on
// an auto scope row: the asset behind it and, when known, the worker intent.
func TestAutoScopeReasonNamesAssetAndIntent(t *testing.T) {
	t.Parallel()
	cases := []struct{ got, want string }{
		{insertAssetsScopeReason("endpoint", 192, 57), "endpoint asset #192 registered via insert_assets by worker intent #57"},
		{insertAssetsScopeReason("subdomain", 195, 0), "subdomain asset #195 registered by the agent via insert_assets"},
		{intentTargetScopeReason("service", 12, 57), "service asset #12 targeted by worker intent #57"},
		{intentTargetScopeReason("ip", 0, 0), "ip asset targeted by a worker intent"},
		{intentTargetScopeReason("", 0, 0), "unknown asset targeted by a worker intent"},
	}
	for _, c := range cases {
		if c.got != c.want {
			t.Errorf("reason = %q, want %q", c.got, c.want)
		}
	}
}

// TestAutoScopeRowRecordsItsOrigin: an auto scope row is written by a
// registration or an intent target, and its source names neither the asset nor
// the intent, so its reason is the row's only record of what produced it
// (#1583). A worker registers an endpoint on a host nobody declared, and the
// host's auto row names that endpoint and the worker's intent. A planner
// registration and an intent target name theirs, and a row that already exists
// keeps the reason of its first writer.
func TestAutoScopeRowRecordsItsOrigin(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })

	root := fmt.Sprintf("f1583-%d.invalid", time.Now().UnixNano())
	workerHost := "subdomain." + root
	plannerHost := "planner." + root
	targetHost := "target." + root

	task, err := d.CreateTask("auto scope origin", "test "+root, nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	assets := d.Assets()
	t.Cleanup(func() {
		_ = d.DeleteTask(task.ID)
		_, _ = d.Exec(`DELETE FROM assets WHERE domain LIKE $1 OR root_domain LIKE $1`, "%"+root)
	})
	store := d.Exploration(task.ExplorationID)
	intentID, err := store.AddNode(db.KindIntent, map[string]any{"summary": "recon"}, 0, "open", "planner", nil)
	if err != nil {
		t.Fatal(err)
	}

	worker := NewToolSet(store, "worker")
	worker.SetTaskID(task.ID)
	worker.SetAssetStore(assets, d.Companies())
	worker.SetOwnerNode(intentID)
	endpointID := insertedAssetID(t, callInsertAssets(t, worker, map[string]any{"assets": []any{
		map[string]any{"type": "endpoint", "url": "https://" + workerHost + "/login", "method": "GET"},
	}}))

	planner := NewToolSet(store, "planner")
	planner.SetTaskID(task.ID)
	planner.SetAssetStore(assets, d.Companies())
	subdomainID := insertedAssetID(t, callInsertAssets(t, planner, map[string]any{"assets": []any{
		map[string]any{"type": "subdomain", "domain": plannerHost},
	}}))

	// An intent targets one asset with no scope row yet and the worker's endpoint,
	// whose host is already auto-scoped: that row keeps its first reason.
	targetID, err := assets.UpsertSubdomain(db.UpsertSubdomainReq{Domain: targetHost, TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	targets, err := assets.GetByIDs([]int64{targetID, endpointID})
	if err != nil || len(targets) != 2 {
		t.Fatalf("intent target assets = %d (err=%v), want 2", len(targets), err)
	}
	writeIntentAutoScope(assets, task.ID, intentID, targets, true)

	scope, err := assets.ListTaskScope(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, row := range scope {
		if row.Source == "auto" {
			got[row.Domain] = row.Reason
		}
	}
	want := map[string]string{
		workerHost:  fmt.Sprintf("endpoint asset #%d registered via insert_assets by worker intent #%d", endpointID, intentID),
		plannerHost: fmt.Sprintf("subdomain asset #%d registered by the agent via insert_assets", subdomainID),
		targetHost:  fmt.Sprintf("subdomain asset #%d targeted by worker intent #%d", targetID, intentID),
	}
	if len(got) != len(want) {
		t.Fatalf("auto scope rows = %v, want %v", got, want)
	}
	for host, reason := range want {
		if got[host] != reason {
			t.Errorf("auto scope reason for %s = %q, want %q", host, got[host], reason)
		}
	}
}

// insertedAssetID returns the asset id insert_assets reported for its only item.
func insertedAssetID(t *testing.T, out map[string]any) int64 {
	t.Helper()
	if errs, _ := out["errors"].([]any); len(errs) > 0 {
		t.Fatalf("insert_assets errors: %v", errs)
	}
	results, _ := out["results"].([]any)
	if len(results) != 1 {
		t.Fatalf("insert_assets results = %v, want one", out["results"])
	}
	row, _ := results[0].(map[string]any)
	id, _ := row["id"].(float64)
	if id <= 0 {
		t.Fatalf("insert_assets returned no asset id: %v", results[0])
	}
	return int64(id)
}
