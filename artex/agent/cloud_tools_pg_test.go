package agent

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

// The two tools as a worker calls them: with the store and the declared scope of a task, and
// what the planner sees of it.
func TestCloudToolsPG(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTaskWithOptions("cloud review", "exports of an account and a cluster", db.TaskCreateOptions{TaskMode: db.TaskModeCoverage, CoverageProfile: "web_api"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	if _, err := d.Assets().AddOperatorScope(task.ID, "root_domain", "corp.example", "declared root"); err != nil {
		t.Fatal(err)
	}
	ts := NewToolSet(d.Exploration(task.ExplorationID), "worker-1")
	ts.SetTaskID(task.ID)
	ts.SetAssetStore(d.Assets(), d.Companies())
	base := t.TempDir()
	ts.SetWorkBase(base)
	dir := filepath.Join(base, "tasks", strconv.FormatInt(task.ID, 10), "i1")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, text := range map[string]string{"account.json": cloudAccount, "caller.json": cloudCaller, "cluster.yaml": cloudCluster} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	call := func(tool actool.CoreTool, in map[string]any) string {
		t.Helper()
		raw, _ := json.Marshal(in)
		res, err := tool.Call(t.Context(), raw, &actool.ToolContext{WorkingDir: dir})
		if err != nil || res.IsError {
			t.Fatalf("%v: %s", err, res.Flatten())
		}
		return cloudBody(t, tool.Name(), res.Flatten())
	}
	rows := func(query string, args ...any) (out string) {
		t.Helper()
		if err := d.QueryRow(query, args...).Scan(&out); err != nil {
			t.Fatal(err)
		}
		return out
	}

	in := map[string]any{"cluster": "prod", "exports": cloudFilesOf("account.json", "caller.json", "cluster.yaml"), "target_host": "api.corp.example"}
	var first, second cloudIngestResult
	for _, out := range []*cloudIngestResult{&first, &second} {
		if err := json.Unmarshal([]byte(call(ts.ingestCloudSurface(), in)), out); err != nil {
			t.Fatal(err)
		}
	}
	if first.CellsAdded != 3 || first.LedgerAdded != 3 || first.FactsWritten != 1 || cloudWays(first.Paths) != cloudWayOfDana || !second.AlreadyIngested || second.CellsAdded != 0 {
		t.Errorf("first %+v\nsecond %+v", first, second)
	}
	if got := rows(`SELECT string_agg(surface || ' ' || vector || ' ' || risk_area || ' ' || state, ', ' ORDER BY vector) FROM coverage_frontier WHERE task_id=$1`, task.ID); got != "api.corp.example cloud:aws privilege_escalation untested, api.corp.example cloud:k8s privilege_escalation untested, api.corp.example cloud:settings misconfig untested" {
		t.Errorf("cells: %s", got)
	}
	if got := rows(`SELECT string_agg(DISTINCT evidence, ',') FROM coverage_ledger WHERE task_id=$1`, task.ID); got != "cloud_surface sha256="+first.Hash {
		t.Errorf("evidence: %s", got)
	}
	if got := rows(`SELECT COUNT(*)::text FROM exploration_nodes WHERE exploration_id=$1 AND kind='fact' AND payload->>'summary' LIKE 'cloud surface ingested: aws, k8s (%'`, task.ExplorationID); got != "1" {
		t.Errorf("%s facts", got)
	}
	if got := rows(`SELECT COALESCE(string_agg(payload::text, ''), '') FROM exploration_nodes WHERE exploration_id=$1`, task.ExplorationID); strings.Contains(got, cloudSecret) {
		t.Errorf("a secret is in the graph: %s", got)
	}

	var ways cloudPathsResult
	if err := json.Unmarshal([]byte(call(ts.cloudAttackPaths(), nil)), &ways); err != nil || cloudWays(ways.Paths.Paths) != cloudWayOfDana {
		t.Errorf("%v: %+v", err, ways)
	}
	planner := NewToolSet(d.Exploration(task.ExplorationID), "planner")
	planner.SetTaskID(task.ID)
	overview, err := json.Marshal(planner.graphOverviewDataFor(t.Context(), true)["unlocked_chains"])
	if err != nil || strings.Count(string(overview), `"rule_id":"cloud_path"`) != 2 || !strings.Contains(string(overview), `sts:AssumeRole to \"role deploy`) || strings.Contains(string(overview), cloudSecret) {
		t.Errorf("%v: overview %s", err, overview)
	}
}

// Behind the window of 1000 facts that the overview reads, the leads stay, and a way that an
// intent closed stays closed when a newer summary shows it again.
func TestCloudPathLeadsOutliveTheFactWindowPG(t *testing.T) {
	s := guardTaskStore(t)
	planner := NewToolSet(s, "planner")
	record := func(f cloudFact) {
		var payload map[string]any
		if err := json.Unmarshal(cloudFactNode(0, f).Payload, &payload); err != nil {
			t.Fatal(err)
		}
		addGuardNode(t, s, db.KindFact, payload, "confirmed")
	}
	closed, left := cloudWay("user dana", "static_snapshot", "sts:AssumeRole", "role deploy"), cloudWay("user erin", "static_snapshot", "sts:AssumeRole", "role deploy")
	record(cloudFact{Paths: []cloudFactPath{closed, left}})
	in, err := s.AddIntent(map[string]any{"summary": "follow [" + closed.chainID() + "]"}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	negative := recordedFact("the first right is not there")
	negative["outcome"] = "negative"
	if err := s.Link(in, db.RelYields, addGuardNode(t, s, db.KindFact, negative, "confirmed")); err != nil {
		t.Fatal(err)
	}
	if err := s.SetIntentState(in, "done"); err != nil {
		t.Fatal(err)
	}
	offered := func(when string) {
		t.Helper()
		chains, _ := planner.graphOverviewDataFor(t.Context(), true)["unlocked_chains"].([]UnlockedChain)
		if got := chainIDs(chains); !slices.Equal(got, []string{left.chainID()}) {
			t.Errorf("%s the chains are %v, want %s", when, got, left.chainID())
		}
	}
	offered("at first")
	addOrdinaryFacts(t, s, 1001)
	offered("1001 facts later")
	record(cloudFact{Objects: map[string]int{"user": 9}, Paths: []cloudFactPath{closed, left}})
	offered("with a newer summary")
}
