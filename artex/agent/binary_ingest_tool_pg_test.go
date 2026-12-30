package agent

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/android"
	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

// binaryPG is one task with the tools of a worker and a run directory.
type binaryPG struct {
	d    *db.DB
	task *db.Task
	ts   *ToolSet
	dir  string
}

func newBinaryPG(t *testing.T, opts db.TaskCreateOptions, scope map[string]string) *binaryPG {
	t.Helper()
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTaskWithOptions("binary ingest", "metadata of a program", opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = d.DeleteTask(task.ID)
		_, _ = d.Exec(`DELETE FROM assets WHERE domain LIKE '%.binary-ingest.test' OR url LIKE '%.binary-ingest.test/%'`)
	})
	for kind, value := range scope {
		if _, err := d.Assets().AddOperatorScope(task.ID, kind, value, "declared for the test"); err != nil {
			t.Fatal(err)
		}
	}
	p := &binaryPG{d: d, task: task, ts: NewToolSet(d.Exploration(task.ExplorationID), "worker-1"), dir: t.TempDir()}
	p.ts.SetTaskID(task.ID)
	p.ts.SetAssetStore(d.Assets(), d.Companies())
	return p
}

func (p *binaryPG) ingest(t *testing.T, name string, data []byte, args map[string]string) map[string]any {
	t.Helper()
	if err := os.WriteFile(filepath.Join(p.dir, name), data, 0o600); err != nil {
		t.Fatal(err)
	}
	args["path"] = name
	in, _ := json.Marshal(args)
	res, err := p.ts.ingestBinarySurface().Call(context.Background(), in, &actool.ToolContext{WorkingDir: p.dir})
	if err != nil {
		t.Fatal(err)
	}
	return binaryOutput(t, res)
}

func (p *binaryPG) rows(t *testing.T, query string, args ...any) (list []string) {
	t.Helper()
	rows, err := p.d.Query(query, args...)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			t.Fatal(err)
		}
		list = append(list, s)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return list
}

// state is everything the tool can write for the task.
func (p *binaryPG) state(t *testing.T) string {
	t.Helper()
	return strings.Join(slices.Concat(
		p.rows(t, `SELECT surface||'|'||vector||'|'||risk_area||'|'||actor||'|'||state FROM coverage_frontier WHERE task_id=$1 ORDER BY 1`, p.task.ID),
		p.rows(t, `SELECT surface||'|'||vector||'|'||outcome||'|'||reason FROM coverage_ledger WHERE task_id=$1 ORDER BY 1`, p.task.ID),
		p.rows(t, `SELECT payload::text FROM exploration_nodes WHERE exploration_id=$1 AND kind='fact' ORDER BY id`, p.task.ExplorationID),
		p.rows(t, `SELECT type||'|'||COALESCE(url,'')||'|'||COALESCE(domain,'') FROM assets WHERE $1 = ANY(task_ids) ORDER BY 1`, p.task.ID),
	), "\n")
}

const binaryPGData = "https://svc:hunter2pass@api.binary-ingest.test/v1/items?key=querysecret\x00https://elsewhere.invalid.test/x\x00"

func TestIngestBinarySurfaceHostPG(t *testing.T) {
	p := newBinaryPG(t, db.TaskCreateOptions{TaskMode: db.TaskModeCoverage}, map[string]string{"root_domain": "binary-ingest.test"})
	program := testELF(false, binaryPGData, "strcpy", "EVP_md5")
	out := p.ingest(t, "agent.bin", program, map[string]string{"target_host": "app.binary-ingest.test"})
	wantFields(t, out, map[string]any{"already_ingested": false, "coverage_mode": true, "frontier_candidates": 3.0, "frontier_cells_added": 3.0,
		"ledger_entries_added": 3.0, "frontier_capped": false, "assets_written": 1.0, "asset_errors": nil, "frontier_seed_error": nil,
		"facts_written": 2.0, "fact_errors": nil})
	sha := out["surface"].(map[string]any)["sha256"].(string)

	const at = "https://app.binary-ingest.test/agent.bin|"
	want := []string{
		at + "static:crypto|weak_crypto|needs_follow_up|binary sha256=" + sha + "|static source surface observation",
		at + "static:hardening|insecure_config|needs_follow_up|binary sha256=" + sha + "|static source surface observation",
		at + "static:native|native_code|needs_follow_up|binary sha256=" + sha + "|static source surface observation",
	}
	if got := p.rows(t, `SELECT l.surface||'|'||l.vector||'|'||l.risk_area||'|'||l.outcome||'|'||l.evidence||'|'||l.reason FROM coverage_ledger l
JOIN coverage_frontier f USING (task_id, surface, risk_area, vector) WHERE l.task_id=$1 AND f.state='untested' AND NOT f.requires_device ORDER BY 1`, p.task.ID); !slices.Equal(got, want) {
		t.Errorf("cells = %q\nwant %q", got, want)
	}
	if got := p.rows(t, `SELECT url||' '||method FROM assets WHERE type='endpoint' AND $1 = ANY(task_ids)`, p.task.ID); !slices.Equal(got, []string{"https://api.binary-ingest.test/v1/items UNKNOWN"}) {
		t.Errorf("endpoints = %q", got)
	}
	// The endpoint got its cells through the asset gate, as any other endpoint.
	if got := p.rows(t, `SELECT DISTINCT surface FROM coverage_frontier WHERE task_id=$1 AND surface LIKE '%/v1/items'`, p.task.ID); len(got) != 1 {
		t.Errorf("cells of the endpoint = %q", got)
	}
	// A fact without recorded evidence is stored as an inference.
	if got := p.rows(t, `SELECT payload->>'source' FROM exploration_nodes WHERE exploration_id=$1 AND kind='fact' AND payload->>'summary' LIKE 'binary surface%' ORDER BY id`, p.task.ExplorationID); !slices.Equal(got, []string{"inference", "third_party_intel"}) {
		t.Errorf("fact sources = %q", got)
	}
	before := p.state(t)
	for _, secret := range []string{"hunter2pass", "querysecret", "svc:"} {
		if strings.Contains(before, secret) {
			t.Errorf("%q was stored", secret)
		}
	}
	again := p.ingest(t, "renamed.bin", program, map[string]string{"target_host": "https://app.binary-ingest.test"})
	wantFields(t, again, map[string]any{"already_ingested": true, "facts_written": 0.0, "facts_existing": 1.0, "assets_written": 0.0, "frontier_cells_added": 0.0})
	if after := p.state(t); after != before {
		t.Errorf("the second call wrote:\n%s\nbefore:\n%s", after, before)
	}

	in := json.RawMessage(`{"path":"missing.bin","target_host":"app.not-declared.test"}`)
	res, err := p.ts.ingestBinarySurface().Call(context.Background(), in, &actool.ToolContext{WorkingDir: p.dir})
	if err != nil || !res.IsError || !strings.Contains(res.Flatten(), "not in the task's declared scope") {
		t.Errorf("undeclared host: %s, %v", res.Flatten(), err)
	}
}

func TestIngestBinarySurfaceAppPG(t *testing.T) {
	p := newBinaryPG(t, db.TaskCreateOptions{TaskMode: db.TaskModeCoverage, CoverageProfile: "android_apk"}, map[string]string{"app": "com.example.lab"})
	apk := androidTestSurface()
	apk.Hosts, apk.URLs, apk.NativeLibs = nil, nil, []android.FileRef{{Path: "lib/arm64-v8a/libone.so"}}
	raw, _ := json.Marshal(apk)
	if err := os.WriteFile(filepath.Join(p.dir, "apk.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := p.ts.ingestAndroidSurface().Call(context.Background(), []byte(`{"path":"apk.json"}`), &actool.ToolContext{WorkingDir: p.dir})
	if err != nil || res.IsError {
		t.Fatalf("apk: %s, %v", res.Flatten(), err)
	}
	// The cells for native code, cryptography and secrets are there already.
	out := p.ingest(t, "libone.so", testELF(false, "gh"+"p_"+binaryTestToken+"\x00", "strcpy", "EVP_md5"), map[string]string{"android_package": "com.example.lab"})
	wantFields(t, out, map[string]any{"target": "android:com.example.lab", "frontier_candidates": 4.0, "frontier_cells_added": 1.0, "ledger_entries_added": 1.0})
	if got := p.rows(t, `SELECT vector||'|'||reason FROM coverage_ledger WHERE task_id=$1 AND surface='android:com.example.lab' AND evidence LIKE 'binary sha256=%'`, p.task.ID); !slices.Equal(got, []string{"static:hardening|static Android surface observation"}) {
		t.Errorf("new cell = %q", got)
	}
	wantFields(t, p.ingest(t, "libone.so", testELF(false, "gh"+"p_"+binaryTestToken+"\x00", "strcpy", "EVP_md5"), map[string]string{"android_package": "com.example.lab"}),
		map[string]any{"already_ingested": true})
}

func TestIngestBinarySurfaceWithoutCoveragePG(t *testing.T) {
	p := newBinaryPG(t, db.TaskCreateOptions{}, map[string]string{"root_domain": "binary-ingest.test"})
	out := p.ingest(t, "agent.bin", testELF(false, binaryPGData, "strcpy"), map[string]string{"target_host": "app.binary-ingest.test"})
	wantFields(t, out, map[string]any{"coverage_mode": false, "frontier_skipped": "task is not in coverage mode", "frontier_cells_added": 0.0,
		"assets_written": 1.0, "facts_written": 2.0})
	if got := p.rows(t, `SELECT surface FROM coverage_frontier WHERE task_id=$1`, p.task.ID); len(got) != 0 {
		t.Errorf("cells = %q", got)
	}
}

func TestIngestBinarySurfaceFrontierFullPG(t *testing.T) {
	p := newBinaryPG(t, db.TaskCreateOptions{TaskMode: db.TaskModeCoverage}, map[string]string{"root_domain": "binary-ingest.test", "app": "com.example.lab"})
	if _, err := p.d.Exec(`INSERT INTO coverage_frontier(task_id, surface, risk_area, actor, vector, requires_device, state)
SELECT $1, 'prefill:' || g, 'prefill', '', 'v', false, 'untested' FROM generate_series(1, $2) g`, p.task.ID, db.MaxFrontierCellsPerTask); err != nil {
		t.Fatal(err)
	}
	program := testELF(false, "", "strcpy")
	for _, args := range []map[string]string{{"target_host": "app.binary-ingest.test"}, {"android_package": "com.example.lab"}} {
		for range 2 {
			wantFields(t, p.ingest(t, "agent.bin", program, args), map[string]any{"already_ingested": false, "frontier_capped": true, "frontier_cells_added": 0.0})
		}
	}
	rep, err := p.d.Assets().CoverageFrontierSummary(p.task.ID, 5)
	if err != nil || !rep.CandidatesOmitted {
		t.Errorf("the omission was not kept: %+v, %v", rep, err)
	}
	// With room again, the next call opens the cells.
	if _, err := p.d.Exec(`DELETE FROM coverage_frontier WHERE task_id=$1`, p.task.ID); err != nil {
		t.Fatal(err)
	}
	for _, want := range []bool{false, true} {
		wantFields(t, p.ingest(t, "agent.bin", program, map[string]string{"target_host": "app.binary-ingest.test"}), map[string]any{"already_ingested": want, "frontier_capped": false})
	}
}
