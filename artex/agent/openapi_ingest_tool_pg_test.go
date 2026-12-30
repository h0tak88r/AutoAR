package agent

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

func TestIngestOpenAPISurfacePG(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTaskWithOptions("openapi ingest", "api description", db.TaskCreateOptions{TaskMode: db.TaskModeCoverage, CoverageProfile: "web_api"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	as := d.Assets()
	if _, err := as.AddOperatorScope(task.ID, "root_domain", "example.test", "declared root"); err != nil {
		t.Fatal(err)
	}
	ts := NewToolSet(d.Exploration(task.ExplorationID), "worker-1")
	ts.SetTaskID(task.ID)
	ts.SetAssetStore(as, d.Companies())
	dir := t.TempDir()
	write := func(doc string) {
		if err := os.WriteFile(filepath.Join(dir, "api.yaml"), []byte(doc), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	call := func(target string) (string, bool) {
		t.Helper()
		in, _ := json.Marshal(map[string]string{"path": "api.yaml", "target_url": target, "actor": "alice"})
		res, err := ts.ingestOpenAPISurface().Call(t.Context(), in, &actool.ToolContext{WorkingDir: dir})
		if err != nil {
			t.Fatal(err)
		}
		return res.Flatten(), res.IsError
	}
	rows := func(query string, args ...any) string {
		t.Helper()
		var out string
		if err := d.QueryRow(query, args...).Scan(&out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	frontier := func() string {
		return rows(`SELECT COALESCE(string_agg(surface || ' ' || vector || ' ' || risk_area || ' ' || actor, E'\n' ORDER BY surface, vector, risk_area), '') FROM coverage_frontier WHERE task_id=$1`, task.ID)
	}
	facts := func() string {
		return rows(`SELECT COUNT(*)::text FROM exploration_nodes WHERE exploration_id=$1 AND kind='fact' AND payload->>'summary' LIKE 'api description ingested: shop.example.test (%'`, task.ExplorationID)
	}

	write(openAPIShop)
	if text, failed := call("https://shop.example.org"); !failed || !strings.Contains(text, "not in the task's declared scope") || frontier() != "" || facts() != "0" {
		t.Fatalf("out of scope: %s", text)
	}
	text, failed := call("https://shop.example.test")
	if failed {
		t.Fatal(text)
	}
	out := openAPIResultOf(t, text)
	const want = `https://shop.example.test/batch/export http:get authn_authz alice
https://shop.example.test/v1/login http:post authn_authz alice
https://shop.example.test/v1/login http:post injection` + " " + `
https://shop.example.test/v1/status http:get misconfig` + " " + `
https://shop.example.test/v1/users http:get authn_authz alice
https://shop.example.test/v1/users http:get idor_bola alice
https://shop.example.test/v1/users http:get injection` + " " + `
https://shop.example.test/v1/users http:post authn_authz alice
https://shop.example.test/v1/users http:post idor_bola alice
https://shop.example.test/v1/users http:post injection` + " " + `
https://shop.example.test/v1/users/{id} http:delete authn_authz alice
https://shop.example.test/v1/users/{id} http:delete idor_bola alice
https://shop.example.test/v1/users/{id} http:delete injection` + " " + `
https://shop.example.test/v1/users/{id} http:get authn_authz alice
https://shop.example.test/v1/users/{id} http:get idor_bola alice
https://shop.example.test/v1/users/{id} http:get injection `
	if got := frontier(); got != want || out.Added != 16 || out.Candidates != 16 || facts() != "1" {
		t.Errorf("%d added, %s facts, cells:\n%s", out.Added, facts(), got)
	}
	if got := rows(`SELECT string_agg(DISTINCT evidence, ',') FROM coverage_ledger WHERE task_id=$1`, task.ID); got != "openapi sha256="+out.Hash {
		t.Errorf("ledger evidence = %s", got)
	}
	detail := rows(`SELECT payload->>'detail' FROM exploration_nodes WHERE exploration_id=$1 AND kind='fact' AND payload->>'summary' LIKE 'api description ingested:%'`, task.ExplorationID)
	if !strings.Contains(detail, out.Hash) || !strings.Contains(detail, "GET /v1/status") || !strings.Contains(detail, "https://files.elsewhere.test") {
		t.Errorf("fact = %s", detail)
	}

	// The same again writes nothing, a result that is recorded stays, and a new operation is added.
	if _, err := d.Exec(`UPDATE coverage_frontier SET state='verified_clean' WHERE task_id=$1 AND surface LIKE '%/status'`, task.ID); err != nil {
		t.Fatal(err)
	}
	text, _ = call("https://shop.example.test")
	if again := openAPIResultOf(t, text); !again.Already || again.Added != 0 || facts() != "1" || frontier() != want {
		t.Errorf("second call: %+v", again)
	}
	write(openAPIShop + "  /new: {get: {security: []}}\n")
	text, _ = call("https://shop.example.test")
	if changed := openAPIResultOf(t, text); changed.Already || changed.Added != 1 || facts() != "2" || !strings.Contains(frontier(), "/v1/new http:get misconfig") {
		t.Errorf("changed description: %+v", changed)
	}
	if got := rows(`SELECT state FROM coverage_frontier WHERE task_id=$1 AND surface LIKE '%/status'`, task.ID); got != "verified_clean" {
		t.Errorf("a finished cell became %s", got)
	}
}
