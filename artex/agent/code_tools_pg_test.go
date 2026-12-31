package agent

import (
	"fmt"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// The two tools that write, with the real stores: the fact of the matrix, the leads that
// the planner is offered, and the coverage cells of a diff. Asking again writes nothing.
func TestCodeToolsPG(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTaskWithOptions("code tools", "app.code-tools.test", db.TaskCreateOptions{TaskMode: db.TaskModeCoverage, CoverageProfile: "web_api"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	if _, err := d.Assets().AddOperatorScope(task.ID, "root_domain", "code-tools.test", "declared root"); err != nil {
		t.Fatal(err)
	}
	store := d.Exploration(task.ExplorationID)
	f := newCodeFixture(t)
	f.dir = ensureRunDir(f.base, task.ID, 1)
	f.ts = NewToolSet(store, "worker-1")
	f.ts.SetTaskID(task.ID)
	f.ts.SetWorkBase(f.base)
	f.ts.SetAssetStore(d.Assets(), d.Companies())
	f.write(codeRepo())
	facts := func() (out []string) {
		t.Helper()
		nodes, err := store.ListByKind(db.KindFact, 100)
		if err != nil {
			t.Fatal(err)
		}
		for _, n := range nodes {
			if n.Origin == "worker-1" {
				out = append(out, string(n.Payload))
			}
		}
		return out
	}
	cells := func() int {
		t.Helper()
		var n int
		if err := d.QueryRow(`SELECT count(*) FROM coverage_frontier WHERE task_id=$1`, task.ID).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	for i := range 2 {
		var out matrixOut
		f.ask("code_auth_matrix", map[string]any{"dir": "app"}, &out)
		if out.Recorded.FactsWritten != 1-i || out.Recorded.FactsExisting != i || len(out.Recorded.Errors) != 0 {
			t.Fatalf("call %d: %+v", i, out.Recorded)
		}
	}
	if got := facts(); len(got) != 1 || !strings.Contains(got[0], "code invariant: 1 routes in") || !strings.Contains(got[0], "artex.code_invariant.v1") {
		t.Fatalf("facts: %q", got)
	}
	var out matrixOut
	f.ask("code_auth_matrix", map[string]any{"dir": "app", "target_host": "app.code-tools.test"}, &out)
	if out.Recorded.Leads != 1 || len(facts()) != 1 {
		t.Fatalf("with a target: %+v, %d facts", out.Recorded, len(facts()))
	}
	sources := sourceExposures.leadSources(task.ID)
	if len(sources) != 1 || sources[0].host != "app.code-tools.test" || sources[0].leads[0].File != "app/web/app.js" {
		t.Fatalf("leads: %+v", sources)
	}
	if res := f.call("code_auth_matrix", map[string]any{"dir": "app", "target_host": "elsewhere.test"}); !res.IsError || !strings.Contains(res.Flatten(), "declared scope") {
		t.Fatalf("a host out of scope: %s", res.Flatten())
	}

	after := strings.Replace(diffBefore, "	if !requireAdmin(r) {\n		return\n	}\n", "", 1)
	base := f.gitCommit("repo", map[string]string{"web.go": diffBefore})
	head := f.gitCommit("repo", map[string]string{"web.go": after}, base)
	in := map[string]any{"repo_dir": "repo", "base_ref": base}
	var diff diffOut
	f.ask("git_diff_surface", in, &diff)
	if len(diff.EntryPoints) != 1 || cells() != 0 || len(facts()) != 1 {
		t.Fatalf("without a target: %+v, %d cells, %d facts", diff.EntryPoints, cells(), len(facts()))
	}
	in["target_host"] = "https://app.code-tools.test"
	added := 0
	for i := range 2 {
		diff = diffOut{}
		f.ask("git_diff_surface", in, &diff)
		if diff.Error != "" || diff.Ingested["already_ingested"] != (i == 1) || diff.Ingested["coverage_mode"] != true {
			t.Fatalf("call %d: %v %s", i, diff.Ingested, diff.Error)
		}
		if i == 0 {
			added = cells()
		}
	}
	name := fmt.Sprintf("repo diff %s..%s", base[:12], head[:12])
	if got := facts(); added == 0 || cells() != added || len(got) != 2 || !strings.Contains(got[0]+got[1], name) {
		t.Fatalf("%d cells, then %d; facts %q", added, cells(), got)
	}
	var surface string
	if err := d.QueryRow(`SELECT min(surface) FROM coverage_frontier WHERE task_id=$1`, task.ID).Scan(&surface); err != nil || !strings.Contains(surface, "/admin") {
		t.Fatalf("surface %q %v", surface, err)
	}
}
