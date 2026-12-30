package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// A planner whose goal was refused for a finding without an asset reports the finding again
// with the asset. That is still one finding.
func TestRepeatedFindingJoinsTheFirst(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	newTask := func(name string) (*db.Task, *ToolSet) {
		task, err := d.CreateTaskWithOptions(name, "same finding", db.TaskCreateOptions{})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_, _ = d.DeleteFindingsByTask(task.ID)
			_ = d.DeleteTask(task.ID)
		})
		ts := NewToolSet(d.Exploration(task.ExplorationID), "planner")
		ts.SetTaskID(task.ID)
		return task, ts
	}
	task, ts := newTask("same finding")
	one := seedFindingAsset(t, d, task, "https://same-one.example.test/")
	two := seedFindingAsset(t, d, task, "https://same-two.example.test/")

	const class, name = "Broken Access Control / IDOR", "IDOR in /backend/reports/share lets a member read the reports of other teams"
	report := func(ts *ToolSet, class, name, summary, more string, assets ...int64) map[string]any {
		t.Helper()
		ids, _ := json.Marshal(append([]int64{}, assets...))
		res := callGuardTool(t, ts.addFinding(), fmt.Sprintf(`{"vulnclass":%q,"name":%q,"severity":"medium","summary":%q,"asset_ids":%s%s}`, class, name, summary, ids, more))
		text := res.Flatten()
		if res.IsError {
			t.Fatal(text)
		}
		var out map[string]any
		if err := json.Unmarshal([]byte(text[strings.Index(text, "{"):]), &out); err != nil {
			t.Fatalf("%v: %s", err, text)
		}
		return out
	}
	count := func(want int) {
		t.Helper()
		if got := len(findingNodes(t, ts)); got != want {
			t.Fatalf("%d findings, want %d", got, want)
		}
	}
	report(ts, class, name, "POST /backend/reports/share, then GET /api/reports/7", "")
	first := findingNodes(t, ts)[0]

	again := report(ts, class, " "+strings.ToUpper(name[:1])+name[1:]+" ", "Two requests: POST /backend/reports/share and GET /api/reports/7 as the member", "", one)
	count(1)
	note := fmt.Sprint(again["note"])
	if again["evidence_status"] != "duplicate_not_registered" || again["duplicate_of_finding_id"] != float64(first.FindingID) ||
		fmt.Sprint(again["assets_added"]) != fmt.Sprintf("[%d]", one) || !strings.Contains(note, fmt.Sprintf("Use finding_id=%d from now on", first.ID)) || strings.Contains(note, "update_finding_report") {
		t.Fatalf("answer = %v", again)
	}
	f, err := d.GetFinding(first.FindingID)
	if err != nil || !slices.Equal(f.AssetIDs, []int64{one}) {
		t.Fatalf("finding = %+v, %v", f, err)
	}
	var anchors int
	if err := d.QueryRow(`SELECT count(*) FROM exploration_anchors WHERE node_id=$1 AND asset_id=$2`, first.ID, one).Scan(&anchors); err != nil || anchors != 1 {
		t.Fatalf("%d anchors, %v", anchors, err)
	}
	if again = report(ts, class, name, "The same once more: POST /backend/reports/share and GET /api/reports/8", "", one); again["assets_added"] != nil {
		t.Fatalf("answer = %v", again)
	}
	count(1)

	// Two bugs stay two.
	for i, other := range []func(){
		func() { report(ts, class, name, "POST /backend/reports/share and GET /api/reports/7", "", two) },
		func() { report(ts, "Stored XSS", name, "POST /backend/reports/share and GET /api/reports/7", "", one) },
		func() {
			report(ts, class, strings.Replace(name, "share", "export", 1), "POST /backend/reports/export and GET /api/reports/7", "", one)
		},
		func() {
			report(ts, class, name, "POST /backend/reports/share and GET /api/reports/7", `,"force_register":true`, one)
		},
	} {
		other()
		count(i + 2)
	}
	for i := range 2 { // a name that does not say where the bug is
		report(ts, "XSS", "Reflected XSS", fmt.Sprintf("GET /a%d and GET /b%d", i, i), "")
	}
	count(7)
	for i := range 2 { // the first text names another host, both name the hunter's server
		report(ts, "SSRF", "SSRF in /preview", fmt.Sprintf("https://app%d.example.test/preview and https://app%d.example.test/x call https://hunter.example.test/", i, i), "")
	}
	count(9)

	// A closed finding does not hide a new one, and no hunt changes the finding of another.
	if _, err := d.Exec(`UPDATE findings SET status='duplicate' WHERE task_id=$1`, task.ID); err != nil {
		t.Fatal(err)
	}
	report(ts, class, name, "POST /backend/reports/share and GET /api/reports/7", "", one)
	count(10)
	stranger, theirs := newTask("same finding elsewhere")
	report(theirs, class, name, "POST /backend/reports/share and GET /api/reports/7", "")
	if got := len(findingNodes(t, theirs)); got != 1 {
		t.Fatalf("the other hunt has %d findings", got)
	}
	if added, err := theirs.ts.AddFindingAssets(context.Background(), stranger.ID, first.FindingID, []int64{two}); err == nil || added != nil {
		t.Fatalf("another hunt added %v, %v", added, err)
	}
	if added, err := ts.ts.AddFindingAssets(context.Background(), task.ID, first.FindingID, []int64{1 << 40}); err == nil || added != nil {
		t.Fatalf("an unknown asset was added: %v, %v", added, err)
	}
}

// One flaw in a part that the routes of a host share is one finding with a list of routes.
func TestOneFlawOnManyRoutes(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTaskWithOptions("one flaw", "many routes", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.DeleteFindingsByTask(task.ID)
		_ = d.DeleteTask(task.ID)
	})
	ts := NewToolSet(d.Exploration(task.ExplorationID), "worker")
	ts.SetTaskID(task.ID)
	one := seedFindingAsset(t, d, task, "https://one-flaw.example.test/")
	report := func(class, name, severity, evidence, more string, assets ...int64) string {
		t.Helper()
		ids, _ := json.Marshal(append([]int64{}, assets...))
		res := callGuardTool(t, ts.addFinding(), fmt.Sprintf(`{"vulnclass":%q,"name":%q,"severity":%q,"summary":"Two answers tell good padding from bad.","evidence":%q,"asset_ids":%s%s}`,
			class, name, severity, evidence, ids, more))
		if res.IsError {
			t.Fatal(res.Flatten())
		}
		return res.Flatten()
	}
	count := func(want int) {
		t.Helper()
		if got := len(findingNodes(t, ts)); got != want {
			t.Fatalf("%d findings, want %d", got, want)
		}
	}
	const class, flaw = "information_disclosure", "Anonymous AES-CBC PKCS#7 padding oracle on one.example.test "
	report(class, flaw+"shared notes route GET /api/share/{id}/notes/all", "medium", "first proof", "")
	first := findingNodes(t, ts)[0]
	before, err := d.GetFinding(first.FindingID)
	if err != nil {
		t.Fatal(err)
	}
	answer := report(class, flaw+"shared notes route GET /api/share/{id}/notes", "medium", "second proof", "", one)
	if !strings.Contains(answer, "duplicate_not_registered") || !strings.Contains(answer, "GET /api/share/{id}/notes is now one of its routes") ||
		!strings.Contains(answer, fmt.Sprintf("Use finding_id=%d from now on", first.ID)) || strings.Contains(answer, "update_finding_report") {
		t.Fatal(answer)
	}
	report(class, flaw+"delete route DELETE /api/share/{id}/notes/{note}", "low", "third proof", "")
	report(class, "Anonymous AES-CBC PKCS#7 padding oracle repeats on POST /api/access (one.example.test)", "medium", "fourth proof", "")
	if answer = report(class, flaw+"once more, DELETE /api/share/{id}/notes/{note}", "medium", "fifth proof", ""); !strings.Contains(answer, "it already has DELETE /api/share/{id}/notes/{note}") {
		t.Fatal(answer)
	}
	count(1)
	f, err := d.GetFinding(first.FindingID)
	if err != nil {
		t.Fatal(err)
	}
	if want := "Two answers tell good padding from bad.\n\nAlso on: GET /api/share/{id}/notes; DELETE /api/share/{id}/notes/{note}; POST /api/access"; f.Summary != want {
		t.Fatalf("summary = %q", f.Summary)
	}
	for _, proof := range []string{"first proof", "### Also on GET /api/share/{id}/notes (", "second proof", "third proof", "fourth proof"} {
		if strings.Count(f.Evidence, proof) != 1 {
			t.Fatalf("%q is not once in the evidence: %s", proof, f.Evidence)
		}
	}
	if strings.Contains(f.Evidence, "fifth proof") || !slices.Equal(f.AssetIDs, []int64{one}) || f.EvidenceVersion < before.EvidenceVersion+3 {
		t.Fatalf("finding = %+v", f)
	}
	var node struct {
		Summary  string `json:"summary"`
		Evidence struct {
			PoC string `json:"poc"`
		} `json:"evidence"`
	}
	if err := json.Unmarshal(findingNodes(t, ts)[0].Payload, &node); err != nil || node.Summary != f.Summary || node.Evidence.PoC != f.Evidence {
		t.Fatalf("node = %+v, %v", node, err)
	}

	// A worse impact, a bug of the route itself, another host and force_register stay findings of their own.
	report(class, flaw+"reset route POST /api/reset", "high", "", "")
	count(2)
	for i, name := range []string{"GET /api/a", "GET /api/b"} {
		report("IDOR", "IDOR lets any member read invoices of other teams through "+name, "high", "", "")
		count(3 + i)
	}
	report(class, "Anonymous AES-CBC PKCS#7 padding oracle on two.example.test GET /api/share/{id}/notes", "medium", "", "")
	count(5)
	report(class, flaw+"PUT /api/other", "medium", "", `,"force_register":true`)
	count(6)

	// A closed finding takes no more routes.
	if _, err := d.Exec(`UPDATE findings SET status='fixed' WHERE task_id=$1`, task.ID); err != nil {
		t.Fatal(err)
	}
	report(class, flaw+"PUT /api/late", "medium", "", "")
	count(7)
	if added, err := ts.ts.AddFindingRoute(context.Background(), task.ID+1, first.FindingID, "GET /x", ""); err == nil || added {
		t.Fatal("another hunt added a route")
	}
}

func TestSameFlawAs(t *testing.T) {
	const url = "https://one.example.test/api/a"
	in := func(class, name, severity, evidence string, assets ...int64) db.RecordFindingInput {
		return db.RecordFindingInput{VulnClass: class, Name: name, Severity: severity, Evidence: evidence, AssetIDs: assets}
	}
	gap := in("waf_bypass", "Example edge WAF JSON-body inspection gap on POST /api/a", "low", url)
	for _, c := range []struct {
		name    string
		in, was db.RecordFindingInput
		want    bool
	}{
		{"another route", in("waf_bypass", "Example edge WAF JSON-body inspection gap repeats on POST /api/b (query blocked, body not)", "low", url), gap, true},
		{"one word less", in("waf_bypass", "Example edge WAF body inspection gap on GET /api/c", "low", url), gap, true},
		{"one other word", in("waf_bypass", "Example edge WAF XML-body inspection gap on POST /api/b", "low", url), gap, false},
		{"other host in the text", in("waf_bypass", gap.Name, "low", "https://two.example.test/api/a"), gap, false},
		{"other host in the name", in("waf_bypass", gap.Name+" on two.example.test", "low", ""), in("waf_bypass", gap.Name+" on one.example.test", "low", ""), false},
		{"other address in the name", in("disclosure", "Private origin address 192.0.2.1 shown in redirects of one.example.test", "low", ""),
			in("disclosure", "Private origin address 192.0.2.1 shown in redirects of two.example.test", "low", ""), false},
		{"an address as the thing shown", in("disclosure", "Internal origin IP 192.0.2.1 disclosed in anonymous 301 Location on one.example.test GET /api/b", "low", ""),
			in("disclosure", "Internal origin IP 192.0.2.1 disclosed in anonymous 301 Location on one.example.test GET /api/a", "low", ""), true},
		{"another address shown", in("disclosure", "Internal origin IP 192.0.2.2 disclosed in anonymous 301 Location on one.example.test GET /api/b", "low", ""),
			in("disclosure", "Internal origin IP 192.0.2.1 disclosed in anonymous 301 Location on one.example.test GET /api/a", "low", ""), false},
		{"an address as the host", in("waf_bypass", "Example edge WAF body inspection gap on 192.0.2.1 login route POST /b", "low", ""),
			in("waf_bypass", "Example edge WAF body inspection gap on 192.0.2.1 search route POST /a", "low", ""), true},
		{"no host known", in("waf_bypass", gap.Name, "low", ""), gap, false},
		{"no host but the same asset", in("waf_bypass", gap.Name, "low", "", 7, 8), in("waf_bypass", gap.Name, "low", url, 8), true},
		{"worse", in("waf_bypass", gap.Name, "medium", url), gap, false},
		{"few words", in("waf_bypass", "WAF bypass on /b", "low", url), in("waf_bypass", "WAF bypass on /a", "low", url), false},
		{"bug of the route, by class", in("sqli", "Blind boolean time based query flaw in /b", "low", url), in("sqli", "Blind boolean time based query flaw in /a", "low", url), false},
		{"bug of the route, by name", in("other", "Search field allows HTML injection for guests in /b", "low", url), in("other", "Search field allows HTML injection for guests in /a", "low", url), false},
	} {
		if got := sameFlawAs(c.in, c.was); got != c.want {
			t.Errorf("%s: %v", c.name, got)
		}
	}
}
