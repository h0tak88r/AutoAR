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
