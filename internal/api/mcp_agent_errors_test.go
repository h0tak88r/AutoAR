package api

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/writeup"
)

// The calls that agents got refused although it was clear what they meant.

func TestVerdictOnAFindingWithoutAScan(t *testing.T) {
	withTestDB(t)
	id := int64(0)
	{
		f := &db.Finding{Title: "IDOR in /v1/export", Host: "app.example.com", Severity: "high", Source: "mcp", Status: "discovered"}
		if err := db.CreateFinding(f); err != nil {
			t.Fatal(err)
		}
		id = f.ID
	}
	other := &db.Finding{Title: "Another one", Host: "app.example.com", Severity: "low", Source: "manual", Status: "discovered"}
	if err := db.CreateFinding(other); err != nil {
		t.Fatal(err)
	}
	label := func(args map[string]any) map[string]any {
		args["id"] = float64(id)
		return mcpCallTool("set_finding_label", args)
	}

	for _, c := range []struct{ verdict, status string }{
		{"false_positive", "false_positive"}, {"needs_more_impact", "ignored"}, {"needs_manual_review", "pending"},
	} {
		mcpOK(t, label(map[string]any{"verdict": c.verdict}))
		f, err := db.GetFinding(id)
		if err != nil || f.AI == nil || f.AI.HumanVerdict != c.verdict || f.BugStatus != c.status {
			t.Fatalf("%s: %+v, AI %+v, %v", c.verdict, f, f.AI, err)
		}
	}
	if out := mcpOK(t, label(map[string]any{"label": "not_reportable"})); strings.Contains(out, "warning") {
		t.Errorf("not_reportable: %s", out)
	}
	if f, _ := db.GetFinding(id); f.Status != "rejected" || f.BugStatus != "false_positive" {
		t.Errorf("not_reportable = %s, %s", f.Status, f.BugStatus)
	}
	if out := mcpOK(t, label(map[string]any{"label": "not_reviewed"})); strings.Contains(out, "warning") {
		t.Errorf("not_reviewed: %s", out)
	}
	if f, _ := db.GetFinding(id); f.Status != "discovered" || f.BugStatus != "pending" {
		t.Errorf("not_reviewed = %s, %s", f.Status, f.BugStatus)
	}
	// Real is still a word for a checked report only, and here with nothing about a key.
	if text := mcpErrText(label(map[string]any{"verdict": "true_positive"})); !strings.Contains(text, "write_finding_report") {
		t.Errorf("true_positive: %s", text)
	}
	reportReady(t, id)
	mcpOK(t, label(map[string]any{"verdict": "true_positive"}))
	if f, _ := db.GetFinding(id); f.BugStatus != "confirmed" {
		t.Errorf("true_positive = %s", f.BugStatus)
	}

	// Nobody else's verdict, and no key where there is nothing to say.
	if f, _ := db.GetFinding(other.ID); f.FKey != "" || f.AI != nil {
		t.Errorf("the other finding: key %q, AI %+v", f.FKey, f.AI)
	}
	if err := db.SetFindingVerdict(other, ""); err != nil {
		t.Error(err)
	}
	if f, _ := db.GetFinding(other.ID); f.FKey != "" {
		t.Errorf("a verdict that was cleared made the key %q", f.FKey)
	}
	// The key of a scan's finding stays.
	scan := &db.Finding{Title: "Exposed .env", Host: "app.example.com", Severity: "high", Source: "scan:s1", Status: "discovered", FKey: "fk-1"}
	if err := db.CreateFinding(scan); err != nil {
		t.Fatal(err)
	}
	mcpOK(t, mcpCallTool("set_finding_label", map[string]any{"id": float64(scan.ID), "verdict": "false_positive"}))
	if f, _ := db.GetFinding(scan.ID); f.FKey != "fk-1" || f.BugStatus != "false_positive" {
		t.Errorf("the scan's finding: %q, %s", f.FKey, f.BugStatus)
	}
}

func TestScoreAsAVector(t *testing.T) {
	const v31, v40 = "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:N", "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:N/VI:H/VA:N/SC:N/SI:N/SA:N"
	four, err := writeup.ParseCVSS(v40)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		in    any
		score float64
		set   bool
		bad   bool
	}{
		{nil, 0, false, false}, {"", 0, false, false}, {7.5, 7.5, true, false}, {float64(0), 0, true, false}, {" 7.5 ", 7.5, true, false},
		{v31, 9.3, true, false}, {v40, four.Score, true, false},
		{float64(42), 0, false, true}, {"-1", 0, false, true}, {"NaN", 0, false, true}, {"high", 0, false, true}, {"CVSS:3.1/AV:N", 0, false, true}, {true, 0, false, true},
	} {
		score, set, err := argCVSS(c.in)
		if score != c.score || set != c.set || (err != nil) != c.bad {
			t.Errorf("argCVSS(%v) = %v %v %v", c.in, score, set, err)
		}
	}

	withTestDB(t)
	mcpOK(t, mcpCallTool("create_finding", map[string]any{"title": "DOM XSS in the help pages", "host": "app.example.com", "severity": "medium", "cvss": v31, "notes": "The hash is loaded."}))
	rows, _, err := db.ListFindings(db.FindingFilter{Q: "DOM XSS", Limit: 5})
	if err != nil || len(rows) != 1 || rows[0].CVSS != 9.3 {
		t.Fatalf("%+v %v", rows, err)
	}
	f, _ := db.GetFinding(rows[0].ID)
	if !strings.Contains(f.Notes, "The hash is loaded.") || !strings.Contains(f.Notes, v31) {
		t.Errorf("notes = %q", f.Notes)
	}
	mcpOK(t, mcpCallTool("update_finding", map[string]any{"id": float64(f.ID), "cvss": 6.1}))
	if f, _ = db.GetFinding(f.ID); f.CVSS != 6.1 {
		t.Errorf("cvss = %v", f.CVSS)
	}
	if res := mcpCallTool("update_finding", map[string]any{"id": float64(f.ID), "cvss": "very high"}); res["isError"] != true {
		t.Error("a score that is none was taken")
	}
	if f, _ = db.GetFinding(f.ID); f.CVSS != 6.1 {
		t.Errorf("cvss = %v after a refused change", f.CVSS)
	}
	row := func(cvss any) bulkFindingIn {
		return mcpBulkFindingRow(map[string]any{"title": "x", "severity": "high", "cvss": cvss})
	}
	if row(v31).CVSS != 9.3 || row(5.0).CVSS != 5 || row("nonsense").CVSS >= 0 || row(nil).CVSS != 0 {
		t.Error("bulk rows read the score in another way")
	}
}

func TestTestsAreRecordedAsAgentsGiveThem(t *testing.T) {
	withTestDB(t)
	record := func(args map[string]any) coverageRecordResult {
		t.Helper()
		args["action"] = "record"
		var out coverageRecordResult
		mcpToolJSON(t, "engagements", args, &out)
		return out
	}
	// One test without a list.
	if out := record(map[string]any{"host": "app.example.com", "area": "/login", "class": "sqli", "result": "clean", "detail": "no error"}); out.Created != 1 || out.Rows[0].Host != "app.example.com" || out.Rows[0].Result != "clean" {
		t.Errorf("one test: %+v", out)
	}
	// The host in the defaults.
	out := record(map[string]any{"defaults": map[string]any{"host": "api.example.com"}, "rows": []any{map[string]any{"area": "/v1/me", "class": "idor", "result": "clean"}}})
	if out.Created != 1 || out.Rows[0].Host != "api.example.com" {
		t.Errorf("host in defaults: %+v", out)
	}
	// Blocked, with a reason of its own words, without one, and with nothing at all.
	out = record(map[string]any{"rows": []any{
		map[string]any{"host": "a.example.com", "class": "idor", "result": "blocked", "reason": "2nd account", "detail": "needs a victim"},
		map[string]any{"host": "b.example.com", "class": "idor", "result": "blocked", "reason": "office closed", "detail": "asked by mail"},
		map[string]any{"host": "c.example.com", "class": "idor", "result": " Blocked ", "detail": "the page never loads"},
		map[string]any{"host": "d.example.com", "class": "idor", "result": "blocked", "reason": "office closed"},
		map[string]any{"host": "e.example.com", "class": "idor", "result": "blocked"},
	}})
	if out.Created != 4 || out.Errors != 1 || out.Rows[4].Action != "error" {
		t.Fatalf("blocked: %+v", out)
	}
	cells, _, err := db.ListHuntCoverage(db.HuntCoverageFilter{Target: "example.com", Result: "blocked"})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, c := range cells {
		got = append(got, fmt.Sprintf("%s %s %s", c.Host, c.Reason, c.Detail))
	}
	slices.Sort(got)
	want := []string{"a.example.com second-account needs a victim", "b.example.com other office closed: asked by mail", "c.example.com other the page never loads", "d.example.com other office closed"}
	if !slices.Equal(got, want) {
		t.Errorf("blocked tests = %q", got)
	}
	if res := mcpCallTool("engagements", map[string]any{"action": "record"}); !strings.Contains(mcpErrText(res), "rows is required") {
		t.Errorf("nothing to record: %v", res)
	}
	for _, tool := range mcpTools {
		if tool.Name != "engagements" {
			continue
		}
		rows := tool.InputSchema["properties"].(map[string]any)["rows"].(map[string]any)["items"].(map[string]any)
		if need, _ := rows["required"].([]string); slices.Contains(need, "host") {
			t.Error("the schema asks for a host in every row")
		}
	}
}

func TestProgramByItsHandleAlone(t *testing.T) {
	withTestDB(t)
	for _, p := range []struct{ source, handle, url string }{
		{"h1", "acme", "https://hackerone.com/acme"}, {"h1", "twice", "https://hackerone.com/twice"}, {"bc", "twice", "https://bugcrowd.com/engagements/twice"},
		{"ywh", "both", "https://yeswehack.com/programs/both"}, {"manual:ywh", "both", ""},
	} {
		if _, err := db.UpsertCatalogProgram(db.CatalogProgram{Source: p.source, Handle: p.handle, Company: p.handle, URL: p.url, Status: "active"}); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range [][5]string{ // platform, handle, program → platform, handle
		{"", "acme", "", "h1", "acme"}, {"", "ACME", "", "h1", "ACME"}, {"", "", "acme", "h1", "acme"}, {"", "", "h1 acme", "h1", "acme"}, {"bc", "acme", "", "bc", "acme"},
		{"", "twice", "", "", "twice"}, {"bc", "twice", "", "bc", "twice"}, {"", "both", "", "ywh", "both"}, {"", "nobody", "", "", "nobody"}, {"", "", "", "", ""},
	} {
		if p, h := mcpProgramRef(c[0], c[1], c[2]); p != c[3] || h != c[4] {
			t.Errorf("mcpProgramRef(%q, %q, %q) = %q, %q", c[0], c[1], c[2], p, h)
		}
	}
	if out := mcpOK(t, mcpCallTool("programs", map[string]any{"action": "info", "handle": "acme"})); !strings.Contains(out, `"platform": "h1"`) {
		t.Errorf("info = %.300s", out)
	}
	if res := mcpCallTool("programs", map[string]any{"action": "info", "handle": "twice"}); !strings.Contains(mcpErrText(res), "platform") {
		t.Errorf("a handle of two platforms: %v", res)
	}
}

func TestWritingAReportSaysWhatItChanged(t *testing.T) {
	withTestDB(t)
	seen := writeupAI(t)
	const mine = "IDOR in PUT /v1/invoices/{id} allows a signed-in user to change the invoices of others"
	f := &db.Finding{Title: mine, Host: "app.acme.example", Severity: "high", CVSS: 9.3, Source: "mcp", Status: "discovered", Notes: "Seen with two accounts."}
	if err := db.CreateFinding(f); err != nil {
		t.Fatal(err)
	}
	if err := askWriteup(f.ID, db.WriteupWrite, true); err != nil {
		t.Fatal(err)
	}
	nextWriteup(t, f.ID, db.WriteupWrite)
	if q := (*seen)[0]; !strings.Contains(q, "Recorded title: "+mine) || !strings.Contains(q, "Recorded severity: high") || !strings.Contains(q, "Recorded CVSS score: 9.3") {
		t.Error("the writer does not know what was recorded")
	}
	after, view := writeupGet(t, "admin", f.ID)
	want := []string{"title, before: " + mine, "severity high → medium", "CVSS 9.3 → 6.5", "why: One free account is needed."}
	if after.CVSS != 6.5 || after.Severity != "medium" || !slices.Equal(view.Changed, want) {
		t.Fatalf("%v %s, changed %q", after.CVSS, after.Severity, view.Changed)
	}
	if strings.Contains(after.ReportMD, "One free account is needed.") || strings.Contains(after.ReportMD, "9.3") {
		t.Error("the note to the tester stands in the report")
	}
	res := mcpCallTool("write_finding_report", map[string]any{"id": float64(f.ID)})
	content := res["content"].([]map[string]any)
	if last, _ := content[len(content)-1]["text"].(string); !strings.Contains(last, "CVSS 9.3 → 6.5") || !strings.Contains(last, mine) {
		t.Errorf("the agent is not told: %q", last)
	}

	// Written again with nothing to change: nothing is said.
	if err := askWriteup(f.ID, db.WriteupRewrite, true); err != nil {
		t.Fatal(err)
	}
	nextWriteup(t, f.ID, db.WriteupRewrite)
	if _, view = writeupGet(t, "admin", f.ID); len(view.Changed) != 0 {
		t.Errorf("changed = %q", view.Changed)
	}
}

func TestAScoreOfCVSS4Stays(t *testing.T) {
	const v31, v40 = "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N", "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:N/VI:H/VA:N/SC:N/SI:N/SA:N"
	four, err := writeup.ParseCVSS(v40)
	if err != nil || four.Score == 6.5 {
		t.Fatal(four, err)
	}
	f := &db.Finding{Title: "a", Severity: "medium", CVSS: four.Score}
	res := writeup.Result{Draft: writeup.Draft{Severity: "medium", CVSS31: v31, CVSS40: v40}}
	if e := writeupEdit(&db.FindingWriteup{Ask: db.WriteupWrite}, f, f, res); !e.Empty() {
		t.Errorf("edit = %+v", e)
	}
	later := *f
	f.CVSS, later.CVSS = 9.3, 5
	if e := writeupEdit(&db.FindingWriteup{Ask: db.WriteupWrite}, f, &later, res); e.CVSS != nil {
		t.Error("a score that a person set in between was replaced")
	}
	if e := writeupEdit(&db.FindingWriteup{Ask: db.WriteupCheck}, f, f, res); !e.Empty() {
		t.Error("a check changed the finding")
	}
}
