package api

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/writeup"
)

func mcpOK(t *testing.T, res map[string]any) string {
	t.Helper()
	if res["isError"] == true {
		t.Fatalf("tool error: %v", res["content"])
	}
	return res["content"].([]map[string]any)[0]["text"].(string)
}

func TestMCPMergedFindingsAndScanTools(t *testing.T) {
	withTestDB(t)

	// scan_results: only scan_id is required (template/limit are optional).
	for _, tool := range mcpTools {
		if tool.Name == "scan_results" {
			if req := tool.InputSchema["required"].([]string); len(req) != 1 || req[0] != "scan_id" {
				t.Fatalf("scan_results required = %v", req)
			}
		}
	}

	now := time.Now()
	if err := db.CreateScan(&db.ScanRecord{ScanID: "scan-m1", ScanType: "nuclei", Target: "global-subdomains",
		Status: "running", StartedAt: now, LastUpdate: now}); err != nil {
		t.Fatal(err)
	}
	mcpOK(t, mcpCallTool("edit_scan", map[string]any{"scan_id": "scan-m1", "name": "Smarty sweep", "description": "why"}))
	if rec, _ := db.GetScan("scan-m1"); rec.Name != "Smarty sweep" || rec.Description != "why" {
		t.Fatalf("edit_scan: %+v", rec)
	}
	if res := mcpCallTool("edit_scan", map[string]any{"scan_id": "scan-m1"}); res["isError"] != true {
		t.Fatal("edit_scan with nothing to change must error")
	}

	f := &db.Finding{Title: "Exposed .env", Host: "app.acme.com", Severity: "high", Source: "scan:scan-m1", Status: "discovered",
		FKey: "fk-m1", ScanID: "scan-m1", Module: "nuclei", TemplateID: "exposed-env", MatchedAt: "https://app.acme.com/.env"}
	if err := db.CreateFinding(f); err != nil {
		t.Fatal(err)
	}
	if res := mcpCallTool("set_finding_label", map[string]any{"id": float64(f.ID), "verdict": "true_positive"}); !strings.Contains(mcpErrText(res), "write_finding_report") {
		t.Fatalf("reportable without a checked report: %v", res)
	}
	reportReady(t, f.ID)
	mcpOK(t, mcpCallTool("set_finding_label", map[string]any{"id": float64(f.ID), "verdict": "true_positive"}))
	if res := mcpCallTool("set_finding_label", map[string]any{"id": float64(f.ID), "verdict": "pwned"}); res["isError"] != true {
		t.Fatal("bad verdict must error")
	}
	out := mcpOK(t, mcpCallTool("list_findings", map[string]any{"ai": "true_positive", "scan_id": "scan-m1"}))
	if !strings.Contains(out, "(total 1)") || !strings.Contains(out, `"human_verdict": "true_positive"`) {
		t.Fatalf("list_findings: %s", out)
	}
	if out := mcpOK(t, mcpCallTool("list_findings", map[string]any{"ai": "unreviewed"})); !strings.Contains(out, "(total 0)") {
		t.Fatalf("unreviewed should be empty: %s", out)
	}
}

// reportReady is the answer of a readiness check that found nothing missing.
func reportReady(t *testing.T, id int64) {
	t.Helper()
	if err := db.SetFindingWriteupSource(id, ""); err != nil {
		t.Fatal(err)
	}
	f, err := db.GetFinding(id)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SaveFindingWriteup(&db.FindingWriteup{FindingID: id, Ready: true, Checked: "{}", Verdict: writeup.Ready}, f.ReportMD, nil); err != nil {
		t.Fatal(err)
	}
}

// The MCP can read, create, edit any field, bulk-update and delete findings.
func TestMCPFindingsFullCRUD(t *testing.T) {
	withTestDB(t)
	out := mcpOK(t, mcpCallTool("create_finding", map[string]any{"title": "SSRF in /fetch", "host": "api.acme.com",
		"severity": "HIGH", "cvss": float64(8.6), "cve": "cve-2026-1", "matched_at": "https://api.acme.com/fetch?u=",
		"notes": "found by hand", "report_md": "## SSRF",
		"request": "GET /fetch?u=http://169.254.169.254/ HTTP/1.1\r\nHost: api.acme.com\r\n\r\n", "response": "HTTP/1.1 200 OK\r\n\r\niam-role creds"}))
	var id int64
	fmt.Sscanf(out, "created finding #%d", &id)
	f, err := db.GetFinding(id)
	if err != nil || f.Severity != "high" || f.CVSS != 8.6 || f.CVE != "CVE-2026-1" || f.ReportMD != "## SSRF" || f.Source != "mcp" || f.Notes != "found by hand" {
		t.Fatalf("created: %+v %v", f, err)
	}
	mcpOK(t, mcpCallTool("update_finding", map[string]any{"id": float64(id), "title": "Blind SSRF in /fetch", "severity": "critical",
		"cvss": float64(9.1), "program": "acme", "platform": "h1", "notes": "", "report_md": "## Blind SSRF"}))
	reportReady(t, id)
	mcpOK(t, mcpCallTool("update_finding", map[string]any{"id": float64(id), "status": "validated"}))
	f, _ = db.GetFinding(id)
	if f.Title != "Blind SSRF in /fetch" || f.Severity != "critical" || f.CVSS != 9.1 || f.Program != "acme" || f.Notes != "" ||
		f.Status != "validated" || f.ReportMD != "## Blind SSRF" || f.Host != "api.acme.com" {
		t.Fatalf("updated: %+v", f)
	}
	for _, bad := range []map[string]any{
		{"id": float64(id), "severity": "extreme"},
		{"id": float64(id), "status": "pwned"},
		{"id": float64(id), "cvss": float64(11)},
		{"id": float64(id), "title": "  "},
		{"id": float64(id)},
		{"id": float64(999999), "title": "x"},
	} {
		if res := mcpCallTool("update_finding", bad); res["isError"] != true {
			t.Errorf("accepted %v", bad)
		}
	}
	second := &db.Finding{Title: "two", Status: "discovered"}
	_ = db.CreateFinding(second)
	mcpOK(t, mcpCallTool("update_finding", map[string]any{"id": float64(id), "report_md": "## Blind SSRF in /fetch"}))
	for _, id := range []int64{id, second.ID} { // the first one's text changed
		if res := mcpCallTool("bulk_update_findings", map[string]any{"ids": []any{float64(id)}, "status": "drafted"}); res["isError"] != true {
			t.Fatal("a finding became reportable without a checked report")
		}
		reportReady(t, id)
	}
	if out := mcpOK(t, mcpCallTool("bulk_update_findings", map[string]any{"ids": []any{float64(id), float64(second.ID), float64(424242)}, "status": "drafted"})); !strings.Contains(out, "2 finding(s)") {
		t.Fatalf("bulk: %s", out)
	}
	if out := mcpOK(t, mcpCallTool("list_findings", map[string]any{"severity": "critical", "platform": "h1"})); !strings.Contains(out, "(total 1)") {
		t.Fatalf("list by severity/platform: %s", out)
	}
	if out := mcpOK(t, mcpCallTool("delete_findings", map[string]any{"ids": []any{float64(id), float64(second.ID)}})); !strings.Contains(out, "2 finding(s) deleted") {
		t.Fatalf("delete: %s", out)
	}
	if _, err := db.GetFinding(id); err == nil {
		t.Fatal("finding still there")
	}
	if res := mcpCallTool("delete_findings", map[string]any{"ids": []any{}}); res["isError"] != true {
		t.Fatal("empty delete must error")
	}
}

// list_findings filters by program (handle, "platform handle", or __none__),
// report link and closed status, and links each program to its page.
func TestMCPListFindingsByProgram(t *testing.T) {
	withTestDB(t)
	if _, err := db.UpsertCatalogProgram(db.CatalogProgram{Source: "h1", Handle: "alibaba", URL: "https://hackerone.com/alibaba"}); err != nil {
		t.Fatal(err)
	}
	for _, f := range []*db.Finding{
		{Title: "ali-1", Host: "888kiss.aliexpress.com", Platform: "h1", Program: "alibaba", ProgramMatch: "related", Status: "discovered", ReportRef: "https://hackerone.com/reports/1"},
		{Title: "ali-2", Host: "x.aliexpress.com", Platform: "h1", Program: "alibaba", Status: "rejected"},
		{Title: "ywh-ali", Host: "y.alibaba.fr", Platform: "ywh", Program: "alibaba", Status: "discovered"},
		{Title: "orphan", Host: "nowhere.example.org", Status: "discovered"},
	} {
		if err := db.CreateFinding(f); err != nil {
			t.Fatal(err)
		}
	}
	titles := func(args map[string]any) string {
		t.Helper()
		out := mcpOK(t, mcpCallTool("list_findings", args))
		var got []string
		for _, n := range []string{"ali-1", "ali-2", "ywh-ali", "orphan"} {
			if strings.Contains(out, `"title": "`+n+`"`) {
				got = append(got, n)
			}
		}
		return strings.Join(got, ",")
	}
	for _, c := range []struct {
		args map[string]any
		want string
	}{
		{map[string]any{"program": "alibaba"}, "ali-1,ali-2,ywh-ali"},
		{map[string]any{"program": "AliBaba", "platform": "h1"}, "ali-1,ali-2"},
		{map[string]any{"program": "h1 alibaba"}, "ali-1,ali-2"},
		{map[string]any{"program": "hackerone alibaba", "hide_closed": true}, "ali-1"},
		{map[string]any{"program": "__none__"}, "orphan"},
		{map[string]any{"program": "alibaba", "report": "1"}, "ali-1"},
		{map[string]any{"program": "alibaba", "report": "0", "status": "rejected", "hide_closed": true}, "ali-2"},
	} {
		if got := titles(c.args); got != c.want {
			t.Errorf("%v: %s, want %s", c.args, got, c.want)
		}
	}
	out := mcpOK(t, mcpCallTool("list_findings", map[string]any{"program": "h1 alibaba", "hide_closed": true}))
	if !strings.Contains(out, `"program_url": "https://hackerone.com/alibaba"`) || !strings.Contains(out, `"program_match": "related"`) {
		t.Fatalf("rows carry the program link and match: %s", out)
	}
	if res := mcpCallTool("list_findings", map[string]any{"report": "yes"}); res["isError"] != true {
		t.Fatal("report must be 1 or 0")
	}
	for _, tool := range mcpTools {
		if tool.Name == "list_findings" {
			props := tool.InputSchema["properties"].(map[string]any)
			for _, k := range []string{"program", "report", "hide_closed"} {
				if props[k] == nil {
					t.Errorf("list_findings schema lacks %s", k)
				}
			}
		}
	}
}

// An agent calls a finding confirmed or reportable only when its report is ready, in
// whatever word and through whatever tool.
func TestMCPConfirmsOnlyWithAReadyReport(t *testing.T) {
	withTestDB(t)
	n := 0
	add := func() int64 {
		n++
		f := &db.Finding{Title: "Admin API answers anyone", Host: "app.example.com", Severity: "medium", Evidence: "x", FKey: fmt.Sprint("k", n)}
		if err := db.CreateFinding(f); err != nil {
			t.Fatal(err)
		}
		return f.ID
	}
	for _, c := range []struct {
		tool string
		args map[string]any
		many bool
	}{
		{"update_finding", map[string]any{"status": " validated"}, false},
		{"update_finding", map[string]any{"status": "Approved"}, false},
		{"set_finding_label", map[string]any{"verdict": "likely"}, false},
		{"set_finding_label", map[string]any{"verdict": "true_positive"}, false},
		{"set_finding_label", map[string]any{"label": "reportable"}, false},
		{"set_finding_label", map[string]any{"status": "drafted "}, false},
		{"set_finding_stage", map[string]any{"stage": "reportable"}, false},
		{"update_finding_status", map[string]any{"status": "validated\n"}, false},
		{"bulk_update_findings", map[string]any{"status": "validated "}, true},
	} {
		id := add()
		if c.args["id"] = float64(id); c.many {
			c.args["ids"] = []any{float64(id)}
		}
		if res := mcpCallTool(c.tool, c.args); !strings.Contains(mcpErrText(res), "write_finding_report") {
			t.Errorf("%s %v: %v", c.tool, c.args, res)
		}
		if f, _ := db.GetFinding(id); f.BugStatus != "pending" || f.Status != "discovered" {
			t.Errorf("%s %v: the finding is %s, %s", c.tool, c.args, f.Status, f.BugStatus)
		}
	}
	// What happened on the platform, and what is no bug, can be noted down as before.
	for _, args := range []map[string]any{{"label": "reported"}, {"status": "dup"}, {"verdict": "false_positive"}, {"label": "not_reportable"}} {
		args["id"] = float64(add())
		mcpOK(t, mcpCallTool("set_finding_label", args))
	}

	row := func(title, status string) map[string]any {
		return map[string]any{"title": title, "host": "new.example.com", "status": status, "evidence": "x"}
	}
	for name, res := range map[string]map[string]any{
		"create_finding":             mcpCallTool("create_finding", row("Not there", "Validated")),
		"bulk_add_findings":          mcpCallTool("bulk_add_findings", map[string]any{"findings": []any{row("Not there", ""), row("Not there either", " drafted")}}),
		"bulk_add_findings defaults": mcpCallTool("bulk_add_findings", map[string]any{"findings": []any{row("Not there", "")}, "defaults": map[string]any{"status": "approved"}}),
		"bulk_add_findings text":     mcpCallTool("bulk_add_findings", map[string]any{"text": "# Not there\nHost: new.example.com\nStatus: Validated\n"}),
	} {
		if !strings.Contains(mcpErrText(res), "write_finding_report") {
			t.Errorf("%s: %v", name, res)
		}
	}
	if _, total, _ := db.ListFindings(db.FindingFilter{Target: "new.example.com"}); total != 0 {
		t.Errorf("%d findings were added all the same", total)
	}
	// A person's batch is not held back.
	if res := runBulkAdd([]bulkFindingIn{{Title: "By hand", Status: "validated", Evidence: "x"}}, bulkFindingIn{}, false, false, false); res.Created != 1 || res.Rows[0].Status != "validated" {
		t.Errorf("by hand: %+v", res)
	}
}

// The check was about the old text: a new one and the status do not go together.
func TestMCPNewReportAndStatusAtOnce(t *testing.T) {
	withTestDB(t)
	f := &db.Finding{Title: "Admin API answers anyone", Host: "app.example.com", Evidence: "x"}
	if err := db.CreateFinding(f); err != nil {
		t.Fatal(err)
	}
	if err := db.UpdateFindingReport(f.ID, "# Checked"); err != nil {
		t.Fatal(err)
	}
	reportReady(t, f.ID)
	both := map[string]any{"id": float64(f.ID), "status": "validated", "report_md": "# Not checked", "title": "New"}
	if res := mcpCallTool("update_finding", both); !strings.Contains(mcpErrText(res), "Save report_md first") {
		t.Errorf("a new text with the status: %v", res)
	}
	if now, _ := db.GetFinding(f.ID); now.Status != "discovered" || now.ReportMD != "# Checked" || now.Title != f.Title {
		t.Errorf("refused, and changed: %+v", now)
	}
	both["report_md"] = "# Checked" // the same text again changes nothing
	mcpOK(t, mcpCallTool("update_finding", both))
	if now, _ := db.GetFinding(f.ID); now.Status != "validated" {
		t.Errorf("status %s", now.Status)
	}
}

// Evidence that is too long keeps every request: the longest bodies are cut, and say so.
func TestLongEvidenceStaysReadable(t *testing.T) {
	withTestDB(t)
	var list []any
	for i, size := range []int{300, 8000, 30000, 40000} {
		list = append(list, map[string]any{"kind": "exploit", "shows": fmt.Sprint("request ", i), "request": fmt.Sprintf("GET /a%d HTTP/1.1\r\nHost: app.example.com\r\n\r\n", i),
			"response": "HTTP/1.1 200 OK\r\nX-Kept: yes\r\n\r\n" + strings.Repeat("<é\"\n", size/5)})
	}
	args := map[string]any{"title": "Admin API answers anyone", "host": "app.example.com", "evidence": map[string]any{"exchanges": list}}
	res := mcpCallTool("create_finding", args)
	if out := mcpOK(t, res); !strings.Contains(out, "longest bodies were shortened") {
		t.Errorf("the answer does not say it: %s", out)
	}
	var id int64
	_, _ = fmt.Sscanf(mcpOK(t, res), "created finding #%d", &id)
	f, err := db.GetFinding(id)
	if err != nil || len(f.Evidence) > db.MaxFindingEvidence || len(f.Evidence) < db.MaxFindingEvidence*9/10 {
		t.Fatalf("%d bytes stored %v", len(f.Evidence), err)
	}
	got, _ := storedExchanges(f)
	if len(got) != 4 {
		t.Fatalf("%d of 4 requests are read", len(got))
	}
	for i, cut := range []bool{false, false, true, true} {
		e := got[i]
		if strings.HasSuffix(e.RespBody, fmt.Sprintf("... (truncated, %d bytes total)", []int{300, 8000, 30000, 40000}[i])) != cut || !strings.Contains(e.RespHead, "X-Kept: yes") || e.Status != 200 {
			t.Errorf("request %d, cut %v: %q … %q", i, cut, e.RespHead, e.RespBody[max(0, len(e.RespBody)-60):])
		}
	}

	upd := mcpCallTool("update_finding", map[string]any{"id": float64(id), "evidence": map[string]any{"exchanges": list}})
	if mcpOK(t, upd); !strings.Contains(fmt.Sprint(upd["content"]), "longest bodies were shortened") {
		t.Error("update_finding does not say it")
	}
	var bulk bulkAddResult
	mcpToolJSON(t, "bulk_add_findings", map[string]any{"findings": []any{args}, "dry_run": true, "allow_duplicates": true}, &bulk)
	if bulk.Rows[0].EvidenceNote == "" || bulk.Rows[0].EvidenceChars > db.MaxFindingEvidence {
		t.Errorf("bulk_add_findings: %+v", bulk.Rows[0])
	}
}

func TestClipEvidence(t *testing.T) {
	long := strings.Repeat("y", db.MaxFindingEvidence)
	for name, c := range map[string]struct {
		in, keeps, note string
		isJSON          bool
	}{
		"short":                  {` {"a": 1} `, `{"a": 1}`, "", true},
		"plain text":             {long + "end", "yyy", "not stored", false},
		"JSON cut already":       {`{"request":"GET / HTTP/1.1` + long, `{"request":"GET /`, "not stored", false},
		"only written longer":    {`{"response":"` + strings.Repeat(`\u003c`, 20000) + `"}`, strings.Repeat("<", 20000), "", true},
		"a long note":            {`{"request":"GET /x HTTP/1.1\r\nHost: a.example","note":"` + long + `"}`, `GET /x HTTP/1.1\r\nHost: a.example"`, "shortened", true},
		"a body without a head":  {`{"response":"` + long + `"}`, "bytes total)", "shortened", true},
		"heads longer than that": {`{"request":"GET /x HTTP/1.1\r\nX-A: ` + long + `"}`, "GET /x", "not stored", false},
	} {
		out, note := clipEvidence(c.in)
		if _, ok := evidenceJSON(out); len(out) > db.MaxFindingEvidence || ok != c.isJSON || !strings.Contains(out, c.keeps) || (c.note == "") != (note == "") || !strings.Contains(note, c.note) {
			t.Errorf("%s: %d bytes, JSON %v, note %q: %.80s", name, len(out), ok, note, out)
		}
	}
}

// The list is for choosing: the reports, up to 400 KB each, come with get_finding.
func TestMCPListFindingsLeavesReportsOut(t *testing.T) {
	withTestDB(t)
	f := &db.Finding{Title: "Admin API answers anyone", Host: "app.example.com", Notes: "seen twice"}
	if err := db.CreateFinding(f); err != nil {
		t.Fatal(err)
	}
	if err := db.UpdateFindingReport(f.ID, "# The whole report"); err != nil {
		t.Fatal(err)
	}
	if out := mcpOK(t, mcpCallTool("list_findings", map[string]any{})); strings.Contains(out, "The whole report") || !strings.Contains(out, "seen twice") {
		t.Errorf("list_findings: %s", out)
	}
	if out := mcpOK(t, mcpCallTool("get_finding", map[string]any{"id": float64(f.ID)})); !strings.Contains(out, "The whole report") {
		t.Errorf("get_finding: %s", out)
	}
	for _, tool := range mcpTools {
		if tool.Name == "list_findings" && !strings.Contains(tool.Description, "leave out report_md and evidence") {
			t.Error("the description of list_findings does not say it")
		}
	}
}

func TestMCPAsksForARewrite(t *testing.T) {
	withTestDB(t)
	f := &db.Finding{Title: "Admin API answers anyone", Host: "app.example.com"}
	if err := db.CreateFinding(f); err != nil {
		t.Fatal(err)
	}
	mcpOK(t, mcpCallTool("write_finding_report", map[string]any{"ids": []any{float64(f.ID)}, "action": "rewrite"}))
	if w, err := db.GetFindingWriteup(f.ID); err != nil || w == nil || w.Ask != db.WriteupRewrite {
		t.Errorf("queued: %+v %v", w, err)
	}
	for _, tool := range mcpTools {
		if tool.Name == "write_finding_report" {
			action := tool.InputSchema["properties"].(map[string]any)["action"].(map[string]any)
			if fmt.Sprint(action["enum"]) != "[write check rewrite]" {
				t.Errorf("actions: %v", action["enum"])
			}
		}
	}
}
