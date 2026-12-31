package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/h0tak88r/AutoAR/internal/accounts"
	"github.com/h0tak88r/AutoAR/internal/db"
)

// recordValues are one field of the rows of a list, sorted.
func recordValues(out map[string]any, name, field string) (values []string) {
	for _, r := range recordRows(out, name) {
		values = append(values, fmt.Sprint(r[field]))
	}
	slices.Sort(values)
	return values
}

func TestHuntRecordNotes(t *testing.T) {
	x := newRecordsTest(t)
	hunt := x.hunt()
	huntTestAccount(t, "app.acme.example", "acme")
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(db.SetScanPrivate("s-private", "admin", true))
	hidden := x.add(db.Finding{Title: "Admin's", Program: "acme", Platform: "h1", Module: "nuclei", ScanID: "s-private", Host: "app.acme.example"})
	open := x.add(db.Finding{Title: "IDOR", Program: "acme", Platform: "h1", Host: "app.acme.example"})
	fact := func(platform, program, kind, text, host string, findings ...int64) {
		t.Helper()
		_, _, err := db.AddEngagementFact(db.EngagementScope{Card: platform + "-" + program, Platform: platform, Program: program}, db.EngagementFact{Kind: kind, Text: text, Host: host, Findings: findings, Agent: "zoe"})
		must(err)
	}
	fact("h1", "acme", "fact", "An order can be bought for 1 USD with pw-NEVER-SHOWN", "app.acme.example", hidden, open)
	fact("h1", "acme", "observation", "The API answers slowly", "api.acme.example")
	fact("bc", "acme", "fact", "Of another acme", "app.acme.example")
	fact("manual", "beta", "fact", "Of beta", "beta.example")
	_, err := db.UpsertProgramIntel(db.ProgramIntel{Platform: "h1", Program: "Acme", Labels: []string{"fast-triage"}, Note: "They paid $1,500 for an IDOR.",
		Evidence: []db.ProgramIntelEvidence{{Bounty: "$900", Outcome: "paid"}}})
	must(err)
	must(db.CreateProgramDecision(db.ProgramDecision{Platform: "h1", Program: "acme", Decision: "chosen", Reason: "Pays 2k EUR for access control", DecidedBy: "zoe"}))
	must(db.CreateProgramDecision(db.ProgramDecision{Platform: "manual", Program: "beta", Decision: "refused", Reason: "Nothing there", DecidedBy: "zoe"}))
	tasksMu.Lock()
	list, err := loadTasks()
	must(err)
	card := TaskEngagement{ID: "card-1", Name: "Acme", Kind: "engagement", Source: "program:h1|acme", Entries: []TaskEntry{
		{ID: "e1", At: "2026-01-02T03:04:05Z", Kind: "note", Text: "Look at the export of orders"}, {ID: "e2", At: "2026-01-02T03:04:05Z", Kind: "event", Text: "Moved"}}}
	must(saveTasks(append(list, card)))
	tasksMu.Unlock()

	out, raw := x.look(hunt, "notes", nil)
	if got := recordValues(out, "notes", "kind"); !slices.Equal(got, []string{"decision", "fact", "note", "observation", "program note"}) || out["total"] != 5.0 {
		t.Errorf("notes: %s", raw)
	}
	for _, want := range []string{"bought for 1 USD with (hidden)", fmt.Sprintf(`"findings":[%d]`, open), "Labels: fast-triage", "They paid (amount) for an IDOR", "chosen: Pays (amount) for access control",
		`"date":"2026-01-02"`, "export of orders"} {
		if !strings.Contains(raw, want) {
			t.Errorf("%q is not in %s", want, raw)
		}
	}
	if own, _ := json.Marshal(out["notes"]); strings.Contains(string(own), "another acme") {
		t.Errorf("a fact of another program among the own: %s", own)
	}
	if rows, _ := otherPrograms(out); len(rows) != 1 || rows[0]["text"] != "Of another acme" { // on a host of the hunt
		t.Errorf("under other names: %v", rows)
	}
	for _, no := range []string{"NEVER-SHOWN", "1,500", "900", "zoe", "Moved", "Of beta", "Nothing there"} {
		if strings.Contains(raw, no) {
			t.Errorf("%q is in %s", no, raw)
		}
	}
	for _, c := range []struct {
		args  map[string]any
		kinds []string
	}{
		{map[string]any{"host": "acme.example"}, []string{"fact", "observation"}}, {map[string]any{"host": "api.acme.example"}, []string{"observation"}},
		{map[string]any{"text": "export ORDERS"}, []string{"note"}}, {map[string]any{"text": "nothing like it"}, nil},
	} {
		if out, raw := x.look(hunt, "notes", c.args); !slices.Equal(recordValues(out, "notes", "kind"), c.kinds) {
			t.Errorf("%v: %s", c.args, raw)
		}
	}
	for i := range 20 {
		fact("h1", "acme", "fact", fmt.Sprintf("Fact number %d", i), "")
	}
	first, _ := x.look(hunt, "notes", nil)
	if next, raw := x.look(hunt, "notes", map[string]any{"offset": first["next_offset"]}); first["next_offset"] != 20.0 || len(recordRows(next, "notes")) != 5 || next["next_offset"] != nil {
		t.Errorf("the second page: %s", raw)
	}
}

func TestHuntRecordMoney(t *testing.T) {
	for in, want := range map[string]string{
		"paid $1,500.50 today": "paid (amount) today", "€ 200 each": "(amount) each", "up to 5k USD": "up to (amount)", "USD 300 or 40 euros": "(amount) or (amount)",
		"port 8443 on 3 hosts": "port 8443 on 3 hosts", "HTTP 500 for user 12": "HTTP 500 for user 12",
	} {
		if got := huntRecordMoney.ReplaceAllString(in, "(amount)"); got != want {
			t.Errorf("%q: %q", in, got)
		}
	}
}

func TestHuntRecordPolicy(t *testing.T) {
	x := newRecordsTest(t)
	hunt := x.hunt()
	if _, err := db.SaveProgramPolicies([]db.ProgramPolicy{{Platform: "h1", Handle: "acme", Policy: "Reset password: test it with your own account.\n" + strings.Repeat("We like cats. ", 1000)}}); err != nil {
		t.Fatal(err)
	}
	if err := db.SaveProgramMetrics(db.ProgramMetrics{Platform: "h1", Handle: "acme", BountyTable: &db.BountyTable{High: 4321, Critical: 8765}, NonQualifying: []string{"Self-XSS"}, Qualifying: []string{"IDOR"}}); err != nil {
		t.Fatal(err)
	}
	var assets []db.ProgramScopeAsset
	for _, a := range []string{"app.acme.example", "docs.acme.example", "old.acme.example"} {
		assets = append(assets, db.ProgramScopeAsset{Platform: "h1", Handle: "acme", ProgramName: "Acme", Asset: a, AssetType: "URL", InScope: true})
	}
	if err := db.MergeProgramScopeInventory(assets); err != nil {
		t.Fatal(err)
	}
	if err := db.ReplaceProgramAssetTerms("h1", "acme", []db.ProgramAssetTerm{{Asset: "app.acme.example", AssetType: "URL", Eligible: 1, MaxSeverity: "critical", MaxBounty: 8765},
		{Asset: "docs.acme.example", AssetType: "URL", Eligible: 0}, {Asset: "old.acme.example", AssetType: "URL", Eligible: -1}}); err != nil {
		t.Fatal(err)
	}
	out, raw := x.look(hunt, "policy", nil)
	if !strings.HasPrefix(fmt.Sprint(out["policy"]), "Reset password: test it with your own account.\nWe like cats.") || out["next_offset"] != float64(huntRecordPolicy) ||
		fmt.Sprint(out["severities_that_pay"]) != "[high critical]" || fmt.Sprint(out["accepted"]) != "[IDOR]" || fmt.Sprint(out["not_accepted"]) != "[Self-XSS]" || out["policy_url"] != "https://hackerone.com/acme/policy" {
		t.Errorf("policy: %.600s", raw)
	}
	if got := evidenceText(out["assets"]); got != `[{"asset":"app.acme.example","max_severity":"critical","pays":"yes","type":"URL"},{"asset":"docs.acme.example","pays":"no","type":"URL"}]` || out["assets_total"] != 2.0 {
		t.Errorf("terms: %s", got)
	}
	if strings.Contains(raw, "4321") || strings.Contains(raw, "8765") {
		t.Errorf("amounts: %.600s", raw)
	}
	if out, raw := x.look(hunt, "policy", map[string]any{"host": "docs.acme.example"}); out["assets_total"] != 1.0 {
		t.Errorf("one host: %.300s", raw)
	}
	rest, raw := x.look(hunt, "policy", map[string]any{"offset": out["next_offset"]})
	if rest["next_offset"] != nil || rest["assets"] != nil || len(fmt.Sprint(out["policy"], rest["policy"])) < 14000 {
		t.Errorf("the second part: %.300s", raw)
	}
	if out, raw := x.look(x.huntOn("manual", "beta"), "policy", nil); out["policy"] != nil || out["policy_missing"] == nil {
		t.Errorf("a program without a text: %s", raw)
	}
}

func TestHuntRecordCVEs(t *testing.T) {
	x := newRecordsTest(t)
	hunt := x.hunt()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	for host, techs := range map[string]string{"blog.acme.example": "WordPress:6.4.1,PHP:8.1,Contact Form 7:5.8", "app.acme.example": "Nginx:1.25,Go", "careers.acme.example": "GitLab", "app.beta.example": "Grafana"} {
		root := strings.SplitN(host, ".", 2)[1]
		must(db.InsertSubdomain(root, host, true, "", "https://"+host, 0, 200))
		must(db.UpdateSubdomainFull(root, host, techs, "", 200, true))
	}
	cve := func(id, about, kind, template string, score float64) {
		t.Helper()
		must(db.UpsertCVE(db.CVERecord{CVEID: id, Description: about, CVSSScore: score, Severity: "high", PublishedAt: "2026-02-03T00:00:00Z", PoCPublished: kind != "", PoCKind: kind, TemplateStatus: template, ScanID: "scan-NEVER"}))
	}
	cve("CVE-2026-1001", "WordPress core before 6.4.2 allows SQL injection.", "", "", 9.8)
	cve("CVE-2026-1002", "nginx 1.25 has a request smuggling bug.", "exploit", "", 7.5)
	cve("CVE-2026-1003", "The Contact Form 7 plugin for WordPress allows file upload.", "version-only", "merged", 8.1)
	cve("CVE-2026-1004", "The Other Gallery plugin for WordPress is vulnerable to XSS.", "exploit", "merged", 9.9)
	cve("CVE-2026-1005", "A shop written in PHP has a bug that lets users go on.", "exploit", "", 9.9)
	cve("CVE-2026-1006", "GitLab lets users read projects.", "exploit", "", 9.9)
	cve("CVE-2026-1007", "Grafana lets users read files.", "exploit", "", 9.9)
	cve("CVE-2026-1008", "WordPress core is said to have a bug.", "exploit", "", 9.9)
	cve("CVE-2026-1009", "In PHP before 8.1.9 a header is parsed wrongly.", "", "", 5)
	_, err := db.FlagCVE("CVE-2026-1008", db.CVEFlagFalsePositive, "no such bug", "zoe")
	must(err)
	must(db.SaveCVETemplate(db.CVETemplate{CVEID: "CVE-2026-1001", Source: "agent", TemplateID: "CVE-2026-1001", Body: "id: CVE-2026-1001\ninfo:\n  name: test\n", SavedBy: "zoe"}))

	out, raw := x.look(hunt, "cves", nil)
	var ids []string
	for _, r := range recordRows(out, "cves") {
		ids = append(ids, fmt.Sprint(r["cve"]))
	}
	if !slices.Equal(ids, []string{"CVE-2026-1002", "CVE-2026-1003", "CVE-2026-1001", "CVE-2026-1009"}) {
		t.Errorf("cves: %v %s", ids, raw)
	}
	if got := evidenceText(recordRows(out, "cves")[0]); got != `{"about":"nginx 1.25 has a request smuggling bug.","cve":"CVE-2026-1002","hosts":["app.acme.example"],"hosts_total":1,"poc":"real: it exploits the bug","published":"2026-02-03","score":7.5,"severity":"high","technologies":["Nginx 1.25"],"template":"none"}` {
		t.Errorf("row: %s", got)
	}
	if strings.Contains(raw, "NEVER") {
		t.Errorf("the scan of a CVE: %s", raw)
	}
	if out, raw := x.look(hunt, "cves", map[string]any{"host": "blog.acme.example", "text": "upload"}); !slices.Equal(recordValues(out, "cves", "cve"), []string{"CVE-2026-1003"}) {
		t.Errorf("by host and word: %s", raw)
	}
	if out, raw := x.look(hunt, "cves", map[string]any{"text": "cve-2026-1001"}); !strings.Contains(fmt.Sprint(out["template_text"]), "id: CVE-2026-1001\ninfo:\n  name: test") || !strings.Contains(raw, `"template":"saved in AutoAR"`) || strings.Contains(raw, "zoe") {
		t.Errorf("one: %s", raw)
	}
	for _, id := range []string{"CVE-2026-1008", "CVE-2026-9999"} {
		if code, _, raw := x.ask(map[string]any{"task": hunt, "created": time.Now().Unix(), "action": "cves", "text": id}); code != http.StatusNotFound {
			t.Errorf("%s: %d %s", id, code, raw)
		}
	}
}

func TestHuntRecordCVENames(t *testing.T) {
	techs := map[string]*huntRecordTech{}
	for _, n := range []string{"nginx", "node.js", "go", "wordpress", "jquery", "apache http server"} {
		techs[n] = &huntRecordTech{name: n}
	}
	for about, want := range map[string]string{
		"nginx, before 1.2":                                "nginx",
		"the file nginx.conf of a tool":                    "",
		"mynginx and nginx-ui":                             "",
		"go to the page":                                   "go",
		"Users go on":                                      "",
		"In Node.js 20 a bug":                              "node.js",
		"A tool for Node.js":                               "",
		"Apache HTTP Server 2.4 and nginx.":                "apache http server nginx",
		"A jQuery plugin":                                  "",
		"jQuery before 3.5 passes HTML":                    "jquery",
		"See https://example.com/wordpress/advisory of it": "",
	} {
		if got := strings.Join(cveNames(about, techs), " "); got != want {
			t.Errorf("%q: %q, want %q", about, got, want)
		}
	}
}

// clientSideScan stores what a client-side scan writes.
func clientSideScan(t *testing.T, id, target string, at time.Time, rows ...[3]string) {
	t.Helper()
	list := make([]map[string]any, len(rows))
	for i, r := range rows {
		list[i] = map[string]any{"matched-at": r[0], "module": "js-clientside", "severity": "medium", "pattern_type": r[1], "match": r[2]}
	}
	b, _ := json.Marshal(list)
	const name = "js-clientside-vulnerabilities.json"
	if err := db.CreateScan(&db.ScanRecord{ScanID: id, ScanType: "clientside", Target: target, Status: "completed", StartedAt: at}); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(getScanResultsDir(id), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(getScanResultsDir(id)+"/"+name, b, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := db.AppendScanArtifact(&db.ScanArtifact{ScanID: id, FileName: name, Key: id + "/" + name, SizeBytes: int64(len(b)), CreatedAt: at}); err != nil {
		t.Fatal(err)
	}
}

func TestHuntRecordLeads(t *testing.T) {
	x := newRecordsTest(t)
	t.Chdir(t.TempDir())
	t.Setenv("AUTOAR_RESULTS_DIR", "")
	hunt := x.hunt()
	now := time.Now().UTC()
	app := "https://app.acme.example/js/main.js"
	clientSideScan(t, "s-old", "app.acme.example", now.Add(-48*time.Hour), [3]string{app, "DOM XSS Sink: document.write", "document.write(old)"})
	clientSideScan(t, "s-new", "app.acme.example", now,
		[3]string{app, "DOM XSS Source: location.hash", "location.hash"}, [3]string{app, "DOM XSS Sink: document.write", "document.write(q)"},
		[3]string{app, "Sensitive Storage: credential stored via setItem", "setItem('token','opaque-token-0123456789')"},
		[3]string{"https://app.acme.example/js/chat.0123456789ab.js", "postMessage: message listener (verify origin check)", `addEventListener("message"`},
		[3]string{"https://app.acme.example/js/chat.ba9876543210.js", "postMessage: message listener (verify origin check)", `addEventListener("message"`},
		[3]string{"https://cdn.example.net/widget.js", "Prototype Pollution: write through __proto__ / constructor.prototype", "a.__proto__[k]=v"},
		[3]string{"https://careers.acme.example/x.js", "DOM XSS Sink: document.write", "document.write(z)"})
	clientSideScan(t, "s-private", "shop.example", now, [3]string{"https://shop.example/p.js", "DOM XSS Sink: document.write", "document.write(p)"})
	clientSideScan(t, "s-beta", "beta.example", now, [3]string{"https://beta.example/b.js", "DOM XSS Sink: document.write", "document.write(b)"})
	if err := db.SetScanPrivate("s-private", "admin", true); err != nil {
		t.Fatal(err)
	}
	out, raw := x.look(hunt, "leads", nil)
	rows := recordRows(out, "leads")
	if out["total"] != 3.0 || len(rows) != 3 {
		t.Fatalf("leads: %s", raw)
	}
	if rows[0]["script"] != app || rows[0]["source_and_sink"] != true || rows[0]["candidates_total"] != 2.0 || !strings.Contains(evidenceText(rows[0]), `"place":"document.write(q)"`) {
		t.Errorf("first: %s", evidenceText(rows[0]))
	}
	for _, r := range rows[1:] {
		switch s := fmt.Sprint(r["script"]); {
		case strings.Contains(s, "/chat."):
			if r["other_builds"] != 1.0 {
				t.Errorf("builds: %v", r)
			}
		case s == "https://cdn.example.net/widget.js":
			if r["loaded_from"] != "app.acme.example" {
				t.Errorf("of another host: %v", r)
			}
		default:
			t.Errorf("not of the hunt: %s", s)
		}
	}
	for _, no := range []string{"opaque-", "write(old)", "careers", "shop.example", "beta"} {
		if strings.Contains(raw, no) {
			t.Errorf("%q is in %s", no, raw)
		}
	}
	if out, raw := x.look(hunt, "leads", map[string]any{"text": "postmessage"}); out["total"] != 1.0 {
		t.Errorf("by word: %s", raw)
	}
	if out, raw := x.look(hunt, "leads", map[string]any{"host": "shop.example"}); out["total"] != 0.0 {
		t.Errorf("of a private scan: %s", raw)
	}
}

func TestHuntRecordChanges(t *testing.T) {
	x := newRecordsTest(t)
	hunt := x.hunt()
	for _, m := range []db.MonitorChange{
		{TargetType: "subdomain", Domain: "acme.example", ChangeType: "status_changed", Detail: `{"subdomain":"app.acme.example","old_http_status":0,"new_http_status":0,"old_https_status":403,"new_https_status":200}`},
		{TargetType: "subdomain", Domain: "acme.example", ChangeType: "new_js_endpoint", Detail: `{"endpoint":"/api/v3/orders","source_js":"https://app.acme.example/main.js"}`},
		{TargetType: "subdomain", Domain: "acme.example", ChangeType: "new_subdomain", Detail: `{"subdomain":"careers.acme.example"}`},
		{TargetType: "url", Domain: "https://shop.example/cart", ChangeType: "content_changed", Detail: `{"old_match":"v1","new_match":"v2"}`},
		{TargetType: "ports", Domain: "api.acme.example", ChangeType: "port_opened", Detail: `{"target":"acme","host":"api.acme.example","port":8443,"service":"https-alt"}`},
		{TargetType: "ports", Domain: "203.0.113.9", ChangeType: "port_opened", Detail: `{"port":22}`},
		{TargetType: "subdomain", Domain: "beta.example", ChangeType: "new_subdomain", Detail: `{"subdomain":"beta.example"}`},
		{TargetType: "subdomain", Domain: "notacme.example", ChangeType: "new_subdomain", Detail: `{"subdomain":"www.notacme.example"}`},
	} {
		if err := db.InsertMonitorChange(&m); err != nil {
			t.Fatal(err)
		}
	}
	out, raw := x.look(hunt, "changes", nil)
	if got := recordValues(out, "changes", "detail"); !slices.Equal(got, []string{"/api/v3/orders in https://app.acme.example/main.js", "https 403 to 200", "https://shop.example/cart: v1 to v2", "port 8443 https-alt"}) || out["days"] != 30.0 {
		t.Errorf("changes: %s", raw)
	}
	if out, raw := x.look(hunt, "changes", map[string]any{"host": "app.acme.example", "text": "status"}); out["total"] != 1.0 || !strings.Contains(raw, `"change":"status changed"`) {
		t.Errorf("by host: %s", raw)
	}
}

func TestHuntRecordReports(t *testing.T) {
	x := newRecordsTest(t)
	hunt := x.hunt()
	up := true
	h1 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !up {
			http.Error(w, "down", http.StatusInternalServerError)
			return
		}
		_, _ = w.Write([]byte(`{"data":[{"id":55,"attributes":{"title":"Titles can be changed","substate":"resolved","cwe":"IDOR","total_awarded_amount":777},"relationships":{"program":{"data":{"attributes":{"handle":"acme"}}}}}]}`))
	}))
	oldBase, oldAccounts := submissionsH1Base, submissionsAccounts
	submissionsH1Base = h1.URL
	submissionsAccounts = func(string) []accounts.Account { return []accounts.Account{{Username: "u", Token: "t"}} }
	forget := func() {
		h1DisclosedMu.Lock()
		h1DisclosedCache = map[string]h1DisclosedEntry{}
		h1DisclosedMu.Unlock()
	}
	forget()
	t.Cleanup(func() { h1.Close(); submissionsH1Base, submissionsAccounts = oldBase, oldAccounts; forget() })
	if _, err := db.UpsertPlatformSubmissions([]db.PlatformSubmission{
		{Platform: "h1", ReportID: "1", Title: "IDOR in orders", ProgramHandle: "acme", State: "resolved", Status: "resolved", Severity: "high", Bounty: 777, Currency: "USD", SubmittedAt: 1767323045, Reporter: "zoe"},
		{Platform: "h1", ReportID: "2", Title: "Missing header", ProgramHandle: "Acme", State: "informative", Status: "informative", SubmittedAt: 1767323046},
		{Platform: "bc", ReportID: "3", Title: "Of another acme", ProgramHandle: "acme", SubmittedAt: 1767323046},
		{Platform: "h1", ReportID: "4", Title: "Of beta", ProgramHandle: "beta", SubmittedAt: 1767323046},
		{Platform: "h1", ReportID: "5", Title: "Of one that is only called so", Program: "Acme", ProgramHandle: "acme-labs", SubmittedAt: 1767323046},
	}); err != nil {
		t.Fatal(err)
	}
	out, raw := x.look(hunt, "reports", nil)
	if got := recordValues(out, "reports", "title"); !slices.Equal(got, []string{"IDOR in orders", "Missing header", "Titles can be changed"}) || strings.Contains(raw, "777") || strings.Contains(raw, "zoe") {
		t.Errorf("reports: %s", raw)
	}
	if !strings.Contains(raw, `"paid":true,"date":"2026-01-02"`) || !strings.Contains(raw, `{"from":"disclosed","title":"Titles can be changed","state":"resolved","class":"IDOR"}`) {
		t.Errorf("rows: %s", raw)
	}
	if out, raw := x.look(hunt, "reports", map[string]any{"text": "idor"}); out["total"] != 2.0 {
		t.Errorf("by word: %s", raw)
	}
	up = false
	forget()
	if out, raw := x.look(hunt, "reports", nil); out["total"] != 2.0 || out["missing"] == nil {
		t.Errorf("HackerOne is down: %s", raw)
	}
	if out, raw := x.look(x.huntOn("manual", "beta"), "reports", nil); out["total"] != 0.0 {
		t.Errorf("a program that is on no platform: %s", raw)
	}
}
