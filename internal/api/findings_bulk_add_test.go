package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"

	"github.com/h0tak88r/AutoAR/internal/db"
)

// The document a batch of write-ups actually arrives in: numbered headings,
// metadata lines under each, sub-headings inside, and a fenced block that
// contains both a '#' comment and a '---' line — neither of which may split it.
const batchDoc = "# Finding 01 — Embed bridge accepts a session message from any origin\n" +
	"Host: https://app.example.com/sign\n" +
	"Program: ywh acme-bug-bounty-program\n" +
	"Severity: High\n" +
	"CVSS: 7.5 (High)\n" +
	"Report: https://yeswehack.com/reports/12345\n" +
	"PoC: https://poc.example.com/embed.html\n" +
	"\n" +
	"## Steps to reproduce\n" +
	"```bash\n" +
	"# not a heading\n" +
	"---\n" +
	"curl https://app.example.com/sign\n" +
	"```\n" +
	"Impact: an attacker hosting the page reads the session blob.\n" +
	"\n" +
	"# Finding 02 — Stored XSS via the greeting text of the chat\n" +
	"Host: guest.example.com\n" +
	"Severity: medium\n" +
	"\n" +
	"The guest page renders the greeting unescaped.\n"

func TestParseFindingBatchReadsAWriteUpDocument(t *testing.T) {
	rows, err := parseFindingBatch(batchDoc)
	if err != nil {
		t.Fatalf("parseFindingBatch: %v", err)
	}
	if len(rows) != 2 {
		t.Fatalf("got %d findings, want 2 — the fenced '#'/'---' lines must not split a block", len(rows))
	}
	a := rows[0]
	if a.Title != "Embed bridge accepts a session message from any origin" {
		t.Errorf("title = %q — the 'Finding 01 —' numbering should be stripped", a.Title)
	}
	if a.Host != "https://app.example.com/sign" {
		t.Errorf("host = %q, want the raw value (the URL is reduced at save time)", a.Host)
	}
	if a.Program != "ywh acme-bug-bounty-program" {
		t.Errorf("program = %q", a.Program)
	}
	if a.Severity != "high" {
		t.Errorf("severity = %q, want high (from \"High\")", a.Severity)
	}
	if a.CVSS != 7.5 {
		t.Errorf("cvss = %v, want 7.5 (from \"7.5 (High)\")", a.CVSS)
	}
	if a.ReportRef != "https://yeswehack.com/reports/12345" || a.PocRef != "https://poc.example.com/embed.html" {
		t.Errorf("links = %q / %q", a.ReportRef, a.PocRef)
	}
	// The whole block is the report — heading, steps, code fence and all.
	if !strings.HasPrefix(a.ReportMD, "# Finding 01 —") || !strings.Contains(a.ReportMD, "curl https://app.example.com/sign") {
		t.Errorf("report_md did not keep the block:\n%s", a.ReportMD)
	}
	// "Impact:" is prose, not a field — it stays in the report and sets nothing.
	if a.Notes != "" {
		t.Errorf("notes = %q — only the listed keys are read", a.Notes)
	}
	if rows[1].Title != "Stored XSS via the greeting text of the chat" || rows[1].Severity != "medium" {
		t.Errorf("second finding = %+v", rows[1])
	}
	if rows[1].Program != "" {
		t.Errorf("second finding picked up the first one's program: %q", rows[1].Program)
	}
}

// A document filed under ## with ### inside splits on the ## write-ups, not the
// sub-headings: the splitter is the shallowest level present.
func TestParseFindingBatchSplitsOnTheShallowestHeading(t *testing.T) {
	rows, err := parseFindingBatch("## One\n### Detail\nbody\n\n## Two\n### Detail\nbody\n")
	if err != nil {
		t.Fatalf("parseFindingBatch: %v", err)
	}
	if len(rows) != 2 {
		t.Fatalf("got %d, want 2", len(rows))
	}
	if rows[0].Title != "One" || rows[1].Title != "Two" {
		t.Errorf("titles = %q, %q", rows[0].Title, rows[1].Title)
	}
}

// With no headings at all, a rule separates the write-ups and the first real
// line is the title.
func TestParseFindingBatchSplitsOnRules(t *testing.T) {
	rows, err := parseFindingBatch("Open redirect in /go\nHost: a.example.com\n\n---\n\nIDOR in /api/invoices\nHost: b.example.com\n")
	if err != nil {
		t.Fatalf("parseFindingBatch: %v", err)
	}
	if len(rows) != 2 {
		t.Fatalf("got %d, want 2", len(rows))
	}
	if rows[0].Title != "Open redirect in /go" || rows[0].Host != "a.example.com" {
		t.Errorf("first = %+v", rows[0])
	}
	if rows[1].Title != "IDOR in /api/invoices" {
		t.Errorf("second title = %q", rows[1].Title)
	}
}

func TestParseFindingBatchRejectsATitlelessPaste(t *testing.T) {
	if _, err := parseFindingBatch("   \n\n  "); err == nil {
		t.Fatal("an empty paste should not parse into findings")
	}
}

// The whole point of the batch: each finding lands COMPLETE. CreateFinding's
// INSERT covers neither report_md nor poc_ref, so a batch that only called it
// would store the findings and silently drop every report.
func TestBulkAddStoresTheReportAndLinks(t *testing.T) {
	setupCredsTestDB(t)

	res := runBulkAdd(mustParse(t, batchDoc), bulkFindingIn{Status: "drafted"}, false, false, false)
	if res.Created != 2 || res.Errors != 0 {
		t.Fatalf("created=%d errors=%d rows=%+v", res.Created, res.Errors, res.Rows)
	}
	f, err := db.GetFinding(res.Rows[0].ID)
	if err != nil || f == nil {
		t.Fatalf("GetFinding: %v", err)
	}
	if !strings.Contains(f.ReportMD, "Steps to reproduce") {
		t.Errorf("report_md was not stored: %q", f.ReportMD)
	}
	if f.PocRef != "https://poc.example.com/embed.html" {
		t.Errorf("poc_ref = %q", f.PocRef)
	}
	if f.ReportRef != "https://yeswehack.com/reports/12345" {
		t.Errorf("report_ref = %q", f.ReportRef)
	}
	if f.Host != "app.example.com" {
		t.Errorf("host = %q — a pasted URL should reduce to the hostname", f.Host)
	}
	if f.Platform != "ywh" || f.Program != "acme-bug-bounty-program" {
		t.Errorf("program = %q/%q — the \"ywh <handle>\" label should split", f.Platform, f.Program)
	}
	if f.Status != "drafted" {
		t.Errorf("status = %q, want the batch default", f.Status)
	}
	// The second row had no program line, so the batch default applies there.
	second, _ := db.GetFinding(res.Rows[1].ID)
	if second == nil || second.Severity != "medium" {
		t.Errorf("second finding = %+v", second)
	}
}

// Re-pasting a batch is the normal accident. The second run must report the
// rows as already stored instead of doubling the pipeline.
func TestBulkAddSkipsFindingsAlreadyStored(t *testing.T) {
	setupCredsTestDB(t)

	first := runBulkAdd(mustParse(t, batchDoc), bulkFindingIn{}, false, false, false)
	if first.Created != 2 {
		t.Fatalf("first run created %d, want 2", first.Created)
	}
	again := runBulkAdd(mustParse(t, batchDoc), bulkFindingIn{}, false, false, false)
	if again.Created != 0 || again.Duplicates != 2 {
		t.Fatalf("second run: created=%d duplicates=%d, want 0/2", again.Created, again.Duplicates)
	}
	if again.Rows[0].DuplicateOf != first.Rows[0].ID {
		t.Errorf("duplicate_of = %d, want %d", again.Rows[0].DuplicateOf, first.Rows[0].ID)
	}
	// Opting in writes them anyway.
	forced := runBulkAdd(mustParse(t, batchDoc), bulkFindingIn{}, false, true, false)
	if forced.Created != 2 {
		t.Errorf("allow_duplicates created %d, want 2", forced.Created)
	}
}

// A dry run must look exactly like the real one and write nothing.
func TestBulkAddDryRunWritesNothing(t *testing.T) {
	setupCredsTestDB(t)

	res := runBulkAdd(mustParse(t, batchDoc), bulkFindingIn{}, true, false, false)
	if res.Created != 0 || len(res.Rows) != 2 {
		t.Fatalf("dry run: created=%d rows=%d", res.Created, len(res.Rows))
	}
	for _, r := range res.Rows {
		if r.Action != "ready" || r.ID != 0 {
			t.Errorf("row %+v — a dry run creates nothing", r)
		}
	}
	if id, _ := db.FindingIDByTitleHost("Finding 02", "guest.example.com", false); id != 0 {
		t.Error("a dry run wrote a finding")
	}
}

// A batch must not be a way around the validation the single-finding paths do.
func TestBulkAddRejectsBadRowsWithoutLosingTheGoodOnes(t *testing.T) {
	setupCredsTestDB(t)

	rows := []bulkFindingIn{
		{Title: "good one", Host: "ok.example.com"},
		{Title: "", Host: "x.example.com"},
		{Title: "bad link", ReportRef: "javascript:alert(1)"},
		{Title: "bad severity", Severity: "catastrophic"},
		{Title: "bad cvss", CVSS: 42},
		{Title: "bad poc", PocRef: "data:text/html,x"},
	}
	res := runBulkAdd(rows, bulkFindingIn{}, false, false, false)
	if res.Created != 1 {
		t.Fatalf("created=%d, want only the good row", res.Created)
	}
	if res.Errors != 5 {
		t.Fatalf("errors=%d, want 5; rows=%+v", res.Errors, res.Rows)
	}
	if res.Rows[0].Action != "created" {
		t.Errorf("the valid row did not land: %+v", res.Rows[0])
	}
	for _, r := range res.Rows[1:] {
		if r.Action != "error" || r.Error == "" {
			t.Errorf("row %+v should carry a reason", r)
		}
	}
}

func mustParse(t *testing.T, doc string) []bulkFindingIn {
	t.Helper()
	rows, err := parseFindingBatch(doc)
	if err != nil {
		t.Fatalf("parseFindingBatch: %v", err)
	}
	return rows
}

// A write-up that names only its host should still land attributed: the host
// already says which program it is, and repeating the program on every block
// is the friction this feature exists to remove.
func TestBulkAddResolvesTheProgramFromTheHost(t *testing.T) {
	setupCredsTestDB(t)
	invalidateHostProgramCache()

	addProgram(t, map[string]any{
		"handle": "acme", "platform": "bc", "scope": []any{"acme.com", "*.acme.com"},
	})
	invalidateHostProgramCache()

	res := runBulkAdd([]bulkFindingIn{
		{Title: "IDOR in /api/invoices", Host: "api.acme.com"},
		{Title: "Stale cert", Host: "unknown.example"},
	}, bulkFindingIn{}, false, false, false)
	if res.Created != 2 {
		t.Fatalf("created=%d rows=%+v", res.Created, res.Rows)
	}
	got, err := db.GetFinding(res.Rows[0].ID)
	if err != nil || got == nil {
		t.Fatalf("GetFinding: %v", err)
	}
	if got.Program != "acme" || got.Platform != "bc" {
		t.Errorf("program = %q/%q, want bc/acme from the host", got.Platform, got.Program)
	}
	if got.ProgramMatch != "in" {
		t.Errorf("program_match = %q, want in", got.ProgramMatch)
	}
	if res.Rows[0].Program != "acme" {
		t.Errorf("the preview row should show the resolved program, got %q", res.Rows[0].Program)
	}
	// A host under no program keeps none — nothing is guessed.
	other, _ := db.GetFinding(res.Rows[1].ID)
	if other == nil || other.Program != "" {
		t.Errorf("unknown.example was attributed to %q", other.Program)
	}
}

// An explicit program on the row always wins over whatever the host resolves to.
func TestBulkAddKeepsAnExplicitProgram(t *testing.T) {
	setupCredsTestDB(t)
	invalidateHostProgramCache()

	addProgram(t, map[string]any{"handle": "acme", "platform": "bc", "scope": []any{"*.acme.com"}})
	invalidateHostProgramCache()

	res := runBulkAdd([]bulkFindingIn{
		{Title: "x", Host: "api.acme.com", Program: "ywh acme-vdp"},
	}, bulkFindingIn{}, false, false, false)
	got, _ := db.GetFinding(res.Rows[0].ID)
	if got == nil || got.Program != "acme-vdp" || got.Platform != "ywh" {
		t.Errorf("program = %+v, want the row's own ywh/acme-vdp", got)
	}
}

// A member's batch says nothing about a private scan's finding: not that it is there,
// and the member's own write-up is not dropped because of it.
func TestBulkAddKeepsPrivateFindingsToTheAdmin(t *testing.T) {
	r, _ := mcpTestSetup(t)
	_, tok := mcpMemberIssue(t, "teammate")
	batch := func(title string) string {
		return `{"findings":[{"title":"` + title + `","host":"hidden.example.com"}]}`
	}
	for i, title := range []string{"Open redirect in /go", "Open redirect in /out", "Open redirect in /to"} {
		scan := fmt.Sprintf("p%d", i)
		if err := db.CreateFinding(&db.Finding{Title: title, Host: "hidden.example.com", ScanID: scan}); err != nil {
			t.Fatal(err)
		}
		if err := db.SetScanPrivate(scan, "admin", true); err != nil {
			t.Fatal(err)
		}
	}
	for role, c := range map[string]struct{ title, want string }{
		"member":  {"Open redirect in /go", `"action":"created"`},
		roleAdmin: {"Open redirect in /out", `"action":"duplicate"`},
	} {
		g := gin.New()
		g.Use(func(c *gin.Context) { c.Set("auth_sub", "u"); c.Set("auth_role", role) })
		g.POST("/bulk-add", apiFindingsBulkAdd)
		w := httptest.NewRecorder()
		g.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/bulk-add", strings.NewReader(batch(c.title))))
		if !strings.Contains(w.Body.String(), c.want) {
			t.Errorf("%s: %s, want %s", role, w.Body, c.want)
		}
	}
	var args map[string]any
	if err := json.Unmarshal([]byte(batch("Open redirect in /to")), &args); err != nil {
		t.Fatal(err)
	}
	_, out := mcpCall(t, r, tok, "tools/call", map[string]any{"name": "bulk_add_findings", "arguments": args}, 1)
	if b, _ := json.Marshal(out); strings.Contains(string(b), "duplicate_of") {
		t.Errorf("a member's token: %s", b)
	}
}

// Links of reports, one per line, are findings that the submissions sync fills in.
func TestBulkAddTakesReportLinks(t *testing.T) {
	setupCredsTestDB(t)
	text := "https://hackerone.com/reports/7001\n https://hackerone.com/reports/7002#activity-9 \n\nhttps://hackerone.com/reports/7001\n"
	rows, err := parseFindingBatch(text)
	if err != nil || len(rows) != 2 {
		t.Fatalf("parsed %+v, %v", rows, err)
	}
	if dry := runBulkAdd(rows, bulkFindingIn{Status: "drafted"}, true, false, false); dry.Total != 2 || dry.Created+dry.Duplicates+dry.Errors != 0 {
		t.Fatalf("preview: %+v", dry)
	}
	res := runBulkAdd(rows, bulkFindingIn{Status: "drafted"}, false, false, false)
	if res.Created != 2 || res.Errors != 0 {
		t.Fatalf("added: %+v", res)
	}
	f, err := db.GetFinding(res.Rows[1].ID)
	if err != nil || f.Title != "Report 7002" || f.Platform != "h1" || f.Status != "submitted" || f.Module != "platform-report" || f.ReportRef != "https://hackerone.com/reports/7002#activity-9" {
		t.Errorf("stored %+v, %v", f, err)
	}
	if again := runBulkAdd(rows, bulkFindingIn{}, false, false, false); again.Created != 0 || again.Duplicates != 2 || again.Rows[0].DuplicateOf != res.Rows[0].ID {
		t.Errorf("a second time: %+v", again)
	}
	for _, other := range []string{"", "see https://hackerone.com/reports/7001", "https://example.com/reports/7001", "https://hackerone.com/acme", "# Bug\nReport: https://hackerone.com/reports/7001"} {
		if got := parseReportLinks(other); got != nil {
			t.Errorf("%q read as links: %+v", other, got)
		}
	}
}
