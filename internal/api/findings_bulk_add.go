package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"slices"
	"sort"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/utils"
)

// Bulk add: put a batch of hand-written findings into the pipeline in one go,
// each with its program, its links and its full report.
//
// Adding them one at a time through the single-finding dialog loses the report
// (that form has no report field at all) and the links, so a hunt that produced
// six write-ups meant six dialogs plus six trips through the report editor. A
// batch arrives here either as JSON rows or as the markdown document the
// write-ups already live in, and lands complete: program, report link, PoC link
// and report body all stored on the created finding.

// maxBulkFindings caps one call. A paste far beyond this is a mistake (a whole
// notes file, a scan export), not a batch of write-ups.
const maxBulkFindings = 200

type bulkFindingIn struct {
	Title     string  `json:"title"`
	Host      string  `json:"host"`
	Program   string  `json:"program"`
	Platform  string  `json:"platform"`
	Severity  string  `json:"severity"`
	CVSS      float64 `json:"cvss"`
	CVE       string  `json:"cve"`
	Status    string  `json:"status"`
	MatchedAt string  `json:"matched_at"`
	Notes     string  `json:"notes"`
	ReportRef string  `json:"report_ref"`
	PocRef    string  `json:"poc_ref"`
	ReportMD  string  `json:"report_md"`
	Source    string  `json:"source"`
	// Evidence is what was observed (request, response excerpt, the
	// differential), as text or JSON. It is stored on the finding and shown
	// in its detail view; unlike Notes it is kept out of the list and search.
	Evidence string `json:"evidence"`
	// report is the platform's id of the report that the row is only a link to.
	report string
	agent  bool // it came over MCP: a program AutoAR does not know is looked up by the host
}

type bulkAddRequest struct {
	// Findings are explicit rows; Text is a markdown document to parse. Both
	// may be sent — the parsed rows are appended to the explicit ones.
	Findings []bulkFindingIn `json:"findings"`
	Text     string          `json:"text"`
	// Defaults fill any field a row left empty (one program for the batch).
	Defaults bulkFindingIn `json:"defaults"`
	// DryRun parses and checks without writing, so the dashboard can show
	// exactly what it is about to create.
	DryRun bool `json:"dry_run"`
	// AllowDuplicates writes rows whose title+host already exists.
	AllowDuplicates bool `json:"allow_duplicates"`
}

type bulkAddRow struct {
	Index       int    `json:"index"`
	Title       string `json:"title"`
	Host        string `json:"host,omitempty"`
	Program     string `json:"program,omitempty"`
	Platform    string `json:"platform,omitempty"`
	Severity    string `json:"severity,omitempty"`
	Status      string `json:"status,omitempty"`
	ReportRef   string `json:"report_ref,omitempty"`
	PocRef      string `json:"poc_ref,omitempty"`
	ReportChars int    `json:"report_chars,omitempty"`
	// EvidenceChars is how much evidence will be / was stored (after the cap).
	EvidenceChars int `json:"evidence_chars,omitempty"`
	// EvidenceNote says when it was too long to be stored whole.
	EvidenceNote string `json:"evidence_note,omitempty"`
	Filed        string `json:"filed,omitempty"` // under another program than the row named, and why
	// Action: ready (dry run) | created | duplicate | error.
	Action      string `json:"action"`
	ID          int64  `json:"id,omitempty"`
	DuplicateOf int64  `json:"duplicate_of,omitempty"`
	Error       string `json:"error,omitempty"`
}

type bulkAddResult struct {
	DryRun     bool         `json:"dry_run"`
	Total      int          `json:"total"`
	Created    int          `json:"created"`
	Duplicates int          `json:"duplicates"`
	Errors     int          `json:"errors"`
	Rows       []bulkAddRow `json:"rows"`
}

// POST /api/findings/bulk-add
func apiFindingsBulkAdd(c *gin.Context) {
	_ = db.Init()
	var req bulkAddRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid JSON body"})
		return
	}
	rows := append([]bulkFindingIn(nil), req.Findings...)
	if strings.TrimSpace(req.Text) != "" {
		parsed, err := parseFindingBatch(req.Text)
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
		rows = append(rows, parsed...)
	}
	if len(rows) == 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "nothing to add — send findings[] or text with at least one '# Title' heading"})
		return
	}
	if len(rows) > maxBulkFindings {
		c.JSON(http.StatusBadRequest, gin.H{"error": fmt.Sprintf("%d findings in one batch; the limit is %d", len(rows), maxBulkFindings)})
		return
	}
	res := runBulkAdd(rows, req.Defaults, req.DryRun, req.AllowDuplicates, !requestIsAdmin(c))
	if !req.DryRun && res.Created > 0 {
		if slices.ContainsFunc(rows, func(in bulkFindingIn) bool { return in.report != "" }) {
			go func() {
				defer utils.RecoverPanic("submissions-sync:links")
				runSubmissionsSync()
			}()
		}
		audit(c, "findings.bulk-add", "", fmt.Sprintf("%d created, %d duplicate, %d failed", res.Created, res.Duplicates, res.Errors))
	}
	c.JSON(http.StatusOK, res)
}

func runBulkAdd(rows []bulkFindingIn, defaults bulkFindingIn, dryRun, allowDupes, member bool) bulkAddResult {
	out := bulkAddResult{DryRun: dryRun, Total: len(rows), Rows: make([]bulkAddRow, 0, len(rows))}
	var stored recordPrograms
	for i, raw := range rows {
		in := applyBulkDefaults(raw, defaults)
		row := bulkAddRow{
			Index: i, Title: in.Title, Host: in.Host, Program: in.Program, Platform: in.Platform,
			Severity: in.Severity, Status: in.Status, ReportRef: in.ReportRef, PocRef: in.PocRef,
			ReportChars: len(in.ReportMD),
		}
		in.Evidence, row.EvidenceNote = clipEvidence(in.Evidence)
		f, err := bulkFindingToDB(in)
		if err != nil {
			row.Action, row.Error = "error", err.Error()
			out.Errors++
			out.Rows = append(out.Rows, row)
			continue
		}
		// A row that names no program gets the one its host resolves to, the
		// same way a scan hit does — "bulk add findings WITH their programs"
		// is the point, and the operator should not have to repeat the program
		// on every write-up when the host already says which it is.
		if f.Program == "" && f.Host != "" {
			if hp := resolveHostProgramCached(f.Host); hp.Program != "" {
				f.Program, f.ProgramMatch = hp.Program, hp.Match
				if f.Platform == "" || f.Platform == "other" {
					f.Platform = hp.Platform
				}
			}
		}
		if in.agent && in.report == "" && f.ReportRef == "" { // a report belongs to the program it was sent to
			f.Platform, f.Program, row.Filed = stored.file(f.Platform, f.Program, f.Host)
		}
		// Report what will actually be STORED, not what was pasted: the host is
		// reduced from a URL, "ywh acme" is split into platform + handle, and a
		// program resolved from the host appears here. A preview that echoes the
		// input back cannot be checked against anything.
		row.Title, row.Host, row.Program, row.Platform = f.Title, f.Host, f.Program, f.Platform
		row.Severity, row.Status, row.ReportRef = f.Severity, f.Status, f.ReportRef
		row.EvidenceChars = len(f.Evidence)
		if row.Status == "" {
			row.Status = "discovered" // what CreateFinding will default it to
		}
		if in.report != "" {
			linked, err := db.LinkedReports(f.Platform)
			if err != nil {
				log.Printf("[findings] is report %s here already: %v", in.report, err)
			}
			if ids := linked[in.report]; len(ids) > 0 {
				row.Action, row.DuplicateOf = "duplicate", ids[0]
				out.Duplicates++
				out.Rows = append(out.Rows, row)
				continue
			}
			db.MarkReportFinding(f, in.report)
		}
		if !allowDupes {
			if id, err := db.FindingIDByTitleHost(f.Title, f.Host, member); err == nil && id > 0 {
				row.Action, row.DuplicateOf = "duplicate", id
				out.Duplicates++
				out.Rows = append(out.Rows, row)
				continue
			}
		}
		if dryRun {
			row.Action = "ready"
			out.Rows = append(out.Rows, row)
			continue
		}
		if err := db.CreateFinding(f); err != nil {
			row.Action, row.Error = "error", err.Error()
			out.Errors++
			out.Rows = append(out.Rows, row)
			continue
		}
		// CreateFinding's INSERT covers neither poc_ref nor report_md, so the
		// report and the PoC link go in as a follow-up edit. A failure here
		// leaves a real finding with a missing report rather than nothing, so
		// it is reported on the row instead of discarding the row.
		if err := bulkAttachReport(f.ID, in, !member); err != nil {
			row.Error = "created, but the report/PoC did not save: " + err.Error()
		}
		row.Action, row.ID = "created", f.ID
		out.Created++
		out.Rows = append(out.Rows, row)
	}
	return out
}

func bulkAttachReport(id int64, in bulkFindingIn, admin bool) error {
	var e db.FindingEdit
	if md := strings.TrimSpace(in.ReportMD); md != "" {
		md = keepWriteupSecrets(id, md)
		e.ReportMD = &md
	}
	if poc := strings.TrimSpace(in.PocRef); poc != "" {
		e.PocRef = &poc
	}
	if e.Empty() {
		return nil
	}
	if err := db.UpdateFindingFields(id, e); err != nil || e.ReportMD == nil {
		return err
	}
	return checkWriteup(id, admin)
}

func applyBulkDefaults(in, d bulkFindingIn) bulkFindingIn {
	fill := func(v, def string) string {
		if strings.TrimSpace(v) == "" {
			return def
		}
		return v
	}
	in.Host = fill(in.Host, d.Host)
	in.Program = fill(in.Program, d.Program)
	in.Platform = fill(in.Platform, d.Platform)
	in.Severity = fill(in.Severity, d.Severity)
	in.Status = fill(in.Status, d.Status)
	in.CVE = fill(in.CVE, d.CVE)
	in.MatchedAt = fill(in.MatchedAt, d.MatchedAt)
	in.Notes = fill(in.Notes, d.Notes)
	in.ReportRef = fill(in.ReportRef, d.ReportRef)
	in.PocRef = fill(in.PocRef, d.PocRef)
	in.Source = fill(in.Source, d.Source)
	if in.CVSS == 0 {
		in.CVSS = d.CVSS
	}
	return in
}

var bulkSeverities = map[string]bool{"": true, "critical": true, "high": true, "medium": true, "low": true, "info": true}

// bulkFindingToDB validates one row and turns it into a Finding. Validation is
// the same the single-finding paths apply — a batch must not be a way to store
// a javascript: "report link" or a 42 CVSS.
func bulkFindingToDB(in bulkFindingIn) (*db.Finding, error) {
	title := strings.TrimSpace(in.Title)
	if title == "" {
		return nil, fmt.Errorf("title is required")
	}
	platform, program := strings.ToLower(strings.TrimSpace(in.Platform)), strings.TrimSpace(in.Program)
	// "ywh acme" in the program field is the label the dashboard and the AI
	// review use; split it rather than storing it as a handle.
	if strings.Contains(program, " ") {
		if pl, pr := db.ProgramOf(program); pr != "" && pl != "other" {
			program = pr
			if platform == "" {
				platform = pl
			}
		}
	}
	if platform == "" {
		platform = "other"
	}
	sev := strings.ToLower(strings.TrimSpace(in.Severity))
	if !bulkSeverities[sev] {
		return nil, fmt.Errorf("severity %q is not one of critical/high/medium/low/info", in.Severity)
	}
	if in.CVSS < 0 || in.CVSS > 10 {
		return nil, fmt.Errorf("cvss must be between 0 and 10, or a CVSS 3.1 or 4.0 vector")
	}
	status := strings.TrimSpace(in.Status)
	if status != "" && !db.ValidFindingStatuses[status] {
		return nil, fmt.Errorf("status %q is not a pipeline stage", status)
	}
	if ref := strings.TrimSpace(in.ReportRef); ref != "" {
		if err := db.ValidReportRef(ref); err != nil {
			return nil, err
		}
	}
	if err := db.ValidPocRef(strings.TrimSpace(in.PocRef)); err != nil {
		return nil, err
	}
	source := strings.TrimSpace(in.Source)
	if source == "" {
		source = "manual"
	}
	return &db.Finding{
		Title: title, Host: cleanBulkHost(in.Host), Program: program, Platform: platform,
		Severity: sev, CVSS: in.CVSS, CVE: strings.ToUpper(strings.TrimSpace(in.CVE)),
		Status: status, MatchedAt: strings.TrimSpace(in.MatchedAt), Notes: strings.TrimSpace(in.Notes),
		ReportRef: strings.TrimSpace(in.ReportRef), Source: source,
		Evidence: in.Evidence,
	}, nil
}

// cleanBulkHost reduces "https://app.example.com/path?x=1" to "app.example.com"
// the way the Add-finding dialog does, so a host pasted as a URL still filters
// and still resolves to a program.
func cleanBulkHost(h string) string {
	h = strings.TrimSpace(h)
	if i := strings.Index(h, "://"); i >= 0 {
		h = h[i+3:]
	}
	if i := strings.IndexAny(h, "/?#"); i >= 0 {
		h = h[:i]
	}
	return strings.TrimSpace(strings.Trim(h, "`<>\"'"))
}

// mcpBulkFindingRows reads the MCP tool's findings[] argument. JSON numbers
// arrive as float64 and anything may be missing, so each field is taken
// defensively rather than round-tripped through encoding/json.
func mcpBulkFindingRows(raw any) ([]bulkFindingIn, error) {
	list, ok := raw.([]any)
	if raw != nil && !ok {
		return nil, fmt.Errorf("findings must be an array of objects")
	}
	out := make([]bulkFindingIn, 0, len(list))
	for i, item := range list {
		m, ok := item.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("findings[%d] is not an object", i)
		}
		out = append(out, mcpBulkFindingRow(m))
	}
	return out, nil
}

func mcpBulkFindingRow(m map[string]any) bulkFindingIn {
	str := func(k string) string {
		v, _ := m[k].(string)
		return v
	}
	cvss, _, err := argCVSS(m["cvss"])
	if err != nil {
		cvss = -1 // the row's own check says so
	}
	return bulkFindingIn{
		Title: str("title"), Host: str("host"), Program: str("program"), Platform: str("platform"),
		Severity: str("severity"), CVSS: cvss, CVE: str("cve"), Status: str("status"),
		MatchedAt: str("matched_at"), Notes: str("notes"), ReportRef: str("report_ref"),
		PocRef: str("poc_ref"), ReportMD: str("report_md"), Source: str("source"),
		Evidence: mcpEvidenceArg(m["evidence"]),
	}
}

// clipEvidence trims evidence and shortens it to what a finding stores; note says so. JSON
// stays JSON, or the report would find none of the requests in it: the longest bodies are
// shortened, never the heads.
func clipEvidence(s string) (text, note string) {
	if s = strings.TrimSpace(s); len(s) <= db.MaxFindingEvidence {
		return s, ""
	}
	if v, ok := evidenceJSON(s); ok {
		for _, all := range []bool{false, true} { // the bodies, and only if that is not enough every long text
			short := func(n int) string { return evidenceText(shortenEvidence(v, "", n, all)) }
			fits := func(n int) bool { return len(short(n)) <= db.MaxFindingEvidence }
			if !fits(0) {
				continue
			}
			n := sort.Search(db.MaxFindingEvidence, func(n int) bool { return !fits(n + 1) })
			if n == db.MaxFindingEvidence {
				return short(n), "" // it was only written in a longer way
			}
			return short(n), fmt.Sprintf("The evidence was over %d bytes: its longest bodies were shortened, each one says how long it was.", db.MaxFindingEvidence)
		}
	}
	return db.ClipFindingEvidence(s), fmt.Sprintf("The evidence was over %d bytes: what came after them is not stored.", db.MaxFindingEvidence)
}

// shortenEvidence is v with every body cut to n bytes, and with all every other text too.
func shortenEvidence(v any, key string, n int, all bool) any {
	switch v := v.(type) {
	case string:
		head := 0
		if key == "request" || key == "response" {
			head = evidenceHead(v)
		} else if !all {
			return v
		}
		body := v[head:]
		mark := fmt.Sprintf("... (truncated, %d bytes total)", len(body))
		if len(body) <= n+len(mark) {
			return v
		}
		return v[:head] + strings.ToValidUTF8(body[:n], "") + mark
	case []any:
		out := make([]any, len(v))
		for i := range v {
			out[i] = shortenEvidence(v[i], key, n, all)
		}
		return out
	case map[string]any:
		out := make(map[string]any, len(v))
		for k := range v {
			out[k] = shortenEvidence(v[k], k, n, all)
		}
		return out
	}
	return v
}

// evidenceHead is where the body of a raw request or response begins.
func evidenceHead(s string) int {
	start := len(s) - len(strings.TrimLeft(s, "\r\n \t"))
	end := len(s)
	for _, blank := range []string{"\r\n\r\n", "\n\n"} {
		if i := strings.Index(s[start:], blank); i >= 0 {
			end = min(end, start+i+len(blank))
		}
	}
	first, _, _ := strings.Cut(s[start:], "\n")
	if first = strings.TrimSpace(first); !rawRequestLine.MatchString(first) && !strings.HasPrefix(first, "HTTP/") {
		return 0 // only a body
	}
	return end
}

// evidenceJSON reads evidence that is a JSON object or list.
func evidenceJSON(s string) (v any, ok bool) {
	d := json.NewDecoder(strings.NewReader(s))
	d.UseNumber() // long ids keep their digits
	if d.Decode(&v) != nil {
		return nil, false
	}
	if _, err := d.Token(); err != io.EOF {
		return nil, false
	}
	switch v.(type) {
	case map[string]any, []any:
		return v, true
	}
	return nil, false
}

// evidenceText writes it back, with < and > as they are.
func evidenceText(v any) string {
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	_ = e.Encode(v)
	return strings.TrimSpace(b.String())
}

// mcpTrafficEvidence folds the optional request / response / curl capture of a
// create_finding or update_finding call into the evidence JSON. With none of
// them set it returns the plain `evidence` argument unchanged. Otherwise it
// builds a JSON object carrying request / response / curl — the shape the
// Findings page and the retest read — merging into an evidence value that is
// already a JSON object, and keeping any plain-text evidence under "note".
func mcpTrafficEvidence(args map[string]any) string {
	base := mcpEvidenceArg(args["evidence"])
	req := strings.TrimSpace(mcpStrArg(args["request"]))
	resp := strings.TrimSpace(mcpStrArg(args["response"]))
	curl := strings.TrimSpace(mcpStrArg(args["curl"]))
	if req == "" && resp == "" && curl == "" {
		return base
	}
	obj := map[string]any{}
	if base != "" {
		var m map[string]any
		if json.Unmarshal([]byte(base), &m) == nil && m != nil {
			obj = m
		} else {
			obj["note"] = base
		}
	}
	if req != "" {
		obj["request"] = req
	}
	if resp != "" {
		obj["response"] = resp
	}
	if curl != "" {
		obj["curl"] = curl
	}
	b, err := json.Marshal(obj)
	if err != nil {
		return base
	}
	return string(b)
}

// mcpHasTraffic reports whether a call carries any request / response / curl
// capture, so update_finding knows to rewrite the evidence even when no
// `evidence` argument was sent.
func mcpHasTraffic(args map[string]any) bool {
	for _, k := range []string{"request", "response", "curl"} {
		if strings.TrimSpace(mcpStrArg(args[k])) != "" {
			return true
		}
	}
	return false
}

func mcpStrArg(v any) string {
	s, _ := v.(string)
	return s
}

// mcpEvidenceArg reads an MCP `evidence` argument. A client may send text or a
// structured value (an object with request/response fields, a list of
// observations); a structured value is stored as its JSON, which the finding
// view pretty-prints.
func mcpEvidenceArg(v any) string {
	switch e := v.(type) {
	case nil:
		return ""
	case string:
		return strings.TrimSpace(e)
	default:
		b, err := json.Marshal(e)
		if err != nil {
			return ""
		}
		return string(b)
	}
}
