package api

// True one-click API submission to YesWeHack, Bugcrowd and Intigriti.
//
// finding_submit.go already files HackerOne reports (account username + API
// token) and leaves YWH / Bugcrowd / Intigriti as an assisted "open the page
// and paste" flow. This extends that: a gated path that POSTs the finding's
// report to the platform's researcher API using an admin-configured API token,
// then records the result in platform_submissions so the Submissions view picks
// it up on the next read.
//
// SAFETY — submitting externally sends on the operator's behalf, so this path:
//   - NEVER auto-submits: every call must carry confirm=true, else it is refused
//     with a clear description of what would be filed;
//   - refuses cleanly when no submission token is configured;
//   - is ADMIN-ONLY on the MCP surface: submit_finding is classified admin-only
//     (mcp_member.go / mcp_private.go), so a member agent token can never file a
//     report. The dashboard REST route is open to members like its HackerOne
//     sibling /submit (a logged-in teammate files their own reports), still
//     gated by confirm.
//
// SECRET HANDLING — the platform's submission token lives in Settings as a
// {file:...} / {env:...} placeholder (the same scheme MCP server headers use).
// It is resolved to the real token only here, immediately before the HTTP
// request, and is used only for the Authorization header. The raw token is
// never written to platform_submissions, the audit log, the Discord webhook,
// or any log line.

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/h0tak88r/AutoAR/internal/accounts"
	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/logger"
	"github.com/h0tak88r/AutoAR/internal/utils"
)

// submitTokenKeys maps a platform to the Settings key that holds its
// submission-API token. The stored value is a {file:...} / {env:...} reference
// (or, less safely, a plain value); it is resolved only at submit time.
var submitTokenKeys = map[string]string{
	"ywh": "YWH_SUBMIT_API_TOKEN",
	"bc":  "BUGCROWD_SUBMIT_API_TOKEN",
	"it":  "INTIGRITI_SUBMIT_API_TOKEN",
}

// submitAPIBases are the researcher-API hosts the one-click submit posts to,
// per platform. They are test seams (httptest overrides them).
var submitAPIBases = map[string]string{
	"ywh": "https://api.yeswehack.com",
	"bc":  "https://api.bugcrowd.com",
	"it":  "https://api.intigriti.com",
}

// oneClickAccountLabel is the non-secret label recorded on a one-click
// submission's platform_submissions row (there is no per-account login — the
// token comes from Settings).
const oneClickAccountLabel = "one-click"

// errSubmitNotConfirmed is returned when confirm is not set; the caller turns
// it into a clear "set confirm=true" message.
var errSubmitNotConfirmed = errors.New("submission not confirmed")

// submitUpstreamError wraps a failure from the platform's API so the REST layer
// can answer 502 (the request was well-formed; the platform rejected it).
type submitUpstreamError struct{ err error }

func (e *submitUpstreamError) Error() string { return e.err.Error() }
func (e *submitUpstreamError) Unwrap() error { return e.err }

// resolveSecretRef expands a {file:PATH} or {env:NAME} reference to its value; a
// plain value is returned unchanged. ~ in a file path is expanded to the user's
// home. Mirrors mcpclient.resolveSecret (unexported there) so submission tokens
// use the same placeholder scheme as MCP server headers.
func resolveSecretRef(v string) string {
	t := strings.TrimSpace(v)
	switch {
	case strings.HasPrefix(t, "{file:") && strings.HasSuffix(t, "}"):
		p := strings.TrimSpace(t[len("{file:") : len(t)-1])
		if strings.HasPrefix(p, "~") {
			if home, err := os.UserHomeDir(); err == nil {
				p = home + strings.TrimPrefix(p, "~")
			}
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return ""
		}
		return strings.TrimSpace(string(b))
	case strings.HasPrefix(t, "{env:") && strings.HasSuffix(t, "}"):
		return strings.TrimSpace(os.Getenv(strings.TrimSpace(t[len("{env:") : len(t)-1])))
	}
	return t
}

// resolveSubmitToken reads the configured submission-API token placeholder for
// a platform and resolves it to the real token. Returns "" when nothing is
// configured. The result is a secret: it is never stored or logged.
func resolveSubmitToken(platform string) string {
	key := submitTokenKeys[accounts.Canonical(platform)]
	if key == "" {
		return ""
	}
	raw, _ := db.GetSetting(key)
	if strings.TrimSpace(raw) == "" {
		return ""
	}
	return resolveSecretRef(raw)
}

// supportsOneClickSubmit reports whether a platform has a one-click API path.
func supportsOneClickSubmit(platform string) bool {
	_, ok := submitAPIBases[accounts.Canonical(platform)]
	return ok
}

// oneClickSubmitResult is a filed one-click report (no secret material).
type oneClickSubmitResult struct {
	FindingID int64  `json:"finding_id"`
	Platform  string `json:"platform"`
	Program   string `json:"program"`
	ReportID  string `json:"report_id"`
	URL       string `json:"url,omitempty"`
	Status    string `json:"status"`
}

// resolveSubmitTarget settles which platform + program a one-click submit is
// for: the explicit arguments, else the finding's own platform/program, else
// the AI review's scope program.
func resolveSubmitTarget(f *db.Finding, platform, program string) (string, string) {
	platform = accounts.Canonical(firstNonEmptyStr(platform, f.Platform))
	program = strings.TrimSpace(firstNonEmptyStr(program, f.Program))
	if (platform == "" || program == "") && f.AI != nil && strings.TrimSpace(f.AI.ScopeProgram) != "" {
		pl, pr := db.ProgramOf(f.AI.ScopeProgram)
		if platform == "" {
			platform = accounts.Canonical(pl)
		}
		if program == "" {
			program = strings.TrimSpace(pr)
		}
	}
	return platform, program
}

// buildPlatformSubmitRequest constructs the POST that files a report on a
// platform's researcher API. program is the program handle; title/body/severity
// are the finding's; token authenticates the request (Bearer) and is never
// logged or stored. The base URL comes from submitAPIBases (a test seam).
func buildPlatformSubmitRequest(platform, program, title, body, severity, token string) (*http.Request, error) {
	p := accounts.Canonical(platform)
	base := strings.TrimRight(submitAPIBases[p], "/")
	if base == "" {
		return nil, fmt.Errorf("no submission API for platform %q", platform)
	}
	var endpoint string
	switch p {
	case "ywh":
		endpoint = base + "/programs/" + url.PathEscape(program) + "/reports"
	case "bc":
		endpoint = base + "/programs/" + url.PathEscape(program) + "/submissions"
	case "it":
		endpoint = base + "/external/researcher/v1/programs/" + url.PathEscape(program) + "/submissions"
	default:
		return nil, fmt.Errorf("no submission API for platform %q", platform)
	}
	payload := map[string]any{
		"title":       title,
		"description": body,
	}
	if s := strings.TrimSpace(severity); s != "" {
		payload["severity"] = strings.ToLower(s)
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequest(http.MethodPost, endpoint, bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	return req, nil
}

// parseSubmitResponse pulls a report id and URL from a submission response,
// accepting both a flat {id,url} body and a JSON:API {data:{id,attributes:{url}}}.
func parseSubmitResponse(b []byte) (id, link string) {
	var flat struct {
		ID   json.RawMessage `json:"id"`
		URL  string          `json:"url"`
		Data struct {
			ID         json.RawMessage `json:"id"`
			Attributes struct {
				URL string `json:"url"`
			} `json:"attributes"`
		} `json:"data"`
	}
	if json.Unmarshal(b, &flat) != nil {
		return "", ""
	}
	id = rawJSONString(flat.ID)
	if id == "" {
		id = rawJSONString(flat.Data.ID)
	}
	link = firstNonEmptyStr(flat.URL, flat.Data.Attributes.URL)
	return id, link
}

// rawJSONString reads a JSON value that may be a string or a number as a string.
func rawJSONString(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return strings.TrimSpace(s)
	}
	var n json.Number
	if json.Unmarshal(raw, &n) == nil {
		return n.String()
	}
	return ""
}

// submitViaPlatformAPI files the report and returns the platform's report id
// and URL. token is the already-resolved secret (never logged/stored).
func submitViaPlatformAPI(platform, program, title, body, severity, token string) (reportID, reportURL string, err error) {
	req, err := buildPlatformSubmitRequest(platform, program, title, body, severity, token)
	if err != nil {
		return "", "", err
	}
	resp, err := submitHTTP.Do(req)
	if err != nil {
		return "", "", err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", "", fmt.Errorf("%s rejected the report (%d): %s", strings.ToUpper(platform), resp.StatusCode, clipText(string(b), 300))
	}
	id, link := parseSubmitResponse(b)
	if id == "" && link == "" {
		return "", "", fmt.Errorf("%s returned no report id: %s", strings.ToUpper(platform), clipText(string(b), 300))
	}
	return id, link, nil
}

// doOneClickSubmit is the gated core shared by the REST endpoint and the MCP
// tool. It validates the request, requires confirm, resolves the token at the
// last moment, files the report, and records it in platform_submissions. The
// raw token never leaves this function (header only).
func doOneClickSubmit(f *db.Finding, platform, program string, confirm bool, actor string) (*oneClickSubmitResult, error) {
	platform, program = resolveSubmitTarget(f, platform, program)
	if platform == "" {
		return nil, errors.New("no platform on this finding — pass platform (ywh | bc | it)")
	}
	if !supportsOneClickSubmit(platform) {
		if accounts.Canonical(platform) == "h1" {
			return nil, errors.New("HackerOne submits through /api/findings/:id/submit (account token), not one-click")
		}
		return nil, fmt.Errorf("one-click submission is not supported for %q (use ywh | bc | it)", platform)
	}
	if program == "" {
		return nil, errors.New("no program on this finding — pass program (the platform handle)")
	}
	body := submitReportBody(f)
	if body == "" {
		return nil, errors.New("no report yet — draft the report first")
	}
	token := resolveSubmitToken(platform)
	if token == "" {
		return nil, fmt.Errorf("no %s submission token configured — set %s in Settings to a {file:...} or {env:...} reference",
			strings.ToUpper(platform), submitTokenKeys[accounts.Canonical(platform)])
	}
	if !confirm {
		// Never auto-submit: describe what would happen and stop.
		return nil, fmt.Errorf("%w: this would file finding #%d (%q) to %s program %q — resend with confirm=true to submit",
			errSubmitNotConfirmed, f.ID, clipText(f.Title, 80), strings.ToUpper(platform), program)
	}

	reportID, reportURL, err := submitViaPlatformAPI(platform, program, f.Title, body, f.Severity, token)
	if err != nil {
		return nil, &submitUpstreamError{err}
	}

	if reportID == "" {
		reportID = lastURLSegment(reportURL)
	}
	if reportID == "" {
		reportID = fmt.Sprintf("f%d-%d", f.ID, time.Now().UTC().Unix())
	}
	now := time.Now().UTC().Unix()
	rec := db.PlatformSubmission{
		Platform: accounts.Canonical(platform), ReportID: reportID, Account: oneClickAccountLabel,
		Title: f.Title, Program: program, ProgramHandle: program, State: "new",
		Severity: strings.ToLower(strings.TrimSpace(f.Severity)), URL: reportURL,
		SubmittedAt: now, LastActivityAt: now,
	}
	if _, err := db.UpsertPlatformSubmissions([]db.PlatformSubmission{rec}); err != nil {
		logger.GetLogger().Infof("[SUBMIT] finding %d filed to %s/%s but recording the submission failed: %v",
			f.ID, platform, program, err)
	}

	// The report WAS filed — a status-save failure must not hide the URL.
	ref := reportURL
	if ref == "" {
		ref = strings.ToUpper(platform) + "#" + reportID
	}
	if err := db.UpdateFindingStatus(f.ID, "submitted", ref, ""); err != nil {
		logger.GetLogger().Infof("[SUBMIT] finding %d filed to %s but status save failed: %v", f.ID, ref, err)
	}

	mcpAudit("finding.submit_finding", fmt.Sprintf("#%d %s/%s", f.ID, platform, program), ref)
	utils.SendMonitorWebhook(fmt.Sprintf("[SUBMITTED] **One-click report** — #%d %s on `%s` filed to %s\n%s",
		f.ID, utils.DiscordEscapeTrunc(f.Title, 120), utils.DiscordEscapeTrunc(program, 80), strings.ToUpper(platform), ref))

	return &oneClickSubmitResult{
		FindingID: f.ID, Platform: accounts.Canonical(platform), Program: program,
		ReportID: reportID, URL: reportURL, Status: "submitted",
	}, nil
}

// lastURLSegment returns the final path segment of a URL (used as a report id
// when the platform returns only a link).
func lastURLSegment(u string) string {
	u = strings.TrimRight(strings.TrimSpace(u), "/")
	if u == "" {
		return ""
	}
	if i := strings.LastIndex(u, "/"); i >= 0 {
		return u[i+1:]
	}
	return ""
}

// POST /api/findings/:id/submit-api {platform, program, confirm} — one-click
// API submission to YWH / Bugcrowd / Intigriti. Admin-only (requireAdmin on the
// route). Never auto-submits: confirm must be true.
func apiFindingSubmitAPI(c *gin.Context) {
	f, ok := findingFromParam(c)
	if !ok {
		return
	}
	var body struct {
		Platform string `json:"platform"`
		Program  string `json:"program"`
		Confirm  bool   `json:"confirm"`
	}
	_ = c.ShouldBindJSON(&body)

	res, err := doOneClickSubmit(f, strings.TrimSpace(body.Platform), strings.TrimSpace(body.Program), body.Confirm, currentUsername(c))
	if err != nil {
		switch {
		case errors.Is(err, errSubmitNotConfirmed):
			c.JSON(http.StatusPreconditionRequired, gin.H{"error": err.Error(), "confirm_required": true})
		case isSubmitUpstream(err):
			audit(c, "finding.submit_finding", fmt.Sprintf("#%d %s", f.ID, strings.TrimSpace(body.Platform)), "failed: "+err.Error())
			c.JSON(http.StatusBadGateway, gin.H{"error": err.Error()})
		default:
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		}
		return
	}
	audit(c, "finding.submit_finding", fmt.Sprintf("#%d %s/%s", f.ID, res.Platform, res.Program), firstNonEmptyStr(res.URL, res.ReportID))
	c.JSON(http.StatusOK, gin.H{"submitted": true, "url": res.URL, "report_id": res.ReportID,
		"status": res.Status, "platform": res.Platform, "program": res.Program})
}

func isSubmitUpstream(err error) bool {
	var u *submitUpstreamError
	return errors.As(err, &u)
}

// mcpSubmitFinding backs the admin-only `submit_finding` MCP tool.
func mcpSubmitFinding(args map[string]any) map[string]any {
	id := int64(0)
	if n, ok := args["id"].(float64); ok {
		id = int64(n)
	}
	if id <= 0 {
		return mcpErr(errors.New("id is required (the finding to submit)"))
	}
	f, err := db.GetFinding(id)
	if err != nil {
		return mcpErr(err)
	}
	platform, _ := args["platform"].(string)
	program, _ := args["program"].(string)
	confirm, _ := args["confirm"].(bool)

	res, err := doOneClickSubmit(f, strings.TrimSpace(platform), strings.TrimSpace(program), confirm, "mcp-admin")
	if err != nil {
		return mcpErr(err)
	}
	return mcpText(mcpJSON(res))
}
