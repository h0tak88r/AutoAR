package api

// Platform report sync: pulls the authenticated user's submitted reports from
// HackerOne and YesWeHack (and other supported platforms as they're added),
// maps them to findings and upserts them into the findings pipeline. Reports
// already imported (keyed by "platform:report:<id>") only get their status
// refreshed; the operator's notes/verdicts are never overwritten.
//
// Trigger: POST /api/findings/sync-reports (admin, dashboard button) or
// future background timer.

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/tidwall/gjson"

	"github.com/h0tak88r/AutoAR/internal/accounts"
	"github.com/h0tak88r/AutoAR/internal/db"
)

// ─────────────────────────────────────────────────────────────────────────────
// Platform report: the normalised shape we map every platform into.
// ─────────────────────────────────────────────────────────────────────────────

type platformReport struct {
	Platform     string  `json:"platform"`  // h1 | ywh
	ReportID     string  `json:"report_id"` // platform's numeric/string id
	Title        string  `json:"title"`
	State        string  `json:"state"`  // platform's raw state
	Status       string  `json:"status"` // mapped to finding status
	Severity     string  `json:"severity"`
	CVSS         float64 `json:"cvss,omitempty"`
	Program      string  `json:"program"` // handle
	ProgramName  string  `json:"program_name"`
	ReportURL    string  `json:"report_url"`
	CreatedAt    string  `json:"created_at"`
	TriagedAt    string  `json:"triaged_at,omitempty"`
	ClosedAt     string  `json:"closed_at,omitempty"`
	BountyTotal  float64 `json:"bounty_total,omitempty"`
	Currency     string  `json:"currency,omitempty"`
	CVEs         string  `json:"cves,omitempty"`
	AccountLabel string  `json:"account_label"`
}

// fkey builds the dedup key: "h1:report:12345" or "ywh:report:67890".
func (r platformReport) fkey() string {
	return r.Platform + ":report:" + r.ReportID
}

// ─────────────────────────────────────────────────────────────────────────────
// Status mapping
// ─────────────────────────────────────────────────────────────────────────────

// mapH1State maps a HackerOne report state to a finding status.
func mapH1State(state string) string {
	switch strings.ToLower(strings.TrimSpace(state)) {
	case "new":
		return "submitted"
	case "triaged", "pending-program-review":
		return "submitted"
	case "resolved":
		return "resolved"
	case "informative":
		return "wontfix"
	case "duplicate":
		return "dup"
	case "not-applicable", "spam":
		return "rejected"
	default:
		return "submitted"
	}
}

// mapYWHStatus maps a YesWeHack report status to a finding status.
func mapYWHStatus(status string) string {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "new":
		return "submitted"
	case "triaged":
		return "submitted"
	case "accepted":
		return "resolved"
	case "informative":
		return "wontfix"
	case "duplicate":
		return "dup"
	case "wont_fix":
		return "wontfix"
	case "not_applicable", "out_of_scope":
		return "rejected"
	default:
		return "submitted"
	}
}

// normSeverity normalises a severity rating string.
func normSeverity(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical":
		return "critical"
	case "high":
		return "high"
	case "medium":
		return "medium"
	case "low":
		return "low"
	case "none", "informational", "info":
		return "info"
	default:
		return ""
	}
}

// ─────────────────────────────────────────────────────────────────────────────
// HackerOne: GET /v1/hackers/me/reports (paginated, Basic auth)
// ─────────────────────────────────────────────────────────────────────────────

func fetchH1Reports(acct accounts.Account) ([]platformReport, error) {
	if acct.Username == "" || acct.Token == "" {
		return nil, fmt.Errorf("H1 account %q: missing username or token", acct.Label)
	}
	auth := base64.StdEncoding.EncodeToString([]byte(acct.Username + ":" + acct.Token))
	client := &http.Client{Timeout: 30 * time.Second}

	var all []platformReport
	url := "https://api.hackerone.com/v1/hackers/me/reports?page%5Bsize%5D=100"

	for url != "" {
		req, err := http.NewRequest("GET", url, nil)
		if err != nil {
			return all, err
		}
		req.Header.Set("Accept", "application/json")
		req.Header.Set("Authorization", "Basic "+auth)

		resp, err := client.Do(req)
		if err != nil {
			return all, fmt.Errorf("H1 reports fetch: %w", err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()

		if resp.StatusCode == 401 || resp.StatusCode == 403 {
			return all, fmt.Errorf("H1 account %q: credential rejected (%d)", acct.Label, resp.StatusCode)
		}
		if resp.StatusCode != 200 {
			return all, fmt.Errorf("H1 reports API: %d", resp.StatusCode)
		}

		bs := string(body)
		for _, item := range gjson.Get(bs, "data").Array() {
			attrs := item.Get("attributes")
			state := attrs.Get("state").Str
			sev := ""
			cvss := 0.0
			if s := item.Get("relationships.severity.data.attributes"); s.Exists() {
				sev = normSeverity(s.Get("rating").Str)
				cvss = s.Get("score").Float()
			}
			program := ""
			programName := ""
			if p := item.Get("relationships.program.data.attributes"); p.Exists() {
				program = p.Get("handle").Str
				programName = p.Get("name").Str
			}
			bountyTotal := 0.0
			currency := ""
			for _, b := range item.Get("relationships.bounties.data").Array() {
				bountyTotal += b.Get("attributes.amount").Float()
				if c := b.Get("attributes.bonus_amount").Float(); c > 0 {
					bountyTotal += c
				}
				if currency == "" {
					currency = strings.ToUpper(b.Get("attributes.awarded_currency").Str)
				}
			}
			var cves []string
			for _, c := range attrs.Get("cve_ids").Array() {
				cves = append(cves, c.Str)
			}
			reportID := item.Get("id").Str
			reportURL := attrs.Get("url").Str
			if reportURL == "" && reportID != "" {
				reportURL = "https://hackerone.com/reports/" + reportID
			}

			all = append(all, platformReport{
				Platform:     "h1",
				ReportID:     reportID,
				Title:        attrs.Get("title").Str,
				State:        state,
				Status:       mapH1State(state),
				Severity:     sev,
				CVSS:         cvss,
				Program:      program,
				ProgramName:  programName,
				ReportURL:    reportURL,
				CreatedAt:    attrs.Get("created_at").Str,
				TriagedAt:    attrs.Get("triaged_at").Str,
				ClosedAt:     attrs.Get("closed_at").Str,
				BountyTotal:  bountyTotal,
				Currency:     currency,
				CVEs:         strings.Join(cves, ","),
				AccountLabel: acct.Label,
			})
		}

		url = gjson.Get(bs, "links.next").Str
	}
	return all, nil
}

// ─────────────────────────────────────────────────────────────────────────────
// YesWeHack: GET /v2/hunter/reports (paginated, Bearer JWT)
// ─────────────────────────────────────────────────────────────────────────────

func fetchYWHReports(acct accounts.Account) ([]platformReport, error) {
	token := acct.Token
	hasCreds := acct.Email != "" && acct.Password != ""

	// No stored token but login creds available → mint a JWT.
	if token == "" && hasCreds {
		jwt, err := ywhReauth(acct.Email, acct.Password, acct.TOTPSecret)
		if err != nil {
			return nil, fmt.Errorf("YWH account %q: re-auth failed: %w", acct.Label, err)
		}
		token = jwt
		ywhPersistToken(acct, jwt)
	}
	if token == "" {
		return nil, fmt.Errorf("YWH account %q: no token", acct.Label)
	}

	client := &http.Client{Timeout: 30 * time.Second}

	var all []platformReport
	page, nbPages := 1, 1

	for page <= nbPages {
		req, err := http.NewRequest("GET", fmt.Sprintf("https://api.yeswehack.com/v2/hunter/reports?page=%d", page), nil)
		if err != nil {
			return all, err
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Accept", "application/json")

		resp, err := client.Do(req)
		if err != nil {
			return all, fmt.Errorf("YWH reports fetch: %w", err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()

		// Token expired — try re-auth once.
		if resp.StatusCode == 401 && hasCreds {
			jwt, rerr := ywhReauth(acct.Email, acct.Password, acct.TOTPSecret)
			if rerr != nil {
				return all, fmt.Errorf("YWH account %q: re-auth failed: %w", acct.Label, rerr)
			}
			token = jwt
			ywhPersistToken(acct, jwt)
			// Retry this page.
			req2, _ := http.NewRequest("GET", fmt.Sprintf("https://api.yeswehack.com/v2/hunter/reports?page=%d", page), nil)
			req2.Header.Set("Authorization", "Bearer "+token)
			req2.Header.Set("Accept", "application/json")
			resp2, err2 := client.Do(req2)
			if err2 != nil {
				return all, err2
			}
			body, _ = io.ReadAll(resp2.Body)
			resp2.Body.Close()
			if resp2.StatusCode != 200 {
				return all, fmt.Errorf("YWH reports API after re-auth: %d", resp2.StatusCode)
			}
		} else if resp.StatusCode != 200 {
			return all, fmt.Errorf("YWH reports API: %d", resp.StatusCode)
		}

		var payload struct {
			Items []struct {
				ID        int    `json:"id"`
				Title     string `json:"title"`
				Status    string `json:"status"`
				LocalID   string `json:"local_id"`
				CreatedAt string `json:"created_at"`
				TriagedAt string `json:"triaged_at"`
				ClosedAt  string `json:"closed_at"`
				BugType   struct {
					Name string `json:"name"`
				} `json:"bug_type"`
				Severity struct {
					Name  string  `json:"name"`
					Score float64 `json:"cvss_score"`
				} `json:"severity"`
				Reward struct {
					Amount   float64 `json:"amount"`
					Currency string  `json:"currency"`
					Bonus    float64 `json:"bonus_amount"`
				} `json:"reward"`
				Program struct {
					Title string `json:"title"`
					Slug  string `json:"slug"`
				} `json:"program"`
			} `json:"items"`
			Pagination struct {
				NbPages int `json:"nb_pages"`
			} `json:"pagination"`
		}
		if err := json.Unmarshal(body, &payload); err != nil {
			return all, fmt.Errorf("YWH parse: %w", err)
		}
		if payload.Pagination.NbPages > 0 {
			nbPages = payload.Pagination.NbPages
		}

		for _, it := range payload.Items {
			reportID := strconv.Itoa(it.ID)
			slug := it.Program.Slug
			reportURL := ""
			if slug != "" && reportID != "" {
				reportURL = fmt.Sprintf("https://yeswehack.com/programs/%s/reports/%s", slug, reportID)
			}
			bounty := it.Reward.Amount + it.Reward.Bonus

			all = append(all, platformReport{
				Platform:     "ywh",
				ReportID:     reportID,
				Title:        it.Title,
				State:        it.Status,
				Status:       mapYWHStatus(it.Status),
				Severity:     normSeverity(it.Severity.Name),
				CVSS:         it.Severity.Score,
				Program:      slug,
				ProgramName:  it.Program.Title,
				ReportURL:    reportURL,
				CreatedAt:    it.CreatedAt,
				TriagedAt:    it.TriagedAt,
				ClosedAt:     it.ClosedAt,
				BountyTotal:  bounty,
				Currency:     strings.ToUpper(it.Reward.Currency),
				AccountLabel: acct.Label,
			})
		}
		page++
	}
	return all, nil
}

// ─────────────────────────────────────────────────────────────────────────────
// Upsert: map a platform report to a finding and store/refresh it.
// ─────────────────────────────────────────────────────────────────────────────

// upsertPlatformReport creates or updates a finding for one platform report.
// Unlike RecordScanFinding (which only refreshes last_seen), we also update
// status, severity, notes and evidence so the finding tracks the platform's
// current state (e.g. a report going from triaged → resolved or gaining a bounty).
// Returns true when a new finding was created.
func upsertPlatformReport(r platformReport) (created bool, err error) {
	fkey := r.fkey()

	// Build an evidence JSON blob for the detail drawer.
	ev, _ := json.Marshal(r)

	// Parse the creation time for first_seen.
	firstSeen := time.Now().UTC().Unix()
	if t, err := time.Parse(time.RFC3339, r.CreatedAt); err == nil {
		firstSeen = t.Unix()
	} else if t, err := time.Parse("2006-01-02T15:04:05+00:00", r.CreatedAt); err == nil {
		firstSeen = t.Unix()
	}

	// Build a notes string with bounty/state metadata.
	var notes []string
	notes = append(notes, fmt.Sprintf("Platform state: %s", r.State))
	if r.BountyTotal > 0 {
		notes = append(notes, fmt.Sprintf("Bounty: %.2f %s", r.BountyTotal, r.Currency))
	}
	if r.ProgramName != "" {
		notes = append(notes, fmt.Sprintf("Program: %s", r.ProgramName))
	}
	if r.AccountLabel != "" {
		notes = append(notes, fmt.Sprintf("Account: %s", r.AccountLabel))
	}
	notesStr := strings.Join(notes, " · ")

	// Check if the finding already exists.
	existing, _ := db.GetFindingByFKey(fkey)
	if existing != nil {
		// Update: refresh status, severity, notes, evidence, last_seen.
		now := time.Now().UTC().Unix()
		_ = db.UpdateFindingPlatformSync(existing.ID, r.Status, r.Severity, r.CVSS, notesStr, string(ev), r.ReportURL, now)
		syncReportCollab(existing.ID, r)
		return false, nil
	}

	// Create new finding.
	rec := &db.Finding{
		Title:     r.Title,
		CVE:       r.CVEs,
		Program:   r.Program,
		Platform:  r.Platform,
		Severity:  r.Severity,
		CVSS:      r.CVSS,
		Source:    "platform-import",
		Status:    r.Status,
		ReportRef: r.ReportURL,
		Notes:     notesStr,
		FKey:      fkey,
		Module:    "platform-report",
		Evidence:  string(ev),
		FirstSeen: firstSeen,
	}
	if err := db.CreateFinding(rec); err != nil {
		return true, err
	}
	syncReportCollab(rec.ID, r)
	return true, nil
}

// syncReportCollab copies the platform's state and bounty onto the finding's
// collab row (Findings > Collabs). A report with a bounty is "paid"; a known
// state maps to its platform status; an unknown one leaves the status alone.
// A finding marked paid is never moved back by a later sync, and the
// collaborators and their split are the user's: the sync never touches them.
func syncReportCollab(id int64, r platformReport) {
	if id <= 0 {
		return
	}
	st := db.NormalizePlatformStatus(r.State)
	if r.BountyTotal > 0 {
		st = "paid"
	}
	var p db.FindingCollabPatch
	if st != "" {
		cur, _ := db.FindingCollabs([]int64{id})
		if fc := cur[id]; fc == nil || fc.PlatformStatus != "paid" || st == "paid" {
			p.PlatformStatus = &st
		}
	}
	if r.BountyTotal > 0 {
		b, cur := r.BountyTotal, strings.ToUpper(strings.TrimSpace(r.Currency))
		p.Bounty = &b
		if len(cur) == 3 {
			p.Currency = &cur
		}
	}
	if p.PlatformStatus == nil && p.Bounty == nil {
		return
	}
	if _, err := db.SetFindingCollab(id, p, "report-sync"); err != nil {
		log.Printf("[report-sync] collab for finding %d: %v", id, err)
	}
}

// ─────────────────────────────────────────────────────────────────────────────
// Orchestrator: sync all accounts, all platforms.
// ─────────────────────────────────────────────────────────────────────────────

type reportSyncResult struct {
	Platform string `json:"platform"`
	Account  string `json:"account"`
	Fetched  int    `json:"fetched"`
	Created  int    `json:"created"`
	Updated  int    `json:"updated"`
	Error    string `json:"error,omitempty"`
}

var reportSyncMu sync.Mutex

func syncPlatformReports() []reportSyncResult {
	reportSyncMu.Lock()
	defer reportSyncMu.Unlock()

	_ = db.Init()
	var results []reportSyncResult

	// HackerOne
	for _, acct := range accounts.For("h1") {
		reports, err := fetchH1Reports(acct)
		res := reportSyncResult{Platform: "h1", Account: acct.Label, Fetched: len(reports)}
		if err != nil {
			res.Error = err.Error()
			log.Printf("[report-sync] H1 %s: %v", acct.Label, err)
		}
		for _, r := range reports {
			created, err := upsertPlatformReport(r)
			if err != nil {
				log.Printf("[report-sync] H1 %s upsert %s: %v", acct.Label, r.ReportID, err)
				continue
			}
			if created {
				res.Created++
			} else {
				res.Updated++
			}
		}
		results = append(results, res)
	}

	// YesWeHack
	for _, acct := range accounts.For("ywh") {
		reports, err := fetchYWHReports(acct)
		res := reportSyncResult{Platform: "ywh", Account: acct.Label, Fetched: len(reports)}
		if err != nil {
			res.Error = err.Error()
			log.Printf("[report-sync] YWH %s: %v", acct.Label, err)
		}
		for _, r := range reports {
			created, err := upsertPlatformReport(r)
			if err != nil {
				log.Printf("[report-sync] YWH %s upsert %s: %v", acct.Label, r.ReportID, err)
				continue
			}
			if created {
				res.Created++
			} else {
				res.Updated++
			}
		}
		results = append(results, res)
	}

	return results
}

// ─────────────────────────────────────────────────────────────────────────────
// API handler
// ─────────────────────────────────────────────────────────────────────────────

// POST /api/findings/sync-reports — pull all reports from configured platform
// accounts and upsert them as findings. Returns per-account stats.
func apiSyncPlatformReports(c *gin.Context) {
	results := syncPlatformReports()

	totalCreated, totalUpdated, totalFetched := 0, 0, 0
	var errs []string
	for _, r := range results {
		totalCreated += r.Created
		totalUpdated += r.Updated
		totalFetched += r.Fetched
		if r.Error != "" {
			errs = append(errs, r.Platform+"/"+r.Account+": "+r.Error)
		}
	}
	resp := gin.H{
		"accounts": results,
		"total":    gin.H{"fetched": totalFetched, "created": totalCreated, "updated": totalUpdated},
	}
	if len(errs) > 0 {
		resp["warnings"] = errs
	}
	audit(c, "findings.sync-reports", "", fmt.Sprintf("fetched=%d created=%d updated=%d", totalFetched, totalCreated, totalUpdated))
	c.JSON(http.StatusOK, resp)
}
