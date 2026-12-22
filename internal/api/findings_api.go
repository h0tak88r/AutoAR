package api

import (
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/utils"
)

// Findings pipeline endpoints + the weekly bounty digest.

// apiListFindings (GET /api/findings) — the merged Findings list: every
// finding with its AI review joined. Filters: status, platform, program
// (handle, or "__none__"), report (1 = has a link, 0 = none), closed (0 =
// leave out rejected / dup / wontfix unless status asks), ai, severity,
// module, scan_id, target (one hunted domain and everything under it), q,
// min_age_hours; facets=1 adds per-label/status/program/target counts.
func apiListFindings(c *gin.Context) {
	_ = db.Init()
	q := func(k string) string { return strings.TrimSpace(c.Query(k)) }
	f := db.FindingFilter{Status: q("status"), Platform: q("platform"), AI: q("ai"), Stage: q("stage"), Severity: q("severity"),
		Module: q("module"), ScanID: q("scan_id"), Target: q("target"), Q: q("q"), FKey: q("fkey"), Program: q("program"), Report: q("report"),
		Sort: q("sort"), HideClosed: q("closed") == "0", ExcludePrivate: !requestIsAdmin(c)}
	if q("remind") == "due" {
		f.RemindDueBefore = time.Now().UTC().Unix()
	}
	if v, err := strconv.Atoi(c.Query("min_age_hours")); err == nil && v > 0 {
		f.MinAgeH = v
	}
	if v, err := strconv.Atoi(c.DefaultQuery("limit", "100")); err == nil {
		f.Limit = v
	}
	if v, err := strconv.Atoi(c.DefaultQuery("offset", "0")); err == nil && v >= 0 {
		f.Offset = v
	}
	rows, total, err := db.ListFindings(f)
	if err != nil {
		code := http.StatusInternalServerError
		if strings.HasPrefix(err.Error(), "unknown AI filter") || strings.HasPrefix(err.Error(), "unknown stage filter") ||
			strings.HasPrefix(err.Error(), "unknown sort") {
			code = http.StatusBadRequest
		}
		c.JSON(code, gin.H{"error": err.Error()})
		return
	}
	if rows == nil {
		rows = []*db.Finding{}
	}
	attachValidations(rows...)
	attachProgramURLs(rows...)
	attachCommentCounts(rows...)
	attachCollabs(rows...)
	resp := gin.H{"findings": rows, "total": total}
	if c.Query("facets") == "1" {
		hideClosed := f.HideClosed && f.Status == ""
		// Cached against the findings change counter — the page asks for this
		// on every 15s refresh and it is the most expensive thing the endpoint
		// does. See findings_facets_cache.go.
		if facets, ok := cachedFindingFacetsView(f.ScanID, hideClosed, f.ExcludePrivate); ok {
			resp["facets"] = facets
		}
		// For the Collabs chip: how many findings are shared with someone.
		if n, err := db.CollabFindingCount(f.ExcludePrivate); err == nil {
			resp["collabs"] = n
		}
	}
	c.JSON(http.StatusOK, resp)
}

// attachTargetFacets fills facets.Targets — the hunted domains that have
// findings, each host folded to its root domain (eTLD+1) so one entry covers a
// target and all of its subdomains. A host that is not a domain (an IP, or a
// name with no public suffix) counts under itself. Most findings first, at
// most 300, matching the programs facet.
func attachTargetFacets(fc *db.FindingFacets, scanID string, hideClosed bool) {
	attachTargetFacetsView(fc, scanID, hideClosed, false)
}

func attachTargetFacetsView(fc *db.FindingFacets, scanID string, hideClosed, excludePrivate bool) {
	hosts, err := db.FindingHostCountsView(scanID, hideClosed, excludePrivate)
	if err != nil || len(hosts) == 0 {
		return
	}
	byRoot := make(map[string]int, len(hosts))
	for h, n := range hosts {
		root, _, ok := utils.ParseSubdomainAndRoot(h)
		if !ok || root == "" {
			root = h
		}
		byRoot[root] += n
	}
	out := make([]db.TargetFacet, 0, len(byRoot))
	for t, n := range byRoot {
		out = append(out, db.TargetFacet{Target: t, Count: n})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].Target < out[j].Target
	})
	if len(out) > 300 {
		out = out[:300]
	}
	fc.Targets = out
}

func apiCreateFinding(c *gin.Context) {
	_ = db.Init()
	var f db.Finding
	if err := c.ShouldBindJSON(&f); err != nil || strings.TrimSpace(f.Title) == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "title is required"})
		return
	}
	f.Title = strings.TrimSpace(f.Title)
	// PoC-gated severity: a High/Critical or reportable finding needs a PoC.
	if err := db.CheckPoCGate(f.Severity, f.Status, f.Evidence, f.PocRef); err != nil {
		c.JSON(http.StatusUnprocessableEntity, gin.H{"error": err.Error()})
		return
	}
	if err := db.CreateFinding(&f); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"status": "created", "finding": f})
}

func apiUpdateFinding(c *gin.Context) {
	_ = db.Init()
	id, err := strconv.ParseInt(c.Param("id"), 10, 64)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid id"})
		return
	}
	// Any subset of the editable fields; nil = unchanged. The old status form
	// ({status, report_ref, notes}) keeps working: empty report_ref / notes
	// there meant "keep", so they are dropped rather than clearing.
	var req db.FindingEdit
	if err := c.ShouldBindJSON(&req); err != nil || req.Empty() {
		c.JSON(http.StatusBadRequest, gin.H{"error": "send at least one field to change"})
		return
	}
	if req.Status != nil {
		if req.ReportRef != nil && *req.ReportRef == "" {
			req.ReportRef = nil
		}
		if req.Notes != nil && *req.Notes == "" {
			req.Notes = nil
		}
	}
	if err := db.UpdateFindingFields(id, req); err != nil {
		code := http.StatusBadRequest
		if errors.Is(err, db.ErrFindingNotFound) {
			code = http.StatusNotFound
		}
		c.JSON(code, gin.H{"error": err.Error()})
		return
	}
	audit(c, "finding.update", strconv.FormatInt(id, 10), "")
	rec, _ := db.GetFinding(id)
	c.JSON(http.StatusOK, gin.H{"status": "updated", "finding": rec})
}

// ─────────────────────────────────────────────────────────────────────────────
// Weekly bounty digest
// ─────────────────────────────────────────────────────────────────────────────

const digestLastSentKey = "bounty_digest_last_sent"

// digestSection renders one block of the digest.
type digestSection struct {
	Title string
	Lines []string
}

// buildBountyDigest assembles the weekly digest from the findings pipeline,
// scan activity and the discovered-assets feed. excludePrivate leaves out the
// findings from private scans (a member's preview).
func buildBountyDigest(excludePrivate bool) string {
	var secs []digestSection

	// 1. Decisions waiting on the operator — validated/drafted findings.
	for _, st := range []string{"validated", "drafted"} {
		rows, _, err := db.ListFindings(db.FindingFilter{Status: st, Limit: 25, ExcludePrivate: excludePrivate})
		if err != nil || len(rows) == 0 {
			continue
		}
		var lines []string
		for _, f := range rows {
			age := time.Since(time.Unix(f.UpdatedAt, 0)).Round(time.Hour)
			ref := ""
			if f.ReportRef != "" {
				ref = " · `" + f.ReportRef + "`"
			}
			lines = append(lines, fmt.Sprintf("• **%s** — %s `%s`%s · waiting **%s**",
				f.Title, f.Platform, f.Severity, ref, age))
		}
		secs = append(secs, digestSection{Title: "[PENDING] " + map[string]string{"validated": "Validated, needs your submit/drop call", "drafted": "Drafted reports ready"}[st], Lines: lines})
	}

	// 2. In flight.
	if rows, _, err := db.ListFindings(db.FindingFilter{Status: "submitted", Limit: 10, ExcludePrivate: excludePrivate}); err == nil && len(rows) > 0 {
		var lines []string
		for _, f := range rows {
			lines = append(lines, fmt.Sprintf("• **%s** → %s `%s` · submitted %s ago",
				f.Title, f.Platform, f.ReportRef, time.Since(time.Unix(f.UpdatedAt, 0)).Round(time.Hour)))
		}
		secs = append(secs, digestSection{Title: "[SUBMITTED] Submitted, awaiting triage", Lines: lines})
	}

	// 3. Fresh findings not yet triaged.
	if rows, _, err := db.ListFindings(db.FindingFilter{Status: "discovered", Limit: 10, ExcludePrivate: excludePrivate}); err == nil && len(rows) > 0 {
		var lines []string
		for _, f := range rows {
			lines = append(lines, fmt.Sprintf("• **%s** — %s `%s` · %s", f.Title, f.Platform, f.Severity, time.Since(time.Unix(f.UpdatedAt, 0)).Round(time.Hour)))
		}
		secs = append(secs, digestSection{Title: "[NEW] Discovered, not yet validated", Lines: lines})
	}

	// 4. New assets this week.
	if assets, err := db.ListRecentlyDiscoveredSubdomains(3, 24*7); err == nil && len(assets) > 0 {
		secs = append(secs, digestSection{Title: "[ASSETS] Asset growth",
			Lines: []string{fmt.Sprintf("• **%d** new asset(s) discovered in the last 7 days (showing newest):", len(assets))}})
		for _, a := range assets {
			secs[len(secs)-1].Lines = append(secs[len(secs)-1].Lines, "  · `"+a.Subdomain+"`")
		}
	}

	var b strings.Builder
	b.WriteString("[DIGEST] **Weekly bounty digest**\n")
	if len(secs) == 0 {
		b.WriteString("Nothing waiting: no open findings, nothing submitted, no new assets. Quiet week.\n")
	}
	for _, s := range secs {
		b.WriteString("\n**" + s.Title + "**\n" + strings.Join(s.Lines, "\n") + "\n")
	}
	return b.String()
}

// apiDigestPreview serves the digest text (dashboard preview). A member's
// preview leaves out the findings from private scans.
func apiDigestPreview(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{"digest": buildBountyDigest(!requestIsAdmin(c))})
}

// apiDigestSend forces the weekly digest out now (admin).
func apiDigestSend(c *gin.Context) {
	msg := buildBountyDigest(false)
	utils.SendMonitorWebhook(msg)
	_ = db.SetSetting(digestLastSentKey, strconv.FormatInt(time.Now().UTC().Unix(), 10))
	c.JSON(http.StatusOK, gin.H{"status": "sent"})
}

// StartBountyDigest sends the digest weekly (first run ~1h after boot, then
// every 7 days; SEND now endpoint resets the timer).
func StartBountyDigest() {
	utils.SafeGo("bounty-digest", func() {
		time.Sleep(1 * time.Hour)
		ticker := time.NewTicker(10 * time.Minute)
		defer ticker.Stop()
		for range ticker.C {
			last := int64(db.GetSettingInt(digestLastSentKey, 0))
			if time.Since(time.Unix(last, 0)) < 7*24*time.Hour {
				continue
			}
			_ = db.SetSetting(digestLastSentKey, strconv.FormatInt(time.Now().UTC().Unix(), 10))
			utils.SendMonitorWebhook(buildBountyDigest(false))
		}
	})
}
