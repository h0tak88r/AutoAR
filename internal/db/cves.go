package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
)

// CVERecord is one tracked CVE on the radar page. Rows come from the CVE
// radar's NVD polling (descriptive fields), its PoC search (poc fields) and
// the nuclei template watcher / PoC→Scan bridge (template + scan fields).
type CVERecord struct {
	CVEID          string  `json:"cve_id"`
	Description    string  `json:"description"`
	CVSSScore      float64 `json:"cvss_score"`
	CVSSVector     string  `json:"cvss_vector"`
	AttackVector   string  `json:"attack_vector"` // Network | Adjacent | Local | Physical | ""
	Severity       string  `json:"severity"`      // critical | high | medium | low | ""
	CWE            string  `json:"cwe"`
	PublishedAt    string  `json:"published_at"` // RFC3339 or ""
	FirstSeenAt    int64   `json:"first_seen_at"`
	LastSeenAt     int64   `json:"last_seen_at"`
	PoCPublished   bool    `json:"poc_published"`
	FirstPoCAt     int64   `json:"first_poc_at"`
	PoCLinks       string  `json:"poc_links"`       // JSON [{source,link,seen_at}]
	TemplateStatus string  `json:"template_status"` // none | pr | merged
	Label          string  `json:"label"`           // operator label: done | skip | in-progress | ...
	Scanned        bool    `json:"scanned"`
	ScanID         string  `json:"scan_id"`
	RunMark        string  `json:"run_mark"` // operator override of the run state: "" (auto) | ran | never
	UpdatedAt      int64   `json:"updated_at"`
	// A person tried it and it is real (SetCVEVerdict).
	ValidatedBy   string `json:"validated_by,omitempty"`
	ValidatedAt   int64  `json:"validated_at,omitempty"`
	PoCKind       string `json:"poc_kind"`                 // best PoC the check found: exploit | detect | version-only | writeup | "" (not checked)
	RunState      string `json:"run_state,omitempty"`      // never | active | tried | ran (set by the API, not a column)
	SavedTemplate string `json:"saved_template,omitempty"` // source of the template saved on it: edited | agent (set by the API, not a column)
	// Why no PoC is left, when the check turned them all down, and one of them
	// to look at (set by the API, not columns).
	PoCRejected     string `json:"poc_rejected,omitempty"`
	PoCRejectedLink string `json:"poc_rejected_link,omitempty"`
}

// CVEPoCLink is one entry of CVERecord.PoCLinks.
type CVEPoCLink struct {
	Source string `json:"source"`
	Link   string `json:"link"`
	SeenAt int64  `json:"seen_at"`
	// The PoC check's verdict (internal/api/poc_check.go); empty = not checked.
	Kind      string `json:"kind,omitempty"`
	Note      string `json:"note,omitempty"`
	CheckedAt int64  `json:"checked_at,omitempty"`
}

// CVEFilter narrows ListCVEs. Zero values are "no filter", except Flagged:
// its zero value leaves flagged (false positive / not valid / removed) CVEs out.
type CVEFilter struct {
	PoCOnly   bool
	NoPoCOnly bool
	PoCKind   string // exact poc_kind of a CVE with a PoC, e.g. version-only
	Scanned   *bool
	AV        string // attack vector exact match, case-insensitive
	MinScore  float64
	Q         string // substring over cve id + description
	RunState  string // never | active | tried | ran | waiting — see CVERunState
	Flagged   string // CVEFlaggedHide (default) | CVEFlaggedOnly | CVEFlaggedAny
	Verdict   string // CVEVerdictValidated | CVEFlagFalsePositive (with not valid) | CVEFlagRemoved; goes before Flagged
	Limit     int
	Offset    int
}

const cveCols = `cve_id, description, cvss_score, cvss_vector, attack_vector, severity, cwe,
	published_at, first_seen_at, last_seen_at, poc_published, first_poc_at, poc_links,
	template_status, label, scanned, scan_id, updated_at, run_mark, poc_kind, validated_by, validated_at`

var cveSchema = []string{
	`CREATE TABLE IF NOT EXISTS cves (
		cve_id TEXT PRIMARY KEY,
		description TEXT NOT NULL DEFAULT '',
		cvss_score REAL NOT NULL DEFAULT 0,
		cvss_vector TEXT NOT NULL DEFAULT '',
		attack_vector TEXT NOT NULL DEFAULT '',
		severity TEXT NOT NULL DEFAULT '',
		cwe TEXT NOT NULL DEFAULT '',
		published_at TEXT NOT NULL DEFAULT '',
		first_seen_at BIGINT NOT NULL DEFAULT 0,
		last_seen_at BIGINT NOT NULL DEFAULT 0,
		poc_published INTEGER NOT NULL DEFAULT 0,
		first_poc_at BIGINT NOT NULL DEFAULT 0,
		poc_links TEXT NOT NULL DEFAULT '[]',
		template_status TEXT NOT NULL DEFAULT 'none',
		label TEXT NOT NULL DEFAULT '',
		scanned INTEGER NOT NULL DEFAULT 0,
		scan_id TEXT NOT NULL DEFAULT '',
		updated_at BIGINT NOT NULL DEFAULT 0,
		run_mark TEXT NOT NULL DEFAULT '',
		poc_kind TEXT NOT NULL DEFAULT ''
	)`,
	`CREATE INDEX IF NOT EXISTS idx_cves_last_seen ON cves(last_seen_at)`,
	`CREATE INDEX IF NOT EXISTS idx_cves_poc ON cves(poc_published)`,
}

var cveReady lazyTables

func cveDB() (triageConn, error) {
	return cveReady.open("cves", cveSchema, func(c triageConn) error {
		return addColumns(c, "cves", `label TEXT NOT NULL DEFAULT ''`, `run_mark TEXT NOT NULL DEFAULT ''`, `poc_kind TEXT NOT NULL DEFAULT ''`,
			`validated_by TEXT NOT NULL DEFAULT ''`, `validated_at BIGINT NOT NULL DEFAULT 0`)
	})
}

// UpsertCVE refreshes a row from radar data. Descriptive fields overwrite;
// poc/template/scan progress fields are NEVER clobbered by this call (they
// advance only via MarkCVEPoC / MarkCVEScanState) so a late NVD re-score
// can't reset the tracking state.
func UpsertCVE(r CVERecord) error {
	c, err := cveDB()
	if err != nil {
		return err
	}
	now := time.Now().UTC().Unix()
	if r.LastSeenAt == 0 {
		r.LastSeenAt = now
	}
	if r.UpdatedAt == 0 {
		r.UpdatedAt = now
	}
	if r.Severity == "" && r.CVSSScore > 0 {
		r.Severity = cveSeverity(r.CVSSScore)
	}
	if r.AttackVector == "" {
		r.AttackVector = AttackVectorFromCVSS(r.CVSSVector)
	}
	if r.TemplateStatus == "" {
		r.TemplateStatus = "none"
	}
	return c.exec(`INSERT INTO cves (`+cveCols+`)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT (cve_id) DO UPDATE SET
			description = CASE WHEN excluded.description <> '' THEN excluded.description ELSE cves.description END,
			cvss_score = CASE WHEN excluded.cvss_score > 0 THEN excluded.cvss_score ELSE cves.cvss_score END,
			cvss_vector = CASE WHEN excluded.cvss_vector <> '' THEN excluded.cvss_vector ELSE cves.cvss_vector END,
			attack_vector = CASE WHEN excluded.attack_vector <> '' THEN excluded.attack_vector ELSE cves.attack_vector END,
			severity = CASE WHEN excluded.severity <> '' THEN excluded.severity ELSE cves.severity END,
			cwe = CASE WHEN excluded.cwe <> '' THEN excluded.cwe ELSE cves.cwe END,
			published_at = CASE WHEN excluded.published_at <> '' THEN excluded.published_at ELSE cves.published_at END,
			first_seen_at = CASE WHEN cves.first_seen_at = 0 THEN excluded.first_seen_at ELSE cves.first_seen_at END,
			last_seen_at = excluded.last_seen_at,
			updated_at = excluded.updated_at`,
		r.CVEID, r.Description, r.CVSSScore, r.CVSSVector, r.AttackVector, r.Severity, r.CWE,
		r.PublishedAt, r.FirstSeenAt, r.LastSeenAt, boolInt(r.PoCPublished), r.FirstPoCAt,
		nonEmptyJSON(r.PoCLinks), r.TemplateStatus, r.Label, boolInt(r.Scanned), r.ScanID, r.UpdatedAt, r.RunMark, r.PoCKind, r.ValidatedBy, r.ValidatedAt)
}

func nonEmptyJSON(s string) string {
	if strings.TrimSpace(s) == "" {
		return "[]"
	}
	return s
}

// MarkCVEPoC records a confirmed public PoC link, creating a stub row when
// the radar confirmed a PoC before the descriptive upsert ran.
func MarkCVEPoC(cveID string, cvss float64, source, link string, seenAt int64) error {
	c, err := cveDB()
	if err != nil {
		return err
	}
	// Read-merge-write the link list (small array); the lock keeps the PoC
	// check from writing its verdicts in between.
	cvePoCLinksMu.Lock()
	defer cvePoCLinksMu.Unlock()
	var links []CVEPoCLink
	existing, err := GetCVE(cveID)
	if err == nil && existing != nil {
		_ = json.Unmarshal([]byte(existing.PoCLinks), &links)
	}
	dup := false
	for _, l := range links {
		if l.Link == link {
			dup = true
			break
		}
	}
	if !dup {
		links = append(links, CVEPoCLink{Source: source, Link: link, SeenAt: seenAt})
	}
	b, _ := json.Marshal(links)
	now := time.Now().UTC().Unix()
	if existing != nil {
		return c.exec(`UPDATE cves SET poc_published = 1,
			first_poc_at = CASE WHEN first_poc_at = 0 THEN ? ELSE first_poc_at END,
			poc_links = ?, last_seen_at = ?, updated_at = ? WHERE cve_id = ?`,
			seenAt, string(b), now, now, cveID)
	}
	return c.exec(`INSERT INTO cves (cve_id, cvss_score, severity, poc_published, first_poc_at, poc_links, last_seen_at, updated_at)
		VALUES (?,?,?,1,?,?,?,?)`,
		cveID, cvss, cveSeverity(cvss), seenAt, string(b), now, now)
}

var cvePoCLinksMu sync.Mutex

// CVEPoCState is what a CVE's PoC links add up to.
type CVEPoCState struct {
	Links     []CVEPoCLink
	Confirmed bool
	FirstAt   int64
	Kind      string
}

// EditCVEPoCLinks lets edit change a tracked CVE's PoC links and what follows
// from them, as one step. A CVE without a row is left alone.
func EditCVEPoCLinks(cveID string, edit func(links []CVEPoCLink) CVEPoCState) error {
	c, err := cveDB()
	if err != nil {
		return err
	}
	cvePoCLinksMu.Lock()
	defer cvePoCLinksMu.Unlock()
	rec, err := GetCVE(cveID)
	if err != nil {
		if errors.Is(err, ErrCVENotFound) {
			return nil
		}
		return err
	}
	var links []CVEPoCLink
	_ = json.Unmarshal([]byte(rec.PoCLinks), &links)
	st := edit(links)
	if st.Links == nil {
		st.Links = []CVEPoCLink{}
	}
	b, err := json.Marshal(st.Links)
	if err != nil {
		return err
	}
	if string(b) == rec.PoCLinks && st.Confirmed == rec.PoCPublished && st.FirstAt == rec.FirstPoCAt && st.Kind == rec.PoCKind {
		return nil
	}
	return c.exec(`UPDATE cves SET poc_links = ?, poc_published = ?, first_poc_at = ?, poc_kind = ?, updated_at = ? WHERE cve_id = ?`,
		string(b), boolInt(st.Confirmed), st.FirstAt, st.Kind, time.Now().UTC().Unix(), cveID)
}

// CountCVEs is how many CVEs have a row.
func CountCVEs() (int, error) {
	c, err := cveDB()
	if err != nil {
		return 0, err
	}
	n := 0
	err = c.query(`SELECT COUNT(*) FROM cves`, func(r rowScanner) error { return r.Scan(&n) })
	return n, err
}

// MarkCVEScanState records template/sweep progress for a CVE.
func MarkCVEScanState(cveID, templateStatus, scanID string) error {
	c, err := cveDB()
	if err != nil {
		return err
	}
	now := time.Now().UTC().Unix()
	if templateStatus == "" {
		templateStatus = "none"
	}
	scanned := 0
	if scanID != "" {
		scanned = 1
	}
	return c.exec(`INSERT INTO cves (cve_id, template_status, scanned, scan_id, last_seen_at, updated_at)
		VALUES (?,?,?,?,?,?)
		ON CONFLICT (cve_id) DO UPDATE SET
			template_status = excluded.template_status,
			scanned = CASE WHEN excluded.scanned = 1 THEN 1 ELSE cves.scanned END,
			scan_id = CASE WHEN excluded.scan_id <> '' THEN excluded.scan_id ELSE cves.scan_id END,
			updated_at = excluded.updated_at`,
		cveID, templateStatus, scanned, scanID, now, now)
}

// ErrCVENotFound is returned by GetCVE for an unknown id.
var ErrCVENotFound = errors.New("cve record not found")

// GetCVE loads one row.
func GetCVE(cveID string) (*CVERecord, error) {
	c, err := cveDB()
	if err != nil {
		return nil, err
	}
	var out *CVERecord
	err = c.query(`SELECT `+cveCols+` FROM cves WHERE cve_id = ? LIMIT 1`, func(r rowScanner) error {
		rec, err := scanCVE(r)
		out = rec
		return err
	}, cveID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) || errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrCVENotFound
		}
		return nil, err
	}
	if out == nil {
		return nil, ErrCVENotFound
	}
	return out, nil
}

// ListCVEs returns filtered rows, newest activity first, plus the total
// matching count (ignoring limit/offset) for pagination.
func ListCVEs(f CVEFilter) ([]*CVERecord, int, error) {
	c, err := cveDB()
	if err != nil {
		return nil, 0, err
	}
	if f.Limit <= 0 || f.Limit > 500 {
		f.Limit = 100
	}
	if f.Offset < 0 {
		f.Offset = 0
	}
	where := []string{"1=1"}
	var args []any
	if f.PoCOnly {
		where = append(where, "poc_published = 1")
	}
	if f.NoPoCOnly {
		where = append(where, "poc_published = 0")
	}
	if f.PoCKind != "" {
		where = append(where, "poc_published = 1 AND poc_kind = ?")
		args = append(args, f.PoCKind)
	}
	if f.Scanned != nil {
		where = append(where, "scanned = ?")
		args = append(args, boolInt(*f.Scanned))
	}
	if f.AV != "" {
		where = append(where, "LOWER(attack_vector) = ?")
		args = append(args, strings.ToLower(f.AV))
	}
	if f.MinScore > 0 {
		where = append(where, "cvss_score >= ?")
		args = append(args, f.MinScore)
	}
	if f.Q != "" {
		where = append(where, "(LOWER(cve_id) LIKE ? OR LOWER(description) LIKE ?)")
		like := "%" + strings.ToLower(f.Q) + "%"
		args = append(args, like, like)
	}
	if _, err := cveFlagDB(); err != nil { // the clauses read cve_flags
		return nil, 0, err
	}
	switch {
	case f.Verdict == CVEVerdictValidated:
		where = append(where, "validated_at > 0 AND "+cveNotFlagged)
	case f.Verdict == CVEFlagFalsePositive:
		where = append(where, "cve_id IN (SELECT cve_id FROM cve_flags WHERE kind IN ('false_positive','invalid'))")
	case f.Verdict == CVEFlagRemoved:
		where = append(where, "cve_id IN (SELECT cve_id FROM cve_flags WHERE kind = 'removed')")
	case f.Verdict != "":
		return nil, 0, fmt.Errorf("unknown verdict %q (validated, false_positive or removed)", f.Verdict)
	case f.Flagged == CVEFlaggedHide:
		where = append(where, cveNotFlagged)
	case f.Flagged == CVEFlaggedOnly:
		where = append(where, "NOT ("+cveNotFlagged+")")
	case f.Flagged != CVEFlaggedAny:
		return nil, 0, fmt.Errorf("unknown flag filter %q (only, any, or empty to hide flagged CVEs)", f.Flagged)
	}
	if f.RunState != "" {
		clause, ok := cveRunStateWhere[f.RunState]
		if !ok {
			return nil, 0, fmt.Errorf("unknown run state %q (never, active, tried, ran, waiting)", f.RunState)
		}
		if _, err := pocdayDB(); err != nil { // the clause reads pocday_runs
			return nil, 0, err
		}
		where = append(where, clause)
	}
	wsql := strings.Join(where, " AND ")

	total := 0
	if err := c.query(`SELECT COUNT(*) FROM cves WHERE `+wsql, func(r rowScanner) error {
		return r.Scan(&total)
	}, args...); err != nil {
		return nil, 0, err
	}

	var out []*CVERecord
	q := `SELECT ` + cveCols + ` FROM cves WHERE ` + wsql + ` ORDER BY last_seen_at DESC LIMIT ? OFFSET ?`
	err = c.query(q, func(r rowScanner) error {
		rec, err := scanCVE(r)
		if err != nil {
			return err
		}
		out = append(out, rec)
		return nil
	}, append(args, f.Limit, f.Offset)...)
	if err != nil {
		return nil, 0, err
	}
	return out, total, nil
}

// ListCVEsWithPoCLinks returns every tracked CVE that has at least one stored
// PoC link (poc_links is a non-empty JSON array), regardless of the
// poc_published flag or any flag. The blocklist recompute walks exactly these
// — the only rows whose confirmed flag can depend on a proof author — to
// re-derive poc_published from the proofs whose author/host is not currently
// blocked. Rows with no proof link are skipped: their confirmed state cannot be
// attributed to an author, so a blocklist change never touches them.
func ListCVEsWithPoCLinks() ([]*CVERecord, error) {
	c, err := cveDB()
	if err != nil {
		return nil, err
	}
	var out []*CVERecord
	err = c.query(`SELECT `+cveCols+` FROM cves
		WHERE poc_links <> '' AND poc_links <> '[]'`, func(r rowScanner) error {
		rec, err := scanCVE(r)
		if err == nil {
			out = append(out, rec)
		}
		return err
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func scanCVE(r rowScanner) (*CVERecord, error) {
	var rec CVERecord
	var poc, scanned int
	if err := r.Scan(&rec.CVEID, &rec.Description, &rec.CVSSScore, &rec.CVSSVector, &rec.AttackVector,
		&rec.Severity, &rec.CWE, &rec.PublishedAt, &rec.FirstSeenAt, &rec.LastSeenAt,
		&poc, &rec.FirstPoCAt, &rec.PoCLinks, &rec.TemplateStatus, &rec.Label, &scanned, &rec.ScanID, &rec.UpdatedAt, &rec.RunMark, &rec.PoCKind, &rec.ValidatedBy, &rec.ValidatedAt); err != nil {
		return nil, err
	}
	rec.PoCPublished = poc != 0
	rec.Scanned = scanned != 0
	if rec.TemplateStatus == "" {
		rec.TemplateStatus = "none"
	}
	if strings.TrimSpace(rec.PoCLinks) == "" {
		rec.PoCLinks = "[]"
	}
	return &rec, nil
}

// cveSeverity buckets a CVSS base score. NVD's own boundaries.
func cveSeverity(score float64) string {
	switch {
	case score >= 9.0:
		return "critical"
	case score >= 7.0:
		return "high"
	case score >= 4.0:
		return "medium"
	case score > 0:
		return "low"
	}
	return ""
}

// AttackVectorFromCVSS extracts AV:N|A|L|P from a CVSS 2/3/x vector string
// into the human labels the radar page shows. "" when unknown.
func AttackVectorFromCVSS(vector string) string {
	v := strings.ToUpper(vector)
	for _, p := range []struct{ prefix, label string }{
		{"AV:N", "Network"}, {"AV:A", "Adjacent"}, {"AV:L", "Local"}, {"AV:P", "Physical"},
	} {
		if strings.Contains(v, p.prefix) {
			return p.label
		}
	}
	return ""
}

// DiscoveredSubdomain is one row of the newly-discovered assets feed.
type DiscoveredSubdomain struct {
	Subdomain string `json:"subdomain"`
	Domain    string `json:"domain"` // root the asset belongs to
	IsLive    bool   `json:"is_live"`
	HTTPSURL  string `json:"https_url,omitempty"`
	HTTPURL   string `json:"http_url,omitempty"`
	CreatedAt int64  `json:"created_at"`       // unix seconds
	Source    string `json:"source,omitempty"` // "hunt": a hunt found it
}

// ListRecentlyDiscoveredSubdomains returns the newest subdomains (by
// first-seen created_at) within the last `hours`, newest first.
func ListRecentlyDiscoveredSubdomains(limit, hours int) ([]*DiscoveredSubdomain, error) {
	c, err := cveDB()
	if err != nil {
		return nil, err
	}
	if limit <= 0 || limit > 500 {
		limit = 50
	}
	var out []*DiscoveredSubdomain
	scanRow := func(r rowScanner) error {
		var a DiscoveredSubdomain
		var live int
		var created string
		if err := r.Scan(&a.Subdomain, &a.Domain, &live, &a.HTTPSURL, &a.HTTPURL, &created, &a.Source); err != nil {
			return err
		}
		a.IsLive = live != 0
		if len(created) > 19 {
			created = created[:19]
		}
		if t, err := time.Parse("2006-01-02 15:04:05", strings.TrimSpace(created)); err == nil {
			a.CreatedAt = t.Unix()
		}
		out = append(out, &a)
		return nil
	}
	err = c.query(`SELECT s.subdomain, COALESCE(d.domain, ''), CASE WHEN COALESCE(s.is_live, false) THEN 1 ELSE 0 END,
			COALESCE(s.https_url, ''), COALESCE(s.http_url, ''), to_char(s.created_at, 'YYYY-MM-DD HH24:MI:SS'), s.source
			FROM subdomains s LEFT JOIN domains d ON s.domain_id = d.id
			WHERE s.created_at > now() - make_interval(hours => ?)
			ORDER BY s.created_at DESC LIMIT ?`, scanRow, hours, limit)
	if err != nil {
		return nil, err
	}
	return out, nil
}

// FilterLiveHosts returns live-host URLs whose tech fingerprint, page title,
// server header or URL matches a substring (case-insensitive) — the
// PoC-runner's target selector: only hosts that look like the affected product
// get the PoC.
func FilterLiveHosts(pattern string, limit int) ([]map[string]string, int, error) {
	c, err := fingerprintDB()
	if err != nil {
		return nil, 0, err
	}
	if limit <= 0 || limit > 5000 {
		limit = 500
	}
	pattern = strings.ToLower(strings.TrimSpace(pattern))
	if pattern == "" {
		return nil, 0, fmt.Errorf("pattern is required (tech, title or url substring, e.g. joomla, splunk, /com_os_cck)")
	}
	like := "%" + pattern + "%"
	where := liveCond + ` AND (LOWER(COALESCE(techs,'')) LIKE ? OR LOWER(fp_title) LIKE ? OR LOWER(fp_server) LIKE ?
		OR LOWER(COALESCE(https_url,'')) LIKE ? OR LOWER(COALESCE(http_url,'')) LIKE ?)`
	args := []any{like, like, like, like, like}
	total := 0
	if err := c.query(`SELECT COUNT(*) FROM subdomains WHERE `+where, func(r rowScanner) error {
		return r.Scan(&total)
	}, args...); err != nil {
		return nil, 0, err
	}
	var out []map[string]string
	err = c.query(`SELECT COALESCE(https_url,''), COALESCE(http_url,''), COALESCE(techs,''), fp_title, fp_server, subdomain
		FROM subdomains WHERE `+where+` LIMIT ?`,
		func(r rowScanner) error {
			var httpsURL, httpURL, techs, title, server, host string
			if err := r.Scan(&httpsURL, &httpURL, &techs, &title, &server, &host); err != nil {
				return err
			}
			out = append(out, map[string]string{"url": httpsURL, "http_url": httpURL, "techs": techs,
				"title": title, "server": server, "host": host})
			return nil
		}, append(args, limit)...)
	if err != nil {
		return nil, 0, err
	}
	return out, total, nil
}

// ActionableCVEs returns PoC-confirmed, web-reachable CVEs that have no
// nuclei template and were never swept — the PoC-runner worklist. Flagged
// CVEs (false positive / not valid) and those with a saved template are left out.
func ActionableCVEs(limit int) ([]*CVERecord, error) {
	// cveFlagDB() (not findingDB) so the cves and cve_flags schemas are ensured.
	c, err := cveFlagDB()
	if err != nil {
		return nil, err
	}
	if _, err := cveTemplateDB(); err != nil { // the query reads cve_templates
		return nil, err
	}
	if limit <= 0 || limit > 100 {
		limit = 20
	}
	var out []*CVERecord
	err = c.query(`SELECT `+cveCols+` FROM cves
		WHERE poc_published = 1 AND template_status = 'none' AND scanned = 0
		AND `+cveNotFlagged+` AND cve_id NOT IN (SELECT cve_id FROM cve_templates)
		AND (attack_vector = '' OR LOWER(attack_vector) = 'network')
		ORDER BY first_poc_at DESC LIMIT ?`, func(r rowScanner) error {
		rec, err := scanCVE(r)
		if err != nil {
			return err
		}
		out = append(out, rec)
		return nil
	}, limit)
	if err != nil {
		return nil, err
	}
	return out, nil
}

// Run states of a tracked CVE — has anything run against it yet?
//
//	never  — no PoC-day run and never swept
//	active — a PoC-day run is queued or in progress
//	tried  — PoC-day picked it up but nothing ran against hosts (no template,
//	         no matching hosts, gated, fake PoC, error)
//	ran    — a targeted pass or a full sweep ran
const (
	CVERunNever  = "never"
	CVERunActive = "active"
	CVERunTried  = "tried"
	CVERunRan    = "ran"
	// CVERunWaiting is a filter only (never a computed state): CVEs whose
	// PoC-day run waits for a human approval.
	CVERunWaiting = "waiting"
)

const pocdayActiveStatuses = `'queued','resolving','targeting','running'`

// Operator marks (run_mark) override the computed run state; a run in
// progress still shows as active whatever the mark says.
const (
	CVEMarkAuto  = ""
	CVEMarkRan   = "ran"
	CVEMarkNever = "never"
)

const cveNotActive = `cve_id NOT IN (SELECT cve_id FROM pocday_runs WHERE status IN (` + pocdayActiveStatuses + `))`

// cveRunStateWhere mirrors CVERunState in SQL over the cves table.
var cveRunStateWhere = map[string]string{
	CVERunNever: `((run_mark = 'never' AND ` + cveNotActive + `)
		OR (run_mark = '' AND scanned = 0 AND cve_id NOT IN (SELECT cve_id FROM pocday_runs)))`,
	CVERunActive: `cve_id IN (SELECT cve_id FROM pocday_runs WHERE status IN (` + pocdayActiveStatuses + `))`,
	CVERunTried: `run_mark = '' AND scanned = 0 AND cve_id IN (SELECT cve_id FROM pocday_runs WHERE status NOT IN ('done',` +
		pocdayActiveStatuses + `) AND sweep_scan_id = '')`,
	CVERunRan: cveNotActive + `
		AND (run_mark = 'ran' OR (run_mark = '' AND (scanned = 1
			OR cve_id IN (SELECT cve_id FROM pocday_runs WHERE status = 'done' OR sweep_scan_id <> ''))))`,
	CVERunWaiting: `cve_id IN (SELECT cve_id FROM pocday_runs WHERE status = 'awaiting_approval')`,
}

// CVERunState classifies one CVE from its row and PoC-day run (nil = none).
func CVERunState(rec *CVERecord, run *PocdayRun) string {
	if run != nil {
		switch run.Status {
		case "queued", "resolving", "targeting", "running":
			return CVERunActive
		}
	}
	if rec != nil {
		switch rec.RunMark {
		case CVEMarkRan:
			return CVERunRan
		case CVEMarkNever:
			return CVERunNever
		}
	}
	switch {
	case rec != nil && rec.Scanned, run != nil && (run.Status == "done" || run.SweepScanID != ""):
		return CVERunRan
	case run != nil:
		return CVERunTried
	}
	return CVERunNever
}

// unracedPoCWhere selects PoC-published CVEs nothing has run against yet that
// PoC-day would accept: network-reachable (or unknown vector), not labeled
// skip/done/ignore, not marked ran by hand, CVSS unknown or at least the floor.
const unracedPoCWhere = `poc_published = 1 AND scanned = 0 AND run_mark <> 'ran'
	AND cve_id NOT IN (SELECT cve_id FROM pocday_runs)
	AND LOWER(label) NOT IN ('skip','done','ignore')
	AND ` + cveNotFlagged + `
	AND (attack_vector = '' OR LOWER(attack_vector) = 'network')
	AND (cvss_score = 0 OR cvss_score >= ?)`

// ListUnracedPoCCVEs returns up to limit never-run PoC CVEs, newest PoC
// first, and how many there are in total — the auto-race worklist.
func ListUnracedPoCCVEs(limit int, minCVSS float64) ([]*CVERecord, int, error) {
	c, err := cveFlagDB()
	if err != nil {
		return nil, 0, err
	}
	if _, err := pocdayDB(); err != nil {
		return nil, 0, err
	}
	if limit < 0 || limit > 500 {
		limit = 20
	}
	total := 0
	if err := c.query(`SELECT COUNT(*) FROM cves WHERE `+unracedPoCWhere, func(r rowScanner) error {
		return r.Scan(&total)
	}, minCVSS); err != nil {
		return nil, 0, err
	}
	var out []*CVERecord
	if limit == 0 {
		return out, total, nil
	}
	err = c.query(`SELECT `+cveCols+` FROM cves WHERE `+unracedPoCWhere+`
		ORDER BY first_poc_at DESC, cvss_score DESC, cve_id LIMIT ?`, func(r rowScanner) error {
		rec, err := scanCVE(r)
		if err == nil {
			out = append(out, rec)
		}
		return err
	}, minCVSS, limit)
	return out, total, err
}

// CountPoCCVEsByRunState counts PoC-published CVEs per run state. Flagged
// CVEs (false positive / not valid) are left out: nothing will run them.
func CountPoCCVEsByRunState() (map[string]int, error) {
	c, err := cveFlagDB()
	if err != nil {
		return nil, err
	}
	if _, err := pocdayDB(); err != nil {
		return nil, err
	}
	out := map[string]int{}
	for _, st := range []string{CVERunNever, CVERunActive, CVERunTried, CVERunRan} {
		n := 0
		if err := c.query(`SELECT COUNT(*) FROM cves WHERE poc_published = 1 AND `+cveNotFlagged+` AND `+cveRunStateWhere[st], func(r rowScanner) error {
			return r.Scan(&n)
		}); err != nil {
			return nil, err
		}
		out[st] = n
	}
	return out, nil
}

// SetCVELabel stores an operator label on a tracked CVE.
func SetCVELabel(cveID, label string) error {
	c, err := cveDB()
	if err != nil {
		return err
	}
	return c.exec(`INSERT INTO cves (cve_id, label, updated_at) VALUES (?,?,?)
		ON CONFLICT (cve_id) DO UPDATE SET label = excluded.label, updated_at = excluded.updated_at`,
		cveID, label, time.Now().UTC().Unix())
}

// SetCVERunMark records the operator's "ran" / "never" override for a CVE's
// run state, or clears it (mark "") so the state is computed again.
func SetCVERunMark(cveID, mark string) error {
	cveID = strings.ToUpper(strings.TrimSpace(cveID))
	if cveID == "" {
		return errors.New("cve id is required")
	}
	switch mark {
	case CVEMarkAuto, CVEMarkRan, CVEMarkNever:
	default:
		return fmt.Errorf("unknown run mark %q (ran, never, or empty for auto)", mark)
	}
	c, err := cveDB()
	if err != nil {
		return err
	}
	return c.exec(`INSERT INTO cves (cve_id, run_mark, updated_at) VALUES (?,?,?)
		ON CONFLICT (cve_id) DO UPDATE SET run_mark = excluded.run_mark, updated_at = excluded.updated_at`,
		cveID, mark, time.Now().UTC().Unix())
}
