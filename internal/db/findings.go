package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
)

// Finding is one security finding moving through the report pipeline:
// discovered → validated → drafted → approved → submitted → resolved
// (terminal alternatives: dup, rejected, wontfix).
// Seeded from scan hits + operator entries; the weekly digest reads the
// non-terminal rows older than a threshold to force decisions.
type Finding struct {
	ID        int64   `json:"id"`
	Title     string  `json:"title"`
	CVE       string  `json:"cve,omitempty"`
	Host      string  `json:"host,omitempty"`
	Program   string  `json:"program,omitempty"`
	Platform  string  `json:"platform,omitempty"` // h1 | bc | ywh | bizone | other
	Severity  string  `json:"severity,omitempty"`
	CVSS      float64 `json:"cvss,omitempty"`
	Source    string  `json:"source,omitempty"` // scan id / template / manual
	Status    string  `json:"status"`
	ReportRef string  `json:"report_ref,omitempty"` // platform report id/URL
	PocRef    string  `json:"poc_ref,omitempty"`    // operator-saved PoC/repro URL
	Notes     string  `json:"notes,omitempty"`
	ReportMD  string  `json:"report_md,omitempty"`
	FirstSeen int64   `json:"first_seen"`
	UpdatedAt int64   `json:"updated_at"`

	// Scan provenance. FKey is the scanner hit's stable identity (its judgement
	// is stored under the same key, see triage.go), so one finding = one hit
	// across every scan that sees it, and what was said about it joins on it.
	FKey       string `json:"fkey,omitempty"`
	ScanID     string `json:"scan_id,omitempty"`
	Module     string `json:"module,omitempty"` // nuclei | zerodays | misconfig | dns-takeover | …
	TemplateID string `json:"template_id,omitempty"`
	MatchedAt  string `json:"matched_at,omitempty"`
	Evidence   string `json:"evidence,omitempty"` // JSON; only on GetFinding
	LastSeen   int64  `json:"last_seen,omitempty"`
	// RemindAt is a unix time to resurface this finding (0 = none) — e.g. a CVE
	// a program only accepts 30-90 days after publication.
	RemindAt int64 `json:"remind_at,omitempty"`
	// A reminder that comes again: how often, and its first time in its time zone.
	RemindRepeat string `json:"remind_repeat,omitempty"`
	RemindStart  string `json:"remind_start,omitempty"`
	RemindZone   string `json:"remind_zone,omitempty"`
	// Owner is who on the team is working this finding (free text, e.g. a
	// handle). "" = unassigned. Set from the Findings grid; group/filter on it.
	Owner string `json:"owner,omitempty"`

	// ReproductionCount is how many times a retest has reproduced this finding,
	// summed across every retest run (see finding_retests). 0 = never retested,
	// or every retest failed to reproduce it (a fixed finding stays at its old
	// total). The per-run attempts/reproduced split lives on the retest record.
	ReproductionCount int64 `json:"reproduction_count"`

	// ProgramMatch says how Program was found for a scan hit: in / out /
	// paused (the catalog lists the host or a covering wildcard), related
	// (only the root domain is listed — the host is not explicitly in
	// scope), guess (a program named like the root domain). "" = set by
	// hand or not found.
	ProgramMatch string `json:"program_match,omitempty"`
	// ProgramURL is the program's page; not stored — the API fills it in.
	ProgramURL string `json:"program_url,omitempty"`
	// ProgramAccounts are the stored account labels that can see this program
	// (which account to submit from); not stored — the API fills it in.
	ProgramAccounts []string `json:"program_accounts,omitempty"`

	AI *FindingAI `json:"ai,omitempty"` // nil = nobody judged it
	// What the AI said about a scan's hit when it wrote its report (finding_writeups.go), one
	// of the Look values, and why it is not this bug. It changes no label and no status.
	AILook    string `json:"ai_look,omitempty"`
	AILookWhy string `json:"ai_look_why,omitempty"`

	// The columns Status and Report of the Findings page (finding_state.go), one of
	// BugStatuses and one of ReportStates. Computed on every read.
	BugStatus    string `json:"bug_status,omitempty"`
	ReportState  string `json:"report_state,omitempty"`
	BugStatusSet bool   `json:"bug_status_set,omitempty"` // a person said it in that column

	// The hunt that found it (finding_finders.go). HuntCheck: its own check of the proof,
	// verified, not_verified or "".
	HuntID    int64  `json:"hunt_id,omitempty"`
	HuntName  string `json:"hunt_name,omitempty"`
	HuntCheck string `json:"hunt_check,omitempty"`
	// Short is the start of what was found, in one line; not stored.
	Short string `json:"short,omitempty"`

	// Collab is the platform status, bounty and collaborators' split
	// (finding_collab), attached by the API layer; nil = none set.
	Collab *FindingCollab `json:"collab,omitempty"`
	// Comments is how many it has, attached by the API layer.
	Comments int `json:"comments,omitempty"`
}

// FindingAI is the stored judgement of a finding (its ai_triage row, joined on
// FKey): the hunt's that found it, a person's, or an AI review's from before.
type FindingAI struct {
	Verdict      string `json:"verdict"` // true_positive | likely | needs_manual_review | false_positive
	Confidence   int    `json:"confidence"`
	Severity     string `json:"severity,omitempty"` // the reviewer's
	Reason       string `json:"reason,omitempty"`
	Status       string `json:"status"` // done | error | human
	Error        string `json:"error,omitempty"`
	Reportable   bool   `json:"reportable"`
	Scope        string `json:"scope,omitempty"`
	ScopeProgram string `json:"scope_program,omitempty"`
	HumanVerdict string `json:"human_verdict,omitempty"`
	NotifiedAt   int64  `json:"notified_at,omitempty"`
	NotifyNote   string `json:"notify_note,omitempty"`
	Provider     string `json:"provider,omitempty"`
	Model        string `json:"model,omitempty"`
	ReplayStatus int    `json:"replay_status,omitempty"`
	UpdatedAt    int64  `json:"updated_at,omitempty"`
	HasReport    bool   `json:"has_report"`
	ReportMD     string `json:"report_md,omitempty"` // the AI review's draft; only on GetFinding
}

// FindingFilter narrows ListFindings.
type FindingFilter struct {
	Status   string
	Platform string
	MinAgeH  int // only rows older than this many hours (0 = any)
	Limit    int
	Offset   int

	AI       string // reportable | true_positive | likely | needs_manual_review | false_positive | unreviewed | error
	Stage    string // one of FindingStages (the unified Findings label)
	Severity string // effective severity (the model's when it has one)
	Module   string
	Program  string // program handle; NoProgram = findings without one
	// Platforms are the names of the platform of Program: another one can have a program
	// with the same handle. "" stands for the findings that name none.
	Platforms []string
	Report    string // "1" = has a report link, "0" = none
	ScanID    string

	// Target scopes the list to one hunted domain: the host itself plus every
	// subdomain under it, across every scan that ever hit it ("example.com"
	// also matches "api.example.com"). A URL, a "*.example.com" wildcard or a
	// host:port are accepted and reduced to the hostname.
	Target string
	Hosts  []string // exactly these, in small letters

	// Q is free text matched against every text field of the finding and its
	// AI review (see findings_search.go) — title, host, program, notes,
	// scan id, the model's reason, the drafted report, and the rest. Raw
	// scanner evidence is excluded; it is mostly random tokens that short
	// queries match by accident. Whitespace separates terms and all of them
	// must appear, each one in any field.
	Q    string
	FKey string // exact scan key (Discord deep links carry it)

	BugStatus   []string // any of BugStatuses: the column Status
	ReportState []string // any of ReportStates: the column Report
	Finder      string   // hunts, hunt:<id>, scans, reports or manual
	AILook      string   // one of AILooks
	Judged      bool     // leaves out a scan's hits that nobody has judged, confirmed or reported
	GroupBy     string   // with GroupKey: only one group of ListFindingGroups
	GroupKey    string

	Sort string // a column of findingSorts, "-" in front = descending; "" = newest activity first

	// HideClosed leaves out rejected / duplicate / won't-fix findings unless
	// Status or Stage asks for them.
	HideClosed bool

	// RemindDueBefore > 0 keeps only findings with a reminder at or before that
	// unix time (due reminders). RemindSet keeps any finding with a reminder.
	RemindDueBefore int64
	RemindSet       bool

	// ExcludePrivate leaves out findings from private scans (admin-only work):
	// set for every member-facing read.
	ExcludePrivate bool
}

const findingCols = `f.id, f.title, f.cve, f.host, f.program, f.platform, f.severity, f.cvss, f.source, f.status, f.report_ref, f.poc_ref, f.notes, f.report_md, f.first_seen, f.updated_at, f.fkey, f.scan_id, f.module, f.template_id, f.matched_at, f.last_seen, f.program_match, f.remind_at, f.remind_repeat, f.remind_start, f.remind_zone, f.owner, f.reproduction_count, f.bug_status, f.hunt_id, f.hunt_name, f.hunt_check`

// The stored judgement joined onto a finding. ai_triage is created alongside
// findings (see findingDB) so the join never meets a missing table.
const findingAICols = `COALESCE(t.id, ''), COALESCE(t.verdict, ''), COALESCE(t.confidence, 0), COALESCE(t.ai_severity, ''),
	` + findingReasonExpr + `, COALESCE(t.status, ''), COALESCE(t.error, ''), COALESCE(t.reportable, 0), COALESCE(t.scope, ''),
	COALESCE(t.scope_program, ''), COALESCE(t.human_verdict, ''), COALESCE(t.notified_at, 0), COALESCE(t.notify_note, ''),
	COALESCE(t.provider, ''), COALESCE(t.model, ''), COALESCE(t.replay_status, 0), COALESCE(t.updated_at, 0),
	CASE WHEN COALESCE(t.report_md, '') = '' THEN 0 ELSE 1 END, ` + findingBugStatusExpr + `, ` + findingReportStateExpr + `,
	COALESCE(w.look, ''), CASE WHEN w.look = '` + LookNotThisBug + `' THEN w.checked ELSE '' END`

const findingFrom = ` FROM findings f LEFT JOIN ai_triage t ON f.fkey <> '' AND t.id = f.fkey LEFT JOIN finding_collab c ON c.finding_id = f.id LEFT JOIN finding_writeups w ON w.finding_id = f.id `

// findingEffectiveVerdict is one verdict per finding, the operator first:
// an explicit label (human_verdict); else what the workflow status says — a
// finding moved to validated … resolved, dup or wontfix is a confirmed bug,
// rejected is not; else, for an untouched (discovered) finding, the hunt's or
// the old AI review's verdict. The filters, the counts and the row pill all use
// it, so a submitted finding nobody reviewed does not sit under "Not reviewed".
const findingEffectiveVerdict = `CASE
	WHEN COALESCE(t.human_verdict, '') <> '' THEN t.human_verdict
	WHEN f.status IN ('validated', 'drafted', 'approved', 'submitted', 'resolved', 'dup', 'wontfix') THEN 'true_positive'
	WHEN f.status = 'rejected' THEN 'false_positive'
	ELSE COALESCE(t.verdict, '') END`

// findingReportableCond is "confirmed and not yet filed": validated, drafted
// or approved by the operator, or an untouched finding the AI judged
// reportable — never one labelled a false positive or put back to "not
// reviewed" by hand.
const findingReportableCond = `(` + findingEffectiveVerdict + `) NOT IN ('false_positive', 'needs_more_impact') AND (f.status IN ('validated', 'drafted', 'approved')
	OR (f.status = 'discovered' AND COALESCE(t.reportable, 0) = 1 AND COALESCE(t.human_verdict, '') <> 'not_reviewed'))`

// findingUnreviewedCond is an untouched finding no one has judged yet.
const findingUnreviewedCond = `f.status = 'discovered' AND COALESCE(t.human_verdict, '') = ''
	AND (t.id IS NULL OR COALESCE(t.status, '') NOT IN ('done', 'error'))`

// ClosedFindingStatuses are the "not pursuing" outcomes the dashboard hides
// by default: they stay in the table so a scan that sees the hit again
// keeps it closed instead of reporting it as new.
var ClosedFindingStatuses = []string{"rejected", "dup", "wontfix", "fixed"}

const closedStatusList = `'rejected','dup','wontfix','fixed'`

// findingAIErrorCond is an untouched finding whose AI review failed.
const findingAIErrorCond = `f.status = 'discovered' AND t.status = 'error' AND COALESCE(t.human_verdict, '') = ''`

// FindingStages are the four labels AutoAR puts on every finding for scripts and the MCP tools —
// one each, in display order. The top filter bar, the counts and the row pill
// all use the same vocabulary (see findingStageExpr). Four and only four: a
// finding is either unjudged, worth filing, filed, or not worth filing.
// Everything finer (how sure the AI was, whether a draft exists, a revisit
// date) lives on its own axis — the AI/agent badges, the status field and the
// reminder — never as a fifth label.
var FindingStages = []string{"not_reviewed", "reportable", "reported", "not_reportable"}

func validStage(s string) bool { return slices.Contains(FindingStages, s) }

// findingStageExpr assigns each finding exactly one of the four labels, in
// priority order (first match wins), so the counts partition the list:
//
//   - reported        — it went to the program: submitted or resolved, and the
//     closed-out outcomes (duplicate, won't fix) too, because
//     you only get those answers by filing it.
//   - not_reportable  — a false positive (your call, or rejected), or real but
//     too weak to file (needs_more_impact).
//   - reportable      — confirmed and not filed yet: the operator moved it to
//     validated/drafted/approved, the AI judged it reportable,
//     or the effective verdict is true_positive / likely.
//   - not_reviewed    — nobody has judged it yet.
//
// A pending reminder is deliberately NOT a stage: a deferred finding keeps
// the label it earned, and "revisit this" is its own filter.
func findingStageExpr() string {
	v := "(" + findingEffectiveVerdict + ")"
	return `CASE
		WHEN f.status IN ('submitted', 'resolved', 'dup', 'wontfix') THEN 'reported'
		WHEN f.status = 'fixed' THEN 'not_reportable'
		WHEN ` + v + ` IN ('false_positive', 'needs_more_impact') THEN 'not_reportable'
		WHEN (` + findingReportableCond + `) OR ` + v + ` IN ('true_positive', 'likely') THEN 'reportable'
		ELSE 'not_reviewed' END`
}

var findingSchema = []string{
	`CREATE TABLE IF NOT EXISTS findings (
		id BIGSERIAL PRIMARY KEY,
		title TEXT NOT NULL,
		cve TEXT NOT NULL DEFAULT '',
		host TEXT NOT NULL DEFAULT '',
		program TEXT NOT NULL DEFAULT '',
		platform TEXT NOT NULL DEFAULT '',
		severity TEXT NOT NULL DEFAULT '',
		cvss REAL NOT NULL DEFAULT 0,
		source TEXT NOT NULL DEFAULT '',
		status TEXT NOT NULL DEFAULT 'discovered',
		report_ref TEXT NOT NULL DEFAULT '',
		poc_ref TEXT NOT NULL DEFAULT '',
		notes TEXT NOT NULL DEFAULT '',
		report_md TEXT NOT NULL DEFAULT '',
		first_seen BIGINT NOT NULL DEFAULT 0,
		updated_at BIGINT NOT NULL DEFAULT 0,
		fkey TEXT NOT NULL DEFAULT '',
		scan_id TEXT NOT NULL DEFAULT '',
		module TEXT NOT NULL DEFAULT '',
		template_id TEXT NOT NULL DEFAULT '',
		matched_at TEXT NOT NULL DEFAULT '',
		evidence TEXT NOT NULL DEFAULT '',
		last_seen BIGINT NOT NULL DEFAULT 0,
		remind_at BIGINT NOT NULL DEFAULT 0,
		remind_repeat TEXT NOT NULL DEFAULT '',
		remind_start TEXT NOT NULL DEFAULT '',
		remind_zone TEXT NOT NULL DEFAULT '',
		reproduction_count BIGINT NOT NULL DEFAULT 0
	)`,
	`CREATE INDEX IF NOT EXISTS idx_findings_status ON findings(status)`,
	`CREATE INDEX IF NOT EXISTS idx_findings_updated ON findings(updated_at)`,
}

var findingReady lazyTables

func findingsMigrate(c triageConn) error {
	// CREATE TABLE IF NOT EXISTS does not extend an existing findings table.
	columns := []string{`report_md TEXT NOT NULL DEFAULT ''`}
	for _, col := range []string{"fkey", "scan_id", "module", "template_id", "matched_at", "evidence", "program_match", "poc_ref"} {
		columns = append(columns, col+` TEXT NOT NULL DEFAULT ''`)
	}
	if err := addColumns(c, "findings", append(columns,
		`last_seen BIGINT NOT NULL DEFAULT 0`,
		`remind_at BIGINT NOT NULL DEFAULT 0`,
		`remind_repeat TEXT NOT NULL DEFAULT ''`,
		`remind_start TEXT NOT NULL DEFAULT ''`,
		`remind_zone TEXT NOT NULL DEFAULT ''`,
		`owner TEXT NOT NULL DEFAULT ''`,
		`reproduction_count BIGINT NOT NULL DEFAULT 0`,
		`bug_status TEXT NOT NULL DEFAULT ''`,
		`hunt_id BIGINT NOT NULL DEFAULT 0`,
		`hunt_name TEXT NOT NULL DEFAULT ''`,
		`hunt_check TEXT NOT NULL DEFAULT ''`)...); err != nil {
		return err
	}
	fillFindingHunts(c)
	// One finding per scanner hit; manual findings (fkey '') are exempt.
	_ = c.exec(`CREATE UNIQUE INDEX IF NOT EXISTS idx_findings_fkey ON findings(fkey) WHERE fkey <> ''`)
	_ = c.exec(`CREATE INDEX IF NOT EXISTS idx_findings_scan ON findings(scan_id)`)
	_ = c.exec(`CREATE INDEX IF NOT EXISTS idx_findings_remind ON findings(remind_at) WHERE remind_at > 0`)
	// Member reads filter on it, so it must exist before the first one.
	_ = c.exec(privateScansSchema)
	// Every read joins the platform's answer.
	for _, q := range append(findingCollabSchema, findingWriteupSchema...) {
		_ = c.exec(q)
	}
	return addWriteupLook(c)
}

func findingDB() (triageConn, []string, error) {
	c, err := findingReady.open("findings", findingSchema, func(c triageConn) error {
		if err := findingsMigrate(c); err != nil {
			return err
		}
		// The AI-review table is joined on every read.
		if _, err := triageDB(); err != nil {
			return err
		}
		if err := DropLostFindingFiles(); err != nil {
			return err
		}
		// Off the request path: the first build on a large table takes
		// tens of seconds.
		startFindingSearchIndexBuild(c)
		startFindingRecencyIndexBuild(c)
		return nil
	})
	return c, findingSchema, err
}

var ValidFindingStatuses = map[string]bool{
	"discovered": true, "validated": true, "drafted": true, "approved": true,
	"submitted": true, "resolved": true, "dup": true, "rejected": true, "wontfix": true,
	// fixed: a retest confirmed the vulnerability no longer reproduces. A closed
	// outcome — the finding stays in the table (so a re-scan does not reopen it)
	// but drops out of the active view. See finding_retests / retest_finding.
	"fixed": true,
}

// MaxFindingEvidence caps the stored evidence of one finding, in bytes.
const MaxFindingEvidence = 60000

// CreateFinding inserts a finding (status defaults to discovered).
func CreateFinding(f *Finding) error {
	c, _, err := findingDB()
	if err != nil {
		return err
	}
	now := time.Now().UTC().Unix()
	if f.FirstSeen == 0 {
		f.FirstSeen = now
	}
	f.UpdatedAt = now
	if f.Status == "" || !ValidFindingStatuses[f.Status] {
		f.Status = "discovered"
	}
	if f.LastSeen == 0 {
		f.LastSeen = f.FirstSeen
	}
	return c.query(`INSERT INTO findings (title, cve, host, program, platform, severity, cvss, source, status, report_ref, notes, first_seen, updated_at,
		fkey, scan_id, module, template_id, matched_at, evidence, last_seen, program_match, hunt_id, hunt_name, hunt_check)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) RETURNING id`, func(r rowScanner) error {
		return r.Scan(&f.ID)
	}, f.Title, f.CVE, f.Host, f.Program, f.Platform, f.Severity, f.CVSS, f.Source, f.Status, f.ReportRef, f.Notes, f.FirstSeen, f.UpdatedAt,
		f.FKey, f.ScanID, f.Module, f.TemplateID, f.MatchedAt, clipText(f.Evidence, MaxFindingEvidence), f.LastSeen, f.ProgramMatch, f.HuntID, f.HuntName, f.HuntCheck)
}

// UpdateFindingStatus transitions a finding and stamps updated_at.
func UpdateFindingStatus(id int64, status, reportRef, notes string) error {
	if !ValidFindingStatuses[status] {
		return fmt.Errorf("invalid status %q", status)
	}
	if err := ValidReportRef(reportRef); err != nil {
		return err
	}
	// PoC-gated severity: moving a finding into a reportable status needs proof.
	if pocGatedStatuses[status] {
		cur, err := GetFinding(id)
		if err != nil || cur == nil {
			return ErrFindingNotFound
		}
		if err := CheckPoCGate(cur.Severity, status, cur.Evidence, cur.PocRef); err != nil {
			return err
		}
	}
	c, _, err := findingDB()
	if err != nil {
		return err
	}
	before := reportRef
	if err := c.query(`SELECT report_ref FROM findings WHERE id = ?`, func(r rowScanner) error { return r.Scan(&before) }, id); err != nil {
		return err
	}
	// bug_status goes: what is said the old way is read the old way.
	err = c.exec(`UPDATE findings SET status = ?, bug_status = '',
		report_ref = CASE WHEN ? <> '' THEN ? ELSE report_ref END,
		notes = CASE WHEN ? <> '' THEN ? ELSE notes END,
		updated_at = ? WHERE id = ?`,
		status, reportRef, reportRef, notes, notes, time.Now().UTC().Unix(), id)
	if err == nil && reportRef != "" && strings.TrimSpace(reportRef) != strings.TrimSpace(before) {
		reportLinked(id)
	}
	return err
}

// ErrFindingNotFound is returned for unknown ids.
var ErrFindingNotFound = errors.New("finding not found")

// GetFinding loads one row.
func GetFinding(id int64) (*Finding, error) {
	c, _, err := findingDB()
	if err != nil {
		return nil, err
	}
	var out *Finding
	err = c.query(`SELECT `+findingCols+`, `+findingAICols+`, f.evidence, COALESCE(t.report_md, '')`+findingFrom+`WHERE f.id = ? LIMIT 1`, func(r rowScanner) error {
		f, err := scanFinding(r, true)
		out = f
		return err
	}, id)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) || errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrFindingNotFound
		}
		return nil, err
	}
	if out == nil {
		return nil, ErrFindingNotFound
	}
	return out, nil
}

// ListFindings returns filtered rows (newest activity first, or by f.Sort) plus the total.
func ListFindings(f FindingFilter) ([]*Finding, int, error) {
	if f.Limit <= 0 || f.Limit > 500 {
		f.Limit = 100
	}
	c, wsql, args, err := findingQuery(f)
	if err != nil {
		return nil, 0, err
	}
	// Without a sort the ORDER BY is rendered from the same expression as the index DDL, so
	// the two cannot drift apart and silently lose the index. See findings_recency.go.
	orderBy, err := findingOrderBy(f.Sort)
	if err != nil {
		return nil, 0, err
	}
	total := 0
	if err := c.query(`SELECT COUNT(*)`+findingFrom+`WHERE `+wsql, func(r rowScanner) error {
		return r.Scan(&total)
	}, args...); err != nil {
		return nil, 0, err
	}
	var out []*Finding
	err = c.query(`SELECT `+findingCols+`, `+findingAICols+findingFrom+`WHERE `+wsql+
		orderBy+` LIMIT ? OFFSET ?`,
		func(r rowScanner) error {
			rec, err := scanFinding(r, false)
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

// NormalizeTarget reduces a target as the operator types it — a URL, a
// "*.example.com" wildcard, a host:port — to the bare lowercase hostname the
// findings table stores.
func NormalizeTarget(s string) string {
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(s, "*.")
	return HostOf(strings.Trim(s, "."))
}

// searchMaxTerms bounds how many words one query may AND together, so a
// pasted paragraph cannot turn into an arbitrarily long WHERE clause.
const searchMaxTerms = 8

// searchTerms splits the free-text query into the words that must ALL appear
// somewhere in the finding. Matching each word separately is what lets
// "dji sso" find a finding whose title carries one word and whose notes carry
// the other; a single substring match would need them adjacent and in order.
func searchTerms(q string) []string {
	fields := strings.Fields(strings.ToLower(strings.TrimSpace(q)))
	if len(fields) > searchMaxTerms {
		fields = fields[:searchMaxTerms]
	}
	return fields
}

// likeEscape quotes the LIKE wildcards with '!' (the ESCAPE character the
// target clause declares). Both % and _ are legal in a DNS label, so without
// this a target carrying one would match hosts it does not cover.
func likeEscape(s string) string {
	return strings.NewReplacer("!", "!!", "%", "!%", "_", "!_").Replace(s)
}

// platformIn is the condition that column holds one of names, in any letters.
func platformIn(column string, names []string) (string, []any) {
	args := make([]any, len(names))
	for i, name := range names {
		args[i] = strings.ToLower(name)
	}
	return "LOWER(" + column + ") IN (?" + strings.Repeat(",?", len(args)-1) + ")", args
}

// findingWhere builds the WHERE clause (aliases: f = findings, t = ai_triage).
// The free-text terms come in pre-rendered, because on Postgres each one's
// shape depends on a lookup against ai_triage that resolveSearchPlan has
// already done (see findings_search.go).
func findingWhere(f FindingFilter, plan searchPlan) (string, []any, error) {
	where := []string{"1=1"}
	var args []any
	add := func(clause string, a ...any) { where = append(where, clause); args = append(args, a...) }
	searchClauses, flatArgs := plan.termClauses()
	// termClauses returns one flat argument list; redistribute it per clause so
	// the arguments stay in step with the clauses add() appends.
	searchArgs := make([][]any, len(searchClauses))
	for i, n := 0, 0; i < len(searchClauses); i++ {
		count := strings.Count(searchClauses[i], "?")
		searchArgs[i] = flatArgs[n : n+count]
		n += count
	}
	if f.Status != "" {
		add("f.status = ?", f.Status)
	} else if f.HideClosed && f.Stage == "" {
		add("f.status NOT IN (" + closedStatusList + ")")
	}
	if f.Platform != "" {
		add("f.platform = ?", f.Platform)
	}
	if f.MinAgeH > 0 {
		add("f.updated_at < ?", time.Now().UTC().Unix()-int64(f.MinAgeH)*3600)
	}
	if f.ScanID != "" {
		add("f.scan_id = ?", f.ScanID)
	}
	if t := NormalizeTarget(f.Target); t != "" {
		add("(LOWER(f.host) = ? OR LOWER(f.host) LIKE ? ESCAPE '!')", t, "%."+likeEscape(t))
	}
	if len(f.Hosts) > 0 {
		cond, vals := platformIn("f.host", f.Hosts)
		add(cond, vals...)
	}
	if f.ExcludePrivate {
		add("NOT (" + privateScanFindingsCond + ")")
	}
	switch f.Module {
	case "":
	case "race": // PoC-day and template-watch race passes (scan ids race-cve-…)
		add("f.scan_id LIKE ?", "race-cve-%")
	default:
		add("f.module = ?", f.Module)
	}
	if f.FKey != "" {
		add("f.fkey = ?", f.FKey)
	}
	switch {
	case f.Program == NoProgram:
		add("f.program = ''")
	case f.Program != "":
		add("LOWER(f.program) = ?", strings.ToLower(f.Program))
	}
	if len(f.Platforms) > 0 {
		cond, vals := platformIn("f.platform", f.Platforms)
		add(cond, vals...)
	}
	switch f.Report {
	case "1":
		add("f.report_ref <> ''")
	case "0":
		add("f.report_ref = ''")
	}
	switch {
	case f.RemindDueBefore > 0:
		add("f.remind_at > 0 AND f.remind_at <= ?", f.RemindDueBefore)
	case f.RemindSet:
		add("f.remind_at > 0")
	}
	for _, in := range []struct {
		expr        string
		chosen, all []string
		name        string
	}{{findingBugStatusExpr, f.BugStatus, BugStatuses, "bug_status"}, {findingReportStateExpr, f.ReportState, ReportStates, "report_state"}} {
		if len(in.chosen) == 0 {
			continue
		}
		marks, vals := make([]string, len(in.chosen)), make([]any, len(in.chosen))
		for i, v := range in.chosen {
			if !slices.Contains(in.all, v) {
				return "", nil, fmt.Errorf("unknown %s %q", in.name, v)
			}
			marks[i], vals[i] = "?", v
		}
		add("("+in.expr+") IN ("+strings.Join(marks, ",")+")", vals...)
	}
	if f.Judged {
		add("NOT (" + findingUnjudgedCond + ")")
	}
	if f.Finder != "" {
		cond, vals, err := findingFinderCond(f.Finder)
		if err != nil {
			return "", nil, err
		}
		add(cond, vals...)
	}
	switch {
	case f.AILook == "":
	case f.AILook == LookNone:
		add(findingScanHitCond + " AND COALESCE(w.look, '') = ''")
	case slices.Contains(AILooks, f.AILook):
		add("w.look = ?", f.AILook)
	default:
		return "", nil, fmt.Errorf("unknown ai_look %q (want %s)", f.AILook, strings.Join(AILooks, ", "))
	}
	if f.GroupBy != "" {
		key, ok := findingGroupKeys[f.GroupBy]
		if !ok {
			return "", nil, fmt.Errorf("unknown group %q", f.GroupBy)
		}
		add("("+key+") = ?", f.GroupKey)
	}
	if f.Severity != "" {
		add(findingSeverityExpr+` = ?`, strings.ToLower(f.Severity))
	}
	for i, clause := range searchClauses {
		add(clause, searchArgs[i]...)
	}
	switch f.AI {
	case "":
	case "reportable":
		add(findingReportableCond)
	case "true_positive", "likely", "needs_manual_review", "false_positive":
		add("("+findingEffectiveVerdict+") = ?", f.AI)
	case "unreviewed":
		add(findingUnreviewedCond)
	case "error":
		add(findingAIErrorCond)
	default:
		return "", nil, fmt.Errorf("unknown AI filter %q", f.AI)
	}
	if f.Stage != "" {
		if !validStage(f.Stage) {
			return "", nil, fmt.Errorf("unknown stage filter %q", f.Stage)
		}
		add("("+findingStageExpr()+") = ?", f.Stage)
	}
	return strings.Join(where, " AND "), args, nil
}

func scanFinding(r rowScanner, detail bool) (*Finding, error) {
	var f Finding
	var ai FindingAI
	var aiID string
	var reportable, hasReport int64
	var bugStatus, checked string
	dest := []any{&f.ID, &f.Title, &f.CVE, &f.Host, &f.Program, &f.Platform,
		&f.Severity, &f.CVSS, &f.Source, &f.Status, &f.ReportRef, &f.PocRef, &f.Notes, &f.ReportMD,
		&f.FirstSeen, &f.UpdatedAt, &f.FKey, &f.ScanID, &f.Module, &f.TemplateID, &f.MatchedAt, &f.LastSeen,
		&f.ProgramMatch, &f.RemindAt, &f.RemindRepeat, &f.RemindStart, &f.RemindZone, &f.Owner, &f.ReproductionCount, &bugStatus, &f.HuntID, &f.HuntName, &f.HuntCheck, &aiID, &ai.Verdict, &ai.Confidence, &ai.Severity, &ai.Reason, &ai.Status, &ai.Error, &reportable,
		&ai.Scope, &ai.ScopeProgram, &ai.HumanVerdict, &ai.NotifiedAt, &ai.NotifyNote, &ai.Provider, &ai.Model,
		&ai.ReplayStatus, &ai.UpdatedAt, &hasReport, &f.BugStatus, &f.ReportState, &f.AILook, &checked}
	if detail {
		dest = append(dest, &f.Evidence, &ai.ReportMD)
	}
	if err := r.Scan(dest...); err != nil {
		return nil, err
	}
	if aiID != "" {
		ai.Reportable, ai.HasReport = reportable == 1, hasReport == 1
		f.AI = &ai
	}
	if checked != "" {
		var said struct {
			NotShown string `json:"not_shown"`
		}
		_ = json.Unmarshal([]byte(checked), &said)
		f.AILookWhy = said.NotShown
	}
	f.BugStatusSet, f.Short = bugStatus != "", findingShort(&f)
	return &f, nil
}

// ─────────────────────────────────────────────────────────────────────────────
// Port-surface corpus (host_ports)
// ─────────────────────────────────────────────────────────────────────────────

// HostPort is one open port on one live host.
type HostPort struct {
	Host      string `json:"host"`
	Port      int    `json:"port"`
	Protocol  string `json:"protocol"`
	FirstSeen int64  `json:"first_seen"`
	LastSeen  int64  `json:"last_seen"`
}

var hostPortSchema = []string{
	`CREATE TABLE IF NOT EXISTS host_ports (
		host TEXT NOT NULL,
		port INTEGER NOT NULL,
		protocol TEXT NOT NULL DEFAULT 'tcp',
		first_seen BIGINT NOT NULL DEFAULT 0,
		last_seen BIGINT NOT NULL DEFAULT 0,
		PRIMARY KEY (host, port)
	)`,
	`CREATE INDEX IF NOT EXISTS idx_host_ports_port ON host_ports(port)`,
}

var hostPortReady lazyTables

func ensureHostPorts() error {
	_, err := hostPortDB()
	return err
}

func hostPortDB() (triageConn, error) { return hostPortReady.open("host_ports", hostPortSchema) }

// UpsertHostPort records an open port, refreshing last_seen.
func UpsertHostPort(host string, port int, protocol string, now int64) error {
	if host == "" || port <= 0 || port > 65535 {
		return fmt.Errorf("invalid host/port")
	}
	c, err := hostPortDB()
	if err != nil {
		return err
	}
	if err := c.exec(`INSERT INTO host_ports (host, port, protocol, first_seen, last_seen)
		VALUES (?,?,?,?,?)
		ON CONFLICT (host, port) DO UPDATE SET last_seen = excluded.last_seen WHERE excluded.last_seen > host_ports.last_seen`,
		host, port, protocol, now, now); err != nil {
		return err
	}
	if assetIP(host) != "" {
		return SaveAddresses(map[string][]string{"": {host}}, now)
	}
	return nil
}

// ListHostPorts queries the port surface (newest last_seen first).
func ListHostPorts(host string, port, limit int) ([]*HostPort, int, error) {
	if err := ensureHostPorts(); err != nil {
		return nil, 0, err
	}
	c, _, err := findingDB()
	if err != nil {
		return nil, 0, err
	}
	if limit <= 0 || limit > 1000 {
		limit = 100
	}
	where := []string{"1=1"}
	var args []any
	if host != "" {
		where = append(where, "host LIKE ?")
		args = append(args, "%"+host+"%")
	}
	if port > 0 {
		where = append(where, "port = ?")
		args = append(args, port)
	}
	wsql := strings.Join(where, " AND ")
	total := 0
	if err := c.query(`SELECT COUNT(*) FROM host_ports WHERE `+wsql, func(r rowScanner) error {
		return r.Scan(&total)
	}, args...); err != nil {
		return nil, 0, err
	}
	var out []*HostPort
	err = c.query(`SELECT host, port, protocol, first_seen, last_seen FROM host_ports WHERE `+wsql+` ORDER BY last_seen DESC LIMIT ?`,
		func(r rowScanner) error {
			var h HostPort
			if err := r.Scan(&h.Host, &h.Port, &h.Protocol, &h.FirstSeen, &h.LastSeen); err != nil {
				return err
			}
			out = append(out, &h)
			return nil
		}, append(args, limit)...)
	if err != nil {
		return nil, 0, err
	}
	return out, total, nil
}

// UpdateFindingReport stores the report markdown for a finding.
func UpdateFindingReport(id int64, reportMD string) error {
	c, _, err := findingDB()
	if err != nil {
		return err
	}
	if err := c.exec(`UPDATE findings SET report_md = ?, updated_at = ? WHERE id = ?`,
		clipText(reportMD, MaxFindingReport), time.Now().UTC().Unix(), id); err != nil {
		return err
	}
	return reportChanged(c, id)
}

// clipText cuts s to at most n bytes, never in the middle of a UTF-8
// character. Postgres refuses a string that ends mid-character ("invalid byte
// sequence for encoding UTF8"), and since the cut happens inside an INSERT's
// arguments that refusal loses the whole row, not just the tail of the text.
func clipText(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// ClipFindingEvidence trims evidence and cuts it to what a finding stores.
func ClipFindingEvidence(s string) string {
	return clipText(strings.TrimSpace(s), MaxFindingEvidence)
}
