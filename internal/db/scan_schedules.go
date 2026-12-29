package db

// Scan schedules: scans and hunts that start by themselves at a set time, once or again
// and again. A schedule keeps the request that starts the scan; when it is due
// internal/api/scan_schedule.go sends it like the dashboard or an agent would.

import (
	"cmp"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"
)

// ScanSchedule is one scheduled scan. Kind and Scan name what runs, Body is its
// request (JSON): "route" the dashboard's POST to the path Scan, "type" the
// run_scan type Scan with its arguments, "cves" the templates of CVEs, "hunt" the New
// hunt form; the LastScans of that one are hunts.
type ScanSchedule struct {
	ID          int64           `json:"id"`
	Name        string          `json:"name"`
	Description string          `json:"description"`
	Kind        string          `json:"kind"`
	Scan        string          `json:"scan"`
	Body        json.RawMessage `json:"body"`
	Form        json.RawMessage `json:"form,omitempty"` // the New scan form as it was filled in, to edit it
	StartsAt    string          `json:"starts_at"`      // first run, local: 2006-01-02T15:04
	Timezone    string          `json:"timezone"`
	Repeat      string          `json:"repeat"` // once | daily | weekly | monthly
	NextRunAt   int64           `json:"next_run_at"`
	Enabled     bool            `json:"enabled"`
	Private     bool            `json:"private"`
	CreatedBy   string          `json:"created_by"`
	RunAs       string          `json:"-"` // who saved it last: the scans start in this name
	RunRole     string          `json:"-"` // and a hunt with this role
	CreatedAt   int64           `json:"created_at"`
	Runs        int             `json:"runs"`
	LastRunAt   int64           `json:"last_run_at"`
	LastScans   []string        `json:"last_scans"`
	LastNote    string          `json:"last_note"`
	LastFailed  bool            `json:"last_failed"`
}

var scanScheduleSchema = []string{
	`CREATE TABLE IF NOT EXISTS scan_schedules (
		id BIGSERIAL PRIMARY KEY,
		name TEXT NOT NULL DEFAULT '',
		description TEXT NOT NULL DEFAULT '',
		kind TEXT NOT NULL,
		scan TEXT NOT NULL,
		body TEXT NOT NULL DEFAULT '{}',
		form TEXT NOT NULL DEFAULT '',
		starts_at TEXT NOT NULL,
		timezone TEXT NOT NULL,
		repeat TEXT NOT NULL,
		next_run_at BIGINT NOT NULL DEFAULT 0,
		enabled BOOLEAN NOT NULL DEFAULT TRUE,
		private BOOLEAN NOT NULL DEFAULT FALSE,
		created_by TEXT NOT NULL DEFAULT '',
		run_as TEXT NOT NULL DEFAULT '',
		created_at BIGINT NOT NULL,
		runs INTEGER NOT NULL DEFAULT 0,
		last_run_at BIGINT NOT NULL DEFAULT 0,
		last_scans TEXT NOT NULL DEFAULT '',
		last_note TEXT NOT NULL DEFAULT '',
		last_failed BOOLEAN NOT NULL DEFAULT FALSE
	)`,
	// The CVEs a schedule has run already: each one runs once.
	`CREATE TABLE IF NOT EXISTS scan_schedule_cves (
		schedule_id BIGINT NOT NULL REFERENCES scan_schedules(id) ON DELETE CASCADE,
		cve_id TEXT NOT NULL,
		scan_id TEXT NOT NULL DEFAULT '',
		ran_at BIGINT NOT NULL,
		PRIMARY KEY (schedule_id, cve_id)
	)`,
	`ALTER TABLE scan_schedules ADD COLUMN IF NOT EXISTS run_role TEXT NOT NULL DEFAULT ''`,
}

var scanScheduleReady lazyTables

func scanScheduleDB() (triageConn, error) {
	return scanScheduleReady.open("scan schedules", scanScheduleSchema)
}

const scanScheduleCols = `id, name, description, kind, scan, body, form, starts_at, timezone, repeat, next_run_at,
	enabled, private, created_by, run_as, run_role, created_at, runs, last_run_at, last_scans, last_note, last_failed`

func listScanSchedules(tail string, args ...any) ([]*ScanSchedule, error) {
	c, err := scanScheduleDB()
	if err != nil {
		return nil, err
	}
	out := []*ScanSchedule{}
	err = c.query(`SELECT `+scanScheduleCols+` FROM scan_schedules `+tail, func(r rowScanner) error {
		var s ScanSchedule
		var body, form, scans string
		if err := r.Scan(&s.ID, &s.Name, &s.Description, &s.Kind, &s.Scan, &body, &form, &s.StartsAt, &s.Timezone, &s.Repeat, &s.NextRunAt,
			&s.Enabled, &s.Private, &s.CreatedBy, &s.RunAs, &s.RunRole, &s.CreatedAt, &s.Runs, &s.LastRunAt, &scans, &s.LastNote, &s.LastFailed); err != nil {
			return err
		}
		s.Body = json.RawMessage(body)
		if form != "" {
			s.Form = json.RawMessage(form)
		}
		s.LastScans = strings.Fields(scans)
		out = append(out, &s)
		return nil
	}, args...)
	return out, err
}

// ListScanSchedules returns every schedule: the next to run first, then the
// paused and finished ones, newest first.
func ListScanSchedules() ([]*ScanSchedule, error) {
	return listScanSchedules(`ORDER BY (enabled AND next_run_at > 0) DESC, CASE WHEN enabled AND next_run_at > 0 THEN next_run_at END, id DESC`)
}

// DueScanSchedules returns the schedules whose time has come.
func DueScanSchedules(now int64) ([]*ScanSchedule, error) {
	return listScanSchedules(`WHERE enabled AND next_run_at > 0 AND next_run_at <= ? ORDER BY next_run_at, id`, now)
}

// GetScanSchedule returns one schedule, nil when there is none.
func GetScanSchedule(id int64) (*ScanSchedule, error) {
	list, err := listScanSchedules(`WHERE id = ?`, id)
	if err != nil || len(list) == 0 {
		return nil, err
	}
	return list[0], nil
}

// CreateScanSchedule stores a new schedule and sets its id.
func CreateScanSchedule(s *ScanSchedule) error {
	c, err := scanScheduleDB()
	if err != nil {
		return err
	}
	if s.CreatedAt == 0 {
		s.CreatedAt = time.Now().Unix()
	}
	return c.query(`INSERT INTO scan_schedules (name, description, kind, scan, body, form, starts_at, timezone, repeat, next_run_at,
			enabled, private, created_by, run_as, run_role, created_at)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) RETURNING id`, func(r rowScanner) error { return r.Scan(&s.ID) },
		s.Name, s.Description, s.Kind, s.Scan, string(s.Body), string(s.Form), s.StartsAt, s.Timezone, s.Repeat, s.NextRunAt,
		s.Enabled, s.Private, s.CreatedBy, s.RunAs, s.RunRole, s.CreatedAt)
}

// UpdateScanSchedule saves what a person can change, not the record of its runs.
func UpdateScanSchedule(s *ScanSchedule) error {
	c, err := scanScheduleDB()
	if err != nil {
		return err
	}
	return c.exec(`UPDATE scan_schedules SET name = ?, description = ?, kind = ?, scan = ?, body = ?, form = ?, starts_at = ?,
			timezone = ?, repeat = ?, next_run_at = ?, enabled = ?, private = ?, run_as = ?, run_role = ? WHERE id = ?`,
		s.Name, s.Description, s.Kind, s.Scan, string(s.Body), string(s.Form), s.StartsAt,
		s.Timezone, s.Repeat, s.NextRunAt, s.Enabled, s.Private, s.RunAs, s.RunRole, s.ID)
}

// ClaimScanSchedule moves a due schedule on to its next time, before its scan
// starts, and reports whether this caller did it: one run starts once, also
// when the server stops halfway.
func ClaimScanSchedule(id, was, next int64) (bool, error) {
	c, err := scanScheduleDB()
	if err != nil {
		return false, err
	}
	got := false
	err = c.query(`UPDATE scan_schedules SET next_run_at = ? WHERE id = ? AND enabled AND next_run_at = ? RETURNING id`,
		func(r rowScanner) error { got = true; var n int64; return r.Scan(&n) }, next, id, was)
	return got, err
}

// ScanScheduleRan records a run: the scans it started, a note and whether it failed.
func ScanScheduleRan(id, at int64, scans []string, note string, failed bool) error {
	c, err := scanScheduleDB()
	if err != nil {
		return err
	}
	return c.exec(`UPDATE scan_schedules SET runs = runs + 1, last_run_at = ?, last_scans = ?, last_note = ?, last_failed = ? WHERE id = ?`,
		at, strings.Join(scans, " "), note, failed, id)
}

// NoteScanSchedule leaves a note without a run.
func NoteScanSchedule(id int64, note string) error {
	c, err := scanScheduleDB()
	if err != nil {
		return err
	}
	return c.exec(`UPDATE scan_schedules SET last_note = ?, last_failed = FALSE WHERE id = ?`, note, id)
}

// EndScanSchedule stops a schedule that has nothing left to run.
func EndScanSchedule(id int64) error {
	c, err := scanScheduleDB()
	if err != nil {
		return err
	}
	return c.exec(`UPDATE scan_schedules SET next_run_at = 0 WHERE id = ?`, id)
}

// DeleteScanSchedule removes a schedule. The scans it started stay.
func DeleteScanSchedule(id int64) error {
	c, err := scanScheduleDB()
	if err != nil {
		return err
	}
	return c.exec(`DELETE FROM scan_schedules WHERE id = ?`, id)
}

// PauseScanSchedulesOf pauses the schedules that run in the name of a user who
// was disabled or deleted.
func PauseScanSchedulesOf(username string) error {
	if strings.TrimSpace(username) == "" {
		return errors.New("username is required")
	}
	c, err := scanScheduleDB()
	if err != nil {
		return err
	}
	return c.exec(`UPDATE scan_schedules SET enabled = FALSE, last_note = ? WHERE enabled AND next_run_at > 0 AND LOWER(run_as) = LOWER(?)`,
		"Paused: the account "+username+" was closed", username)
}

// ScanScheduleCVEsDone returns the CVEs a schedule has run.
func ScanScheduleCVEsDone(id int64) (map[string]bool, error) {
	c, err := scanScheduleDB()
	if err != nil {
		return nil, err
	}
	done := map[string]bool{}
	err = c.query(`SELECT cve_id FROM scan_schedule_cves WHERE schedule_id = ?`, func(r rowScanner) error {
		var cve string
		if err := r.Scan(&cve); err != nil {
			return err
		}
		done[cve] = true
		return nil
	}, id)
	return done, err
}

// ScanScheduleCVERan records that a schedule started the scan of a CVE.
func ScanScheduleCVERan(id int64, cve, scanID string) error {
	c, err := scanScheduleDB()
	if err != nil {
		return err
	}
	return c.exec(`INSERT INTO scan_schedule_cves (schedule_id, cve_id, scan_id, ran_at) VALUES (?,?,?,?) ON CONFLICT DO NOTHING`,
		id, cve, scanID, time.Now().Unix())
}

// CVEToRun is a tracked CVE as the choice of the next ones to scan sees it.
type CVEToRun struct {
	ID        string
	KnownAt   int64  // published, or first seen by the radar when that is unknown
	Template  string // none | pr | merged
	Approved  bool   // a person approved a template for it on the CVE Radar page
	LastRunAt int64  // its last scan of all live hosts, 0 = never
}

// CVEsToRun lists the CVEs on the radar that a scan of all live hosts makes
// sense for, the newest first: reachable over the network, not labelled as
// settled, not flagged or removed, not marked as run by hand, and not in the
// PoC-day pipeline right now.
func CVEsToRun() ([]CVEToRun, error) {
	c, err := cveFlagDB()
	if err != nil {
		return nil, err
	}
	if _, err := pocdayDB(); err != nil { // the query reads pocday_runs
		return nil, err
	}
	var out []CVEToRun
	err = c.query(`SELECT c.cve_id, c.published_at, c.first_seen_at, c.template_status, c.run_mark, c.scanned,
			COALESCE(p.status, ''), COALESCE(p.approved_sha, ''), COALESCE(p.finished_at, 0),
			COALESCE((SELECT CAST(EXTRACT(EPOCH FROM s.started_at) AS BIGINT) FROM scans s WHERE c.scan_id <> '' AND s.scan_id = c.scan_id), 0)
		FROM (SELECT * FROM cves WHERE `+cveNotFlagged+` AND `+cveNotActive+`) c
		LEFT JOIN pocday_runs p ON p.cve_id = c.cve_id
		WHERE c.run_mark <> 'ran' AND LOWER(c.label) NOT IN ('skip','done','ignore')
			AND (c.attack_vector = '' OR LOWER(c.attack_vector) = 'network')
			AND COALESCE(p.status, '') <> 'awaiting_approval'`, func(r rowScanner) error {
		var v CVEToRun
		var published, mark, status, sha string
		var firstSeen, finished, scanAt int64
		var scanned int
		if err := r.Scan(&v.ID, &published, &firstSeen, &v.Template, &mark, &scanned, &status, &sha, &finished, &scanAt); err != nil {
			return err
		}
		v.KnownAt, v.Approved = CVEKnownAt(published, firstSeen), sha != ""
		if mark != CVEMarkNever {
			if status == "done" {
				v.LastRunAt = finished
			}
			v.LastRunAt = max(v.LastRunAt, scanAt)
			if v.LastRunAt == 0 && (scanned != 0 || status == "done") {
				v.LastRunAt = time.Now().Unix() // it ran, but nobody wrote down when
			}
		}
		out = append(out, v)
		return nil
	})
	if err != nil {
		return nil, err
	}
	sortCVEsToRun(out)
	return out, nil
}

func sortCVEsToRun(list []CVEToRun) {
	slices.SortStableFunc(list, func(a, b CVEToRun) int {
		return cmp.Or(cmp.Compare(b.KnownAt, a.KnownAt), cmp.Compare(b.ID, a.ID))
	})
}

// CVEKnownAt is when a CVE became public: its publication, or when the radar
// first saw it.
func CVEKnownAt(published string, firstSeen int64) int64 {
	for _, layout := range []string{time.RFC3339, "2006-01-02T15:04:05.999", "2006-01-02"} {
		if t, err := time.Parse(layout, strings.TrimSpace(published)); err == nil {
			return t.Unix()
		}
	}
	return firstSeen
}
