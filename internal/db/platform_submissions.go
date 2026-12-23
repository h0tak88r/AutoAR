package db

import (
	"fmt"
	"strings"
	"sync"
	"time"
)

// PlatformSubmission is one report the operator sent to a bug bounty platform
// (HackerOne, Bugcrowd, YesWeHack), as the platform last described it. The
// submissions sync owns these rows; nobody edits them by hand.
type PlatformSubmission struct {
	Platform        string  `json:"platform"`  // h1, bc, ywh
	ReportID        string  `json:"report_id"` // the platform's id
	Account         string  `json:"account,omitempty"`
	Title           string  `json:"title"`
	Program         string  `json:"program,omitempty"`
	ProgramHandle   string  `json:"program_handle,omitempty"`
	State           string  `json:"state,omitempty"`  // the platform's own word
	Status          string  `json:"status,omitempty"` // one of PlatformStatuses
	Severity        string  `json:"severity,omitempty"`
	Weakness        string  `json:"weakness,omitempty"`
	Bounty          float64 `json:"bounty,omitempty"`
	Currency        string  `json:"currency,omitempty"`
	URL             string  `json:"url,omitempty"`
	NeedsAction     bool    `json:"needs_action,omitempty"`
	SubmittedAt     int64   `json:"submitted_at,omitempty"`
	LastActivityAt  int64   `json:"last_activity_at,omitempty"`
	StatusChangedAt int64   `json:"status_changed_at,omitempty"`
	PrevState       string  `json:"prev_state,omitempty"`
	SyncedAt        int64   `json:"synced_at,omitempty"`
}

// SubmissionChange is a report whose platform state moved since the last sync.
type SubmissionChange struct {
	Submission PlatformSubmission
	From       string
}

var platformSubmissionsSchema = []string{
	`CREATE TABLE IF NOT EXISTS platform_submissions (
		platform TEXT NOT NULL,
		report_id TEXT NOT NULL,
		account TEXT NOT NULL DEFAULT '',
		title TEXT NOT NULL DEFAULT '',
		program TEXT NOT NULL DEFAULT '',
		program_handle TEXT NOT NULL DEFAULT '',
		state TEXT NOT NULL DEFAULT '',
		status TEXT NOT NULL DEFAULT '',
		severity TEXT NOT NULL DEFAULT '',
		weakness TEXT NOT NULL DEFAULT '',
		bounty DOUBLE PRECISION NOT NULL DEFAULT 0,
		currency TEXT NOT NULL DEFAULT '',
		url TEXT NOT NULL DEFAULT '',
		needs_action INTEGER NOT NULL DEFAULT 0,
		submitted_at BIGINT NOT NULL DEFAULT 0,
		last_activity_at BIGINT NOT NULL DEFAULT 0,
		status_changed_at BIGINT NOT NULL DEFAULT 0,
		prev_state TEXT NOT NULL DEFAULT '',
		synced_at BIGINT NOT NULL DEFAULT 0,
		PRIMARY KEY (platform, report_id)
	)`,
	widenReal("platform_submissions", "bounty"),
}

var (
	platformSubmissionsMu      sync.Mutex
	platformSubmissionsReadyOn DB
)

func platformSubmissionsDB() (triageConn, error) {
	c, _, err := findingDB()
	if err != nil {
		return nil, err
	}
	platformSubmissionsMu.Lock()
	defer platformSubmissionsMu.Unlock()
	if platformSubmissionsReadyOn != dbInstance {
		for _, q := range platformSubmissionsSchema {
			if err := c.exec(q); err != nil {
				return nil, fmt.Errorf("platform submissions schema: %w", err)
			}
		}
		platformSubmissionsReadyOn = dbInstance
	}
	return c, nil
}

const platformSubmissionCols = `platform, report_id, account, title, program, program_handle, state, status, severity, weakness, bounty, currency, url, needs_action, submitted_at, last_activity_at, status_changed_at, prev_state, synced_at`

func scanPlatformSubmission(r rowScanner) (PlatformSubmission, error) {
	var s PlatformSubmission
	var needs int64
	err := r.Scan(&s.Platform, &s.ReportID, &s.Account, &s.Title, &s.Program, &s.ProgramHandle, &s.State, &s.Status,
		&s.Severity, &s.Weakness, &s.Bounty, &s.Currency, &s.URL, &needs, &s.SubmittedAt, &s.LastActivityAt,
		&s.StatusChangedAt, &s.PrevState, &s.SyncedAt)
	s.NeedsAction = needs != 0
	return s, err
}

// ListPlatformSubmissions returns every stored submission, newest first.
func ListPlatformSubmissions() ([]PlatformSubmission, error) {
	c, err := platformSubmissionsDB()
	if err != nil {
		return nil, err
	}
	var out []PlatformSubmission
	err = c.query(`SELECT `+platformSubmissionCols+` FROM platform_submissions ORDER BY submitted_at DESC, report_id DESC`,
		func(r rowScanner) error {
			s, err := scanPlatformSubmission(r)
			if err == nil {
				out = append(out, s)
			}
			return err
		})
	return out, err
}

// UpsertPlatformSubmissions stores what a platform says now. A report whose
// state differs from the stored one is returned as a change (a report seen
// for the first time is not). Bounty 0 never erases a known bounty: some
// list endpoints leave the amount out.
func UpsertPlatformSubmissions(rows []PlatformSubmission) ([]SubmissionChange, error) {
	if len(rows) == 0 {
		return nil, nil
	}
	c, err := platformSubmissionsDB()
	if err != nil {
		return nil, err
	}
	platformSubmissionsMu.Lock()
	defer platformSubmissionsMu.Unlock()

	now := time.Now().UTC().Unix()
	var changes []SubmissionChange
	for _, s := range rows {
		s.Platform = strings.TrimSpace(s.Platform)
		s.ReportID = strings.TrimSpace(s.ReportID)
		if s.Platform == "" || s.ReportID == "" {
			continue
		}
		s.Title = truncateRunes(strings.TrimSpace(s.Title), 500)
		s.Program = truncateRunes(strings.TrimSpace(s.Program), 200)
		s.State = truncateRunes(strings.TrimSpace(s.State), 60)
		if s.Status == "" {
			s.Status = NormalizePlatformStatus(s.State)
		}
		s.SyncedAt = now

		var cur PlatformSubmission
		found := false
		if err := c.query(`SELECT `+platformSubmissionCols+` FROM platform_submissions WHERE platform = ? AND report_id = ?`,
			func(r rowScanner) error {
				var err error
				cur, err = scanPlatformSubmission(r)
				found = err == nil
				return err
			}, s.Platform, s.ReportID); err != nil {
			return changes, err
		}
		s.StatusChangedAt, s.PrevState = cur.StatusChangedAt, cur.PrevState
		if found && s.Bounty == 0 && cur.Bounty > 0 {
			s.Bounty, s.Currency = cur.Bounty, cur.Currency
		}
		if found && !strings.EqualFold(cur.State, s.State) && s.State != "" {
			s.StatusChangedAt, s.PrevState = now, cur.State
			changes = append(changes, SubmissionChange{Submission: s, From: cur.State})
		}
		if !found && s.StatusChangedAt == 0 {
			s.StatusChangedAt = s.LastActivityAt
		}
		needs := 0
		if s.NeedsAction {
			needs = 1
		}
		args := []any{s.Account, s.Title, s.Program, s.ProgramHandle, s.State, s.Status, s.Severity, s.Weakness,
			s.Bounty, s.Currency, s.URL, needs, s.SubmittedAt, s.LastActivityAt, s.StatusChangedAt, s.PrevState, s.SyncedAt}
		if found {
			err = c.exec(`UPDATE platform_submissions SET account = ?, title = ?, program = ?, program_handle = ?, state = ?, status = ?,
				severity = ?, weakness = ?, bounty = ?, currency = ?, url = ?, needs_action = ?, submitted_at = ?, last_activity_at = ?,
				status_changed_at = ?, prev_state = ?, synced_at = ? WHERE platform = ? AND report_id = ?`,
				append(args, s.Platform, s.ReportID)...)
		} else {
			err = c.exec(`INSERT INTO platform_submissions (`+platformSubmissionCols+`) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
				append([]any{s.Platform, s.ReportID}, args...)...)
		}
		if err != nil {
			return changes, err
		}
	}
	return changes, nil
}
