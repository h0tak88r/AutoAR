package db

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"
)

// PlatformSubmission is one report the operator sent to a bug bounty platform
// (HackerOne, Bugcrowd, YesWeHack, JetBrains), as the platform last described it. The
// submissions sync owns these rows; nobody edits them by hand.
type PlatformSubmission struct {
	Platform        string  `json:"platform"`  // h1, bc, ywh, cantina, jb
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
	// AwardedAt says that there is a bounty, without the amount. A sync hands over the
	// platform's date; stored is when AutoAR learned of it, or that date for an old one.
	AwardedAt int64 `json:"awarded_at,omitempty"`
	// CommentedAt is when somebody else last wrote in the report. Only JetBrains tells it.
	CommentedAt int64 `json:"commented_at,omitempty"`
	// People are the usernames of everybody else on the report. Lists do not have them:
	// SetSubmissionPeople keeps them, PeopleReadAt is when.
	People       []string `json:"people,omitempty"`
	PeopleReadAt int64    `json:"-"`
	// Reporter sent it. Me is our own username there, "" when it is not known.
	Reporter string `json:"reporter,omitempty"`
	Me       string `json:"me,omitempty"`
	// FindingAt is when a finding was made of it (finding_reports.go).
	FindingAt int64 `json:"-"`
}

// Open tells whether something can still happen to the report.
func (s PlatformSubmission) Open() bool {
	return s.Status == "" || s.Status == "submitted" || s.Status == "triaged" || s.Status == "needs_info"
}

// answer is what a finding with this report says: one of PlatformStatuses, or "". A bounty
// makes it paid, but for a report that was closed as a duplicate or as no bug: there it is
// a thank-you.
func (s PlatformSubmission) answer() string {
	if (s.AwardedAt > 0 || s.Bounty > 0) && (s.Open() || s.Status == "resolved") {
		return "paid"
	}
	return s.Status
}

// ReportSeverity is a platform's severity in the words of the findings: "none", "n" and "P5"
// are info. "" when the platform gave none.
func ReportSeverity(s string) string {
	switch s = strings.ToLower(strings.TrimSpace(s)); s {
	case "critical", "c", "p1":
		return "critical"
	case "high", "h", "p2":
		return "high"
	case "medium", "m", "p3":
		return "medium"
	case "low", "l", "p4":
		return "low"
	case "info", "informational", "none", "n", "p5":
		return "info"
	}
	return ""
}

// SubmissionChange is what a platform did with a report since the last sync: another state,
// another severity, a bounty, a comment, or more than one of them.
type SubmissionChange struct {
	Submission   PlatformSubmission
	Moved        bool
	From         string // the state before
	Rated        bool
	FromSeverity string // the severity before, "" if there was none
	Awarded      bool
	Commented    bool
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
	`ALTER TABLE platform_submissions ADD COLUMN IF NOT EXISTS awarded_at BIGINT NOT NULL DEFAULT 0`,
	`ALTER TABLE platform_submissions ADD COLUMN IF NOT EXISTS people TEXT NOT NULL DEFAULT ''`,
	`ALTER TABLE platform_submissions ADD COLUMN IF NOT EXISTS people_read_at BIGINT NOT NULL DEFAULT 0`,
	`ALTER TABLE platform_submissions ADD COLUMN IF NOT EXISTS reporter TEXT NOT NULL DEFAULT ''`,
	`ALTER TABLE platform_submissions ADD COLUMN IF NOT EXISTS me TEXT NOT NULL DEFAULT ''`,
	`ALTER TABLE platform_submissions ADD COLUMN IF NOT EXISTS finding_at BIGINT NOT NULL DEFAULT 0`,
	`ALTER TABLE platform_submissions ADD COLUMN IF NOT EXISTS commented_at BIGINT NOT NULL DEFAULT 0`,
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

const platformSubmissionCols = `platform, report_id, account, title, program, program_handle, state, status, severity, weakness, bounty, currency, url, needs_action, submitted_at, last_activity_at, status_changed_at, prev_state, synced_at, awarded_at, people, people_read_at, reporter, me, finding_at, commented_at`

func scanPlatformSubmission(r rowScanner) (PlatformSubmission, error) {
	var s PlatformSubmission
	var needs int64
	var people string
	err := r.Scan(&s.Platform, &s.ReportID, &s.Account, &s.Title, &s.Program, &s.ProgramHandle, &s.State, &s.Status,
		&s.Severity, &s.Weakness, &s.Bounty, &s.Currency, &s.URL, &needs, &s.SubmittedAt, &s.LastActivityAt,
		&s.StatusChangedAt, &s.PrevState, &s.SyncedAt, &s.AwardedAt, &people, &s.PeopleReadAt, &s.Reporter, &s.Me, &s.FindingAt, &s.CommentedAt)
	s.NeedsAction = needs != 0
	s.People = splitNames(people)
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

// SubmissionKey names a report across the platforms.
func SubmissionKey(platform, reportID string) string { return platform + ":" + reportID }

// The usernames on a report, stored one per line.
func joinNames(names []string) string { return strings.Join(names, "\n") }

func splitNames(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool { return r == '\n' })
}

// hasName compares usernames the way the platforms do.
func hasName(names []string, name string) bool {
	return slices.ContainsFunc(names, func(n string) bool { return strings.EqualFold(n, name) })
}

// submissionName is a username as it is stored: one line.
func submissionName(s string) string { return truncateRunes(strings.Join(strings.Fields(s), " "), 60) }

// SetSubmissionPeople keeps who else is on a report. It tells whether that is news.
func SetSubmissionPeople(platform, reportID string, people []string) (bool, error) {
	c, err := platformSubmissionsDB()
	if err != nil {
		return false, err
	}
	var names []string
	for _, n := range people {
		if n = submissionName(n); n != "" && !hasName(names, n) {
			names = append(names, n)
		}
	}
	list, before, found := joinNames(names), "", false
	if err := c.query(`SELECT people FROM platform_submissions WHERE platform = ? AND report_id = ?`,
		func(r rowScanner) error { found = true; return r.Scan(&before) }, platform, reportID); err != nil || !found {
		return false, err
	}
	return before != list, c.exec(`UPDATE platform_submissions SET people = ?, people_read_at = ? WHERE platform = ? AND report_id = ?`,
		list, time.Now().UTC().Unix(), platform, reportID)
}

// What counts as new when AutoAR sees it for the first time: the sync was off for a while,
// or the report was closed before the first look at it. Older things are history.
const (
	submissionNewFor = 2 * 24 * 3600
	awardNewFor      = 24 * 3600
	commentNewFor    = 24 * 3600
)

// UpsertPlatformSubmissions stores what a platform says now and returns what is different
// from the last time. A report seen for the first time counts when it was sent in the last
// days and already has an answer. Bounty 0 never erases a known bounty, nor an empty
// severity a known one, nor empty names known ones: some list endpoints leave them out.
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
		if ReportSeverity(s.Severity) == "" && cur.Severity != "" {
			s.Severity = cur.Severity
		}
		s.Reporter, s.Me = cmp.Or(submissionName(s.Reporter), cur.Reporter), cmp.Or(submissionName(s.Me), cur.Me)
		if len(s.People) == 0 {
			s.People = cur.People
		}
		change := SubmissionChange{From: cur.State, FromSeverity: cur.Severity}
		if found {
			change.Moved = !strings.EqualFold(cur.State, s.State) && s.State != ""
			change.Rated = ReportSeverity(s.Severity) != ReportSeverity(cur.Severity)
		} else if s.SubmittedAt > now-submissionNewFor && s.Status != "submitted" && s.Status != "" {
			change.Moved = true
		}
		if found && change.Moved {
			s.StatusChangedAt, s.PrevState = now, cur.State
		}
		if !found && s.StatusChangedAt == 0 {
			s.StatusChangedAt = s.LastActivityAt
		}
		if awarded := s.AwardedAt; cur.AwardedAt > 0 {
			s.AwardedAt = cur.AwardedAt
		} else if awarded > 0 || s.Bounty > 0 {
			since := cur.SyncedAt
			if !found {
				since = now
			}
			change.Awarded = awarded > since-awardNewFor || awarded == 0 && found && cur.Bounty == 0
			if s.AwardedAt = now; !change.Awarded {
				s.AwardedAt = cmp.Or(awarded, s.StatusChangedAt, 1)
			}
		}
		change.Commented = s.CommentedAt > cur.CommentedAt && (found || s.CommentedAt > now-commentNewFor)
		s.CommentedAt = max(s.CommentedAt, cur.CommentedAt)
		if change.Submission = s; change.Moved || change.Rated || change.Awarded || change.Commented {
			changes = append(changes, change)
		}
		needs := 0
		if s.NeedsAction {
			needs = 1
		}
		args := []any{s.Account, s.Title, s.Program, s.ProgramHandle, s.State, s.Status, s.Severity, s.Weakness,
			s.Bounty, s.Currency, s.URL, needs, s.SubmittedAt, s.LastActivityAt, s.StatusChangedAt, s.PrevState, s.SyncedAt, s.AwardedAt, joinNames(s.People), s.Reporter, s.Me, s.CommentedAt}
		if found {
			err = c.exec(`UPDATE platform_submissions SET account = ?, title = ?, program = ?, program_handle = ?, state = ?, status = ?,
				severity = ?, weakness = ?, bounty = ?, currency = ?, url = ?, needs_action = ?, submitted_at = ?, last_activity_at = ?,
				status_changed_at = ?, prev_state = ?, synced_at = ?, awarded_at = ?, people = ?, reporter = ?, me = ?, commented_at = ? WHERE platform = ? AND report_id = ?`,
				append(args, s.Platform, s.ReportID)...)
		} else {
			err = c.exec(`INSERT INTO platform_submissions (platform, report_id, account, title, program, program_handle, state, status, severity, weakness, bounty, currency, url,
				needs_action, submitted_at, last_activity_at, status_changed_at, prev_state, synced_at, awarded_at, people, reporter, me, commented_at)
				VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
				append([]any{s.Platform, s.ReportID}, args...)...)
		}
		if err != nil {
			return changes, err
		}
	}
	return changes, nil
}

// MoveReport gives a report the id it has now, with the link of every finding that names it:
// JetBrains renumbers a report when it moves it to another product. Nothing happens when the
// new id is known already.
func MoveReport(platform, from, to, link string) error {
	c, err := platformSubmissionsDB()
	if err != nil {
		return err
	}
	findings, err := LinkedReports(platform)
	if err != nil {
		return err
	}
	platformSubmissionsMu.Lock()
	defer platformSubmissionsMu.Unlock()
	taken := false
	if err := c.query(`SELECT 1 FROM platform_submissions WHERE platform = ? AND report_id = ?`,
		func(r rowScanner) error { taken = true; return r.Scan(new(int64)) }, platform, to); err != nil || taken {
		return err
	}
	key := platform + ":report:"
	for _, id := range findings[strings.ToLower(from)] {
		if err := c.exec(`UPDATE findings SET report_ref = ?, fkey = CASE WHEN fkey = ? THEN ? ELSE fkey END WHERE id = ?`,
			link, key+strings.ToLower(from), key+strings.ToLower(to), id); err != nil {
			return err
		}
	}
	if _, err := notifDB(); err != nil {
		return err
	}
	if err := c.exec(`UPDATE notifications SET report = ? WHERE report = ?`, SubmissionKey(platform, to), SubmissionKey(platform, from)); err != nil {
		return err
	}
	return c.exec(`UPDATE platform_submissions SET report_id = ?, url = ? WHERE platform = ? AND report_id = ?`, to, link, platform, from)
}
