package db

// The two columns of the Findings page, in the words of the hunts' own pages: Status says
// whether the bug is real, Report what became of its report. They are read from what was
// always stored (the status, the verdict, the platform's answer), so the four labels
// (findingStageExpr) and everything that writes them go on as before. What the old fields
// cannot say side by side, a submitted finding that is still pending for example, is in
// findings.bug_status; "" there means that the old fields say it.

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"
)

var (
	BugStatuses  = []string{"pending", "confirmed", "false_positive", "ignored", "fixed"}
	ReportStates = []string{"none", "ready", "submitted", "accepted", "rejected", "duplicate"}
)

// What the label of a hunt's finding says when all its proof may be bait (labelHuntFinding in
// internal/api). The page shows it over the report.
const (
	HuntDecoyPending   = "Not confirmed in the hunt: the proof looks like a decoy. Check it by hand, then set the status."
	HuntDecoyConfirmed = "Confirmed in the hunt, but the proof may be a decoy. Check it by hand."
)

const (
	// The reason of the label. Such a doubt ends when a person decides about the finding or
	// says that its report is out. A report link alone says neither: the status stays the hunt's.
	findingReasonExpr = `CASE WHEN COALESCE(t.reason, '') IN ('` + HuntDecoyPending + `', '` + HuntDecoyConfirmed + `')
		AND (f.bug_status <> '' OR f.status <> 'discovered' OR COALESCE(t.human_verdict, '') <> '' OR COALESCE(c.platform_status, '') <> '')
		THEN '' ELSE COALESCE(t.reason, '') END`

	reportedStatuses = `'submitted', 'resolved', 'dup', 'wontfix'`

	// A person's verdict counts more than the status, the status more than the platform,
	// and all of them more than a hunt or an AI review.
	findingBugStatusExpr = `CASE
		WHEN f.bug_status <> '' THEN f.bug_status
		WHEN f.status = 'fixed' THEN 'fixed'
		WHEN COALESCE(t.human_verdict, '') = 'false_positive' THEN 'false_positive'
		WHEN COALESCE(t.human_verdict, '') = 'needs_more_impact' THEN 'ignored'
		WHEN COALESCE(t.human_verdict, '') IN ('true_positive', 'likely') THEN 'confirmed'
		WHEN f.status IN ('validated', 'drafted', 'approved', ` + reportedStatuses + `) THEN 'confirmed'
		WHEN COALESCE(t.human_verdict, '') <> '' THEN 'pending'
		WHEN f.status = 'rejected' THEN CASE WHEN COALESCE(t.verdict, '') = 'needs_more_impact' THEN 'ignored' ELSE 'false_positive' END
		WHEN COALESCE(c.platform_status, '') <> '' THEN 'confirmed'
		WHEN COALESCE(t.verdict, '') = 'false_positive' THEN 'false_positive'
		WHEN COALESCE(t.verdict, '') = 'needs_more_impact' THEN 'ignored'
		WHEN COALESCE(t.verdict, '') IN ('true_positive', 'likely') OR COALESCE(t.reportable, 0) = 1 THEN 'confirmed'
		ELSE 'pending' END`

	// The platform's answer (reportStateOfAnswer) counts more than the status. "ready" is the
	// word of the readiness check (finding_writeups.go): nobody sets it by hand. A report on a
	// proof that may be a decoy is not ready before a person looked at it.
	findingReportStateExpr = `CASE
		WHEN COALESCE(c.platform_status, '') IN ('submitted', 'needs_info') THEN 'submitted'
		WHEN COALESCE(c.platform_status, '') IN ('triaged', 'resolved', 'paid') THEN 'accepted'
		WHEN COALESCE(c.platform_status, '') IN ('informative', 'na') THEN 'rejected'
		WHEN COALESCE(c.platform_status, '') = 'duplicate' THEN 'duplicate'
		WHEN f.status = 'submitted' THEN 'submitted'
		WHEN f.status = 'resolved' THEN 'accepted'
		WHEN f.status = 'wontfix' THEN 'rejected'
		WHEN f.status = 'dup' THEN 'duplicate'
		WHEN COALESCE(w.ready, 0) = 1 AND (` + findingBugStatusExpr + `) = 'confirmed' AND (` + findingReasonExpr + `) <> '` + HuntDecoyConfirmed + `' THEN 'ready'
		ELSE 'none' END`

	// A scan's hit that is not confirmed or reported, and that no person has said anything about.
	findingUnjudgedCond = `f.status = 'discovered' AND f.bug_status = '' AND f.report_ref = '' AND f.module <> 'hunt' AND f.scan_id <> ''
		AND COALESCE(t.human_verdict, '') = '' AND (` + findingBugStatusExpr + `) <> 'confirmed'`
)

// What the page's words are in the old fields.
var (
	statusOfReport = map[string]string{"submitted": "submitted", "accepted": "resolved", "rejected": "wontfix", "duplicate": "dup"}
	statusOfBug    = map[string]string{"pending": "discovered", "confirmed": "validated", "false_positive": "rejected", "ignored": "rejected", "fixed": "fixed"}
	verdictOfBug   = map[string]string{"pending": "not_reviewed", "false_positive": "false_positive", "ignored": "needs_more_impact"}
	answerOfReport = map[string]string{"submitted": "submitted", "accepted": "resolved", "rejected": "informative", "duplicate": "duplicate"}
)

func validFindingState(bug, report *string) error {
	if bug != nil && !slices.Contains(BugStatuses, *bug) {
		return fmt.Errorf("unknown bug_status %q (want %s)", *bug, strings.Join(BugStatuses, ", "))
	}
	if report != nil && *report == "ready" {
		return errors.New("a report is ready to submit when AutoAR has checked it, that cannot be set by hand")
	}
	if report != nil && !slices.Contains(ReportStates, *report) {
		return fmt.Errorf("unknown report_state %q (want %s)", *report, strings.Join(ReportStates, ", "))
	}
	return nil
}

var findingStateMu sync.Mutex // of two changes at once the second one must see the first

// SetFindingState changes one of the two columns, or both; nil leaves a column as it is.
// The old fields follow, so that a filter by label, status or verdict finds the same row.
// A bug is only called confirmed with proof, unless its report is out already.
func SetFindingState(id int64, bug, report *string) error {
	return setFindingState(id, bug, report, true)
}

// CopyFindingState is SetFindingState for what was said in a hunt, where the proof is.
func CopyFindingState(id int64, bug, report *string) error {
	return setFindingState(id, bug, report, false)
}

func setFindingState(id int64, bug, report *string, needsProof bool) error {
	if err := validFindingState(bug, report); err != nil {
		return err
	}
	collabs, err := findingCollabDB()
	if err != nil {
		return err
	}
	findingStateMu.Lock()
	defer findingStateMu.Unlock()
	cur, err := GetFinding(id)
	if err != nil {
		return err
	}
	if cur.ReportState == "ready" {
		cur.ReportState = "none"
	}
	toBug, toReport := cur.BugStatus, cur.ReportState
	if bug != nil {
		toBug = *bug
	}
	if report != nil {
		toReport = *report
	}
	newBug, newReport := toBug != cur.BugStatus, toReport != cur.ReportState
	// A person who says what only a hunt or a review said so far has decided it.
	decided := needsProof && bug != nil && toBug != "pending" && !cur.BugStatusSet
	if !newBug && !newReport && !decided {
		return nil
	}
	status, reported := cur.Status, strings.Contains(reportedStatuses, "'"+cur.Status+"'")
	switch {
	case newReport && toReport != "none":
		status = statusOfReport[toReport]
	case newReport, newBug && !reported:
		if toBug != "confirmed" || !slices.Contains([]string{"validated", "drafted", "approved"}, status) {
			status = statusOfBug[toBug]
		}
	}
	if needsProof && newBug && toBug == "confirmed" && toReport == "none" {
		if err := CheckPoCGate(cur.Severity, status, cur.Evidence, cur.PocRef); err != nil {
			return err
		}
	}
	// The verdict too, where there is one to hold: the clean-up of false positives goes by it.
	if verdict := verdictOfBug[toBug]; newBug && cur.FKey != "" && (verdict != "" || cur.AI != nil) {
		if err := saveHumanVerdict(cur, verdict); err != nil {
			return err
		}
	}
	// An answer of the platform that says something else would hide the new word. With a report
	// link the word is kept there too, or the next sync would put the platform's back.
	if newReport {
		q := `UPDATE finding_collab SET platform_status = ?, updated_at = ?, updated_by = '' WHERE finding_id = ? AND platform_status <> ''`
		if cur.ReportRef != "" {
			q = `INSERT INTO finding_collab (platform_status, updated_at, finding_id) VALUES (?, ?, ?)
				ON CONFLICT (finding_id) DO UPDATE SET platform_status = excluded.platform_status, updated_at = excluded.updated_at, updated_by = ''`
		}
		if err := collabs.exec(q, answerOfReport[toReport], time.Now().UTC().Unix(), id); err != nil {
			return err
		}
	}
	got := false
	if err := collabs.query(`UPDATE findings SET status = ?, bug_status = ?, updated_at = ? WHERE id = ? RETURNING id`,
		func(r rowScanner) error { got = true; return r.Scan(&id) }, status, toBug, time.Now().UTC().Unix(), id); err != nil {
		return err
	}
	if !got {
		return ErrFindingNotFound // deleted a moment ago
	}
	return nil
}

// FindingStateCounts counts what each option of the Status and of the Report filter would
// show, next to every other filter of f. An option of one goes together with what is
// chosen in the other.
func FindingStateCounts(f FindingFilter) (status, report map[string]int, err error) {
	bugs, reports := f.BugStatus, f.ReportState
	f.BugStatus, f.ReportState = nil, nil
	status, report = map[string]int{}, map[string]int{}
	c, where, args, err := findingQuery(f)
	if err != nil {
		return nil, nil, err
	}
	err = c.query(`SELECT `+findingBugStatusExpr+`, `+findingReportStateExpr+`, COUNT(*)`+findingFrom+`WHERE `+where+` GROUP BY 1, 2`,
		func(r rowScanner) error {
			var b, rep string
			var n int64
			if err := r.Scan(&b, &rep, &n); err != nil {
				return err
			}
			if len(reports) == 0 || slices.Contains(reports, rep) {
				status[b] += int(n)
			}
			if len(bugs) == 0 || slices.Contains(bugs, b) {
				report[rep] += int(n)
			}
			return nil
		}, args...)
	return status, report, err
}

// findingQuery is the connection and the WHERE of a filter.
func findingQuery(f FindingFilter) (triageConn, string, []any, error) {
	c, _, err := findingDB()
	if err != nil {
		return nil, "", nil, err
	}
	plan, err := resolveSearchPlan(c, f.Q)
	if err != nil {
		return nil, "", nil, err
	}
	where, args, err := findingWhere(f, plan)
	return c, where, args, err
}
