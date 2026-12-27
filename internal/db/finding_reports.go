package db

import (
	"cmp"
	"slices"
	"strings"
	"time"
)

// Every report a platform has from us is a finding: one that a scan, a hunt or a person
// already put here, or else one that is made of the report.

// reportModule marks a finding that is made of a report.
const reportModule = "platform-report"

// reportNotSent is HackerOne's state of a report that is still being written.
const reportNotSent = "editing"

// findingStatusOfReport is the finding's own status for where its report stands.
func findingStatusOfReport(status string) string {
	switch status {
	case "duplicate":
		return "dup"
	case "informative":
		return "wontfix"
	case "na":
		return "rejected"
	case "resolved":
		return "resolved"
	}
	return "submitted"
}

// AddReportFindings makes a finding of every report that no finding has a link to, and
// returns how many. One that somebody deleted is not made again. AnswerFindings fills in
// what the platform says.
func AddReportFindings() (int, error) {
	reports, err := ListPlatformSubmissions()
	if err != nil || len(reports) == 0 {
		return 0, err
	}
	c, err := findingCollabDB()
	if err != nil {
		return 0, err
	}
	known := knownReports(reports)
	if err := dropDoubleReports(c, known); err != nil {
		return 0, err
	}
	findings, err := linkedFindings(c, 0)
	if err != nil {
		return 0, err
	}
	linked := map[*PlatformSubmission]bool{}
	for _, f := range findings {
		linked[f.report(known)] = true
	}
	for _, f := range findings { // one that was added by its link
		if s := f.report(known); s != nil && s.FindingAt == 0 && f.module == reportModule {
			if err := reportHasFinding(c, s); err != nil {
				return 0, err
			}
		}
	}
	made := 0
	for i := range reports {
		s := &reports[i]
		id := strings.ToLower(s.ReportID)
		site, ids := ReportNames(s.URL, s.Platform)
		if s.FindingAt > 0 || linked[s] || strings.EqualFold(s.State, reportNotSent) || site != s.Platform || !slices.Contains(ids, id) {
			continue
		}
		f := &Finding{
			Title: cmp.Or(s.Title, ReportTitle(s.ReportID)), Program: cmp.Or(s.ProgramHandle, s.Program), Platform: s.Platform,
			Severity: ReportSeverity(s.Severity), Source: "platform-import",
			Status: findingStatusOfReport(s.Status), ReportRef: s.URL,
			FirstSeen: cmp.Or(s.SubmittedAt, s.LastActivityAt),
		}
		MarkReportFinding(f, s.ReportID)
		if err := CreateFinding(f); err != nil {
			return made, err
		}
		made++
		// Hundreds of old reports at once are no news in the lists of what changed last.
		if err := c.exec(`UPDATE findings SET updated_at = ? WHERE id = ?`, cmp.Or(s.LastActivityAt, s.SubmittedAt, f.UpdatedAt), f.ID); err != nil {
			return made, err
		}
		if err := reportHasFinding(c, s); err != nil {
			return made, err
		}
	}
	return made, nil
}

// reportHasFinding is said once a finding was made of the report: from here on it stays
// away when somebody deletes it.
func reportHasFinding(c triageConn, s *PlatformSubmission) error {
	return c.exec(`UPDATE platform_submissions SET finding_at = ? WHERE platform = ? AND report_id = ?`, time.Now().UTC().Unix(), s.Platform, s.ReportID)
}

// ReportTitle is what a finding is called until the platform has told us its report's title.
func ReportTitle(id string) string { return "Report " + id }

// MarkReportFinding makes f, which is not stored yet, a finding that is made of a report.
func MarkReportFinding(f *Finding, id string) {
	f.Module, f.FKey = reportModule, f.Platform+":report:"+strings.ToLower(id)
}

// nameReportFinding fills in what a finding added by its link does not say yet.
func nameReportFinding(c triageConn, f linkedFinding, s *PlatformSubmission) error {
	if f.module != reportModule || s.Title == "" || !strings.EqualFold(f.title, ReportTitle(s.ReportID)) {
		return nil
	}
	return c.exec(`UPDATE findings SET title = ?, program = CASE WHEN program = '' THEN ? ELSE program END, first_seen = CASE WHEN ? > 0 THEN ? ELSE first_seen END WHERE id = ?`,
		s.Title, cmp.Or(s.ProgramHandle, s.Program), s.SubmittedAt, s.SubmittedAt, f.id)
}

// dropDoubleReports takes away the finding that was made of a report when another finding
// has a link to that report by now: the bug was sent first and linked later. Where somebody
// wrote to it or added a file, both stay. The report gets one again when the link goes.
func dropDoubleReports(c triageConn, known map[string]*PlatformSubmission) error {
	if _, err := findingCommentDB(); err != nil {
		return err
	}
	if _, err := findingFilesDB(); err != nil {
		return err
	}
	findings, err := linkedFindings(c, 0)
	if err != nil {
		return err
	}
	others := map[*PlatformSubmission]bool{}
	for _, f := range findings {
		if f.module != reportModule {
			others[f.report(known)] = true
		}
	}
	for _, f := range findings {
		s := f.report(known)
		if f.module != reportModule || s == nil || !others[s] {
			continue
		}
		untouched := false
		if err := c.query(`SELECT f.id FROM findings f LEFT JOIN finding_collab c ON c.finding_id = f.id
			WHERE f.id = ? AND f.notes = '' AND f.report_md = '' AND f.evidence = '' AND f.poc_ref = '' AND f.bug_status = '' AND f.owner = '' AND f.host = '' AND f.matched_at = ''
				AND COALESCE(c.updated_by, '') IN ('', ?) AND COALESCE(c.bounty, 0) = 0 AND COALESCE(c.collaborators, '') !~ '"split":[1-9]'
				AND NOT EXISTS (SELECT 1 FROM finding_comments m WHERE m.finding_id = f.id)
				AND NOT EXISTS (SELECT 1 FROM finding_files m WHERE m.finding_id = f.id)`,
			func(r rowScanner) error { untouched = true; return r.Scan(new(int64)) }, f.id, answeredBy); err != nil {
			return err
		}
		if !untouched {
			continue
		}
		if _, err := DeleteFindings([]int64{f.id}); err != nil {
			return err
		}
		if err := c.exec(`UPDATE platform_submissions SET finding_at = 0 WHERE platform = ? AND report_id = ?`, s.Platform, s.ReportID); err != nil {
			return err
		}
	}
	return nil
}
