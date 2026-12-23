package db

import (
	"log"
	"math"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
)

// The submissions sync knows what a platform says about every report. Here that reaches the
// finding whose report link names the report: where it stands, the severity it has there and
// who else is on it, without anybody typing it.

// answeredBy stands in finding_collab.updated_by when the sync wrote the answer.
const answeredBy = "platform"

var (
	reportHosts = map[string]string{"hackerone.com": "h1", "yeswehack.com": "ywh", "bugcrowd.com": "bc", "cantina.xyz": "cantina"}
	reportSites = map[string]string{"h1": "h1", "hackerone": "h1", "ywh": "ywh", "yeswehack": "ywh", "bc": "bc", "bugcrowd": "bc", "cantina": "cantina"}
	bareReport  = regexp.MustCompile(`^(?:(h1|hackerone|ywh|yeswehack|bc|bugcrowd|cantina)[\s#:_-]*)?#?([0-9]{4,}|[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})$`)
)

// ReportNames reads a finding's report link, or the bare number of a report ("H1#2401337"):
// the platform, and what in it can be the report's id. Two platforms use the same numbers,
// so without a known platform there is no id.
func ReportNames(ref, platform string) (site string, ids []string) {
	ref = strings.ToLower(strings.TrimSpace(ref))
	if u, err := url.Parse(ref); err == nil && u.Host != "" {
		for domain, s := range reportHosts {
			if host := u.Hostname(); host == domain || strings.HasSuffix(host, "."+domain) {
				ids = strings.Split(strings.Trim(u.Path, "/"), "/")
				slices.Reverse(ids)
				if id := u.Query().Get("report_id"); id != "" {
					ids = append([]string{id}, ids...)
				}
				return s, ids
			}
		}
		return "", nil
	}
	m := bareReport.FindStringSubmatch(ref)
	if m == nil {
		return "", nil
	}
	if m[1] == "" {
		m[1] = strings.ToLower(strings.TrimSpace(platform))
	}
	if site = reportSites[m[1]]; site == "" {
		return "", nil
	}
	return site, []string{m[2]}
}

// linkedFinding is a finding with a report link that can be read, and what it took over
// from the report until now.
type linkedFinding struct {
	id                 int64
	ref, site, fkey    string
	reportIDs          []string // what in the link can be the report's id, the likeliest first
	severity, people   string   // finding_collab.seen_severity and seen_people
	added              string   // finding_collab.added_people
	collaborators, own string   // the collaborators as stored, and the finding's severity
}

func linkedFindings(c triageConn, only int64) ([]linkedFinding, error) {
	var out []linkedFinding
	err := c.query(`SELECT f.id, f.report_ref, f.platform, f.fkey, f.severity, COALESCE(c.seen_severity, ''), COALESCE(c.seen_people, ''), COALESCE(c.added_people, ''), COALESCE(c.collaborators, '')
		FROM findings f LEFT JOIN finding_collab c ON c.finding_id = f.id
		WHERE f.report_ref <> '' AND (f.id = ? OR ? = 0) ORDER BY f.id DESC`, func(r rowScanner) error {
		var f linkedFinding
		var platform string
		if err := r.Scan(&f.id, &f.ref, &platform, &f.fkey, &f.own, &f.severity, &f.people, &f.added, &f.collaborators); err != nil {
			return err
		}
		if f.site, f.reportIDs = ReportNames(f.ref, platform); f.site != "" {
			out = append(out, f)
		}
		return nil
	}, only, only)
	return out, err
}

// LinkedReports are the reports of one platform that findings have a link to, by the
// report's id in lower case, with the findings, the newest first.
func LinkedReports(platform string) (map[string][]int64, error) {
	c, err := findingCollabDB()
	if err != nil {
		return nil, err
	}
	findings, err := linkedFindings(c, 0)
	out := map[string][]int64{}
	for _, f := range findings {
		if f.site != platform {
			continue
		}
		for _, id := range f.reportIDs {
			out[id] = append(out[id], f.id)
		}
	}
	return out, err
}

// AnswerFindings gives every finding with a report link what the platform says and returns
// how many changed. What a person chose stays until the platform says something new.
func AnswerFindings() (int, error) { return answerFindings(0) }

// reportLinked is for a finding whose report link was just changed. What belonged to the old
// link goes, and what the platform says about the new one counts at once. The link is saved
// by then, so an error is only logged: the next sync does the same.
func reportLinked(id int64) {
	c, err := findingCollabDB()
	if err == nil {
		err = forgetReport(c, id)
	}
	if err == nil {
		_, err = answerFindings(id)
	}
	if err != nil {
		log.Printf("[submissions] the answer for finding %d: %v", id, err)
	}
}

// forgetReport takes back what a finding has from a report: the answer, and the people the
// sync added. Who is on a list somebody saved stays.
func forgetReport(c triageConn, id int64) error {
	if err := c.exec(`UPDATE finding_collab SET platform_status = '' WHERE finding_id = ? AND updated_by = ?`, id, answeredBy); err != nil {
		return err
	}
	var stored, added string
	if err := c.query(`SELECT collaborators, added_people FROM finding_collab WHERE finding_id = ?`,
		func(r rowScanner) error { return r.Scan(&stored, &added) }, id); err != nil {
		return err
	}
	people := slices.DeleteFunc(parseCollaborators(stored), func(p Collaborator) bool { return hasName(splitNames(added), p.Name) })
	return c.exec(`UPDATE finding_collab SET collaborators = CASE WHEN collaborators = ? THEN CAST(? AS TEXT) ELSE collaborators END,
		added_people = '', seen_people = '', seen_severity = '' WHERE finding_id = ?`, stored, collaboratorsJSON(people), id)
}

func answerFindings(only int64) (int, error) {
	reports, err := ListPlatformSubmissions()
	if err != nil || len(reports) == 0 {
		return 0, err
	}
	known := make(map[string]*PlatformSubmission, len(reports))
	for i := range reports {
		s := &reports[i]
		known[s.Platform+" "+strings.ToLower(s.ReportID)] = s
	}
	c, err := findingCollabDB()
	if err != nil {
		return 0, err
	}
	findings, err := linkedFindings(c, only)
	if err != nil {
		return 0, err
	}
	changed := 0
	for _, f := range findings {
		for _, id := range f.reportIDs {
			s := known[f.site+" "+id]
			if s == nil {
				continue
			}
			news, err := answerFinding(c, f, s, only != 0)
			if err != nil {
				return changed, err
			}
			if news {
				changed++
			}
			break
		}
	}
	return changed, nil
}

// answerFinding writes what is new in the report to one finding.
func answerFinding(c triageConn, f linkedFinding, s *PlatformSubmission, linkedNow bool) (news bool, err error) {
	now := time.Now().UTC().Unix()
	if answer := s.answer(); answer != "" {
		since := max(s.StatusChangedAt, s.AwardedAt)
		if linkedNow {
			since = math.MaxInt64
		}
		// One statement: a choice made by hand in this moment is not overwritten. A finding
		// somebody marked paid stays so.
		if err := c.query(`INSERT INTO finding_collab AS cur (`+findingCollabCols+`)
			SELECT id, CAST(? AS TEXT), 0, '', '', CAST(? AS BIGINT), CAST(? AS TEXT) FROM findings WHERE id = ? AND report_ref = ?
			ON CONFLICT (finding_id) DO UPDATE SET platform_status = excluded.platform_status, updated_at = excluded.updated_at, updated_by = excluded.updated_by
			WHERE cur.platform_status = '' OR (cur.platform_status <> excluded.platform_status AND
				(cur.updated_by = excluded.updated_by OR (cur.platform_status <> 'paid' AND cur.updated_at <= ?)))
			RETURNING finding_id`,
			func(r rowScanner) error { news = true; return r.Scan(new(int64)) }, answer, now, answeredBy, f.id, f.ref, since); err != nil {
			return news, err
		}
	}
	// The severity and the people are compared with what the finding took over the last time,
	// so what somebody changed there afterwards is not put back with every sync.
	severity := ReportSeverity(s.Severity)
	if severity == "" {
		severity = f.severity
	}
	seen, added := splitNames(f.people), splitNames(f.added)
	people := parseCollaborators(f.collaborators)
	joined := false
	for _, name := range s.People {
		if hasName(seen, name) {
			continue
		}
		seen = append(seen, name)
		if len(people) < maxCollaborators && !slices.ContainsFunc(people, func(p Collaborator) bool { return strings.EqualFold(p.Name, name) }) {
			people, added, joined = append(people, Collaborator{Name: name}), append(added, name), true
		}
	}
	if severity == f.severity && joinNames(seen) == f.people {
		return news, nil
	}
	if severity != f.severity && severity != "" {
		if err := setReportSeverity(c, f, severity); err != nil {
			return news, err
		}
		news = news || severity != f.own
	}
	stored := f.collaborators
	if joined {
		stored = collaboratorsJSON(people)
		news = true
	}
	// Somebody editing the collaborators in this moment wins; the next sync adds the names.
	return news, c.exec(`INSERT INTO finding_collab AS cur (`+findingCollabCols+`, seen_severity, seen_people, added_people)
		SELECT id, '', 0, '', CAST(? AS TEXT), CAST(? AS BIGINT), CAST(? AS TEXT), CAST(? AS TEXT), CAST(? AS TEXT), CAST(? AS TEXT) FROM findings WHERE id = ? AND report_ref = ?
		ON CONFLICT (finding_id) DO UPDATE SET collaborators = excluded.collaborators, seen_severity = excluded.seen_severity, seen_people = excluded.seen_people, added_people = excluded.added_people,
			updated_at = CASE WHEN cur.collaborators = excluded.collaborators THEN cur.updated_at ELSE excluded.updated_at END
		WHERE cur.collaborators = ?`,
		stored, now, answeredBy, severity, joinNames(seen), joinNames(added), f.id, f.ref, f.collaborators)
}

// setReportSeverity gives a finding the severity its report has. The review's severity is
// the one that shows when there is one (findingSeverityExpr), so it goes there too.
func setReportSeverity(c triageConn, f linkedFinding, severity string) error {
	if f.fkey != "" {
		if err := c.exec(`UPDATE ai_triage SET ai_severity = ? WHERE id = ? AND ai_severity <> ''`, severity, f.fkey); err != nil {
			return err
		}
	}
	return c.exec(`UPDATE findings SET severity = ? WHERE id = ? AND report_ref = ?`, severity, f.id, f.ref)
}
