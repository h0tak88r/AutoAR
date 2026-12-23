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

// The submissions sync knows what a platform says about every report. Here that answer
// reaches the finding whose report link names the report, so the Report column says
// accepted, rejected or duplicate without anybody typing it.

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

// AnswerFindings gives every finding with a report link the platform's answer and returns
// how many changed. What a person chose stays until the platform changes its answer.
func AnswerFindings() (int, error) { return answerFindings(0) }

// reportLinked is for a finding whose report link was just changed. An answer that belonged
// to the old link goes, and what the platform says about the new one counts at once. The
// link is saved by then, so an error is only logged: the next sync does the same.
func reportLinked(id int64) {
	c, err := findingCollabDB()
	if err == nil {
		err = c.exec(`UPDATE finding_collab SET platform_status = '' WHERE finding_id = ? AND updated_by = ? AND platform_status <> 'paid'`, id, answeredBy)
	}
	if err == nil {
		_, err = answerFindings(id)
	}
	if err != nil {
		log.Printf("[submissions] the answer for finding %d: %v", id, err)
	}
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
	type linked struct {
		id            int64
		ref, platform string
	}
	var findings []linked
	if err := c.query(`SELECT id, report_ref, platform FROM findings WHERE report_ref <> '' AND (id = ? OR ? = 0)`, func(r rowScanner) error {
		var f linked
		err := r.Scan(&f.id, &f.ref, &f.platform)
		findings = append(findings, f)
		return err
	}, only, only); err != nil {
		return 0, err
	}
	changed, now := 0, time.Now().UTC().Unix()
	for _, f := range findings {
		site, ids := ReportNames(f.ref, f.platform)
		var s *PlatformSubmission
		for _, id := range ids {
			if s = known[site+" "+id]; s != nil {
				break
			}
		}
		if s == nil || s.Status == "" {
			continue
		}
		since := s.StatusChangedAt
		if only != 0 {
			since = math.MaxInt64
		}
		// One statement: a choice made by hand in this moment is not overwritten. A finding
		// marked paid stays so, no platform has a state for it.
		if err := c.query(`INSERT INTO finding_collab AS cur (`+findingCollabCols+`)
			SELECT id, CAST(? AS TEXT), 0, '', '', CAST(? AS BIGINT), CAST(? AS TEXT) FROM findings WHERE id = ? AND report_ref = ?
			ON CONFLICT (finding_id) DO UPDATE SET platform_status = excluded.platform_status, updated_at = excluded.updated_at, updated_by = excluded.updated_by
			WHERE cur.platform_status = '' OR (cur.platform_status NOT IN (excluded.platform_status, 'paid') AND cur.updated_at <= ?)
			RETURNING finding_id`,
			func(r rowScanner) error { changed++; return r.Scan(&f.id) }, s.Status, now, answeredBy, f.id, f.ref, since); err != nil {
			return changed, err
		}
	}
	return changed, nil
}
