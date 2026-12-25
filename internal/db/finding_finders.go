package db

// Who found a finding: a hunt, a scan, a platform's report or a person. And the groups of
// the Findings page.

import (
	"fmt"
	"log"
	"regexp"
	"strconv"
	"strings"
)

// findingsOfHunts are the pairs finding_id and hunt_id, with the name when it is known: what a
// hunt found first, and what one found that AutoAR had already.
const findingsOfHunts = `(SELECT id AS finding_id, hunt_id, hunt_name FROM findings WHERE module = 'hunt'
	UNION ALL SELECT finding_id, task_id, '' FROM hunt_engine_findings WHERE linked = 1 AND finding_id > 0)`

// findingFinderCond is the filter "Found by": hunts, hunt:<id>, scans, reports, manual or
// reporter:<username>, who sent the report. A finding is under each of those who found it.
func findingFinderCond(v string) (string, []any, error) {
	if strings.HasPrefix(v, "hunt") {
		if _, err := huntEngineDB(); err != nil { // its table may not be there yet
			return "", nil, err
		}
	}
	switch v {
	case "hunts":
		return `f.id IN (SELECT finding_id FROM ` + findingsOfHunts + ` h)`, nil, nil
	case "scans": // also a scan whose id was not kept
		return `f.module NOT IN ('hunt', 'platform-report') AND (f.module <> '' OR f.scan_id <> '')`, nil, nil
	case "reports":
		return `f.module = 'platform-report'`, nil, nil
	case "manual":
		return `f.module = '' AND f.scan_id = ''`, nil, nil
	}
	if name, ok := strings.CutPrefix(v, "reporter:"); ok && name != "" {
		return `f.id IN (SELECT finding_id FROM finding_collab WHERE LOWER(reporter) = LOWER(?))`, []any{name}, nil
	}
	if id, err := strconv.ParseInt(strings.TrimPrefix(v, "hunt:"), 10, 64); err == nil && strings.HasPrefix(v, "hunt:") {
		return `f.id IN (SELECT finding_id FROM ` + findingsOfHunts + ` h WHERE hunt_id = ?)`, []any{id}, nil
	}
	return "", nil, fmt.Errorf("unknown finder %q (want hunts, hunt:<id>, scans, reports, manual or reporter:<username>)", v)
}

// findingGroupKeys are what the page groups by; "" is the group of those without one.
var findingGroupKeys = map[string]string{
	"hunt":     `CASE WHEN f.module = 'hunt' THEN CAST(f.hunt_id AS TEXT) ELSE '' END`,
	"program":  `CASE WHEN f.program = '' THEN '' ELSE LOWER(f.platform) || '|' || LOWER(f.program) END`,
	"host":     `LOWER(f.host)`,
	"severity": `CASE WHEN ` + findingSeverityExpr + ` IN ('critical', 'high', 'medium', 'low', 'info') THEN ` + findingSeverityExpr + ` ELSE '' END`,
	"status":   findingBugStatusExpr,
	"report":   findingReportStateExpr,
}

// The groups with an order of their own; the others start with the latest one.
var findingGroupOrder = map[string][]string{"severity": findingSeverities, "status": BugStatuses, "report": ReportStates}

var findingSeverities = []string{"critical", "high", "medium", "low", "info"}

// FindingGroup is one closed line of the grouped table.
type FindingGroup struct {
	Key        string         `json:"key"`
	Name       string         `json:"name"` // "" when the key says it all
	Platform   string         `json:"platform,omitempty"`
	Count      int            `json:"count"`
	Severities map[string]int `json:"severities"`
	Last       int64          `json:"last"` // when the newest one was added
}

// ListFindingGroups groups what ListFindings would list. Limit and Offset count groups, and
// so does total.
func ListFindingGroups(f FindingFilter, by string) (groups []FindingGroup, total int, err error) {
	key, ok := findingGroupKeys[by]
	if !ok {
		return nil, 0, fmt.Errorf("unknown group %q", by)
	}
	if f.Limit <= 0 || f.Limit > 500 {
		f.Limit = 100
	}
	c, where, args, err := findingQuery(f)
	if err != nil {
		return nil, 0, err
	}
	name, platform := `''`, `''`
	switch by {
	case "hunt":
		name = `CASE WHEN f.module = 'hunt' THEN f.hunt_name ELSE '' END`
	case "program":
		name, platform = `f.program`, `f.platform`
	}
	counts := ""
	for _, s := range findingSeverities {
		counts += `, SUM(CASE WHEN ` + findingSeverityExpr + ` = '` + s + `' THEN 1 ELSE 0 END) AS ` + s
	}
	order := `CASE WHEN g.k = '' THEN 1 ELSE 0 END, g.last DESC, g.k`
	if keys := findingGroupOrder[by]; keys != nil {
		order = `CASE g.k`
		for i, k := range keys {
			order += fmt.Sprintf(` WHEN '%s' THEN %d`, k, i)
		}
		order += ` ELSE 99 END`
	}
	grouped := `(SELECT ` + key + ` AS k, MAX(` + name + `) AS name, MAX(` + platform + `) AS platform, COUNT(*) AS n, MAX(f.first_seen) AS last` + counts +
		findingFrom + `WHERE ` + where + ` GROUP BY 1) g`
	if err := c.query(`SELECT COUNT(*) FROM `+grouped, func(r rowScanner) error { return r.Scan(&total) }, args...); err != nil {
		return nil, 0, err
	}
	err = c.query(`SELECT g.k, g.name, g.platform, g.n, g.last, g.critical, g.high, g.medium, g.low, g.info FROM `+grouped+` ORDER BY `+order+` LIMIT ? OFFSET ?`,
		func(r rowScanner) error {
			var g FindingGroup
			n := make([]int, len(findingSeverities))
			if err := r.Scan(&g.Key, &g.Name, &g.Platform, &g.Count, &g.Last, &n[0], &n[1], &n[2], &n[3], &n[4]); err != nil {
				return err
			}
			g.Severities = map[string]int{}
			for i, s := range findingSeverities {
				if n[i] > 0 {
					g.Severities[s] = n[i]
				}
			}
			groups = append(groups, g)
			return nil
		}, append(args, f.Limit, f.Offset)...)
	return groups, total, err
}

// HuntFacet is one hunt and how many findings it has.
type HuntFacet struct {
	ID    int64  `json:"id"`
	Name  string `json:"name"`
	Count int    `json:"count"`
}

// FindingHunt is which hunt found a finding, and whether its own check proved it.
type FindingHunt struct {
	ID    int64
	Name  string
	Check string // verified, not_verified or "" when the hunt does not say
}

// FindingHunts returns that of every finding copied from a hunt.
func FindingHunts() (map[int64]FindingHunt, error) {
	c, _, err := findingDB()
	if err != nil {
		return nil, err
	}
	out := map[int64]FindingHunt{}
	err = c.query(`SELECT id, hunt_id, hunt_name, hunt_check FROM findings WHERE module = 'hunt'`, func(r rowScanner) error {
		var id int64
		var h FindingHunt
		err := r.Scan(&id, &h.ID, &h.Name, &h.Check)
		out[id] = h
		return err
	})
	return out, err
}

// SetFindingHunt records it. That is no change to the finding: its date stays.
func SetFindingHunt(id int64, h FindingHunt) error {
	c, _, err := findingDB()
	if err != nil {
		return err
	}
	return c.exec(`UPDATE findings SET hunt_id = ?, hunt_name = ?, hunt_check = ? WHERE id = ?`, h.ID, h.Name, h.Check, id)
}

var huntOfNotes = regexp.MustCompile(`^Found by AutoAR Hunt \(hunt (\d{1,18})\)`)

// fillFindingHunts gives the findings from before the column their hunt, which the first
// line of their notes names. Its name comes with the next round of the sync.
func fillFindingHunts(c triageConn) {
	ids := map[int64]int64{}
	err := c.query(`SELECT id, notes FROM findings WHERE module = 'hunt' AND hunt_id = 0`, func(r rowScanner) error {
		var id int64
		var notes string
		if err := r.Scan(&id, &notes); err != nil {
			return err
		}
		if m := huntOfNotes.FindStringSubmatch(notes); m != nil {
			ids[id], _ = strconv.ParseInt(m[1], 10, 64)
		}
		return nil
	})
	for id, hunt := range ids {
		if err == nil {
			err = c.exec(`UPDATE findings SET hunt_id = ? WHERE id = ?`, hunt, id)
		}
	}
	if err != nil {
		log.Printf("[findings] the hunts of older findings: %v", err)
	}
}

const findingShortMax = 160

var (
	shortFence = regexp.MustCompile("(?m)^\\s*(?:```+|~~~+).*$")
	shortImage = regexp.MustCompile(`!?\[([^\[\]\n]*)\]\([^()\s]*(?:\([^()\s]*\)[^()\s]*)*\)`)
	shortRule  = regexp.MustCompile(`(?m)^[ \t:|*_-]*[-*_]{3}[ \t:|*_-]*$`) // also the line below a table's head
	shortStart = regexp.MustCompile(`(?m)^\s*(?:#{1,6}\s+|>\s?|[-*+]\s+|\d{1,3}[.)]\s+|\|)`)
	shortMarks = regexp.MustCompile("\\*\\*|__|`")
	shortBars  = regexp.MustCompile(`(?m)\s\|\s|\|\s*$`) // between the cells of a table
	shortStar  = regexp.MustCompile(`(^|[\s(])[*_]([^\s*_](?:[^*_\n]*[^\s*_])?)[*_]([\s).,;:!?]|$)`)
	// What the copy of a hunt's finding writes above what was found, and below it.
	shortHunt     = regexp.MustCompile(`(?s)^Found by AutoAR Hunt.*?\n\n(?:Evidence:\n)?`)
	shortEvidence = regexp.MustCompile(`(?s)\n\nEvidence:\n.*$`)
)

// findingShort is the start of what was found, in one line without Markdown.
func findingShort(f *Finding) string {
	if f.Module == "platform-report" {
		return "" // its notes are the platform's record, with amounts
	}
	notes := f.Notes
	if f.Module == "hunt" {
		notes = shortEvidence.ReplaceAllString(shortHunt.ReplaceAllString(notes, ""), "")
	}
	for _, text := range []string{notes, f.ReportMD, f.MatchedAt} {
		text = clipText(text, 4000) // what is behind that is never shown
		text = shortFence.ReplaceAllString(text, "")
		text = shortImage.ReplaceAllString(text, "$1")
		text = shortRule.ReplaceAllString(text, "")
		text = shortStart.ReplaceAllString(text, "")
		text = shortBars.ReplaceAllString(shortMarks.ReplaceAllString(text, ""), " ")
		text = shortStar.ReplaceAllString(text, "$1$2$3")
		if text = strings.Join(strings.Fields(text), " "); text != "" {
			return truncateRunes(text, findingShortMax)
		}
	}
	return ""
}
