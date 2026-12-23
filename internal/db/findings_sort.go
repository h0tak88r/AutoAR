package db

import (
	"fmt"
	"strings"
)

// findingSeverityExpr is the severity the page shows and filters by: the
// review's when it has one, else the finding's own.
const findingSeverityExpr = `LOWER(COALESCE(NULLIF(NULLIF(t.ai_severity, ''), 'unknown'), f.severity))`

// findingSorts are the columns the Findings table sorts by. An empty value is
// NULL here, so it comes last in both directions.
var findingSorts = map[string]string{
	"title":    `LOWER(f.title)`,
	"host":     `NULLIF(LOWER(f.host), '')`,
	"severity": `CASE ` + findingSeverityExpr + ` WHEN 'critical' THEN 5 WHEN 'high' THEN 4 WHEN 'medium' THEN 3 WHEN 'low' THEN 2 WHEN 'info' THEN 1 END`,
	"status":   `CASE (` + findingBugStatusExpr + `) WHEN 'pending' THEN 1 WHEN 'confirmed' THEN 2 WHEN 'false_positive' THEN 3 WHEN 'ignored' THEN 4 ELSE 5 END`,
	"program":  `NULLIF(LOWER(f.program), '')`,
	"report":   `CASE (` + findingReportStateExpr + `) WHEN 'none' THEN 1 WHEN 'ready' THEN 0 WHEN 'submitted' THEN 2 WHEN 'accepted' THEN 3 WHEN 'rejected' THEN 4 ELSE 5 END`,
	"finder":   `NULLIF(LOWER(CASE WHEN f.module = 'hunt' THEN f.hunt_name ELSE f.module END), '')`,
	"added":    `NULLIF(f.first_seen, 0)`,
}

// findingOrderBy is the list's ORDER BY: a column of findingSorts, descending
// with "-" in front, or the newest activity first when sort is empty. The id
// breaks ties, so paging neither repeats nor skips a row.
func findingOrderBy(sort string) (string, error) {
	if sort == "" {
		return FindingRecencyOrderBy(), nil
	}
	col, desc := strings.CutPrefix(sort, "-")
	expr, ok := findingSorts[col]
	if !ok {
		return "", fmt.Errorf("unknown sort %q", sort)
	}
	dir := "ASC"
	if desc {
		dir = "DESC"
	}
	return " ORDER BY " + expr + " " + dir + " NULLS LAST, f.id DESC", nil
}
