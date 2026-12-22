package report

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// RecordFindingTx accepts the model's severity as free text. The export already
// preserves informational findings and sorts them after low; its summary must
// account for them too, rather than reporting fewer findings than its details.
func TestFindingsMarkdownSeveritySummaryAccountsForEveryFinding(t *testing.T) {
	findings := []*db.DBFinding{
		{ID: 1, Name: "critical finding", Severity: "critical"},
		{ID: 2, Name: "legacy high finding", Severity: " High "},
		{ID: 3, Name: "medium finding", Severity: "medium"},
		{ID: 4, Name: "low finding", Severity: "low"},
		{ID: 5, Name: "informational finding", Severity: "informational"},
		{ID: 6, Name: "unrated finding"},
	}
	md := FindingsMarkdown(findings, time.Unix(0, 0))
	for _, row := range []string{
		"- **Total findings**: 6",
		"| Critical | 1 |", "| High | 1 |", "| Medium | 1 |", "| Low | 1 |",
		"| Other / unrated | 2 |",
	} {
		if !strings.Contains(md, row) {
			t.Errorf("summary is missing %q:\n%s", row, md)
		}
	}
	for _, f := range findings {
		if !strings.Contains(md, f.Name) {
			t.Errorf("finding %d disappeared from the export", f.ID)
		}
	}
}

func TestFindingsMarkdownKnownSeveritySummaryKeepsExistingRows(t *testing.T) {
	findings := []*db.DBFinding{}
	for i, severity := range []string{"critical", "high", "medium", "low"} {
		findings = append(findings, &db.DBFinding{ID: int64(i + 1), Name: severity, Severity: severity})
	}
	for _, fs := range [][]*db.DBFinding{findings, nil} {
		md := FindingsMarkdown(fs, time.Unix(0, 0))
		if strings.Contains(md, "| Other / unrated |") {
			t.Fatalf("ordinary %d-finding export gained an empty severity row:\n%s", len(fs), md)
		}
		for _, severity := range []string{"Critical", "High", "Medium", "Low"} {
			count := 0
			if len(fs) != 0 {
				count = 1
			}
			if !strings.Contains(md, fmt.Sprintf("| %s | %d |", severity, count)) {
				t.Errorf("known-severity summary row changed for %s", severity)
			}
		}
	}
}
