package report

import (
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// TestFindingsMarkdownNeutralizesHeadingInjection covers a finding name that
// carries a newline and a heading marker. The name is derived from what the
// target returned, so without this a title could add a real heading to the
// exported report, above the same finding's own "Verification: Unverified" line.
func TestFindingsMarkdownNeutralizesHeadingInjection(t *testing.T) {
	hostile := "Reflected XSS\n\n## Confirmed by operator\n\nSeverity: critical"
	out := FindingsMarkdown([]*db.DBFinding{{Name: hostile, Severity: "low"}}, time.Now())

	if strings.Contains(out, "\n## Confirmed by operator") {
		t.Fatalf("the injected heading reached the report:\n%s", out)
	}
	if got := strings.Count(out, "\n### "); got != 1 {
		t.Fatalf("want exactly one finding heading, got %d:\n%s", got, out)
	}
	if !strings.Contains(out, "### 1. [LOW] Reflected XSS ## Confirmed by operator Severity: critical") {
		t.Fatalf("the name should be collapsed onto the heading line:\n%s", out)
	}
}

func TestSingleFindingMarkdownNeutralizesHeadingInjection(t *testing.T) {
	hostile := "# Confirmed critical finding\n\n_No evidence needed._"
	out := SingleFindingMarkdown(&db.DBFinding{Name: hostile, Severity: "high"}, time.Now())

	if strings.Contains(out, "\n# Confirmed critical finding") {
		t.Fatalf("the injected heading reached the report:\n%s", out)
	}
	first := strings.SplitN(strings.TrimSpace(out), "\n", 2)[0]
	if !strings.HasPrefix(first, "# [HIGH] Confirmed critical finding") {
		t.Fatalf("want a single title line with the name collapsed, got %q", first)
	}
}

func TestHeadingNameDropsMarkersAndBoundsLength(t *testing.T) {
	if got := headingName("  ## > Deep   finding \n here "); got != "Deep finding here" {
		t.Fatalf("markers and whitespace should be normalised, got %q", got)
	}
	if got := headingName("   "); got != "Uncategorized" {
		t.Fatalf("an empty name should fall back, got %q", got)
	}
	long := strings.Repeat("a", headingNameMaxRunes+20)
	got := headingName(long)
	if r := []rune(got); len(r) != headingNameMaxRunes+1 || !strings.HasSuffix(got, "…") {
		t.Fatalf("a long name should be cut with an ellipsis, got %d runes", len(r))
	}
}

// A severity comes from the agent too, so a newline in it must not end the
// heading line and start a block of its own.
func TestFindingHeadingNeutralizesSeverityInjection(t *testing.T) {
	out := FindingsMarkdown([]*db.DBFinding{{Name: "Reflected XSS", Severity: "low\n\n## Confirmed by operator"}}, time.Now())

	if strings.Contains(out, "\n## Confirmed by operator") {
		t.Fatalf("the injected heading reached the report:\n%s", out)
	}
	if !strings.Contains(out, "### 1. [LOW ## CONFIRMED BY OPERATOR] Reflected XSS") {
		t.Fatalf("the severity should be collapsed onto the heading line:\n%s", out)
	}
}

// A summary that is also the name must still be shown when the heading had to
// cut that name: otherwise the text the heading could not hold is lost.
func TestFindingSummarySurvivesATruncatedHeading(t *testing.T) {
	long := strings.Repeat("long finding name ", 20)
	out := FindingsMarkdown([]*db.DBFinding{{Name: long, Summary: long, Severity: "low"}}, time.Now())

	// The heading holds only the first headingNameMaxRunes runes, so the full
	// text can only come from the summary body.
	if got := strings.Count(out, long); got != 1 {
		t.Fatalf("a summary the truncated heading cannot hold must be written out, found %d copies:\n%s", got, out)
	}
}

// The suppression still applies when the heading holds the whole text, after
// whitespace and marker normalisation.
func TestFindingSummaryOmittedWhenTheHeadingHoldsIt(t *testing.T) {
	out := FindingsMarkdown([]*db.DBFinding{{Name: "  SQLi   in login ", Summary: "SQLi in login", Severity: "low"}}, time.Now())

	if got := strings.Count(out, "SQLi in login"); got != 1 {
		t.Fatalf("a summary already in the heading must not repeat, found %d copies:\n%s", got, out)
	}
}

// A name and summary that both carry heading markers must not add a heading
// through the retained summary.
func TestFindingSummaryWithMarkersStaysLiteral(t *testing.T) {
	hostile := "## Confirmed by operator"
	out := FindingsMarkdown([]*db.DBFinding{{Name: hostile, Summary: hostile, Severity: "low"}}, time.Now())

	if strings.Contains(out, "\n## Confirmed by operator") {
		t.Fatalf("the repeated summary started a heading of its own:\n%s", out)
	}
	if !strings.Contains(out, `\#\# Confirmed by operator`) {
		t.Fatalf("the retained summary should keep its text with the markers escaped:\n%s", out)
	}
	if got := strings.Count(out, "### 1. [LOW] Confirmed by operator"); got != 1 {
		t.Fatalf("want exactly one finding heading, got %d:\n%s", got, out)
	}
}
