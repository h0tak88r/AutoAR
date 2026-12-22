package report

import (
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func TestTaskSummarySeparatesSeverityTriageAndVerification(t *testing.T) {
	in := Input{
		Findings: []*db.Node{
			reportNode(1, "critical", "excluded"),
			reportNode(2, "high", "first"),
			reportNode(3, "", "second"),
			reportNode(4, "low", "third"),
		},
		Quality: map[int64]db.FindingQuality{
			1: {FindingMeta: db.FindingMeta{Status: db.FindingIgnored}, VerificationStatus: db.VerificationVerified},
			2: {FindingMeta: db.FindingMeta{Status: db.FindingFixed}, VerificationStatus: db.VerificationBlocked},
			3: {VerificationStatus: db.VerificationVerified},
		},
	}
	md := Markdown(in)
	for _, want := range []string{
		"| Critical | 0 |", "| High | 1 |", "| Low | 1 |", "| Other / unrated | 1 |",
		"**Verification**: Blocked 1 · No record 1 · Verified 1",
		"- **Status**: fixed", "[UNRATED] second",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("missing %q in task report:\n%s", want, md)
		}
	}
	in.Quality = nil
	if md := Markdown(in); !strings.Contains(md, "**Verification**: Lookup failed 4") {
		t.Errorf("lookup failure became a verification decision:\n%s", md)
	}
}

func TestFindingExportsPutAssessmentBeforeEvidenceAndFlagStaleBody(t *testing.T) {
	const body = "    indented text\n\n## Review\n\nKeep this [link](artifacts/notes.md)."
	f := &db.DBFinding{
		ID: 22, Name: "Example", Severity: "high", Status: db.FindingIgnored,
		Summary: "Brief summary", ConfidenceRationale: "Recorded rationale", Evidence: "  sample  ",
		Report: "# Example\r\n\r\n" + body, EvidenceVersion: 3, ReportEvidenceVersion: 2,
		TrafficBindings: []db.FindingTrafficBinding{{ID: 8, Role: "proof"}},
	}
	now := time.Unix(1, 0)
	single, bulk := SingleFindingMarkdown(f, now), FindingsMarkdown([]*db.DBFinding{f}, now)
	for label, md := range map[string]string{"single": single, "bulk": bulk} {
		if strings.Count(md, "Example") != 1 || strings.Contains(md, "no bound traffic evidence") {
			t.Errorf("%s: duplicate title or inconsistent evidence count:\n%s", label, md)
		}
		tail := md
		for _, want := range []string{
			"[HIGH] Example", "Brief summary", "- **Status**: ignored", "Verification and confidence",
			"Recorded rationale", "  sample  ", "Related Traffic Evidence", "bindings: 1",
			"The evidence has changed", body,
		} {
			var ok bool
			_, tail, ok = strings.Cut(tail, want)
			if !ok {
				t.Fatalf("%s: missing or out of order %q:\n%s", label, want, md)
			}
		}
	}
	for _, link := range []string{"evidence/22/8/request.http", "evidence/22/8/response.http"} {
		if !strings.Contains(single, link) || strings.Contains(bulk, link) {
			t.Errorf("expected %q only in the ZIP document", link)
		}
	}
	if !strings.Contains(bulk, "\n#### Related Traffic Evidence") || !strings.Contains(bulk, "**Verification**: Unverified 1") {
		t.Errorf("unexpected summary or hierarchy in combined export:\n%s", bulk)
	}
}

func TestReportBodyFoldsOnlyExactOpeningTitle(t *testing.T) {
	for _, original := range []string{
		"# Distinct title\n\nDetails", "## Example\n\nDetails",
		"    # Example\n\nDetails", "~~~\n# Example\n~~~",
	} {
		if got := reportBody(original, "Example", "medium"); got != original {
			t.Errorf("changed %q to %q", original, got)
		}
	}
	if got := reportBody("# [MEDIUM] Example\n\nDetails", "Example", "medium"); got != "Details" {
		t.Errorf("duplicate title retained in %q", got)
	}
}

func TestStandaloneFindingDerivedNameAndMissingSummary(t *testing.T) {
	f := &db.DBFinding{Name: "Original text", Summary: "Original text"}
	md := SingleFindingMarkdown(f, time.Time{})
	if strings.Count(md, f.Name) != 1 || strings.Contains(md, "## Summary") {
		t.Errorf("summary already present in title:\n%s", md)
	}
	f.Summary = ""
	md = SingleFindingMarkdown(f, time.Time{})
	if !strings.Contains(md, "_No summary provided._") || strings.Contains(md, "0001-01-01") {
		t.Errorf("missing data not shown as such:\n%s", md)
	}
}
