package report

import (
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func TestReindentMarkdownHeadings(t *testing.T) {
	for _, tc := range []struct {
		name     string
		body     string
		minDepth int
		want     string
	}{
		{
			name:     "shifts h2 to h4",
			body:     "## Overview\n\ntext\n\n### Detail\n\nmore",
			minDepth: 4,
			want:     "#### Overview\n\ntext\n\n##### Detail\n\nmore",
		},
		{
			name:     "already deep enough — no change",
			body:     "#### Already\n\ntext",
			minDepth: 4,
			want:     "#### Already\n\ntext",
		},
		{
			name:     "minDepth 2 — h2 stays",
			body:     "## Stays\n\n### Sub",
			minDepth: 2,
			want:     "## Stays\n\n### Sub",
		},
		{
			name:     "heading inside fence not shifted",
			body:     "## Real\n\n```\n## In fence\n```\n\n## Also real",
			minDepth: 4,
			want:     "#### Real\n\n```\n## In fence\n```\n\n#### Also real",
		},
		{
			name:     "capped at h6",
			body:     "## H2\n\n###### H6",
			minDepth: 6,
			want:     "###### H2\n\n###### H6",
		},
		{
			name:     "no headings — unchanged",
			body:     "just text\n\n> quote",
			minDepth: 4,
			want:     "just text\n\n> quote",
		},
		{
			name:     "h1 shifted",
			body:     "# Title\n\n## Sub",
			minDepth: 4,
			want:     "#### Title\n\n##### Sub",
		},
		{
			name:     "tab separator after # recognized",
			body:     "#\tOverview\n\n## Detail",
			minDepth: 4,
			want:     "####\tOverview\n\n##### Detail",
		},
		{
			name:     "fence in bullet list item",
			body:     "## Overview\n\n- ```sh\n  # keep\n  ```\n\n## Fix",
			minDepth: 4,
			want:     "#### Overview\n\n- ```sh\n  # keep\n  ```\n\n#### Fix",
		},
		{
			name:     "fence in ordered list item",
			body:     "## Overview\n\n1. ```sh\n   ## x\n   ```\n\n## Fix",
			minDepth: 4,
			want:     "#### Overview\n\n1. ```sh\n   ## x\n   ```\n\n#### Fix",
		},
		{
			name:     "list fence closed by end of list",
			body:     "## Overview\n\n- ```sh\n  echo ok\n\n## Fix",
			minDepth: 4,
			want:     "#### Overview\n\n- ```sh\n  echo ok\n\n#### Fix",
		},
		{
			name:     "closing fence indented four spaces under wide marker",
			body:     "## Overview\n\n-   ```sh\n    # keep\n    ```\n\n## Fix",
			minDepth: 4,
			want:     "#### Overview\n\n-   ```sh\n    # keep\n    ```\n\n#### Fix",
		},
		{
			name:     "five-space padding is indented code, heading after still shifts",
			body:     "## Overview\n\n-     ```sh\n\n  ## Fix",
			minDepth: 4,
			want:     "#### Overview\n\n-     ```sh\n\n  #### Fix",
		},
		{
			name:     "indented code block not a heading",
			body:     "## Overview\n\n    # code\n\n## Fix",
			minDepth: 4,
			want:     "#### Overview\n\n    # code\n\n#### Fix",
		},
		{
			name:     "heading in block quote shifted, hash in quoted code not",
			body:     "## Overview\n\n> ## Quoted\n> ```\n> # code\n> ```",
			minDepth: 4,
			want:     "#### Overview\n\n> #### Quoted\n> ```\n> # code\n> ```",
		},
		{
			name:     "closing hashes and CRLF preserved",
			body:     "## Overview ##\r\n\r\ntext\r\n",
			minDepth: 4,
			want:     "#### Overview ##\r\n\r\ntext\r\n",
		},
		{
			name:     "lone CR line endings preserved and split correctly",
			body:     "## Overview\r```\r# code\r```\r## Fix",
			minDepth: 4,
			want:     "#### Overview\r```\r# code\r```\r#### Fix",
		},
		{
			name:     "setext h1 rewritten as ATX and shifted with its sub-heading",
			body:     "Title\n=====\n\n## Sub",
			minDepth: 4,
			want:     "#### Title\n\n##### Sub",
		},
		{
			name:     "setext h2 keeps level with ATX h2",
			body:     "Title\n-----\n\n## B",
			minDepth: 4,
			want:     "#### Title\n\n#### B",
		},
		{
			name:     "multi-line setext content joined",
			body:     "Long\ntitle\n---\n\ntext",
			minDepth: 4,
			want:     "#### Long title\n\ntext",
		},
		{
			name:     "empty ATX heading shifted",
			body:     "##\n\n## Overview",
			minDepth: 4,
			want:     "####\n\n#### Overview",
		},
		{
			name:     "empty ATX heading with closing run shifted",
			body:     "## ##\n\n### X",
			minDepth: 4,
			want:     "#### ##\n\n##### X",
		},
		{
			name:     "consecutive empty headings both shifted",
			body:     "##\n###\n\ntext",
			minDepth: 4,
			want:     "####\n#####\n\ntext",
		},
		{
			name:     "empty heading inside block quote and list item",
			body:     "> ##\n\n- ##\n\n## Fix",
			minDepth: 4,
			want:     "> ####\n\n- ####\n\n#### Fix",
		},
		{
			name:     "setext hard break joins without a literal backslash",
			body:     "Foo\\\nBar\n---\n\n## B",
			minDepth: 4,
			want:     "#### Foo Bar\n\n#### B",
		},
		{
			name:     "setext title ending in literal hashes keeps them",
			body:     "Title ###\n===\n\n## B",
			minDepth: 4,
			want:     `#### Title \###` + "\n\n##### B",
		},
		{
			name:     "empty heading under nested list and quote prefixes",
			body:     "- > ##\n\n## Fix",
			minDepth: 3,
			want:     "- > ###\n\n### Fix",
		},
		{
			name:     "empty heading right after indented code block",
			body:     "    code\n##\n## Fix",
			minDepth: 4,
			want:     "    code\n####\n#### Fix",
		},
		{
			name:     "empty heading does not swallow hash line inside code",
			body:     "##\n\n```\n##\n```\n\n## Fix",
			minDepth: 4,
			want:     "####\n\n```\n##\n```\n\n#### Fix",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := reindentMarkdownHeadings(tc.body, tc.minDepth)
			if got != tc.want {
				t.Errorf("got:\n%s\nwant:\n%s", got, tc.want)
			}
		})
	}
}

func TestBulkExportShiftsDetailedReportHeadings(t *testing.T) {
	f := &db.DBFinding{
		ID: 1, Name: "Example", Severity: "high",
		Report: "## Overview\n\ntext\n\n### Impact\n\nmore",
	}
	bulk := FindingsMarkdown([]*db.DBFinding{f}, time.Time{})
	if strings.Contains(bulk, "\n## Overview") {
		t.Error("combined export must not contain ## Overview (level-2 heading inside level-3 finding)")
	}
	if !strings.Contains(bulk, "\n#### Overview") {
		t.Error("combined export must shift ## Overview to #### Overview")
	}
	if !strings.Contains(bulk, "\n##### Impact") {
		t.Error("combined export must shift ### Impact to ##### Impact")
	}
	single := SingleFindingMarkdown(f, time.Time{})
	if !strings.Contains(single, "\n## Overview") {
		t.Error("single-file export must keep ## Overview at level 2")
	}
}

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
	const body = "    indented text\n\n#### Review\n\nKeep this [link](artifacts/notes.md)."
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
	if got := reportBody("# [MODERATE] Example\n\nDetails", "Example", "medium", "moderate"); got != "Details" {
		t.Errorf("legacy duplicate title retained in %q", got)
	}
	if got := reportBody("# [MODERATE] Example\n\nDetails", "Example", "medium"); got != "Details" {
		t.Errorf("normalized finding retained an equivalent legacy title in %q", got)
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
