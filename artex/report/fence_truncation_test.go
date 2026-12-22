package report

import (
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// CommonMark 4.5 requires a closing fence of the same character and at least
// the opening length. Shorter runs and runs followed by text are code content.
// Exercise the actual capped task-report path, including a following finding.
// https://spec.commonmark.org/0.31.2/#fenced-code-blocks
func TestTaskReportTruncationPreservesFenceDelimiters(t *testing.T) {
	for _, tc := range []struct {
		name   string
		prefix string
		closer string
	}{
		{"long backticks containing a shorter run", "````text\n```\n", "````"},
		{"five backticks", "`````text\n", "`````"},
		{"windows line endings", "````text\r\n```\r\n", "````"},
		{"carriage-return line endings", "````text\r```\r", "````"},
		{"tilde fence", "~~~text\n", "~~~"},
		{"other fence type inside tildes", "~~~~text\n```\n", "~~~~"},
		{"backtick run followed by text is not a close", "```text\n```still code\n", "```"},
		{"four-space closing run is code content", "````text\n    ````\n", "````"},
		{"closed long fence containing shorter run", "````text\n```\n````\n", ""},
		{"longer closing fence", "````text\ncode\n````` \t\n", ""},
		{"four-space indented run is not an opener", "    ```text\n", ""},
		{"tab-indented run is not an opener", "\t```text\n", ""},
		{"backtick in opening info is not a fence", "```not`a-fence\n", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := "#### Evidence\n\n" + tc.prefix + strings.Repeat("captured payload\n", reportMaxReportBytes)
			md := Markdown(Input{
				Title:    "fence truncation",
				Findings: []*db.Node{reportNode(1, "high", "first finding"), reportNode(2, "low", "later finding")},
				Quality: map[int64]db.FindingQuality{
					1: {FindingMeta: db.FindingMeta{ID: 1}, Report: body},
				},
			})
			detail := strings.Index(md, "**Detailed report:**")
			note := strings.Index(md, "_Detailed report truncated at 8 KiB")
			if detail < 0 || note < detail {
				t.Fatalf("missing capped report or truncation notice:\n%s", md)
			}
			want := "**Detailed report:**\n\n" + strings.TrimSpace(body[:reportMaxReportBytes])
			if tc.closer != "" {
				want += "\n" + tc.closer
			}
			want += "\n\n"
			if md[detail:note] != want {
				t.Errorf("truncated report did not preserve its fence: want appended delimiter %q", tc.closer)
			}
			if !strings.Contains(md[note:], "### 2. [LOW] later finding") {
				t.Fatal("following finding was lost")
			}
		})
	}
}
