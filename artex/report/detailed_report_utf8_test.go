package report

import (
	"strings"
	"testing"
	"unicode/utf8"
)

// TestDetailedReportKeepsTextAfterInvalidByte pins the truncation of a report
// body that carries invalid UTF-8 of its own (a pasted tool output, a decoded
// attachment). Backing off until the whole cut is valid walks to the first
// invalid byte and silently drops everything after it, so a 9 KiB body renders
// as a few hundred bytes and the truncation note claims the 8 KiB limit was
// reached.
func TestDetailedReportKeepsTextAfterInvalidByte(t *testing.T) {
	body := strings.Repeat("A", 100) + "\xff" + strings.Repeat("B", 9000)
	got := detailedReport(body, "**Report**")
	if !utf8.ValidString(got) {
		t.Fatalf("rendered report is not valid UTF-8")
	}
	// The body is over the limit, so the render keeps about limit bytes: the
	// invalid byte becomes U+FFFD instead of ending the document.
	if n := len(got); n < reportMaxReportBytes-16 {
		t.Fatalf("rendered %d bytes from a %d byte body: text after the invalid byte was dropped", n, len(body))
	}
	if !strings.Contains(got, strings.Repeat("B", 1000)) {
		t.Fatalf("rendered report lost the text that follows the invalid byte")
	}
}

// TestDetailedReportCutNeverSplitsARune keeps the truncation boundary safe when
// the limit lands inside a multi-byte character.
func TestDetailedReportCutNeverSplitsARune(t *testing.T) {
	body := strings.Repeat("日", reportMaxReportBytes) // 3 bytes per rune
	for _, limit := range []int{4, 5, 6, 7, 1000, 1001, 1002, reportMaxReportBytes} {
		got := detailedReportLimit(body, "**Report**", limit)
		if !utf8.ValidString(got) {
			t.Fatalf("limit %d: rendered report is not valid UTF-8", limit)
		}
		if !strings.HasSuffix(got, "_Detailed report truncated at 0 KiB; read the full text from the finding record._\n\n") &&
			limit < reportMaxReportBytes {
			t.Fatalf("limit %d: truncation note missing", limit)
		}
	}
}

// TestDetailedReportAllInvalidBytes keeps a body that is nothing but invalid
// bytes bounded: a run of invalid bytes collapses to one replacement character
// per run, so the document is short, valid and carries no truncation note.
func TestDetailedReportAllInvalidBytes(t *testing.T) {
	body := strings.Repeat("\xff", reportMaxReportBytes*2)
	got := detailedReport(body, "**Report**")
	if !utf8.ValidString(got) {
		t.Fatalf("rendered report is not valid UTF-8")
	}
	if len(got) > reportMaxReportBytes+512 {
		t.Fatalf("rendered %d bytes, past the %d byte limit", len(got), reportMaxReportBytes)
	}
	if strings.Contains(got, "truncated at") {
		t.Fatalf("nothing was cut, so the document must not claim truncation: %q", got)
	}
	if !strings.Contains(got, "\uFFFD") {
		t.Fatalf("the invalid run was dropped instead of replaced: %q", got)
	}
}

// TestDetailedReportUntouchedInputs pins the paths that must not change: an
// empty or whitespace-only body renders nothing, and a body under the limit is
// returned whole.
func TestDetailedReportUntouchedInputs(t *testing.T) {
	for _, body := range []string{"", " ", "\n\n", "\t\r\n "} {
		if got := detailedReport(body, "**Report**"); got != "" {
			t.Fatalf("detailedReport(%q) = %q, want empty", body, got)
		}
	}
	short := "## Overview\n\nplain \u00e9 text"
	if got, want := detailedReport(short, "**Report**"), "**Report**\n\n"+short+"\n\n"; got != want {
		t.Fatalf("detailedReport(short) = %q, want %q", got, want)
	}
}

// TestDetailedReportStillTruncatesAnOverlongBody pins the case a reviewer tries
// first: a body that really is past the limit still stops at the limit and
// says so, whatever bytes it carries.
func TestDetailedReportStillTruncatesAnOverlongBody(t *testing.T) {
	body := strings.Repeat("valid text ", 2000) // ~22 KiB
	got := detailedReport(body, "**Report**")
	if len(got) > reportMaxReportBytes+256 {
		t.Fatalf("rendered %d bytes, past the %d byte limit", len(got), reportMaxReportBytes)
	}
	if !strings.Contains(got, "truncated at 8 KiB") {
		t.Fatalf("truncation note missing: %q", got[len(got)-160:])
	}
}

// TestDetailedReportUnderLimitKeepsInvalidBytesAsReplacement pins the other
// half: a body inside the limit is not shortened because of an invalid byte,
// and it carries no truncation note.
func TestDetailedReportUnderLimitKeepsInvalidBytesAsReplacement(t *testing.T) {
	body := "before \xff after " + strings.Repeat("tail ", 200)
	got := detailedReport(body, "**Report**")
	if !utf8.ValidString(got) {
		t.Fatalf("rendered report is not valid UTF-8")
	}
	if strings.Contains(got, "truncated at") {
		t.Fatalf("a body inside the limit must not claim truncation: %q", got)
	}
	if !strings.Contains(got, "\uFFFD after ") || !strings.Contains(got, strings.Repeat("tail ", 200)) {
		t.Fatalf("body was shortened or the invalid byte was not replaced: %q", got)
	}
}
