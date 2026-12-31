package notify

import (
	"strings"
	"testing"
	"unicode/utf8"
)

// TestTruncateHTMLBacksOffChainedFragments covers a cut that leaves one
// fragment behind another. The backoff removed only the fragment at the new end,
// so cutting "&0&1;" to four characters removed the trailing "&1" and returned
// "&0…": a dangling entity prefix, which is exactly what a parser that only
// recognizes entities rejects, losing the whole message.
func TestTruncateHTMLBacksOffChainedFragments(t *testing.T) {
	t.Parallel()
	cases := []struct {
		in   string
		max  int
		want string
	}{
		{"&0&1;", 4, "…"},
		{"&0&1;xxxx", 5, "…"},
		{"a&0&b;c", 5, "a…"},
		{"a&0&b;c", 6, "a…"},
		{"plain text here", 8, "plain t…"},
	}
	for _, tc := range cases {
		got := TruncateHTML(tc.in, tc.max)
		if got != tc.want {
			t.Fatalf("TruncateHTML(%q, %d) = %q, want %q", tc.in, tc.max, got, tc.want)
		}
		if utf8.RuneCountInString(got) > tc.max {
			t.Fatalf("TruncateHTML(%q, %d) = %q exceeds the budget", tc.in, tc.max, got)
		}
		if amp := strings.LastIndex(got, "&"); amp >= 0 && !strings.Contains(got[amp:], ";") {
			t.Fatalf("TruncateHTML(%q, %d) = %q leaves a dangling entity", tc.in, tc.max, got)
		}
	}
}

// TestTruncateHTMLBacksOffChainedTags is the same rule for a cut that exposes an
// earlier unclosed tag.
func TestTruncateHTMLBacksOffChainedTags(t *testing.T) {
	t.Parallel()
	cases := []struct {
		in   string
		max  int
		want string
	}{
		{"<b<a href=x>y", 6, "…"},
		{"ok <b>fine</b> <i", 14, "ok <b>fine…"},
	}
	for _, tc := range cases {
		got := TruncateHTML(tc.in, tc.max)
		if got != tc.want {
			t.Fatalf("TruncateHTML(%q, %d) = %q, want %q", tc.in, tc.max, got, tc.want)
		}
		if lt := strings.LastIndex(got, "<"); lt >= 0 && !strings.Contains(got[lt:], ">") {
			t.Fatalf("TruncateHTML(%q, %d) = %q leaves a partial tag", tc.in, tc.max, got)
		}
	}
}
