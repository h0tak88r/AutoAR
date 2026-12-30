package cloudgraph

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestLimitsDefaults(t *testing.T) {
	got := Limits{Depth: 7, RecordBytes: -1}.withDefaults()
	want := Limits{256 << 20, 32 << 20, 32 << 20, 1_000_000, 7, 200_000, 64 << 20, 3_000_000, 1_000_000_000}
	if got != want {
		t.Errorf("got %+v", got)
	}
}

func TestAnswers(t *testing.T) {
	for _, tc := range []struct{ got, want answer }{
		{all(), yes}, {all(yes, unknown), unknown}, {all(unknown, no, yes), no},
		{yes.not(), no}, {no.not(), yes}, {unknown.not(), unknown}, {answerOf(true), yes}, {answerOf(false), no},
	} {
		if tc.got != tc.want {
			t.Errorf("got %d, want %d", tc.got, tc.want)
		}
	}
}

func TestLike(t *testing.T) {
	for _, tc := range []struct {
		pattern, s string
		want       bool
	}{
		{"", "", true}, {"", "a", false}, {"*", "", true}, {"**", "abc", true}, {"?", "", false}, {"?", "a", true},
		{"a", "a", true}, {"a", "A", false}, {"a", "ab", false}, {"ab", "a", false}, {"a*", "a", true}, {"*b", "ab", true},
		{"*ab", "aab", true}, {"a*c?e", "abcbcde", true}, {"a*c?e", "abcbce", false}, {"iam:*Policy*", "iam:PutRolePolicy", true},
		{"a**?", "a", false}, {"*", "a*b", true}, {"a?b", "a*b", true},
	} {
		if got, _ := like(tc.pattern, tc.s); got != tc.want {
			t.Errorf("%q with %q: %v", tc.pattern, tc.s, got)
		}
	}
	// The steps have to say what a pattern really needed.
	if ok, steps := like("*"+strings.Repeat("a", 500)+"b", strings.Repeat("a", 1000)); ok || steps < 200_000 {
		t.Errorf("%v after %d steps", ok, steps)
	}
}

func TestClean(t *testing.T) {
	for in, want := range map[string]string{
		"": "", " a\r\nb\t": "a  b", "a\x00\x1b[1mb": "a[1mb", "a\xffb": "ab", "a\xe2\x80\xaeb\xe2\x80\x8b": "ab",
		"a\xe2\x80\xa8b": "a b", strings.Repeat("x", 20): strings.Repeat("x", 20), strings.Repeat("x", 21): strings.Repeat("x", 17) + "...",
		strings.Repeat("\xc3\xa9", 11): strings.Repeat("\xc3\xa9", 8) + "...",
	} {
		if got := clean(in, 20); got != want {
			t.Errorf("%q: %q", in, got)
		}
	}
	for n := range 12 { // wherever the text is cut
		got := clean(strings.Repeat("x", n)+strings.Repeat("\xf0\x9f\x9a\xa2", 1000), 20)
		if len(got) > 20 || !utf8.ValidString(got) || clean(got, 20) != got {
			t.Errorf("%d: %q", n, got)
		}
	}
}
