package cvss

import (
	"strings"
	"testing"
)

// Scores are the published values from the FIRST CVSS v3.1 Examples
// document (https://www.first.org/cvss/v3.1/examples), plus the two
// boundary vectors from the specification's qualitative rating table.
func TestScoreFIRSTExamples(t *testing.T) {
	cases := []struct {
		name   string
		vector string
		score  float64
		rating string
	}{
		{"scope changed maximum", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0, "critical"},
		{"Shellshock CVE-2014-6271", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8, "critical"},
		{"VMware guest escape CVE-2012-1516", "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H", 9.9, "critical"},
		{"Apple iWork CVE-2015-1098", "CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H", 7.8, "high"},
		{"Heartbleed CVE-2014-0160", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 7.5, "high"},
		{"Cisco IOS CVE-2012-0384", "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H", 7.2, "high"},
		{"Kaminsky CVE-2008-1447", "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:C/C:N/I:H/A:N", 6.8, "medium"},
		{"MySQL CVE-2013-0375", "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:L/A:N", 6.4, "medium"},
		{"Tomcat CVE-2009-0783", "CVSS:3.1/AV:L/AC:L/PR:H/UI:N/S:U/C:L/I:L/A:L", 4.2, "medium"},
		{"POODLE CVE-2014-3566", "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N", 3.1, "low"},
		{"no impact scope unchanged", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0, "none"},
		{"no impact scope changed", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:N/I:N/A:N", 0.0, "none"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			v, err := Parse(tc.vector)
			if err != nil {
				t.Fatalf("Parse(%q): %v", tc.vector, err)
			}
			if got := v.Score(); got != tc.score {
				t.Errorf("Score(%q) = %v, want %v", tc.vector, got, tc.score)
			}
			if got := v.Rating(); got != tc.rating {
				t.Errorf("Rating(%q) = %q, want %q", tc.vector, got, tc.rating)
			}
			if got := v.String(); got != tc.vector {
				t.Errorf("String() = %q, want canonical %q", got, tc.vector)
			}
		})
	}
}

// FIRST Appendix A: Roundup must not push a value that is already exact at
// one decimal to the next tenth, and must push anything above it up.
func TestRoundUp(t *testing.T) {
	cases := []struct{ in, want float64 }{
		{0, 0},
		{4.0, 4.0},
		{4.02, 4.1},
		{4.001, 4.1},
		{9.76, 9.8},
		{10, 10},
		// 0.1+0.2 style drift just above an exact tenth at the fifth
		// decimal stays on that tenth.
		{6.300000000000001, 6.3},
	}
	for _, tc := range cases {
		if got := roundUp(tc.in); got != tc.want {
			t.Errorf("roundUp(%v) = %v, want %v", tc.in, got, tc.want)
		}
	}
}

func TestParseCanonicalizesOrderAndWhitespace(t *testing.T) {
	got, err := Canonical("  CVSS:3.1/S:C/A:H/I:H/C:H/UI:N/PR:N/AC:L/AV:N  ")
	if err != nil {
		t.Fatal(err)
	}
	want := "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"
	if got != want {
		t.Errorf("Canonical = %q, want %q", got, want)
	}
}

func TestParseRejectsInvalidVectors(t *testing.T) {
	cases := []struct {
		vector string
		wantIn string
	}{
		{"", "must start with"},
		{"AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "must start with"},
		{"CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "must start with"},
		{"CVSS:4.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "must start with"},
		{"cvss:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "must start with"},
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H", "missing base metric A"},
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:F", "unknown metric \"E\""},
		{"CVSS:3.1/AV:N/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "more than once"},
		{"CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "metric AV has invalid value \"X\""},
		{"CVSS:3.1/AV:n/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "invalid value \"n\""},
		{"CVSS:3.1/AV:NN/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "invalid value \"NN\""},
		{"CVSS:3.1/AVN/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "malformed metric"},
		{"CVSS:3.1/AV:/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "malformed metric"},
		{"CVSS:3.1/AV:N//AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "malformed metric"},
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/", "malformed metric"},
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H score 9.8", "invalid value"},
	}
	for _, tc := range cases {
		_, err := Parse(tc.vector)
		if err == nil {
			t.Errorf("Parse(%q) succeeded, want error containing %q", tc.vector, tc.wantIn)
			continue
		}
		if !strings.Contains(err.Error(), tc.wantIn) {
			t.Errorf("Parse(%q) error = %q, want it to contain %q", tc.vector, err, tc.wantIn)
		}
	}
}

func TestRatingForScoreBoundaries(t *testing.T) {
	cases := []struct {
		score float64
		want  string
	}{
		{0, "none"}, {0.1, "low"}, {3.9, "low"}, {4.0, "medium"},
		{6.9, "medium"}, {7.0, "high"}, {8.9, "high"}, {9.0, "critical"}, {10, "critical"},
	}
	for _, tc := range cases {
		if got := RatingForScore(tc.score); got != tc.want {
			t.Errorf("RatingForScore(%v) = %q, want %q", tc.score, got, tc.want)
		}
	}
}
