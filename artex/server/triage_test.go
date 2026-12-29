package server

import "testing"

func TestParseTriageMinConfidence(t *testing.T) {
	t.Parallel()
	cases := []struct {
		raw    string
		want   float64
		wantOK bool
	}{
		{"0", 0, true},
		{" 0.75 ", 0.75, true},
		{"1", 1, true},
		{"NaN", 0, false},
		{"Inf", 0, false},
		{"-Inf", 0, false},
		{"-0.1", 0, false},
		{"1.5", 0, false},
		{"abc", 0, false},
	}
	for _, tc := range cases {
		got, ok := parseTriageMinConfidence(tc.raw)
		if ok != tc.wantOK || got != tc.want {
			t.Errorf("parseTriageMinConfidence(%q) = (%v, %v), want (%v, %v)", tc.raw, got, ok, tc.want, tc.wantOK)
		}
	}
}
