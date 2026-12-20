package api

import "testing"

func TestMapCantinaStatus(t *testing.T) {
	cases := map[string]string{
		"new":          "submitted",
		"in_review":    "submitted",
		"disputed":     "submitted",
		"confirmed":    "resolved",
		"acknowledged": "resolved",
		"fixed":        "resolved",
		"duplicate":    "dup",
		"rejected":     "rejected",
		"spam":         "rejected",
		"withdrawn":    "rejected",
		"CONFIRMED":    "resolved",  // case-insensitive
		" new ":        "submitted", // trimmed
		"something":    "submitted", // unknown → submitted, never dropped
	}
	for in, want := range cases {
		if got := mapCantinaStatus(in); got != want {
			t.Errorf("mapCantinaStatus(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestParseCantinaReward(t *testing.T) {
	cases := map[string]float64{
		"":          0,
		"1500":      1500,
		"1,500":     1500,
		"$2,000.50": 2000.50,
		"1.5 ETH":   1.5,
		"500 USDC":  500,
		"USDC 750":  750,
		"n/a":       0, // no number → 0, raw kept by caller
		"pending":   0,
	}
	for in, want := range cases {
		if got := parseCantinaReward(in); got != want {
			t.Errorf("parseCantinaReward(%q) = %v, want %v", in, got, want)
		}
	}
}
