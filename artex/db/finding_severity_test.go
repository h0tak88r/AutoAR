package db

import "testing"

func TestNormalizeSeverity(t *testing.T) {
	t.Parallel()
	for input, want := range map[string]string{
		"CRITICAL":      SeverityCritical,
		" High ":        SeverityHigh,
		"Moderate":      SeverityMedium,
		"medium":        SeverityMedium,
		"informational": "informational",
		"Unrated":       "unrated",
		"":              "",
	} {
		if got := NormalizeSeverity(input); got != want {
			t.Errorf("NormalizeSeverity(%q) = %q, want %q", input, got, want)
		}
	}
}
