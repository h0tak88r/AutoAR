package agent

import (
	"strings"
	"testing"
)

func TestAddOneIntentRejectsOversizedSummary(t *testing.T) {
	t.Parallel()
	ts := NewToolSet(nil, "planner")
	oversized := strings.Repeat("a", defaultMaxIntentSummaryRunes+1)
	id, err := ts.addOneIntent(intentItem{Summary: oversized})
	if err == nil || id != 0 {
		t.Fatalf("addOneIntent(len=%d) = (%d, %v), want error", len(oversized), id, err)
	}
	if !strings.Contains(err.Error(), "too long") {
		t.Fatalf("unexpected error: %v", err)
	}
	// Exactly at the limit must pass summary length validation (fails later only on nil ts panic? Check via non-nil or helper).
	if err := validateIntentSummary(strings.Repeat("a", defaultMaxIntentSummaryRunes), false); err != nil {
		t.Fatalf("summary at limit rejected: %v", err)
	}
}

func TestAddOneIntentRejectsDisabledCoverageTools(t *testing.T) {
	t.Parallel()
	ts := NewToolSet(nil, "planner")
	ts.SetCoverageEnabled(false)
	for _, s := range []string{
		"Call list_untested_assets to enumerate gaps.",
		"Use record_coverage after probing /api/v1.",
	} {
		id, err := ts.addOneIntent(intentItem{Summary: s})
		if err == nil || id != 0 {
			t.Fatalf("addOneIntent(%q) = (%d, %v), want error", s, id, err)
		}
		if !strings.Contains(err.Error(), "disabled") {
			t.Fatalf("unexpected error for %q: %v", s, err)
		}
	}
	if err := validateIntentSummary("Call list_untested_assets to enumerate gaps.", true); err != nil {
		t.Fatalf("enabled coverage unexpectedly rejected: %v", err)
	}
	if err := validateIntentSummary("Probe /api/v1/list_untested_assets_docs for auth checks.", false); err != nil {
		t.Fatalf("substring inside path unexpectedly rejected: %v", err)
	}
}

func TestValidateIntentSummaryCapsWhitespacePaddedInput(t *testing.T) {
	t.Parallel()
	padded := strings.Repeat(" ", defaultMaxIntentSummaryRunes) + "Probe /api/v1."
	if err := validateIntentSummary(padded, true); err == nil {
		t.Fatalf("expected whitespace-padded %d-rune summary to be rejected", len(padded))
	}
}
