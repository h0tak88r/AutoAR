package db

import "testing"

// A blocked test must say what it waits on, the reason is normalized, a later
// result clears it, and the per-program stats count blocked tests by reason.
func TestCoverageBlockedNeedsAReason(t *testing.T) {
	huntStoreSQLite(t)
	base := HuntCoverage{Host: "app.example.com", Class: "idor", Result: CoverageBlocked, Program: "acme", Platform: "h1", Source: "test"}

	if _, _, err := RecordHuntCoverage(base); err == nil {
		t.Fatal("a blocked test with no reason was accepted")
	}
	bad := base
	bad.Reason = "because"
	if _, _, err := RecordHuntCoverage(bad); err == nil {
		t.Fatal("an unknown reason was accepted")
	}
	for in, want := range map[string]string{"2FA": "mfa", "2nd-account": "second-account", "rate-limit": "waf", "kyc": "payment", "Account": "account"} {
		if got := NormalizeBlockReason(in); got != want {
			t.Errorf("NormalizeBlockReason(%q) = %q, want %q", in, got, want)
		}
	}

	ok := base
	ok.Reason = "2fa"
	row, _, err := RecordHuntCoverage(ok)
	if err != nil || row.Reason != "mfa" {
		t.Fatalf("blocked with a reason: %+v %v", row, err)
	}
	other := base
	other.Host, other.Reason = "api.example.com", "second-account"
	if _, _, err := RecordHuntCoverage(other); err != nil {
		t.Fatal(err)
	}
	stats, err := CoveragePrograms()
	if err != nil || len(stats) != 1 {
		t.Fatalf("programs: %+v %v", stats, err)
	}
	if b := stats[0].Blocked; b["mfa"] != 1 || b["second-account"] != 1 || len(b) != 2 {
		t.Fatalf("blocked by reason: %+v", b)
	}

	clean := base
	clean.Result, clean.Reason = CoverageClean, "waf"
	row, _, err = RecordHuntCoverage(clean)
	if err != nil || row.Result != CoverageClean || row.Reason != "" {
		t.Fatalf("a clean result must clear the reason: %+v %v", row, err)
	}

	// The operator's "won't do" outranks a later block but not a real result.
	skip := other
	skip.Result, skip.Reason = CoverageSkipped, ""
	if row, _, err = RecordHuntCoverage(skip); err != nil || row.Result != CoverageSkipped {
		t.Fatalf("skip: %+v %v", row, err)
	}
	if row, _, _ = RecordHuntCoverage(other); row.Result != CoverageSkipped {
		t.Fatalf("a later block undid won't do: %+v", row)
	}
	done := other
	done.Result, done.Reason = CoverageFinding, ""
	if row, _, _ = RecordHuntCoverage(done); row.Result != CoverageFinding {
		t.Fatalf("a finding must replace won't do: %+v", row)
	}
}
