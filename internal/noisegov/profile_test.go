package noisegov

import "testing"

func TestProfileByName(t *testing.T) {
	cases := []struct {
		in     string
		want   string
		wantOK bool
	}{
		{"quiet", "quiet", true},
		{"QUIET", "quiet", true},
		{"  balanced ", "balanced", true},
		{"balanced", "balanced", true},
		{"", "balanced", true},
		{"fast", "fast", true},
		{"Fast", "fast", true},
		{"aggressive", "balanced", false}, // unknown → safe default, ok=false
		{"unthrottled", "balanced", false},
	}
	for _, c := range cases {
		p, ok := ProfileByName(c.in)
		if p.Name != c.want || ok != c.wantOK {
			t.Errorf("ProfileByName(%q) = (%q, %v), want (%q, %v)", c.in, p.Name, ok, c.want, c.wantOK)
		}
	}
}

func TestSelectProfileSafeDefault(t *testing.T) {
	// Unset env → balanced, never fast, never disabled.
	p := SelectProfile(func(string) string { return "" })
	if p.Name != DefaultProfileName {
		t.Fatalf("empty env: want %q, got %q", DefaultProfileName, p.Name)
	}
	if p.Name != "balanced" {
		t.Fatalf("default profile must be balanced, got %q", p.Name)
	}

	// A typo must not silently escalate to the fast profile.
	if p := SelectProfile(func(string) string { return "agressive" }); p.Name != "balanced" {
		t.Fatalf("unknown env: want balanced, got %q", p.Name)
	}

	// Explicit opt-ins are honoured.
	if p := SelectProfile(func(k string) string {
		if k == ProfileEnvVar {
			return "quiet"
		}
		return ""
	}); p.Name != "quiet" {
		t.Fatalf("want quiet, got %q", p.Name)
	}
	if p := SelectProfile(func(k string) string {
		if k == ProfileEnvVar {
			return "fast"
		}
		return ""
	}); p.Name != "fast" {
		t.Fatalf("want fast, got %q", p.Name)
	}
}

func TestEnvDisabled(t *testing.T) {
	for _, v := range []string{"1", "true", "TRUE", "yes", "on"} {
		if !envDisabled(func(string) string { return v }) {
			t.Errorf("envDisabled(%q) = false, want true", v)
		}
	}
	for _, v := range []string{"", "0", "false", "no"} {
		if envDisabled(func(string) string { return v }) {
			t.Errorf("envDisabled(%q) = true, want false", v)
		}
	}
}

// TestProfilesAreBoundedAndOrdered guards the core safety contract: no profile
// is unthrottled, the default is balanced (never fast), and even the most
// aggressive profile is capped modestly.
func TestProfilesAreBoundedAndOrdered(t *testing.T) {
	const hardCap = 10.0 // rps per host; nothing may exceed this

	for _, p := range []Profile{ProfileQuiet, ProfileBalanced, ProfileFast} {
		if p.RPS <= 0 {
			t.Errorf("profile %q is unthrottled (rps=%v)", p.Name, p.RPS)
		}
		if p.RPS > hardCap {
			t.Errorf("profile %q rps %v exceeds hard cap %v", p.Name, p.RPS, hardCap)
		}
		if p.MaxInFlight <= 0 {
			t.Errorf("profile %q has no in-flight cap", p.Name)
		}
	}

	if !(ProfileQuiet.RPS < ProfileBalanced.RPS && ProfileBalanced.RPS < ProfileFast.RPS) {
		t.Errorf("profiles out of order: quiet=%v balanced=%v fast=%v",
			ProfileQuiet.RPS, ProfileBalanced.RPS, ProfileFast.RPS)
	}
	if ProfileBalanced.RPS > 5 {
		t.Errorf("balanced default too aggressive: rps=%v", ProfileBalanced.RPS)
	}
	if ProfileQuiet.RPS > 2 {
		t.Errorf("quiet profile too aggressive: rps=%v", ProfileQuiet.RPS)
	}
}

func TestDefaultGovernorIsBalancedAndEnabled(t *testing.T) {
	// With no AUTOAR_NOISE_* env set in the test process, the process-wide
	// default must be the balanced profile and must not be disabled.
	g := Default()
	if g.Profile().Name != "balanced" {
		t.Fatalf("default governor profile = %q, want balanced", g.Profile().Name)
	}
	if g.disabled {
		t.Fatal("default governor must not be disabled")
	}
}
