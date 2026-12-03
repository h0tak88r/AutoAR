package bbsa

import "testing"

// Every scope-line shape the operator's bugbounty.sa programs actually use.
// The hosts here are the real published ones (they are public program scope);
// nothing secret appears in this file.
func TestParseScopeShapes(t *testing.T) {
	cases := []struct {
		name  string
		line  string
		kind  string
		value string
	}{
		{"labelled URL with trailing slash", "Nearpay Dashboard: https://sa-dev.nearpay.io/", KindHost, "sa-dev.nearpay.io"},
		{"labelled URL no slash", "Nearpay API: https://sa-dev-api.nearpay.io", KindHost, "sa-dev-api.nearpay.io"},
		{"bare host, no scheme", "Nasaviation apps: apps.nasaviation.com", KindHost, "apps.nasaviation.com"},
		{"host with no label at all", "mail.sirar.com.sa", KindHost, "mail.sirar.com.sa"},
		{"URL with a query string", "stc Code of Ethics: https://coe.stc.com.sa/?page=home", KindHost, "coe.stc.com.sa"},
		{"http, not https", "stc SADA: http://sada.net.sa", KindHost, "sada.net.sa"},
		{"leading wildcard", "Flagyard: https://*.flagyard.com", KindWildcard, "*.flagyard.com"},
		{"play store link", "Nearpay Go Android: https://play.google.com/store/apps/details?id=io.nearpay.go", KindMobile, "android:io.nearpay.go"},
		{"app store link", "IOS Application: https://apps.apple.com/sa/app/verint-teamview/id1437225835", KindMobile, "ios:1437225835"},
		{"app store link with percent-escaped name", "Flynas iOS App: https://apps.apple.com/us/app/flynas-%D8%B7%D9%8A%D8%B1%D8%A7%D9%86/id871947665", KindMobile, "ios:871947665"},
		{"inner wildcard is not narrowed", "Nearpay All: https://*-sa-dev-*.nearpay.io", KindUnsupported, ""},
		{"prose with no host", "Everything else is out of scope", KindUnsupported, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := ParseScope(tc.line)
			if len(got) != 1 {
				t.Fatalf("ParseScope(%q) returned %d entries, want 1", tc.line, len(got))
			}
			if got[0].Kind != tc.kind {
				t.Errorf("kind = %q, want %q (entry %+v)", got[0].Kind, tc.kind, got[0])
			}
			if got[0].Value != tc.value {
				t.Errorf("value = %q, want %q", got[0].Value, tc.value)
			}
		})
	}
}

// The store hosts themselves must never become scope: play.google.com is
// Google's, not the program's.
func TestParseScopeNeverYieldsAStoreHost(t *testing.T) {
	for _, line := range []string{
		"Android: https://play.google.com/store/apps/details?id=com.flynas.android.app",
		"iOS: https://apps.apple.com/kw/app/tari/id1469724877",
		"Broken store link: https://play.google.com/store/apps/details",
	} {
		for _, e := range ParseScope(line) {
			if e.Kind == KindHost || e.Kind == KindWildcard {
				t.Errorf("%q yielded host entry %q — an app-store host is never program scope", line, e.Value)
			}
		}
	}
}

func TestAssetsSplitsAndDedupes(t *testing.T) {
	cell := "stc Code of Ethics: https://coe.stc.com.sa/?page=home\n" +
		"stc Code of Ethics: https://coe.stc.com.sa/\n" + // same host, second label
		"Flagyard: https://*.flagyard.com\n" +
		"Android: https://play.google.com/store/apps/details?id=io.nearpay.go\n" +
		"Nearpay All: https://*-sa-dev-*.nearpay.io\n" +
		"\n   \n"
	var p Program
	p.Assets(ParseScope(cell))

	if len(p.Hosts) != 2 {
		t.Fatalf("hosts = %v, want 2 (the duplicate host collapsed)", p.Hosts)
	}
	if p.Hosts[0] != "coe.stc.com.sa" || p.Hosts[1] != "*.flagyard.com" {
		t.Errorf("hosts = %v, want [coe.stc.com.sa *.flagyard.com] in order", p.Hosts)
	}
	if len(p.MobileAssets) != 1 || p.MobileAssets[0] != "android:io.nearpay.go" {
		t.Errorf("mobile = %v, want [android:io.nearpay.go]", p.MobileAssets)
	}
	if len(p.Unrepresentable) != 1 || p.Unrepresentable[0] != "https://*-sa-dev-*.nearpay.io" {
		t.Errorf("unrepresentable = %v, want the inner-wildcard line verbatim", p.Unrepresentable)
	}
	if p.ScopeTotal() != 4 {
		t.Errorf("ScopeTotal = %d, want 4", p.ScopeTotal())
	}
}

func TestSlugifyProducesAValidHandle(t *testing.T) {
	cases := map[string]string{
		"Nearpay - Payment Infra":          "nearpay-payment-infra",
		"stc - Global Connectivity Things": "stc-global-connectivity-things",
		"CCC - Verint Team View":           "ccc-verint-team-view",
		"Satr":                             "satr",
		"  Flagyard   Platform  ":          "flagyard-platform",
		"!!!":                              "",
	}
	for in, want := range cases {
		if got := Slugify(in); got != want {
			t.Errorf("Slugify(%q) = %q, want %q", in, got, want)
		}
	}
}

// A refresh with no credentials is "nothing configured", not a failure the
// caller should log as an error.
func TestFetchProgramsUnconfigured(t *testing.T) {
	if Token() != "" || DatabaseID() != "" {
		t.Skip("a Notion token/database is configured in this environment")
	}
	if _, _, err := FetchPrograms(t.Context()); err != ErrNotConfigured {
		t.Errorf("err = %v, want ErrNotConfigured", err)
	}
}

// An operator pastes whichever of these three forms is in front of them, so
// all three have to resolve to the same database. The ids here are made up.
func TestNormalizeDatabaseID(t *testing.T) {
	const want = "0123456789abcdef0123456789abcdef"
	cases := map[string]string{
		"bare":   "0123456789abcdef0123456789abcdef",
		"dashed": "01234567-89ab-cdef-0123-456789abcdef",
		"padded": "  0123456789abcdef0123456789abcdef  ",
		// A database link carries the VIEW id after "?v=", which is NOT the
		// database — taking the last id-shaped run would pick the wrong one.
		"link with a view id": "https://www.notion.so/workspace/0123456789abcdef0123456789abcdef?v=fedcba9876543210fedcba9876543210",
		"link with a title":   "https://www.notion.so/My-Programs-01234567-89ab-cdef-0123-456789abcdef",
	}
	for name, in := range cases {
		if got := normalizeDatabaseID(in); got != want {
			t.Errorf("%s: normalizeDatabaseID(%q) = %q, want %q", name, in, got, want)
		}
	}
	if got := normalizeDatabaseID("   "); got != "" {
		t.Errorf("blank = %q, want empty", got)
	}
}
