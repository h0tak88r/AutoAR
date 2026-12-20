package accounts

import "testing"

// bugbounty.sa's aliases must all canonicalise to "sa": the platform code is
// what the catalog source, the findings platform and the account rows key on,
// so an alias that slips through creates a second, invisible platform.
func TestCanonicalBBSA(t *testing.T) {
	for _, in := range []string{"sa", "SA", " sa ", "bugbounty.sa", "BugBounty.SA", "bbsa"} {
		if got := Canonical(in); got != "sa" {
			t.Errorf("Canonical(%q) = %q, want sa", in, got)
		}
	}
}

// Cantina's aliases must all canonicalise to "cantina" for the same reason.
func TestCanonicalCantina(t *testing.T) {
	for _, in := range []string{"cantina", "Cantina", " CANTINA ", "ct", "can"} {
		if got := Canonical(in); got != "cantina" {
			t.Errorf("Canonical(%q) = %q, want cantina", in, got)
		}
	}
}

// bugbounty.sa publishes no API, so there is no token to hold: the account is
// the operator's portal login, and email + password is what makes it usable.
func TestHasCredsBBSA(t *testing.T) {
	cases := []struct {
		name string
		a    Account
		want bool
	}{
		{"email and password", Account{Platform: "sa", Email: "x@example.com", Password: "pw"}, true},
		{"email only", Account{Platform: "sa", Email: "x@example.com"}, false},
		{"password only", Account{Platform: "sa", Password: "pw"}, false},
		{"a token is not a credential here", Account{Platform: "sa", Token: "t"}, false},
		{"empty", Account{Platform: "sa"}, false},
	}
	for _, tc := range cases {
		if got := hasCreds(tc.a); got != tc.want {
			t.Errorf("%s: hasCreds = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestEnvAccountBBSA(t *testing.T) {
	t.Setenv("BBSA_EMAIL", "op@example.com")
	t.Setenv("BBSA_PASSWORD", "pw")
	t.Setenv("BBSA_TOTP_SECRET", "JBSWY3DPEHPK3PXP")
	a := envAccount("sa")
	if a.Email != "op@example.com" || a.Password != "pw" || a.TOTPSecret != "JBSWY3DPEHPK3PXP" {
		t.Errorf("envAccount(sa) = %+v, want the BBSA_* values", a)
	}
	if !hasCreds(a) {
		t.Error("the env account should be usable")
	}
}
