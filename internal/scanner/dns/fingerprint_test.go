package dns

import (
	"regexp"
	"testing"
)

// TestRepairFingerprint: rows cut at an escaped "\|" end in a lone backslash
// and do not compile; repaired, they compile and match the provider's NS.
func TestRepairFingerprint(t *testing.T) {
	cases := []struct{ name, stored, ns string }{
		{"AWS Route53", `awsdns-.*\.com\`, "ns-1.awsdns-01.net"},
		{"Azure DNS", `azure-dns\.com\`, "ns1-01.azure-dns.org"},
		{"Vercel", `vercel-dns\.com\`, "ns1.vercel-dns.com"},
		{"Bizland", `bizland\.com\`, "ns1.bizland.com"},
	}
	for _, c := range cases {
		if _, err := regexp.Compile(c.stored); err == nil {
			t.Fatalf("%s: stored value %q unexpectedly compiles", c.name, c.stored)
		}
		fixed := repairFingerprint(c.name, c.stored)
		re, err := regexp.Compile("(?i)" + fixed)
		if err != nil {
			t.Fatalf("%s: repaired %q does not compile: %v", c.name, fixed, err)
		}
		if !re.MatchString(c.ns) {
			t.Errorf("%s: repaired %q does not match %q", c.name, fixed, c.ns)
		}
	}
	for _, ok := range []string{`netlify\.com`, `a\\`, `herokuapp\.com`} {
		if got := repairFingerprint("Netlify", ok); got != ok {
			t.Errorf("repairFingerprint changed a valid fingerprint %q to %q", ok, got)
		}
	}
}
