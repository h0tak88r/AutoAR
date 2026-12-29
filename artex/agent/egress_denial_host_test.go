package agent

import (
	"strings"
	"testing"
)

// EgressDenialHost keeps IP literals and DNS names, in one form, and refuses
// everything else.
func TestEgressDenialHost(t *testing.T) {
	t.Parallel()
	for raw, want := range map[string]string{
		"Example.COM.":     "example.com",
		" a-b.c_d.test ":   "a-b.c_d.test",
		"192.0.2.5":        "192.0.2.5",
		"[2001:DB8::1]":    "2001:db8::1",
		"::ffff:192.0.2.5": "::ffff:192.0.2.5",
	} {
		if got, ok := EgressDenialHost(raw); !ok || got != want {
			t.Errorf("EgressDenialHost(%q) = %q, %v, want %q", raw, got, ok, want)
		}
	}
	for _, raw := range []string{
		"", " ", ".", "a..b", "a b", "a\nb", "a\rb", "a\tb", "a\x00b", "a/b", "a]]b", "[[a]]", "a,b", "a=b",
		"fe80::1%eth0", "[::1", "caf\u00e9.test", strings.Repeat("a", 64) + ".test", strings.Repeat("a.", 127) + "a",
	} {
		if got, ok := EgressDenialHost(raw); ok {
			t.Errorf("EgressDenialHost(%q) = %q, want it refused", raw, got)
		}
	}
}
