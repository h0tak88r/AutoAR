package managementnet

import (
	"net/netip"
	"testing"
)

// The translating forms carry an IPv4 address, and a guard that reads only the
// literal address sees an ordinary IPv6 address instead. TranslatedIPv4 is the
// single place that knows the layouts, so both transports refuse the same set.
func TestTranslatedIPv4(t *testing.T) {
	cases := []struct {
		in   string
		want string // "" means no IPv4 address is carried
	}{
		{"127.0.0.1", ""},                 // already IPv4
		{"::ffff:127.0.0.1", "127.0.0.1"}, // IPv4-mapped
		{"64:ff9b::7f00:1", "127.0.0.1"},  // NAT64 well-known prefix
		{"64:ff9b::a9fe:a9fe", "169.254.169.254"},
		{"2002:7f00:1::", "127.0.0.1"}, // 6to4
		{"2002:a9fe:a9fe::1", "169.254.169.254"},
		{"64:ff9b:1::7f00:1", ""}, // RFC 8215 local-use: layout is operator-chosen
		{"fd00:ec2::254", ""},     // native IPv6, nothing embedded
		{"2001:db8::1", ""},
	}
	for _, c := range cases {
		got, ok := TranslatedIPv4(netip.MustParseAddr(c.in))
		switch {
		case c.want == "":
			if ok {
				t.Fatalf("%s: carried %s, want no IPv4 address", c.in, got)
			}
		case !ok:
			t.Fatalf("%s: no IPv4 address extracted, want %s", c.in, c.want)
		case got.String() != c.want:
			t.Fatalf("%s: got %s, want %s", c.in, got, c.want)
		}
	}
	if !IsLocalUseNAT64(netip.MustParseAddr("64:ff9b:1::7f00:1")) {
		t.Fatal("local-use NAT64 prefix not recognized")
	}
	if IsLocalUseNAT64(netip.MustParseAddr("64:ff9b::7f00:1")) {
		t.Fatal("well-known NAT64 prefix reported as local-use")
	}
}

// IsMetadata must answer for the translated forms, because the address a guard
// classifies is the one a dial actually reaches.
func TestIsMetadataCoversTranslatedForms(t *testing.T) {
	for _, raw := range []string{
		"169.254.169.254", "::ffff:169.254.169.254",
		"64:ff9b::a9fe:a9fe", "2002:a9fe:a9fe::1",
		"100.100.100.200", "64:ff9b::6464:64c8", "2002:6464:64c8::1",
	} {
		if !IsMetadata(netip.MustParseAddr(raw)) {
			t.Fatalf("%s not recognized as a metadata endpoint", raw)
		}
	}
	for _, raw := range []string{"203.0.113.1", "64:ff9b::cb00:7101", "2002:cb00:7101::1", "127.0.0.1"} {
		if IsMetadata(netip.MustParseAddr(raw)) {
			t.Fatalf("%s wrongly reported as metadata", raw)
		}
	}
}
