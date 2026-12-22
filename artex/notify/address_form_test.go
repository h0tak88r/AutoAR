package notify

import (
	"testing"
)

// A delivery target reaches the guard as an address, and the address can be an
// IPv4 destination in a translating form. The literal IPv6 predicates cannot see
// it: 64:ff9b::7f00:1 is 127.0.0.1, 2002:a9fe:1:: is 169.254.0.1, and neither is
// loopback or link-local as an IPv6 address. Refusing only the literal forms
// leaves the delivery path able to reach loopback, link-local and multicast.
func TestDeliveryRefusesTranslatedAddressForms(t *testing.T) {
	t.Setenv(AllowLocalTargetsEnv, "0")
	for _, host := range []string{
		"::ffff:127.0.0.1",  // IPv4-mapped
		"64:ff9b::7f00:1",   // NAT64 of 127.0.0.1
		"2002:7f00:1::",     // 6to4 of 127.0.0.1
		"64:ff9b::a9fe:1",   // NAT64 of 169.254.0.1
		"2002:a9fe:1::",     // 6to4 of 169.254.0.1
		"64:ff9b::e000:1",   // NAT64 of 224.0.0.1
		"2002:e000:1::",     // 6to4 of 224.0.0.1
		"64:ff9b:1::7f00:1", // RFC 8215 local-use NAT64, refused wholesale
	} {
		if err := checkDeliveryDial("relay.example:443", "["+host+"]:443"); err == nil {
			t.Fatalf("%s: delivery allowed to a translated loopback/link-local address", host)
		}
	}
	// The translated form of an ordinary public address stays deliverable: the
	// guard classifies the destination, it does not ban the transition prefix.
	for _, host := range []string{"64:ff9b::cb00:7101", "2002:cb00:7101::1"} {
		if err := checkDeliveryDial("relay.example:443", "["+host+"]:443"); err != nil {
			t.Fatalf("%s (203.0.113.1 in a translated form) was refused: %v", host, err)
		}
	}
}

// The local-targets allowance is for a local service the operator runs, not for
// a translated address: the RFC 8215 prefix carries its IPv4 address at an
// operator-chosen offset, so the destination cannot be classified at all, and
// the allowance must not carry it past the guard.
func TestDeliveryRefusesLocalUseNAT64WithLocalTargetsAllowed(t *testing.T) {
	t.Setenv(AllowLocalTargetsEnv, "1")
	for _, host := range []string{"64:ff9b:1::a9fe:a9fe", "64:ff9b:1::7f00:1"} {
		if err := checkDeliveryDial("relay.example:443", "["+host+"]:443"); err == nil {
			t.Fatalf("%s: delivered with the local-targets allowance set", host)
		}
	}
}
