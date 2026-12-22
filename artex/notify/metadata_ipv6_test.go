package notify

import (
	"net"
	"testing"

	"github.com/Autumn-27/artex/internal/managementnet"
)

// TestMetadataIPv6RefusedAtDialTime checks the enforcement point every delivery
// goes through, not only the configuration check: blockInternalDial is the
// transport's Control hook, so it also covers a host that resolved to one of
// these addresses and a redirect to one.
func TestMetadataIPv6RefusedAtDialTime(t *testing.T) {
	t.Setenv(AllowLocalTargetsEnv, "1") // the escape hatch must not reach metadata
	for _, address := range []string{
		"[fd20:ce::254]:80",
		"[fd00:ec2::23]:80",
		"[fd00:ec2::23%eth0]:80", // a zone names an interface, not another address
	} {
		if err := blockInternalDial("tcp", address, nil); err == nil {
			t.Errorf("%s: metadata address reached", address)
		}
	}
	// An ordinary unique-local address is still reachable with the hatch open, so
	// the refusal is about the metadata endpoint and not about IPv6 ULA space.
	if err := blockInternalDial("tcp", "[fd00:ec2::22]:80", nil); err != nil {
		t.Errorf("non-metadata ULA address refused: %v", err)
	}
}

// TestEveryCanonicalMetadataEndpointIsRefused is the parity check with the MCP
// transport: both read managementnet.MetadataEndpoints(), and this test walks
// that list so an endpoint added there cannot be delivered here.
func TestEveryCanonicalMetadataEndpointIsRefused(t *testing.T) {
	for _, hatch := range []string{"", "1"} {
		t.Setenv(AllowLocalTargetsEnv, hatch)
		for _, addr := range managementnet.MetadataEndpoints() {
			endpoint := net.JoinHostPort(addr.String(), "443")
			if err := checkDeliveryDial(endpoint, endpoint); err == nil {
				t.Errorf("hatch=%q: %s was accepted for delivery", hatch, endpoint)
			}
		}
	}
}
