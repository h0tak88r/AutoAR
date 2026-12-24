package sandbox

import (
	"net/netip"
	"slices"
	"testing"

	"github.com/Autumn-27/artex/internal/managementnet"
)

// TestNeverListCoversEveryMetadataEndpoint checks the whole shared list at once
// instead of one address at a time: three endpoints had been missed here one by
// one, so a new one must fail this test rather than wait for a report.
func TestNeverListCoversEveryMetadataEndpoint(t *testing.T) {
	never := make([]netip.Prefix, 0, len(neverCIDRs))
	for _, c := range neverCIDRs {
		p, err := netip.ParsePrefix(c)
		if err != nil {
			t.Fatalf("never list holds %q: %v", c, err)
		}
		never = append(never, p)
	}
	addrs := managementnet.MetadataEndpoints()
	for _, p := range managementnet.MetadataPrefixes() {
		addrs = append(addrs, p.Addr())
		if !slices.Contains(never, p) {
			t.Errorf("%s is not in the task proxy's never list", p)
		}
	}
	for _, addr := range addrs {
		covered := false
		for _, p := range never {
			if p.Contains(addr) {
				covered = true
				break
			}
		}
		if !covered {
			t.Errorf("%s is not in the task proxy's never list", addr)
		}
	}
}
