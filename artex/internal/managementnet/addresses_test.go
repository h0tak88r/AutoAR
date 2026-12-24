package managementnet

import (
	"net/netip"
	"testing"
)

// TestIsMetadataCanonicalEndpoints pins the canonical list every guard reads,
// plus the embedded and zoned forms of those addresses.
func TestIsMetadataCanonicalEndpoints(t *testing.T) {
	want := []string{
		"100.100.100.200", // CGNAT metadata (Alibaba Cloud)
		"168.63.129.16",   // Azure WireServer
		"169.254.169.254", // IMDS on link-local
		"fd00:ec2::254",   // AWS IMDS over IPv6
		"fd00:ec2::23",    // ECS task metadata / EKS Pod Identity over IPv6
		"fd20:ce::254",    // GCP workload metadata server over IPv6

		"192.0.0.192",        // Oracle Cloud Infrastructure Classic
		"fd00:c1::a9fe:a9fe", // Oracle Cloud Infrastructure over IPv6
		"fd00:42::42",        // Scaleway over IPv6
		"fd00:a9fe:a9fe::1",  // Akamai (Linode) over IPv6
		"fd00:100::100:200",  // reported for Alibaba Cloud over IPv6
	}
	if got := MetadataEndpoints(); len(got) != len(want) {
		t.Fatalf("canonical list holds %d addresses, want %d", len(got), len(want))
	}
	for i, raw := range want {
		if !IsMetadata(netip.MustParseAddr(raw)) {
			t.Errorf("%s not classified as metadata", raw)
		}
		if got := MetadataEndpoints()[i]; got != netip.MustParseAddr(raw) {
			t.Errorf("canonical list entry %d is %s, want %s", i, got, raw)
		}
	}
	for _, raw := range []string{
		"::ffff:100.100.100.200", // IPv4-mapped
		"64:ff9b::6464:64c8",     // NAT64 of the CGNAT address
		"2002:6464:64c8::1",      // 6to4 of the CGNAT address
		"fd00:ec2::23%eth0",      // a zone must not defeat the classification
		"FD20:CE::254",           // case does not change the address
		"::ffff:192.0.0.192", "64:ff9b::c000:c0", "2002:c000:c0::1",
		"fd00:ec2::", "fd00:ec2::253", "fd00:ec2:ffff:ffff:ffff:ffff:ffff:ffff", // the whole AWS range
	} {
		if !IsMetadata(netip.MustParseAddr(raw)) {
			t.Errorf("%s not classified as metadata", raw)
		}
	}
	// A caller must not be able to change the shared list through the copy.
	list, ranges := MetadataEndpoints(), MetadataPrefixes()
	list[0], ranges[0] = netip.MustParseAddr("203.0.113.42"), netip.MustParsePrefix("203.0.113.0/24")
	if !IsMetadata(netip.MustParseAddr("fd00:ec2::254")) || len(ranges) != 1 {
		t.Error("caller mutated the canonical ranges")
	}
	if !IsMetadata(netip.MustParseAddr("100.100.100.200")) {
		t.Error("caller mutated the canonical list")
	}
}

// TestIsMetadataLeavesNeighbouringAddresses keeps the set narrow: an ordinary
// ULA address, or one next to an endpoint, is not metadata. Only the AWS range
// is taken whole.
func TestIsMetadataLeavesNeighbouringAddresses(t *testing.T) {
	for _, raw := range []string{
		"100.100.100.199", "100.100.100.201",
		"168.63.129.15", "168.63.129.17",
		"169.254.169.253", "169.254.169.255",
		"fd00:ec1:ffff::", "fd00:ec3::", "192.0.0.191", "192.0.0.193",
		"fd00:c1::a9fe:a9fd", "fd00:42::41", "fd00:a9fe:a9fe::2", "fd00:100::100:201",
		"fd20:ce::253", "fd20:ce::255", "fd20::1",
		"fd00::23",
		"fd7a:115c:a1e0::42", "2001:db8::42", "203.0.113.42",
	} {
		if IsMetadata(netip.MustParseAddr(raw)) {
			t.Errorf("%s classified as metadata", raw)
		}
	}
	if IsMetadata(netip.Addr{}) {
		t.Error("an invalid address classified as metadata")
	}
}
