// Package managementnet identifies the shared address space commonly used for
// management overlays. It does not infer tailnet membership or subnet routes.
package managementnet

import (
	"net/netip"
	"slices"
)

var prefixes = []netip.Prefix{
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("fd7a:115c:a1e0::/48"),
	netip.MustParsePrefix("64:ff9b::6440:0/106"), // NAT64 of 100.64.0.0/10
	netip.MustParsePrefix("2002:6440::/26"),      // 6to4 of 100.64.0.0/10
}

// Prefixes returns an independent copy for runner network policies.
func Prefixes() []netip.Prefix { return slices.Clone(prefixes) }

// Contains also covers IPv4-mapped IPv6 and the standard NAT64/6to4 forms.
func Contains(addr netip.Addr) bool {
	addr = addr.Unmap().WithZone("")
	return slices.ContainsFunc(prefixes, func(p netip.Prefix) bool { return p.Contains(addr) })
}

// translatedPrefixes are the transition prefixes whose IPv4 layout is fixed by
// the mechanism itself: the NAT64 well-known prefix (RFC 6052) carries the IPv4
// address in the last four bytes, and 6to4 (RFC 3056) carries it in bytes 2-5.
// The RFC 8215 local-use prefix is deliberately absent: the operator chooses
// where the IPv4 address sits inside it, so no address can be extracted and a
// guard has to refuse the whole prefix (LocalUseNAT64Prefix).
var (
	translatedPrefixes = []netip.Prefix{
		netip.MustParsePrefix("64:ff9b::/96"),
		netip.MustParsePrefix("2002::/16"),
	}
	// LocalUseNAT64Prefix is the RFC 8215 local-use NAT64 prefix.
	LocalUseNAT64Prefix = netip.MustParsePrefix("64:ff9b:1::/48")
)

// TranslatedIPv4 returns the IPv4 address that an IPv4-translating form carries.
// A guard that classifies only the literal address lets a translated loopback,
// link-local or metadata destination through: 64:ff9b::7f00:1 is 127.0.0.1 and
// 2002:a9fe:a9fe:: is 169.254.169.254, but neither is loopback or link-local as
// an IPv6 address. The zone is dropped for classification.
func TranslatedIPv4(addr netip.Addr) (netip.Addr, bool) {
	addr = addr.WithZone("")
	if !addr.IsValid() {
		return netip.Addr{}, false
	}
	if addr.Is4In6() {
		return addr.Unmap(), true
	}
	if !addr.Is6() {
		return netip.Addr{}, false
	}
	b := addr.As16()
	for _, p := range translatedPrefixes {
		if !p.Contains(addr) {
			continue
		}
		if p.Bits() == 96 {
			return netip.AddrFrom4([4]byte(b[12:16])), true
		}
		return netip.AddrFrom4([4]byte(b[2:6])), true
	}
	return netip.Addr{}, false
}

// IsLocalUseNAT64 reports whether addr is inside the RFC 8215 local-use NAT64
// prefix, where the IPv4 address cannot be extracted and the whole prefix has to
// be refused.
func IsLocalUseNAT64(addr netip.Addr) bool {
	return addr.Unmap().WithZone("").IsValid() && LocalUseNAT64Prefix.Contains(addr.Unmap().WithZone(""))
}

// metadataAddrs is the canonical list of cloud metadata destinations a workload
// reads its instance credentials from. It is shared so that every guard refuses
// the same set: only the CGNAT one is inside the overlay space above, the rest
// are addresses a guard would otherwise treat as ordinary or link-local, so a
// transport that keeps its own copy drifts.
var metadataAddrs = []netip.Addr{
	netip.MustParseAddr("100.100.100.200"),    // CGNAT metadata (Alibaba Cloud)
	netip.MustParseAddr("168.63.129.16"),      // Azure WireServer
	netip.MustParseAddr("169.254.169.254"),    // IMDS on link-local
	netip.MustParseAddr("fd00:ec2::254"),      // AWS IMDS over IPv6
	netip.MustParseAddr("fd00:ec2::23"),       // ECS task metadata / EKS Pod Identity over IPv6
	netip.MustParseAddr("fd20:ce::254"),       // GCP workload metadata server over IPv6
	netip.MustParseAddr("192.0.0.192"),        // Oracle Cloud Infrastructure Classic
	netip.MustParseAddr("fd00:c1::a9fe:a9fe"), // Oracle Cloud Infrastructure over IPv6
	netip.MustParseAddr("fd00:42::42"),        // Scaleway over IPv6
	netip.MustParseAddr("fd00:a9fe:a9fe::1"),  // Akamai (Linode) over IPv6
	netip.MustParseAddr("fd00:100::100:200"),  // reported for Alibaba Cloud over IPv6, on no vendor page we found
}

// metadataPrefixes are ranges that hold nothing but instance services.
var metadataPrefixes = []netip.Prefix{
	// AWS: IMDS (::254), the ECS task endpoint (::23), the VPC resolver (::253)
	// and the time service (::123).
	netip.MustParsePrefix("fd00:ec2::/32"),
}

// MetadataEndpoints returns an independent copy of the canonical list, for a
// guard that has to enumerate it (a test that keeps two transports in parity,
// for example).
func MetadataEndpoints() []netip.Addr { return slices.Clone(metadataAddrs) }

// MetadataPrefixes returns an independent copy of the metadata ranges, for a
// guard that builds a network policy.
func MetadataPrefixes() []netip.Prefix { return slices.Clone(metadataPrefixes) }

// IsMetadata identifies a cloud metadata endpoint, including the standard
// embedded forms of the IPv4 ones. An integration exception must not permit it,
// and a caller that allows local or private targets must still consult this.
func IsMetadata(addr netip.Addr) bool {
	addr = addr.Unmap().WithZone("")
	if !addr.IsValid() {
		return false
	}
	if v4, ok := TranslatedIPv4(addr); ok {
		addr = v4
	}
	return slices.Contains(metadataAddrs, addr) ||
		slices.ContainsFunc(metadataPrefixes, func(p netip.Prefix) bool { return p.Contains(addr) })
}
