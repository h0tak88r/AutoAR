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

// IsMetadata identifies the metadata endpoint inside CGNAT, including its
// standard embedded forms. An integration exception must not permit it.
func IsMetadata(addr netip.Addr) bool {
	addr = addr.Unmap().WithZone("")
	if addr.Is6() {
		b := addr.As16()
		if netip.MustParsePrefix("64:ff9b::/96").Contains(addr) {
			addr = netip.AddrFrom4([4]byte(b[12:]))
		} else if b[0] == 0x20 && b[1] == 0x02 {
			addr = netip.AddrFrom4([4]byte(b[2:6]))
		}
	}
	return addr == netip.MustParseAddr("100.100.100.200")
}
