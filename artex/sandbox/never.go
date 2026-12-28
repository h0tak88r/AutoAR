package sandbox

import (
	"net/netip"
	"slices"
	"strings"

	"github.com/Autumn-27/artex/internal/managementnet"
)

// neverCIDRs are never reachable through a task's proxy, whatever its scope, in
// both backends. It includes the unspecified addresses (0.0.0.0/8, ::), which
// reach the proxy's own host, IPv4-mapped IPv6, RFC 8215 local-use NAT64
// (64:ff9b:1::/48), and 6to4 forms of unspecified, loopback, link-local,
// metadata, and management ranges. Each backend adds its own networks and the
// NAT64 forms of the denied IPv4 ranges (withNAT64Never).
var neverCIDRs = func() []string {
	cidrs := []string{"0.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16",
		"::/128", "::1/128", "::ffff:0:0/96", "fe80::/10",
		"64:ff9b:1::/48", "2002::/24", "2002:7f00::/24", "2002:a9fe::/32"}
	// Every cloud metadata destination, from the one list the other guards read:
	// the list was missed here one address at a time, so it is enumerated.
	for _, addr := range managementnet.MetadataEndpoints() {
		bits := 128
		if addr.Is4() {
			bits = 32
			// A 6to4 address (2002::/16) carries an IPv4 address in its next 32
			// bits, so 2002:a9fe:a9fe:: reaches 169.254.169.254 without ever
			// naming it. NAT64 forms come per denied IPv4 range from
			// withNAT64Never; the 6to4 forms of the metadata addresses are added
			// here, since those are never reachable whatever a scope says.
			cidrs = append(cidrs, sixToFour(addr).String())
		}
		cidrs = append(cidrs, netip.PrefixFrom(addr, bits).String())
	}
	for _, p := range managementnet.MetadataPrefixes() {
		cidrs = append(cidrs, p.String())
	}
	for _, p := range managementnet.Prefixes() {
		cidrs = append(cidrs, p.String())
	}
	return cidrs
}()

// CommonNeverPrefixes returns an independent copy of the runner-common hard-deny
// prefixes (unspecified, loopback, link-local, metadata, management overlays,
// RFC 8215 local-use NAT64, and 6to4 forms).
func CommonNeverPrefixes() []netip.Prefix {
	return slices.Clone(neverPrefixes)
}

var neverPrefixes = mustParsePrefixes(neverCIDRs)

// sixToFourBase is the 6to4 transition prefix (RFC 3056): 2002:<v4>::/48 embeds
// the IPv4 address v4 in bytes 2-5.
var sixToFourBase = netip.MustParsePrefix("2002::/16")

// sixToFour returns the 2002::/16 prefix that carries v4: a 6to4 relay
// connects 2002:<v4>::/48 to the IPv4 address v4.
func sixToFour(v4 netip.Addr) netip.Prefix {
	b := v4.As4()
	var addr [16]byte
	addr[0], addr[1] = 0x20, 0x02
	copy(addr[2:6], b[:])
	return netip.PrefixFrom(netip.AddrFrom16(addr), 48)
}

// nat64WKP is the NAT64 well-known prefix (RFC 6052): a NAT64 gateway connects
// 64:ff9b::a.b.c.d to the IPv4 address a.b.c.d.
var nat64WKP = netip.MustParsePrefix("64:ff9b::/96")

// nat64Prefix returns the NAT64 form of the IPv4 prefix p: its address in the
// low 32 bits of 64:ff9b::/96, and a prefix length 96 bits longer.
func nat64Prefix(p netip.Prefix) netip.Prefix {
	b := nat64WKP.Addr().As16()
	v4 := p.Masked().Addr().As4()
	copy(b[12:], v4[:])
	return netip.PrefixFrom(netip.AddrFrom16(b), 96+p.Bits())
}

// withNAT64Never returns denied, the IPv4 ranges the proxy cannot reach without
// a scope: DefaultProxyDeniedCIDRs, then each IPv4 prefix of never and
// extraDenied they do not already cover. It also returns never with the NAT64
// form of each denied range appended: an IPv6 scope covering 64:ff9b::/96 would
// reach the range through NAT64, so no scope opens that form. RFC 6052 does not
// allow the prefix for non-global IPv4 (private, loopback, link-local).
func withNAT64Never(never, extraDenied []netip.Prefix) (_, denied []netip.Prefix) {
	denied = mustParsePrefixes(DefaultProxyDeniedCIDRs)
	for _, p := range append(slices.Clone(never), extraDenied...) {
		if p.Addr().Is4() && !slices.ContainsFunc(denied, func(d netip.Prefix) bool { return d.Bits() <= p.Bits() && d.Contains(p.Addr()) }) {
			denied = append(denied, p)
		}
	}
	for _, p := range denied {
		never = append(never, nat64Prefix(p))
	}
	return never, denied
}

// joinPrefixes is the ARTEX_NEVER_CIDRS form of ps.
func joinPrefixes(ps []netip.Prefix) string {
	out := make([]string, len(ps))
	for i, p := range ps {
		out[i] = p.String()
	}
	return strings.Join(out, ",")
}
