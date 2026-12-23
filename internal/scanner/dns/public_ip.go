package dns

import (
	"net"
	"net/netip"

	"github.com/h0tak88r/AutoAR/internal/utils"
)

// reservedNets are the ranges utils.IsPrivateOrLocalIP does not cover that are
// never assigned to a customer either (IANA special-purpose registries).
var reservedNets = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),       // "this network"
	netip.MustParsePrefix("192.0.0.0/24"),    // IETF protocol assignments
	netip.MustParsePrefix("192.0.2.0/24"),    // documentation
	netip.MustParsePrefix("192.88.99.0/24"),  // former 6to4 relay
	netip.MustParsePrefix("198.18.0.0/15"),   // benchmarking
	netip.MustParsePrefix("198.51.100.0/24"), // documentation
	netip.MustParsePrefix("203.0.113.0/24"),  // documentation
	netip.MustParsePrefix("240.0.0.0/4"),     // reserved, and broadcast
	netip.MustParsePrefix("2001::/23"),       // IETF protocol assignments
	netip.MustParsePrefix("2001:db8::/32"),   // documentation
	netip.MustParsePrefix("3fff::/20"),       // documentation
}

// globalIPv6 is the only IPv6 block public addresses are handed out from.
var globalIPv6 = netip.MustParsePrefix("2000::/3")

// isPublicIP reports whether s is an address on the public internet, the only
// kind an attacker can get assigned to them.
func isPublicIP(s string) bool {
	ip, err := netip.ParseAddr(s)
	if err != nil {
		return false
	}
	ip = ip.Unmap()
	if utils.IsPrivateOrLocalIP(net.IP(ip.AsSlice())) {
		return false
	}
	if ip.Is6() && !globalIPv6.Contains(ip) {
		return false
	}
	for _, n := range reservedNets {
		if n.Contains(ip) {
			return false
		}
	}
	return true
}

// addPublicIPs records target under each public address in ips and returns how
// many addresses it left out.
func addPublicIPs(ipToSubdomains map[string][]string, target string, ips []string) (skipped int) {
	for _, ip := range ips {
		if !isPublicIP(ip) {
			skipped++
			continue
		}
		ipToSubdomains[ip] = append(ipToSubdomains[ip], target)
	}
	return skipped
}
