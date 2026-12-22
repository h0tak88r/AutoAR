package sandbox

import (
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/internal/managementnet"
)

// EnvADBAllowEndpoints is the task egress proxy's list of exact ip:port ADB
// endpoints (the operator-configured ARTEX_ADB_ENDPOINTS, filtered to valid IP
// literals by the runner). A worker's SOCKS5 CONNECT to one of these exact
// endpoints is allowed even when the address is private or in the never-list;
// it is never an HTTP/HTTPS target, never a CIDR, and never written to
// task_scope.
const EnvADBAllowEndpoints = "ARTEX_ADB_ALLOW_ENDPOINTS"

// ParseADBAllowEndpoints parses a comma- or whitespace-separated list of exact
// ip:port endpoints. Entries that are not an IP literal with a port (CIDR,
// hostname, bare host, port 0) or that address metadata, link-local,
// multicast, unspecified or reserved space are returned in dropped and never
// allowed. Loopback and private addresses stay valid so a local emulator or
// LAN device endpoint can be configured by the operator.
func ParseADBAllowEndpoints(raw string) (valid []netip.AddrPort, dropped []string) {
	fields := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ' ' || r == '\t' || r == '\n' || r == '\r'
	})
	seen := make(map[netip.AddrPort]struct{}, len(fields))
	for _, field := range fields {
		ep, ok := parseADBAllowEndpoint(field)
		if !ok {
			dropped = append(dropped, field)
			continue
		}
		if _, dup := seen[ep]; dup {
			continue
		}
		seen[ep] = struct{}{}
		valid = append(valid, ep)
	}
	return valid, dropped
}

func parseADBAllowEndpoint(raw string) (netip.AddrPort, bool) {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(s, "tcp://")
	s = strings.TrimPrefix(s, "tcp:")
	s = strings.TrimSpace(s)
	host, portStr, err := net.SplitHostPort(s)
	if err != nil {
		return netip.AddrPort{}, false
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return netip.AddrPort{}, false
	}
	addr = addr.Unmap().WithZone("")
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		return netip.AddrPort{}, false
	}
	if !validADBAllowAddr(addr) {
		return netip.AddrPort{}, false
	}
	return netip.AddrPortFrom(addr, uint16(port)), true
}

func validADBAllowAddr(addr netip.Addr) bool {
	if !addr.IsValid() || addr.IsUnspecified() || addr.IsMulticast() ||
		addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsInterfaceLocalMulticast() {
		return false
	}
	if managementnet.Contains(addr) || managementnet.IsMetadata(addr) {
		return false
	}
	if addr.Is4() {
		b := addr.As4()
		if b[0] == 0 || b[0] >= 240 { // 0.0.0.0/8 and 240.0.0.0/4 reserved/broadcast
			return false
		}
	}
	return true
}

// FormatADBAllowEndpoints renders endpoints as the comma-separated env value.
func FormatADBAllowEndpoints(eps []netip.AddrPort) string {
	parts := make([]string, 0, len(eps))
	for _, ep := range eps {
		parts = append(parts, ep.String())
	}
	return strings.Join(parts, ",")
}

// ADBDeviceConfigured reports whether the current process has both at least one
// valid ADB endpoint (ARTEX_ADB_ENDPOINTS) and a valid pinned device serial
// (ARTEX_ADB_SERIAL) configured in its environment. This checks static
// configuration only (not live ADB reachability): when true, device-required
// Android frontier cells participate in coverage-mode completion checks rather
// than being auto-skipped, and an operator can waive them if the device is
// unavailable.
func ADBDeviceConfigured() bool {
	eps, _ := ParseADBAllowEndpoints(os.Getenv("ARTEX_ADB_ENDPOINTS"))
	if len(eps) == 0 {
		return false
	}
	return ValidADBSerial(strings.TrimSpace(os.Getenv("ARTEX_ADB_SERIAL")))
}

// IsADBEndpoint reports whether addr and port are one of the policy's exact
// configured ADB endpoints.
func (p *EgressPolicy) IsADBEndpoint(addr netip.Addr, port int) bool {
	if p == nil {
		return false
	}
	addr = addr.Unmap().WithZone("")
	for _, ep := range p.ADBEndpoints {
		if int(ep.Port()) == port && ep.Addr().Unmap() == addr {
			return true
		}
	}
	return false
}
