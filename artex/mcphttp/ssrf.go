package mcphttp

import (
	"crypto/tls"
	"fmt"
	"github.com/Autumn-27/artex/internal/managementnet"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"syscall"
	"time"
)

// Remote MCP endpoints are configured by the operator, and persistence tools
// that change them need operator approval. This guard is not a privilege
// boundary: it is the same defence-in-depth default that notify/ uses for
// webhook delivery, so a configured URL cannot silently reach loopback,
// link-local or the cloud metadata endpoint. A local MCP server is a legitimate
// setup, hence the explicit opt-out rather than a hardcoded allowance. The
// opt-out covers loopback only: metadata and link-local addresses stay refused.
const AllowLocalTargetsEnv = "ARTEX_MCP_ALLOW_LOCAL"

func allowLocalTargets() bool {
	v := strings.TrimSpace(os.Getenv(AllowLocalTargetsEnv))
	return v == "1" || strings.EqualFold(v, "true")
}

// isBlockedDialIP mirrors notify's isBlockedDialIP. RFC1918 ranges are
// intentionally allowed: LAN MCP servers are a normal deployment, while
// loopback, link-local (including 169.254.169.254), unspecified and multicast
// are the sensitive addresses the default should refuse.
// Cloud metadata services outside link-local: Alibaba Cloud (100.100.100.200),
// the Azure WireServer (168.63.129.16), and the endpoints a cloud host routes on
// a unique-local address: AWS IMDS (fd00:ec2::254), the ECS task metadata
// endpoint (fd00:ec2::23) and the GCP metadata server (fd20:ce::254).
//
// The task proxy's never-list (sandbox/never.go) refuses the same IPv4 set and
// the AWS IMDS and GCP endpoints; the ECS endpoint is on the Helm chart's
// admission list. The two must not drift: a guard that misses one address lets a
// configured MCP endpoint reach metadata the egress policy already refuses, and
// both IPv6 endpoints beyond IMDS were missing here.
var (
	metadataIPs = []net.IP{
		net.IPv4(100, 100, 100, 200),
		net.IPv4(168, 63, 129, 16),
		net.ParseIP("fd00:ec2::254"),
		net.ParseIP("fd00:ec2::23"),
		net.ParseIP("fd20:ce::254"),
	}
)

func isBlockedDialIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	// IPv4-mapped IPv6 must be converted back or it bypasses the IPv4 checks.
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	} else if addr, ok := netip.AddrFromSlice(ip); ok {
		// The translating forms carry an IPv4 address: NAT64 (RFC 6052) in the
		// last four bytes, 6to4 (RFC 3056) in bytes 2-5, IPv4-mapped above. A
		// guard that reads only the literal IPv6 address lets a translated
		// loopback, link-local or metadata destination through. The RFC 8215
		// local-use prefix keeps its IPv4 address at an operator-chosen offset,
		// so the whole prefix is refused.
		if v4, ok := managementnet.TranslatedIPv4(addr); ok {
			return isBlockedDialIP(net.IP(v4.AsSlice()))
		}
		if managementnet.IsLocalUseNAT64(addr) {
			return true
		}
	}
	// The shared canonical list is the source of truth for the cloud metadata
	// destinations: it is the list notify refuses, so the two transports cannot
	// drift apart, and it reads the embedded forms of those addresses (NAT64 and
	// 6to4) that an equality check misses. The local list below stays as the
	// transport's own record.
	if addr, ok := netip.AddrFromSlice(ip); ok && managementnet.IsMetadata(addr) {
		return true
	}
	for _, m := range metadataIPs {
		if ip.Equal(m) {
			return true
		}
	}
	return ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsInterfaceLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast()
}

// dialAllowed applies the guard to one dialled IP. ARTEX_MCP_ALLOW_LOCAL lets
// a local MCP server through: it exempts loopback (127.0.0.0/8, ::1 and their
// IPv4-mapped forms) and nothing else.
func dialAllowed(ip net.IP, allowLocal bool) bool {
	if allowLocal && ip != nil && ip.IsLoopback() {
		return true
	}
	return !isBlockedDialIP(ip)
}

// blockInternalDial is a Dialer.Control hook: it sees the address actually
// dialled, so it also covers DNS rebinding and same-origin redirects.
func blockInternalDial(_, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return fmt.Errorf("cannot parse mcp target address %q", host)
	}
	if !dialAllowed(ip, allowLocalTargets()) {
		return fmt.Errorf("mcp: refusing to dial loopback/link-local address %s (set %s=1 for a local MCP server)", ip, AllowLocalTargetsEnv)
	}
	return nil
}

// mcpTransport is shared by the Streamable HTTP and legacy SSE clients. The
// proxy is cleared deliberately: with a proxy the dial hook would see the
// proxy's address, not the MCP endpoint, and could not enforce the guard.
func mcpTransport(insecure bool) *http.Transport {
	t, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		t = &http.Transport{}
	} else {
		t = t.Clone()
	}
	t.Proxy = nil
	t.DialContext = (&net.Dialer{Timeout: 10 * time.Second, Control: blockInternalDial}).DialContext
	if insecure {
		tc := &tls.Config{}
		if t.TLSClientConfig != nil {
			tc = t.TLSClientConfig.Clone()
		}
		tc.InsecureSkipVerify = true //nolint:gosec // explicit opt-out for self-signed MCP servers
		t.TLSClientConfig = tc
	}
	return t
}
