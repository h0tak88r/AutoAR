package intercept

import (
	"context"
	"net"
	"net/netip"
)

// sandboxIdentity is the real hostname a connect address stands in for. It is
// set only by a trusted upstream resolver -- the sandbox egress policy, in
// ARTEX_SANDBOX=required mode -- that has already resolved host to exactly ip
// and checked that address against the task's own egress policy (the scope
// domains and CIDRs of the run, and the deny list of loopback, link-local,
// RFC1918 and the cloud metadata endpoint). It is never derived from anything
// a tool call can influence.
//
// Carrying it lets the target gate (PinnedDialer) check and pin a sandboxed
// connection on the hostname an operator actually approves, instead of the
// literal address the connection is made to. Without it, every sandboxed
// WebFetch or http-tool connection is identified only by its resolved IP: a
// pin or an approval granted for a hostname never matches it, a pending
// approval request is raised on the IP instead of the name an operator
// recognizes, and a domain-scoped pin recorded at approval time silently
// stops covering the host it was meant to cover the moment sandbox mode is
// on. See intercept/target_dial.go (dialTarget) for where this is consumed.
//
// This carries no second, separate resolution of its own: sandboxIdentityFor
// only ever returns the hostname when the address asked about is exactly the
// one already validated, so nothing here changes what address is dialed.
type sandboxIdentity struct {
	host string
	ip   netip.Addr
}

type sandboxIdentityKey struct{}

// sandboxIdentities is the multi-address form used by the browser egress
// policy, which validates every resolved address before the connection tries
// them in order. It carries the same guarantees as sandboxIdentity: the name
// is the identity the target gate approves, and only addresses validated for
// it can match.
type sandboxIdentities struct {
	host string
	ips  []netip.Addr
}

type sandboxIdentitiesKey struct{}

// WithSandboxIdentities records that host was resolved once to ips and every
// address was validated for this dial. Each address is unmapped and the list
// is deduplicated; invalid addresses are rejected. A host that normalizes to
// an IP or CIDR literal is dropped like WithSandboxIdentity.
func WithSandboxIdentities(ctx context.Context, host string, ips []netip.Addr) context.Context {
	kind, host, ok := normalizeHost(host, true)
	if !ok || kind != TargetDomain || host == "" {
		return ctx
	}
	clean := make([]netip.Addr, 0, len(ips))
	seen := make(map[netip.Addr]bool, len(ips))
	for _, ip := range ips {
		if !ip.IsValid() {
			continue
		}
		ip = ip.Unmap().WithZone("")
		if !seen[ip] {
			seen[ip] = true
			clean = append(clean, ip)
		}
	}
	if len(clean) == 0 {
		return ctx
	}
	return context.WithValue(ctx, sandboxIdentitiesKey{}, sandboxIdentities{host: host, ips: clean})
}

// sandboxIdentitiesFor returns the hostname and validated addresses recorded
// by WithSandboxIdentities when addr's host is one of them. The comparison
// unmaps both sides first.
func sandboxIdentitiesFor(ctx context.Context, addr string) (host string, ips []netip.Addr, ok bool) {
	v, has := ctx.Value(sandboxIdentitiesKey{}).(sandboxIdentities)
	if !has {
		return "", nil, false
	}
	h, _, err := net.SplitHostPort(addr)
	if err != nil {
		return "", nil, false
	}
	a, err := netip.ParseAddr(h)
	if err != nil {
		return "", nil, false
	}
	a = a.Unmap().WithZone("")
	for _, ip := range v.ips {
		if ip == a {
			return v.host, v.ips, true
		}
	}
	return "", nil, false
}

// WithSandboxIdentity records that the sandbox egress policy already resolved
// host to ip and approved that address for this dial. ip must be the exact
// address the connection this ctx carries is about to be made to. host is
// canonicalized the same way a target or an asset rule is (normalizeHost,
// numeric forms included) and ip is unmapped, so later comparisons never fail
// solely over case, whitespace, a trailing FQDN dot, a non-dotted-decimal
// IPv4 form, IDN, or an IPv4-mapped-IPv6 (::ffff:a.b.c.d) representation of
// the same address. A host that normalizes to an IP or CIDR literal is not a
// hostname an operator can recognize or a pin can be written against, so it
// is dropped here rather than carried as if it were a domain identity.
func WithSandboxIdentity(ctx context.Context, host string, ip netip.Addr) context.Context {
	kind, host, ok := normalizeHost(host, true)
	if !ok || kind != TargetDomain || host == "" || !ip.IsValid() {
		return ctx
	}
	return context.WithValue(ctx, sandboxIdentityKey{}, sandboxIdentity{host: host, ip: ip.Unmap()})
}

// sandboxIdentityFor returns the hostname and address recorded by
// WithSandboxIdentity, when addr's host component is exactly that
// already-validated address. A mismatch (a redirect to a different IP, a
// proxy substituting its own address) never matches, and the caller falls
// back to its ordinary, literal handling of addr. The comparison unmaps both
// sides first, so an IPv4-mapped-IPv6 form of the same address still
// matches.
func sandboxIdentityFor(ctx context.Context, addr string) (host string, ip netip.Addr, ok bool) {
	v, has := ctx.Value(sandboxIdentityKey{}).(sandboxIdentity)
	if !has {
		return "", netip.Addr{}, false
	}
	h, _, err := net.SplitHostPort(addr)
	if err != nil {
		return "", netip.Addr{}, false
	}
	a, err := netip.ParseAddr(h)
	if err != nil || a.Unmap() != v.ip {
		return "", netip.Addr{}, false
	}
	return v.host, v.ip, true
}
