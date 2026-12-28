package intercept

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

// The HTTP clients the platform owns (WebFetch and the custom http tool)
// connect through PinnedDialer. The hook, the rendered-URL gate and the
// redirect policy decide on a URL, and the client then resolves the name again
// on its own when it connects: a name can answer differently in between. In a
// gated scope the dialer takes a second, independent decision on the address
// it is asked to connect to (the target of the call, of a redirect hop, or a
// proxy). It resolves the name afresh and compares the answer with the pins;
// under a pin, a grant or a stored exemption it connects only to the addresses
// it compared, never to the name. A derived exemption is neither resolved nor
// compared: the dialer connects to the address as it received it, or for
// PinnedDialerDirectAt to the one address the other layer allowed. It never
// waits: an address no pin covers finds or opens the approval request and
// fails the connection at once with TARGET_APPROVAL_PENDING, unless the gate
// was switched off meanwhile, when it dials as with the gate off.

// baseDial opens a connection with the dialer settings of http.DefaultTransport.
var baseDial = (&net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}).DialContext

// PinnedDialer returns the DialContext of a platform-owned HTTP client run by
// the tool toolName. The scope is read from the context net/http passes to the
// dial, which carries the values of the request's context: the scope the hook,
// the rendered-URL gate and the redirect policy read.
//
// scoped is whether the client was built for a session with a target scope.
// Such a client never dials without one: a scope missing at the dial means the
// context value was lost on the way, and the dial fails with
// TARGET_GATE_UNAVAILABLE. A client built without a scope (the operator's test
// endpoint) dials as before, and so does every client while the gate is off.
func PinnedDialer(toolName string, scoped bool) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		return pinnedDial(ctx, toolName, scoped, network, addr, "", nil)
	}
}

// PinnedDialerVia is PinnedDialer with an alternate function for opening an
// address after the target decision. It is used by clients whose checked,
// pinned connection must leave through another transport such as the traffic
// recorder's configured global proxy.
func PinnedDialerVia(toolName string, scoped bool, open func(context.Context, string, string) (net.Conn, error)) func(context.Context, string, string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		return pinnedDial(ctx, toolName, scoped, network, addr, "", open)
	}
}

// pinnedDial decides one connection to addr for PinnedDialer. at, when not
// empty, is the only address the connection may be opened to
// (PinnedDialerDirectAt): every path that would dial addr dials at instead.
func pinnedDial(ctx context.Context, toolName string, scoped bool, network, addr, at string, dial func(context.Context, string, string) (net.Conn, error)) (net.Conn, error) {
	open := addr
	if at != "" {
		open = at
	}
	scope, ok := TargetScopeFromContext(ctx)
	switch {
	case !ok && scoped:
		return nil, &dialError{code: TargetGateUnavailable, target: addr, reason: "the target scope of the session did not reach the connection"}
	case !ok:
		if dial == nil {
			dial = baseDial
		}
		return dial(ctx, network, open)
	case scope.Enabled == nil || !scope.Enabled():
		if dial == nil && scope.Interceptor != nil {
			dial = scope.Interceptor.baseDialer()
		}
		if dial == nil {
			dial = baseDial
		}
		return dial(ctx, network, open)
	case scope.Interceptor == nil:
		return nil, &dialError{code: TargetGateUnavailable, target: addr, reason: "the session's target scope carries no gate"}
	}
	return scope.Interceptor.dialTargetVia(ctx, scope, toolName, network, addr, at, dial)
}

// PinnedDialerDirect is PinnedDialer for a connection ARTEX opens itself to a
// named hop, such as a custom HTTP tool's own proxy. The hop is not behind the
// proxy: under a pin, a grant or a stored exemption the dial is checked and
// opened on the addresses the decision compared, so a pin for its name cannot
// be satisfied by a name that later rebinds. A derived exemption does not
// compare: addr is dialled as received, a name resolved again at the connect,
// as with the gate off.
func PinnedDialerDirect(toolName string) func(ctx context.Context, network, addr string) (net.Conn, error) {
	dial := PinnedDialer(toolName, true)
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		return dial(WithDirectHop(ctx), network, addr)
	}
}

// PinnedDialerDirectAt is PinnedDialerDirect for a named hop that another
// layer resolved first: in ARTEX_SANDBOX=required the task's egress policy
// resolves the name of a custom HTTP tool's own proxy and allows one address,
// at (that IP and the port of addr). The gate decides on addr, the name, as
// PinnedDialerDirect does, and the connection is opened to at and nowhere
// else: under a pin, a grant or a stored exemption at must be one of the
// addresses the decision compared, or the connection fails closed, so a name
// that answers another address between the approval and the dial is not
// dialled, even when the other layer allows that address. A derived exemption
// does not compare: at is dialled as the other layer allowed it.
func PinnedDialerDirectAt(toolName string) func(ctx context.Context, network, addr, at string) (net.Conn, error) {
	return func(ctx context.Context, network, addr, at string) (net.Conn, error) {
		if at == "" {
			return nil, &dialError{code: TargetGateUnavailable, target: addr, reason: "no address was allowed for the connection"}
		}
		return pinnedDial(WithDirectHop(ctx), toolName, true, network, addr, at, nil)
	}
}

// GateOn reports whether ctx carries a target scope whose gate is on.
func GateOn(ctx context.Context) bool {
	_, on := renderedScope(ctx)
	return on
}

func (i *Interceptor) baseDialer() func(ctx context.Context, network, addr string) (net.Conn, error) {
	i.mu.RLock()
	defer i.mu.RUnlock()
	return i.dial
}

// dialTarget decides one connection of a gated scope and opens it. The asset
// block rules, exemptions and pins are those of the hook, on the target the
// address names, with a fresh lookup. URL rules are not matched: they ran on
// the URL at the hook and on each hop in RedirectCheck.
//
// The connection is the dialer's own: whatever proxy is set for other traffic
// and whatever state a pin was approved in, no proxy chooses this address, so
// no cover is name-only. A derived exemption dials the address as received.
// Every other cover (a stored exemption that holds, a pin that holds every
// address of the lookup, a grant) dials the addresses the lookup compared and
// nothing else; an address outside them fails closed.
//
// at, when not empty, is the one address another layer allowed for addr
// (PinnedDialerDirectAt): it is what a derived exemption or a gate switched
// off dials instead of addr, and any other cover dials it only if it is one of
// the addresses the lookup compared.
func (i *Interceptor) dialTarget(ctx context.Context, scope TargetScope, toolName, network, addr, at string) (net.Conn, error) {
	return i.dialTargetVia(ctx, scope, toolName, network, addr, at, nil)
}

func (i *Interceptor) dialTargetVia(ctx context.Context, scope TargetScope, toolName, network, addr, at string, dial func(context.Context, string, string) (net.Conn, error)) (net.Conn, error) {
	if dial == nil {
		dial = i.baseDialer()
	}
	open := addr
	if at != "" {
		open = at
	}
	input, _ := json.Marshal(map[string]string{"dial": addr})
	ctx = WithCall(ctx, toolName, input)
	t, err := addrTarget(network, addr)
	if err != nil {
		res := undeterminedTarget(ctx, scope, toolName, input, "the address of the connection could not be read ("+err.Error()+")")
		return nil, &dialError{code: res.Code, target: addr, reason: res.Reason}
	}
	// If the sandbox egress policy already resolved and validated this exact
	// address for a real hostname (ARTEX_SANDBOX=required mode: see
	// agent/sandbox.go and WithSandboxIdentity), check and pin this
	// connection on that hostname instead of the literal address it is
	// made to. Without this, a sandboxed connection is identified only by
	// its resolved IP, and a pin or approval granted for a hostname -- the
	// only way one is ever granted today -- can never match it. This adds
	// no second resolution: dialAddrs below still dials exactly the
	// address recorded here, nothing else.
	//
	// The recorded "host" is only ever promoted to a domain target when it
	// is not itself a literal IP: an operator can approve or scope a target
	// by a literal IP/CIDR today, and the sandbox dialer's own host (from
	// net.SplitHostPort) is exactly that literal IP whenever a tool dials
	// an address directly rather than through a name. Forcing such a dial
	// to TargetDomain would stop it from ever matching an IP- or
	// CIDR-scoped pin, exemption or grant -- a regression this must not
	// introduce. normalizeHost is the same canonicalization
	// WithSandboxIdentity already applied when it recorded host (and the one
	// every asset rule and operator-approved target is written in), so this
	// is a kind check on a value already in canonical form, not a second,
	// looser normalization that could disagree with it.
	var preresolved *preresolvedTarget
	if host, ips, ok := sandboxIdentitiesFor(ctx, addr); ok {
		if kind, canon, ok := normalizeHost(host, true); ok && kind == TargetDomain {
			ipStrs := make([]string, 0, len(ips))
			for _, ip := range ips {
				ipStrs = append(ipStrs, ip.String())
			}
			preresolved = &preresolvedTarget{host: canon, port: t.Port, ips: ipStrs}
			t.Kind, t.Host = TargetDomain, canon
		}
	} else if host, ip, ok := sandboxIdentityFor(ctx, addr); ok {
		if kind, canon, ok := normalizeHost(host, true); ok && kind == TargetDomain {
			preresolved = &preresolvedTarget{host: canon, port: t.Port, ips: []string{ip.String()}}
			t.Kind, t.Host = TargetDomain, canon
		}
	}
	blocked := func(res TargetResult) error {
		var cause error
		if res.Code == TargetGateUnavailable && ctx != nil && ctx.Err() != nil {
			cause = ctx.Err()
		}
		return &dialError{code: res.Code, target: t.String(), reason: res.Reason, err: cause}
	}
	c := &targetCheck{i: i, ctx: ctx, scope: scope, tool: toolName, input: input, fresh: true, direct: true, preresolved: preresolved}
	unpinned, res := c.run([]Target{t})
	if res.Code != "" {
		return nil, blocked(res)
	}
	if len(unpinned) > 0 {
		// Wait bound 0: the request is found or created, and the dial does not wait.
		scope.WaitBound = 0
		res = i.RequestTargets(ctx, scope, toolName, input, unpinned, nil)
		if res.Code == "" {
			// The gate was switched off meanwhile (#804): dial as with the gate off.
			return dial(ctx, network, open)
		}
		if res.Code == TargetApprovalPending {
			res.Reason = notCovered(unpinned[0], scope)
		}
		return nil, blocked(res)
	}
	if err := ctx.Err(); err != nil {
		return nil, &dialError{code: TargetGateUnavailable, target: t.String(), reason: err.Error(), err: err}
	}
	switch ct := c.checked[0]; ct.cover {
	case coverDerived:
		return dial(ctx, network, open)
	default:
		// coverScope lands here too: the grant covers the name, but the
		// connection is still bound to the addresses the decision compared,
		// as for an address-pinned cover.
		if at == "" {
			return dialAddrs(ctx, network, ct.ips, t.Port, dial)
		}
		ip, ok := comparedAddr(at, t.Port, ct.ips)
		if !ok {
			return nil, &dialError{code: TargetResolveFailed, target: t.String(), reason: fmt.Sprintf(
				"the address allowed for the connection, %s, is not one of the addresses the gate compared (%s): the name answered another address between the two lookups",
				at, strings.Join(ct.ips, ", "))}
		}
		return dialAddrs(ctx, network, []string{ip}, t.Port, dial)
	}
}

// comparedAddr returns the IP of at, an IP literal and a port, when the port is
// port and the IP is one of ips (canonical, as canonicalIPs writes them).
func comparedAddr(at string, port int, ips []string) (string, bool) {
	host, p, err := net.SplitHostPort(at)
	if err != nil || validPort(p) != port {
		return "", false
	}
	a, err := netip.ParseAddr(host)
	if err != nil {
		return "", false
	}
	ip := a.Unmap().WithZone("").String()
	return ip, slices.Contains(ips, ip)
}

// addrTarget reads the address net/http dials, host:port with the host in
// ASCII form and the port always written, as the target urlTarget reads from
// the URL.
func addrTarget(network, addr string) (Target, error) {
	switch network {
	case "tcp", "tcp4", "tcp6":
		return parseTargetAddr(addr)
	default:
		return Target{}, fmt.Errorf("network %q is not tcp", network)
	}
}

// addrTargetUDP reads the address a UDP relay datagram names.
func addrTargetUDP(network, addr string) (Target, error) {
	switch network {
	case "udp", "udp4", "udp6":
		return parseTargetAddr(addr)
	default:
		return Target{}, fmt.Errorf("network %q is not udp", network)
	}
}

func parseTargetAddr(addr string) (Target, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return Target{}, err
	}
	kind, h, ok := normalizeHost(host, true)
	if !ok || kind == TargetCIDR {
		return Target{}, fmt.Errorf("host %q", host)
	}
	t := Target{Kind: kind, Host: h, Port: validPort(port)}
	if t.Port == 0 {
		return Target{}, fmt.Errorf("port %q", port)
	}
	return t, nil
}

// dialAddrs connects to the addresses the decision compared, in their canonical
// order: the first that accepts wins. An address of the wrong family for tcp4
// or tcp6 is skipped. When every attempt fails, the last error is returned.
func (i *Interceptor) dialAddrs(ctx context.Context, network string, ips []string, port int) (net.Conn, error) {
	return dialAddrs(ctx, network, ips, port, i.baseDialer())
}

func dialAddrs(ctx context.Context, network string, ips []string, port int, dial func(context.Context, string, string) (net.Conn, error)) (net.Conn, error) {
	var last error = &net.AddrError{Err: "no suitable address found", Addr: strings.Join(ips, ", ")}
	for _, ip := range ips {
		a, err := netip.ParseAddr(ip)
		if err != nil || network == "tcp4" && !a.Is4() || network == "tcp6" && !a.Is6() {
			continue
		}
		conn, err := dial(ctx, network, net.JoinHostPort(ip, strconv.Itoa(port)))
		if err == nil {
			return conn, nil
		}
		last = err
	}
	return nil, last
}

// notCovered says why a connection needs an approval: the addresses the dial
// resolved, and the pin they fall outside of.
func notCovered(r TargetRequest, scope TargetScope) string {
	if r.Pin != nil {
		return fmt.Sprintf("%s now resolves to %s, outside pin v%d (%s) of %s",
			r.Host, strings.Join(r.ResolvedIPs, ", "), r.Pin.Version, strings.Join(r.Pin.PinnedIPs, ", "), scope.scopeName())
	}
	if r.Kind != TargetDomain || len(r.ResolvedIPs) == 0 {
		return fmt.Sprintf("%s is not approved for %s", r.Host, scope.scopeName())
	}
	return fmt.Sprintf("%s resolves to %s and is not approved for %s", r.Host, strings.Join(r.ResolvedIPs, ", "), scope.scopeName())
}

// dialError is what PinnedDialer returns for a connection it does not open.
// Both clients hand the error to the model as the tool result.
type dialError struct {
	code, target, reason string
	err                  error
}

func (e *dialError) Unwrap() error { return e.err }

func (e *dialError) Error() string {
	msg := "[ARTEX platform control, not target defense] " + e.code + ": the connection to " + e.target + " was not opened: " + e.reason + "."
	if e.code == TargetApprovalPending {
		msg += " An approval was requested. Retry the same call after the approval."
	}
	return msg + " Do not fetch the target with another tool or by its address."
}

// IsTargetBlocked reports whether err came from PinnedDialer / DialSOCKS5
// refusing a target before dialing (rule block, unpinned target, or unavailable
// target gate), returning its platform control code.
func IsTargetBlocked(err error) (string, bool) {
	var de *dialError
	if errors.As(err, &de) {
		return de.code, true
	}
	return "", false
}

// DialSOCKS5 enforces the platform's target gate before dialing a SOCKS5
// CONNECT destination, reusing the same policy functions as PinnedDialer:
//   - When ctx carries an enabled TargetScope, delegates directly to dialTarget
//     (asset block rules, exemptions, fresh DNS resolution, and pin checks).
//   - Otherwise enforces global asset block rules (domain, IP, and CIDR, before
//     and after fresh DNS resolution) and dials only the resolved addresses that
//     passed those rules.
func (i *Interceptor) DialSOCKS5(ctx context.Context, network, addr string) (net.Conn, error) {
	if i == nil {
		return baseDial(ctx, network, addr)
	}
	if scope, ok := TargetScopeFromContext(ctx); ok && scope.Enabled != nil && scope.Enabled() {
		return i.dialTarget(ctx, scope, "socks5", network, addr, "")
	}
	t, err := addrTarget(network, addr)
	if err != nil {
		return nil, &dialError{code: TargetGateUnavailable, target: addr, reason: "the address of the connection could not be read (" + err.Error() + ")"}
	}
	if i.targets == nil {
		return i.baseDialer()(ctx, network, addr)
	}
	ct, err := i.checkUnscopedTarget(ctx, "socks5", t)
	if err != nil {
		return nil, err
	}
	return i.dialAddrs(ctx, network, ct.ips, t.Port)
}

func (i *Interceptor) checkUnscopedTarget(ctx context.Context, tool string, t Target) (*checkedTarget, error) {
	rules, err := i.blockRules(ctx, db.TargetScopeRef{})
	if err != nil {
		return nil, &dialError{code: TargetGateUnavailable, target: t.String(), reason: "the asset rules could not be read: " + err.Error(), err: err}
	}
	ct := &checkedTarget{Target: t}
	if t.Kind != TargetDomain {
		ct.ips, ct.resolver, ct.resolvedAt = []string{t.Host}, literalResolver, time.Now().UTC()
	}
	if rule, hit := blockRule(rules, ct); hit {
		return nil, &dialError{code: TargetRuleBlocked, target: t.String(), reason: fmt.Sprintf("%s is blocked by an asset rule. %s", t, rule.Reason())}
	}
	if t.Kind == TargetDomain {
		c := &targetCheck{i: i, ctx: ctx, tool: tool, fresh: true}
		c.resolve(ct, true)
		if ct.err != nil {
			return nil, ct.err
		}
		if rule, hit := blockRule(rules, ct); hit {
			return nil, &dialError{code: TargetRuleBlocked, target: t.String(), reason: fmt.Sprintf("%s is blocked by an asset rule. %s", t, rule.Reason())}
		}
	}
	return ct, nil
}

// PinnedUDP4Resolver returns a per-datagram IPv4 destination resolver that
// enforces the platform's target gate identically to PinnedDialer. When scoped
// is true, a missing or incomplete TargetScope fails closed with
// TARGET_GATE_UNAVAILABLE.
func PinnedUDP4Resolver(toolName string, scoped bool) func(ctx context.Context, addr string) (*net.UDPAddr, error) {
	return func(ctx context.Context, addr string) (*net.UDPAddr, error) {
		scope, ok := TargetScopeFromContext(ctx)
		switch {
		case !ok && scoped:
			return nil, &dialError{code: TargetGateUnavailable, target: addr, reason: "the target scope of the session did not reach the connection"}
		case !ok:
			return resolvePlainUDP4(ctx, addr)
		case scope.Enabled == nil || !scope.Enabled():
			if scope.Interceptor != nil {
				return scope.Interceptor.ResolveUDP4(ctx, addr)
			}
			return resolvePlainUDP4(ctx, addr)
		case scope.Interceptor == nil:
			return nil, &dialError{code: TargetGateUnavailable, target: addr, reason: "the session's target scope carries no gate"}
		}
		return scope.Interceptor.resolveTargetUDP4(ctx, scope, toolName, addr)
	}
}

// ResolveUDP4 enforces the platform's target gate before forwarding a SOCKS5
// UDP ASSOCIATE datagram, reusing the exact same asset block rules, fresh DNS
// resolution, and TargetScope pin/exemption logic as DialSOCKS5 / PinnedDialer.
// Returns the first verified IPv4 *net.UDPAddr.
func (i *Interceptor) ResolveUDP4(ctx context.Context, addr string) (*net.UDPAddr, error) {
	if i == nil {
		return resolvePlainUDP4(ctx, addr)
	}
	if scope, ok := TargetScopeFromContext(ctx); ok && scope.Enabled != nil && scope.Enabled() {
		return i.resolveTargetUDP4(ctx, scope, "socks5-udp", addr)
	}
	t, err := addrTargetUDP("udp4", addr)
	if err != nil {
		return nil, &dialError{code: TargetGateUnavailable, target: addr, reason: "the address of the datagram could not be read (" + err.Error() + ")"}
	}
	if i.targets == nil {
		return resolvePlainUDP4(ctx, addr)
	}
	ct, err := i.checkUnscopedTarget(ctx, "socks5-udp", t)
	if err != nil {
		return nil, err
	}
	return firstIPv4UDPAddr(ct.ips, t.Port)
}

func (i *Interceptor) resolveTargetUDP4(ctx context.Context, scope TargetScope, toolName, addr string) (*net.UDPAddr, error) {
	input, _ := json.Marshal(map[string]string{"udp": addr})
	ctx = WithCall(ctx, toolName, input)
	t, err := addrTargetUDP("udp4", addr)
	if err != nil {
		res := undeterminedTarget(ctx, scope, toolName, input, "the address of the datagram could not be read ("+err.Error()+")")
		return nil, &dialError{code: res.Code, target: addr, reason: res.Reason}
	}
	blocked := func(res TargetResult) error {
		var cause error
		if res.Code == TargetGateUnavailable && ctx != nil && ctx.Err() != nil {
			cause = ctx.Err()
		}
		return &dialError{code: res.Code, target: t.String(), reason: res.Reason, err: cause}
	}
	c := &targetCheck{i: i, ctx: ctx, scope: scope, tool: toolName, input: input, fresh: true, direct: true}
	unpinned, res := c.run([]Target{t})
	if res.Code != "" {
		return nil, blocked(res)
	}
	if len(unpinned) > 0 {
		scope.WaitBound = 0
		res = i.RequestTargets(ctx, scope, toolName, input, unpinned, nil)
		if res.Code == "" {
			// The gate was switched off meanwhile (#804): resolve as with the gate off.
			return i.ResolveUDP4(ctx, addr)
		}
		if res.Code == TargetApprovalPending {
			res.Reason = notCovered(unpinned[0], scope)
		}
		return nil, blocked(res)
	}
	if err := ctx.Err(); err != nil {
		return nil, &dialError{code: TargetGateUnavailable, target: t.String(), reason: err.Error(), err: err}
	}
	switch ct := c.checked[0]; ct.cover {
	case coverDerived:
		return resolvePlainUDP4(ctx, addr)
	default:
		// A grant cover resolves like a pin: the datagram destination comes
		// from the addresses the decision compared.
		return firstIPv4UDPAddr(ct.ips, t.Port)
	}
}

func firstIPv4UDPAddr(ips []string, port int) (*net.UDPAddr, error) {
	for _, raw := range ips {
		a, err := netip.ParseAddr(raw)
		if err == nil && a.Is4() {
			return &net.UDPAddr{IP: net.IP(a.AsSlice()), Port: port}, nil
		}
	}
	return nil, &net.AddrError{Err: "no IPv4 address found", Addr: strings.Join(ips, ", ")}
}

func resolvePlainUDP4(ctx context.Context, addr string) (*net.UDPAddr, error) {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		return nil, fmt.Errorf("invalid udp port %q", portStr)
	}
	if ip := net.ParseIP(strings.Trim(host, "[]")); ip != nil {
		ip4 := ip.To4()
		if ip4 == nil {
			return nil, &net.AddrError{Err: "IPv6 UDP destination not supported", Addr: addr}
		}
		return &net.UDPAddr{IP: ip4, Port: port}, nil
	}
	ips, err := net.DefaultResolver.LookupIP(ctx, "ip4", host)
	if err != nil {
		return nil, err
	}
	for _, ip := range ips {
		if ip4 := ip.To4(); ip4 != nil {
			return &net.UDPAddr{IP: ip4, Port: port}, nil
		}
	}
	return nil, &net.AddrError{Err: "no IPv4 address found", Addr: addr}
}
