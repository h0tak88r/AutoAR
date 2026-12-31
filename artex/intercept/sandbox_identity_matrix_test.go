package intercept

import (
	"context"
	"net/netip"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// Matrix test for the review on ac3bcc2: WithSandboxIdentity and dialTarget
// must canonicalize a sandboxed hostname exactly as normalizeHost(host, true)
// does, the same way a target or an asset rule is canonicalized, or a
// whitespace-padded, differently-cased, non-dotted-decimal, or
// double-trailing-dot spelling of a name silently stops matching the pins,
// grants, and block rules written for it.

// idHost records a sandbox identity for host/ip on a fresh context and reads
// back what sandboxIdentityFor resolves for dialing literally to addr (the
// address the identity is supposed to cover). It reports whether an identity
// was recorded at all (WithSandboxIdentity may drop it) and, separately,
// whether sandboxIdentityFor then matched addr.
func idHost(t *testing.T, host string, ip netip.Addr, addr string) (gotHost string, recorded, matched bool) {
	t.Helper()
	base := WithSandboxIdentity(context.Background(), host, ip)
	_, recorded = base.Value(sandboxIdentityKey{}).(sandboxIdentity)
	gotHost, _, matched = sandboxIdentityFor(base, addr)
	return gotHost, recorded, matched
}

// Every form the review called out, canonicalized the same way normalizeHost
// canonicalizes a target or db.CanonicalInterceptDomain canonicalizes a rule.
// A host that normalizes to an IP or CIDR literal is dropped instead of being
// promoted to a domain identity (sandbox/policy.go and the operator's own
// literal-IP targets already cover that address; promoting it here would stop
// it from ever matching an IP- or CIDR-scoped pin, exemption, or grant).
func TestSandboxIdentityCanonicalizesHostForms(t *testing.T) {
	t.Parallel()
	const ipStr = "203.0.113.9"
	ip := netip.MustParseAddr(ipStr)
	addr := ipStr + ":443"

	for _, tc := range []struct {
		name       string
		host       string
		wantDomain bool   // false => dropped: the host normalizes to an IP/CIDR literal
		wantHost   string // canonical form, when wantDomain
	}{
		{"plain lowercase domain", "example.com", true, "example.com"},
		{"mixed case domain", "Example.COM", true, "example.com"},
		{"whitespace-padded domain (S1)", " example.com ", true, "example.com"},
		{"single trailing dot", "example.com.", true, "example.com"},
		{"double trailing dot", "example.com..", true, "example.com"},
		{"IDN", "bücher.example", true, "xn--bcher-kva.example"},
		{"IDN mixed case", "BÜCHER.example", true, "xn--bcher-kva.example"},

		{"whitespace-padded IPv4 literal (S1)", " 127.0.0.1 ", false, ""},
		{"IPv4 literal", "127.0.0.1", false, ""},
		{"IPv6 loopback", "::1", false, ""},
		{"IPv4-mapped IPv6", "::ffff:192.0.2.1", false, ""},
		{"hex IPv4", "0x7f000001", false, ""},
		{"octal IPv4", "0177.0.0.1", false, ""},
		{"decimal IPv4", "2130706433", false, ""},
		{"short IPv4", "127.1", false, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			gotHost, recorded, matched := idHost(t, tc.host, ip, addr)
			if recorded != tc.wantDomain {
				t.Fatalf("recorded = %v, want %v", recorded, tc.wantDomain)
			}
			if !tc.wantDomain {
				if matched {
					t.Fatalf("a host that is really an IP/CIDR literal matched as a domain identity")
				}
				return
			}
			if !matched || gotHost != tc.wantHost {
				t.Fatalf("host = %q, matched = %v; want %q, matched", gotHost, matched, tc.wantHost)
			}
		})
	}
}

// S1 end to end: the sandbox dialer's own host, as net.SplitHostPort hands it
// over unmodified, still canonicalizes correctly once spaces are involved. A
// space inside the brackets of an IPv6 literal is never produced by
// net.SplitHostPort, so this only exercises the bracket-free forms the real
// call sites (agent/sandbox.go, enrich/enrich.go) actually pass.
func TestSandboxIdentityCanonicalizesWhitespaceLikeTheReviewedFailure(t *testing.T) {
	t.Parallel()
	ip := netip.MustParseAddr("203.0.113.7")
	gotHost, recorded, matched := idHost(t, " example.com ", ip, "203.0.113.7:443")
	if !recorded || !matched || gotHost != "example.com" {
		t.Fatalf("host = %q, recorded = %v, matched = %v; want \"example.com\", recorded, matched", gotHost, recorded, matched)
	}
}

// A DNS rebind (or a proxy substituting its own address) must still fail to
// match, whatever canonicalization WithSandboxIdentity now does: the
// comparison is on the validated IP, never derived from the host string.
func TestSandboxIdentityRebindStillFailsToMatch(t *testing.T) {
	t.Parallel()
	ip1 := netip.MustParseAddr("203.0.113.7")
	ip2 := netip.MustParseAddr("203.0.113.9") // the rebind: a new_ip for the same name
	base := WithSandboxIdentity(context.Background(), "example.com", ip1)
	if _, _, ok := sandboxIdentityFor(base, "203.0.113.9:443"); ok {
		t.Fatalf("a dial to the rebound address matched the identity validated for %s", ip1)
	}
	// The originally validated address still matches.
	if host, gotIP, ok := sandboxIdentityFor(base, "203.0.113.7:443"); !ok || host != "example.com" || gotIP != ip1 {
		t.Fatalf("host=%q ip=%v ok=%v; want example.com/%v/true", host, gotIP, ok, ip1)
	}
	_ = ip2
}

// An IPv4-mapped IPv6 dial address still matches an identity validated on the
// unmapped form, and vice versa: the comparison unmaps both sides.
func TestSandboxIdentityMatchesAcrossIPv4MappedForm(t *testing.T) {
	t.Parallel()
	ip := netip.MustParseAddr("203.0.113.7")
	base := WithSandboxIdentity(context.Background(), "example.com", ip)
	if _, _, ok := sandboxIdentityFor(base, "[::ffff:203.0.113.7]:443"); !ok {
		t.Fatalf("an IPv4-mapped dial address did not match the unmapped identity")
	}
}

// dialTarget (through PinnedDialer) checks and pins a sandboxed connection on
// the canonical form of the hostname the sandbox egress policy validated, not
// on whatever spelling net.SplitHostPort happened to hand WithSandboxIdentity:
// a block rule stored in canonical form still catches a connection whose
// sandbox identity was recorded in a messy spelling.
func TestDialTargetBlockRuleMatchesCanonicalSandboxIdentity(t *testing.T) {
	t.Parallel()
	g, rec := dialGate(t)
	srv, _, port := pinnedServer(t, "unreachable")
	rec.route("203.0.113.7:"+port, srv.Listener.Addr().String())
	g.store.rules = []db.AssetInterceptRule{{Enabled: true, Kind: "exact_domain", Pattern: "example.com"}}

	ip := netip.MustParseAddr("203.0.113.7")
	ctx := WithSandboxIdentity(g.ctx(), " Example.COM. ", ip) // the messy spelling the review's case 2 relies on
	_, err := PinnedDialer("enrich", true)(ctx, "tcp", "203.0.113.7:"+port)
	if err == nil || !strings.Contains(err.Error(), TargetRuleBlocked) {
		t.Fatalf("dial: %v, want TARGET_RULE_BLOCKED", err)
	}
	if got := rec.calls(); len(got) != 0 {
		t.Fatalf("dialled %v, want nothing dialled under a block rule", got)
	}
	if got := g.store.outcomes(); len(got) != 1 || got[0] != "denied/rule_blocked" {
		t.Fatalf("rows %v, want one denied/rule_blocked row", got)
	}
}

// The matching positive case: a pin granted for the canonical domain still
// covers a sandboxed connection whose identity was recorded in a different,
// equivalent spelling (case, whitespace, a double trailing dot). The dial
// goes to the address the sandbox policy already validated, never a fresh
// lookup of the name.
func TestDialTargetPinMatchesCanonicalSandboxIdentity(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		host string
	}{
		{"exact canonical spelling", "example.com"},
		{"whitespace padded", " example.com "},
		{"mixed case", "Example.COM"},
		{"double trailing dot", "example.com.."},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g, rec := dialGate(t)
			srv, hits, port := pinnedServer(t, "pinned-by-sandbox-identity")
			rec.route("203.0.113.7:"+port, srv.Listener.Addr().String())
			p, err := strconv.Atoi(port)
			if err != nil {
				t.Fatal(err)
			}
			g.pin("example.com", p, "203.0.113.7")

			ip := netip.MustParseAddr("203.0.113.7")
			ctx := WithSandboxIdentity(g.ctx(), tc.host, ip)
			conn, err := PinnedDialer("enrich", true)(ctx, "tcp", "203.0.113.7:"+port)
			if err != nil {
				t.Fatalf("dial: %v", err)
			}
			conn.Close()
			if got := rec.calls(); len(got) != 1 || got[0] != "203.0.113.7:"+port {
				t.Fatalf("dialled %v, want the single pinned address", got)
			}
			if hits.Load() != 0 {
				// The test only opens the connection; it does not issue an HTTP
				// request, so the handler is never expected to run.
				t.Fatalf("the handler ran %d time(s) from a bare dial", hits.Load())
			}
		})
	}
}
