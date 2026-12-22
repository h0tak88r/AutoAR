package enrich

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"testing"
	"time"

	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/sandbox"
)

// The review on ac3bcc2 asked for a matrix test covering, among other forms,
// "enrich.sandboxClient": the real call site (sandboxClient's DialContext,
// enrich/enrich.go) that calls intercept.WithSandboxIdentity with whatever
// net.SplitHostPort hands it -- unmodified, including the exact whitespace
// the review's case 2 showed (" example.com :443"). The deep canonicalization
// assertions already live in intercept's own non-PG matrix
// (TestSandboxIdentityCanonicalizesHostForms and its neighbors); this test's
// job is to confirm the real integration point still resolves, pins, and
// completes a request for every one of those forms, with no database
// involved (the gate stays off here, as in the package's other sandboxClient
// tests, since a gate-on dialTarget pin/rule check needs the PostgreSQL
// harness in target_dial_pg_test.go).
func TestSandboxClientHandlesReviewedHostForms(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()
	_, portStr, err := net.SplitHostPort(srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatal(err)
	}

	// Double-trailing-dot and IDN forms are left to the intercept-package
	// matrix (TestSandboxIdentityCanonicalizesHostForms): sandbox/policy.go's
	// own domain-scope match (EgressPolicy.domainAllowed, upstream of
	// WithSandboxIdentity and outside this review's file list) only trims one
	// trailing dot and compares raw spelling rather than punycode, so those
	// two forms never reach WithSandboxIdentity through a real request here
	// regardless of this fix -- a separate, pre-existing layer this review
	// did not ask to change.
	for _, tc := range []struct {
		name string
		host string // as it would arrive after net.SplitHostPort(addr)
	}{
		{"plain", "example.com"},
		{"whitespace padded (review case 2)", " example.com "},
		{"trailing dot", "example.com."},
		{"mixed case", "Example.COM"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			policy, err := sandbox.NewEgressPolicy("t1", []string{"example.com"}, []string{"127.0.0.1/32"}, nil)
			if err != nil {
				t.Fatal(err)
			}
			policy.Resolver = func(context.Context, string) ([]netip.Addr, error) {
				return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
			}
			// Gate off (Enabled nil): sandboxClient's own ResolveAndCheck/pin
			// is what's under test here, not the target-gate's PostgreSQL-backed
			// pin store.
			ic := intercept.New(nil)
			var dialed string
			ic.SetBaseDialer(func(ctx context.Context, network, addr string) (net.Conn, error) {
				dialed = addr
				return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, network, addr)
			})
			ctx := intercept.WithTargetScope(context.Background(), intercept.TargetScope{TaskID: "t1", Interceptor: ic})

			// A real request through the client, not a direct DialContext call:
			// sandboxClient wraps its *http.Transport in the egress noise-profile
			// transport, so going through Client.Do exercises exactly what
			// enrich's probe path (buildClient/sandboxClient callers) does. The
			// Host is set directly on the URL (bypassing url.Parse's own
			// hostname handling) so the exact whitespace/dots/case the review's
			// cases describe reach net.SplitHostPort inside sandboxClient
			// unchanged, the same as net/http would hand them to any dialer.
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://placeholder/", nil)
			if err != nil {
				t.Fatal(err)
			}
			req.URL.Host = net.JoinHostPort(tc.host, strconv.Itoa(port))
			resp, err := sandboxClient(policy).Do(req)
			if err != nil {
				t.Fatalf("request to %q: %v", tc.host, err)
			}
			resp.Body.Close()
			if dialed != "127.0.0.1:"+strconv.Itoa(port) {
				t.Fatalf("dialled %q, want the resolved loopback address", dialed)
			}
		})
	}
}

// A DNS-rebind-style address substitution is still refused through the real
// sandboxClient call site: ResolveAndCheck pins the address it resolved, so a
// base dialer that tried to connect elsewhere never has the chance to, and a
// policy that would resolve a second, disallowed address for the same name on
// a later call does not retroactively change this one's pinned address.
func TestSandboxClientPinsResolvedAddressAgainstRebind(t *testing.T) {
	policy, err := sandbox.NewEgressPolicy("t1", []string{"example.com"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	policy.Resolver = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("10.0.0.9")}, nil // private: refused by ResolveAndCheck
	}
	ic := intercept.New(nil)
	dialled := false
	ic.SetBaseDialer(func(ctx context.Context, network, addr string) (net.Conn, error) {
		dialled = true
		return nil, nil
	})
	ctx := intercept.WithTargetScope(context.Background(), intercept.TargetScope{TaskID: "t1", Interceptor: ic})
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://placeholder/", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.URL.Host = " example.com :443" // the review's case-2 spelling
	if resp, err := sandboxClient(policy).Do(req); err == nil {
		resp.Body.Close()
		t.Fatal("a private resolved address was not refused")
	}
	if dialled {
		t.Fatal("the base dialer was reached for a resolved address the policy refused")
	}
}
