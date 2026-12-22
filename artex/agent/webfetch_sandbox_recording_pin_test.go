package agent

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/sandbox"
)

// Through the recording proxy the sandbox dialer only opens the proxy, and
// the proxy used to resolve and dial the target itself, with the panel's
// resolver and no destination check: the name the task policy approved and
// the address the panel reached were resolved apart. The task egress policy
// must open that connection too.
//
// Here "localhost" is in the task scope and the panel resolves it to
// 127.0.0.1, where a service the task must never reach listens (the canary).
func TestSandboxRecordingProxyUpstreamDialObeysThePolicy(t *testing.T) {
	if addrs, err := net.LookupHost("localhost"); err != nil || !slices.Contains(addrs, "127.0.0.1") {
		t.Skipf("localhost does not resolve to 127.0.0.1 here: %v %v", addrs, err)
	}
	var hits atomic.Int32
	canary := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = io.WriteString(w, "LOOPBACK_SECRET")
	}))
	defer canary.Close()
	_, port, _ := net.SplitHostPort(canary.Listener.Addr().String())

	tr := registerRealRecordingProxy(t)
	hop := SandboxProxyHop(tr.ProxyAddr())
	if hop == "" {
		t.Fatalf("no hop for the registered recording proxy %s", tr.ProxyAddr())
	}
	pu, _ := url.Parse(tr.ProxyAddr())
	// fetch sends one request for http://localhost:<canary port>/secret through
	// the recording proxy, as WebFetch does for a task whose policy is pol.
	fetch := func(pol *sandbox.EgressPolicy) (int, string) {
		client := &http.Client{Timeout: 15 * time.Second, Transport: &http.Transport{
			Proxy:             http.ProxyURL(pu),
			DisableKeepAlives: true,
			DialContext:       sandboxScopeDialContextDynamic("WebFetch", func(context.Context) *sandbox.EgressPolicy { return pol }, hop, nil),
		}}
		resp, err := client.Get("http://localhost:" + port + "/secret")
		if err != nil {
			return 0, err.Error()
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(raw)
	}

	// The policy resolves the name to an address it allows; the panel
	// resolves it to another one. The connection goes to the policy's.
	t.Run("the policy's resolution is the one dialled", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.2:"+port)
		if err != nil {
			t.Skipf("cannot listen on 127.0.0.2:%s: %v", port, err)
		}
		approved := &http.Server{ReadHeaderTimeout: 5 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, "approved address")
		})}
		go func() { _ = approved.Serve(ln) }()
		defer approved.Close()

		pol, err := sandbox.NewEgressPolicy("recording-pin", []string{"localhost"}, []string{"127.0.0.2/32"}, nil)
		if err != nil {
			t.Fatal(err)
		}
		pol.Resolver = func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("127.0.0.2")}, nil
		}
		hits.Store(0)
		status, body := fetch(pol)
		if n := hits.Load(); n != 0 || strings.Contains(body, "LOOPBACK_SECRET") {
			t.Fatalf("the recording proxy resolved the name itself and reached the canary %d time(s): status %d, body %q", n, status, body)
		}
		if status != http.StatusOK || body != "approved address" {
			t.Fatalf("status %d, body %q, want the answer of the address the policy resolved", status, body)
		}
	})

	// Later calls of a run reuse the pinned proxy connection: each upstream
	// connection is checked by the policy of that moment, not by the one that
	// opened the proxy connection.
	t.Run("a reused proxy connection follows the current policy", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.2:"+port)
		if err != nil {
			t.Skipf("cannot listen on 127.0.0.2:%s: %v", port, err)
		}
		approved := &http.Server{ReadHeaderTimeout: 5 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, "approved address")
		})}
		go func() { _ = approved.Serve(ln) }()
		defer approved.Close()

		policyFor := func(domains ...string) *sandbox.EgressPolicy {
			pol, err := sandbox.NewEgressPolicy("recording-pin", domains, []string{"127.0.0.2/32"}, nil)
			if err != nil {
				t.Fatal(err)
			}
			pol.Resolver = func(context.Context, string) ([]netip.Addr, error) {
				return []netip.Addr{netip.MustParseAddr("127.0.0.2")}, nil
			}
			return pol
		}
		var current atomic.Pointer[sandbox.EgressPolicy]
		current.Store(policyFor("first.test", "second.test"))
		client := &http.Client{Timeout: 15 * time.Second, Transport: &http.Transport{
			Proxy:       http.ProxyURL(pu),
			DialContext: sandboxScopeDialContextDynamic("WebFetch", func(context.Context) *sandbox.EgressPolicy { return current.Load() }, hop, nil),
		}}
		defer client.CloseIdleConnections()
		get := func(host string) (status int, body string, reused bool) {
			t.Helper()
			trace := &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) { reused = info.Reused }}
			req, err := http.NewRequestWithContext(httptrace.WithClientTrace(context.Background(), trace), http.MethodGet, "http://"+host+":"+port+"/", nil)
			if err != nil {
				t.Fatal(err)
			}
			resp, err := client.Do(req)
			if err != nil {
				t.Fatalf("%s: %v", host, err)
			}
			defer resp.Body.Close()
			raw, _ := io.ReadAll(resp.Body)
			return resp.StatusCode, string(raw), reused
		}
		if status, body, _ := get("first.test"); status != http.StatusOK || body != "approved address" {
			t.Fatalf("first.test: status %d, body %q", status, body)
		}
		// The operator narrows the scope while the run goes on.
		current.Store(policyFor("first.test"))
		status, body, reused := get("second.test")
		if !reused {
			t.Fatal("the second request opened a new proxy connection: nothing was checked on the pinned one")
		}
		if status == http.StatusOK {
			t.Fatalf("a host the current policy refuses was served over the pinned connection: %q", body)
		}
	})

	// The policy resolves the name to an address it refuses (loopback, as
	// after a rebinding): nothing is dialled.
	t.Run("an address the policy refuses is not dialled", func(t *testing.T) {
		pol, err := sandbox.NewEgressPolicy("recording-pin", []string{"localhost"}, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		var resolved atomic.Int32
		pol.Resolver = func(context.Context, string) ([]netip.Addr, error) {
			resolved.Add(1)
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		}
		hits.Store(0)
		status, body := fetch(pol)
		if n := hits.Load(); n != 0 || strings.Contains(body, "LOOPBACK_SECRET") {
			t.Fatalf("the recording proxy reached loopback %d time(s) for a sandbox tool: status %d, body %q", n, status, body)
		}
		if status == http.StatusOK {
			t.Fatalf("the request was served: status %d, body %q", status, body)
		}
		if resolved.Load() == 0 {
			t.Fatal("the task egress policy was not asked for the recording proxy's upstream connection")
		}
	})
}
