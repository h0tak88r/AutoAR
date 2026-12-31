package server

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/sandbox"
)

// dnsTable answers lookups from a table, without the network; a name it does
// not know fails as a lookup error would.
func dnsTable(answers map[string][]string) func(context.Context, string) ([]netip.Addr, error) {
	return func(_ context.Context, host string) ([]netip.Addr, error) {
		ips, ok := answers[host]
		if !ok {
			return nil, errors.New("lookup " + host + ": no such host")
		}
		out := make([]netip.Addr, 0, len(ips))
		for _, ip := range ips {
			out = append(out, netip.MustParseAddr(ip))
		}
		return out, nil
	}
}

// proxyDNSCtx is a sandbox run whose scope lists allowed.example and the
// loopback proxy, with lookups answered by answers.
func proxyDNSCtx(answers map[string][]string) context.Context {
	return sandbox.WithResolver(sandboxCtx([]string{"allowed.example"}, []string{"127.0.0.1/32"}), dnsTable(answers))
}

// Through an explicit proxy in scope, the panel dials the proxy and the proxy
// resolves the target: the target is checked by CheckURL alone. A target whose
// lookup fails is refused before the proxy is dialled; an in-scope target that
// resolves to a public address still goes through the same proxy.
func TestSandboxHTTPToolProxyRefusesTargetDNSError(t *testing.T) {
	sandboxRequired(t)
	proxy, proxyHits := canaryServer(t, "127.0.0.1", nil)
	ctx := proxyDNSCtx(map[string][]string{"ok.allowed.example": {"203.0.113.10"}})

	res := runHTTPSpec(t, ctx, map[string]any{"method": "GET", "url": "http://nxdomain.allowed.example/", "proxy": proxy.URL})
	if !res.IsError || !strings.Contains(res.Flatten(), "TARGET_RESOLVE_FAILED") {
		t.Fatalf("target with a failed lookup not refused: isError=%v text=%q", res.IsError, res.Flatten())
	}
	if n := proxyHits.Load(); n != 0 {
		t.Fatalf("proxy received %d request(s) for a target whose lookup failed", n)
	}

	res = runHTTPSpec(t, ctx, map[string]any{"method": "GET", "url": "http://ok.allowed.example/", "proxy": proxy.URL})
	if res.IsError || !strings.Contains(res.Flatten(), "CANARY_BODY") || proxyHits.Load() != 1 {
		t.Fatalf("resolved in-scope target through the proxy: isError=%v text=%q proxy hits=%d", res.IsError, res.Flatten(), proxyHits.Load())
	}
}

// A target answering the metadata address next to a public one is refused
// before the proxy, which would pick its own answer, is dialled.
func TestSandboxHTTPToolProxyRefusesDualAMetadataTarget(t *testing.T) {
	sandboxRequired(t)
	proxy, proxyHits := canaryServer(t, "127.0.0.1", nil)
	ctx := proxyDNSCtx(map[string][]string{"dual.allowed.example": {"169.254.169.254", "203.0.113.10"}})

	res := runHTTPSpec(t, ctx, map[string]any{"method": "GET", "url": "http://dual.allowed.example/latest/meta-data/", "proxy": proxy.URL})
	if !res.IsError || !strings.Contains(res.Flatten(), "egress denied") {
		t.Fatalf("dual-A metadata target not refused: isError=%v text=%q", res.IsError, res.Flatten())
	}
	if n := proxyHits.Load(); n != 0 {
		t.Fatalf("proxy received %d request(s) for a dual-A metadata target", n)
	}
}

// Every transport the sandbox builds for an http tool call has keep-alive off
// and the sandbox dialer: direct with the gate off or on, an operator proxy,
// and the recording proxy setting falling back to the global proxy.
func TestSandboxHTTPTransportKeepAlivesOff(t *testing.T) {
	t.Parallel()
	policy := agent.SandboxEgressPolicy(sandboxCtx([]string{"allowed.example"}, []string{"127.0.0.1/32"}))
	gateOn := intercept.WithTargetScope(context.Background(), intercept.TargetScope{TaskID: "7", Enabled: func() bool { return true }})
	s := &Server{m: &Manager{globalProxy: "http://127.0.0.1:3128"}}
	direct := "http://api.allowed.example/"
	for _, c := range []struct {
		name string
		ctx  context.Context
		spec httpExec
	}{
		{"direct, gate off", context.Background(), httpExec{URL: direct}},
		{"direct, gate on", gateOn, httpExec{URL: direct}},
		{"operator proxy", context.Background(), httpExec{URL: direct, Proxy: "http://127.0.0.1:8080"}},
		{"operator proxy, gate on", gateOn, httpExec{URL: direct, Proxy: "127.0.0.1:8080"}},
		{"recording proxy via the global proxy", context.Background(), httpExec{URL: direct, UseRecordingProxy: true}},
	} {
		base, _ := s.httpToolTransport(c.ctx, "probe", s.chooseHTTPToolProxy(c.spec))
		tr := sandboxHTTPTransport(base, func(context.Context) *sandbox.EgressPolicy { return policy }, nil)
		if tr == nil || tr.DialContext == nil {
			t.Fatalf("%s: transport %+v, want one with the sandbox dialer", c.name, tr)
		}
		if !tr.DisableKeepAlives {
			t.Fatalf("%s: DisableKeepAlives = false, want keep-alive off on every sandbox transport", c.name)
		}
	}
}
