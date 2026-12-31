package server

import (
	"context"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/sandbox"
)

// An http tool with use_recording_proxy goes through the recording proxy on
// loopback while capture is on. In ARTEX_SANDBOX=required mode the transport
// opens that proxy as a hop without loopback in the task scope; without the
// hop, or for any other loopback address, the dial is still refused, and the
// target and every redirect hop stay checked against the egress policy.
func TestSandboxHTTPTransportOpensRecordingProxyHop(t *testing.T) {
	sandboxRequired(t)
	proxy, hits := canaryServer(t, "127.0.0.1", nil)
	// The canary answers itself and opens no upstream connection: its pin
	// only counts the connections the transport pinned.
	var pinned atomic.Int32
	agent.SetSandboxRecordingProxy(proxy.URL, func(context.Context, net.Addr, string, func(context.Context, string, string, func(context.Context, string, string) (net.Conn, error)) (net.Conn, error)) (func(), error) {
		pinned.Add(1)
		return func() {}, nil
	})
	t.Cleanup(func() { agent.SetSandboxRecordingProxy("", nil) })

	pol, err := sandbox.NewEgressPolicy("custom-http-recording", []string{"allowed.example"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	pol.Resolver = dnsTable(map[string][]string{"allowed.example": {"203.0.113.10"}})
	policyFn := func(context.Context) *sandbox.EgressPolicy { return pol }
	pu, _ := url.Parse(proxy.URL)
	newTransport := func(hop string) *http.Transport {
		return sandboxHTTPTransportVia(&http.Transport{Proxy: http.ProxyURL(pu)}, policyFn, hop, nil)
	}
	get := func(tr *http.Transport, target string) (*http.Response, error) {
		req, _ := http.NewRequest(http.MethodGet, target, nil)
		return (&http.Client{Transport: tr}).Do(req)
	}

	hop := agent.SandboxProxyHop(proxy.URL)
	if hop != pu.Host {
		t.Fatalf("hop = %q, want %q", hop, pu.Host)
	}
	resp, err := get(newTransport(hop), "http://allowed.example/")
	if err != nil {
		t.Fatalf("request through the recording proxy refused: %v", err)
	}
	resp.Body.Close()
	if hits.Load() != 1 || pinned.Load() != 1 {
		t.Fatalf("recording proxy hits = %d, pinned connections = %d, want 1 and 1", hits.Load(), pinned.Load())
	}

	if _, err := get(newTransport(""), "http://allowed.example/"); err == nil || !strings.Contains(err.Error(), "not in task scope CIDRs") {
		t.Fatalf("without the hop: err = %v, want the loopback proxy refused", err)
	}
	other, otherHits := canaryServer(t, "127.0.0.1", nil)
	ou, _ := url.Parse(other.URL)
	tr := sandboxHTTPTransportVia(&http.Transport{Proxy: http.ProxyURL(ou)}, policyFn, hop, nil)
	if _, err := get(tr, "http://allowed.example/"); err == nil || !strings.Contains(err.Error(), "not in task scope CIDRs") {
		t.Fatalf("another loopback proxy: err = %v, want a refusal", err)
	}
	if otherHits.Load() != 0 || hits.Load() != 1 || pinned.Load() != 1 {
		t.Fatalf("hits: recording=%d other=%d pinned=%d, want 1, 0 and 1", hits.Load(), otherHits.Load(), pinned.Load())
	}
}

// The redirect check of an http tool call still refuses a hop to the metadata
// address or loopback when the call goes through the recording proxy.
func TestSandboxHTTPToolRecordingProxyRedirectStillChecked(t *testing.T) {
	t.Parallel()
	pol, err := sandbox.NewEgressPolicy("custom-http-recording", []string{"allowed.example"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	pol.Resolver = dnsTable(map[string][]string{"allowed.example": {"203.0.113.10"}})
	check := sandboxRedirectCheck(func(context.Context) *sandbox.EgressPolicy { return pol }, func(*http.Request, []*http.Request) error { return nil })
	via, _ := http.NewRequest(http.MethodGet, "http://allowed.example/", nil)
	for _, u := range []string{"http://169.254.169.254/latest/meta-data/", "http://127.0.0.1:8788/", "http://127.0.0.1:8787/api/settings"} {
		req, _ := http.NewRequest(http.MethodGet, u, nil)
		if err := check(req, []*http.Request{via}); err == nil || !strings.Contains(err.Error(), "sandbox http tool blocked redirect") {
			t.Fatalf("%s: err = %v, want a refusal", u, err)
		}
	}
}
