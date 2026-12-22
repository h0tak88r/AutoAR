package agent

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Autumn-27/artex/sandbox"
)

// registerRecordingProxy registers proxyURL as the recording proxy for one
// test, with a pin that only counts: the proxies of these tests answer
// themselves and open no upstream connection. It returns the number of
// connections pinned so far.
func registerRecordingProxy(t *testing.T, proxyURL string) func() int {
	t.Helper()
	var pinned atomic.Int32
	SetSandboxRecordingProxy(proxyURL, func(_ context.Context, local net.Addr, _ string, dial func(context.Context, string, string, func(context.Context, string, string) (net.Conn, error)) (net.Conn, error)) (func(), error) {
		if local == nil || dial == nil {
			t.Error("pin called without the connection's address or the checked dialer")
		}
		pinned.Add(1)
		return func() {}, nil
	})
	t.Cleanup(func() { SetSandboxRecordingProxy("", nil) })
	return func() int { return int(pinned.Load()) }
}

// recordingProxyCtx is the context of a run in scope allowed.example with no
// scope CIDR: loopback, where the recording proxy listens, is not in scope.
func recordingProxyCtx() context.Context {
	ctx := WithSandboxRunInfo(context.Background(), SandboxRunInfo{
		TaskID:       "wf-recording",
		ScopeDomains: []string{"allowed.example"},
	})
	return sandbox.WithResolver(ctx, offlineResolver(map[string]string{
		"allowed.example":     "203.0.113.10",
		"www.allowed.example": "203.0.113.11",
		"evil.example":        "203.0.113.66",
		"rebind.example":      "127.0.0.1",
	}))
}

func TestSandboxProxyHop(t *testing.T) {
	if got := SandboxProxyHop("http://127.0.0.1:8788"); got != "" {
		t.Fatalf("no recording proxy registered: hop = %q, want none", got)
	}
	// An address without a pin is no hop: the proxy would dial unchecked.
	SetSandboxRecordingProxy("http://127.0.0.1:8788", nil)
	if got := SandboxProxyHop("http://127.0.0.1:8788"); got != "" {
		t.Fatalf("recording proxy registered without a pin: hop = %q, want none", got)
	}
	registerRecordingProxy(t, "http://127.0.0.1:8788")
	for proxy, want := range map[string]string{
		"http://127.0.0.1:8788":           "127.0.0.1:8788",
		"127.0.0.1:8788":                  "127.0.0.1:8788",
		" http://127.0.0.1:8788 ":         "127.0.0.1:8788",
		"http://127.0.0.1:8789":           "",
		"http://127.0.0.2:8788":           "",
		"http://localhost:8788":           "",
		"http://user:pass@127.0.0.1:8788": "",
		"socks5://127.0.0.1:8788":         "",
		"https://127.0.0.1:8788":          "",
		"http://127.0.0.1":                "",
		"":                                "",
	} {
		if got := SandboxProxyHop(proxy); got != want {
			t.Errorf("SandboxProxyHop(%q) = %q, want %q", proxy, got, want)
		}
	}
}

// The sandbox dialer opens the registered recording proxy, and only it: any
// other loopback address, the proxy's name instead of its address, or a dialer
// without a hop is still checked against the task egress policy.
func TestSandboxDialerOpensOnlyTheRecordingProxyHop(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	other, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()

	addr := ln.Addr().String()
	pinned := registerRecordingProxy(t, "http://"+addr)
	hop := SandboxProxyHop("http://" + addr)
	if hop != addr {
		t.Fatalf("hop = %q, want %q", hop, addr)
	}
	pol, err := sandbox.NewEgressPolicy("hop", []string{"allowed.example"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	policyFn := func(context.Context) *sandbox.EgressPolicy { return pol }
	ctx := context.Background()

	conn, err := sandboxScopeDialContextDynamic("WebFetch", policyFn, hop, nil)(ctx, "tcp", addr)
	if err != nil {
		t.Fatalf("dial of the recording proxy refused: %v", err)
	}
	conn.Close()
	if pinned() != 1 {
		t.Fatalf("the recording proxy connection was pinned %d time(s), want 1", pinned())
	}

	_, port, _ := net.SplitHostPort(addr)
	for name, tc := range map[string]struct{ hop, addr string }{
		"other loopback port":       {hop, other.Addr().String()},
		"proxy name, not address":   {hop, net.JoinHostPort("localhost", port)},
		"no hop for this tool":      {"", addr},
		"metadata address":          {hop, "169.254.169.254:80"},
		"other loopback, same port": {hop, net.JoinHostPort("127.0.0.2", port)},
	} {
		if c, err := sandboxScopeDialContextDynamic("WebFetch", policyFn, tc.hop, nil)(ctx, "tcp", tc.addr); err == nil {
			c.Close()
			t.Errorf("%s: dial of %s allowed, want the egress policy refusal", name, tc.addr)
		} else if !strings.Contains(err.Error(), "sandbox WebFetch blocked") {
			t.Errorf("%s: err = %v, want a sandbox refusal", name, err)
		}
	}

	if _, err := sandboxScopeDialContextDynamic("WebFetch", func(context.Context) *sandbox.EgressPolicy { return nil }, hop, nil)(ctx, "tcp", addr); err == nil ||
		!strings.Contains(err.Error(), "missing task egress policy") {
		t.Fatalf("nil policy: err = %v, want a refusal before the hop", err)
	}
	if pinned() != 1 {
		t.Fatalf("a refused dial was pinned: %d pins, want 1", pinned())
	}

	// A pin that fails, or a pin withdrawn after the transport was built,
	// refuses the hop: the proxy is never reached unpinned.
	SetSandboxRecordingProxy("http://"+addr, func(context.Context, net.Addr, string, func(context.Context, string, string, func(context.Context, string, string) (net.Conn, error)) (net.Conn, error)) (func(), error) {
		return nil, errors.New("no pin")
	})
	if c, err := sandboxScopeDialContextDynamic("WebFetch", policyFn, hop, nil)(ctx, "tcp", addr); err == nil || !strings.Contains(err.Error(), "sandbox WebFetch blocked") {
		if c != nil {
			c.Close()
		}
		t.Fatalf("failing pin: err = %v, want a sandbox refusal", err)
	}
	SetSandboxRecordingProxy("http://"+addr, nil)
	if c, err := sandboxScopeDialContextDynamic("WebFetch", policyFn, hop, nil)(ctx, "tcp", addr); err == nil || !strings.Contains(err.Error(), "sandbox WebFetch blocked") {
		if c != nil {
			c.Close()
		}
		t.Fatalf("withdrawn pin: err = %v, want a sandbox refusal", err)
	}
}

// With traffic capture on, WebFetch goes through the recording proxy on
// loopback. In ARTEX_SANDBOX=required mode it now reaches the proxy without
// loopback in the task scope, and the target and every redirect hop are still
// checked against the egress policy before the proxy is asked for them.
func TestSandboxWebFetchThroughRecordingProxy(t *testing.T) {
	pinNoiseOff(t)
	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired})
	t.Cleanup(func() { SetSandboxExecutor(nil) })

	const first = "http://allowed.example/start"

	t.Run("unregistered proxy is still refused", func(t *testing.T) {
		SetSandboxRecordingProxy("", nil)
		proxy, seen := redirectProxy(t, first, "http://www.allowed.example/next")
		text, isErr := callWebFetch(t, recordingProxyCtx(), proxy.URL, first)
		if !isErr || !strings.Contains(text, "is not in task scope CIDRs") {
			t.Fatalf("want the loopback proxy refused, got isError=%v text=%q", isErr, text)
		}
		if got := seen(); len(got) != 0 {
			t.Fatalf("proxy log = %q, want no request", got)
		}
	})

	t.Run("in-scope target and hop are fetched", func(t *testing.T) {
		const location = "http://www.allowed.example/next"
		proxy, seen := redirectProxy(t, first, location)
		registerRecordingProxy(t, proxy.URL)
		text, isErr := callWebFetch(t, recordingProxyCtx(), proxy.URL, first)
		if isErr || !strings.Contains(text, "PROXIED_BODY") {
			t.Fatalf("want the fetch to go through the recording proxy, got isError=%v text=%q", isErr, text)
		}
		if got := seen(); len(got) != 2 || got[0] != first || got[1] != location {
			t.Fatalf("proxy log = %q, want %s then %s", got, first, location)
		}
	})

	t.Run("out-of-scope target never reaches the proxy", func(t *testing.T) {
		proxy, seen := redirectProxy(t, first, "http://www.allowed.example/next")
		registerRecordingProxy(t, proxy.URL)
		for _, u := range []string{
			"http://evil.example/",
			"http://169.254.169.254/latest/meta-data/",
			"http://127.0.0.1:8787/api/settings",
			"http://rebind.example/",
			proxy.URL + "/",
		} {
			text, isErr := callWebFetch(t, recordingProxyCtx(), proxy.URL, u)
			if !isErr || !strings.Contains(text, "sandbox WebFetch blocked") {
				t.Fatalf("%s: want a sandbox refusal, got isError=%v text=%q", u, isErr, text)
			}
		}
		if got := seen(); len(got) != 0 {
			t.Fatalf("proxy log = %q, want no request", got)
		}
	})

	for name, location := range map[string]string{
		"imds":           "http://169.254.169.254/latest/meta-data/iam/security-credentials/",
		"loopback":       "http://127.0.0.1:8787/api/settings",
		"out-of-scope":   "http://evil.example/collect",
		"rebind-to-loop": "http://rebind.example/",
	} {
		t.Run("redirect to "+name+" is refused", func(t *testing.T) {
			proxy, seen := redirectProxy(t, first, location)
			registerRecordingProxy(t, proxy.URL)
			text, isErr := callWebFetch(t, recordingProxyCtx(), proxy.URL, first)
			if !isErr || !strings.Contains(text, "sandbox WebFetch blocked redirect") {
				t.Fatalf("want a sandbox redirect refusal, got isError=%v text=%q", isErr, text)
			}
			if got := seen(); len(got) != 1 || got[0] != first {
				t.Fatalf("proxy log = %q, want only %s", got, first)
			}
		})
	}

	t.Run("redirect to the recording proxy itself is refused", func(t *testing.T) {
		var self string
		var asked []string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			asked = append(asked, r.URL.String())
			if r.URL.String() == first {
				http.Redirect(w, r, self+"/admin", http.StatusFound)
				return
			}
			_, _ = w.Write([]byte("PROXIED_BODY"))
		}))
		defer srv.Close()
		self = srv.URL
		registerRecordingProxy(t, srv.URL)
		text, isErr := callWebFetch(t, recordingProxyCtx(), srv.URL, first)
		if !isErr || !strings.Contains(text, "sandbox WebFetch blocked redirect") {
			t.Fatalf("want a sandbox redirect refusal, got isError=%v text=%q", isErr, text)
		}
		if len(asked) != 1 || asked[0] != first {
			t.Fatalf("proxy log = %q, want only %s", asked, first)
		}
	})
}
