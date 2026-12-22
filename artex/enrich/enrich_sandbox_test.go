package enrich

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/sandbox"
)

// A probe scheduled while ARTEX_SANDBOX=required must use the task egress policy,
// not the recording proxy: loopback, IMDS and RFC1918 are refused even when the
// target name is in scope and resolves there.
func TestSandboxPolicyBlocksInternalProbes(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	accepted := make(chan struct{}, 4)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepted <- struct{}{}
			c.Close()
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port

	policy, err := sandbox.NewEgressPolicy("t1", []string{"allowed.example"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	policy.Resolver = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
	}
	e := New(nil, nil, 1)
	e.SetSandboxPolicy(func(context.Context) *sandbox.EgressPolicy { return policy })
	defer e.Close()

	for _, target := range []string{
		"http://127.0.0.1:" + strconv.Itoa(port) + "/",
		"http://169.254.169.254/",
		"http://10.0.0.1/",
		"http://allowed.example:" + strconv.Itoa(port) + "/",
	} {
		e.doHTTP(context.Background(), 1, target)
	}
	select {
	case <-accepted:
		t.Fatal("a sandboxed probe connected to a forbidden target")
	case <-time.After(100 * time.Millisecond):
	}
}

// The sandbox dialer resolves and pins the target itself: a name in scope that
// answers a private address is refused before any connection, even when the URL
// check is bypassed.
func TestSandboxDialerPinsResolvedAddress(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	accepted := make(chan struct{}, 1)
	go func() {
		c, err := ln.Accept()
		if err == nil {
			accepted <- struct{}{}
			c.Close()
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port

	policy, err := sandbox.NewEgressPolicy("t1", []string{"allowed.example"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	policy.Resolver = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
	}
	if _, err := sandboxClient(policy).Get("http://allowed.example:" + strconv.Itoa(port) + "/"); err == nil {
		t.Fatal("the sandbox dialer connected to a name resolving to loopback")
	}
	select {
	case <-accepted:
		t.Fatal("the sandbox dialer opened a connection to loopback")
	case <-time.After(100 * time.Millisecond):
	}
}

// A target explicitly inside the task scope CIDRs still probes normally through
// the sandbox transport.
func TestSandboxClientAllowsScopedTarget(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	policy, err := sandbox.NewEgressPolicy("t1", nil, []string{"127.0.0.1/32"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx := intercept.WithTargetScope(context.Background(), intercept.TargetScope{TaskID: "t1"})
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := sandboxClient(policy).Do(req)
	if err != nil {
		t.Fatalf("scoped target refused: %v", err)
	}
	resp.Body.Close()
}

// The sandbox policy narrows the target gate, it does not replace it: a target
// inside the sandbox scope is still refused without a target scope, and under a
// gated scope that does not decide it.
func TestSandboxClientKeepsTargetGate(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
	}))
	defer srv.Close()

	policy, err := sandbox.NewEgressPolicy("t1", nil, []string{"127.0.0.1/32"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	gated := intercept.WithTargetScope(context.Background(), intercept.TargetScope{
		TaskID: "t1", Enabled: func() bool { return true },
	})
	for name, ctx := range map[string]context.Context{"no target scope": context.Background(), "gate on": gated} {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL, nil)
		if err != nil {
			t.Fatal(err)
		}
		if resp, err := sandboxClient(policy).Do(req); err == nil {
			resp.Body.Close()
			t.Fatalf("%s: the sandbox client skipped the target gate", name)
		}
	}
	if hits.Load() != 0 {
		t.Fatalf("the target received %d request(s)", hits.Load())
	}
}

type countingRoundTripper struct{ calls *atomic.Int32 }

func (c countingRoundTripper) RoundTrip(*http.Request) (*http.Response, error) {
	c.calls.Add(1)
	return nil, errors.New("normal client used")
}

// doHTTP must select the sandbox client when the policy hook is set: the normal
// recording-proxy client would otherwise be used even in required mode.
func TestDoHTTPUsesSandboxClient(t *testing.T) {
	var normalCalls atomic.Int32
	e := New(nil, nil, 1)
	defer e.Close()
	e.client = &http.Client{Transport: countingRoundTripper{calls: &normalCalls}}
	policy, err := sandbox.NewEgressPolicy("t1", nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	e.SetSandboxPolicy(func(context.Context) *sandbox.EgressPolicy { return policy })
	e.doHTTP(context.Background(), 1, "http://127.0.0.1:1/")
	if n := normalCalls.Load(); n != 0 {
		t.Fatalf("doHTTP used the normal client %d time(s) under a sandbox policy", n)
	}
}

// A DNS job takes the decisions a probe of the name takes. While the sandbox is
// required, a name outside the task's sandbox egress scope is not looked up,
// even when the target gate does not decide (gate off); without a target scope
// nothing is looked up at all.
func TestLookupAllowedFollowsSandboxScope(t *testing.T) {
	policy, err := sandbox.NewEgressPolicy("7", []string{"lab.test"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	gateOff := intercept.WithTargetScope(context.Background(), intercept.TargetScope{TaskID: "7"})
	e := &Engine{}
	if err := e.lookupAllowed(gateOff, "exfil.example"); err != nil {
		t.Fatalf("gate off, sandbox not required: %v, want the lookup to run", err)
	}
	e.SetSandboxPolicy(func(context.Context) *sandbox.EgressPolicy { return policy })
	if err := e.lookupAllowed(gateOff, "api.lab.test"); err != nil {
		t.Fatalf("name in the sandbox scope: %v, want the lookup to run", err)
	}
	if err := e.lookupAllowed(gateOff, "exfil.example"); err == nil {
		t.Fatal("name outside the sandbox scope: the lookup would run")
	}
	for name, ctx := range map[string]context.Context{"nil context": nil, "no target scope": context.Background()} {
		if err := e.lookupAllowed(ctx, "api.lab.test"); err == nil {
			t.Fatalf("%s: the lookup would run", name)
		}
	}
}
