package sandbox

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http/httptest"
	"net/netip"
	"slices"
	"sync/atomic"
	"testing"
	"time"
)

// These addresses are synthetic fixtures. No test dials a management network.
func TestManagementNetworksOverrideTaskScope(t *testing.T) {
	t.Setenv("ARTEX_LLM_PRIVATE_ENDPOINTS", "100.64.0.42:443")
	t.Setenv("ARTEX_NOTIFY_PRIVATE_ENDPOINTS", "100.64.0.42:443")
	for _, cidrs := range [][]string{
		{"0.0.0.0/0", "::/0"},
		{"100.64.0.42/32", "fd7a:115c:a1e0::42/128"},
	} {
		p, err := NewEgressPolicy("management-test", []string{"allowed.example"}, cidrs, nil)
		if err != nil {
			t.Fatal(err)
		}
		var calls int
		p.Dialer = func(context.Context, string, string) (net.Conn, error) {
			calls++
			return nil, errors.New("unexpected fixture dial")
		}
		for _, host := range []string{"100.64.0.42", "fd7a:115c:a1e0::42", "::ffff:100.64.0.42", "64:ff9b::6440:2a", "2002:6440:2a::1"} {
			p.Resolver = tableResolver(map[string][]string{"device.allowed.example": {host}})
			for _, target := range []string{host, "device.allowed.example"} {
				if _, err := p.ResolveAndCheck(context.Background(), target); err == nil {
					t.Errorf("scope %v allowed %s", cidrs, target)
				}
				if err := p.CheckURL(context.Background(), "https://"+bracket(target)+"/"); err == nil {
					t.Errorf("scope %v allowed URL host %s", cidrs, target)
				}
				if _, _, err := p.DialPinned(context.Background(), target, 443, "test"); err == nil {
					t.Errorf("scope %v dialled %s", cidrs, target)
				}
			}
			if p.HostInScope(host) {
				t.Errorf("protected literal %s reported in scope", host)
			}
		}
		if calls != 0 {
			t.Fatalf("protected destinations reached dialer %d times", calls)
		}
	}
}

func TestManagementNetworkDNSAndScopeRefresh(t *testing.T) {
	p := dnsPolicy(t, []string{"0.0.0.0/0", "::/0"}, map[string][]string{
		"device.allowed.example": {"203.0.113.42"},
		"mixed.allowed.example":  {"100.64.0.42", "203.0.113.42"},
	})
	ctx := context.Background()
	if ip, err := p.ResolveAndCheck(ctx, "device.allowed.example"); err != nil || ip.String() != "203.0.113.42" {
		t.Fatalf("public answer = %v, %v", ip, err)
	}
	// The proxy can safely pin the public answer; URL validation cannot pin.
	if ip, err := p.ResolveAndCheck(ctx, "mixed.allowed.example"); err != nil || ip.String() != "203.0.113.42" {
		t.Fatalf("mixed answer = %v, %v", ip, err)
	}
	if err := p.CheckURL(ctx, "https://mixed.allowed.example/"); err == nil {
		t.Fatal("mixed answers accepted")
	}
	p.Resolver = tableResolver(map[string][]string{"device.allowed.example": {"fd7a:115c:a1e0::42"}})
	p.Reload = func(context.Context) (*EgressPolicy, error) {
		return NewEgressPolicy("management-test", []string{"allowed.example"}, []string{"0.0.0.0/0", "::/0"}, nil)
	}
	if _, err := p.ResolveAndCheck(ctx, "device.allowed.example"); err == nil {
		t.Fatal("changed DNS answer accepted after scope reload")
	}
	if err := p.CheckURL(ctx, "https://device.allowed.example/"); err == nil {
		t.Fatal("changed URL destination accepted")
	}
	for _, host := range []string{"10.1.2.3", "fd00:1::42", "100.63.255.255", "100.128.0.0", "203.0.113.42"} {
		if _, err := p.ResolveAndCheck(ctx, host); err != nil {
			t.Errorf("unrelated scoped address %s refused: %v", host, err)
		}
	}
}

func TestManagementNetworksReachBothRunnerBackends(t *testing.T) {
	t.Setenv("KUBERNETES_SERVICE_HOST", "")
	b, f := newFakeProxyDocker(t)
	if _, err := b.Exec(context.Background(), "n1", ExecRequest{Argv: []string{"true"}, TimeoutMS: 1000, ScopeCIDRs: []string{"0.0.0.0/0", "::/0"}}); err != nil {
		t.Fatal(err)
	}
	kf, srv := newFakeKubeAPI(t)
	k := newTestKubeBackend(t, kf, srv, func(c *KubeConfig) { c.ClusterCIDRs = []string{"10.42.0.0/16"} })
	for name, raw := range map[string]string{"docker": f.envValue("ARTEX_NEVER_CIDRS"), "kubernetes": k.neverList()} {
		for _, want := range []string{"100.64.0.0/10", "fd7a:115c:a1e0::/48", "2002:6440::/26"} {
			if !slices.Contains(ParseCSV(raw), want) {
				t.Errorf("%s never-list lacks %s", name, want)
			}
		}
	}
	kt := &kubeTask{taskID: "management-test", hash: kubeTaskHash("management-test")}
	pol := k.proxyPolicyObj("management-test", kt, []string{"0.0.0.0/0", "::/0", "100.64.0.42/32", "fd7a:115c:a1e0::42/128"})
	for _, host := range []string{"100.64.0.42", "fd7a:115c:a1e0::42", "64:ff9b::6440:2a", "2002:6440:2a::1"} {
		if policyAdmits(pol, netip.MustParseAddr(host)) {
			t.Errorf("Kubernetes policy admits %s", host)
		}
	}
}

func TestManagementNetworksRefusedByProxyProtocols(t *testing.T) {
	p, err := NewEgressPolicy("management-test", nil, []string{"0.0.0.0/0", "::/0"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int32
	p.Dialer = func(context.Context, string, string) (net.Conn, error) {
		calls.Add(1)
		return nil, errors.New("unexpected fixture dial")
	}
	proxy := NewEgressProxy(p)
	for _, method := range []string{"GET", "CONNECT"} {
		r := httptest.NewRequest(method, "http://100.64.0.42:443/", nil)
		r.Host = "100.64.0.42:443"
		w := httptest.NewRecorder()
		proxy.ServeHTTP(w, r)
		if w.Code != 403 {
			t.Errorf("%s status = %d, want 403", method, w.Code)
		}
	}
	c, s := net.Pipe()
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	done := make(chan struct{})
	go func() { defer close(done); proxy.handleSOCKS5Conn(context.Background(), s) }()
	_, _ = c.Write([]byte{5, 1, 0})
	reply := make([]byte, 2)
	if _, err := io.ReadFull(c, reply); err != nil || !bytes.Equal(reply, []byte{5, 0}) {
		t.Fatalf("greeting = %x, %v", reply, err)
	}
	_, _ = c.Write([]byte{5, 1, 0, 1, 100, 64, 0, 42, 1, 187})
	reply = make([]byte, 10)
	if _, err := io.ReadFull(c, reply); err != nil || !bytes.Equal(reply, []byte{5, 2, 0, 1, 0, 0, 0, 0, 0, 0}) {
		t.Fatalf("SOCKS refusal = %x, %v", reply, err)
	}
	<-done
	if calls.Load() != 0 {
		t.Fatalf("proxy reached protected dialer %d times", calls.Load())
	}
}
