package sandbox

import (
	"context"
	"net/netip"
	"testing"
)

// A Docker task's egress proxy receives the operator-configured ADB endpoints
// as an exact SOCKS5-only allowance; the proxy-built policy admits the exact
// host:port over SOCKS5 and keeps HTTP/HTTPS denials.
func TestDockerProxyADBAllowEndpointsEnv(t *testing.T) {
	ctx := context.Background()
	t.Setenv("KUBERNETES_SERVICE_HOST", "")
	b, f := newFakeProxyDocker(t)
	b.cfg.ADBAllowEndpoints = []netip.AddrPort{netip.MustParseAddrPort("172.22.0.1:5037")}
	b.cfg.ADBSerial = "emulator-5554"
	if _, err := b.Exec(ctx, "n1", ExecRequest{Argv: []string{"true"}, TimeoutMS: 1000}); err != nil {
		t.Fatalf("Exec: %v", err)
	}
	if got := f.envValue(EnvADBAllowEndpoints); got != "172.22.0.1:5037" {
		t.Fatalf("%s = %q, want 172.22.0.1:5037", EnvADBAllowEndpoints, got)
	}
	if got := f.envValue(EnvADBSerial); got != "emulator-5554" {
		t.Fatalf("%s = %q, want emulator-5554", EnvADBSerial, got)
	}
	p, err := NewEgressPolicy("n1", nil, ParseCSV(f.envValue("ARTEX_SCOPE_CIDRS")), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range ParseCSV(f.envValue("ARTEX_NEVER_CIDRS")) {
		p.Never = append(p.Never, netip.MustParsePrefix(n).Masked())
	}
	eps, dropped := ParseADBAllowEndpoints(f.envValue(EnvADBAllowEndpoints))
	if len(dropped) != 0 || len(eps) != 1 {
		t.Fatalf("parse env: valid=%v dropped=%v", eps, dropped)
	}
	p.ADBEndpoints = eps
	p.ADBSerial = f.envValue(EnvADBSerial)
	if _, err := p.Check(ctx, "172.22.0.1", 5037, "socks5"); err != nil {
		t.Fatalf("socks5 exact ADB endpoint denied: %v", err)
	}
	if _, err := p.Check(ctx, "172.22.0.1", 5037, "https-connect"); err == nil {
		t.Fatal("https-connect to the ADB endpoint must stay denied")
	}
}
