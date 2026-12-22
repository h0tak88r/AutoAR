package sandbox

import (
	"context"
	"net/netip"
	"testing"
)

func TestParseADBAllowEndpoints(t *testing.T) {
	valid, dropped := ParseADBAllowEndpoints("tcp:127.0.0.1:5555, 192.168.1.50:5555\n[::1]:5555 10.0.0.5:5037 10.0.0.5:5037")
	want := []string{"127.0.0.1:5555", "192.168.1.50:5555", "[::1]:5555", "10.0.0.5:5037"}
	if len(dropped) != 0 {
		t.Fatalf("dropped = %v, want none", dropped)
	}
	if len(valid) != len(want) {
		t.Fatalf("valid = %v, want %v", valid, want)
	}
	for i, ep := range valid {
		if ep.String() != want[i] {
			t.Fatalf("valid[%d] = %s, want %s", i, ep, want[i])
		}
	}
	_, dropped = ParseADBAllowEndpoints("192.168.1.50, 192.168.1.0/24, emulator.local:5555, 169.254.169.254:80, 100.100.100.200:80, 100.64.0.1:5555, 0.0.0.0:5555, 224.0.0.1:5555, 192.168.1.50:0, 192.168.1.50:70000")
	if len(dropped) != 10 {
		t.Fatalf("dropped = %v, want 10 entries", dropped)
	}
}

func TestADBEndpointAllowedOverSOCKS5Only(t *testing.T) {
	pol, err := NewEgressPolicy("t1", nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	pol.Never = []netip.Prefix{netip.MustParsePrefix("172.22.0.0/16")}
	ep := netip.MustParseAddrPort("172.22.0.3:5037")
	pol.ADBEndpoints = []netip.AddrPort{ep}
	pol.Resolver = func(_ context.Context, host string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("172.22.0.3")}, nil
	}
	ctx := context.Background()

	// Without a valid pinned ADBSerial, the ADB endpoint must be refused before dialing.
	if _, err := pol.Check(ctx, "172.22.0.3", 5037, "socks5"); err == nil {
		t.Fatal("socks5 ADB endpoint without ADBSerial must be denied before dialing")
	}
	pol.ADBSerial = "emulator-5554"

	addr, err := pol.Check(ctx, "172.22.0.3", 5037, "socks5")
	if err != nil || addr.String() != "172.22.0.3" {
		t.Fatalf("socks5 exact endpoint: addr=%v err=%v", addr, err)
	}
	if _, err := pol.Check(ctx, "172.22.0.3", 5037, "capture-socks5"); err != nil {
		t.Fatalf("capture-socks5 exact endpoint denied: %v", err)
	}
	for _, proto := range []string{"https-connect", "http"} {
		if _, err := pol.Check(ctx, "172.22.0.3", 5037, proto); err == nil {
			t.Fatalf("%s to the ADB endpoint must stay denied", proto)
		}
	}
	if _, err := pol.Check(ctx, "172.22.0.3", 5038, "socks5"); err == nil {
		t.Fatal("another port on the ADB endpoint must stay denied")
	}
	if _, err := pol.Check(ctx, "172.22.0.4", 5037, "socks5"); err == nil {
		t.Fatal("another IP on the same subnet must stay denied")
	}
	if _, err := pol.Check(ctx, "adb.local", 5037, "socks5"); err == nil {
		t.Fatal("a domain resolving to the endpoint must not take the literal-IP exception")
	}
	if !pol.IsADBEndpoint(addr, 5037) {
		t.Fatal("IsADBEndpoint(172.22.0.3:5037) = false")
	}

	// Block rules still win over the platform endpoint allowance.
	if err := pol.SetDeny([]DenyRule{{Kind: "exact_ip", Pattern: "172.22.0.3"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := pol.Check(ctx, "172.22.0.3", 5037, "socks5"); err == nil {
		t.Fatal("blocked IP must stay denied even over SOCKS5")
	}
}

func TestADBEndpointPreservedAcrossReloadAndBlocksManagementNet(t *testing.T) {
	ctx := context.Background()
	pol, err := NewEgressPolicy("t1", nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	ep := netip.MustParseAddrPort("172.22.0.3:5037")
	pol.ADBEndpoints = []netip.AddrPort{ep}
	pol.ADBSerial = "emulator-5554"
	pol.Reload = func(context.Context) (*EgressPolicy, error) {
		return NewEgressPolicy("t1", nil, nil, nil)
	}
	if addr, err := pol.Check(ctx, "172.22.0.3", 5037, "socks5"); err != nil || addr.String() != "172.22.0.3" {
		t.Fatalf("reload dropped ADBEndpoints: addr=%v err=%v", addr, err)
	}

	// Defense-in-depth: even if a caller populates ADBEndpoints directly with a
	// management-network IP, checkTarget must still refuse it.
	pol2, err := NewEgressPolicy("t2", nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	pol2.ADBEndpoints = []netip.AddrPort{netip.MustParseAddrPort("100.64.0.1:5037")}
	pol2.ADBSerial = "emulator-5554"
	if _, err := pol2.Check(ctx, "100.64.0.1", 5037, "socks5"); err == nil {
		t.Fatal("management-network ADB endpoint must stay denied")
	}
}

func TestADBDeviceConfigured(t *testing.T) {
	cases := []struct {
		name      string
		endpoints string
		serial    string
		want      bool
	}{
		{"empty", "", "", false},
		{"endpoint_only", "172.22.0.3:5037", "", false},
		{"serial_only", "", "emulator-5554", false},
		{"invalid_endpoint", "emulator.local:5037", "emulator-5554", false},
		{"invalid_serial", "172.22.0.3:5037", "bad serial with spaces", false},
		{"both_valid", "172.22.0.3:5037", "emulator-5554", true},
		{"tcp_prefix_and_valid_serial", "tcp:127.0.0.1:5037", "127.0.0.1:5555", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("ARTEX_ADB_ENDPOINTS", tc.endpoints)
			t.Setenv("ARTEX_ADB_SERIAL", tc.serial)
			if got := ADBDeviceConfigured(); got != tc.want {
				t.Fatalf("ADBDeviceConfigured() = %v, want %v", got, tc.want)
			}
		})
	}
}
