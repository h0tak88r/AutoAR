package sandbox

import (
	"net/netip"
	"strings"
	"testing"
)

func TestParseADBEndpoint(t *testing.T) {
	ep, err := ParseADBEndpoint("172.22.0.1:5037")
	if err != nil || ep.String() != "172.22.0.1:5037" {
		t.Fatalf("ParseADBEndpoint = %v, %v", ep, err)
	}
	if ep, err := ParseADBEndpoint("[::1]:5037"); err != nil || ep != netip.MustParseAddrPort("[::1]:5037") {
		t.Fatalf("ParseADBEndpoint IPv6 = %v, %v", ep, err)
	}
	for _, bad := range []string{"", "172.22.0.1", "emulator.local:5037", "172.22.0.1:0", "172.22.0.1:70000"} {
		if _, err := ParseADBEndpoint(bad); err == nil {
			t.Errorf("ParseADBEndpoint(%q) = nil error", bad)
		}
	}
}

func TestValidADBSerial(t *testing.T) {
	for _, ok := range []string{"emulator-5554", "192.168.1.50:5555", "R58M123ABC", "adb-1_2._adb-tls-connect._tcp"} {
		if !ValidADBSerial(ok) {
			t.Errorf("ValidADBSerial(%q) = false", ok)
		}
	}
	for _, bad := range []string{"", "emulator 5554", "dev;1", "dev\n", strings.Repeat("a", 129)} {
		if ValidADBSerial(bad) {
			t.Errorf("ValidADBSerial(%q) = true", bad)
		}
	}
}

func TestADBSOCKS5ProxyAddr(t *testing.T) {
	got, err := ADBSOCKS5ProxyAddr("socks5h://artex-egress-t1:1080")
	if err != nil || got != "artex-egress-t1:1080" {
		t.Fatalf("ADBSOCKS5ProxyAddr = %q, %v", got, err)
	}
	if got, err := ADBSOCKS5ProxyAddr("socks5://127.0.0.1"); err != nil || got != "127.0.0.1:1080" {
		t.Fatalf("ADBSOCKS5ProxyAddr default port = %q, %v", got, err)
	}
	for _, bad := range []string{"", "http://proxy:8080", "not a url", "socks5h://"} {
		if _, err := ADBSOCKS5ProxyAddr(bad); err == nil {
			t.Errorf("ADBSOCKS5ProxyAddr(%q) = nil error", bad)
		}
	}
}

func TestADBTransportSerial(t *testing.T) {
	s, tport, ok := ADBTransportSerial("host:tport:serial:emulator-5554")
	if !ok || !tport || s != "emulator-5554" {
		t.Fatalf("tport = %q %v %v", s, tport, ok)
	}
	s, tport, ok = ADBTransportSerial("host:transport:emulator-5554")
	if !ok || tport || s != "emulator-5554" {
		t.Fatalf("transport = %q %v %v", s, tport, ok)
	}
	if _, _, ok := ADBTransportSerial("host:devices-l"); ok {
		t.Fatal("host:devices-l parsed as transport")
	}
}

func TestADBWaitForDeviceRequests(t *testing.T) {
	allowedPinned := []string{
		"host-serial:emulator-5554:wait-for-any-device",
		"host-serial:emulator-5554:wait-for-device",
		"host-serial:emulator-5554:wait-for-usb-device",
		"host-serial:emulator-5554:wait-for-local-device",
	}
	for _, req := range allowedPinned {
		if !ADBIsWaitForDeviceRequest(req, "emulator-5554") {
			t.Errorf("ADBIsWaitForDeviceRequest(%q) = false, want true", req)
		}
		if got, ok := ADBPinnedWaitForDeviceRequest(req, "emulator-5554"); !ok || got != req {
			t.Errorf("ADBPinnedWaitForDeviceRequest(%q) = (%q, %v), want (%q, true)", req, got, ok, req)
		}
	}

	unpinned := map[string]string{
		"host:wait-for-any-device":   "host-serial:emulator-5554:wait-for-any-device",
		"host:wait-for-device":       "host-serial:emulator-5554:wait-for-device",
		"host:wait-for-usb-device":   "host-serial:emulator-5554:wait-for-usb-device",
		"host:wait-for-local-device": "host-serial:emulator-5554:wait-for-local-device",
	}
	for req, wantPinned := range unpinned {
		if ADBIsWaitForDeviceRequest(req, "emulator-5554") {
			t.Errorf("ADBIsWaitForDeviceRequest(%q) = true, want false (must require serial)", req)
		}
		if got, ok := ADBPinnedWaitForDeviceRequest(req, "emulator-5554"); !ok || got != wantPinned {
			t.Errorf("ADBPinnedWaitForDeviceRequest(%q) = (%q, %v), want (%q, true)", req, got, ok, wantPinned)
		}
	}

	denied := []string{
		"host-serial:other:wait-for-any-device",
		"host-serial:other:wait-for-device",
		"host-serial:emulator-5554:wait-for-any-bootloader",
		"host-serial:emulator-5554:wait-for-any-recovery",
		"host-serial:emulator-5554:wait-for-any-sideload",
		"host:wait-for-any-recovery",
		"host:kill",
		"",
	}
	for _, req := range denied {
		if ADBIsWaitForDeviceRequest(req, "emulator-5554") {
			t.Errorf("ADBIsWaitForDeviceRequest(%q) = true, want false", req)
		}
		if got, ok := ADBPinnedWaitForDeviceRequest(req, "emulator-5554"); ok {
			t.Errorf("ADBPinnedWaitForDeviceRequest(%q) = (%q, true), want false", req, got)
		}
	}
	if ADBIsWaitForDeviceRequest("host-serial::wait-for-any-device", "") {
		t.Error("empty serial must never match wait-for-device")
	}
	if _, ok := ADBPinnedWaitForDeviceRequest("host:wait-for-any-device", ""); ok {
		t.Error("empty serial must never pin wait-for-device")
	}
}

func TestADBAllowedDeviceService(t *testing.T) {
	allowed := []string{
		"shell:getprop", "shell,v2,TERM=xterm-256color:ls", "exec:screencap -p",
		"sync:", "abb:package", "abb_exec:package\x00install",
		"root:", "unroot:", "remount:", "bugreport:", "tcp:27042", "localabstract:frida",
	}
	for _, req := range allowed {
		if !ADBAllowedDeviceService(req) {
			t.Errorf("ADBAllowedDeviceService(%q) = false", req)
		}
	}
	denied := []string{
		"reboot:", "reboot:bootloader", "tcpip:5555", "tcpip:0", "usb:", "reconnect:",
		"reverse:forward:tcp:9000;tcp:5037", "reverse:list-forward", "reverse:forward:tcp:1;tcp:2",
		"host:forward:tcp:27042;tcp:27042", "jdwp:123", "tcp:0", "tcp:70000",
		"localabstract:", "localabstract:../x", "shell;rm", "",
	}
	for _, req := range denied {
		if ADBAllowedDeviceService(req) {
			t.Errorf("ADBAllowedDeviceService(%q) = true", req)
		}
	}
}

func TestADBParseForwardSpec(t *testing.T) {
	port, remote, err := ADBParseForwardSpec("tcp:0;tcp:27042")
	if err != nil || port != 0 || remote != "tcp:27042" {
		t.Fatalf("forward spec = %d %q %v", port, remote, err)
	}
	if port, remote, err := ADBParseForwardSpec("tcp:27042;localabstract:frida"); err != nil || port != 27042 || remote != "localabstract:frida" {
		t.Fatalf("localabstract forward = %d %q %v", port, remote, err)
	}
	for _, bad := range []string{
		"tcp:27042", "localabstract:x;tcp:1", "tcp:27042;jdwp:1", "tcp:27042;tcp:0",
		"tcp:27042;localabstract:../x", "tcp:70000;tcp:1", ";tcp:1",
	} {
		if _, _, err := ADBParseForwardSpec(bad); err == nil {
			t.Errorf("ADBParseForwardSpec(%q) = nil error", bad)
		}
	}
	if port, err := ADBParseForwardLocal("tcp:27042"); err != nil || port != 27042 {
		t.Fatalf("local = %d %v", port, err)
	}
	if port, err := ADBParseForwardLocal("tcp:0"); err != nil || port != 0 {
		t.Fatalf("local ephemeral = %d %v", port, err)
	}
	for _, bad := range []string{"tcp:27042;tcp:1", "localabstract:x", "tcp:70000"} {
		if _, err := ADBParseForwardLocal(bad); err == nil {
			t.Errorf("ADBParseForwardLocal(%q) = nil error", bad)
		}
	}
}

func TestADBFilterDevicesPayload(t *testing.T) {
	in := "dev-1\tdevice product:a model:a\nother\tdevice product:b model:b\ndev-1\toffline\n"
	out := string(ADBFilterDevicesPayload([]byte(in), "dev-1"))
	want := "dev-1\tdevice product:a model:a\ndev-1\toffline\n"
	if out != want {
		t.Fatalf("filtered = %q, want %q", out, want)
	}
	if got := ADBFilterDevicesPayload([]byte(in), "missing"); got != nil {
		t.Fatalf("missing serial = %q, want nil", got)
	}
}

func TestADBClientEnv(t *testing.T) {
	ep := netip.MustParseAddrPort("172.22.0.1:5037")
	env := adbClientEnv(ep, "socks5h://artex-egress-t1:1080", "emulator-5554")
	want := map[string]string{
		EnvADBEndpoint: "172.22.0.1:5037",
		EnvADBProxy:    "socks5h://artex-egress-t1:1080",
		EnvADBSerial:   "emulator-5554",
	}
	if len(env) != len(want) {
		t.Fatalf("env = %v", env)
	}
	for _, kv := range env {
		k, v, _ := strings.Cut(kv, "=")
		if want[k] != v {
			t.Errorf("%s = %q, want %q", k, v, want[k])
		}
	}
	if got := adbClientEnv(netip.AddrPort{}, "socks5h://p:1080", "s"); got != nil {
		t.Fatalf("invalid endpoint env = %v", got)
	}
	env = adbClientEnv(ep, "socks5h://p:1080", "")
	for _, kv := range env {
		if strings.HasPrefix(kv, EnvADBSerial+"=") {
			t.Fatalf("unexpected serial env: %v", env)
		}
	}
}
