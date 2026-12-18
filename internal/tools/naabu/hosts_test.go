package naabu

import (
	"context"
	"testing"
)

func TestTopPortList(t *testing.T) {
	for top, want := range map[string]int{"": 100, "100": 100, "1000": 1000} {
		ports, err := TopPortList(top)
		if err != nil || len(ports) != want {
			t.Fatalf("TopPortList(%q) = %d ports, %v; want %d", top, len(ports), err, want)
		}
	}
	ports, _ := TopPortList("100")
	has := map[int]bool{}
	for _, p := range ports {
		has[p] = true
	}
	for _, p := range []int{22, 80, 443, 3306, 8080} {
		if !has[p] {
			t.Errorf("top-100 lacks %d", p)
		}
	}
	for _, bad := range []string{"full", "10", "-"} {
		if _, err := TopPortList(bad); err == nil {
			t.Errorf("TopPortList(%q) accepted", bad)
		}
	}
}

func TestBareHost(t *testing.T) {
	for in, want := range map[string]string{
		"Example.com":                "example.com",
		"https://api.example.com/x":  "api.example.com",
		"api.example.com:8443":       "api.example.com",
		"192.0.2.1":                  "192.0.2.1",
		"[2001:db8::1]:443":          "2001:db8::1",
		"2001:db8::1":                "2001:db8::1",
		"  www.example.com.  ":       "www.example.com",
		"http://192.0.2.1:8080/path": "192.0.2.1",
	} {
		if got := bareHost(in); got != want {
			t.Errorf("bareHost(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestScanHostsRefusesEmptyInput(t *testing.T) {
	if _, err := ScanHosts(context.Background(), []string{"", " "}, HostScanOptions{}); err == nil {
		t.Fatal("want an error for no hosts")
	}
	if _, err := ScanHosts(context.Background(), []string{"example.com"}, HostScanOptions{TopPorts: "full"}); err == nil {
		t.Fatal("want an error for an unknown top-ports list")
	}
}
