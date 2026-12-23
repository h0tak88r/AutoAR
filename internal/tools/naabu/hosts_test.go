package naabu

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/h0tak88r/AutoAR/internal/db/dbtest"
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

// Both port scans keep the address of every host with an open port, for the Assets page.
func TestScansKeepAddresses(t *testing.T) {
	var open net.Listener
	var err error
	for _, port := range []string{"8000", "8888", "5000", "3000", "9090"} { // of the 100 ports that are scanned
		if open, err = net.Listen("tcp", "127.0.0.1:"+port); err == nil {
			break
		}
	}
	if err != nil {
		t.Skip("no free port:", err)
	}
	defer open.Close()
	for name, scan := range map[string]func(file string) error{
		"hosts": func(string) error {
			_, err := ScanHosts(context.Background(), []string{"localhost"}, HostScanOptions{})
			return err
		},
		"file": func(file string) error {
			_, _, err := ScanFromFile(file, 5, file+".out")
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			dbtest.Open(t)
			list := filepath.Join(dir, "subs.txt")
			if err := os.WriteFile(list, []byte("localhost\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := scan(list); err != nil {
				t.Fatal(err)
			}
			var kept bool // next to ::1, where localhost has both
			if err := dbtest.SQL(t).QueryRow(`SELECT EXISTS (SELECT 1 FROM asset_addresses WHERE host = 'localhost' AND ip = '127.0.0.1')`).Scan(&kept); err != nil || !kept {
				t.Errorf("the address is not kept, %v", err)
			}
		})
	}
}
