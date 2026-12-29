package agent

import "testing"

// Shape of one line of `httpx -json` v1.12.0 (the version in the worker image):
// "host" is the hostname, the address is in "host_ip" (runner.go: Host:
// parsed.Hostname(), HostIP: ip).
func TestScanIngestHttpxHostIP(t *testing.T) {
	t.Parallel()
	s := parseScan(t, "httpx-jsonl", `{"url":"https://shop.example.com","input":"shop.example.com","host":"shop.example.com","host_ip":"203.0.113.7","a":["203.0.113.7"],"status_code":200,"title":"Shop"}`+"\n")
	if len(s.Assets) != 1 {
		t.Fatalf("assets = %d", len(s.Assets))
	}
	if got := s.Assets[0].IP; got != "203.0.113.7" {
		t.Fatalf("service asset IP = %q, want 203.0.113.7", got)
	}
}
