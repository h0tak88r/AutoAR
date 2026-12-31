package server

import "testing"

// The gate reads a tool proxy without its credentials, with the port a socks5
// proxy without one is dialled on.
func TestGateProxyURL(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{
		"http://user:pw@10.0.0.5:8080": "http://10.0.0.5:8080",
		"socks5://user:pw@10.0.0.5":    "socks5://10.0.0.5:1080",
		"socks5h://[::1]":              "socks5h://[::1]:1080",
		"socks5://10.0.0.5:9050":       "socks5://10.0.0.5:9050",
		"https://proxy.example":        "https://proxy.example",
		"http://":                      "",
	} {
		if got := gateProxyURL(in); got != want {
			t.Fatalf("gateProxyURL(%q) = %q, want %q", in, got, want)
		}
	}
}
