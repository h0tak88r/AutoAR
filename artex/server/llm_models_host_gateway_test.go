package server

import (
	"context"
	"net/netip"
	"testing"
)

// A host gateway address is allowed for an allow-listed endpoint only. The case
// here is OrbStack, which resolves host.docker.internal to 0.250.250.254.
func TestModelURLGuardHostGateway(t *testing.T) {
	const endpoint = "http://host.docker.internal:11434/v1"
	for _, c := range []struct {
		name, allow, addr string
		want              bool
	}{
		{"allow-listed", "host.docker.internal:11434", "0.250.250.254", true},
		{"allow-listed, IPv4-mapped", "host.docker.internal:11434", "::ffff:0.250.250.254", true},
		{"not listed", "", "0.250.250.254", false},
		{"other port listed", "host.docker.internal:8080", "0.250.250.254", false},
		{"neighbor address", "host.docker.internal:11434", "0.250.250.253", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Setenv(LLMPrivateEndpointsEnv, c.allow)
			s := &Server{modelLookupIP: func(context.Context, string) ([]netip.Addr, error) {
				return []netip.Addr{netip.MustParseAddr(c.addr)}, nil
			}}
			g := newModelURLGuard(s)
			_, err := g.validateURL(context.Background(), endpoint, "endpoint")
			if got := err == nil; got != c.want {
				t.Errorf("validate: allowed=%v, want %v (%v)", got, c.want, err)
			}
			dialErr := g.blockDial("tcp", netip.AddrPortFrom(netip.MustParseAddr(c.addr), 11434).String(), nil)
			if got := dialErr == nil; got != c.want {
				t.Errorf("dial: allowed=%v, want %v (%v)", got, c.want, dialErr)
			}
		})
	}
}
