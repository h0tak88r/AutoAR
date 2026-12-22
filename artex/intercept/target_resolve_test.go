package intercept

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"
)

// A name is reported as not found only when each address family, asked on its
// own, says so: Go reports a SERVFAIL on A next to an empty AAAA as not found.
// The two families are asked in parallel.
func TestLookupBothFamiliesConfirmsNotFound(t *testing.T) {
	notFound := &net.DNSError{Err: "no such host", Name: "x.example", IsNotFound: true}
	servfail := &net.DNSError{Err: "server misbehaving", Name: "x.example", IsTemporary: true}
	addr := netip.MustParseAddr("203.0.113.7")
	for _, tc := range []struct {
		name    string
		answers map[string]error
		want    error // nil: the address
		calls   []string
	}{
		{"found", map[string]error{"ip": nil}, nil, []string{"ip"}},
		{"failed", map[string]error{"ip": servfail}, servfail, []string{"ip"}},
		{"A fails, AAAA empty", map[string]error{"ip": notFound, "ip4": servfail, "ip6": notFound}, servfail, []string{"ip", "ip4", "ip6"}},
		{"A empty, AAAA fails", map[string]error{"ip": notFound, "ip4": notFound, "ip6": servfail}, servfail, []string{"ip", "ip4", "ip6"}},
		{"A answers on its own", map[string]error{"ip": notFound, "ip4": nil, "ip6": notFound}, nil, []string{"ip", "ip4", "ip6"}},
		{"not found", map[string]error{"ip": notFound, "ip4": notFound, "ip6": notFound}, notFound, []string{"ip", "ip4", "ip6"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var mu sync.Mutex
			var calls []string
			asked6 := make(chan struct{})
			lookup := func(_ context.Context, network, _ string) ([]netip.Addr, error) {
				mu.Lock()
				calls = append(calls, network)
				mu.Unlock()
				switch network {
				case "ip6":
					close(asked6)
				case "ip4":
					select {
					case <-asked6:
					case <-time.After(5 * time.Second):
						return nil, errors.New("ip6 was not asked while ip4 was in flight")
					}
				}
				if err := tc.answers[network]; err != nil {
					return nil, err
				}
				return []netip.Addr{addr}, nil
			}
			ips, err := lookupBothFamilies(context.Background(), lookup, "x.example")
			slices.Sort(calls)
			if !slices.Equal(calls, tc.calls) {
				t.Fatalf("lookups %v, want %v", calls, tc.calls)
			}
			if tc.want == nil {
				if err != nil || len(ips) != 1 {
					t.Fatalf("got %v, %v; want the address", ips, err)
				}
				return
			}
			if err != tc.want {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
		})
	}
}
