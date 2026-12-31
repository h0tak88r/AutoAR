package intercept

import (
	"slices"
	"strings"
	"testing"
)

// PinnedDialerDirectAt opens a connection only to the address another layer
// allowed for the name, and only when the gate's decision on the name compared
// that address: an address the gate did not compare fails closed and nothing is
// dialled, by name or by address. With the gate off it dials the allowed
// address, never the name. Without an allowed address it dials nothing.
func TestPinnedDialerDirectAtDialsOnlyTheComparedAddress(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		gateOff bool
		at      string // the address the other layer allowed, without the port
		want    string // the refusal code, "" when the connection opens
	}{
		{"allowed address is the pinned one", false, "203.0.113.7", ""},
		{"allowed address is not the one the gate compared", false, "203.0.113.9", TargetResolveFailed},
		{"no allowed address", false, "", TargetGateUnavailable},
		{"gate off dials the allowed address", true, "203.0.113.7", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g, rec := dialGate(t)
			srv, hits, port := pinnedServer(t, "proxy")
			// The base dialer would reach the server by name or at either
			// address, as a system dialer would.
			for _, a := range []string{"proxy.example.com", "203.0.113.7", "203.0.113.9"} {
				rec.route(a+":"+port, srv.Listener.Addr().String())
			}
			g.res.set("proxy.example.com", "203.0.113.7")
			g.pin("proxy.example.com", atoiPort(t, port), "203.0.113.7")
			if tc.gateOff {
				g.scope.Enabled = func() bool { return false }
			}
			at := ""
			if tc.at != "" {
				at = tc.at + ":" + port
			}
			conn, err := PinnedDialerDirectAt("http tool")(g.ctx(), "tcp", "proxy.example.com:"+port, at)
			if tc.want == "" {
				if err != nil {
					t.Fatalf("dial: %v", err)
				}
				conn.Close()
				if got := rec.calls(); !slices.Equal(got, []string{at}) {
					t.Fatalf("dialled %v, want %s only", got, at)
				}
				return
			}
			if code, ok := IsTargetBlocked(err); !ok || code != tc.want || !strings.Contains(err.Error(), "proxy.example.com") {
				t.Fatalf("dial: %v, want %s", err, tc.want)
			}
			if got := rec.calls(); len(got) != 0 || hits.Load() != 0 {
				t.Fatalf("dialled %v, %d hits; want nothing", got, hits.Load())
			}
		})
	}
}
