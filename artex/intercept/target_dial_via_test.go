package intercept

import (
	"context"
	"net"
	"testing"
)

func TestPinnedDialerViaOpensOnlyPinnedAddress(t *testing.T) {
	t.Parallel()
	g := newGate(t)
	g.res.set("app.example.com", "203.0.113.7")
	g.pin("app.example.com", 443, "203.0.113.7")

	var opened string
	dial := PinnedDialerVia("target_fingerprint", true, func(_ context.Context, _, addr string) (net.Conn, error) {
		opened = addr
		client, peer := net.Pipe()
		_ = peer.Close()
		return client, nil
	})
	conn, err := dial(g.ctx(), "tcp", "app.example.com:443")
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()
	if opened != "203.0.113.7:443" {
		t.Fatalf("alternate opener received %q, want pinned address", opened)
	}
}
