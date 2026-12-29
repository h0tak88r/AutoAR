package server

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/sandbox"
)

// A scope approval or revocation that lands while an http tool call is in
// flight must apply to the redirect hop and to the next connection, not only to
// the next call: the policy is resolved on every hop and every dial.
func TestSandboxCustomToolResolvesScopePerHopAndDial(t *testing.T) {
	t.Parallel()
	allowed, err := sandbox.NewEgressPolicy("tool", nil, []string{"127.0.0.1/32"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	revoked, err := sandbox.NewEgressPolicy("tool", nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	current := allowed
	resolve := func(context.Context) *sandbox.EgressPolicy { return current }

	hop := func(url string) error {
		check := sandboxRedirectCheck(resolve, func(*http.Request, []*http.Request) error { return nil })
		return check(httptest.NewRequest(http.MethodGet, url, nil), nil)
	}
	if err := hop("http://127.0.0.1/next"); err != nil {
		t.Fatalf("allowed redirect refused: %v", err)
	}
	current = revoked
	if err := hop("http://127.0.0.1/secret"); err == nil || !strings.Contains(err.Error(), "egress denied") {
		t.Fatalf("redirect after revocation = %v, want egress denied", err)
	}

	// Every connection re-resolves too: the next dial sees the revocation.
	baseDialed := false
	tr := sandboxHTTPTransport(&http.Transport{DialContext: func(context.Context, string, string) (net.Conn, error) {
		baseDialed = true
		return nil, errors.New("base dial reached")
	}}, resolve, nil)
	_, err = tr.DialContext(context.Background(), "tcp", "127.0.0.1:80")
	if err == nil || !strings.Contains(err.Error(), "egress denied") {
		t.Fatalf("dial after revocation = %v, want egress denied", err)
	}
	if baseDialed {
		t.Fatal("a revoked target reached the base dialer")
	}
}
