package server

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/evidence"
)

// Behind the scope guard no request of a replay leaves before it was asked for, and what the
// program demands is on it.
func TestReplayAsksForEveryRequest(t *testing.T) {
	var got []string
	target := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		got = append(got, r.Method+" "+r.URL.Path+" "+r.Header.Get("X-Program"))
	}))
	defer target.Close()
	step := func(index int, method, path string) evidence.PoCStep {
		return evidence.PoCStep{Index: index, Role: "proof", Method: method, Scheme: "http", Host: "app.example.com", RawTarget: "http://app.example.com" + path}
	}
	bundle := &evidence.PoCBundle{Steps: []evidence.PoCStep{step(1, "GET", "/a"), step(2, "DELETE", "/theirs"), step(3, "GET", "/b")}}
	ask := replayAsk(func(_ context.Context, method, _ string, h http.Header, _ []byte) error {
		if method == "DELETE" {
			return errors.New("the object is somebody else's")
		}
		h.Set("X-Program", "acme")
		return nil
	})
	dial := func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, target.Listener.Addr().String())
	}
	out, code, msg := executeVerifyReplay(context.WithValue(t.Context(), replayAskKey{}, ask), bundle,
		verifyReplayRequest{AllowMutating: true, TimeoutSeconds: 5}, dial, nil)
	if code != 0 || len(out.Steps) != 3 {
		t.Fatalf("%d %s %+v", code, msg, out)
	}
	if want := "GET /a acme, GET /b acme"; strings.Join(got, ", ") != want {
		t.Errorf("the target got %q, want %q", got, want)
	}
	if !strings.Contains(out.Steps[1].Error, "not sent: the object is somebody else's") {
		t.Errorf("the refused step says %q", out.Steps[1].Error)
	}
}
