package server

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
)

// The run-time client checks the address each connection dials, not only the
// URL: a name that passed the URL check and then resolves to loopback (DNS
// rebinding) is still refused, while an allow-listed host:port is dialled.
func TestGuardModelConfigChecksEveryDial(t *testing.T) {
	t.Setenv(LLMPrivateEndpointsEnv, "")
	s := &Server{}
	fake, hits := fakeModelServer(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	cfg := s.guardModelConfig(agent.ConfigFrom("openai", "probe-model", "https://model.example/v1", "synthetic-key", ""))
	tr, ok := cfg.HTTPTransport.(*guardedModelTransport)
	if !ok || cfg.RedirectPolicy == nil {
		t.Fatalf("guarded config has transport %T, redirect policy %v", cfg.HTTPTransport, cfg.RedirectPolicy)
	}
	if c, err := tr.base.DialContext(ctx, "tcp", fake.Listener.Addr().String()); err == nil {
		c.Close()
		t.Fatal("a connection to a loopback address was dialled")
	}
	if hits.Load() != 0 {
		t.Fatal("the loopback server was reached")
	}

	t.Setenv(LLMPrivateEndpointsEnv, fake.Listener.Addr().String())
	cfg = s.guardModelConfig(agent.ConfigFrom("openai", "probe-model", fake.URL+"/v1", "synthetic-key", ""))
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, fake.URL+"/v1/models", nil)
	resp, err := cfg.HTTPTransport.RoundTrip(req)
	if err != nil {
		t.Fatalf("allow-listed endpoint: %v", err)
	}
	resp.Body.Close()
}

// A SOCKS5 proxy hides the destination from the guard: it is refused at save,
// as by the connection test, and every request through it is refused.
func TestModelRouteRefusesSOCKSProxy(t *testing.T) {
	t.Parallel()
	s := &Server{modelLookupIP: publicLookup}
	cfg := agent.ConfigFrom("openai", "probe-model", "", "synthetic-key", "socks5://proxy.example:1080")
	if err := s.checkModelRoute(context.Background(), cfg); err == nil {
		t.Fatal("a SOCKS5 proxy passed the save check")
	}
	req, _ := http.NewRequest(http.MethodPost, "https://api.openai.com/v1/chat/completions", nil)
	if _, err := s.guardModelConfig(cfg).HTTPTransport.RoundTrip(req); err == nil {
		t.Fatal("a request through a SOCKS5 proxy was sent")
	}
}

// A redirect that leaves the configured origin is returned, not followed, as
// the model client does without the guard.
func TestGuardModelConfigKeepsRedirectsOnOrigin(t *testing.T) {
	t.Parallel()
	s := &Server{modelLookupIP: publicLookup}
	cfg := s.guardModelConfig(agent.ConfigFrom("openai", "probe-model", "https://model.example/v1", "synthetic-key", ""))
	from := &http.Request{URL: &url.URL{Scheme: "https", Host: "model.example", Path: "/v1/chat/completions"}}
	to := &http.Request{URL: &url.URL{Scheme: "https", Host: "other.example", Path: "/v1/chat/completions"}}
	to = to.WithContext(context.Background())
	if err := cfg.RedirectPolicy.CheckRedirect(to, []*http.Request{from}); !errors.Is(err, http.ErrUseLastResponse) {
		t.Fatalf("cross-origin redirect: %v, want ErrUseLastResponse", err)
	}
	same := (&http.Request{URL: &url.URL{Scheme: "https", Host: "model.example", Path: "/v2/chat/completions"}}).WithContext(context.Background())
	if err := cfg.RedirectPolicy.CheckRedirect(same, []*http.Request{from}); err != nil {
		t.Fatalf("same-origin redirect: %v", err)
	}
}
