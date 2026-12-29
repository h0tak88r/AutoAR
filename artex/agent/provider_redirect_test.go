package agent

import (
	"errors"
	"net/http"
	"net/url"
	"testing"
)

func redirectReq(t *testing.T, raw string) *http.Request {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return &http.Request{URL: u}
}

// TestSameOriginRedirect covers the policy applied to model clients when the
// caller supplies none: a 30x may not move the request (and its credential
// headers or keyed body) to another scheme or host.
func TestSameOriginRedirect(t *testing.T) {
	t.Parallel()
	origin := redirectReq(t, "https://api.example.com/v1/messages")

	allowed := []string{
		"https://api.example.com/v1/messages/",
		"https://API.EXAMPLE.COM/v1/other",
	}
	for _, raw := range allowed {
		if err := sameOriginRedirect(redirectReq(t, raw), []*http.Request{origin}); err != nil {
			t.Fatalf("same-origin redirect to %s refused: %v", raw, err)
		}
	}

	refused := []string{
		"http://api.example.com/v1/messages", // scheme downgrade
		"https://attacker.example/v1/messages",
		"https://api.example.com.attacker.example/v1",
		"https://api.example.com:8443/v1/messages",
	}
	for _, raw := range refused {
		err := sameOriginRedirect(redirectReq(t, raw), []*http.Request{origin})
		if !errors.Is(err, http.ErrUseLastResponse) {
			t.Fatalf("cross-origin redirect to %s returned %v, want http.ErrUseLastResponse", raw, err)
		}
	}

	if err := sameOriginRedirect(origin, nil); err != nil {
		t.Fatalf("the initial request must pass: %v", err)
	}

	chain := make([]*http.Request, 10)
	for i := range chain {
		chain[i] = origin
	}
	if err := sameOriginRedirect(origin, chain); err == nil || errors.Is(err, http.ErrUseLastResponse) {
		t.Fatalf("an overlong redirect chain must fail with a real error, got %v", err)
	}
}
