package notify

import (
	"net/http"
	"net/url"
	"testing"
	"time"
)

func TestHTTPClientRefusesDowngradeAndCrossPortRedirects(t *testing.T) {
	u, err := url.Parse("https://hook.example.com/v1/send?token=secret")
	if err != nil {
		t.Fatal(err)
	}
	via := []*http.Request{{URL: u}}
	cases := []struct {
		name   string
		target string
	}{
		{"scheme downgrade", "http://hook.example.com/v1/send"},
		{"cross port", "https://hook.example.com:8443/v1/send"},
		{"cross host", "https://other.example.com/v1/send"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tu, err := url.Parse(tc.target)
			if err != nil {
				t.Fatal(err)
			}
			req := &http.Request{URL: tu}
			if err := httpClient.CheckRedirect(req, via); err == nil {
				t.Fatalf("httpClient allowed %s redirect to %s", tc.name, tc.target)
			}
			guarded := NewGuardedClient(time.Second)
			if err := guarded.CheckRedirect(req, via); err == nil {
				t.Fatalf("NewGuardedClient allowed %s redirect to %s", tc.name, tc.target)
			}
		})
	}
	samePort, _ := url.Parse("https://hook.example.com:443/v2/send")
	if err := httpClient.CheckRedirect(&http.Request{URL: samePort}, via); err != nil {
		t.Fatalf("expected default-port https redirect to succeed, got %v", err)
	}
}
