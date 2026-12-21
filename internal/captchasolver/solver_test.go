package captchasolver

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestNew(t *testing.T) {
	s := New(Backend2Captcha, "test-key")
	if s.Backend != Backend2Captcha {
		t.Errorf("backend = %q, want 2captcha", s.Backend)
	}
	if s.APIKey != "test-key" {
		t.Errorf("api key mismatch")
	}
	if s.Timeout != 120*time.Second {
		t.Errorf("timeout = %v, want 120s", s.Timeout)
	}
}

func TestSolveUnknownBackend(t *testing.T) {
	s := New("unknown", "key")
	_, err := s.Solve(context.Background(), Request{Type: TypeRecaptchaV2})
	if err == nil || !strings.Contains(err.Error(), "unknown solver backend") {
		t.Errorf("expected unknown backend error, got %v", err)
	}
}

func TestSolve2CaptchaRoundTrip(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/in.php", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"status": 1, "request": "TASK123"})
	})
	mux.HandleFunc("/res.php", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"status": 1, "request": "solved-token-abc"})
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	s := &Solver{
		Backend: Backend2Captcha,
		APIKey:  "test-key",
		Client:  srv.Client(),
		Timeout: 10 * time.Second,
	}
	// Monkey-patch the URLs — override submit/poll to use test server.
	origSubmit := s.twoCaptchaSubmit
	_ = origSubmit // just checking the method exists

	// Instead, we test the full flow through a custom transport.
	client := srv.Client()
	client.Transport = &rewriteTransport{base: client.Transport, target: srv.URL}
	s.Client = client

	res, err := s.Solve(context.Background(), Request{
		Type:    TypeRecaptchaV2,
		SiteKey: "6Le-wvkSAAAAAPBMRTvw0Q4Muexq9bi0DJwx_mJ-",
		PageURL: "https://example.com/login",
	})
	if err != nil {
		t.Fatalf("Solve: %v", err)
	}
	if res.Token != "solved-token-abc" {
		t.Errorf("token = %q, want solved-token-abc", res.Token)
	}
	if res.Backend != Backend2Captcha {
		t.Errorf("backend = %q, want 2captcha", res.Backend)
	}
}

func TestRequestTypes(t *testing.T) {
	tests := []struct {
		name     string
		req      Request
		wantType string
	}{
		{"recaptcha_v2", Request{Type: TypeRecaptchaV2, SiteKey: "k", PageURL: "https://x.com"}, "recaptcha_v2"},
		{"recaptcha_v3", Request{Type: TypeRecaptchaV3, SiteKey: "k", PageURL: "https://x.com", Action: "login", MinScore: 0.7}, "recaptcha_v3"},
		{"hcaptcha", Request{Type: TypeHCaptcha, SiteKey: "k", PageURL: "https://x.com"}, "hcaptcha"},
		{"turnstile", Request{Type: TypeTurnstile, SiteKey: "k", PageURL: "https://x.com"}, "turnstile"},
		{"image", Request{Type: TypeImageCaptcha, ImageB64: "base64data"}, "image"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if string(tt.req.Type) != tt.wantType {
				t.Errorf("type = %q, want %q", tt.req.Type, tt.wantType)
			}
		})
	}
}

func TestTwoCaptchaMethod(t *testing.T) {
	tests := []struct {
		ct   ChallengeType
		want string
	}{
		{TypeRecaptchaV2, "userrecaptcha"},
		{TypeRecaptchaV3, "userrecaptcha"},
		{TypeHCaptcha, "hcaptcha"},
		{TypeTurnstile, "turnstile"},
		{TypeImageCaptcha, "base64"},
	}
	for _, tt := range tests {
		got := twoCaptchaMethod(tt.ct)
		if got != tt.want {
			t.Errorf("twoCaptchaMethod(%q) = %q, want %q", tt.ct, got, tt.want)
		}
	}
}

// rewriteTransport rewrites all request URLs to the test server.
type rewriteTransport struct {
	base   http.RoundTripper
	target string
}

func (rt *rewriteTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	req.URL.Scheme = "http"
	req.URL.Host = strings.TrimPrefix(rt.target, "http://")
	return rt.base.RoundTrip(req)
}
