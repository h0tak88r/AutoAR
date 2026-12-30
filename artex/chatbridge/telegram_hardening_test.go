package chatbridge

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/notify"
)

func TestTelegramValidateBaseURLHygiene(t *testing.T) {
	t.Setenv(notify.AllowLocalTargetsEnv, "1")
	tr := telegramTransport{}

	const (
		sentinelUser = "s3cr3tuser"
		sentinelPass = "s3cr3tpass"
	)

	rejected := map[string]string{
		"embedded credentials": "https://" + sentinelUser + ":" + sentinelPass + "@api.telegram.org",
		"empty host with port": "https://:443",
		"trailing colon":       "https://api.telegram.org:",
		"port zero":            "https://api.telegram.org:0",
		"port above 65535":     "https://api.telegram.org:65536",
		"query string":         "https://api.telegram.org/?leak=1",
		"bare query delimiter": "https://api.telegram.org/?",
		"fragment":             "https://api.telegram.org/#frag",
		"bare fragment":        "https://api.telegram.org/#",
		"opaque url":           "https:api.telegram.org",
		"ipv6 trailing colon":  "https://[::1]:",
	}
	for name, base := range rejected {
		err := tr.Validate(map[string]any{
			"bot_token": testToken,
			"base_url":  base,
		})
		if err == nil {
			t.Errorf("%s (%q): want error, got nil", name, base)
			continue
		}
		if strings.Contains(err.Error(), sentinelUser) || strings.Contains(err.Error(), sentinelPass) {
			t.Errorf("%s: error leaked credentials: %v", name, err)
		}
	}

	accepted := []string{
		"https://api.telegram.org",
		"https://api.telegram.org/tg-proxy/",
		"https://[::1]:8443/prefix",
		"http://127.0.0.1:8081/bot-api",
	}
	for _, base := range accepted {
		if err := tr.Validate(map[string]any{"bot_token": testToken, "base_url": base}); err != nil {
			t.Errorf("valid base_url %q rejected: %v", base, err)
		}
	}
}

func TestTelegramCallRejectsQueryBaseBeforeDial(t *testing.T) {
	t.Setenv(notify.AllowLocalTargetsEnv, "1")
	var gotURI string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotURI = r.RequestURI
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true,"result":{}}`))
	}))
	defer srv.Close()

	tr := telegramTransport{}
	err := tr.Send(context.Background(), map[string]any{
		"bot_token": testToken,
		"base_url":  srv.URL + "/?leak=1",
	}, "12345", "hello")
	if err == nil {
		t.Fatalf("Send accepted base_url with query string and dialed %q", gotURI)
	}
	if gotURI != "" {
		t.Fatalf("server was dialed (%q) despite invalid base_url", gotURI)
	}
}

func TestTelegramEndpointUsesJoinPath(t *testing.T) {
	got, err := telegramEndpoint("https://proxy.example/tg/", testToken, "sendMessage")
	if err != nil {
		t.Fatalf("telegramEndpoint: %v", err)
	}
	want := "https://proxy.example/tg/bot" + testToken + "/sendMessage"
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}

	gotClean, err := telegramEndpoint("https://proxy.example/tg?leak=1#frag", testToken, "getMe")
	if err != nil {
		t.Fatalf("telegramEndpoint with dirty base: %v", err)
	}
	wantClean := "https://proxy.example/tg/bot" + testToken + "/getMe"
	if gotClean != wantClean {
		t.Fatalf("got %q, want %q", gotClean, wantClean)
	}

	cases := []struct {
		base string
		want string
	}{
		{"https://proxy.example/tenant//tg", "https://proxy.example/tenant//tg/bot" + testToken + "/sendMessage"},
		{"https://proxy.example/tg///", "https://proxy.example/tg/bot" + testToken + "/sendMessage"},
		{"https://proxy.example/tenant%201//tg", "https://proxy.example/tenant%201//tg/bot" + testToken + "/sendMessage"},
		{"https://proxy.example/tenant%2F", "https://proxy.example/tenant%2F/bot" + testToken + "/sendMessage"},
		{"https://proxy.example/tenant%2f///", "https://proxy.example/tenant%2f/bot" + testToken + "/sendMessage"},
		{"https://proxy.example/tenant[1]", "https://proxy.example/tenant[1]/bot" + testToken + "/sendMessage"},
	}
	for _, tc := range cases {
		got, err := telegramEndpoint(tc.base, testToken, "sendMessage")
		if err != nil {
			t.Fatalf("telegramEndpoint(%q): %v", tc.base, err)
		}
		if got != tc.want {
			t.Fatalf("telegramEndpoint(%q) = %q, want %q", tc.base, got, tc.want)
		}
	}
}
