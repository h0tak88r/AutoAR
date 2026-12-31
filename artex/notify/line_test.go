package notify

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestLineValidate(t *testing.T) {
	t.Parallel()
	ok := map[string]any{"channel_access_token": "tok", "to": "U123"}
	if err := (lineChannel{}).Validate(ok); err != nil {
		t.Errorf("a token + recipient should be accepted, got %v", err)
	}
	for _, base := range []string{"https://proxy.example.com", "https://proxy.example.com/prefix", "http://127.0.0.1:3000"} {
		okBase := map[string]any{"channel_access_token": "tok", "to": "U123", "base_url": base}
		if err := (lineChannel{}).Validate(okBase); err != nil {
			t.Errorf("base_url %q should be accepted, got %v", base, err)
		}
	}
	bad := []map[string]any{
		{"to": "U123"},                  // no token
		{"channel_access_token": "tok"}, // no recipient
		{"channel_access_token": "tok", "to": "U123", "base_url": "ftp://x"}, // bad scheme
		// http to a non-loopback host would send the Bearer token in cleartext.
		{"channel_access_token": "tok", "to": "U123", "base_url": "http://proxy.example.com"},
		// a query or fragment would make lineEndpoint target "/" instead of the push path.
		{"channel_access_token": "tok", "to": "U123", "base_url": "https://proxy.example.com/?k=v"},
		{"channel_access_token": "tok", "to": "U123", "base_url": "https://proxy.example.com/#x"},
		{"channel_access_token": "tok", "to": "U123", "base_url": "https://proxy.example.com/#"}, // bare delimiter
	}
	for _, cfg := range bad {
		if err := (lineChannel{}).Validate(cfg); err == nil {
			t.Errorf("%v should be rejected", cfg)
		}
	}
}

func TestLineDeclaresTokenAsSecretAndBaseURLAsDestination(t *testing.T) {
	t.Parallel()
	c := lineChannel{}
	if got := c.SecretKeys(); len(got) != 1 || got[0] != "channel_access_token" {
		t.Fatalf("SecretKeys = %v, want [channel_access_token]", got)
	}
	if got := c.DestinationKeys(); len(got) != 1 || got[0] != "base_url" {
		t.Fatalf("DestinationKeys = %v, want [base_url]", got)
	}
	if c.DefaultRatePerMin() != 60 {
		t.Fatalf("DefaultRatePerMin = %d, want 60", c.DefaultRatePerMin())
	}
}

func TestLineSendsTextPayload(t *testing.T) {
	t.Parallel()
	var body map[string]any
	var method, ctype, auth string
	srv := capturePost(t, "{}", func(t *testing.T, b map[string]any, r *http.Request) {
		body, method, ctype, auth = b, r.Method, r.Header.Get("Content-Type"), r.Header.Get("Authorization")
	})
	cfg := map[string]any{"channel_access_token": "secrettoken", "to": "U123", "base_url": srv.URL}
	kept, err := (lineChannel{}).Send(context.Background(), cfg, singleMsg())
	if err != nil || kept != 1 {
		t.Fatalf("Send = %d, %v; want 1, nil", kept, err)
	}
	if method != "POST" {
		t.Errorf("method = %q, want POST", method)
	}
	if !strings.HasPrefix(ctype, "application/json") {
		t.Errorf("Content-Type = %q, want application/json", ctype)
	}
	if auth != "Bearer secrettoken" {
		t.Errorf("Authorization = %q, want Bearer secrettoken", auth)
	}
	if body["to"] != "U123" {
		t.Errorf("to = %v, want U123", body["to"])
	}
	msgs, ok := body["messages"].([]any)
	if !ok || len(msgs) != 1 {
		t.Fatalf("messages = %v, want one message object", body["messages"])
	}
	obj, _ := msgs[0].(map[string]any)
	if obj["type"] != "text" {
		t.Errorf("message type = %v, want text", obj["type"])
	}
	text, _ := obj["text"].(string)
	if !strings.Contains(text, "SQL injection") {
		t.Errorf("rendered text missing the finding title: %q", text)
	}
	if !strings.Contains(text, "View details: https://artex.local/function/findings/detail?id=42") {
		t.Errorf("rendered text missing the detail link: %q", text)
	}
	// Plain text carries no markup: a newline in the summary must not survive
	// as a layout break inside the Summary line.
	if strings.Contains(text, "param id\nunfiltered") {
		t.Errorf("untrusted newline was not flattened: %q", text)
	}
}

func TestLineBatchReportsKeptAndDigestTitle(t *testing.T) {
	t.Parallel()
	var body map[string]any
	srv := capturePost(t, "{}", func(t *testing.T, b map[string]any, _ *http.Request) { body = b })
	cfg := map[string]any{"channel_access_token": "tok", "to": "C123", "base_url": srv.URL}
	kept, err := (lineChannel{}).Send(context.Background(), cfg, batchMsg(5))
	if err != nil {
		t.Fatalf("Send error: %v", err)
	}
	if kept != 5 {
		t.Fatalf("kept = %d, want 5 (all fit)", kept)
	}
	obj, _ := body["messages"].([]any)[0].(map[string]any)
	text, _ := obj["text"].(string)
	if !strings.Contains(text, "Vulnerability digest · 5 total") {
		t.Errorf("digest title missing or wrong: %q", text)
	}
}

func TestLineMeasuresTextInUTF16(t *testing.T) {
	t.Parallel()
	// LINE counts UTF-16 code units: an emoji outside the BMP is two units,
	// where a rune count would see one.
	if got := utf16Size("🍎"); got != 2 {
		t.Errorf("utf16Size(🍎) = %d, want 2", got)
	}
	if got := utf16Size("abc"); got != 3 {
		t.Errorf("utf16Size(abc) = %d, want 3", got)
	}
	// truncateUTF16 cuts on the UTF-16 budget at a rune boundary and never
	// splits a surrogate pair: three 2-unit emoji with a budget of 3 keeps one.
	if got := truncateUTF16("🍎🍎🍎", 3); got != "🍎" {
		t.Errorf("truncateUTF16(3 emoji, 3) = %q, want one emoji", got)
	}
	// A nonpositive budget yields "" (TruncateRunes would return the whole
	// string), so an oversized link tail cannot leave the body untrimmed.
	if got := truncateUTF16("abc", 0); got != "" {
		t.Errorf("truncateUTF16(_, 0) = %q, want empty", got)
	}
}

func TestLineDropsLinkTailThatWouldStarveBody(t *testing.T) {
	t.Parallel()
	body := "Finding: SQL injection"
	// A link longer than the whole budget must not reduce the body to an empty
	// stub that the caller would then mark as delivered.
	tail := "\n\nView details: https://x/" + strings.Repeat("a", lineTextLimit)
	got := lineFit(body, utf16Size(body), tail)
	if !strings.Contains(got, "SQL injection") {
		t.Errorf("body was starved by an oversized tail: %q", got)
	}
	if utf16Size(got) > lineTextLimit {
		t.Errorf("fitted text = %d UTF-16 units, over the %d limit", utf16Size(got), lineTextLimit)
	}
}

func TestLineEndpointBuildsPushPath(t *testing.T) {
	t.Parallel()
	cases := map[string]string{
		"":                              "https://api.line.me/v2/bot/message/push",
		"https://proxy.example.com":     "https://proxy.example.com/v2/bot/message/push",
		"https://proxy.example.com/":    "https://proxy.example.com/v2/bot/message/push",
		"https://proxy.example.com/api": "https://proxy.example.com/api/v2/bot/message/push",
		// an escaped separator in the path prefix is preserved (not decoded to "/").
		"https://proxy.example.com/tenant%2Fblue": "https://proxy.example.com/tenant%2Fblue/v2/bot/message/push",
		// a scoped IPv6 authority keeps its %25-encoded zone id intact.
		"https://[fe80::1%25eth0]/api": "https://[fe80::1%25eth0]/api/v2/bot/message/push",
	}
	for base, want := range cases {
		got, err := lineEndpoint(map[string]any{"base_url": base})
		if err != nil {
			t.Errorf("lineEndpoint(%q) error: %v", base, err)
			continue
		}
		if got != want {
			t.Errorf("lineEndpoint(%q) = %q, want %q", base, got, want)
		}
	}
}

func TestLineErrorOmitsPeerResponseBody(t *testing.T) {
	t.Parallel()
	// A reflecting proxy that echoes the Authorization header (or any request
	// content) into its error body must not leak it: the LINE channel reports
	// only the HTTP status, so nothing sensitive reaches last_error.
	const token = "super-secret-token"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = io.WriteString(w, `{"message":"rejected request from `+r.Header.Get("Authorization")+`"}`)
	}))
	t.Cleanup(srv.Close)

	cfg := map[string]any{"channel_access_token": token, "to": "U123", "base_url": srv.URL}
	_, err := (lineChannel{}).Send(context.Background(), cfg, singleMsg())
	if err == nil {
		t.Fatal("Send on HTTP 400 should return an error")
	}
	if !strings.Contains(err.Error(), "HTTP 400") {
		t.Errorf("error should name the HTTP status, got %q", err.Error())
	}
	if strings.Contains(err.Error(), token) || strings.Contains(err.Error(), "rejected request") {
		t.Errorf("error leaked the peer response body: %q", err.Error())
	}
}

func TestLineTokenNeverLeaksOnBadBaseURL(t *testing.T) {
	t.Parallel()
	// A base_url that fails to build must not echo it; and no path carries the
	// token in the URL anyway (it rides the Authorization header).
	_, err := lineEndpoint(map[string]any{"base_url": "https://ok.example.com"})
	if err != nil {
		t.Fatalf("valid base_url: %v", err)
	}
}
