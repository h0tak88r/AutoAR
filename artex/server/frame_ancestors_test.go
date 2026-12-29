package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestParseFrameAncestors(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		raw     string
		want    string
		wantErr bool
	}{
		{name: "empty keeps default", raw: "", want: ""},
		{name: "one origin", raw: " https://console.example.com ", want: "https://console.example.com"},
		{name: "multiple normalized and deduplicated", raw: "HTTPS://Console.Example.com/, https://console.example.com", want: "https://console.example.com"},
		{name: "idna host becomes ascii", raw: "https://bücher.example", want: "https://xn--bcher-kva.example"},
		{name: "highest valid port", raw: "https://console.example.com:65535", want: "https://console.example.com:65535"},
		{name: "no scheme", raw: "console.example.com", wantErr: true},
		{name: "path not allowed", raw: "https://console.example.com/appsec", wantErr: true},
		{name: "query not allowed", raw: "https://console.example.com?x=1", wantErr: true},
		{name: "empty query delimiter", raw: "https://console.example.com?", wantErr: true},
		{name: "empty query delimiter after slash", raw: "https://console.example.com/?", wantErr: true},
		{name: "empty fragment delimiter", raw: "https://console.example.com#", wantErr: true},
		{name: "empty fragment delimiter after slash", raw: "https://console.example.com/#", wantErr: true},
		{name: "credentials not allowed", raw: "https://user:pass@console.example.com", wantErr: true},
		{name: "wildcard not allowed", raw: "https://*.example.com", wantErr: true},
		{name: "injection not allowed", raw: "https://console.example.com; script-src 'unsafe-inline'", wantErr: true},
		{name: "javascript not allowed", raw: "javascript:alert(1)", wantErr: true},
		{name: "empty hostname", raw: "https://:443", wantErr: true},
		{name: "empty port", raw: "https://console.example.com:", wantErr: true},
		{name: "ipv6 literal not allowed", raw: "https://[::1]:8443", wantErr: true},
		{name: "http not allowed", raw: "http://console.example.com", wantErr: true},
		{name: "loopback http not allowed", raw: "http://127.0.0.1:5173", wantErr: true},
		{name: "localhost http not allowed", raw: "http://localhost:5173", wantErr: true},
		{name: "port above 65535", raw: "https://example.com:99999", wantErr: true},
		{name: "empty label", raw: "https://a..b.com", wantErr: true},
		{name: "trailing dot", raw: "https://example.com.", wantErr: true},
		{name: "lone dot", raw: "https://.", wantErr: true},
		{name: "empty after idna", raw: "https://\u00ad", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ParseFrameAncestors(tt.raw)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("ParseFrameAncestors(%q) = %q, want error", tt.raw, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("ParseFrameAncestors(%q): %v", tt.raw, err)
			}
			if got != tt.want {
				t.Fatalf("ParseFrameAncestors(%q) = %q, want %q", tt.raw, got, tt.want)
			}
		})
	}
}

// A hostname of only ignorable characters (U+00AD) is non-empty before the
// IDNA conversion and empty after it, so the conversion result is what has to
// be checked.
func TestParseFrameAncestorsRejectsHostEmptyAfterIDNA(t *testing.T) {
	t.Parallel()
	_, err := ParseFrameAncestors("https://\u00ad")
	if err == nil {
		t.Fatal("ParseFrameAncestors: want an error for a hostname that is empty after IDNA conversion")
	}
	if !strings.Contains(err.Error(), "IDNA") {
		t.Errorf("error %q does not report the IDNA conversion as the reason", err.Error())
	}
}

// A rejected entry is reported by index and reason only. The value can carry
// a sensitive query string or fragment, so it must never reach the log.
func TestParseFrameAncestorsErrorDoesNotEchoRawValue(t *testing.T) {
	t.Parallel()
	const secret = "https://console.example.com/app?token=s3cr3t"
	_, err := ParseFrameAncestors(secret)
	if err == nil {
		t.Fatal("ParseFrameAncestors: want an error for an origin with a path")
	}
	msg := err.Error()
	for _, leak := range []string{secret, "s3cr3t", "console.example.com"} {
		if strings.Contains(msg, leak) {
			t.Errorf("error %q leaks %q", msg, leak)
		}
	}
	if !strings.Contains(msg, "entry 1") {
		t.Errorf("error %q does not name the offending entry", msg)
	}
}

// The second entry is the invalid one, so the index has to point at it.
func TestParseFrameAncestorsErrorNamesOffendingEntryIndex(t *testing.T) {
	t.Parallel()
	_, err := ParseFrameAncestors("https://console.example.com, https://console.example.com/appsec")
	if err == nil {
		t.Fatal("ParseFrameAncestors: want an error for an origin with a path")
	}
	if !strings.Contains(err.Error(), "entry 2") {
		t.Errorf("error %q does not name entry 2", err.Error())
	}
}

func TestFrameAncestorsConfiguredReplacesSelfOnlyHeaders(t *testing.T) {
	t.Parallel()
	handler := (&Server{frameAncestors: "https://console.example.com http://localhost:5173"}).Handler()
	for _, path := range []string{"/", "/settings/", "/api/health"} {
		res := httptest.NewRecorder()
		handler.ServeHTTP(res, httptest.NewRequest(http.MethodGet, path, nil))
		header := res.Result().Header
		if got := header.Get("X-Frame-Options"); got != "" {
			t.Errorf("%s: X-Frame-Options = %q, want absent when origins are configured", path, got)
		}
		want := "frame-ancestors https://console.example.com http://localhost:5173; img-src 'self' data: blob:"
		if got := header.Get("Content-Security-Policy"); got != want {
			t.Errorf("%s: CSP = %q, want %q", path, got, want)
		}
		if got := header.Get("X-Content-Type-Options"); got != "nosniff" {
			t.Errorf("%s: X-Content-Type-Options = %q", path, got)
		}
	}
}
