package db

import (
	"net/http"
	"strings"
	"testing"
)

func TestValidateBrowserOrigin(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		origin string
		wantOK bool
	}{
		{name: "https", origin: "https://evil.com", wantOK: true},
		{name: "http port", origin: "http://attacker.example:8443", wantOK: true},
		{name: "custom scheme", origin: "chrome-extension://abcdefghijklmnop", wantOK: true},
		{name: "IPv6", origin: "https://[2001:db8::1]", wantOK: true},
		{name: "opaque", origin: "null", wantOK: true},
		{name: "canonical IPv4", origin: "https://127.0.0.1", wantOK: true},
		{name: "canonical IPv4 zero", origin: "https://0.0.0.0", wantOK: true},
		{name: "canonical IPv4 with port", origin: "http://192.0.2.10:8080", wantOK: true},
		{name: "IPv4 too many labels", origin: "https://1.2.3.4.5"},
		{name: "IPv4 hex label", origin: "https://0x7f.1"},
		{name: "IPv4 out of range", origin: "https://999.1.1.1"},
		{name: "IPv4 single integer", origin: "https://2130706433"},
		{name: "IPv4 leading zero label", origin: "https://1.2.3.04"},
		{name: "numeric last domain label", origin: "https://evil.123"},
		{name: "missing scheme", origin: "evil.com"},
		{name: "trailing slash", origin: "https://evil.com/"},
		{name: "empty fragment", origin: "https://evil.com#"},
		{name: "path", origin: "https://evil.com/path"},
		{name: "query", origin: "https://evil.com?x=1"},
		{name: "fragment", origin: "https://evil.com#frag"},
		{name: "userinfo", origin: "https://user:pass@evil.com"},
		{name: "internal whitespace", origin: "https://target.com\tevil.com"},
		{name: "uppercase scheme", origin: "HTTPS://evil.com"},
		{name: "uppercase host", origin: "https://EVIL.com"},
		{name: "explicit default port", origin: "https://evil.com:443"},
		{name: "leading zero port", origin: "https://evil.com:0443"},
		{name: "empty port", origin: "https://evil.com:"},
		{name: "invalid IPv6 serialization", origin: "https://[2001:0DB8::1]"},
		{name: "domain underscore", origin: "https://evil_site.com"},
		{name: "unicode host", origin: "https://例え.テスト"},
		{name: "javascript", origin: "javascript:alert(1)"},
		{name: "empty", origin: ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ValidateBrowserOrigin(tt.origin)
			if tt.wantOK && err != nil {
				t.Fatalf("ValidateBrowserOrigin(%q) = %v, want success", tt.origin, err)
			}
			if !tt.wantOK && err == nil {
				t.Fatalf("ValidateBrowserOrigin(%q) succeeded, want error", tt.origin)
			}
		})
	}
}

func TestValidateCORSProof(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name       string
		origin     string
		acao       string
		acac       string
		wantOK     bool
		wantReason string
	}{
		{name: "wildcard without credentials", origin: "https://evil.com", acao: "*", wantOK: true},
		{name: "wildcard credentials", origin: "https://evil.com", acao: "*", acac: "TrUe", wantReason: "wildcard"},
		{name: "mismatch", origin: "https://evil.com", acao: "https://other.example", wantReason: "does not match"},
		{name: "missing ACAO", origin: "https://evil.com", wantReason: "missing"},
		{name: "valid reflection with credentials", origin: "https://evil.com", acao: "https://evil.com", acac: "true", wantOK: true},
		{name: "opaque reflection", origin: "null", acao: "null", wantOK: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := http.Header{}
			req.Set("Origin", tt.origin)
			resp := http.Header{}
			if tt.acao != "" {
				resp.Set("Access-Control-Allow-Origin", tt.acao)
			}
			if tt.acac != "" {
				resp.Set("Access-Control-Allow-Credentials", tt.acac)
			}
			err := ValidateCORSProof(req, resp)
			if tt.wantOK && err != nil {
				t.Fatalf("ValidateCORSProof() = %v, want success", err)
			}
			if !tt.wantOK {
				if err == nil {
					t.Fatal("ValidateCORSProof() succeeded, want error")
				}
				if !strings.Contains(strings.ToLower(err.Error()), strings.ToLower(tt.wantReason)) {
					t.Fatalf("error %q does not contain %q", err, tt.wantReason)
				}
			}
		})
	}
}

func TestValidateCORSProofHeads(t *testing.T) {
	t.Parallel()
	err := ValidateCORSProofHeads(
		"GET / HTTP/1.1\nOrigin: https://evil.com\n",
		"HTTP/1.1 200 OK\nAccess-Control-Allow-Origin: https://evil.com\nAccess-Control-Allow-Credentials: true\n",
	)
	if err != nil {
		t.Fatalf("ValidateCORSProofHeads() = %v, want success", err)
	}

	err = ValidateCORSProofHeads(
		"GET / HTTP/1.1\nOrigin: https://evil.com\n",
		"HTTP/1.1 200 OK\nAccess-Control-Allow-Origin: https://other.example\n",
	)
	if err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("invalid head proof error = %v, want mismatch", err)
	}
}

func TestIsCORSFinding(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		class string
		want  bool
	}{
		{class: "CORS", want: true},
		{class: "cors misconfiguration", want: true},
		{class: "cors_misconfiguration", want: true},
		{class: "course injection", want: false},
		{class: "XSS", want: false},
	} {
		if got := IsCORSFinding(tc.class); got != tc.want {
			t.Errorf("IsCORSFinding(%q) = %v, want %v", tc.class, got, tc.want)
		}
	}
}
