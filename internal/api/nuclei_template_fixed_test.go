package api

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/h0tak88r/AutoAR/internal/scanner/nuclei"
)

const looseOAuth2Proxy = `id: CVE-2026-162896
info:
  name: OAuth2 Proxy - Authentication Bypass
  author: sbani
  severity: critical
http:
  - raw:
      - |
        GET /public/..;/protected/admin HTTP/1.1
        Host: {{Hostname}}
    matchers:
      - type: dsl
        dsl:
          - 'status_code == 200 && !contains(body, "action=\"/oauth2/start\"") && !contains(body, "<title>Sign In</title>")'
`

func TestFixedTemplate(t *testing.T) {
	if got := fixedTemplate(looseOAuth2Proxy); got != fixedOAuth2ProxyBypass {
		t.Error("the loose template is not replaced")
	}
	for _, raw := range []string{fixedOAuth2ProxyBypass, "", strings.Replace(looseOAuth2Proxy, "162896", "162897", 1), strings.Replace(looseOAuth2Proxy, "status_code == 200", `contains(header, "_oauth2_proxy")`, 1)} {
		if fixedTemplate(raw) != raw {
			t.Errorf("replaced: %.40s", raw)
		}
	}
	if why := nucleiTemplateUnsafeReason(fixedOAuth2ProxyBypass); why != "" {
		t.Errorf("AutoAR would not run its own version: %s", why)
	}
	path := filepath.Join(t.TempDir(), "x.yaml")
	if err := os.WriteFile(path, []byte(looseOAuth2Proxy), 0o600); err != nil {
		t.Fatal(err)
	}
	use, done := fixedTemplateFile(path)
	if raw, _ := os.ReadFile(use); use == path || string(raw) != fixedOAuth2ProxyBypass {
		t.Errorf("file %s", use)
	}
	if err := nuclei.ValidateTemplateFile(t.Context(), use); err != nil {
		t.Errorf("nuclei: %v", err)
	}
	if done(); use != path {
		if _, err := os.Stat(use); !os.IsNotExist(err) {
			t.Error("the copy stays")
		}
	}
}
