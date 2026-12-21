package api

import (
	"strings"
	"testing"
)

// raw_http and race_http must be advertised and member-allowed (standard
// hunting), and both must refuse a host that is not in scope before any packet
// leaves. The send / smuggle / race / bucketing mechanics are covered by the
// engine's own tests in internal/rawhttp.

func TestMCPRawHTTPToolsClassified(t *testing.T) {
	advertised := map[string]bool{}
	for _, tl := range mcpTools {
		advertised[tl.Name] = true
	}
	for _, name := range []string{"raw_http", "race_http"} {
		if !advertised[name] {
			t.Errorf("%s is not advertised in mcpTools", name)
		}
		if !mcpMemberTools[name] {
			t.Errorf("%s should be on the member allowlist", name)
		}
		if _, adminOnly := mcpAdminOnlyTools[name]; adminOnly {
			t.Errorf("%s must not be admin-only", name)
		}
		if mcpRoleTools[name] == nil {
			t.Errorf("%s must register a role-aware handler", name)
		}
	}
}

func TestMCPRawHTTPRequiresURL(t *testing.T) {
	setupCredsTestDB(t)
	if res := mcpCallTool("raw_http", map[string]any{}); res["isError"] != true {
		t.Errorf("raw_http without url should error: %v", res)
	}
	if res := mcpCallTool("race_http", map[string]any{}); res["isError"] != true {
		t.Errorf("race_http without url should error: %v", res)
	}
}

func TestMCPRawHTTPRefusesOutOfScope(t *testing.T) {
	setupCredsTestDB(t) // empty catalog => every host resolves to "unknown"
	res := mcpCallTool("raw_http", map[string]any{"url": "http://not-in-scope.example.com/"})
	txt := mcpResultTextMaybeErr(res)
	if res["isError"] != true || !strings.Contains(txt, "not in scope") {
		t.Errorf("raw_http must refuse an out-of-scope host: %v", res)
	}

	res = mcpCallTool("race_http", map[string]any{"url": "http://not-in-scope.example.com/", "parallel": float64(5)})
	txt = mcpResultTextMaybeErr(res)
	if res["isError"] != true || !strings.Contains(txt, "not in scope") {
		t.Errorf("race_http must refuse an out-of-scope host: %v", res)
	}
}

// mcpResultTextMaybeErr pulls the text out of a result whether or not it is an
// error result.
func mcpResultTextMaybeErr(res map[string]any) string {
	content, _ := res["content"].([]map[string]any)
	if len(content) == 0 {
		return ""
	}
	s, _ := content[0]["text"].(string)
	return s
}
