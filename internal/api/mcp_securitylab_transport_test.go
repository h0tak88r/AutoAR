package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"

	"github.com/h0tak88r/AutoAR/internal/db"
)

// End-to-end over the real /mcp JSON-RPC transport, not the handler directly.
func TestMCPTransportServesSecurityLab(t *testing.T) {
	chdirRepoRoot(t)
	setupCredsTestDB(t)
	if err := db.SetSetting(mcpTokenKey, "test-token"); err != nil {
		t.Fatalf("SetSetting: %v", err)
	}

	call := func(method string, params map[string]any) map[string]any {
		body, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
		req := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewReader(body))
		req.Header.Set("Authorization", "Bearer test-token")
		w := httptest.NewRecorder()
		r := gin.New()
		r.POST("/mcp", mcpHandle)
		r.ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("%s: status %d: %s", method, w.Code, w.Body.String())
		}
		var out map[string]any
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
			t.Fatalf("%s: %v", method, err)
		}
		return out
	}

	// tools/list advertises the security_lab umbrella (its libraries fold into
	// it), not the five original names.
	res := call("tools/list", nil)
	result, _ := res["result"].(map[string]any)
	tools, _ := result["tools"].([]any)
	names := map[string]bool{}
	for _, tl := range tools {
		m, _ := tl.(map[string]any)
		n, _ := m["name"].(string)
		names[n] = true
	}
	if !names["security_lab"] {
		t.Error("tools/list does not advertise the security_lab umbrella")
	}
	for _, gone := range []string{"ssrf_payloads", "xss_payloads", "recon_dorks", "takeover_fingerprints", "keyhack_search"} {
		if names[gone] {
			t.Errorf("tools/list still advertises %q separately — it should fold into security_lab", gone)
		}
	}
	t.Logf("tools/list advertises %d tools", len(tools))

	// tools/call on the umbrella must dispatch by action and return data.
	for _, tc := range []struct{ action, args, want string }{
		{"ssrf", `{"q":"169.254.169.254","limit":3}`, "169.254.169.254"},
		{"xss", `{"user_interaction":"no","limit":3}`, "userInteraction"},
		{"dorks", `{"target":"acme.test","limit":3}`, "acme.test"},
		{"takeover", `{"q":"github","limit":3}`, "github"},
	} {
		var args map[string]any
		_ = json.Unmarshal([]byte(tc.args), &args)
		args["action"] = tc.action
		res := call("tools/call", map[string]any{"name": "security_lab", "arguments": args})
		raw, _ := json.Marshal(res)
		if !bytes.Contains(bytes.ToLower(raw), bytes.ToLower([]byte(tc.want))) {
			t.Errorf("security_lab action=%s over the wire did not contain %q: %s", tc.action, tc.want, string(raw)[:min(400, len(raw))])
		}
		if result, ok := res["result"].(map[string]any); ok && result["isError"] == true {
			t.Errorf("security_lab action=%s returned isError over the wire: %s", tc.action, raw)
		}
	}
}
