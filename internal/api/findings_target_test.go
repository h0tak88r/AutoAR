package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/h0tak88r/AutoAR/internal/db"
)

func seedTargetFindings(t *testing.T) {
	t.Helper()
	for _, h := range []string{
		"example.com", "api.example.com", "api.example.com", "deep.api.example.com",
		"notexample.com", "shop.other.org", "203.0.113.9",
	} {
		if err := db.CreateFinding(&db.Finding{Title: "hit " + h, Host: h, Severity: "high", Status: "discovered"}); err != nil {
			t.Fatalf("CreateFinding(%s): %v", h, err)
		}
	}
}

func listFindings(t *testing.T, r http.Handler, query string) map[string]any {
	t.Helper()
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/findings?"+query, nil))
	if w.Code != http.StatusOK {
		t.Fatalf("GET /api/findings?%s: status %d (%s)", query, w.Code, w.Body.String())
	}
	var out map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode: %v", err)
	}
	return out
}

// GET /api/findings?target=… scopes the list to one hunted domain and
// everything under it.
func TestAPIFindingsTargetFilter(t *testing.T) {
	withTestSQLite(t)
	seedTargetFindings(t)
	r := findingsRouter()

	for _, tc := range []struct {
		target string
		want   float64
	}{
		{"example.com", 4},
		{"api.example.com", 3},
		{"other.org", 1},
		{"203.0.113.9", 1},
		{"nothing.invalid", 0},
		{"https://api.example.com/x", 3},
		{"*.example.com", 4},
		{"", 7}, // no target = no filter
	} {
		got := listFindings(t, r, "target="+tc.target+"&limit=50")
		if n, _ := got["total"].(float64); n != tc.want {
			t.Errorf("target=%q: total %v, want %v", tc.target, got["total"], tc.want)
		}
	}
}

// The MCP list_findings tool takes the same target.
func TestMCPListFindingsTarget(t *testing.T) {
	withTestSQLite(t)
	seedTargetFindings(t)

	var hasArg bool
	for _, tool := range mcpTools {
		if tool.Name == "list_findings" {
			props, _ := tool.InputSchema["properties"].(map[string]any)
			_, hasArg = props["target"]
		}
	}
	if !hasArg {
		t.Error("list_findings does not advertise a target argument")
	}

	txt := mcpOK(t, mcpCallTool("list_findings", map[string]any{"target": "example.com"}))
	if !strings.HasPrefix(txt, "4 finding(s)") {
		t.Errorf("target=example.com returned: %s", strings.SplitN(txt, "\n", 2)[0])
	}
	if strings.Contains(txt, "notexample.com") {
		t.Error("notexample.com leaked into a target=example.com list")
	}
}
