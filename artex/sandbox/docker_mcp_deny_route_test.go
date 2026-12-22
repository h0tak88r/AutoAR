package sandbox

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
)

// A stdio MCP request reaches the same task proxy as an exec request, so it
// carries the task's block rules too. A task whose proxy was built with block
// rules keeps that proxy, and its rules, when the panel calls an MCP tool.
func TestMCPRouteKeepsTheTaskDenyRules(t *testing.T) {
	f := &denyDocker{}
	b := newDenyBackend(t, f)
	rules := []DenyRule{{Kind: "exact_domain", Pattern: "admin.example.com"}, {Kind: "cidr", Pattern: "198.51.100.0/24"}}
	wantEnv, _ := json.Marshal(rules)
	if _, err := b.ensureTask(t.Context(), "t1", []string{"example.com"}, nil, rules); err != nil {
		t.Fatal(err)
	}
	if got := f.denyEnvs(); !slices.Equal(got, []string{string(wantEnv)}) {
		t.Fatalf("proxy block rules after exec setup = %q, want %q", got, wantEnv)
	}

	rs, err := NewRunnerServer("token", "test", b)
	if err != nil {
		t.Fatal(err)
	}
	post := func(body string) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(http.MethodPost, "/v1/tasks/t1/mcp", strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer token")
		w := httptest.NewRecorder()
		rs.Handler().ServeHTTP(w, r)
		return w
	}
	// The same panel state as the exec setup above: same scope, same rules.
	w := post(`{"server":"fixture","method":"list","timeout_ms":5000,"scope_domains":["example.com"],"deny_rules":` + string(wantEnv) + `}`)
	if w.Code == http.StatusBadRequest {
		t.Fatalf("an MCP request with the task's block rules was refused: %d %s", w.Code, w.Body.String())
	}
	if got := f.denyEnvs(); !slices.Equal(got, []string{string(wantEnv)}) {
		t.Fatalf("after the MCP request the task's proxies were created with block rules %q, want the one proxy with %q", got, wantEnv)
	}
	if got, want := b.tasks["t1"].scopeHash, scopeFingerprint([]string{"example.com"}, nil, rules); got != want {
		t.Fatalf("task policy fingerprint after the MCP request = %q, want %q", got, want)
	}

	// A rule the policy cannot parse is refused at the door, as for exec.
	w = post(`{"server":"fixture","method":"list","timeout_ms":5000,"scope_domains":["example.com"],"deny_rules":[{"kind":"cidr","pattern":"not-a-cidr"}]}`)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("an MCP request with an invalid block rule: status %d, want 400", w.Code)
	}
	if got := f.denyEnvs(); len(got) != 1 {
		t.Fatalf("an invalid MCP request rebuilt the proxy: %q", got)
	}
}
