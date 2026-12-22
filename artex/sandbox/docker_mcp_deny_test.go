package sandbox

import (
	"encoding/json"
	"slices"
	"testing"
)

// The Docker backend builds the task proxy from the MCP request's block
// rules: a new rule set rebuilds the proxy with it, the same one keeps it,
// and the rules are not sent on to the bridge in the MCP container.
func TestDockerMCPBuildsTheProxyWithTheRequestDenyRules(t *testing.T) {
	f := &denyDocker{}
	b := newDenyBackend(t, f)
	first := []DenyRule{{Kind: "exact_domain", Pattern: "admin.example.com"}}
	second := []DenyRule{{Kind: "exact_domain", Pattern: "admin.example.com"}, {Kind: "exact_ip", Pattern: "198.51.100.7"}}
	env := func(rules []DenyRule) string {
		raw, _ := json.Marshal(rules)
		return string(raw)
	}
	call := func(rules []DenyRule) {
		t.Helper()
		// The fake cannot create the MCP container, so the call fails after
		// the task setup, which is what this test reads.
		_, _ = b.MCP(t.Context(), "t1", MCPRequest{Server: "fixture", Method: "list", TimeoutMS: 5000, ScopeDomains: []string{"example.com"}, DenyRules: rules})
	}
	call(first)
	call(first)
	if got := f.denyEnvs(); !slices.Equal(got, []string{env(first)}) {
		t.Fatalf("proxy block rules after two MCP calls with the same rules = %q, want one proxy with %q", got, env(first))
	}
	call(second)
	if got := f.denyEnvs(); !slices.Equal(got, []string{env(first), env(second)}) {
		t.Fatalf("proxy block rules after a rule was added = %q, want a second proxy with %q", got, env(second))
	}
	if got, want := b.tasks["t1"].scopeHash, scopeFingerprint([]string{"example.com"}, nil, second); got != want {
		t.Fatalf("task policy fingerprint = %q, want %q", got, want)
	}
}
