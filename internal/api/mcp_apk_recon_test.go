package api

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

// The apk_recon handler validates its arguments before touching the engine.
func TestMCPAPKReconArgs(t *testing.T) {
	cases := []struct {
		name string
		args map[string]any
		want string
	}{
		{"neither", map[string]any{}, "exactly one of path"},
		{"both", map[string]any{"path": "/x.apk", "base64": "AAAA"}, "exactly one of path"},
		{"bad-base64", map[string]any{"base64": "!!!not base64!!!"}, "decode base64"},
		{"not-a-zip", map[string]any{"base64": base64.StdEncoding.EncodeToString([]byte("plain text, not a zip"))}, "not a readable zip"},
		{"missing-file", map[string]any{"path": "/no/such/file/here.apk"}, "read apk"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			out := mcpAPKRecon(c.args)
			if out["isError"] != true {
				t.Fatalf("expected error result, got %v", out)
			}
			b, _ := json.Marshal(out)
			if !strings.Contains(string(b), c.want) {
				t.Errorf("error %q does not contain %q", b, c.want)
			}
		})
	}
}

// apk_recon is reachable by a member token: a call through the full transport
// reaches the handler (and errors on the bogus path) rather than being refused
// with "not available to this MCP token".
func TestMCPAPKReconMemberReachable(t *testing.T) {
	r, _ := mcpTestSetup(t)
	_, tok := mcpMemberIssue(t, "apk recon agent")

	// tools/list exposes it to a member.
	_, out := mcpCall(t, r, tok, "tools/list", map[string]any{}, 1)
	listed := false
	for _, tl := range out["result"].(map[string]any)["tools"].([]any) {
		if tl.(map[string]any)["name"] == "apk_recon" {
			listed = true
		}
	}
	if !listed {
		t.Fatalf("apk_recon not in member tools/list")
	}

	// tools/call reaches the handler (allowlisted), then errors on the path.
	_, out = mcpCall(t, r, tok, "tools/call",
		map[string]any{"name": "apk_recon", "arguments": map[string]any{"path": "/no/such/file.apk"}}, 2)
	b, _ := json.Marshal(out)
	if strings.Contains(string(b), "not available to this MCP token") {
		t.Fatalf("apk_recon was refused for a member: %s", b)
	}
	if !strings.Contains(string(b), "read apk") {
		t.Fatalf("expected a read error from the handler, got %s", b)
	}
}
