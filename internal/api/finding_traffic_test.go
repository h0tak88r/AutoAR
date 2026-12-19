package api

import (
	"encoding/json"
	"testing"
)

// mcpTrafficEvidence folds request/response/curl capture into the evidence JSON
// a finding stores, so a finding carries a replayable PoC. These cover the
// shapes create_finding / update_finding pass.
func TestMcpTrafficEvidence(t *testing.T) {
	// No capture: the evidence argument is returned verbatim, text or JSON.
	if got := mcpTrafficEvidence(map[string]any{"evidence": "plain text proof"}); got != "plain text proof" {
		t.Fatalf("plain evidence changed: %q", got)
	}
	if got := mcpTrafficEvidence(map[string]any{"evidence": `{"body":"x"}`}); got != `{"body":"x"}` {
		t.Fatalf("json evidence changed: %q", got)
	}
	if got := mcpTrafficEvidence(map[string]any{}); got != "" {
		t.Fatalf("empty call not empty: %q", got)
	}

	// Request + response, no base evidence: a JSON object with just those keys.
	got := parseTraffic(t, mcpTrafficEvidence(map[string]any{
		"request": "GET /x HTTP/1.1\r\nHost: a.example\r\n\r\n", "response": "HTTP/1.1 200 OK\r\n\r\nhi"}))
	// Surrounding whitespace (the request's trailing blank line) is trimmed.
	if got["request"] != "GET /x HTTP/1.1\r\nHost: a.example" || got["response"] != "HTTP/1.1 200 OK\r\n\r\nhi" {
		t.Fatalf("request/response not stored: %#v", got)
	}
	if _, ok := got["note"]; ok {
		t.Fatalf("unexpected note key: %#v", got)
	}

	// Plain-text base evidence is kept under note alongside the capture.
	got = parseTraffic(t, mcpTrafficEvidence(map[string]any{
		"evidence": "two accounts differ", "curl": "curl https://a.example/x"}))
	if got["note"] != "two accounts differ" || got["curl"] != "curl https://a.example/x" {
		t.Fatalf("note+curl merge wrong: %#v", got)
	}

	// A JSON-object base evidence is merged into, not nested under note.
	got = parseTraffic(t, mcpTrafficEvidence(map[string]any{
		"evidence": `{"body":"needle","matched_at":"https://a.example/x"}`, "request": "GET /x"}))
	if got["body"] != "needle" || got["matched_at"] != "https://a.example/x" || got["request"] != "GET /x" {
		t.Fatalf("object merge wrong: %#v", got)
	}
	if _, ok := got["note"]; ok {
		t.Fatalf("object base should not become note: %#v", got)
	}

	// Blank capture strings are ignored (no empty keys written).
	got = parseTraffic(t, mcpTrafficEvidence(map[string]any{"request": "GET /x", "response": "  ", "curl": ""}))
	if _, ok := got["response"]; ok {
		t.Fatalf("blank response stored: %#v", got)
	}
	if _, ok := got["curl"]; ok {
		t.Fatalf("blank curl stored: %#v", got)
	}

	if !mcpHasTraffic(map[string]any{"curl": "curl x"}) {
		t.Fatalf("mcpHasTraffic missed curl")
	}
	if mcpHasTraffic(map[string]any{"evidence": "x", "request": "  "}) {
		t.Fatalf("mcpHasTraffic false positive")
	}
}

func parseTraffic(t *testing.T, s string) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal([]byte(s), &m); err != nil {
		t.Fatalf("not JSON (%v): %q", err, s)
	}
	return m
}
