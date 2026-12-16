package api

import (
	"strings"
	"testing"
)

func TestParseDockerNamespaces(t *testing.T) {
	got, err := parseDockerNamespaces("AcmeCo, acme-labs acmeco\n acme_ops")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(got, ",") != "acmeco,acme-labs,acme_ops" {
		t.Fatalf("got %v", got)
	}
	for _, bad := range []string{"acme/app", "../x", "a", "-acme", "acme;rm"} {
		if _, err := parseDockerNamespaces(bad); err == nil {
			t.Errorf("%q: want error", bad)
		}
	}
	many := strings.Repeat("ns,", 21)
	if _, err := parseDockerNamespaces(many); err != nil {
		t.Errorf("duplicates should collapse: %v", err)
	}
	var list []string
	for i := 0; i < 21; i++ {
		list = append(list, "acme"+string(rune('a'+i)))
	}
	if _, err := parseDockerNamespaces(strings.Join(list, ",")); err == nil {
		t.Error("21 namespaces: want error")
	}
}

func TestMCPDockerScanBody(t *testing.T) {
	b, err := mcpScanBody(mcpScanTypes["docker"], "acme.com", map[string]any{"namespaces": []any{"acmeco", "AcmeHQ"}})
	if err != nil {
		t.Fatal(err)
	}
	if b["domain"] != "acme.com" || b["namespaces"] != "acmeco,acmehq" {
		t.Fatalf("body = %v", b)
	}
	if _, err := mcpScanBody(mcpScanTypes["docker"], "acme.com", map[string]any{"namespaces": []any{"acme/../x"}}); err == nil {
		t.Fatal("bad namespace accepted")
	}
}

// The handler rejects what it cannot scan before a scan row exists.
func TestMCPDockerScanValidation(t *testing.T) {
	withTestSQLite(t)
	for _, tc := range []struct {
		args map[string]any
		want string
	}{
		{map[string]any{"type": "docker"}, "needs a target"},
		{map[string]any{"type": "docker", "target": "acme co"}, "invalid target"},
		{map[string]any{"type": "docker", "target": "acme.com", "namespaces": []any{"acme;x"}}, "invalid Docker Hub namespace"},
	} {
		res := mcpCallTool("run_scan", tc.args)
		text := res["content"].([]map[string]any)[0]["text"].(string)
		if res["isError"] != true || !strings.Contains(text, tc.want) {
			t.Errorf("%v: want error containing %q, got %v %q", tc.args, tc.want, res["isError"], text)
		}
	}
}
