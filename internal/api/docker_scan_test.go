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
	got, err = parseDockerNamespaces("ghcr.io/Acme-Corp, quay.io/acme_ops, docker.io/acme")
	if err != nil || strings.Join(got, ",") != "ghcr.io/acme-corp,quay.io/acme_ops,docker.io/acme" {
		t.Fatalf("registry-prefixed namespaces: %v %v", got, err)
	}
	for _, bad := range []string{"acme/app", "../x", "a", "-acme", "acme;rm", "gcr.io/acme", "ghcr.io/acme/app", "ghcr.io/"} {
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
		{map[string]any{"type": "docker", "target": "acme.com", "namespaces": []any{"acme;x"}}, "invalid namespace"},
	} {
		res := mcpCallTool("run_scan", tc.args)
		text := res["content"].([]map[string]any)[0]["text"].(string)
		if res["isError"] != true || !strings.Contains(text, tc.want) {
			t.Errorf("%v: want error containing %q, got %v %q", tc.args, tc.want, res["isError"], text)
		}
	}
}

// A docker target may be a registry-prefixed namespace; other paths are refused.
func TestMCPDockerRegistryTargets(t *testing.T) {
	withTestSQLite(t)
	res := mcpCallTool("run_scan", map[string]any{"type": "docker", "target": "acme.com/app"})
	text := res["content"].([]map[string]any)[0]["text"].(string)
	if res["isError"] != true || !strings.Contains(text, "invalid target") {
		t.Fatalf("acme.com/app: %v %q", res["isError"], text)
	}
	b, err := mcpScanBody(mcpScanTypes["docker"], "ghcr.io/acme", map[string]any{"namespaces": []any{"quay.io/acme", "acmeco"}})
	if err != nil || b["domain"] != "ghcr.io/acme" || b["namespaces"] != "quay.io/acme,acmeco" {
		t.Fatalf("body = %v, %v", b, err)
	}
}

func TestDockerSecretLinksPerRegistry(t *testing.T) {
	for img, want := range map[string]string{
		"docker.io/acme/app": "https://hub.docker.com/r/acme/app/tags?name=1.0",
		"ghcr.io/acme/app":   "https://github.com/users/acme/packages/container/package/app",
		"quay.io/acme/app":   "https://quay.io/repository/acme/app?tab=tags&tag=1.0",
	} {
		finding := map[string]any{"SourceMetadata": map[string]any{"Data": map[string]any{
			"Docker": map[string]any{"image": img, "tag": "1.0", "file": "/root/.npmrc", "layer": "sha256:abc"}}}}
		link, file, _ := trufflehogSourceParts(finding)
		if link != want || !strings.Contains(file, "/root/.npmrc") {
			t.Errorf("%s: link %q file %q", img, link, file)
		}
	}
}
