package sandbox

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestMCPPlaywrightCapturePinsCA(t *testing.T) {
	f := &captureDocker{}
	b, _ := newCaptureBackend(t, f, "artex:8788")
	profile := MCPProfile{
		Image: "playwright:test", Command: "/usr/local/bin/playwright-mcp",
		Args: []string{"--headless", "--browser", "chromium"}, MemoryMiB: 256,
	}
	b.cfg.MCPProfiles = map[string]MCPProfile{"browser": profile}
	ca, _ := testCert(t, true)
	if err := b.writeCaptureCA("t1", ca); err != nil {
		t.Fatal(err)
	}
	tc := seedTask(b, "t1", "worker-1", "proxy-1", "artex-task-t1")
	tc.capture = true
	m := &mcpContainer{}
	tc.mcps = map[string]*mcpContainer{"browser": m}
	if _, err := b.ensureMCP(context.Background(), tc, "browser", m, profile, tc.admissionSnapshot()); err != nil {
		t.Fatal(err)
	}
	browserID := m.id
	proxies, _, _ := f.snapshot()
	var mcpEnv []string
	for _, env := range proxies {
		if envValue(env, "PLAYWRIGHT_MCP_CONFIG") != "" {
			mcpEnv = env
		}
	}
	if mcpEnv == nil {
		t.Fatalf("no Playwright MCP container env: %v", proxies)
	}
	if got := envValue(mcpEnv, "PLAYWRIGHT_MCP_CONFIG"); got != WorkerCaptureDir+"/"+capturePlaywrightConfigFile {
		t.Fatalf("PLAYWRIGHT_MCP_CONFIG = %q", got)
	}
	if got := envValue(mcpEnv, "NODE_EXTRA_CA_CERTS"); got != WorkerCaptureDir+"/"+captureCAFile {
		t.Fatalf("NODE_EXTRA_CA_CERTS = %q", got)
	}
	raw, err := os.ReadFile(filepath.Join(b.localCaptureDir("t1"), capturePlaywrightConfigFile))
	if err != nil {
		t.Fatal(err)
	}
	spki, err := captureCASPki([]byte(ca))
	if err != nil {
		t.Fatal(err)
	}
	var cfg struct {
		Browser struct {
			LaunchOptions struct {
				Args []string `json:"args"`
			} `json:"launchOptions"`
		} `json:"browser"`
	}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatal(err)
	}
	if len(cfg.Browser.LaunchOptions.Args) != 1 ||
		cfg.Browser.LaunchOptions.Args[0] != "--ignore-certificate-errors-spki-list="+spki {
		t.Fatalf("launch args = %v, want SPKI pin %s", cfg.Browser.LaunchOptions.Args, spki)
	}
	if strings.Contains(string(raw), `"--ignore-certificate-errors"`) {
		t.Fatalf("Playwright config disables TLS verification globally: %s", raw)
	}

	// A non-Playwright MCP profile gets the CA env but no Playwright config.
	other := MCPProfile{Image: "tools:test", Command: "/usr/bin/python3", MemoryMiB: 256}
	b.cfg.MCPProfiles["other"] = other
	om := &mcpContainer{}
	tc.mcps["other"] = om
	if _, err := b.ensureMCP(context.Background(), tc, "other", om, other, tc.admissionSnapshot()); err != nil {
		t.Fatal(err)
	}
	proxies, _, _ = f.snapshot()
	var otherEnv []string
	for _, env := range proxies {
		if envValue(env, "NODE_EXTRA_CA_CERTS") != "" && envValue(env, "PLAYWRIGHT_MCP_CONFIG") == "" {
			otherEnv = env
		}
	}
	if otherEnv == nil {
		t.Fatalf("non-Playwright MCP env = %v, want CA env without Playwright config", proxies)
	}

	// A new capture CA changes the Playwright config fingerprint and replaces
	// the MCP container so Chromium picks up the new pin.
	ca2, _ := testCert(t, true)
	if err := b.writeCaptureCA("t1", ca2); err != nil {
		t.Fatal(err)
	}
	if _, err := b.ensureMCP(context.Background(), tc, "browser", m, profile, tc.admissionSnapshot()); err != nil {
		t.Fatal(err)
	}
	_, _, removed := f.snapshot()
	foundRemoved := false
	for _, id := range removed {
		if id == browserID {
			foundRemoved = true
		}
	}
	if !foundRemoved {
		t.Fatalf("MCP container was not replaced after CA change (removed=%v)", removed)
	}
	raw, err = os.ReadFile(filepath.Join(b.localCaptureDir("t1"), capturePlaywrightConfigFile))
	if err != nil {
		t.Fatal(err)
	}
	spki2, err := captureCASPki([]byte(ca2))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "--ignore-certificate-errors-spki-list="+spki2) {
		t.Fatalf("Playwright config did not update to new SPKI %s: %s", spki2, raw)
	}
}
