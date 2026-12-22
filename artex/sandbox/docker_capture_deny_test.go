package sandbox

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// captureExecDocker extends captureDocker with the three exec endpoints
// DockerBackend.Exec calls after ensureTaskCapture succeeds.
type captureExecDocker struct {
	captureDocker
}

func (f *captureExecDocker) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p := r.URL.Path
	switch {
	case r.Method == http.MethodPost && strings.HasPrefix(p, "/containers/") && strings.HasSuffix(p, "/exec"):
		_ = json.NewEncoder(w).Encode(map[string]string{"Id": "exec-1"})
	case r.Method == http.MethodPost && strings.HasPrefix(p, "/exec/") && strings.HasSuffix(p, "/start"):
		w.WriteHeader(http.StatusOK)
	case r.Method == http.MethodGet && strings.HasPrefix(p, "/exec/") && strings.HasSuffix(p, "/json"):
		_ = json.NewEncoder(w).Encode(map[string]any{"ExitCode": 0, "Running": false})
	default:
		f.captureDocker.ServeHTTP(w, r)
	}
}

func newCaptureExecBackend(t *testing.T, f *captureExecDocker, upstream string) *DockerBackend {
	t.Helper()
	sock := filepath.Join(t.TempDir(), "docker.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: f}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close(); _ = ln.Close() })
	ws, au := t.TempDir(), t.TempDir()
	return NewDockerBackend(DockerConfig{
		SocketPath:        sock,
		WorkspaceRoot:     ws,
		HostWorkspaceRoot: ws,
		AuditRoot:         au,
		HostAuditRoot:     au,
		CaptureUpstream:   upstream,
	})
}

// TestDockerCaptureExecPreservesDenyRules verifies that a capture-enabled Exec
// preserves ARTEX_DENY_RULES in the egress proxy environment alongside the
// capture chain settings, and updates the scope fingerprint (recreating the
// proxy) whenever deny rules change.
func TestDockerCaptureExecPreservesDenyRules(t *testing.T) {
	f := &captureExecDocker{}
	b := newCaptureExecBackend(t, f, "artex:8788")
	ca, _ := testCert(t, true)
	ctx := context.Background()

	firstRules := []DenyRule{
		{Kind: "exact_domain", Pattern: "admin.allowed.example"},
	}
	req := ExecRequest{
		Argv:         []string{"true"},
		Workdir:      "/workspace",
		TimeoutMS:    5000,
		ScopeDomains: []string{"allowed.example"},
		DenyRules:    firstRules,
		Capture:      &ExecCapture{CACertPEM: ca, Token: "token-1"},
	}
	if _, err := b.Exec(ctx, "t-cap-deny", req); err != nil {
		t.Fatalf("first capture exec failed: %v", err)
	}

	proxies, _, _ := f.snapshot()
	if len(proxies) != 1 {
		t.Fatalf("got %d proxy creates, want 1", len(proxies))
	}
	if !slices.Contains(proxies[0], EnvCaptureUpstream+"=artex:8788") ||
		!slices.Contains(proxies[0], EnvCaptureToken+"=token-1") ||
		!slices.Contains(proxies[0], "ARTEX_CAPTURE_DIRECT_PORT=3129") {
		t.Fatalf("first proxy env = %v, want capture upstream, token, and direct port", proxies[0])
	}
	rawFirst := envValue(proxies[0], "ARTEX_DENY_RULES")
	if rawFirst == "" {
		t.Fatalf("first proxy env = %v, missing ARTEX_DENY_RULES", proxies[0])
	}
	var gotFirst []DenyRule
	if err := json.Unmarshal([]byte(rawFirst), &gotFirst); err != nil {
		t.Fatalf("unmarshal first ARTEX_DENY_RULES=%q: %v", rawFirst, err)
	}
	if !slices.Equal(gotFirst, firstRules) {
		t.Fatalf("first ARTEX_DENY_RULES = %+v, want %+v", gotFirst, firstRules)
	}
	firstHash := b.tasks["t-cap-deny"].scopeHash
	wantFirstHash := scopeFingerprint([]string{"allowed.example"}, nil, firstRules) + "|capture=artex:8788|" + DefaultCaptureNet + "|token-1"
	if firstHash != wantFirstHash {
		t.Fatalf("first scopeHash = %q, want %q", firstHash, wantFirstHash)
	}

	// Repeating with identical capture and deny rules must keep the existing proxy.
	if _, err := b.Exec(ctx, "t-cap-deny", req); err != nil {
		t.Fatalf("repeat capture exec failed: %v", err)
	}
	if proxies, _, _ = f.snapshot(); len(proxies) != 1 {
		t.Fatalf("identical capture exec recreated proxy: got %d creates, want 1", len(proxies))
	}

	// Updating deny rules while capture stays on must change scopeHash and
	// recreate the proxy with the new ARTEX_DENY_RULES and capture env intact.
	secondRules := []DenyRule{
		{Kind: "exact_domain", Pattern: "admin.allowed.example"},
		{Kind: "cidr", Pattern: "198.51.100.0/24"},
	}
	req.DenyRules = secondRules
	if _, err := b.Exec(ctx, "t-cap-deny", req); err != nil {
		t.Fatalf("second capture exec failed: %v", err)
	}
	secondHash := b.tasks["t-cap-deny"].scopeHash
	if secondHash == firstHash {
		t.Fatalf("scopeHash did not change after deny rule update: %q", secondHash)
	}
	wantSecondHash := scopeFingerprint([]string{"allowed.example"}, nil, secondRules) + "|capture=artex:8788|" + DefaultCaptureNet + "|token-1"
	if secondHash != wantSecondHash {
		t.Fatalf("second scopeHash = %q, want %q", secondHash, wantSecondHash)
	}

	proxies, _, _ = f.snapshot()
	if len(proxies) != 2 {
		t.Fatalf("got %d proxy creates after deny rule update, want 2", len(proxies))
	}
	if !slices.Contains(proxies[1], EnvCaptureUpstream+"=artex:8788") ||
		!slices.Contains(proxies[1], EnvCaptureToken+"=token-1") {
		t.Fatalf("second proxy env = %v, lost capture chain settings", proxies[1])
	}
	rawSecond := envValue(proxies[1], "ARTEX_DENY_RULES")
	var gotSecond []DenyRule
	if err := json.Unmarshal([]byte(rawSecond), &gotSecond); err != nil {
		t.Fatalf("unmarshal second ARTEX_DENY_RULES=%q: %v", rawSecond, err)
	}
	if !slices.Equal(gotSecond, secondRules) {
		t.Fatalf("second ARTEX_DENY_RULES = %+v, want %+v", gotSecond, secondRules)
	}
}
