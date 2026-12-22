package sandbox

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func newTestKubeClient(t *testing.T, f *fakeKubeAPI, srv *httptest.Server) *kubeClient {
	t.Helper()
	tok := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tok, []byte(f.token+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := newKubeClient(srv.URL, tok, "", f.ns, true)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestKubeClientRefusesPlainHTTPAndMissingCA(t *testing.T) {
	if _, err := newKubeClient("http://127.0.0.1:1", "tok", "", "ns", false); err == nil || !strings.Contains(err.Error(), "https://") {
		t.Fatalf("http:// API server accepted outside tests: %v", err)
	}
	if _, err := newKubeClient("https://127.0.0.1:6443", "tok", filepath.Join(t.TempDir(), "missing.crt"), "ns", false); err == nil {
		t.Fatal("https API server without a readable CA accepted")
	}
}

func TestKubeClientRefusesRedirects(t *testing.T) {
	var hits atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	defer target.Close()
	redir := httptest.NewServer(http.RedirectHandler(target.URL+"/api/v1/namespaces/artex/pods", http.StatusFound))
	defer redir.Close()
	f, _ := newFakeKubeAPI(t)
	c := newTestKubeClient(t, f, redir)
	if err := c.do(context.Background(), http.MethodGet, c.nsPath("pods"), nil, nil); err == nil || hits.Load() != 0 {
		t.Fatalf("redirect followed: err=%v hits=%d", err, hits.Load())
	}
}

func TestKubeClientDeleteAndErrors(t *testing.T) {
	f, srv := newFakeKubeAPI(t)
	c := newTestKubeClient(t, f, srv)
	ctx := context.Background()
	if err := c.create(ctx, "pods", map[string]any{"metadata": map[string]any{"name": "p1"}}, nil); err != nil {
		t.Fatal(err)
	}
	// A UID precondition protects a different pod reusing the name.
	if _, err := c.deleteObj(ctx, "pods", "p1", "uid-other"); !isKubeStatus(err, http.StatusConflict) || f.obj("pods", "p1") == nil {
		t.Fatalf("delete with a stale UID = %v", err)
	}
	// The API body never reaches the caller: only the status and the reason.
	f.failDelete["p1"] = true
	if _, err := c.deleteObj(ctx, "pods", "p1", ""); err == nil || strings.Contains(err.Error(), "etcd") || !strings.Contains(err.Error(), "InternalError") {
		t.Fatalf("failed delete = %v", err)
	}
	f.failDelete["p1"] = false
	uid := dig(f.obj("pods", "p1"), "metadata", "uid").(string)
	if found, err := c.deleteObj(ctx, "pods", "p1", uid); !found || err != nil || f.obj("pods", "p1") != nil {
		t.Fatalf("delete = %v %v", found, err)
	}
	if found, err := c.deleteObj(ctx, "pods", "p1", ""); found || err != nil {
		t.Fatalf("delete of a missing pod = %v %v", found, err)
	}
}

func TestKubeClientExecStream(t *testing.T) {
	f, srv := newFakeKubeAPI(t)
	c := newTestKubeClient(t, f, srv)
	ctx := context.Background()
	if err := c.create(ctx, "pods", map[string]any{"metadata": map[string]any{"name": "p1"}}, nil); err != nil {
		t.Fatal(err)
	}
	set := func(frames [][]byte, fn func(string, []string) (string, string, int)) {
		f.mu.Lock()
		f.preFrames, f.execFn = frames, fn
		f.mu.Unlock()
	}
	// v5 CLOSE on stdout: later stdout frames are ignored.
	set([][]byte{{1, 'a'}, {255, 1}, {1, 'b'}}, func(string, []string) (string, string, int) { return "", "", 0 })
	if out, _, _, code, err := c.podExec(ctx, "p1", []string{"x"}, 1024); err != nil || out != "a" || code != 0 {
		t.Fatalf("v5 close: %q %d %v", out, code, err)
	}
	// A frame over the read limit fails the exec instead of being buffered.
	set([][]byte{append([]byte{1}, make([]byte, kubeExecReadLimit+1)...)}, nil)
	if _, _, _, _, err := c.podExec(ctx, "p1", []string{"x"}, 1024); err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Fatalf("oversized frame = %v", err)
	}
	// The status message (which can quote the command) is not passed on.
	set(nil, func(string, []string) (string, string, int) { return "", "", -1 })
	if _, _, _, _, err := c.podExec(ctx, "p1", []string{"secret-arg"}, 1024); err == nil ||
		strings.Contains(err.Error(), "container not found") || strings.Contains(err.Error(), "secret-arg") {
		t.Fatalf("exec failure = %v", err)
	}
	// Exit codes come from the status channel.
	set(nil, func(string, []string) (string, string, int) { return "o", "e", 3 })
	if out, serr, _, code, err := c.podExec(ctx, "p1", []string{"x"}, 1024); err != nil || out != "o" || serr != "e" || code != 3 {
		t.Fatalf("exit 3: %q %q %d %v", out, serr, code, err)
	}
	// Only the channel.k8s.io v5/v4 subprotocols are accepted.
	f.mu.Lock()
	f.subprotocols = []string{"base64.channel.k8s.io"}
	f.mu.Unlock()
	if _, _, _, _, err := c.podExec(ctx, "p1", []string{"x"}, 1024); err == nil || !strings.Contains(err.Error(), "subprotocol") {
		t.Fatalf("unsupported subprotocol = %v", err)
	}
}
