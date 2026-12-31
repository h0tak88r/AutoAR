//go:build unix

package server

import (
	"net/http"
	"os"
	"path/filepath"
	"testing"
)

// TestWorkspaceRejectsHardLinks keeps a visible workspace alias from turning
// the file API into a confused deputy for platform-internal files. Unix agents
// can otherwise place a hard link to a protected inode in their own tree;
// unlike symlinks, canonical path checks cannot detect that alias.
func TestWorkspaceRejectsHardLinks(t *testing.T) {
	t.Parallel()
	workDir := t.TempDir()
	protectedDir := filepath.Join(workDir, "traffic", "_ca")
	if err := os.MkdirAll(protectedDir, 0o755); err != nil {
		t.Fatal(err)
	}
	protected := filepath.Join(protectedDir, "mitmproxy-ca.pem")
	if err := os.WriteFile(protected, []byte("CA-SECRET"), 0o600); err != nil {
		t.Fatal(err)
	}
	visibleDir := filepath.Join(workDir, "agent")
	if err := os.MkdirAll(visibleDir, 0o755); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(visibleDir, "alias.pem")
	if err := os.Link(protected, alias); err != nil {
		t.Skipf("hard links unavailable: %v", err)
	}

	s := newTestWorkspaceServer(workDir)
	for name, h := range map[string]http.HandlerFunc{
		"read":     s.wsRead,
		"download": s.wsDownload,
	} {
		rr := wsDo(t, http.MethodGet, "/api/workspace/"+name+"?path=agent/alias.pem", h)
		if rr.Code == http.StatusOK {
			t.Errorf("%s served a multiply-linked protected file: %d %s", name, rr.Code, rr.Body.String())
		}
	}

	rr := doJSONReq(t, http.MethodPost, "/api/workspace/write", map[string]string{
		"path": "agent/alias.pem", "content": "OVERWRITE",
	}, s.wsWrite)
	if rr.Code == http.StatusOK {
		t.Fatalf("write accepted a multiply-linked protected file: %d %s", rr.Code, rr.Body.String())
	}
	if got, err := os.ReadFile(protected); err != nil || string(got) != "CA-SECRET" {
		t.Fatalf("protected file changed after write rejection: %q err=%v", got, err)
	}

	rr = doUploadReq(t, s, "agent", "alias.pem", "UPLOAD")
	if rr.Code == http.StatusOK {
		t.Fatalf("upload accepted a multiply-linked protected file: %d %s", rr.Code, rr.Body.String())
	}
	if got, err := os.ReadFile(protected); err != nil || string(got) != "CA-SECRET" {
		t.Fatalf("protected file changed after upload rejection: %q err=%v", got, err)
	}
}
