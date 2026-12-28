package server

import (
	"net/http"
	"os"
	"path/filepath"
	"testing"
)

func TestWorkspaceWritePathTOCTOUSymlinkSwap(t *testing.T) {
	t.Run("wsWrite_parent_swapped_outside_root", func(t *testing.T) {
		base := t.TempDir()
		workDir := filepath.Join(base, "work")
		outsideDir := filepath.Join(base, "outside")
		if err := os.MkdirAll(filepath.Join(workDir, "sub"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(outsideDir, 0o755); err != nil {
			t.Fatal(err)
		}

		s := newTestWorkspaceServer(workDir)
		wsBeforeWriteHook = swapDirToSymlink(t, filepath.Join(workDir, "sub"), outsideDir)
		t.Cleanup(func() { wsBeforeWriteHook = nil })

		rr := doJSONReq(t, http.MethodPost, "/api/workspace/write",
			map[string]string{"path": "sub/escaped.txt", "content": "PWNED"}, s.wsWrite)
		if rr.Code == http.StatusOK {
			t.Fatalf("wsWrite succeeded across TOCTOU parent symlink swap: status=%d body=%s", rr.Code, rr.Body.String())
		}
		if _, err := os.Lstat(filepath.Join(outsideDir, "escaped.txt")); !os.IsNotExist(err) {
			t.Fatalf("wsWrite wrote file outside workspace root: %s", filepath.Join(outsideDir, "escaped.txt"))
		}
	})

	t.Run("wsMkdir_parent_swapped_outside_root", func(t *testing.T) {
		base := t.TempDir()
		workDir := filepath.Join(base, "work")
		outsideDir := filepath.Join(base, "outside")
		if err := os.MkdirAll(filepath.Join(workDir, "sub"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(outsideDir, 0o755); err != nil {
			t.Fatal(err)
		}

		s := newTestWorkspaceServer(workDir)
		wsBeforeWriteHook = swapDirToSymlink(t, filepath.Join(workDir, "sub"), outsideDir)
		t.Cleanup(func() { wsBeforeWriteHook = nil })

		rr := doJSONReq(t, http.MethodPost, "/api/workspace/mkdir",
			map[string]string{"path": "sub/escaped-dir/nested"}, s.wsMkdir)
		if rr.Code == http.StatusOK {
			t.Fatalf("wsMkdir succeeded across TOCTOU parent symlink swap: status=%d body=%s", rr.Code, rr.Body.String())
		}
		if _, err := os.Lstat(filepath.Join(outsideDir, "escaped-dir")); !os.IsNotExist(err) {
			t.Fatalf("wsMkdir created directory outside workspace root: %s", filepath.Join(outsideDir, "escaped-dir"))
		}
	})

	t.Run("wsUpload_parent_swapped_outside_root", func(t *testing.T) {
		base := t.TempDir()
		workDir := filepath.Join(base, "work")
		outsideDir := filepath.Join(base, "outside")
		if err := os.MkdirAll(filepath.Join(workDir, "sub"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(outsideDir, 0o755); err != nil {
			t.Fatal(err)
		}

		s := newTestWorkspaceServer(workDir)
		wsBeforeWriteHook = swapDirToSymlink(t, filepath.Join(workDir, "sub"), outsideDir)
		t.Cleanup(func() { wsBeforeWriteHook = nil })

		rr := doUploadReq(t, s, "sub", "escaped-upload.txt", "PWNED_UPLOAD")
		if rr.Code == http.StatusOK {
			t.Fatalf("wsUpload succeeded across TOCTOU parent symlink swap: status=%d body=%s", rr.Code, rr.Body.String())
		}
		if _, err := os.Lstat(filepath.Join(outsideDir, "escaped-upload.txt")); !os.IsNotExist(err) {
			t.Fatalf("wsUpload wrote file outside workspace root: %s", filepath.Join(outsideDir, "escaped-upload.txt"))
		}
	})

	t.Run("wsWrite_parent_swapped_to_denied_subtree", func(t *testing.T) {
		base := t.TempDir()
		workDir := filepath.Join(base, "work")
		caDir := filepath.Join(workDir, "traffic", "_ca")
		if err := os.MkdirAll(filepath.Join(workDir, "sub"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(caDir, 0o755); err != nil {
			t.Fatal(err)
		}

		s := newTestWorkspaceServer(workDir)
		wsBeforeWriteHook = swapDirToSymlink(t, filepath.Join(workDir, "sub"), caDir)
		t.Cleanup(func() { wsBeforeWriteHook = nil })

		rr := doJSONReq(t, http.MethodPost, "/api/workspace/write",
			map[string]string{"path": "sub/ca-overwrite.pem", "content": "EVIL_KEY"}, s.wsWrite)
		if rr.Code == http.StatusOK {
			t.Fatalf("wsWrite succeeded across TOCTOU swap to denied traffic/_ca: status=%d body=%s", rr.Code, rr.Body.String())
		}
		if _, err := os.Lstat(filepath.Join(caDir, "ca-overwrite.pem")); !os.IsNotExist(err) {
			t.Fatalf("wsWrite wrote into denied traffic/_ca subtree")
		}
	})

	t.Run("wsUpload_parent_swapped_to_denied_subtree", func(t *testing.T) {
		base := t.TempDir()
		workDir := filepath.Join(base, "work")
		caDir := filepath.Join(workDir, "traffic", "_ca")
		if err := os.MkdirAll(filepath.Join(workDir, "sub"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(caDir, 0o755); err != nil {
			t.Fatal(err)
		}

		s := newTestWorkspaceServer(workDir)
		wsBeforeWriteHook = swapDirToSymlink(t, filepath.Join(workDir, "sub"), caDir)
		t.Cleanup(func() { wsBeforeWriteHook = nil })

		rr := doUploadReq(t, s, "sub", "ca-upload.pem", "EVIL_KEY")
		if rr.Code == http.StatusOK {
			t.Fatalf("wsUpload succeeded across TOCTOU swap to denied traffic/_ca: status=%d body=%s", rr.Code, rr.Body.String())
		}
		if _, err := os.Lstat(filepath.Join(caDir, "ca-upload.pem")); !os.IsNotExist(err) {
			t.Fatalf("wsUpload wrote into denied traffic/_ca subtree")
		}
	})

	t.Run("normal_write_mkdir_upload_succeed_inside_root", func(t *testing.T) {
		workDir := t.TempDir()
		s := newTestWorkspaceServer(workDir)

		rr := doJSONReq(t, http.MethodPost, "/api/workspace/mkdir",
			map[string]string{"path": "a/b"}, s.wsMkdir)
		if rr.Code != http.StatusOK {
			t.Fatalf("normal wsMkdir failed: %d (%s)", rr.Code, rr.Body.String())
		}

		rr = doJSONReq(t, http.MethodPost, "/api/workspace/write",
			map[string]string{"path": "a/b/hello.txt", "content": "HELLO"}, s.wsWrite)
		if rr.Code != http.StatusOK {
			t.Fatalf("normal wsWrite failed: %d (%s)", rr.Code, rr.Body.String())
		}
		if got, err := os.ReadFile(filepath.Join(workDir, "a", "b", "hello.txt")); err != nil || string(got) != "HELLO" {
			t.Fatalf("wsWrite file = %q (err=%v), want HELLO", got, err)
		}

		rr = doUploadReq(t, s, "a/b", "up.txt", "UPLOADED")
		if rr.Code != http.StatusOK {
			t.Fatalf("normal wsUpload failed: %d (%s)", rr.Code, rr.Body.String())
		}
		if got, err := os.ReadFile(filepath.Join(workDir, "a", "b", "up.txt")); err != nil || string(got) != "UPLOADED" {
			t.Fatalf("wsUpload file = %q (err=%v), want UPLOADED", got, err)
		}
	})

	t.Run("wsWrite_post_pin_parent_swap_cannot_touch_denied_subtree", func(t *testing.T) {
		workDir := t.TempDir()
		caFile := filepath.Join(workDir, "traffic", "_ca", "mitmproxy-ca.pem")
		subDir := filepath.Join(workDir, "sub")
		mustWriteFile(t, caFile, "REAL_CA_KEY")
		mustWriteFile(t, filepath.Join(subDir, "mitmproxy-ca.pem"), "TASK_FILE")

		s := newTestWorkspaceServer(workDir)
		wsBeforeWriteOpenHook = swapPinnedDirToSymlink(t, subDir, filepath.Join("traffic", "_ca"))
		t.Cleanup(func() { wsBeforeWriteOpenHook = nil })

		_ = doJSONReq(t, http.MethodPost, "/api/workspace/write",
			map[string]string{"path": "sub/mitmproxy-ca.pem", "content": "EVIL_OVERWRITE"}, s.wsWrite)

		got, err := os.ReadFile(caFile)
		if err != nil || string(got) != "REAL_CA_KEY" {
			t.Fatalf("wsWrite modified denied traffic/_ca file across post-pin parent swap: got=%q err=%v", got, err)
		}
	})

	t.Run("wsWrite_new_file_post_pin_parent_swap_cannot_create_in_denied_subtree", func(t *testing.T) {
		workDir := t.TempDir()
		caDir := filepath.Join(workDir, "traffic", "_ca")
		subDir := filepath.Join(workDir, "sub")
		if err := os.MkdirAll(caDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(subDir, 0o755); err != nil {
			t.Fatal(err)
		}

		s := newTestWorkspaceServer(workDir)
		wsBeforeWriteOpenHook = swapPinnedDirToSymlink(t, subDir, filepath.Join("traffic", "_ca"))
		t.Cleanup(func() { wsBeforeWriteOpenHook = nil })

		_ = doJSONReq(t, http.MethodPost, "/api/workspace/write",
			map[string]string{"path": "sub/planted.pem", "content": "EVIL_NEW"}, s.wsWrite)

		if _, err := os.Lstat(filepath.Join(caDir, "planted.pem")); !os.IsNotExist(err) {
			t.Fatalf("wsWrite created file in denied traffic/_ca across post-pin parent swap: err=%v", err)
		}
	})

	t.Run("wsUpload_post_pin_parent_swap_cannot_touch_denied_subtree", func(t *testing.T) {
		workDir := t.TempDir()
		caFile := filepath.Join(workDir, "traffic", "_ca", "mitmproxy-ca.pem")
		subDir := filepath.Join(workDir, "sub")
		mustWriteFile(t, caFile, "REAL_CA_KEY")
		if err := os.MkdirAll(subDir, 0o755); err != nil {
			t.Fatal(err)
		}

		s := newTestWorkspaceServer(workDir)
		wsBeforeWriteOpenHook = swapPinnedDirToSymlink(t, subDir, filepath.Join("traffic", "_ca"))
		t.Cleanup(func() { wsBeforeWriteOpenHook = nil })

		_ = doUploadReq(t, s, "sub", "mitmproxy-ca.pem", "EVIL_UPLOAD")

		got, err := os.ReadFile(caFile)
		if err != nil || string(got) != "REAL_CA_KEY" {
			t.Fatalf("wsUpload modified denied traffic/_ca file across post-pin parent swap: got=%q err=%v", got, err)
		}
	})
}
