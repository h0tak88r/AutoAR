package server

import (
	"bytes"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func buildUploadMultipart(t *testing.T, field, filename, content string) (*bytes.Buffer, string) {
	t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	fw, err := mw.CreateFormFile(field, filename)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fw.Write([]byte(content)); err != nil {
		t.Fatal(err)
	}
	if err := mw.Close(); err != nil {
		t.Fatal(err)
	}
	return &buf, mw.FormDataContentType()
}

// TestChatUploadRejectsSymlinkedUploadsDir verifies GHSA-r7q2 / GHSA-7h5v:
// replacing the run directory's uploads/ with a symlink outside the workspace
// must fail with HTTP 500 and write zero files outside, while a normal upload
// returns HTTP 200 and saves the file inside uploads/.
func TestChatUploadRejectsSymlinkedUploadsDir(t *testing.T) {
	t.Parallel()
	workDir := t.TempDir()
	outsideDir := t.TempDir()

	// Prepare a session run directory whose uploads/ is a symlink escaping workDir.
	sessionID := "symtest"
	runDir := filepath.Join(workDir, "sessions", sessionID)
	if err := os.MkdirAll(runDir, 0o755); err != nil {
		t.Fatal(err)
	}
	mustSymlink(t, outsideDir, filepath.Join(runDir, "uploads"))

	s := &Server{m: &Manager{dir: workDir}}

	body, ctype := buildUploadMultipart(t, "file", "pwn.txt", "SHOULD_NOT_ESCAPE")
	req := httptest.NewRequest(http.MethodPost, "/api/chat/upload?scope=session&id="+sessionID, body)
	req.Header.Set("Content-Type", ctype)
	rec := httptest.NewRecorder()
	s.chatUpload(rec, req)

	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("symlinked uploads dir: got HTTP %d (body=%s), want 500", rec.Code, rec.Body.String())
	}
	entries, err := os.ReadDir(outsideDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("file escaped outside workspace through symlinked uploads/: %v", entries)
	}

	// Normal upload to a clean session directory succeeds with HTTP 200 and writes inside uploads/.
	normalID := "normaltest"
	body2, ctype2 := buildUploadMultipart(t, "file", "report.txt", "SAFE_UPLOAD_BODY")
	req2 := httptest.NewRequest(http.MethodPost, "/api/chat/upload?scope=session&id="+normalID, body2)
	req2.Header.Set("Content-Type", ctype2)
	rec2 := httptest.NewRecorder()
	s.chatUpload(rec2, req2)

	if rec2.Code != http.StatusOK {
		t.Fatalf("normal upload: got HTTP %d (body=%s), want 200", rec2.Code, rec2.Body.String())
	}
	var resp struct {
		Attachments []chatAttachment `json:"attachments"`
	}
	if err := json.Unmarshal(rec2.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if len(resp.Attachments) != 1 || resp.Attachments[0].Name != "report.txt" || resp.Attachments[0].Path != "uploads/report.txt" {
		t.Fatalf("unexpected attachments: %+v", resp.Attachments)
	}
	expectedPath := filepath.Join(workDir, "sessions", normalID, "uploads", "report.txt")
	if resp.Attachments[0].Abs != expectedPath {
		t.Fatalf("Abs = %q, want %q", resp.Attachments[0].Abs, expectedPath)
	}
	raw, err := os.ReadFile(expectedPath)
	if err != nil || string(raw) != "SAFE_UPLOAD_BODY" {
		t.Fatalf("saved file mismatch: raw=%q err=%v", raw, err)
	}
}

func TestChatUploadPostVerifyParentSwapCannotReachDeniedSubtree(t *testing.T) {
	t.Run("swap_during_multipart_before_save", func(t *testing.T) {
		workDir := t.TempDir()
		caDir := filepath.Join(workDir, "traffic", "_ca")
		if err := os.MkdirAll(caDir, 0o755); err != nil {
			t.Fatal(err)
		}
		sessionID := "swap-before-save"
		uploadsDir := filepath.Join(workDir, "sessions", sessionID, "uploads")

		s := &Server{m: &Manager{dir: workDir}}
		target := mustRelSymlinkTarget(t, uploadsDir, caDir)
		chatBeforeSaveHook = swapDirToSymlink(t, uploadsDir, target)
		t.Cleanup(func() { chatBeforeSaveHook = nil })

		body, ctype := buildUploadMultipart(t, "file", "evil.pem", "EVIL_CA")
		req := httptest.NewRequest(http.MethodPost, "/api/chat/upload?scope=session&id="+sessionID, body)
		req.Header.Set("Content-Type", ctype)
		rec := httptest.NewRecorder()
		s.chatUpload(rec, req)

		if rec.Code == http.StatusOK {
			t.Fatalf("chatUpload succeeded across mid-request symlink swap: status=%d body=%s", rec.Code, rec.Body.String())
		}
		entries, err := os.ReadDir(caDir)
		if err != nil {
			t.Fatal(err)
		}
		if len(entries) != 0 {
			t.Fatalf("chatUpload wrote into denied traffic/_ca across symlink swap: %v", entries)
		}
	})

	t.Run("swap_between_files_in_batch", func(t *testing.T) {
		workDir := t.TempDir()
		caDir := filepath.Join(workDir, "traffic", "_ca")
		if err := os.MkdirAll(caDir, 0o755); err != nil {
			t.Fatal(err)
		}
		sessionID := "swap-between-files"
		uploadsDir := filepath.Join(workDir, "sessions", sessionID, "uploads")

		var buf bytes.Buffer
		mw := multipart.NewWriter(&buf)
		for _, pair := range [][2]string{{"first.txt", "ONE"}, {"second.pem", "TWO"}} {
			fw, err := mw.CreateFormFile("file", pair[0])
			if err != nil {
				t.Fatal(err)
			}
			if _, err := fw.Write([]byte(pair[1])); err != nil {
				t.Fatal(err)
			}
		}
		if err := mw.Close(); err != nil {
			t.Fatal(err)
		}

		s := &Server{m: &Manager{dir: workDir}}
		calls := 0
		target := mustRelSymlinkTarget(t, uploadsDir, caDir)
		swap := swapDirToSymlink(t, uploadsDir, target)
		chatBeforeSaveHook = func() {
			calls++
			if calls == 2 {
				swap()
			}
		}
		t.Cleanup(func() { chatBeforeSaveHook = nil })

		req := httptest.NewRequest(http.MethodPost, "/api/chat/upload?scope=session&id="+sessionID, &buf)
		req.Header.Set("Content-Type", mw.FormDataContentType())
		rec := httptest.NewRecorder()
		s.chatUpload(rec, req)

		if rec.Code == http.StatusOK {
			t.Fatalf("chatUpload batch succeeded after uploads/ swapped before second file: status=%d body=%s", rec.Code, rec.Body.String())
		}
		entries, err := os.ReadDir(caDir)
		if err != nil {
			t.Fatal(err)
		}
		if len(entries) != 0 {
			t.Fatalf("second batch file landed in denied traffic/_ca: %v", entries)
		}
	})

	t.Run("swap_after_parent_pin", func(t *testing.T) {
		workDir := t.TempDir()
		caDir := filepath.Join(workDir, "traffic", "_ca")
		if err := os.MkdirAll(caDir, 0o755); err != nil {
			t.Fatal(err)
		}
		sessionID := "swap-after-pin"
		uploadsDir := filepath.Join(workDir, "sessions", sessionID, "uploads")

		s := &Server{m: &Manager{dir: workDir}}
		target := mustRelSymlinkTarget(t, uploadsDir, caDir)
		chatAfterPinHook = swapPinnedDirToSymlink(t, uploadsDir, target)
		t.Cleanup(func() { chatAfterPinHook = nil })

		body, ctype := buildUploadMultipart(t, "file", "pinned.pem", "SHOULD_STAY_IN_UPLOADS")
		req := httptest.NewRequest(http.MethodPost, "/api/chat/upload?scope=session&id="+sessionID, body)
		req.Header.Set("Content-Type", ctype)
		rec := httptest.NewRecorder()
		s.chatUpload(rec, req)

		entries, err := os.ReadDir(caDir)
		if err != nil {
			t.Fatal(err)
		}
		if len(entries) != 0 {
			t.Fatalf("chatUpload wrote into denied traffic/_ca across post-pin parent swap: %v", entries)
		}
	})
}
