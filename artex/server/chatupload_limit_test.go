package server

import (
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

type uploadLimitZeroReader struct{}

func (uploadLimitZeroReader) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}

func TestChatUpload512MiBBoundary(t *testing.T) {
	if maxChatUpload != 512<<20 {
		t.Fatal("attachment limit must be 512 MiB")
	}
	if chatUploadMultipartOverhead != 1<<20 {
		t.Fatal("multipart overhead must be 1 MiB")
	}
	if chatUploadParseMem != 32<<20 {
		t.Fatal("multipart parse memory threshold must be 32 MiB")
	}
	if got := chatUploadLimitError(maxChatUpload); got != "files exceed the 512 MiB upload limit" {
		t.Fatalf("unexpected 512 MiB size-limit error: %q", got)
	}
	// Exercise the exact boundary math, MaxBytesReader enforcement, and real
	// multipart disk spilling + cleanup using a scaled 4 MiB upload cap and
	// 1 MiB parse-memory threshold instead of streaming 2.63 GiB of zeros.
	const (
		testLimit    int64 = 4 << 20
		testParseMem int64 = 1 << 20
	)
	wantLimitErr := chatUploadLimitError(testLimit)
	cases := []struct {
		name   string
		sizes  []int64
		status int
	}{
		{"above previous limit", []int64{(testLimit / 4) + (256 << 10)}, http.StatusOK},
		{"exactly at limit", []int64{testLimit}, http.StatusOK},
		{"single file over limit", []int64{testLimit + 1}, http.StatusRequestEntityTooLarge},
		{"combined files exactly at limit", []int64{testLimit / 2, testLimit / 2}, http.StatusOK},
		{"combined files over limit", []int64{testLimit / 2, (testLimit / 2) + 1}, http.StatusRequestEntityTooLarge},
		{"request body over limit", []int64{testLimit + chatUploadMultipartOverhead + 1}, http.StatusRequestEntityTooLarge},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			workDir := t.TempDir()
			spillDir := t.TempDir()
			t.Setenv("TMPDIR", spillDir)
			t.Setenv("TMP", spillDir)
			t.Setenv("TEMP", spillDir)
			spilled := false
			prevHook := chatBeforeSaveHook
			chatBeforeSaveHook = func() {
				if entries, err := os.ReadDir(spillDir); err == nil && len(entries) > 0 {
					spilled = true
				}
			}
			defer func() { chatBeforeSaveHook = prevHook }()
			body, writer := io.Pipe()
			form := multipart.NewWriter(writer)
			done := make(chan error, 1)
			go func() {
				for _, size := range tc.sizes {
					part, err := form.CreateFormFile("file", "boundary.bin")
					if err == nil {
						_, err = io.CopyN(part, uploadLimitZeroReader{}, size)
					}
					if err != nil {
						writer.CloseWithError(err)
						done <- err
						return
					}
				}
				err := form.Close()
				writer.CloseWithError(err)
				done <- err
			}()
			req := httptest.NewRequest(http.MethodPost, "/api/chat/upload?scope=staging&id=boundary-test", body)
			req.Header.Set("Content-Type", form.FormDataContentType())
			rec := httptest.NewRecorder()
			srv := &Server{m: &Manager{dir: workDir}}
			srv.chatUploadWithLimit(rec, req, testLimit, testParseMem)
			body.Close()
			writeErr := <-done
			if rec.Code != tc.status {
				t.Fatalf("status %d, want %d: %s", rec.Code, tc.status, rec.Body.String())
			}
			if tc.status == http.StatusOK {
				if writeErr != nil {
					t.Fatal(writeErr)
				}
				if !spilled {
					t.Fatal("expected ParseMultipartForm to spill uploaded files to spillDir")
				}
				var reply struct {
					Attachments []chatAttachment `json:"attachments"`
				}
				if err := json.Unmarshal(rec.Body.Bytes(), &reply); err != nil {
					t.Fatal(err)
				}
				if len(reply.Attachments) != len(tc.sizes) {
					t.Fatalf("got %d attachments", len(reply.Attachments))
				}
				for i, attachment := range reply.Attachments {
					info, err := os.Stat(attachment.Abs)
					if err != nil || attachment.Size != tc.sizes[i] || info.Size() != tc.sizes[i] {
						t.Fatalf("attachment size mismatch: %+v, %v", attachment, err)
					}
				}
			} else {
				var reply struct {
					Error string `json:"error"`
				}
				if err := json.Unmarshal(rec.Body.Bytes(), &reply); err != nil {
					t.Fatal(err)
				}
				if reply.Error != wantLimitErr {
					t.Fatalf("unexpected size-limit error: %q, want %q", reply.Error, wantLimitErr)
				}
				files, err := os.ReadDir(filepath.Join(workDir, "drafts", "boundary-test", "uploads"))
				if err != nil || len(files) != 0 {
					t.Fatalf("oversized upload saved files: %v, %v", files, err)
				}
			}
			spillFiles, err := os.ReadDir(spillDir)
			if err != nil || len(spillFiles) != 0 {
				t.Fatalf("multipart files were not cleaned up: %v, %v", spillFiles, err)
			}
		})
	}
}
