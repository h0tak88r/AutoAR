//go:build unix

package server

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// callWorkspaceHandler runs h in a goroutine so a handler that blocks opening a
// FIFO fails the test instead of hanging it.
func callWorkspaceHandler(t *testing.T, h func() *httptest.ResponseRecorder) *httptest.ResponseRecorder {
	t.Helper()
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() { done <- h() }()
	select {
	case rr := <-done:
		return rr
	case <-time.After(5 * time.Second):
		t.Fatal("workspace handler blocked on a FIFO")
		return nil
	}
}

// TestWorkspaceReadDownloadRejectFIFO plants a FIFO in the workspace: opening
// it for reading blocks until a writer appears, so read and download must
// reject the non-regular entry before opening it.
func TestWorkspaceReadDownloadRejectFIFO(t *testing.T) {
	t.Parallel()
	workDir := t.TempDir()
	if err := syscall.Mkfifo(filepath.Join(workDir, "pipe"), 0o600); err != nil {
		t.Fatalf("mkfifo: %v", err)
	}
	s := newTestWorkspaceServer(workDir)

	t.Run("read_fifo_errors_fast", func(t *testing.T) {
		rr := callWorkspaceHandler(t, func() *httptest.ResponseRecorder {
			return wsDo(t, http.MethodGet, "/api/workspace/read?path="+url.QueryEscape("pipe"), s.wsRead)
		})
		if rr.Code == http.StatusOK {
			t.Fatalf("wsRead served a FIFO: %d (%s)", rr.Code, rr.Body.String())
		}
	})

	t.Run("download_fifo_errors_fast", func(t *testing.T) {
		rr := callWorkspaceHandler(t, func() *httptest.ResponseRecorder {
			return wsDo(t, http.MethodGet, "/api/workspace/download?path="+url.QueryEscape("pipe"), s.wsDownload)
		})
		if rr.Code == http.StatusOK {
			t.Fatalf("wsDownload served a FIFO: %d (%s)", rr.Code, rr.Body.String())
		}
	})
}
