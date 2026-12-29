//go:build unix

package server

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// A leftover staging reference is reported without opening a non-regular entry:
// a FIFO with no writer makes Open block, and promotion runs while task
// creation holds the gate that also excludes unrelated task creation.
func TestPromoteStagedUploadsDoesNotOpenAFifoLeftover(t *testing.T) {
	t.Parallel()
	s, dir := newStagedServer(t)
	staged := filepath.Join(dir, "drafts", "dr_ab12", "uploads")
	if err := os.MkdirAll(staged, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(staged, "pipe"), 0o600); err != nil {
		t.Skipf("mkfifo: %v", err)
	}
	// The name is staged but nothing is written into it, so it can only be a
	// leftover reference.
	desc := "attached " + filepath.Join(staged, "pipe")
	done := make(chan struct{})
	var out string
	var err error
	go func() {
		defer close(done)
		out, err = s.promoteStagedUploads(7, desc)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("promotion blocked on a FIFO")
	}
	if err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Fatalf("fifo leftover: err=%v out=%q", err, out)
	}
}
