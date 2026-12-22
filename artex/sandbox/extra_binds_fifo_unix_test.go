//go:build unix

package sandbox

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// A named pipe nested inside the exported directory is refused by the same walk
// that catches sockets.
func TestExtraBindDirWithNestedFifoRefused(t *testing.T) {
	root := t.TempDir()
	skipIfUnderRefused(t, root)
	kb := filepath.Join(root, "kb")
	if err := os.Mkdir(kb, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(kb, "pipe"), 0o644); err != nil {
		t.Skipf("cannot create fifo: %v", err)
	}
	spec, reason := normalizeExtraBind(kb+":/mnt/extra/kb", testPolicy(root))
	if reason == "" || spec != "" {
		t.Fatalf("a directory containing a named pipe must be refused, got spec %q reason %q", spec, reason)
	}
	if !strings.Contains(reason, "socket/device/named pipe") {
		t.Fatalf("want the descendant-walk reason, got %q", reason)
	}
}
