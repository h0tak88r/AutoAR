//go:build linux

package server

import (
	"errors"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"

	"golang.org/x/sys/unix"
)

// TestWsDeleteRenameExchangeRacePreservesDeniedFiles exercises a real Linux
// renameat2(RENAME_EXCHANGE) race alternating a task-controlled parent
// directory with an in-root relative symlink to the data root while wsDelete
// runs repeatedly, asserting that denied platform files under traffic/_ca
// always survive untouched.
func TestWsDeleteRenameExchangeRacePreservesDeniedFiles(t *testing.T) {
	t.Parallel()
	workDir := t.TempDir()
	caFile := filepath.Join(workDir, "traffic", "_ca", "mitmproxy-ca.pem")
	mustWriteFile(t, caFile, "CA_PRIVATE_KEY")

	taskMain := filepath.Join(workDir, "tasks", "7", "main")
	dirPath := filepath.Join(taskMain, "x")
	linkPath := filepath.Join(taskMain, "xlink")
	mustWriteFile(t, filepath.Join(dirPath, "traffic", "_ca", "mitmproxy-ca.pem"), "TASK_MIRROR")
	if err := os.Symlink(filepath.Join("..", "..", ".."), linkPath); err != nil {
		t.Fatal(err)
	}

	// Pin the real task-controlled traffic/_ca directory before starting the
	// swapper so test re-seeding never races with RENAME_EXCHANGE itself.
	realCaRoot, err := os.OpenRoot(filepath.Join(dirPath, "traffic", "_ca"))
	if err != nil {
		t.Fatal(err)
	}
	defer realCaRoot.Close()

	// Probe whether the test filesystem supports RENAME_EXCHANGE.
	if err := unix.Renameat2(unix.AT_FDCWD, dirPath, unix.AT_FDCWD, linkPath, unix.RENAME_EXCHANGE); err != nil {
		if errors.Is(err, unix.ENOSYS) || errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, unix.EINVAL) {
			t.Skipf("RENAME_EXCHANGE unsupported on test filesystem: %v", err)
		}
		t.Fatalf("initial RENAME_EXCHANGE probe failed: %v", err)
	}
	if err := unix.Renameat2(unix.AT_FDCWD, dirPath, unix.AT_FDCWD, linkPath, unix.RENAME_EXCHANGE); err != nil {
		t.Fatalf("restore RENAME_EXCHANGE failed: %v", err)
	}

	s := newTestWorkspaceServer(workDir)

	var stop atomic.Bool
	var swaps atomic.Int64
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for !stop.Load() {
			if err := unix.Renameat2(unix.AT_FDCWD, dirPath, unix.AT_FDCWD, linkPath, unix.RENAME_EXCHANGE); err == nil {
				swaps.Add(1)
			}
		}
	}()

	targetQuery := "/api/workspace/delete?path=" + url.QueryEscape("tasks/7/main/x/traffic/_ca/mitmproxy-ca.pem")
	for i := 0; i < 200; i++ {
		if f, err := realCaRoot.OpenFile("mitmproxy-ca.pem", os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644); err == nil {
			_, _ = f.WriteString("TASK_MIRROR")
			_ = f.Close()
		}
		_ = wsDo(t, http.MethodDelete, targetQuery, s.wsDelete)

		got, err := os.ReadFile(caFile)
		if err != nil || string(got) != "CA_PRIVATE_KEY" {
			stop.Store(true)
			wg.Wait()
			t.Fatalf("wsDelete followed swapped parent symlink and damaged protected CA file after %d attempts (%d swaps): got=%q err=%v", i+1, swaps.Load(), got, err)
		}
	}

	stop.Store(true)
	wg.Wait()
	if swaps.Load() == 0 {
		t.Fatalf("expected renameat2(RENAME_EXCHANGE) swaps to occur during race test")
	}
}
