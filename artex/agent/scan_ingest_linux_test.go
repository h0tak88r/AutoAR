//go:build linux

package agent

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// The shell of a worker can put a pipe in the place of a file at any moment. A tool that
// opens the file must not wait for its writer.
func TestScanOutputSwappedForPipe(t *testing.T) {
	dir := t.TempDir()
	file, pipe := filepath.Join(dir, "out.json"), filepath.Join(dir, "p")
	if err := os.WriteFile(file, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := unix.Mkfifo(pipe, 0o600); err != nil {
		t.Skip(err)
	}
	swap := func() error { return unix.Renameat2(unix.AT_FDCWD, file, unix.AT_FDCWD, pipe, unix.RENAME_EXCHANGE) }
	if err := swap(); err != nil {
		t.Skip(err)
	}
	stop, stopped := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(stopped)
		for {
			select {
			case <-stop:
				return
			default:
				_ = swap()
			}
		}
	}()
	opened := make(chan int, 1)
	go func() {
		n := 0
		for range 3000 {
			if f, err := openScanOutput(dir, "out.json"); err == nil {
				n++
				f.Close()
			}
		}
		opened <- n
	}()
	select {
	case n := <-opened:
		if n == 0 {
			t.Error("the file was never opened")
		}
	case <-time.After(30 * time.Second):
		t.Error("opening waits for the writer of a pipe")
		for _, p := range []string{file, pipe} { // let it go
			if f, err := os.OpenFile(p, os.O_RDWR, 0); err == nil {
				defer f.Close()
			}
		}
	}
	close(stop)
	<-stopped
}
