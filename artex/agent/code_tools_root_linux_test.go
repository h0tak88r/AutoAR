//go:build linux

package agent

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/Autumn-27/artex/codegraph"
)

// The shell of a worker can put a pipe in the place of a directory at any moment. The
// tools must not wait for its writer.
func TestCodeDirSwappedForPipe(t *testing.T) {
	f := newCodeFixture(t)
	f.write(map[string]string{"r/a.go": "package a\n"})
	dir, pipe := filepath.Join(f.dir, "r"), filepath.Join(f.dir, "p")
	if err := unix.Mkfifo(pipe, 0o600); err != nil {
		t.Skip(err)
	}
	swap := func() error { return unix.Renameat2(unix.AT_FDCWD, dir, unix.AT_FDCWD, pipe, unix.RENAME_EXCHANGE) }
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
			if _, err := f.ts.inCodeDir(t.Context(), f.dir, "dir", "r", func(*os.Root) error { return nil }); err == nil {
				n++
			}
		}
		opened <- n
	}()
	select {
	case n := <-opened:
		if n == 0 {
			t.Error("the directory was never opened")
		}
	case <-time.After(time.Minute):
		t.Error("the open waits for a writer")
	}
	close(stop)
	<-stopped
}

// The source tools read with the rights of the executor: a tree, a repository or a patch
// that only the server can read stays closed.
func TestCodeToolsReadAsExecutorAsRoot(t *testing.T) {
	id := newFileIdentityFixture(t)
	f := &codeFixture{t, id.base, id.work, NewToolSet(nil, "")}
	f.ts.SetTaskID(1)
	f.ts.SetWorkBase(id.base)
	f.write(map[string]string{"src/a.go": "package a\n\nfunc Open() {}\n", "src/b.go": "package a\n\nfunc Closed() {}\n", "closed/c.go": "package c\n", "p.diff": diffPatchText})
	f.gitCommit("repo", map[string]string{"web.go": diffBefore})
	for _, p := range []string{"src/b.go", "closed", "p.diff", "repo/.git/HEAD"} {
		if err := os.Chmod(filepath.Join(id.work, p), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	SetFileToolIdentity(&FileToolIdentity{UID: testExecID, GID: testExecID})

	var syms codegraph.SymbolResult
	f.ask("code_symbols", map[string]any{"dir": "src", "kind": "function", "query": "o"}, &syms)
	if len(syms.Symbols) != 1 || syms.Symbols[0].File != "a.go" || len(syms.Truncated) != 1 || !strings.Contains(syms.Truncated[0], "unreadable") {
		t.Errorf("symbols: %+v", syms)
	}
	if res := f.call("code_symbols", map[string]any{"dir": "closed"}); !res.IsError || !strings.Contains(res.Flatten(), "permission denied") {
		t.Errorf("a closed directory: %s", res.Flatten())
	}
	backend := newFakeSourceIngestBackend()
	for _, in := range []codeDiffInput{{RepoDir: "repo", BaseRef: "main"}, {RepoDir: "src", PatchFile: "p.diff"}} {
		if _, err := f.ts.runCodeDiff(t.Context(), f.dir, in, backend); err == nil || !strings.Contains(err.Error(), "permission denied") {
			t.Errorf("%+v: %v", in, err)
		}
	}
}
