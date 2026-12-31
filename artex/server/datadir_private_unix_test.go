//go:build unix

package server

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Every directory under transcripts and noa keeps at most 0700 and every file
// at most 0600; a narrower mode is never widened; a missing noa is created 0700.
func TestLockDownPrivateDataDirsNarrowsTree(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	index := filepath.Join(dir, "traffic", "_index")
	mkModeDir(t, index, 0o755)
	writeMode(t, filepath.Join(index, "index.sqlite"), 0o644)
	tr := filepath.Join(dir, "transcripts")
	mkModeDir(t, filepath.Join(tr, "exp1-main"), 0o755)
	mkModeDir(t, tr, 0o755)
	writeMode(t, filepath.Join(tr, "exp1-worker.jsonl"), 0o644)
	writeMode(t, filepath.Join(tr, "exp1-main", "part.jsonl"), 0o664)
	writeMode(t, filepath.Join(tr, "script.sh"), 0o755)
	writeMode(t, filepath.Join(tr, "read-only.jsonl"), 0o400)
	mkModeDir(t, filepath.Join(tr, "narrow"), 0o500)

	if err := LockDownPrivateDataDirs(dir); err != nil {
		t.Fatal(err)
	}
	wantMode(t, index, 0o700)
	wantMode(t, filepath.Join(index, "index.sqlite"), 0o600)
	wantMode(t, tr, 0o700)
	wantMode(t, filepath.Join(tr, "exp1-main"), 0o700)
	wantMode(t, filepath.Join(tr, "exp1-worker.jsonl"), 0o600)
	wantMode(t, filepath.Join(tr, "exp1-main", "part.jsonl"), 0o600)
	wantMode(t, filepath.Join(tr, "script.sh"), 0o600)
	wantMode(t, filepath.Join(tr, "read-only.jsonl"), 0o400)
	wantMode(t, filepath.Join(tr, "narrow"), 0o500)
	wantMode(t, filepath.Join(dir, "noa"), 0o700)
	// A second start finds nothing to change.
	if err := LockDownPrivateDataDirs(dir); err != nil {
		t.Fatal(err)
	}
}

// A symlink or a hard link never leads the chmod outside the tree: transcripts
// or noa replaced by a symlink is refused, and so is a symlinked file, a
// symlinked subdirectory or a hard-linked file inside; the outside modes stay
// as they were, and the rest of the tree is still narrowed.
func TestLockDownPrivateDataDirsRefusesLinks(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	outside := t.TempDir()
	outDir := filepath.Join(outside, "dir")
	mkModeDir(t, outDir, 0o755)
	writeMode(t, filepath.Join(outDir, "secret.jsonl"), 0o644)
	outFile := filepath.Join(outside, "file.jsonl")
	writeMode(t, outFile, 0o644)
	outLinked := filepath.Join(outside, "linked.jsonl")
	writeMode(t, outLinked, 0o644)

	// transcripts itself is a symlink to an outside directory.
	if err := os.Symlink(outDir, filepath.Join(dir, "transcripts")); err != nil {
		t.Fatal(err)
	}
	// noa is real; inside it a symlinked file, a symlinked subdirectory, a
	// hard-linked file and an ordinary file.
	noa := filepath.Join(dir, "noa")
	mkModeDir(t, noa, 0o755)
	if err := os.Symlink(outFile, filepath.Join(noa, "link.jsonl")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outDir, filepath.Join(noa, "linkdir")); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(outLinked, filepath.Join(noa, "hard.jsonl")); err != nil {
		t.Fatal(err)
	}
	writeMode(t, filepath.Join(noa, "own.jsonl"), 0o644)

	err := LockDownPrivateDataDirs(dir)
	if err == nil {
		t.Fatal("links were accepted")
	}
	for _, want := range []string{"transcripts is not a directory", "link.jsonl is not a regular file or a directory", "linkdir is not a regular file or a directory", "hard.jsonl is hard-linked"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not mention %q", err, want)
		}
	}
	wantMode(t, outDir, 0o755)
	wantMode(t, filepath.Join(outDir, "secret.jsonl"), 0o644)
	wantMode(t, outFile, 0o644)
	wantMode(t, outLinked, 0o644)
	wantMode(t, noa, 0o700)
	wantMode(t, filepath.Join(noa, "own.jsonl"), 0o600)
	if fi, err := os.Lstat(filepath.Join(dir, "transcripts")); err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Errorf("the transcripts symlink was replaced: %v %v", fi, err)
	}
}

// While the lockdown runs, a file and a subdirectory under noa keep being
// swapped for symlinks to a file and a directory elsewhere, and back. The
// outside file and directory keep their modes however the swaps land.
func TestLockDownPrivateDataDirsSymlinkSwapRace(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("long race test")
	}
	outside := t.TempDir()
	victim := filepath.Join(outside, "host-file")
	writeMode(t, victim, 0o644)
	victimDir := filepath.Join(outside, "host-dir")
	mkModeDir(t, victimDir, 0o755)
	dir := t.TempDir()
	noa := filepath.Join(dir, "noa")
	mkModeDir(t, noa, 0o700)
	file, sub := filepath.Join(noa, "s.jsonl"), filepath.Join(noa, "sess")
	ownFile, ownDir, link := filepath.Join(noa, "own.tmp"), filepath.Join(noa, "own.dir"), filepath.Join(noa, "link.tmp")
	race := func() {
		_ = os.WriteFile(ownFile, []byte("own"), 0o644)
		_ = os.Rename(ownFile, file)
		_ = os.Symlink(victim, link)
		_ = os.Rename(link, file)
		_ = os.Mkdir(ownDir, 0o755)
		_ = os.Rename(ownDir, sub)
		_ = os.Symlink(victimDir, link)
		_ = os.Remove(sub) // the directory, now empty, or nothing
		_ = os.Rename(link, sub)
		_ = os.Remove(sub)
	}
	stop, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-stop:
				return
			default:
			}
			race()
		}
	}()
	start := time.Now()
	iter := 0
	for ; iter < keyDirRaceIter && time.Since(start) < keyDirRaceBudget; iter++ {
		_ = LockDownPrivateDataDirs(dir)
		if !wantUntouched(t, victim, 0o644, "key") || !wantUntouched(t, victimDir, 0o755, "") {
			break
		}
	}
	close(stop)
	<-done
	t.Logf("%d iterations in %v, outside file and directory unchanged", iter, time.Since(start).Round(time.Millisecond))
}
