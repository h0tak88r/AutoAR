//go:build linux

package agent

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// Behind the scope guard each hunt runs as a user of its own, and its folder is closed
// to every other one, the executor too. The files an exhausted intent left are listed
// all the same: a checkpoint that says there are none sends the next worker to do the
// work again.
func TestCheckpointListsTheFilesOfAHuntAsRoot(t *testing.T) {
	const task, uid = 7, 20007
	f := newFileIdentityFixture(t)
	hunt := filepath.Join(f.base, "tasks", "7")
	dir := filepath.Join(hunt, "i3")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	notes := filepath.Join(dir, "notes.txt")
	if err := os.WriteFile(notes, []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, p := range []struct {
		path string
		uid  int
		mode os.FileMode
	}{{notes, uid, 0o660}, {dir, 0, 0o770 | os.ModeSetgid}, {hunt, 0, 0o750}} { // as server.makeOwnDir makes them
		if err := os.Chown(p.path, p.uid, uid); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p.path, p.mode); err != nil {
			t.Fatal(err)
		}
	}
	SetFileToolIdentity(&FileToolIdentity{UID: testExecID, GID: testExecID})
	SetRunFileIdentity(func(ctx context.Context) (FileToolIdentity, bool) {
		return FileToolIdentity{UID: uid, GID: uid}, RunInfoFrom(ctx).TaskID == task
	})
	t.Cleanup(func() { SetRunFileIdentity(nil) })

	if files, more := leftFiles(task, f.base, dir); more || !slices.Equal(files, []string{"notes.txt (5 bytes)"}) {
		t.Errorf("the files of the hunt: %q, more %v", files, more)
	}
	if files, _ := leftFiles(task+1, f.base, dir); len(files) != 0 {
		t.Errorf("another hunt lists them too: %q", files)
	}
}
