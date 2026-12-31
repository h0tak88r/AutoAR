//go:build unix

package gitobj

import (
	"syscall"
	"testing"
)

// Opening a named pipe waits for a writer, unless it is opened with care.
func TestNamedPipes(t *testing.T) {
	s := newStore(t)
	id := oneCommit(s)
	for _, name := range []string{"packed-refs", "refs/heads/pipe", loosePath(ID{1})} {
		s.mkdir("objects/01")
		if err := syscall.Mkfifo(s.path(name), 0o644); err != nil {
			t.Skip(err)
		}
	}
	r := s.open(Limits{})
	if resolve(t, r, id.String()).ID != id {
		t.Fatal("wrong commit")
	}
	_, err := r.Resolve("pipe")
	wantErr(t, err, ErrCorrupt, "packed-refs is not a regular file")
	_, err = r.Blob(ID{1}, 0)
	wantErr(t, err, ErrCorrupt, "not a regular file")
}
