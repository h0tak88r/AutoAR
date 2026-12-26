package traffic

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
)

// stagedBlob is a large body written before the write lock is taken. Only a
// rename is left to do under the lock, which keeps gcBlobs away until the
// reference is committed. The staging directory lies outside the tree it walks.
type stagedBlob struct {
	hash string
	tmp  string // "" when the store already held the body
}

func stagingDir(dir string) string { return filepath.Join(dir, "_blobs", ".staging") }

// resetStaging empties the staging directory: after a crash it can hold files
// that nothing refers to.
func resetStaging(dir string) error {
	if err := os.RemoveAll(stagingDir(dir)); err != nil {
		return err
	}
	return os.MkdirAll(stagingDir(dir), 0o700)
}

// stageBlob returns nil for a body that stays inline, and when staging fails:
// spill then does all the work under the lock and reports the error.
func (t *Traffic) stageBlob(body []byte) *stagedBlob {
	if len(body) <= maxInlineBody {
		return nil
	}
	sum := sha256.Sum256(body)
	s := &stagedBlob{hash: hex.EncodeToString(sum[:])}
	if blobMatches(filepath.Join(t.dir, "_blobs", "sha256", s.hash[:2], s.hash+".bin"), body) {
		return s
	}
	f, err := os.CreateTemp(stagingDir(t.dir), s.hash+".*.tmp") // mode 0600
	if err != nil {
		return nil
	}
	s.tmp = f.Name()
	_, err = f.Write(body)
	if closeErr := f.Close(); err != nil || closeErr != nil {
		s.discard()
		return nil
	}
	return s
}

// place moves the staged file to path and reports whether path holds the body. A
// body found there while staging can be gone since, but it cannot be another:
// files only appear there complete, under the hash of their content.
func (s *stagedBlob) place(path string) bool {
	if s == nil {
		return false
	}
	if s.tmp == "" {
		_, err := os.Lstat(path)
		return err == nil
	}
	return os.Rename(s.tmp, path) == nil
}

// discard removes a staged file that place did not move.
func (s *stagedBlob) discard() {
	if s != nil && s.tmp != "" {
		_ = os.Remove(s.tmp)
	}
}
