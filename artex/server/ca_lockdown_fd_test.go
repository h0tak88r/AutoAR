//go:build unix

package server

import (
	"bytes"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/lqqyt2423/go-mitmproxy/cert"
)

// caKeyPath is where LockDownCAKey looks for the MITM CA key under dataDir.
func caKeyPath(dataDir string) string {
	return filepath.Join(dataDir, "traffic", "_ca", "mitmproxy-ca.pem")
}

// writeMode writes a file and sets its mode exactly, whatever the umask.
func writeMode(t *testing.T, path string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("key"), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

func wantMode(t *testing.T, path string, want os.FileMode) {
	t.Helper()
	fi, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := fi.Mode().Perm(); got != want {
		t.Fatalf("%s has mode %o, want %o", path, got, want)
	}
}

// wantRefused checks that LockDownCAKey fails on dataDir, and logs why.
func wantRefused(t *testing.T, dataDir, what string) {
	t.Helper()
	err := LockDownCAKey(dataDir)
	if err == nil {
		t.Errorf("LockDownCAKey accepted %s", what)
		return
	}
	t.Logf("refused: %v", err)
}

// A symlinked traffic/ must not lead the chmod out of the data directory, onto a
// host file that has the CA key's name.
func TestLockDownCAKeyRefusesSymlinkedTrafficDir(t *testing.T) {
	t.Parallel()
	data, outside := t.TempDir(), t.TempDir()
	victim := filepath.Join(outside, "_ca", "mitmproxy-ca.pem")
	writeMode(t, victim, 0o644)
	if err := os.Symlink(outside, filepath.Join(data, "traffic")); err != nil {
		t.Fatal(err)
	}
	wantRefused(t, data, "a symlinked traffic directory")
	wantMode(t, victim, 0o644)
}

// The same through a symlinked traffic/_ca/.
func TestLockDownCAKeyRefusesSymlinkedCADir(t *testing.T) {
	t.Parallel()
	data, outside := t.TempDir(), t.TempDir()
	victim := filepath.Join(outside, "mitmproxy-ca.pem")
	writeMode(t, victim, 0o644)
	if err := os.MkdirAll(filepath.Join(data, "traffic"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(data, "traffic", "_ca")); err != nil {
		t.Fatal(err)
	}
	wantRefused(t, data, "a symlinked _ca directory")
	wantMode(t, victim, 0o644)
}

// A symlink in place of the key itself, pointing at a host file.
func TestLockDownCAKeyRefusesSymlinkedKeyOutside(t *testing.T) {
	t.Parallel()
	data, outside := t.TempDir(), t.TempDir()
	victim := filepath.Join(outside, "host-file")
	writeMode(t, victim, 0o644)
	if err := os.MkdirAll(filepath.Dir(caKeyPath(data)), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victim, caKeyPath(data)); err != nil {
		t.Fatal(err)
	}
	wantRefused(t, data, "a symlinked CA key")
	wantMode(t, victim, 0o644)
}

// A hard link shares its inode, and so its mode, with a file outside the data
// directory: a chmod through it changes that file too.
func TestLockDownCAKeyRefusesHardlinkedKey(t *testing.T) {
	t.Parallel()
	data, outside := t.TempDir(), t.TempDir()
	victim := filepath.Join(outside, "host-file")
	writeMode(t, victim, 0o644)
	if err := os.MkdirAll(filepath.Dir(caKeyPath(data)), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(victim, caKeyPath(data)); err != nil {
		t.Skipf("hard link: %v", err)
	}
	wantRefused(t, data, "a hard-linked CA key")
	wantMode(t, victim, 0o644)
}

// A directory with the key's name is not a key.
func TestLockDownCAKeyRefusesDirectoryKey(t *testing.T) {
	t.Parallel()
	data := t.TempDir()
	key := caKeyPath(data)
	if err := os.MkdirAll(key, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(key, 0o755); err != nil {
		t.Fatal(err)
	}
	wantRefused(t, data, "a directory as the CA key")
	wantMode(t, key, 0o755)
}

// A FIFO with the key's name is refused, and opening it must not block on a
// missing writer.
func TestLockDownCAKeyRefusesFIFOKey(t *testing.T) {
	t.Parallel()
	data := t.TempDir()
	key := caKeyPath(data)
	if err := os.MkdirAll(filepath.Dir(key), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(key, 0o644); err != nil {
		t.Skipf("mkfifo: %v", err)
	}
	if err := os.Chmod(key, 0o644); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- LockDownCAKey(data) }()
	select {
	case err := <-done:
		if err == nil {
			t.Error("LockDownCAKey accepted a FIFO as the CA key")
		} else {
			t.Logf("refused: %v", err)
		}
	case <-time.After(5 * time.Second):
		// Unblock the open so the goroutine ends, then fail.
		if w, err := os.OpenFile(key, os.O_WRONLY|syscall.O_NONBLOCK, 0); err == nil {
			w.Close()
		}
		t.Fatal("LockDownCAKey blocked on a FIFO CA key")
	}
	wantMode(t, key, 0o644)
}

// Nothing to tighten is not an error: no key yet, no traffic tree yet, no data
// directory yet (first start).
func TestLockDownCAKeyAbsentIsNil(t *testing.T) {
	t.Parallel()
	data := t.TempDir()
	if err := LockDownCAKey(filepath.Join(data, "missing")); err != nil {
		t.Errorf("missing data dir: %v", err)
	}
	if err := LockDownCAKey(data); err != nil {
		t.Errorf("missing traffic dir: %v", err)
	}
	if err := os.MkdirAll(filepath.Dir(caKeyPath(data)), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := LockDownCAKey(data); err != nil {
		t.Errorf("missing key: %v", err)
	}
}

// A regular key at 0644 becomes 0600; one already at 0600 stays so, without error.
func TestLockDownCAKeyTightensRegularKey(t *testing.T) {
	t.Parallel()
	data := t.TempDir()
	key := caKeyPath(data)
	writeMode(t, key, 0o644)
	if err := LockDownCAKey(data); err != nil {
		t.Fatalf("LockDownCAKey: %v", err)
	}
	wantMode(t, key, 0o600)
	if err := LockDownCAKey(data); err != nil {
		t.Fatalf("LockDownCAKey on a 0600 key: %v", err)
	}
	wantMode(t, key, 0o600)
}

// The key is looked up under the data directory given (-data), not under the
// default data/ beside the executable: a non-default directory is locked down and
// a key in a default-looking data/ next to it is left alone.
func TestLockDownCAKeyUsesGivenDataDir(t *testing.T) {
	t.Parallel()
	base := t.TempDir()
	defaultKey := caKeyPath(filepath.Join(base, "data"))
	writeMode(t, defaultKey, 0o644)
	custom := filepath.Join(base, "custom", "artex-data")
	customKey := caKeyPath(custom)
	writeMode(t, customKey, 0o644)
	if err := LockDownCAKey(custom); err != nil {
		t.Fatalf("LockDownCAKey: %v", err)
	}
	wantMode(t, customKey, 0o600)
	wantMode(t, defaultKey, 0o644)
}

// The upgrade of #664: a data directory from before the startup lockdown holds the
// CA files go-mitmproxy wrote with os.Create (0666 less a 022 umask: 0644). The key
// becomes 0600 with its content intact, the certificate beside it stays readable
// for the agents' tools, and the CA still loads. A key a 0.7.0 start already
// tightened (0600) is accepted as it is.
func TestLockDownCAKeyUpgradeFromOlderVersion(t *testing.T) {
	t.Parallel()
	data := t.TempDir()
	caDir := filepath.Dir(caKeyPath(data))
	if err := os.MkdirAll(caDir, 0o755); err != nil {
		t.Fatal(err)
	}
	ca, err := cert.NewSelfSignCA(caDir)
	if err != nil {
		t.Fatal(err)
	}
	key := caKeyPath(data)
	certFile := filepath.Join(caDir, "mitmproxy-ca-cert.pem")
	for _, p := range []string{key, certFile} {
		if err := os.Chmod(p, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	before, err := os.ReadFile(key)
	if err != nil {
		t.Fatal(err)
	}

	if err := LockDownCAKey(data); err != nil {
		t.Fatalf("LockDownCAKey on an older data dir: %v", err)
	}
	wantMode(t, key, 0o600)
	wantMode(t, certFile, 0o644)
	after, err := os.ReadFile(key)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("LockDownCAKey changed the CA key content")
	}
	again, err := cert.NewSelfSignCA(caDir)
	if err != nil {
		t.Fatalf("the CA no longer loads: %v", err)
	}
	if !again.GetRootCA().Equal(ca.GetRootCA()) {
		t.Fatal("the CA root changed across the lockdown")
	}

	// A second start (the key is 0600 already, as a 0.7.0 traffic.Open left it).
	if err := LockDownCAKey(data); err != nil {
		t.Fatalf("LockDownCAKey on a 0600 key: %v", err)
	}
	wantMode(t, key, 0o600)
}

// The unlink-after-open race on a hard link: while LockDownCAKey runs, another
// process cycles the key name through a file of its own, a hard link to a host
// file and nothing. Opened as the hard link and unlinked before the descriptor's
// Stat, the key would show one link and the same inode, and the chmod would land
// on the host file. However often LockDownCAKey runs, the host file keeps its
// mode. Bounded by an iteration count and a time budget.
func TestLockDownCAKeyHardlinkUnlinkRace(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("long race test")
	}
	const (
		maxIter = 20000
		budget  = 2 * time.Minute
	)
	data, outside := t.TempDir(), t.TempDir()
	victim := filepath.Join(outside, "host-file")
	writeMode(t, victim, 0o644)
	key := caKeyPath(data)
	caDir := filepath.Dir(key)
	if err := os.MkdirAll(caDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(victim, filepath.Join(caDir, "probe")); err != nil {
		t.Skipf("hard link: %v", err)
	}
	if err := os.Remove(filepath.Join(caDir, "probe")); err != nil {
		t.Fatal(err)
	}
	own, link := filepath.Join(caDir, "own.tmp"), filepath.Join(caDir, "link.tmp")

	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-stop:
				return
			default:
			}
			// The key name: a file of the attacker's own, then a hard link to the host
			// file renamed over it, then nothing.
			_ = os.WriteFile(own, []byte("own"), 0o644)
			_ = os.Rename(own, key)
			_ = os.Link(victim, link)
			_ = os.Rename(link, key)
			_ = os.Remove(key)
		}
	}()

	start := time.Now()
	iter, accepted := 0, 0
	for ; iter < maxIter && time.Since(start) < budget; iter++ {
		if LockDownCAKey(data) == nil {
			accepted++
		}
		fi, err := os.Lstat(victim)
		if err != nil {
			close(stop)
			<-done
			t.Fatal(err)
		}
		if fi.Mode().Perm() != 0o644 {
			close(stop)
			<-done
			t.Fatalf("iteration %d: the host file is now %o: the chmod went through a hard link", iter, fi.Mode().Perm())
		}
	}
	close(stop)
	<-done
	wantMode(t, victim, 0o644)
	t.Logf("%d iterations in %v, %d accepted (the attacker's own file or no key), host file still 0644", iter, time.Since(start).Round(time.Millisecond), accepted)
}

// A key directory that is a symlink to a directory elsewhere is refused (the start
// fails) instead of chmodding that directory and the key files in it.
func TestLockDownKeyDirRefusesSymlinkedKeyDir(t *testing.T) {
	t.Parallel()
	outside := filepath.Join(t.TempDir(), "elsewhere")
	if err := os.MkdirAll(outside, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(outside, 0o755); err != nil {
		t.Fatal(err)
	}
	jwt, sec := filepath.Join(outside, "jwt.key"), filepath.Join(outside, "secret.key")
	writeMode(t, jwt, 0o644)
	writeMode(t, sec, 0o644)
	keyDir := filepath.Join(t.TempDir(), "keys")
	if err := os.Symlink(outside, keyDir); err != nil {
		t.Fatal(err)
	}
	if err := LockDownKeyDir(keyDir); err == nil {
		t.Error("LockDownKeyDir accepted a symlinked key directory")
	} else {
		t.Logf("refused: %v", err)
	}
	wantMode(t, outside, 0o755)
	wantMode(t, jwt, 0o644)
	wantMode(t, sec, 0o644)
}

// A key directory that is not a directory is refused.
func TestLockDownKeyDirRefusesNonDirectory(t *testing.T) {
	t.Parallel()
	keyDir := filepath.Join(t.TempDir(), "keys")
	writeMode(t, keyDir, 0o644)
	if err := LockDownKeyDir(keyDir); err == nil {
		t.Error("LockDownKeyDir accepted a regular file as the key directory")
	}
	wantMode(t, keyDir, 0o644)
}

// A key file hard-linked to a host file is refused, and the host file keeps its
// mode.
func TestLockDownKeyDirRefusesHardlinkedKey(t *testing.T) {
	t.Parallel()
	victim := filepath.Join(t.TempDir(), "host-file")
	writeMode(t, victim, 0o644)
	keyDir := filepath.Join(t.TempDir(), "keys")
	if err := os.MkdirAll(keyDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(victim, filepath.Join(keyDir, "jwt.key")); err != nil {
		t.Skipf("hard link: %v", err)
	}
	if err := LockDownKeyDir(keyDir); err == nil {
		t.Error("LockDownKeyDir accepted a hard-linked jwt.key")
	} else {
		t.Logf("refused: %v", err)
	}
	wantMode(t, victim, 0o644)
}

// A key at 0644 becomes 0600 with its content intact.
func TestLockDownKeyDirKeepsKeyContent(t *testing.T) {
	t.Parallel()
	keyDir := filepath.Join(t.TempDir(), "keys")
	key := filepath.Join(keyDir, "secret.key")
	writeMode(t, key, 0o644)
	if err := LockDownKeyDir(keyDir); err != nil {
		t.Fatalf("LockDownKeyDir: %v", err)
	}
	wantMode(t, key, 0o600)
	wantMode(t, keyDir, 0o700)
	if b, err := os.ReadFile(key); err != nil || string(b) != "key" {
		t.Fatalf("secret.key content %q, %v; want %q", b, err, "key")
	}
	entries, err := os.ReadDir(keyDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Fatalf("key dir holds %d entries, want only secret.key", len(entries))
	}
}
