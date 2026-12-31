//go:build unix

package traffic

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/lqqyt2423/go-mitmproxy/cert"
)

// outsideCA creates a CA the way go-mitmproxy does in a directory outside the
// traffic tree, sets its key to 0644 and returns the key's path.
func outsideCA(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if _, err := cert.NewSelfSignCA(dir); err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(dir, "mitmproxy-ca.pem")
	if err := os.Chmod(key, 0o644); err != nil {
		t.Fatal(err)
	}
	return key
}

func wantKeyMode(t *testing.T, path string, want os.FileMode) {
	t.Helper()
	fi, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := fi.Mode().Perm(); got != want {
		t.Fatalf("%s has mode %o, want %o", path, got, want)
	}
}

// openRefuses checks that Open fails on dir and leaves the outside key at 0644.
func openRefuses(t *testing.T, dir, victim, what string) {
	t.Helper()
	tr, err := Open(dir, "127.0.0.1:0")
	if err == nil {
		tr.Close()
		t.Errorf("Open accepted %s", what)
	} else {
		t.Logf("refused: %v", err)
	}
	wantKeyMode(t, victim, 0o644)
}

// Open must not chmod a host file through a symlink in place of the CA key.
func TestOpenRefusesSymlinkedCAKey(t *testing.T) {
	t.Parallel()
	victim := outsideCA(t)
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "_ca"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victim, filepath.Join(dir, "_ca", "mitmproxy-ca.pem")); err != nil {
		t.Fatal(err)
	}
	openRefuses(t, dir, victim, "a symlinked CA key")
}

// Nor through a hard link, which shares the outside file's inode and mode.
func TestOpenRefusesHardlinkedCAKey(t *testing.T) {
	t.Parallel()
	victim := outsideCA(t)
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "_ca"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(victim, filepath.Join(dir, "_ca", "mitmproxy-ca.pem")); err != nil {
		t.Skipf("hard link: %v", err)
	}
	openRefuses(t, dir, victim, "a hard-linked CA key")
}

// Nor through a symlinked _ca directory.
func TestOpenRefusesSymlinkedCADir(t *testing.T) {
	t.Parallel()
	victim := outsideCA(t)
	dir := t.TempDir()
	if err := os.Symlink(filepath.Dir(victim), filepath.Join(dir, "_ca")); err != nil {
		t.Fatal(err)
	}
	openRefuses(t, dir, victim, "a symlinked _ca directory")
}

// wantAbsent checks that path does not exist.
func wantAbsent(t *testing.T, path string) {
	t.Helper()
	if _, err := os.Lstat(path); err == nil {
		t.Errorf("%s was created outside the traffic directory", path)
	} else if !os.IsNotExist(err) {
		t.Fatal(err)
	}
}

// A _ca symlinked to an empty directory elsewhere: Open must refuse it before
// go-mitmproxy creates a CA there, not after.
func TestOpenCreatesNoCAThroughSymlinkedCADir(t *testing.T) {
	t.Parallel()
	dir, outside := t.TempDir(), t.TempDir()
	if err := os.Symlink(outside, filepath.Join(dir, "_ca")); err != nil {
		t.Fatal(err)
	}
	if tr, err := Open(dir, "127.0.0.1:0"); err == nil {
		tr.Close()
		t.Error("Open accepted a symlinked _ca directory")
	} else {
		t.Logf("refused: %v", err)
	}
	for _, f := range []string{"mitmproxy-ca.pem", "mitmproxy-ca-cert.pem", "mitmproxy-ca-cert.cer"} {
		wantAbsent(t, filepath.Join(outside, f))
	}
}

// A dangling symlink in place of the key (or of a certificate): go-mitmproxy's
// os.Create would create its target outside the traffic directory.
func TestOpenCreatesNoCAThroughDanglingSymlink(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"mitmproxy-ca.pem", "mitmproxy-ca-cert.pem"} {
		t.Run(name, func(t *testing.T) {
			dir, outside := t.TempDir(), t.TempDir()
			target := filepath.Join(outside, "created-by-the-proxy")
			if err := os.MkdirAll(filepath.Join(dir, "_ca"), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(target, filepath.Join(dir, "_ca", name)); err != nil {
				t.Fatal(err)
			}
			if tr, err := Open(dir, "127.0.0.1:0"); err == nil {
				tr.Close()
				t.Errorf("Open accepted a dangling symlink as %s", name)
			} else {
				t.Logf("refused: %v", err)
			}
			wantAbsent(t, target)
		})
	}
}

// The traffic directory itself a symlink to a directory elsewhere that holds a
// CA: os.OpenRoot follows a symlink on its own path, so Open must refuse it, leave
// the key there at 0644 and create nothing there.
func TestOpenRefusesSymlinkedTrafficDir(t *testing.T) {
	t.Parallel()
	victim := outsideCA(t)
	outside := filepath.Dir(victim)
	caDir := filepath.Join(outside, "_ca")
	if err := os.MkdirAll(caDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(victim, filepath.Join(caDir, "mitmproxy-ca.pem")); err != nil {
		t.Fatal(err)
	}
	victim = filepath.Join(caDir, "mitmproxy-ca.pem")
	link := filepath.Join(t.TempDir(), "traffic")
	if err := os.Symlink(outside, link); err != nil {
		t.Fatal(err)
	}
	openRefuses(t, link, victim, "a symlinked traffic directory")
	wantAbsent(t, filepath.Join(outside, "_index"))
	wantAbsent(t, filepath.Join(outside, "_blobs"))
}

// A traffic directory that is a regular file is refused too.
func TestOpenRefusesNonDirectoryTrafficDir(t *testing.T) {
	t.Parallel()
	p := filepath.Join(t.TempDir(), "traffic")
	if err := os.WriteFile(p, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if tr, err := Open(p, "127.0.0.1:0"); err == nil {
		tr.Close()
		t.Error("Open accepted a regular file as the traffic directory")
	}
}
