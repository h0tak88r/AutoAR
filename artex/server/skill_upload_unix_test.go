//go:build unix

package server

import (
	"archive/zip"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// Even under a restrictive process umask (e.g. 0077), uploaded skill
// directories and nested files must end up 0755/0644 so the unprivileged
// executor can traverse and read them.
func TestUploadSkillPermissionsUnderRestrictiveUmask(t *testing.T) {
	oldUmask := syscall.Umask(0o077)
	defer syscall.Umask(oldUmask)

	dir := t.TempDir()
	data := buildZip(t,
		zipFile{name: "demo/SKILL.md", body: "---\nname: demo\ndescription: test\n---\nbody\n", method: zip.Deflate},
		zipFile{name: "demo/scripts/hello.py", body: "print('hi')\n", method: zip.Deflate},
		zipFile{name: "demo/references/nested/guide.md", body: "notes\n", method: zip.Deflate},
	)
	rr, _ := uploadZip(t, dir, "demo.zip", data)
	if rr.Code != 201 {
		t.Fatalf("status = %d, body = %s", rr.Code, rr.Body)
	}

	for _, rel := range []string{"demo", "demo/scripts", "demo/references", "demo/references/nested"} {
		fi, err := os.Stat(filepath.Join(dir, rel))
		if err != nil {
			t.Fatalf("stat %s: %v", rel, err)
		}
		if got := fi.Mode().Perm(); got != 0o755 {
			t.Errorf("%s mode = %04o, want 0755", rel, got)
		}
	}
	for _, rel := range []string{"demo/SKILL.md", "demo/scripts/hello.py", "demo/references/nested/guide.md"} {
		fi, err := os.Stat(filepath.Join(dir, rel))
		if err != nil {
			t.Fatalf("stat %s: %v", rel, err)
		}
		if got := fi.Mode().Perm(); got != 0o644 {
			t.Errorf("%s mode = %04o, want 0644", rel, got)
		}
	}
}
