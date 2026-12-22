package sandbox

import (
	"os"
	"path/filepath"
	"testing"
)

// The resolver file is replaced, never written through: a link left at its
// own name is swapped for the file, and a link in place of its directory is
// refused.
func TestWriteTaskResolverFileNeverFollowsALink(t *testing.T) {
	b, _ := newResolverBackend(t, "runsc", "/usr/bin/runsc")
	dir := filepath.Join(b.cfg.AuditRoot, resolverDirName)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	victim := filepath.Join(t.TempDir(), "host-file")
	if err := os.WriteFile(victim, []byte("host content\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	name := filepath.Join(dir, resolverFileName)
	if err := os.Symlink(victim, name); err != nil {
		t.Skipf("cannot create a symlink here: %v", err)
	}
	if err := b.writeTaskResolverFile(); err != nil {
		t.Fatalf("writeTaskResolverFile: %v", err)
	}
	if got, _ := os.ReadFile(victim); string(got) != "host content\n" {
		t.Fatalf("wrote through the link: %q", got)
	}
	if fi, err := os.Lstat(name); err != nil || !fi.Mode().IsRegular() {
		t.Fatalf("%s is not a regular file after the write: %v %v", name, fi, err)
	}
	if left, _ := filepath.Glob(filepath.Join(dir, ".resolv-*")); len(left) != 0 {
		t.Fatalf("temporary files left behind: %q", left)
	}

	elsewhere := t.TempDir()
	if err := os.RemoveAll(dir); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(elsewhere, dir); err != nil {
		t.Fatal(err)
	}
	if err := b.writeTaskResolverFile(); err == nil {
		t.Fatal("a link in place of the resolver directory was followed")
	}
	if entries, _ := os.ReadDir(elsewhere); len(entries) != 0 {
		t.Fatalf("files were written through the directory link: %v", entries)
	}

	// An in-root symlink from _resolver to a task audit directory is also refused.
	inRootTask := filepath.Join(b.cfg.AuditRoot, "task1")
	if err := os.MkdirAll(inRootTask, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(dir); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("task1", dir); err != nil {
		t.Fatal(err)
	}
	if err := b.writeTaskResolverFile(); err == nil {
		t.Fatal("an in-root link in place of the resolver directory was followed")
	}
	if entries, _ := os.ReadDir(inRootTask); len(entries) != 0 {
		t.Fatalf("files were written through the in-root directory link: %v", entries)
	}

	// A symlink in place of AuditRoot itself is refused.
	auditLink := filepath.Join(t.TempDir(), "audit-link")
	if err := os.Symlink(elsewhere, auditLink); err != nil {
		t.Fatal(err)
	}
	b.cfg.AuditRoot = auditLink
	if err := b.writeTaskResolverFile(); err == nil {
		t.Fatal("a link in place of AuditRoot was followed")
	}
	if entries, _ := os.ReadDir(elsewhere); len(entries) != 0 {
		t.Fatalf("files were written through the AuditRoot link: %v", entries)
	}
}

// The resolver directory can never be a task's audit directory.
func TestResolverDirNameIsNotATaskID(t *testing.T) {
	if err := ValidateTaskID(resolverDirName); err == nil {
		t.Fatalf("%q is a valid task ID: its audit directory would be the resolver directory", resolverDirName)
	}
}
