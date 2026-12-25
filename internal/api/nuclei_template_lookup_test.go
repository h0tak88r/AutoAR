package api

import (
	"os"
	"path/filepath"
	"testing"
)

func TestTemplatePathByID(t *testing.T) {
	root := t.TempDir()
	os.MkdirAll(filepath.Join(root, "cves"), 0o755)
	os.WriteFile(filepath.Join(root, "cves", "CVE-2024-46982.yaml"), []byte("id: nextjs-cache-poisoning\ninfo:\n  severity: high\n"), 0o644)
	os.WriteFile(filepath.Join(root, "other.yaml"), []byte("id: something-else\ninfo:\n  name: x\n"), 0o644)
	os.WriteFile(filepath.Join(root, "notes.txt"), []byte("id: only-in-a-note\n"), 0o644) // not yaml, ignored

	for id, want := range map[string]string{
		"nextjs-cache-poisoning": "CVE-2024-46982.yaml",
		"NEXTJS-CACHE-POISONING": "CVE-2024-46982.yaml", // any case
		"something-else":         "other.yaml",
	} {
		if p := templatePathByID(root, id); filepath.Base(p) != want {
			t.Errorf("%s: %q, want %s", id, p, want)
		}
	}
	for _, id := range []string{"no-such-id", "only-in-a-note", ""} {
		if p := templatePathByID(root, id); p != "" {
			t.Errorf("%q: unexpected match %q", id, p)
		}
	}
}

func TestWithinAny(t *testing.T) {
	base := t.TempDir()
	in := filepath.Join(base, "templates", "a.yaml")
	if !withinAny(in, base) {
		t.Fatal("a child path should be within")
	}
	if withinAny(filepath.Join(base, "..", "etc", "passwd"), base) {
		t.Fatal("a parent-escaping path must be rejected")
	}
	if withinAny("/etc/passwd", base) {
		t.Fatal("an unrelated absolute path must be rejected")
	}
	other := t.TempDir()
	for in, want := range map[string]string{base: base, filepath.Join(base, "..a", "b.yaml"): filepath.Join(base, "..a", "b.yaml"), base + "-2/a.yaml": "", filepath.Dir(base): ""} {
		if p, ok := pathBelow(in, other, base); p != want || ok != (want != "") {
			t.Errorf("pathBelow(%q) = %q, %v; want %q", in, p, ok, want)
		}
	}
}
