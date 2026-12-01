package ffuf

import (
	"os"
	"path/filepath"
	"testing"
)

// A scan parameter must never be able to point FFuf at an arbitrary local file:
// the wordlist is confined to <root>/Wordlists, with traversal, absolute paths
// and escaping symlinks rejected.
func TestResolveWordlistPathConfinesToWordlists(t *testing.T) {
	rootDir := t.TempDir()
	wordlists := filepath.Join(rootDir, "Wordlists")
	if err := os.Mkdir(wordlists, 0o755); err != nil {
		t.Fatal(err)
	}
	valid := filepath.Join(wordlists, "quick_fuzz.txt")
	if err := os.WriteFile(valid, []byte("admin\nlogin\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(rootDir, "outside.txt")
	if err := os.WriteFile(outside, []byte("do-not-read\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	resolvedValid, err := filepath.EvalSymlinks(valid)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"", "quick_fuzz.txt", filepath.Join("Wordlists", "quick_fuzz.txt"), valid} {
		got, err := resolveWordlistPath(rootDir, name)
		if err != nil {
			t.Fatalf("resolveWordlistPath(%q): %v", name, err)
		}
		if got != resolvedValid {
			t.Errorf("resolveWordlistPath(%q) = %q, want %q", name, got, resolvedValid)
		}
	}

	link := filepath.Join(wordlists, "linked.txt")
	if err := os.Symlink(outside, link); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{outside, "../outside.txt", "/etc/passwd", link} {
		if got, err := resolveWordlistPath(rootDir, name); err == nil {
			t.Errorf("resolveWordlistPath(%q) = %q, want rejection", name, got)
		}
	}
}
