package api

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// TestIndexScanArtifactsTakesOnlyThisScansFiles: the shared per-target tree
// holds every earlier scan's output; only files written since this scan
// started may be copied into its folder.
func TestIndexScanArtifactsTakesOnlyThisScansFiles(t *testing.T) {
	t.Chdir(t.TempDir())
	t.Setenv("AUTOAR_RESULTS_DIR", "")
	tree := filepath.Join("new-results", "example.com", "urls")
	if err := os.MkdirAll(tree, 0o755); err != nil {
		t.Fatal(err)
	}
	oldFile := filepath.Join(tree, "older-scan-output.txt")
	newFile := filepath.Join(tree, "interesting-urls.txt")
	for _, f := range []string{oldFile, newFile} {
		if err := os.WriteFile(f, []byte("https://example.com/\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	past := time.Now().Add(-time.Hour)
	if err := os.Chtimes(oldFile, past, past); err != nil {
		t.Fatal(err)
	}

	indexScanArtifacts("scan-under-test", "urls", "example.com", time.Now().Add(-time.Minute))

	dir := filepath.Join("new-results", "scan-under-test")
	if _, err := os.Stat(filepath.Join(dir, "interesting-urls.txt")); err != nil {
		t.Errorf("this scan's file was not copied: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "older-scan-output.txt")); err == nil {
		t.Errorf("an earlier scan's file was copied into this scan's folder")
	}
}
