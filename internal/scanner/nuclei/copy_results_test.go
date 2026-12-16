package nuclei

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/h0tak88r/AutoAR/internal/db"
)

// TestCopyResultsCreatesScanFolder: a standalone nuclei scan's folder does not
// exist yet when its results are copied in; the copy must create it.
func TestCopyResultsCreatesScanFolder(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	t.Setenv("AUTOAR_RESULTS_DIR", "")
	t.Setenv("DB_TYPE", "sqlite")
	t.Setenv("DB_HOST", filepath.Join(dir, "copy.db"))
	t.Setenv("AUTOAR_SILENT", "true")
	db.SetDB(nil)
	t.Cleanup(func() { db.SetDB(nil) })

	src := filepath.Join(dir, "nuclei-public-http.json")
	if err := os.WriteFile(src, []byte(`{"template-id":"x","matched-at":"https://example.com/"}`+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	empty := filepath.Join(dir, "nuclei-public-dns.json")
	if err := os.WriteFile(empty, nil, 0o644); err != nil {
		t.Fatal(err)
	}

	if !copyResultsToScanDir("nuclei-copy-test", []string{src, empty}) {
		t.Fatal("hits not reported")
	}
	out := filepath.Join("new-results", "nuclei-copy-test")
	if _, err := os.Stat(filepath.Join(out, "nuclei-public-http.json")); err != nil {
		t.Fatalf("result file not copied into a new scan folder: %v", err)
	}
	if _, err := os.Stat(filepath.Join(out, "nuclei-public-dns.json")); err == nil {
		t.Fatal("an empty result file was copied")
	}
}
