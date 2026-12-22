package vedascatalog

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const testRevision = "1234567890123456789012345678901234567890"

func TestRead(t *testing.T) {
	base := t.TempDir()
	snapshot := filepath.Join(base, testRevision)
	if err := os.MkdirAll(filepath.Join(snapshot, "nuclei", "2026"), 0700); err != nil {
		t.Fatal(err)
	}
	fixture, err := os.ReadFile("testdata/product.yaml")
	if err != nil {
		t.Fatal(err)
	}
	write := func(path string, body []byte) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(snapshot, path), body, 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(".revision", []byte(testRevision+"\n"))
	var manifest strings.Builder
	add := func(name string, body, expected []byte) {
		path := "nuclei/2026/" + name + ".yaml"
		write(path, body)
		fmt.Fprintf(&manifest, "%x  %s\n", sha256.Sum256(expected), path)
	}
	add("a", fixture, fixture)
	add("b", fixture, fixture)
	add("c", []byte("different"), fixture)
	duplicateKey := []byte("id: first\nid: second\n")
	add("d", duplicateKey, duplicateKey)
	fmt.Fprintf(&manifest, "%x  nuclei/2026/e.yaml\n", sha256.Sum256(fixture))
	if err := os.Symlink("a.yaml", filepath.Join(snapshot, "nuclei", "2026", "e.yaml")); err != nil {
		t.Skipf("symlink fixture unavailable: %v", err)
	}
	write("SHA256SUMS", []byte(manifest.String()))

	page, err := Read(base, testRevision, "synthetic-product", 0, 1)
	if err != nil || page.Total != 2 || len(page.Items) != 1 || page.Next == nil ||
		!page.Items[0].Duplicate || page.Items[0].Severity != "info" {
		t.Fatalf("unexpected duplicate page: %+v, %v", page, err)
	}
	page, err = Read(base, testRevision, "", 2, 10)
	if err != nil || len(page.Items) != 3 {
		t.Fatalf("unexpected diagnostic page: %+v, %v", page, err)
	}
	for i, want := range []string{"digest_mismatch", "malformed_yaml", "unavailable"} {
		if got := page.Items[i].Validation; got != want {
			t.Errorf("item %d status %q, want %q", i, got, want)
		}
	}
	write("SHA256SUMS", []byte(strings.Repeat("a", 64)+"  nuclei/2026/../../escape.yaml\n"))
	if _, err := Read(base, testRevision, "", 0, 10); err == nil {
		t.Error("traversal in manifest accepted")
	}
	write(".revision", []byte("unknown\n"))
	if _, err := Read(base, testRevision, "", 0, 10); err == nil {
		t.Error("incompatible revision accepted")
	}
	if _, err := Read(t.TempDir(), testRevision, "", 0, 10); err == nil {
		t.Error("missing snapshot accepted")
	}
}
