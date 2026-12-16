package dns_asr

import (
	"os"
	"path/filepath"
	"testing"
)

// TestHavePurednsNeedsMassdns: puredns cannot run without massdns, so it only
// counts as available when both binaries are on PATH.
func TestHavePurednsNeedsMassdns(t *testing.T) {
	dir := t.TempDir()
	write := func(name string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", dir)
	write("puredns")
	if havePuredns() {
		t.Fatal("puredns without massdns counted as available")
	}
	write("massdns")
	if !havePuredns() {
		t.Fatal("puredns with massdns not detected")
	}
}
