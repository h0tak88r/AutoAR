//go:build unix

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestRotateSecretsScriptAtomicFilesAndPermissions(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash not available")
	}
	script := filepath.Join("..", "..", "scripts", "rotate-secrets.sh")
	keyDir := filepath.Join(t.TempDir(), "keys")
	// Simulate a host bind mount with overly permissive 0755 mode.
	if err := os.MkdirAll(keyDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(keyDir, 0o755); err != nil {
		t.Fatal(err)
	}
	oldJWT := "oldjwtkey0123456789abcdef0123456789"
	oldSec := "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n"
	if err := os.WriteFile(filepath.Join(keyDir, "jwt.key"), []byte(oldJWT), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(keyDir, "secret.key"), []byte(oldSec), 0o644); err != nil {
		t.Fatal(err)
	}

	cmd := exec.Command("bash", script, "--key-dir", keyDir, "--files-only")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("rotate-secrets.sh failed: %v\n%s", err, out)
	}

	fi, err := os.Stat(keyDir)
	if err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatalf("keyDir mode = %v err=%v, want 0700", fi.Mode().Perm(), err)
	}
	newJWTBytes, err := os.ReadFile(filepath.Join(keyDir, "jwt.key"))
	if err != nil {
		t.Fatal(err)
	}
	newJWT := strings.TrimSpace(string(newJWTBytes))
	if len(newJWT) < 32 || newJWT == oldJWT {
		t.Fatalf("jwt.key not rotated properly: len=%d", len(newJWT))
	}
	newSecBytes, err := os.ReadFile(filepath.Join(keyDir, "secret.key"))
	if err != nil {
		t.Fatal(err)
	}
	if string(newSecBytes) == oldSec {
		t.Fatal("secret.key was not rotated")
	}
	if _, err := db.ParseSecretKey(string(newSecBytes)); err != nil {
		t.Fatalf("rotated secret.key invalid: %v", err)
	}
	for _, name := range []string{"jwt.key", "secret.key"} {
		st, err := os.Stat(filepath.Join(keyDir, name))
		if err != nil || st.Mode().Perm() != 0o600 {
			t.Fatalf("%s mode = %#o err=%v, want 0600", name, st.Mode().Perm(), err)
		}
	}
	// Ensure no staged temp files were left behind.
	entries, err := os.ReadDir(keyDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 {
		t.Fatalf("unexpected extra files in keyDir: %v", entries)
	}
}
