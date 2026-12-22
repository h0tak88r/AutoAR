package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDefaultKeyDirUsesKeysSubdir(t *testing.T) {
	base := t.TempDir()
	if got, want := defaultKeyDir(base), filepath.Join(base, "keys"); got != want {
		t.Fatalf("defaultKeyDir = %q, want %q", got, want)
	}
}

func TestDefaultKeyDirKeepsLegacyBaseDir(t *testing.T) {
	for _, name := range []string{"jwt.key", "secret.key"} {
		t.Run(name, func(t *testing.T) {
			base := t.TempDir()
			if err := os.WriteFile(filepath.Join(base, name), []byte("k"), 0o600); err != nil {
				t.Fatal(err)
			}
			if got := defaultKeyDir(base); got != base {
				t.Fatalf("defaultKeyDir = %q, want legacy %q", got, base)
			}
		})
	}
}

func TestKeyDirEnvWins(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("ARTEX_JWT_KEY_DIR", dir)
	if got := KeyDir(); got != dir {
		t.Fatalf("KeyDir = %q, want %q", got, dir)
	}
}
