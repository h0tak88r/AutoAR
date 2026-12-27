package config

import (
	"os"
	"path/filepath"
	"testing"
)

// A skill directory that cannot be created must be reported here, not
// handed back as if it existed for a later, unrelated failure.
func TestSkillDirReportsCreateFailure(t *testing.T) {
	file := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(file, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ARTEX_SKILL_DIR", filepath.Join(file, "skills"))
	if dir, err := SkillDir(); err == nil {
		t.Fatalf("SkillDir under a regular file = %q, nil error; want a create failure", dir)
	}
}
