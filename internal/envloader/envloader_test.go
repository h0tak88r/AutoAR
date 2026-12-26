package envloader

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestUpdateEnvNewFile(t *testing.T) {
	tmpDir := t.TempDir()
	origCwd, _ := os.Getwd()
	os.Chdir(tmpDir)
	defer os.Chdir(origCwd)

	err := UpdateEnv("TEST_KEY", "test_value")
	if err != nil {
		t.Fatalf("UpdateEnv() error = %v", err)
	}

	data, err := os.ReadFile(filepath.Join(tmpDir, ".env"))
	if err != nil {
		t.Fatalf("failed to read .env: %v", err)
	}

	if !strings.Contains(string(data), `TEST_KEY="test_value"`) {
		t.Errorf(".env content = %q, want TEST_KEY=\"test_value\"", string(data))
	}

	if os.Getenv("TEST_KEY") != "test_value" {
		t.Errorf("os.Getenv(TEST_KEY) = %q, want %q", os.Getenv("TEST_KEY"), "test_value")
	}

	os.Unsetenv("TEST_KEY")
}

func TestUpdateEnvExistingKey(t *testing.T) {
	tmpDir := t.TempDir()
	origCwd, _ := os.Getwd()
	os.Chdir(tmpDir)
	defer os.Chdir(origCwd)

	os.WriteFile(filepath.Join(tmpDir, ".env"), []byte("EXISTING_KEY=\"old_value\"\n"), 0644)

	err := UpdateEnv("EXISTING_KEY", "new_value")
	if err != nil {
		t.Fatalf("UpdateEnv() error = %v", err)
	}

	data, err := os.ReadFile(filepath.Join(tmpDir, ".env"))
	if err != nil {
		t.Fatalf("failed to read .env: %v", err)
	}

	if !strings.Contains(string(data), `EXISTING_KEY="new_value"`) {
		t.Errorf(".env content = %q, want EXISTING_KEY=\"new_value\"", string(data))
	}

	os.Unsetenv("EXISTING_KEY")
}

func TestUpdateEnvAppendMissingKey(t *testing.T) {
	tmpDir := t.TempDir()
	origCwd, _ := os.Getwd()
	os.Chdir(tmpDir)
	defer os.Chdir(origCwd)

	os.WriteFile(filepath.Join(tmpDir, ".env"), []byte("EXISTING_KEY=\"val\"\n"), 0644)

	err := UpdateEnv("NEW_KEY", "new_val")
	if err != nil {
		t.Fatalf("UpdateEnv() error = %v", err)
	}

	data, err := os.ReadFile(filepath.Join(tmpDir, ".env"))
	if err != nil {
		t.Fatalf("failed to read .env: %v", err)
	}

	content := string(data)
	if !strings.Contains(content, `EXISTING_KEY="val"`) {
		t.Errorf("existing key should be preserved: %q", content)
	}
	if !strings.Contains(content, `NEW_KEY="new_val"`) {
		t.Errorf("new key should be appended: %q", content)
	}

	os.Unsetenv("NEW_KEY")
	os.Unsetenv("EXISTING_KEY")
}

func TestUpdateEnvQuotedValueHandling(t *testing.T) {
	tmpDir := t.TempDir()
	origCwd, _ := os.Getwd()
	os.Chdir(tmpDir)
	defer os.Chdir(origCwd)

	err := UpdateEnv("COMPLEX_KEY", "value with = signs")
	if err != nil {
		t.Fatalf("UpdateEnv() error = %v", err)
	}

	data, err := os.ReadFile(filepath.Join(tmpDir, ".env"))
	if err != nil {
		t.Fatalf("failed to read .env: %v", err)
	}

	if !strings.Contains(string(data), `COMPLEX_KEY="value with = signs"`) {
		t.Errorf(".env content = %q, want COMPLEX_KEY=\"value with = signs\"", string(data))
	}

	os.Unsetenv("COMPLEX_KEY")
}

func TestLoadEnvNoFile(t *testing.T) {
	tmpDir := t.TempDir()
	origCwd, _ := os.Getwd()
	os.Chdir(tmpDir)
	defer os.Chdir(origCwd)

	err := LoadEnv()
	if err != nil {
		t.Errorf("LoadEnv() with no .env file should not error: %v", err)
	}
}

func TestLoadEnvParsesFile(t *testing.T) {
	tmpDir := t.TempDir()
	origCwd, _ := os.Getwd()
	os.Chdir(tmpDir)
	defer os.Chdir(origCwd)

	content := "# Comment\nLOAD_TEST_KEY1=val1\nLOAD_TEST_KEY2=val2\n\nLOAD_TEST_KEY3=\"quoted val\"\n"
	os.WriteFile(filepath.Join(tmpDir, ".env"), []byte(content), 0644)

	err := LoadEnv()
	if err != nil {
		t.Fatalf("LoadEnv() error = %v", err)
	}

	if got := os.Getenv("LOAD_TEST_KEY1"); got != "val1" {
		t.Errorf("LOAD_TEST_KEY1 = %q, want %q", got, "val1")
	}
	if got := os.Getenv("LOAD_TEST_KEY2"); got != "val2" {
		t.Errorf("LOAD_TEST_KEY2 = %q, want %q", got, "val2")
	}
	if got := os.Getenv("LOAD_TEST_KEY3"); got != "quoted val" {
		t.Errorf("LOAD_TEST_KEY3 = %q, want %q", got, "quoted val")
	}

	for _, k := range []string{"LOAD_TEST_KEY1", "LOAD_TEST_KEY2", "LOAD_TEST_KEY3"} {
		os.Unsetenv(k)
	}
}

// The .env file holds every secret saved in Settings, so other users in the
// container (the agent's sandbox user among them) must not read it.
func TestUpdateEnvKeepsFileOwnerOnly(t *testing.T) {
	tmpDir := t.TempDir()
	t.Chdir(tmpDir)
	t.Cleanup(func() { os.Unsetenv("PERM_KEY"); os.Unsetenv("PERM_KEY2") })

	if err := UpdateEnv("PERM_KEY", "v"); err != nil {
		t.Fatal(err)
	}
	envPath := filepath.Join(tmpDir, ".env")
	if fi, _ := os.Stat(envPath); fi.Mode().Perm() != 0o600 {
		t.Fatalf("new .env mode %v", fi.Mode().Perm())
	}

	if err := os.Chmod(envPath, 0o644); err != nil { // as older versions left it
		t.Fatal(err)
	}
	if err := UpdateEnv("PERM_KEY2", "v"); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(envPath); fi.Mode().Perm() != 0o600 {
		t.Fatalf("existing .env left at %v", fi.Mode().Perm())
	}
}

// What Settings changed since the start stays when a scan asks for the file again.
func TestLoadEnvOnce(t *testing.T) {
	t.Chdir(t.TempDir())
	t.Setenv("LOAD_TEST_ONCE", "")
	if err := os.WriteFile(".env", []byte("LOAD_TEST_ONCE=server\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded.Store(false)
	if err := LoadEnvOnce(); err != nil || os.Getenv("LOAD_TEST_ONCE") != "server" {
		t.Fatalf("a scan from the command line reads the file: %q, %v", os.Getenv("LOAD_TEST_ONCE"), err)
	}
	t.Setenv("LOAD_TEST_ONCE", "saved")
	if err := LoadEnvOnce(); err != nil || os.Getenv("LOAD_TEST_ONCE") != "saved" {
		t.Errorf("the file took back what was saved: %q, %v", os.Getenv("LOAD_TEST_ONCE"), err)
	}
}
