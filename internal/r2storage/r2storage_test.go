package r2storage

import (
	"os"
	"testing"
)

func TestLoadConfigDisabled(t *testing.T) {
	os.Setenv("USE_R2_STORAGE", "false")
	defer os.Unsetenv("USE_R2_STORAGE")

	cfg := LoadConfig()
	if cfg.Enabled {
		t.Error("LoadConfig() should return disabled config when USE_R2_STORAGE is false")
	}
}

func TestLoadConfigMissingRequiredFields(t *testing.T) {
	os.Setenv("USE_R2_STORAGE", "true")
	os.Setenv("R2_ACCOUNT_ID", "test-account")
	os.Unsetenv("R2_ACCESS_KEY_ID")
	os.Unsetenv("R2_SECRET_KEY")
	defer func() {
		os.Unsetenv("USE_R2_STORAGE")
		os.Unsetenv("R2_ACCOUNT_ID")
	}()

	cfg := LoadConfig()
	if cfg.Enabled {
		t.Error("LoadConfig() should disable when required fields are missing")
	}
}
