package api

import (
	"os"
	"strings"
	"testing"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/db/dbtest"
)

// TestHydrateEnvFromDB verifies the redeploy-survival contract: a value written
// to the settings DB (as saveEnvSetting does) is copied back into the process
// env by HydrateEnvFromDB, while a key that was never persisted keeps whatever
// the container env provided.
func TestHydrateEnvFromDB(t *testing.T) {
	dbtest.Open(t)

	// Simulate a UI save landing in the DB (the DB half of saveEnvSetting).
	if err := db.SetSetting("H1_TOKEN", "secret-token-123"); err != nil {
		t.Fatalf("SetSetting H1_TOKEN: %v", err)
	}
	if err := db.SetSetting("OPENCODE_MODEL", ""); err != nil { // explicitly-cleared override
		t.Fatalf("SetSetting OPENCODE_MODEL: %v", err)
	}

	// A persisted key never saved via the UI must keep the container-provided value.
	t.Setenv("CHAOS_API_KEY", "from-dokploy-env")
	// A stale value that the DB should overwrite on boot.
	t.Setenv("H1_TOKEN", "stale-env-value")

	HydrateEnvFromDB()

	if got := os.Getenv("H1_TOKEN"); got != "secret-token-123" {
		t.Errorf("H1_TOKEN = %q, want DB value %q", got, "secret-token-123")
	}
	if got := os.Getenv("OPENCODE_MODEL"); got != "" {
		t.Errorf("OPENCODE_MODEL = %q, want cleared empty", got)
	}
	if got := os.Getenv("CHAOS_API_KEY"); got != "from-dokploy-env" {
		t.Errorf("CHAOS_API_KEY = %q, want container env preserved %q", got, "from-dokploy-env")
	}
}

func TestCountTokenPrefixes(t *testing.T) {
	cases := []struct {
		name string
		v    string
		want int
	}{
		{"empty", "", 0},
		{"plain value", "some-random-key", 0},
		{"one github pat", "ghp_" + strings.Repeat("a", 36), 1},
		{"one fine-grained", "github_pat_" + strings.Repeat("b", 40), 1},
		{"one openai-style", "sk-or-v1-abcdef", 1},
		{"glued pair (the live incident)", "ghp_" + strings.Repeat("a", 36) + "ghp_" + strings.Repeat("c", 36), 2},
		{"mixed glue", "sk-abcghp_" + strings.Repeat("d", 36), 2},
	}
	for _, tc := range cases {
		if got := countTokenPrefixes(tc.v); got != tc.want {
			t.Errorf("%s: countTokenPrefixes = %d, want %d", tc.name, got, tc.want)
		}
	}
}

// Only a plain name gets into the file with the settings.
func TestSettingNameIsOneLine(t *testing.T) {
	t.Chdir(t.TempDir())
	t.Setenv("SOME_SETTING", "")
	for _, name := range []string{"A=1\nSOME_SETTING", "SOME_SETTING=on #", "A\r\nSOME_SETTING"} {
		saveEnvSetting(name, "on")
	}
	if b, err := os.ReadFile(".env"); err == nil {
		t.Errorf("written: %q", b)
	}
	saveEnvSetting("SOME_SETTING", "on")
	if b, _ := os.ReadFile(".env"); string(b) != "SOME_SETTING=\"on\"\n" || os.Getenv("SOME_SETTING") != "on" {
		t.Errorf("a plain name: %q", b)
	}
}
