package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The env port (ARTEX_PG_PORT) is range-checked; the same value in the
// config file must not slip through into an impossible DSN.
func TestPostgresDSNRejectsOutOfRangeFilePort(t *testing.T) {
	clearPGComponentEnv(t)
	t.Setenv("ARTEX_PG_DSN", "")
	cfgPath := filepath.Join(t.TempDir(), "config.json")
	t.Setenv("ARTEX_CONFIG", cfgPath)
	for _, port := range []string{"70000", "-1"} {
		body := `{"database":{"host":"10.1.2.3","port":` + port + `,"user":"u","dbname":"d"}}`
		if err := os.WriteFile(cfgPath, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		if dsn, _, err := PostgresDSN(); err == nil || !strings.Contains(err.Error(), "database.port") {
			t.Fatalf("port %s: dsn %q err %v, want a database.port error", port, dsn, err)
		}
	}
}
