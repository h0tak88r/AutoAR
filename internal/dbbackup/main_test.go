package dbbackup

import (
	"os"
	"os/exec"
	"testing"

	"github.com/h0tak88r/AutoAR/internal/db/pgtest"
)

func TestMain(m *testing.M) { pgtest.Main(m) }

// needPGTools skips a round trip where the real pg_dump and pg_restore are missing. CI
// has them. They must be of the server's major version.
func needPGTools(t *testing.T) {
	t.Helper()
	for _, tool := range []string{"pg_dump", "pg_restore"} {
		if _, err := exec.LookPath(tool); err != nil {
			if os.Getenv("CI") != "" {
				t.Fatalf("CI has to test backups: %v", err)
			}
			t.Skip(err)
		}
	}
}
