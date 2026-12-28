package api

import (
	"os"
	"testing"

	"github.com/h0tak88r/AutoAR/internal/db/dbtest"
	"github.com/h0tak88r/AutoAR/internal/db/pgtest"
)

func TestMain(m *testing.M) {
	if os.Getenv(testWorkerEnv) != "" { // started by the scan node of node_scan_test.go
		testWorkerMain()
		return
	}
	pgtest.Main(m)
}

// withTestDB opens a database of its own for t and runs the test from a temp dir
// (results land under ./new-results there).
func withTestDB(t *testing.T) {
	t.Helper()
	t.Chdir(t.TempDir())
	t.Setenv("AUTOAR_RESULTS_DIR", "")
	dbtest.Open(t)
	t.Cleanup(func() { // one that still runs would write into the next test's database
		waitFor(t, "the scans of the test to end", func() bool {
			scanRunClaimsMu.Lock()
			defer scanRunClaimsMu.Unlock()
			return len(scanRunClaims) == 0
		})
	})
}
