package fakeplatform

import (
	"testing"

	"github.com/h0tak88r/AutoAR/internal/db/dbtest"
)

// OpenDB is dbtest.Open for a test that has no account of a platform in its
// environment.
func OpenDB(t *testing.T) {
	t.Helper()
	for _, k := range []string{"H1_USERNAME", "H1_TOKEN", "BUGCROWD_TOKEN", "INTIGRITI_TOKEN", "INTIGRITI_API_KEY", "YWH_TOKEN", "YWH_EMAIL"} {
		t.Setenv(k, "")
	}
	dbtest.Open(t)
}
