package utils

import (
	"testing"
	"time"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/db/dbtest"
)

// TestOtherActiveScan: a workflow keeps the shared directories while another
// active scan uses the same root domain, and only then.
func TestOtherActiveScan(t *testing.T) {
	dbtest.Open(t)
	add := func(id, target, status string) {
		if err := db.CreateScan(&db.ScanRecord{ScanID: id, ScanType: "subdomain_run", Target: target, Status: status, StartedAt: time.Now()}); err != nil {
			t.Fatal(err)
		}
	}
	add("self", "www.acme-corp.com", "running")
	add("done", "api.acme-corp.com", "completed")
	add("other-root", "example.com", "running")

	if id, busy := OtherActiveScan("self", "acme-corp.com"); busy {
		t.Fatalf("busy because of %q; only finished or other-root scans exist", id)
	}
	add("sibling", "acme-corp.com", "running")
	if id, busy := OtherActiveScan("self", "acme-corp.com"); !busy || id != "sibling" {
		t.Fatalf("OtherActiveScan = %q, %v; want sibling, true", id, busy)
	}
	if _, busy := OtherActiveScan("self", ""); !busy {
		t.Fatal(`root "" must count any other active scan`)
	}
}
