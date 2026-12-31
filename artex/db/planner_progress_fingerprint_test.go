package db

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"regexp"
	"strings"
	"testing"
)

// The snapshot fingerprint must be a SHA-256 hex digest: PostgreSQL builds
// compiled in FIPS mode disable md5(), so the query in planner_progress.go
// hashes with sha256() instead.
func TestPlanningSnapshotFingerprintIsSHA256(t *testing.T) {
	d, s, _ := planningFixture(t)
	ctx := context.Background()

	snap, err := s.PlanningSnapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	// Ensure the fingerprint is a SHA-256 hex digest of the aggregated
	// nodes (64 lowercase hex chars, not md5's 32)
	sha256Hex := regexp.MustCompile(`^[0-9a-f]{64}$`)
	if !sha256Hex.MatchString(snap.Fingerprint) {
		t.Fatalf("fingerprint %q is not a 64-char lowercase hex SHA-256 digest", snap.Fingerprint)
	}

	// Deterministic on unchanged input.
	again, err := s.PlanningSnapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if again.Fingerprint != snap.Fingerprint {
		t.Fatalf("fingerprint changed on unchanged input: %s -> %s", snap.Fingerprint, again.Fingerprint)
	}

	// Sensitive to participating input: a worker fact must change it.
	if _, err := s.AddNode("fact", map[string]any{"summary": "worker observed fixture"}, 0, "confirmed", "worker-1", nil); err != nil {
		t.Fatal(err)
	}
	changed, err := s.PlanningSnapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if changed.Fingerprint == snap.Fingerprint {
		t.Fatal("fingerprint ignored a new worker fact")
	}

	// The SQL hash expression must agree with Go's SHA-256, so the stored
	// digest really is sha256 over the aggregated input, not another hash.
	var sqlDigest string
	if err := d.QueryRow(`SELECT encode(sha256(convert_to($1,'UTF8')),'hex')`, "artex-fips-fixture").Scan(&sqlDigest); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte("artex-fips-fixture"))
	if sqlDigest != hex.EncodeToString(sum[:]) {
		t.Fatalf("SQL sha256 %s != Go sha256 %s", sqlDigest, hex.EncodeToString(sum[:]))
	}
}

// Guard against reintroducing md5() in the snapshot query: a FIPS PostgreSQL
// rejects it at runtime, which would break PlanningSnapshot for every task.
func TestPlanningProgressQueryUsesSHA256NotMD5(t *testing.T) {
	t.Parallel()
	src, err := os.ReadFile("planner_progress.go")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(src), "md5(") {
		t.Fatal("planner_progress.go still calls md5(); PostgreSQL FIPS builds disable it")
	}
	if !strings.Contains(string(src), "sha256(") {
		t.Fatal("planner_progress.go does not hash with sha256()")
	}
}
