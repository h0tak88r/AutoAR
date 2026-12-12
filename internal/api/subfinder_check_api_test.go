package api

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/h0tak88r/AutoAR/internal/scanner/subdomains"
)

func TestCheckSubfinderKeysMapsEnvsAndStoresTheResult(t *testing.T) {
	withTestSQLite(t)
	var asked map[string]bool
	orig := subfinderCheckAll
	t.Cleanup(func() { subfinderCheckAll = orig })
	subfinderCheckAll = func(_ context.Context, only map[string]bool) ([]subdomains.SourceCheck, error) {
		asked = only
		return []subdomains.SourceCheck{{Source: "bevigil", At: time.Now().UTC().Format(time.RFC3339), Domain: "github.com",
			Keys: []subdomains.KeyCheck{{Key: "…abcd", Status: "valid", Results: 240}}}}, nil
	}
	r := findingsRouter()
	r.POST("/api/settings/subfinder-keys/check", apiCheckSubfinderKeys)
	w, _ := doJSON(r, http.MethodPost, "/api/settings/subfinder-keys/check", `{"envs":["BEVIGIL_API_KEY","SHODAN_API_KEYS"]}`)
	if w.Code != http.StatusOK || !asked["bevigil"] || !asked["shodan"] || len(asked) != 2 {
		t.Fatalf("%d asked=%v body=%s", w.Code, asked, w.Body.String())
	}
	if got := subdomains.LoadSourceChecks()["bevigil"]; len(got.Keys) != 1 || got.Keys[0].Status != "valid" {
		t.Fatalf("stored = %+v", got)
	}
	if w, _ := doJSON(r, http.MethodPost, "/api/settings/subfinder-keys/check", `{"envs":["NOT_A_FIELD"]}`); w.Code != http.StatusBadRequest {
		t.Fatalf("unknown env -> %d", w.Code)
	}
}

// A live check newer than the last scan decides the verdict (the scan's stats
// describe the key stored before); an older check does not.
func TestApplyKeyCheckOverridesOnlyStaleStats(t *testing.T) {
	stat := subdomains.SourceStat{Runs: 232, Errors: 1, At: "2026-12-11T10:33:57Z"}
	chk := subdomains.SourceCheck{At: "2026-12-11T17:30:00Z", Domain: "github.com", Keys: []subdomains.KeyCheck{{Status: "valid", Results: 240}}}

	row := providerHealth{Exists: true, Keys: 1}
	classifyProvider(&row, stat, true)
	if row.Health != "failing" {
		t.Fatalf("precondition: stats alone = %s", row.Health)
	}
	applyKeyCheck(&row, chk, stat, true)
	if row.Health != "working" {
		t.Fatalf("newer valid check -> %s (%s)", row.Health, row.Detail)
	}

	old := providerHealth{Exists: true, Keys: 1}
	classifyProvider(&old, stat, true)
	chk.At = "2026-12-11T09:00:00Z"
	applyKeyCheck(&old, chk, stat, true)
	if old.Health != "failing" {
		t.Fatalf("older check must not override a newer scan -> %s", old.Health)
	}

	rej := providerHealth{Exists: true, Keys: 1}
	applyKeyCheck(&rej, subdomains.SourceCheck{At: "2026-12-11T18:00:00Z", Keys: []subdomains.KeyCheck{{Status: "rejected", Detail: "unexpected status code 401"}}}, stat, true)
	if rej.Health != "failing" || rej.Detail == "" {
		t.Fatalf("rejected -> %+v", rej)
	}
}
