package api

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/h0tak88r/AutoAR/internal/scanner/subdomains"
)

func TestCheckSubfinderKeysMapsEnvsAndStoresTheResult(t *testing.T) {
	withTestDB(t)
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

// The panel shows the verdict on the keys that are in use now, and counts them as a scan does.
func TestProviderHealthOfTheKeysInUse(t *testing.T) {
	withTestDB(t)
	for env := range subdomains.ProviderMap() {
		t.Setenv(env, "")
	}
	t.Setenv("SHODAN_API_KEY", "")
	t.Setenv("SHODAN_API_KEYS", "sh-old-1111")
	t.Setenv("FOFA_EMAIL", "me@example.com") // half a pair
	at := time.Now().UTC().Format(time.RFC3339)
	// As v7.8.0 stored it: every error was "rejected".
	subdomains.SaveSourceChecks([]subdomains.SourceCheck{
		{Source: "shodan", At: at, Keys: []subdomains.KeyCheck{{Key: "…1111", Status: "rejected", Detail: "unexpected status code 502 received from https://api.shodan.io/x"}}},
	})
	r := findingsRouter()
	r.GET("/health", apiProviderHealth)
	health := func(source string) (keys int, health, why string) {
		t.Helper()
		w, _ := doJSON(r, http.MethodGet, "/health", "")
		var out struct{ Providers []providerHealth }
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || w.Code != http.StatusOK {
			t.Fatalf("%d %s", w.Code, w.Body)
		}
		for _, p := range out.Providers {
			if p.Source == source {
				return p.Keys, p.Health, p.Why
			}
		}
		t.Fatalf("no %s", source)
		return
	}
	if keys, h, why := health("shodan"); keys != 1 || h != "down" || !strings.Contains(why, "the key is not the reason") {
		t.Fatalf("shodan = %d, %s, %q", keys, h, why)
	}
	// Stored again with every check of another source, the words are not wrapped once more.
	// A check that was cut off keeps what was known about the keys it did not get to.
	subdomains.SaveSourceChecks([]subdomains.SourceCheck{
		{Source: "chaos", Sorted: true, At: at, Keys: []subdomains.KeyCheck{{Key: "…aaaa", Status: "valid"}, {Key: "…bbbb", Status: "limited"}}}})
	subdomains.SaveSourceChecks([]subdomains.SourceCheck{
		{Source: "chaos", Sorted: true, Cut: true, At: at, Keys: []subdomains.KeyCheck{{Key: "…aaaa", Status: "rejected"}}},
		{Source: "shodan", Sorted: true, Cut: true, At: at}})
	if _, _, why := health("shodan"); strings.Count(why, "the key is not the reason") != 1 {
		t.Fatalf("shodan after other checks: %q", why)
	}
	if c := subdomains.LoadSourceChecks()["chaos"]; c.Cut || len(c.Keys) != 2 || c.Keys[0].Status != "rejected" || c.Keys[1].Status != "limited" {
		t.Fatalf("chaos after a check that was cut off: %+v", c)
	}
	if keys, h, _ := health("fofa"); keys != 0 || h != "unconfigured" {
		t.Fatalf("half a pair = %d, %s", keys, h)
	}
	t.Setenv("SHODAN_API_KEYS", "sh-new-2222")
	if keys, h, why := health("shodan"); keys != 1 || h != "unknown" || why != "" {
		t.Fatalf("after a new key = %d, %s, %q", keys, h, why)
	}
}

// The live check decides the verdict: the scans' stats describe the key stored before, and
// do not say why a source failed. A later scan that got something outranks it, and so does
// a week.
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

	refused := []subdomains.KeyCheck{{Key: "…1111", Status: "down", Detail: "no answer"}, {Key: "…2222", Status: "rejected", Detail: "401"}}
	for _, c := range []struct {
		ago    time.Duration
		later  int // subdomains the scan after it got
		health string
	}{{time.Hour, 0, "refused"}, {time.Hour, 5, "working"}, {8 * 24 * time.Hour, 0, "failing"}} {
		at := time.Now().UTC()
		stat := subdomains.SourceStat{Runs: 9, Errors: 1, Results: c.later, ResultsTotal: c.later, At: at.Format(time.RFC3339)}
		row := providerHealth{Exists: true, Keys: 2}
		classifyProvider(&row, stat, true)
		applyKeyCheck(&row, subdomains.SourceCheck{At: at.Add(-c.ago).Format(time.RFC3339), Keys: refused}, stat, true)
		if row.Health != c.health || (row.Why == "Key …2222: 401") != (c.health == "refused") {
			t.Errorf("check %v ago, scan got %d -> %s, %q", c.ago, c.later, row.Health, row.Why)
		}
	}

	// A later scan decides over a check that found nothing wrong, and over an outage that a
	// scan has seen the end of, also when the last one got nothing.
	at := time.Now().UTC()
	before, after := at.Add(-2*time.Hour).Format(time.RFC3339), at.Add(-time.Hour).Format(time.RFC3339)
	for _, c := range []struct {
		check  string
		stat   subdomains.SourceStat
		health string
	}{
		{"valid", subdomains.SourceStat{Errors: 1, Requests: 1}, "failing"},
		{"no_results", subdomains.SourceStat{Skipped: true}, "skipped"},
		{"down", subdomains.SourceStat{Requests: 1, ResultsTotal: 40}, "working"},
		{"down", subdomains.SourceStat{Errors: 1, Requests: 1, ResultsTotal: 40, WorkedAt: after}, "working"},
		{"down", subdomains.SourceStat{Errors: 1, Requests: 1, ResultsTotal: 40}, "down"},
	} {
		c.stat.Runs, c.stat.At = 3, at.Format(time.RFC3339)
		row := providerHealth{Exists: true, Keys: 1}
		classifyProvider(&row, c.stat, true)
		applyKeyCheck(&row, subdomains.SourceCheck{At: before, Keys: []subdomains.KeyCheck{{Status: c.check, Detail: "x"}}}, c.stat, true)
		if row.Health != c.health {
			t.Errorf("%s, then %+v -> %s, want %s", c.check, c.stat, row.Health, c.health)
		}
	}

	rej := providerHealth{Exists: true, Keys: 1}
	applyKeyCheck(&rej, subdomains.SourceCheck{At: "2026-12-11T18:00:00Z", Keys: []subdomains.KeyCheck{{Status: "rejected", Detail: "unexpected status code 401"}}}, stat, true)
	if rej.Health != "refused" || rej.Why != "unexpected status code 401" || !strings.Contains(rej.Detail, rej.Why) {
		t.Fatalf("rejected -> %+v", rej)
	}
}
