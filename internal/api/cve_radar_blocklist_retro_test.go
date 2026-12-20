package api

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/h0tak88r/AutoAR/internal/db"
)

// markPoC confirms a CVE via a single stored proof link (as the radar does).
func markPoC(t *testing.T, cve, source, link string) {
	t.Helper()
	if err := db.MarkCVEPoC(cve, 9.8, source, link, time.Now().Unix()); err != nil {
		t.Fatalf("MarkCVEPoC %s: %v", cve, err)
	}
}

func getCVE(t *testing.T, cve string) *db.CVERecord {
	t.Helper()
	rec, err := db.GetCVE(cve)
	if err != nil {
		t.Fatalf("GetCVE %s: %v", cve, err)
	}
	return rec
}

// TestCVERadarBlocklistRetroactive is the headline behaviour: blocking an
// author retroactively un-confirms the CVEs that author alone confirmed, a CVE
// with a second non-blocked proof stays confirmed, blocking a domain filters
// that proof, and unblocking restores everything — all without destroying the
// stored proofs.
func TestCVERadarBlocklistRetroactive(t *testing.T) {
	withTestSQLite(t)
	resetPoCBlocklistCache(t)

	const (
		onlyBlocked = "CVE-2026-3001" // one proof, from the author we block
		mixed       = "CVE-2026-3002" // a blocked proof AND a clean one
		byDomain    = "CVE-2026-3003" // one proof, on the domain we block
		clean       = "CVE-2026-3004" // never touched by the blocklist
	)
	lureLink := "https://github.com/lure-dev/" + onlyBlocked + "-PoC"
	honestLink := "https://github.com/honest-researcher/poc"
	shopLink := "https://shop.exploit-shop.io/item"
	cleanLink := "https://github.com/honest-researcher/real-poc"

	markPoC(t, onlyBlocked, "github", lureLink)
	markPoC(t, mixed, "github", lureLink)
	markPoC(t, mixed, "github", honestLink)
	markPoC(t, byDomain, "github", shopLink) // parsed as a link; host is exploit-shop.io
	markPoC(t, clean, "github", cleanLink)

	// A CVE confirmed by author X shows as confirmed before any block.
	for _, cve := range []string{onlyBlocked, mixed, byDomain, clean} {
		if rec := getCVE(t, cve); !rec.PoCPublished {
			t.Fatalf("%s should be confirmed before blocking", cve)
		}
	}

	// Block the author and the exploit-shop domain.
	for _, in := range []string{"https://github.com/lure-dev", "exploit-shop.io"} {
		if _, added, err := pocBlocklistAdd(in, "", "fake PoC", "tester"); err != nil || !added {
			t.Fatalf("block %s: added=%v err=%v", in, added, err)
		}
	}

	// Stored flag (recompute on add): X's sole-proof CVE is no longer confirmed,
	// the domain-only CVE is no longer confirmed, the mixed CVE stays confirmed,
	// the clean CVE is untouched.
	if rec := getCVE(t, onlyBlocked); rec.PoCPublished {
		t.Error("blocking the author left its sole-proof CVE confirmed")
	}
	if rec := getCVE(t, byDomain); rec.PoCPublished {
		t.Error("blocking the domain left its sole-proof CVE confirmed")
	}
	if rec := getCVE(t, mixed); !rec.PoCPublished {
		t.Error("a CVE with a second non-blocked proof must stay confirmed")
	}
	if rec := getCVE(t, clean); !rec.PoCPublished {
		t.Error("a CVE with no blocked proof must stay confirmed")
	}

	// NON-DESTRUCTIVE: the blocked proofs are still stored on the rows.
	if rec := getCVE(t, onlyBlocked); !strings.Contains(rec.PoCLinks, "lure-dev") {
		t.Errorf("blocked proof was destroyed: %s", rec.PoCLinks)
	}
	if rec := getCVE(t, mixed); !strings.Contains(rec.PoCLinks, "lure-dev") || !strings.Contains(rec.PoCLinks, "honest-researcher") {
		t.Errorf("mixed row lost a stored proof: %s", rec.PoCLinks)
	}

	// Read-time filter: the SERVED record drops the blocked proof and un-confirms
	// a CVE whose proofs were all blocked.
	rec := getCVE(t, onlyBlocked)
	if changed := cveRadarFilterProofs(rec); !changed || rec.PoCPublished || strings.Contains(rec.PoCLinks, "lure-dev") {
		t.Errorf("filter(%s) = %v, served %+v (want dropped + unconfirmed)", onlyBlocked, changed, rec)
	}
	rec = getCVE(t, mixed)
	cveRadarFilterProofs(rec)
	if !rec.PoCPublished || strings.Contains(rec.PoCLinks, "lure-dev") || !strings.Contains(rec.PoCLinks, "honest-researcher") {
		t.Errorf("filter(%s) served %+v (want blocked proof dropped, confirmed kept)", mixed, rec)
	}

	// Unblock the author: the stored flag is restored (recompute on remove) and
	// the proof comes back on serve — nothing had to be re-fetched.
	if removed, err := pocBlocklistRemove("lure-dev", "", "tester"); err != nil || !removed {
		t.Fatalf("unblock lure-dev: removed=%v err=%v", removed, err)
	}
	if rec := getCVE(t, onlyBlocked); !rec.PoCPublished {
		t.Error("unblocking the author did not restore the confirmed flag")
	}
	rec = getCVE(t, onlyBlocked)
	if cveRadarFilterProofs(rec) || !rec.PoCPublished || !strings.Contains(rec.PoCLinks, "lure-dev") {
		t.Errorf("after unblock, serve still hides the proof: %+v", rec)
	}
	// The domain is still blocked, so its CVE stays un-confirmed.
	if rec := getCVE(t, byDomain); rec.PoCPublished {
		t.Error("domain still blocked but its CVE was re-confirmed")
	}
}

// TestCVERadarBlocklistRetroHTTP proves the served /api/cves/:id JSON reflects
// the live blocklist end-to-end.
func TestCVERadarBlocklistRetroHTTP(t *testing.T) {
	withTestSQLite(t)
	resetPoCBlocklistCache(t)
	const cve = "CVE-2026-3100"
	markPoC(t, cve, "github", "https://github.com/lure-dev/"+cve)

	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.Use(func(c *gin.Context) { c.Set("auth_sub", "admin"); c.Set("auth_role", "admin") })
	r.GET("/api/cves/:id", apiGetCVE)
	get := func() *db.CVERecord {
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest("GET", "/api/cves/"+cve, nil))
		if w.Code != 200 {
			t.Fatalf("GET %s: %d %s", cve, w.Code, w.Body.String())
		}
		var out db.CVERecord
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
			t.Fatalf("decode: %v", err)
		}
		return &out
	}
	if !get().PoCPublished {
		t.Fatal("served as not-confirmed before blocking")
	}
	if _, added, err := pocBlocklistAdd("@lure-dev", "author", "fake", "tester"); err != nil || !added {
		t.Fatalf("block: %v %v", added, err)
	}
	served := get()
	if served.PoCPublished {
		t.Error("served as confirmed after the author was blocked")
	}
	if strings.Contains(served.PoCLinks, "lure-dev") {
		t.Errorf("served proof not filtered: %s", served.PoCLinks)
	}
}
