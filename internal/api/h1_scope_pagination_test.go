package api

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestH1ScopeSummaryReadsEveryPage: a program with more than 100 scopes keeps
// its newest assets on page 2; they must be in the summary, and the newest
// one must be LatestTarget.
func TestH1ScopeSummaryReadsEveryPage(t *testing.T) {
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Basic dGVzdA==" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		scope := func(id int, asset, at string, ok bool) string {
			return fmt.Sprintf(`{"id":"%d","attributes":{"asset_identifier":%q,"asset_type":"URL","eligible_for_submission":%t,"created_at":%q,"updated_at":%q}}`, id, asset, ok, at, at)
		}
		if r.URL.Query().Get("page[number]") == "2" {
			fmt.Fprintf(w, `{"data":[%s,%s],"links":{}}`,
				scope(201, "livedraw.example.com", "2026-12-01T10:00:00.000Z", true),
				scope(202, "oos.example.com", "2026-12-02T10:00:00.000Z", false))
			return
		}
		fmt.Fprintf(w, `{"data":[%s,%s],"links":{"next":%q}}`,
			scope(1, "old.example.com", "2025-01-01T00:00:00.000Z", true),
			scope(2, "older.example.com", "2024-01-01T00:00:00.000Z", true),
			srv.URL+"/v1/hackers/programs/big/structured_scopes?page%5Bsize%5D=100&page%5Bnumber%5D=2")
	}))
	defer srv.Close()
	orig := h1APIBase
	h1APIBase = srv.URL
	defer func() { h1APIBase = orig }()

	sum, ok := fetchH1ScopeSummary("big", "dGVzdA==")
	if !ok {
		t.Fatal("fetch failed")
	}
	if sum.ScopeTargets != 3 || len(sum.Assets) != 3 {
		t.Fatalf("targets=%d assets=%v, want the 3 eligible assets of both pages", sum.ScopeTargets, sum.Assets)
	}
	if sum.LatestTarget != "livedraw.example.com" || !strings.HasPrefix(sum.LatestTargetUpdatedAt, "2026-12-01") {
		t.Fatalf("latest = %q @ %q, want the page-2 asset", sum.LatestTarget, sum.LatestTargetUpdatedAt)
	}
}

// TestH1ScopeSummaryFailsOnBadPage: a page that errors fails the fetch, and a
// next link to another host is never followed with the credential.
func TestH1ScopeSummaryFailsOnBadPage(t *testing.T) {
	for _, next := range []string{"SELF/v1/broken", "https://evil.example/v1/x"} {
		var srv *httptest.Server
		srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/v1/broken" {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			fmt.Fprintf(w, `{"data":[{"attributes":{"asset_identifier":"a.example.com","eligible_for_submission":true}}],"links":{"next":%q}}`,
				strings.Replace(next, "SELF", srv.URL, 1))
		}))
		orig := h1APIBase
		h1APIBase = srv.URL
		if _, ok := fetchH1ScopeSummary("big", "dGVzdA=="); ok {
			t.Errorf("next=%s: want !ok", next)
		}
		h1APIBase = orig
		srv.Close()
	}
}
