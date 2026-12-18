package scope

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	bcapi "github.com/h0tak88r/AutoAR/internal/bugcrowd"
)

// With a Hacker API token, Bugcrowd scope comes from the API in bbscope's
// shape: brief URL as Url, paused (REDACTED) and empty targets left out,
// demo and target-less engagements skipped, categories and BBPOnly applied.
func TestFetchScopeBugcrowdAPI(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		eng := func(id, code, kind string, demo bool) map[string]any {
			return map[string]any{"id": id, "type": "engagement", "attributes": map[string]any{
				"code": code, "name": code, "state": "in_progress", "engagement_type": kind, "is_demo": demo}}
		}
		target := func(typ, value string) map[string]any { return map[string]any{"type": typ, "value": value} }
		switch r.URL.Path {
		case "/v1/engagements":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": []any{
				eng("e1", "acme", "Bug Bounty", false), eng("e2", "acme-vdp", "Vulnerability Disclosure", false),
				eng("e3", "demo", "Bug Bounty", true), eng("e4", "empty", "Bug Bounty", false),
			}, "pagination": map[string]any{"has_more": false}})
		case "/v1/engagements/e1/scope":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"in_scope":     []any{target("website", "*.example.com"), target("api", "api.example.com"), target("android", "com.example.app"), target("website", "REDACTED")},
				"out_of_scope": []any{map[string]any{"type": "website", "value": "blog.example.com", "reason": "hosted"}},
			})
		case "/v1/engagements/e2/scope":
			_ = json.NewEncoder(w).Encode(map[string]any{"in_scope": []any{target("website", "vdp.example.com")}})
		case "/v1/engagements/e4/scope":
			w.WriteHeader(404)
			_, _ = w.Write([]byte(`{"errors":[{"status":"404","code":"scope_not_published","detail":"x"}]}`))
		default:
			t.Errorf("unexpected request %s", r.URL.Path)
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	ob, op := bcapi.APIBases, bcapi.APIPace
	bcapi.APIBases, bcapi.APIPace = []string{srv.URL}, 0
	t.Cleanup(func() { bcapi.APIBases, bcapi.APIPace = ob, op })
	tok := strings.Repeat("f", 12) + ":" + strings.Repeat("g", 24)

	all, err := FetchScope(Options{Platform: PlatformBugcrowd, Token: tok, Categories: "all", IncludeOOS: true})
	if err != nil || len(all) != 2 {
		t.Fatalf("programs = %+v, %v", all, err)
	}
	acme := all[0]
	if acme.Url != "https://bugcrowd.com/engagements/acme" || len(acme.InScope) != 3 || len(acme.OutOfScope) != 1 {
		t.Fatalf("acme = %+v", acme)
	}
	if acme.InScope[0].Target != "*.example.com" || acme.InScope[0].Category != "website" || acme.OutOfScope[0].Description != "hosted" {
		t.Fatalf("acme scope = %+v", acme)
	}

	urls, err := FetchScope(Options{Platform: PlatformBugcrowd, Token: "Token " + tok, Categories: "url", BBPOnly: true})
	if err != nil || len(urls) != 1 || len(urls[0].InScope) != 1 || urls[0].InScope[0].Target != "*.example.com" || len(urls[0].OutOfScope) != 0 {
		t.Fatalf("bounty url-only = %+v, %v", urls, err)
	}
}
