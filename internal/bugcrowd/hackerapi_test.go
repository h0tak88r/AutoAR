package bugcrowd

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// fakeAPIToken builds a token-shaped value at runtime (no literal secret).
func fakeAPIToken(seed string) string {
	return strings.Repeat(seed, 12) + ":" + strings.Repeat(seed+"x", 16)
}

func withAPIBases(t *testing.T, bases ...string) {
	t.Helper()
	ob, op, oc := APIBases, APIPace, APIRetryCap
	APIBases, APIPace, APIRetryCap = bases, 0, 5*time.Second
	t.Cleanup(func() { APIBases, APIPace, APIRetryCap = ob, op, oc })
}

func writeAPIError(w http.ResponseWriter, status int, code string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"errors": []map[string]string{{"status": strconv.Itoa(status), "code": code, "detail": code}}})
}

func TestIsAPIToken(t *testing.T) {
	tok := fakeAPIToken("q")
	for in, want := range map[string]bool{
		tok:                        true,
		"Token " + tok:             true,
		"  token " + tok + "  ":    true,
		"":                         false,
		"abcdef0123456789abcdef":   false, // a bare session cookie value
		"_bugcrowd_session=abc123": false,
		"Token short:x":            false,
	} {
		if got := IsAPIToken(in); got != want {
			t.Errorf("IsAPIToken(%q) = %v, want %v", in, got, want)
		}
	}
}

// A token made on the EU platform is refused by the US API: the client moves
// on, remembers the base that worked, and pages through every engagement.
func TestListEngagementsFindsTheBaseAndPages(t *testing.T) {
	tok := fakeAPIToken("e")
	var short map[string]any // instead of the second page
	var usHits atomic.Int32
	us := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		usHits.Add(1)
		writeAPIError(w, 401, "invalid_token")
	}))
	defer us.Close()
	eu := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("Authorization"); got != "Token "+tok {
			writeAPIError(w, 401, "invalid_token")
			return
		}
		if r.URL.Path != "/v1/engagements" || r.URL.Query().Get("limit") != "100" {
			writeAPIError(w, 400, "bad_request")
			return
		}
		offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
		eng := func(code, kind string) map[string]any {
			return map[string]any{"id": "id-" + code, "type": "engagement", "attributes": map[string]any{
				"code": code, "name": strings.ToUpper(code), "state": "in_progress", "engagement_type": kind}}
		}
		page := map[string]any{"data": []any{eng("alpha", "Bug Bounty"), eng("beta", "Vulnerability Disclosure")},
			"pagination": map[string]any{"offset": 0, "limit": 100, "total_count": 3, "has_more": true}}
		if offset > 0 {
			page = map[string]any{"data": []any{eng("gamma", "Bug Bounty")},
				"pagination": map[string]any{"offset": offset, "limit": 100, "total_count": 3, "has_more": false}}
		}
		if offset > 0 && short != nil {
			page = short
		}
		_ = json.NewEncoder(w).Encode(page)
	}))
	defer eu.Close()
	withAPIBases(t, us.URL, eu.URL)

	engs, err := ListEngagements("Token " + tok)
	if err != nil || len(engs) != 3 {
		t.Fatalf("engagements = %+v, %v", engs, err)
	}
	if e := engs[0]; e.Code != "alpha" || e.ID != "id-alpha" || !e.OffersBounty || e.BriefURL != "https://bugcrowd.com/engagements/alpha" {
		t.Fatalf("first = %+v", e)
	}
	if engs[1].OffersBounty {
		t.Fatalf("a disclosure program counted as a bounty: %+v", engs[1])
	}
	if _, err := ListEngagements(tok); err != nil {
		t.Fatal(err)
	}
	if n := usHits.Load(); n != 1 {
		t.Fatalf("US API asked %d times, want once (the EU base is remembered)", n)
	}
	for _, short = range []map[string]any{{"message": "hello"}, {"data": []any{}, "pagination": map[string]any{"has_more": true}}} {
		if engs, err := ListEngagements(tok); err == nil || len(engs) != 2 {
			t.Errorf("a list that ends with %v: %+v, %v; want the page before it and an error", short, engs, err)
		}
	}
}

func TestCheckAPITokenExplainsRefusals(t *testing.T) {
	cases := map[string]struct {
		status   int
		code     string
		want     string
		contains string
	}{
		"scope":   {403, "insufficient_scope", "invalid", "Read engagement list"},
		"revoked": {401, "token_revoked", "invalid", "revoked"},
		"limited": {429, "", "blocked", "rate limit"},
		"server":  {500, "internal_server_error", "error", "internal_server_error"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if c.status == 429 {
					w.Header().Set("Retry-After", "3600")
					w.WriteHeader(429)
					return
				}
				writeAPIError(w, c.status, c.code)
			}))
			defer srv.Close()
			withAPIBases(t, srv.URL)
			st, d := CheckAPIToken(fakeAPIToken("check" + name))
			if st != c.want || !strings.Contains(d, c.contains) {
				t.Fatalf("CheckAPIToken = %q %q, want %q containing %q", st, d, c.want, c.contains)
			}
		})
	}

	ok := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"data": []any{}, "pagination": map[string]any{"total_count": 7}})
	}))
	defer ok.Close()
	withAPIBases(t, ok.URL)
	if st, d := CheckAPIToken(fakeAPIToken("valid")); st != "valid" || !strings.Contains(d, "7 engagement") {
		t.Fatalf("CheckAPIToken = %q %q", st, d)
	}
}

func TestAPIRetriesAfterRateLimit(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hits.Add(1) == 1 {
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(429)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"data": []any{}, "pagination": map[string]any{"has_more": false}})
	}))
	defer srv.Close()
	withAPIBases(t, srv.URL)
	if _, err := ListEngagements(fakeAPIToken("retry")); err != nil || hits.Load() != 2 {
		t.Fatalf("err %v after %d requests", err, hits.Load())
	}
}

func TestEngagementScope(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/engagements/id-1/scope":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"engagement_id": "id-1", "vrt_version": "1.14", "last_updated_at": "2026-12-01T00:00:00Z",
				"in_scope": []any{
					map[string]any{"type": "website", "value": "*.example.com", "description": "main", "target_group_name": "Core",
						"categories": []string{"web"}, "reward_range": map[string]any{
							"p1": map[string]any{"min_cents": 200000, "max_cents": 500000},
							"p4": map[string]any{"min_cents": 10000, "max_cents": 20000}}},
					map[string]any{"type": "api", "value": nil},
				},
				"out_of_scope":   []any{map[string]any{"type": "website", "value": "blog.example.com", "reason": "third party"}},
				"vrt_exclusions": []any{},
			})
		case "/v1/engagements/id-2/scope":
			writeAPIError(w, 404, "scope_not_published")
		default:
			writeAPIError(w, 404, "not_found")
		}
	}))
	defer srv.Close()
	withAPIBases(t, srv.URL)
	tok := fakeAPIToken("scopes")

	s, err := EngagementScope(tok, "id-1")
	if err != nil || !s.Published || len(s.InScope) != 2 || len(s.OutOfScope) != 1 {
		t.Fatalf("scope = %+v, %v", s, err)
	}
	if t0 := s.InScope[0]; t0.Value != "*.example.com" || t0.Group != "Core" || t0.RewardMaxCents != 500000 || t0.RewardMinCents != 10000 {
		t.Fatalf("target = %+v", t0)
	}
	if s.OutOfScope[0].Description != "third party" {
		t.Fatalf("out of scope = %+v", s.OutOfScope[0])
	}
	if s, err := EngagementScope(tok, "id-2"); err != nil || s.Published {
		t.Fatalf("unpublished scope = %+v, %v", s, err)
	}
	if _, err := EngagementScope(tok, "id-3"); err == nil {
		t.Fatal("a missing engagement returned no error")
	}
}

func TestEngagementBrief(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/engagements/id-1/brief":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"engagement_id": "id-1", "version_id": "v-1", "name": "Acme", "description": " Test our shop. ",
				"targets_overview": "The shop only.", "additional_information": nil, "safe_harbor_status": "full",
				"disclosure": map[string]any{"coordinated_disclosure": false}, "resources": []any{},
			})
		case "/v1/engagements/id-2/brief":
			writeAPIError(w, 404, "brief_not_published")
		case "/v1/engagements/id-4/brief":
			_ = json.NewEncoder(w).Encode(map[string]any{"engagement_id": "id-4", "safe_harbor_status": "full"})
		default:
			writeAPIError(w, 404, "not_found")
		}
	}))
	defer srv.Close()
	withAPIBases(t, srv.URL)
	tok := fakeAPIToken("briefs")

	want := "Test our shop.\n\n## Targets\n\nThe shop only.\n\nSafe harbor: full\n\nCoordinated disclosure: no"
	if got, err := EngagementBrief(tok, "id-1"); err != nil || got != want {
		t.Fatalf("brief = %q, %v; want %q", got, err, want)
	}
	for _, id := range []string{"id-2", "id-4"} { // not published; no text in it
		if got, err := EngagementBrief(tok, id); err != nil || got != "" {
			t.Fatalf("%s = %q, %v", id, got, err)
		}
	}
	if _, err := EngagementBrief(tok, "id-3"); err == nil {
		t.Fatal("a missing engagement returned no error")
	}
}

func TestListSubmissions(t *testing.T) {
	tok := fakeAPIToken("subs")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/submissions" || r.Header.Get("Authorization") != "Token "+tok {
			writeAPIError(w, 401, "invalid_token")
			return
		}
		offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
		page := map[string]any{"data": []any{
			map[string]any{"id": "s-1", "engagement_id": "e-1", "title": "IDOR on example.com", "state": "triaged",
				"severity": "p2_high", "needs_action": true, "last_activity_at": "2026-12-01T10:00:00Z"},
		}, "pagination": map[string]any{"offset": 0, "limit": 100, "total_count": 2, "has_more": true}}
		if offset > 0 {
			page = map[string]any{"data": []any{
				map[string]any{"id": "s-2", "attributes": map[string]any{"title": "Draft", "state": "new", "draft": true}},
				map[string]any{"id": "s-3", "attributes": map[string]any{"title": "XSS", "state": "resolved", "engagement_id": "e-2"}},
			}, "pagination": map[string]any{"has_more": false}}
		}
		_ = json.NewEncoder(w).Encode(page)
	}))
	defer srv.Close()
	withAPIBases(t, srv.URL)
	subs, err := ListSubmissions(tok)
	if err != nil || len(subs) != 2 {
		t.Fatalf("submissions = %+v, %v (drafts left out)", subs, err)
	}
	s := subs[0]
	if s.ID != "s-1" || s.EngagementID != "e-1" || s.State != "triaged" || s.Severity != "p2_high" || !s.NeedsAction ||
		s.LastActivityAt.IsZero() || s.URL != "https://bugcrowd.com/submissions/s-1" {
		t.Fatalf("first = %+v", s)
	}
	if subs[1].ID != "s-3" || subs[1].EngagementID != "e-2" || subs[1].State != "resolved" {
		t.Fatalf("second = %+v", subs[1])
	}
}
