package hackerone

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// serve points the client at h until the test ends.
func serve(t *testing.T, h http.HandlerFunc) *httptest.Server {
	srv := httptest.NewServer(h)
	base, pace, wait := APIBase, Pace, retryWait
	APIBase, Pace, retryWait = srv.URL, func() {}, time.Millisecond
	t.Cleanup(func() { srv.Close(); APIBase, Pace, retryWait = base, pace, wait })
	return srv
}

func TestScopeRPMStaysUnderTheDocumentedLimit(t *testing.T) {
	for in, want := range map[string]int{"": 40, "0": 40, "abc": 40, "20": 20, "45": 45, "50": 45, "600": 45} {
		t.Setenv("H1_SCOPE_RPM", in)
		if got := ScopeRPM(); got != want {
			t.Errorf("H1_SCOPE_RPM=%q → %d, want %d", in, got, want)
		}
	}
}

// The limiter really spaces requests at the configured rate.
func TestLimiterSpacesRequests(t *testing.T) {
	l := newLimiter(600) // one every 100ms
	start := time.Now()
	for range 4 {
		_ = l.Wait(t.Context())
	}
	if d := time.Since(start); d < 250*time.Millisecond {
		t.Fatalf("4 requests at 600/min took %s, want >= 300ms", d)
	}
}

// A program with more than 100 entries keeps its newest on the last page. Every
// page is read, in and out of scope, and every page waits its turn.
func TestScopeReadsEveryPage(t *testing.T) {
	var srv *httptest.Server
	srv = serve(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Basic dGVzdA==" || r.URL.Path != "/v1/hackers/programs/big/structured_scopes" || r.URL.Query().Get("page[size]") != "100" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.URL.Query().Get("page[number]") == "2" {
			fmt.Fprint(w, `{"data":[{"attributes":{"asset_identifier":"out.example.com","asset_type":"URL","eligible_for_submission":false,"max_severity":"none","instruction":null,"updated_at":"2026-12-02T10:00:00.000Z"}}],"links":{}}`)
			return
		}
		fmt.Fprintf(w, `{"data":[{"attributes":{"asset_identifier":"*.example.com","asset_type":"WILDCARD","eligible_for_submission":true,"eligible_for_bounty":true,"max_severity":"critical","instruction":"Be kind","updated_at":"2025-01-01T00:00:00.000Z"}}],"links":{"next":%q}}`,
			srv.URL+"/v1/hackers/programs/big/structured_scopes?page%5Bsize%5D=100&page%5Bnumber%5D=2")
	})
	paced := 0
	Pace = func() { paced++ }
	got, err := Scope("dGVzdA==", "big")
	want := []Asset{
		{Identifier: "*.example.com", Type: "WILDCARD", InScope: true, Bounty: true, MaxSeverity: "critical", Instruction: "Be kind", UpdatedAt: "2025-01-01T00:00:00.000Z"},
		{Identifier: "out.example.com", Type: "URL", MaxSeverity: "none", UpdatedAt: "2026-12-02T10:00:00.000Z"},
	}
	if err != nil || !slices.Equal(got, want) || paced != 2 {
		t.Fatalf("got %+v, %v after %d paced requests", got, err, paced)
	}
}

// Some programs list several thousand entries: 45 pages are read to the last one.
func TestScopeOfAVeryLargeProgram(t *testing.T) {
	var srv *httptest.Server
	srv = serve(t, func(w http.ResponseWriter, r *http.Request) {
		n, _ := strconv.Atoi(r.URL.Query().Get("page[number]"))
		next := ""
		if n < 44 {
			next = fmt.Sprintf("%s/v1/hackers/programs/huge/structured_scopes?page%%5Bnumber%%5D=%d", srv.URL, n+1)
		}
		fmt.Fprintf(w, `{"data":[{"attributes":{"asset_identifier":"h%d.example.com","eligible_for_submission":true}}],"links":{"next":%q}}`, n, next)
	})
	Pace = func() {}
	got, err := Scope("dGVzdA==", "huge")
	if err != nil || len(got) != 45 || got[44].Identifier != "h44.example.com" {
		t.Fatalf("%d entries, %v", len(got), err)
	}
}

// A page that fails fails the read, and a next link to another host is never
// followed with the credential.
func TestScopeFailsOnBadPage(t *testing.T) {
	var srv *httptest.Server
	next := ""
	srv = serve(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/broken" {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		fmt.Fprintf(w, `{"data":[{"attributes":{"asset_identifier":"a.example.com","eligible_for_submission":true}}],"links":{"next":%q}}`, next)
	})
	for _, next = range []string{srv.URL + "/v1/broken", "https://other.example/v1/x", srv.URL + ".other.example/v1/x", srv.URL + "/v1/hackers/programs/big/structured_scopes"} {
		if got, err := Scope("dGVzdA==", "big"); err == nil || got != nil {
			t.Errorf("next=%s: got %v, %v", next, got, err)
		}
	}
}

// 429 is waited out; other answers say what happened.
func TestScopeAnswers(t *testing.T) {
	calls, answer := 0, func(http.ResponseWriter) {}
	serve(t, func(w http.ResponseWriter, _ *http.Request) { calls++; answer(w) })
	for _, c := range []struct {
		name      string
		answer    func(http.ResponseWriter)
		calls     int
		want      string
		wantError int
	}{
		{"busy once", func(w http.ResponseWriter) {
			if calls == 1 {
				w.Header().Set("Retry-After", "1")
				w.WriteHeader(http.StatusTooManyRequests)
				return
			}
			fmt.Fprint(w, `{"data":[],"links":{}}`)
		}, 2, "", 0},
		{"busy for good", func(w http.ResponseWriter) { w.WriteHeader(http.StatusTooManyRequests) }, 3, "HackerOne answered 429", 429},
		{"not there", func(w http.ResponseWriter) { w.WriteHeader(http.StatusNotFound) }, 1, "HackerOne answered 404", 404},
		{"forbidden", func(w http.ResponseWriter) {
			w.WriteHeader(http.StatusForbidden)
			fmt.Fprint(w, `{"errors":[{"status":403}]}`)
		}, 1, "HackerOne answered 403", 403},
		{"firewall", func(w http.ResponseWriter) { w.WriteHeader(http.StatusForbidden); fmt.Fprint(w, `<html>no</html>`) }, 1, "a firewall page", 0},
		{"something else", func(w http.ResponseWriter) { fmt.Fprint(w, `<html>hello</html>`) }, 1, "usual data", 0},
	} {
		calls, answer = 0, c.answer
		start := time.Now()
		_, err := Scope("dGVzdA==", "acme")
		if calls != c.calls || (err == nil) != (c.want == "") || err != nil && !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v after %d requests", c.name, err, calls)
		}
		if he := new(Error); errors.As(err, &he) != (c.wantError > 0) || c.wantError > 0 && he.Status != c.wantError {
			t.Errorf("%s: status %d, want %d", c.name, he.Status, c.wantError)
		}
		if c.name == "busy once" && time.Since(start) < time.Second {
			t.Error("Retry-After was not waited")
		}
	}
}

func TestPrograms(t *testing.T) {
	var srv *httptest.Server
	srv = serve(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("page[number]") == "2" {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		fmt.Fprintf(w, `{"data":[{"attributes":{"handle":"acme","offers_bounties":true,"submission_state":"open"}},{"attributes":{"handle":"vdp","offers_bounties":false,"submission_state":"paused"}}],"links":{"next":%q}}`, srv.URL+"/v1/hackers/programs?page%5Bnumber%5D=2")
	})
	if got, err := Programs("dGVzdA=="); err == nil || !slices.Equal(got, []Program{{"acme", "open"}, {"vdp", "paused"}}) {
		t.Fatalf("got %v, %v; want the pages before the failure and the failure", got, err)
	}
}
