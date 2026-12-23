package intigriti

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/tidwall/gjson"
)

type rewrite struct{ to *url.URL }

func (rw rewrite) RoundTrip(r *http.Request) (*http.Response, error) {
	r2 := r.Clone(r.Context())
	r2.URL.Scheme, r2.URL.Host = "http", rw.to.Host
	return http.DefaultTransport.RoundTrip(r2)
}

// fakeIntigriti serves the researcher API: a paginated program list and one
// scope document per program.
func fakeIntigriti(t *testing.T, wantToken string) {
	t.Helper()
	auth := func(w http.ResponseWriter, r *http.Request) bool {
		if r.Header.Get("Authorization") != "Bearer "+wantToken {
			w.WriteHeader(401)
			return false
		}
		return true
	}
	mux := http.NewServeMux()
	// Exact path: the program list.
	mux.HandleFunc("/external/researcher/v1/programs", func(w http.ResponseWriter, r *http.Request) {
		if !auth(w, r) {
			return
		}
		if r.URL.Query().Get("statusId") != "" { // reject the stale bbscope filter
			w.WriteHeader(400)
			return
		}
		fmt.Fprint(w, `{"maxCount":2,"records":[
			{"id":"salto","maxBounty":{"value":0},"confidentialityLevel":{"id":4},"webLinks":{"detail":"https://app.intigriti.com/programs/saltosystems/saltovulnerabilitydisclosure/detail"}},
			{"id":"fortnox","maxBounty":{"value":5000},"confidentialityLevel":{"id":4},"webLinks":{"detail":"/programs/fortnox/fortnox/detail"}}
		]}`)
	})
	// Subtree: one scope document per program id.
	mux.HandleFunc("/external/researcher/v1/programs/", func(w http.ResponseWriter, r *http.Request) {
		if !auth(w, r) {
			return
		}
		id := strings.TrimPrefix(r.URL.Path, "/external/researcher/v1/programs/")
		fmt.Fprintf(w, `{"domains":{"content":[
			{"endpoint":"*.%s.com","type":{"id":7,"value":"Wildcard"},"tier":{"id":2},"description":"main"},
			{"endpoint":"oos.%s.com","type":{"id":1,"value":"Url"},"tier":{"id":5},"description":"out"}
		]}}`, id, id)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	u, _ := url.Parse(srv.URL)
	oB, oT := APIBase, Transport
	APIBase, Transport = srv.URL, rewrite{u}
	t.Cleanup(func() { APIBase, Transport = oB, oT })
}

func TestIntigritiPrograms(t *testing.T) {
	fakeIntigriti(t, "tok-abc")
	progs, err := Programs("tok-abc")
	if err != nil {
		t.Fatal(err)
	}
	if len(progs) != 2 {
		t.Fatalf("want 2 programs, got %d", len(progs))
	}
	byURL := map[string]bool{}
	for _, p := range progs {
		byURL[p.Url] = true
		if len(p.InScope) != 1 || len(p.OutOfScope) != 1 {
			t.Fatalf("%s scope: in=%d out=%d", p.Url, len(p.InScope), len(p.OutOfScope))
		}
		if p.InScope[0].Category != "Wildcard" {
			t.Errorf("category: %q", p.InScope[0].Category)
		}
	}
	// A VDP (maxBounty 0) and a full URL, and a path-form link, both resolve.
	if !byURL["https://app.intigriti.com/programs/saltosystems/saltovulnerabilitydisclosure/detail"] {
		t.Errorf("VDP program URL missing: %v", byURL)
	}
	if !byURL["https://app.intigriti.com/researcher/programs/fortnox/fortnox/detail"] {
		t.Errorf("path-form program URL missing: %v", byURL)
	}
}

func TestListEndsEarly(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("offset") != "0" {
			fmt.Fprint(w, `{"maxCount":2,"records":[]}`)
			return
		}
		fmt.Fprint(w, `{"maxCount":2,"records":[{"id":"a","webLinks":{"detail":"/programs/acme/a/detail"}}]}`)
	}))
	defer srv.Close()
	old := APIBase
	APIBase = srv.URL
	defer func() { APIBase = old }()
	if list, err := List("token"); err == nil || len(list) != 1 {
		t.Fatalf("list = %+v, %v; want the page before it and an error", list, err)
	}
}

func TestIntigritiStatus(t *testing.T) {
	for rec, want := range map[string]string{
		`{"status":{"id":3,"value":"Open"}}`: "active", `{"status":{"id":4,"value":"Suspended"}}`: "paused",
		`{"status":{"value":"Closed"}}`: "closed", `{"statusId":3}`: "active", `{}`: "active",
	} {
		if got := Status(gjson.Parse(rec)); got != want {
			t.Errorf("%s = %q, want %q", rec, got, want)
		}
	}
}

func TestIntigritiBadToken(t *testing.T) {
	fakeIntigriti(t, "good")
	if _, err := Programs("bad"); err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatalf("want 401 error, got %v", err)
	}
	if _, err := Programs(""); err == nil {
		t.Fatal("empty token should error")
	}
}

// Intigriti gives the page of a program in several forms. Each has to lead to the
// program: the last part of a login link is the same for all of them.
func TestProgramURL(t *testing.T) {
	const page = "https://app.intigriti.com/researcher/programs/acme/acmeprogram/detail"
	for link, want := range map[string]string{
		"/programs/acme/acmeprogram/detail":                                                             page,
		"https://app.intigriti.com/auth/dashboard?redirect=/programs/acme/acmeprogram/detail":           page,
		"https://app.intigriti.com/auth/dashboard?redirect=%2Fprograms%2Facme%2Facmeprogram%2Fdetail":   page,
		"https://app.intigriti.com/auth/dashboard?x=1&redirect=/programs/acme/acmeprogram/detail?tab=1": page,
		"/auth/dashboard?redirect=/programs/acme/acmeprogram/detail":                                    page,
		"https://app.intigriti.com/programs/acme/acmeprogram/detail":                                    "https://app.intigriti.com/programs/acme/acmeprogram/detail",
		"https://app.intigriti.com/auth/dashboard":                                                      "",
		"": "",
	} {
		rec := gjson.Parse(`{"webLinks":{"detail":"` + link + `"}}`)
		if got := programURL(rec); got != want {
			t.Errorf("%s: %q, want %q", link, got, want)
		}
	}
}

// A program whose link cannot be read makes the list incomplete, so the sync removes nothing.
func TestListReportsUnknownLinks(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `{"maxCount":2,"records":[
			{"id":"a","webLinks":{"detail":"https://app.intigriti.com/auth/dashboard?redirect=/programs/acme/a/detail"}},
			{"id":"b","webLinks":{"detail":"https://app.intigriti.com/auth/dashboard"}}]}`)
	}))
	t.Cleanup(srv.Close)
	u, _ := url.Parse(srv.URL)
	oB, oT := APIBase, Transport
	APIBase, Transport = srv.URL, rewrite{u}
	t.Cleanup(func() { APIBase, Transport = oB, oT })
	list, err := List("tok")
	if err == nil || len(list) != 1 || list[0].ID != "a" {
		t.Fatalf("got %v, %v; want program a and an error", list, err)
	}
}
