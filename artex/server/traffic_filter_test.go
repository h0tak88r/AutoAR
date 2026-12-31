package server

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

// A filter the caller typed is either applied or refused. Dropping an
// unrecognized token silently returned the unfiltered list, and the caller read it
// as the filtered one: "no 5xx here" from a list that was never filtered by status.
func TestParseTrafficPageQueryRefusesAFilterItCannotApply(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		q    url.Values
		want string
	}{
		{"status word", url.Values{"status": {"abc"}}, "status must be"},
		{"status out of range", url.Values{"status": {"9999"}}, "status must be"},
		{"rewritten word", url.Values{"rewritten": {"sometimes"}}, "rewritten must be"},
		{"sort column", url.Values{"sort": {"host"}}, "sort must be"},
		{"order direction", url.Values{"order": {"sideways"}}, "order must be"},
		{"resp_min negative", url.Values{"resp_min": {"-5"}}, "resp_min must be"},
		{"resp_max word", url.Values{"resp_max": {"big"}}, "resp_max must be"},
		{"task id not a number", url.Values{"task_id": {"12;13"}}, "task_id must be"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if _, err := parseTrafficPageQuery(c.q); err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("parseTrafficPageQuery(%v) = %v, want an error naming %q", c.q, err, c.want)
			}
		})
	}
}

// The filters it does accept are carried through unchanged, and an empty query is
// no filter at all rather than a refused one.
func TestParseTrafficPageQueryCarriesTheFiltersItAccepts(t *testing.T) {
	t.Parallel()
	pq, err := parseTrafficPageQuery(url.Values{
		"status":    {"4xx"},
		"rewritten": {"original"},
		"sort":      {"status"},
		"order":     {"asc"},
		"resp_min":  {"10"},
		"resp_max":  {"2048"},
		"task_id":   {"42"},
		"host":      {"a.example"},
	})
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if pq.Status != "4xx" || pq.Rewritten != "original" || pq.Sort != "status" || pq.Order != "asc" {
		t.Fatalf("tokens = %+v", pq)
	}
	if pq.RespMin != 10 || pq.RespMax != 2048 || pq.TaskID != "42" || pq.Host != "a.example" {
		t.Fatalf("values = %+v", pq)
	}
	if pq, err := parseTrafficPageQuery(url.Values{"status": {"404"}}); err != nil || pq.Status != "404" {
		t.Fatalf("exact status = %+v, %v", pq, err)
	}
	empty, err := parseTrafficPageQuery(url.Values{})
	if err != nil {
		t.Fatalf("empty query: %v", err)
	}
	if empty.Status != "" || empty.Rewritten != "" || empty.Sort != "" || empty.TaskID != "" {
		t.Fatalf("empty query carried a filter: %+v", empty)
	}
	if empty.RespMin != -1 || empty.RespMax != -1 {
		t.Fatalf("empty query bounds = %d..%d, want unset", empty.RespMin, empty.RespMax)
	}
}

// The list and the HAR export answer a filter they cannot apply with a 400 and the
// reason, instead of the unfiltered page under the caller's filter.
func TestTrafficEndpointsRefuseAnUnusableFilter(t *testing.T) {
	_, request := ingestServer(t)
	for _, path := range []string{
		"/api/traffic?status=abc",
		"/api/traffic?sort=host",
		"/api/traffic?page=one",
		"/api/traffic/export/har?status=abc",
	} {
		w := request(http.MethodGet, path, "")
		if w.Code != http.StatusBadRequest {
			t.Fatalf("%s = %d, want %d: %s", path, w.Code, http.StatusBadRequest, w.Body)
		}
		if !strings.Contains(w.Body.String(), "must be") {
			t.Fatalf("%s body = %s, want the reason", path, w.Body)
		}
	}
	for _, path := range []string{"/api/traffic?status=200", "/api/traffic?status=4xx&sort=status&order=asc"} {
		if w := request(http.MethodGet, path, ""); w.Code != http.StatusOK {
			t.Fatalf("%s = %d, want %d: %s", path, w.Code, http.StatusOK, w.Body)
		}
	}
}

// The page and size a client asks for are what the list is cut by, so the
// response has to report the ones actually used: a page echoed as -1 or a size
// echoed as 0 while the store served the first 100 rows made the pagination
// metadata disagree with the rows. A page whose offset overflows wrapped
// negative, and SQLite reads a negative OFFSET as zero: page 3 became page 1
// with 200 OK.
func TestTrafficPagingRefusesAPageItCannotReach(t *testing.T) {
	_, request := ingestServer(t)

	w := request(http.MethodGet, "/api/traffic", "")
	if w.Code != http.StatusOK {
		t.Fatalf("GET /api/traffic = %d, want %d: %s", w.Code, http.StatusOK, w.Body)
	}
	var first struct {
		Page int `json:"page"`
		Size int `json:"size"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &first); err != nil {
		t.Fatalf("decode GET /api/traffic: %v (%s)", err, w.Body)
	}
	if first.Page != 0 || first.Size != 100 {
		t.Fatalf("GET /api/traffic reported page=%d size=%d, want page=0 size=100", first.Page, first.Size)
	}

	for _, path := range []string{
		"/api/traffic?size=0",
		"/api/traffic?size=501",
		"/api/traffic?page=9223372036854775807",
	} {
		w := request(http.MethodGet, path, "")
		if w.Code != http.StatusBadRequest {
			t.Fatalf("%s = %d, want %d: %s", path, w.Code, http.StatusBadRequest, w.Body)
		}
		if body := w.Body.String(); !strings.Contains(body, "must be") && !strings.Contains(body, "out of range") {
			t.Fatalf("%s body = %s, want the reason", path, body)
		}
	}

	if w := request(http.MethodGet, "/api/traffic?page=2&size=50", ""); w.Code != http.StatusOK {
		t.Fatalf("GET /api/traffic?page=2&size=50 = %d, want %d: %s", w.Code, http.StatusOK, w.Body)
	}
}

// The page and size a list request carries are what the response reports, so a
// value the store cannot serve is refused instead of replaced. Echoing page=-1
// for an absent page, or size=0 for a request that was served 100 rows, made the
// pagination metadata disagree with the rows and the offset stride used.
func TestParseTrafficPagingRefusesAPageItCannotReach(t *testing.T) {
	t.Parallel()
	page, size, err := parseTrafficPaging(url.Values{})
	if err != nil {
		t.Fatalf("absent page and size = %v, want the defaults", err)
	}
	if page != 0 || size != 100 {
		t.Fatalf("absent page and size = (%d, %d), want (0, 100)", page, size)
	}

	page, size, err = parseTrafficPaging(url.Values{"page": {"2"}, "size": {"50"}})
	if err != nil {
		t.Fatalf("page=2 size=50 = %v, want it accepted", err)
	}
	if page != 2 || size != 50 {
		t.Fatalf("page=2 size=50 = (%d, %d), want (2, 50)", page, size)
	}

	cases := []struct {
		name  string
		query url.Values
		want  string
	}{
		{"zero size", url.Values{"size": {"0"}}, "size must be between"},
		{"size above the maximum", url.Values{"size": {"501"}}, "size must be between"},
		{"negative size", url.Values{"size": {"-1"}}, "size must be"},
		{"size that is not a number", url.Values{"size": {"x"}}, "size must be"},
		{"page that overflows the offset", url.Values{"page": {"9223372036854775807"}}, "page is out of range"},
		{"page that is not a number", url.Values{"page": {"one"}}, "page must be"},
		{"negative page", url.Values{"page": {"-1"}}, "page must be"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := parseTrafficPaging(tc.query)
			if err == nil {
				t.Fatalf("parseTrafficPaging(%v) = nil error, want a refusal", tc.query)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("parseTrafficPaging(%v) = %v, want it to mention %q", tc.query, err, tc.want)
			}
		})
	}
}
