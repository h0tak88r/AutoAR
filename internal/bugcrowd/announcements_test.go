package bugcrowd

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestHTMLText(t *testing.T) {
	for in, want := range map[string]string{
		"":                                      "",
		"plain  text":                           "plain text",
		"<p>One</p><p>Two</p>":                  "One\n\nTwo",
		"a<br>b<br/>c":                          "a\nb\nc",
		"<b>bo</b>ld <i>and</i>":                "bold and",
		"<ul><li>x</li><li> <p>y</p></li></ul>": "- x\n- y",
		"see <a href='https://example.com/a?b=1&amp;c=2'>the page</a>.":   "see the page (https://example.com/a?b=1&c=2).",
		"<a href='https://example.com'>https://example.com</a>":           "https://example.com",
		"<a href='javascript:alert(1)'>x</a>":                             "x",
		"<script>alert(1)</script>ok<style>p{}</style>":                   "ok",
		"<img src=x onerror=alert(1)>hi &lt;b&gt;":                        "hi <b>",
		"<pre>a\n  b</pre>end":                                            "a\nb\nend",
		"<script></script>after <iframe src='//example.com'></iframe>all": "after all",
	} {
		if got := HTMLText(in); got != want {
			t.Errorf("HTMLText(%q) = %q, want %q", in, got, want)
		}
	}
	// A hostile body must not take quadratic time.
	start := time.Now()
	HTMLText(strings.Repeat("<a href=https://example.com>x<i>", 20000))
	if d := time.Since(start); d > 20*time.Second {
		t.Errorf("large body took %s", d)
	}
}

func TestParseAnnouncementTime(t *testing.T) {
	want := time.Date(2026, 12, 1, 9, 30, 0, 0, time.UTC)
	for _, s := range []string{"2026-12-01T09:30:00Z", "2026-12-01T09:30:00.000Z", "2026-12-01T11:30:00+02:00", "2026-12-01 09:30:00 UTC",
		fmt.Sprint(want.Unix()), fmt.Sprint(want.UnixMilli())} {
		if got := parseAnnouncementTime(s); !got.Equal(want) {
			t.Errorf("%q = %v", s, got)
		}
	}
	if got := parseAnnouncementTime("yesterday"); !got.IsZero() {
		t.Errorf("an unreadable date = %v, want zero", got)
	}
}

func TestEngagementAnnouncementsPages(t *testing.T) {
	tok := fakeAPIToken("n")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/engagements/id-1/announcements" || r.Header.Get("Authorization") != "Token "+tok {
			writeAPIError(w, 404, "not_found")
			return
		}
		if r.URL.Query().Get("offset") == "0" {
			fmt.Fprint(w, `{"data":[{"id":"a1","type":"announcement","attributes":{"title":" New scope ","body":"raw","body_html":"<p>Two <b>hosts</b></p>",
				"published_by":"Pat","published_at":"2026-12-01T09:30:00Z"}}],"pagination":{"offset":0,"limit":100,"total_count":2,"has_more":true}}`)
			return
		}
		fmt.Fprint(w, `{"data":[{"id":"a2","attributes":{"title":"Older","body":"only text","published_at":"2026-11-01T00:00:00Z"}}],"pagination":{"offset":1,"has_more":false}}`)
	}))
	defer srv.Close()
	withAPIBases(t, srv.URL)
	got, err := EngagementAnnouncements(tok, Engagement{ID: "id-1", Code: "acme", Name: "Acme", BriefURL: "https://bugcrowd.com/engagements/acme"})
	if err != nil || len(got) != 2 {
		t.Fatalf("got %+v, %v", got, err)
	}
	if a := got[0]; a.ID != "a1" || a.Title != "New scope" || a.Body != "Two hosts" || a.Author != "Pat" || a.ProgramCode != "acme" ||
		a.ProgramName != "Acme" || a.URL != "https://bugcrowd.com/engagements/acme" || a.PublishedAt.IsZero() {
		t.Errorf("first = %+v", a)
	}
	if got[1].Body != "only text" {
		t.Errorf("without body_html the text body is used, got %q", got[1].Body)
	}
	var ae *APIError
	if _, err := EngagementAnnouncements(tok, Engagement{ID: "other"}); !errors.As(err, &ae) || ae.Status != 404 {
		t.Errorf("unknown engagement: %v", err)
	}
}

// withSite answers every bugcrowd.com request with h.
func withSite(t *testing.T, h http.HandlerFunc) {
	t.Helper()
	oldT, oldP := Transport, Pace
	Transport, Pace = roundTrip(func(r *http.Request) (*http.Response, error) {
		w := httptest.NewRecorder()
		h(w, r)
		resp := w.Result()
		resp.Request = r
		return resp, nil
	}), 0
	t.Cleanup(func() { Transport, Pace = oldT, oldP })
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func feedItems(from, n int) string {
	var b []string
	for i := from; i < from+n; i++ {
		b = append(b, fmt.Sprintf(`{"id":%d,"title":"T%d","body":"<p>b</p>","publishedAt":"2026-12-01T09:30:00.000Z","publishedBy":"Pat",
			"logoUrl":null,"announcers":[{"label":"Acme","url":"/engagements/acme"}]}`, i, i))
	}
	return strings.Join(b, ",")
}

func TestDashboardAnnouncementsStopsAtPageLimitAndShortPage(t *testing.T) {
	pages, full := 0, true
	withSite(t, func(w http.ResponseWriter, r *http.Request) {
		pages++
		if r.URL.Host != "bugcrowd.com" || r.URL.Path != "/researcher_dashboard/announcements" || r.Header.Get("Cookie") != "_bugcrowd_session=s1" ||
			r.Header.Get("X-Requested-With") != "XMLHttpRequest" || r.Header.Get("Accept") != "application/json" {
			t.Errorf("request = %s %v", r.URL, r.Header)
		}
		if full {
			fmt.Fprintf(w, `{"announcements":{"This week":[%s],"Earlier":[%s]},"pagination_meta":{"total_pages":0}}`, feedItems(pages*100, 5), feedItems(pages*100+5, 20))
			return
		}
		fmt.Fprintf(w, `{"announcements":{"Today":[%s]},"pagination_meta":{}}`, feedItems(1, 3))
	})
	got, err := DashboardAnnouncements("s1", 2)
	if err != nil || len(got) != 50 || pages != 2 {
		t.Fatalf("full pages: %d rows, %d pages, %v; want 50 rows in 2 pages", len(got), pages, err)
	}
	if a := got[0]; a.ID != "100" || a.ProgramCode != "acme" || a.ProgramName != "Acme" || a.URL != "https://bugcrowd.com/engagements/acme" || a.Body != "b" || a.PublishedAt.IsZero() {
		t.Errorf("first = %+v", a)
	}
	pages, full = 0, false
	if got, err := DashboardAnnouncements("s1", 2); err != nil || len(got) != 3 || pages != 1 {
		t.Errorf("short page: %d rows, %d pages, %v", len(got), pages, err)
	}
}

func TestDashboardAnnouncementsRefusals(t *testing.T) {
	code, body := 0, ""
	withSite(t, func(w http.ResponseWriter, r *http.Request) {
		if code == 302 {
			w.Header().Set("Location", "https://identity.bugcrowd.com/login")
		}
		w.WriteHeader(code)
		fmt.Fprint(w, body)
	})
	for _, c := range []struct {
		code int
		body string
		want error
	}{{403, "", ErrWAF}, {406, "", ErrWAF}, {302, "", ErrSessionExpired}, {401, "", ErrSessionExpired}, {429, "", nil}, {500, "", nil},
		{200, "<html>challenge</html>", nil}, {200, `{"error":"x"}`, nil}} {
		code, body = c.code, c.body
		if rows, err := DashboardAnnouncements("s1", 2); err == nil || len(rows) != 0 || (c.want != nil && !errors.Is(err, c.want)) {
			t.Errorf("%d %q: %v, %v", c.code, c.body, rows, err)
		}
	}
	code, body = 200, `{"announcements":[],"pagination_meta":{}}`
	if rows, err := DashboardAnnouncements("s1", 2); err != nil || len(rows) != 0 {
		t.Errorf("empty feed: %v, %v", rows, err)
	}
}

func TestProgramCode(t *testing.T) {
	for in, want := range map[string]string{
		"/engagements/acme": "acme", "https://bugcrowd.com/engagements/acme?x=1": "acme", "/acme": "acme",
		"https://evil.example/engagements/acme": "", "javascript:alert(1)": "", "": "", "/a/b/c": "",
	} {
		if got := programCode(in); got != want {
			t.Errorf("programCode(%q) = %q, want %q", in, got, want)
		}
	}
}
