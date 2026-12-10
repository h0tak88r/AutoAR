package api

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/h0tak88r/AutoAR/internal/db"
)

func rssItem(title, link, desc string, at time.Time) string {
	return fmt.Sprintf("<item><title>%s</title><link>%s</link><guid>g</guid><description>%s</description><pubDate>%s</pubDate></item>",
		title, link, desc, at.UTC().Format(time.RFC1123Z))
}

func rssDoc(items ...string) []byte {
	return []byte(`<?xml version="1.0" encoding="UTF-8"?><rss version="2.0"><channel><title>t</title>` + strings.Join(items, "") + `</channel></rss>`)
}

func TestFeedItemLink(t *testing.T) {
	const home = "https://sploitus.com/"
	cases := map[string]string{
		"https://sploitus.com/exploit?id=AB-12&utm_source=rss&utm_medium=rss": "https://sploitus.com/exploit?id=AB-12",
		"https://www.sploitus.com/exploit?id=1#frag":                          "https://www.sploitus.com/exploit?id=1",
		"http://sploitus.com/exploit?id=1":                                    home, // not https
		"https://evil.example/exploit?id=1":                                   home,
		"https://sploitus.com.evil.example/x":                                 home,
		"javascript:alert(1)":                                                 home,
		"":                                                                    home,
	}
	for in, want := range cases {
		if got := feedItemLink(in, "sploitus.com", home); got != want {
			t.Errorf("feedItemLink(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestParseExploitRSSSploitus(t *testing.T) {
	now := time.Date(2026, 12, 10, 18, 0, 0, 0, time.UTC)
	wm := now.Add(-time.Hour)
	body := rssDoc(
		// The id is in the description only, the way Sploitus titles most items.
		rssItem("Exploit for Code Injection in Acme", "https://sploitus.com/exploit?id=AAA&amp;utm_source=rss&amp;utm_medium=rss", "CVE-2026-1111 exploit", now.Add(-10*time.Minute)),
		rssItem("Exploit for CVE-2026-2222", "https://sploitus.com/exploit?id=BBB", "CVE-2026-2222 and CVE-2026-3333", now.Add(-20*time.Minute)),
		rssItem("Exploit for CVE-2026-4444", "https://sploitus.com/exploit?id=OLD", "old", now.Add(-2*time.Hour)),
		rssItem("Exploit for CVE-2026-5555", "https://evil.example/x", "elsewhere", now.Add(-5*time.Minute)),
		rssItem("No id here", "https://sploitus.com/exploit?id=CCC", "nothing", now.Add(-1*time.Minute)),
	)
	got, maxTs := parseExploitRSS(body, wm, cveRadarSploitusSpec())
	want := map[string]string{
		"CVE-2026-1111": "https://sploitus.com/exploit?id=AAA",
		"CVE-2026-2222": "https://sploitus.com/exploit?id=BBB",
		"CVE-2026-3333": "https://sploitus.com/exploit?id=BBB",
		"CVE-2026-5555": "https://sploitus.com/", // foreign link replaced by the feed's home
	}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for cve, link := range want {
		if got[cve] != link {
			t.Errorf("%s -> %q, want %q", cve, got[cve], link)
		}
	}
	// The newest item read moves the watermark even though it named no CVE.
	if !maxTs.Equal(now.Add(-1 * time.Minute)) {
		t.Errorf("watermark = %v, want the newest item's time", maxTs)
	}
	if out, ts := parseExploitRSS([]byte("<not xml"), wm, cveRadarSploitusSpec()); len(out) != 0 || !ts.Equal(wm) {
		t.Errorf("broken body: got %v, watermark %v — want nothing and the old watermark", out, ts)
	}
}

func TestParseExploitRSSFullDisclosureIsGated(t *testing.T) {
	now := time.Date(2026, 12, 10, 18, 0, 0, 0, time.UTC)
	body := rssDoc(
		rssItem("Vendor ships fix for CVE-2026-1000", "https://seclists.org/fulldisclosure/2026/Dec/1", "advisory text", now.Add(-10*time.Minute)),
		rssItem("Acme Portal pre-auth RCE exploit", "https://seclists.org/fulldisclosure/2026/Dec/2", "CVE-2026-2000 working PoC attached", now.Add(-9*time.Minute)),
	)
	got, _ := parseExploitRSS(body, now.Add(-time.Hour), cveRadarFullDiscSpec())
	if len(got) != 1 || got["CVE-2026-2000"] != "https://seclists.org/fulldisclosure/2026/Dec/2" {
		t.Fatalf("got %v, want only the post that carries exploit signal", got)
	}
}

func TestParseMetasploitCommits(t *testing.T) {
	body := []byte(`[
	 {"html_url":"https://github.com/rapid7/metasploit-framework/commit/aaa","commit":{"message":"Add exploit module for CVE-2026-7001 (Acme RCE)\n\nAlso touches CVE-2026-7002"}},
	 {"html_url":"https://github.com/rapid7/metasploit-framework/commit/bbb","commit":{"message":"Land #123, fix typo"}},
	 {"html_url":"https://github.com/someone/else/commit/ccc","commit":{"message":"CVE-2026-7003"}},
	 {"html_url":"https://github.com/rapid7/metasploit-framework/commit/ddd","commit":{"message":"Follow-up for CVE-2026-7001"}}
	]`)
	got := parseMetasploitCommits(body)
	if len(got) != 2 || got["CVE-2026-7001"] != "https://github.com/rapid7/metasploit-framework/commit/aaa" ||
		got["CVE-2026-7002"] != "https://github.com/rapid7/metasploit-framework/commit/aaa" {
		t.Fatalf("got %v", got)
	}
	if out := parseMetasploitCommits([]byte(`{"message":"rate limited"}`)); len(out) != 0 {
		t.Fatalf("non-list body: got %v", out)
	}
}

func TestCVERadarRSSFeedAdvancesWatermark(t *testing.T) {
	withTestSQLite(t)
	now := time.Now().UTC()
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		if r.Header.Get("User-Agent") == "" {
			t.Errorf("feed request without a User-Agent")
		}
		_, _ = w.Write(rssDoc(
			rssItem("Exploit for CVE-2026-9001", "https://sploitus.com/exploit?id=NEW", "x", now.Add(-10*time.Minute)),
			// Older than the silent one-hour baseline of a first run.
			rssItem("Exploit for CVE-2026-9002", "https://sploitus.com/exploit?id=OLD", "x", now.Add(-3*time.Hour)),
		))
	}))
	defer srv.Close()
	old := cveRadarSploitusFeedURL
	cveRadarSploitusFeedURL = srv.URL
	t.Cleanup(func() { cveRadarSploitusFeedURL = old })

	first := cveRadarSploitusFeed()
	if len(first) != 1 || first["CVE-2026-9001"] != "https://sploitus.com/exploit?id=NEW" {
		t.Fatalf("first poll: %v", first)
	}
	if again := cveRadarSploitusFeed(); len(again) != 0 {
		t.Fatalf("second poll re-read items behind the watermark: %v", again)
	}
	if hits != 2 {
		t.Fatalf("feed fetched %d times, want 2", hits)
	}
	// A failing feed must not move the watermark.
	wm, _ := db.GetSetting(cveRadarSploitusWMKey)
	srv.Close()
	if out := cveRadarSploitusFeed(); len(out) != 0 {
		t.Fatalf("failed fetch returned %v", out)
	}
	if after, _ := db.GetSetting(cveRadarSploitusWMKey); after != wm || wm == "" {
		t.Fatalf("watermark moved on a failed fetch: %q -> %q", wm, after)
	}
}

func TestParseKEVIDs(t *testing.T) {
	body := []byte(`{"title":"CISA Catalog","count":3,"vulnerabilities":[
	 {"cveID":"CVE-2026-0342","dateAdded":"2026-12-10"},
	 {"cveID":" CVE-2026-136858 ","dateAdded":"2026-12-10"},
	 {"cveID":"not-a-cve","dateAdded":"2026-12-10"},
	 {"cveID":"CVE-2026-1 extra","dateAdded":"2026-12-10"}]}`)
	got := parseKEVIDs(body)
	if len(got) != 2 || !got["CVE-2026-0342"] || !got["CVE-2026-136858"] {
		t.Fatalf("got %v", got)
	}
	if parseKEVIDs([]byte("<html>blocked</html>")) != nil {
		t.Fatalf("a non-JSON body must yield no set")
	}
}

func TestCVERadarKEVSetCachesAndSurvivesFailure(t *testing.T) {
	hits, fail := 0, false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits++
		if fail {
			http.Error(w, "down", http.StatusBadGateway)
			return
		}
		_, _ = w.Write([]byte(`{"vulnerabilities":[{"cveID":"CVE-2026-0342"}]}`))
	}))
	defer srv.Close()
	oldURL, oldIDs, oldAt := cveRadarKEVFeedURL, cveRadarKEVIDs, cveRadarKEVFetched
	cveRadarKEVFeedURL, cveRadarKEVIDs, cveRadarKEVFetched = srv.URL, nil, time.Time{}
	t.Cleanup(func() { cveRadarKEVFeedURL, cveRadarKEVIDs, cveRadarKEVFetched = oldURL, oldIDs, oldAt })

	if set := cveRadarKEVSet(); !set["CVE-2026-0342"] || hits != 1 {
		t.Fatalf("first fetch: set=%v hits=%d", set, hits)
	}
	if set := cveRadarKEVSet(); !set["CVE-2026-0342"] || hits != 1 {
		t.Fatalf("a call inside the interval refetched: hits=%d", hits)
	}
	// Interval over, catalog down: the last good set stays and the next try
	// waits for the retry delay, not the full interval.
	fail = true
	cveRadarKEVFetched = time.Now().Add(-2 * cveRadarKEVInterval)
	if set := cveRadarKEVSet(); !set["CVE-2026-0342"] || hits != 2 {
		t.Fatalf("failed refresh: set=%v hits=%d", set, hits)
	}
	if set := cveRadarKEVSet(); !set["CVE-2026-0342"] || hits != 2 {
		t.Fatalf("retried at once after a failure: hits=%d", hits)
	}
	if wait := cveRadarKEVInterval - time.Since(cveRadarKEVFetched); wait > cveRadarKEVRetry+time.Second || wait < cveRadarKEVRetry-time.Minute {
		t.Fatalf("next retry in %v, want about %v", wait, cveRadarKEVRetry)
	}
}

func TestExploitFeedHostsAreFetchableAsPoCMaterial(t *testing.T) {
	withTestSQLite(t)
	for _, spec := range []rssFeedSpec{cveRadarSploitusSpec(), cveRadarCXSecSpec(), cveRadarFullDiscSpec()} {
		if !pocdayHostAllowed(spec.host) {
			t.Errorf("%s feeds the radar but the reviewer may not fetch its pages", spec.host)
		}
		if !strings.HasPrefix(spec.home, "https://") || !strings.HasPrefix(spec.url, "https://") {
			t.Errorf("%s: feed and home must be https", spec.host)
		}
	}
}
