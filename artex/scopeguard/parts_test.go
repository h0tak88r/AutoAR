package scopeguard

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/sandbox"
	"github.com/Autumn-27/artex/traffic"
)

// part sends one request with the given lines of Fetch metadata to host.
func part(t *testing.T, s *slot, host, request string, headers ...string) string {
	t.Helper()
	c := connect(t, s, s.g.cfg.ProxyAddr.String())
	fmt.Fprintf(c, "CONNECT %s:443 HTTP/1.1\r\nHost: %s:443\r\n\r\n", host, host)
	resp, err := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: http.MethodConnect})
	if err != nil {
		return "no answer: " + err.Error()
	}
	if resp.StatusCode != 200 {
		b, _ := io.ReadAll(resp.Body)
		return fmt.Sprintf("%d %s", resp.StatusCode, b)
	}
	tc := tls.Client(c, &tls.Config{ServerName: host, InsecureSkipVerify: true})
	if err := tc.Handshake(); err != nil {
		return "TLS: " + err.Error()
	}
	fmt.Fprintf(tc, "%s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n%s\r\n\r\n", request, host, strings.Join(headers, "\r\n"))
	return response(tc)
}

func meta(dest, mode, site string) []string {
	return []string{"Sec-Fetch-Dest: " + dest, "Sec-Fetch-Mode: " + mode, "Sec-Fetch-Site: " + site}
}

func TestBrowserPageParts(t *testing.T) {
	s, w := newSlot(t, true)
	s.owner.Browser = true
	script := meta("script", "no-cors", "cross-site")
	const ok, no = "200 hello from the target", "403 REFUSED: cdn.test is out of scope"
	for _, c := range []struct {
		name, request string
		headers       []string
		want          string
	}{
		{"navigation", "GET /nav", meta("document", "navigate", "cross-site"), no},
		{"frame", "GET /frame", meta("iframe", "navigate", "cross-site"), no},
		{"fetch", "GET /fetch", meta("empty", "cors", "cross-site"), no},
		{"form", "POST /form", append(meta("document", "navigate", "cross-site"), "Content-Length: 0"), no},
		{"script by POST", "POST /post", append(meta("script", "no-cors", "cross-site"), "Content-Length: 0"), no},
		{"body", "GET /body", append(meta("script", "no-cors", "cross-site"), "Content-Length: 1", "", "x"), no},
		{"worker", "GET /worker", meta("worker", "same-origin", "same-origin"), no},
		{"icon of a page of its own", "GET /favicon.ico", meta("image", "no-cors", "same-origin"), no},
		{"service worker", "GET /sw", meta("serviceworker", "same-origin", "same-origin"), no},
		{"WebSocket", "GET /ws", append(meta("websocket", "websocket", "cross-site"), "Connection: Upgrade", "Upgrade: websocket"), no},
		{"no metadata", "GET /curl", []string{"X: y"}, no},
		{"metadata twice", "GET /twice", append(meta("script", "no-cors", "cross-site"), "Sec-Fetch-Dest: document"), no},
		{"typed by a user", "GET /typed", meta("image", "no-cors", "none"), no},
	} {
		if got := part(t, s, "cdn.test", c.request, c.headers...); !strings.HasPrefix(got, c.want) {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
	if got := part(t, s, "admin.wild.test", "GET /part", script...); !strings.HasPrefix(got, "403 REFUSED: admin.wild.test") {
		t.Errorf("a host the program excludes: %q", got)
	}
	if got := part(t, s, "cdn.test", "GET /legal/part", script...); !strings.Contains(got, "the address /legal/part is excluded") {
		t.Errorf("an address the program excludes: %q", got)
	}
	if w.dialed != nil {
		t.Errorf("a refused request still made a connection to %v", w.dialed)
	}
	for _, m := range [][]string{script, meta("style", "no-cors", "cross-site"), meta("font", "cors", "same-site"), meta("image", "no-cors", "same-site")} {
		if got := part(t, s, "cdn.test", "GET /part", append(m, "Cookie: sid=1", "Authorization: Bearer x")...); got != ok {
			t.Errorf("%v: got %q", m, got)
		}
	}
	if w.secrets != "" {
		t.Errorf("the other host got %q", w.secrets)
	}
	if n := len(w.requests()); n != 4 || w.paced != 4 {
		t.Errorf("%d requests arrived, %d waited for a turn, want 4 and 4", n, w.paced)
	}
	if got := part(t, s, "cdn.test", "GET /big", script...); len(got) > traffic.MaxPagePart+100 {
		t.Errorf("a part of %d bytes was let through", len(got))
	}
	if got := part(t, s, "inner.cdn.test", "GET /x", script...); strings.HasPrefix(got, "200") {
		t.Errorf("a private address was reached: %q", got)
	}
	for _, a := range w.dialed {
		if a != "203.0.113.20:443" {
			t.Errorf("the guard connected to %s", a)
		}
	}
	// Neither another port nor an address nor plain http is read at all.
	for _, to := range []string{"cdn.test:8443", "203.0.113.20:443"} {
		if got := tunnelTLS(t, s, to, "", "", "/"); !strings.HasPrefix(got, "403 REFUSED") {
			t.Errorf("%s: %q", to, got)
		}
	}
	if got := proxied(t, s, "http://cdn.test/a.js"); !strings.HasPrefix(got, no) {
		t.Errorf("plain http: %q", got)
	}
	// What is in scope works and is recorded as always, the parts are not.
	if got := tunnelTLS(t, s, "shop.test:443", "shop.test", "shop.test", "/page"); got != ok {
		t.Errorf("a page in scope: %q", got)
	}
	rec := s.recorder().(*traffic.Traffic)
	var seen []traffic.ExchangeMeta
	for range 50 {
		if seen, _ = rec.Search("", 0, 50); len(seen) > 0 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if len(seen) != 1 || seen[0].Host != "shop.test" {
		t.Errorf("recorded: %+v", seen)
	}
	w.refuse = true
	if got := part(t, s, "cdn.test", "GET /part", script...); !strings.HasPrefix(got, "429 ") {
		t.Errorf("no turn left: %q", got)
	}
	var opened, background int
	for _, r := range s.refusalsSince(time.Time{}) {
		if r.Host == "cdn.test" && r.Port == 443 {
			if r.Background {
				background++
			} else {
				opened++
			}
		}
	}
	if opened != 1 || background != 1 {
		t.Errorf("refusals on record: %d opened, %d in the background, want 1 and 1", opened, background)
	}
}

// The shell commands of a hunt, a browser without traffic capture and a browser
// of a hunt that is over get no parts, whatever headers they send.
func TestPagePartsAreForBrowsersOnly(t *testing.T) {
	script := meta("script", "no-cors", "cross-site")
	for _, record := range []bool{true, false} {
		s, w := newSlot(t, record)
		s.owner.Browser = !record
		if got := part(t, s, "cdn.test", "GET /x", script...); !strings.HasPrefix(got, "403 REFUSED: cdn.test") || w.dialed != nil {
			t.Errorf("record=%v: %q, connected to %v", record, got, w.dialed)
		}
	}
	s, w := newSlot(t, true)
	s.owner.Browser = true
	s.hooks.Policy = func(Owner) (*sandbox.EgressPolicy, error) { return nil, errors.New("this hunt has ended") }
	if got := part(t, s, "cdn.test", "GET /x", script...); !strings.HasPrefix(got, "403 REFUSED: cdn.test") || w.dialed != nil {
		t.Errorf("after the hunt: %q, connected to %v", got, w.dialed)
	}
}

// The engine marks what its browsers load (server/autoar_callbacks.go). The mark
// reaches the host of the part, and no request that is not a part gets one.
func TestPagePartsAreMarked(t *testing.T) {
	s, _ := newSlot(t, true)
	s.owner.Browser = true
	asked := 0
	s.hooks.Part = func(r *http.Request) {
		asked++
		r.Header.Set("X-Mark", "@"+r.Host+r.URL.Path)
	}
	if got := part(t, s, "cdn.test", "GET /c/1.js", meta("script", "no-cors", "cross-site")...); got != "200 hello from the target@cdn.test/c/1.js" {
		t.Errorf("a script: %q", got)
	}
	part(t, s, "cdn.test", "GET /c/1.js", meta("empty", "cors", "cross-site")...)
	if got := tunnelTLS(t, s, "shop.test:443", "shop.test", "shop.test", "/page"); got != "200 hello from the target" || asked != 1 {
		t.Errorf("a page in scope: %q, asked %d times", got, asked)
	}
}

// An app that asks a service which of its features are on shows nothing before the
// answer. Its pages read that, with their own key, and do nothing else there.
func TestPagesReadTheirFlags(t *testing.T) {
	s, w := newSlot(t, true)
	s.owner.Browser = true
	policy := s.hooks.Policy
	s.hooks.Policy = func(o Owner) (*sandbox.EgressPolicy, error) {
		p, err := policy(o)
		if err == nil {
			p.Resolver = func(context.Context, string) ([]netip.Addr, error) {
				return []netip.Addr{netip.MustParseAddr("203.0.113.20")}, nil
			}
		}
		return p, err
	}
	flags := func(origin string, more ...string) []string {
		return append(append(meta("empty", "cors", "cross-site"), "Origin: "+origin), more...)
	}
	const split, dark, page = "sdk.split.io", "app.launchdarkly.com", "https://shop.test"
	for _, c := range []struct {
		name, host, request string
		headers             []string
	}{
		{"a page out of scope", split, "GET /api/splitChanges", flags("https://other.test")},
		{"a page without encryption", split, "GET /api/splitChanges", flags("http://shop.test")},
		{"no page", split, "GET /api/splitChanges", meta("empty", "cors", "cross-site")},
		{"two pages", split, "GET /api/splitChanges", flags(page, "Origin: "+page)},
		{"sending", split, "POST /api/testImpressions/bulk", flags(page, "Content-Length: 0")},
		{"a body", split, "GET /api/splitChanges", flags(page, "Content-Length: 1", "", "x")},
		{"asking to send", split, "OPTIONS /api/splitChanges", flags(page, "Access-Control-Request-Method: POST")},
		{"opening it", split, "GET /", append(meta("document", "navigate", "cross-site"), "Origin: "+page)},
		{"a fetch without CORS", split, "GET /api/splitChanges", append(meta("empty", "no-cors", "cross-site"), "Origin: "+page)},
		{"the vendor's own app", dark, "GET /api/v2/flags", flags(page)},
		{"the vendor's own app by another way", dark, "GET /sdk/../api/v2/flags", flags(page)},
		{"another host of the vendor", "api.split.io", "GET /internal/api/v2/splits", flags(page)},
		{"any other host", "cdn.test", "GET /fetch", flags(page)},
	} {
		if got := part(t, s, c.host, c.request, c.headers...); !strings.HasPrefix(got, "403 REFUSED: "+c.host) {
			t.Errorf("%s: %q", c.name, got)
		}
	}
	if w.dialed != nil || w.secrets != "" {
		t.Errorf("a refused request still made a connection to %v with %q", w.dialed, w.secrets)
	}
	ask := []string{"Access-Control-Request-Method: GET", "Access-Control-Request-Headers: authorization"}
	for _, c := range [][]string{
		append([]string{split, "OPTIONS /api/splitChanges?since=-1"}, flags(page, ask...)...),
		append([]string{split, "GET /api/splitChanges?since=-1"}, flags(page, "Authorization: Bearer page-key", "Cookie: sid=1")...),
		append([]string{dark, "GET /sdk/evalx/123/contexts/e30"}, flags("https://api.wild.test")...),
	} {
		if got := part(t, s, c[0], c[1], c[2:]...); got != "200 hello from the target" {
			t.Errorf("%s: %q", c[1], got)
		}
	}
	if w.secrets != "Bearer page-key" {
		t.Errorf("the service got %q, want the key of the page alone", w.secrets)
	}
	if got := w.requests(); len(got) != 3 || w.paced != 3 {
		t.Errorf("%v arrived, %d waited for a turn, want 3 and 3", got, w.paced)
	}
	// The shell commands of the hunt read no flags.
	s.owner.Browser = false
	if got := part(t, s, split, "GET /api/splitChanges", flags(page)...); !strings.HasPrefix(got, "403 REFUSED") {
		t.Errorf("a shell command: %q", got)
	}
}
