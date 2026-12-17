package cspgadget

// JSONP gadgets: endpoints that put a caller-chosen callback name, unmodified,
// at the start of a JavaScript response. A page whose CSP allows the
// endpoint's host lets anyone who can add a <script src> (or make jQuery add
// one) run code under that CSP.
//
// Every entry comes from a public source cited next to it. Do not add hosts
// from memory: add them with their source, and bump GadgetListVersion.
//
// Sources:
//   [JSONBee]  https://github.com/zigoo0/JSONBee, jsonp.txt at commit
//              c0c87fc6b9d7dc6e6e46a79255af67add7034c1b.
//   [H1-4266784] HackerOne report 4266784 (public summary): a host under a
//              CSP-allowlisted *.amplitude.com wildcard served a Marketo JSONP
//              endpoint that reflected `callback` as application/javascript.
//
// JSONBee lists the Marketo app hosts with http://. A page served over https
// can only load them over https, so that is the URL probed.

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"
)

// GadgetListVersion names the revision of Gadgets. Bump it on every change.
const GadgetListVersion = "2026.12.1"

// cbPlaceholder marks where the callback name goes in a gadget URL.
const cbPlaceholder = "{cb}"

// Gadget is one JSONP endpoint. Either URL (a fixed endpoint on one host) or
// Path (an endpoint a platform serves on its customers' own hostnames) is set.
type Gadget struct {
	ID     string `json:"id"`
	URL    string `json:"url,omitempty"`
	Path   string `json:"path,omitempty"`
	Source string `json:"source"`
}

// Gadgets is the curated list. See the file comment for the sources.
var Gadgets = []Gadget{
	{ID: "google-complete-search", URL: "https://www.google.com/complete/search?client=chrome&q=hello&callback={cb}", Source: "JSONBee"},
	{ID: "google-oauth2-revoke", URL: "https://accounts.google.com/o/oauth2/revoke?callback={cb}", Source: "JSONBee"},
	{ID: "google-cse-queries", URL: "https://cse.google.com/api/007627024705277327428/cse/r3vs7b0fcli/queries/js?callback={cb}", Source: "JSONBee"},
	{ID: "doubleclick-wcm", URL: "https://googleads.g.doubleclick.net/pagead/conversion/1036918760/wcm?callback={cb}", Source: "JSONBee"},
	{ID: "googleadservices-wcm", URL: "https://www.googleadservices.com/pagead/conversion/1070110417/wcm?callback={cb}", Source: "JSONBee"},
	{ID: "translate-googleapis-discovery", URL: "https://translate.googleapis.com/$discovery/rest?version=v3&callback={cb}", Source: "JSONBee"},
	{ID: "ajax-googleapis-feed-find", URL: "https://ajax.googleapis.com/ajax/services/feed/find?v=1.0&callback={cb}&context=1337", Source: "JSONBee"},
	{ID: "blogger-feeds", URL: "https://www.blogger.com/feeds/5578653387562324002/posts/summary/4427562025302749269?callback={cb}", Source: "JSONBee"},
	{ID: "yandex-translate-detect", URL: "https://translate.yandex.net/api/v1.5/tr.json/detect?callback={cb}", Source: "JSONBee"},
	{ID: "yandex-metrika-api", URL: "https://api-metrika.yandex.ru/management/v1/counter/1/operation/1?callback={cb}", Source: "JSONBee"},
	{ID: "vk-api-wall-get", URL: "https://api.vk.com/method/wall.get?callback={cb}", Source: "JSONBee"},
	{ID: "marketo-app-sjint", URL: "https://app-sjint.marketo.com/index.php/form/getKnownLead?callback={cb}", Source: "JSONBee (listed as http://)"},
	{ID: "marketo-app-e", URL: "https://app-e.marketo.com/index.php/form/getKnownLead?callback={cb}", Source: "JSONBee (listed as http://)"},
	{ID: "mixpanel-track", URL: "https://api.mixpanel.com/track/?callback={cb}", Source: "JSONBee"},
	{ID: "sharethis-publisher-info", URL: "https://www.sharethis.com/get-publisher-info.php?callback={cb}", Source: "JSONBee"},
	{ID: "addthis-live-json", URL: "https://m.addthis.com/live/red_lojson/100eng.json?callback={cb}", Source: "JSONBee"},
	{ID: "userlike-proactive", URL: "https://api.userlike.com/api/chat/slot/proactive/?callback={cb}", Source: "JSONBee"},
	// Marketo landing pages are served on the customer's own hostname
	// (JSONBee: mkto.uber.com; H1-4266784: a host under *.amplitude.com).
	{ID: "marketo-getknownlead", Path: "/index.php/form/getKnownLead?callback={cb}", Source: "JSONBee; HackerOne report 4266784"},
}

// HostOf returns the host a fixed-URL gadget lives on.
func (g Gadget) HostOf() string {
	u, err := url.Parse(strings.Replace(g.URL, cbPlaceholder, "x", 1))
	if err != nil {
		return ""
	}
	return strings.ToLower(u.Hostname())
}

// ProbeURL returns the URL to fetch, with the callback set to marker. base is
// the origin a Path gadget is probed on (ignored for URL gadgets).
func (g Gadget) ProbeURL(base, marker string) string {
	if g.URL != "" {
		return strings.Replace(g.URL, cbPlaceholder, url.QueryEscape(marker), 1)
	}
	return strings.TrimRight(base, "/") + strings.Replace(g.Path, cbPlaceholder, url.QueryEscape(marker), 1)
}

// GadgetCheck is the result of probing one gadget once in a run.
type GadgetCheck struct {
	GadgetID    string `json:"gadget_id"`
	URL         string `json:"url"`
	Status      int    `json:"status,omitempty"`
	ContentType string `json:"content_type,omitempty"`
	Nosniff     bool   `json:"nosniff,omitempty"`
	// Reflected: the body calls the marker, i.e. "<marker>(" appears unmodified.
	Reflected bool `json:"reflected"`
	// Verified: reflected AND served with a JavaScript content type, so a
	// browser runs it as a script.
	Verified bool   `json:"verified"`
	Snippet  string `json:"snippet,omitempty"`
	Location string `json:"location,omitempty"` // a redirect is not followed
	Error    string `json:"error,omitempty"`
	Source   string `json:"source,omitempty"`
}

var jsTypeRe = regexp.MustCompile(`(?i)^\s*(application|text)/(x-)?(javascript|ecmascript)\b`)

// IsJavaScriptType reports whether a Content-Type makes a browser run the body
// as a classic script.
func IsJavaScriptType(ct string) bool { return jsTypeRe.MatchString(ct) }

// snippetOf returns the first bytes of a body, single-line, for evidence.
func snippetOf(b []byte, n int) string {
	s := string(b)
	if len(s) > n {
		s = s[:n]
	}
	s = strings.Map(func(r rune) rune {
		if r == '\n' || r == '\r' || r == '\t' {
			return ' '
		}
		if r < 0x20 {
			return -1
		}
		return r
	}, s)
	return strings.TrimSpace(s)
}

// verifier probes each gadget URL at most once per run.
type verifier struct {
	f      *fetcher
	marker string
	mu     sync.Mutex
	cache  map[string]*verifyEntry
}

type verifyEntry struct {
	once sync.Once
	res  GadgetCheck
}

func newVerifier(f *fetcher, marker string) *verifier {
	return &verifier{f: f, marker: marker, cache: map[string]*verifyEntry{}}
}

// check probes g (on base, for a Path gadget) and caches the answer by URL.
func (v *verifier) check(ctx context.Context, g Gadget, base string) GadgetCheck {
	u := g.ProbeURL(base, v.marker)
	v.mu.Lock()
	e := v.cache[u]
	if e == nil {
		e = &verifyEntry{}
		v.cache[u] = e
	}
	v.mu.Unlock()
	e.once.Do(func() { e.res = v.probe(ctx, g, u) })
	return e.res
}

// checks returns every gadget probe made so far.
func (v *verifier) checks() []GadgetCheck {
	v.mu.Lock()
	defer v.mu.Unlock()
	out := make([]GadgetCheck, 0, len(v.cache))
	for _, e := range v.cache {
		out = append(out, e.res)
	}
	return out
}

func (v *verifier) probe(ctx context.Context, g Gadget, u string) GadgetCheck {
	gc := GadgetCheck{GadgetID: g.ID, URL: u, Source: g.Source}
	resp, body, err := v.f.get(ctx, u, 64<<10, false)
	if err != nil {
		gc.Error = err.Error()
		return gc
	}
	gc.Status = resp.StatusCode
	gc.ContentType = resp.Header.Get("Content-Type")
	gc.Nosniff = strings.EqualFold(strings.TrimSpace(resp.Header.Get("X-Content-Type-Options")), "nosniff")
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		gc.Location = resp.Header.Get("Location")
		return gc
	}
	head := body
	if len(head) > 4096 {
		head = head[:4096]
	}
	gc.Reflected = strings.Contains(string(head), v.marker+"(")
	gc.Verified = gc.Reflected && resp.StatusCode < 400 && IsJavaScriptType(gc.ContentType)
	gc.Snippet = snippetOf(body, 200)
	return gc
}

// fetcher does every outbound GET of a run: one rate limiter, one client,
// a body cap, and no redirect leaving the page's registrable domain.
type fetcher struct {
	client *http.Client
	wait   func(context.Context) error
	ua     string
}

const defaultUA = "Mozilla/5.0 (compatible; AutoAR-CSPGadget/1.0)"

// get fetches u. follow allows redirects within u's registrable domain;
// otherwise the first response is returned as is.
func (f *fetcher) get(ctx context.Context, u string, limit int64, follow bool) (*http.Response, []byte, error) {
	cur := u
	for hops := 0; ; hops++ {
		if err := f.wait(ctx); err != nil {
			return nil, nil, err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, cur, nil)
		if err != nil {
			return nil, nil, err
		}
		req.Header.Set("User-Agent", f.ua)
		req.Header.Set("Accept", "text/html,application/xhtml+xml,application/javascript,*/*;q=0.8")
		resp, err := f.client.Do(req)
		if err != nil {
			return nil, nil, err
		}
		body, rerr := io.ReadAll(io.LimitReader(resp.Body, limit))
		resp.Body.Close()
		if rerr != nil {
			return nil, nil, rerr
		}
		if !follow || resp.StatusCode < 300 || resp.StatusCode >= 400 || hops >= 4 {
			return resp, body, nil
		}
		next, err := resp.Request.URL.Parse(resp.Header.Get("Location"))
		if err != nil || (next.Scheme != "http" && next.Scheme != "https") {
			return resp, body, nil
		}
		if !FirstParty(next.Hostname(), resp.Request.URL.Hostname()) {
			return resp, body, nil // never follow a redirect off the target
		}
		cur = next.String()
	}
}

func newHTTPClient(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout: timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse // redirects are followed by fetcher.get
		},
	}
}

// gadgetLabel names a gadget probe for signals and evidence.
func gadgetLabel(g Gadget, host string) string {
	if g.Path != "" {
		return fmt.Sprintf("%s@%s", g.ID, host)
	}
	return g.ID
}
