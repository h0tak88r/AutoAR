// Package chaos is a thin client for ProjectDiscovery's Chaos DNS dataset. It
// returns the known subdomains for a root domain from Chaos's curated data —
// instant, single-source, no full recon pipeline. Requires a ProjectDiscovery
// key (CHAOS_API_KEY / PDCP_API_KEY — one list, see apikeys.ProjectDiscovery).
// With several keys, requests rotate across them and a 401/403/429 on one key
// fails over to the next.
//
//	GET https://dns.projectdiscovery.io/dns/{domain}/subdomains
//	Header: Authorization: <CHAOS_API_KEY>
//	Response: {"domain":"example.com","subdomains":["www","api","mail", ...]}
package chaos

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	"github.com/h0tak88r/AutoAR/internal/apikeys"
)

const subdomainsAPI = "https://dns.projectdiscovery.io/dns/%s/subdomains"

// Keys returns every configured ProjectDiscovery key (a seam for tests).
var Keys = apikeys.ProjectDiscovery

// APIKey returns the first configured key ("" when none).
func APIKey() string {
	if k := Keys(); len(k) > 0 {
		return k[0]
	}
	return ""
}

// Configured reports whether a Chaos API key is available.
func Configured() bool { return APIKey() != "" }

var rotation atomic.Uint64

// Rotated returns the keys starting at the next position of a shared
// round-robin, so consecutive calls spread over every key.
func Rotated() []string {
	keys := Keys()
	if len(keys) < 2 {
		return keys
	}
	start := int(rotation.Add(1)-1) % len(keys)
	return append(append([]string{}, keys[start:]...), keys[:start]...)
}

// KeyFailover reports whether a status means "this key is unusable right
// now, try the next one" (unauthorized, forbidden, rate limited).
func KeyFailover(status int) bool {
	return status == http.StatusUnauthorized || status == http.StatusForbidden || status == http.StatusTooManyRequests
}

// Mask shows a key as its last four characters.
func Mask(k string) string {
	if len(k) <= 4 {
		return "…" + k
	}
	return "…" + k[len(k)-4:]
}

// subdomainsURL is a seam for tests.
var subdomainsURL = subdomainsAPI

// NormalizeDomain strips scheme/path/trailing slash and lowercases, so the fetch
// and any downstream persistence agree on the exact domain key.
func NormalizeDomain(domain string) string {
	d := strings.ToLower(strings.TrimSpace(domain))
	d = strings.TrimPrefix(d, "https://")
	d = strings.TrimPrefix(d, "http://")
	d = strings.TrimSuffix(d, "/")
	if i := strings.IndexAny(d, "/?#"); i >= 0 {
		d = d[:i]
	}
	return d
}

// FetchSubdomains queries Chaos for a domain's known subdomains and returns them
// as fully-qualified names (deduplicated, sorted-stable by insertion). It returns
// a descriptive error when the key is missing, invalid (401), or the API errors.
func FetchSubdomains(domain string) ([]string, error) {
	keys := Rotated()
	if len(keys) == 0 {
		return nil, fmt.Errorf("CHAOS_API_KEY is not set")
	}
	domain = NormalizeDomain(domain)
	if domain == "" {
		return nil, fmt.Errorf("domain is required")
	}

	var resp *http.Response
	var body []byte
	var failed []string
	for _, key := range keys {
		req, err := http.NewRequest("GET", fmt.Sprintf(subdomainsURL, domain), nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Authorization", key)
		req.Header.Set("Accept", "application/json")
		r, err := (&http.Client{Timeout: 30 * time.Second}).Do(req)
		if err != nil {
			return nil, fmt.Errorf("chaos request failed: %w", err)
		}
		b, _ := io.ReadAll(r.Body)
		r.Body.Close()
		if KeyFailover(r.StatusCode) {
			failed = append(failed, fmt.Sprintf("%s %d", Mask(key), r.StatusCode))
			continue
		}
		resp, body = r, b
		break
	}
	if resp == nil {
		return nil, fmt.Errorf("chaos: every key was refused (%s)", strings.Join(failed, ", "))
	}

	switch resp.StatusCode {
	case http.StatusOK:
		// ok
	case http.StatusNotFound:
		// Chaos has no dataset for this domain — treat as zero results, not an error.
		return []string{}, nil
	default:
		return nil, fmt.Errorf("chaos API returned %d: %s", resp.StatusCode, snippet(body))
	}

	var out struct {
		Domain     string   `json:"domain"`
		Subdomains []string `json:"subdomains"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, fmt.Errorf("chaos: could not parse response: %w", err)
	}

	seen := make(map[string]bool, len(out.Subdomains))
	subs := make([]string, 0, len(out.Subdomains))
	for _, p := range out.Subdomains {
		p = strings.ToLower(strings.TrimSpace(p))
		if p == "" || p == "*" {
			continue
		}
		// Chaos returns bare labels ("api"), but be tolerant of already-qualified
		// entries ("api.example.com") too.
		fqdn := p + "." + domain
		if p == domain || strings.HasSuffix(p, "."+domain) {
			fqdn = p
		}
		if seen[fqdn] {
			continue
		}
		seen[fqdn] = true
		subs = append(subs, fqdn)
	}
	return subs, nil
}

// checkURL is a seam for tests.
var checkURL = "https://dns.projectdiscovery.io/dns/projectdiscovery.io"

// CheckKey asks Chaos for one small dataset record with key and reports the
// HTTP status (200 or 404 = the key was accepted; 401/403 = invalid; 429 =
// rate limited).
func CheckKey(key string) (int, error) {
	req, err := http.NewRequest("GET", checkURL, nil)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Authorization", key)
	req.Header.Set("Accept", "application/json")
	r, err := (&http.Client{Timeout: 20 * time.Second}).Do(req)
	if err != nil {
		return 0, err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(r.Body, 1<<20))
	r.Body.Close()
	return r.StatusCode, nil
}

func snippet(b []byte) string {
	s := strings.TrimSpace(string(b))
	if len(s) > 200 {
		return s[:200] + "…"
	}
	return s
}
