package server

import (
	"crypto/subtle"
	"encoding/json"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/Autumn-27/artex/traffic"
)

// Ingest caps: a browser tab can produce a burst of entries, but the ingest
// path is meant for deliberate operator captures, not bulk sync. Bodies are
// truncated server-side as a second line of defense behind the extension's
// own caps.
const (
	maxIngestBatch    = 50
	maxIngestBodySize = 256 << 10 // 256 KiB per body
)

// ingestTraffic accepts exchanges captured outside the MITM proxy (currently
// the browsers linked in AutoAR, internal/api/browser_link_api.go) into the global
// traffic store, so operator-driven authenticated browsing becomes evidence the same
// way proxy traffic is.
func (s *Server) ingestTraffic(w http.ResponseWriter, r *http.Request) {
	tr := s.m.Traffic()
	if tr == nil {
		writeErr(w, 503, "traffic store is not available")
		return
	}
	var req struct {
		Exchanges []traffic.ExternalExchange `json:"exchanges"`
		// From AutoAR: the hunt and the account of the linked browser.
		Task    int64  `json:"task"`
		Account string `json:"account"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32<<20)).Decode(&req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	if len(req.Exchanges) == 0 {
		writeErr(w, 400, "empty exchanges")
		return
	}
	if len(req.Exchanges) > maxIngestBatch {
		writeErr(w, 400, "too many exchanges in one batch")
		return
	}

	record := func(e traffic.ExternalExchange) error { return tr.RecordExternal(e) }
	if p, _ := requestPrincipal(r); p.Role == roleService && req.Task > 0 {
		record = func(e traffic.ExternalExchange) error { return tr.RecordLinked(req.Task, e) }
		if err := s.hideRecorded(r.Context(), req.Task, req.Account, req.Exchanges); err != nil {
			log.Printf("[autoar] hide the sign-in in recorded traffic: %v", err)
			writeErr(w, 500, "the traffic could not be stored")
			return
		}
	}
	panelHost, panelPort, panelExplicitPort := splitPanelHostPort(r.Host, r.TLS != nil)
	callerTokens := extractCallerSessionTokens(r)

	ingested, failed := 0, 0
	for _, e := range req.Exchanges {
		if rejectIngestedExchange(e, panelHost, panelPort, panelExplicitPort, callerTokens) {
			failed++
			continue
		}
		e.RequestBody = truncateBody(e.RequestBody)
		e.ResponseBody = truncateBody(e.ResponseBody)
		if err := record(e); err != nil {
			failed++
			continue
		}
		ingested++
	}
	writeJSON(w, 200, map[string]any{"ingested": ingested, "failed": failed})
}

// rejectIngestedExchange drops exchanges that target non-http(s) URLs, target
// the ARTEX panel's own origin (preventing self-capture of /api/*), or carry
// the caller's own session credential so admin JWTs are never stored in
// exchange_bodies or full-text search.
func rejectIngestedExchange(e traffic.ExternalExchange, panelHost, panelPort string, panelExplicitPort bool, callerTokens []string) bool {
	u, err := url.Parse(strings.TrimSpace(e.URL))
	if err != nil || u.Hostname() == "" {
		return true
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return true
	}
	if panelHost != "" && isPanelOriginURL(u, scheme, panelHost, panelPort, panelExplicitPort) {
		return true
	}
	if len(callerTokens) > 0 && exchangeCarriesSessionToken(e, callerTokens) {
		return true
	}
	return false
}

func splitPanelHostPort(rawHost string, isTLS bool) (host, port string, explicitPort bool) {
	rawHost = strings.TrimSpace(rawHost)
	if rawHost == "" {
		return "", "", false
	}
	defaultPort := "80"
	if isTLS {
		defaultPort = "443"
	}
	if h, p, err := net.SplitHostPort(rawHost); err == nil {
		h = normalizeIngestHost(h)
		p = normalizeIngestPort(p)
		if p == "" {
			return h, defaultPort, false
		}
		return h, p, true
	}
	// Bare host or bracketed IPv6 without port.
	h := strings.TrimPrefix(strings.TrimSuffix(rawHost, "]"), "[")
	return normalizeIngestHost(h), defaultPort, false
}

func normalizeIngestPort(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return ""
	}
	if n, err := strconv.Atoi(p); err == nil && n > 0 && n <= 65535 {
		return strconv.Itoa(n)
	}
	return p
}

func normalizeIngestHost(h string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(h), "."))
}

func isLoopbackIngestHost(host string) bool {
	if host == "localhost" {
		return true
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		return addr.Unmap().IsLoopback()
	}
	return false
}

func isPanelOriginURL(u *url.URL, scheme, panelHost, panelPort string, panelExplicitPort bool) bool {
	exHost := normalizeIngestHost(u.Hostname())
	sameHost := exHost == panelHost || (isLoopbackIngestHost(exHost) && isLoopbackIngestHost(panelHost))
	if !sameHost {
		return false
	}
	exSchemeDefault := "80"
	if scheme == "https" {
		exSchemeDefault = "443"
	}
	exEffPort := normalizeIngestPort(u.Port())
	if exEffPort == "" {
		exEffPort = exSchemeDefault
	}
	if panelExplicitPort {
		return exEffPort == panelPort
	}
	return exEffPort == exSchemeDefault || exEffPort == panelPort
}

// extractCallerSessionTokens extracts the caller's authenticated bearer JWT.
// Cookies (such as the panel's Next.js route-guard marker artex_token=1) are
// never API session credentials and must not be added here.
func extractCallerSessionTokens(r *http.Request) []string {
	var tokens []string
	if tok := extractIngestBearerToken(r.Header.Get("Authorization")); tok != "" {
		tokens = append(tokens, tok)
	}
	return tokens
}

func extractIngestBearerToken(v string) string {
	fields := strings.Fields(strings.TrimSpace(v))
	if len(fields) >= 2 && strings.EqualFold(fields[0], "Bearer") {
		return fields[1]
	}
	return ""
}

func constantTimeTokenMatch(candidate string, tokens []string) bool {
	if candidate == "" {
		return false
	}
	cb := []byte(candidate)
	for _, tok := range tokens {
		if len(cb) == len(tok) && subtle.ConstantTimeCompare(cb, []byte(tok)) == 1 {
			return true
		}
	}
	return false
}

func headersCarrySessionToken(headers map[string]string, tokens []string) bool {
	for k, v := range headers {
		trimmed := strings.TrimSpace(v)
		if constantTimeTokenMatch(trimmed, tokens) {
			return true
		}
		if strings.EqualFold(k, "authorization") || strings.EqualFold(k, "proxy-authorization") {
			for _, part := range strings.Split(v, ",") {
				if tok := extractIngestBearerToken(part); constantTimeTokenMatch(tok, tokens) {
					return true
				}
			}
		}
		if strings.EqualFold(k, "cookie") || strings.EqualFold(k, "set-cookie") {
			for _, line := range strings.Split(v, "\n") {
				for _, pair := range strings.Split(line, ";") {
					if _, val, ok := strings.Cut(pair, "="); ok {
						cleaned := strings.Trim(strings.TrimSpace(val), "\"")
						if constantTimeTokenMatch(cleaned, tokens) {
							return true
						}
					}
				}
			}
		}
	}
	return false
}

func exchangeCarriesSessionToken(e traffic.ExternalExchange, tokens []string) bool {
	return headersCarrySessionToken(e.RequestHeaders, tokens) || headersCarrySessionToken(e.ResponseHeaders, tokens)
}

func truncateBody(s string) string {
	if len(s) <= maxIngestBodySize {
		return s
	}
	cut := maxIngestBodySize
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut-- // never split a multi-byte rune
	}
	return s[:cut] + "\n... [truncated by ingest]"
}
