package server

import (
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"golang.org/x/net/idna"
)

// ParseFrameAncestors parses ARTEX_FRAME_ANCESTORS: a comma-separated list of
// exact parent origins allowed to embed the console in an iframe. An empty
// value returns "" and keeps the default (frame-ancestors 'self' and
// X-Frame-Options: SAMEORIGIN).
//
// Only https://host[:port] is accepted: no path, query, fragment, credentials,
// wildcard or IPv6 literal. HTTPS is required because CSP's http source also
// matches the HTTPS origin on the same host (scheme upgrade), which would
// grant more than an exact origin. The result is the space-separated CSP
// source list, with IDNA host names in ASCII form.
//
// A rejected entry is reported by its 1-based index and a fixed reason only.
// The rejected value never reaches the log: an operator can put a query string
// or fragment there, and the startup error must not echo it back.
func ParseFrameAncestors(raw string) (string, error) {
	seen := make(map[string]bool)
	origins := make([]string, 0)
	for i, part := range strings.Split(raw, ",") {
		entry := i + 1
		origin := strings.TrimSpace(part)
		if origin == "" {
			continue
		}
		u, err := url.Parse(origin)
		if err != nil || u.Scheme != "https" || u.Opaque != "" {
			return "", fmt.Errorf("entry %d: invalid origin, use https://host[:port]", entry)
		}
		if u.Host == "" || u.Hostname() == "" || strings.HasSuffix(u.Host, ":") || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.Contains(origin, "#") {
			return "", fmt.Errorf("entry %d: invalid origin, use scheme://host[:port] with no path, query, fragment or credentials", entry)
		}
		if strings.ContainsAny(u.Host, "*;'\" \t\r\n%[]") {
			return "", fmt.Errorf("entry %d: invalid origin, wildcard, control characters and IPv6 literals are not allowed", entry)
		}
		host, err := idna.Lookup.ToASCII(u.Hostname())
		if err != nil {
			return "", fmt.Errorf("entry %d: invalid origin, hostname is not valid", entry)
		}
		if host == "" {
			return "", fmt.Errorf("entry %d: invalid origin, hostname is empty after IDNA conversion", entry)
		}
		host = strings.ToLower(host)
		if strings.HasPrefix(host, ".") || strings.HasSuffix(host, ".") || strings.Contains(host, "..") {
			return "", fmt.Errorf("entry %d: invalid origin, hostname has an empty label", entry)
		}
		if port := u.Port(); port != "" {
			n, err := strconv.Atoi(port)
			if err != nil || n > 65535 {
				return "", fmt.Errorf("entry %d: invalid origin, port must be at most 65535", entry)
			}
			host += ":" + port
		}
		normalized := u.Scheme + "://" + host
		if !seen[normalized] {
			seen[normalized] = true
			origins = append(origins, normalized)
		}
	}
	return strings.Join(origins, " "), nil
}

// WithFrameAncestors replaces the default frame-ancestors 'self' /
// X-Frame-Options: SAMEORIGIN with the space-separated CSP source list from
// ParseFrameAncestors. With an empty list the old, self-only behavior remains.
func WithFrameAncestors(ancestors string) Option {
	return func(s *Server) { s.frameAncestors = ancestors }
}
