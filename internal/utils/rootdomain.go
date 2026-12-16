package utils

import (
	"net"
	"strings"

	"golang.org/x/net/publicsuffix"
)

// HostOf strips a scheme, userinfo, path, query and port from a URL or host,
// lower-cased; IPv6 brackets are removed.
func HostOf(s string) string {
	h := strings.ToLower(strings.TrimSpace(s))
	if i := strings.Index(h, "://"); i >= 0 {
		h = h[i+3:]
	}
	if i := strings.IndexAny(h, "/?#"); i >= 0 {
		h = h[:i]
	}
	if i := strings.LastIndex(h, "@"); i >= 0 {
		h = h[i+1:]
	}
	if host, _, err := net.SplitHostPort(h); err == nil {
		h = host
	}
	return strings.TrimSuffix(strings.Trim(h, "[]"), ".")
}

// RootDomain returns the registrable domain of a URL or host (eTLD+1 from the
// public suffix list): www.shop.example.co.uk → example.co.uk. An IP, a bare
// suffix or a name with no known suffix comes back as its host. Taking the
// last two labels, as the old helpers did, gave "co.uk" for every .co.uk
// target and wrote their results into one shared folder.
func RootDomain(s string) string {
	h := HostOf(s)
	if h == "" || net.ParseIP(h) != nil {
		return h
	}
	if root, err := publicsuffix.EffectiveTLDPlusOne(h); err == nil {
		return root
	}
	return h
}
