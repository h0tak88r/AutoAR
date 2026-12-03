package bbsa

// Scope parsing for a bugbounty.sa program's Notion "Scope" cell.
//
// The cell is prose the operator typed off the program page, one asset per
// line, almost always "Label: value":
//
//	Nearpay Dashboard: https://sa-dev.nearpay.io/
//	Nearpay Go Android: https://play.google.com/store/apps/details?id=io.nearpay.go
//	Nearpay All: https://*-sa-dev-*.nearpay.io
//	Nasaviation apps: apps.nasaviation.com
//
// Every shape in that data is classified explicitly, and anything that cannot
// become an honest catalog key is reported rather than coerced into one. A
// scope entry AutoAR widens is a report closed as out of scope.

import (
	"net/url"
	"strings"
)

// ScopeEntry is one parsed line of a Scope cell.
type ScopeEntry struct {
	// Label is the text before the colon ("Booking Portal"), "" when the line
	// carried none.
	Label string `json:"label,omitempty"`
	// Raw is the line's value exactly as written.
	Raw string `json:"raw"`
	// Kind is "host", "wildcard", "mobile" or "unsupported".
	Kind string `json:"kind"`
	// Value is the normalised asset: a hostname, a "*.host" wildcard, an
	// "android:<package>"/"ios:<id>" app reference, or "" when unsupported.
	Value string `json:"value,omitempty"`
	// Why explains an "unsupported" entry.
	Why string `json:"why,omitempty"`
}

// Scope entry kinds.
const (
	KindHost        = "host"
	KindWildcard    = "wildcard"
	KindMobile      = "mobile"
	KindUnsupported = "unsupported"
)

// appStoreHosts are the stores themselves. A scope line pointing at one names
// an app, not a web target: the host belongs to Google or Apple and is never
// in any program's scope.
var appStoreHosts = map[string]bool{
	"play.google.com":       true,
	"apps.apple.com":        true,
	"itunes.apple.com":      true,
	"appgallery.huawei.com": true,
}

// ParseScope splits a Scope cell into one entry per non-empty line.
func ParseScope(cell string) []ScopeEntry {
	var out []ScopeEntry
	for _, line := range strings.Split(strings.ReplaceAll(cell, "\r\n", "\n"), "\n") {
		if e, ok := parseScopeLine(line); ok {
			out = append(out, e)
		}
	}
	return out
}

// parseScopeLine classifies one line. ok is false for a blank line.
func parseScopeLine(line string) (ScopeEntry, bool) {
	line = strings.TrimSpace(strings.Trim(strings.TrimSpace(line), "•-* \t"))
	if line == "" {
		return ScopeEntry{}, false
	}
	label, value := splitLabel(line)
	e := ScopeEntry{Label: label, Raw: value}

	// App-store links name a mobile app.
	if app := mobileAsset(value); app != "" {
		e.Kind, e.Value = KindMobile, app
		return e, true
	}

	host := hostOf(value)
	if host == "" {
		e.Kind, e.Why = KindUnsupported, "no hostname in this line"
		return e, true
	}
	if appStoreHosts[strings.TrimPrefix(host, "*.")] {
		// An app-store host that mobileAsset could not read an id out of.
		e.Kind, e.Why = KindUnsupported, "app-store link without a readable app id"
		return e, true
	}
	switch {
	case strings.HasPrefix(host, "*.") && !strings.Contains(host[2:], "*"):
		e.Kind, e.Value = KindWildcard, host
	case strings.Contains(host, "*"):
		// An inner wildcard, e.g. "*-sa-dev-*.nearpay.io". The catalog keys on
		// a host or a "*." prefix and has no pattern form, and the only
		// reductions available ("*.nearpay.io", "nearpay.io") both cover hosts
		// this program never listed.
		e.Kind = KindUnsupported
		e.Why = "wildcard inside a label — the catalog has no pattern form, and widening it would claim scope the program never published"
	default:
		e.Kind, e.Value = KindHost, host
	}
	return e, true
}

// splitLabel separates "Label: value". A line with no colon, or whose colon is
// part of a scheme or a port, is all value.
func splitLabel(line string) (label, value string) {
	i := strings.Index(line, ":")
	if i < 0 {
		return "", line
	}
	// "https://x" and "host:8443" are values, not labels.
	if strings.HasPrefix(line[i:], "://") {
		return "", line
	}
	head, tail := strings.TrimSpace(line[:i]), strings.TrimSpace(line[i+1:])
	if head == "" || tail == "" {
		return "", line
	}
	// A label is words; a bare "host:port" head looks like a hostname and has
	// no spaces, so keep such a line whole.
	if !strings.ContainsAny(head, " \t") && strings.Contains(head, ".") {
		return "", line
	}
	return head, tail
}

// hostOf pulls the hostname out of a scope value: a URL, a bare host, a
// host:port, a trailing path — with any "*." kept, since the wildcard is the
// difference between "the apex" and "its subdomains".
func hostOf(v string) string {
	h := strings.ToLower(strings.TrimSpace(v))
	h = strings.Trim(h, "<>\"'`,;")
	if i := strings.Index(h, "://"); i >= 0 {
		h = h[i+3:]
	}
	if i := strings.IndexAny(h, "/?#"); i >= 0 {
		h = h[:i]
	}
	if i := strings.LastIndex(h, "@"); i >= 0 {
		h = h[i+1:]
	}
	if strings.Count(h, ":") == 1 {
		h = h[:strings.Index(h, ":")]
	}
	h = strings.Trim(h, ".")
	if h == "" || !strings.Contains(h, ".") || strings.ContainsAny(h, " \t%") {
		return ""
	}
	return h
}

// mobileAsset reads an app reference out of an app-store link:
// "android:<package>" from a Play Store id= query, "ios:<id>" from an App
// Store /id<N> path. "" when the value is not such a link.
func mobileAsset(v string) string {
	u, err := url.Parse(strings.TrimSpace(v))
	if err != nil || u.Host == "" {
		return ""
	}
	host := strings.ToLower(u.Host)
	switch {
	case host == "play.google.com" || host == "appgallery.huawei.com":
		if id := strings.TrimSpace(u.Query().Get("id")); id != "" {
			return "android:" + id
		}
		if id := strings.TrimSpace(u.Query().Get("pkgName")); id != "" {
			return "android:" + id
		}
	case host == "apps.apple.com" || host == "itunes.apple.com":
		for _, seg := range strings.Split(u.Path, "/") {
			if strings.HasPrefix(seg, "id") && len(seg) > 2 && isDigits(seg[2:]) {
				return "ios:" + seg[2:]
			}
		}
	}
	return ""
}

func isDigits(s string) bool {
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return s != ""
}

// Assets folds parsed entries onto a Program, deduped and order-preserving.
func (p *Program) Assets(entries []ScopeEntry) {
	p.Scope = entries
	seen := map[string]bool{}
	add := func(dst *[]string, v string) {
		if v == "" || seen[v] {
			return
		}
		seen[v] = true
		*dst = append(*dst, v)
	}
	for _, e := range entries {
		switch e.Kind {
		case KindHost, KindWildcard:
			add(&p.Hosts, e.Value)
		case KindMobile:
			add(&p.MobileAssets, e.Value)
		default:
			add(&p.Unrepresentable, e.Raw)
		}
	}
}
