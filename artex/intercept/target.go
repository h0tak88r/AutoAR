package intercept

import (
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"unicode"

	"golang.org/x/net/idna"
)

// Kinds of target.
const (
	TargetDomain = "domain"
	TargetIP     = "ip"
	TargetCIDR   = "cidr"
)

// Target is one network target a tool call declares, in normalised form. With
// its scope, Host and Port are the key of a pin and of an approval request;
// path, query and scheme are never part of it.
type Target struct {
	Kind string // domain | ip | cidr
	Host string // lower-case punycode name, canonical IP literal, or masked CIDR
	Port int    // 0 = port not declared
}

// schemePorts are the default ports of the schemes a target is usually written
// with. A URL of another scheme without an explicit port has port 0.
var schemePorts = map[string]int{"http": 80, "https": 443, "ws": 80, "wss": 443, "ftp": 21}

// hostProfile maps a name the way a lookup does (case, width, punycode). It is
// idna.Lookup, the profile db.CanonicalInterceptDomain applies to asset rules,
// so a target and a rule written the same way canonicalize the same way. It
// applies the STD3 rules: a label with an underscore is refused, and
// normalizeHost then keeps the name lower-cased as written.
var hostProfile = idna.Lookup

// NormalizeTarget parses one target written as a URL with a scheme, or as a
// host, host:port, [IPv6]:port, IP literal or CIDR. The name is lower-cased, its
// trailing dots, userinfo and IPv6 brackets are removed, the host of a URL is
// percent-decoded, an IPv4-mapped IPv6 address is unmapped, the decimal, hex, octal and short forms of an IPv4
// address become dotted, and a Unicode name becomes punycode. The port is the
// explicit one, else the default of the scheme, else 0.
func NormalizeTarget(raw string) (Target, bool) {
	raw = strings.TrimSpace(raw)
	def, isURL := 0, false
	if i := strings.Index(raw, "://"); i > 0 {
		isURL = true
		def = schemePorts[toLowerFast(raw[:i])]
		raw = raw[i+3:]
		if end := strings.IndexAny(raw, "/?#"); end >= 0 {
			raw = raw[:end]
		}
		raw = raw[strings.LastIndexByte(raw, '@')+1:]
	}
	host, port := raw, ""
	switch {
	case strings.HasPrefix(raw, "["):
		end := strings.IndexByte(raw, ']')
		if end < 0 {
			return Target{}, false
		}
		host = raw[1:end]
		// RFC 3986 allows only an address literal between brackets. A bracketed
		// value that does not parse as one is not a host: a regex character
		// class in a command (`https://[0-9a-f]{32}@…`) or an identifier
		// subscript reaches this branch, and reading it as a name raises an
		// approval for a target nothing can connect to.
		if _, err := netip.ParseAddr(host); err != nil {
			return Target{}, false
		}
		if rest := raw[end+1:]; rest != "" {
			if rest[0] != ':' {
				return Target{}, false
			}
			port = rest[1:]
		}
	case strings.Count(raw, ":") == 1:
		host, port, _ = strings.Cut(raw, ":")
	}
	if isURL && !strings.HasPrefix(raw, "[") && strings.IndexByte(host, '%') >= 0 {
		// A client decodes a percent-encoded host before it resolves it.
		if decoded, err := url.PathUnescape(host); err == nil {
			host = decoded
		}
	}
	t := Target{Port: def}
	if port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return Target{}, false
		}
		t.Port = n
	}
	var ok bool
	t.Kind, t.Host, ok = normalizeHost(host, true)
	return t, ok
}

// toLowerFast avoids allocating when s is already lowercase ASCII.
func toLowerFast(s string) string {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' || c >= 0x80 {
			return strings.ToLower(s)
		}
	}
	return s
}

// isPlainLowerASCIIHost reports whether h is a non-empty lowercase ASCII DNS
// name containing no punycode labels ("xn--"), for which idna.Lookup.ToASCII is
// guaranteed to be the identity function.
func isPlainLowerASCIIHost(h string) bool {
	if len(h) == 0 || len(h) > 253 {
		return false
	}
	labelStart := 0
	for i := 0; i <= len(h); i++ {
		if i == len(h) || h[i] == '.' {
			labelLen := i - labelStart
			if labelLen == 0 || labelLen > 63 {
				return false
			}
			if h[labelStart] == '-' || h[i-1] == '-' {
				return false
			}
			if labelLen >= 4 && h[labelStart] == 'x' && h[labelStart+1] == 'n' && h[labelStart+2] == '-' && h[labelStart+3] == '-' {
				return false
			}
			labelStart = i + 1
			continue
		}
		c := h[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
			return false
		}
	}
	return true
}

// normalizeHost returns the kind and the canonical form of a host. numeric
// accepts the forms of an IPv4 address that are not dotted decimal
// (2130706433, 0x7f000001, 0177.0.0.1, 127.1), which a URL host may use; in
// free text they would turn every number into an address.
func normalizeHost(raw string, numeric bool) (kind, host string, ok bool) {
	h := strings.TrimRight(toLowerFast(strings.TrimSpace(raw)), ".")
	if h == "" {
		return "", "", false
	}
	if strings.IndexByte(h, '/') >= 0 {
		p, err := netip.ParsePrefix(h)
		if err != nil {
			return "", "", false
		}
		return TargetCIDR, p.Masked().String(), true
	}
	if a, err := netip.ParseAddr(h); err == nil {
		return TargetIP, a.Unmap().WithZone("").String(), true
	}
	if numeric && h[0] >= '0' && h[0] <= '9' {
		if a, ok := parseIPv4Forms(h); ok {
			return TargetIP, a.String(), true
		}
	}
	if isPlainLowerASCIIHost(h) {
		return TargetDomain, h, true
	}
	// A name the profile refuses is kept as written: it then fails to resolve and
	// the call is blocked, instead of passing as a call without a target.
	if name, err := hostProfile.ToASCII(h); err == nil && name != "" {
		h = name
	}
	return TargetDomain, h, true
}

// parseIPv4Forms reads an IPv4 address the way inet_aton does: one to four
// parts, each decimal, hex (0x) or octal (leading 0), the last one filling the
// remaining bytes.
func parseIPv4Forms(s string) (netip.Addr, bool) {
	if s == "" || s[0] < '0' || s[0] > '9' {
		return netip.Addr{}, false
	}
	var parts [4]string
	nParts := 0
	rem := s
	for {
		if nParts == 4 {
			return netip.Addr{}, false
		}
		dot := strings.IndexByte(rem, '.')
		if dot < 0 {
			parts[nParts] = rem
			nParts++
			break
		}
		parts[nParts] = rem[:dot]
		nParts++
		rem = rem[dot+1:]
	}
	var v uint64
	for n := 0; n < nParts; n++ {
		p := parts[n]
		base := 10
		switch {
		case strings.HasPrefix(p, "0x"):
			p, base = p[2:], 16
		case len(p) > 1 && p[0] == '0':
			p, base = p[1:], 8
		}
		x, err := strconv.ParseUint(p, base, 32)
		if err != nil {
			return netip.Addr{}, false
		}
		if n < nParts-1 {
			if x > 255 {
				return netip.Addr{}, false
			}
			v = v<<8 | x
			continue
		}
		rest := uint(8 * (4 - n))
		if x >= 1<<rest {
			return netip.Addr{}, false
		}
		v = v<<rest | x
	}
	return netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)}), true
}

// validHostname reports whether h is a plain DNS name: labels of letters,
// digits, hyphen and underscore. A wildcard or a pattern is not one.
func validHostname(h string) bool {
	if len(h) > 253 {
		return false
	}
	for label := range strings.SplitSeq(h, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range []byte(label) {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
				return false
			}
		}
	}
	return true
}

// urlHostDotReplacer normalizes Unicode IDNA label separators to ASCII ".".
var urlHostDotReplacer = strings.NewReplacer("\u3002", ".", "\uff0e", ".", "\uff61", ".")

// extractableURLHostname reports whether h (the normalized domain host of a
// URL parsed out of a command) should be kept as a declared target for the
// target gate and block rules. In addition to plain ASCII/punycode hostnames
// accepted by validHostname, it accepts multi-label names where whole-name
// IDNA failed due to a refused label (such as an underscore, leading hyphen,
// "--" at positions 3-4, or invalid punycode) alongside valid DNS/IDNA labels,
// while still rejecting shell metacharacters, wildcards, and template syntax.
// Exemptions, pins, and scope grants keep strict validHostname checks.
func extractableURLHostname(h string) bool {
	if validHostname(h) {
		return true
	}
	h = strings.TrimRight(urlHostDotReplacer.Replace(h), ".")
	if h == "" || len(h) > 253 {
		return false
	}
	labels := strings.Split(h, ".")
	if len(labels) < 2 {
		return false
	}
	// Require the final label (TLD) to be a valid DNS/IDNA label so fragments
	// like "https://--flag" or punctuation junk are not treated as hosts.
	last := labels[len(labels)-1]
	if last == "" {
		return false
	}
	if ascii, err := hostProfile.ToASCII(last); err == nil && ascii != "" {
		last = ascii
	}
	if !validHostname(last) {
		return false
	}
	totalLen := 0
	for i, label := range labels {
		if label == "" {
			return false
		}
		if i > 0 {
			totalLen++
		}
		if ascii, err := hostProfile.ToASCII(label); err == nil && ascii != "" && validHostname(ascii) {
			totalLen += len(ascii)
			continue
		}
		if len(label) > 63 {
			return false
		}
		hasAlnum := false
		for _, r := range label {
			switch {
			case unicode.IsLetter(r) || unicode.IsDigit(r):
				hasAlnum = true
			case unicode.IsMark(r) || r == '-' || r == '_':
			default:
				return false
			}
		}
		if !hasAlnum {
			return false
		}
		totalLen += len(label)
	}
	return totalLen <= 253
}
