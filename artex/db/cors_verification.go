package db

import (
	"bufio"
	"fmt"
	"net/http"
	"net/netip"
	"net/textproto"
	"strconv"
	"strings"
)

// ValidateBrowserOrigin validates an Origin header value as a browser origin
// serialized by RFC 6454 / the Fetch standard. The opaque origin "null" is
// valid and is handled separately from network origins. The Fetch grammar is
// intentionally stricter than a general URL parser: browser serialization is
// lowercase ASCII, uses canonical IP literals, and omits default ports.
func ValidateBrowserOrigin(raw string) error {
	if raw == "" {
		return fmt.Errorf("origin is empty")
	}
	if raw == "null" {
		return nil
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] < 0x21 || raw[i] > 0x7e {
			return fmt.Errorf("origin contains a non-ASCII or whitespace byte")
		}
	}

	separator := strings.Index(raw, "://")
	if separator <= 0 {
		return fmt.Errorf("origin must be a serialized origin")
	}
	scheme := raw[:separator]
	if !validSerializedScheme(scheme) {
		return fmt.Errorf("origin scheme is not a lowercase serialized scheme")
	}
	authority := raw[separator+3:]
	if authority == "" {
		return fmt.Errorf("origin host is empty")
	}

	host, port, hasPort, err := splitSerializedAuthority(authority)
	if err != nil {
		return err
	}
	if err := validateSerializedHost(host); err != nil {
		return err
	}
	if hasPort {
		if err := validateSerializedPort(port); err != nil {
			return err
		}
		if port == defaultOriginPort(scheme) {
			return fmt.Errorf("origin must omit the default port")
		}
	}
	return nil
}

func validSerializedScheme(scheme string) bool {
	if scheme == "" || scheme[0] < 'a' || scheme[0] > 'z' {
		return false
	}
	for i := 1; i < len(scheme); i++ {
		c := scheme[i]
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '+' && c != '-' && c != '.' {
			return false
		}
	}
	return true
}

func splitSerializedAuthority(authority string) (host, port string, hasPort bool, err error) {
	if strings.HasPrefix(authority, "[") {
		close := strings.IndexByte(authority, ']')
		if close < 0 {
			return "", "", false, fmt.Errorf("origin IPv6 host is not bracketed")
		}
		rest := authority[close+1:]
		if rest != "" && rest[0] != ':' {
			return "", "", false, fmt.Errorf("origin has an invalid authority")
		}
		if rest != "" {
			return authority[1:close], rest[1:], true, nil
		}
		return authority[1:close], "", false, nil
	}
	if strings.ContainsAny(authority, "[]/@\\/?#") {
		return "", "", false, fmt.Errorf("origin authority contains an invalid character")
	}
	if colon := strings.IndexByte(authority, ':'); colon >= 0 {
		return authority[:colon], authority[colon+1:], true, nil
	}
	return authority, "", false, nil
}

func validateSerializedHost(host string) error {
	if host == "" {
		return fmt.Errorf("origin host is empty")
	}
	if strings.Contains(host, ":") {
		addr, err := netip.ParseAddr(host)
		if err != nil || !addr.Is6() || addr.String() != host {
			return fmt.Errorf("origin IPv6 host is not canonical")
		}
		return nil
	}
	// The Fetch host parser runs the IPv4 parser whenever the last label is a
	// number, and rejects the host when that fails. Legacy spellings such as
	// 0x7f.1, 1.2.3.4.5 or 2130706433 are parsed by a browser into a dotted
	// quad and serialized in that form, so they never appear as an origin. A
	// numeric host is therefore only serialized when it is already canonical.
	if labels := strings.Split(host, "."); isNumericLabel(labels[len(labels)-1]) {
		addr, err := netip.ParseAddr(host)
		if err != nil || !addr.Is4() || addr.String() != host {
			return fmt.Errorf("origin IPv4 host is not canonical")
		}
		return nil
	}
	for _, label := range strings.Split(host, ".") {
		if label == "" || !isSerializedDomainLabel(label) {
			return fmt.Errorf("origin host is not a serialized domain")
		}
	}
	return nil
}

// isNumericLabel reports whether label is one or more ASCII digits. A
// non-empty all-digit label sends the Fetch host parser down the IPv4 path.
func isNumericLabel(label string) bool {
	if label == "" {
		return false
	}
	for i := 0; i < len(label); i++ {
		if label[i] < '0' || label[i] > '9' {
			return false
		}
	}
	return true
}

func isSerializedDomainLabel(label string) bool {
	if !isLowerAlphaNum(label[0]) || !isLowerAlphaNum(label[len(label)-1]) {
		return false
	}
	for i := 1; i < len(label)-1; i++ {
		if !isLowerAlphaNum(label[i]) && label[i] != '-' {
			return false
		}
	}
	return true
}

func isLowerAlphaNum(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
}

func validateSerializedPort(port string) error {
	if port == "" || len(port) > 5 || (len(port) > 1 && port[0] == '0') {
		return fmt.Errorf("origin port is not a serialized port")
	}
	for i := 0; i < len(port); i++ {
		if port[i] < '0' || port[i] > '9' {
			return fmt.Errorf("origin port is not a serialized port")
		}
	}
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil || n > 65535 {
		return fmt.Errorf("origin port is out of range")
	}
	return nil
}

func defaultOriginPort(scheme string) string {
	switch scheme {
	case "http", "ws":
		return "80"
	case "https", "wss":
		return "443"
	case "ftp":
		return "21"
	default:
		return ""
	}
}

// ValidateCORSProof validates the request Origin and the response CORS
// headers that claim to authorize it.
func ValidateCORSProof(reqHeaders, respHeaders http.Header) error {
	origin, err := singleHeaderValue(reqHeaders, "Origin")
	if err != nil {
		return fmt.Errorf("invalid Origin header: %w", err)
	}
	if err := ValidateBrowserOrigin(origin); err != nil {
		return fmt.Errorf("invalid Origin header: %w", err)
	}

	acao, err := singleHeaderValue(respHeaders, "Access-Control-Allow-Origin")
	if err != nil {
		return fmt.Errorf("invalid Access-Control-Allow-Origin header: %w", err)
	}
	acao = strings.TrimSpace(acao)
	if acao == "" {
		return fmt.Errorf("Access-Control-Allow-Origin is empty")
	}

	acac, err := singleHeaderValueOptional(respHeaders, "Access-Control-Allow-Credentials")
	if err != nil {
		return fmt.Errorf("invalid Access-Control-Allow-Credentials header: %w", err)
	}
	if acao == "*" && strings.EqualFold(strings.TrimSpace(acac), "true") {
		return fmt.Errorf("wildcard Access-Control-Allow-Origin is invalid with credentials")
	}
	if acao != "*" && acao != origin {
		return fmt.Errorf("Access-Control-Allow-Origin %q does not match Origin %q", acao, origin)
	}
	return nil
}

// ValidateCORSProofHeads parses the raw request and response head blocks used
// by traffic evidence and validates their CORS headers.
func ValidateCORSProofHeads(reqHead, respHead string) error {
	reqHeaders, err := parseStoredHeaders(reqHead)
	if err != nil {
		return fmt.Errorf("invalid request head: %w", err)
	}
	respHeaders, err := parseStoredHeaders(respHead)
	if err != nil {
		return fmt.Errorf("invalid response head: %w", err)
	}
	return ValidateCORSProof(reqHeaders, respHeaders)
}

// IsCORSFinding reports whether vulnclass identifies a CORS finding. Finding
// class is the canonical vulnerability type stored on a findings row; task
// categories are not part of this decision.
func IsCORSFinding(vulnClass string) bool {
	for _, token := range strings.FieldsFunc(strings.ToLower(strings.TrimSpace(vulnClass)), func(r rune) bool {
		return r < 'a' || r > 'z'
	}) {
		if token == "cors" {
			return true
		}
	}
	return false
}

func singleHeaderValue(headers http.Header, name string) (string, error) {
	values := headerValues(headers, name)
	if len(values) == 0 {
		return "", fmt.Errorf("header is missing")
	}
	if len(values) != 1 {
		return "", fmt.Errorf("header has multiple values")
	}
	return values[0], nil
}

func singleHeaderValueOptional(headers http.Header, name string) (string, error) {
	values := headerValues(headers, name)
	if len(values) == 0 {
		return "", nil
	}
	if len(values) != 1 {
		return "", fmt.Errorf("header has multiple values")
	}
	return values[0], nil
}

// headerValues performs a case-insensitive lookup even for maps constructed
// directly by callers rather than through Header.Set, while preserving duplicate
// values so malformed CORS responses fail closed.
func headerValues(headers http.Header, name string) []string {
	var values []string
	for key, current := range headers {
		if strings.EqualFold(key, name) {
			values = append(values, current...)
		}
	}
	return values
}

// parseStoredHeaders parses the first-line-prefixed raw header format used by
// traffic evidence. MIMEHeader is deliberately used here instead of splitting
// on colons so folded/malformed header lines follow the standard parser.
func parseStoredHeaders(raw string) (http.Header, error) {
	raw = strings.ReplaceAll(raw, "\r\n", "\n")
	raw = strings.ReplaceAll(raw, "\r", "\n")
	lineEnd := strings.IndexByte(raw, '\n')
	if lineEnd < 0 {
		return nil, fmt.Errorf("missing HTTP start line")
	}
	headerBlock := strings.ReplaceAll(raw[lineEnd+1:], "\n", "\r\n") + "\r\n"
	mime, err := textproto.NewReader(bufio.NewReader(strings.NewReader(headerBlock))).ReadMIMEHeader()
	if err != nil {
		return nil, err
	}
	return http.Header(mime), nil
}
