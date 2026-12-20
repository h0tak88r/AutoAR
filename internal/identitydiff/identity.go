package identitydiff

// Identity extraction and comparison. The hard rule: nothing reversible leaves
// this package. We read the Authorization header and the identity-bearing
// cookies of a request, but we report only booleans, the auth *scheme* name
// (never its credential), cookie *names* (never their values), and a short,
// non-reversible SHA-256 fingerprint of the combined identity material. Two
// requests carrying the same identity get the same fingerprint; two different
// identities get different fingerprints — and from the fingerprint alone you
// cannot recover the token.

import (
	"crypto/sha256"
	"encoding/hex"
	"sort"
	"strings"
)

// fingerprintLen is how many hex chars of the SHA-256 we expose. Short enough
// to be a label, far too short and one-way to be reversed into a token.
const fingerprintLen = 12

// identityCookieHints mark a cookie as identity-bearing by name. Matched as a
// case-insensitive substring, so "PHPSESSID", "jsessionid", "connect.sid" and
// "access_token" are all caught.
var identityCookieHints = []string{
	"session", "sess", "sid", "auth", "token", "jwt", "sso", "login",
	"identity", "account", "user", "access", "refresh", "remember",
}

// IdentitySummary is the privacy-safe view of one request's auth identity.
type IdentitySummary struct {
	HasAuthHeader bool     `json:"has_auth_header"`
	AuthScheme    string   `json:"auth_scheme,omitempty"` // e.g. "Bearer" — scheme only, never the credential
	CookieNames   []string `json:"cookie_names,omitempty"`
	IDCookieNames []string `json:"identity_cookie_names,omitempty"`
	HasIdentity   bool     `json:"has_identity"`
	Fingerprint   string   `json:"fingerprint,omitempty"` // short, non-reversible SHA-256 prefix of the identity material
}

// looksLikeIdentityCookie reports whether a cookie name suggests it carries
// identity.
func looksLikeIdentityCookie(name string) bool {
	n := strings.ToLower(name)
	for _, hint := range identityCookieHints {
		if strings.Contains(n, hint) {
			return true
		}
	}
	return false
}

// authScheme returns the scheme word of an Authorization header value, e.g.
// "Bearer abc" -> "Bearer". The credential itself is discarded here and never
// returned.
func authScheme(v string) string {
	v = strings.TrimSpace(v)
	if v == "" {
		return ""
	}
	if sp := strings.IndexByte(v, ' '); sp > 0 {
		return v[:sp]
	}
	return "token" // a bare opaque credential with no scheme word
}

// summarizeIdentity reads the auth identity out of a request without ever
// surfacing a secret value.
func summarizeIdentity(r *Request) IdentitySummary {
	s := IdentitySummary{}
	var material []string

	if authz := r.Headers.get("Authorization"); strings.TrimSpace(authz) != "" {
		s.HasAuthHeader = true
		s.AuthScheme = authScheme(authz)
		material = append(material, "authorization="+authz)
	}

	names := make([]string, 0, len(r.Cookies))
	for name := range r.Cookies {
		names = append(names, name)
	}
	sort.Strings(names)
	s.CookieNames = names
	for _, name := range names {
		if looksLikeIdentityCookie(name) {
			s.IDCookieNames = append(s.IDCookieNames, name)
			material = append(material, "cookie:"+name+"="+r.Cookies[name])
		}
	}

	if len(material) > 0 {
		s.HasIdentity = true
		s.Fingerprint = fingerprint(material)
	}
	return s
}

// fingerprint hashes the sorted identity material into a short hex prefix. The
// inputs are the only place a raw credential is ever touched; only the one-way
// digest prefix escapes.
func fingerprint(material []string) string {
	sort.Strings(material)
	sum := sha256.Sum256([]byte(strings.Join(material, "\n")))
	h := hex.EncodeToString(sum[:])
	if len(h) > fingerprintLen {
		h = h[:fingerprintLen]
	}
	return h
}

// IdentityDiff compares the two requests' identities.
type IdentityDiff struct {
	A            IdentitySummary `json:"a"`
	B            IdentitySummary `json:"b"`
	SameIdentity bool            `json:"same_identity"`
	BothAnon     bool            `json:"both_anonymous"`
	Note         string          `json:"note,omitempty"`
}

// compareIdentity builds the IdentityDiff from two request summaries.
func compareIdentity(a, b *Request) IdentityDiff {
	d := IdentityDiff{A: summarizeIdentity(a), B: summarizeIdentity(b)}
	switch {
	case !d.A.HasIdentity && !d.B.HasIdentity:
		d.BothAnon = true
		d.Note = "neither request carried an auth identity"
	case d.A.HasIdentity && d.B.HasIdentity && d.A.Fingerprint == d.B.Fingerprint:
		d.SameIdentity = true
		d.Note = "both requests carry the same auth identity"
	case !d.A.HasIdentity || !d.B.HasIdentity:
		d.Note = "one request is anonymous, the other authenticated"
	default:
		d.Note = "the two requests carry different auth identities"
	}
	return d
}
