package db

import (
	"strings"
	"unicode"
)

// coverageRiskAreaAliases maps reviewed human-readable risk labels (after
// case/punctuation/whitespace normalization via canonicalRiskAliasKey) to one
// or more canonical coverage risk classes. Unknown labels are never fuzzy-
// matched; they pass through unchanged as their own normalized class.
var coverageRiskAreaAliases = map[string][]string{
	// Authentication / Session Management -> authn_authz
	"authentication session management":            {"authn_authz"},
	"authentication and session management":        {"authn_authz"},
	"authentication":                               {"authn_authz"},
	"session management":                           {"authn_authz"},
	"authn":                                        {"authn_authz"},
	"authz":                                        {"authn_authz"},
	"authentication authorization":                 {"authn_authz"},
	"authentication and authorization":             {"authn_authz"},
	"broken authentication":                        {"authn_authz"},
	"broken authentication session management":     {"authn_authz"},
	"broken authentication and session management": {"authn_authz"},

	// Broken Access Control (IDOR/BOLA) -> idor_bola
	"broken access control idor bola":        {"idor_bola"},
	"broken access control":                  {"idor_bola"},
	"access control":                         {"idor_bola"},
	"idor":                                   {"idor_bola"},
	"bola":                                   {"idor_bola"},
	"idor bola":                              {"idor_bola"},
	"bola idor":                              {"idor_bola"},
	"broken object level authorization":      {"idor_bola"},
	"broken object level authorization bola": {"idor_bola"},
	"insecure direct object reference":       {"idor_bola"},
	"insecure direct object references":      {"idor_bola"},
	"insecure direct object reference idor":  {"idor_bola"},
	"insecure direct object references idor": {"idor_bola"},

	// Mass Assignment / SSRF / Business Logic -> business_logic + ssrf
	"mass assignment ssrf business logic": {"business_logic", "ssrf"},
	"mass assignment":                     {"business_logic"},
	"mass assignment business logic":      {"business_logic"},
	"business logic":                      {"business_logic"},
	"business logic flaws":                {"business_logic"},
	"business logic vulnerabilities":      {"business_logic"},
	"server side request forgery":         {"ssrf"},
	"server side request forgery ssrf":    {"ssrf"},

	// Security Misconfiguration / Information Disclosure -> misconfig
	"security misconfiguration information disclosure":     {"misconfig"},
	"security misconfiguration and information disclosure": {"misconfig"},
	"security misconfiguration":                            {"misconfig"},
	"information disclosure":                               {"misconfig"},
	"misconfiguration":                                     {"misconfig"},

	// Sensitive Information Exposure / Secrets Leakage -> secrets_leakage
	"sensitive information exposure secrets leakage":     {"secrets_leakage"},
	"sensitive information exposure and secrets leakage": {"secrets_leakage"},
	"sensitive information exposure":                     {"secrets_leakage"},
	"sensitive data exposure":                            {"secrets_leakage"},
	"secrets leakage":                                    {"secrets_leakage"},
	"secret leakage":                                     {"secrets_leakage"},
	"secrets exposure":                                   {"secrets_leakage"},
	"secret exposure":                                    {"secrets_leakage"},
}

func canonicalRiskAliasKey(norm string) string {
	var b strings.Builder
	b.Grow(len(norm))
	prevSpace := true
	for _, r := range norm {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			b.WriteRune(unicode.ToLower(r))
			prevSpace = false
			continue
		}
		if !prevSpace {
			b.WriteByte(' ')
			prevSpace = true
		}
	}
	return strings.TrimSpace(b.String())
}

// CanonicalCoverageRiskAreas maps a raw risk area or goal vulnclass to one or
// more canonical coverage risk classes. Lookup is case-, punctuation-, and
// whitespace-insensitive against the explicit reviewed alias table; unknown
// labels are returned unchanged (after normRiskArea) as a single-element slice.
func CanonicalCoverageRiskAreas(raw string) []string {
	norm := normRiskArea(raw)
	if norm == "" {
		return nil
	}
	if key := canonicalRiskAliasKey(norm); key != "" {
		if mapped, ok := coverageRiskAreaAliases[key]; ok {
			out := make([]string, len(mapped))
			copy(out, mapped)
			return out
		}
	}
	return []string{norm}
}

func expandCanonicalRiskAreas(raws []string) []string {
	out := make([]string, 0, len(raws))
	for _, raw := range raws {
		out = append(out, CanonicalCoverageRiskAreas(raw)...)
	}
	return out
}

func mandatoryRiskAreaSeen(seen map[string]bool, norm string) bool {
	if seen[norm] {
		return true
	}
	canon := CanonicalCoverageRiskAreas(norm)
	if len(canon) == 0 {
		return false
	}
	for _, c := range canon {
		if !seen[c] {
			return false
		}
	}
	return true
}
