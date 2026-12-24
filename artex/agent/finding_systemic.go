package agent

import (
	"net/url"
	"regexp"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// Weaknesses of a server's configuration show on every page of a host. Reported
// page by page they fill the list with one defect, so they are keyed by the host
// and by exactly what is missing. Another host stays a finding of its own: its
// address would be lost in the first one.

var systemicHeaders = []struct {
	name string
	re   *regexp.Regexp
}{
	{"hsts", regexp.MustCompile(` hsts | strict transport security `)},
	{"csp", regexp.MustCompile(` csp | content security policy `)},
	{"xfo", regexp.MustCompile(` x frame options `)},
	{"nosniff", regexp.MustCompile(` x content type options | nosniff `)},
	{"referrer", regexp.MustCompile(` referrer policy `)},
	{"permissions", regexp.MustCompile(` permissions policy `)},
	{"httponly", regexp.MustCompile(` http ?only `)},
	{"secure", regexp.MustCompile(` secure (?:flag|attribute) | (?:httponly|samesite) (?:and |or )?secure `)},
	{"samesite", regexp.MustCompile(` same ?site `)},
}

var (
	systemicMissingRe = regexp.MustCompile(` missing | lacks?(?:ing)? | absent | absence | without | no | not set | not enabled `)
	systemicGeneralRe = regexp.MustCompile(` (?:http )?security (?:response )?headers? `)
	systemicBannerRe  = regexp.MustCompile(` (?:server|software|web server) (?:version|banner|header) (?:disclosure|disclosed|exposed|exposure|leak|leakage) | x powered by `)
	systemicTLSRe     = regexp.MustCompile(` (?:weak|outdated|deprecated|insecure|obsolete) (?:ssl|tls)(?: |$)`)
	// Words of a defect that a page has, whatever header made it possible.
	systemicOtherRe = regexp.MustCompile(` (?:xss|scripting|inject[a-z]*|bypass[a-z]*|hijack[a-z]*|steal[a-z]*|theft|takeover|csrf|forgery|rce|execution|smuggl[a-z]*|fixation|clickjacking|cors|credentials?|passwords?|secrets?|keys?) `)
	// Explicit vulnerability classes that must never collapse into a systemic
	// configuration finding even when the finding name mentions a missing header.
	systemicOtherClassRe = regexp.MustCompile(` (?:sqli|nosqli|cmdi|ssti|xxe|ssrf|xsrf|idor|bola|bfla|lfi|rfi|crlf|redos|dos|ddos|toctou|desync|privesc|bruteforce|(?:open|unvalidated|url) redirect(?:ion)?|(?:path|directory) traversal|file (?:read|write|upload|inclusion)|unrestricted (?:file )?upload|broken (?:access|auth|object|function)|access control|privilege escalation|missing auth(?:entication|orization)|deserializ[a-z]*|prototype pollution|cache poison[a-z]*|race condition|(?:buffer|heap) overflow|use after free|format string|memory corruption|(?:account|user) enumeration) `)
	systemicCWERe        = regexp.MustCompile(`\bcwe (\d+)\b`)
)

var systemicCWEs = map[string]bool{
	"16":   true, // Configuration
	"200":  true, // Exposure of Sensitive Information (e.g. server banner)
	"311":  true, // Missing Encryption of Sensitive Data
	"319":  true, // Cleartext Transmission of Sensitive Information (HSTS)
	"326":  true, // Inadequate Encryption Strength (TLS)
	"327":  true, // Use of a Broken or Risky Cryptographic Algorithm (TLS)
	"328":  true, // Use of Weak Hash
	"497":  true, // Exposure of Sensitive System Information (server banner)
	"523":  true, // Unprotected Transport of Credentials
	"525":  true, // Use of Web Browser Cache Containing Sensitive Information
	"614":  true, // Sensitive Cookie in HTTPS Session Without 'Secure' Attribute
	"693":  true, // Protection Mechanism Failure (security headers)
	"757":  true, // Selection of Less-Secure Algorithm During Negotiation (TLS)
	"1004": true, // Sensitive Cookie Without 'HttpOnly' Flag
	"1275": true, // Sensitive Cookie with Improper SameSite Attribute
}

func systemicClassExcluded(vulnClass string) bool {
	vc := " " + strings.ReplaceAll(normalizeFingerprintToken(vulnClass), "_", " ") + " "
	if strings.TrimSpace(vc) == "" {
		return false
	}
	if systemicOtherRe.MatchString(vc) || systemicOtherClassRe.MatchString(vc) {
		return true
	}
	for _, m := range systemicCWERe.FindAllStringSubmatch(vc, -1) {
		if len(m) == 2 && !systemicCWEs[m[1]] {
			return true
		}
	}
	return false
}

// systemicFindingKey returns the key of a configuration weakness, "" for any
// other finding and when no URL names the host.
func systemicFindingKey(in db.RecordFindingInput, corpus string) string {
	if systemicClassExcluded(in.VulnClass) {
		return ""
	}
	name := " " + strings.ReplaceAll(normalizeFingerprintToken(in.Name), "_", " ") + " "
	if strings.TrimSpace(name) == "" || systemicOtherRe.MatchString(name) {
		return ""
	}
	var what []string
	switch {
	case systemicMissingRe.MatchString(name):
		for _, h := range systemicHeaders {
			if h.re.MatchString(name) {
				what = append(what, h.name)
			}
		}
		if len(what) == 0 && systemicGeneralRe.MatchString(name) {
			what = []string{"headers"}
		}
	case systemicBannerRe.MatchString(name):
		what = []string{"banner"}
	case systemicTLSRe.MatchString(name):
		what = []string{"tls"}
	}
	if len(what) == 0 {
		return ""
	}
	// Every URL has to name the same host: a list of hosts is not one of them.
	host := ""
	for _, raw := range fpURLRe.FindAllString(corpus, -1) {
		u, err := url.Parse(strings.TrimRight(raw, ".,;:!?)"))
		if err != nil {
			return ""
		}
		h := canonicalURLHost(u)
		if h == "" || host != "" && h != host {
			return ""
		}
		host = h
	}
	if host == "" {
		return ""
	}
	return "systemic\x00" + strings.Join(what, ",") + "\x00" + host
}
