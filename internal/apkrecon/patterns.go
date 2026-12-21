package apkrecon

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// patterns.go: embedded-URL and embedded-secret extraction. The secret rules
// are the credential-bearing families from the browser engine's ANDROID_RULES
// (internal/api/ui/apkauditor/src/core/engine.js) — AWS, Google API key /
// OAuth token, Stripe, GitHub, SendGrid, Mailgun, Slack webhook, JWT, private
// key, and the generic hardcoded password/secret/token rules. Every match is
// REDACTED to a short prefix + length before it is stored; the raw value is
// used only to de-duplicate, in memory, and is never returned or logged.

// secretRule is one named secret detector.
type secretRule struct {
	id      string
	name    string
	re      *regexp.Regexp
	generic bool // apply the binary-noise sanity filter (looksLikeRealSecret)
}

var secretRules = []secretRule{
	{id: "aws_access_key", name: "AWS Access Key ID", re: regexp.MustCompile(`AKIA[0-9A-Z]{16}`)},
	{id: "google_api_key", name: "Google API Key", re: regexp.MustCompile(`AIza[0-9A-Za-z\-_]{35}`)},
	{id: "google_oauth_token", name: "Google OAuth Access Token", re: regexp.MustCompile(`ya29\.[0-9A-Za-z\-_]{20,}`)},
	{id: "stripe_secret", name: "Stripe Secret Key", re: regexp.MustCompile(`(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{24,}`)},
	{id: "github_token", name: "GitHub Token", re: regexp.MustCompile(`gh[pousr]_[A-Za-z0-9_]{36}|github_pat_[A-Za-z0-9_]{22,}`)},
	{id: "sendgrid_key", name: "SendGrid API Key", re: regexp.MustCompile(`SG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}`)},
	{id: "mailgun_key", name: "Mailgun API Key", re: regexp.MustCompile(`key-[0-9a-zA-Z]{32}`)},
	{id: "slack_webhook", name: "Slack Webhook URL", re: regexp.MustCompile(`hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]+`)},
	{id: "jwt", name: "Hardcoded JWT", re: regexp.MustCompile(`eyJ[A-Za-z0-9\-_]{10,}\.eyJ[A-Za-z0-9\-_]{10,}\.[A-Za-z0-9\-_]{10,}`)},
	{id: "private_key", name: "Private Key Material", re: regexp.MustCompile(`-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----`)},
	{id: "hardcoded_password", name: "Hardcoded Password", re: regexp.MustCompile(`(?i)password\s*[=:]\s*["'][^"'\n]{3,80}["']`), generic: true},
	{id: "hardcoded_secret", name: "Hardcoded Secret", re: regexp.MustCompile(`(?i)secret\s*[=:]\s*["'][^"'\n]{4,80}["']`), generic: true},
	{id: "hardcoded_api_key", name: "Hardcoded API Key", re: regexp.MustCompile(`(?i)api[_-]?key\s*[=:]\s*["'][^"'\n]{8,80}["']`), generic: true},
	{id: "hardcoded_bearer", name: "Hardcoded Bearer Token", re: regexp.MustCompile(`Bearer\s+[A-Za-z0-9\-_.]{20,}`), generic: true},
}

var urlRE = regexp.MustCompile(`https?://[^\s"'<>)\]}\\` + "`" + `]{4,300}`)

// extractEndpoints pulls unique http(s) URLs from every scanned blob.
func extractEndpoints(blobs []scanBlob) []string {
	seen := map[string]bool{}
	var out []string
	for _, b := range blobs {
		text := b.text
		if len(text) > maxContentScan {
			text = text[:maxContentScan]
		}
		for _, m := range urlRE.FindAllString(text, -1) {
			u := strings.TrimRight(m, `.,;:!)]}"'`)
			if len(u) < 8 || seen[u] {
				continue
			}
			seen[u] = true
			out = append(out, u)
			if len(out) >= maxEndpoints {
				sort.Strings(out)
				return out
			}
		}
	}
	sort.Strings(out)
	if out == nil {
		out = []string{}
	}
	return out
}

// extractSecrets runs the secret rules over every scanned blob, de-duplicating
// on the raw value (in memory only) and returning redacted matches.
func extractSecrets(blobs []scanBlob) []Secret {
	seen := map[string]bool{} // rule|rawvalue, never stored or returned
	perRule := map[string]int{}
	var out []Secret
	for _, b := range blobs {
		text := b.text
		if len(text) > maxContentScan {
			text = text[:maxContentScan]
		}
		for _, rule := range secretRules {
			for _, m := range rule.re.FindAllString(text, -1) {
				if rule.generic && !looksLikeRealSecret(m) {
					continue
				}
				key := rule.id + "|" + m
				if seen[key] {
					continue
				}
				seen[key] = true
				if perRule[rule.id] >= maxSecretPerRule {
					continue
				}
				perRule[rule.id]++
				out = append(out, Secret{
					Rule:     rule.id,
					Name:     rule.name,
					File:     b.file,
					Redacted: redactSecret(m),
				})
				if len(out) >= maxSecretsTotal {
					return out
				}
			}
		}
	}
	if out == nil {
		out = []Secret{}
	}
	return out
}

// redactSecret returns a safe preview of a matched value: a short prefix and
// the total length, never the full value. e.g. "AIzaSy…[len=39]".
func redactSecret(s string) string {
	s = strings.TrimSpace(s)
	n := len(s)
	if n == 0 {
		return "[len=0]"
	}
	prefix := 6
	if n <= 8 {
		// Too short for a prefix to leak anything meaningful; show length only.
		return fmt.Sprintf("[len=%d]", n)
	}
	return fmt.Sprintf("%s…[len=%d]", s[:prefix], n)
}

// looksLikeRealSecret mirrors engine.js: it rejects the binary-noise matches
// that the loose generic rules pick up in a real APK's compressed assets —
// runs of identical characters and low character diversity are not real,
// high-entropy secrets.
func looksLikeRealSecret(s string) bool {
	if len(s) < 10 {
		return true // too short to judge either way
	}
	var run, prev int = 1, -1
	for _, c := range s {
		if int(c) == prev {
			run++
			if run >= 4 {
				return false // 4+ identical chars in a row
			}
		} else {
			run = 1
		}
		prev = int(c)
	}
	uniq := map[rune]bool{}
	for _, c := range strings.ToLower(s) {
		uniq[c] = true
	}
	if len(s) >= 12 && float64(len(uniq))/float64(len(s)) < 0.35 {
		return false // too repetitive for random data
	}
	return true
}
