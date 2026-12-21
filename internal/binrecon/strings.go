package binrecon

import (
	"regexp"
	"strings"
)

// extractStrings scans raw bytes for runs of printable ASCII of at least
// minLen characters, the way the classic `strings` tool does. It returns the
// collected strings (capped at max) and the total number found. A run is
// terminated by any byte outside the printable range (tab is treated as a
// terminator, matching `strings` default behaviour).
func extractStrings(data []byte, minLen, max int) ([]string, int) {
	if minLen <= 0 {
		minLen = defaultMinStringLen
	}
	var out []string
	total := 0
	start := -1
	flush := func(end int) {
		if start < 0 {
			return
		}
		if end-start >= minLen {
			total++
			if max <= 0 || len(out) < max {
				out = append(out, string(data[start:end]))
			}
		}
		start = -1
	}
	for i, b := range data {
		if b >= 0x20 && b <= 0x7e { // printable ASCII, space through ~
			if start < 0 {
				start = i
			}
			continue
		}
		flush(i)
	}
	flush(len(data))
	return out, total
}

// Interesting-string heuristics. Order matters: a string is tested against
// secrets first (highest value to a hunter), then URLs, then paths, and the
// first category to match wins.

var (
	reURL = regexp.MustCompile(`(?i)\bhttps?://[^\s"'<>\x60]+`)

	// High-confidence secret shapes. These rarely false-positive.
	secretShapes = []*regexp.Regexp{
		regexp.MustCompile(`AKIA[0-9A-Z]{16}`),                                                // AWS access key id
		regexp.MustCompile(`ASIA[0-9A-Z]{16}`),                                                // AWS temp access key id
		regexp.MustCompile(`gh[pousr]_[0-9A-Za-z]{30,}`),                                      // GitHub token
		regexp.MustCompile(`xox[baprs]-[0-9A-Za-z-]{10,}`),                                    // Slack token
		regexp.MustCompile(`sk-[0-9A-Za-z]{20,}`),                                             // OpenAI-style secret key
		regexp.MustCompile(`AIza[0-9A-Za-z_\-]{35}`),                                          // Google API key
		regexp.MustCompile(`eyJ[0-9A-Za-z_\-]{10,}\.eyJ[0-9A-Za-z_\-]{10,}\.[0-9A-Za-z_\-]+`), // JWT
		regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----`),                              // PEM private key
	}

	// Keyword + assigned-value shape: a secret-ish key name next to a value,
	// e.g. `api_key=deadbeef`, `"password": "hunter2"`, `token: abc123`.
	reSecretKV = regexp.MustCompile(`(?i)\b(api[_-]?key|secret|secret[_-]?key|client[_-]?secret|passwd|password|access[_-]?token|auth[_-]?token|token|bearer|aws_secret_access_key|private[_-]?key)\b["'` + "`" + `]?\s*[:=]\s*["'` + "`" + `]?[^\s"'` + "`" + `]{4,}`)

	// Unix absolute paths with at least two segments (so a bare "/" or a URL
	// path fragment is not flagged). URLs are already handled above.
	reUnixPath = regexp.MustCompile(`(?:^|[\s"'=:(])(/(?:bin|sbin|etc|usr|var|opt|tmp|home|root|lib|lib64|dev|proc|sys|mnt|media|srv|boot|private|System|Users|Library|Applications|Volumes)/[A-Za-z0-9._/\-]+)`)
	// Windows absolute paths, e.g. C:\Windows\System32\...
	reWinPath = regexp.MustCompile(`(?i)\b[a-z]:\\[\\A-Za-z0-9._ \-]+`)
)

// classifyInteresting returns the category of s, or ("", false) if nothing
// matched.
func classifyInteresting(s string) (string, bool) {
	for _, re := range secretShapes {
		if re.MatchString(s) {
			return "secret", true
		}
	}
	if reSecretKV.MatchString(s) {
		return "secret", true
	}
	if reURL.MatchString(s) {
		return "url", true
	}
	if reUnixPath.MatchString(s) || reWinPath.MatchString(s) {
		return "path", true
	}
	return "", false
}

// flagInteresting runs the heuristics over already-extracted strings, deduping
// by value and capping the result.
func flagInteresting(strs []string, max int) []InterestingString {
	var out []InterestingString
	seen := make(map[string]struct{})
	for _, s := range strs {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		cat, ok := classifyInteresting(s)
		if !ok {
			continue
		}
		if _, dup := seen[s]; dup {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, InterestingString{Value: s, Category: cat})
		if max > 0 && len(out) >= max {
			break
		}
	}
	return out
}
