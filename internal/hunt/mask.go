package hunt

// Hiding secrets in the text people type into a run. Instructions often carry
// an access token or a password; the engine needs them as written, but the
// pages and lists that show a run do not.

import (
	"regexp"
	"strings"
	"unicode"
)

const maskedSecret = "[hidden]"

// secretWords name a value that is a secret when they stand in front of it.
const secretWords = `pass(?:word|wd|code|phrase)?|pwd|secret|client[_-]?secret|token|(?:access|refresh|auth|id|api|session|csrf|bearer)[_-]?token|(?:api|access|private|secret|auth)[_-]?key|session[_-]?id|sessid|phpsessid|jsessionid|credentials?|pat|otp`

var (
	pemRE = regexp.MustCompile(`(?s)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)`)
	jwtRE = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{4,}(?:\.[A-Za-z0-9_-]*)*`)
	// A whole header line: everything after the name is the secret.
	headerRE = regexp.MustCompile(`(?im)\b((?:proxy-)?authorization|(?:set-)?cookie|x-[a-z-]*(?:key|token|auth|secret|session)[a-z-]*)(["']?\s*[:=]\s*)([^\r\n"']+)`)
	schemeRE = regexp.MustCompile(`(?i)\b(bearer|basic)(\s+)([A-Za-z0-9._~+/=-]{8,})`)
	// Fixed prefixes platforms give their tokens.
	prefixRE = regexp.MustCompile(`\b(?:gh[pousr]_|github_pat_|gl(?:pat|dt|rt|cbt|ptt|soat)-|xox[abeoprs]-|xapp-|sk-|[srp]k_(?:live|test)_|whsec_|(?:AKIA|ASIA|AROA|AIDA)|AIza|ya29\.|npm_|pypi-|hf_|SG\.|shp(?:at|ca|pa|ss)_|do[opr]_v1_|dckr_pat_|EAA|ATATT|ATCTT|ahe_|lin_api_|secret_|figd_|NRAK-|PMAK-|ey[A-Z]_)[A-Za-z0-9_.\-/+=]{8,}`)
	assignRE = regexp.MustCompile(`(?i)(^|[^A-Za-z0-9])((?:[A-Za-z0-9]+[_-])*(?:` + secretWords + `))(["']?\s*(?::=|=>|[:=])\s*|\s+is\s+)("[^"\r\n]*"|'[^'\r\n]*'|[^\s"',;]+)`)
	// "password Hunter2!" with nothing in between; the value must look like one.
	spacedRE  = regexp.MustCompile(`(?i)\b(password|passwd|pwd|passcode)(\s+)([^\s"',;]{4,})`)
	loginRE   = regexp.MustCompile(`([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})(\s*[:/|]\s*)([^\s,;]{4,})`)
	urlUserRE = regexp.MustCompile(`(://[^\s/:@]*:)([^\s/]+)(@)`) // a password may hold an @ itself
	// curl's -u name:password and -b cookies.
	curlRE    = regexp.MustCompile(`(\s(?:-u|--user|--proxy-user)(?:\s+|=)?["']?[^\s"':]+:)([^\s"']+)`)
	curlJarRE = regexp.MustCompile(`(\s(?:-b|--cookie)(?:\s+|=)?)("[^"\r\n]*=[^"\r\n]*"|'[^'\r\n]*=[^'\r\n]*'|[^\s"'=]+=[^\s"']+)`)
	longRE    = regexp.MustCompile(`[A-Za-z0-9_-]{24,}={0,2}`)
	base64RE  = regexp.MustCompile(`[A-Za-z0-9+/]{32,}={0,2}`)
	uuidRE    = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
)

// MaskSecrets replaces what looks like a token, key or password in s. It hides
// a little too much rather than too little.
func MaskSecrets(s string) string {
	if s == "" {
		return s
	}
	s = pemRE.ReplaceAllString(s, maskedSecret)
	s = headerRE.ReplaceAllString(s, "${1}${2}"+maskedSecret)
	s = jwtRE.ReplaceAllString(s, maskedSecret)
	s = urlUserRE.ReplaceAllString(s, "${1}"+maskedSecret+"${3}")
	if strings.Contains(s, "curl") {
		s = curlRE.ReplaceAllString(s, "${1}"+maskedSecret)
		s = curlJarRE.ReplaceAllString(s, "${1}"+maskedSecret)
	}
	s = prefixRE.ReplaceAllString(s, maskedSecret)
	s = maskValue(schemeRE, s, 3, func(v string) bool { return len(v) >= 16 || hasDigit(v) })
	s = maskValue(assignRE, s, 4, func(v string) bool { return !strings.HasPrefix(v, maskedSecret) })
	s = maskValue(spacedRE, s, 3, func(v string) bool { return hasDigit(v) || strings.ContainsAny(v, "!@#$%^&*") })
	s = maskValue(loginRE, s, 3, func(v string) bool { return !strings.HasPrefix(v, "//") && !strings.HasPrefix(v, maskedSecret) })
	s = longRE.ReplaceAllStringFunc(s, func(v string) string {
		if looksRandom(v) {
			return maskedSecret
		}
		return v
	})
	return base64RE.ReplaceAllStringFunc(s, func(v string) string {
		if looksBase64(v) {
			return maskedSecret
		}
		return v
	})
}

// HasSecrets reports whether MaskSecrets would hide something in s.
func HasSecrets(s string) bool { return MaskSecrets(s) != s }

// maskValue hides capture group g of every match for which hide says so.
func maskValue(re *regexp.Regexp, s string, g int, hide func(string) bool) string {
	var b strings.Builder
	last := 0
	for _, m := range re.FindAllStringSubmatchIndex(s, -1) {
		if from, to := m[2*g], m[2*g+1]; from >= 0 && hide(s[from:to]) {
			b.WriteString(s[last:from])
			b.WriteString(maskedSecret)
			last = to
		}
	}
	return b.String() + s[last:]
}

func hasDigit(s string) bool { return strings.ContainsFunc(s, unicode.IsDigit) }

// looksRandom tells a key from a long name like two-factor-login-2026: a key
// has a long stretch of mixed letters and digits. A bare UUID stays readable,
// it is usually an object id.
func looksRandom(v string) bool {
	if uuidRE.MatchString(v) {
		return false
	}
	mixed, longest := 0, 0
	for _, part := range strings.FieldsFunc(v, func(r rune) bool { return r == '-' || r == '_' || r == '=' }) {
		if hasDigit(part) && strings.ContainsFunc(part, unicode.IsLetter) {
			mixed += len(part)
			longest = max(longest, len(part))
		} else if len(part) >= 24 && caseChanges(part) > len(part)/4 {
			return true // letters only, upper and lower case at random
		}
	}
	return longest >= 16 || mixed >= 20
}

// looksBase64 catches keys split by "/" and "+". A URL path changes between
// upper and lower case far less often.
func looksBase64(v string) bool { return hasDigit(v) && caseChanges(v) >= len(v)/5 }

func caseChanges(s string) int {
	n := 0
	var prev rune
	for _, r := range s {
		if prev != 0 && unicode.IsLetter(prev) && unicode.IsLetter(r) && unicode.IsUpper(prev) != unicode.IsUpper(r) {
			n++
		}
		prev = r
	}
	return n
}
