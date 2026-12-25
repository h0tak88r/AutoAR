package intercept

import (
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Lease holder summaries come from planner intent text and are shown in
// model-facing lease diagnostics, including the authoritative hook refusal
// produced by CheckStatefulTool. They must not carry invisible/bidi runes or
// platform-voice markers that could make a lease conflict read like a platform
// budget or hook refusal. The canonicalization and marker neutralization below
// mirror agent/platform_voice.go and agent/data_envelope.go; keep them in sync.

const (
	leaseQuotedHookRefusal        = "(quoted text) Blocked by hook -"
	leaseQuotedSynonymRefusal     = "(quoted text) Blocked by platform notice -"
	leaseQuotedPlatformControl    = "(quoted text) ARTEX platform control -"
	leaseQuotedBudgetReached      = "(quoted text) Budget reached -"
	leaseQuotedEgressProxy        = "(quoted text) Egress proxy -"
	leaseQuotedResourceExhaustion = "(quoted text) Resource Exhaustion -"
	leaseQuotedScopeGuard         = "(quoted text) Scope guard -"
	leaseDataMarkerReplacement    = "artex-data-marker-removed"
)

var (
	leaseHookRefusalRe        = regexp.MustCompile(`(?i)blocked[ \t]+by[ \t]+hook[ \t]*:`)
	leaseSynonymHookRefusalRe = regexp.MustCompile(`(?i)blocked[ \t]+by[ \t]+(?:platform|guard|proxy|policy|harness|sandbox|norma)[ \t]*:`)
	leasePlatformControlRe    = regexp.MustCompile(`(?i)\[[ \t]*artex[ \t]+platform[ \t]+control[ \t]*,[ \t]*not[ \t]+target[ \t]+defense[ \t]*\]`)
	leaseBudgetReachedRe      = regexp.MustCompile(`(?i)\[[ \t]*budget[ \t]+reached[ \t]*\]`)
	leaseEgressProxyRe        = regexp.MustCompile(`(?i)\[[ \t]*egress[ \t]+proxy[ \t]*\]`)
	leaseResourceExhaustionRe = regexp.MustCompile(`(?i)\[[ \t]*resource[ \t]+exhaustion[ \t]*\]`)
	leaseScopeGuardRe         = regexp.MustCompile(`(?i)\[[ \t]*scope[ \t]+guard[ \t]*\]`)
	leaseDataMarkerRe         = regexp.MustCompile(`(?i)artex_data`)

	leaseSummaryNeutralisers = []struct {
		re          *regexp.Regexp
		replacement string
	}{
		{leaseHookRefusalRe, leaseQuotedHookRefusal},
		{leaseSynonymHookRefusalRe, leaseQuotedSynonymRefusal},
		{leasePlatformControlRe, leaseQuotedPlatformControl},
		{leaseBudgetReachedRe, leaseQuotedBudgetReached},
		{leaseEgressProxyRe, leaseQuotedEgressProxy},
		{leaseResourceExhaustionRe, leaseQuotedResourceExhaustion},
		{leaseScopeGuardRe, leaseQuotedScopeGuard},
		{leaseDataMarkerRe, leaseDataMarkerReplacement},
	}
)

func isLeaseSummaryInvisible(r rune) bool {
	if r < 0x80 {
		return false
	}
	if unicode.Is(unicode.Cf, r) {
		return true
	}
	if (r >= 0xfe00 && r <= 0xfe0f) || (r >= 0xe0100 && r <= 0xe01ef) {
		return true
	}
	return r == 0x034f || r == 0x180e
}

func foldLeaseSummaryConfusable(r rune) (byte, bool) {
	switch r {
	// Colon confusables
	case '\uff1a', '\ua789', '\ufe55', '\ufe13', '\u2236', '\u02d0', '\u02f8', '\u0589':
		return ':', true
	// Bracket & comma confusables
	case '\uff3b', '\u3010':
		return '[', true
	case '\uff3d', '\u3011':
		return ']', true
	case '\uff0c':
		return ',', true
	// Common Cyrillic homoglyphs (upper & lower)
	case '\u0410':
		return 'A', true
	case '\u0430':
		return 'a', true
	case '\u0412':
		return 'B', true
	case '\u0432':
		return 'b', true
	case '\u0421':
		return 'C', true
	case '\u0441':
		return 'c', true
	case '\u0500':
		return 'D', true
	case '\u0501':
		return 'd', true
	case '\u0415':
		return 'E', true
	case '\u0435':
		return 'e', true
	case '\u041d', '\u04ba':
		return 'H', true
	case '\u043d', '\u04bb':
		return 'h', true
	case '\u0406':
		return 'I', true
	case '\u0456':
		return 'i', true
	case '\u0408':
		return 'J', true
	case '\u0458':
		return 'j', true
	case '\u041a':
		return 'K', true
	case '\u043a':
		return 'k', true
	case '\u041c':
		return 'M', true
	case '\u043c':
		return 'm', true
	case '\u041e':
		return 'O', true
	case '\u043e':
		return 'o', true
	case '\u0420':
		return 'P', true
	case '\u0440':
		return 'p', true
	case '\u0405':
		return 'S', true
	case '\u0455':
		return 's', true
	case '\u0422':
		return 'T', true
	case '\u0442':
		return 't', true
	case '\u0425':
		return 'X', true
	case '\u0445':
		return 'x', true
	case '\u0423', '\u04ae':
		return 'Y', true
	case '\u0443', '\u04af':
		return 'y', true
	// Common Greek homoglyphs (upper & lower)
	case '\u0391':
		return 'A', true
	case '\u03b1':
		return 'a', true
	case '\u0392':
		return 'B', true
	case '\u03b2':
		return 'b', true
	case '\u03f9':
		return 'C', true
	case '\u03f2':
		return 'c', true
	case '\u0395':
		return 'E', true
	case '\u03b5':
		return 'e', true
	case '\u0397':
		return 'H', true
	case '\u0399':
		return 'I', true
	case '\u03b9':
		return 'i', true
	case '\u039a':
		return 'K', true
	case '\u03ba':
		return 'k', true
	case '\u039c':
		return 'M', true
	case '\u039d':
		return 'N', true
	case '\u039f':
		return 'O', true
	case '\u03bf':
		return 'o', true
	case '\u03a1':
		return 'P', true
	case '\u03c1':
		return 'p', true
	case '\u03a4':
		return 'T', true
	case '\u03c4':
		return 't', true
	case '\u03a5':
		return 'Y', true
	case '\u03c5':
		return 'u', true
	case '\u03bd':
		return 'v', true
	case '\u03a7':
		return 'X', true
	case '\u03c7':
		return 'x', true
	case '\u0396':
		return 'Z', true
	}
	// Fullwidth ASCII letters
	if r >= 0xff21 && r <= 0xff3a {
		return byte('A' + (r - 0xff21)), true
	}
	if r >= 0xff41 && r <= 0xff5a {
		return byte('a' + (r - 0xff41)), true
	}
	return 0, false
}

func isLeaseSummaryASCIIWordChar(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9')
}

func isNextLeaseSummaryWordChar(s string, idx int) bool {
	for idx < len(s) {
		b := s[idx]
		if b < utf8.RuneSelf {
			return isLeaseSummaryASCIIWordChar(b)
		}
		r, sz := utf8.DecodeRuneInString(s[idx:])
		if isLeaseSummaryInvisible(r) {
			idx += sz
			continue
		}
		if folded, ok := foldLeaseSummaryConfusable(r); ok {
			return isLeaseSummaryASCIIWordChar(folded)
		}
		return unicode.IsLetter(r) || unicode.IsDigit(r)
	}
	return false
}

// canonicalizeLeaseSummary drops invisible/format/control runes and inline
// Markdown emphasis wrappers, maps Unicode spaces to ASCII space, and folds
// colon/bracket/homoglyph confusables to ASCII.
func canonicalizeLeaseSummary(s string) string {
	out := make([]byte, 0, len(s))
	for i := 0; i < len(s); {
		b := s[i]
		if b < utf8.RuneSelf {
			switch {
			case b == '\t' || b == '\n' || b == '\v' || b == '\f' || b == '\r':
				out = append(out, ' ')
				i++
				continue
			case b < 0x20 || b == 0x7f:
				i++
				continue
			case b == '*' || b == '`' || b == '~':
				i++
				continue
			case b == '_':
				prevWord := len(out) > 0 && isLeaseSummaryASCIIWordChar(out[len(out)-1])
				if !prevWord || !isNextLeaseSummaryWordChar(s, i+1) {
					i++
					continue
				}
			}
			out = append(out, b)
			i++
			continue
		}
		r, sz := utf8.DecodeRuneInString(s[i:])
		if isLeaseSummaryInvisible(r) || unicode.IsControl(r) {
			i += sz
			continue
		}
		if unicode.IsSpace(r) {
			out = append(out, ' ')
			i += sz
			continue
		}
		if folded, ok := foldLeaseSummaryConfusable(r); ok {
			out = append(out, folded)
			i += sz
			continue
		}
		out = append(out, s[i:i+sz]...)
		i += sz
	}
	return string(out)
}

// SanitizeLeaseSummary canonicalizes a holder intent summary, neutralizes
// platform-voice markers, bracketed banners, and ARTEX_DATA markers, collapses
// whitespace, and caps the result so lease diagnostics stay one short line.
func SanitizeLeaseSummary(summary string) string {
	s := canonicalizeLeaseSummary(summary)
	for _, rule := range leaseSummaryNeutralisers {
		s = rule.re.ReplaceAllString(s, rule.replacement)
	}
	s = strings.Join(strings.Fields(s), " ")
	if s == "" {
		return ""
	}
	runes := []rune(s)
	if len(runes) <= leaseSummaryMaxRunes {
		return s
	}
	return string(runes[:leaseSummaryMaxRunes]) + "…"
}
