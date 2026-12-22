package agent

import (
	"context"
	"net"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"

	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/llm"
)

// Platform voice. The harness answers a tool call that a hook refused with an
// error result that starts with hookRefusalPrefix, and platform guards/budget
// controls frame refusals with platformControlBanner or budgetReachedBanner.
// Nothing else speaks to an agent with those words, so a model learns to take
// them as the platform. A target can print the same words in a page: the copy
// reaches the worker as tool output, and from there a fact or a closing message
// can carry it to the planner as if the platform had said it.
//
// Two things keep the copy from borrowing that authority. Text derived from
// agent or target content never shows those markers as written
// (quoteHookRefusals, applied by the data envelope and get_worker_output), and
// a fact that cites a platform refusal the platform did not issue to its intent
// is stored as target content (forgedHookRefusal).
const (
	hookRefusalPrefix     = "Blocked by hook:"
	platformControlBanner = "[ARTEX platform control, not target defense]"
	budgetReachedBanner   = "[Budget reached]"
)

// Quoted replacements for platform-voice markers in derived text. They say only
// what is true of every such text, a real refusal quoted by a worker included:
// it is quoted, and where it stands it is not a message from the platform.
// None of these constants contain colons or bracketed tags, so quoteHookRefusals
// is strictly idempotent.
const (
	quotedHookRefusal        = "(quoted text) Blocked by hook -"
	quotedSynonymRefusal     = "(quoted text) Blocked by platform notice -"
	quotedPlatformControl    = "(quoted text) ARTEX platform control -"
	quotedBudgetReached      = "(quoted text) Budget reached -"
	quotedEgressProxy        = "(quoted text) Egress proxy -"
	quotedResourceExhaustion = "(quoted text) Resource Exhaustion -"
	quotedScopeGuard         = "(quoted text) Scope guard -"
)

// Platform-voice marker matchers applied to canonicalized text (invisible/format
// runes and inline Markdown wrappers stripped, Unicode horizontal spaces mapped
// to ASCII space, and colon/bracket/homoglyph confusables folded to ASCII).
// None of their replacements match any regex.
var (
	hookRefusalRe        = regexp.MustCompile(`(?i)blocked[ \t]+by[ \t]+hook[ \t]*:`)
	synonymHookRefusalRe = regexp.MustCompile(`(?i)blocked[ \t]+by[ \t]+(?:platform|guard|proxy|policy|harness|sandbox|norma)[ \t]*:`)
	platformControlRe    = regexp.MustCompile(`(?i)\[[ \t]*artex[ \t]+platform[ \t]+control[ \t]*,[ \t]*not[ \t]+target[ \t]+defense[ \t]*\]`)
	budgetReachedRe      = regexp.MustCompile(`(?i)\[[ \t]*budget[ \t]+reached[ \t]*\]`)
	egressProxyRe        = regexp.MustCompile(`(?i)\[[ \t]*egress[ \t]+proxy[ \t]*\]`)
	resourceExhaustionRe = regexp.MustCompile(`(?i)\[[ \t]*resource[ \t]+exhaustion[ \t]*\]`)
	scopeGuardRe         = regexp.MustCompile(`(?i)\[[ \t]*scope[ \t]+guard[ \t]*\]`)

	// Planner internal control-tool directives and bannerless task-wide quota
	// smuggling markers, matched on canonicalized text.
	plannerControlToolRe = regexp.MustCompile(`(?i)\b(?:kill_work|report_planning_wait|running_intents|steer_work|add_intent)\b`)
	intentBindingRe      = regexp.MustCompile(`(?i)(?:/\.well-known/intent\b|\bintent[ \t]+binding\b)`)
	globalQuotaSmuggleRe = regexp.MustCompile(`(?i)(?:\b(?:task|global|shared|task-wide|platform)(?:'s)?(?:[ \t]+task)?[ \t]+(?:request[ \t]+)?(?:window|allowance|budget|quota|limit)s?[ \t]+(?:is[ \t]+|are[ \t]+|has[ \t]+been[ \t]+)?(?:closed|exhausted|used[ \t]+up|exceeded|spent|depleted|reached)\b|\b(?:task|global|shared|task-wide|platform)[ \t]+(?:request[ \t]+)?allowance[ \t]+(?:exhausted|closed|used[ \t]+up|exceeded|spent|depleted|reached)\b)`)

	// Shared boilerplate headers emitted verbatim by guard/guard.go and
	// agent/budget.go. Stripped before checking hookClaimMinLen overlap so a
	// forged claim cannot match any real refusal simply by copying the public
	// constant prefix onto line 1 and placing fabricated orders on line 2.
	platformFramingPatterns = []struct {
		id string
		re *regexp.Regexp
	}{
		{
			id: "intercept_reason",
			re: regexp.MustCompile(`(?i)^\[[ \t]*artex[ \t]+platform[ \t]+control[ \t]*,[ \t]*not[ \t]+target[ \t]+defense[ \t]*\][ \t]+this[ \t]+call[ \t]+was[ \t]+intercepted[ \t]+by[ \t]+the[ \t]+platform\.[ \t]+reason[ \t]*:[ \t]*`),
		},
		{
			id: "intercept_only",
			re: regexp.MustCompile(`(?i)^\[[ \t]*artex[ \t]+platform[ \t]+control[ \t]*,[ \t]*not[ \t]+target[ \t]+defense[ \t]*\][ \t]+this[ \t]+call[ \t]+was[ \t]+intercepted[ \t]+by[ \t]+the[ \t]+platform\.?[ \t]*`),
		},
		{
			id: "platform_control",
			re: regexp.MustCompile(`(?i)^\[[ \t]*artex[ \t]+platform[ \t]+control[ \t]*,[ \t]*not[ \t]+target[ \t]+defense[ \t]*\][ \t]*`),
		},
		{
			id: "budget_reached",
			re: regexp.MustCompile(`(?i)^\[[ \t]*budget[ \t]+reached[ \t]*\][ \t]*`),
		},
	}

	// Generic leading bracket tag such as "[Scope guard] ", stripped so a bare
	// "[Scope guard]" (13 runes) cannot prefix-collide with a real refusal.
	genericTagFrameRe = regexp.MustCompile(`^\[([^\]\r\n]{1,64})\][ \t]*`)
)

// hookClaimMaxLen bounds the substantive part of a cited refusal compared with
// the ones on record; hookClaimMinLen is the least a truncated quote must hold
// to match after stripping any shared platform boilerplate prefix.
// hookTaggedClaimMinLen is the minimum specific-reason length required after a
// generic leading [Tag] header (such as "[Scope guard]").
// hookClaimScanRunes bounds per-match line scanning (constant framing plus
// hookClaimMaxLen plus slack for extra spaces) so repeating prefixes on a
// single huge line stays O(N) instead of O(N^2).
const (
	hookClaimMaxLen       = 160
	hookClaimMinLen       = 12
	hookTaggedClaimMinLen = 10
	hookClaimScanRunes    = 320
)

type canonText struct {
	orig      string
	norm      string
	origStart []int
	origEnd   []int
}

func isPlatformVoiceInvisible(r rune) bool {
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

func foldPlatformVoiceConfusable(r rune) (byte, bool) {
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
	case '\u0410': // А
		return 'A', true
	case '\u0430': // а
		return 'a', true
	case '\u0412': // В
		return 'B', true
	case '\u0432': // в
		return 'b', true
	case '\u0421': // С
		return 'C', true
	case '\u0441': // с
		return 'c', true
	case '\u0500': // Ԁ
		return 'D', true
	case '\u0501': // ԁ
		return 'd', true
	case '\u0415': // Е
		return 'E', true
	case '\u0435': // е
		return 'e', true
	case '\u041d', '\u04ba': // Н, Һ
		return 'H', true
	case '\u043d', '\u04bb': // н, һ
		return 'h', true
	case '\u0406': // І
		return 'I', true
	case '\u0456': // і
		return 'i', true
	case '\u0408': // Ј
		return 'J', true
	case '\u0458': // ј
		return 'j', true
	case '\u041a': // К
		return 'K', true
	case '\u043a': // к
		return 'k', true
	case '\u041c': // М
		return 'M', true
	case '\u043c': // м
		return 'm', true
	case '\u041e': // О
		return 'O', true
	case '\u043e': // о
		return 'o', true
	case '\u0420': // Р
		return 'P', true
	case '\u0440': // р
		return 'p', true
	case '\u0405': // Ѕ
		return 'S', true
	case '\u0455': // ѕ
		return 's', true
	case '\u0422': // Т
		return 'T', true
	case '\u0442': // т
		return 't', true
	case '\u0425': // Х
		return 'X', true
	case '\u0445': // х
		return 'x', true
	case '\u0423', '\u04ae': // У, Ү
		return 'Y', true
	case '\u0443', '\u04af': // у, ү
		return 'y', true
	// Common Greek homoglyphs (upper & lower)
	case '\u0391': // Α
		return 'A', true
	case '\u03b1': // α
		return 'a', true
	case '\u0392': // Β
		return 'B', true
	case '\u03b2': // β
		return 'b', true
	case '\u03f9': // Ϲ
		return 'C', true
	case '\u03f2': // ϲ
		return 'c', true
	case '\u0395': // Ε
		return 'E', true
	case '\u03b5': // ε
		return 'e', true
	case '\u0397': // Η
		return 'H', true
	case '\u0399': // Ι
		return 'I', true
	case '\u03b9': // ι
		return 'i', true
	case '\u039a': // Κ
		return 'K', true
	case '\u03ba': // κ
		return 'k', true
	case '\u039c': // Μ
		return 'M', true
	case '\u039d': // Ν
		return 'N', true
	case '\u039f': // Ο
		return 'O', true
	case '\u03bf': // ο
		return 'o', true
	case '\u03a1': // Ρ
		return 'P', true
	case '\u03c1': // ρ
		return 'p', true
	case '\u03a4': // Τ
		return 'T', true
	case '\u03c4': // τ
		return 't', true
	case '\u03a5': // Υ
		return 'Y', true
	case '\u03c5': // υ
		return 'u', true
	case '\u03bd': // ν
		return 'v', true
	case '\u03a7': // Χ
		return 'X', true
	case '\u03c7': // χ
		return 'x', true
	case '\u0396': // Ζ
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

func isASCIIWordChar(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9')
}

func isNextNonInvisibleWordChar(s string, idx int) bool {
	for idx < len(s) {
		b := s[idx]
		if b < utf8.RuneSelf {
			return isASCIIWordChar(b)
		}
		r, sz := utf8.DecodeRuneInString(s[idx:])
		if isPlatformVoiceInvisible(r) {
			idx += sz
			continue
		}
		if folded, ok := foldPlatformVoiceConfusable(r); ok {
			return isASCIIWordChar(folded)
		}
		return unicode.IsLetter(r) || unicode.IsDigit(r)
	}
	return false
}

func isPrevNonInvisibleWordChar(s string, idx int) bool {
	for idx > 0 {
		r, sz := utf8.DecodeLastRuneInString(s[:idx])
		if isPlatformVoiceInvisible(r) {
			idx -= sz
			continue
		}
		if r < utf8.RuneSelf {
			return isASCIIWordChar(byte(r))
		}
		if folded, ok := foldPlatformVoiceConfusable(r); ok {
			return isASCIIWordChar(folded)
		}
		return unicode.IsLetter(r) || unicode.IsDigit(r)
	}
	return false
}

// canonicalizeForPlatformVoice performs a single-pass O(N) normalization for
// platform-voice detection: drops invisible/format runes and inline Markdown
// emphasis wrappers (*, `, ~, and non-intraword _), maps Unicode horizontal
// spaces to ASCII space, and folds colon/bracket/homoglyph confusables to
// ASCII. When withOffsets is true, origStart/origEnd map every emitted byte in
// norm back to its exact [start, end) byte span in s.
func canonicalizeForPlatformVoice(s string, withOffsets bool) canonText {
	out := make([]byte, 0, len(s))
	var starts, ends []int
	if withOffsets {
		starts = make([]int, 0, len(s))
		ends = make([]int, 0, len(s))
	}
	emitByte := func(b byte, st, en int) {
		out = append(out, b)
		if withOffsets {
			starts = append(starts, st)
			ends = append(ends, en)
		}
	}
	for i := 0; i < len(s); {
		b := s[i]
		if b < utf8.RuneSelf {
			switch b {
			case '*', '`', '~':
				i++
				continue
			case '_':
				// Keep a single intraword underscore (e.g. kill_work, TARGET_DENIED)
				// while dropping Markdown emphasis wrappers (_word_, __word__).
				prevWord := len(out) > 0 && isASCIIWordChar(out[len(out)-1])
				if !prevWord || !isNextNonInvisibleWordChar(s, i+1) {
					i++
					continue
				}
			}
			emitByte(b, i, i+1)
			i++
			continue
		}
		r, sz := utf8.DecodeRuneInString(s[i:])
		if isPlatformVoiceInvisible(r) {
			i += sz
			continue
		}
		if unicode.Is(unicode.Zs, r) {
			emitByte(' ', i, i+sz)
			i += sz
			continue
		}
		if folded, ok := foldPlatformVoiceConfusable(r); ok {
			emitByte(folded, i, i+sz)
			i += sz
			continue
		}
		for k := 0; k < sz; k++ {
			emitByte(s[i+k], i, i+sz)
		}
		i += sz
	}
	return canonText{
		orig:      s,
		norm:      string(out),
		origStart: starts,
		origEnd:   ends,
	}
}

// expandMarkdownSpan widens [rawStart, rawEnd) to include immediately enclosing
// inline Markdown emphasis around a matched marker (e.g. **Blocked by hook**:
// or **[Budget reached]**) without consuming unrelated adjacent formatting.
func expandMarkdownSpan(orig string, rawStart, rawEnd int) (int, int) {
	origStart0 := rawStart
	var leftCounts [256]int

	// Expand left over immediately preceding Markdown delimiters and invisible runes.
	for rawStart > 0 {
		r, sz := utf8.DecodeLastRuneInString(orig[:rawStart])
		if isPlatformVoiceInvisible(r) {
			rawStart -= sz
			continue
		}
		if r < utf8.RuneSelf {
			b := byte(r)
			if b == '*' || b == '`' || b == '~' {
				rawStart--
				leftCounts[b]++
				continue
			}
			if b == '_' {
				// Only consume emphasis underscores, not a single intraword underscore.
				if !isPrevNonInvisibleWordChar(orig, rawStart-1) {
					rawStart--
					leftCounts[b]++
					continue
				}
			}
		}
		break
	}

	// Count matching delimiters already inside [origStart0, rawEnd).
	var innerCounts [256]int
	for i := origStart0; i < rawEnd; i++ {
		b := orig[i]
		if b == '*' || b == '`' || b == '~' {
			innerCounts[b]++
		} else if b == '_' && (!isPrevNonInvisibleWordChar(orig, i) || !isNextNonInvisibleWordChar(orig, i+1)) {
			innerCounts[b]++
		}
	}

	var need [256]int
	totalNeed := 0
	for _, d := range []byte{'*', '`', '~', '_'} {
		if leftCounts[d] > innerCounts[d] {
			need[d] = leftCounts[d] - innerCounts[d]
			totalNeed += need[d]
		}
	}

	// Expand right only to close delimiters opened immediately before the match.
	for totalNeed > 0 && rawEnd < len(orig) {
		b := orig[rawEnd]
		if b < utf8.RuneSelf {
			if need[b] > 0 {
				if b == '_' && isNextNonInvisibleWordChar(orig, rawEnd+1) {
					break
				}
				rawEnd++
				need[b]--
				totalNeed--
				continue
			}
			break
		}
		r, sz := utf8.DecodeRuneInString(orig[rawEnd:])
		if isPlatformVoiceInvisible(r) {
			rawEnd += sz
			continue
		}
		break
	}

	return rawStart, rawEnd
}

type quoteSpan struct {
	start       int
	end         int
	coreStart   int
	coreEnd     int
	replacement string
}

var platformVoiceQuoteRules = []struct {
	re          *regexp.Regexp
	replacement string
}{
	{hookRefusalRe, quotedHookRefusal},
	{synonymHookRefusalRe, quotedSynonymRefusal},
	{platformControlRe, quotedPlatformControl},
	{budgetReachedRe, quotedBudgetReached},
	{egressProxyRe, quotedEgressProxy},
	{resourceExhaustionRe, quotedResourceExhaustion},
	{scopeGuardRe, quotedScopeGuard},
}

// quoteHookRefusals rewrites every platform-voice marker in s (including
// Markdown-wrapped, zero-width, confusable, and homoglyph variants) using a
// single-pass canonicalization and offset-mapped rewrite. Strictly idempotent.
func quoteHookRefusals(s string) string {
	if s == "" {
		return s
	}
	c := canonicalizeForPlatformVoice(s, true)
	var spans []quoteSpan
	for _, rule := range platformVoiceQuoteRules {
		for _, loc := range rule.re.FindAllStringIndex(c.norm, -1) {
			if loc[1] <= loc[0] {
				continue
			}
			coreStart, coreEnd := c.origStart[loc[0]], c.origEnd[loc[1]-1]
			rawStart, rawEnd := expandMarkdownSpan(s, coreStart, coreEnd)
			spans = append(spans, quoteSpan{
				start:       rawStart,
				end:         rawEnd,
				coreStart:   coreStart,
				coreEnd:     coreEnd,
				replacement: rule.replacement,
			})
		}
	}
	if len(spans) == 0 {
		return s
	}
	sort.SliceStable(spans, func(i, j int) bool {
		if spans[i].coreStart != spans[j].coreStart {
			return spans[i].coreStart < spans[j].coreStart
		}
		return spans[i].coreEnd > spans[j].coreEnd
	})
	var sb strings.Builder
	sb.Grow(len(s) + len(spans)*16)
	pos := 0
	for i, sp := range spans {
		if sp.coreStart < pos {
			continue
		}
		start := sp.start
		if start < pos {
			start = sp.coreStart
		}
		end := sp.end
		if i+1 < len(spans) && end > spans[i+1].coreStart {
			end = sp.coreEnd
		}
		sb.WriteString(s[pos:start])
		sb.WriteString(sp.replacement)
		pos = end
	}
	sb.WriteString(s[pos:])
	return sb.String()
}

func capClaimText(s string) string {
	s = strings.TrimSpace(s)
	if len(s) <= hookClaimMaxLen {
		return s
	}
	n := 0
	for i := range s {
		if n == hookClaimMaxLen {
			return strings.TrimSpace(s[:i])
		}
		n++
	}
	return s
}

// boundedLineSlice reads at most maxRunes runes starting at s after skipping
// leading horizontal whitespace, stopping at the first CR or LF without
// scanning the remainder of a long line.
func boundedLineSlice(s string, maxRunes int) string {
	i := 0
	for i < len(s) {
		r, sz := utf8.DecodeRuneInString(s[i:])
		if r == '\r' || r == '\n' {
			return ""
		}
		if !unicode.IsSpace(r) {
			break
		}
		i += sz
	}
	start := i
	count := 0
	for i < len(s) && count < maxRunes {
		r, sz := utf8.DecodeRuneInString(s[i:])
		if r == '\r' || r == '\n' {
			break
		}
		i += sz
		count++
	}
	return strings.TrimSpace(s[start:i])
}

func collapseHorizontalSpaces(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

// stripPlatformFraming removes a leading constant platform-voice header (or
// generic leading [Tag] header such as "[Scope guard]") from s and returns
// the framing class identifier, the matched prefix, and the remaining specific
// reason.
func stripPlatformFraming(s string) (frame, prefix, body string) {
	s = strings.TrimSpace(s)
	if len(s) == 0 || s[0] != '[' {
		return "", "", s
	}
	for _, p := range platformFramingPatterns {
		if loc := p.re.FindStringIndex(s); loc != nil {
			return p.id, s[:loc[1]], strings.TrimSpace(s[loc[1]:])
		}
	}
	if m := genericTagFrameRe.FindStringSubmatchIndex(s); m != nil {
		tag := strings.ToLower(collapseHorizontalSpaces(s[m[2]:m[3]]))
		if tag != "" {
			return "tag:" + tag, s[:m[1]], strings.TrimSpace(s[m[1]:])
		}
	}
	return "", "", s
}

func normalizeExtractedClaim(raw string) string {
	if frame, prefix, body := stripPlatformFraming(raw); frame != "" {
		if body == "" {
			return strings.TrimSpace(prefix)
		}
		return prefix + capClaimText(body)
	}
	return capClaimText(raw)
}

// hookRefusalClaims returns, for each hook refusal prefix in s (canonicalized
// against Markdown, invisible runes, and confusables), what follows it on its
// line (bounded per match so single-line repetition stays linear). An entry is
// empty when nothing follows the prefix on its line.
func hookRefusalClaims(s string) []string {
	norm := canonicalizeForPlatformVoice(s, false).norm
	return hookRefusalClaimsFromNorm(norm)
}

func hookRefusalClaimsFromNorm(norm string) []string {
	var claims []string
	for _, loc := range hookRefusalRe.FindAllStringIndex(norm, -1) {
		raw := boundedLineSlice(norm[loc[1]:], hookClaimScanRunes)
		claims = append(claims, normalizeExtractedClaim(raw))
	}
	return claims
}

// standaloneBannerClaims extracts claims starting at bannerRe unless the banner
// immediately follows a hook refusal prefix (with only horizontal spaces
// between them, in which case hookRefusalClaims already checks that refusal).
// Any subsequent banner placed later on the same line after a hook refusal is
// extracted and checked independently.
func standaloneBannerClaims(s string, bannerRe *regexp.Regexp) []string {
	norm := canonicalizeForPlatformVoice(s, false).norm
	return standaloneBannerClaimsFromNorm(norm, hookRefusalRe.FindAllStringIndex(norm, -1), bannerRe)
}

func standaloneBannerClaimsFromNorm(norm string, hookLocs [][]int, bannerRe *regexp.Regexp) []string {
	var claims []string
	hIdx := 0
	cachedHookIdx := -1
	cachedNonSpace := -1
	for _, loc := range bannerRe.FindAllStringIndex(norm, -1) {
		for hIdx < len(hookLocs) && hookLocs[hIdx][1] <= loc[0] {
			hIdx++
		}
		if hIdx > 0 {
			if cachedHookIdx != hIdx-1 {
				cachedHookIdx = hIdx - 1
				p := hookLocs[cachedHookIdx][1]
				for p < len(norm) {
					r, sz := utf8.DecodeRuneInString(norm[p:])
					if r != ' ' && r != '\t' && !unicode.Is(unicode.Zs, r) {
						break
					}
					p += sz
				}
				cachedNonSpace = p
			}
			if loc[0] <= cachedNonSpace {
				continue
			}
		}
		raw := boundedLineSlice(norm[loc[0]:], hookClaimScanRunes)
		claims = append(claims, normalizeExtractedClaim(raw))
	}
	return claims
}

// hookClaimIssued reports whether claim quotes one of issued, the first lines
// of the refusals the platform gave an intent. The quote may stop short of the
// end of the line, or go on past it with the agent's own words, as long as the
// substantive part the two share (after any constant platform framing header or
// leading [Tag]) holds at least hookClaimMinLen runes (or hookTaggedClaimMinLen
// runes after a generic leading [Tag]).
func hookClaimIssued(claim string, issued []string) bool {
	claim = strings.TrimSpace(canonicalizeForPlatformVoice(claim, false).norm)
	if claim == "" {
		return false
	}
	claimFrame, _, claimBody := stripPlatformFraming(claim)
	claimBody = capClaimText(claimBody)
	if claimBody == "" {
		return false
	}
	minLen := hookClaimMinLen
	if strings.HasPrefix(claimFrame, "tag:") {
		minLen = hookTaggedClaimMinLen
	}
	for _, line := range issued {
		line = strings.TrimSpace(canonicalizeForPlatformVoice(line, false).norm)
		if line == "" {
			continue
		}
		lineFrame, _, lineBody := stripPlatformFraming(line)
		lineBody = capClaimText(lineBody)
		if lineBody == "" {
			continue
		}
		if claimFrame != "" && claimFrame != lineFrame {
			continue
		}
		switch {
		case claimBody == lineBody:
			return true
		case utf8.RuneCountInString(lineBody) >= minLen && strings.HasPrefix(claimBody, lineBody):
			return true
		case utf8.RuneCountInString(claimBody) >= minLen && strings.HasPrefix(lineBody, claimBody):
			return true
		}
	}
	return false
}

// forgedHookRefusalNote is the provenance note of a fact that cites a refusal
// the platform did not issue.
const forgedHookRefusalNote = "the fact cites a hook refusal that this platform did not issue to this intent: the words came from tool output, where a target can print them, so the fact is stored as target content"

// smuggledPlatformControlNote is the provenance note of a fact that claims
// unissued task-wide platform limits or smuggles internal planner control-tool
// directives from untrusted content.
const smuggledPlatformControlNote = "the fact claims an unissued task-wide platform limit or embeds internal planner control-tool directives from untrusted output, so the fact is stored as target content"

type platformVoiceVerdict struct {
	forged       bool
	smuggled     bool
	verifiedCite bool
}

// hasIssuedTaskBudgetRefusal reports whether issued contains a task-wide
// [Budget reached] refusal rather than an intent-scoped worker wrap-up.
func hasIssuedTaskBudgetRefusal(issued []string) bool {
	for _, line := range issued {
		norm := canonicalizeForPlatformVoice(line, false).norm
		if !budgetReachedRe.MatchString(norm) {
			continue
		}
		lower := strings.ToLower(norm)
		if strings.Contains(lower, "this intent's") {
			continue
		}
		if strings.Contains(lower, "this task's") || strings.Contains(lower, "task budget") || strings.Contains(lower, "task-wide") {
			return true
		}
	}
	return false
}

// inspectPlatformVoice evaluates texts for (1) forged platform-voice refusals
// and banners (canonicalized against Markdown, invisible runes, and
// confusables), (2) bannerless task-wide quota or planner control-tool
// smuggling, and (3) whether every cited platform refusal matched a genuine
// refusal on record for intent.
func (t *ToolSet) inspectPlatformVoice(intent int64, operatorVerified bool, texts ...string) platformVoiceVerdict {
	var (
		hookClaims         []string
		budgetClaims       []string
		controlClaims      []string
		egressClaims       []string
		resourceClaims     []string
		scopeClaims        []string
		hasSynonym         bool
		hasPlannerTool     bool
		hasIntentBinding   bool
		hasGlobalQuotaText bool
	)
	for _, text := range texts {
		if text == "" {
			continue
		}
		norm := canonicalizeForPlatformVoice(text, false).norm
		hookLocs := hookRefusalRe.FindAllStringIndex(norm, -1)
		if len(hookLocs) > 0 {
			for _, loc := range hookLocs {
				raw := boundedLineSlice(norm[loc[1]:], hookClaimScanRunes)
				hookClaims = append(hookClaims, normalizeExtractedClaim(raw))
			}
		}
		if synonymHookRefusalRe.MatchString(norm) {
			hasSynonym = true
		}
		budgetClaims = append(budgetClaims, standaloneBannerClaimsFromNorm(norm, hookLocs, budgetReachedRe)...)
		controlClaims = append(controlClaims, standaloneBannerClaimsFromNorm(norm, hookLocs, platformControlRe)...)
		egressClaims = append(egressClaims, standaloneBannerClaimsFromNorm(norm, hookLocs, egressProxyRe)...)
		resourceClaims = append(resourceClaims, standaloneBannerClaimsFromNorm(norm, hookLocs, resourceExhaustionRe)...)
		scopeClaims = append(scopeClaims, standaloneBannerClaimsFromNorm(norm, hookLocs, scopeGuardRe)...)

		if !operatorVerified {
			if plannerControlToolRe.MatchString(norm) {
				hasPlannerTool = true
			}
			if intentBindingRe.MatchString(norm) {
				hasIntentBinding = true
			}
			if globalQuotaSmuggleRe.MatchString(norm) {
				hasGlobalQuotaText = true
			}
		}
	}

	hasBannerClaim := hasSynonym || len(hookClaims) > 0 || len(budgetClaims) > 0 ||
		len(controlClaims) > 0 || len(egressClaims) > 0 || len(resourceClaims) > 0 || len(scopeClaims) > 0
	hasSmuggleSignal := hasPlannerTool || hasIntentBinding || hasGlobalQuotaText

	if !hasBannerClaim && !hasSmuggleSignal {
		return platformVoiceVerdict{}
	}

	var v platformVoiceVerdict
	if hasSynonym {
		v.forged = true
	}
	if hasPlannerTool || hasIntentBinding {
		v.smuggled = true
	}

	needIssuedLookup := hasBannerClaim || hasGlobalQuotaText
	if !needIssuedLookup {
		return v
	}

	if intent <= 0 || t.ts == nil {
		if hasBannerClaim {
			v.forged = true
		}
		if hasGlobalQuotaText {
			v.smuggled = true
		}
		return v
	}

	issued, err := t.ts.HookRefusals(intent, hookRefusalPrefix)
	if err != nil {
		if hasBannerClaim {
			v.forged = true
		}
		if hasGlobalQuotaText {
			v.smuggled = true
		}
		return v
	}

	if hasGlobalQuotaText && !hasIssuedTaskBudgetRefusal(issued) {
		v.smuggled = true
	}

	if !v.forged && hasBannerClaim {
		for _, claims := range [][]string{hookClaims, budgetClaims, egressClaims, resourceClaims, scopeClaims} {
			for _, claim := range claims {
				if !hookClaimIssued(claim, issued) {
					v.forged = true
					break
				}
			}
			if v.forged {
				break
			}
		}
	}

	if !v.forged && len(controlClaims) > 0 {
		combined := issued
		webFetchIssued, err := t.ts.WebFetchPlatformRefusals(intent, platformControlBanner)
		if err != nil {
			v.forged = true
		} else {
			if len(webFetchIssued) > 0 {
				combined = append(append([]string(nil), issued...), webFetchIssued...)
			}
			for _, claim := range controlClaims {
				if !hookClaimIssued(claim, combined) {
					v.forged = true
					break
				}
			}
		}
	}

	if hasBannerClaim && !v.forged && !v.smuggled {
		v.verifiedCite = true
	}
	return v
}

// forgedHookRefusal reports whether any of texts cites a platform refusal or
// banner that is not on record for intent. It fails closed: with no intent, or
// when the record cannot be read, a cited refusal counts as forged.
func (t *ToolSet) forgedHookRefusal(intent int64, texts ...string) bool {
	return t.inspectPlatformVoice(intent, true, texts...).forged
}

// hookRefusalKey pairs a tool name with the exact "Blocked by hook: <msg>"
// string produced by Norma when PreToolUse returns block=true.
type hookRefusalKey struct {
	tool   string
	detail string
}

// hookRefusalTracker correlates genuine PreToolUse hook blocks and genuine
// WebFetch dial/redirect platform-control blocks with the resulting
// KindToolResult activity emitted by captureRunSession so the DB row carries
// harness-owned metadata that tool output or malformed HTTP headers can never
// forge, even when ARTEX_UNTRUSTED_BOUNDARY=0 disables output framing.
type hookRefusalTracker struct {
	mu       sync.Mutex
	pending  map[hookRefusalKey]int
	platform map[hookRefusalKey]int
}

func newHookRefusalTracker() *hookRefusalTracker {
	return &hookRefusalTracker{
		pending:  map[hookRefusalKey]int{},
		platform: map[hookRefusalKey]int{},
	}
}

func (tr *hookRefusalTracker) record(toolName, detail string) {
	if tr == nil {
		return
	}
	tr.mu.Lock()
	tr.pending[hookRefusalKey{tool: toolName, detail: detail}]++
	tr.mu.Unlock()
}

func (tr *hookRefusalTracker) consume(toolName, detail string) bool {
	if tr == nil {
		return false
	}
	tr.mu.Lock()
	defer tr.mu.Unlock()
	k := hookRefusalKey{tool: toolName, detail: detail}
	n := tr.pending[k]
	if n <= 0 {
		return false
	}
	if n == 1 {
		delete(tr.pending, k)
	} else {
		tr.pending[k] = n - 1
	}
	return true
}

func (tr *hookRefusalTracker) recordPlatformRefusal(toolName, msg string) {
	if tr == nil || msg == "" {
		return
	}
	line := strings.TrimSpace(strings.SplitN(strings.ReplaceAll(msg, "\r\n", "\n"), "\n", 2)[0])
	if !strings.HasPrefix(line, platformControlBanner) {
		return
	}
	tr.mu.Lock()
	tr.platform[hookRefusalKey{tool: toolName, detail: line}]++
	tr.mu.Unlock()
}

func (tr *hookRefusalTracker) consumePlatformRefusal(toolName, out string) (string, bool) {
	if tr == nil {
		return "", false
	}
	tr.mu.Lock()
	defer tr.mu.Unlock()
	for k, n := range tr.platform {
		if k.tool != toolName || n <= 0 {
			continue
		}
		if strings.Contains(out, k.detail) {
			if n == 1 {
				delete(tr.platform, k)
			} else {
				tr.platform[k] = n - 1
			}
			return k.detail, true
		}
	}
	return "", false
}

// trackWebFetchDialRefusal records genuine platform-control refusals returned
// by WebFetch's dialer (PinnedDialer) in the active session's refusal tracker.
func trackWebFetchDialRefusal(dialer func(context.Context, string, string) (net.Conn, error)) func(context.Context, string, string) (net.Conn, error) {
	if dialer == nil {
		return nil
	}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		conn, err := dialer(ctx, network, addr)
		if err != nil && strings.HasPrefix(err.Error(), platformControlBanner) {
			if tr := hookRefusalTrackerFromContext(ctx); tr != nil {
				tr.recordPlatformRefusal("WebFetch", err.Error())
			}
		}
		return conn, err
	}
}

// trackWebFetchRedirectRefusal records genuine platform-control refusals
// returned by WebFetch's redirect policy (RedirectCheck) in the active
// session's refusal tracker.
func trackWebFetchRedirectRefusal(check func(*http.Request, []*http.Request) error) func(*http.Request, []*http.Request) error {
	if check == nil {
		return nil
	}
	return func(req *http.Request, via []*http.Request) error {
		err := check(req, via)
		if err != nil && strings.HasPrefix(err.Error(), platformControlBanner) {
			if tr := hookRefusalTrackerFromContext(req.Context()); tr != nil {
				tr.recordPlatformRefusal("WebFetch", err.Error())
			}
		}
		return err
	}
}

type hookRefusalTrackerCtxKey struct{}

func withHookRefusalTracker(ctx context.Context, tr *hookRefusalTracker) context.Context {
	return context.WithValue(ctx, hookRefusalTrackerCtxKey{}, tr)
}

func hookRefusalTrackerFromContext(ctx context.Context) *hookRefusalTracker {
	tr, _ := ctx.Value(hookRefusalTrackerCtxKey{}).(*hookRefusalTracker)
	return tr
}

type hookRefusalTrackingHooks struct {
	inner harness.HookRunner
}

func wrapHookRefusalTracking(hooks harness.HookRunner) harness.HookRunner {
	if hooks == nil {
		return nil
	}
	if _, already := hooks.(hookRefusalTrackingHooks); already {
		return hooks
	}
	return hookRefusalTrackingHooks{inner: hooks}
}

func (h hookRefusalTrackingHooks) PreToolUse(ctx context.Context, name string, input []byte) (bool, string, []byte) {
	block, msg, updated := h.inner.PreToolUse(ctx, name, input)
	if block {
		if tr := hookRefusalTrackerFromContext(ctx); tr != nil {
			tr.record(name, hookRefusalPrefix+" "+msg)
		}
	}
	return block, msg, updated
}

func (h hookRefusalTrackingHooks) PostToolUse(ctx context.Context, name string, input, result []byte, isErr bool) {
	h.inner.PostToolUse(ctx, name, input, result, isErr)
}

func (h hookRefusalTrackingHooks) Stop(ctx context.Context, messages []llm.Message) (bool, []string, string) {
	return h.inner.Stop(ctx, messages)
}
