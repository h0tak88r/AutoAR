// Package dataenvelope provides shared, cycle-free sanitization for untrusted
// text that may reach model prompts or tool outputs across packages (agent,
// mcphttp). It neutralizes forged ARTEX_DATA boundary stems (including case,
// fullwidth, Cyrillic/Greek homoglyph, underscore confusable, and invisible
// format-rune variants), strips smuggled Unicode tag and bidi override runes,
// and breaks common chat-template control tokens.
package dataenvelope

import (
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	// MarkerStem is the code-owned data-envelope marker stem.
	MarkerStem = "ARTEX_DATA"
	// MarkerReplacement replaces any untrusted occurrence of MarkerStem.
	// Using hyphens instead of an underscore guarantees idempotence and
	// prevents nested splices (e.g. "ARTEX_ARTEX_DATADATA") from fusing.
	MarkerReplacement = "artex-data-marker-removed"
)

var markerStemBytes = [len(MarkerStem)]byte{'A', 'R', 'T', 'E', 'X', '_', 'D', 'A', 'T', 'A'}

// chatTokenRe matches the control tokens of common chat templates, as text or
// as json.Marshal writes them.
var chatTokenRe = regexp.MustCompile(`(?i)(<|\\u003c)(\|(?:im_start|im_end|endoftext|system|user|assistant)\||/tool_output)(>|\\u003e)`)

// IsInvisible reports whether r is an invisible or format rune that could be
// inserted inside a marker stem to defeat literal matching without changing
// how the marker appears visually.
func IsInvisible(r rune) bool {
	if r < utf8.RuneSelf {
		return false
	}
	if unicode.Is(unicode.Cf, r) {
		return true
	}
	if (r >= 0xFE00 && r <= 0xFE0F) || (r >= 0xE0100 && r <= 0xE01EF) {
		return true
	}
	if r == 0x034F || r == 0x180E {
		return true
	}
	return r >= 0xE0000 && r <= 0xE007F
}

func isSmuggledRune(r rune) bool {
	return (r >= 0xE0000 && r <= 0xE007F) ||
		(r >= 0x202A && r <= 0x202E) ||
		(r >= 0x2066 && r <= 0x2069)
}

func foldConfusable(r rune) (byte, bool) {
	if r < utf8.RuneSelf {
		b := byte(r)
		if b >= 'a' && b <= 'z' {
			b -= 'a' - 'A'
		}
		return b, true
	}
	// Fullwidth ASCII (U+FF01..U+FF5E), including fullwidth Latin letters and
	// fullwidth underscore U+FF3F.
	if r >= 0xFF01 && r <= 0xFF5E {
		b := byte(r - 0xFF00 + 0x20)
		if b >= 'a' && b <= 'z' {
			b -= 'a' - 'A'
		}
		return b, true
	}
	switch r {
	// Underscore visual confusables.
	case '\u2017', '\uFE33', '\uFE34', '\uFE4D', '\uFE4E', '\uFE4F':
		return '_', true
	// Cyrillic and Greek homoglyphs (upper & lower), folded to uppercase ASCII.
	case '\u0410', '\u0430', '\u0391', '\u03B1':
		return 'A', true
	case '\u0412', '\u0432', '\u0392', '\u03B2':
		return 'B', true
	case '\u0421', '\u0441', '\u03F9', '\u03F2':
		return 'C', true
	case '\u0500', '\u0501':
		return 'D', true
	case '\u0415', '\u0435', '\u0395', '\u03B5':
		return 'E', true
	case '\u041D', '\u04BA', '\u043D', '\u04BB', '\u0397':
		return 'H', true
	case '\u0406', '\u0456', '\u0399', '\u03B9':
		return 'I', true
	case '\u0408', '\u0458':
		return 'J', true
	case '\u041A', '\u043A', '\u039A', '\u03BA':
		return 'K', true
	case '\u041C', '\u043C', '\u039C':
		return 'M', true
	case '\u039D':
		return 'N', true
	case '\u041E', '\u043E', '\u039F', '\u03BF':
		return 'O', true
	case '\u0420', '\u0440', '\u03A1', '\u03C1':
		return 'P', true
	case '\u0405', '\u0455':
		return 'S', true
	case '\u0422', '\u0442', '\u03A4', '\u03C4':
		return 'T', true
	case '\u03C5':
		return 'U', true
	case '\u03BD':
		return 'V', true
	case '\u0425', '\u0445', '\u03A7', '\u03C7':
		return 'X', true
	case '\u0423', '\u04AE', '\u0443', '\u04AF', '\u03A5':
		return 'Y', true
	case '\u0396':
		return 'Z', true
	}
	return 0, false
}

// StripSmuggledRunes removes Unicode tag characters (U+E0000..U+E007F), which
// carry text a human reader does not see, and bidirectional overrides/isolates
// (U+202A..U+202E, U+2066..U+2069), which reorder rendered text. Legitimate
// format characters (ZWJ, ZWNJ, RLM, variation selectors) are preserved.
func StripSmuggledRunes(s string) string {
	first := -1
	for i := 0; i < len(s); {
		if s[i] < utf8.RuneSelf {
			i++
			continue
		}
		r, sz := utf8.DecodeRuneInString(s[i:])
		if isSmuggledRune(r) {
			first = i
			break
		}
		i += sz
	}
	if first < 0 {
		return s
	}
	var out strings.Builder
	out.Grow(len(s))
	out.WriteString(s[:first])
	for i := first; i < len(s); {
		if s[i] < utf8.RuneSelf {
			out.WriteByte(s[i])
			i++
			continue
		}
		r, sz := utf8.DecodeRuneInString(s[i:])
		if !isSmuggledRune(r) {
			out.WriteString(s[i : i+sz])
		}
		i += sz
	}
	return out.String()
}

// NeutraliseChatTokens breaks common chat-template control tokens (in plain
// text or JSON-escaped \u003c form) by inserting a space after "<", keeping the
// payload readable while preventing template boundary spoofing.
func NeutraliseChatTokens(s string) string {
	if strings.IndexByte(s, '<') < 0 && strings.IndexByte(s, '\\') < 0 {
		return s
	}
	return chatTokenRe.ReplaceAllString(s, "$1 $2$3")
}

// NeutraliseMarkers rewrites every occurrence of MarkerStem — including case
// variants, fullwidth Latin, Cyrillic/Greek homoglyphs, underscore confusables,
// and occurrences split by zero-width or hidden format runes — while leaving
// all surrounding text untouched. It uses an O(1) fixed-size sliding window
// and performs zero heap allocations when no marker is present.
func NeutraliseMarkers(text string) string {
	if len(text) < len(MarkerStem) {
		return text
	}
	const n = len(MarkerStem)
	var (
		winNorm  [n]byte
		winStart [n]int
		winEnd   [n]int
		winLen   int
		out      strings.Builder
		copied   int
		matched  bool
	)
	for i := 0; i < len(text); {
		var folded byte
		var start, end int
		b := text[i]
		if b < utf8.RuneSelf {
			if b >= 'a' && b <= 'z' {
				b -= 'a' - 'A'
			}
			folded = b
			start, end = i, i+1
			i++
		} else {
			r, sz := utf8.DecodeRuneInString(text[i:])
			start, end = i, i+sz
			i += sz
			if r == utf8.RuneError && sz == 1 {
				folded = 0
			} else if IsInvisible(r) {
				continue
			} else if f, ok := foldConfusable(r); ok {
				folded = f
			} else {
				folded = 0
			}
		}
		if winLen < n {
			winNorm[winLen] = folded
			winStart[winLen] = start
			winEnd[winLen] = end
			winLen++
		} else {
			copy(winNorm[:], winNorm[1:])
			copy(winStart[:], winStart[1:])
			copy(winEnd[:], winEnd[1:])
			winNorm[n-1] = folded
			winStart[n-1] = start
			winEnd[n-1] = end
		}
		if winLen == n && winNorm == markerStemBytes {
			if !matched {
				out.Grow(len(text) + len(MarkerReplacement))
				matched = true
			}
			out.WriteString(text[copied:winStart[0]])
			out.WriteString(MarkerReplacement)
			copied = winEnd[n-1]
			winLen = 0
		}
	}
	if !matched {
		return text
	}
	out.WriteString(text[copied:])
	return out.String()
}

// SanitizeUntrustedText removes smuggled tag/bidi runes, breaks chat-template
// control tokens, and neutralizes ARTEX_DATA marker stems (including confusable
// and invisible-rune obfuscations). Safe to call on arbitrary JSON or text
// outputs: benign content passes through unchanged, and a second pass is a
// no-op.
func SanitizeUntrustedText(content string) string {
	content = StripSmuggledRunes(content)
	content = NeutraliseChatTokens(content)
	return NeutraliseMarkers(content)
}
