// Package wafbypass generates encoded and mutated variants of a single attack
// payload so an authorized bug-bounty tester can confirm whether a target's
// Web Application Firewall (WAF) blocks the raw payload but lets an equivalent,
// still-functional form through. That "bypass this WAF" step is standard
// authorized web testing: the underlying vulnerability (SQLi, XSS, ...) is
// demonstrated on an in-scope target once a variant lands.
//
// Scope of this package:
//   - This is WEB WAF bypass only. Every function here mutates the bytes of an
//     HTTP request value (a query/body/header value, a path segment, a JSON
//     string). It is NOT EDR/AV/endpoint evasion, it does not hide a binary
//     from a scanner, and it performs no I/O — it only transforms strings.
//   - Everything here is PURE and DETERMINISTIC: the same (payload, context)
//     always yields the same ordered, de-duplicated variant list, with no
//     randomness, time, network or mutable global state. That keeps the active
//     MCP tool (waf_bypass) a thin, scope-checked, attempt-capped driver over a
//     generator that can be exhaustively unit-tested.
package wafbypass

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// Context names where a payload is injected into the request. It decides which
// mutations are worth trying and in which order (e.g. \uXXXX escapes lead for a
// JSON string value; HTTP parameter pollution is only meaningful for a query or
// form-body parameter).
type Context string

const (
	ContextQuery  Context = "query"  // a URL query-string parameter value
	ContextBody   Context = "body"   // an application/x-www-form-urlencoded body value
	ContextHeader Context = "header" // an HTTP header value
	ContextPath   Context = "path"   // a URL path segment
	ContextJSON   Context = "json"   // a JSON string value in a request body
)

// ParseContext maps a free-text location to a Context, defaulting to the query
// string, which is the most common injection point.
func ParseContext(s string) Context {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "body", "form", "post":
		return ContextBody
	case "header", "headers":
		return ContextHeader
	case "path", "url_path", "segment":
		return ContextPath
	case "json", "json_body":
		return ContextJSON
	default:
		return ContextQuery
	}
}

// Variant is one mutated form of the base payload.
type Variant struct {
	// Technique is a short, stable identifier for the mutation that produced
	// Value (e.g. "mixed_case", "inline_comment", "url_encode").
	Technique string `json:"technique"`
	// Value is the mutated value to place at the injection point. The caller is
	// responsible for transport encoding (e.g. URL-escaping a query value); the
	// structural mutations here (case, comments, nesting) survive that step.
	Value string `json:"value"`
	// HPP marks a variant that should be delivered as an HTTP-parameter-pollution
	// attempt: send the parameter twice — a benign value first, then Value — so a
	// WAF that only inspects the first occurrence misses the payload. Only set for
	// the query and body contexts.
	HPP bool `json:"hpp,omitempty"`
	// Note is a one-line human description of the technique.
	Note string `json:"note,omitempty"`
}

// sqlKeywords are the tokens the comment/nesting techniques treat as SQL
// keywords worth hiding from a signature-matching WAF. A payload with none of
// them simply skips those techniques (the transform is a no-op and is dropped).
var sqlKeywords = []string{
	"UNION", "SELECT", "FROM", "WHERE", "ORDER", "GROUP", "HAVING",
	"INSERT", "UPDATE", "DELETE", "INTO", "VALUES", "LIMIT", "OFFSET",
	"AND", "OR", "NOT", "XOR", "LIKE", "REGEXP", "SLEEP", "BENCHMARK",
	"CONCAT", "CONCAT_WS", "GROUP_CONCAT", "VERSION", "DATABASE", "SCHEMA",
	"INFORMATION_SCHEMA", "TABLE_NAME", "COLUMN_NAME", "WAITFOR", "DELAY",
	"EXEC", "CAST", "CONVERT", "SUBSTRING", "SUBSTR", "ASCII", "CHAR",
}

// keywordsByLenDesc is sqlKeywords sorted longest-first so a longer keyword is
// matched before one that is its prefix (INFORMATION_SCHEMA before SCHEMA,
// CONCAT_WS before CONCAT). Built once; never mutated after init.
var keywordsByLenDesc = func() []string {
	out := append([]string(nil), sqlKeywords...)
	sort.SliceStable(out, func(i, j int) bool { return len(out[i]) > len(out[j]) })
	return out
}()

var (
	runOfSpaces = regexp.MustCompile(` +`)
	anyWS       = regexp.MustCompile(`[ \t]+`)
)

// ctxOrder lists, per context, the techniques to emit and their order (most
// promising first). "hpp" is a pseudo-technique handled specially in Generate.
var ctxOrder = map[Context][]string{
	ContextQuery: {
		"mixed_case", "swap_case", "upper_case", "lower_case",
		"inline_comment", "versioned_comment", "keyword_nest",
		"whitespace", "hpp", "url_encode", "url_encode_double", "full_width",
	},
	ContextBody: {
		"mixed_case", "swap_case", "upper_case", "lower_case",
		"inline_comment", "versioned_comment", "keyword_nest",
		"whitespace", "hpp", "url_encode", "url_encode_double", "full_width",
	},
	ContextJSON: {
		"json_unicode", "mixed_case", "swap_case", "upper_case", "lower_case",
		"inline_comment", "versioned_comment", "keyword_nest", "full_width", "url_encode",
	},
	ContextHeader: {
		"mixed_case", "swap_case", "upper_case", "lower_case",
		"inline_comment", "versioned_comment", "keyword_nest",
		"whitespace", "full_width",
	},
	ContextPath: {
		"url_encode", "url_encode_double",
		"mixed_case", "swap_case", "upper_case", "lower_case",
		"inline_comment", "versioned_comment", "keyword_nest", "full_width",
	},
}

// techNotes describe each technique for the Variant.Note field.
var techNotes = map[string]string{
	"mixed_case":        "alternating upper/lower case defeats a case-sensitive signature",
	"swap_case":         "inverts each letter's case",
	"upper_case":        "all upper case",
	"lower_case":        "all lower case",
	"inline_comment":    "whitespace replaced with /**/ inline comments",
	"versioned_comment": "keywords wrapped in MySQL /*!50000...*/ versioned comments (still executed)",
	"keyword_nest":      "keyword nested inside itself so a strip-once WAF leaves the keyword intact",
	"whitespace":        "space replaced with an alternative whitespace byte the parser accepts",
	"hpp":               "HTTP parameter pollution: parameter sent twice, benign value first",
	"url_encode":        "percent-encoded once (backend decodes an extra layer)",
	"url_encode_double": "percent-encoded twice",
	"json_unicode":      "non-alphanumeric bytes escaped as \\uXXXX (decoded in a JSON string)",
	"full_width":        "ASCII mapped to full-width Unicode the app may normalize back",
}

// Generate returns the ordered, de-duplicated variants to try for base in the
// given context. Variants whose value equals base (no-op transforms, e.g. a
// case technique on a payload with no letters) are dropped, and values that
// coincide across techniques appear once (earliest technique wins), so the
// caller never spends an attempt on a byte-identical request. An empty base
// yields no variants.
func Generate(base string, ctx Context) []Variant {
	if base == "" {
		return nil
	}
	order, ok := ctxOrder[ctx]
	if !ok {
		order = ctxOrder[ContextQuery]
	}

	// values holds each technique's candidate values, computed on demand.
	values := func(tech string) []string {
		switch tech {
		case "mixed_case":
			return []string{mixedCase(base)}
		case "swap_case":
			return []string{swapCase(base)}
		case "upper_case":
			return []string{strings.ToUpper(base)}
		case "lower_case":
			return []string{strings.ToLower(base)}
		case "inline_comment":
			return []string{anyWS.ReplaceAllString(base, "/**/")}
		case "versioned_comment":
			return []string{mapKeywords(base, func(kw string) string { return "/*!50000" + kw + "*/" })}
		case "keyword_nest":
			return []string{mapKeywords(base, nestKeyword)}
		case "whitespace":
			var out []string
			// TAB, VT, FF, LF, CR — all accepted as token separators by common
			// SQL parsers but missed by a WAF signature expecting a space.
			for _, b := range []byte{0x09, 0x0b, 0x0c, 0x0a, 0x0d} {
				out = append(out, runOfSpaces.ReplaceAllString(base, string(b)))
			}
			return out
		case "url_encode":
			return []string{pctEncode(base)}
		case "url_encode_double":
			return []string{pctEncode(pctEncode(base))}
		case "json_unicode":
			return []string{jsonUnicode(base)}
		case "full_width":
			return []string{fullWidth(base)}
		}
		return nil
	}

	var out []Variant
	seen := map[string]bool{} // key = hpp flag + value
	emit := func(tech, val string, hpp bool) {
		if val == "" {
			return
		}
		if !hpp && val == base {
			return // no-op transform
		}
		key := fmt.Sprintf("%v\x00%s", hpp, val)
		if seen[key] {
			return
		}
		seen[key] = true
		out = append(out, Variant{Technique: tech, Value: val, HPP: hpp, Note: techNotes[tech]})
	}

	for _, tech := range order {
		if tech == "hpp" {
			emit("hpp", base, true)
			continue
		}
		for _, v := range values(tech) {
			emit(tech, v, false)
		}
	}
	return out
}

// mixedCase alternates the case of ASCII letters, starting upper, leaving every
// other byte untouched. The toggle advances only on letters, so it is stable
// across spaces and punctuation.
func mixedCase(s string) string {
	out := []byte(s)
	upper := true
	for i, c := range out {
		switch {
		case c >= 'a' && c <= 'z':
			if upper {
				out[i] = c - 32
			}
			upper = !upper
		case c >= 'A' && c <= 'Z':
			if !upper {
				out[i] = c + 32
			}
			upper = !upper
		}
	}
	return string(out)
}

// swapCase inverts the case of every ASCII letter.
func swapCase(s string) string {
	out := []byte(s)
	for i, c := range out {
		switch {
		case c >= 'a' && c <= 'z':
			out[i] = c - 32
		case c >= 'A' && c <= 'Z':
			out[i] = c + 32
		}
	}
	return string(out)
}

// nestKeyword inserts a copy of the keyword inside itself (UNION -> UNUNIONION)
// so a WAF that strips the first match it finds leaves a working keyword behind.
func nestKeyword(kw string) string {
	m := len(kw) / 2
	return kw[:m] + kw + kw[m:]
}

// isWordByte reports whether b is part of an identifier (so keyword matching
// respects word boundaries and does not fire inside a longer identifier).
func isWordByte(b byte) bool {
	return b == '_' || (b >= '0' && b <= '9') || (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

// mapKeywords rewrites each whole-word SQL keyword occurrence (case-insensitive,
// bounded by non-identifier bytes) by passing the matched, original-case text to
// transform. Non-keyword bytes are copied unchanged.
func mapKeywords(s string, transform func(kw string) string) string {
	var b strings.Builder
	i := 0
	for i < len(s) {
		matched := false
		if i == 0 || !isWordByte(s[i-1]) {
			for _, kw := range keywordsByLenDesc {
				end := i + len(kw)
				if end > len(s) || !strings.EqualFold(s[i:end], kw) {
					continue
				}
				if end != len(s) && isWordByte(s[end]) {
					continue // part of a longer identifier
				}
				b.WriteString(transform(s[i:end]))
				i = end
				matched = true
				break
			}
		}
		if !matched {
			b.WriteByte(s[i])
			i++
		}
	}
	return b.String()
}

const pctUnreserved = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.~"

// pctEncode percent-encodes every byte that is not an RFC 3986 unreserved
// character, uppercase hex. Applying it twice yields a double-encoded payload.
func pctEncode(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if strings.IndexByte(pctUnreserved, c) >= 0 {
			b.WriteByte(c)
			continue
		}
		const hex = "0123456789ABCDEF"
		b.WriteByte('%')
		b.WriteByte(hex[c>>4])
		b.WriteByte(hex[c&0x0f])
	}
	return b.String()
}

// jsonUnicode escapes every non-alphanumeric rune as a \uXXXX sequence. Placed
// in a JSON string value, the escapes decode to the original bytes after the
// WAF has inspected the raw (escaped) body.
func jsonUnicode(s string) string {
	var b strings.Builder
	for _, r := range s {
		if (r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			continue
		}
		if r > 0xffff {
			// Outside the BMP: emit a UTF-16 surrogate pair.
			r -= 0x10000
			fmt.Fprintf(&b, "\\u%04x\\u%04x", 0xd800+(r>>10), 0xdc00+(r&0x3ff))
			continue
		}
		fmt.Fprintf(&b, "\\u%04x", r)
	}
	return b.String()
}

// fullWidth maps each ASCII printable to its full-width Unicode counterpart and
// space to the ideographic space. Apps that Unicode-normalize ("NFKC") the input
// before using it turn these back into ASCII, after the WAF has seen only the
// unfamiliar wide characters.
func fullWidth(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == ' ':
			b.WriteRune('\u3000')
		case r >= 0x21 && r <= 0x7e:
			b.WriteRune(r + 0xfee0)
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}
