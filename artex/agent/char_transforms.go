package agent

import (
	"cmp"
	"fmt"
	"html"
	"maps"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// This file compares a value that was sent with the place where an answer repeats
// it, and says for each special character what the target made of it. The letters
// and digits around the characters are the landmarks of the comparison.

const (
	charSentMax   = 4 << 10 // bytes of the sent value that are compared
	charAnswerMax = 4 << 10 // bytes of the answer that are read behind a landmark
	charRowsMax   = 16
	charWordMin   = 4  // letters and digits that find a place in the answer
	charStarts    = 8  // words of the value that are looked for as a start
	charPlaces    = 16 // places of the answer that are compared for each of them
	charSkipWords = 8  // words in a row that a filter may have taken out
)

type charTransform struct {
	Char   string `json:"char"`
	Result string `json:"result"`
}

type reflection int

const (
	reflectUnknown reflection = iota // the value has no word to look for, or the place is unclear
	reflectNone                      // the answer does not repeat it
	reflectRaw                       // the answer repeats it unchanged, or what it is an encoding of
	reflectChanged                   // the answer repeats it with other characters
)

// charToken is a run of letters and digits, or one other character.
type charToken struct {
	text string
	at   int // byte offset in the sent value
	word bool
}

func charTokens(s string) []charToken {
	var out []charToken
	for i := 0; i < len(s); {
		end := i
		for end < len(s) && isASCIIWord(s[end]) {
			end++
		}
		word := end > i
		if !word {
			_, size := utf8.DecodeRuneInString(s[i:]) // 1 for an invalid byte
			end = i + size
		}
		out = append(out, charToken{text: s[i:end], at: i, word: word})
		i = end
	}
	return out
}

func isASCIIWord(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
}

// asciiLower keeps every byte offset, which strings.ToLower does not.
func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}

var charEscapeRe = regexp.MustCompile(`[%\\]u([0-9a-fA-F]{4})`)

// decodedValues returns what sent stands for when it is encoded itself.
func decodedValues(sent string) []string {
	query, _ := url.QueryUnescape(sent)
	escapes := charEscapeRe.ReplaceAllStringFunc(sent, func(s string) string {
		code, _ := strconv.ParseUint(s[2:], 16, 16)
		return string(rune(code))
	})
	return slices.DeleteFunc([]string{html.UnescapeString(sent), query, escapes}, func(s string) bool { return s == "" })
}

// reflectedChars finds where answer repeats sent and returns one row for each
// distinct special character of it, the changed ones first. normal is an answer
// without the value, nil when there is none: what stands there too is not a
// reflection.
func reflectedChars(sent, answer string, normal *string) ([]charTransform, reflection) {
	if sent == "" {
		return nil, reflectUnknown
	}
	if strings.Contains(answer, sent) {
		if normal != nil && strings.Contains(*normal, sent) {
			return nil, reflectUnknown
		}
		return nil, reflectRaw
	}
	for _, plain := range decodedValues(sent) {
		if strings.Contains(answer, plain) && (normal == nil || !strings.Contains(*normal, plain)) {
			return nil, reflectRaw
		}
	}
	if len(sent) > charSentMax {
		sent = sent[:charSentMax]
	}
	tokens := charTokens(sent)
	lowSent, lowAnswer, lowNormal := asciiLower(sent), asciiLower(answer), ""
	if normal != nil {
		lowNormal = asciiLower(*normal)
	}
	m := &charMatcher{tokens: tokens, low: lowSent, answer: answer, lowAnswer: lowAnswer, forms: map[string][]charForm{}}
	letters, words := 0, 0
	for _, tok := range tokens {
		if tok.word {
			letters += len(tok.text)
			words++
		}
	}
	var best *charMatch
	state, starts, partly := reflectUnknown, 0, false
	for i, tok := range tokens {
		if !tok.word || len(tok.text) < charWordMin {
			continue
		}
		if state == reflectUnknown {
			state = reflectNone
		}
		word := lowSent[tok.at : tok.at+len(tok.text)]
		if starts++; starts > charStarts {
			partly = partly || strings.Contains(lowAnswer, word)
			continue
		}
		for from, places := 0, 0; places < charPlaces; places++ {
			at := strings.Index(lowAnswer[from:], word)
			if at < 0 {
				// The start of a long word alone: the answer may cut the value in it.
				partly = partly || places == 0 && len(word) > 2*charWordMin && strings.Contains(lowAnswer, word[:2*charWordMin])
				break
			}
			at += from
			from = at + len(word)
			got := m.match(i, at)
			if got == nil {
				partly = true
				continue
			}
			region := lowAnswer[got.from:got.to]
			if normal != nil && strings.Contains(lowNormal, region) {
				continue
			}
			state = reflectChanged
			// One short word can stand there by chance.
			if got.words < 2 && (2*got.letters < letters || normal == nil && (words > 1 || got.letters < 6)) {
				continue
			}
			if best == nil || got.letters > best.letters {
				best = got
			} else if got.letters == best.letters { // the value stands in several places
				for char, results := range got.results {
					for _, result := range results {
						best.add(char, result)
					}
				}
			}
		}
	}
	if best == nil {
		if state == reflectNone && !partly {
			return nil, reflectNone
		}
		return nil, reflectUnknown
	}
	rows := best.rows(sent)
	if !slices.ContainsFunc(rows, func(r charTransform) bool { return r.Result != charKept }) {
		return nil, reflectUnknown
	}
	return rows[:min(len(rows), charRowsMax)], reflectChanged
}

const (
	charKept    = "kept"
	charDoubled = "doubled"
)

type charForm struct{ text, result string }

// charFormsOf lists the ways to write a character, the longest first.
func charFormsOf(c string) []charForm {
	out := []charForm{{c, charKept}}
	add := func(result string, texts ...string) {
		for _, t := range texts {
			out = append(out, charForm{t, result})
		}
	}
	r, _ := utf8.DecodeRuneInString(c)
	entities := []string{fmt.Sprintf("&#%d;", r), fmt.Sprintf("&#%03d;", r), fmt.Sprintf("&#x%x;", r), fmt.Sprintf("&#x%X;", r), fmt.Sprintf("&#x%02X;", r)}
	if name := map[string]string{"<": "&lt;", ">": "&gt;", "&": "&amp;", `"`: "&quot;", "'": "&apos;", " ": "&nbsp;"}[c]; name != "" {
		entities = append(entities, name)
	}
	for _, e := range entities {
		add("entity ("+e+")", e)
		add("double-encoded", "&amp;"+e[1:])
	}
	add("backslash", fmt.Sprintf(`\x%02x`, r), fmt.Sprintf(`\x%02X`, r), `\`+fmt.Sprintf("u%04x", r), `\`+fmt.Sprintf("u%04X", r))
	add("backslash", `\`+c)
	if short := map[string]string{"\r": `\r`, "\n": `\n`, "\t": `\t`, "\x00": `\0`}[c]; short != "" {
		add("backslash", short)
	}
	var upper, lower string
	for _, b := range []byte(c) {
		upper += fmt.Sprintf("%%%02X", b)
		lower += fmt.Sprintf("%%%02x", b)
	}
	add("percent", upper, lower)
	add("double-encoded", strings.ReplaceAll(upper, "%", "%25"), strings.ReplaceAll(lower, "%", "%25"))
	switch c {
	case "'", `"`:
		add(charDoubled, c+c)
	case " ":
		add("replaced by +", "+")
	}
	slices.SortStableFunc(out, func(a, b charForm) int { return cmp.Compare(len(b.text), len(a.text)) })
	return out
}

// charName writes a character in ASCII.
func charName(c string) string {
	if name := map[string]string{" ": "space", "\r": "CR", "\n": "LF", "\t": "TAB", "\x00": "NUL"}[c]; name != "" {
		return name
	}
	r, size := utf8.DecodeRuneInString(c)
	switch {
	case r == utf8.RuneError && size <= 1:
		return fmt.Sprintf("byte %02X", c)
	case r > ' ' && r < unicode.MaxASCII:
		return c
	}
	return fmt.Sprintf("U+%04X", r)
}

// charMatcher compares one sent value with places of one answer.
type charMatcher struct {
	tokens            []charToken
	low               string // the sent value in lower case
	answer, lowAnswer string
	forms             map[string][]charForm
}

// charMatch is the comparison at one place.
type charMatch struct {
	from, to       int // the part of the answer that belongs to the value
	words, letters int // words of the value that were found there
	results        map[string][]string
	sentText, got  string // letters, to tell a changed case
	cutAt          int    // -1 = the answer holds the end of the value
}

func (c *charMatch) add(char, result string) {
	if !slices.Contains(c.results[char], result) {
		c.results[char] = append(c.results[char], result)
	}
}

func (c *charMatch) rows(sent string) []charTransform {
	var changed, kept []charTransform
	if c.sentText != c.got {
		result := "other case"
		switch c.got {
		case strings.ToUpper(c.sentText):
			result = "upper case"
		case strings.ToLower(c.sentText):
			result = "lower case"
		}
		changed = append(changed, charTransform{"letters", result})
	}
	if c.cutAt >= 0 {
		changed = append(changed, charTransform{"end of the value", fmt.Sprintf("cut at %d", c.cutAt)})
	}
	chars := slices.SortedFunc(maps.Keys(c.results), func(a, b string) int {
		return cmp.Compare(strings.Index(sent, a), strings.Index(sent, b))
	})
	for _, char := range chars {
		results := c.results[char]
		row := charTransform{charName(char), strings.Join(results[:min(len(results), 3)], ", ")}
		if row.Result == charKept {
			kept = append(kept, row)
		} else {
			changed = append(changed, row)
		}
	}
	return append(changed, kept...)
}

func (m *charMatcher) formsOf(char string) []charForm {
	forms, ok := m.forms[char]
	if !ok {
		forms = charFormsOf(char)
		m.forms[char] = forms
	}
	return forms
}

// form returns how text starts with the character, an empty form when it does not.
func (m *charMatcher) form(char, text string) charForm {
	for _, f := range m.formsOf(char) {
		if strings.HasPrefix(text, f.text) {
			return f
		}
	}
	return charForm{}
}

// lastForm returns how text ends with the character, an empty form when it does not.
func (m *charMatcher) lastForm(char, text string) charForm {
	for _, f := range m.formsOf(char) {
		if strings.HasSuffix(text, f.text) {
			return f
		}
	}
	return charForm{}
}

func (m *charMatcher) lowWord(i int) string {
	tok := m.tokens[i]
	return m.low[tok.at : tok.at+len(tok.text)]
}

// match compares the value with the answer from the word of token start, which
// stands at. It returns nil when the value starts earlier in the answer.
func (m *charMatcher) match(start, at int) *charMatch {
	c := &charMatch{from: at, to: at, results: map[string][]string{}, cutAt: -1}
	end := min(len(m.answer), at+charAnswerMax)
	take := func(i, p int) {
		tok := m.tokens[i]
		c.words++
		c.letters += len(tok.text)
		c.to = p + len(tok.text)
		c.sentText += tok.text
		c.got += m.answer[p:c.to]
	}
	take(start, at)
	last := start
	for {
		// The next word of the value that the answer holds.
		next, from, skipped, gap := 0, -1, 0, 0
		for j := last + 1; j < len(m.tokens) && skipped <= charSkipWords; j++ {
			if !m.tokens[j].word {
				gap++
				continue
			}
			if from = m.find(last, j, c.to, end, gap); from >= 0 {
				next = j
				break
			}
			skipped++
		}
		if from < 0 {
			break
		}
		m.between(c, last, next, from)
		take(next, from)
		last = next
	}
	if !m.edges(c, start, last, end) {
		return nil
	}
	return c
}

// find looks for the word of token j behind the word of token i, which ends at p.
func (m *charMatcher) find(i, j, p, end, gap int) int {
	q := p
	if raw := m.low[m.tokens[i+1].at:m.tokens[j].at]; strings.HasPrefix(m.lowAnswer[p:end], raw) {
		q += len(raw)
	} else {
		for _, tok := range m.tokens[i+1 : j] {
			q += len(m.form(tok.text, m.answer[q:end]).text)
		}
	}
	word := m.lowWord(j)
	if strings.HasPrefix(m.lowAnswer[q:end], word) {
		return q
	}
	// An encoded character takes up to 12 bytes.
	at := strings.Index(m.lowAnswer[p:min(end, p+12*gap+16+len(word))], word)
	if at < 0 {
		return -1
	}
	return p + at
}

// between reads the characters between two words that were found. The answer has
// them from c.to to end.
func (m *charMatcher) between(c *charMatch, i, j, end int) {
	text := m.answer[c.to:end]
	var chars []string
	for _, tok := range m.tokens[i+1 : j] {
		if !tok.word {
			chars = append(chars, tok.text)
		}
	}
	if text == strings.Join(chars, "") {
		for _, char := range chars {
			c.add(char, charKept)
		}
		return
	}
	for k, char := range chars {
		f := m.form(char, text)
		if k == len(chars)-1 {
			if f.text == "" {
				f = m.lastForm(char, text)
			}
			if f.text == "" {
				f.result = replacedBy(text)
			}
			c.add(char, f.result)
			return
		}
		next := m.form(chars[k+1], text)
		switch {
		case f.text != "" && len(f.text) >= len(next.text):
			text = text[len(f.text):]
		case next.text != "":
			f.result = "removed"
		default:
			f.result = "removed"
			if _, size := utf8.DecodeRuneInString(text); size > 0 && m.form(chars[k+1], text[size:]).text != "" {
				f.result = replacedBy(text[:size])
				text = text[size:]
			}
		}
		c.add(char, f.result)
	}
}

// replacedBy names the characters that stand there instead. Words are the text of
// the target and are not repeated.
func replacedBy(text string) string {
	if text == "" {
		return "removed"
	}
	var names []string
	for _, tok := range charTokens(text) {
		if len(names) == 3 {
			names = append(names, "...")
			break
		}
		if tok.word {
			names = append(names, "text")
		} else {
			names = append(names, charName(tok.text))
		}
	}
	return "replaced by " + strings.Join(names, " ")
}

type charEdge struct {
	char, result string
	size         int
}

// edges reads the characters in front of the first word that was found and behind
// the last one, where no other word of the value holds the comparison. It returns
// false when an earlier word of the value stands there: the value starts earlier.
func (m *charMatcher) edges(c *charMatch, start, last, end int) bool {
	hasWord := func(tokens []charToken) bool {
		return slices.ContainsFunc(tokens, func(t charToken) bool { return t.word })
	}
	var left, right []charEdge
	if front := m.tokens[:start]; hasWord(front) {
		// That word is gone, and what stands here instead is the page's own.
		gap := 0
		for k := start - 1; k >= 0; k-- {
			if m.tokens[k].word {
				word := m.lowWord(k)
				if strings.Contains(m.lowAnswer[max(0, c.from-12*gap-16-len(word)):c.from], word) {
					return false
				}
				break
			}
			gap++
		}
		for _, tok := range front {
			if !tok.word {
				c.add(tok.text, "removed")
			}
		}
	} else {
		for k := start - 1; k >= 0; k-- {
			f := m.lastForm(front[k].text, m.answer[:c.from])
			left = append(left, charEdge{front[k].text, f.result, len(f.text)})
			c.from -= len(f.text)
		}
	}
	if rest := m.tokens[last+1:]; hasWord(rest) {
		// Near the end of what is compared nothing says that the answer cut it.
		if end == len(m.answer) || c.to+charAnswerMax/8 < end {
			m.cut(c, rest, end)
		}
	} else {
		for _, tok := range rest {
			f := m.form(tok.text, m.answer[c.to:end])
			right = append(right, charEdge{tok.text, f.result, len(f.text)})
			c.to += len(f.text)
		}
	}
	if n, k := len(left), len(right); n > 0 && k > 0 && isQuote(left[n-1]) && left[n-1] == right[k-1] {
		left[n-1].result, right[k-1].result = "unclear", "unclear"
	} else if n > 0 && m.closes(left[n-1], c.to) {
		left[n-1].result = withoutQuote(left[n-1])
	} else if k > 0 && m.closes(right[k-1], c.from-1) {
		right[k-1].result = withoutQuote(right[k-1])
	}
	for _, e := range append(left, right...) {
		c.add(e.char, cmp.Or(e.result, "removed"))
	}
	return true
}

// A quote at the edge of the value can be the one that the page puts around it.
// Then the same quote stands at the other side. When the value has one there too,
// nothing tells them apart.
func isQuote(e charEdge) bool {
	return (e.char == `"` || e.char == "'") && (e.result == charKept || e.result == charDoubled)
}

func (m *charMatcher) closes(e charEdge, other int) bool {
	return isQuote(e) && other >= 0 && other < len(m.answer) && m.answer[other:other+1] == e.char
}

// withoutQuote is the result without the quote of the page.
func withoutQuote(e charEdge) string {
	if e.result == charDoubled {
		return charKept
	}
	return ""
}

// cut finds how much of the rest of the value the answer still has.
func (m *charMatcher) cut(c *charMatch, rest []charToken, end int) {
	var seen []charEdge
	proven, at := 0, rest[0].at // characters that the page did not put there itself
	for _, tok := range rest {
		text := m.answer[c.to:end]
		if tok.word {
			n := 0
			for n < len(tok.text) && n < len(text) && asciiLower(text[n:n+1]) == m.low[tok.at+n:tok.at+n+1] {
				n++
			}
			if n > 0 {
				proven, at = len(seen), tok.at+n
			}
			if n >= charWordMin {
				c.words++
				c.letters += n
			}
			break
		}
		f := m.form(tok.text, text)
		if f.text == "" {
			break
		}
		seen = append(seen, charEdge{tok.text, f.result, len(f.text)})
		c.to += len(f.text)
		if f.result != charKept {
			proven, at = len(seen), tok.at+len(tok.text)
		}
	}
	for i, e := range seen {
		if i < proven {
			c.add(e.char, e.result)
		} else {
			c.to -= e.size
		}
	}
	c.cutAt = utf8.RuneCountInString(m.low[:at])
}
