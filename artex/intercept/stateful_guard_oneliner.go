package intercept

import (
	"regexp"
	"sort"
	"strings"
)

// mutatingOneLinerRe matches the language one-liners whose HTTP client is
// neither curl, wget nor HTTPie, and which therefore never reach the per-client
// method and body flags: PHP's curl extension, Ruby's Net::HTTP and Perl's
// HTTP::Request. A mutating request sent from one of them must take the per-host
// mutation lease like any other mutation; without this pattern the command was
// classified read-only and could run beside another intent's mutation of the
// same stateful host.
//
// The pattern stays on the forms that can only be a mutation:
//   - CURLOPT_POST, CURLOPT_PUT and CURLOPT_UPLOAD switch a method on, so they
//     count only with a true value: curl_setopt($c, CURLOPT_POST, false) leaves
//     the request a GET. CURLOPT_POSTFIELDS always sets a body, so it counts
//     whatever the value (a null is the only false case, and taking the lease
//     for it is the safe direction);
//   - CURLOPT_CUSTOMREQUEST is the generic method override, so it counts only
//     when it carries a mutating method (a php -r that sets GET stays a read);
//   - Net::HTTP::Post/Put/Patch/Delete are the mutating request classes;
//   - HTTP::Request->new(POST => …) and its PUT/PATCH/DELETE counterparts build
//     a mutating request, while the GET form does not.
var mutatingOneLinerRe = regexp.MustCompile(`(?i)(?:CURLOPT_POSTFIELDS\s*(?:,|=>)|CURLOPT_(?:POST|PUT|UPLOAD)\s*(?:,|=>)\s*(?:1|true)\b|CURLOPT_CUSTOMREQUEST\s*(?:,|=>)\s*["']?(?:POST|PUT|PATCH|DELETE)\b|Net::HTTP::(?:Post|Put|Patch|Delete)\b|HTTP::Request->new\s*\(\s*["']?(?:POST|PUT|PATCH|DELETE)\b)`)

// oneLinerNamesMutatingCall reports whether text names a mutating client call
// in code rather than printing the name as text. A one-liner that only echoes
// documentation is a read: php -r 'echo "CURLOPT_POSTFIELDS, the body flag"'
// names the option inside a printed string, while a real call passes it to
// curl_setopt. String quoting is not scanned, because a payload may carry an
// apostrophe in one literal and a real call after it, and Ruby's #{...}
// interpolation is code that sits inside double quotes.
func oneLinerNamesMutatingCall(text string) bool {
	return oneLinerNamesMutatingCallWithIndex(text, newStatementIndex(text))
}

func oneLinerNamesMutatingCallWithIndex(text string, idx *statementIndex) bool {
	locs := mutatingOneLinerRe.FindAllStringIndex(text, -1)
	if len(locs) == 0 {
		return false
	}
	// One statement index serves every match: restarting the
	// statement-start search from offset 0 per match is quadratic on
	// repeated notes.
	for _, loc := range locs {
		if oneLinerMatchIsPrinted(text, loc, idx) {
			continue
		}
		if oneLinerMatchIsCode(text, loc, idx) {
			return true
		}
	}
	return false
}

// oneLinerMatchIsPrinted reports whether the match sits inside a literal that a
// print-style keyword opened at the start of the statement, which is
// documentation text and not a call. The keyword must begin the statement: a
// URL or identifier that merely contains "echo" or "warn" is not a print, and
// PHP statements end on ';' or a brace, not on a newline. Ruby interpolation is
// the exception: a name inside #{...} is code, so an open interpolation makes
// the match a call again. A match inside a regex literal the index recorded
// is documentation in plain regex body text and code inside the regex's own
// #{...} interpolation, judged against the full regex extent: the prefix
// before the match ends before the closing slash, so rescanning that prefix
// alone cannot tell the two apart. The quote and interpolation state comes
// from the index's incremental statement scan, shared across the matches of
// one statement in order, so repeated matches in a single printed statement
// never rescan its prefix.
func oneLinerMatchIsPrinted(text string, loc []int, idx *statementIndex) bool {
	scan := idx.scanTo(idx.startBefore(loc[0]), loc[0])
	if !scan.hasKeyword {
		return false
	}
	if span, ok := idx.regexSpanAt(loc[0]); ok {
		return !idx.regexMatchInInterpolation(text, span, loc[0])
	}
	quoted := scan.quoteCounts[0]%2 == 1 || scan.quoteCounts[1]%2 == 1 || scan.quoteCounts[2]%2 == 1
	if !quoted || scan.open == 0 {
		return false
	}
	return scan.interpOpen <= scan.interpClose
}

// regexInterpScan is the incremental interpolation state of one regex
// literal span, advanced across its matches in order: restarting the
// scan at the opening slash for every match is quadratic when one
// printed pattern names the call shape repeatedly.
type regexInterpScan struct {
	span    [2]int
	pos     int
	stack   []regexInterpFrame
	inClass bool
}

type regexInterpFrame struct {
	kind  byte // 'i' for interpolation code, otherwise the quote byte
	depth int  // brace depth inside an interpolation frame
}

// regexMatchInInterpolation reports whether the match at matchStart sits
// inside a #{...} interpolation of the regex literal span, where it is code
// the interpreter runs, rather than in plain regex body text or in a string
// inside an interpolation, where it is documentation. A hash inside a
// character class or escaped is regex text and opens no interpolation.
// Matches arrive in order within a span, so the scan position and frame
// stack carry forward between consecutive matches and the pass stays
// linear; a match in another span or behind the scanned position starts
// a fresh scan.
func (idx *statementIndex) regexMatchInInterpolation(text string, span [2]int, matchStart int) bool {
	scan := idx.interp
	if scan == nil || scan.span != span || matchStart < scan.pos {
		scan = &regexInterpScan{span: span, pos: span[0] + 1}
		idx.interp = scan
	}
	steps := 0
	for scan.pos < matchStart {
		steps++
		i := scan.pos
		b := text[i]
		if i+1 == matchStart && (b == '\\' || b == '#') {
			// A trailing escape or hash opener pairs with the
			// byte at matchStart, which this match does not
			// include: leave it unconsumed so the next match
			// judges the pair whole. It opens nothing by
			// itself, so this match's verdict is unchanged.
			break
		}
		scan.pos = i + 1
		if len(scan.stack) == 0 {
			switch {
			case b == '\\':
				scan.pos = i + 2
			case scan.inClass:
				if b == ']' {
					scan.inClass = false
				}
			case b == '[':
				scan.inClass = true
			case b == '#' && i+1 < matchStart && text[i+1] == '{':
				scan.stack = append(scan.stack, regexInterpFrame{kind: 'i', depth: 1})
				scan.pos = i + 2
			}
			continue
		}
		top := &scan.stack[len(scan.stack)-1]
		if top.kind != 'i' {
			switch {
			case b == '\\':
				scan.pos = i + 2
			case b == top.kind:
				scan.stack = scan.stack[:len(scan.stack)-1]
			case top.kind == '"' && b == '#' && i+1 < matchStart && text[i+1] == '{':
				scan.stack = append(scan.stack, regexInterpFrame{kind: 'i', depth: 1})
				scan.pos = i + 2
			}
			continue
		}
		switch {
		case b == '"' || b == '\'' || b == '`':
			scan.stack = append(scan.stack, regexInterpFrame{kind: b})
		case b == '#' && i+1 < matchStart && text[i+1] == '{':
			scan.stack = append(scan.stack, regexInterpFrame{kind: 'i', depth: 1})
			scan.pos = i + 2
		case b == '{':
			top.depth++
		case b == '}':
			top.depth--
			if top.depth == 0 {
				scan.stack = scan.stack[:len(scan.stack)-1]
			}
		}
	}
	idx.interpSteps += steps
	return len(scan.stack) > 0 && scan.stack[len(scan.stack)-1].kind == 'i'
}

// statementIndex indexes the statement starts of one text, built in a
// single scan and reused across every match in that text: restarting the
// search from offset 0 for each match is quadratic on repeated notes.
// A ';' or brace ends a statement only outside a string
// literal: print("example; requests.request('POST', url)") is one printed
// statement, and splitting at the semicolon inside the literal loses the
// leading print and reads the documentation as a call. A newline ends a
// statement only outside any open parenthesis or bracket, so a print call
// split across lines keeps its keyword while a print on its own line after
// an import is still found. A newline before an opening parenthesis ends
// nothing either: PHP allows curl_setopt on one line and its argument
// list on the next, and splitting there loses the function name the
// option belongs to. Braces do not hold a statement open across lines: a
// Ruby block puts its body on the next line. A hash comment outside a
// literal runs to the end of the line, so an apostrophe in it, as in a
// trailing "# don't", opens no literal and cannot swallow the statement
// that follows. A regex literal is skipped whole for the same reason:
// a hash, quote or semicolon inside /.../ is regex text, so
// puts(/ #;"/.source) ends at its own semicolon and the mutating call
// after it is its own statement, not printed text. The pair // is one
// operator (Python floor division, the Perl defined-or), never a regex
// opener at its second slash: print(4 // 2); note = "/"; urlopen(...)
// keeps its statement breaks, so the call is not read as printed text.
type statementIndex struct {
	text   string
	starts []int
	// regexSpans records every regex literal the build scan skipped,
	// as [start, end) offsets including both slashes, so the printed
	// check judges a match against the full regex extent the build
	// saw instead of rescanning the prefix before the match.
	regexSpans  [][2]int
	built       bool
	scan        *stmtScan
	interp      *regexInterpScan
	buildSteps  int
	scanSteps   int
	interpSteps int
	regexSteps  int
}

// stmtScan is the incremental scan state of one statement, advanced
// across its matches in order: the leading print keyword is read once,
// and the quote counts, open-literal state, interpolation counts and
// curl_setopt sighting accumulate from the last match position instead
// of rescanning the statement prefix for every match, which is
// quadratic when one printed statement names the call shape repeatedly.
// Bytes inside a recorded regex span are regex text: they feed only
// the curl_setopt sighting, which reads the raw statement, and never
// the quote or interpolation counts.
type stmtScan struct {
	start       int
	hasKeyword  bool
	keywordEnd  int
	scannedTo   int
	spanIdx     int
	quoteCounts [3]int // double quote, single quote, backtick
	open        byte
	escapeNext  bool
	interpOpen  int
	interpClose int
	prev        byte
	curlSeen    bool
	curlTail    string
}

func newStatementIndex(text string) *statementIndex {
	return &statementIndex{text: text}
}

// startBefore returns the offset where the statement containing the
// match at end begins: the last indexed start at or before end.
func (idx *statementIndex) startBefore(end int) int {
	if !idx.built {
		idx.build()
	}
	i := sort.Search(len(idx.starts), func(i int) bool { return idx.starts[i] > end }) - 1
	if i < 0 {
		return 0
	}
	return idx.starts[i]
}

// regexSpanAt returns the recorded regex span containing pos, if any.
func (idx *statementIndex) regexSpanAt(pos int) ([2]int, bool) {
	if !idx.built {
		idx.build()
	}
	i := sort.Search(len(idx.regexSpans), func(i int) bool { return idx.regexSpans[i][0] > pos }) - 1
	if i < 0 || pos >= idx.regexSpans[i][1] {
		return [2]int{}, false
	}
	return idx.regexSpans[i], true
}

// scanTo returns the incremental scan state of the statement starting
// at stmtStart, advanced to upto. Matches arrive in order within a
// statement, so the state carries forward; a match in another statement
// or behind the scanned position starts a fresh state, which keeps
// every pass over the text linear however the callers interleave.
func (idx *statementIndex) scanTo(stmtStart, upto int) *stmtScan {
	if !idx.built {
		idx.build()
	}
	scan := idx.scan
	if scan == nil || scan.start != stmtStart || upto < scan.scannedTo {
		scan = &stmtScan{start: stmtStart, scannedTo: stmtStart}
		scan.readKeyword(idx.text)
		scan.spanIdx = sort.Search(len(idx.regexSpans), func(i int) bool {
			return idx.regexSpans[i][1] > stmtStart
		})
		idx.scan = scan
	}
	scan.advance(idx, upto)
	return scan
}

// readKeyword records the print-style keyword beginning the statement,
// if any: a whole word after optional whitespace and a PHP open tag.
func (scan *stmtScan) readKeyword(text string) {
	i := scan.start
	skipSpace := func() {
		for i < len(text) && (text[i] == ' ' || text[i] == '\t' || text[i] == '\r' || text[i] == '\n') {
			i++
		}
	}
	skipSpace()
	if i+5 <= len(text) && strings.EqualFold(text[i:i+5], "<?php") {
		i += 5
		skipSpace()
	}
	for _, cand := range []string{"printf", "print", "echo", "puts", "say", "warn"} {
		if i+len(cand) > len(text) || !strings.EqualFold(text[i:i+len(cand)], cand) {
			continue
		}
		// A whole word: "printer" and "echoes" are identifiers, not
		// the keyword.
		if rest := i + len(cand); rest < len(text) && isIdentifierByte(text[rest]) {
			return
		}
		scan.hasKeyword = true
		scan.keywordEnd = i + len(cand)
		return
	}
}

// advance moves the scan state forward to upto, one segment at a time:
// a segment inside a recorded regex span feeds only the curl_setopt
// sighting, a segment outside one also feeds the quote and
// interpolation counts past the keyword.
func (scan *stmtScan) advance(idx *statementIndex, upto int) {
	text := idx.text
	steps := 0
	for scan.scannedTo < upto {
		steps++
		for scan.spanIdx < len(idx.regexSpans) && idx.regexSpans[scan.spanIdx][1] <= scan.scannedTo {
			scan.spanIdx++
		}
		segEnd := upto
		inRegex := false
		if scan.spanIdx < len(idx.regexSpans) {
			span := idx.regexSpans[scan.spanIdx]
			switch {
			case span[0] <= scan.scannedTo:
				inRegex = true
				if span[1] < segEnd {
					segEnd = span[1]
				}
			case span[0] < segEnd:
				segEnd = span[0]
			}
		}
		scan.feedCurl(text[scan.scannedTo:segEnd])
		if inRegex {
			// Blanked regex text breaks an interpolation opener
			// and consumes a pending escape, exactly as the
			// spaces it replaces would.
			scan.prev = ' '
			scan.escapeNext = false
		} else {
			for i := scan.scannedTo; i < segEnd; i++ {
				steps++
				scan.feedByte(text[i], i)
			}
		}
		scan.scannedTo = segEnd
	}
	idx.scanSteps += steps
}

// feedCurl records whether the raw statement text names curl_setopt,
// searching each segment once with the previous segment's tail kept so
// a name split across segments or matches is still seen.
func (scan *stmtScan) feedCurl(segment string) {
	if scan.curlSeen || segment == "" {
		return
	}
	hay := scan.curlTail + strings.ToLower(segment)
	if strings.Contains(hay, "curl_setopt") {
		scan.curlSeen = true
		scan.curlTail = ""
		return
	}
	if len(hay) > len("curl_setopt")-1 {
		hay = hay[len(hay)-(len("curl_setopt")-1):]
	}
	scan.curlTail = hay
}

// feedByte folds one byte outside a regex span into the quote and
// interpolation counts. Only bytes past the keyword count: the keyword
// itself carries no quote, and the counts describe the text after it.
func (scan *stmtScan) feedByte(b byte, pos int) {
	if scan.hasKeyword && pos >= scan.keywordEnd {
		switch b {
		case '"':
			scan.quoteCounts[0]++
		case '\'':
			scan.quoteCounts[1]++
		case '`':
			scan.quoteCounts[2]++
		}
		if b == '{' && scan.prev == '#' {
			scan.interpOpen++
		}
		if b == '}' {
			scan.interpClose++
		}
		switch {
		case scan.escapeNext:
			scan.escapeNext = false
		case scan.open != 0 && b == '\\':
			scan.escapeNext = true
		case scan.open == 0 && (b == '"' || b == '\'' || b == '`'):
			scan.open = b
		case b == scan.open:
			scan.open = 0
		}
	}
	scan.prev = b
}

func (idx *statementIndex) build() {
	idx.built = true
	text := idx.text
	end := len(text)
	idx.starts = []int{0}
	record := func(start int) {
		if start > idx.starts[len(idx.starts)-1] {
			idx.starts = append(idx.starts, start)
		}
	}
	depth := 0
	var open byte
	cache := newRegexScanCache()
	steps := 0
	for i := 0; i < end; i++ {
		steps++
		b := text[i]
		switch {
		case open != 0 && b == '\\':
			i++
		case open != 0 && b == open:
			open = 0
		case open != 0:
			// Literal text: punctuation here ends nothing.
		case b == '"' || b == '\'' || b == '`':
			open = b
		case b == '/':
			if i+1 < end && text[i+1] == '/' {
				// One operator token: consume both slashes so
				// the second cannot open a regex.
				i++
			} else if regexEnd, ok := regexLiteralEnd(text, i, end, cache); ok {
				idx.regexSpans = append(idx.regexSpans, [2]int{i, regexEnd + 1})
				i = regexEnd
			}
		case b == '#' && hashStartsComment(text, i):
			for i < end && text[i] != '\n' {
				steps++
				i++
			}
			i--
		case b == '\\':
			i++
		case b == '(' || b == '[':
			depth++
		case b == ')' || b == ']':
			if depth > 0 {
				depth--
			}
		case b == ';' || b == '{' || b == '}':
			record(i + 1)
		case b == '\n' && depth == 0:
			// Skip the whole whitespace run once: looking ahead
			// from every newline rescans the remaining blank
			// lines each time, which is quadratic in the run.
			// The statement still continues when the next token
			// is the parenthesis of the call named above.
			j := i + 1
			lastNewline := i
			for j < end {
				steps++
				switch text[j] {
				case '\n':
					lastNewline = j
				case ' ', '\t', '\r':
				default:
					goto runDone
				}
				j++
			}
		runDone:
			if j >= end || text[j] != '(' {
				record(lastNewline + 1)
			}
			i = j - 1
		}
	}
	idx.buildSteps += steps
	idx.regexSteps += cache.steps
}

// regexLiteralEnd reports whether the slash at text[i] opens a regex
// literal and, if so, returns the offset of its closing slash. A slash
// after a value (an identifier, number, closing bracket or quote) is
// division, as in puts a / b; a slash where a value is expected, after
// an operator, an opening bracket or a keyword such as puts, opens a
// regex. The scan honours backslash escapes and character classes, so
// a class holding quotes or a slash is one literal, and it stops at a
// newline: an unclosed slash on the line is division or a path, not a
// regex that swallows the statements after it. The byte after the
// closing slash and any modifiers must be one a regex can be followed
// by, which keeps a path such as /etc/passwd from reading as a regex.
func regexLiteralEnd(text string, i, end int, cache *regexScanCache) (int, bool) {
	if i+1 >= end || text[i+1] == '/' || text[i+1] == '=' {
		return 0, false
	}
	if i > 0 && text[i-1] == '/' {
		// The second slash of // belongs to that operator, as in
		// Python floor division. Callers consume the pair whole;
		// this guards a scan that starts between the two slashes.
		return 0, false
	}
	if !regexCanStartAt(text, i) {
		return 0, false
	}
	j := cache.closingSlash(text, i+1, end)
	if j < 0 {
		return 0, false
	}
	k := j + 1
	for k < end && strings.IndexByte("imxounse", text[k]) >= 0 {
		k++
	}
	if k < end && isIdentifierByte(text[k]) {
		return 0, false
	}
	return j, true
}

// regexScanCache memoises regex lookahead outcomes so failed detection
// stays linear: a Perl quote literal full of slash-bracket pairs makes
// every slash start a lookahead whose character class never closes, and
// rescanning the suffix after each failure is quadratic. The lookahead
// is a small state machine over the bytes after the opening slash
// (inside a character class or not, with the class-open spellings [,
// [^ and a bracket right after another bracket keeping a following ]
// literal), so the closing slash, or the failure, reached from any
// offset in any state is recorded once and reused by every later
// lookahead that walks into the same offset and state. Each offset is
// walked at most once per state, so total lookahead work is linear in
// the text however many slashes fail.
type regexScanCache struct {
	closing map[int]int
	steps   int
}

const (
	regexStateNormal = iota
	regexStateInClass
	regexStateAfterBracket
	regexStateAfterCaret
	regexStateCount
)

func newRegexScanCache() *regexScanCache {
	return &regexScanCache{closing: make(map[int]int)}
}

// closingSlash returns the offset of the slash that closes a regex
// whose body starts at pos, or -1 when the line ends first. The cache
// key also carries whether a statement boundary has been crossed, since
// that decides what a // pair means below.
func (c *regexScanCache) closingSlash(text string, pos, end int) int {
	var path []int
	state := regexStateNormal
	boundary := 0
	result := -1
	steps := 0
	for j := pos; ; {
		steps++
		if j >= end {
			result = -1
			break
		}
		key := (j*regexStateCount+state)*2 + boundary
		if known, ok := c.closing[key]; ok {
			result = known
			break
		}
		path = append(path, key)
		b := text[j]
		if b == '\n' {
			result = -1
			break
		}
		if state == regexStateNormal && b == '/' {
			if j+1 < end && text[j+1] == '/' {
				if boundary == 1 {
					// An unescaped // cannot sit in a
					// regex body, since its first slash
					// would close the literal, so a pair
					// after a statement boundary is a URL
					// inside a later statement and the
					// opening slash was division. Reject
					// it here: skipping the pair and
					// trusting the identifier check after
					// the next slash fails when the URL
					// ends in a slash before its closing
					// quote, which that check accepts as
					// the regex close, swallowing the
					// boundary and the print keyword
					// between them.
					result = -1
					break
				}
				// The pair // is one operator token, never a
				// regex close followed by an opener: a URL
				// slash pair inside a later string must not
				// close a regex a division slash was mistaken
				// for, swallowing the statement break and the
				// print keyword between them. Skipping the
				// pair leaves the identifier check after the
				// next slash to reject the division reading.
				j += 2
				continue
			}
			result = j
			break
		}
		if state == regexStateNormal && b == ';' {
			// A semicolon is the statement boundary a false span
			// would swallow on one line. Braces do not count:
			// an interpolation opener carries one, and a URL
			// string inside #{...} is regex body text.
			boundary = 1
		}
		j, state = regexScanStep(text, j, state)
	}
	c.steps += steps
	for _, key := range path {
		c.closing[key] = result
	}
	return result
}

// regexScanStep advances the lookahead past text[j] and returns the
// next offset and state. A backslash escapes the next byte in every
// state, and a ] right after [ or [^ is class text, not the close.
func regexScanStep(text string, j, state int) (int, int) {
	b := text[j]
	if b == '\\' {
		if state == regexStateAfterBracket || state == regexStateAfterCaret {
			// The escaped byte is the first class member, so a
			// later ] closes the class.
			state = regexStateInClass
		}
		return j + 2, state
	}
	switch state {
	case regexStateNormal:
		if b == '[' {
			return j + 1, regexStateAfterBracket
		}
	case regexStateInClass:
		switch b {
		case ']':
			return j + 1, regexStateNormal
		case '[':
			return j + 1, regexStateAfterBracket
		}
	case regexStateAfterBracket:
		switch b {
		case '^':
			return j + 1, regexStateAfterCaret
		case '[':
			// A ] right after this bracket is still literal.
			return j + 1, regexStateAfterBracket
		default:
			return j + 1, regexStateInClass
		}
	case regexStateAfterCaret:
		switch b {
		case '[':
			return j + 1, regexStateAfterBracket
		default:
			return j + 1, regexStateInClass
		}
	}
	return j + 1, state
}

// regexCanStartAt reports whether a value is expected at text[i], so a
// slash there opens a regex rather than dividing the value before it.
func regexCanStartAt(text string, i int) bool {
	j := i - 1
	for j >= 0 && (text[j] == ' ' || text[j] == '\t' || text[j] == '\r') {
		j--
	}
	if j < 0 {
		return true
	}
	if isIdentifierByte(text[j]) {
		start := j
		for start > 0 && isIdentifierByte(text[start-1]) {
			start--
		}
		switch text[start : j+1] {
		case "puts", "print", "printf", "warn", "say", "return", "if", "unless",
			"while", "until", "when", "case", "and", "or", "not", "match",
			"sub", "gsub", "scan":
			return true
		}
		return false
	}
	switch text[j] {
	case ')', ']', '}', '"', '\'', '`', '$', '.':
		return false
	}
	return true
}

// hashStartsComment reports whether the hash at text[i] starts a comment
// rather than sitting inside a word. Python, Ruby, Perl and PHP all run
// a hash comment to the end of the line, but a hash inside a word is
// text: a URL fragment (https://host/api#frag), a shell word (foo#bar)
// and the shell and Perl expansions $# and ${#name} are not comments. A
// hash after whitespace or statement punctuation, or one followed by
// whitespace, is a comment in every one of those languages.
func hashStartsComment(text string, i int) bool {
	if i > 0 && text[i-1] == '$' {
		return false
	}
	if i > 1 && text[i-1] == '{' && text[i-2] == '$' {
		return false
	}
	if i+1 >= len(text) || text[i+1] == ' ' || text[i+1] == '\t' || text[i+1] == '\n' || text[i+1] == '\r' {
		return true
	}
	if i == 0 {
		return true
	}
	switch text[i-1] {
	case ' ', '\t', '\r', '\n', ';', '(', ')', '[', ']', '{', '}', ',', ':', '=':
		return true
	}
	return false
}

// isIdentifierByte reports whether b can be part of an identifier, so a keyword
// followed by one is a longer name rather than the keyword.
func isIdentifierByte(b byte) bool {
	return b == '_' || b == '$' || (b >= '0' && b <= '9') || (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

// oneLinerMatchIsCode reports whether one match of mutatingOneLinerRe is the
// call shape and not a name in a sentence.
func oneLinerMatchIsCode(text string, loc []int, idx *statementIndex) bool {
	match := strings.ToLower(text[loc[0]:loc[1]])
	switch {
	case strings.HasPrefix(match, "curlopt_"):
		// A curl option is code when the statement hands it to
		// curl_setopt, sighted incrementally by the statement scan
		// the printed check already advanced to this match.
		return idx.scanTo(idx.startBefore(loc[0]), loc[0]).curlSeen
	case strings.HasPrefix(match, "net::http::"):
		// Net::HTTP::Post is a request class when a method is called on it;
		// a sentence or a puts line names it without one.
		rest := strings.TrimLeft(text[loc[1]:], " \t\r\n")
		return strings.HasPrefix(rest, ".") || strings.HasPrefix(rest, "::")
	default:
		// HTTP::Request->new(POST => ...) already carries the call shape.
		return true
	}
}
