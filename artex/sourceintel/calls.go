package sourceintel

import (
	"iter"
	"regexp"
	"slices"
	"strings"
	"unicode"
)

// How the languages of moreLanguages find calls. C, C++ and Rust, whose usual layout
// breaks calls and statements over several lines, read them with callText. C# and Ruby
// look for rules on each line, with findCalls.

const (
	maxStatementLines = 30   // that one statement is followed over
	maxCallName       = 200  // bytes, with what qualifies it
	maxCallTail       = 1000 // bytes looked at between a parameter list and the body behind it
	maxCallArgs       = 100
	maxLooksPerByte   = 30 // at the text of a file, see callText.left
)

// callText is code in which calls are looked for.
type callText struct {
	code, plain string  // plain is code without the text of its strings
	pair        []int32 // of a bracket that opens: where it closes, or the end of the text
	ends        []int   // of the lines
	left        int     // bytes that may still be looked at: a call holds all that is nested in it
}

func newCallText(lang, code string) *callText { return pairedText(code, Mask(lang, code, true)) }

// newLineText is newCallText for one statement: there are many of them in a file, and
// what a call holds is searched for more than its brackets.
func newLineText(lang, line string) *callText {
	t := newCallText(lang, line)
	t.left = 1000 + len(line)
	return t
}

func pairedText(code, plain string) *callText {
	t := &callText{code: code, plain: plain, pair: make([]int32, len(plain)), left: 100_000 + maxLooksPerByte*len(plain)}
	var open []int32
	var count [3]int
	for i := range len(plain) {
		if kind := strings.IndexByte("([{", plain[i]); kind >= 0 {
			open, t.pair[i] = append(open, int32(i)), int32(len(plain))
			count[kind]++
		} else if kind := strings.IndexByte(")]}", plain[i]); kind >= 0 && count[kind] > 0 {
			// What is still open inside of the pair is not closed at all.
			for closed := false; !closed; {
				last := open[len(open)-1]
				open = open[:len(open)-1]
				k := strings.IndexByte("([{", plain[last])
				count[k]--
				if closed = k == kind; closed {
					t.pair[last] = int32(i)
				}
			}
		}
	}
	return t
}

// line returns the line that a place is on, from 1.
func (t *callText) line(at int) int {
	if t.ends == nil {
		for i := range len(t.code) {
			if t.code[i] == '\n' {
				t.ends = append(t.ends, i)
			}
		}
		t.ends = append(t.ends, len(t.code))
	}
	n, _ := slices.BinarySearch(t.ends, at)
	return n + 1
}

func isSpace(c byte) bool { return c == ' ' || c == '\t' || c == '\n' || c == '\r' }

func isWord(c byte) bool {
	return c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
}

// skip returns the place of the next code from i on.
func (t *callText) skip(i int) int {
	for i < len(t.plain) && isSpace(t.plain[i]) {
		i++
	}
	return min(i, len(t.plain)) // behind a bracket that nothing closes there is nothing
}

// back returns where the blanks before i start.
func (t *callText) back(i int) int {
	for i > 0 && isSpace(t.plain[i-1]) {
		i--
	}
	return i
}

// wordBefore returns the word that ends at i.
func (t *callText) wordBefore(i int) string {
	start := i
	for start > max(0, i-maxCallName) && isWord(t.plain[start-1]) {
		start--
	}
	return t.plain[start:i]
}

func (t *callText) has(i int, s string) bool {
	return i <= len(t.plain) && strings.HasPrefix(t.plain[i:], s)
}

// call is name(...), a macro name!(...) or name![...], or a declaration that looks so.
type call struct {
	name        string // with the ! of a macro
	qual        string // what qualifies it, as std::fs::
	method      bool   // called on an object, by . or ->
	at          int    // of qual, or of the name
	open, close int    // the brackets
}

// calls walks over the calls in the order of their brackets.
func (t *callText) calls() iter.Seq[call] {
	return func(yield func(call) bool) {
		for i := 0; i < len(t.plain) && t.left > 0; i++ {
			if t.plain[i] == '(' || t.plain[i] == '[' && i > 0 && t.plain[i-1] == '!' {
				if c, ok := t.callAt(i); ok && !yield(c) {
					return
				}
			}
		}
	}
}

func (t *callText) callAt(open int) (call, bool) {
	p := t.plain
	end := t.back(open)
	if end > 1 && p[end-1] == '>' { // name::<T>(
		from := max(0, end-maxCallName)
		if n := strings.LastIndex(p[from:end], "::<"); n > 0 && !strings.ContainsAny(p[from+n:end], "(;") {
			end = from + n
		}
	}
	at, limit := end, max(0, end-maxCallName)
	if at > 1 && p[at-1] == '!' && isWord(p[at-2]) {
		at--
	}
	for at > limit && isWord(p[at-1]) {
		at--
	}
	if at == end || p[at] <= '9' {
		return call{}, false
	}
	c := call{name: p[at:end], open: open, close: int(t.pair[open])}
	name := at
	for at-2 > limit && p[at-2:at] == "::" && isWord(p[at-3]) {
		for at -= 2; at > limit && isWord(p[at-1]); {
			at--
		}
	}
	c.at, c.qual = at, p[at:name]
	before := t.back(at)
	c.method = before > 0 && p[before-1] == '.' || before > 1 && p[before-2:before] == "->"
	return c, true
}

// argument is one of a call, without the blanks around it.
type argument struct{ code, plain string }

func (t *callText) args(c call) []argument { return t.split(c.open+1, c.close) }

// split cuts a part of the text at its commas.
func (t *callText) split(from, to int) []argument {
	if t.left -= to - from; t.left < 0 {
		return nil
	}
	var out []argument
	add := func(from, to int) {
		from = min(t.skip(from), to)
		to = max(t.back(to), from)
		out = append(out, argument{t.code[from:to], t.plain[from:to]})
	}
	start := from
	for i := from; i < to && len(out) < maxCallArgs; i++ {
		switch t.plain[i] {
		case '(', '[', '{':
			i = int(t.pair[i])
		case ',':
			add(start, i)
			start = i + 1
		case '|': // the parameters of a closure
			if before := strings.TrimSpace(t.plain[start:i]); before == "" || before == "move" {
				i += 1 + max(strings.IndexByte(t.plain[i+1:to], '|'), 0)
			}
		}
	}
	if start = t.skip(start); start < to && len(out) < maxCallArgs {
		add(start, to)
	}
	return out
}

// head returns as much of a text as is searched for names. An argument can hold all of
// the source behind it.
func head(s string) string { return s[:min(len(s), maxCallTail)] }

// before returns the code in front of a call that tells what the call is made on.
func (t *callText) before(c call) string {
	from := max(0, c.at-60)
	t.left -= c.at - from
	return t.plain[from:c.at]
}

func argAt(args []argument, i int) argument {
	if i < len(args) {
		return args[i]
	}
	return argument{}
}

// chain returns the calls on the result of an expression that ends before i, as .b()
// and .c() of a().b().c(), and where the last one ends.
func (t *callText) chain(i int) ([]call, int) {
	var out []call
	end := i
	for {
		k := t.skip(i)
		for t.has(k, "?") {
			k = t.skip(k + 1)
		}
		if t.has(k, ".") {
			k = t.skip(k + 1)
		} else if t.has(k, "->") {
			k = t.skip(k + 2)
		} else {
			return out, end
		}
		for k < len(t.plain) && isWord(t.plain[k]) {
			k++
		}
		if t.has(k, "::<") { // up to the parenthesis of name::<T>(
			n := strings.IndexAny(t.plain[k:min(len(t.plain), k+maxCallName)], "(;")
			if n < 0 {
				return out, end
			}
			k += n
		}
		open := t.skip(k)
		if !t.has(open, "(") {
			i = k // a field, or .await
			continue
		}
		c, ok := t.callAt(open)
		if !ok || c.close == len(t.plain) {
			return out, end
		}
		out = append(out, c)
		t.left -= c.close - i
		i, end = c.close+1, c.close+1
	}
}

// function is the definition of one.
type function struct {
	name  string // with its class, as A::b
	at    int    // of its name
	open  int    // the parenthesis of its parameters
	body  int    // its brace
	close int
}

// functionAt returns the function that a place is in.
func functionAt(functions []function, at int) (function, bool) {
	i, found := slices.BinarySearchFunc(functions, at, func(f function, at int) int { return f.at - at })
	if !found {
		i--
	}
	if i < 0 || at > functions[i].close {
		return function{}, false
	}
	return functions[i], true
}

var (
	// A string of C, C++ or Rust.
	reString     = regexp.MustCompile(`(?:u8|[uULbc])?(?:"((?:[^"\\]|\\[\s\S])*)"|R"(\w*)\(([\s\S]*?)\)\w*"|r#*"([\s\S]*?)"(?:#|$|\W))`)
	reWholeText  = regexp.MustCompile(`^(?:` + reString.String() + `)#*(?:_method)?$`)
	reQualified  = regexp.MustCompile(`^&?\s*(?:\w+::)*?(?:(\w+)::)?(\w+)\s*$`)
	reMemberRef  = regexp.MustCompile(`&\s*(?:\w+::)*?(\w+)::(\w+)`)
	noOwner      = map[string]bool{"self": true, "Self": true, "super": true, "crate": true}
	reGuardName  = regexp.MustCompile(`(?i)auth(?:[^o]|oriz|$)|login|jwt|bearer|admin|permission|signed_?in|(?:current|require)_?user`)
	reOwnLine    = regexp.MustCompile(`^\.\s*(?:route|service|resource|at|mount|nest|merge|layer|route_layer|wrap|with|to|and|or|and_then|map|registerHandler|Get|Post|Put|Delete|Patch)\s*\(`)
	reTypeLine   = regexp.MustCompile(`^[A-Za-z_][\w:<>,*& ]*$`)
	reNameLine   = regexp.MustCompile(`^[A-Za-z_~][\w:~]*\s*\(`)
	reInitList   = regexp.MustCompile(`\)\s*(?:noexcept\s*)?:[^:]`)
	reWhere      = regexp.MustCompile(`\)[^{;]*\swhere\s|^where\b|\swhere$`)
	reLineGoesOn = regexp.MustCompile(`^(?:\.|->|\+|<<|"|\(|\?|&&|\|\||=)`)
)

// firstText returns the first string in code.
func firstText(code string) string {
	m := reString.FindStringSubmatch(head(code))
	if m == nil {
		return ""
	}
	return m[1] + m[3] + m[4]
}

// textOf returns the string that an argument is, if it is one and nothing else.
func textOf(a argument) (string, bool) {
	if strings.Count(a.plain, `"`) != 2 {
		return "", false
	}
	m := reWholeText.FindStringSubmatch(a.code)
	if m == nil {
		return "", false
	}
	return m[1] + m[3] + m[4], true
}

// handlerName writes the handler of a route as handlerOf reads it.
func handlerName(a argument) string {
	if a.plain == "" {
		return ""
	}
	if strings.IndexByte("[|", a.plain[0]) >= 0 || strings.HasPrefix(a.plain, "move ") || strings.HasPrefix(a.plain, "async ") {
		return "inline"
	}
	m := reQualified.FindStringSubmatch(a.plain)
	if m == nil {
		m = reMemberRef.FindStringSubmatch(head(a.plain)) // std::bind(&A::b, this)
	}
	switch {
	case m == nil:
		return ""
	case m[1] == "" || noOwner[m[1]]:
		return m[2]
	}
	return m[1] + "@" + m[2]
}

// guardHint is classifyAuthHint for a route with names of what runs before its handler.
func guardHint(routePath, guards string) string {
	if reGuardName.MatchString(guards) && !reAuthPublic.MatchString(guards) {
		return AuthHintProtected
	}
	return classifyAuthHint(routePath, guards)
}

// wholeLines is code for a callText, without the lines that were cut: half a string on
// one would turn what follows inside out.
func wholeLines(code []string) string {
	lines := slices.Clone(code)
	for i, line := range lines {
		if len(line) >= maxCodeLineBytes {
			lines[i] = ""
		}
	}
	return strings.Join(lines, "\n")
}

// joinStatements puts a statement that goes over several lines on its first one. The
// lines of code and plain stay as long as each other.
func joinStatements(code, plain []string) (joined, joinedPlain []string) {
	joined, joinedPlain = make([]string, len(code)), make([]string, len(code))
	for i := 0; i < len(code); {
		s, p := trimPair(code[i], plain[i])
		if s == "" {
			i++
			continue
		}
		start := i
		if startsInText(s, p) { // of a string that was not followed to its end
			n := min(indentOf(p)+1, len(p))
			s, p = strings.Repeat(" ", n)+s[n:], strings.Repeat(" ", n)+p[n:]
			if strings.TrimSpace(s) == "" {
				i++
				continue
			}
		}
		if rest, ok := strings.CutPrefix(strings.TrimSpace(p), "}"); ok && i > 0 && strings.HasPrefix(strings.TrimSpace(rest), "else") {
			// The block before ends before this one starts.
			n := strings.IndexByte(p, '}')
			joined[i-1], joinedPlain[i-1] = joined[i-1]+"  ", joinedPlain[i-1]+" }"
			s, p = s[:n]+" "+s[n+1:], p[:n]+" "+p[n+1:]
		}
		open := max(openBrackets(p), 0)
		for i++; i < min(len(code), start+maxStatementLines); i++ {
			next, nextPlain := trimPair(code[i], plain[i])
			if next == "" {
				continue
			}
			margin := indentOf(next)
			if len(s)+len(next) > maxCodeLineBytes || !goesOn(p, nextPlain, open, startsInText(next, nextPlain)) {
				break
			}
			s, p = s+" "+next[margin:], p+" "+nextPlain[margin:]
			open = max(open+openBrackets(nextPlain), 0)
		}
		joined[start], joinedPlain[start] = s, p
	}
	return joined, joinedPlain
}

func trimPair(code, plain string) (string, string) {
	code = strings.TrimRightFunc(code, unicode.IsSpace)
	return code, plain[:len(code)]
}

// startsInText reports whether the first code of a line is text of a string.
func startsInText(code, plain string) bool {
	n := indentOf(code)
	return n < len(code) && plain[n] == ' '
}

func openBrackets(plain string) int {
	return strings.Count(plain, "(") + strings.Count(plain, "[") - strings.Count(plain, ")") - strings.Count(plain, "]")
}

// goesOn reports whether the statement p goes on with the line next.
func goesOn(p, next string, open int, inText bool) bool {
	code := strings.TrimSpace(next)
	if inText || code == "" { // a line can hold nothing but text and a carriage return
		return true
	}
	last := p[len(p)-1]
	switch {
	case strings.IndexByte(";{}", last) >= 0 || reOwnLine.MatchString(code):
		return false
	case open > 0 || code == "{":
		return true
	case last == ',':
		return reInitList.MatchString(p) || hasWhere(p)
	case code[0] == ':' && !strings.HasPrefix(code, "::"):
		return last == ')'
	case code == next && reNameLine.MatchString(code): // the type stands on a line of its own
		return reTypeLine.MatchString(p)
	}
	return hasWhere(code) || hasWhere(p) || last == '=' || last == '+' || strings.HasSuffix(p, "<<") ||
		reLineGoesOn.MatchString(code) && (code[0] != '.' || !strings.Contains(code, "{"))
}

func hasWhere(p string) bool {
	return strings.Contains(p, "where") && reWhere.MatchString(p) // the word first: p is looked at with every line
}

// callRule is a dangerous call of C# or Ruby, as findCalls looks for it.
type callRule struct {
	kind, symbol string
	word         string // in every line that re matches, because looking for it is quicker
	re           *regexp.Regexp
	bad          func(args []argument) bool // nil: whatever the arguments are
}

const (
	maxCallsPerLine = 4   // of one rule
	maxRoutePath    = 300 // bytes; a longer one is no path
	maxFileRoutes   = 4 * DefaultMaxRoutes
)

var (
	// What ends the arguments of a Ruby call without parentheses.
	reArgsEnd = regexp.MustCompile(`\s(?:if|unless|rescue|then|and|or|do|while|until)\b|%>`)
	// The name of a named argument, a symbol of Ruby, the start of %w[ and its like.
	reNoValue = regexp.MustCompile(`^\s*\w+\s*:(?:\s|$)|(?:^|[^:\w]):\w+|%[a-zA-Z]`)
	reWord    = regexp.MustCompile(`\b[A-Za-z_]\w*`)
	noValue   = map[string]bool{"true": true, "false": true, "null": true, "nil": true, "new": true, "await": true, "this": true, "self": true}
	// A string that is put together. No text is left in it, so a word between quotes is
	// code that is put in.
	reBuilt = regexp.MustCompile(`\+|[$@]"|\b[sS]tring\.(?:Format|Concat|Join)\b|"[^"]*\b[A-Za-z_]\w*[^"]*"|%Q?[(\[{|<]|["')]\s*%\s*[\w(\[@]|\b(?:format|sprintf)\b`)
	// Names of tables and columns come from the program, and a number is no SQL.
	reNoSQLInput = regexp.MustCompile(`(?:\w+\.)*\w*(?:[tT]able|[sS]chema|[cC]olumn|quote)\w*|\bnameof\([^()]*\)|[\w.@]+(?:\[[^\[\]]*\])?\.to_i\b|\bInteger\([^()]*\)`)
	reSQLText    = regexp.MustCompile(`\b(?:SELECT\s.*\sFROM|INSERT\s+INTO|UPDATE\s+\S+\s+SET|DELETE\s+FROM|select\s.*\sfrom|insert\s+into|update\s+\S+\s+set|delete\s+from)\b`)
	sqlVerbs     = []string{"SELECT", "INSERT", "UPDATE", "DELETE", "select", "insert", "update", "delete"}
	reMessage    = regexp.MustCompile(`(?i)\b(?:\w*log(?:ger)?\.|log\w*\(|console\.|puts\b|print|raise\b|throw\b|\w*exception\b)`)
	reFormatCall = regexp.MustCompile(`(?:[fF]ormat|sprintf)\(\s*[$@]*$`)
	// What stands around an address, and what names one of the configuration.
	reAddressOf   = regexp.MustCompile(`^\s*(?:new\s+Uri\s*\(|URI(?:\.parse|\.join)?\s*\()`)
	reOwnAddress  = regexp.MustCompile(`(?i)^[\s$@"#{(]*\w*[\w.@]*(?:base|config|setting|option|endpoint)`)
	reLeadingText = regexp.MustCompile("^\\s*[$@]*[\"'`]([^\"'`{#]*)")
	reOpenAddress = regexp.MustCompile(`^(?:\w+://[^/]*)?$`)
)

// findCalls returns what the rules find on a line of code.
func findCalls(lang, line string, rules []callRule) []lineSink {
	var found []lineSink
	plain := ""
	for _, r := range rules {
		if !strings.Contains(line, r.word) {
			continue
		}
		if plain == "" {
			plain = Mask(lang, line, true)
		}
		for _, m := range r.re.FindAllStringIndex(plain, maxCallsPerLine) {
			if r.bad == nil || r.bad(callArgs(line, plain, m[1])) {
				found = append(found, lineSink{r.kind, r.symbol})
				break
			}
		}
	}
	return found
}

// callArgs splits what follows from at on, to the end of the call or of the statement.
func callArgs(code, plain string, at int) []argument {
	end := len(plain)
	if at > 0 && plain[at-1] != '(' && plain[at-1] != '[' {
		if m := reArgsEnd.FindStringIndex(plain[at-1:]); m != nil {
			end = max(at, at-1+m[0])
		}
	}
	var args []argument
	depth, start, text := 0, at, false
	add := func(to int) {
		if len(args) < maxCallArgs && strings.TrimSpace(code[start:to]) != "" {
			args = append(args, argument{code[start:to], plain[start:to]})
		}
	}
	for i := at; i < end; i++ {
		switch plain[i] {
		case '"':
			text = !text
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			if depth--; depth < 0 {
				end = i
			}
		case ';':
			if depth == 0 {
				end = i
			}
		case ',':
			if depth == 0 && !text { // the , of {x,10} is in a string
				add(i)
				start = i + 1
			}
		}
	}
	add(end)
	return args
}

// dynamic reports whether an argument holds more than constants. fixed, when it is not
// nil, are names that no input is behind.
func dynamic(a argument, fixed *regexp.Regexp) bool {
	plain := reNoValue.ReplaceAllString(a.plain, " ")
	if fixed != nil {
		plain = fixed.ReplaceAllString(plain, " ")
	}
	return slices.ContainsFunc(reWord.FindAllString(plain, -1), func(w string) bool { return !noValue[w] })
}

func anyDynamic(args []argument) bool {
	return slices.ContainsFunc(args, func(a argument) bool { return dynamic(a, nil) })
}

func firstDynamic(args []argument) bool { return len(args) > 0 && dynamic(args[0], nil) }

// built reports whether the first argument is a string that is put together of more than
// constants.
func built(args []argument) bool {
	return len(args) > 0 && dynamic(args[0], reNoSQLInput) && reBuilt.MatchString(args[0].plain)
}

// remote reports whether the host of the address in the first argument can come from
// input: http://api/users/{id} has its own.
func remote(args []argument) bool {
	if !firstDynamic(args) {
		return false
	}
	address := args[0].code[len(reAddressOf.FindString(args[0].plain)):]
	if m := reLeadingText.FindStringSubmatch(address); m != nil && !reOpenAddress.MatchString(m[1]) {
		return false
	}
	return !reOwnAddress.MatchString(address)
}

// builtSQL reports whether a line puts an SQL statement together.
func builtSQL(line, plain string) bool {
	m := reSQLText.FindStringIndex(line)
	if m == nil || plain[m[0]] != ' ' || reMessage.MatchString(plain) {
		return false
	}
	quote := strings.LastIndexAny(plain[:m[0]], "\"'`(")
	if quote < 0 {
		return false
	}
	args := callArgs(line, plain, quote)
	if reFormatCall.MatchString(plain[:quote]) {
		return slices.ContainsFunc(args[min(1, len(args)):], func(a argument) bool { return dynamic(a, reNoSQLInput) })
	}
	return built(args)
}

func containsAny(s string, words []string) bool {
	return slices.ContainsFunc(words, func(w string) bool { return strings.Contains(s, w) })
}

// joinLines makes one text of the lines, without what Windows ends them with.
func joinLines(lines []string) string {
	return strings.ReplaceAll(strings.Join(lines, "\n"), "\r", "")
}

// joinRoute is the path of a route behind a prefix.
func joinRoute(prefix, template string) string {
	return strings.TrimSuffix(prefix, "/") + "/" + strings.TrimPrefix(template, "/")
}
