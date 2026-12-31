package intercept

import (
	"regexp"
	"sort"
	"strings"
)

// scriptPositionalMethodMutating reports whether script text sends a
// mutating HTTP request through a call shape the dotted patterns in
// stateful_guard.go do not spell out:
//
//   - a positional method string: requests, httpx, aiohttp and http.client
//     all take client.request("PATCH", ...) as their generic entry point,
//     so no .patch( ever appears. The keyword form
//     (requests.request(method="POST", ...)) is already covered by
//     mutatingScriptCallRe; the positional form was not, and a PATCH sent
//     this way classified read-only;
//   - a Perl arrow call: LWP::UserAgent sends $ua->post(...), $ua->put(...)
//     and $ua->delete(...), where the dotted pattern needs a dot;
//   - a urllib.request.Request built with a body: Request(url, data=b"..."),
//     and the positional Request(url, b"..."), send a POST even though no
//     method is named and the data= sits outside any urlopen( call. The
//     body may be a variable (Request(url_var, body)), and the URL may be
//     built by a nested call (Request(build(url), data=body)).
//     data=None is the explicit no-body form and stays a read, and a
//     data= inside the quoted URL is query text, not a body;
//   - a requests.Request built with a positional method:
//     Request("PATCH", url) prepares a mutating request before send. Its
//     two-identifier form Request(method, url) is the read-only shape the
//     positional urllib body must not be confused with, so the qualifier
//     and the imports decide which constructor a call is.
//
// A call shape that only appears inside a printed literal is documentation,
// not a call, and stays a read, the same rule the one-liner patterns use.
var (
	positionalRequestMethodRe  = regexp.MustCompile(`(?i)\.request\s*\(\s*["'](?:POST|PUT|PATCH|DELETE)["']`)
	perlArrowMutatingRe        = regexp.MustCompile(`(?i)->(?:post|put|patch|delete)\s*\(`)
	requestConstructorMethodRe = regexp.MustCompile(`(?i)\bRequest\s*\(\s*["'](?:POST|PUT|PATCH|DELETE)["']\s*,`)
	requestConstructorCallRe   = regexp.MustCompile(`\bRequest\s*\(`)
	urlopenCallRe              = regexp.MustCompile(`(?i)\burlopen\s*\(`)
	requestKeywordArgRe        = regexp.MustCompile(`^([A-Za-z_][\w]*)\s*=(?:[^=]|$)`)
	urllibAliasRe              = regexp.MustCompile(`\bimport\s+urllib(?:\.request)?\s+as\s+([A-Za-z_]\w*)|\bfrom\s+urllib\s+import\s+request\s+as\s+([A-Za-z_]\w*)|\b([A-Za-z_]\w*)\s*=\s*urllib\.request\b`)
	requestsAliasRe            = regexp.MustCompile(`\bimport\s+(?:requests|httpx)\s+as\s+([A-Za-z_]\w*)|\b([A-Za-z_]\w*)\s*=\s*(?:requests|httpx)\b`)
)

func scriptPositionalMethodMutating(text string) bool {
	return scriptPositionalMethodMutatingWithIndex(text, newStatementIndex(text))
}

func scriptPositionalMethodMutatingWithIndex(text string, idx *statementIndex) bool {
	// One statement index serves every match below: restarting the
	// statement-start search from offset 0 per match is quadratic on
	// repeated notes.
	for _, re := range []*regexp.Regexp{
		positionalRequestMethodRe,
		perlArrowMutatingRe,
		requestConstructorMethodRe,
	} {
		for _, loc := range re.FindAllStringIndex(text, -1) {
			if !oneLinerMatchIsPrinted(text, loc, idx) {
				return true
			}
		}
	}
	return requestConstructorBodyMutating(text, idx) || urlopenBodyMutating(text, idx)
}

// scriptPositionalMethodMutatingShallow is scriptPositionalMethodMutating
// for shallow and unparseable text, where the script may still carry its
// shell escapes. A double-quoted shell argument escapes every quote in
// the script, as in python3 -c "r.urlopen(\"http://h/x\", data=b\"a=1\")",
// and Bash runs that line even when a later line stops the shell parse
// and sends the whole command to the text fallback. Scanning the raw
// escapes as script syntax leaves the argument scanner inside a literal
// at the escaped closing quote, hiding the comma and the data= after
// it. Decoding the escapes restores the quotes the interpreter
// receives, so that form is scanned here: a data= inside the quoted
// URL stays query text, exactly as in the parsed payload. Text without
// escaped quotes is scanned as it stands. The other patterns in
// textMatchesMutatingHTTP still read the raw text.
func scriptPositionalMethodMutatingShallow(text string) bool {
	if !strings.Contains(text, `\"`) {
		return scriptPositionalMethodMutating(text)
	}
	return scriptPositionalMethodMutating(shellUnescapedQuotes(text))
}

// shellUnescapedQuotes decodes the quote escapes a double-quoted shell
// argument or a JSON string puts in script text: \" becomes the quote
// the interpreter receives. A doubled backslash is copied as a pair, so
// the quote after it stays the literal delimiter it is in the script
// and an escaped backslash before a closing quote cannot reopen it.
func shellUnescapedQuotes(text string) string {
	var out strings.Builder
	out.Grow(len(text))
	for i := 0; i < len(text); i++ {
		if text[i] == '\\' && i+1 < len(text) {
			switch text[i+1] {
			case '"':
				out.WriteByte('"')
				i++
				continue
			case '\\':
				out.WriteString(`\\`)
				i++
				continue
			}
		}
		out.WriteByte(text[i])
	}
	return out.String()
}

// urlopenBodyMutating reports whether any urlopen(...) call carries a
// body. The call name matches case-insensitively, so an alias such as
// URLopen is the same call. urllib's urlopen(url, data=None, ...) sends
// a POST when data is given, as a keyword or as the second positional
// argument. The argument scan keeps a data= inside the quoted URL query
// string from counting, which the flat regex this replaced could not
// tell apart.
func urlopenBodyMutating(text string, idx *statementIndex) bool {
	for _, loc := range urlopenCallRe.FindAllStringIndex(text, -1) {
		if oneLinerMatchIsPrinted(text, loc, idx) {
			continue
		}
		var positional []string
		for _, arg := range splitCallArgs(text, loc[1]-1) {
			trimmed := strings.TrimSpace(arg)
			if trimmed == "" {
				continue
			}
			if m := requestKeywordArgRe.FindStringSubmatchIndex(trimmed); m != nil {
				if trimmed[m[2]:m[3]] == "data" && !isNoBodyValue(strings.TrimSpace(trimmed[m[1]-1:])) {
					return true
				}
				continue
			}
			positional = append(positional, trimmed)
		}
		if len(positional) >= 2 && !isNoBodyValue(positional[1]) {
			return true
		}
	}
	return false
}

// requestConstructorBodyMutating reports whether any Request(...) call in
// text carries a body, as a top-level data= keyword or as the second
// positional argument of a urllib-style constructor. The argument list is
// scanned with nesting and quoted strings tracked, so a data= inside the
// URL query string is not a body and a data= after a nested URL-building
// call is not missed.
func requestConstructorBodyMutating(text string, idx *statementIndex) bool {
	locs := requestConstructorCallRe.FindAllStringIndex(text, -1)
	if len(locs) == 0 {
		return false
	}
	// The code-only text is computed once for the whole scan, not
	// once per call: a commented or quoted import binds nothing, so
	// the bare-Request bindings and the qualified alias lookups all
	// read it, while argument values still parse from the original.
	blanked := blankCommentsAndStrings(text)
	bindings := bareRequestBindings(blanked)
	for _, loc := range locs {
		if oneLinerMatchIsPrinted(text, loc, idx) {
			continue
		}
		args := splitCallArgs(text, loc[1]-1)
		var positional []string
		for _, arg := range args {
			trimmed := strings.TrimSpace(arg)
			if trimmed == "" {
				continue
			}
			if m := requestKeywordArgRe.FindStringSubmatchIndex(trimmed); m != nil {
				if trimmed[m[2]:m[3]] == "data" && !isNoBodyValue(strings.TrimSpace(trimmed[m[1]-1:])) {
					return true
				}
				continue
			}
			positional = append(positional, trimmed)
		}
		if len(positional) >= 2 && positionalBodyMutating(text, blanked, loc[0], positional[0], positional[1], bindings) {
			return true
		}
	}
	return false
}

// splitCallArgs splits the argument list whose opening parenthesis is at
// text[open] into its top-level arguments. Nested calls, brackets, dicts
// and quoted strings (including triple-quoted) never split an argument,
// so Request(f(g(x)), data=body) yields the URL expression and the data=
// keyword as separate arguments. Comments are removed from the returned
// arguments: a comment between arguments belongs to neither, and leaving
// its text at the head of the next argument hides a data= keyword from
// the anchored matcher. A hash inside a quoted string is fragment text
// and stays. An unbalanced list is scanned to the end of the text, so a
// truncated call still exposes the arguments it has.
func splitCallArgs(text string, open int) []string {
	var args []string
	depth := 0
	start := open + 1
	var quote byte
	triple := false
	for i := open; i < len(text); i++ {
		b := text[i]
		if quote != 0 {
			switch {
			case b == '\\':
				i++
			case triple && b == quote && i+2 < len(text) && text[i+1] == quote && text[i+2] == quote:
				quote = 0
				triple = false
				i += 2
			case !triple && b == quote:
				quote = 0
			}
			continue
		}
		switch b {
		case '"', '\'', '`':
			quote = b
			if i+2 < len(text) && text[i+1] == b && text[i+2] == b {
				triple = true
				i += 2
			}
		case '#':
			// A comment runs to the end of the line; its quotes and
			// commas are not argument syntax.
			for i < len(text) && text[i] != '\n' {
				i++
			}
			i--
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
			if depth == 0 {
				return append(args, stripArgComments(text[start:i]))
			}
		case ',':
			if depth == 1 {
				args = append(args, stripArgComments(text[start:i]))
				start = i + 1
			}
		}
	}
	return append(args, stripArgComments(text[start:]))
}

// stripArgComments removes hash comments from one argument, keeping the
// newline that ends each comment, and removes backslash-newline line
// continuations outside quotes: a continuation between arguments is not
// part of the next argument, and leaving its backslash at the head of
// that argument hides a data= keyword from the anchored matcher, while
// data=None after one stops reading as the no-body form. Quoted strings,
// including triple-quoted ones, are copied whole, so a hash in a URL
// fragment stays fragment text and a continuation inside a quoted
// string stays quoted content. The argument scan has already skipped
// comments for splitting; this keeps their text out of the argument the
// keyword matcher reads.
func stripArgComments(arg string) string {
	if !strings.Contains(arg, "#") && !strings.Contains(arg, "\\\n") && !strings.Contains(arg, "\\\r\n") {
		return arg
	}
	var out strings.Builder
	var quote byte
	triple := false
	for i := 0; i < len(arg); i++ {
		b := arg[i]
		if quote != 0 {
			out.WriteByte(b)
			switch {
			case b == '\\' && i+1 < len(arg):
				i++
				out.WriteByte(arg[i])
			case triple && b == quote && i+2 < len(arg) && arg[i+1] == quote && arg[i+2] == quote:
				out.WriteString(arg[i+1 : i+3])
				i += 2
				quote = 0
				triple = false
			case !triple && b == quote:
				quote = 0
			}
			continue
		}
		switch b {
		case '"', '\'', '`':
			quote = b
			out.WriteByte(b)
			if i+2 < len(arg) && arg[i+1] == b && arg[i+2] == b {
				triple = true
				out.WriteString(arg[i+1 : i+3])
				i += 2
			}
		case '\\':
			// A line continuation joins the two lines, so it
			// leaves nothing behind, not even a space: it can
			// split the data keyword itself.
			if i+1 < len(arg) && arg[i+1] == '\n' {
				i++
				continue
			}
			if i+2 < len(arg) && arg[i+1] == '\r' && arg[i+2] == '\n' {
				i += 2
				continue
			}
			out.WriteByte(b)
		case '#':
			for i < len(arg) && arg[i] != '\n' {
				i++
			}
			if i < len(arg) {
				out.WriteByte('\n')
			}
		default:
			out.WriteByte(b)
		}
	}
	return out.String()
}

// positionalBodyMutating reports whether a two-positional-argument
// Request(first, second) is a urllib constructor carrying second as its
// body, rather than a requests constructor carrying (method, url). The
// qualifier and the imports are the evidence; a literal URL first can
// only be urllib, and a literal bytes, dict or list second can only be a
// body. With no evidence either way, only names that spell the urllib
// shape (a URL-like first argument and a body-like second) count, so an
// unqualified Request(method, url) stays a read.
func positionalBodyMutating(text, blanked string, callStart int, first, second string, bindings []requestBinding) bool {
	if isNoBodyValue(second) {
		return false
	}
	qualifier := callQualifier(text, callStart)
	switch constructorKind(blanked, qualifier, callStart, bindings) {
	case "urllib":
		return true
	case "requests":
		return false
	}
	if isQuotedURL(first) {
		return true
	}
	if isQuotedLiteral(first) {
		// A quoted non-URL first argument is a method string.
		return false
	}
	if isLiteralBody(second) {
		return true
	}
	return isURLLikeArg(first) && isBodyLikeArg(second)
}

// callQualifier returns the dotted name a Request call hangs off, without
// the trailing dot: "u" for u.Request, "urllib.request" for the full
// spelling, "" for a bare Request.
func callQualifier(text string, callStart int) string {
	i := callStart
	for i > 0 && (text[i-1] == ' ' || text[i-1] == '\t') {
		i--
	}
	if i == 0 || text[i-1] != '.' {
		return ""
	}
	end := i - 1
	start := end
	for start > 0 && (isIdentifierByte(text[start-1]) || text[start-1] == '.') {
		start--
	}
	return text[start:end]
}

// constructorKind decides which library a Request call belongs to from
// its qualifier and the script's imports. It returns "urllib", "requests"
// (requests and httpx share the (method, url) shape), or "" when the text
// does not say. The text it reads is the comment- and string-blanked
// code, so an import named in either binds nothing and cannot override
// a real alias.
func constructorKind(blanked, qualifier string, callStart int, bindings []requestBinding) string {
	root := qualifier
	if i := strings.IndexByte(root, '.'); i >= 0 {
		root = root[:i]
	}
	switch root {
	case "urllib":
		return "urllib"
	case "requests", "httpx":
		return "requests"
	}
	if qualifier != "" {
		if aliasImported(blanked, urllibAliasRe, root) {
			return "urllib"
		}
		if aliasImported(blanked, requestsAliasRe, root) {
			return "requests"
		}
		if qualifier == "request" && strings.Contains(blanked, "from urllib import request") {
			return "urllib"
		}
		return ""
	}
	// A bare Request is whichever library imported the name last
	// before the call in the scope the call runs in: Python binds
	// the name to the import that executes last, and the text order
	// is that order here. A function-local import governs calls in
	// its own block, so a local urllib import makes the positional
	// body a POST even when the module-level name is the requests
	// constructor, and a local requests import governs its block
	// the other way. A local import in some other function governs
	// nothing here, and a conditional module-level import that may
	// not execute cannot suppress a body the straight-line binding
	// carries, though a conditional urllib import after it may have
	// rebound the name, so its possible body is preserved. With no
	// binding before the call, the caller falls back to the
	// argument-name heuristic.
	kind := ""
	kindPos := -1
	localKind := ""
	uncertainUrllibPos := -1
	for _, binding := range bindings {
		if binding.pos >= callStart {
			break
		}
		switch {
		case binding.moduleLevel:
			kind = binding.kind
			kindPos = binding.pos
		case binding.scopeEnd > 0 && callStart < binding.scopeEnd:
			localKind = binding.kind
		case binding.uncertain && binding.kind == "urllib":
			uncertainUrllibPos = binding.pos
		}
	}
	if localKind != "" {
		return localKind
	}
	if uncertainUrllibPos > kindPos {
		return "urllib"
	}
	return kind
}

// requestBinding is one from-import that binds the bare name Request,
// at its offset in the text, with the library it binds it to and the
// scope it binds it in: moduleLevel for straight-line module code,
// scopeEnd for the end of the enclosing function or class block of a
// local import, or uncertain for a conditional module-level import
// that may or may not execute.
type requestBinding struct {
	pos         int
	kind        string
	moduleLevel bool
	scopeEnd    int
	uncertain   bool
}

var requestImportRe = regexp.MustCompile(`\bfrom\s+(urllib\.request|urllib|requests|httpx)\s+import\s+(\([^)]*\)|[^\n;]*)`)

// bareRequestBindings lists, in text order, every import that binds
// the bare name Request, each tagged with its scope. The text is
// already comment- and string-blanked, so an import named in either
// binds nothing. The name can arrive anywhere in an import list,
// including a parenthesised one, but an item that aliases it to
// another name (Request as Other) does not bind Request.
func bareRequestBindings(blanked string) []requestBinding {
	var bindings []requestBinding
	var lines []codeLine
	for _, m := range requestImportRe.FindAllStringSubmatchIndex(blanked, -1) {
		list := strings.Trim(blanked[m[4]:m[5]], "()")
		binds := false
		for _, item := range strings.Split(list, ",") {
			fields := strings.Fields(item)
			if len(fields) == 1 && fields[0] == "Request" {
				binds = true
			}
			if len(fields) == 3 && fields[0] == "Request" && fields[1] == "as" && fields[2] == "Request" {
				binds = true
			}
		}
		if !binds {
			continue
		}
		kind := "requests"
		if strings.HasPrefix(blanked[m[2]:m[3]], "urllib") {
			kind = "urllib"
		}
		binding := requestBinding{pos: m[0], kind: kind, moduleLevel: importIsModuleLevel(blanked, m[0])}
		if !binding.moduleLevel {
			if lines == nil {
				lines = codeLines(blanked)
			}
			binding.scopeEnd, binding.uncertain = bindingScope(blanked, lines, m[0])
		}
		bindings = append(bindings, binding)
	}
	return bindings
}

// codeLine is one line of blanked code: its offset span, its visual
// indent column, and its trimmed text.
type codeLine struct {
	start   int
	end     int
	indent  int
	trimmed string
}

func codeLines(blanked string) []codeLine {
	var lines []codeLine
	for start := 0; start <= len(blanked); {
		end := strings.IndexByte(blanked[start:], '\n')
		lineEnd := len(blanked)
		next := len(blanked) + 1
		if end >= 0 {
			lineEnd = start + end
			next = lineEnd + 1
		}
		text := blanked[start:lineEnd]
		indent := 0
		for i := 0; i < len(text) && (text[i] == ' ' || text[i] == '\t'); i++ {
			if text[i] == '\t' {
				indent += 8 - indent%8
			} else {
				indent++
			}
		}
		lines = append(lines, codeLine{start: start, end: lineEnd, indent: indent, trimmed: strings.TrimSpace(text)})
		start = next
	}
	return lines
}

// bindingScope reports the scope of a non-straight-line import at pos:
// the end offset of the enclosing function or class block when the
// import is local to one, so calls inside that block are governed by
// it and calls after the dedent are not, or uncertain when the import
// sits in a conditional module-level block (an if, try or loop suite)
// that may bind the module name if it executes.
func bindingScope(blanked string, lines []codeLine, pos int) (scopeEnd int, uncertain bool) {
	lineIdx := sort.Search(len(lines), func(i int) bool { return lines[i].start > pos }) - 1
	if lineIdx < 0 {
		return 0, true
	}
	line := lines[lineIdx]
	if prefix := blanked[line.start:pos]; sameLineSuiteHeader(prefix) {
		// "def send(): from urllib.request import Request" binds
		// the name for the rest of that line's suite only.
		return line.end, false
	}
	minIndent := line.indent
	for i := lineIdx - 1; i >= 0; i-- {
		if lines[i].trimmed == "" || lines[i].indent >= minIndent {
			continue
		}
		if isScopeHeader(lines[i].trimmed) {
			for j := i + 1; j < len(lines); j++ {
				if lines[j].trimmed != "" && lines[j].indent <= lines[i].indent {
					return lines[j].start, false
				}
			}
			return len(blanked), false
		}
		minIndent = lines[i].indent
		if minIndent == 0 {
			break
		}
	}
	return 0, true
}

// sameLineSuiteHeader reports whether the text before an import on its
// line opens a function or class suite the import sits in.
func sameLineSuiteHeader(prefix string) bool {
	trimmed := strings.TrimSpace(prefix)
	for _, header := range []string{"def ", "async def ", "class "} {
		if strings.HasPrefix(trimmed, header) || strings.Contains(trimmed, "; "+header) {
			return strings.Contains(trimmed, ":")
		}
	}
	return false
}

// isScopeHeader reports whether a trimmed line opens a function or
// class block.
func isScopeHeader(trimmed string) bool {
	return strings.HasPrefix(trimmed, "def ") ||
		strings.HasPrefix(trimmed, "async def ") ||
		strings.HasPrefix(trimmed, "class ")
}

// importIsModuleLevel reports whether the import at pos in blanked
// code runs unconditionally at module level: it begins its line at
// column zero, or follows a semicolon on a line carrying no compound
// header. An indented import belongs to the block above it, and one
// after a colon on its line is that header's suite, as in
// "if False: from requests import Request"; neither rebinds the
// module-level name. A colon from a dict or slice before a semicolon
// also fails the check, which only drops evidence and leaves the
// argument-name heuristic to decide.
func importIsModuleLevel(blanked string, pos int) bool {
	lineStart := strings.LastIndexByte(blanked[:pos], '\n') + 1
	prefix := blanked[lineStart:pos]
	if prefix == "" {
		return true
	}
	trimmed := strings.TrimSpace(prefix)
	return strings.HasSuffix(trimmed, ";") && !strings.Contains(trimmed, ":")
}

// blankCommentsAndStrings replaces hash comments and quoted strings,
// including triple-quoted ones, with spaces at the same offsets, so a
// scan of the result reads code only. Newlines stay, and a
// backslash-newline continuation outside a literal is blanked too, so
// an import split across lines still reads as one statement.
func blankCommentsAndStrings(text string) string {
	out := []byte(text)
	var quote byte
	triple := false
	for i := 0; i < len(text); i++ {
		b := text[i]
		if quote != 0 {
			if b != '\n' {
				out[i] = ' '
			}
			switch {
			case b == '\\' && i+1 < len(text):
				i++
				if text[i] != '\n' {
					out[i] = ' '
				}
			case triple && b == quote && i+2 < len(text) && text[i+1] == quote && text[i+2] == quote:
				out[i+1] = ' '
				out[i+2] = ' '
				i += 2
				quote = 0
				triple = false
			case !triple && b == quote:
				quote = 0
			}
			continue
		}
		switch b {
		case '"', '\'', '`':
			quote = b
			out[i] = ' '
			if i+2 < len(text) && text[i+1] == b && text[i+2] == b {
				triple = true
				out[i+1] = ' '
				out[i+2] = ' '
				i += 2
			}
		case '#':
			for i < len(text) && text[i] != '\n' {
				out[i] = ' '
				i++
			}
			i--
		case '\\':
			if i+1 < len(text) && text[i+1] == '\n' {
				out[i] = ' '
				out[i+1] = ' '
				i++
			} else if i+2 < len(text) && text[i+1] == '\r' && text[i+2] == '\n' {
				out[i] = ' '
				out[i+1] = ' '
				out[i+2] = ' '
				i += 2
			}
		}
	}
	return string(out)
}

func aliasImported(text string, re *regexp.Regexp, name string) bool {
	for _, m := range re.FindAllStringSubmatch(text, -1) {
		for _, group := range m[1:] {
			if group == name {
				return true
			}
		}
	}
	return false
}

// isNoBodyValue reports whether an argument value is the explicit
// no-body form. urllib sends a GET only when data is the Python
// constant None. Every other spelling, nil, null, NONE, false and the
// rest, is an ordinary identifier in Python and can hold the bytes of
// a POST body, so it counts as a body.
func isNoBodyValue(value string) bool {
	return strings.TrimSpace(value) == "None"
}

// isQuotedLiteral reports whether the argument is a quoted string, with
// an optional Python prefix such as b or r.
func isQuotedLiteral(arg string) bool {
	i := 0
	for i < len(arg) && i < 2 && strings.IndexByte("bBrRfFuU", arg[i]) >= 0 {
		i++
	}
	return i < len(arg) && (arg[i] == '"' || arg[i] == '\'')
}

func isQuotedURL(arg string) bool {
	if !isQuotedLiteral(arg) {
		return false
	}
	i := strings.IndexAny(arg, "\"'")
	rest := strings.ToLower(strings.TrimLeft(arg[i:], "\"'"))
	return strings.HasPrefix(rest, "http://") || strings.HasPrefix(rest, "https://")
}

// isLiteralBody reports whether the argument is a literal that can only
// be a request body in second position: bytes, a dict or a list is never
// the URL of a requests constructor.
func isLiteralBody(arg string) bool {
	if strings.HasPrefix(arg, "{") || strings.HasPrefix(arg, "[") {
		return true
	}
	return len(arg) > 1 && (arg[0] == 'b' || arg[0] == 'B') && (arg[1] == '"' || arg[1] == '\'')
}

// argName reduces an argument to the identifier it is named by: the last
// component of a dotted name, or the callee of a call expression.
func argName(arg string) string {
	name := arg
	if i := strings.IndexByte(name, '('); i >= 0 {
		name = name[:i]
	}
	if i := strings.LastIndexByte(name, '.'); i >= 0 {
		name = name[i+1:]
	}
	return strings.ToLower(strings.TrimSpace(name))
}

func isURLLikeArg(arg string) bool {
	name := argName(arg)
	switch name {
	case "url", "uri", "endpoint", "href", "target", "link":
		return true
	}
	return strings.Contains(name, "_url") || strings.Contains(name, "url_") ||
		strings.Contains(name, "_uri") || strings.Contains(name, "uri_") ||
		strings.Contains(name, "_endpoint") || strings.Contains(name, "endpoint_")
}

func isBodyLikeArg(arg string) bool {
	name := argName(arg)
	switch name {
	case "body", "data", "payload", "form", "json", "xml", "encode", "dumps":
		return true
	}
	return strings.Contains(name, "body") || strings.Contains(name, "payload") ||
		strings.Contains(name, "_data") || strings.Contains(name, "data_") ||
		strings.Contains(name, "encode") || strings.Contains(name, "serialize")
}
