package traffic

import (
	"encoding/json"
	"fmt"
	"maps"
	"path"
	"regexp"
	"slices"
	"strings"
)

// Leads that a recorded script holds in its own text: the pages and chunks that a
// bundler lists in it, and window messages that are taken from or sent to anyone.
// Nothing is executed. The reader of the code below is no parser of JavaScript: a
// handler whose end it does not find gives no lead.

const (
	jsListWindow  = 64 << 10 // longest list of a manifest that is read
	jsHandlerMax  = 4000     // longest message handler or postMessage argument
	jsMaxHandlers = 16       // message listeners judged per script
	jsMaxPosts    = 256      // postMessage calls looked at per script
	jsMaxModules  = 1024     // exposed modules read from a container
	jsMaxNames    = 256      // places where the declaration of a handler is looked for
	jsManifestDir = 8        // depth of a JSON manifest that is read
)

// detectScriptLeads reads a script or a JSON manifest. text can be longer than what
// the other detectors see (signalJSTail).
func detectScriptLeads(id, method, tmpl string, status int, mime, text string, emit func(PassiveSignal)) {
	if status >= 400 || text == "" {
		return
	}
	lead := func(kind, severity, context, detail string) {
		emit(PassiveSignal{Kind: kind, Severity: severity, Method: method, Template: tmpl, Context: context, Detail: detail, SampleID: id})
	}
	if !isSignalScript(mime, tmpl) {
		if strings.HasSuffix(strings.ToLower(tmpl), ".json") && isBuildManifestPath(tmpl) {
			detectChunkManifest(tmpl, text, true, lead)
		}
		return
	}
	detectChunkManifest(tmpl, text, false, lead)
	detectMessageListeners(text, lead)
	detectWildcardPosts(text, lead)
}

// isBuildManifestPath reports whether a path names a file in which a bundler lists
// the parts of an application.
func isBuildManifestPath(p string) bool {
	p = strings.ToLower(p)
	switch path.Base(p) {
	case "_buildmanifest.js", "remoteentry.js", "ngsw.json", "asset-manifest.json",
		"build-manifest.json", "app-build-manifest.json", "webpack-manifest.json", "mf-manifest.json":
		return true
	case "manifest.json":
		for dir := range strings.SplitSeq(path.Dir(p), "/") {
			switch dir {
			case "build", "dist", "_next", ".vite", "static", "assets", "packs", "bundles":
				return true
			}
		}
	}
	return false
}

var (
	jsQuotedListRe  = regexp.MustCompile("\\[\\s*[\"'`]")
	jsChunkNameRe   = regexp.MustCompile(`\}\)?\s*\[[\w$]{1,40}\]\s*\|\|\s*[\w$]{1,40}\s*\)`)
	jsMapValueRe    = regexp.MustCompile(`:\s*["']([^"']{1,200})["']`)
	jsFederatedRe   = regexp.MustCompile(`["'](\./[\w./@-]{1,100})["']\s*:\s*(?:\(\s*\)\s*=>|function\b|async\b|[\w$]+\s*=>)`)
	chunkHashRe     = regexp.MustCompile(`[-.](?:[0-9A-Za-z_-]{8}|[0-9a-f]{16,32})$`)
	chunkHashMarkRe = regexp.MustCompile(`[0-9A-Z]`)
)

// detectChunkManifest gives at most one lead per file. Only a list of page routes is
// medium: it names pages that nobody linked.
func detectChunkManifest(tmpl, text string, isJSON bool, lead func(kind, severity, context, detail string)) {
	context, what := "", ""
	var names []string
	whole, medium := true, false
	switch {
	case isJSON:
		context, what = "asset_manifest", "scripts"
		var root any
		if json.Unmarshal([]byte(text), &root) == nil {
			names = chunkLabels(jsonScripts(root, jsManifestDir, nil))
		}
	case strings.Contains(text, "__BUILD_MANIFEST") && strings.Contains(text, "sortedPages"):
		context, what = "next_pages", "page routes"
		_, rest, _ := strings.Cut(text, "sortedPages")
		rest = strings.TrimLeft(rest, "\"': \t\r\n")
		if !strings.HasPrefix(rest, "[") {
			return
		}
		var pages []string
		pages, whole = jsStringList(rest)
		for _, p := range pages {
			switch p {
			case "/_app", "/_error", "/_document", "/404", "/500":
				continue
			}
			medium = medium || p != "/"
			names = append(names, sanitizeSignalPathSegments(p))
		}
	case strings.EqualFold(path.Base(tmpl), "remoteEntry.js"):
		context, what = "module_federation", "exposed modules"
		for _, m := range jsFederatedRe.FindAllStringSubmatch(text, jsMaxModules) {
			names = append(names, sanitizeSignalPathSegments(m[1]))
		}
	case strings.Contains(text, "__vite__mapDeps"):
		context, what = "vite_deps", "chunks loaded on demand"
		_, rest, _ := strings.Cut(text, "__vite__mapDeps")
		if loc := jsQuotedListRe.FindStringIndex(rest[:min(len(rest), 400)]); loc != nil {
			var files []string
			files, whole = jsStringList(rest[loc[0]:])
			names = chunkLabels(slices.DeleteFunc(files, func(f string) bool { return !isScriptFile(f) }))
		}
	case strings.Contains(text, "webpack"):
		context, what = "webpack_chunks", "named chunks"
		for _, name := range webpackChunkNames(text) {
			names = append(names, sanitizeSignalPathSegments(name))
		}
	}
	if len(names) == 0 && strings.Contains(text, "remoteEntry") {
		context, what, whole = "module_federation", "remote containers", true
		names = remoteEntries(text)
	}
	names = distinct(names)
	if len(names) == 0 {
		return
	}
	severity, atLeast := "low", ""
	if medium {
		severity = "medium"
	}
	if !whole {
		atLeast = "at least "
	}
	lead("js_chunk_manifest", severity, context, joinWithin(fmt.Sprintf("%s%d %s listed: ", atLeast, len(names), what), names))
}

// jsStringList returns the strings of the array that starts at s, and whether its
// end was found.
func jsStringList(s string) (list []string, whole bool) {
	s = s[:min(len(s), jsListWindow)]
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case ']':
			return list, true
		case '"', '\'', '`':
			n := jsStringLen(s[i:])
			if n == 0 {
				return list, false
			}
			list = append(list, s[i+1:i+n-1])
			i += n - 1
		}
	}
	return list, false
}

// webpackChunkNames reads the map of chunk names in the function that builds a
// chunk URL: "js/"+({12:"admin"}[e]||e)+"."+{12:"0f3c"}[e]+".js".
func webpackChunkNames(text string) []string {
	for _, loc := range jsChunkNameRe.FindAllStringIndex(text, 8) {
		start := max(0, loc[0]-jsListWindow)
		open := strings.LastIndex(text[start:loc[0]], "({")
		if open < 0 || !strings.Contains(text[loc[1]:min(len(text), loc[1]+jsListWindow)], ".js") {
			continue
		}
		var names []string
		for _, m := range jsMapValueRe.FindAllStringSubmatch(text[start+open:loc[0]], -1) {
			names = append(names, m[1])
		}
		if len(names) > 0 {
			return names
		}
	}
	return nil
}

// remoteEntries returns the module federation containers that a script loads.
func remoteEntries(text string) []string {
	const needle = "remoteEntry"
	var out []string
	for at, n := 0, 0; n < jsMaxPosts; n++ {
		i := strings.Index(text[at:], needle)
		if i < 0 {
			break
		}
		i += at
		at = i + len(needle)
		from := max(0, i-200)
		open := strings.LastIndexAny(text[from:i], "\"'`")
		end := strings.IndexAny(text[i:min(len(text), i+200)], "\"'`")
		if open < 0 || end < 0 {
			continue
		}
		value := text[from+open+1 : i+end]
		if _, u, ok := strings.Cut(value, "@http"); ok { // name@url
			value = "http" + u
		}
		if target := sanitizeSourceMapTarget(value); isScriptFile(target) {
			out = append(out, target)
		}
	}
	return out
}

// jsonScripts collects the script files that stand as values in a JSON manifest.
func jsonScripts(v any, depth int, out []string) []string {
	if depth == 0 {
		return out
	}
	switch v := v.(type) {
	case string:
		if isScriptFile(v) {
			out = append(out, v)
		}
	case []any:
		for _, item := range v {
			out = jsonScripts(item, depth-1, out)
		}
	case map[string]any:
		for _, key := range slices.Sorted(maps.Keys(v)) {
			out = jsonScripts(v[key], depth-1, out)
		}
	}
	return out
}

func isScriptFile(name string) bool {
	if i := strings.IndexAny(name, "?#"); i >= 0 {
		name = name[:i]
	}
	return strings.HasSuffix(name, ".js") || strings.HasSuffix(name, ".mjs")
}

// chunkLabels reduces chunk files to their names. The content hash goes: it says
// nothing, and the redaction would take the whole name for a token.
func chunkLabels(files []string) []string {
	var out []string
	for _, f := range files {
		if i := strings.IndexAny(f, "?#"); i >= 0 {
			f = f[:i]
		}
		f = path.Base(f)
		for _, ext := range []string{".js", ".mjs", ".chunk"} {
			f = strings.TrimSuffix(f, ext)
		}
		if loc := chunkHashRe.FindStringIndex(f); loc != nil && loc[0] > 0 && chunkHashMarkRe.MatchString(f[loc[0]:]) {
			f = f[:loc[0]]
		}
		out = append(out, sanitizeSignalPathSegments(f))
	}
	return out
}

// distinct drops repeated names and keeps the order.
func distinct(names []string) []string {
	seen := map[string]bool{}
	return slices.DeleteFunc(names, func(n string) bool {
		dup := seen[n]
		seen[n] = true
		return dup
	})
}

var (
	jsListenerRe  = regexp.MustCompile("addEventListener\\(\\s*[\"'`]message[\"'`]\\s*,\\s*")
	jsOnMessageRe = regexp.MustCompile(`\.onmessage\s*=\s*`)
	// A worker has no window: a bare addEventListener in its script takes the
	// messages of the page that started it.
	jsWorkerMarks = []string{"importScripts", "WorkerGlobalScope", "skipWaiting", "clients.claim"}

	jsNameRe = regexp.MustCompile(`^[\w$.]+`)
	// These name no sender: the own origin, which is the target of an answer, the
	// answer to the source, fields of the data and of a message that is written.
	jsNoSenderRe    = regexp.MustCompile("\\b(?:location|window|self|globalThis)\\.origin\\b|\\bdata\\.(?:origin|source)\\b|\\.source\\.postMessage\\b|\\b(?:origin|source)[\"']?\\s*:\\s*[\"'`]")
	jsOriginRe      = regexp.MustCompile(`\borigin\b`)
	jsSourceCheckRe = regexp.MustCompile(`\bsource\s*[!=]==?|[!=]==?\s*(?:[\w$.]*\.)?source\b|\.(?:includes|indexOf|has|get)\((?:[\w$.]*\.)?source\b`)
	jsSourceRe      = regexp.MustCompile(`\bsource\b`)
	jsDestructureRe = regexp.MustCompile(`\{([^{}]{0,200})\}\s*=\s*([\w$]+)`)
	jsDataRe        = regexp.MustCompile(`\bdata\b`)
	jsSinkRe        = regexp.MustCompile(`\b(?:inner|outer)HTML\s*\+?=[^=]|\b__html\s*:|\binsertAdjacentHTML\(|\bdocument\.write(?:ln)?\(|\bsrcdoc\s*=[^=]|\.html\(|\beval\(|\bFunction\(|\blocation(?:\.href)?\s*=[^=]|\blocation\.(?:assign|replace)\(|\bwindow\.open\(|\bdocument\.cookie\s*=[^=]`)
	// The expressions of a template literal, also one in which jsStringLen ended it.
	jsTemplateCodeRe = regexp.MustCompile(`\$\{[^}]*\}?`)
	jsStoredRe       = regexp.MustCompile(`\b(?:localStorage|sessionStorage|document\.cookie)\b|[tT]oken\b`)
)

// detectMessageListeners gives one lead per script for the listeners for window
// messages that read the data and never look at the sender: the worst of them, with
// the number of all.
func detectMessageListeners(text string, lead func(kind, severity, context, detail string)) {
	var found []messageHandler
	judge := func(at, end int) {
		if h, ok := messageHandlerAt(text, end); ok && h.readsData() && !h.checksSender() && !inJSComment(text, at) {
			h.at = at
			found = append(found, h)
		}
	}
	if strings.Contains(text, "addEventListener(") {
		bare := (strings.Contains(text, "document.") || strings.Contains(text, "window.")) &&
			!slices.ContainsFunc(jsWorkerMarks, func(m string) bool { return strings.Contains(text, m) })
		for _, loc := range jsListenerRe.FindAllStringIndex(text, jsMaxHandlers) {
			if onWindow(text[:loc[0]], bare) {
				judge(loc[0], loc[1])
			}
		}
	}
	if strings.Contains(text, ".onmessage") {
		for _, loc := range jsOnMessageRe.FindAllStringIndex(text, jsMaxHandlers) {
			if onWindow(text[:loc[0]+1], false) {
				judge(loc[0], loc[1])
			}
		}
	}
	if len(found) == 0 {
		return
	}
	severity, worst, use := "low", found[0], "nothing in the handler itself writes or runs it"
	if doubt := worst.doubt(); doubt != "" {
		use = doubt
	}
	for _, h := range found {
		if sink := h.sink(); sink != "" && h.doubt() == "" {
			severity, worst, use = "medium", h, "uses "+sink
			break
		}
	}
	lead("postmessage_no_origin_check", severity, "message_listener", fmt.Sprintf(
		"message listener at byte %d of the decoded script (%d such) reads the data and never the origin; %s, read the handler", worst.at, len(found), use))
}

// onWindow reports whether the member that follows before belongs to the window.
// Workers, ports, channels and sockets have listeners of the same name, so any other
// receiver is left out, self too. bare says whether a call without a receiver counts.
func onWindow(before string, bare bool) bool {
	if !strings.HasSuffix(before, ".") {
		last := byte(' ')
		if before != "" {
			last = before[len(before)-1]
		}
		return bare && !isJSNameByte(last) && !strings.ContainsRune("\"'`", rune(last))
	}
	before = strings.TrimSuffix(strings.TrimSuffix(before, "."), "?")
	i := len(before)
	for i > 0 && (isJSNameByte(before[i-1]) || before[i-1] == '.') {
		i--
	}
	return before[i:] == "window" || before[i:] == "globalThis"
}

func isJSNameByte(c byte) bool {
	return c == '_' || c == '$' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

// inJSComment reports whether at stands in a comment, as far as the text in front of it
// tells: its line starts as one, or a comment is open. "/*" behind a letter or a quote is
// part of a path or a media type.
func inJSComment(text string, at int) bool {
	from := max(0, at-jsHandlerMax)
	before := text[from:at]
	if line := strings.LastIndexByte(before, '\n') + 1; line > 0 || from == 0 {
		start := strings.TrimLeft(before[line:], " \t")
		if strings.HasPrefix(start, "//") || strings.HasPrefix(start, "*") {
			return true
		}
	}
	open := strings.LastIndex(before, "/*")
	return open >= 0 && !strings.Contains(before[open:], "*/") && (open == 0 || strings.IndexByte(" \t\r\n;,{}()", before[open-1]) >= 0)
}

// messageHandler is the function that receives a message event, as code reads it.
type messageHandler struct {
	at           int // of the listener in the script
	params, body string
}

// event is the name under which the handler knows the event, "" when it takes it
// apart in its parameter list.
func (h messageHandler) event() string {
	if h.params == "" {
		return "event"
	}
	return jsNameRe.FindString(h.params)
}

func (h messageHandler) readsData() bool {
	name := h.event()
	if name == "" {
		return jsDataRe.MatchString(h.params)
	}
	if jsHasWord(h.body, name+".data") {
		return true
	}
	for _, m := range jsDestructureRe.FindAllStringSubmatch(h.body, -1) {
		if m[2] == name && jsDataRe.MatchString(m[1]) {
			return true
		}
	}
	return false
}

// sender is what the handler could check the sender with.
func (h messageHandler) sender() string {
	return jsNoSenderRe.ReplaceAllString(h.params+" "+h.body, "")
}

func (h messageHandler) checksSender() bool {
	code := h.sender()
	return jsOriginRe.MatchString(code) || jsSourceCheckRe.MatchString(code)
}

// doubt says where a check may stand that is not seen here, "" for nowhere.
func (h messageHandler) doubt() string {
	switch {
	case h.passesEvent():
		return "it hands the event on, and the check may stand there"
	case jsSourceRe.MatchString(h.sender()):
		return "it uses the source of the event, which may be the check"
	}
	return ""
}

// passesEvent reports whether another function gets the whole event.
func (h messageHandler) passesEvent() bool {
	name := h.event()
	if name == "" {
		return false
	}
	for rest, before := h.body, ""; ; {
		i := strings.Index(rest, name)
		if i < 0 {
			return false
		}
		before = strings.TrimRight(rest[:i], " \t\r\n")
		rest = rest[i+len(name):]
		after := strings.TrimLeft(rest, " \t\r\n")
		if before != "" && strings.ContainsRune("(,", rune(before[len(before)-1])) &&
			after != "" && strings.ContainsRune("),", rune(after[0])) {
			return true
		}
	}
}

// sink names what writes or runs something in the handler, "" for nothing.
func (h messageHandler) sink() string {
	if m := jsSinkRe.FindString(h.body); m != "" {
		return strings.TrimPrefix(m[:strings.IndexAny(m, " \t\r\n+=(:")], ".")
	}
	if strings.Contains(h.body, "postMessage(") && jsStoredRe.MatchString(h.body) {
		return "postMessage with a stored value"
	}
	return ""
}

func jsHasWord(s, word string) bool {
	for at := 0; ; {
		i := strings.Index(s[at:], word)
		if i < 0 {
			return false
		}
		i += at
		at = i + len(word)
		if (i == 0 || !isJSNameByte(s[i-1]) && s[i-1] != '.') && (at == len(s) || !isJSNameByte(s[at])) {
			return true
		}
	}
}

// messageHandlerAt reads the handler that starts at at: a function, or the name of
// one that the same text declares.
func messageHandlerAt(text string, at int) (messageHandler, bool) {
	if h, ok := jsFunctionAt(text[at:]); ok {
		return h, true
	}
	name := jsNameRe.FindString(text[at:min(len(text), at+200)])
	rest := text[at+len(name):]
	name, bound := strings.CutSuffix(name, ".bind")
	switch {
	case name == "function" || name == "async" || strings.HasPrefix(strings.TrimLeft(rest, " \t\r\n"), "=>"):
		return messageHandler{}, false // a function whose end was not found
	case strings.HasPrefix(rest, "(") && !bound:
		return messageHandler{}, false // what a call returns is not known
	}
	name = name[strings.LastIndexByte(name, '.')+1:]
	if name == "" {
		return messageHandler{}, false
	}
	// A minifier uses the same name again in every scope, so the nearest
	// declaration in front of the listener counts.
	from := max(0, at-jsHandlerMax)
	for end, n := at, 0; n < jsMaxNames; n++ {
		i := strings.LastIndex(text[from:end], name)
		if i < 0 {
			break
		}
		end = from + i
		if h, ok := jsDeclarationAt(text, end, name); ok {
			return h, true
		}
	}
	// Elsewhere it has to be the only one.
	var only messageHandler
	declared := 0
	for i, n := 0, 0; n < jsMaxNames; n++ {
		next := strings.Index(text[i:], name)
		if next < 0 {
			return only, declared == 1
		}
		i += next
		if h, ok := jsDeclarationAt(text, i, name); ok {
			only = h
			declared++
		}
		i += len(name)
	}
	return messageHandler{}, false
}

// jsDeclarationAt reads the function that the name at i is given: function f(){},
// f=e=>{}, f:function(e){} or the method f(e){}.
func jsDeclarationAt(text string, i int, name string) (messageHandler, bool) {
	rest := text[i+len(name):]
	if i > 0 && isJSNameByte(text[i-1]) || rest == "" || isJSNameByte(rest[0]) {
		return messageHandler{}, false
	}
	if strings.HasSuffix(text[:i], "function ") {
		return jsFunctionAt("function" + rest[:min(len(rest), 2*jsHandlerMax)])
	}
	rest = strings.TrimLeft(rest, " \t\r\n")
	if rest == "" {
		return messageHandler{}, false
	}
	switch rest[0] {
	case '=', ':':
		return jsFunctionAt(strings.TrimLeft(rest[1:], " \t\r\n"))
	case '(':
		return jsFunctionAt("function" + rest[:min(len(rest), 2*jsHandlerMax)])
	}
	return messageHandler{}, false
}

// jsFunctionAt reads the function or arrow function at the start of s.
func jsFunctionAt(s string) (messageHandler, bool) {
	var h messageHandler
	skip := func() { s = strings.TrimLeft(s, " \t\r\n") }
	if rest, ok := strings.CutPrefix(s, "async"); ok && rest != "" && !isJSNameByte(rest[0]) {
		s = rest
		skip()
	}
	rest, named := strings.CutPrefix(s, "function")
	if named {
		open := strings.IndexByte(rest[:min(len(rest), 100)], '(')
		if open < 0 || strings.ContainsAny(rest[:open], "{};=,") {
			return h, false
		}
		s = rest[open:]
	}
	if strings.HasPrefix(s, "(") {
		n, code := jsSpan(s, true)
		if n == 0 {
			return h, false
		}
		h.params = strings.TrimSpace(code[1 : len(code)-1])
		s = s[n:]
	} else {
		h.params = jsNameRe.FindString(s[:min(len(s), 100)])
		if h.params == "" {
			return h, false
		}
		s = s[len(h.params):]
	}
	skip()
	if !named {
		if s, named = strings.CutPrefix(s, "=>"); !named {
			return h, false
		}
		skip()
	} else if !strings.HasPrefix(s, "{") {
		return h, false
	}
	n, code := jsSpan(s, strings.HasPrefix(s, "{"))
	h.body = code
	return h, n > 0
}

// jsSpan returns the length of the code at the start of s, and that code without what is
// none: comments go, strings and patterns are emptied except for names of fields and
// the expressions of a template, and a?.b reads as a.b. With block it is the bracketed
// part that starts there. Without, it is an expression, which ends in front of a comma,
// a semicolon or a closing bracket that is not its own. The length is 0 when the end
// does not come within jsHandlerMax bytes.
func jsSpan(s string, block bool) (length int, code string) {
	s = s[:min(len(s), jsHandlerMax)]
	var out strings.Builder
	depth := 0
	prev := byte('(') // last byte that is neither space nor comment
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch c {
		case ' ', '\t', '\r', '\n':
			out.WriteByte(c)
			continue
		case '"', '\'', '`':
			n := jsStringLen(s[i:])
			if n == 0 {
				return 0, ""
			}
			text, after := s[i+1:i+n-1], strings.TrimLeft(s[i+n:], " \t\r\n")
			out.WriteByte(c)
			switch {
			case prev == '[' && strings.HasPrefix(after, "]"), (prev == '{' || prev == ',') && strings.HasPrefix(after, ":"):
				out.WriteString(text)
			case c == '`':
				out.WriteString(strings.Join(jsTemplateCodeRe.FindAllString(text, -1), " "))
			}
			i += n - 1
		case '/':
			n := 0
			switch {
			case strings.HasPrefix(s[i:], "//"):
				if n = strings.IndexByte(s[i:], '\n'); n < 0 {
					return 0, ""
				}
				i += n
				out.WriteByte(' ')
				continue
			case strings.HasPrefix(s[i:], "/*"):
				if n = strings.Index(s[i+2:], "*/"); n < 0 {
					return 0, ""
				}
				i += n + 3
				out.WriteByte(' ')
				continue
			case strings.IndexByte("(,=:[!&|?{};+-*%~^<>", prev) >= 0 || strings.HasSuffix(strings.TrimRight(s[:i], " "), "return"):
				if n = jsRegexpLen(s[i:]); n == 0 {
					return 0, ""
				}
				i += n - 1
			}
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			if depth == 0 {
				return i, out.String()
			}
			if depth--; depth == 0 && block {
				out.WriteByte(c)
				return i + 1, out.String()
			}
		case ',', ';':
			if depth == 0 {
				return i, out.String()
			}
		case '?':
			if strings.HasPrefix(s[i:], "?.") {
				continue
			}
		}
		out.WriteByte(c)
		prev = c
	}
	return 0, ""
}

// jsStringLen returns the length of the string literal at the start of s, 0 when it
// does not end. A template literal ends at its next backtick: one that is nested in
// it is read as two strings, which leaves the brackets around them right.
func jsStringLen(s string) int {
	for i := 1; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++
		case s[0]:
			return i + 1
		}
	}
	return 0
}

func jsRegexpLen(s string) int {
	class := false
	for i := 1; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++
		case '\n':
			return 0
		case '[':
			class = true
		case ']':
			class = false
		case '/':
			if !class {
				return i + 1
			}
		}
	}
	return 0
}

var (
	jsPostRe       = regexp.MustCompile("^,\\s*[\"'`]\\*[\"'`]\\s*[,)]")
	jsStatusCodeRe = regexp.MustCompile(`\bcode\s*:\s*\d`)
	jsSecretWordRe = regexp.MustCompile(`(?i)[\w$]{0,40}(?:token|passw(?:or)?d|passphrase|secret|credential|jwt|api_?key|session_?id|auth_?code)|\b(?:session|code|otp)\b`)
)

// detectWildcardPosts gives one lead per script for postMessage(x, "*") where x names
// a credential: whatever page the other window shows by then receives it.
func detectWildcardPosts(text string, lead func(kind, severity, context, detail string)) {
	const call = "postMessage("
	first, count, word := 0, 0, ""
	for at, n := 0, 0; n < jsMaxPosts; n++ {
		i := strings.Index(text[at:], call)
		if i < 0 {
			break
		}
		i += at
		at = i + len(call)
		args := text[at:]
		end, sent := jsSpan(args, false)
		if end == 0 || !jsPostRe.MatchString(args[end:min(len(args), end+40)]) {
			continue
		}
		if m := jsSecretWordRe.FindString(jsStatusCodeRe.ReplaceAllString(sent, "")); m != "" && !inJSComment(text, i) {
			if count++; count == 1 {
				first, word = i, m
			}
		}
	}
	if count > 0 {
		lead("postmessage_wildcard_target", "low", "wildcard_target", fmt.Sprintf(
			"postMessage at byte %d of the decoded script (%d such) sends %s to any origin (\"*\"): read what it sends and to which window", first, count, word))
	}
}
