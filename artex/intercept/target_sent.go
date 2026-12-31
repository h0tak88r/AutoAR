package intercept

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"regexp"
	"slices"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// sentTargets is what a call names without connecting to it by itself, as in a
// Host header, a request body or the bytes of a raw request. Looking such a name
// up failed the call on a virtual host that only the destination knows.
type sentTargets struct {
	named   targetList // matched against the block rules, never looked up or requested
	proxied targetList // the part of named that a proxy in front of curl connects to
	bound   []Target   // names that --resolve ties to literal addresses
	// ownShell is set when a command line is the whole life of its shell, so no
	// later input can read a variable that it sets.
	ownShell bool
}

// curlProxyOptions send the request, or its name, somewhere else than the URL
// says, or read options the command line does not show.
var curlProxyOptions = nameSet("x proxy preproxy socks4 socks4a socks5 socks5-hostname connect-to K config variable")

// stateBuiltins can read or export a shell variable without naming it.
var stateBuiltins = nameSet("eval source . set shopt trap alias builtin command enable compgen")

// rebindBuiltins can make a later "curl" run something else.
var rebindBuiltins = nameSet("eval source . trap alias enable hash")

// curlPrograms are the ways to write curl that name the installed program.
var curlPrograms = nameSet("curl curl.exe /usr/bin/curl /usr/local/bin/curl")

// textPrograms only print, wait or pass text on.
var textPrograms = nameSet("echo printf cat head tail grep wc cut tr jq true sleep cd")

// sentText collects the parts of a command line that a program only sends.
type sentText struct {
	command string
	masked  []byte // command, with the sent text overwritten
	spans   []byteSpan
}

func (s *sentText) text(w *syntax.Word) string {
	sp := wordSpanOf(w)
	return s.command[sp.start:sp.end]
}

// send notes the text and the plain variables of a word as sent, and with mask
// overwrites the text. What a substitution inside the word runs is left alone.
func (s *sentText) send(parts []syntax.WordPart, mask bool) {
	for _, p := range parts {
		sp := byteSpan{int(p.Pos().Offset()), int(p.End().Offset())}
		switch p := p.(type) {
		case *syntax.DblQuoted:
			s.send(p.Parts, mask)
			continue
		case *syntax.ParamExp:
			if plainParam(p) {
				s.spans = append(s.spans, sp)
			}
			continue
		case *syntax.SglQuoted:
			sp = byteSpan{sp.start + strings.IndexByte(s.command[sp.start:], '\'') + 1, sp.end - 1}
		case *syntax.Lit:
		default:
			continue
		}
		s.spans = append(s.spans, sp)
		for i := sp.start; mask && i < sp.end; i++ {
			s.masked[i] = 'x' // no blank: the word has to stay one word
		}
	}
}

// connections is what the target gate decides on: the declared targets without
// the names that the call only sends.
type connections struct {
	targetList
	sent sentTargets
}

// extractConnections is extractDeclared for the target gate.
func extractConnections(toolName string, input []byte) connections {
	if inner, innerInput, ok := UnwrapExtraTool(toolName, input); ok {
		toolName, input = inner, innerInput
	}
	l := connections{targetList: targetList{budget: newProducerBudget()}}
	l.sent.named.budget = l.budget
	switch toolName {
	case "RawHTTP", "RaceHTTP":
		l.scanWireInput(input)
	case "Bash", "shell_open", "Monitor":
		l.sent.ownShell = true
		l.scanConnections(declaredFields(input).Command)
	case "shell_send":
		f := declaredFields(input)
		for _, text := range []string{f.Text, f.Paste, DecodeShellHex(f.Hex)} {
			l.scanConnections(text)
		}
	default:
		l.targetList = extractDeclared(toolName, input)
	}
	if l.budget != nil && l.budget.isExhausted() {
		l.markIncomplete(l.budget.reason())
	}
	return l
}

// scanConnections is scanCommand without the names that a curl call only sends
// (readSentValues). Every word not proven to be such a name is read as before.
func (l *connections) scanConnections(command string) {
	rest, body, other := l.readSentValues(command)
	if !l.scanCurlOrWget(rest) {
		l.scanWithCommandContext(rest)
		l.addSent(body)
	}
	l.addSent(other)
	l.dropBound()
}

// addSent adds what a curl call only sends. An address stays a target, since it
// needs no lookup; a name is left to the block rules.
func (l *connections) addSent(sent targetList) {
	for _, t := range sent.targets {
		if t.Kind == TargetDomain {
			l.sent.named.add(t)
		} else {
			l.add(t)
		}
	}
	l.sent.named.urls = append(l.sent.named.urls, sent.urls...)
}

// readSentValues takes out of a command line what its curl calls send to the
// destination they connect to. It returns the rest, what the request bodies and
// the non-routing headers name, and what the other values name. A call that
// cannot be read for sure keeps its words.
func (l *connections) readSentValues(command string) (rest string, body, other targetList) {
	if !strings.Contains(command, "curl") {
		return command, body, other
	}
	f, _, parseErr := parseBashString(command)
	if f == nil || parseErr {
		return command, body, other
	}
	sent := &sentText{command: command, masked: []byte(command)}
	body.budget, other.budget = l.budget, l.budget
	// These set a proxy, or name the directory of a .curlrc that can.
	proxyEnv := containsASCIIFold(command, "_proxy") || containsASCIIFold(command, "curlrc") ||
		strings.Contains(command, "HOME")
	redefined := strings.Contains(command, "PATH") || strings.Contains(command, "BASH_CMDS")
	calls := map[*syntax.CallExpr]*curlCall{}
	syntax.Walk(f, func(n syntax.Node) bool {
		if fn, ok := n.(*syntax.FuncDecl); ok && fn.Name != nil && strings.Contains(fn.Name.Value, "curl") {
			redefined = true
		}
		call, ok := n.(*syntax.CallExpr)
		if !ok || len(call.Args) == 0 {
			return true
		}
		prog := callWordOf(call.Args[0])
		redefined = redefined || !prog.Literal || rebindBuiltins[prog.Value] ||
			(prog.Value == "builtin" || prog.Value == "command") && slices.ContainsFunc(call.Args[1:], func(w *syntax.Word) bool {
				p := callWordOf(w)
				return !p.Literal || rebindBuiltins[p.Value]
			})
		if !curlPrograms[prog.Value] {
			return true
		}
		words := make([]callWord, len(call.Args)-1)
		for i, a := range call.Args[1:] {
			words[i] = callWordOf(a)
			words[i].word = a
		}
		kept, stripped, _, ok := splitHTTPClientWords("curl", words, true)
		if !ok {
			return true
		}
		// A word whose first character is not fixed can turn out to be an option.
		direct := l.sent.ownShell && !proxyEnv && !slices.ContainsFunc(kept, func(w callWord) bool {
			return curlProxyOptions[stripExpandPrefix(w.option)] ||
				w.option == "" && !w.Literal && !reFixedStart.MatchString(sent.text(w.word))
		})
		for _, w := range stripped {
			switch name := stripExpandPrefix(w.option); {
			case curlOptions.longData[name], name == "d", name == "F",
				(name == "header" || name == "H") && nonRoutingHeaderValue(headerOptionValue(w)):
				body.scan(sent.text(w.word))
			case name == "header", name == "H":
				other.scan(sent.text(w.word))
			default:
				continue
			}
			sent.send(w.word.Parts, true)
		}
		if !direct {
			return true
		}
		for _, w := range kept {
			if stripExpandPrefix(w.option) == "request-target" && w.Value != "--"+w.option {
				other.scan(sent.text(w.word))
				l.sent.proxied.scan(sent.text(w.word))
				sent.send(w.word.Parts, true)
			}
		}
		if len(call.Assigns) == 0 {
			calls[call] = readCurlCall(command, call, kept, sent)
		}
		return true
	})
	if redefined {
		l.sent.proxied = targetList{}
		return command, targetList{}, targetList{}
	}
	l.sent.bound = boundNames(f, calls)
	if l.sent.ownShell {
		for _, w := range sentOnlyWords(f, sent) {
			other.scan(sent.text(w))
			sent.send(w.Parts, true)
		}
	}
	return string(sent.masked), body, other
}

// sentOnlyWords returns the words that give a shell variable its value, for the
// variables that are read, and only in a sent value or a printed one. Any other
// mention, also in a quoted script, keeps the variable a possible destination.
func sentOnlyWords(f *syntax.File, sent *sentText) []*syntax.Word {
	values, assigned, read := map[string][]*syntax.Word{}, map[int]bool{}, map[string]bool{}
	assign := func(name *syntax.Lit, words ...*syntax.Word) {
		assigned[int(name.Pos().Offset())] = true
		values[name.Value] = append(values[name.Value], words...)
	}
	if !plainShell(f) {
		return nil
	}
	prints := terminalPrints(f)
	syntax.Walk(f, func(n syntax.Node) bool {
		switch x := n.(type) {
		case *syntax.ForClause:
			if it, ok := x.Loop.(*syntax.WordIter); ok && !x.Select && it.InPos.IsValid() {
				assign(it.Name, it.Items...)
			}
		case *syntax.CallExpr:
			if len(x.Args) > 0 {
				break
			}
			for _, a := range x.Assigns {
				if !a.Append && !a.Naked && a.Index == nil && a.Array == nil && a.Value != nil {
					assign(a.Name, a.Value)
				}
			}
		case *syntax.Stmt:
			if prints[x] {
				for _, w := range x.Cmd.(*syntax.CallExpr).Args[1:] {
					sent.send(w.Parts, false)
				}
			}
		}
		return true
	})
	for name, words := range values {
		// A proxy variable is exported already: every client reads it.
		if containsASCIIFold(name, "proxy") || slices.ContainsFunc(words, func(w *syntax.Word) bool { return !callWordOf(w).Literal }) {
			delete(values, name)
		}
	}
	for _, m := range reShellName.FindAllStringIndex(sent.command, -1) {
		name := sent.command[m[0]:m[1]]
		option := m[0] > 1 && sent.command[m[0]-1] == '-' && strings.ContainsRune(" \t\n", rune(sent.command[m[0]-2])) // -H is no mention of H
		switch {
		case values[name] == nil || option || assigned[m[0]]:
		case inByteSpans(sent.spans, m[0], m[1]):
			read[name] = true
		default:
			delete(values, name)
		}
	}
	var out []*syntax.Word
	for name, words := range values {
		if read[name] {
			out = append(out, words...)
		}
	}
	slices.SortFunc(out, func(a, b *syntax.Word) int { return int(a.Pos().Offset()) - int(b.Pos().Offset()) })
	return out
}

var (
	reShellName  = regexp.MustCompile(`\w+`)
	reFixedStart = regexp.MustCompile(`^["']*\w`)
	// reFormat is a printf format that cannot turn out to be an option.
	reFormat = regexp.MustCompile(`^["']*[\w%=]`)
	// reFixedHost is a URL whose host and port hold no expansion or glob.
	reFixedHost = regexp.MustCompile(`^["']*https?://[\w-]+(?:\.[\w-]+)*(?::\d+)?["']*(?:[/?#]|$)`)
	reLocalFile = regexp.MustCompile(`^["']*(?:\w|\./|/tmp/)`)
)

// plainShell reports whether f names every variable that it reads or exports.
func plainShell(f *syntax.File) bool {
	plain := true
	syntax.Walk(f, func(n syntax.Node) bool {
		switch x := n.(type) {
		case *syntax.DeclClause:
			plain = false
		case *syntax.ParamExp:
			plain = plain && !x.Excl && (x.Param == nil || x.Param.Value != "_")
		case *syntax.CallExpr:
			if len(x.Args) > 0 {
				p := callWordOf(x.Args[0])
				plain = plain && p.Literal && !stateBuiltins[p.Value]
			}
		}
		return plain
	})
	return plain
}

// terminalPrints returns the echo and printf statements whose output is only
// shown: not piped, captured, redirected, or left to the caller of a function.
func terminalPrints(f *syntax.File) map[*syntax.Stmt]bool {
	if !plainShell(f) {
		return nil
	}
	prints, printer := map[*syntax.Stmt]bool{}, syntax.NewPrinter()
	var read []byteSpan
	reads := func(n syntax.Node) {
		read = append(read, byteSpan{int(n.Pos().Offset()), int(n.End().Offset())})
	}
	syntax.Walk(f, func(n syntax.Node) bool {
		switch x := n.(type) {
		case *syntax.BinaryCmd:
			if x.Op == syntax.Pipe || x.Op == syntax.PipeAll {
				reads(x.X)
			}
		case *syntax.CmdSubst, *syntax.ProcSubst, *syntax.CoprocClause:
			reads(n)
		case *syntax.FuncDecl:
			reads(n)
			if x.Name != nil && (x.Name.Value == "echo" || x.Name.Value == "printf") {
				reads(f)
			}
		case *syntax.Stmt:
			call, ok := x.Cmd.(*syntax.CallExpr)
			prog := ""
			if ok && len(call.Args) > 0 {
				if p := callWordOf(call.Args[0]); p.Literal {
					prog = p.Value
				}
			}
			if hasFileOutputRedir(x.Redirs) {
				reads(x)
				if prog == "exec" {
					reads(f)
				}
			}
			prints[x] = prog == "echo" || prog == "printf" && len(call.Args) > 1 && reFormat.MatchString(wordText(call.Args[1], printer))
		}
		return true
	})
	for st := range prints {
		if inByteSpans(read, int(st.Pos().Offset()), int(st.End().Offset())) {
			prints[st] = false
		}
	}
	return prints
}

// plainParam reports whether p is $name or ${name}, which only reads name.
func plainParam(p *syntax.ParamExp) bool {
	return p.Param != nil && !p.Excl && !p.Length && !p.Width && p.Index == nil && p.Slice == nil &&
		p.Repl == nil && p.Names == 0 && p.Exp == nil
}

// headerOptionValue is the header in a literal word that holds the value of -H
// or --header, attached to the option or not.
func headerOptionValue(w callWord) string {
	v := w.Value
	if long, ok := strings.CutPrefix(v, "--"); ok {
		_, v, _ = strings.Cut(long, "=")
	} else if strings.HasPrefix(v, "-") {
		_, v, _ = strings.Cut(v, "H")
	}
	return v
}

// curlCall is a curl call that connects by itself.
type curlCall struct {
	readable bool            // every destination and every --resolve can be read
	bound    map[Target]bool // names that --resolve ties to literal addresses
	named    targetList      // every target the call names
}

func readCurlCall(command string, call *syntax.CallExpr, kept []callWord, sent *sentText) *curlCall {
	c := &curlCall{readable: true, bound: map[Target]bool{}}
	c.named.scanWithCommandContext(command[call.Pos().Offset():call.End().Offset()])
	for _, w := range kept {
		switch name := stripExpandPrefix(w.option); {
		case w.Value == "--next", name == "" && strings.HasPrefix(w.Value, "-") && !strings.HasPrefix(w.Value, "--") && strings.Contains(w.Value, ":"):
			// "-:" is short for --next. Each part of the call has its own options.
			c.readable = false
		case name == "resolve" && w.Value != "--resolve":
			t, ok := resolveBinding(strings.TrimPrefix(w.Value, "--resolve="))
			c.readable = c.readable && w.Literal && ok
			c.bound[t] = true
		case name == "" && w.Literal && strings.HasPrefix(w.Value, "-"):
		case name == "", name == "url" && w.Value != "--url":
			c.readable = c.readable && reFixedHost.MatchString(sent.text(w.word))
		}
	}
	return c
}

// resolveBinding reads name:port:address,... with literal addresses. With any
// other value curl may look the name up.
func resolveBinding(v string) (Target, bool) {
	parts := strings.SplitN(v, ":", 3)
	if len(parts) != 3 || strings.HasSuffix(parts[0], ".") {
		return Target{}, false
	}
	kind, host, ok := normalizeHost(parts[0], true)
	port := validPort(parts[1])
	if !ok || kind != TargetDomain || !validHostname(host) || len(host) != len(parts[0]) || !strings.EqualFold(host, parts[0]) || port == 0 {
		return Target{}, false
	}
	for _, s := range strings.Split(parts[2], ",") {
		// Without its brackets an IPv6 address is not read as a target.
		a, err := netip.ParseAddr(strings.TrimSuffix(strings.TrimPrefix(s, "["), "]"))
		if err != nil || a.Zone() != "" || a.Is6() != strings.HasPrefix(s, "[") {
			return Target{}, false
		}
	}
	return Target{Kind: TargetDomain, Host: host, Port: port}, true
}

// boundNames returns the names that curl connects to at the addresses given with
// --resolve. It returns none when anything else in the command line could look
// one of them up: a program that is not known to handle text only, a curl call
// that cannot be read, or a redirection to a network device.
func boundNames(f *syntax.File, calls map[*syntax.CallExpr]*curlCall) []Target {
	alone, printer := true, syntax.NewPrinter()
	syntax.Walk(f, func(n syntax.Node) bool {
		switch x := n.(type) {
		case *syntax.CallExpr:
			if len(x.Args) > 0 {
				p, c := callWordOf(x.Args[0]), calls[x]
				alone = alone && (c != nil && c.readable || p.Literal && textPrograms[p.Value])
			}
		case *syntax.Redirect:
			if x.Word != nil {
				p := callWordOf(x.Word)
				alone = alone && (p.Literal && !strings.HasPrefix(p.Value, "/dev/tcp") && !strings.HasPrefix(p.Value, "/dev/udp") ||
					!p.Literal && reLocalFile.MatchString(wordText(x.Word, printer)))
			}
		}
		return alone
	})
	if !alone {
		return nil
	}
	names, open := map[Target]bool{}, map[Target]bool{}
	for _, c := range calls {
		for t := range c.bound {
			names[t] = true
		}
		for _, t := range c.named.targets {
			open[t] = open[t] || !c.bound[t]
		}
	}
	var out []Target
	for t := range names {
		if !open[t] {
			out = append(out, t)
		}
	}
	slices.SortFunc(out, func(a, b Target) int { return strings.Compare(a.String(), b.String()) })
	return out
}

// dropBound leaves the names in sent.bound to the block rules. The addresses
// they are tied to are targets of their own.
func (l *connections) dropBound() {
	for _, t := range l.sent.bound {
		l.targets = slices.DeleteFunc(l.targets, func(have Target) bool { return have == t })
		delete(l.seen, t)
		l.sent.named.add(t)
		l.sent.proxied.add(t)
	}
}

// scanWireInput reads the input of RawHTTP and RaceHTTP. They connect to the
// url of each request and nowhere else: raw_wire, the headers, the body and the
// TLS name are bytes on that connection.
func (l *connections) scanWireInput(input []byte) {
	dec := json.NewDecoder(bytes.NewReader(input))
	var read func(field string) bool
	read = func(field string) bool {
		tok, err := dec.Token()
		if err != nil {
			return false
		}
		switch v := tok.(type) {
		case string:
			if strings.EqualFold(field, "url") {
				l.scanWireURL(v) // AutoAR: a host in its query is a value too
			} else {
				l.sent.named.scan(v)
			}
		case json.Delim:
			for dec.More() {
				if v == '{' {
					key, err := dec.Token()
					if err != nil {
						return false
					}
					field, _ = key.(string)
				}
				if !read(field) {
					return false
				}
			}
			_, err = dec.Token() // the closing bracket
			return err == nil
		}
		return true
	}
	read("")
}

// behindProxy reports whether a proxy carries the traffic of a tool.
func (i *Interceptor) behindProxy(tool string) bool {
	i.mu.RLock()
	upstream, own := i.upstreamProxy, i.toolProxy
	i.mu.RUnlock()
	return upstream != nil && upstream() || own != nil && own(tool)
}
