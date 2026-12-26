package intercept

import (
	"strconv"
	"strings"
)

// parallelValueOpts are GNU parallel's options that take a separate operand,
// so the word after them is not the command. Every other option is a flag.
var parallelValueOpts = map[string]bool{
	"-j": true, "--jobs": true, "-S": true, "--sshlogin": true, "--sshloginfile": true,
	"-a": true, "--arg-file": true, "--colsep": true, "-I": true, "--replace": true,
	"--results": true, "--joblog": true, "-L": true, "--load": true, "--delay": true,
	"--timeout": true, "-n": true, "--max-args": true, "--tmpdir": true, "--block": true,
	"-N": true, "--max-lines": true, "--halt": true, "--limit": true, "--memfree": true,
	"--nice": true, "--basefile": true, "--env": true, "--rpl": true,
}

// mutatingThroughExecWrapper reports whether the command that a find -exec or a
// GNU parallel invocation runs is a mutating HTTP call. Both keep their child as
// a separate argv, so the per-client method and body flags never saw it: the
// command was classified read-only and could run beside another intent's
// mutation of the same stateful host.
//
// The command is split into its simple-command segments and each segment is
// unwrapped the way the classifier unwraps sudo, env, timeout and the other
// command wrappers, so `sudo find … -exec curl -d …` is read as find. Only a
// segment whose own program is find or parallel is examined, and only the child
// command is tested, so a quoted pattern that merely mentions the wrapper, and a
// read-only child, both stay reads.
func mutatingThroughExecWrapper(cmd string) bool {
	for _, seg := range shellSegments(cmd) {
		words := wrapperWords(seg)
		if len(words) == 0 {
			continue
		}
		prog, rest := unwrapSimpleCommand(words)
		switch strings.ToLower(wrapperProgramBase(prog)) {
		case "find":
			for _, child := range findExecChildren(rest) {
				if childMutatesHTTP(child) {
					return true
				}
			}
		case "parallel":
			if child := parallelChild(rest); child != nil && childMutatesHTTP(child) {
				return true
			}
		}
	}
	return false
}

// wrapperWords reads a segment as literal words, the shape unwrapSimpleCommand
// and the child scanners take.
func wrapperWords(seg string) []callWord {
	fields := strings.Fields(seg)
	if len(fields) == 0 {
		return nil
	}
	words := make([]callWord, len(fields))
	for i, f := range fields {
		words[i] = callWord{Value: f, Literal: true}
	}
	return words
}

// findExecChildren returns the commands find runs, one per exec predicate: the
// arguments after it, up to the ';' terminator (one command per file) or a '+'
// right after {} (one command with every file appended). Any other '+' is an
// argument. find runs every clause, so a read-only first clause must not hide a
// mutating one after it. It returns nil when the segment has no such predicate.
func findExecChildren(rest []callWord) [][]callWord {
	var children [][]callWord
	for i := 0; i < len(rest); i++ {
		w := rest[i]
		if !w.Literal {
			continue
		}
		switch strings.ToLower(findArgValue(w)) {
		case "-exec", "-execdir", "-ok", "-okdir":
			j := i + 1
			for ; j < len(rest); j++ {
				v := findArgValue(rest[j])
				if v == ";" || (v == "+" && j > i+1 && findArgValue(rest[j-1]) == "{}") {
					break
				}
			}
			if j > i+1 {
				children = append(children, rest[i+1:j:j])
			}
			i = j
		}
	}
	return children
}

// findArgValue is the argument find receives for a word once the shell has
// removed its quotes or escaping backslash, so ';', ";" and \; all end a clause.
func findArgValue(w callWord) string {
	return strings.Trim(strings.TrimPrefix(w.Value, "\\"), `"'`)
}

// parallelChild returns the words GNU parallel runs: its own options come first,
// and the inputs follow the ':::' separator.
func parallelChild(rest []callWord) []callWord {
	out := make([]callWord, 0, len(rest))
	skipValue := false
	for _, w := range rest {
		if w.Literal && w.Value == ":::" {
			break
		}
		if len(out) == 0 {
			if w.Literal && w.Value == "--" {
				// End of options: the next word is the command.
				skipValue = false
				continue
			}
			if w.Literal && strings.HasPrefix(w.Value, "-") {
				// Only the options that take a separate operand consume the
				// next word. -k/--keep-order and the other flags do not, so
				// `parallel -k curl -d …` keeps curl as the command.
				skipValue = !strings.Contains(w.Value, "=") && parallelValueOpts[w.Value]
				continue
			}
			if skipValue {
				skipValue = false
				continue
			}
		}
		out = append(out, w)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// childMutatesHTTP reports whether a wrapper's child command is a mutating HTTP
// request. Only a known HTTP client or script interpreter is interpreted, so
// `-exec echo curl -d …` stays a read: the words are arguments to echo, not a
// request.
func childMutatesHTTP(words []callWord) bool {
	prog, _ := unwrapSimpleCommand(words)
	p := strings.ToLower(wrapperProgramBase(prog))
	if isScriptInterpreter(p) {
		// An interpreter child is read like one on the direct path: only its
		// inline payload can issue a request, so the interpreter's own flags
		// (-d for debug, -u for unbuffered) are never read as curl's.
		for _, payload := range interpreterPayloads(p, words) {
			if scriptPayloadMatchesMutatingHTTP(p, payload, 0) {
				return true
			}
		}
		return false
	}
	if isShellWrapper(p) || p == "sh" || p == "bash" || p == "dash" || p == "zsh" || p == "ksh" {
		// A shell child runs its -c payload: classify that, not the shell text.
		for _, payload := range interpreterPayloads(p, words) {
			if _, mut, _, ok, _, _ := classifyShellCommand(payload, 1); ok && mut {
				return true
			}
			if textMatchesMutatingHTTP(payload) {
				return true
			}
		}
		return false
	}
	if !httpClientProgs[p] && p != "post" && p != "put" && p != "delete" {
		return false
	}
	text := make([]string, 0, len(words))
	for _, w := range words {
		text = append(text, w.Value)
	}
	child := strings.Join(text, " ")
	if _, mut, _, ok, _, _ := classifyShellCommand(child, 1); ok {
		return mut
	}
	return textMatchesMutatingHTTP(child)
}

// interpreterPayloads returns the inline program text an interpreter child
// carries. The flag differs per interpreter: a shell's -c takes the program
// while its -e is errexit, and perl, ruby and node take -e. The program is the
// word that follows the flag, or the text attached to it; later words are
// arguments and count only where the program reads them. A child that runs a
// script file carries no inline text.
func interpreterPayloads(prog string, words []callWord) []string {
	if prog == "pwsh" || prog == "powershell" {
		for i, w := range words {
			// PowerShell accepts -c as the short form of -Command, and its
			// parameter names are case-insensitive.
			if w.Literal && (strings.EqualFold(w.Value, "-Command") || strings.EqualFold(w.Value, "-c")) {
				return []string{joinPayloadWords(words, i)}
			}
		}
		return nil
	}
	flag, ok := interpreterPayloadFlag(prog)
	if !ok {
		return nil
	}
	for i := 0; i < len(words); i++ {
		w := words[i]
		if !w.Literal {
			continue
		}
		v := w.Value
		switch {
		case v == "-"+string(flag) || (flag == 'e' && v == "--eval"):
			return []string{inlinePayload(prog, "", words[i+1:])}
		case shortBundleCarriesPayload(v, flag):
			// A bundle ends in the payload flag: bash -lc, perl -we.
			return []string{inlinePayload(prog, "", words[i+1:])}
		case flag == 'e' && strings.HasPrefix(v, "--eval="):
			return []string{inlinePayload(prog, strings.TrimPrefix(v, "--eval="), words[i+1:])}
		case strings.HasPrefix(v, "-"+string(flag)) && len(v) > 2:
			return []string{inlinePayload(prog, v[2:], words[i+1:])}
		}
	}
	return nil
}

// interpreterPayloadFlag returns the flag that carries inline program text for
// this interpreter. A program it does not know runs a script file and carries
// no inline text, so its options are never read as program text.
func interpreterPayloadFlag(prog string) (byte, bool) {
	if isShellWrapper(prog) {
		return 'c', true
	}
	switch {
	case strings.HasPrefix(prog, "perl"), strings.HasPrefix(prog, "ruby"), prog == "node", prog == "nodejs":
		return 'e', true
	case strings.HasPrefix(prog, "python"):
		return 'c', true
	case strings.HasPrefix(prog, "php"):
		return 'r', true
	}
	return 0, false
}

// inlinePayload combines the program text, given as its own word or attached to
// the flag, with the arguments the program actually reads. A shell's unused
// positional arguments are not program text: `bash -lc 'curl -s "$1"' sh url -d`
// runs one GET, while `bash -c 'curl "$@"' x -X POST url` passes the request
// flags through.
func inlinePayload(prog, attached string, args []callWord) string {
	if !isShellWrapper(prog) {
		parts := make([]string, 0, len(args)+1)
		if attached != "" {
			parts = append(parts, attached)
		}
		for _, a := range args {
			parts = append(parts, a.Value)
		}
		return strings.TrimSpace(strings.Join(parts, " "))
	}
	text, rest := attached, args
	if text == "" {
		if len(args) == 0 {
			return ""
		}
		text, rest = args[0].Value, args[1:]
	}
	// The word splitter that feeds this does not join quoted text, so a program
	// that opens a quote keeps taking words until the quote closes.
	for len(rest) > 0 && openQuote(text) != 0 {
		text += " " + rest[0].Value
		rest = rest[1:]
	}
	return shellPayloadWithArgs(text, rest)
}

// openQuote returns the quote character a word leaves open, or 0 when every
// quote in it is closed.
func openQuote(s string) byte {
	var open byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case open == 0:
			if c == '\'' || c == '"' {
				open = c
			}
		case c == open:
			open = 0
		}
	}
	return open
}

// outerShellUnescapes reports whether the program text arrived inside double
// quotes, where the invoking shell turns "\$" into "$" before the child sees it.
func outerShellUnescapes(prog string) bool {
	return strings.HasPrefix(prog, "\"")
}

// shellRefersTo reports whether prog expands ref, as opposed to carrying it as
// escaped literal text: "\$1" is a backslash and a 1, so the argument it would
// name is not program text. A backslash that is itself escaped keeps the
// reference live. When the invoking shell has already consumed the backslashes,
// every occurrence counts.
func shellRefersTo(prog, ref string, unescaped bool) bool {
	for i := 0; ; {
		j := strings.Index(prog[i:], ref)
		if j < 0 {
			return false
		}
		at := i + j
		if unescaped {
			return true
		}
		esc := 0
		for k := at - 1; k >= 0 && prog[k] == '\\'; k-- {
			esc++
		}
		if esc%2 == 0 {
			return true
		}
		i = at + 1
	}
}

// shellPayloadWithArgs returns a shell program plus the positional arguments it
// references: $@ and $* take all of them, $1..$9 the one at that position, where
// the first argument is $0.
func shellPayloadWithArgs(prog string, args []callWord) string {
	out := []string{prog}
	// A program the wrapper handed over inside double quotes has already lost
	// its backslashes to the invoking shell, so "\$1" there is a live reference
	// by the time the child runs. Inside single quotes, or with no quotes at
	// all, the backslash survives.
	live := outerShellUnescapes(prog)
	all := shellRefersTo(prog, "$@", live) || shellRefersTo(prog, "$*", live) ||
		shellRefersTo(prog, "${@}", live) || shellRefersTo(prog, "${*}", live)
	for n := 0; n <= 9; n++ {
		plain := "$" + strconv.Itoa(n)
		braced := "${" + strconv.Itoa(n) + "}"
		if (shellRefersTo(prog, plain, live) || shellRefersTo(prog, braced, live)) && n < len(args) {
			out = append(out, args[n].Value)
		}
	}
	if all {
		for _, a := range args {
			out = append(out, a.Value)
		}
	}
	return strings.TrimSpace(strings.Join(out, " "))
}

// joinPayloadWords joins the words after i, which is the program text of a
// payload flag when the shell handed it over as separate words.
func joinPayloadWords(words []callWord, i int) string {
	rest := make([]string, 0, len(words)-i-1)
	for _, r := range words[i+1:] {
		rest = append(rest, r.Value)
	}
	return strings.Join(rest, " ")
}

// shortBundleCarriesPayload reports whether a bundled short-option word ends in
// the interpreter's payload flag (bash -lc, perl -we). Only a short run of
// option letters qualifies, so program text attached to -c (-c'curl ...') is
// not read as a bundle.
func shortBundleCarriesPayload(v string, flag byte) bool {
	if !strings.HasPrefix(v, "-") || strings.HasPrefix(v, "--") || len(v) < 3 || len(v) > 4 {
		return false
	}
	for i := 1; i < len(v); i++ {
		c := v[i]
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') {
			return false
		}
	}
	return v[len(v)-1] == flag
}

// wrapperProgramBase is the program name of a command word: the last path
// element, so /usr/bin/find and ./find are read as find.
func wrapperProgramBase(word string) string {
	word = strings.Trim(word, `"'`)
	if i := strings.LastIndexByte(word, '/'); i >= 0 {
		word = word[i+1:]
	}
	return word
}

// shellSegments splits a command on its separators (';', '&&', '||', '|',
// newline) that are outside quotes and not escaped, so a separator inside a
// quoted argument (a python -c payload, a grep pattern) does not split it.
func shellSegments(cmd string) []string {
	out := make([]string, 0, 4)
	start := 0
	var quote byte
	for i := 0; i < len(cmd); i++ {
		c := cmd[i]
		if quote != 0 {
			if c == '\\' && quote == '"' {
				i++
				continue
			}
			if c == quote {
				quote = 0
			}
			continue
		}
		switch c {
		case '\'', '"':
			quote = c
		case '\\':
			i++
		case ';', '|', '\n':
			if seg := strings.TrimSpace(cmd[start:i]); seg != "" {
				out = append(out, seg)
			}
			start = i + 1
		case '&':
			if i+1 < len(cmd) && cmd[i+1] == '&' {
				if seg := strings.TrimSpace(cmd[start:i]); seg != "" {
					out = append(out, seg)
				}
				i++
				start = i + 1
			}
		}
	}
	if seg := strings.TrimSpace(cmd[start:]); seg != "" {
		out = append(out, seg)
	}
	return out
}
