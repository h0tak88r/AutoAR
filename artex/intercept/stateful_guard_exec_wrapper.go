package intercept

import (
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// parallelValueOpts are the GNU parallel options with a required operand that
// wrapperSpecs["parallel"] does not list: that table also serves the argv rules,
// which read an option they do not know both ways, while the guard reads it as a
// flag.
var parallelValueOpts = strSet(
	"-D", "-J", "-s",
	"--arg-file-sep", "--arg-sep", "--argfile", "--argfilesep", "--argsep",
	"--basenameextensionreplace", "--basenamereplace", "--bf", "--bin", "--block-size",
	"--block-timeout", "--blocksize", "--blocktimeout", "--bner", "--bnr", "--bt",
	"--col-sep", "--compressprogram", "--ctag-string", "--ctagstring", "--debug",
	"--decompress-program", "--decompressprogram", "--dirnamereplace", "--dnr",
	"--er", "--extensionreplace", "--filter", "--group-by", "--groupby",
	"--halt-on-error", "--haltonerror", "--header", "--id", "--jl", "--limit",
	"--linkinputsource", "--max-chars", "--max-replace-args", "--maxargs",
	"--maxchars", "--maxprocs", "--maxreplaceargs", "--memsuspend", "--parens",
	"--process-slot-var", "--processslotvar", "--profile", "--res",
	"--result", "--return", "--rpl", "--rsync-opts", "--rsyncopts", "--semaphore-name",
	"--semaphore-timeout", "--semaphorename", "--semaphoretimeout", "--seqreplace",
	"--shard", "--slf", "--slotreplace", "--sql-and-worker", "--sql-master",
	"--sql-worker", "--sqlandworker", "--sqlmaster", "--sqlworker", "--ssh",
	"--ssh-delay", "--st", "--tag-string", "--tempdir", "--template", "--term-seq",
	"--termseq", "--tf", "--tmpdir", "--tmpl", "--total", "--totaljobs",
	"--transfer-file", "--transfer-files", "--transferfiles", "--trc", "--trim",
	"--use-decompress-program", "--usecompressprogram", "--usedecompressprogram",
	"--work-dir", "--xapplyinputsource",
)

// parallelOperand says how a GNU parallel option word treats the word after it.
type parallelOperand int

const (
	parallelNoOperand       parallelOperand = iota
	parallelRequiredOperand                 // takes the next word, whatever it is
	parallelOptionalString                  // takes the next word unless it is an option
	parallelOptionalNumber                  // takes the next word only if it is a number
)

// parallelOptionalOpts are the GNU parallel options whose operand can be left
// out. They are looked up before the options with a required operand, because
// wrapperSpecs["parallel"] lists --max-lines among those.
var parallelOptionalOpts = map[string]parallelOperand{
	"-e": parallelOptionalString, "--eof": parallelOptionalString,
	"-i": parallelOptionalString, "--replace": parallelOptionalString,
	"-l": parallelOptionalNumber, "--max-lines": parallelOptionalNumber, "--maxlines": parallelOptionalNumber,
}

// parallelNumber matches the number that parallel's option parser accepts at the
// start of a word.
var parallelNumber = regexp.MustCompile(`^[-+]?(?:[0-9][0-9_]*(?:\.[0-9_]*)?|\.[0-9][0-9_]*)(?:[eE][-+]?[0-9_]+)?`)

func isParallelNumber(word string) bool {
	return word != "" && parallelNumber.FindString(word) == word
}

// parallelNextOperand reports how a GNU parallel option word treats the next
// word, so an operand is not read as the command. An operand attached to the
// option (-P2, --max-procs=2) leaves the next word alone, and in a bundle
// (-kP 2) only the last letter can take it.
func parallelNextOperand(opt string) parallelOperand {
	spec := wrapperSpecs["parallel"]
	if name, ok := strings.CutPrefix(opt, "--"); ok {
		if kind, ok := parallelOptionalOpts[opt]; ok {
			return kind
		}
		if spec.longArg[name] || parallelValueOpts[opt] {
			return parallelRequiredOperand
		}
		return parallelNoOperand
	}
	for i := 1; i < len(opt); i++ {
		kind := parallelOptionalOpts["-"+opt[i:i+1]]
		if strings.IndexByte(spec.shortArg, opt[i]) >= 0 || parallelValueOpts["-"+opt[i:i+1]] {
			kind = parallelRequiredOperand
		}
		if kind == parallelNoOperand {
			continue
		}
		if i == len(opt)-1 {
			return kind
		}
		if kind != parallelOptionalNumber {
			return parallelNoOperand
		}
		// -l takes only a number from the bundle; the letters after it are
		// options again (-l1k, -lP 2).
		i += len(parallelNumber.FindString(opt[i+1:]))
	}
	return parallelNoOperand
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
		readings, incomplete := unwrapReadings(words)
		if incomplete {
			return true
		}
		for _, r := range readings {
			var children [][]callWord
			switch strings.ToLower(wrapperProgramBase(r.prog)) {
			case "find":
				children = findExecChildren(r.rest)
			case "parallel":
				children = parallelChildren(r.rest)
			}
			if slices.ContainsFunc(children, childMutatesHTTP) {
				return true
			}
		}
	}
	return false
}

// wrapperWords reads a segment as literal words, the shape unwrapReadings
// and the child scanners take.
func wrapperWords(seg string) []callWord {
	fields := strings.Fields(seg)
	if len(fields) == 0 {
		return nil
	}
	words := make([]callWord, len(fields))
	for i, f := range fields {
		words[i] = callWord{Value: f, Literal: true, AssignLike: hasAssignPrefix(f)}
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

// parallelChildren returns the words GNU parallel runs: its own options come
// first, and the inputs follow the ':::' separator. When only the running shell
// knows whether a word is an option's number or already the command, as in
// `-l $N curl`, both readings are returned.
func parallelChildren(rest []callWord) [][]callWord {
	var children [][]callWord
	pending := parallelNoOperand
	for _, w := range parallelWords(rest) {
		word, expands := w.text, w.expands
		option := strings.HasPrefix(word, "-") && word != "-"
		switch {
		case pending == parallelOptionalNumber && expands && !option:
			children = append(children, rest[w.start:w.inputs])
			pending = parallelNoOperand
		case pending == parallelRequiredOperand,
			pending == parallelOptionalString && !option,
			pending == parallelOptionalNumber && isParallelNumber(word):
			// Taken before anything else: in `--tagstring -P curl` the -P is the
			// tag, and even ::: can be an operand.
			pending = parallelNoOperand
		case word == ":::":
			return children
		case word == "--":
			// End of options: the next word is the command.
			pending = parallelNoOperand
		case option:
			// Only the options with an operand can consume the next word.
			// -k/--keep-order and the other flags do not, so
			// `parallel -k curl -d …` keeps curl as the command.
			pending = parallelNextOperand(word)
		default:
			return append(children, rest[w.start:w.inputs])
		}
	}
	return children
}

// parallelWord is one shell word of a GNU parallel command line.
type parallelWord struct {
	text    string
	expands bool
	start   int // index of its first callWord
	inputs  int // index of the first ':::' at or after it, or the end
}

// parallelWords splits rest into shell words once and records where the inputs
// of each begin, so taking a child never scans the words after it again. The
// ':::' separator can be quoted too.
func parallelWords(rest []callWord) []parallelWord {
	words := make([]parallelWord, 0, len(rest))
	for i := 0; i < len(rest); {
		text, expands, next := shellWordAt(rest, i)
		words = append(words, parallelWord{text: text, expands: expands, start: i})
		i = next
	}
	inputs := len(rest)
	for i := len(words) - 1; i >= 0; i-- {
		if words[i].text == ":::" {
			inputs = words[i].start
		}
		words[i].inputs = inputs
	}
	return words
}

// shellWordAt returns the shell word that starts at words[i], without its quotes
// and escapes, whether it holds an expansion, and the index after it.
// wrapperWords splits on every space, so a quoted or escaped space spreads one
// shell word over several of its words.
func shellWordAt(words []callWord, i int) (word string, expands bool, next int) {
	var sb strings.Builder
	var quote byte
	ansi := false // inside $'…', where a backslash escapes
	cut := false  // a NUL drops the rest of that $'…'
	for ; i < len(words); i++ {
		v := words[i].Value
		escaped := false
		for k := 0; k < len(v); k++ {
			c := v[k]
			switch {
			case escaped:
				escaped = false
				if ansi {
					decoded, size := ansiCEscape(v[k:])
					cut = cut || decoded == "\x00"
					if !cut {
						sb.WriteString(decoded)
					}
					k += size - 1
					continue
				}
				if quote == '"' && !strings.ContainsRune("$`\"\\", rune(c)) {
					// Inside double quotes the backslash stays before the rest.
					sb.WriteByte('\\')
				}
				sb.WriteByte(c)
			case c == '\\' && (quote != '\'' || ansi):
				escaped = true
			case quote != 0 && c == quote:
				quote, ansi, cut = 0, false, false
			case quote == 0 && (c == '\'' || c == '"'):
				quote = c
			case quote == 0 && c == '$' && k+1 < len(v) && (v[k+1] == '\'' || v[k+1] == '"'):
				// $'…' and $"…" are quotes, not expansions.
				k++
				quote, ansi = v[k], v[k] == '\''
			case cut:
			default:
				if (c == '$' || c == '`') && quote != '\'' {
					expands = true
				}
				sb.WriteByte(c)
			}
		}
		if quote == 0 && !escaped {
			return sb.String(), expands, i + 1
		}
		if escaped && quote != 0 {
			sb.WriteByte('\\')
		}
		if !cut {
			sb.WriteByte(' ')
		}
	}
	return sb.String(), expands, i
}

// ansiCEscape decodes the $'…' escape in s, which starts after the backslash,
// and returns its text and how many bytes of s it takes.
func ansiCEscape(s string) (string, int) {
	number := func(start, digits, base int) (uint64, int) {
		var n uint64 // at most 8 hex digits
		end := start
		for ; end < len(s) && end < start+digits; end++ {
			d, err := strconv.ParseUint(s[end:end+1], base, 8)
			if err != nil {
				break
			}
			n = n*uint64(base) + d
		}
		return n, end
	}
	switch c := s[0]; c {
	case 'a':
		return "\a", 1
	case 'b':
		return "\b", 1
	case 'e', 'E':
		return "\x1b", 1
	case 'f':
		return "\f", 1
	case 'n':
		return "\n", 1
	case 'r':
		return "\r", 1
	case 't':
		return "\t", 1
	case 'v':
		return "\v", 1
	case '0', '1', '2', '3', '4', '5', '6', '7':
		n, end := number(0, 3, 8)
		return string([]byte{byte(n)}), end
	case 'x':
		if strings.HasPrefix(s, "x{") {
			// bash takes every hex digit after \x{ and keeps the low byte; with
			// no digit it is a NUL.
			var b byte
			end := 2
			for ; end < len(s); end++ {
				d, err := strconv.ParseUint(s[end:end+1], 16, 8)
				if err != nil {
					break
				}
				b = b<<4 | byte(d)
			}
			if end < len(s) && s[end] == '}' {
				end++
			}
			return string([]byte{b}), end
		}
		if n, end := number(1, 2, 16); end > 1 {
			return string([]byte{byte(n)}), end
		}
	case 'u':
		if n, end := number(1, 4, 16); end > 1 {
			return string(rune(n)), end
		}
	case 'U':
		if n, end := number(1, 8, 16); end > 1 {
			return string(rune(n)), end
		}
	case 'c':
		if strings.HasPrefix(s, `c\\`) {
			return "\x1c", 3
		}
		if len(s) > 1 && s[1] != '\'' {
			return string([]byte{s[1] & 0x1f}), 2
		}
	case '\\', '\'', '"', '?':
		return s[:1], 1
	}
	return "\\" + s[:1], 1
}

// substPlaceholder stands for a command or process substitution in the text the
// wrapper scanners read.
const substPlaceholder = "$()"

// dropSubstPlaceholders removes the placeholders inside a word once the child is
// located, so `curl$(true)` is read as curl. A word that is only a substitution
// keeps its place: `timeout $(echo 5) curl` still runs curl.
func dropSubstPlaceholders(words []callWord) []callWord {
	out := make([]callWord, len(words))
	for i, w := range words {
		if v := strings.ReplaceAll(w.Value, substPlaceholder, ""); strings.Trim(v, `"`) != "" {
			w.Value = v
		}
		out[i] = w
	}
	return out
}

// childMutatesHTTP reports whether a wrapper's child command is a mutating HTTP
// request. Only a known HTTP client or script interpreter is interpreted, so
// `-exec echo curl -d …` stays a read: the words are arguments to echo, not a
// request.
func childMutatesHTTP(words []callWord) bool {
	readings, incomplete := unwrapReadings(words)
	if incomplete {
		return true
	}
	words = dropSubstPlaceholders(words)
	for _, r := range readings {
		name, expands, _ := shellWordAt([]callWord{{Value: r.prog}}, 0)
		name = strings.ReplaceAll(name, substPlaceholder, "")
		if expands && (name == "" || name[0] == '$') && textMatchesMutatingHTTP(joinPayloadWords(words, -1)) {
			// The program is only known when it runs: judge the text, as the
			// direct path does.
			return true
		}
	}
	readings, incomplete = unwrapReadings(words)
	return incomplete || slices.ContainsFunc(readings, func(r wrappedCommand) bool {
		return childProgramMutatesHTTP(r.prog, words)
	})
}

// childProgramMutatesHTTP is childMutatesHTTP for one reading of words, in which
// prog is the program.
func childProgramMutatesHTTP(prog string, words []callWord) bool {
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
