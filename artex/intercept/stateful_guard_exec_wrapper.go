package intercept

import (
	"regexp"
	"slices"
	"strconv"
	"strings"

	"mvdan.cc/sh/v3/syntax"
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
func mutatingThroughExecWrapper(cmd string, budget *runnerExpansionBudget) bool {
	_, mutating, _ := execWrapperHTTPAction(cmd, budget)
	return mutating
}

// execWrapperHTTPAction is mutatingThroughExecWrapper with the
// destinations the child classification decodes. A launcher child
// (tmux send-keys hexadecimal bytes) names its host nowhere in the
// command text, so the verdict alone would leave the mutation with
// no host to baseline, and a read-only child would leave the
// completed read with no baseline to record. Hosts are therefore
// kept whether or not the child mutates. Every segment and child
// is read, not just until the first mutation, so a later child
// destination is not dropped behind an earlier one. excluded reports
// that a child invocation was deliberately left out of host
// collection, an offline preview or the like, so a caller scanning
// the raw command text for hosts would put that destination back:
// the filtered host list is the verdict then.
func execWrapperHTTPAction(cmd string, budget *runnerExpansionBudget) (hosts []string, mutating bool, excluded bool) {
	for _, seg := range shellSegments(cmd) {
		words := wrapperWords(seg)
		// A prefix assignment is part of the rendered statement
		// text but not of the argv: URL=https://host find ...
		// runs find with URL in its environment, which the exec
		// child then reads. Skip complete assignment words, a
		// quoted value spread over several fragments included,
		// so the wrapper program is the one classified.
		for len(words) > 0 {
			decoded, _, _, _, next := shellWordAt(words, 0)
			if !hasAssignPrefix(decoded) || next >= len(words) {
				break
			}
			words = words[next:]
		}
		if len(words) == 0 {
			continue
		}
		readings, incomplete := unwrapReadings(words)
		if incomplete {
			mutating = true
		}
		for _, r := range readings {
			var children []execChild
			execWrapper := true
			switch strings.ToLower(wrapperProgramBase(r.prog)) {
			case "find":
				children = findExecChildren(r.rest)
			case "parallel":
				children = parallelChildren(r.rest)
			default:
				execWrapper = false
			}
			// A truncated brace expansion outside every child
			// clause stands for wrapper arguments that were not
			// enumerated: the remainder may hold another exec
			// clause or an option that changes the child, so
			// the retained words do not prove a read. A marker
			// inside a child is that child's to judge, where an
			// offline preview keeps its verdict.
			for i, w := range r.rest {
				if !execWrapper {
					break
				}
				if !w.braceTruncated {
					continue
				}
				inside := false
				for _, child := range children {
					if i >= child.start && i < child.end {
						inside = true
						break
					}
				}
				if !inside {
					mutating = true
				}
			}
			for _, child := range children {
				childHosts, childMutating, childExcluded := childHTTPAction(child.words, budget)
				hosts = append(hosts, childHosts...)
				if childMutating {
					mutating = true
				}
				if childExcluded {
					excluded = true
				}
			}
		}
	}
	return hosts, mutating, excluded
}

// wrapperWords reads a segment as literal words, the shape unwrapReadings
// and the child scanners take. The words are whitespace fragments of the
// rendered text, so a quoted argument is spread over several of them with
// its quotes still on: decodeRenderedWords regroups them into the argv
// the shell passes.
func wrapperWords(seg string) []callWord {
	fields := strings.Fields(seg)
	if len(fields) == 0 {
		return nil
	}
	words := make([]callWord, len(fields))
	for i, f := range fields {
		words[i] = callWord{Value: f, Literal: true, AssignLike: hasAssignPrefix(f), rendered: true}
	}
	return words
}

// decodeRenderedWords regroups whitespace fragments of rendered text into
// decoded argv: shellWordAt joins the fragments of one shell word and
// removes its quote syntax, so cu'rl -X POST ...' and 'curl -X POST ...'
// both arrive as the one argument the shell passes. Words that are
// already decoded (parsed words, synthetic readings) pass through
// unchanged, so quote characters that are content stay content. The
// decoded words keep Literal set, as the fragments had it: an expansion
// the text spells out stays readable by the checks that look for it.
// An expanding word also keeps the fixed prefix before its first
// expansion and whether that expansion can be empty, so the option
// walk recognises --user-agent"$UA" as the value-taking option it
// is instead of reading the whole spelling as an option name.
func decodeRenderedWords(words []callWord) []callWord {
	rendered := false
	for _, w := range words {
		if w.rendered {
			rendered = true
			break
		}
	}
	if !rendered {
		return words
	}
	decoded := make([]callWord, 0, len(words))
	for i := 0; i < len(words); {
		if !words[i].rendered {
			// Already one argv word, with its expansion state
			// recorded: regrouping it as a fragment would
			// lose that state, and a truncated-expansion
			// marker would lose its mark.
			decoded = append(decoded, words[i])
			i++
			continue
		}
		text, expands, brace, splits, next := shellWordAt(words, i)
		if brace {
			// A brace group is several argv words, not one:
			// {-d,x=1} reaches the program as -d and x=1, so
			// the decoded argv carries each expanded word
			// and the flag checks see the -d. The raw
			// fragments are reparsed, not the decoded text:
			// {a" b",-d=1} decodes to {a b,-d=1}, which
			// parses back as two words and loses the -d,
			// while the raw word still spells the group the
			// shell expands, quoted space and all. The raw
			// parse also keeps a quoted spelling inside the
			// group ('$ITEM') literal, where the decoded
			// text cannot tell it from a live expansion.
			raw := make([]string, 0, next-i)
			for _, f := range words[i:next] {
				raw = append(raw, f.Value)
			}
			if expanded, ok, truncated := braceExpandedTextWords(strings.Join(raw, " ")); ok {
				decoded = appendBraceWords(decoded, expanded, truncated)
				i = next
				continue
			}
		}
		word := callWord{Value: text, Literal: true, AssignLike: hasAssignPrefix(text), expands: expands, splits: splits}
		if expands {
			raw := make([]string, 0, next-i)
			for _, f := range words[i:next] {
				raw = append(raw, f.Value)
			}
			word.prefix, word.attachedEmpty = renderedWordPrefixState(strings.Join(raw, " "), text)
		}
		decoded = append(decoded, word)
		i = next
	}
	return decoded
}

// renderedWordPrefixState reads the fixed prefix and
// possibly-empty attached value of one expanding rendered word
// from its raw fragments, the state a parsed word carries in its
// syntax tree. Decoding drops the quotes, so without it
// --user-agent"$UA" reaches the option walk as one literal
// spelling and the walk never recognises the option whose value
// the next word may be. A word that does not parse as the one
// argument it came from falls back to the fixed text before the
// first expansion spelling in the decoded value, with the
// attached value assumed able to be empty, so the walk branches
// instead of trusting a delimiter the option may consume.
func renderedWordPrefixState(raw, value string) (string, bool) {
	f, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(raw), "")
	if err == nil && len(f.Stmts) == 1 {
		if call, ok := f.Stmts[0].Cmd.(*syntax.CallExpr); ok &&
			len(call.Args) == 1 && len(call.Assigns) == 0 {
			arg := call.Args[0]
			return literalWordPrefix(callWord{word: arg}), partsAttachedMayBeEmpty(arg.Parts)
		}
	}
	if !strings.HasPrefix(value, "-") {
		return "", false
	}
	for i := 0; i < len(value); i++ {
		switch c := value[i]; {
		case c == '`' || c == '*' || c == '?' || c == '[' || c == '{':
			return value[:i], true
		case c == '$' && i+1 < len(value) && shellExpansionStart(value[i+1]):
			return value[:i], true
		}
	}
	return value, true
}

// appendBraceWords appends one brace expansion to dst, with the
// truncated-expansion marker after the retained prefix when the
// expansion holds more words than the bound kept.
func appendBraceWords(dst, expanded []callWord, truncated bool) []callWord {
	dst = append(dst, expanded...)
	if truncated {
		dst = append(dst, callWord{Literal: true, braceTruncated: true})
	}
	return dst
}

// braceTruncatedMutating reports whether a truncated brace expansion
// in a client's argv makes the request a possible mutation: the
// remainder may hold a body flag or body item the retained prefix
// does not show. HTTPie reads the marker as an unknown request
// item, so an explicit read-only method and a proven local-only
// mode keep their verdicts there. For the other clients a marker
// after a genuine -- stands for operands, not options, and does
// not mutate by itself. A -- an option consumes as its value
// (curl --user-agent --) is not that delimiter, and a marker an
// option consumes as its value still leaves the omitted words
// after it unread, so the walk tracks option operands with the
// same arity tables the body-option scan uses. An attached
// expansion that may be empty branches both ways, as there.
func braceTruncatedMutating(prog string, rest []callWord) bool {
	if httpieClientProgs[prog] {
		for _, w := range rest {
			if w.braceTruncated {
				mutating, _ := httpieArgsMutating(prog, rest)
				return mutating
			}
		}
		return false
	}
	visited := make(map[int]bool)
	stack := []int{0}
	for len(stack) > 0 {
		i := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if i >= len(rest) || visited[i] {
			continue
		}
		visited[i] = true
		if rest[i].braceTruncated {
			return true
		}
		for _, next := range clientOptionNext(prog, rest, i) {
			if next == i+2 && i+1 < len(rest) && rest[i+1].braceTruncated {
				// The option consumed the marker as its
				// value; the omitted words after that
				// value are options again.
				return true
			}
			stack = append(stack, next)
		}
	}
	return false
}

// clientOptionNext returns the word positions the scan of a
// client's argv continues from after the word at i, or nil when
// that word is a genuine end-of-options delimiter and the words
// after it are operands. A value-taking option with no attached
// value consumes the next word, whatever it spells.
func clientOptionNext(prog string, rest []callWord, i int) []int {
	w := rest[i]
	tok := wordPrefix(w)
	if w.Literal && !w.expands && tok == "--" {
		return nil
	}
	switch prog {
	case "curl", "curlie":
		return tableOptionNext(curlOptions, rest, i)
	case "wget", "wget2":
		return tableOptionNext(wgetOptions, rest, i)
	}
	if strings.HasPrefix(tok, "--") {
		name, _, hasVal := strings.Cut(tok[2:], "=")
		if !hasVal && (longValueOptionName(name) || longBodyOptionName(name)) {
			return valueOptionNext(rest, i)
		}
		return []int{i + 1}
	}
	if len(tok) >= 2 && tok[0] == '-' {
		if len(tok) == 2 {
			if strings.IndexByte(shortValueOptions[prog], tok[1]) >= 0 {
				return valueOptionNext(rest, i)
			}
		} else if name, _, hasVal := strings.Cut(tok[1:], "="); !hasVal &&
			(longValueOptionName(name) || longBodyOptionName(name)) {
			// The Go flag style these clients also accept:
			// -header takes the next word as its value.
			return valueOptionNext(rest, i)
		}
	}
	return []int{i + 1}
}

// tableOptionNext is clientOptionNext for a client with an option
// table, read the way tableBodyOptionMutating reads it.
func tableOptionNext(opts commandOptionSet, rest []callWord, i int) []int {
	tok := wordPrefix(rest[i])
	if strings.HasPrefix(tok, "--") {
		name, _, hasVal := strings.Cut(tok[2:], "=")
		if !hasVal && longOptionTakesValue(opts, name) {
			return valueOptionNext(rest, i)
		}
		return []int{i + 1}
	}
	if strings.HasPrefix(tok, "-") && len(tok) >= 2 {
		for j := 1; j < len(tok); j++ {
			if opts.shortArgs[tok[j]] || opts.shortData[tok[j]] {
				// A value-taking option ends the bundle;
				// with no attached value it consumes the
				// next word.
				if j == len(tok)-1 {
					return valueOptionNext(rest, i)
				}
				break
			}
			if !opts.shortFlags[tok[j]] {
				break
			}
		}
	}
	return []int{i + 1}
}

// braceExpandedTextWords brace-expands word text, parsing it as the
// one shell word it came from. It reports false when the text is
// not one plain word or holds no brace group bash expands.
func braceExpandedTextWords(text string) ([]callWord, bool, bool) {
	f, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(text), "")
	if err != nil || len(f.Stmts) != 1 {
		return nil, false, false
	}
	stmt := f.Stmts[0]
	call, ok := stmt.Cmd.(*syntax.CallExpr)
	if !ok || stmt.Background || stmt.Coprocess || len(stmt.Redirs) > 0 ||
		len(call.Assigns) > 0 || len(call.Args) != 1 {
		return nil, false, false
	}
	return braceExpandedWords(call.Args[0])
}

// expandedWordExpands reports whether one brace-expanded word still
// holds an expansion the shell settles at run time, as opposed to
// fixed text: a parameter or command substitution, a glob, or a
// leading tilde. The decoded text has no quote syntax left, so a
// quoted spelling inside the group reads as expanding too, which
// only fails closed.
func expandedWordExpands(s string) bool {
	if strings.ContainsAny(s, "`*?[]") || strings.HasPrefix(s, "~") {
		return true
	}
	for i := 0; i+1 < len(s); i++ {
		if s[i] != '$' {
			continue
		}
		if shellExpansionStart(s[i+1]) {
			return true
		}
	}
	return false
}

// shellExpansionStart reports whether c can follow a $ that opens a
// parameter, command or arithmetic expansion, rather than a literal
// dollar or the $'...' and $"..." quoting forms.
func shellExpansionStart(c byte) bool {
	return c == '_' || c == '{' || c == '(' ||
		(c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
		(c >= '0' && c <= '9') || strings.IndexByte("@*#?-$!", c) >= 0
}

// renderedWordSplits parses rendered word text as the one shell
// word it came from and reports whether an expansion in it
// reaches the program as several words, with the same operator
// reading as the parsed path: a quoted scalar replacement stays
// one word, a default or alternate word propagates, and an
// unresolved indirect reference can split. An assignment-shaped
// word (q==...) is read by its value, since the word reached
// the program as an argument, not an assignment. It reports
// false when the text is not one plain word, and the caller
// falls back to the text scan.
func renderedWordSplits(text string) (bool, bool) {
	f, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(text), "")
	if err != nil || len(f.Stmts) != 1 {
		return false, false
	}
	stmt := f.Stmts[0]
	call, ok := stmt.Cmd.(*syntax.CallExpr)
	if !ok || stmt.Background || stmt.Coprocess || len(stmt.Redirs) > 0 {
		return false, false
	}
	if len(call.Args) == 1 && len(call.Assigns) == 0 {
		return syntaxWordSplits(call.Args[0].Parts), true
	}
	if len(call.Args) == 0 && len(call.Assigns) == 1 && call.Assigns[0].Value != nil {
		return syntaxWordSplits(call.Assigns[0].Value.Parts), true
	}
	return false, false
}

// expandedWordSplits reports whether decoded word text, read as a
// shell word again, holds an expansion that reaches the program
// as several words: an unquoted parameter, command or arithmetic
// expansion the shell word-splits, or a quoted $@, ${a[@]} or
// ${!ref}, which expands to one word per positional parameter
// or array element even inside double quotes. A quoted scalar,
// a quoted scalar replacement and a quoted $* stay one word and
// a glob match keeps its prefix, so none of those splits.
func expandedWordSplits(s string) bool {
	if !strings.ContainsAny(s, "$`") {
		return false
	}
	if splits, ok := renderedWordSplits(s); ok {
		return splits
	}
	var quote byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '\\' && quote != '\'':
			i++
		case quote != 0 && c == quote:
			quote = 0
		case quote == 0 && (c == '\'' || c == '"'):
			quote = c
		case quote == 0 && c == '$' && i+1 < len(s) && (s[i+1] == '\'' || s[i+1] == '"'):
			quote = s[i+1]
			i++
		case quote == '"' && c == '$':
			splits, consumed := quotedExpansionAt(s[i:])
			if splits {
				return true
			}
			if consumed > 0 {
				i += consumed - 1
			}
		case quote == '"' && c == '`':
			// A quoted command substitution is one word,
			// whatever its own arguments expand to.
			if end := strings.IndexByte(s[i+1:], '`'); end >= 0 {
				i += end + 1
			}
		case quote == 0 && (c == '`' || (c == '$' && i+1 < len(s) && shellExpansionStart(s[i+1]))):
			return true
		}
	}
	return false
}

// quotedMultiExpansionAt reports whether the expansion starting
// at s[0], a '$' inside double quotes, expands to several
// words. It is the text-scan fallback for a rendered fragment
// that does not parse as one word on its own.
func quotedMultiExpansionAt(s string) bool {
	splits, _ := quotedExpansionAt(s)
	return splits
}

// quotedExpansionAt reports whether the expansion starting at
// s[0], a '$' inside double quotes, expands to several words,
// and how many bytes it takes when its end is in s: $@,
// ${@...}, ${a[@]...}, the keys ${!a[@]}, the names
// ${!prefix@} and an unresolved indirect reference ${!ref}
// split; a scalar, $*, ${a[*]}, one element, a length
// (${#a[@]}) and a command or arithmetic substitution stay one
// word. Only a default or alternate word propagates a
// multi-word expansion nested in it, so a scalar replacement
// (${x/foo/$@}, ${x/$@/foo}) stays one word and its nested
// expansions are consumed with it, not rescanned.
func quotedExpansionAt(s string) (bool, int) {
	if len(s) < 2 {
		return false, 0
	}
	switch s[1] {
	case '@':
		return true, 2
	case '(':
		if end := matchingDelimiter(s, 1, '(', ')'); end >= 0 {
			return false, end + 1
		}
		return false, 0
	case '{':
		if end := matchingDelimiter(s, 1, '{', '}'); end >= 0 {
			return bracedExpansionSplits(s[2:end]), end + 1
		}
		// The closing brace is in a later fragment: read
		// the header that is here and let the caller keep
		// scanning, which fails closed on the rest.
		return bracedExpansionSplits(s[2:]), 0
	default:
		return false, 2
	}
}

// matchingDelimiter returns the index of the close delimiter
// matching the open delimiter at s[start], or -1 when s holds
// no match. Escaped delimiters and delimiters inside double
// quotes do not count.
func matchingDelimiter(s string, start int, open, close byte) int {
	depth := 0
	inDouble := false
	for i := start; i < len(s); i++ {
		switch c := s[i]; {
		case c == '\\':
			i++
		case c == '"':
			inDouble = !inDouble
		case inDouble:
		case c == open:
			depth++
		case c == close:
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

// bracedExpansionSplits reports whether the inside of a ${...}
// expansion, read inside double quotes, expands to several
// words, with the operator reading paramExpSplits applies to
// the parsed form.
func bracedExpansionSplits(content string) bool {
	rest := content
	if rest == "" {
		return false
	}
	if rest[0] == '#' && lengthExpansion(rest[1:]) {
		// A length is one number, however many elements it counts.
		return false
	}
	excl := false
	if rest[0] == '!' {
		excl = true
		rest = rest[1:]
	}
	if rest == "" {
		return false
	}
	name := rest[:1]
	rest = rest[1:]
	if isNameStart(name[0]) || (name[0] >= '0' && name[0] <= '9') {
		i := 0
		for i < len(rest) && isNameChar(rest[i]) {
			i++
		}
		name += rest[:i]
		rest = rest[i:]
	}
	base := name == "@" || excl
	if strings.HasPrefix(rest, "[") {
		end := matchingDelimiter(rest, 0, '[', ']')
		if end < 0 {
			return excl
		}
		// An indexed indirect reference resolves through the
		// name it holds, so ${!ref[0]} can name a[@] or @ and
		// split; only the joined keys ${!a[*]} stay one word.
		if excl {
			base = rest[1:end] != "*"
		} else {
			base = rest[1:end] == "@"
		}
		rest = rest[end+1:]
	} else if excl && (rest == "@" || rest == "*") {
		// The matching names: ${!prefix@} splits, ${!prefix*} joins.
		return rest == "@"
	}
	switch {
	case rest == "":
		return base
	case strings.HasPrefix(rest, ":-"):
		return base || quotedTextSplits(rest[2:])
	case strings.HasPrefix(rest, ":+"):
		return quotedTextSplits(rest[2:])
	case rest[0] == '-':
		return base || quotedTextSplits(rest[1:])
	case rest[0] == '+':
		return quotedTextSplits(rest[1:])
	default:
		// Replacement, slice, case, transform, removal,
		// assignment and error words are joined into the
		// result or never returned: the base decides.
		return base
	}
}

// lengthExpansion reports whether the text after ${# is a plain
// length form: a name, @, * or one of those with an index, and
// nothing after it.
func lengthExpansion(rest string) bool {
	if i := strings.IndexByte(rest, '['); i >= 0 {
		if matchingDelimiter(rest, i, '[', ']') != len(rest)-1 {
			return false
		}
		rest = rest[:i]
	}
	if rest == "" || rest == "@" || rest == "*" {
		return true
	}
	for i := 0; i < len(rest); i++ {
		if !isNameChar(rest[i]) {
			return false
		}
	}
	return true
}

func isNameStart(c byte) bool {
	return c == '_' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

func isNameChar(c byte) bool {
	return isNameStart(c) || (c >= '0' && c <= '9')
}

// quotedTextSplits reports whether expansion text read inside
// double quotes, such as a default or alternate word, holds an
// expansion that expands to several words.
func quotedTextSplits(s string) bool {
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++
		case '$':
			splits, consumed := quotedExpansionAt(s[i:])
			if splits {
				return true
			}
			if consumed > 0 {
				i += consumed - 1
			}
		case '`':
			if end := strings.IndexByte(s[i+1:], '`'); end >= 0 {
				i += end + 1
			}
		}
	}
	return false
}

// expandBraceCallWords returns rest with each brace-expansion word
// replaced by the words bash passes for it, so a client flag built
// by a group ({-d,x=1}, {{a},-d=1}) is read as the flag it is. A
// parsed word expands through its syntax tree; a decoded word whose
// expansion state is recorded expands through its text. Words bash
// does not brace-expand ({a},-d=1, {}) pass through unchanged.
func expandBraceCallWords(rest []callWord) ([]callWord, bool) {
	changed := false
	out := make([]callWord, 0, len(rest))
	for _, w := range rest {
		var expanded []callWord
		var ok, truncated bool
		switch {
		case w.word != nil:
			expanded, ok, truncated = braceExpandedWords(w.word)
		case w.Literal && w.expands:
			expanded, ok, truncated = braceExpandedTextWords(w.Value)
		}
		if !ok {
			out = append(out, w)
			continue
		}
		changed = true
		out = appendBraceWords(out, expanded, truncated)
	}
	return out, changed
}

// execChild is one command a find or parallel invocation runs, with
// the span of the wrapper arguments it came from, so a caller can
// tell a truncated brace expansion inside the child from one in the
// wrapper's own arguments.
type execChild struct {
	words      []callWord
	start, end int
}

// findExecChildren returns the commands find runs, one per exec predicate: the
// arguments after it, up to the ';' terminator (one command per file) or a '+'
// right after {} (one command with every file appended). Any other '+' is an
// argument. find runs every clause, so a read-only first clause must not hide a
// mutating one after it. It returns nil when the segment has no such predicate.
func findExecChildren(rest []callWord) []execChild {
	var children []execChild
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
				children = append(children, execChild{words: rest[i+1 : j : j], start: i + 1, end: j})
			}
			i = j
		}
	}
	return children
}

// findArgValue is the argument find receives for a word. A decoded word
// already is that argument, so a quoted '\;' stays a backslash-semicolon
// argument and only a bare ; ends a clause. A rendered fragment still
// carries its quote syntax, so ';', ";" and \; all end a clause there.
func findArgValue(w callWord) string {
	if !w.rendered {
		return w.Value
	}
	return strings.Trim(strings.TrimPrefix(w.Value, "\\"), `"'`)
}

// parallelChildren returns the words GNU parallel runs: its own options come
// first, and the inputs follow the ':::' separator. When only the running shell
// knows whether a word is an option's number or already the command, as in
// `-l $N curl`, both readings are returned. Without -q/--quote the
// child runs through a shell that expands its words a second time,
// so the child words carry that expansion state; with -q each word
// reaches the child exactly as written.
func parallelChildren(rest []callWord) []execChild {
	var children []execChild
	pending := parallelNoOperand
	quoted := false
	child := func(w parallelWord) execChild {
		words := rest[w.start:w.inputs]
		if !quoted {
			words = parallelSecondExpansionWords(words)
		}
		return execChild{words: words, start: w.start, end: w.inputs}
	}
	for _, w := range parallelWords(rest) {
		word, expands := w.text, w.expands
		option := strings.HasPrefix(word, "-") && word != "-"
		switch {
		case w.truncated:
			// The remainder of a truncated brace expansion
			// sits where parallel's own options are read:
			// it may hold options or the command itself, so
			// the words after it are read as a possible
			// child as well as in their own positions.
			children = append(children, child(w))
			pending = parallelNoOperand
		case pending == parallelOptionalNumber && expands && !option:
			children = append(children, child(w))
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
			if parallelQuoteOption(word) {
				quoted = true
			}
			pending = parallelNextOperand(word)
		default:
			return append(children, child(w))
		}
	}
	return children
}

// parallelQuoteOption reports whether a GNU parallel option word
// carries -q/--quote. In a short bundle the q counts only where it
// is still an option letter: after a letter that takes an attached
// value (-P2q, -iq) it is part of that value, while -l takes only a
// number from the bundle, so -l1q still quotes.
func parallelQuoteOption(opt string) bool {
	if opt == "--quote" {
		return true
	}
	if strings.HasPrefix(opt, "--") {
		return false
	}
	spec := wrapperSpecs["parallel"]
	for i := 1; i < len(opt); i++ {
		switch {
		case opt[i] == 'q':
			return true
		case opt[i] == 'l':
			i += len(parallelNumber.FindString(opt[i+1:]))
		case strings.IndexByte(spec.shortArg, opt[i]) >= 0,
			parallelValueOpts["-"+opt[i:i+1]],
			parallelOptionalOpts["-"+opt[i:i+1]] == parallelOptionalString:
			return false
		}
	}
	return false
}

// parallelSecondExpansionWords decodes a parallel child the way its
// shell receives it without -q: parallel joins the words unquoted,
// so text the first shell quoted ('P*', '$METHOD', '{-d,x=1}') is
// expansion syntax again in the child shell. Each decoded word
// therefore carries the expansion state of its decoded text, and a
// brace group in it expands into its words.
func parallelSecondExpansionWords(words []callWord) []callWord {
	decoded := decodeRenderedWords(words)
	out := make([]callWord, 0, len(decoded))
	for _, w := range decoded {
		if expanded, ok, truncated := braceExpandedTextWords(w.Value); ok {
			out = appendBraceWords(out, expanded, truncated)
			continue
		}
		if expandedWordExpands(w.Value) {
			// The child shell reads the decoded text as
			// syntax again, so the fixed prefix and
			// possibly-empty attached value are read from
			// that text, not from the first shell's
			// quoting: '--user-agent"$UA"' and
			// --user-agent"$UA"x both reach it as an
			// expansion that may leave the bare option.
			w.expands = true
			if prefix, attachedEmpty := renderedWordPrefixState(w.Value, w.Value); prefix != "" {
				w.prefix, w.attachedEmpty = prefix, attachedEmpty
			}
		}
		w.splits = w.splits || expandedWordSplits(w.Value)
		out = append(out, w)
	}
	return out
}

// parallelWord is one shell word of a GNU parallel command line.
type parallelWord struct {
	text      string
	expands   bool
	truncated bool // the word is a truncated brace expansion remainder
	start     int  // index of its first callWord
	inputs    int  // index of the first ':::' at or after it, or the end
}

// parallelWords splits rest into shell words once and records where the inputs
// of each begin, so taking a child never scans the words after it again. The
// ':::' separator can be quoted too.
func parallelWords(rest []callWord) []parallelWord {
	words := make([]parallelWord, 0, len(rest))
	for i := 0; i < len(rest); {
		if !rest[i].rendered {
			// Already decoded argv: the word is whole, and its
			// expansion state was recorded when its quotes came
			// off, so a quoted '$x' stays literal text.
			words = append(words, parallelWord{text: rest[i].Value, expands: rest[i].expands, truncated: rest[i].braceTruncated, start: i})
			i++
			continue
		}
		text, expands, _, _, next := shellWordAt(rest, i)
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
// and escapes, whether it holds an expansion, whether a brace group
// in it expands, whether an expansion in it reaches the program as
// several words (an unquoted expansion, or a quoted $@ or ${a[@]}),
// and the index after it.
// An unquoted glob, tilde or brace group is an expansion the same way
// a parameter or command substitution is, as the parsed path reads
// it, so a decoded word keeps that state for the checks that render
// or classify it. Quoted or escaped spellings stay literal text.
// Brace groups nest: {{a},-d=1} expands on the outer comma even
// though the inner group closes first, while {a},-d=1 and {} hold
// no group bash would expand, so each open brace keeps its own
// separator state on a stack.
// wrapperWords splits on every space, so a quoted or escaped space spreads one
// shell word over several of its words.
func shellWordAt(words []callWord, i int) (word string, expands, brace, splits bool, next int) {
	start := i
	var sb strings.Builder
	var quote byte
	ansi := false         // inside $'…', where a backslash escapes
	cut := false          // a NUL drops the rest of that $'…'
	var braceStack []bool // per open brace: a comma or .. seen inside it
	var lastUnquoted byte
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
				if quote == 0 && (c == '`' ||
					(c == '$' && k+1 < len(v) && shellExpansionStart(v[k+1]))) {
					splits = true
				}
				if quote == '"' && c == '$' && quotedMultiExpansionAt(v[k:]) {
					splits = true
				}
				if quote == 0 {
					switch c {
					case '*', '?', '[', ']', '~':
						expands = true
					case '{':
						braceStack = append(braceStack, false)
					case '}':
						if n := len(braceStack); n > 0 {
							if braceStack[n-1] {
								brace = true
							}
							braceStack = braceStack[:n-1]
						}
					case ',':
						if n := len(braceStack); n > 0 {
							braceStack[n-1] = true
						}
					case '.':
						if n := len(braceStack); n > 0 && lastUnquoted == '.' {
							braceStack[n-1] = true
						}
					}
					lastUnquoted = c
				}
				sb.WriteByte(c)
			}
		}
		if quote == 0 && !escaped {
			return finishShellWord(words, start, i+1, &sb, expands, brace, splits)
		}
		if escaped && quote != 0 {
			sb.WriteByte('\\')
		}
		if !cut {
			sb.WriteByte(' ')
		}
	}
	return finishShellWord(words, start, i, &sb, expands, brace, splits)
}

// finishShellWord returns one shellWordAt result. The text scan
// that regrouped the fragments reads expansions a byte at a
// time, which cannot tell a quoted scalar replacement
// (${x/foo/$@}, one word) from a quoted $@, so when the raw
// fragments parse as the one word they came from, the parsed
// reading decides whether it splits. The text scan stands for
// a word that does not parse on its own.
func finishShellWord(words []callWord, start, end int, sb *strings.Builder, expands, brace, splits bool) (string, bool, bool, bool, int) {
	// Only a word holding an expansion can split, and only
	// there can the parsed reading differ from the text scan:
	// parsing every plain word would tax long wrapper chains.
	raw := ""
	for _, f := range words[start:end] {
		if strings.ContainsAny(f.Value, "$`") {
			parts := make([]string, 0, end-start)
			for _, g := range words[start:end] {
				parts = append(parts, g.Value)
			}
			raw = strings.Join(parts, " ")
			break
		}
	}
	if raw != "" {
		if parsed, ok := renderedWordSplits(raw); ok {
			splits = parsed
		}
	}
	return sb.String(), expands || brace, brace, splits, end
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

// childHTTPAction reports whether a wrapper's child command is a mutating HTTP
// request, with the destinations its classification decodes. Only a known HTTP
// client or script interpreter is interpreted, so `-exec echo curl -d …` stays
// a read: the words are arguments to echo, not a request.
func childHTTPAction(words []callWord, budget *runnerExpansionBudget) (hosts []string, mutating bool, excluded bool) {
	readings, incomplete := unwrapReadings(words)
	if incomplete {
		mutating = true
	}
	words = dropSubstPlaceholders(words)
	for _, r := range readings {
		name := strings.ReplaceAll(r.prog, substPlaceholder, "")
		if r.progExpands && (name == "" || name[0] == '$') && textMatchesMutatingHTTP(joinPayloadWords(words, -1)) {
			// The program is only known when it runs: judge the text, as the
			// direct path does.
			mutating = true
			extractHostsFromText(joinPayloadWords(words, -1), func(h string) {
				hosts = append(hosts, h)
			})
		}
	}
	readings, incomplete = unwrapReadings(words)
	if incomplete {
		mutating = true
	}
	for _, r := range readings {
		marker := func(w callWord) bool { return w.braceTruncated }
		if slices.ContainsFunc(words, marker) && !slices.ContainsFunc(r.rest, marker) {
			// The truncated remainder was consumed where the
			// child program or a wrapper option is read, so
			// the program itself may be among the words that
			// were not enumerated.
			mutating = true
			extractHostsFromText(joinPayloadWords(words, -1), func(h string) {
				hosts = append(hosts, h)
			})
		}
		readingHosts, readingMutating, readingExcluded := childProgramHTTPAction(r, words, budget)
		hosts = append(hosts, readingHosts...)
		if readingMutating {
			mutating = true
		}
		if readingExcluded {
			excluded = true
		}
	}
	return hosts, mutating, excluded
}

// childProgramHTTPAction is childHTTPAction for one reading of words, in
// which the reading program is what runs and its rest is what follows it.
// The two differ when a runner or a launcher supplied the command as
// text: the reading is the sh -c line it runs, which the original words
// never spell out, and only that effective payload is classified, so a
// command option the runner overrode with a later one is not read as
// well. A launcher reading's rendered text carries the child's flags
// without the launcher's own option values.
func childProgramHTTPAction(r wrappedCommand, words []callWord, budget *runnerExpansionBudget) (hosts []string, mutating bool, excluded bool) {
	prog, rest := r.prog, r.rest
	p := strings.ToLower(wrapperProgramBase(prog))
	if isScriptInterpreter(p) {
		// An interpreter child is read like one on the direct path: only its
		// inline payload can issue a request, so the interpreter's own flags
		// (-d for debug, -u for unbuffered) are never read as curl's.
		for _, payload := range interpreterPayloads(p, words) {
			if scriptPayloadMatchesMutatingHTTP(p, payload, 0, budget) {
				mutating = true
				extractHostsFromText(payload, func(h string) {
					hosts = append(hosts, h)
				})
			}
		}
		return hosts, mutating, false
	}
	if isShellWrapper(p) || p == "sh" || p == "bash" || p == "dash" || p == "zsh" || p == "ksh" {
		// A shell child runs its -c payload: classify that, not the shell text.
		// A shell the source wrote spends one nesting level, as on the
		// direct path. The sh a runner supplied spends none: its
		// payload is part of the runner statement, so it enters at
		// depth 0 there and here alike, bounded by the runner
		// nesting budget instead.
		var payloads []string
		payloadDepth := 1
		if r.runnerShell {
			payloadDepth = 0
			if payload, payloadIdx, ok := extractShellDashCParts(p, rest); ok {
				payloads = []string{shellPayloadWithArgs(payload, rest[payloadIdx+1:])}
			}
			done, entered := budget.enter()
			if !entered {
				// The runner nesting bound is reached, so the
				// payload stays unclassified. That is not a
				// read-only verdict: a text pattern miss
				// would miss an HTTPie body item, so the
				// child counts as a possible mutation.
				return nil, true, false
			}
			defer done()
		} else {
			payloads = interpreterPayloads(p, words)
			if payload, ok := extractShellDashCPayload(p, rest); ok {
				payloads = append(payloads, payload)
			}
		}
		// The payloads are readings of one child command, and one
		// reading can be a fragment of a quoted payload that does
		// not parse on its own. A reading that classified keeps
		// its verdict over such a fragment. When no reading
		// classified, a nonempty payload is not a read-only
		// verdict: it did not parse, or the nesting depth ran
		// out, and the text patterns miss an implicit HTTPie
		// body item.
		classified, unclassified := false, false
		textMutating := false
		var textHosts []string
		for _, payload := range payloads {
			if subHosts, mut, subSkipped, ok, incomplete, _, _, subLiveHTTP := classifyShellCommandWithBudget(payload, payloadDepth, budget); ok {
				if mut || incomplete {
					mutating = true
				}
				// Hosts are kept for a read-only payload too: it
				// may be decoded text the command never spells
				// out, and dropping its destination would leave
				// the completed read with no baseline to record.
				// A skipped invocation keeps the filtered child
				// list as the verdict instead of the raw text.
				hosts = append(hosts, subHosts...)
				if subSkipped {
					if !subLiveHTTP {
						excluded = true
					}
				} else {
					extractHostsFromText(payload, func(h string) {
						hosts = append(hosts, h)
					})
				}
				// The parse is the verdict: a payload that
				// only prints a request, echo curl -X POST
				// and the like, sends nothing, and the text
				// patterns must not override it. The one
				// shape the parse cannot read is a payload
				// whose first word still carries its quote
				// syntax, which is how a quoted command
				// arrives here after the word splitter:
				// 'curl -X POST ...' and cu'rl -X POST ...'
				// both parse as one command name with
				// spaces. Decode the complete shell word
				// and read it as the command line the
				// launcher runs, so a quoted POST still
				// counts and a quoted echo still does not.
				// A payload starting with a backslash is
				// not that shape: \"curl is a command name
				// with a literal quote in it, the parse
				// already read it correctly, and decoding
				// it would invent a request that never
				// runs.
				if inner, quoted := decodedShellWordText(payload); quoted && !strings.HasPrefix(payload, `\`) {
					if subHosts, mut, subSkipped, ok, incomplete, _, _, innerLiveHTTP := classifyShellCommandWithBudget(inner, payloadDepth, budget); ok {
						classified = true
						if mut || incomplete {
							mutating = true
						}
						hosts = append(hosts, subHosts...)
						if subSkipped {
							if !innerLiveHTTP {
								excluded = true
							}
						} else {
							extractHostsFromText(inner, func(h string) {
								hosts = append(hosts, h)
							})
						}
					} else if textMatchesMutatingHTTP(inner) && firstWordRunsHTTP(inner) {
						// The decoded text does not parse, as
						// with an unclosed quote. The text
						// patterns are only a fallback for a
						// command that could send a request:
						// printed text whose first word is
						// echo or the like stays a read,
						// however request-like the rest reads.
						mutating = true
						extractHostsFromText(inner, func(h string) {
							hosts = append(hosts, h)
						})
					} else if textMatchesMutatingHTTP(inner) {
						// Printed text: the first word does
						// not run an HTTP client, so the
						// request-like rest is not sent.
						classified = true
					} else if strings.TrimSpace(inner) != "" {
						unclassified = true
					}
				} else {
					classified = true
				}
				continue
			}
			if textMatchesMutatingHTTP(payload) && !firstWordRunsHTTP(payload) {
				// Printed text, as above: not a request.
				classified = true
			} else {
				if strings.TrimSpace(payload) != "" {
					unclassified = true
				}
				if textMatchesMutatingHTTP(payload) {
					textMutating = true
					extractHostsFromText(payload, func(h string) {
						textHosts = append(textHosts, h)
					})
				}
			}
		}
		if unclassified && !classified {
			// No reading classified, so a nonempty payload is
			// a possible mutation, and the destinations its
			// text names are the ones to baseline. A reading
			// that did classify keeps its verdict over such
			// a fragment instead.
			mutating = true
			hosts = append(hosts, textHosts...)
		} else if textMutating && mutating {
			hosts = append(hosts, textHosts...)
		}
		return hosts, mutating, excluded
	}
	if !httpClientProgs[p] && p != "post" && p != "put" && p != "delete" {
		return nil, false, false
	}
	child := r.text
	if child == "" {
		// Render the reading argv, not the bare word values:
		// joining values would spell a quoted literal ('$ITEM',
		// '{q==1,body=1}') as live syntax again and classify a
		// read-only child as a possible mutation, while a word
		// carrying a live expansion renders with its unknown
		// remainder marked.
		child = renderReadingText(p, rest)
	}
	skipped := false
	liveHTTP := false
	if subHosts, mut, subSkipped, ok, incomplete, _, _, subLiveHTTP := classifyShellCommandWithBudget(child, 1, budget); ok {
		mutating = mut || incomplete
		skipped = subSkipped
		liveHTTP = subLiveHTTP
		hosts = append(hosts, subHosts...)
	} else if textMatchesMutatingHTTP(child) {
		mutating = true
	}
	// An attached body value with a space or an expansion is quoted
	// or prefixed in the rendered child text, where the text
	// patterns cannot see the option; the reading argv spells it.
	if argvBodyOptionMutating(p, rest) {
		mutating = true
	}
	// The child text carries only the retained prefix of a
	// truncated brace expansion, so it cannot show a body flag or
	// body item in the remainder; the reading argv marks it.
	if braceTruncatedMutating(p, rest) {
		mutating = true
	}
	// The child text names the destination of a read-only request
	// as well as a mutating one, and a decoded child (send-keys
	// hexadecimal bytes) names it nowhere else, so its hosts are
	// kept either way. A skipped invocation (an offline preview)
	// keeps the filtered list above instead, unless it mutates.
	if mutating || !skipped {
		extractHostsFromText(child, func(h string) {
			hosts = append(hosts, h)
		})
	}
	return hosts, mutating, skipped && !mutating && !liveHTTP
}

// firstWordRunsHTTP reports whether the first word of a command line
// is a program that can send a request itself or run a command that
// does: an HTTP client, a shell, a script interpreter, a wrapper, or
// a launcher. Printed text fails this test at its first word.
func firstWordRunsHTTP(text string) bool {
	fields := wrapperWords(strings.TrimSpace(text))
	decoded := ""
	for i := 0; i < len(fields); {
		var next int
		decoded, _, _, _, next = shellWordAt(fields, i)
		if !hasAssignPrefix(decoded) || next >= len(fields) {
			break
		}
		i = next
	}
	if decoded == "" {
		return false
	}
	prog := canonicalWrapperProg(strings.ToLower(wrapperProgramBase(decoded)))
	if httpClientProgs[prog] || isShellWrapper(prog) || isScriptInterpreter(prog) {
		return true
	}
	if _, ok := wrapperSpecs[prog]; ok {
		return true
	}
	switch prog {
	case "find", "parallel", "tmux", "bwrap", "su", "runuser", "script",
		"sg", "watch", "ssh", "gdb", "make", "adb", "xargs":
		return true
	}
	return false
}

// openQuote returns the quote character a word leaves open, or 0 when every
// quote in it is closed. The launcher readings use it to regroup a quoted
// tmux payload the word splitter spread over several words.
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

// decodedShellWordText returns a payload whose first shell word still
// carries quote syntax read as a command line: the complete word decoded,
// quoted and unquoted fragments together, then whatever follows it, which
// is how a referenced positional argument arrives after the closing
// quote. It is false when decoding the first word changes nothing, so a
// payload the parse already read is never reinterpreted.
func decodedShellWordText(payload string) (string, bool) {
	fields := wrapperWords(strings.TrimSpace(payload))
	if len(fields) == 0 {
		return "", false
	}
	decoded, _, _, _, next := shellWordAt(fields, 0)
	raw := make([]string, 0, next)
	for _, f := range fields[:next] {
		raw = append(raw, f.Value)
	}
	if decoded == strings.Join(raw, " ") {
		return "", false
	}
	rest := make([]string, 0, len(fields)-next)
	for _, f := range fields[next:] {
		rest = append(rest, f.Value)
	}
	if len(rest) == 0 {
		return decoded, true
	}
	return decoded + " " + strings.Join(rest, " "), true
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
			if isShellWrapper(prog) && shellOptionLetters(v[2:]) {
				// For a shell, option letters after c are options,
				// not the payload: sh -ce runs the next word. A
				// glued payload, as a find child arrives in
				// bash -c'curl ...', is not option letters and
				// stays attached below.
				return []string{inlinePayload(prog, "", words[i+1:])}
			}
			return []string{inlinePayload(prog, v[2:], words[i+1:])}
		}
	}
	return nil
}

// shellOptionLetters reports whether text is only shell short-option
// letters, the bundle a shell reads after -c in sh -ce. The letters
// that take a value of their own, o and O, are left out: a bundle
// carrying one is not read as plain options here.
func shellOptionLetters(text string) bool {
	return text != "" && strings.IndexFunc(text, func(r rune) bool {
		return !strings.ContainsRune("abcefhilmnprstuvxBCEHPT", r)
	}) < 0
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
	// that opens a quote keeps taking words until the quote closes. The
	// quote state is tracked as words arrive and the program is built
	// once, so a long unclosed quote stays linear.
	var quotes quoteScanner
	quotes.scan(text)
	if quotes.open != 0 && len(rest) > 0 {
		var joined strings.Builder
		joined.WriteString(text)
		for len(rest) > 0 && quotes.open != 0 {
			joined.WriteByte(' ')
			joined.WriteString(rest[0].Value)
			quotes.scan(rest[0].Value)
			rest = rest[1:]
		}
		text = joined.String()
	}
	return shellPayloadWithArgs(text, rest)
}

// quoteScanner tracks the quote a shell text leaves open as it is fed
// in fragments, the state the payload joins above and in
// joinQuotedPayloadFragments need to know where a quoted command
// line ends. It follows shell quoting: a backslash escapes the next
// character everywhere except inside single quotes, where it is
// literal, and inside an ANSI-C $'...' word, where it escapes
// again. An escaped quote therefore neither opens nor closes a
// quote, and a quote of the other kind inside one is plain text.
type quoteScanner struct {
	open  byte // the quote character left open, or 0 when none is
	ansiC bool // the open single quote is an ANSI-C $'...' word
}

func (s *quoteScanner) scan(text string) {
	for i := 0; i < len(text); i++ {
		c := text[i]
		switch {
		case s.open == '\'' && !s.ansiC:
			if c == '\'' {
				s.open = 0
			}
		case c == '\\':
			i++ // the escaped character is plain text
		case s.open != 0:
			if c == s.open {
				s.open, s.ansiC = 0, false
			}
		case c == '\'' || c == '"':
			s.open = c
		case c == '$' && i+1 < len(text) && (text[i+1] == '\'' || text[i+1] == '"'):
			s.open, s.ansiC = text[i+1], text[i+1] == '\''
			i++
		}
	}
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
