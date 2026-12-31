package intercept

import (
	"path"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// configFileOrAbbreviatedOptionMutating reports whether a curl or wget
// invocation sends a mutating request through a channel the literal flag
// patterns in stateful_guard.go do not spell out:
//
//   - a config file: curl -K/--config and wget --config name a file whose
//     contents the static guard cannot see, and that file can carry the
//     method and the body (curl request = "POST" with data, wgetrc
//     post_data), so any config option fails closed. wget -e/--execute sets
//     one wgetrc command inline; that value is visible, so only an
//     assignment that sends a body or a mutating method counts, and a
//     read-only one (wget -e robots=off) stays read-only.
//   - an unambiguous abbreviation of a long option: curl accepts --conf,
//     --jso and --upload, wget accepts --conf, --post-d and --meth=POST.
//     Ambiguous prefixes (--con, --j, --dat, --for, --req) are rejected by
//     the client and send nothing, so they are not counted.
//   - a curl --expand- form of a body, method or config option
//     (--expand-data, --expand-json, --expand-upload-file,
//     --expand-request, --expand-config), which sends the same request as
//     the plain option with variable expansion in its value.
//
// The arguments are read as parsed words, not command text, so a quoted
// header value that merely contains "--config" and an option after -- do
// not count, and --config on a program that is not curl or wget is never
// seen here. A value that needs runtime expansion (curl -K "$CFG",
// wget --meth="$M") still shows the option was given, so it fails closed.
// The default ~/.curlrc and ~/.wgetrc are read without any option at all;
// that residual is not visible to a static guard and is not closed here.
//
// prog is already lower-cased and reduced to the program name.
func configFileOrAbbreviatedOptionMutating(prog string, rest []callWord) bool {
	switch prog {
	case "curl", "curlie":
		return curlConfigOrAbbreviatedOptionMutating(rest)
	case "wget", "wget2":
		return wgetConfigOrAbbreviatedOptionMutating(rest)
	}
	return false
}

// abbreviatedOption reports whether name is an accepted abbreviation of the
// long option full: a prefix of it at least min characters long, where min
// is the shortest prefix the client accepts as unambiguous.
func abbreviatedOption(name, full string, min int) bool {
	return len(name) >= min && len(name) <= len(full) && strings.HasPrefix(full, name)
}

// optionValue returns the value of a long option: the part after "=" when
// present, otherwise the next word. known is false when the value needs
// runtime expansion or is missing, so the caller can fail closed: an
// attached value in a non-literal word (--meth=P"$M") is only the literal
// prefix, and the shell supplies the rest. consumed reports whether the
// next word was taken as the value. A non-literal word with no "=" in its
// literal prefix (--execute"$COMMAND", -e"$COMMAND") carries the value in
// the expansion itself, so the value is unknown and the next word is not
// consumed: it is still an option of its own.
func optionValue(rest []callWord, i int, val string, hasVal bool) (value string, known, consumed bool) {
	if hasVal {
		return val, val != "" && rest[i].Literal, false
	}
	if !rest[i].Literal {
		return "", false, false
	}
	if i+1 >= len(rest) {
		return "", false, false
	}
	if rest[i+1].Literal {
		return rest[i+1].Value, true, true
	}
	return "", false, true
}

// methodValueMutating decides an explicit method option value. An unknown
// value fails closed, because the client sends whatever it expands to. A
// curl variable expression (--expand-request '{{m}}') is unknown for the
// same reason: curl substitutes the variable before sending.
func methodValueMutating(value string, known bool) bool {
	if !known || strings.Contains(value, "{{") {
		return true
	}
	return isMutatingHTTPMethod(strings.Trim(value, `"'`))
}

// longOptionTakesValue reports whether a long option consumes the next word
// as its value. Exact names come from the option tables in
// target_command.go; an abbreviation consumes a value only when every
// option it could abbreviate takes one, since an ambiguous abbreviation is
// rejected by the client and consumes nothing. Consuming values by arity
// keeps a value that merely looks like an option (curl -o -K writes a file
// named -K, curl -o -- -K cfg still reads the config) from being read as
// one. curl --expand- forms take the same value as the plain option, and
// --variable and wget --config are value options the tables do not list.
func longOptionTakesValue(opts commandOptionSet, name string) bool {
	// A word can carry a long --expand-expand- chain, and hashing
	// each successively shorter name in the option tables would be
	// quadratic in its length. Strip the prefixes in a loop and only
	// consult the tables once the name is no longer than the longest
	// table entry, which no exact or abbreviated match can exceed.
	longest := len("variable")
	for _, table := range []map[string]bool{opts.longFlags, opts.longArgs, opts.longData} {
		for full := range table {
			if len(full) > longest {
				longest = len(full)
			}
		}
	}
	for {
		if len(name) <= longest {
			if opts.longArgs[name] || opts.longData[name] || name == "variable" || name == "config" {
				return true
			}
			if opts.longFlags[name] {
				return false
			}
		}
		base, ok := strings.CutPrefix(name, "expand-")
		if !ok {
			break
		}
		if base == "request" {
			return true
		}
		if len(name) <= longest && abbreviatedLongOptionTakesValue(opts, name) {
			return true
		}
		name = base
	}
	return abbreviatedLongOptionTakesValue(opts, name)
}

// abbreviatedLongOptionTakesValue reports whether name abbreviates a
// long option and every option it could abbreviate takes a value.
func abbreviatedLongOptionTakesValue(opts commandOptionSet, name string) bool {
	matched, takesValue := false, true
	for _, table := range []map[string]bool{opts.longFlags, opts.longArgs, opts.longData} {
		for full := range table {
			if strings.HasPrefix(full, name) {
				matched = true
				if table[full] && !opts.longArgs[full] && !opts.longData[full] {
					takesValue = false
				}
			}
		}
	}
	return matched && takesValue
}

// curlNoArgShorts are curl's short options that take no value, the same
// class the clustered -X and body-flag patterns use. A K behind one of
// these is the config option (-sK, -aK); a K behind a value-taking option
// is that option's value (-oK writes the response to a file named K).
const curlNoArgShorts = "012346BGIJLMNORSVZafgijklnpqsv#"

// wordPrefix is the literal text at the start of a word. A parsed word
// rebuilds it from its parts; a word the text fallback made up carries
// the prefix in Value already, with Literal false when an expansion
// follows it. A decoded rendered word keeps Literal set with the
// expansion spelled out in Value, so it carries the fixed prefix
// before that expansion separately: --user-agent"$UA" in a rendered
// child reads as the --user-agent option it is, not as an option
// named user-agent$UA.
func wordPrefix(w callWord) string {
	if w.Literal {
		if w.expands && w.prefix != "" {
			return w.prefix
		}
		return w.Value
	}
	if prefix := literalWordPrefix(w); prefix != "" {
		return prefix
	}
	return w.Value
}

// attachedExpansionMayBeEmpty reports whether the expansion attached to
// an option word can expand to nothing, so the option word is really
// the bare option and the next word is its value: with OUT empty,
// curl -o"$OUT" -- -K cfg consumes -- as the output filename and -K is
// an option again, while a nonempty OUT makes -- end the options. A
// literal suffix after the expansion (-o"$OUT"x) keeps the attached
// value nonempty either way. A text-fallback word carries only its
// prefix, so its expansion is assumed to be able to be empty.
func attachedExpansionMayBeEmpty(w callWord) bool {
	if w.Literal {
		// A decoded rendered word recorded the state when its
		// quotes came off; a plain literal has no expansion.
		return w.expands && w.attachedEmpty
	}
	if w.word == nil {
		return true
	}
	return partsAttachedMayBeEmpty(w.word.Parts)
}

// partsAttachedMayBeEmpty is attachedExpansionMayBeEmpty over parsed
// word parts, for the decoders that record the state on the word
// they produce instead of keeping the syntax tree.
func partsAttachedMayBeEmpty(parts []syntax.WordPart) bool {
	seenExpansion := false
	suffix := false
	var walk func(parts []syntax.WordPart)
	walk = func(parts []syntax.WordPart) {
		for _, part := range parts {
			switch p := part.(type) {
			case *syntax.Lit:
				if seenExpansion && p.Value != "" {
					suffix = true
				}
			case *syntax.SglQuoted:
				if seenExpansion && p.Value != "" {
					suffix = true
				}
			case *syntax.DblQuoted:
				walk(p.Parts)
			default:
				seenExpansion = true
			}
		}
	}
	walk(parts)
	return !suffix
}

// valueOptionNext returns the word positions a value-taking option at
// position i can continue from. A literal option with no attached
// value consumes the next word, even when that word looks like an
// option or is --. An option with an attached expansion continues
// both ways when the expansion can be empty, because the shell then
// supplies no attached value and the next word is consumed instead;
// each ambiguous option branches on its own, so mixed arities (only
// the second of two expansions empty) are covered too. The scanners
// below walk these positions as a worklist, visiting each position
// once, so the branching stays linear in the number of words.
func valueOptionNext(rest []callWord, i int) []int {
	w := rest[i]
	switch {
	case w.Literal && !w.expands:
		return []int{i + 2}
	case attachedExpansionMayBeEmpty(w):
		return []int{i + 1, i + 2}
	default:
		return []int{i + 1}
	}
}

func curlConfigOrAbbreviatedOptionMutating(rest []callWord) bool {
	visited := make(map[int]bool)
	stack := []int{0}
	for len(stack) > 0 {
		i := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if i >= len(rest) || visited[i] {
			continue
		}
		visited[i] = true
		mutating, next := curlOptionStep(rest, i)
		if mutating {
			return true
		}
		stack = append(stack, next...)
	}
	return false
}

// curlOptionStep decides the word at position i in a curl argument list:
// whether it is itself a mutating option, and the positions the scan
// continues from when it is not. Like wgetOptionStep, the continuations
// only move forward, so the text fallback can share one backward pass
// over the steps for every curl word in a segment.
func curlOptionStep(rest []callWord, i int) (bool, []int) {
	w := rest[i]
	// The literal prefix still shows the option that was given:
	// -K"$CFG", --config="$CFG" and --jso "$JSON" all reach here
	// with the option in the prefix or as a literal word.
	tok := wordPrefix(w)
	if w.Literal && tok == "--" {
		return false, nil
	}
	next := []int{i + 1}
	if strings.HasPrefix(tok, "--") {
		name, val, hasVal := strings.Cut(tok[2:], "=")
		consumed := false
		switch {
		case abbreviatedOption(name, "config", 4),
			abbreviatedOption(name, "json", 2),
			abbreviatedOption(name, "upload-file", 2):
			return true, nil
		case abbreviatedOption(name, "request", 3):
			// A method value that only exists at run time
			// (--request $METHOD) is unknown, not read-only,
			// exactly as --expand-request and wget --method
			// already treat it.
			value, known, took := optionValue(rest, i, val, hasVal)
			if methodValueMutating(value, known) {
				return true, nil
			}
			consumed = took
		case strings.HasPrefix(name, "expand-"):
			switch strings.TrimPrefix(name, "expand-") {
			case "config", "json", "upload-file",
				"data", "data-ascii", "data-binary", "data-raw", "data-urlencode",
				"form", "form-string":
				return true, nil
			case "request":
				value, known, took := optionValue(rest, i, val, hasVal)
				if methodValueMutating(value, known) {
					return true, nil
				}
				consumed = took
			}
		}
		switch {
		case consumed:
			next = []int{i + 2}
		case !hasVal && longOptionTakesValue(curlOptions, name):
			next = valueOptionNext(rest, i)
		}
	} else if strings.HasPrefix(tok, "-") && len(tok) >= 2 {
		for j := 1; j < len(tok); j++ {
			if tok[j] == 'K' {
				return true, nil
			}
			if tok[j] == 'X' {
				// -X takes the method attached (-XPOST,
				// -X$METHOD, -XP"$M") or as the next word
				// (-X $METHOD). An attached expansion in a
				// non-literal word (-X"$METHOD") is unknown
				// either way: nonempty it is the method
				// itself, empty the next word is.
				if j+1 < len(tok) {
					if methodValueMutating(tok[j+1:], w.Literal) {
						return true, nil
					}
				} else if !w.Literal {
					return true, nil
				} else {
					value, known, consumed := optionValue(rest, i, "", false)
					if methodValueMutating(value, known) {
						return true, nil
					}
					if consumed {
						next = []int{i + 2}
					}
				}
				break
			}
			if curlOptions.shortArgs[tok[j]] || curlOptions.shortData[tok[j]] {
				// A value-taking option ends the bundle.
				// With no attached value it consumes the
				// next word; an attached expansion
				// (-o"$OUT") is the value when it is
				// nonempty and consumes the next word
				// when it is empty, so both continue.
				if j == len(tok)-1 {
					next = valueOptionNext(rest, i)
				}
				break
			}
			if strings.IndexByte(curlNoArgShorts, tok[j]) < 0 {
				break
			}
		}
	}
	return false, next
}

// The wget short options that take no value and can precede -e in a bundle
// (-qe, -de, -xe) are wgetOptions.shortFlags in target_command.go. A
// value-taking option ends the bundle: in -Oe the e is the output file
// name.

func wgetConfigOrAbbreviatedOptionMutating(rest []callWord) bool {
	visited := make(map[int]bool)
	stack := []int{0}
	for len(stack) > 0 {
		i := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if i >= len(rest) || visited[i] {
			continue
		}
		visited[i] = true
		mutating, next := wgetOptionStep(rest, i)
		if mutating {
			return true
		}
		stack = append(stack, next...)
	}
	return false
}

// wgetOptionStep decides the word at position i in a wget argument list:
// whether it is itself a mutating option, and the positions the scan
// continues from when it is not. The continuations only move forward
// (i+1, or i+2 past a consumed value), so a caller with several
// candidate starting positions in one word list can share one backward
// pass over the steps instead of rescanning the suffix from each start.
func wgetOptionStep(rest []callWord, i int) (bool, []int) {
	w := rest[i]
	tok := wordPrefix(w)
	if w.Literal && tok == "--" {
		return false, nil
	}
	next := []int{i + 1}
	if strings.HasPrefix(tok, "--") {
		name, val, hasVal := strings.Cut(tok[2:], "=")
		consumed := false
		switch {
		case abbreviatedOption(name, "config", 4),
			abbreviatedOption(name, "post-data", 6),
			abbreviatedOption(name, "post-file", 6),
			abbreviatedOption(name, "body-data", 6),
			abbreviatedOption(name, "body-file", 6):
			return true, nil
		case abbreviatedOption(name, "method", 2):
			value, known, took := optionValue(rest, i, val, hasVal)
			if methodValueMutating(value, known) {
				return true, nil
			}
			consumed = took
		case abbreviatedOption(name, "execute", 3):
			value, known, took := optionValue(rest, i, val, hasVal)
			if wgetrcCommandMutating(value, known) {
				return true, nil
			}
			consumed = took
		}
		switch {
		case consumed:
			next = []int{i + 2}
		case !hasVal && longOptionTakesValue(wgetOptions, name):
			next = valueOptionNext(rest, i)
		}
	} else if strings.HasPrefix(tok, "-") && len(tok) >= 2 {
		for j := 1; j < len(tok); j++ {
			if tok[j] == 'e' {
				if j+1 < len(tok) {
					// An attached value in a non-literal
					// word (-e"method = P$M") is only
					// the prefix.
					if wgetrcCommandMutating(tok[j+1:], w.Literal) {
						return true, nil
					}
				} else {
					// -e"$COMMAND" attaches an
					// expansion, so the command is
					// unknown either way: nonempty
					// it is the command itself, empty
					// the next word is.
					if !w.Literal {
						return true, nil
					}
					value, known, consumed := optionValue(rest, i, "", false)
					if wgetrcCommandMutating(value, known) {
						return true, nil
					}
					if consumed {
						next = []int{i + 2}
					}
				}
				break
			}
			if wgetOptions.shortArgs[tok[j]] {
				// As with curl, an attached expansion
				// (-O"$OUT") is the value when nonempty
				// and consumes the next word when empty.
				if j == len(tok)-1 {
					next = valueOptionNext(rest, i)
				}
				break
			}
			if !wgetOptions.shortFlags[tok[j]] {
				break
			}
		}
	}
	return false, next
}

// wgetrcCommandMutating decides one wget -e/--execute command. The commands
// that send a body or set the method mutate; anything else (robots=off,
// method = GET) does not. An unknown command fails closed.
func wgetrcCommandMutating(command string, known bool) bool {
	if !known {
		return true
	}
	key, value, _ := strings.Cut(strings.TrimSpace(command), "=")
	// wgetrc parsing removes hyphens and underscores from command names
	// before lookup, so postdata, post-data and post_data are one command.
	key = strings.NewReplacer("-", "", "_", "").Replace(strings.ToLower(strings.TrimSpace(key)))
	value = strings.Trim(strings.TrimSpace(value), `"'`)
	switch key {
	case "postdata", "postfile", "bodydata", "bodyfile":
		return true
	case "method":
		return methodValueMutating(value, value != "")
	}
	return false
}

// The text form is for the unparseable-command and script-payload
// fallbacks, where no parsed argv exists and the guard fails closed on
// the command text. It tokenizes the text and runs the argv scanners
// over the words after each curl or wget word, instead of matching
// option spellings in raw text. A regex cannot tell an option from
// option-like data: curl -H "X-Note: -X $METHOD" and
// wget --header="X-Note: -qe Post_Data=x" are read-only, a consumed
// filename (curl -o -X, wget -O -qe post_data=x) and an operand after
// -- are not options, and an expanded option value (curl -XP"$M",
// curl --request=$1, wget -e"$COMMAND") is unknown and fails closed,
// exactly as in the argv path. Tokenizing gives all of that, plus the
// bundled short options behind no-value flags and the wgetrc key
// normalization, from the same scanners the parsed path uses, so the
// two paths cannot drift apart on which spellings count.
//
// Every curl or wget word in a command segment is a candidate start,
// but the segment is built and scanned once per program: the option
// step continuations only move forward, so one backward pass decides,
// for each position, whether a mutating option is reachable from it
// under the same option-value rules the argv scanner applies. Copying
// and rescanning the suffix after each program word would be
// quadratic on script text such as print("wget wget ...").
//
// Assignment values are read as command text of their own only to a
// small depth (maxAssignmentNesting). A token such as a=a=...=wget
// would otherwise retokenize a suffix one name= shorter at each
// level, quadratic in the token length; past the bound the text
// fails closed. Ordinary assignments (CMD='wget -e robots=off URL')
// sit far inside it.
const maxAssignmentNesting = 8

func configFileTextMutating(text string) bool {
	return configTextMutatingDepth(text, 0)
}

// isURLShapedOperand reports whether a word is a URL rather than a
// program path: it carries a scheme (https://target.lab.local/curl)
// or a protocol-relative host (//target.lab.local/curl), so its last
// path element names the resource, not a client. A double slash
// alone does not make a URL: //usr/bin/curl is an executable path
// whose first element is a directory, not a host, so it stays a
// candidate unless a client earlier in the segment already takes
// it as a download target (wget //usr/bin/curl -X $DIR). Executable
// paths such as /usr/bin/curl, ./curl and bin/curl carry neither.
func isURLShapedOperand(name string, seenClient bool) bool {
	if strings.Contains(name, "://") {
		return true
	}
	if !strings.HasPrefix(name, "//") {
		return false
	}
	if seenClient {
		return true
	}
	host := name[2:]
	if i := strings.IndexByte(host, '/'); i >= 0 {
		host = host[:i]
	}
	return strings.Contains(host, ".")
}

func configTextMutatingDepth(text string, depth int) bool {
	if depth > maxAssignmentNesting {
		return true
	}
	tokens := tokenizeCommandText(text)
	for start := 0; start < len(tokens); {
		if tokens[start].sep {
			start++
			continue
		}
		end := start
		for end < len(tokens) && !tokens[end].sep {
			end++
		}
		segment := tokens[start:end]
		start = end
		words := make([]callWord, len(segment))
		var curlCandidates, wgetCandidates []int
		seenClient := false
		for i, tok := range segment {
			words[i] = tok.word
			// A command held in an assignment (CMD='wget -e ...')
			// is one quoted value token; read its right-hand side
			// as command text of its own.
			if rhs, ok := assignmentTextValue(tok.full); ok &&
				(strings.Contains(rhs, "wget") || strings.Contains(rhs, "curl")) &&
				configTextMutatingDepth(rhs, depth+1) {
				return true
			}
			// A program word that starts with a substitution
			// (`wget ...`) has an empty literal prefix; its full
			// token text still names the program.
			name := tok.word.Value
			if name == "" {
				name = tok.full
			}
			if isURLShapedOperand(name, seenClient) {
				// A URL operand that ends in /curl or /wget
				// (wget https://target.lab.local/curl -X $DIR)
				// is a download target, not a client command:
				// scanning it as one reads the real client's
				// options as its method. An executable path
				// (/usr/bin/curl, //usr/bin/curl) has no scheme
				// or host and still counts.
				continue
			}
			switch strings.TrimSuffix(path.Base(strings.TrimRight(name, ",:")), ".exe") {
			case "curl", "curlie":
				curlCandidates = append(curlCandidates, i)
				seenClient = true
			case "wget", "wget2":
				wgetCandidates = append(wgetCandidates, i)
				seenClient = true
			}
		}
		var curlScan, wgetScan segmentOptionScan
		if len(curlCandidates) > 0 {
			curlScan = scanSegmentOptions(words, curlOptionStep)
		}
		if len(wgetCandidates) > 0 {
			wgetScan = scanSegmentOptions(words, wgetOptionStep)
		}
		// A program word consumed as the other client's option
		// value is a file name, not a command: in wget -O curl
		// -X "$DIR" URL the curl word is the output file, and
		// scanning it as a curl invocation reads -X "$DIR" as an
		// unknown method. Exclude only a candidate the preceding
		// scan jumps over without reaching it as an option
		// position, so a curl behind a wrapper option
		// (xargs -I{} curl -X $M), which no wget scan consumes,
		// still counts.
		var consumedByWget, consumedByCurl map[int]bool
		if len(curlCandidates) > 0 && len(wgetCandidates) > 0 {
			consumedByWget = consumedCandidateIndexes(words, wgetCandidates, wgetScan)
			consumedByCurl = consumedCandidateIndexes(words, curlCandidates, curlScan)
		}
		if segmentTextMutating(words, curlCandidates, consumedByWget, curlScan) ||
			segmentTextMutating(words, wgetCandidates, consumedByCurl, wgetScan) {
			return true
		}
	}
	return false
}

// segmentOptionScan is one program's option-step graph over a
// segment's words: steps[i] holds the positions the scan continues
// from after word i, and mutatingFrom[i] reports whether the scan
// starting at word i reaches a mutating option.
type segmentOptionScan struct {
	steps        [][2]int
	mutatingFrom []bool
}

func scanSegmentOptions(words []callWord, step func([]callWord, int) (bool, []int)) segmentOptionScan {
	// The two extra slots cover a continuation past the last word
	// (a value option at the end consuming a word that is not
	// there).
	scan := segmentOptionScan{
		steps:        make([][2]int, len(words)),
		mutatingFrom: make([]bool, len(words)+2),
	}
	for i := len(words) - 1; i >= 0; i-- {
		scan.steps[i] = [2]int{-1, -1}
		mutating, next := step(words, i)
		if mutating {
			scan.mutatingFrom[i] = true
			continue
		}
		copy(scan.steps[i][:], next)
		for _, n := range next {
			if scan.mutatingFrom[n] {
				scan.mutatingFrom[i] = true
				break
			}
		}
	}
	return scan
}

// consumedCandidateIndexes returns the word indexes a scan starting
// after any of the given candidate program words jumps over as an
// option value without also reaching them as an option position. A
// word the scan can still reach (an expansion that may be empty
// leaves both readings open) is not consumed: it may be a real
// command, so it stays a candidate and fails closed.
func consumedCandidateIndexes(words []callWord, starts []int, scan segmentOptionScan) map[int]bool {
	visited := make([]bool, len(words)+2)
	jumped := make([]bool, len(words))
	stack := make([]int, 0, len(starts))
	for _, start := range starts {
		stack = append(stack, start+1)
	}
	for len(stack) > 0 {
		i := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if i < 0 || i >= len(words) || visited[i] {
			continue
		}
		visited[i] = true
		for _, n := range scan.steps[i] {
			if n < 0 {
				continue
			}
			for k := i + 1; k < n && k < len(words); k++ {
				jumped[k] = true
			}
			stack = append(stack, n)
		}
	}
	consumed := map[int]bool{}
	for i, wasJumped := range jumped {
		if wasJumped && !visited[i] {
			consumed[i] = true
		}
	}
	return consumed
}

// segmentTextMutating reports whether the option scan starting after
// any candidate program word in one command segment reaches a mutating
// option, under the step rules of that program's argv scanner. A
// candidate in consumed was taken as the other client's option value,
// so it is not a command and its scan does not count.
func segmentTextMutating(words []callWord, candidates []int, consumed map[int]bool, scan segmentOptionScan) bool {
	if len(candidates) == 0 {
		return false
	}
	steps := scan.steps
	// A program word after an unconsumed -- is an operand of the
	// first program, not a new command, so it is not a candidate:
	// in wget -- wget --config cfg the --config is an operand
	// too. A -- consumed as an option value (wget -O -- wget
	// --config cfg) ends nothing. Walk the positions the scan
	// from the first candidate can reach as option positions;
	// a later program word is a candidate only when the scan
	// reaches it, which a consumed -- allows and an unconsumed
	// one does not. Adjacency alone decides nothing.
	live := make([]bool, len(words)+2)
	stack := []int{candidates[0] + 1}
	for len(stack) > 0 {
		i := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if i >= len(words) || live[i] {
			continue
		}
		live[i] = true
		for _, n := range steps[i] {
			if n >= 0 {
				stack = append(stack, n)
			}
		}
	}
	for _, i := range candidates {
		if !consumed[i] && (i == candidates[0] || live[i]) && scan.mutatingFrom[i+1] {
			return true
		}
	}
	return false
}

func assignmentTextValue(token string) (string, bool) {
	name, rhs, ok := strings.Cut(token, "=")
	if !ok || name == "" || rhs == "" {
		return "", false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if c != '_' && (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (i == 0 || c < '0' || c > '9') {
			return "", false
		}
	}
	return rhs, true
}

type commandTextToken struct {
	word callWord // Value is the literal prefix, Literal false past an expansion
	full string   // the whole token text, expansions included
	sep  bool     // a command separator: ; & | or a newline
}

type commandTextFrame struct {
	kind  string // ', ", \', \" or `
	value bool   // a quoted option value: spaces stay inside the token
	// globLiteral reports that glob characters inside this frame
	// are literal text. That is wider than value: a quote attached
	// after a value prefix (--request=G"*", -XP'*') or opening the
	// value of the previous option word (-X 'P*') quotes its glob
	// even though it did not open a value frame, while a quote
	// opening a nested command string (os.system("curl -X P*"))
	// leaves the glob inside it unquoted in the inner shell.
	globLiteral bool
}

// isValueOptionWord reports whether a word is an option that takes a
// value, so a quote right after it (attached, or as the next word)
// opens that value rather than a nested command string. The script
// container spellings (-c, --eval and friends) are not value options
// here: sh -c 'wget ...' holds a command, not data.
func isValueOptionWord(word string, attached bool) bool {
	if strings.HasPrefix(word, "--") {
		name, _, hasVal := strings.Cut(word[2:], "=")
		if hasVal {
			return false
		}
		switch name {
		case "eval", "command", "script", "code":
			return false
		}
		return longOptionTakesValue(curlOptions, name) || longOptionTakesValue(wgetOptions, name)
	}
	if len(word) < 2 || word[0] != '-' {
		return false
	}
	last := word[len(word)-1]
	if wgetOptions.shortArgs[last] || last == 'H' {
		return true
	}
	return attached && last != 'c' && (curlOptions.shortArgs[last] || curlOptions.shortData[last])
}

// bracketGlobWordContext reports whether the bracket at text[i] sits
// in a shell word, where it is a glob, rather than delimiting a list
// or array literal in script text. A bracket attached to a word
// (P[O,]ST, -XP[O]ST) or followed directly by word text ([P,]OST,
// --request=[P,]OST) is part of that word, comma in the class or
// not: the shell expands P[O,]ST to POST. Adjacent bracket globs
// are one word the same way: [P,][O,][S,][T,] expands to POST even
// though each comma class standing alone would read as a list
// literal, so a class directly followed by another class, or
// directly following one, is a glob. A bracket after an array
// opener or assignment (run(["curl", ...]), x=[1,2]) delimits the
// elements, and a comma bracket standing alone as an operand
// ([1,2]) is a list literal, not a one-word class. n is the bracket
// length, or 0 when the class ran past the scan bound and its end is
// unknown; an overlong class attached to a word or standing as a
// word still expands, so it counts outside array context.
func bracketGlobWordContext(text string, i, n int) bool {
	if n > 0 && i+n < len(text) {
		if c := text[i+n]; c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' ||
			c >= '0' && c <= '9' || c == '_' || c == '-' {
			return true
		}
	}
	if i == 0 {
		return true
	}
	switch c := text[i-1]; {
	case c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' ||
		c == '_' || c == '-' || c == '.' || c == '/':
		return true
	case c == '(' || c == '[' || c == '{' || c == '=' || c == ':' || c == ',':
		return false
	}
	if n > 0 && i+n < len(text) && text[i+n] == '[' {
		if m, overflow := bracketGlobLen(text[i+n:]); m > 0 || overflow {
			return true
		}
	}
	if i > 0 && text[i-1] == ']' {
		// The class right before this bracket ends where this
		// one starts, so the two are adjacent globs in one
		// word. The nearest opening bracket is that class's
		// start, or a bracket inside it whose own class ends
		// at the same place; either way the word is a glob.
		for k := i - 2; k >= 0 && i-k <= maxBracketGlobScan+2; k-- {
			if text[k] == '[' {
				if m, _ := bracketGlobLen(text[k:]); k+m == i {
					return true
				}
				break
			}
		}
	}
	// Standing as its own word after whitespace or a quote: a class
	// without a comma is a glob (curl -X [PO]), a comma bracket is a
	// list literal ([1,2]), and an overlong class is unknown either
	// way, so it fails closed as a glob.
	return n == 0 || !strings.Contains(text[i:i+n], ",")
}

// tokenizeCommandText splits command text into words the way the
// fallback needs them. A quote that opens an option value
// (--header="X-Note: -qe Post_Data=x", -e 'method = POST') keeps its
// spaces inside one token, so option-like data is never read as an
// option. A quote that opens a nested command string
// (os.system("wget -qe post_data=x ..."), with \" for the next level
// down) still splits on spaces, so the command inside is read. An
// unescaped expansion marks its token non-literal and cuts its Value
// at the expansion, which is how the argv scanner reads -e"$COMMAND"
// and --execute="$COMMAND" as unknown commands; a $ inside a
// single-quoted value is literal text. An unquoted glob (*, ? or a
// bracket pattern such as P[O]ST or P[O,]ST) marks its token non-literal the
// same way, as the parsed path reads it, so -X P* is an unknown
// method here too, while a quoted glob (-X 'P*', --request=G"*")
// stays literal. Brackets that hold a list or array literal
// (["curl", "-X", "POST"]) keep delimiting its elements, so the
// argv array still reads as the command it names. Comment text is
// not a command: a # that begins a word outside quotes and
// substitution frames skips to the newline, which stays a
// separator, so a commented-out curl after a GET is not a
// candidate. An embedded or quoted # is data, and ${#M} is a
// length expansion whose # hides nothing after it.
func tokenizeCommandText(text string) []commandTextToken {
	var tokens []commandTextToken
	var frames []commandTextFrame
	var subst []byte
	pendingSubst := false
	var buf strings.Builder
	has, literal, justClosed := false, true, false
	prefixLen := -1
	prev := ""

	topValue := func() bool {
		return len(frames) > 0 && frames[len(frames)-1].value
	}
	topSingleValue := func() bool {
		if !topValue() {
			return false
		}
		kind := frames[len(frames)-1].kind
		return kind == "'" || kind == `\'`
	}
	topGlobLiteral := func() bool {
		return len(frames) > 0 && frames[len(frames)-1].globLiteral
	}
	emit := func() {
		if !has {
			return
		}
		full := buf.String()
		value := full
		if !literal && prefixLen >= 0 {
			value = full[:prefixLen]
		}
		tokens = append(tokens, commandTextToken{
			word: callWord{Value: value, Literal: literal},
			full: full,
		})
		prev = full
		buf.Reset()
		has, literal, justClosed, prefixLen = false, true, false, -1
	}
	emitSep := func() {
		emit()
		tokens = append(tokens, commandTextToken{sep: true})
		prev = ""
	}
	quote := func(kind string) {
		has = true
		if len(frames) > 0 && frames[len(frames)-1].kind == kind {
			frames = frames[:len(frames)-1]
			justClosed = true
			return
		}
		if topValue() {
			// A quote inside a quoted value is data.
			buf.WriteString(kind[len(kind)-1:])
			justClosed = false
			return
		}
		value := false
		if buf.Len() > 0 {
			b := buf.String()
			value = strings.HasSuffix(b, "=") || isValueOptionWord(b, true)
		} else {
			value = isValueOptionWord(prev, false)
		}
		// A glob inside this quote is literal when the quote is a
		// value frame, when it attaches to text already in the
		// token (--request=G"*", -XP'*', P"*"), or when it opens
		// the value of the previous option word (-X 'P*'), even
		// where that quote is not a value frame. A quote opening
		// a nested command string after a non-option word
		// (os.system("curl -X P*")) quotes nothing in the inner
		// shell, so its glob stays unquoted.
		globLiteral := value || buf.Len() > 0 || isValueOptionWord(prev, true)
		frames = append(frames, commandTextFrame{kind: kind, value: value, globLiteral: globLiteral})
		justClosed = false
	}

	for i := 0; i < len(text); i++ {
		c := text[i]
		switch {
		case c == '\\' && len(frames) > 0 && frames[len(frames)-1].kind == "'" && frames[len(frames)-1].value:
			// Inside a shell single-quoted value a backslash is
			// literal text; the next quote closes the value, so
			// 'X: a\' ends at that quote and an option after it
			// is still an option. Escaped quotes that open a
			// nested command string are not value frames and keep
			// the handling below.
			has, justClosed = true, false
			buf.WriteByte(c)
		case c == '\\' && i+1 < len(text) && (text[i+1] == '\'' || text[i+1] == '"'):
			quote(`\` + string(text[i+1]))
			i++
		case c == '\'' || c == '"':
			quote(string(c))
		case c == '`':
			has = true
			switch {
			case topSingleValue():
				buf.WriteByte(c)
				justClosed = false
			case topValue():
				// A substitution inside a quoted option value is
				// part of that value, spaces included, so the
				// value stays one token and is marked expanded:
				// -H "X-Note: `echo hi` -X $METHOD" is header
				// data, not a method option.
				if literal {
					literal, prefixLen = false, buf.Len()
				}
				buf.WriteByte(c)
				justClosed = false
			case len(frames) > 0 && frames[len(frames)-1].kind == "`":
				frames = frames[:len(frames)-1]
				justClosed = true
			default:
				// A substitution word is expanded even when it
				// starts the token: curl -X `printf POST` has
				// an unknown method, so the first word inside
				// the backticks is a non-literal token.
				if literal {
					literal, prefixLen = false, buf.Len()
				}
				frames = append(frames, commandTextFrame{kind: "`"})
				justClosed = false
			}
		case c == '\\' && i+1 < len(text):
			i++
			if text[i] != '\n' {
				has, justClosed = true, false
				buf.WriteByte(text[i])
			}
		case c == ' ' || c == '\t' || c == '\r':
			if topValue() {
				has = true
				buf.WriteByte(' ')
			} else {
				emit()
			}
		case c == '\n' || c == ';' || c == '&' || c == '|':
			if topValue() {
				has, justClosed = true, false
				buf.WriteByte(c)
			} else {
				emitSep()
			}
		case c == '#' && len(frames) == 0 && len(subst) == 0 && buf.Len() == 0 && !justClosed &&
			(i == 0 || strings.IndexByte(" \t\r\n;&|()", text[i-1]) >= 0):
			// A comment runs to the newline, which the next
			// iteration still reads as a separator. The
			// empty-buffer test alone is not enough: in
			// ${#M} the buffer is empty after the brace, so
			// the substitution frame and the preceding
			// character both have to allow the comment.
			for i+1 < len(text) && text[i+1] != '\n' {
				i++
			}
		case c == '[':
			switch {
			case topValue() || topGlobLiteral():
				has, justClosed = true, false
				buf.WriteByte(c)
			default:
				n, overflow := bracketGlobLen(text[i:])
				switch {
				case overflow && bracketGlobWordContext(text, i, 0):
					// A class that runs past the scan
					// bound may still expand, so the
					// token is non-literal from the
					// bracket on instead of a literal
					// method. Only the bracket is
					// consumed here; the class text
					// stays in the token as it is read.
					has, justClosed = true, false
					if literal {
						literal, prefixLen = false, buf.Len()
					}
					buf.WriteByte(c)
				case n > 0 && bracketGlobWordContext(text, i, n):
					// An unquoted bracket glob expands
					// like * does, so the token is
					// non-literal from the bracket on:
					// curl -X P[O]ST and curl -X P[O,]ST
					// have an unknown method, not the
					// method P. A bracket that delimits
					// a list or array literal
					// (["curl", "-X", "POST"], [1, 2])
					// keeps delimiting its elements.
					has, justClosed = true, false
					if literal {
						literal, prefixLen = false, buf.Len()
					}
					buf.WriteString(text[i : i+n])
					i += n - 1
				default:
					emit()
				}
			}
		case c == '(' || c == ')' || c == ']' || c == '{' || c == '}':
			switch {
			case pendingSubst && (c == '{' || c == '('):
				// The opening bracket of the ${ or $( the
				// previous character started.
				pendingSubst = false
			case (c == '{' || c == '(') && len(subst) > 0:
				subst = append(subst, c)
			case c == '}' && len(subst) > 0 && subst[len(subst)-1] == '{',
				c == ')' && len(subst) > 0 && subst[len(subst)-1] == '(':
				subst = subst[:len(subst)-1]
			}
			if topValue() {
				has, justClosed = true, false
				buf.WriteByte(c)
			} else {
				emit()
			}
		case c == ':':
			// The colon after a quoted JSON key ("command":"wget
			// ...") separates the key from the command; a colon
			// inside a word (a URL, a header name) does not.
			if topValue() || !justClosed {
				has, justClosed = true, false
				buf.WriteByte(c)
			} else {
				emit()
			}
		case c == ',':
			if topValue() || (!justClosed && buf.Len() > 0) {
				has, justClosed = true, false
				buf.WriteByte(c)
			} else {
				emit()
			}
		case c == '$' && i+1 < len(text) && strings.IndexByte("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz_{(@*#?$!0123456789-", text[i+1]) >= 0:
			has, justClosed = true, false
			if !topSingleValue() && literal {
				literal, prefixLen = false, buf.Len()
			}
			if !topSingleValue() && (text[i+1] == '{' || text[i+1] == '(') {
				subst = append(subst, text[i+1])
				pendingSubst = true
			}
			buf.WriteByte(c)
		case c == '*' || c == '?':
			has, justClosed = true, false
			if !topGlobLiteral() && literal {
				literal, prefixLen = false, buf.Len()
			}
			buf.WriteByte(c)
		default:
			has, justClosed = true, false
			buf.WriteByte(c)
		}
	}
	emit()
	return tokens
}
