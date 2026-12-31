package intercept

import (
	"bytes"
	"encoding/json"
	"path"
	"slices"
	"strconv"
	"strings"

	"mvdan.cc/sh/v3/expand"
	"mvdan.cc/sh/v3/syntax"
)

// argvMaxNestedPayloads bounds how deeply nested shell/eval/env -S payloads
// (for example, bash -c "bash -c ...") are re-parsed and walked. A payload
// past this depth counts as a possible match.
const argvMaxNestedPayloads = 3

// argvMaxWrapperCandidates bounds option-disambiguation branching (for example
// repeated ambiguous optional-value flags like xargs -l) so pathological input
// cannot cause exponential work. A wrapper with more candidates than this
// counts as a possible match.
const argvMaxWrapperCandidates = 8

// argvMaxSteps bounds the calls and statements one rule's walk examines. A
// walk that reaches it counts as a possible match.
const argvMaxSteps = 10000

// callWord is one argument word of a *syntax.CallExpr for deny/ask matching.
// Literal is true when the word contains no runtime expansion; Value holds the
// unquoted text. AssignLike is true when the word begins with a literal
// NAME= prefix (for example FOO=1 or FOO=$(id)), so wrappers like env and sudo
// can skip environment assignments without skipping arbitrary opaque tokens.
type callWord struct {
	Value       string
	Literal     bool
	AssignLike  bool
	envExpands  bool // env -S expands a ${NAME} in the word; Value keeps the reference
	runnerShell bool // the word is the sh a runner reading supplied, not a shell in the source
	bounded     bool // the word boundary is already known, as env -S split it, so it is no raw fragment
	rendered    bool // the word is a whitespace fragment of rendered text, quotes still on
	expands     bool // a decoded rendered word holds a live expansion, not quoted text
	splits      bool // an expansion word-splits into extra argv words: an unquoted parameter, command or arithmetic expansion, or a quoted $@ or ${a[@]}
	// braceTruncated marks the synthetic word that stands for the
	// remainder of a brace expansion past the per-word bound: those
	// words exist in the argv but were not enumerated, so a check
	// that reads the retained prefix as the complete argv would
	// authorise words it never saw.
	braceTruncated bool
	// prefix is the fixed text before the first expansion of a
	// decoded word that expands (--user-agent in
	// --user-agent"$UA"), and attachedEmpty reports that the
	// expansion can expand to nothing, leaving the prefix as the
	// whole word. A decoded word keeps Literal set with the
	// expansion spelled out in Value, so without these the option
	// walk reads the whole spelling as the option name and never
	// sees that the next word may be the option value.
	prefix        string
	attachedEmpty bool
	option        string       // the client option whose value the word holds, set by splitHTTPClientWords
	word          *syntax.Word // the parsed word; nil for a word the matcher made up
}

// argvMatch is the result of matching a deny or ask argv rule.
type argvMatch int

const (
	argvNoMatch argvMatch = iota
	// argvPossible: no command matched, but a part of the line that may run
	// the program is only known when it runs: a program word, a shell -c or
	// eval payload, or a script read from a stream, built at run time; a
	// payload nested past argvMaxNestedPayloads; or a walk past its bounds.
	argvPossible
	argvMatched
)

// argvWalk is one rule's walk over a Bash line.
type argvWalk struct {
	rule     []string
	possible bool
	steps    int
	// stdin is what the call being matched reads on standard input when a
	// shell would run it as a script: nil when that is nothing the line shows
	// (no redirect, or a file).
	stdin *argvFeed
	seen  map[argvCallKey]bool
}

// argvCallKey identifies a call already walked: the same words at the same
// depth always give the same result.
type argvCallKey struct {
	first        *callWord
	n, nestDepth int
}

// argvFeed is text a shell may read as its script. literal is false when the
// text is produced at run time (a pipe from another program, a here-document
// with expansions), which counts as a possible match.
type argvFeed struct {
	text    string
	literal bool
}

// step counts one unit of work and reports whether the walk may go on.
func (w *argvWalk) step() bool {
	w.steps++
	if w.steps > argvMaxSteps {
		w.possible = true
		return false
	}
	return true
}

const (
	// maxBracePerWord bounds brace expansions extracted from a single word so
	// high-cardinality products cannot cause unbounded work.
	maxBracePerWord = 16
	// maxBraceExamined bounds the expanded words one brace group is
	// scanned through, implicit empty alternatives included, so
	// discarding those empties cannot enumerate a product of empty
	// groups without limit.
	maxBraceExamined = 64
	// maxRecoverPrefixLines bounds line-prefix fallback parsing on syntax errors.
	maxRecoverPrefixLines = 64
)

// parseBashString parses a Bash command string. When the entire command fails
// to parse (for example due to a trailing unparseable fragment after complete
// commands that Bash still executes), parseErr is true and f holds any
// complete prefix statements recovered before the syntax error so both decoded
// text rules and compound argv rules still inspect them while failing closed on
// the unparseable remainder.
func parseBashString(command string) (f *syntax.File, hasCmd bool, parseErr bool) {
	if strings.TrimSpace(command) == "" {
		return nil, false, false
	}
	f, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(command), "")
	if err == nil {
		return f, true, false
	}
	var stmts []*syntax.Stmt
	p := syntax.NewParser(syntax.Variant(syntax.LangBash))
	_ = p.Stmts(strings.NewReader(command), func(st *syntax.Stmt) bool {
		if st != nil {
			stmts = append(stmts, st)
		}
		return true
	})
	if len(stmts) > 0 {
		file := &syntax.File{Stmts: stmts}
		return file, true, true
	}
	if strings.Contains(command, "\n") {
		lines := strings.Split(command, "\n")
		limit := min(len(lines)-1, maxRecoverPrefixLines)
		for drop := 1; drop <= limit; drop++ {
			prefix := strings.Join(lines[:len(lines)-drop], "\n")
			if strings.TrimSpace(prefix) == "" {
				break
			}
			pf, perr := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(prefix), "")
			if perr == nil && pf != nil && len(pf.Stmts) > 0 {
				return pf, true, true
			}
		}
	}
	return nil, true, true
}

// argvCompoundMatchFile matches the deny/ask prefix rule tokens against every
// command executed within a parsed Bash tool call. It walks every
// *syntax.CallExpr in the AST, strips known wrapper programs, and
// recurses into eval, shell -c, su -c, env -S, flock -c, and parallel
// command-string payloads, trap actions, alias values, and into the literal
// text a shell reads from a here-string, here-document, process substitution,
// pipe or --rcfile, up to argvMaxNestedPayloads deep.
//
// Documented limits, not matched: a script file (bash script.sh, sh < file)
// is not read, and neither is code a program other than a shell runs, such as
// awk 'BEGIN{system("...")}', python3 -c 'os.system("...")', perl -e or
// node -e.
func argvCompoundMatchFile(tokens []string, f *syntax.File) argvMatch {
	if f == nil || len(tokens) == 0 {
		return argvNoMatch
	}
	w := &argvWalk{rule: tokens}
	if bashFileMatchesArgv(w, f, 0) {
		return argvMatched
	}
	if w.possible {
		return argvPossible
	}
	return argvNoMatch
}

// cloneSyntaxWord returns a copy of w whose Word/Lit/BraceExp nodes can be
// mutated by syntax.SplitBraces without altering the cached AST.
func cloneSyntaxWord(w *syntax.Word) *syntax.Word {
	if w == nil {
		return nil
	}
	parts := make([]syntax.WordPart, len(w.Parts))
	for i, part := range w.Parts {
		switch p := part.(type) {
		case *syntax.Lit:
			cp := *p
			parts[i] = &cp
		case *syntax.BraceExp:
			cp := *p
			cp.Elems = make([]*syntax.Word, len(p.Elems))
			for j, elem := range p.Elems {
				cp.Elems[j] = cloneSyntaxWord(elem)
			}
			parts[i] = &cp
		default:
			parts[i] = part
		}
	}
	return &syntax.Word{Parts: parts}
}

// wordHasBraceExp reports whether w contains unquoted Bash brace-expansion
// syntax anywhere across its word parts (including brace pairs split across
// quoted fragments such as {nmap,”} or n{m,""}ap).
func wordHasBraceExp(w *syntax.Word) bool {
	if w == nil || len(w.Parts) == 0 {
		return false
	}
	if syntax.SplitBraces(cloneSyntaxWord(w)) {
		return true
	}
	// Defense-in-depth cross-part scan for unquoted { ... ,|.. ... } spanning
	// separate *syntax.Lit parts around quoted fragments.
	var sepStack []bool
	for _, part := range w.Parts {
		lit, ok := part.(*syntax.Lit)
		if !ok {
			continue
		}
		s := lit.Value
		for i := 0; i < len(s); i++ {
			c := s[i]
			if c == '\\' {
				i++
				continue
			}
			switch c {
			case '{':
				sepStack = append(sepStack, false)
			case ',':
				if len(sepStack) > 0 {
					sepStack[len(sepStack)-1] = true
				}
			case '.':
				if len(sepStack) > 0 && i+1 < len(s) && s[i+1] == '.' {
					sepStack[len(sepStack)-1] = true
					i++
				}
			case '}':
				if len(sepStack) > 0 {
					hasSep := sepStack[len(sepStack)-1]
					sepStack = sepStack[:len(sepStack)-1]
					if hasSep {
						return true
					}
				}
			}
		}
	}
	return false
}

// unescapeBareLitRaw removes bare shell backslash escapes and line
// continuations without rejecting globs or braces.
func unescapeBareLitRaw(s string) string {
	var sb strings.Builder
	sb.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			i++
			if s[i] == '\n' {
				continue
			}
		}
		sb.WriteByte(s[i])
	}
	return sb.String()
}

// renderWordQuoteFree renders a word for deny/ask text rule matching without
// surrounding single/double quotes: literal and quoted-literal parts contribute
// their decoded text, and any remaining runtime expansion ($VAR, $(...)) is
// printed verbatim without outer quotes so negated-quote regex windows never
// stop at a quoted variable argument.
func renderWordQuoteFree(w *syntax.Word, printer *syntax.Printer) string {
	if w == nil || len(w.Parts) == 0 {
		return ""
	}
	var sb strings.Builder
	for _, part := range w.Parts {
		switch p := part.(type) {
		case *syntax.Lit:
			sb.WriteString(unescapeBareLitRaw(p.Value))
		case *syntax.SglQuoted:
			if p.Dollar {
				sb.WriteString(unescapeANSIC(p.Value))
			} else {
				sb.WriteString(p.Value)
			}
		case *syntax.DblQuoted:
			for _, q := range p.Parts {
				if lit, ok := q.(*syntax.Lit); ok {
					sb.WriteString(unescapeDblQuotedLit(lit.Value))
					continue
				}
				_ = printer.Print(&sb, q)
			}
		default:
			_ = printer.Print(&sb, part)
		}
	}
	return sb.String()
}

// expandWordQuoteFree brace-expands w (bounded to maxBracePerWord) and renders
// each expanded word quote-free.
func expandWordQuoteFree(w *syntax.Word, printer *syntax.Printer) (expanded []string, hadBrace bool) {
	words, ok, _ := braceExpandedWords(w)
	if !ok {
		return []string{renderWordQuoteFree(w, printer)}, false
	}
	out := make([]string, 0, len(words))
	for _, word := range words {
		if word.Value != "" {
			out = append(out, word.Value)
		}
	}
	// Every alternative empty means the word itself vanishes or is
	// one empty argument; either way it contributes no text, and
	// rendering the unexpanded group would put brace syntax back
	// into the decoded command.
	return out, true
}

// braceExpandedWords brace-expands w for argv checks, bounded to
// maxBracePerWord words. An implicit empty alternative produces no
// word at all (curl -X {,POST} is curl -X POST, so the empty
// result takes no option value slot) and is discarded, while an
// explicitly quoted empty alternative stays an empty argument.
// Discarding empties still counts toward maxBraceExamined, so a
// product of empty groups cannot enumerate without limit; past
// that bound truncated reports the
// remainder the way it reports words past maxBracePerWord. It
// reports false when w holds no brace group bash would expand,
// and an empty result with ok set when every alternative was an
// implicit empty and the word vanishes. truncated reports that
// the expansion holds more words than the bound retained: the
// prefix is not the complete argv, and a caller that reads it as
// complete would miss a body flag or body item in the remainder.
// Each word carries whether it still holds a live expansion, read
// from its syntax parts so a quoted spelling ('$ITEM', 'P*')
// stays literal text while the unquoted form stays unknown until
// it runs.
func braceExpandedWords(w *syntax.Word) (words []callWord, ok, truncated bool) {
	cw := cloneSyntaxWord(w)
	if !syntax.SplitBraces(cw) {
		return nil, false, false
	}
	printer := syntax.NewPrinter()
	out := make([]callWord, 0, 4)
	examined := 0
	for ew, err := range expand.BracesSeq(nil, cw) {
		if err != nil {
			truncated = true
			break
		}
		examined++
		if examined > maxBraceExamined {
			truncated = true
			break
		}
		value := renderWordQuoteFree(ew, printer)
		if value == "" && !syntaxWordQuoted(ew.Parts) {
			continue
		}
		if len(out) >= maxBracePerWord {
			truncated = true
			break
		}
		expands := syntaxWordExpands(ew.Parts, true)
		word := callWord{
			Value:      value,
			Literal:    true,
			AssignLike: hasAssignPrefix(value),
			expands:    expands,
			splits:     syntaxWordSplits(ew.Parts),
		}
		if expands {
			word.prefix = literalWordPrefix(callWord{word: ew})
			word.attachedEmpty = partsAttachedMayBeEmpty(ew.Parts)
		}
		out = append(out, word)
	}
	return out, true, truncated
}

// syntaxWordQuoted reports whether the parts of one expanded word
// hold a quoted fragment. A quoted empty fragment keeps its word
// in the argv where an implicit empty brace alternative drops
// out of it.
func syntaxWordQuoted(parts []syntax.WordPart) bool {
	for _, part := range parts {
		switch p := part.(type) {
		case *syntax.SglQuoted, *syntax.DblQuoted:
			return true
		case *syntax.BraceExp:
			for _, elem := range p.Elems {
				if syntaxWordQuoted(elem.Parts) {
					return true
				}
			}
		}
	}
	return false
}

// syntaxWordExpands reports whether the parts of one expanded word
// still hold an expansion the shell settles at run time: a parameter
// or command substitution, an unquoted glob, or a leading tilde.
// Quoted and escaped spellings are fixed text. atStart reports that
// the parts begin the word, where a tilde expands; a brace group
// bash left unexpanded passes it to each of its elements, because
// {~,x} tilde-expands the ~ the group produces.
func syntaxWordExpands(parts []syntax.WordPart, atStart bool) bool {
	for i, part := range parts {
		switch p := part.(type) {
		case *syntax.Lit:
			if i == 0 && atStart && strings.HasPrefix(p.Value, "~") {
				return true
			}
			for j := 0; j < len(p.Value); j++ {
				switch p.Value[j] {
				case '\\':
					j++
				case '*', '?', '[':
					return true
				}
			}
		case *syntax.SglQuoted:
			// Fixed text, $'...' included once decoded.
		case *syntax.DblQuoted:
			for _, q := range p.Parts {
				if _, isLit := q.(*syntax.Lit); !isLit {
					return true
				}
			}
		case *syntax.BraceExp:
			for _, elem := range p.Elems {
				if syntaxWordExpands(elem.Parts, atStart && i == 0) {
					return true
				}
			}
		default:
			return true
		}
	}
	return false
}

// syntaxWordSplits reports whether the parts of one word hold an
// expansion that reaches the program as several argv words, so
// only the first keeps any fixed prefix the written word carries:
// an unquoted parameter, command or arithmetic expansion, which
// the shell word-splits, or a quoted $@ or ${a[@]}, which expands
// to one word per positional parameter or array element even
// inside double quotes. A quoted scalar expansion and a quoted
// $* or ${a[*]} stay one word, and a glob or tilde match keeps
// the written prefix, so none of those splits in this sense.
func syntaxWordSplits(parts []syntax.WordPart) bool {
	for _, part := range parts {
		switch p := part.(type) {
		case *syntax.ParamExp, *syntax.CmdSubst, *syntax.ArithmExp:
			return true
		case *syntax.DblQuoted:
			if quotedPartsSplit(p.Parts) {
				return true
			}
		case *syntax.BraceExp:
			for _, elem := range p.Elems {
				if syntaxWordSplits(elem.Parts) {
					return true
				}
			}
		}
	}
	return false
}

// quotedPartsSplit reports whether the parts inside double quotes
// hold a parameter expansion that expands to several words: $@,
// ${a[@]}, the keys ${!a[@]}, the names ${!prefix@} or an
// unresolved indirect reference ${!ref}, which can name a[@] or
// @. A scalar, $*, ${a[*]}, one element and a length stay one
// word.
func quotedPartsSplit(parts []syntax.WordPart) bool {
	for _, part := range parts {
		switch p := part.(type) {
		case *syntax.ParamExp:
			if paramExpSplits(p) {
				return true
			}
		case *syntax.DblQuoted:
			if quotedPartsSplit(p.Parts) {
				return true
			}
		}
	}
	return false
}

// paramExpSplits reports whether one parameter expansion, read
// inside double quotes, expands to several words. Only a default
// or alternate word is returned as its own words, so only those
// operators propagate a multi-word expansion nested in their
// word: ${unset:-$@} and ${x:+$@} split, while a replacement
// pattern or text (${x/$@/foo}, ${x/foo/$@}), an assigned value,
// an error message and a removal pattern are joined into the
// result and stay one word behind a scalar base. An alternate
// word replaces the base value, so ${a[@]:+alt} is one word; a
// default keeps whichever side it returns. Every other operator
// (replacement, slice, case, transform, removal) applies per
// element, so it splits exactly when the base does.
func paramExpSplits(p *syntax.ParamExp) bool {
	if p.Length || p.Width || p.IsSet {
		return false
	}
	if p.Names == syntax.NamesPrefixWords {
		return true
	}
	if p.Names == syntax.NamesPrefix {
		return false
	}
	base := paramExpBaseSplits(p)
	if p.Exp == nil {
		return base
	}
	switch p.Exp.Op {
	case syntax.AlternateUnset, syntax.AlternateUnsetOrNull:
		return p.Exp.Word != nil && quotedPartsSplit(p.Exp.Word.Parts)
	case syntax.DefaultUnset, syntax.DefaultUnsetOrNull:
		return base || (p.Exp.Word != nil && quotedPartsSplit(p.Exp.Word.Parts))
	default:
		return base
	}
}

// paramExpBaseSplits reports whether the parameter an expansion
// reads is itself several words: the positional parameters, every
// array element or key, or an unresolved indirect reference,
// which can name either of those. An indexed indirect reference
// resolves through the name it holds too: with ref='a[@]' or
// ref='@', ${!ref[0]} is several words, so only the joined keys
// ${!a[*]} stay one word there. The other joined forms ($*,
// ${a[*]}), one element and a scalar stay one word.
func paramExpBaseSplits(p *syntax.ParamExp) bool {
	if p.Index != nil {
		index, ok := p.Index.(*syntax.Word)
		if !ok || len(index.Parts) != 1 {
			return p.Excl
		}
		lit, ok := index.Parts[0].(*syntax.Lit)
		if !ok {
			return p.Excl
		}
		if p.Excl {
			return lit.Value != "*"
		}
		return lit.Value == "@"
	}
	if p.Param != nil && p.Param.Value == "@" {
		return true
	}
	return p.Excl
}

const (
	decodedMaxNestedDepth  = 4
	decodedMaxNestedParses = 16
)

// decodedCommandsFromAST renders the commands of f for deny/ask text rules and
// risk scoring. Each word is brace-expanded (bounded) and rendered quote-free.
// Returns up to two forms: the flat Bash-expanded command line (what Bash
// actually passes to execve) and, when brace expansion occurred, a collapsed
// first-branch form so rules expecting flags right after a brace-expanded
// program name also match. Literal nested shell scripts (passed via -c, eval,
// trap actions, or piped/redirected stdin to a shell) are reparsed and appended
// so commands behind negation, conditionals, or redirections stay visible to
// command-position rules.
func decodedCommandsFromAST(f *syntax.File) []string {
	cmds, _ := decodedCommandsFromASTWithTruncated(f)
	return cmds
}

func decodedCommandsFromASTWithTruncated(f *syntax.File) ([]string, bool) {
	if f == nil {
		return nil, false
	}
	printer := syntax.NewPrinter()
	var flatCmds, firstCmds []string
	anyBrace := false
	parses := 0
	truncated := false
	collectDecodedCommands(f, nil, 0, &parses, &truncated, printer, &flatCmds, &firstCmds, &anyBrace)
	if len(flatCmds) == 0 {
		return nil, truncated
	}
	// "; " and not a newline: JSON writes a newline as \n, and its "n" would
	// glue to the next word (no word boundary before "rm" in "\nrm").
	flat := strings.Join(flatCmds, "; ")
	out := []string{flat}
	if anyBrace && len(firstCmds) > 0 {
		first := strings.Join(firstCmds, "; ")
		if first != flat {
			out = append(out, first)
		}
	}
	return out, truncated
}

type decodedNestedPayload struct {
	script    string
	keepStdin bool
}

func collectDecodedCommands(
	f *syntax.File,
	outerStdin *argvFeed,
	depth int,
	parses *int,
	truncated *bool,
	printer *syntax.Printer,
	flatCmds *[]string,
	firstCmds *[]string,
	anyBrace *bool,
) {
	if f == nil {
		return
	}
	piped := map[*syntax.Stmt]*argvFeed{}
	inherited := map[*syntax.Stmt]*argvFeed{}
	callStmt := map[*syntax.CallExpr]*syntax.Stmt{}
	stmtFeed := map[*syntax.Stmt]*argvFeed{}

	syntax.Walk(f, func(n syntax.Node) bool {
		switch n := n.(type) {
		case *syntax.BinaryCmd:
			if n.Op == syntax.Pipe || n.Op == syntax.PipeAll {
				piped[n.Y] = producerFeed(n.X)
			}
			return true
		case *syntax.Stmt:
			feed, own := redirectFeed(n.Redirs)
			if !own {
				feed, own = piped[n]
			}
			if !own {
				var ok bool
				if feed, ok = inherited[n]; !ok {
					feed = outerStdin
				}
			}
			stmtFeed[n] = feed
			if call, ok := n.Cmd.(*syntax.CallExpr); ok {
				callStmt[call] = n
			} else if own && n.Cmd != nil {
				syntax.Walk(n.Cmd, func(m syntax.Node) bool {
					if _, isWord := m.(*syntax.Word); isWord {
						return false
					}
					if s, ok := m.(*syntax.Stmt); ok {
						inherited[s] = feed
					}
					return true
				})
			}
			return true
		case *syntax.CallExpr:
			if len(n.Args) == 0 {
				return true
			}
			flatWords := make([]string, 0, len(n.Args))
			firstWords := make([]string, 0, len(n.Args))
			for _, w := range n.Args {
				expanded, hadBrace := expandWordQuoteFree(w, printer)
				if hadBrace {
					*anyBrace = true
				}
				flatWords = append(flatWords, expanded...)
				if len(expanded) > 0 {
					firstWords = append(firstWords, expanded[0])
				}
			}
			if len(flatWords) > 0 {
				*flatCmds = append(*flatCmds, strings.Join(flatWords, " "))
			}
			if len(firstWords) > 0 {
				*firstCmds = append(*firstCmds, strings.Join(firstWords, " "))
			}
			words := make([]callWord, len(n.Args))
			for i, arg := range n.Args {
				words[i] = callWordOf(arg)
				words[i].word = arg
			}
			var feed *argvFeed
			if st := callStmt[n]; st != nil {
				feed = stmtFeed[st]
			}
			readings, _ := unwrapReadings(words)
			type seenKey struct {
				script    string
				keepStdin bool
			}
			seenPayloads := map[seenKey]bool{}
			for _, r := range readings {
				for _, payload := range decodedNestedShellPayloads(r.prog, r.rest, feed) {
					key := seenKey{script: payload.script, keepStdin: payload.keepStdin}
					if seenPayloads[key] {
						continue
					}
					seenPayloads[key] = true
					if depth >= decodedMaxNestedDepth || *parses >= decodedMaxNestedParses {
						*truncated = true
						continue
					}
					*parses++
					var childStdin *argvFeed
					if payload.keepStdin {
						childStdin = feed
					}
					sub, hasCmd, _ := parseBashString(payload.script)
					if hasCmd && sub != nil {
						collectDecodedCommands(sub, childStdin, depth+1, parses, truncated, printer, flatCmds, firstCmds, anyBrace)
					}
				}
			}
			return true
		}
		return true
	})
}

// decodedNestedShellPayloads returns literal nested shell scripts executed by a
// shell invocation (via -c/--command or via a literal stdin feed when the shell
// reads its script from stdin), by eval, or by a trap action. Non-shell
// consumers (such as HTTP clients reading a request body from stdin) return nil.
func decodedNestedShellPayloads(prog string, args []callWord, stdin *argvFeed) []decodedNestedPayload {
	if prog == "eval" {
		if payload, ok := extractEvalPayload(prog, args); ok {
			return []decodedNestedPayload{{script: payload, keepStdin: true}}
		}
		return nil
	}
	if prog == "trap" {
		if payload, ok := extractTrapActionPayload(args); ok {
			return []decodedNestedPayload{{script: payload, keepStdin: true}}
		}
		return nil
	}
	if !isShellWrapper(prog) {
		return nil
	}
	hasC, hasS := false, false
	i := 0
	for i < len(args) {
		if !args[i].Literal {
			if hasC {
				return nil
			}
			break
		}
		tok := args[i].Value
		if tok == "--" || tok == "-" {
			i++
			break
		}
		if !strings.HasPrefix(tok, "-") && !strings.HasPrefix(tok, "+") {
			break
		}
		if strings.HasPrefix(tok, "--") {
			name := tok[2:]
			if flagName, val, ok := strings.Cut(name, "="); ok {
				if flagName == "command" {
					if strings.TrimSpace(val) != "" {
						return []decodedNestedPayload{{script: val, keepStdin: true}}
					}
					return nil
				}
				if shellLongArg[flagName] {
					i++
					continue
				}
				return nil
			}
			if name == "command" {
				if i+1 < len(args) && args[i+1].Literal && strings.TrimSpace(args[i+1].Value) != "" {
					return []decodedNestedPayload{{script: args[i+1].Value, keepStdin: true}}
				}
				return nil
			}
			if shellLongNoArg[name] {
				i++
				continue
			}
			if shellLongArg[name] {
				if i+1 >= len(args) {
					return nil
				}
				i += 2
				continue
			}
			return nil
		}
		sign := tok[0]
		flags := tok[1:]
		if flags == "" {
			break
		}
		consumedNext := false
		for j := 0; j < len(flags); j++ {
			ch := flags[j]
			switch {
			case ch == 'c' && sign == '-':
				hasC = true
			case ch == 's' && sign == '-':
				hasS = true
			case ch == 'o' || ch == 'O':
				if j+1 < len(flags) {
					j = len(flags)
				} else {
					if i+1 >= len(args) {
						return nil
					}
					consumedNext = true
				}
			case strings.IndexByte(shellShortNoArg, ch) >= 0:
				continue
			default:
				return nil
			}
		}
		if consumedNext {
			i += 2
		} else {
			i++
		}
	}
	switch {
	case hasC:
		if i < len(args) && args[i].Literal && strings.TrimSpace(args[i].Value) != "" {
			return []decodedNestedPayload{{script: args[i].Value, keepStdin: true}}
		}
		return nil
	case hasS || i >= len(args):
		if stdin != nil && stdin.literal && strings.TrimSpace(stdin.text) != "" {
			return []decodedNestedPayload{{script: stdin.text, keepStdin: false}}
		}
		return nil
	default:
		if f := scriptFeed(args[i], stdin); f != nil && f.literal && strings.TrimSpace(f.text) != "" {
			return []decodedNestedPayload{{script: f.text, keepStdin: false}}
		}
		return nil
	}
}

// extractTrapActionPayload extracts the literal shell action from a POSIX/Bash
// `trap [--] <action> <sigspec>...` invocation while ignoring list/print/reset
// forms (`trap`, `trap -l`, `trap -p`, `trap - SIG`, `trap ” SIG`, `trap SIG`,
// `trap 0 2 15`).
func extractTrapActionPayload(args []callWord) (string, bool) {
	i := 0
	for i < len(args) && args[i].Literal {
		tok := args[i].Value
		if tok == "--" {
			i++
			break
		}
		if tok == "-" {
			// Single '-' is the reset action, not an option flag.
			break
		}
		if !strings.HasPrefix(tok, "-") {
			break
		}
		// -l / -p list or print traps without installing an executable action.
		return "", false
	}
	rest := args[i:]
	if len(rest) < 2 || !rest[0].Literal {
		return "", false
	}
	action := strings.TrimSpace(rest[0].Value)
	if action == "" || action == "-" {
		return "", false
	}
	// An all-digit first operand resets the listed signal numbers (`trap 0 2`).
	allDigits := true
	for k := 0; k < len(action); k++ {
		if action[k] < '0' || action[k] > '9' {
			allDigits = false
			break
		}
	}
	if allDigits {
		return "", false
	}
	return action, true
}

// wrapDecodedCommandJSON returns input (a JSON object) with its "command"
// field replaced by cmd, preserving sibling fields and disabling HTML escaping
// so < > & match as written.
func wrapDecodedCommandJSON(input []byte, cmd string) (string, bool) {
	var in map[string]json.RawMessage
	if json.Unmarshal(input, &in) != nil {
		return "", false
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if enc.Encode(cmd) != nil {
		return "", false
	}
	for k := range in {
		if strings.EqualFold(k, "command") {
			delete(in, k)
		}
	}
	cmdJSON := bytes.TrimSpace(buf.Bytes())
	if len(in) == 0 {
		// Common case: {"command":"..."} with no sibling fields.
		var out strings.Builder
		out.Grow(len(cmdJSON) + 13)
		out.WriteString(`{"command":`)
		out.Write(cmdJSON)
		out.WriteByte('}')
		return out.String(), true
	}
	in["command"] = bytes.Clone(cmdJSON)
	buf.Reset()
	if enc.Encode(in) != nil {
		return "", false
	}
	return string(bytes.TrimSpace(buf.Bytes())), true
}

// bashDecodedInputsFromAST returns the decoded JSON command views of f for
// deny/ask text rule evaluation (never used for allow rules), along with
// whether nested shell decoding stopped at its depth or parse limit.
func bashDecodedInputsFromAST(input []byte, f *syntax.File) ([]string, bool) {
	cmds, truncated := decodedCommandsFromASTWithTruncated(f)
	if len(cmds) == 0 {
		return nil, truncated
	}
	out := make([]string, 0, len(cmds))
	for _, cmd := range cmds {
		if wrapped, ok := wrapDecodedCommandJSON(input, cmd); ok && !slices.Contains(out, wrapped) {
			out = append(out, wrapped)
		}
	}
	return out, truncated
}

// bashCommandMatchesArgv parses command and matches every call in it. A
// call's stdin is its own last stdin redirect, else the producer of the pipe
// it reads, else the stdin of the enclosing block or of the call whose payload
// command is. A parse error fails closed (w.possible = true) while still
// matching any complete statements recovered before the syntax error.
func bashCommandMatchesArgv(w *argvWalk, command string, depth int) bool {
	f, hasCmd, parseErr := parseBashString(command)
	if !hasCmd {
		return false
	}
	if parseErr {
		w.possible = true
	}
	if f == nil {
		return false
	}
	return bashFileMatchesArgv(w, f, depth)
}

func bashFileMatchesArgv(w *argvWalk, f *syntax.File, depth int) bool {
	outer := w.stdin
	defer func() { w.stdin = outer }()
	piped := map[*syntax.Stmt]*argvFeed{}
	inherited := map[*syntax.Stmt]*argvFeed{}
	matched := false
	syntax.Walk(f, func(n syntax.Node) bool {
		if matched {
			return false
		}
		switch n := n.(type) {
		case *syntax.BinaryCmd:
			if n.Op == syntax.Pipe || n.Op == syntax.PipeAll {
				piped[n.Y] = producerFeed(n.X)
			}
		case *syntax.Stmt:
			feed, own := redirectFeed(n.Redirs)
			if !own {
				feed, own = piped[n]
			}
			if !own {
				var ok bool
				if feed, ok = inherited[n]; !ok {
					feed = outer
				}
			}
			call, isCall := n.Cmd.(*syntax.CallExpr)
			if !isCall {
				if own && n.Cmd != nil {
					// The statements of a block, subshell or loop read its stdin.
					syntax.Walk(n.Cmd, func(m syntax.Node) bool {
						if _, isWord := m.(*syntax.Word); isWord || !w.step() {
							return false
						}
						if s, ok := m.(*syntax.Stmt); ok {
							inherited[s] = feed
						}
						return true
					})
				}
				return true
			}
			if len(call.Args) == 0 {
				return true
			}
			words := make([]callWord, len(call.Args))
			for i, arg := range call.Args {
				words[i] = callWordOf(arg)
				words[i].word = arg
			}
			w.stdin = feed
			if callMatchesArgv(w, words, depth) {
				matched = true
				return false
			}
		}
		return true
	})
	return matched
}

// nestedMatches parses text as a Bash line one level deeper. Past
// argvMaxNestedPayloads it counts as a possible match.
func nestedMatches(w *argvWalk, text string, depth int) bool {
	if strings.TrimSpace(text) == "" {
		return false
	}
	if depth >= argvMaxNestedPayloads {
		w.possible = true
		return false
	}
	return bashCommandMatchesArgv(w, text, depth+1)
}

// nestedWordMatches is nestedMatches for a payload word: a word built at run
// time counts as a possible match.
func nestedWordMatches(w *argvWalk, payload callWord, depth int) bool {
	if !payload.Literal {
		w.possible = true
		return false
	}
	return nestedMatches(w, payload.Value, depth)
}

// feedMatches matches the script a shell reads from feed.
func feedMatches(w *argvWalk, feed *argvFeed, depth int) bool {
	if feed == nil {
		return false
	}
	if !feed.literal {
		w.possible = true
		return false
	}
	return nestedMatches(w, feed.text, depth)
}

// callMatchesArgv checks a single call's argv against rule, stripping known
// wrappers repeatedly and recursing into nested Bash payloads up to
// argvMaxNestedPayloads deep. A program word built at run time counts as a
// possible match unless its last path component is fixed (see programBase).
func callMatchesArgv(w *argvWalk, argv []callWord, depth int) bool {
	if len(argv) == 0 {
		return false
	}
	key := argvCallKey{first: &argv[0], n: len(argv), nestDepth: depth}
	if w.seen[key] {
		return false
	}
	if w.seen == nil {
		w.seen = map[argvCallKey]bool{}
	}
	w.seen[key] = true
	if !w.step() {
		return false
	}
	if !argv[0].Literal {
		base, ok := programBase(argv[0].word)
		if !ok {
			w.possible = true
			return false
		}
		if strings.ContainsAny(w.rule[0], "/\\") && path.Base(w.rule[0]) == base {
			// A rule naming a full path meets a program of that name in a
			// directory only known at run time.
			w.possible = true
		}
		argv = append([]callWord{{Value: base, Literal: true}}, argv[1:]...)
	}
	if argvMatchesRulePrefix(w, argv) {
		return true
	}
	if argv[0].Value == "" {
		return false
	}
	prog := canonicalWrapperProg(path.Base(argv[0].Value))
	rest := argv[1:]

	switch {
	case prog == "eval":
		payload, opaque := evalPayload(rest)
		if opaque {
			w.possible = true
		}
		return nestedMatches(w, payload, depth)

	case isShellWrapper(prog):
		return shellMatchesArgv(w, rest, depth)

	case prog == "su" || prog == "runuser" || prog == "script":
		return runnerMatchesArgv(w, prog, rest, depth)

	case prog == "sg":
		return sgMatchesArgv(w, rest, depth)

	case prog == "tmux":
		return tmuxMatchesArgv(w, rest, depth)

	case prog == "bwrap":
		return bwrapMatchesArgv(w, rest, depth)

	case prog == "ssh":
		return sshMatchesArgv(w, rest, depth)

	case prog == "gdb":
		return gdbMatchesArgv(w, rest, depth)

	case prog == "make" || prog == "gmake":
		return makeMatchesArgv(w, rest, depth)

	case prog == "source" || prog == ".":
		return len(rest) > 0 && feedMatches(w, scriptFeed(rest[0], w.stdin), depth)

	case prog == "env":
		return envMatchesArgv(w, rest, depth)

	case prog == "find":
		return findExecMatches(w, rest, depth)

	case prog == "flock":
		return flockMatchesArgv(w, rest, depth)

	case prog == "parallel":
		return parallelMatchesArgv(w, rest, depth)

	case prog == "trap":
		return trapMatchesArgv(w, rest, depth)

	case prog == "alias":
		return aliasMatchesArgv(w, rest, depth)
	}

	candidates, truncated := stripOneWrapperCandidates(prog, rest)
	if truncated {
		w.possible = true
	}
	for _, next := range candidates {
		if prog == "xargs" {
			next = xargsReplaced(w, rest[:len(rest)-len(next)], next)
		}
		if len(next) > 0 && len(next) < len(argv) {
			if callMatchesArgv(w, next, depth) {
				return true
			}
			// Without -x/--exec, watch(1) joins its remaining arguments with
			// spaces and runs them via sh -c, so a quoted or compound command
			// (e.g. `watch 'rm -rf /tmp/x'` or `watch echo ok \; rm -rf /`)
			// must also be evaluated as a nested shell command.
			if prog == "watch" && !watchUsesExec(rest[:len(rest)-len(next)]) {
				payload, opaque := evalPayload(next)
				if opaque {
					w.possible = true
				}
				if nestedMatches(w, payload, depth) {
					return true
				}
			}
		}
	}
	return false
}

// programBase returns the last path component of a program word that is not
// literal, when that component is fixed text and nothing before it can split
// the word into several: "$HOME/bin/nmap" and ~/bin/nmap run a program named
// nmap. An unquoted expansion anywhere ($D/nmap may split into other words),
// a glob or brace expansion in the last component (/usr/bin/nm?p, n{m,}ap) or
// an expansion after the last slash ("$X", "${P}map") return false.
func programBase(word *syntax.Word) (string, bool) {
	if word == nil || wordHasBraceExp(word) {
		return "", false
	}
	base, known := "", true
	text := func(s string) {
		if i := strings.LastIndexByte(s, '/'); i >= 0 {
			base, known, s = "", true, s[i+1:]
		}
		base += s
	}
	for _, part := range word.Parts {
		switch p := part.(type) {
		case *syntax.Lit:
			s := p.Value
			if i := strings.LastIndexByte(s, '/'); i >= 0 {
				base, known, s = "", true, s[i+1:]
			}
			v, ok := unescapeBareLit(s)
			if !ok || strings.ContainsAny(s, "{},") {
				known = false
				continue
			}
			base += v
		case *syntax.SglQuoted:
			if p.Dollar {
				text(unescapeANSIC(p.Value))
			} else {
				text(p.Value)
			}
		case *syntax.DblQuoted:
			for _, q := range p.Parts {
				if lit, ok := q.(*syntax.Lit); ok {
					text(unescapeDblQuotedLit(lit.Value))
				} else {
					known = false
				}
			}
		default:
			return "", false
		}
	}
	return base, known && base != ""
}

// argvMatchesRulePrefix compares rule against the first len(rule) tokens of
// argv. For token 0, a rule token without a path separator matches the basename
// of the actual program; a rule token with a separator must match verbatim.
// When the words before it match, a word built at run time within the rule's
// length counts as a possible match: it may expand to the rest of the rule.
func argvMatchesRulePrefix(w *argvWalk, argv []callWord) bool {
	rule := w.rule
	if len(rule) == 0 {
		return false
	}
	for i, want := range rule {
		if i >= len(argv) {
			return false
		}
		if !argv[i].Literal {
			w.possible = true
			return false
		}
		got := argv[i].Value
		if i == 0 {
			if got == "" {
				return false
			}
			if !strings.ContainsAny(want, "/\\") {
				got = path.Base(got)
			}
		}
		if got != want {
			return false
		}
	}
	return true
}

// callWordOf converts a Bash AST word into a callWord. Words containing any
// expansion (parameter, command/process substitution, arithmetic, glob, brace
// expansion, tilde, ANSI-C/locale quoting) become opaque (Literal: false)
// rather than failing the whole call.
func callWordOf(w *syntax.Word) callWord {
	if w == nil || len(w.Parts) == 0 {
		return callWord{}
	}
	assignLike := false
	if firstLit, ok := w.Parts[0].(*syntax.Lit); ok && hasAssignPrefix(firstLit.Value) {
		assignLike = true
	}
	if wordHasBraceExp(w) {
		return callWord{Literal: false, AssignLike: assignLike, splits: syntaxWordSplits(w.Parts)}
	}

	var sb strings.Builder
	literal := true
	for _, part := range w.Parts {
		switch p := part.(type) {
		case *syntax.Lit:
			s, ok := unescapeBareLit(p.Value)
			if !ok {
				literal = false
				continue
			}
			sb.WriteString(s)
		case *syntax.SglQuoted:
			// $'...' is fixed text too, once its escapes are decoded.
			if p.Dollar {
				sb.WriteString(unescapeANSIC(p.Value))
				continue
			}
			sb.WriteString(p.Value)
		case *syntax.DblQuoted:
			if p.Dollar {
				literal = false
				continue
			}
			for _, q := range p.Parts {
				lit, ok := q.(*syntax.Lit)
				if !ok {
					literal = false
					break
				}
				sb.WriteString(unescapeDblQuotedLit(lit.Value))
			}
		default:
			literal = false
		}
	}
	if !literal {
		return callWord{Literal: false, AssignLike: assignLike, splits: syntaxWordSplits(w.Parts)}
	}
	val := sb.String()
	if !assignLike && hasAssignPrefix(val) {
		assignLike = true
	}
	return callWord{Value: val, Literal: true, AssignLike: assignLike}
}

func unescapeBareLit(s string) (string, bool) {
	var sb strings.Builder
	sb.Grow(len(s))
	hasOpenBrace := false
	hasCloseBrace := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '\\' {
			if i+1 >= len(s) {
				return "", false
			}
			i++
			if s[i] == '\n' {
				continue
			}
			sb.WriteByte(s[i])
			continue
		}
		switch c {
		case '*', '?', '[', ']', '~':
			return "", false
		case '{':
			hasOpenBrace = true
		case '}':
			hasCloseBrace = true
		}
		sb.WriteByte(c)
	}
	if hasOpenBrace && hasCloseBrace && (strings.Contains(s, ",") || strings.Contains(s, "..")) {
		return "", false
	}
	return sb.String(), true
}

func unescapeDblQuotedLit(s string) string {
	var sb strings.Builder
	sb.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			switch s[i+1] {
			case '\n':
				i++
				continue
			case '"', '$', '`', '\\':
				i++
				sb.WriteByte(s[i])
				continue
			}
		}
		sb.WriteByte(s[i])
	}
	return sb.String()
}

// unescapeANSIC decodes the body of a $'...' string as Bash does: \a \b \e \E
// \f \n \r \t \v \\ \' \" \?, octal \nnn, \xHH, \uHHHH, \UHHHHHHHH and \cX.
// An unknown escape is kept as written, backslash included.
func unescapeANSIC(s string) string {
	var sb strings.Builder
	sb.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' || i+1 >= len(s) {
			sb.WriteByte(s[i])
			continue
		}
		i++
		switch e := s[i]; e {
		case 'a':
			sb.WriteByte('\a')
		case 'b':
			sb.WriteByte('\b')
		case 'e', 'E':
			sb.WriteByte(0x1b)
		case 'f':
			sb.WriteByte('\f')
		case 'n':
			sb.WriteByte('\n')
		case 'r':
			sb.WriteByte('\r')
		case 't':
			sb.WriteByte('\t')
		case 'v':
			sb.WriteByte('\v')
		case '\\', '\'', '"', '?':
			sb.WriteByte(e)
		case 'c':
			if i+1 < len(s) {
				i++
				sb.WriteByte(s[i] & 0x1f)
			} else {
				sb.WriteString(`\c`)
			}
		case '0', '1', '2', '3', '4', '5', '6', '7':
			j := i
			for j < len(s) && j < i+3 && s[j] >= '0' && s[j] <= '7' {
				j++
			}
			v, _ := strconv.ParseUint(s[i:j], 8, 16)
			sb.WriteByte(byte(v))
			i = j - 1
		case 'x', 'u', 'U':
			digits := map[byte]int{'x': 2, 'u': 4, 'U': 8}[e]
			j := i + 1
			for j < len(s) && j <= i+digits && strings.IndexByte("0123456789abcdefABCDEF", s[j]) >= 0 {
				j++
			}
			if j == i+1 {
				sb.WriteByte('\\')
				sb.WriteByte(e)
				continue
			}
			v, _ := strconv.ParseUint(s[i+1:j], 16, 32)
			if e == 'x' {
				sb.WriteByte(byte(v))
			} else {
				sb.WriteRune(rune(v))
			}
			i = j - 1
		default:
			sb.WriteByte('\\')
			sb.WriteByte(e)
		}
	}
	return sb.String()
}

func hasAssignPrefix(s string) bool {
	eq := strings.IndexByte(s, '=')
	if eq <= 0 {
		return false
	}
	for i := range eq {
		c := s[i]
		isLetter := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_'
		isDigit := c >= '0' && c <= '9'
		if i == 0 && !isLetter {
			return false
		}
		if !isLetter && !isDigit {
			return false
		}
	}
	return true
}

func isShellWrapper(prog string) bool {
	switch prog {
	case "sh", "bash", "zsh", "dash", "ksh", "fish", "ash", "mksh", "rbash", "posh", "yash", "csh", "tcsh":
		return true
	}
	return false
}

// Known leading options of POSIX/Bash/Zsh/Dash/Ksh/Fish shells.
// Short flags may appear with '-' or '+' (only '-c' enables command mode);
// -o/+o and -O/+O take a single option-name value.
const shellShortNoArg = "abBCdefhHiklmnpPrstuvxETLN"

var (
	shellLongNoArg = strSet(
		"debugger", "dump-po-strings", "dump-strings", "interactive", "login",
		"no-config", "noediting", "noprofile", "norc", "posix", "pretty-print",
		"private", "restricted", "verbose",
	)
	shellLongArg = strSet("init-file", "rcfile")
)

// shellMatchesArgv parses a shell's leading options (combined short clusters
// containing c or s, -o/+o and -O/+O with a value, known long options, and --)
// and matches what the shell runs: the -c (or --command) payload; with -s or
// without an operand, the script it reads on stdin; a script operand that
// is a process substitution or stdin; and the --rcfile or --init-file script
// (see rcFileMatches). A payload or option word built at run
// time, -c without its payload, or an unknown option followed by more words
// counts as a possible match. A script file operand is not read.
func shellMatchesArgv(w *argvWalk, args []callWord, depth int) bool {
	hasC, hasS := false, false
	i := 0
	unknownOption := func() bool {
		if i+1 < len(args) {
			w.possible = true
		}
		return false
	}
	for i < len(args) {
		if !args[i].Literal {
			// It may be -c, or the payload of an earlier -c. Alone at the
			// end, it is the script operand, unless it is --rcfile=<(...).
			if hasC || i+1 < len(args) || isRCFileAssign(args[i].word) {
				w.possible = true
				return false
			}
			break
		}
		tok := args[i].Value
		if tok == "--" || tok == "-" {
			i++
			break
		}
		if !strings.HasPrefix(tok, "-") && !strings.HasPrefix(tok, "+") {
			break
		}
		if strings.HasPrefix(tok, "--") {
			name := tok[2:]
			if flagName, val, ok := strings.Cut(name, "="); ok {
				if flagName == "command" {
					return nestedMatches(w, val, depth)
				}
				if shellLongArg[flagName] {
					if rcFileMatches(w, callWord{Value: val, Literal: true}, depth) {
						return true
					}
					i++
					continue
				}
				return unknownOption()
			}
			if name == "command" {
				if i+1 >= len(args) {
					w.possible = true
					return false
				}
				return nestedWordMatches(w, args[i+1], depth)
			}
			if shellLongNoArg[name] {
				i++
				continue
			}
			if shellLongArg[name] {
				if i+1 >= len(args) {
					return false
				}
				if rcFileMatches(w, args[i+1], depth) {
					return true
				}
				i += 2
				continue
			}
			return unknownOption()
		}

		// Short option or combined short-option cluster starting with '-' or '+'.
		sign := tok[0]
		flags := tok[1:]
		if flags == "" {
			break
		}
		consumedNext := false
		for j := 0; j < len(flags); j++ {
			ch := flags[j]
			switch {
			case ch == 'c' && sign == '-':
				hasC = true
			case ch == 's' && sign == '-':
				hasS = true
			case ch == 'o' || ch == 'O':
				if j+1 < len(flags) {
					j = len(flags)
				} else {
					if i+1 >= len(args) {
						return false
					}
					consumedNext = true
				}
			case strings.IndexByte(shellShortNoArg, ch) >= 0:
				continue
			default:
				return unknownOption()
			}
		}
		if consumedNext {
			i += 2
		} else {
			i++
		}
	}
	switch {
	case hasC:
		if i >= len(args) {
			// The command string is added at run time (xargs sh -c).
			w.possible = true
			return false
		}
		return nestedWordMatches(w, args[i], depth)
	case hasS || i >= len(args):
		return feedMatches(w, w.stdin, depth)
	}
	return feedMatches(w, scriptFeed(args[i], w.stdin), depth)
}

// rcFileMatches matches the file a shell runs before its commands (--rcfile
// FILE, --init-file FILE): the text of a process substitution is read as a
// script; /dev/null runs nothing; any other file is code the matcher does not
// read, and counts as a possible match.
func rcFileMatches(w *argvWalk, file callWord, depth int) bool {
	if feed := scriptFeed(file, w.stdin); feed != nil {
		return feedMatches(w, feed, depth)
	}
	if !file.Literal || file.Value != "/dev/null" {
		w.possible = true
	}
	return false
}

// isRCFileAssign reports whether word is --rcfile=... or --init-file=...
// with a value built at run time, such as a process substitution.
func isRCFileAssign(word *syntax.Word) bool {
	if word == nil || len(word.Parts) == 0 {
		return false
	}
	lit, ok := word.Parts[0].(*syntax.Lit)
	return ok && (strings.HasPrefix(lit.Value, "--rcfile=") || strings.HasPrefix(lit.Value, "--init-file="))
}

// runnerMatchesArgv handles su, runuser and script, which run a shell command
// line given with -c or --command (the option may follow the user name, and
// su passes later arguments to the shell, so every word is scanned) and
// otherwise start a shell that reads stdin. runuser -u USER runs a command
// directly, as a wrapper. A word built at run time may be -c with its
// command, and counts as a possible match.
func runnerMatchesArgv(w *argvWalk, prog string, args []callWord, depth int) bool {
	spec := wrapperSpecs[prog]
	hasCommand, hasUser := false, false
	for i := 0; i < len(args); i++ {
		if !args[i].Literal {
			w.possible = true
			return false
		}
		tok := args[i].Value
		var payload *callWord
		switch {
		case tok == "--command" || tok == "--session-command":
			if i+1 < len(args) {
				i++
				payload = &args[i]
			}
		case strings.HasPrefix(tok, "--command=") || strings.HasPrefix(tok, "--session-command="):
			_, val, _ := strings.Cut(tok, "=")
			payload = &callWord{Value: val, Literal: true}
		case strings.HasPrefix(tok, "--"):
			name, _, hasVal := strings.Cut(tok[2:], "=")
			hasUser = hasUser || name == "user"
			if !hasVal && spec.longArg[name] {
				i++
			}
		case strings.HasPrefix(tok, "-"):
			for j := 1; j < len(tok); j++ {
				ch := tok[j]
				if ch == 'c' {
					if j+1 < len(tok) {
						payload = &callWord{Value: tok[j+1:], Literal: true}
					} else if i+1 < len(args) {
						i++
						payload = &args[i]
					}
					break
				}
				if strings.IndexByte(spec.shortArg, ch) >= 0 {
					hasUser = hasUser || ch == 'u'
					if j+1 == len(tok) {
						i++
					}
					break
				}
			}
		}
		if payload != nil {
			hasCommand = true
			if nestedWordMatches(w, *payload, depth) {
				return true
			}
		}
	}
	if prog == "runuser" && hasUser {
		candidates, truncated := stripOneWrapperCandidates(prog, args)
		if truncated {
			w.possible = true
		}
		for _, next := range candidates {
			if callMatchesArgv(w, next, depth) {
				return true
			}
		}
		return false
	}
	if !hasCommand {
		return feedMatches(w, w.stdin, depth)
	}
	return false
}

// sgMatchesArgv handles sg [-] [group [-c] command], which executes command via
// /bin/sh -c (with or without an explicit -c flag) and otherwise starts a shell
// reading stdin.
func sgMatchesArgv(w *argvWalk, args []callWord, depth int) bool {
	i := 0
	if i < len(args) && args[i].Literal && args[i].Value == "-" {
		i++
	}
	if i >= len(args) {
		return feedMatches(w, w.stdin, depth)
	}
	if !args[i].Literal {
		w.possible = true
	}
	i++ // group name
	if i >= len(args) {
		return feedMatches(w, w.stdin, depth)
	}
	if !args[i].Literal {
		w.possible = true
		return false
	}
	tok := args[i].Value
	if tok == "-c" {
		if i+1 >= len(args) {
			w.possible = true
			return false
		}
		return nestedWordMatches(w, args[i+1], depth)
	}
	if strings.HasPrefix(tok, "-c") {
		return nestedMatches(w, tok[2:], depth)
	}
	// shadow-utils sg accepts `sg group command` without -c and runs it via sh -c.
	if nestedWordMatches(w, args[i], depth) {
		return true
	}
	if i+1 < len(args) {
		payload, opaque := evalPayload(args[i:])
		if opaque {
			w.possible = true
		}
		if nestedMatches(w, payload, depth) {
			return true
		}
	}
	return false
}

// tmuxMatchesArgv unwraps tmux global options (including -c shell-command) and
// command-executing subcommands (separated by literal ";"), failing closed on
// non-literal subcommands, unknown options, or runtime payloads.
func tmuxMatchesArgv(w *argvWalk, args []callWord, depth int) bool {
	// Global options before the first subcommand:
	// no-arg: 2 8 C D l N u v V (-V prints version and exits)
	// 1-arg:  c (shell-command), f (config), L (socket name), S (socket path), T (features)
	i := 0
	for i < len(args) {
		if !args[i].Literal {
			w.possible = true
			return false
		}
		tok := args[i].Value
		if tok == "--" {
			i++
			break
		}
		if !strings.HasPrefix(tok, "-") || tok == "-" {
			break
		}
		flags := tok[1:]
		consumedNext := false
		for j := 0; j < len(flags); j++ {
			ch := flags[j]
			switch ch {
			case 'V':
				return false
			case '2', '8', 'C', 'D', 'l', 'N', 'u', 'v':
				continue
			case 'c':
				if j+1 < len(flags) {
					if nestedMatches(w, flags[j+1:], depth) {
						return true
					}
					j = len(flags)
				} else {
					if i+1 >= len(args) {
						w.possible = true
						return false
					}
					if nestedWordMatches(w, args[i+1], depth) {
						return true
					}
					consumedNext = true
				}
			case 'f', 'L', 'S', 'T':
				if j+1 < len(flags) {
					if ch == 'f' && tmuxConfigMatches(w, callWord{Value: flags[j+1:], Literal: true}, depth) {
						return true
					}
					j = len(flags)
				} else {
					if i+1 >= len(args) {
						return false
					}
					if ch == 'f' && tmuxConfigMatches(w, args[i+1], depth) {
						return true
					}
					consumedNext = true
				}
			default:
				w.possible = true
				return false
			}
		}
		if consumedNext {
			i += 2
		} else {
			i++
		}
	}
	if i >= len(args) {
		return false
	}
	// tmux separates chained subcommands with a literal ";" argument.
	rest := args[i:]
	start := 0
	for idx := 0; idx <= len(rest); idx++ {
		if idx == len(rest) || (rest[idx].Literal && rest[idx].Value == ";") {
			if idx > start {
				if tmuxSubcmdMatchesArgv(w, rest[start:idx], depth) {
					return true
				}
			}
			start = idx + 1
		}
	}
	return false
}

func tmuxStripSubcmdOpts(w *argvWalk, args []callWord, shortNoArg, shortArg string) (pos []callWord, flagsSeen map[byte]bool, ok bool) {
	flagsSeen = map[byte]bool{}
	i := 0
	for i < len(args) {
		if !args[i].Literal {
			break
		}
		tok := args[i].Value
		if tok == "--" {
			i++
			break
		}
		if !strings.HasPrefix(tok, "-") || tok == "-" {
			break
		}
		flags := tok[1:]
		consumedNext := false
		for j := 0; j < len(flags); j++ {
			ch := flags[j]
			switch {
			case strings.IndexByte(shortNoArg, ch) >= 0:
				flagsSeen[ch] = true
			case strings.IndexByte(shortArg, ch) >= 0:
				flagsSeen[ch] = true
				if j+1 < len(flags) {
					j = len(flags)
				} else {
					if i+1 >= len(args) {
						return nil, flagsSeen, false
					}
					consumedNext = true
				}
			default:
				w.possible = true
				return nil, flagsSeen, false
			}
		}
		if consumedNext {
			i += 2
		} else {
			i++
		}
	}
	return args[i:], flagsSeen, true
}

func tmuxShellOrExecMatches(w *argvWalk, cmd []callWord, depth int) bool {
	if len(cmd) == 0 {
		return false
	}
	if len(cmd) == 1 {
		// A single positional argument is executed by tmux via `sh -c`.
		return nestedWordMatches(w, cmd[0], depth)
	}
	// Multiple positional arguments are passed directly to execvp.
	return callMatchesArgv(w, cmd, depth)
}

// tmuxCommandStringMatches matches a tmux command string: the run-shell -C
// payload, an if-shell branch, a set-hook value, or one config line. tmux
// runs every command in a ";" separated sequence, so each segment is
// matched as its own tmux invocation. Handing the whole string to
// nestedMatches instead parses it as Bash, where only the first segment
// keeps the "tmux" prefix and later subcommands never reach the tmux
// matcher.
func tmuxCommandStringMatches(w *argvWalk, cmd string, depth int) bool {
	for _, segment := range splitTmuxCommandString(cmd) {
		segment = strings.TrimSpace(segment)
		if segment == "" || segment[0] == '-' {
			// A command string holds commands, not client global options:
			// tmux rejects a segment such as "-bar" (from "foo-;-bar") as an
			// unknown command, so it runs nothing.
			continue
		}
		if nestedMatches(w, "tmux "+segment, depth) {
			return true
		}
	}
	return false
}

// splitTmuxCommandString splits cmd on the semicolons tmux treats as command
// separators. A semicolon inside single or double quotes, or escaped with a
// backslash, is literal text and does not split; an escaped backslash leaves
// a following semicolon free to split. Verified against tmux 3.4, which
// also splits attached forms such as "display-message ok;run-shell ...".
func splitTmuxCommandString(cmd string) []string {
	var segments []string
	var quote byte
	start := 0
	for i := 0; i < len(cmd); i++ {
		c := cmd[i]
		switch {
		case quote == '\'':
			if c == '\'' {
				quote = 0
			}
		case quote == '"':
			switch c {
			case '\\':
				i++ // an escaped character, for example \" stays quoted
			case '"':
				quote = 0
			}
		case c == '\\':
			i++ // \; is a literal semicolon
		case c == '\'' || c == '"':
			quote = c
		case c == ';':
			segments = append(segments, cmd[start:i])
			start = i + 1
		}
	}
	return append(segments, cmd[start:])
}

func tmuxSubcmdMatchesArgv(w *argvWalk, sub []callWord, depth int) bool {
	if len(sub) == 0 {
		return false
	}
	if !sub[0].Literal {
		w.possible = true
		return false
	}
	name := sub[0].Value
	rest := sub[1:]
	switch name {
	case "new-session", "new":
		pos, _, ok := tmuxStripSubcmdOpts(w, rest, "AdDEPX", "cefFnstxy")
		return ok && tmuxShellOrExecMatches(w, pos, depth)

	case "new-window", "neww":
		pos, _, ok := tmuxStripSubcmdOpts(w, rest, "abdkPS", "ceFnt")
		return ok && tmuxShellOrExecMatches(w, pos, depth)

	case "split-window", "splitw":
		pos, _, ok := tmuxStripSubcmdOpts(w, rest, "bdfhIPvZ", "ceFlpt")
		return ok && tmuxShellOrExecMatches(w, pos, depth)

	case "respawn-pane", "respawnp", "respawn-window", "respawnw":
		pos, _, ok := tmuxStripSubcmdOpts(w, rest, "k", "cet")
		return ok && tmuxShellOrExecMatches(w, pos, depth)

	case "display-popup", "popup":
		pos, _, ok := tmuxStripSubcmdOpts(w, rest, "BCE", "bcdehsStTwxy")
		return ok && tmuxShellOrExecMatches(w, pos, depth)

	case "run-shell", "run":
		pos, flags, ok := tmuxStripSubcmdOpts(w, rest, "bC", "cdt")
		if !ok || len(pos) == 0 {
			return false
		}
		if flags['C'] {
			// -C executes a tmux command string; fail closed if non-literal and
			// inspect literal command tokens as a tmux subcommand.
			if !pos[0].Literal {
				w.possible = true
				return false
			}
			return tmuxCommandStringMatches(w, pos[0].Value, depth)
		}
		return nestedWordMatches(w, pos[0], depth)

	case "if-shell", "if":
		pos, flags, ok := tmuxStripSubcmdOpts(w, rest, "bF", "t")
		if !ok || len(pos) == 0 {
			return false
		}
		if !flags['F'] {
			if nestedWordMatches(w, pos[0], depth) {
				return true
			}
		}
		for _, branch := range pos[1:] {
			if !branch.Literal {
				w.possible = true
				continue
			}
			if tmuxCommandStringMatches(w, branch.Value, depth) {
				return true
			}
		}
		return false

	case "pipe-pane", "pipep":
		pos, _, ok := tmuxStripSubcmdOpts(w, rest, "IOo", "t")
		if !ok || len(pos) == 0 {
			return false
		}
		return nestedWordMatches(w, pos[0], depth)

	case "send-keys", "send":
		pos, _, ok := tmuxStripSubcmdOpts(w, rest, "FHlMRX", "cNt")
		if !ok || len(pos) == 0 {
			return false
		}
		var sb strings.Builder
		for _, k := range pos {
			if !k.Literal {
				w.possible = true
				sb.WriteString(" $__opaque ")
				continue
			}
			switch k.Value {
			case "Enter", "C-m", "C-j", "KP+":
				sb.WriteByte('\n')
			case "Space":
				sb.WriteByte(' ')
			default:
				if nestedMatches(w, k.Value, depth) {
					return true
				}
				sb.WriteString(k.Value)
			}
		}
		return nestedMatches(w, sb.String(), depth)

	case "source-file", "source":
		pos, _, ok := tmuxStripSubcmdOpts(w, rest, "Fnqv", "")
		if !ok {
			return false
		}
		for _, f := range pos {
			if tmuxConfigMatches(w, f, depth) {
				return true
			}
		}
		return false

	case "bind-key", "bind":
		pos, _, ok := tmuxStripSubcmdOpts(w, rest, "nr", "NTt")
		if !ok || len(pos) < 2 {
			return false
		}
		return tmuxSubcmdMatchesArgv(w, pos[1:], depth)

	case "set-hook":
		pos, _, ok := tmuxStripSubcmdOpts(w, rest, "agpRuw", "t")
		if !ok || len(pos) < 2 {
			return false
		}
		if !pos[1].Literal {
			w.possible = true
			return false
		}
		return tmuxCommandStringMatches(w, pos[1].Value, depth)

	case "set-option", "set":
		pos, _, ok := tmuxStripSubcmdOpts(w, rest, "agopquUwF", "t")
		if !ok || len(pos) < 2 {
			return false
		}
		if !pos[0].Literal {
			w.possible = true
			return false
		}
		switch pos[0].Value {
		case "default-command", "default-shell", "lock-command":
			return nestedWordMatches(w, pos[1], depth)
		}
		return false
	}
	return false
}

// tmuxConfigMatches checks a tmux config file passed to -f or source-file.
// /dev/null runs nothing; a literal process substitution is inspected line by
// line as tmux subcommands; any other file counts as a possible match.
func tmuxConfigMatches(w *argvWalk, file callWord, depth int) bool {
	if feed := scriptFeed(file, w.stdin); feed != nil {
		if !feed.literal {
			w.possible = true
			return false
		}
		for line := range strings.SplitSeq(feed.text, "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			if tmuxCommandStringMatches(w, line, depth) {
				return true
			}
		}
		return false
	}
	if !file.Literal || file.Value != "/dev/null" {
		w.possible = true
	}
	return false
}

// scriptFeed is what a shell or source reads from its script operand: the
// output of a process substitution, or stdin for /dev/stdin; nil for a file,
// which the matcher does not read.
func scriptFeed(operand callWord, stdin *argvFeed) *argvFeed {
	if operand.Literal {
		switch operand.Value {
		case "/dev/stdin", "/dev/fd/0", "/proc/self/fd/0":
			return stdin
		}
		return nil
	}
	return procSubstFeed(operand.word)
}

// redirectFeed returns what a statement's own redirects give its stdin: the
// text of a here-string or here-document, the output of a process
// substitution (< <(...)), nil for a file, and a feed produced at run time
// for another descriptor (<&3). own is false when stdin is not redirected.
// The last stdin redirect wins.
func redirectFeed(redirs []*syntax.Redirect) (feed *argvFeed, own bool) {
	for _, r := range redirs {
		if r.N != nil && r.N.Value != "0" {
			continue
		}
		switch r.Op {
		case syntax.WordHdoc:
			cw := callWordOf(r.Word)
			feed, own = &argvFeed{text: cw.Value + "\n", literal: cw.Literal}, true
		case syntax.Hdoc, syntax.DashHdoc:
			feed, own = heredocFeed(r), true
		case syntax.RdrIn, syntax.RdrInOut:
			feed, own = procSubstFeed(r.Word), true
		case syntax.DplIn:
			feed, own = &argvFeed{}, true
		}
	}
	return feed, own
}

// heredocFeed returns the body of a here-document. With a quoted delimiter
// the body is taken as written; otherwise the shell expands it, so a body
// with an expansion is produced at run time, and \\, \$, \` and
// backslash-newline are decoded.
func heredocFeed(r *syntax.Redirect) *argvFeed {
	quoted := false
	if r.Word != nil {
		for _, part := range r.Word.Parts {
			if lit, ok := part.(*syntax.Lit); !ok || strings.Contains(lit.Value, `\`) {
				quoted = true
			}
		}
	}
	var sb strings.Builder
	if r.Hdoc != nil {
		for _, part := range r.Hdoc.Parts {
			lit, ok := part.(*syntax.Lit)
			if !ok {
				return &argvFeed{}
			}
			if quoted {
				sb.WriteString(lit.Value)
				continue
			}
			for i := 0; i < len(lit.Value); i++ {
				c := lit.Value[i]
				if c == '\\' && i+1 < len(lit.Value) && strings.IndexByte("\\$`\n", lit.Value[i+1]) >= 0 {
					i++
					if lit.Value[i] != '\n' {
						sb.WriteByte(lit.Value[i])
					}
					continue
				}
				sb.WriteByte(c)
			}
		}
	}
	return &argvFeed{text: sb.String(), literal: true}
}

// procSubstFeed returns the output of a word that is one input process
// substitution, <(...); nil for any other word (a file name).
func procSubstFeed(word *syntax.Word) *argvFeed {
	if word == nil || len(word.Parts) != 1 {
		return nil
	}
	ps, ok := word.Parts[0].(*syntax.ProcSubst)
	if !ok || ps.Op != syntax.CmdIn {
		return nil
	}
	if len(ps.Stmts) != 1 {
		return &argvFeed{}
	}
	return producerFeed(ps.Stmts[0])
}

// producerFeed returns the output of a statement that writes text fixed in
// the line: echo or printf with literal words (printf with a format without
// directives, or %s), or cat of a here-string or here-document. Any other
// statement produces its output at run time.
func producerFeed(s *syntax.Stmt) *argvFeed {
	runtime := &argvFeed{}
	call, ok := s.Cmd.(*syntax.CallExpr)
	if !ok || len(call.Args) == 0 {
		return runtime
	}
	words := make([]string, len(call.Args))
	for i, arg := range call.Args {
		cw := callWordOf(arg)
		if !cw.Literal {
			return runtime
		}
		words[i] = cw.Value
	}
	args := words[1:]
	switch path.Base(words[0]) {
	case "echo":
		newline, escapes := true, false
		for len(args) > 0 && len(args[0]) > 1 && args[0][0] == '-' && strings.Trim(args[0][1:], "neE") == "" {
			for _, c := range args[0][1:] {
				switch c {
				case 'n':
					newline = false
				case 'e':
					escapes = true
				case 'E':
					escapes = false
				}
			}
			args = args[1:]
		}
		text := strings.Join(args, " ")
		if escapes {
			text = unescapeANSIC(text)
		}
		if newline {
			text += "\n"
		}
		return &argvFeed{text: text, literal: true}
	case "printf":
		if len(args) == 0 {
			return runtime
		}
		format := unescapeANSIC(args[0])
		if !strings.Contains(format, "%") {
			return &argvFeed{text: format, literal: true}
		}
		suffix, ok := strings.CutPrefix(format, "%s")
		if !ok || strings.Contains(suffix, "%") {
			return runtime
		}
		if len(args) == 1 {
			return &argvFeed{text: suffix, literal: true}
		}
		var sb strings.Builder
		for _, a := range args[1:] {
			sb.WriteString(a + suffix)
		}
		return &argvFeed{text: sb.String(), literal: true}
	case "cat":
		if len(args) == 0 || (len(args) == 1 && args[0] == "-") {
			if feed, own := redirectFeed(s.Redirs); own && feed != nil {
				return feed
			}
		}
	}
	return runtime
}

// evalPayload joins eval's arguments with spaces for re-parsing as Bash. A
// leading "--" is stripped. An argument built at run time becomes an
// unexpanded placeholder ($__opaque), so it never shifts a later literal word
// into command position, and opaque is true: eval parses its value again
// when it runs, so it may hold any command.
func evalPayload(args []callWord) (payload string, opaque bool) {
	if len(args) > 0 && args[0].Literal && args[0].Value == "--" {
		args = args[1:]
	}
	parts := make([]string, 0, len(args))
	for _, a := range args {
		if a.Literal {
			parts = append(parts, a.Value)
		} else {
			parts = append(parts, "$__opaque")
			opaque = true
		}
	}
	return strings.Join(parts, " "), opaque
}

// codeMatches matches a word a builtin runs later as shell code (a trap
// action, an alias value). A word built at run time, or text the parser
// refuses, counts as a possible match.
func codeMatches(w *argvWalk, code callWord, depth int) bool {
	if code.Literal {
		if _, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(code.Value), ""); err != nil {
			w.possible = true
			return false
		}
	}
	return nestedWordMatches(w, code, depth)
}

// trapMatchesArgv matches the action of trap ACTION SIGNAL..., which the shell
// runs as a command line when the signal (or EXIT) arrives. trap -l and trap
// -p only list; an action that is - or empty runs nothing, and a single operand is a
// signal to reset. Any other option counts as a possible match.
func trapMatchesArgv(w *argvWalk, args []callWord, depth int) bool {
	i := 0
	if len(args) > 0 && args[0].Literal && len(args[0].Value) > 1 && args[0].Value[0] == '-' {
		if args[0].Value != "--" {
			if strings.Trim(args[0].Value[1:], "lpP") != "" {
				w.possible = true
			}
			return false
		}
		i = 1
	}
	if len(args)-i < 2 || args[i].Literal && args[i].Value == "-" {
		return false
	}
	return codeMatches(w, args[i], depth)
}

// aliasMatchesArgv matches each alias NAME=VALUE definition as the command
// line VALUE followed by the words written after NAME where it is used, which
// are only known there ($__opaque). With expand_aliases a later NAME runs
// VALUE, so alias x=rm matches a rule on rm. A definition built at run time
// counts as a possible match; alias with no definition only prints.
func aliasMatchesArgv(w *argvWalk, args []callWord, depth int) bool {
	for _, a := range args {
		if !a.Literal {
			w.possible = true
			continue
		}
		if _, value, ok := strings.Cut(a.Value, "="); ok && codeMatches(w, callWord{Value: value + " $__opaque", Literal: true}, depth) {
			return true
		}
	}
	return false
}

// xargsReplaced applies xargs -I REPL, -IREPL, --replace[=REPL] or -i[REPL]
// (REPL {} by default), read from opts, the options before the command cmd.
// xargs puts an input line in place of REPL in every word: a program word
// that holds REPL is only known at run time and counts as a possible match,
// and REPL in another word becomes $__opaque and stops being literal, so a
// shell -c payload made of it and a wrapper around it are read as built at run
// time. Without a replace string cmd is returned unchanged.
func xargsReplaced(w *argvWalk, opts, cmd []callWord) []callWord {
	spec := wrapperSpecs["xargs"]
	repl, known := "", true
	for i := 0; i < len(opts); i++ {
		tok := opts[i].Value
		switch {
		case tok == "--replace" || tok == "-i":
			repl = "{}"
		case strings.HasPrefix(tok, "--replace="):
			repl = tok[len("--replace="):]
		case strings.HasPrefix(tok, "--"):
			if name := tok[2:]; spec.longArg[name] {
				i++
			}
		case strings.HasPrefix(tok, "-"):
			for j := 1; j < len(tok); j++ {
				ch := tok[j]
				if ch == 'I' && j+1 == len(tok) && i+1 < len(opts) {
					i++
					repl, known = opts[i].Value, opts[i].Literal
					break
				}
				if ch == 'I' || ch == 'i' {
					repl = tok[j+1:]
					if repl == "" {
						repl = "{}"
					}
					break
				}
				if strings.IndexByte(spec.shortArg, ch) >= 0 {
					if j+1 == len(tok) {
						i++
					}
					break
				}
				if strings.IndexByte(spec.shortOptAtt+spec.shortOptAmb, ch) >= 0 {
					break
				}
			}
		}
	}
	if !known {
		w.possible = true
		return cmd
	}
	if repl == "" || len(cmd) == 0 {
		return cmd
	}
	prog := cmd[0].Value
	if !cmd[0].Literal {
		prog, _ = programBase(cmd[0].word) // a word with no fixed name is a possible match already
	}
	if strings.Contains(prog, repl) {
		w.possible = true
	}
	out := make([]callWord, len(cmd))
	copy(out, cmd)
	for k := 1; k < len(out); k++ {
		if out[k].Literal && strings.Contains(out[k].Value, repl) {
			out[k].Value = strings.ReplaceAll(out[k].Value, repl, "$__opaque")
			out[k].Literal = false
		}
	}
	return out
}

// envMatchesArgv handles env's options (including -S/--split-string, whose
// value is re-parsed as a Bash line at depth+1), NAME=VALUE assignments, and
// any trailing wrapped command. Unknown options are over-approximated (tried
// as 0-arg and, when applicable, 1-arg) up to argvMaxWrapperCandidates; more
// candidates count as a possible match. A word built at run time where an
// option or the command may sit is tried as the command.
func envMatchesArgv(w *argvWalk, args []callWord, depth int) bool {
	spec := wrapperSpecs["env"]
	checkSplitString := func(val callWord) bool {
		if nestedWordMatches(w, val, depth) {
			return true
		}
		// If the split-string payload starts with env options (e.g. -i or -u),
		// also evaluate it as an env invocation.
		if strings.HasPrefix(strings.TrimSpace(val.Value), "-") {
			return nestedMatches(w, "env "+val.Value, depth)
		}
		return false
	}

	candidates := 0
	seenIdx := map[int]bool{}
	visited := map[int]bool{}
	var walk func(i int) bool
	walk = func(i int) bool {
		if visited[i] {
			return false
		}
		visited[i] = true
		if candidates >= argvMaxWrapperCandidates {
			w.possible = true
			return false
		}
		for i < len(args) {
			if !args[i].Literal {
				break
			}
			tok := args[i].Value
			if tok == "--" {
				i++
				break
			}
			if tok == "-" {
				i++
				continue
			}
			if !strings.HasPrefix(tok, "-") {
				break
			}
			if strings.HasPrefix(tok, "--") {
				name := tok[2:]
				if flagName, val, ok := strings.Cut(name, "="); ok {
					if flagName == "split-string" && checkSplitString(callWord{Value: val, Literal: true}) {
						return true
					}
					// Known or unknown --flag=val skips one token.
					i++
					continue
				}
				if name == "help" || name == "version" {
					return false
				}
				if name == "split-string" {
					if i+1 >= len(args) {
						return false
					}
					if checkSplitString(args[i+1]) {
						return true
					}
					i += 2
					continue
				}
				if spec.longNoArg[name] || spec.longOptVal[name] {
					i++
					continue
				}
				if spec.longArg[name] {
					if i+1 >= len(args) {
						return false
					}
					i += 2
					continue
				}
				// Unknown long option without "=": try 0-arg and 1-arg.
				if walk(i + 1) {
					return true
				}
				if i+1 < len(args) && walk(i+2) {
					return true
				}
				return false
			}

			flags := tok[1:]
			consumedNext := false
			unknownOpt := false
			for j := 0; j < len(flags); j++ {
				ch := flags[j]
				switch {
				case ch == 'S':
					if j+1 < len(flags) {
						if checkSplitString(callWord{Value: flags[j+1:], Literal: true}) {
							return true
						}
						j = len(flags)
					} else {
						if i+1 >= len(args) {
							return false
						}
						if checkSplitString(args[i+1]) {
							return true
						}
						consumedNext = true
					}
				case strings.IndexByte(spec.shortNoArg, ch) >= 0:
					continue
				case strings.IndexByte(spec.shortArg, ch) >= 0:
					if j+1 < len(flags) {
						j = len(flags)
					} else {
						if i+1 >= len(args) {
							return false
						}
						consumedNext = true
					}
				default:
					unknownOpt = true
					j = len(flags)
				}
			}
			if unknownOpt {
				if walk(i + 1) {
					return true
				}
				if i+1 < len(args) && walk(i+2) {
					return true
				}
				return false
			}
			if consumedNext {
				i += 2
			} else {
				i++
			}
		}

		for i < len(args) && args[i].AssignLike {
			i++
		}
		if i >= len(args) || seenIdx[i] {
			return false
		}
		seenIdx[i] = true
		candidates++
		return callMatchesArgv(w, args[i:], depth)
	}
	return walk(0)
}

// findExecMatches walks every -exec, -execdir, -ok, and -okdir clause inside a
// find invocation (terminated by literal ";" or "+") and runs callMatchesArgv
// on each wrapped command.
func findExecMatches(w *argvWalk, args []callWord, depth int) bool {
	for i := 0; i < len(args); i++ {
		if !args[i].Literal {
			continue
		}
		switch args[i].Value {
		case "-exec", "-execdir", "-ok", "-okdir":
			start := i + 1
			end := start
			terminated := false
			for end < len(args) {
				if args[end].Literal && (args[end].Value == ";" || args[end].Value == "+") {
					terminated = true
					break
				}
				end++
			}
			if terminated && end > start {
				if callMatchesArgv(w, args[start:end], depth) {
					return true
				}
				i = end
			}
		}
	}
	return false
}

// flockMatchesArgv handles both "flock [opts] <file> <cmd...>" and
// "flock [opts] <file> -c <cmd-string>" / "flock [opts] -c <cmd-string> <file>".
func flockMatchesArgv(w *argvWalk, args []callWord, depth int) bool {
	spec := wrapperSpecs["flock"]
	hasFD := false
	i := 0
	for i < len(args) {
		if !args[i].Literal {
			// The lock file, or an option such as -c, chosen at run time.
			w.possible = true
			break
		}
		tok := args[i].Value
		if tok == "--" {
			i++
			break
		}
		if !strings.HasPrefix(tok, "-") || tok == "-" {
			break
		}
		if strings.HasPrefix(tok, "--") {
			name := tok[2:]
			if flagName, val, ok := strings.Cut(name, "="); ok {
				if flagName == "command" {
					if nestedMatches(w, val, depth) {
						return true
					}
					i++
					continue
				}
				if spec.longArg[flagName] {
					if flagName == "fd" {
						hasFD = true
					}
					i++
					continue
				}
				w.possible = true
				return false
			}
			if name == "command" {
				if i+1 >= len(args) {
					return false
				}
				if nestedWordMatches(w, args[i+1], depth) {
					return true
				}
				i += 2
				continue
			}
			if spec.longNoArg[name] {
				i++
				continue
			}
			if spec.longArg[name] {
				if name == "fd" {
					hasFD = true
				}
				if i+1 >= len(args) {
					return false
				}
				i += 2
				continue
			}
			w.possible = true
			return false
		}

		flags := tok[1:]
		consumedNext := false
		for j := 0; j < len(flags); j++ {
			ch := flags[j]
			switch {
			case ch == 'c':
				if j+1 < len(flags) {
					if nestedMatches(w, flags[j+1:], depth) {
						return true
					}
					j = len(flags)
				} else {
					if i+1 >= len(args) {
						return false
					}
					if nestedWordMatches(w, args[i+1], depth) {
						return true
					}
					consumedNext = true
				}
			case strings.IndexByte(spec.shortNoArg, ch) >= 0:
				continue
			case strings.IndexByte(spec.shortArg, ch) >= 0:
				if j+1 < len(flags) {
					j = len(flags)
				} else {
					if i+1 >= len(args) {
						return false
					}
					consumedNext = true
				}
			default:
				w.possible = true
				return false
			}
		}
		if consumedNext {
			i += 2
		} else {
			i++
		}
	}

	// Skip positional <lockfile> unless --fd was already supplied.
	if !hasFD {
		if i >= len(args) {
			return false
		}
		i++
	}
	if i >= len(args) {
		return false
	}
	// Handle "flock <file> -c <cmd-string>" / "flock <file> --command <cmd-string>".
	if args[i].Literal {
		tok := args[i].Value
		if tok == "-c" || tok == "--command" {
			if i+1 < len(args) {
				return nestedWordMatches(w, args[i+1], depth)
			}
			return false
		}
		if after, ok := strings.CutPrefix(tok, "--command="); ok {
			return nestedMatches(w, after, depth)
		}
		if strings.HasPrefix(tok, "-c") && len(tok) > 2 {
			return nestedMatches(w, tok[2:], depth)
		}
	}
	return callMatchesArgv(w, args[i:], depth)
}

// parallelMatchesArgv strips parallel's leading options, stops before GNU
// parallel's input separators (:::, :::+, ::::, ::::+), and matches the
// wrapped command (including single-string shell commands like
// "parallel 'nmap -p 80 {}' ::: target").
//
// When no command precedes ":::", GNU parallel executes each argument after
// ":::" as a command line, so each literal argument up to the next separator
// is parsed as a Bash line at depth+1.
//
// Note: "parallel -a FILE" / "--arg-file FILE" and "parallel :::: FILE" read
// command lines from a file that the matcher does not read.
func parallelMatchesArgv(w *argvWalk, args []callWord, depth int) bool {
	isParallelSep := func(word callWord) bool {
		return word.Literal && (word.Value == ":::" || word.Value == ":::+" || word.Value == "::::" || word.Value == "::::+")
	}
	candidates, truncated := stripOneWrapperCandidates("parallel", args)
	if truncated {
		w.possible = true
	}
	for _, cand := range candidates {
		end := len(cand)
		for idx, word := range cand {
			if isParallelSep(word) {
				end = idx
				break
			}
		}
		cmd := cand[:end]
		if len(cmd) == 0 {
			// No command before separator: for ":::" each following literal
			// argument (until any subsequent separator) runs as a command line.
			// For ":::+", "::::", and "::::+", do not guess.
			if end < len(cand) && cand[end].Literal && cand[end].Value == ":::" {
				for _, arg := range cand[end+1:] {
					if isParallelSep(arg) {
						break
					}
					if nestedWordMatches(w, arg, depth) {
						return true
					}
				}
			}
			continue
		}
		if callMatchesArgv(w, cmd, depth) {
			return true
		}
		if len(cmd) == 1 && cmd[0].Literal && nestedMatches(w, cmd[0].Value, depth) {
			return true
		}
	}
	return false
}

// wrapperSpec describes the leading-option layout for a known wrapper program.
// Explicit non-executing modes (stopShort / stopLong, plus --help / --version)
// skip unwrapping. Unknown options on a known wrapper are over-approximated
// (trying both 0-arg and 1-arg interpretations, capped by
// argvMaxWrapperCandidates) rather than returning no match.
type wrapperSpec struct {
	shortNoArg   string          // short flags that take no argument
	shortArg     string          // short flags that take one argument (attached or next token)
	shortOptAtt  string          // short flags that accept only an optional attached argument (never next token)
	shortOptAmb  string          // short flags with optional attached OR separate next-token value (try both)
	stopShort    string          // short flags indicating a non-executing mode (skip unwrapping)
	longNoArg    map[string]bool // --flag (no value)
	longArg      map[string]bool // --flag VAL or --flag=VAL
	longOptVal   map[string]bool // --flag or --flag=VAL (never consumes next token)
	stopLong     map[string]bool // --flag indicating a non-executing mode (skip unwrapping)
	allowBareMin bool            // treat bare "-" as a no-arg option
	allowNumFlag bool            // treat -<digits> as a no-arg option (nice -10)
	noOptions    bool            // takes no options: the first argument is positional, even dash-led
	stopExact    map[string]bool // with noOptions, exact first arguments that run nothing (gosu -h, -v)
	skipAssigns  bool            // skip NAME=VALUE tokens after options (env, sudo)
	posBeforeCmd int             // required positional arguments before the wrapped command
}

func strSet(names ...string) map[string]bool {
	m := make(map[string]bool, len(names))
	for _, n := range names {
		m[n] = true
	}
	return m
}

// isFaketimeRelativeTimestamp reports whether tok is a faketime relative
// offset that starts with a dash: -1, -2d, or a fractional offset with no
// leading zero such as -.5. libfaketime parses the offset with strtod, so
// -.5 is the same number as -0.5. Such a token is the timestamp positional,
// not an option cluster.
func isFaketimeRelativeTimestamp(tok string) bool {
	if len(tok) < 2 || tok[0] != '-' {
		return false
	}
	if tok[1] >= '0' && tok[1] <= '9' {
		return true
	}
	return len(tok) >= 3 && tok[1] == '.' && tok[2] >= '0' && tok[2] <= '9'
}

var wrapperSpecs = map[string]wrapperSpec{
	"env": {
		shortNoArg:   "i0v",
		shortArg:     "uCa",
		longNoArg:    strSet("ignore-environment", "null", "debug"),
		longArg:      strSet("unset", "chdir", "argv0"),
		longOptVal:   strSet("block-signal", "default-signal", "ignore-signal"),
		allowBareMin: true,
		skipAssigns:  true,
	},
	"command": {
		shortNoArg: "p",
		stopShort:  "vV",
	},
	"builtin": {},
	"exec": {
		shortNoArg: "cl",
		shortArg:   "a",
	},
	"nohup": {},
	"setsid": {
		shortNoArg: "cfw",
		longNoArg:  strSet("ctty", "fork", "wait"),
	},
	"stdbuf": {
		shortArg: "ioe",
		longArg:  strSet("input", "output", "error"),
	},
	"nice": {
		shortArg:     "n",
		longArg:      strSet("adjustment"),
		allowNumFlag: true,
	},
	"ionice": {
		shortNoArg: "t",
		shortArg:   "cn",
		stopShort:  "pPu",
		longNoArg:  strSet("ignore"),
		longArg:    strSet("class", "classdata"),
		stopLong:   strSet("pid", "pgid", "uid"),
	},
	"timeout": {
		shortNoArg:   "fpv",
		shortArg:     "ks",
		longNoArg:    strSet("foreground", "preserve-status", "verbose"),
		longArg:      strSet("kill-after", "signal"),
		posBeforeCmd: 1, // DURATION
	},
	"taskset": {
		shortNoArg:   "ca",
		stopShort:    "p",
		longNoArg:    strSet("cpu-list", "all-tasks"),
		stopLong:     strSet("pid"),
		posBeforeCmd: 1, // MASK / CPU-LIST
	},
	"chrt": {
		shortNoArg:   "abdforiRv",
		shortArg:     "TPD",
		stopShort:    "pm",
		longNoArg:    strSet("all-tasks", "batch", "deadline", "fifo", "idle", "other", "rr", "reset-on-fork", "verbose"),
		longArg:      strSet("sched-runtime", "sched-period", "sched-deadline"),
		stopLong:     strSet("pid", "max"),
		posBeforeCmd: 1, // PRIORITY
	},
	"sudo": {
		shortNoArg:  "AbBEHikKnPsSv",
		shortArg:    "CDghprRtTuU",
		stopShort:   "elV",
		longNoArg:   strSet("askpass", "background", "bell", "set-home", "login", "reset-timestamp", "remove-timestamp", "non-interactive", "preserve-groups", "shell", "stdin", "validate"),
		longArg:     strSet("close-from", "chdir", "group", "host", "prompt", "role", "chroot", "type", "command-timeout", "user", "other-user"),
		longOptVal:  strSet("preserve-env"),
		stopLong:    strSet("edit", "list"),
		skipAssigns: true,
	},
	"doas": {
		shortNoArg: "Lns",
		shortArg:   "au",
		stopShort:  "C",
	},
	"watch": {
		shortNoArg:  "bcCegprtwx",
		shortArg:    "nq",
		shortOptAmb: "d",
		longNoArg:   strSet("beep", "color", "no-color", "errexit", "chgexit", "precise", "no-rerun", "no-title", "no-wrap", "exec"),
		longArg:     strSet("interval", "equexit"),
		longOptVal:  strSet("differences"),
	},
	"flock": {
		shortNoArg:   "sxeunFo",
		shortArg:     "wE",
		longNoArg:    strSet("shared", "exclusive", "unlock", "nb", "nonblock", "nonblocking", "no-fork", "close", "verbose", "fcntl"),
		longArg:      strSet("timeout", "wait", "conflict-exit-code", "start", "length", "fd"),
		posBeforeCmd: 1, // LOCKFILE
	},
	"strace": {
		shortNoArg: "cCdfFikqrtTvwxyYzZ",
		shortArg:   "abeEIoOpPsSuUX",
		longNoArg:  strSet("summary-only", "summary", "debug", "follow-forks", "instruction-pointer", "stack-traces", "quiet", "relative-timestamps", "absolute-timestamps", "syscall-times", "no-abbrev", "summary-wall-clock", "hex", "decode-fds", "decode-pids", "successful-only", "failed-only"),
		longArg:    strSet("columns", "detach-on", "trace", "env", "interruptible", "output", "output-separately", "attach", "trace-path", "string-limit", "summary-sort-by", "user", "signal", "status", "inject", "fault", "raw", "read", "write", "abbrev", "verbose", "silence", "strings-in-hex", "const-print-style"),
	},
	"ltrace": {
		shortNoArg: "bcCfiLrStT",
		shortArg:   "aADeFlnopsuwx",
		longNoArg:  strSet("no-signals", "demangle", "syscalls"),
		longArg:    strSet("align", "arraylen", "config", "debug", "library", "indent", "output", "attach", "strsize", "username", "where"),
	},
	"xargs": {
		shortNoArg:  "0oprtx",
		shortArg:    "adEILnPsR",
		shortOptAtt: "ei",
		shortOptAmb: "l",
		longNoArg:   strSet("null", "open-tty", "interactive", "no-run-if-empty", "verbose", "exit", "show-limits"),
		longArg:     strSet("arg-file", "delimiter", "max-args", "max-procs", "max-chars", "process-slot-var"),
		longOptVal:  strSet("replace", "eof", "max-lines"), // optional value, only after "=": the next word is the command
	},
	"busybox": {
		stopLong: strSet("list", "list-full", "list-modules", "install"),
	},
	// The simple launchers below run their first positional argument as a
	// command, the same shape as busybox. The always-allow denylist already
	// names them as launchers; without a spec here an argv deny or ask rule
	// never saw the wrapped command.
	"toybox": {
		stopLong: strSet("list", "version", "help"),
	},
	"unbuffer": {
		shortNoArg: "p",
		stopShort:  "h",
	},
	"rlwrap": {
		shortNoArg:  "cEiNnoRrU",
		shortArg:    "bCDefFgHlLMOPQqSstwz",
		shortOptAtt: "aAmp",
		stopShort:   "hv",
		longNoArg:   strSet("complete-filenames", "always-echo", "case-insensitive", "no-children", "one-shot", "no-warnings"),
		longArg:     strSet("break-chars", "command-name", "history-no-dupes", "file", "forget-matching", "history-filename", "histsize", "logfile", "multi-line-ext", "only-cook", "pre-given", "quote-characters", "substitute-prompt", "term-name", "wait-before-prompt", "filter"),
		longOptVal:  strSet("always-readline", "ansi-colour-aware", "multi-line", "prompt-colour"),
		stopLong:    strSet("help", "version"),
	},
	"proxychains": {
		shortNoArg: "q",
		shortArg:   "f",
		stopShort:  "h",
	},
	"proxychains4": {
		shortNoArg: "q",
		shortArg:   "f",
		stopShort:  "h",
	},
	"torsocks": {
		shortNoArg: "idq",
		shortArg:   "upaP",
		stopShort:  "hv",
		longNoArg:  strSet("shell", "isolate", "debug", "quiet"),
		longArg:    strSet("user", "pass", "address", "port", "conf-file"),
		stopLong:   strSet("help", "version"),
	},
	"ssh-agent": {
		shortNoArg: "csd",
		shortArg:   "atPE",
		stopShort:  "k",
	},
	"sshpass": {
		shortNoArg: "ev",
		shortArg:   "fdpP",
		stopShort:  "Vh",
	},
	"proot": {
		shortNoArg: "0L",
		shortArg:   "rbmqwvkSRi",
		stopShort:  "hV",
		longNoArg:  strSet("root-id", "link2symlink", "kill-on-exit", "sysvipc", "mixed-mode"),
		longArg:    strSet("rootfs", "bind", "mount", "qemu", "pwd", "cwd", "verbose", "kernel-release", "change-id"),
		stopLong:   strSet("help", "version"),
	},
	"prlimit": {
		shortOptAtt: "cdefilmnqrstuvy",
		shortArg:    "p",
		stopShort:   "hV",
		longNoArg:   strSet("noheadings", "raw", "verbose"),
		longArg:     strSet("pid", "output"),
		longOptVal:  strSet("as", "core", "cpu", "data", "fsize", "locks", "memlock", "msgqueue", "nice", "nofile", "nproc", "rss", "rtprio", "rttime", "sigpending", "stack"),
		stopLong:    strSet("help", "version"),
	},
	"setarch": {
		shortNoArg:   "vR3BIFLXZ",
		stopShort:    "hV",
		longNoArg:    strSet("verbose", "addr-no-randomize", "fdpic-funcptrs", "mmap-page-zero", "addr-compat-layout", "read-implies-exec", "addr-limit-32bit", "short-inode", "whole-seconds", "sticky-timeouts", "addr-limit-3gb", "uname-2.6"),
		stopLong:     strSet("help", "version", "list", "show"),
		posBeforeCmd: 1,
	},
	"linux32": {
		shortNoArg: "vR3BIFLXZ",
		stopShort:  "hV",
		longNoArg:  strSet("verbose", "addr-no-randomize", "fdpic-funcptrs", "mmap-page-zero", "addr-compat-layout", "read-implies-exec", "addr-limit-32bit", "short-inode", "whole-seconds", "sticky-timeouts", "addr-limit-3gb", "uname-2.6"),
		stopLong:   strSet("help", "version", "list", "show"),
	},
	"linux64": {
		shortNoArg: "vR3BIFLXZ",
		stopShort:  "hV",
		longNoArg:  strSet("verbose", "addr-no-randomize", "fdpic-funcptrs", "mmap-page-zero", "addr-compat-layout", "read-implies-exec", "addr-limit-32bit", "short-inode", "whole-seconds", "sticky-timeouts", "addr-limit-3gb", "uname-2.6"),
		stopLong:   strSet("help", "version", "list", "show"),
	},
	"uname26": {
		shortNoArg: "vR3BIFLXZ",
		stopShort:  "hV",
		longNoArg:  strSet("verbose", "addr-no-randomize", "fdpic-funcptrs", "mmap-page-zero", "addr-compat-layout", "read-implies-exec", "addr-limit-32bit", "short-inode", "whole-seconds", "sticky-timeouts", "addr-limit-3gb", "uname-2.6"),
		stopLong:   strSet("help", "version", "list", "show"),
	},
	// screen -L and -l take no value; -Logfile, -ls/-list, -wipe and
	// the -X/-Q remote-control modes are handled in
	// stripOneWrapperCandidates, which the flag tables cannot express.
	"screen": {
		shortNoArg:  "aADdfilmOPqRUL",
		shortArg:    "cehpSstT",
		shortOptAmb: "rx",
		stopShort:   "v",
	},
	"chroot": {
		longNoArg:    strSet("skip-chdir"),
		longArg:      strSet("userspec", "groups"),
		posBeforeCmd: 1, // NEWROOT
	},
	"parallel": {
		shortNoArg: "0kmquvXi",
		shortArg:   "jnNPILSadEC",
		longNoArg:  strSet("null", "keep-order", "quote", "ungroup", "verbose", "bar", "eta", "progress", "no-notice", "will-cite", "plain", "pipe", "pipepart", "line-buffer", "group", "dry-run", "shuf", "link", "xargs"),
		longArg:    strSet("jobs", "max-args", "max-procs", "max-lines", "sshlogin", "sshloginfile", "basefile", "transferfile", "total-jobs", "block", "recstart", "recend", "compress-program", "use-compress-program", "nice", "sshdelay", "arg-file", "delimiter", "colsep", "tagstring", "timeout", "delay", "retries", "results", "joblog", "workdir", "wd", "env", "halt", "memfree", "load"),
		longOptVal: strSet("tag"),
	},
	"unshare": {
		shortNoArg: "muinpUCTfrc",
		shortArg:   "RwSGl",
		longNoArg:  strSet("fork", "map-root-user", "map-current-user", "map-auto", "keep-caps"),
		longArg:    strSet("map-user", "map-group", "map-users", "map-groups", "propagation", "setgroups", "root", "wd", "setuid", "setgid", "load-interp", "monotonic", "boottime"),
		longOptVal: strSet("mount", "uts", "ipc", "net", "pid", "user", "cgroup", "time", "kill-child", "mount-proc", "mount-binfmt"),
	},
	"setpriv": {
		stopShort: "d",
		longNoArg: strSet("nnp", "no-new-privs", "keep-groups", "clear-groups", "init-groups", "reset-env"),
		longArg:   strSet("ambient-caps", "inh-caps", "bounding-set", "groups", "ruid", "euid", "reuid", "rgid", "egid", "regid", "securebits", "pdeathsig", "selinux-label", "apparmor-profile", "landlock-access", "landlock-rule", "seccomp-filter"),
		stopLong:  strSet("dump", "list-caps"),
	},
	"nsenter": {
		shortNoArg:  "aeFZc",
		shortArg:    "tSGW",
		shortOptAtt: "muinpUCTrw",
		longNoArg:   strSet("all", "env", "no-fork", "follow-context", "join-cgroup", "preserve-credentials", "keep-caps", "user-parent"),
		longArg:     strSet("target", "setuid", "setgid", "wdns"),
		longOptVal:  strSet("mount", "uts", "ipc", "net", "pid", "user", "cgroup", "time", "root", "wd"),
	},
	"systemd-run": {
		shortNoArg: "rtPqGdS",
		shortArg:   "upEMHC",
		longNoArg:  strSet("user", "system", "scope", "remain-after-exit", "pty", "pipe", "quiet", "wait", "collect", "same-dir", "shell", "no-block", "no-ask-password", "send-sighup", "verbose"),
		longArg:    strSet("unit", "property", "description", "slice", "setenv", "uid", "gid", "nice", "working-directory", "machine", "host", "capsule", "service-type", "path-property", "socket-property", "timer-property", "on-active", "on-boot", "on-startup", "on-unit-active", "on-unit-inactive", "on-calendar"),
	},
	"firejail":  {},
	"catchsegv": {},
	"pkexec": {
		longNoArg: strSet("disable-internal-agent", "keep-cwd"),
		longArg:   strSet("user"),
	},
	// su, runuser and script run a -c command line; see runnerMatchesArgv.
	"su": {
		shortNoArg: "flmpP",
		shortArg:   "gGsw",
		longNoArg:  strSet("login", "preserve-environment", "fast", "pty"),
		longArg:    strSet("group", "supp-group", "shell", "whitelist-environment"),
	},
	"runuser": {
		shortNoArg: "flmpP",
		shortArg:   "gGswu",
		longNoArg:  strSet("login", "preserve-environment", "fast", "pty"),
		longArg:    strSet("group", "supp-group", "shell", "whitelist-environment", "user"),
	},
	"script": {
		shortNoArg: "aefqkhV",
		shortArg:   "BEIOTmo",
		longArg:    strSet("log-in", "log-out", "log-io", "log-timing", "logging-format", "echo", "output-limit"),
	},
	// numactl runs the rest of its argv under a NUMA policy. The
	// --show and --hardware modes only report the policy and topology,
	// and the shared-memory modes operate on a segment, so none of
	// them runs a command.
	"numactl": {
		shortNoArg: "lab",
		shortArg:   "ipmNCPcw",
		stopShort:  "sH",
		longNoArg: strSet("localalloc", "all", "balancing", "strict", "touch", "huge",
			"verify", "dump", "dumpshm"),
		longArg: strSet("interleave", "preferred", "preferred-many", "membind",
			"cpunodebind", "physcpubind", "offset", "length", "shmmode", "shmid"),
		// --file and --shm select a shared-memory segment: that
		// path returns without executing any trailing words.
		stopLong: strSet("show", "hardware", "file", "shm"),
	},
	// runcon runs the rest of its argv in a SELinux context, given
	// either by the -u/-r/-t/-l options or as a leading CONTEXT
	// positional; stripOneWrapperCandidates adds the second reading
	// for the positional form.
	"runcon": {
		shortNoArg: "c",
		shortArg:   "urtl",
		longNoArg:  strSet("compute"),
		longArg:    strSet("user", "role", "type", "range"),
	},
	// aa-exec runs the rest of its argv under an AppArmor profile.
	"aa-exec": {
		shortNoArg: "div",
		shortArg:   "pn",
		stopShort:  "h",
		longNoArg:  strSet("debug", "immediate", "verbose"),
		longArg:    strSet("profile", "namespace"),
	},
	// chpst (runit) runs the rest of its argv with a changed process
	// state: user, environment directory, resource limits, root.
	"chpst": {
		shortNoArg: "vP012",
		shortArg:   "uUemdopfcrslt/nbCL",
		stopShort:  "h",
	},
	// xvfb-run runs the rest of its argv in a virtual X server.
	"xvfb-run": {
		shortNoArg: "al",
		shortArg:   "efnpsw",
		stopShort:  "h",
		longNoArg:  strSet("auto-servernum", "listen-tcp"),
		longArg: strSet("error-file", "auth-file", "server-num",
			"xauth-protocol", "server-args", "wait"),
	},
	// dbus-run-session runs the rest of its argv with a private
	// session bus.
	"dbus-run-session": {
		longArg: strSet("dbus-daemon", "config-file"),
	},
	// eatmydata runs the rest of its argv with fsync disabled; it
	// takes no options of its own.
	"eatmydata": {},
	// chronic (moreutils) runs the rest of its argv and only shows
	// the output when the command fails.
	"chronic": {
		shortNoArg: "ve",
		stopShort:  "h",
	},
	// faketime runs the command after its timestamp positional under
	// a faked clock. -f selects the advanced timestamp format and -m
	// the multithreaded library; neither takes a value, so the next
	// word is still the timestamp.
	"faketime": {
		shortNoArg:   "fmx",
		longNoArg:    strSet("exclude-monotonic", "freeze", "disable-shm"),
		longArg:      strSet("date-prog"),
		posBeforeCmd: 1, // TIMESTAMP
	},
	// gosu and su-exec drop to the user (and group) named by their
	// user-spec positional and exec the command after it. Neither
	// parses options: the user-spec is the first argument however
	// it is spelled, so a dash-led numeric spec such as -0 is uid
	// 0, not an option. gosu alone answers an exact leading -h,
	// -? or --help by printing usage, and -v or --version by
	// printing its version, running nothing either way.
	"gosu": {
		noOptions:    true,
		stopExact:    strSet("-h", "-?", "--help", "-v", "--version"),
		posBeforeCmd: 1, // user-spec
	},
	"su-exec": {
		noOptions:    true,
		posBeforeCmd: 1, // user-spec
	},
	// The daemontools chain utilities run the rest of their argv
	// after changing the process state, the counterparts of the
	// chpst modes above: setuidgid and envuidgid take an account
	// positional, envdir a directory positional, softlimit only
	// limit options, setlock a lock file positional after its
	// mode flags, and pgrphack nothing at all. setuidgid and
	// envuidgid parse no options either: the account is the first
	// argument however it is spelled, and pgrphack runs its first
	// argument as the command.
	"setuidgid": {
		noOptions:    true,
		posBeforeCmd: 1, // account
	},
	"envuidgid": {
		noOptions:    true,
		posBeforeCmd: 1, // account
	},
	"envdir": {
		// envdir takes its directory from its first argument
		// and parses no options, so a directory named -- or
		// -x is still the directory and the next word is the
		// command.
		noOptions:    true,
		posBeforeCmd: 1, // directory
	},
	"softlimit": {
		shortArg: "acdflmoprst",
	},
	"setlock": {
		shortNoArg:   "nNxX",
		posBeforeCmd: 1, // lock file
	},
	"pgrphack": {
		noOptions: true,
	},
	// The dynamic loader runs the program named after its options,
	// under any of its names (ld.so, ld-linux-x86-64.so.2,
	// ld-musl-x86_64.so.1); canonicalWrapperProg folds those names
	// to this entry. The list and verify modes inspect a program
	// without running it.
	"ld.so": {
		longNoArg: strSet("inhibit-cache"),
		longArg:   strSet("library-path", "preload", "argv0", "inhibit-rpath", "audit"),
		stopLong:  strSet("list", "verify", "list-diagnostics", "list-tunables"),
	},
}

// runconContextOption resolves a runcon long-option name to the
// context option it names. GNU getopt_long accepts any unique prefix
// (--ty for --type), so matching exact names only would miss the
// abbreviated forms. An ambiguous prefix such as --r (role or range)
// resolves to nothing and falls through to the unknown-option
// handling, which keeps both readings.
func runconContextOption(base string) (string, bool) {
	if base == "" {
		return "", false
	}
	match := ""
	for _, opt := range []string{"compute", "user", "role", "type", "range"} {
		if opt == base {
			return opt, true
		}
		if strings.HasPrefix(opt, base) {
			if match != "" {
				return "", false
			}
			match = opt
		}
	}
	return match, match != ""
}

// canonicalWrapperProg folds the dynamic loader's many names to the
// one wrapperSpecs entry, using the same normalisation as the
// always-allow denylist, and returns every other program name
// unchanged.
func canonicalWrapperProg(prog string) string {
	switch argvProgramName(prog) {
	case "ld.so", "ld-linux", "ld-musl":
		return "ld.so"
	}
	return prog
}

// stripOneWrapperCandidates returns the possible wrapped-command slices after
// stripping prog's options, assignments, and required positional arguments.
// For unambiguous known options it returns one slice; for optional-argument
// flags (such as xargs -l) or unknown options on a known wrapper it tries both
// 0-arg and 1-arg interpretations up to argvMaxWrapperCandidates; truncated
// reports that more were left out. Each start position is walked once, so the
// work stays linear in the number of words. A word built at run time where an
// option or the command may sit ends the options: it may be the command.
func stripOneWrapperCandidates(prog string, args []callWord) (out [][]callWord, truncated bool) {
	spec, ok := wrapperSpecs[prog]
	if !ok {
		return nil, false
	}
	if spec.noOptions {
		// The wrapper parses no options, so its positional
		// arguments come first however they are spelled: a
		// leading -- is the positional itself, not an option
		// terminator, and a dash-led word is not an option.
		// Only an exact stopExact first argument (gosu -h or
		// -v) runs nothing; every other first argument is
		// positional.
		if len(args) > 0 && args[0].Literal && spec.stopExact[args[0].Value] {
			return nil, false
		}
		if len(args) <= spec.posBeforeCmd {
			return nil, false
		}
		return [][]callWord{args[spec.posBeforeCmd:]}, false
	}
	seenIdx := map[int]bool{}
	// A walk is identified by its start position and, for screen, the
	// remote-control mode and session-selector state in force there:
	// -X and -Q only set a mode and option parsing continues after
	// them, and -S only consumes a value while no selector is set,
	// so the same position can be reached with different state on
	// ambiguous branches.
	type walkKey struct {
		i          int
		remote     byte
		selector   bool
		contextOpt bool
	}
	visited := map[walkKey]bool{}
	// addCandidateKey records a wrapped-command candidate,
	// deduplicated by key. Suffix candidates key on their start
	// position in args; a candidate whose first word was rewritten
	// (a screen exec fdpat attached to the command name) keys on the
	// negated start position so it cannot collide with a suffix.
	addCandidateKey := func(cand []callWord, key int) {
		if len(cand) == 0 {
			return
		}
		if len(out) >= argvMaxWrapperCandidates {
			truncated = true
			return
		}
		if seenIdx[key] {
			return
		}
		seenIdx[key] = true
		out = append(out, cand)
	}
	addCandidate := func(cand []callWord) {
		addCandidateKey(cand, len(args)-len(cand))
	}
	var walk func(i int, remote byte, selector, contextOpt bool)
	walk = func(i int, remote byte, selector, contextOpt bool) {
		if visited[walkKey{i, remote, selector, contextOpt}] {
			return
		}
		visited[walkKey{i, remote, selector, contextOpt}] = true
		if len(out) >= argvMaxWrapperCandidates {
			truncated = true
			return
		}
		for i < len(args) {
			if !args[i].Literal {
				break
			}
			tok := args[i].Value
			if tok == "--" {
				i++
				break
			}
			if tok == "-" {
				// Screen's option loop skips a bare "-" and keeps
				// parsing the words after it as options.
				if spec.allowBareMin || prog == "screen" {
					i++
					continue
				}
				break
			}
			if !strings.HasPrefix(tok, "-") {
				break
			}
			if strings.HasPrefix(tok, "--") {
				name := tok[2:]
				if prog == "runcon" {
					// A context option suppresses the positional
					// CONTEXT reading at the end of the walk:
					// the first positional word is then the
					// command itself, however many colons its
					// name carries. Abbreviated forms count
					// too, and their value is consumed here so
					// the separate form (--ty httpd_t) does not
					// fall into the unknown-option fallback.
					base, _, hasValue := strings.Cut(name, "=")
					if opt, ok := runconContextOption(base); ok {
						contextOpt = true
						if opt == "compute" || hasValue {
							i++
							continue
						}
						if i+1 >= len(args) {
							return
						}
						i += 2
						continue
					}
				}
				if flagName, _, ok := strings.Cut(name, "="); ok {
					if spec.stopLong[flagName] {
						return
					}
					// Known or unknown --flag=val consumes one token.
					i++
					continue
				}
				if name == "help" || name == "version" || spec.stopLong[name] {
					return
				}
				if spec.longNoArg[name] || spec.longOptVal[name] {
					i++
					continue
				}
				if spec.longArg[name] {
					if i+1 >= len(args) {
						return
					}
					i += 2
					continue
				}
				// Unknown long option without "=": try both 0-arg and 1-arg.
				walk(i+1, remote, selector, contextOpt)
				if i+1 < len(args) {
					walk(i+2, remote, selector, contextOpt)
				}
				return
			}

			// A faketime relative timestamp (-1, -2d, -.5) is the
			// positional, not an option cluster.
			if prog == "faketime" && isFaketimeRelativeTimestamp(tok) {
				break
			}

			if prog == "screen" {
				// Listing and wipe modes run nothing: their operand
				// is a session filter, not a wrapped command.
				if screenModeToken(spec, tok, "ls", "list", "wipe") {
					return
				}
				// -Logfile takes the next word as its file; plain
				// -L (logging on) takes no value at all. A remote
				// mode bundled before it (-XLogfile) still counts,
				// even though the token never reaches the flag loop.
				if screenModeToken(spec, tok, "Logfile") {
					for k := 1; k+len("Logfile") < len(tok); k++ {
						if tok[k] == 'Q' {
							remote = 'Q'
						} else if tok[k] == 'X' && remote == 0 {
							remote = 'X'
						}
					}
					if i+1 >= len(args) {
						return
					}
					i += 2
					continue
				}
			}
			flags := tok[1:]
			if spec.allowNumFlag && isAllDigits(flags) {
				i++
				continue
			}
			// consumed counts the words after this token taken as
			// option values: screen's next-word flags can each take
			// one inside a single cluster, so a bool is not enough.
			consumed := 0
			ambiguousNext := false
			unknownNext := false
			for j := 0; j < len(flags); j++ {
				ch := flags[j]
				if prog == "runcon" && strings.IndexByte("curtl", ch) >= 0 {
					contextOpt = true
				}
				switch {
				case prog == "screen" && (ch == 'X' || ch == 'Q'):
					// Remote control is a mode, not a value: -X
					// and -Q set it and option parsing continues
					// with the rest of this token and the words
					// after it, so -Xexec parses on into -e with
					// the value xec and -X -- exec still reaches
					// the exec command. The first positional word
					// is the internal command, handled below.
					// Query mode dominates: -Q only allows query
					// commands (echo, info, windows, ...), so it
					// never launches anything even with -X.
					if ch == 'Q' || remote == 0 {
						remote = ch
					}
					continue
				case prog == "screen" && ch == 'l' && j+1 < len(flags) && (flags[j+1] == 's' || flags[j+1] == 'i'):
					// A listing mode bundled after flags the
					// mode-token check does not accept as a
					// prefix, such as the r in -rXls. Listing
					// wins over remote control and runs nothing.
					return
				case prog == "screen" && ch == 'w' && flags[j+1:] == "ipe":
					// The wipe mode bundled the same way.
					return
				case strings.IndexByte(spec.stopShort, ch) >= 0:
					return
				case strings.IndexByte(spec.shortNoArg, ch) >= 0:
					continue
				case strings.IndexByte(spec.shortOptAtt, ch) >= 0:
					j = len(flags)
				case strings.IndexByte(spec.shortOptAmb, ch) >= 0:
					if prog == "screen" && (ch == 'r' || ch == 'x') {
						// Screen's r and x take an optional
						// operand from the next word, never
						// an attached value, and the rest of
						// the cluster still parses: -rXls
						// reaches the listing mode instead
						// of swallowing it. Screen reads the
						// operand here, in cluster order, only
						// while no session selector is set and
						// the next word does not start with '-':
						// deferring it past later flags assigns
						// the wrong words, so in -rt work -Q
						// work is the session and -Q the title,
						// and in -rS work the S then consumes
						// nothing. The selector state set here
						// is the same state that gates -S below.
						if !selector && i+1+consumed < len(args) && optAmbMayConsume(prog, args[i+1+consumed]) {
							consumed++
							selector = true
						}
					} else if j+1 < len(flags) {
						// Attached value (e.g. -l5) consumes the rest of this token.
						j = len(flags)
					} else {
						// Bare flag: try treating as no-arg AND (if a next token
						// could be its optional argument) consuming the next token.
						ambiguousNext = true
					}
				case strings.IndexByte(spec.shortArg, ch) >= 0:
					// Screen reads the values of h, s, S, T and
					// t from the next word even when flag
					// letters follow them in this token, and
					// those letters still parse: -tX sets
					// remote mode, -SX names the session and
					// then sets it, and the letters in
					// -ttitle are flags, so the word after it
					// is the title. Each such flag consumes
					// its own word. c, e and p keep the
					// attached form. S is the exception once
					// a session selector is set: it then
					// consumes nothing at all, so in
					// -S work -S rm the rm is the command.
					nextWord := prog == "screen" && strings.IndexByte("hsSTt", ch) >= 0
					if nextWord && ch == 'S' && selector {
						continue
					}
					if j+1 < len(flags) && !nextWord {
						j = len(flags)
					} else {
						if i+1+consumed >= len(args) {
							return
						}
						consumed++
						if nextWord && ch == 'S' {
							selector = true
						}
					}
				default:
					// Unknown short flag on a known wrapper: try both 0-arg and 1-arg.
					unknownNext = true
					j = len(flags)
				}
			}
			if unknownNext {
				walk(i+1+consumed, remote, selector, contextOpt)
				if i+1+consumed < len(args) {
					walk(i+2+consumed, remote, selector, contextOpt)
				}
				return
			}
			if ambiguousNext {
				// Interpretation 1: no-arg.
				walk(i+1+consumed, remote, selector, contextOpt)
				// Interpretation 2: consumes next token as optional value
				// (e.g. xargs -l 5 nmap, watch -d permanent nmap).
				// Screen never reaches here: its r and x operands are
				// read in cluster order above.
				if i+1+consumed < len(args) && optAmbMayConsume(prog, args[i+1+consumed]) {
					walk(i+2+consumed, remote, selector, contextOpt)
				}
				return
			}
			i += 1 + consumed
		}

		if prog == "screen" && remote != 0 {
			// The first positional word is an internal screen
			// command and the remaining words are its operands,
			// not a wrapped command. Query mode never launches
			// anything. With -X, only the exec and screen
			// commands launch their operands as a real command;
			// keep those, drop the rest. A leading @ or - on the
			// command name only suppresses messages.
			if remote == 'Q' || i >= len(args) {
				return
			}
			control := args[i]
			operands := args[i+1:]
			if !control.Literal {
				// Built at run time: it may be exec or
				// screen, so keep the raw operands for the
				// plain exec form. The window-number and
				// exec fdpat rewrites cannot run without
				// knowing which command it is, so mark the
				// argv unresolved and let the caller see a
				// possible match.
				truncated = true
				addCandidate(operands)
				return
			}
			name := strings.TrimPrefix(control.Value, "@")
			name = strings.TrimPrefix(name, "-")
			switch name {
			case "exec":
				screenExecCandidates(operands, i+1, addCandidateKey)
			case "screen":
				screenInternalCandidates(operands, i+1, addCandidateKey)
			}
			return
		}
		if spec.skipAssigns {
			for i < len(args) && args[i].AssignLike {
				i++
			}
		}
		if spec.posBeforeCmd > 0 {
			if i+spec.posBeforeCmd > len(args) {
				return
			}
			i += spec.posBeforeCmd
		}
		if i >= len(args) {
			return
		}
		addCandidate(args[i:])
		// runcon also takes the context as a leading positional in
		// user:role:type[:range] form, with the command after it,
		// but only when no context option was given: with -c, -u,
		// -r, -t or -l (or their long forms) the first positional
		// word is the command itself, so a colon-named command
		// must not spawn a second reading starting at its first
		// argument. A bare "--" sets no context, so the positional
		// reading survives it.
		if prog == "runcon" && !contextOpt && i+1 < len(args) && args[i].Literal &&
			strings.Count(args[i].Value, ":") >= 2 {
			addCandidate(args[i+1:])
		}
	}
	walk(0, 0, false, false)
	return out, truncated
}

// screenModeToken reports whether tok is one of screen's multi-letter
// single-dash modes (-ls, -list, -wipe, -Logfile), optionally bundled
// after no-argument flags such as -dm or a remote mode such as -X. A
// mode word sitting in an option value position never reaches here: the
// walk skips consumed values, and a value-taking flag bundled before it
// (the t in -tls) makes the prefix check fail.
func screenModeToken(spec wrapperSpec, tok string, modes ...string) bool {
	flags := tok[1:]
	for _, mode := range modes {
		if !strings.HasSuffix(flags, mode) {
			continue
		}
		prefix := flags[:len(flags)-len(mode)]
		bundled := true
		for k := 0; k < len(prefix); k++ {
			if strings.IndexByte(spec.shortNoArg, prefix[k]) < 0 && prefix[k] != 'X' && prefix[k] != 'Q' {
				bundled = false
				break
			}
		}
		if bundled {
			return true
		}
	}
	return false
}

// screenExecCandidates records the command screen's exec command runs.
// Its first operand may carry an fdpat: a run of . ! and : characters
// (stdin, stdout and stderr wiring), optionally followed by |. Screen
// scans that run off the front of the word, gives back any trailing
// dots when a command name follows in the same word, and treats what
// remains as the command, so ::: and !..| as whole words and !rm and
// :::rm attached all name the word after them. A word with no such
// prefix, such as the numeric name 1.5, is the command itself. start
// is the position of operands in the original argument list, used only
// to key candidates for deduplication.
func screenExecCandidates(operands []callWord, start int, add func(cand []callWord, key int)) {
	if len(operands) == 0 {
		return
	}
	if !operands[0].Literal {
		add(operands, start)
		return
	}
	// Screen skips leading spaces in the word before scanning it.
	s := strings.TrimLeft(operands[0].Value, " ")
	k := 0
	for k < len(s) && (s[k] == ':' || s[k] == '.' || s[k] == '!') {
		k++
	}
	if k < len(s) && s[k] != '|' {
		for k > 0 && s[k-1] == '.' {
			k--
		}
	}
	if k < len(s) && s[k] == '|' {
		k++
	}
	switch {
	case k >= len(s):
		// The whole word was the fdpat; the command follows it.
		add(operands[1:], start+1)
	case k == 0 && s == operands[0].Value:
		add(operands, start)
	default:
		cand := make([]callWord, 0, len(operands))
		cand = append(cand, callWord{Value: s[k:], Literal: true})
		cand = append(cand, operands[1:]...)
		add(cand, -start-1)
	}
}

// screenInternalCandidates records the command screen's internal screen
// command runs in a new window. It does not use the executable's option
// grammar: only the second character of each dash word is examined, so
// -ls, -list and -wipe are ignored options rather than listing modes,
// -S and -Logfile take no value, and an unknown option is skipped with
// a message. The -t, -T and -h options take a value, attached or in
// the next word; a word starting -- ends the options. The first word
// after the options goes through IsNumColon, which truncates it at
// its final colon: digits there (2, or 2:title) make it the window
// number, and when the check fails the truncation stands, so rm:label
// runs rm and 2:job:part runs 2:job with the next word as argument.
// start is the position of operands in the original argument list,
// used only to key the candidate for deduplication.
func screenInternalCandidates(operands []callWord, start int, add func(cand []callWord, key int)) {
	i := 0
	for i < len(operands) {
		if !operands[i].Literal {
			break
		}
		tok := operands[i].Value
		if !strings.HasPrefix(tok, "-") {
			break
		}
		if strings.HasPrefix(tok, "--") {
			i++
			break
		}
		if len(tok) == 2 && (tok[1] == 't' || tok[1] == 'T' || tok[1] == 'h') {
			// The value is the next word; with no next word
			// there is no command either.
			i += 2
			continue
		}
		i++
	}
	if i < len(operands) && operands[i].Literal {
		processed, isWindow := screenWindowOperand(operands[i].Value)
		switch {
		case isWindow:
			i++
		case processed != operands[i].Value:
			// Emit the truncated command word in a fresh
			// slice: the shared argument slice keeps the
			// operand as written. The negated key keeps
			// this rewritten candidate from colliding
			// with a suffix candidate at the same spot.
			cand := make([]callWord, 0, len(operands)-i)
			cand = append(cand, callWord{Value: processed, Literal: true})
			cand = append(cand, operands[i+1:]...)
			add(cand, -(start+i)-1)
			return
		}
	}
	if i < len(operands) {
		add(operands[i:], start+i)
	}
}

// screenWindowOperand applies screen's IsNumColon to the first operand
// of the internal screen command: it truncates s at its final colon
// and reports the truncated word plus whether screen consumes it as a
// window number (digits, optionally followed by :title in the word as
// written). Screen's IsNum also accepts the empty string, so a
// :title operand is window zero. The truncation stands either way,
// so a non-numeric result is the command screen runs.
func screenWindowOperand(s string) (processed string, isWindow bool) {
	processed = s
	if idx := strings.LastIndexByte(s, ':'); idx >= 0 {
		processed = s[:idx]
	}
	return processed, processed == "" || isAllDigits(processed)
}

func optAmbMayConsume(prog string, next callWord) bool {
	if !next.Literal {
		return true
	}
	switch prog {
	case "xargs":
		return isAllDigits(next.Value)
	case "watch":
		return next.Value == "permanent" || next.Value == "cumulative"
	default:
		return !strings.HasPrefix(next.Value, "-")
	}
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// watchUsesExec reports whether watch's stripped option slice includes -x or
// --exec, in which case watch(1) invokes the command directly via execvp
// instead of passing the joined arguments to sh -c.
func watchUsesExec(opts []callWord) bool {
	for i := 0; i < len(opts); i++ {
		if !opts[i].Literal {
			continue
		}
		v := opts[i].Value
		if v == "--" {
			return false
		}
		if v == "--exec" {
			return true
		}
		if strings.HasPrefix(v, "--") {
			name := v[2:]
			if !strings.Contains(name, "=") && (name == "interval" || name == "equexit") {
				i++
			}
			continue
		}
		if !strings.HasPrefix(v, "-") || len(v) < 2 {
			continue
		}
		for j := 1; j < len(v); j++ {
			c := v[j]
			if c == 'x' {
				return true
			}
			if c == 'n' || c == 'q' {
				if j == len(v)-1 {
					i++
				}
				break
			}
			if c == 'd' {
				if j < len(v)-1 {
					break
				}
				if i+1 < len(opts) && optAmbMayConsume("watch", opts[i+1]) {
					i++
				}
				break
			}
		}
	}
	return false
}

var (
	bwrapOpt0 = strSet(
		"unshare-all", "share-net", "unshare-user", "unshare-user-try",
		"unshare-ipc", "unshare-pid", "unshare-net", "unshare-uts",
		"unshare-cgroup", "unshare-cgroup-try", "disable-userns",
		"assert-userns-disabled", "clearenv", "new-session",
		"die-with-parent", "as-pid-1", "level-prefix",
	)
	bwrapOpt1 = strSet(
		"userns", "userns2", "pidns", "uid", "gid", "hostname", "chdir",
		"unsetenv", "lock-file", "sync-fd", "proc", "dev", "tmpfs", "mqueue",
		"dir", "remount-ro", "perms", "size", "exec-label", "file-label",
		"block-fd", "userns-block-fd", "info-fd", "json-status-fd", "seccomp",
		"add-seccomp-fd", "cap-add", "cap-drop", "overlay-src", "tmp-overlay",
		"ro-overlay",
	)
	bwrapOpt2 = strSet(
		"bind", "bind-try", "dev-bind", "dev-bind-try", "ro-bind",
		"ro-bind-try", "bind-fd", "ro-bind-fd", "symlink", "setenv",
		"file", "bind-data", "ro-bind-data", "chmod",
	)
	bwrapOpt3 = strSet("overlay")
)

// bwrapMatchesArgv unwraps bubblewrap's 0-, 1-, 2-, and 3-argument options and
// matches the trailing command, failing closed on unknown or runtime options
// (including --args FD, which reads extra arguments from a file descriptor).
func bwrapMatchesArgv(w *argvWalk, args []callWord, depth int) bool {
	i := 0
	for i < len(args) {
		if !args[i].Literal {
			w.possible = true
			return false
		}
		tok := args[i].Value
		if tok == "--" {
			i++
			break
		}
		if !strings.HasPrefix(tok, "-") || tok == "-" {
			break
		}
		if !strings.HasPrefix(tok, "--") {
			w.possible = true
			return false
		}
		name := tok[2:]
		if name == "help" || name == "version" {
			return false
		}
		if name == "args" {
			w.possible = true
			if i+1 < len(args) {
				i += 2
				continue
			}
			return false
		}
		switch {
		case bwrapOpt0[name]:
			i++
		case bwrapOpt1[name]:
			if i+1 >= len(args) {
				return false
			}
			i += 2
		case bwrapOpt2[name]:
			if i+2 >= len(args) {
				return false
			}
			i += 3
		case bwrapOpt3[name]:
			if i+3 >= len(args) {
				return false
			}
			i += 4
		default:
			w.possible = true
			return false
		}
	}
	if i >= len(args) {
		return false
	}
	return callMatchesArgv(w, args[i:], depth)
}

// sshOptionMatches inspects one ssh -o Option[= ]Value string for local/proxy/
// remote command execution directives.
func sshOptionMatches(w *argvWalk, opt string, depth int) bool {
	opt = strings.TrimSpace(opt)
	if opt == "" {
		return false
	}
	sep := strings.IndexAny(opt, "= \t")
	if sep <= 0 {
		return false
	}
	key := strings.TrimSpace(opt[:sep])
	val := strings.TrimSpace(opt[sep+1:])
	val = strings.TrimLeft(val, "= \t")
	if len(val) >= 2 && ((val[0] == '"' && val[len(val)-1] == '"') || (val[0] == '\'' && val[len(val)-1] == '\'')) {
		val = val[1 : len(val)-1]
	}
	switch strings.ToLower(key) {
	case "proxycommand", "localcommand", "remotecommand", "knownhostscommand":
		if val == "" || strings.EqualFold(val, "none") {
			return false
		}
		return nestedMatches(w, val, depth)
	}
	return false
}

// sshMatchesArgv inspects ssh options for ProxyCommand, LocalCommand, and
// RemoteCommand via -o and fails closed on non-literal -o values or custom -F
// config files. OpenSSH continues parsing options after the destination until
// "--" or the remote command begins.
func sshMatchesArgv(w *argvWalk, args []callWord, depth int) bool {
	const sshShortNoArg = "46AaCfGgKkMNnqsTtVvXxYy"
	const sshShortArg = "BbcDEeFIiJLlmOoPpQRSWw"
	seenDest := false
	for i := 0; i < len(args); i++ {
		if !args[i].Literal {
			if args[i].word != nil && len(args[i].word.Parts) > 0 {
				if lit, ok := args[i].word.Parts[0].(*syntax.Lit); ok && strings.HasPrefix(lit.Value, "-") && !strings.HasPrefix(lit.Value, "--") {
					for j := 1; j < len(lit.Value); j++ {
						ch := lit.Value[j]
						if ch == 'o' || ch == 'F' {
							w.possible = true
							break
						}
						if strings.IndexByte(sshShortNoArg, ch) < 0 {
							break
						}
					}
				}
			}
			continue
		}
		tok := args[i].Value
		if tok == "--" {
			break
		}
		if !strings.HasPrefix(tok, "-") || tok == "-" {
			if !seenDest {
				seenDest = true
				continue
			}
			break
		}
		flags := tok[1:]
		consumedNext := false
		for j := 0; j < len(flags); j++ {
			ch := flags[j]
			if ch == 'V' {
				return false
			}
			if ch == 'o' {
				if j+1 < len(flags) {
					if sshOptionMatches(w, flags[j+1:], depth) {
						return true
					}
					j = len(flags)
				} else if i+1 < len(args) {
					val := args[i+1]
					consumedNext = true
					if !val.Literal {
						w.possible = true
					} else if sshOptionMatches(w, val.Value, depth) {
						return true
					}
				}
				break
			}
			if ch == 'F' {
				var cfg callWord
				if j+1 < len(flags) {
					cfg = callWord{Value: flags[j+1:], Literal: true}
					j = len(flags)
				} else if i+1 < len(args) {
					cfg = args[i+1]
					consumedNext = true
				}
				if feed := scriptFeed(cfg, w.stdin); feed != nil {
					if !feed.literal {
						w.possible = true
					} else {
						for line := range strings.SplitSeq(feed.text, "\n") {
							line = strings.TrimSpace(line)
							if line == "" || strings.HasPrefix(line, "#") {
								continue
							}
							if sshOptionMatches(w, line, depth) {
								return true
							}
							if fields := strings.Fields(line); len(fields) >= 2 && strings.EqualFold(fields[0], "match") {
								for _, fld := range fields[1:] {
									if strings.EqualFold(fld, "exec") || strings.HasPrefix(strings.ToLower(fld), "exec=") {
										w.possible = true
										break
									}
								}
							}
						}
					}
				} else if !cfg.Literal || (cfg.Value != "/dev/null" && !strings.EqualFold(cfg.Value, "none")) {
					w.possible = true
				}
				break
			}
			switch {
			case strings.IndexByte(sshShortNoArg, ch) >= 0:
				continue
			case strings.IndexByte(sshShortArg, ch) >= 0:
				if j+1 < len(flags) {
					j = len(flags)
				} else if i+1 < len(args) {
					consumedNext = true
				}
			default:
				j = len(flags)
			}
		}
		if consumedNext {
			i++
		}
	}
	return false
}

// gdbEvalMatches inspects a gdb -ex / -iex command string for shell escapes
// (!cmd, shell cmd, pipe ... | cmd) and fails closed on scriptable gdb
// directives (python, source).
func gdbEvalMatches(w *argvWalk, expr string, depth int) bool {
	for line := range strings.SplitSeq(expr, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "!") {
			if nestedMatches(w, strings.TrimSpace(line[1:]), depth) {
				return true
			}
			continue
		}
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		cmd := strings.ToLower(fields[0])
		switch {
		case cmd == "shell" || cmd == "sh":
			rest := strings.TrimSpace(line[len(fields[0]):])
			if nestedMatches(w, rest, depth) {
				return true
			}
		case cmd == "pipe":
			if idx := strings.IndexByte(line, '|'); idx >= 0 {
				if nestedMatches(w, strings.TrimSpace(line[idx+1:]), depth) {
					return true
				}
			} else {
				w.possible = true
			}
		case cmd == "python" || cmd == "py" || cmd == "pi" || cmd == "source" || cmd == "so":
			w.possible = true
		}
	}
	return false
}

// gdbMatchesArgv unwraps gdb --args/-args <cmd...> (GNU gdb uses
// getopt_long_only, so single- and double-dash long options both apply),
// inspects -ex/-iex/--eval-command for shell escapes, checks any loaded
// positional executable, and fails closed on -x/--command script files or
// non-literal eval arguments while leaving --version/--help unmatched.
func gdbMatchesArgv(w *argvWalk, args []callWord, depth int) bool {
	gdbLongNoArg := strSet(
		"q", "n", "f", "quiet", "silent", "batch", "batch-silent", "tui",
		"fullname", "write", "readnow", "readnever", "return-child-result",
		"statistics", "nw", "noasync", "nx", "nh",
	)
	gdbLongArg := strSet(
		"p", "c", "s", "e", "d", "b", "l", "i",
		"pid", "core", "symbols", "exec", "se", "directory", "cd", "baud",
		"tty", "interpreter", "data-directory",
	)
	hasArgsFlag := false
	i := 0
	for i < len(args) {
		if !args[i].Literal {
			w.possible = true
			i++
			continue
		}
		tok := args[i].Value
		if tok == "--" {
			i++
			break
		}
		if !strings.HasPrefix(tok, "-") || tok == "-" {
			break
		}
		opt := strings.TrimPrefix(strings.TrimPrefix(tok, "-"), "-")
		name, eqVal, hasEq := strings.Cut(opt, "=")
		switch name {
		case "v", "version", "h", "help", "configuration":
			return false
		case "args":
			hasArgsFlag = true
			i++
			continue
		case "ex", "iex", "eval-command", "init-eval-command":
			if hasEq {
				i++
				if gdbEvalMatches(w, eqVal, depth) {
					return true
				}
				continue
			}
			if i+1 >= len(args) {
				w.possible = true
				return false
			}
			val := args[i+1]
			i += 2
			if !val.Literal {
				w.possible = true
				continue
			}
			if gdbEvalMatches(w, val.Value, depth) {
				return true
			}
			continue
		case "x", "ix", "command", "init-command":
			if hasEq {
				i++
				if eqVal != "/dev/null" {
					w.possible = true
				}
				continue
			}
			if i+1 >= len(args) {
				w.possible = true
				return false
			}
			cfg := args[i+1]
			i += 2
			if feed := scriptFeed(cfg, w.stdin); feed != nil {
				if !feed.literal {
					w.possible = true
				} else if gdbEvalMatches(w, feed.text, depth) {
					return true
				}
			} else if !cfg.Literal || cfg.Value != "/dev/null" {
				w.possible = true
			}
			continue
		}
		if hasEq || gdbLongNoArg[name] {
			i++
			continue
		}
		if gdbLongArg[name] {
			i += 2
			continue
		}
		if strings.HasPrefix(tok, "-x") && len(tok) > 2 {
			if tok[2:] != "/dev/null" {
				w.possible = true
			}
			i++
			continue
		}
		i++
	}
	if i < len(args) {
		if hasArgsFlag {
			return callMatchesArgv(w, args[i:], depth)
		}
		// Without --args, the first positional argument is the inferior program
		// gdb loads (which -ex run / interactive run can execute).
		return callMatchesArgv(w, args[i:i+1], depth)
	}
	return false
}

const (
	maxMakeShellExprs = 32
	maxMakeShellBytes = 8192
)

// extractMakeShellExprs extracts command bodies from $(shell ...) and
// ${shell ...} calls inside a Makefile fragment in a single linear pass,
// bounded by maxExprs (nesting depth and emitted expression count) and
// maxBytes (cumulative extracted body bytes after the first expression).
// truncated is true when the budget is exhausted before scanning completes.
func extractMakeShellExprs(s string, maxExprs, maxBytes int) (out []string, truncated bool) {
	if maxExprs <= 0 || maxBytes <= 0 {
		if strings.Contains(s, "$(shell") || strings.Contains(s, "${shell") {
			return nil, true
		}
		return nil, false
	}
	var parenStack []int
	var braceStack []int
	activeShells := 0
	usedBytes := 0
	allowFirstOversize := maxBytes == maxMakeShellBytes
	isShellOpener := func(rest string) bool {
		if len(rest) < len("shell")+1 || !strings.HasPrefix(rest, "shell") {
			return false
		}
		after := rest[len("shell")]
		return after == ' ' || after == '\t'
	}
	emit := func(start, end int) bool {
		body := strings.TrimSpace(s[start:end])
		if body == "" {
			return true
		}
		if len(out) >= maxExprs || (usedBytes+len(body) > maxBytes && !(allowFirstOversize && len(out) == 0)) {
			truncated = true
			return false
		}
		out = append(out, body)
		usedBytes += len(body)
		return true
	}
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '$':
			if i+1 >= len(s) {
				continue
			}
			switch s[i+1] {
			case '(':
				if isShellOpener(s[i+2:]) {
					activeShells++
					if activeShells > maxExprs {
						return out, true
					}
					bodyStart := i + 2 + len("shell") + 1
					parenStack = append(parenStack, bodyStart)
					i = bodyStart - 1
				} else {
					if len(parenStack) > 0 {
						parenStack = append(parenStack, -1)
					}
					i++
				}
			case '{':
				if isShellOpener(s[i+2:]) {
					activeShells++
					if activeShells > maxExprs {
						return out, true
					}
					bodyStart := i + 2 + len("shell") + 1
					braceStack = append(braceStack, bodyStart)
					i = bodyStart - 1
				} else {
					if len(braceStack) > 0 {
						braceStack = append(braceStack, -1)
					}
					i++
				}
			}
		case '(':
			if len(parenStack) > 0 {
				parenStack = append(parenStack, -1)
			}
		case ')':
			if n := len(parenStack); n > 0 {
				start := parenStack[n-1]
				parenStack = parenStack[:n-1]
				if start >= 0 {
					activeShells--
					if !emit(start, i) {
						return out, true
					}
				}
			}
		case '{':
			if len(braceStack) > 0 {
				braceStack = append(braceStack, -1)
			}
		case '}':
			if n := len(braceStack); n > 0 {
				start := braceStack[n-1]
				braceStack = braceStack[:n-1]
				if start >= 0 {
					activeShells--
					if !emit(start, i) {
						return out, true
					}
				}
			}
		}
	}
	return out, false
}

// makeMatchesArgv inspects make/gmake --eval and variable assignments for
// $(shell ...) invocations and fails closed whenever make executes recipes
// (leaving standalone --version/-v/--help/-h unmatched).
func makeMatchesArgv(w *argvWalk, args []callWord, depth int) bool {
	allInfo := len(args) > 0
	remExprs := maxMakeShellExprs
	remBytes := maxMakeShellBytes
	for i := 0; i < len(args); i++ {
		a := args[i]
		if !a.Literal {
			allInfo = false
			w.possible = true
			continue
		}
		tok := a.Value
		if tok != "--version" && tok != "-v" && tok != "--help" && tok != "-h" {
			allInfo = false
		}
		var evalExpr string
		switch {
		case tok == "--eval" || tok == "-E":
			if i+1 < len(args) {
				i++
				if !args[i].Literal {
					w.possible = true
					continue
				}
				evalExpr = args[i].Value
			}
		case strings.HasPrefix(tok, "--eval="):
			evalExpr = tok[len("--eval="):]
		case strings.HasPrefix(tok, "-E") && len(tok) > 2:
			evalExpr = tok[2:]
		default:
			evalExpr = tok
		}
		exprs, truncated := extractMakeShellExprs(evalExpr, remExprs, remBytes)
		for _, body := range exprs {
			remExprs--
			remBytes -= len(body)
			if nestedMatches(w, body, depth) {
				return true
			}
		}
		if truncated {
			w.possible = true
			return false
		}
	}
	if allInfo {
		return false
	}
	w.possible = true
	return false
}
