package intercept

import (
	"bytes"
	"strconv"
	"strings"
)

// launcherReading is one command a tmux or bwrap invocation may run, with
// the environment assignments the launcher supplies to it. The assignments
// travel with the reading so host filtering sees each value under its
// name, the way a prefix assignment is seen.
type launcherReading struct {
	words []callWord
	env   []callWord
}

// launcherCommandReadings returns the command lines a tmux or bwrap
// invocation may run, in the shape unwrapWrapperWords steps through: bwrap
// runs the argv after its own options, and tmux runs the command text or
// argv its subcommands carry, read as the sh -c line tmux hands it to. The
// argv deny and ask rules already unwrap both (tmuxMatchesArgv and
// bwrapMatchesArgv, whose option tables this reuses); without the same step
// here a mutating request behind either was classified read-only, so it
// needed no baseline and took no mutation lease, and its completion could
// be recorded as the read-only baseline for the host. ok is false when the
// invocation runs no fixed command: tmux list-sessions, a bwrap with no
// trailing command, or a command built at run time.
func launcherCommandReadings(prog string, rest []callWord) (next []launcherReading, ok bool) {
	switch prog {
	case "bwrap":
		if cmd, env, found := bwrapCommandWords(rest); found {
			return []launcherReading{{words: cmd, env: env}}, true
		}
	case "tmux":
		next = tmuxCommandReadings(rest)
		return next, len(next) > 0
	}
	return nil, false
}

// envAssignWord is one launcher environment assignment as a NAME=value
// word, the shape addWrapperWords segments under its name.
func envAssignWord(name, value string, literal bool) callWord {
	return callWord{Value: name + "=" + value, Literal: literal, AssignLike: true}
}

// bwrapCommandWords returns the argv bwrap runs: what follows its options,
// read with the same arity tables bwrapMatchesArgv uses, so an option value
// that looks like a command (a bind destination, a setenv value) is skipped
// with its option. The --setenv and --unsetenv assignments are returned
// with it, since the child reads them as its environment. An unknown
// option, --args, or a word built at run time in option position leaves
// the command unfixed.
func bwrapCommandWords(args []callWord) (cmd, env []callWord, ok bool) {
	i := 0
	for i < len(args) {
		if !args[i].Literal {
			return nil, nil, false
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
			return nil, nil, false
		}
		name := tok[2:]
		if name == "help" || name == "version" || name == "args" {
			return nil, nil, false
		}
		switch {
		case bwrapOpt0[name]:
			i++
		case bwrapOpt1[name]:
			if name == "unsetenv" && i+1 < len(args) && args[i+1].Literal {
				env = append(env, envAssignWord(args[i+1].Value, "", true))
			}
			i += 2
		case bwrapOpt2[name]:
			if name == "setenv" && i+2 < len(args) && args[i+1].Literal {
				env = append(env, envAssignWord(args[i+1].Value, args[i+2].Value, args[i+2].Literal))
			}
			i += 3
		case bwrapOpt3[name]:
			i += 4
		default:
			return nil, nil, false
		}
		if i > len(args) {
			return nil, nil, false
		}
	}
	if i >= len(args) {
		return nil, nil, false
	}
	return args[i:], env, true
}

// tmuxCommandReadings returns one reading per command a tmux invocation
// runs: the global -c shell command, and each subcommand in a ";" chained
// sequence that carries a command. Subcommands that run no fixed command
// (list-sessions, a new-session with no command, a payload built at run
// time) contribute none.
func tmuxCommandReadings(args []callWord) []launcherReading {
	// Global options before the first subcommand, as in tmuxMatchesArgv:
	// no-arg: 2 8 C D l N u v V (-V prints the version and exits)
	// 1-arg: c (shell-command), f (config), L (socket name),
	// S (socket path), T (features). A config file is not read here, the
	// same way other opaque payloads stay read-only.
	var next []launcherReading
	i := 0
	for i < len(args) {
		if !args[i].Literal {
			return next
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
				return nil
			case '2', '8', 'C', 'D', 'l', 'N', 'u', 'v':
				continue
			case 'c', 'f', 'L', 'S', 'T':
				var value callWord
				if j+1 < len(flags) {
					value = callWord{Value: flags[j+1:], Literal: true}
				} else if i+1 < len(args) {
					value = args[i+1]
					consumedNext = true
				} else {
					return next
				}
				if ch == 'c' && value.Literal {
					next = append(next, launcherReading{words: shellCommandWords(value.Value)})
				}
				j = len(flags)
			default:
				return next
			}
		}
		if consumedNext {
			i += 2
		} else {
			i++
		}
	}
	// tmux separates chained subcommands with a literal ";" argument.
	rest := args[i:]
	start := 0
	for idx := 0; idx <= len(rest); idx++ {
		if idx == len(rest) || (rest[idx].Literal && rest[idx].Value == ";") {
			if idx > start {
				next = append(next, tmuxSubcommandReadings(rest[start:idx])...)
			}
			start = idx + 1
		}
	}
	return next
}

// tmuxEnvAssigns returns the -e environment assignments among a
// subcommand's options, scanned with the same option tables
// tmuxStripSubcmdOpts uses, so an option value that is not an assignment
// (a session name, a target) is skipped with its option. A bare -e NAME
// copies the client's value, which is not fixed text: it still names the
// variable the child reads, with no host of its own.
func tmuxEnvAssigns(args []callWord, shortNoArg, shortArg string) []callWord {
	var env []callWord
	i := 0
	for i < len(args) {
		if !args[i].Literal {
			break
		}
		tok := args[i].Value
		if tok == "--" || !strings.HasPrefix(tok, "-") || tok == "-" {
			break
		}
		flags := tok[1:]
		consumedNext := false
		for j := 0; j < len(flags); j++ {
			ch := flags[j]
			switch {
			case strings.IndexByte(shortNoArg, ch) >= 0:
				continue
			case strings.IndexByte(shortArg, ch) >= 0:
				var value callWord
				if j+1 < len(flags) {
					value = callWord{Value: flags[j+1:], Literal: true}
				} else if i+1 < len(args) {
					value = args[i+1]
					consumedNext = true
				} else {
					return env
				}
				if ch == 'e' {
					if name, val, found := strings.Cut(value.Value, "="); found {
						env = append(env, envAssignWord(name, val, value.Literal))
					} else if value.Literal {
						env = append(env, envAssignWord(value.Value, "", true))
					}
				}
				j = len(flags)
			default:
				return env
			}
		}
		if consumedNext {
			i += 2
		} else {
			i++
		}
	}
	return env
}

// tmuxSubcommandReadings returns the readings for one tmux subcommand, the
// subcommands tmuxSubcmdMatchesArgv unwraps, with the same option tables so
// an option value that looks like a command (a session name, an environment
// assignment) is skipped with its option.
func tmuxSubcommandReadings(sub []callWord) []launcherReading {
	if len(sub) == 0 || !sub[0].Literal {
		return nil
	}
	name, rest := sub[0].Value, sub[1:]
	strip := func(shortNoArg, shortArg string) ([]callWord, map[byte]bool, bool) {
		return tmuxStripSubcmdOpts(&argvWalk{}, rest, shortNoArg, shortArg)
	}
	// shellOrExec is tmuxShellOrExecMatches as a reading: a single
	// positional argument runs through sh -c, several are execvp argv.
	// The -e assignments among the options are the child's environment.
	shellOrExec := func(pos []callWord, shortNoArg, shortArg string) []launcherReading {
		env := tmuxEnvAssigns(rest, shortNoArg, shortArg)
		if payload, found := tmuxShellText(pos); found {
			return []launcherReading{{words: shellCommandWords(payload), env: env}}
		}
		if len(pos) > 1 {
			return []launcherReading{{words: pos, env: env}}
		}
		return nil
	}
	switch name {
	case "new-session", "new":
		if pos, _, ok := strip("AdDEPX", "cefFnstxy"); ok {
			return shellOrExec(pos, "AdDEPX", "cefFnstxy")
		}
	case "new-window", "neww":
		if pos, _, ok := strip("abdkPS", "ceFnt"); ok {
			return shellOrExec(pos, "abdkPS", "ceFnt")
		}
	case "split-window", "splitw":
		if pos, _, ok := strip("bdfhIPvZ", "ceFlpt"); ok {
			return shellOrExec(pos, "bdfhIPvZ", "ceFlpt")
		}
	case "respawn-pane", "respawnp", "respawn-window", "respawnw":
		if pos, _, ok := strip("k", "cet"); ok {
			return shellOrExec(pos, "k", "cet")
		}
	case "display-popup", "popup":
		if pos, _, ok := strip("BCE", "bcdehsStTwxy"); ok {
			return shellOrExec(pos, "BCE", "bcdehsStTwxy")
		}
	case "run-shell", "run":
		pos, flags, ok := strip("bC", "cdt")
		if !ok || len(pos) == 0 {
			return nil
		}
		payload, consumed, found := tmuxRunShellText(pos)
		if !found {
			return nil
		}
		// Extra arguments are available to the command as the format
		// placeholders #{1}, #{2}, and so on, expanded before the
		// shell or tmux command string runs.
		payload = expandTmuxPositionals(payload, pos[consumed:])
		if flags['C'] {
			// -C executes a tmux command string, not shell text.
			return tmuxCommandStringReadings(payload)
		}
		return []launcherReading{{words: shellCommandWords(payload)}}
	case "if-shell", "if":
		pos, flags, ok := strip("bF", "t")
		if !ok || len(pos) == 0 {
			return nil
		}
		var next []launcherReading
		if !flags['F'] {
			// The condition is a shell command; the branches after
			// it are tmux command strings. With -F the condition
			// is a format and only the branches run commands.
			if pos[0].Literal {
				next = append(next, launcherReading{words: shellCommandWords(pos[0].Value)})
			}
		}
		for _, branch := range pos[1:] {
			if branch.Literal {
				next = append(next, tmuxCommandStringReadings(branch.Value)...)
			}
		}
		return next
	case "pipe-pane", "pipep":
		if pos, _, ok := strip("IOo", "t"); ok {
			if payload, found := tmuxShellText(pos); found {
				return []launcherReading{{words: shellCommandWords(payload)}}
			}
		}
	case "send-keys", "send":
		if pos, flags, ok := strip("FHlMRX", "cNt"); ok {
			if payload, found := tmuxSendKeysText(pos, flags); found {
				return []launcherReading{{words: shellCommandWords(payload)}}
			}
		}
	case "bind-key", "bind":
		pos, _, ok := strip("nr", "NTt")
		if !ok || len(pos) < 2 {
			return nil
		}
		// The words after the key are a tmux subcommand, possibly a
		// ";" chained sequence of them.
		var next []launcherReading
		rest := pos[1:]
		start := 0
		for idx := 0; idx <= len(rest); idx++ {
			if idx == len(rest) || (rest[idx].Literal && rest[idx].Value == ";") {
				if idx > start {
					next = append(next, tmuxSubcommandReadings(rest[start:idx])...)
				}
				start = idx + 1
			}
		}
		return next
	case "set-hook":
		if pos, _, ok := strip("agpRuw", "t"); ok && len(pos) >= 2 && pos[1].Literal {
			return tmuxCommandStringReadings(pos[1].Value)
		}
	case "set-option", "set":
		pos, _, ok := strip("agopquUwF", "t")
		if !ok || len(pos) < 2 || !pos[0].Literal {
			return nil
		}
		switch pos[0].Value {
		case "default-command", "default-shell", "lock-command":
			if pos[1].Literal {
				return []launcherReading{{words: shellCommandWords(pos[1].Value)}}
			}
		}
	}
	return nil
}

// expandTmuxPositionals substitutes the literal extra arguments of a
// run-shell command for their #{1}, #{2}, ... placeholders, the expansion
// tmux performs before running it. A placeholder with no literal argument
// stays in place: the value is built at run time and stays opaque, while
// the fixed text around it still classifies.
func expandTmuxPositionals(payload string, args []callWord) string {
	for n, arg := range args {
		if !arg.Literal {
			continue
		}
		payload = strings.ReplaceAll(payload, "#{"+strconv.Itoa(n+1)+"}", arg.Value)
	}
	return payload
}

// tmuxShellText returns the shell command text a subcommand positional
// carries.
func tmuxShellText(pos []callWord) (string, bool) {
	text, _, ok := tmuxShellTextParts(pos)
	return text, ok
}

// tmuxRunShellText returns the command text of a run-shell invocation and
// the number of positional words it consumed. The command is always the
// first argument, however many extra arguments follow it for #{1}
// expansion; only a quote-split rendered payload consumes more.
func tmuxRunShellText(pos []callWord) (string, int, bool) {
	if len(pos) == 0 || !pos[0].Literal {
		return "", 0, false
	}
	if len(pos) > 1 && openQuote(pos[0].Value) != 0 {
		return tmuxShellTextParts(pos)
	}
	return pos[0].Value, 1, true
}

// tmuxShellTextParts is tmuxShellText with the number of positional words
// the text consumed. On the parsed path it is one literal word. On the
// find and parallel child path the words arrive decoded, but a reading
// built from rendered fragments can still spread a quoted payload over
// several words with its quotes on; joining them back until the quote
// closes and decoding the complete word recovers the one argument tmux
// receives. A payload built at run time is not fixed text.
func tmuxShellTextParts(pos []callWord) (string, int, bool) {
	if len(pos) == 0 || !pos[0].Literal {
		return "", 0, false
	}
	first := pos[0].Value
	if len(pos) == 1 {
		return first, 1, true
	}
	if openQuote(first) == 0 {
		return "", 0, false
	}
	joined := first
	consumed := 1
	for _, w := range pos[1:] {
		if openQuote(joined) == 0 {
			break
		}
		joined += " " + w.Value
		consumed++
	}
	if openQuote(joined) != 0 {
		return "", 0, false
	}
	inner, quoted := decodedShellWordText(joined)
	return inner, consumed, quoted
}

// tmuxSendKeysText returns the submitted portion of the input send-keys
// types into a pane: the decoded byte stream through its last submission
// boundary. Keys typed without Enter run nothing yet, and text typed
// after the last Enter is still sitting on the command line, so neither
// contributes a reading. The input mode is preserved: -l types its
// arguments literally, with no named-key lookup, and -H types the
// hexadecimal bytes its arguments spell.
func tmuxSendKeysText(pos []callWord, flags map[byte]bool) (string, bool) {
	// The typed stream is a byte buffer truncated in place: a long
	// pending line followed by many BSpace keys must not copy the
	// remaining line for every key.
	var buf []byte
	for _, k := range pos {
		if !k.Literal {
			return "", false
		}
		switch {
		case flags['H']:
			buf = append(buf, decodeHexKeys(k.Value)...)
		case flags['l']:
			buf = append(buf, k.Value...)
		default:
			switch k.Value {
			case "Enter", "C-m", "C-j", "KP+":
				buf = append(buf, '\n')
			case "Space":
				buf = append(buf, ' ')
			case "Tab":
				buf = append(buf, '\t')
			case "C-c", "C-u":
				// Interrupt and line-kill clear the
				// unsubmitted line, never a submitted
				// one before it.
				if i := bytes.LastIndexAny(buf, "\n\r"); i >= 0 {
					buf = buf[:i+1]
				} else {
					buf = buf[:0]
				}
			case "BSpace":
				if len(buf) > 0 && buf[len(buf)-1] != '\n' && buf[len(buf)-1] != '\r' {
					buf = buf[:len(buf)-1]
				}
			default:
				buf = append(buf, k.Value...)
			}
		}
	}
	last := bytes.LastIndexAny(buf, "\n\r")
	if last < 0 {
		return "", false
	}
	return string(buf[:last+1]), true
}

// decodeHexKeys decodes one send-keys -H argument the way tmux does
// (cmd_send_keys_inject_string in tmux 3.3a): the argument is one
// hexadecimal number read with strtol base 16, so leading whitespace,
// a sign and a 0x prefix are accepted, and the argument is skipped
// when it is empty, negative, above 0xff, or not consumed in full.
// A whole command spelled as one argument (6375726c...) is therefore
// skipped, not typed: each byte is its own argument (63 75 72 6c).
// A skipped argument types nothing, so the bytes around it still
// decode. NUL bytes are dropped: the pane shell ignores them.
func decodeHexKeys(arg string) string {
	s := strings.TrimLeft(arg, " \t\n\v\f\r")
	negative := false
	if strings.HasPrefix(s, "+") || strings.HasPrefix(s, "-") {
		negative = s[0] == '-'
		s = s[1:]
	}
	s = strings.TrimPrefix(strings.TrimPrefix(s, "0x"), "0X")
	if s == "" {
		return ""
	}
	n := 0
	for i := 0; i < len(s); i++ {
		d, err := strconv.ParseUint(s[i:i+1], 16, 8)
		if err != nil {
			return ""
		}
		n = n*16 + int(d)
		if n > 0xff {
			return ""
		}
	}
	if negative || n == 0 {
		return ""
	}
	return string([]byte{byte(n)})
}

// tmuxCommandStringReadings returns the readings for a tmux command string:
// the run-shell -C payload, an if-shell branch, or a set-hook value. Each
// ";" separated segment is its own tmux subcommand, split the way
// tmuxCommandStringMatches splits it.
func tmuxCommandStringReadings(cmd string) []launcherReading {
	var next []launcherReading
	for _, segment := range splitTmuxCommandString(cmd) {
		segment = strings.TrimSpace(segment)
		if segment == "" || segment[0] == '-' {
			continue
		}
		next = append(next, tmuxSubcommandReadings(tmuxSegmentWords(segment))...)
	}
	return next
}

// tmuxSegmentWords splits one tmux command string segment into the words
// tmux receives, quotes and escapes removed.
func tmuxSegmentWords(segment string) []callWord {
	fields := wrapperWords(segment)
	var words []callWord
	for i := 0; i < len(fields); {
		text, _, _, _, next := shellWordAt(fields, i)
		words = append(words, callWord{Value: text, Literal: true, AssignLike: hasAssignPrefix(text)})
		i = next
	}
	return words
}
