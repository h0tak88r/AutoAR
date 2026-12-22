package agent

import (
	"path/filepath"
	"regexp"
	"strings"
)

// checkpointShellArg matches one shell argument, including compound arguments
// made of unquoted and complete single- or double-quoted segments. Quoted
// segments may contain spaces, so a password like admin:'two words' is
// consumed whole instead of leaving the tail behind.
const checkpointShellArg = `(?:"(?:[^"\\]|\\[\s\S])*"|'[^']*'|\\[\s\S]|[^\s"'\\|;&<>])+`

var checkpointLabelLineRe = regexp.MustCompile(`(?i)^[ \t]*[*_#>` + "`" + `]*[a-z][a-z0-9 _-]{0,30}:(?:\s|$)`)

// splitCheckpointSegments keeps a labeled checkpoint line from pairing an
// unmatched quote in prose with a quote in a later command, while keeping
// continued command lines and multiline quoted command arguments together.
func splitCheckpointSegments(s string) []string {
	lines := strings.SplitAfter(s, "\n")
	parts := make([]string, 0, len(lines))
	var cur strings.Builder
	var quote byte
	escaped, continuation, lineIsCommand := false, false, false
	for _, line := range lines {
		if line == "" {
			continue
		}
		if cur.Len() > 0 && !continuation && !(quote != 0 && lineIsCommand) && checkpointLabelLineRe.MatchString(line) {
			parts = append(parts, cur.String())
			cur.Reset()
			quote, escaped, lineIsCommand = 0, false, false
		}
		if !continuation && !(quote != 0 && lineIsCommand) {
			lineIsCommand = checkpointLineIsCommand(line)
		}
		cur.WriteString(line)
		body := strings.TrimSuffix(line, "\n")
		for i := 0; i < len(body); i++ {
			c := body[i]
			if escaped {
				escaped = false
				continue
			}
			if quote != 0 {
				if quote == '"' && c == '\\' {
					escaped = true
					continue
				}
				if c == quote {
					quote = 0
				}
				continue
			}
			switch c {
			case '\\':
				escaped = true
			case '"', '\'':
				quote = c
			}
		}
		if escaped {
			escaped = false
			if lineIsCommand {
				continuation = true
				continue
			}
		}
		if quote != 0 && lineIsCommand {
			continuation = true
			continue
		}
		quote, escaped, continuation, lineIsCommand = 0, false, false, false
	}
	if cur.Len() > 0 {
		parts = append(parts, cur.String())
	}
	return parts
}

func checkpointLineIsCommand(line string) bool {
	trimmed := strings.TrimSpace(line)
	if checkpointLabelLineRe.MatchString(line) {
		lower := strings.ToLower(strings.TrimLeft(trimmed, "*_#>` \t"))
		return strings.HasPrefix(lower, "command:")
	}
	var words []string
	var cur strings.Builder
	inSingle, inDouble, escaped := false, false, false
	flushWord := func() {
		if cur.Len() > 0 {
			words = append(words, cur.String())
			cur.Reset()
		}
	}
	for i := 0; i < len(trimmed); i++ {
		c := trimmed[i]
		if escaped {
			cur.WriteByte(c)
			escaped = false
			continue
		}
		if inSingle {
			if c == '\'' {
				inSingle = false
			} else {
				cur.WriteByte(c)
			}
			continue
		}
		if inDouble {
			switch c {
			case '"':
				inDouble = false
			case '\\':
				escaped = true
			default:
				cur.WriteByte(c)
			}
			continue
		}
		switch c {
		case '\\':
			escaped = true
		case '\'':
			inSingle = true
		case '"':
			inDouble = true
		case ';', '|', '&':
			flushWord()
			if checkpointSegmentIsCommand(words) {
				return true
			}
			words = words[:0]
		case ' ', '\t', '\r':
			flushWord()
		default:
			cur.WriteByte(c)
		}
	}
	flushWord()
	return checkpointSegmentIsCommand(words)
}

var (
	checkpointSessionRe = regexp.MustCompile(`(?i)(^|[^a-z0-9_.-])["']?session["']?\s*=\s*(?:` + checkpointShellArg + `)`)
	checkpointFlagRe    = regexp.MustCompile(`(?i)(^|\s)(?:(--cookie|--user|--proxy-user|--auth|--password|--http-password|--proxy-password)(\s+|=)|(-b|-u|-a)(\s+|=)?)(` + checkpointShellArg + `)`)
)

// redactCheckpointText applies the debrief redaction to a budget checkpoint and
// also masks command-line credential options and session= assignments. The
// option handling is command-aware and checks the value shape so ordinary
// arguments such as "sort -u urls.txt" or "ls -a /work" stay intact.
func redactCheckpointText(s string) string {
	var out strings.Builder
	for _, part := range splitCheckpointSegments(s) {
		part = redactCheckpointCLIFlags(part)
		part = checkpointSessionRe.ReplaceAllString(part, "${1}[redacted]")
		out.WriteString(part)
	}
	return redactDebriefText(out.String())
}

func redactCheckpointCLIFlags(s string) string {
	matches := checkpointFlagRe.FindAllStringSubmatchIndex(s, -1)
	if len(matches) == 0 {
		return s
	}
	var b strings.Builder
	last := 0
	for _, m := range matches {
		start, end := m[0], m[1]
		if start < last {
			continue
		}
		var flag string
		var flagStart, flagEnd, sepStart, sepEnd, argStart, argEnd int
		if m[4] >= 0 { // long option: separator is mandatory
			flagStart, flagEnd = m[4], m[5]
			sepStart, sepEnd = m[6], m[7]
			argStart, argEnd = m[12], m[13]
		} else {
			flagStart, flagEnd = m[8], m[9]
			if m[10] >= 0 {
				sepStart, sepEnd = m[10], m[11]
			}
			argStart, argEnd = m[12], m[13]
		}
		flag = s[flagStart:flagEnd]
		arg := s[argStart:argEnd]
		b.WriteString(s[last:start])
		if checkpointFlagAllowed(s, start, flag, arg) {
			b.WriteString(s[m[2]:m[3]]) // leading whitespace
			b.WriteString(s[flagStart:flagEnd])
			if sepEnd > sepStart {
				b.WriteString(s[sepStart:sepEnd])
			}
			b.WriteString("[redacted]")
		} else {
			b.WriteString(s[start:end])
		}
		last = end
	}
	b.WriteString(s[last:])
	return b.String()
}

func checkpointFlagAllowed(s string, start int, flag, arg string) bool {
	cmd := checkpointCommandBefore(s, start)
	switch strings.ToLower(flag) {
	case "--password":
		return true
	case "--http-password", "--proxy-password":
		return cmd == "wget"
	case "--proxy-user":
		return cmd == "curl" && strings.Contains(arg, ":")
	case "-u", "--user", "-a", "--auth":
		if !strings.Contains(arg, ":") {
			return false
		}
		switch cmd {
		case "curl", "wget", "http", "https", "xh", "xhs":
			return true
		}
	case "-b", "--cookie":
		return cmd == "curl"
	}
	return false
}

// checkpointCommandBefore returns the basename of the command word governing
// the flag at pos, using shell quote-aware tokenization so quoted separators,
// escaped spaces and environment assignments do not hide the command.
func checkpointCommandBefore(s string, pos int) string {
	prefix := s[:pos]
	var words []string
	var cur strings.Builder
	inSingle, inDouble, escaped := false, false, false
	flush := func() {
		if cur.Len() > 0 {
			words = append(words, cur.String())
			cur.Reset()
		}
	}
	segmentHasCommand := func(pending string) bool {
		if pending == "" {
			return checkpointSegmentIsCommand(words)
		}
		tmp := make([]string, len(words), len(words)+1)
		copy(tmp, words)
		tmp = append(tmp, pending)
		return checkpointSegmentIsCommand(tmp)
	}
	for i := 0; i < len(prefix); i++ {
		c := prefix[i]
		if c == '\n' {
			if escaped {
				// Backslash-newline is a shell line continuation, but only
				// inside a command, not at the end of progress prose. The
				// executable may still be buffered before its first space.
				escaped = false
				if segmentHasCommand(cur.String()) {
					continue
				}
			}
			if (inSingle || inDouble) && segmentHasCommand(cur.String()) {
				// A newline inside a quoted argument of a command belongs to
				// the argument; keep the executable across the line break.
				cur.WriteByte(c)
				continue
			}
			// A newline separates checkpoint progress prose from the command
			// line; an unmatched quote in prose must not hide the next command.
			flush()
			words = nil
			inSingle, inDouble, escaped = false, false, false
			continue
		}
		if escaped {
			cur.WriteByte(c)
			escaped = false
			continue
		}
		if inSingle {
			if c == '\'' {
				inSingle = false
			} else {
				cur.WriteByte(c)
			}
			continue
		}
		if inDouble {
			switch c {
			case '"':
				inDouble = false
			case '\\':
				escaped = true
			default:
				cur.WriteByte(c)
			}
			continue
		}
		switch c {
		case '\\':
			escaped = true
		case '\'':
			inSingle = true
		case '"':
			inDouble = true
		case ';', '|', '&':
			flush()
			words = nil
		case ' ', '\t', '\r':
			flush()
		default:
			cur.WriteByte(c)
		}
	}
	flush()
	for i := 0; i < len(words); i++ {
		word := strings.Trim(words[i], "`")
		if word == "" {
			continue
		}
		if strings.HasSuffix(word, ":") && !strings.Contains(word, "://") {
			continue // a checkpoint label such as Command:
		}
		if shellAssignment(word) {
			continue
		}
		base := filepath.Base(word)
		if next, ok := unwrapCheckpointWrapper(words, i, base); ok {
			i = next - 1
			continue
		}
		return base
	}
	return ""
}

var (
	sudoWrapperOpts    = map[string]bool{"-u": true, "-g": true, "-p": true, "-C": true, "-D": true, "-h": true, "-r": true, "-t": true, "-T": true, "-U": true, "-G": true, "--user": true, "--group": true, "--prompt": true, "--close-from": true, "--chdir": true, "--host": true, "--role": true, "--type": true, "--command-timeout": true, "--other-user": true}
	envWrapperOpts     = map[string]bool{"-u": true, "-C": true, "-S": true, "--unset": true, "--chdir": true, "--split-string": true}
	timeWrapperOpts    = map[string]bool{"-f": true, "-o": true, "--format": true, "--output": true}
	niceWrapperOpts    = map[string]bool{"-n": true, "--adjustment": true}
	execWrapperOpts    = map[string]bool{"-a": true, "--argv0": true}
	timeoutWrapperOpts = map[string]bool{"-k": true, "-s": true, "--kill-after": true, "--signal": true}
)

func unwrapCheckpointWrapper(words []string, i int, base string) (int, bool) {
	switch base {
	case "sudo":
		return skipWrapperOptions(words, i+1, sudoWrapperOpts), true
	case "env":
		return skipWrapperOptions(words, i+1, envWrapperOpts), true
	case "command":
		return skipWrapperOptions(words, i+1, nil), true
	case "time":
		return skipWrapperOptions(words, i+1, timeWrapperOpts), true
	case "nice":
		return skipWrapperOptions(words, i+1, niceWrapperOpts), true
	case "nohup":
		return i + 1, true
	case "exec":
		return skipWrapperOptions(words, i+1, execWrapperOpts), true
	case "timeout":
		next := skipWrapperOptions(words, i+1, timeoutWrapperOpts)
		if next >= len(words) {
			return next, true
		}
		if !timeoutDuration(words[next]) {
			return i, false
		}
		return next + 1, true
	}
	return i, false
}

func checkpointSegmentIsCommand(words []string) bool {
	for i := 0; i < len(words); i++ {
		word := strings.Trim(words[i], "`*_>")
		if word == "" {
			continue
		}
		if strings.HasSuffix(word, ":") && !strings.Contains(word, "://") {
			return strings.EqualFold(word, "Command:")
		}
		if shellAssignment(word) {
			continue
		}
		base := filepath.Base(word)
		if next, ok := unwrapCheckpointWrapper(words, i, base); ok {
			if next >= len(words) {
				return true
			}
			i = next - 1
			continue
		}
		return checkpointHTTPCommand(base)
	}
	return false
}

func checkpointHTTPCommand(base string) bool {
	switch base {
	case "curl", "wget", "http", "https", "xh", "xhs":
		return true
	}
	return false
}

func timeoutDuration(word string) bool {
	w := strings.Trim(word, "`")
	if w == "" {
		return false
	}
	lower := strings.ToLower(w)
	if lower == "inf" || lower == "infinity" {
		return true
	}
	if strings.HasSuffix(lower, "ms") {
		w = w[:len(w)-2]
	} else {
		switch lower[len(lower)-1] {
		case 's', 'm', 'h', 'd':
			w = w[:len(w)-1]
		}
	}
	if w == "" {
		return false
	}
	digits := 0
	dots := 0
	for i := 0; i < len(w); i++ {
		c := w[i]
		if c >= '0' && c <= '9' {
			digits++
			continue
		}
		if c == '.' && dots == 0 {
			dots++
			continue
		}
		return false
	}
	return digits > 0
}

func skipWrapperOptions(words []string, start int, valueOpts map[string]bool) int {
	for i := start; i < len(words); {
		word := strings.Trim(words[i], "`")
		if word == "" {
			i++
			continue
		}
		if word == "--" {
			return i + 1
		}
		if strings.HasPrefix(word, "-") && word != "-" {
			if strings.Contains(word, "=") || !valueOpts[word] {
				i++
				continue
			}
			i += 2
			continue
		}
		if shellAssignment(word) {
			i++
			continue
		}
		return i
	}
	return len(words)
}

func shellAssignment(word string) bool {
	eq := strings.IndexByte(word, '=')
	if eq <= 0 {
		return false
	}
	for i, r := range word[:eq] {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || r == '_' || (i > 0 && r >= '0' && r <= '9')) {
			return false
		}
	}
	return true
}
