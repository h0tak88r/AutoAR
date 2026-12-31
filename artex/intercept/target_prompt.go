package intercept

import (
	"encoding/json"
	"fmt"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"mvdan.cc/sh/v3/syntax"
)

// targetPrompt is the operator-facing interpretation of one value which the
// target extractor sent to the gate. It deliberately separates where a value
// occurs from whether it is known to be a connection destination.
type targetPrompt struct {
	title       string
	action      string
	destination string
	flagged     string
	location    string
	risk        string
}

var (
	headerValueRE = regexp.MustCompile(`(?is)(?:^|\s)(?:-H|--header(?:=|\s+))\s*["']?([A-Za-z0-9-]+)\s*:\s*([^\r\n"']+)`)
	urlValueRE    = regexp.MustCompile(`(?i)[a-z][a-z0-9+.\-]*://[^\s"'<>` + "`" + `]+`)
	queryNameRE   = regexp.MustCompile(`(?i)(?:[?&])([A-Za-z0-9_.~-]+)=[^\s"'<>]*$`)
)

func targetPromptFor(toolName string, input []byte, t TargetRequest) targetPrompt {
	name := targetName(t)
	displayToolName := promptToolName(toolName)
	p := targetPrompt{
		title:       "Review network target " + name,
		action:      fmt.Sprintf("Run %s with arguments that contain a network-like value.", displayToolName),
		destination: "Unknown from static argument inspection.",
		flagged:     targetLiteral(input, t),
		location:    targetArgumentLocation(input, t),
		risk:        "The value may be a connection destination, or may only be data interpreted by the remote application or a local script.",
	}

	inner, innerInput, wrapped := UnwrapExtraTool(toolName, input)
	if wrapped {
		toolName, input = inner, innerInput
		displayToolName = promptToolName(inner)
		p.location = "the params of the wrapped " + displayToolName + " call; " + targetArgumentLocation(input, t)
	}

	switch toolName {
	case "WebFetch":
		p.title = "Review HTTP request to " + name
		p.action = "Send an HTTP request to the URL in the url argument."
		p.destination = name + " (the WebFetch url argument)."
		p.location = "the url argument, where it is the request destination"
		p.risk = "The request can disclose data to or receive untrusted content from this host."
		return p
	case "Bash", "shell_open", "Monitor", "shell_send":
		command := commandText(toolName, input)
		if command == "" {
			p.title = "Review shell command network access to " + name
			p.action = "Run a shell command whose network behavior cannot be determined from an empty or non-string command argument."
			return p
		}
		return shellTargetPrompt(command, t, p)
	default:
		p.title = fmt.Sprintf("Review %s access to %s", displayToolName, name)
		p.action = fmt.Sprintf("Run the %s tool with arguments that contain this value.", displayToolName)
		return p
	}
}

func promptToolName(name string) string {
	return strings.NewReplacer("\r", `\r`, "\n", `\n`).Replace(name)
}

// targetLiteral returns the value as written when it can be recovered. The
// target itself is normalized (IDNA, alternate IPv4 forms, default ports), so
// displaying only targetName can hide what actually triggered extraction.
func targetLiteral(input []byte, t TargetRequest) string {
	var v any
	if json.Unmarshal(input, &v) != nil {
		return targetName(t)
	}
	var found string
	var walk func(any)
	walk = func(value any) {
		if found != "" {
			return
		}
		switch x := value.(type) {
		case map[string]any:
			keys := make([]string, 0, len(x))
			for k := range x {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				walk(x[k])
			}
		case []any:
			for _, item := range x {
				walk(item)
			}
		case string:
			candidates := append(urlValueRE.FindAllString(x, -1), strings.Fields(x)...)
			for _, raw := range candidates {
				raw = strings.Trim(raw, `"'(),;[]{}<>`)
				if got, ok := NormalizeTarget(raw); ok && got.Host == t.Host && (t.Port == 0 || got.Port == t.Port) {
					found = raw
					return
				}
			}
		}
	}
	walk(v)
	if found == "" {
		return targetName(t)
	}
	return found
}

func commandText(toolName string, input []byte) string {
	f := declaredFields(input)
	switch toolName {
	case "shell_send":
		parts := []string{f.Text, f.Paste, decodeDeclaredHex(f.Hex)}
		return strings.TrimSpace(strings.Join(parts, "\n"))
	default:
		return f.Command
	}
}

func shellTargetPrompt(command string, t TargetRequest, fallback targetPrompt) targetPrompt {
	name := targetName(t)
	connection := shellConnectionDestination(command, t)
	// Header and query wording describes request data sent by a network
	// client, so look only at those calls when one carries the flagged value.
	httpData := command
	if connection.networkClientArgument {
		httpData = connection.httpData()
	}
	if connection.indeterminate && !connection.flagged {
		fallback.title = "Review shell command access to " + name
		fallback.action = "Run a shell command that may connect to the flagged target."
		fallback.destination = "Unknown; the connection destination could not be determined from network-client arguments."
		if location := shellHTTPDataLocation(httpData, t); location != "" {
			fallback.location = location
		}
		return fallback
	}
	if connection.nonNetworkArgument && !connection.networkClientArgument {
		return nonNetworkArgumentPrompt(name, fallback)
	}
	for _, m := range headerValueRE.FindAllStringSubmatch(httpData, -1) {
		if len(m) >= 3 && stringNamesTarget(m[2], t) {
			header := m[1]
			if connection.flagged {
				fallback.title = "Review shell command access to " + name
				fallback.action = "Run a shell command that connects to the flagged target and also supplies it in the " + header + " request header."
				fallback.destination = name + " (identified from a network-client destination argument)."
				fallback.location = "a network-client destination argument and the " + header + " request header; the flagged target appears multiple times"
				fallback.risk = "The command may open an outbound connection to this destination; the same value is also sent as request data."
				return fallback
			}
			fallback.title = "Review " + header + " header test"
			if destination := connection.headerDestination(m[2], t); destination != "" {
				fallback.title += " against " + destination
				fallback.destination = destination + " (the command's request URL)."
			}
			fallback.action = "Send an HTTP request that supplies the flagged value in the " + header + " request header."
			fallback.location = header + " request header; this is request data, not an explicit connection destination"
			fallback.risk = "Static inspection does not show a direct connection to " + name + "; the remote application may nevertheless use the header value for routing or a follow-up connection."
			return fallback
		}
	}

	if param := queryParameterLocation(httpData, t); param != "" {
		if connection.flagged {
			fallback.title = "Review shell command access to " + name
			fallback.action = "Run a shell command that connects to the flagged target and also supplies it in the " + param + " query parameter."
			fallback.destination = name + " (identified from a network-client destination argument)."
			fallback.location = "a network-client destination argument and the " + param + " query-parameter value; the flagged target appears multiple times"
			fallback.risk = "The command may open an outbound connection to this destination; the same value is also sent as request data that the application may act on."
			return fallback
		}
		fallback.title = "Review redirect/test-value request"
		if destination := connection.queryDestination(t); destination != "" {
			fallback.title += " to " + destination
			fallback.destination = destination + " (the outer request URL)."
		}
		fallback.action = "Send an HTTP request whose " + param + " query parameter contains the flagged URL-like value."
		fallback.location = param + " query-parameter value; its presence alone does not prove the command will connect to that host"
		fallback.risk = "The application may redirect to or otherwise act on the supplied value; static inspection cannot prove a follow-up connection."
		return fallback
	}

	fallback.title = "Review shell command access to " + name
	fallback.action = "Run a shell command that may connect to the flagged target."
	if connection.flagged {
		fallback.destination = name + " (identified from a network-client destination argument)."
		fallback.location = "a request URL or network argument in the shell command"
		fallback.risk = "The command may open an outbound connection to this destination."
	} else {
		fallback.destination = "Unknown; the connection destination could not be determined from network-client arguments."
	}
	return fallback
}

func nonNetworkArgumentPrompt(name string, fallback targetPrompt) targetPrompt {
	fallback.title = "Review shell command argument containing " + name
	fallback.action = "Run a shell command with the flagged value in a command argument."
	fallback.destination = "Unknown; the program receiving this argument is not a recognized network client."
	fallback.location = "a command argument containing the flagged value"
	fallback.risk = "Static inspection cannot tell whether this program uses the flagged value for a connection."
	return fallback
}

func shellHTTPDataLocation(command string, t TargetRequest) string {
	for _, m := range headerValueRE.FindAllStringSubmatch(command, -1) {
		if len(m) >= 3 && stringNamesTarget(m[2], t) {
			return m[1] + " request header containing the flagged value"
		}
	}
	if param := queryParameterLocation(command, t); param != "" {
		return param + " query-parameter value containing the flagged value"
	}
	return ""
}

func stringNamesTarget(s string, t TargetRequest) bool {
	for _, candidate := range append(urlValueRE.FindAllString(s, -1), strings.Fields(s)...) {
		candidate = strings.Trim(candidate, `"'(),;`)
		if got, ok := NormalizeTarget(candidate); ok && got == (Target{Kind: t.Kind, Host: t.Host, Port: t.Port}) {
			return true
		}
		// Header values commonly contain a bare IP while the request has port 0.
		if got, ok := NormalizeTarget(candidate); ok && got.Host == t.Host && (t.Port == 0 || got.Port == t.Port) {
			return true
		}
	}
	return containsHostToken(s, t.Host)
}

func containsHostToken(s, host string) bool {
	lower, needle := strings.ToLower(s), strings.ToLower(host)
	if needle == "" {
		return false
	}
	for from := 0; ; {
		i := strings.Index(lower[from:], needle)
		if i < 0 {
			return false
		}
		i += from
		end := i + len(needle)
		if (i == 0 || !isHostTokenByte(lower[i-1])) && (end == len(lower) || !isHostTokenByte(lower[end])) {
			return true
		}
		from = i + len(needle)
	}
}

// Treat DNS, IP, and port characters as part of the surrounding token so a
// host is not found inside a longer name such as notflagged.test.
func isHostTokenByte(b byte) bool {
	return b >= 'a' && b <= 'z' || b >= '0' && b <= '9' || b == '-' || b == '.' || b == '_' || b == ':'
}

func queryParameterLocation(command string, t TargetRequest) string {
	// Match as the target normalizer does, with strings.ToLower, and slice
	// command only at offsets mapped back from the lowered copy.
	needle := strings.ToLower(t.Host)
	if needle == "" {
		return ""
	}
	lower, offsets := lowerWithOffsets(command)
	for from := 0; ; {
		i := strings.Index(lower[from:], needle)
		if i < 0 {
			return ""
		}
		i += from
		at := offsets[i]
		start := strings.LastIndexAny(command[:at], " \t\r\n\"'") + 1
		prefix := command[start:at]
		if m := queryNameRE.FindStringSubmatch(prefix); len(m) == 2 {
			return m[1]
		}
		from = i + len(needle)
	}
}

// lowerWithOffsets lowercases s rune by rune. offsets[i] is the position in s
// of the rune that produced byte i of the result, since the two can differ in
// byte length.
func lowerWithOffsets(s string) (string, []int) {
	var b strings.Builder
	offsets := make([]int, 0, len(s))
	for at, r := range s {
		n, _ := b.WriteRune(unicode.ToLower(r))
		for ; n > 0; n-- {
			offsets = append(offsets, at)
		}
	}
	return b.String(), offsets
}

type shellConnection struct {
	flagged               bool
	other                 string
	indeterminate         bool
	networkClientArgument bool
	networkClientCalls    []networkClientCall
	nonNetworkArgument    bool
}

type networkClientCall struct {
	text         string
	destinations []Target
}

func (c shellConnection) httpData() string {
	calls := make([]string, 0, len(c.networkClientCalls))
	for _, call := range c.networkClientCalls {
		calls = append(calls, call.text)
	}
	return strings.Join(calls, "\n")
}

func (c shellConnection) headerDestination(value string, flagged TargetRequest) string {
	var destination string
	matches := 0
	for _, call := range c.networkClientCalls {
		if !headerValueNamesTarget(call.text, value, flagged) {
			continue
		}
		matches++
		if len(call.destinations) == 1 {
			destination = call.destinations[0].String()
		} else {
			destination = ""
		}
	}
	if matches != 1 {
		return ""
	}
	return destination
}

func (c shellConnection) queryDestination(flagged TargetRequest) string {
	var destination string
	matches := 0
	for _, call := range c.networkClientCalls {
		if queryParameterLocation(call.text, flagged) == "" {
			continue
		}
		matches++
		if len(call.destinations) == 1 {
			destination = call.destinations[0].String()
		} else {
			destination = ""
		}
	}
	if matches != 1 {
		return ""
	}
	return destination
}

func headerValueNamesTarget(command, value string, target TargetRequest) bool {
	for _, match := range headerValueRE.FindAllStringSubmatch(command, -1) {
		if len(match) >= 3 && match[2] == value && stringNamesTarget(match[2], target) {
			return true
		}
	}
	return false
}

// shellConnectionDestination considers only arguments which a recognized
// network client uses as destinations. URLs elsewhere in the shell text (for
// example, an echo argument or header value) must not be presented as the
// command's connection destination.
func shellConnectionDestination(command string, flagged TargetRequest) shellConnection {
	f, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(command), "")
	if err != nil {
		return shellConnection{indeterminate: true}
	}
	connection := shellConnection{}
	syntax.Walk(f, func(n syntax.Node) bool {
		call, ok := n.(*syntax.CallExpr)
		if !ok || len(call.Args) == 0 {
			return true
		}
		words := make([]callWord, len(call.Args))
		for i, arg := range call.Args {
			words[i] = callWordOf(arg)
			words[i].word = arg
		}
		destinations, indeterminate, networkClient, httpClient := networkDestinationArgs(words)
		connection.indeterminate = connection.indeterminate || indeterminate
		if indeterminate {
			// A connection-affecting or unsupported option means the positional
			// arguments cannot establish a confirmed destination for this call.
			destinations = nil
		}
		start, end := int(call.Pos().Offset()), int(call.End().Offset())
		callText := ""
		if start >= 0 && start <= end && end <= len(command) {
			callText = command[start:end]
		}
		callHasHTTPData := callText != "" && shellHTTPDataLocation(callText, flagged) != ""
		callFlagged := false
		var callDestinations []Target
		for _, raw := range destinations {
			target, ok := normalizeConnectionArg(raw)
			if !ok {
				continue
			}
			callDestinations = append(callDestinations, target)
			if target.Host == flagged.Host && (flagged.Port == 0 || target.Port == flagged.Port) {
				connection.flagged = true
				callFlagged = true
				continue
			}
			if connection.other == "" {
				connection.other = target.String()
			}
		}
		if networkClient && (callHasHTTPData || callFlagged) {
			connection.networkClientArgument = true
			if httpClient {
				connection.networkClientCalls = append(connection.networkClientCalls, networkClientCall{
					text: callText, destinations: callDestinations,
				})
			}
		} else if callHasHTTPData && !indeterminate {
			connection.nonNetworkArgument = true
		}
		return true
	})
	return connection
}

func recognizedNetworkClient(program string) bool {
	switch strings.ToLower(path.Base(program)) {
	case "curl", "curl.exe", "wget", "wget.exe", "http", "https", "nc", "ncat", "ssh":
		return true
	default:
		return false
	}
}

func normalizeConnectionArg(raw string) (Target, bool) {
	raw = strings.Trim(raw, `"'(),;{}<>`)
	if loc := urlValueRE.FindStringIndex(raw); loc != nil && loc[0] != 0 {
		// A URL nested inside an otherwise opaque argument (for example,
		// $BASE/?next=https://example.test) is data, not the outer destination.
		return Target{}, false
	}
	if target, ok := NormalizeTarget(raw); ok {
		return target, true
	}
	return NormalizeTarget(strings.Trim(raw, `[]`))
}

func networkDestinationArgs(words []callWord) ([]string, bool, bool, bool) {
	words, indeterminate := unwrapNetworkClient(words)
	if indeterminate || len(words) == 0 || !words[0].Literal {
		return nil, indeterminate, false, false
	}
	if !recognizedNetworkClient(words[0].Value) {
		return nil, false, false, false
	}
	program := strings.ToLower(path.Base(words[0].Value))
	httpClient := program == "curl" || program == "curl.exe" || program == "wget" || program == "wget.exe" || program == "http" || program == "https"
	literalWords := make([]argvWord, len(words))
	for i, word := range words {
		if !word.Literal {
			return nil, true, true, httpClient
		}
		literalWords[i] = argvWord{Value: word.Value, Literal: true}
	}
	switch program {
	case "curl", "curl.exe":
		destinations, indeterminate := optionDestinations(literalWords[1:], curlOptions, true)
		return destinations, indeterminate, true, true
	case "wget", "wget.exe":
		destinations, indeterminate := optionDestinations(literalWords[1:], wgetOptions, false)
		return destinations, indeterminate, true, true
	case "http", "https":
		methodAllowed := true
		for _, word := range literalWords[1:] {
			if strings.HasPrefix(word.Value, "-") {
				continue
			}
			if methodAllowed && isHTTPMethod(word.Value) {
				methodAllowed = false
				continue
			}
			methodAllowed = false
			// HTTPie request items use name=value and name:value syntax. If
			// one appears where the URL should be, do not search later data
			// values for something which merely looks like a destination.
			if strings.Contains(word.Value, "=") {
				return nil, false, true, true
			}
			if strings.Contains(word.Value, ":") && !strings.Contains(word.Value, "://") {
				if _, ok := normalizeConnectionArg(word.Value); !ok {
					return nil, false, true, true
				}
			}
			return []string{word.Value}, false, true, true
		}
	case "nc":
		return firstPositionalAfterShortOptions(literalWords[1:], "iOpPqswXx", "46CDdFhkNnrStUuvZz"), false, true, false
	case "ncat":
		return firstPositionalAfterShortOptions(literalWords[1:], "ceimopqswx", "46CdDhkNnrtUuvz"), false, true, false
	case "ssh":
		return firstPositionalAfterShortOptions(literalWords[1:], "BbCcDEeFIiJLlmOoPQRSw", "46AaCfGgKkMNnqsTtVvXxYy"), false, true, false
	}
	return nil, false, true, false
}

var networkClientWrappers = map[string]bool{
	"chronic":          true,
	"command":          true,
	"dbus-run-session": true,
	"eatmydata":        true,
	"env":              true,
	"exec":             true,
	"faketime":         true,
	"nice":             true,
	"nohup":            true,
	"stdbuf":           true,
	"sudo":             true,
	"timeout":          true,
	"xvfb-run":         true,
}

// unwrapNetworkClient skips simple command wrappers using the argv matcher's
// wrapper option tables. More than one possible parse is unsafe for a prompt,
// so the caller uses neutral connection wording instead of guessing.
func unwrapNetworkClient(words []callWord) ([]callWord, bool) {
	wrapped := false
	for len(words) > 0 {
		if !words[0].Literal {
			return nil, true
		}
		program := strings.ToLower(path.Base(words[0].Value))
		if program == "time" {
			if len(words) < 2 || !words[1].Literal || strings.HasPrefix(words[1].Value, "-") {
				return nil, true
			}
			wrapped = true
			words = words[1:]
			continue
		}
		if !networkClientWrappers[program] {
			return words, false
		}
		wrapped = true
		args := words[1:]
		if !networkWrapperOptionsSupported(program, args) {
			return nil, true
		}
		candidates, truncated := stripOneWrapperCandidates(program, args)
		if truncated || len(candidates) != 1 {
			return nil, true
		}
		discarded := len(args) - len(candidates[0])
		for _, word := range args[:discarded] {
			if !word.Literal {
				return nil, true
			}
		}
		words = candidates[0]
	}
	return nil, wrapped
}

// networkWrapperOptionsSupported is stricter than the shared argv matcher:
// destination inference must not guess the arity or behavior of an option it
// does not explicitly understand.
func networkWrapperOptionsSupported(program string, args []callWord) bool {
	spec := wrapperSpecs[program]
	for i := 0; i < len(args); i++ {
		if !args[i].Literal {
			return true
		}
		value := args[i].Value
		if value == "--" || value == "-" || !strings.HasPrefix(value, "-") {
			return true
		}
		// A faketime relative timestamp (-1, -2d, -.5) is the
		// positional before the command, not an option cluster.
		if program == "faketime" && isFaketimeRelativeTimestamp(value) {
			return true
		}
		if strings.HasPrefix(value, "--") {
			name, _, hasValue := strings.Cut(value[2:], "=")
			switch {
			case name == "help" || name == "version" || spec.stopLong[name]:
				return true
			case spec.longNoArg[name]:
				if hasValue {
					return false
				}
			case spec.longArg[name]:
				if !hasValue {
					i++
				}
			case spec.longOptVal[name]:
			default:
				return false
			}
			continue
		}

		flags := value[1:]
		if spec.allowNumFlag && isAllDigits(flags) {
			continue
		}
		for j := 0; j < len(flags); j++ {
			ch := flags[j]
			switch {
			case strings.IndexByte(spec.stopShort, ch) >= 0:
				return true
			case strings.IndexByte(spec.shortNoArg, ch) >= 0:
			case strings.IndexByte(spec.shortArg, ch) >= 0:
				if j+1 == len(flags) {
					i++
				}
				j = len(flags)
			case strings.IndexByte(spec.shortOptAtt, ch) >= 0:
				j = len(flags)
			case strings.IndexByte(spec.shortOptAmb, ch) >= 0:
				return true
			default:
				return false
			}
		}
	}
	return true
}

func isHTTPMethod(value string) bool {
	switch strings.ToUpper(value) {
	case "GET", "HEAD", "POST", "PUT", "DELETE", "CONNECT", "OPTIONS", "TRACE", "PATCH":
		return true
	default:
		return false
	}
}

func firstPositionalAfterShortOptions(words []argvWord, argOptions, flagOptions string) []string {
	consume := false
	optionsDone := false
	for _, word := range words {
		value := word.Value
		if consume {
			consume = false
			continue
		}
		if value == "--" && !optionsDone {
			optionsDone = true
			continue
		}
		if optionsDone || !strings.HasPrefix(value, "-") || value == "-" {
			return []string{value}
		}
		if strings.HasPrefix(value, "--") {
			return nil
		}
		cluster := value[1:]
		for i := 0; i < len(cluster); i++ {
			switch {
			case strings.ContainsRune(flagOptions, rune(cluster[i])):
			case strings.ContainsRune(argOptions, rune(cluster[i])):
				consume = i == len(cluster)-1
				i = len(cluster)
			default:
				return nil
			}
		}
	}
	return nil
}

// optionDestinations extracts positional URLs (and curl --url values) while
// respecting the option arity tables shared with target extraction. Unknown
// or malformed options make the call indeterminate instead of inviting a
// guess about which following word is a destination.
func optionDestinations(words []argvWord, opts commandOptionSet, curlURL bool) ([]string, bool) {
	var destinations []string
	indeterminate := false
	consume := false
	consumeDestination := false
	optionsDone := false
	for _, word := range words {
		value := word.Value
		if consumeDestination {
			destinations = append(destinations, value)
			consumeDestination = false
			continue
		}
		if consume {
			consume = false
			continue
		}
		if optionsDone || value == "-" || !strings.HasPrefix(value, "-") {
			destinations = append(destinations, value)
			continue
		}
		if value == "--" {
			optionsDone = true
			continue
		}
		if strings.HasPrefix(value, "--") {
			name, attached, hasValue := strings.Cut(value[2:], "=")
			if curlURL && name == "url" {
				if hasValue {
					destinations = append(destinations, attached)
				} else {
					consumeDestination = true
				}
				continue
			}
			switch {
			case opts.longArgs[name] || opts.longData[name]:
				indeterminate = indeterminate || connectionAffectingOption(name, 0, curlURL)
				consume = !hasValue
			case opts.longFlags[name] && !hasValue:
			default:
				return nil, true
			}
			continue
		}
		cluster := value[1:]
		for i := 0; i < len(cluster); i++ {
			c := cluster[i]
			switch {
			case opts.shortArgs[c] || opts.shortData[c]:
				indeterminate = indeterminate || connectionAffectingOption("", c, curlURL)
				consume = i == len(cluster)-1
				i = len(cluster)
			case opts.shortFlags[c]:
			default:
				return nil, true
			}
		}
	}
	if consume || consumeDestination {
		return nil, true
	}
	return destinations, indeterminate
}

func connectionAffectingOption(long string, short byte, curl bool) bool {
	if curl {
		if short == 'x' || short == 'K' {
			return true
		}
		switch long {
		case "config", "proxy", "preproxy", "socks4", "socks4a", "socks5", "socks5-hostname",
			"connect-to", "resolve", "interface", "unix-socket", "abstract-unix-socket", "dns-servers":
			return true
		}
		return false
	}
	return short == 'B' || short == 'e' || short == 'i' ||
		long == "base" || long == "execute" || long == "bind-address" || long == "input-file"
}

func targetArgumentLocation(input []byte, t TargetRequest) string {
	var v any
	if json.Unmarshal(input, &v) != nil {
		return "the tool arguments (the arguments are not valid JSON)"
	}
	var paths []string
	var walk func(any, string)
	walk = func(value any, path string) {
		switch x := value.(type) {
		case map[string]any:
			keys := make([]string, 0, len(x))
			for k := range x {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				quoted := strconv.Quote(k)
				walk(x[k], path+"."+quoted[1:len(quoted)-1])
			}
		case []any:
			for n, item := range x {
				walk(item, fmt.Sprintf("%s[%d]", path, n))
			}
		case string:
			if stringNamesTarget(x, t) {
				paths = append(paths, strings.TrimPrefix(path, "$.")+" argument")
			}
		}
	}
	walk(v, "$")
	if len(paths) == 0 {
		return "an unknown argument location (the normalized value was not found verbatim)"
	}
	return strings.Join(paths, ", ")
}
