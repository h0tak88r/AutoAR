package intercept

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// executeExtraTool is the tool that runs a deferred tool (every MCP tool, and
// the custom tools flagged deferred). The hook sees it, never the inner name.
const executeExtraTool = "ExecuteExtraTool"

// noTargetTools are the tools whose input names no network target: the search
// tool (its input is a query), the file and session tools, and the platform's
// domain tools, which read and write the platform's own records. Every name
// that is not listed here is scanned, so a tool added later is gated by default.
var noTargetTools = strSet(
	"dnslog",
	"signup_mail",     // AutoAR checks the host
	"browser_session", // so does the engine, and nothing connects to it
	"captcha_solve",   // so does the engine; the solver service, not the target, is asked
	"autoar_records",  // a host is only looked up in AutoAR
	"autoar_scan",     // AutoAR asks public sources about a domain, nothing connects to it
	"oob_probe", "oob_check",
	"web_search",
	"network_access", // explicit intent/approval request; never performs a connection
	"path_access",    // filesystem grant request; the path is not a network target
	"Read", "Write", "Edit", "MultiEdit", "LS", "Glob", "Grep",
	"TodoWrite", "sleep", "TaskOutput", "TaskStop", "TaskList",
	// exploration graph, assets, findings, goals (agent.ToolSet)
	"report_planning_wait", "list_planning_continuations", "get_intent_context",
	"graph_overview", "lease_status", "wait_for_lease", "task_brief", "list_findings", "list_facts", "node_detail", "expand_digest",
	"get_worker_output", "get_worker_trace", "search_all_worker_traces",
	"add_hint", "add_intent", "upsert_hypothesis", "record_capability", "steer_work", "kill_work",
	"set_goals", "set_constraints", "list_goals", "prove_goal", "goal_met",
	"insert_assets", "add_company_scope", "add_task_scope", "list_assets",
	"list_untested_assets", "list_companies", "report_finding", "record_fact",
	// exports of cloud accounts and clusters are read from files, and nothing is sent
	"ingest_cloud_surface", "cloud_attack_paths",
	"save_task_credential", "list_task_credentials", "ingest_bbot", "ingest_scan_output", "ingest_android_surface", "ingest_source_surface", "record_coverage",
	"ingest_binary_surface",
	// taxonomy lookup: the input is an id or a keyword, never a connection
	"knowledge_lookup",
	"cve_lookup",
	// reads a saved or recorded API description: target_url says what it is about, nothing is sent
	"ingest_openapi_surface",
	// cross-task orchestration, findings and retests (server)
	"list_tasks", "list_llm_profiles", "spawn_task", "pause_task", "get_task_graph",
	"list_task_findings", "add_task_hint", "get_task_worker_trace",
	"list_task_worker_traces", "search_task_worker_traces", "get_task_node_detail",
	"update_finding_report", "get_finding_traffic", "bind_finding_traffic",
	"get_finding_retest_context", "record_finding_retest_result",
	"set_finding_status",
	// the tunnel registry: the ranges behind a tunnel are described, and nothing is
	// sent there. The egress proxy checks each later connection.
	"register_pivot", "list_pivots", "remove_pivot",
	// exports of a directory are read from files, and nothing is sent
	"ingest_ad_surface", "ad_attack_paths",
	"delete_assets_by_host", "create_skill", "update_skill_file",
	// local static analysis: inputs are paths, job ids and filters, never a connection
	"ghidra_status", "ghidra_analyze", "ghidra_job", "ghidra_functions",
	"ghidra_decompile", "ghidra_strings", "ghidra_attack_surface",
	"ghidra_summary", "ghidra_imports", "ghidra_xrefs", "ghidra_jobs", "ghidra_cancel",
	// source trees and git repositories in the working directory: only files are read
	"code_symbols", "code_callgraph", "code_taint_slice", "code_auth_matrix", "git_diff_surface",
	// the operator runs the command, not the platform
	"ask_operator",
	// noa context compaction: the input is a summary of the block, and the hosts
	// it mentions are the ones the task already worked with, not a request.
	"Compress",
	// recorded traffic
	"traffic_search", "traffic_get", "traffic_blob", "traffic_messages", "diff_identity", "traffic_surface", "traffic_object_flow", "traffic_blind_diff", "traffic_ai_surface", "traffic_signals", "traffic_state_twin",
)

// IsNoTargetTool reports whether name is a built-in tool whose input never
// names a network target (file, session, coordination, inspection, or platform
// record tools).
func IsNoTargetTool(name string) bool {
	return noTargetTools[name]
}

// ExtractTargets returns the network targets a tool call declares in its
// input, normalised and without duplicates, in order of appearance.
//
// WebFetch names its target exactly. The command tools are read with the
// command-string rules: URLs with a scheme, IP literals, IP:port, host:port and
// CIDR. A bare host name is not a target there, because a file name such as
// x.py is a valid host name. Every other tool that is not known to have no
// target has each string of its input read with the same rules. This is what
// the model declared: a command can hide its target, and the process resolves
// names on its own. The gate detects a declared target; it does not prevent an
// undeclared connection.
func ExtractTargets(toolName string, input []byte) []Target {
	return extractDeclared(toolName, input).targets
}

// UnwrapExtraTool returns the tool an ExecuteExtraTool call runs and that
// tool's input. The hook and the target gate see the wrapper, never the inner
// name: the target gate reads the inner call through this function, and the
// guard evaluates the intercept rules on it. ok is false when toolName is not
// the wrapper, or when the wrapper input declares no inner tool (the wrapper
// then runs nothing).
func UnwrapExtraTool(toolName string, input []byte) (inner string, innerInput []byte, ok bool) {
	if toolName != executeExtraTool {
		return toolName, input, false
	}
	var in struct {
		ToolName string          `json:"tool_name"`
		Params   json.RawMessage `json:"params"`
	}
	if json.Unmarshal(input, &in) != nil || in.ToolName == "" || in.ToolName == executeExtraTool {
		return toolName, input, false
	}
	return in.ToolName, in.Params, true
}

// extractDeclared reads what a tool call declares: its targets, as
// ExtractTargets returns them, and the URLs it writes, as written, for the URL
// block rules. A URL is kept only when it names a target.
func extractDeclared(toolName string, input []byte) targetList {
	if inner, innerInput, ok := UnwrapExtraTool(toolName, input); ok {
		toolName, input = inner, innerInput
	}
	if noTargetTools[toolName] {
		return targetList{}
	}
	var out targetList
	switch toolName {
	case "WebFetch", "operator_browser": // the second one is AutoAR's: only goto names a target
		u := declaredFields(input).URL
		if t, ok := NormalizeTarget(u); ok {
			out.add(t)
			out.urls = append(out.urls, strings.TrimSpace(u))
		}
	case "Bash", "shell_open", "Monitor":
		out.scanCommand(declaredFields(input).Command)
	case "shell_send":
		f := declaredFields(input)
		out.scanCommand(f.Text)
		out.scanCommand(f.Paste)
		if decoded := decodeDeclaredHex(f.Hex); decoded != "" {
			out.scanCommand(decoded)
		}
	case "AuthMatrix", "verify_sqli", "verify_timing", "batch_probe", "probe_body_contract", "param_mine", "verify_graphql", "verify_jwt_oidc":
		out.addProbed(input)
	case "RawHTTP", "RaceHTTP":
		out.scanWire(input)
	default:
		out.scanStrings(input)
	}
	if out.budget != nil && out.budget.isExhausted() {
		out.markIncomplete(out.budget.reason())
	}
	return out
}

// declaredInput holds the fields of the built-in tools decoded with Go struct
// semantics (case-insensitive key matching, last duplicate wins) so target
// extraction, rule matching, and risk scoring read the same values the tools do.
type declaredInput struct {
	URL          string   `json:"url"`
	Command      string   `json:"command"`
	Code         string   `json:"code"`
	Text         string   `json:"text"`
	Paste        string   `json:"paste"`
	Hex          []string `json:"hex"`
	Keys         []string `json:"keys"`
	Submit       bool     `json:"submit"`
	FilePath     string   `json:"file_path"`
	Path         string   `json:"path"`
	NotebookPath string   `json:"notebook_path"`
	Method       string   `json:"method"`
}

// DecodeShellHex returns the bytes that the hex field of a shell_send call
// types into the session, skipping the tokens that do not parse.
func DecodeShellHex(hexArgs []string) string { return decodeDeclaredHex(hexArgs) }

func decodeDeclaredHex(hexArgs []string) string {
	if len(hexArgs) == 0 {
		return ""
	}
	limit := len(hexArgs)
	if limit > 4096 {
		limit = 4096
	}
	buf := make([]byte, 0, limit)
	for _, raw := range hexArgs[:limit] {
		s := strings.TrimSpace(raw)
		s = strings.TrimPrefix(strings.TrimPrefix(s, "0x"), "0X")
		if len(s) == 0 || len(s) > 2 {
			continue
		}
		v, err := strconv.ParseUint(s, 16, 8)
		if err != nil {
			continue
		}
		buf = append(buf, byte(v))
	}
	return string(buf)
}

// declaredFields decodes the input into a struct, as the tools themselves do:
// a key matches whatever its case and the last duplicate wins. The gate
// therefore reads the value the tool will run, not another spelling of the key.
func declaredFields(input []byte) declaredInput {
	var in declaredInput
	_ = json.Unmarshal(input, &in) // a field of another type is skipped, the others are kept
	return in
}

const (
	maxEmbeddedCmdDepth = 4
	maxEmbeddedCmdScans = 32
)

type targetList struct {
	targets          []Target
	seen             map[Target]bool
	urls             []string // the URLs that name a target, as written
	embeddedScans    int
	budget           *producerBudget
	incompleteReason string
}

func (l *targetList) markIncomplete(reason string) {
	if reason == "" || l.incompleteReason != "" {
		return
	}
	l.incompleteReason = reason
}

func (l *targetList) producerBudget() *producerBudget {
	if l.budget == nil {
		l.budget = newProducerBudget()
	}
	return l.budget
}

func (l *targetList) add(t Target) {
	if l.seen[t] {
		return
	}
	if l.seen == nil {
		l.seen = map[Target]bool{}
	}
	l.seen[t] = true
	l.targets = append(l.targets, t)
}

// scanStrings reads every string of a JSON input, in document order. It walks
// the tokens instead of decoding into a map, so both values of a duplicated key
// are read: the gate cannot know which one the tool behind the call keeps.
func (l *targetList) scanStrings(input []byte) {
	dec := json.NewDecoder(bytes.NewReader(input))
	for {
		tok, err := dec.Token()
		if err != nil {
			return
		}
		if s, ok := tok.(string); ok {
			l.scan(s)
		}
	}
}

// shellMeta are the characters that end a word for an unquoted shell.
const shellMeta = `|;&(){},\`

// urlHosts returns the readings of the authority of a URL found in a command.
// Whether the URL is quoted decides how its authority is read when a shell
// character sits in it: 'http://a.example;@b.example/' names b.example to the
// client, and without the quotes the shell ends the URL at a.example. A
// backslash is dropped by the shell and kept inside quotes. The gate cannot
// tell which applies, so it returns every reading and each one is a target.
func urlHosts(authority string) []string {
	host := func(s string) string {
		s = s[strings.LastIndexByte(s, '@')+1:]
		if i := strings.IndexAny(s, shellMeta); i >= 0 {
			s = s[:i]
		}
		return s
	}
	out := []string{host(authority)}
	if i := strings.IndexAny(authority, shellMeta); i >= 0 {
		out = append(out, host(authority[:i]), host(strings.ReplaceAll(authority, `\`, "")))
	}
	return out
}

var (
	// A URL with a scheme: the scheme, the authority, then the rest of the token.
	// The rest is consumed so that what a path or a query contains is not read
	// as a target.
	reURL = regexp.MustCompile(`(?i)\b([a-z][a-z0-9+.\-]*://)([^\s/?#"'<>` + "`" + `]*)[^\s"'<>` + "`" + `]*`)
	// An Android intent URI written without "//" (intent:#Intent;...;end).
	reIntentNoSlash = regexp.MustCompile(`(?i)\bintent:#intent;[^\s"'<>` + "`" + `]*`)
	// [IPv6] and [IPv6]:port.
	reBracketed = regexp.MustCompile(`\[([0-9A-Fa-f:.]+(?:%[\w.\-]+)?)\](?::(\d{1,5}))?`)
	// The bash /dev/tcp and /dev/udp paths connect to the host and port they
	// name; the host may be any form of an IPv4 address, an IPv6 literal
	// (including :: and bracketed forms), or a hostname.
	reDevTCP = regexp.MustCompile(`(?i)/dev/(?:tcp|udp)/([\w.:\-\[\]]+)/(\d{1,5})`)
	// The other IPv4 forms inet_aton reads (127.1, 2130706433, 0x7f000001,
	// 0177.0.0.1), with or without a port: one to four parts, checked by the
	// parser afterwards.
	reIPv4Forms = regexp.MustCompile(`(?i)(?:0x[0-9a-f]+|\d+)(?:\.(?:0x[0-9a-f]+|\d+)){0,3}(?::\d{1,5})?`)
	// IPv4, IPv4:port and IPv4/len.
	reIPv4 = regexp.MustCompile(`\d{1,3}(?:\.\d{1,3}){3}(?:/\d{1,2}|:\d{1,5})?`)
	// IPv6 and IPv6/len: at least two colons, checked by the parser afterwards.
	reIPv6 = regexp.MustCompile(`[0-9A-Fa-f:.]*:[0-9A-Fa-f:.]*:[0-9A-Fa-f:.]*(?:%[\w.\-]+)?(?:/\d{1,3})?`)
	// name:port, for a name with a dot and an alphabetic last label, or localhost.
	// A single label is not read as a host: user:1234 and image:22 are not targets.
	reHostPort = regexp.MustCompile(`(?i)(?:localhost|[a-z0-9_](?:[a-z0-9_\-]*[a-z0-9_])?(?:\.[a-z0-9_](?:[a-z0-9_\-]*[a-z0-9_])?)*\.[a-z][a-z0-9\-]*[a-z0-9]):\d{1,5}`)
)

// scan reads the targets of one string with the command-string rules. Each
// form is blanked once it is read, so a later rule never reads part of it again.
func (l *targetList) scan(s string) {
	if filtered, ok := blankNonRoutingHeaderValues(s); ok {
		s = filtered
	}
	l.scanWithDepth(s, 0, false)
}

func (l *targetList) scanWithCommandContext(s string) {
	if filtered, ok := blankNonRoutingHeaderValues(s); ok {
		s = filtered
	}
	l.scanWithDepth(s, 0, true)
}

func (l *targetList) scanWithDepth(s string, depth int, fromCommand bool) {
	if s == "" {
		return
	}
	var dotCount, colonCount int
	var hasLBracket, hasRBracket, hasSlash, hasNonASCII, hasDigit bool
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			hasNonASCII = true
		}
		if s[i] >= '0' && s[i] <= '9' {
			hasDigit = true
		}
		switch s[i] {
		case '.':
			dotCount++
		case ':':
			colonCount++
		case '[':
			hasLBracket = true
		case ']':
			hasRBracket = true
		case '/':
			hasSlash = true
		}
	}
	canIntentNoSlash := colonCount > 0 && containsASCIIFold(s, "intent:#intent;")
	canURL := colonCount > 0 && hasSlash && strings.Contains(s, "://")
	canBracket := hasLBracket && hasRBracket
	canIPv6 := colonCount >= 2
	canIPv4 := dotCount >= 3
	// The host:port pattern is case-insensitive over Unicode, so a non-ASCII
	// letter that folds to an ASCII one (ſ for s) matches it. Any non-ASCII byte
	// keeps that pass enabled instead of deciding from an ASCII-only substring.
	canHostPort := colonCount > 0 && (dotCount > 0 || hasNonASCII || containsASCIIFold(s, "localhost:"))
	// The /dev/tcp and /dev/udp paths and the other IPv4 forms have their own
	// passes; either can be the only thing a string holds.
	canDevTCP := hasSlash && containsASCIIFold(s, "/dev/")
	canIPv4Forms := hasDigit && (dotCount > 0 || colonCount > 0 || hasSlash)
	if !canIntentNoSlash && !canURL && !canBracket && !canIPv6 && !canIPv4 && !canHostPort && !canDevTCP && !canIPv4Forms {
		return
	}
	b := []byte(s)
	var orig []byte
	if canBracket {
		// Left context for the subscript guard below must come from the
		// original bytes: a matched bracket is blanked as it is read, so by
		// the time a chained subscript like `a[1][::2]` is examined, the `]`
		// before it has been blanked and no longer proves the glue.
		orig = make([]byte, len(b))
		copy(orig, b)
	}
	blank := func(from, to int) {
		for i := from; i < to; i++ {
			b[i] = ' '
		}
	}
	each := func(re *regexp.Regexp, read func(m []int) bool) {
		for _, m := range re.FindAllSubmatchIndex(b, -1) {
			if read(m) {
				blank(m[0], m[1])
			}
		}
	}
	if canIntentNoSlash {
		each(reIntentNoSlash, func(m []int) bool {
			rest := string(b[m[0]+len("intent:") : m[1]])
			l.scanIntent(s[m[0]:m[1]], "", rest, depth)
			return true
		})
	}
	if canURL {
		each(reURL, func(m []int) bool {
			scheme, found := string(b[m[2]:m[3]]), false
			if strings.EqualFold(scheme, "intent://") {
				found = l.scanIntent(s[m[0]:m[1]], string(b[m[4]:m[5]]), string(b[m[5]:m[1]]), depth)
			} else {
				for _, host := range urlHosts(string(b[m[4]:m[5]])) {
					// A host that is not a name ($HOST, a glob) is what the shell or the
					// client will make of it, which the gate cannot read.
					if t, ok := NormalizeTarget(scheme + host); ok && (t.Kind != TargetDomain || extractableURLHostname(t.Host)) && !appSchemeLabel(scheme, t) {
						l.add(t)
						found = true
					}
				}
				if found {
					// The whole token, path and query included, from the original string.
					l.urls = append(l.urls, s[m[0]:m[1]])
				}
			}
			// The scheme and what follows the authority are never read again. An
			// authority that named no host is: an address written in it still counts.
			blank(m[0], m[4])
			blank(m[5], m[1])
			return found
		})
	}
	if canDevTCP {
		each(reDevTCP, func(m []int) bool {
			port := validPort(string(b[m[4]:m[5]]))
			if port == 0 {
				return false
			}
			rawHost := string(b[m[2]:m[3]])
			if strings.HasPrefix(rawHost, "[") && strings.HasSuffix(rawHost, "]") {
				rawHost = rawHost[1 : len(rawHost)-1]
			}
			kind, host, ok := normalizeHost(rawHost, true)
			if !ok {
				return false
			}
			l.add(Target{Kind: kind, Host: host, Port: port})
			return true
		})
	}
	if canBracket {
		each(reBracketed, func(m []int) bool {
			if m[0] > 0 && (isWord(orig[m[0]-1]) || orig[m[0]-1] == ']' || orig[m[0]-1] == ')') {
				// Not a bracketed address: a subscript glued to an expression.
				// A bracketed IPv6 stands at the edge of a token or follows `:`,
				// `/` or `@` in a URL; it is never glued to a word character, and
				// never glued to the `]` or `)` that close a subscript or a call.
				// `d[::2][::-1]` is a Python step slice, `a[1][::2]` a chained
				// subscript and `f()[::2]` a subscript on a call result: the
				// brackets hold slice bounds that happen to read as a valid
				// address. Consume the subscript, so the IPv6 rule below does not
				// read the same bounds again.
				blank(m[0], m[1])
				return false
			}
			a, err := netip.ParseAddr(string(b[m[2]:m[3]]))
			if err != nil {
				return false
			}
			t := Target{Kind: TargetIP, Host: a.Unmap().WithZone("").String()}
			if m[4] >= 0 {
				t.Port = validPort(string(b[m[4]:m[5]]))
			}
			l.add(t)
			return true
		})
	}
	if canIPv6 {
		each(reIPv6, func(m []int) bool {
			start, end := m[0], m[1]
			if start > 0 && isWord(b[start-1]) || end < len(b) && (isWord(b[end]) || b[end] == ':') {
				return false
			}
			kind, host, ok := normalizeHost(string(b[start:end]), false)
			// "::" alone is punctuation (a slice, a scope operator), not an address.
			if !ok || kind == TargetDomain || host == "::" {
				return false
			}
			l.add(Target{Kind: kind, Host: host})
			return true
		})
	}
	if canIPv4 {
		each(reIPv4, func(m []int) bool {
			start, end := m[0], m[1]
			if start > 0 && (isWord(b[start-1]) || b[start-1] == '.') {
				return false
			}
			// A port or a prefix length makes the quad a target, not a version
			// token: a name/version component has neither.
			if bytes.IndexAny(b[start:end], "/:") < 0 && hasVersionPrefix(b, start) {
				return false
			}
			// The address alone, when what follows it is not a port or a prefix length.
			addrEnd := start + bytes.IndexAny(b[start:end], "/:")
			if addrEnd < start {
				addrEnd = end
			}
			if !endsToken(b, end) {
				end = addrEnd
				if !endsToken(b, end) {
					return false
				}
			}
			a, err := netip.ParseAddr(string(b[start:addrEnd]))
			if err != nil {
				return false
			}
			t := Target{Kind: TargetIP, Host: a.String()}
			if end > addrEnd {
				switch suffix := string(b[addrEnd+1 : end]); b[addrEnd] {
				case '/':
					if p, err := netip.ParsePrefix(string(b[start:end])); err == nil {
						t = Target{Kind: TargetCIDR, Host: p.Masked().String()}
					}
				case ':':
					t.Port = validPort(suffix)
				}
			}
			l.add(t)
			return true
		})
	}
	// The other forms of an IPv4 address, which a client given no scheme parses
	// as it parses a URL host. Four-part forms (0177.0.0.1, 0x7f.0.0.1) are
	// addresses with or without a port (including after a colon such as curl's
	// --resolve host:port:ip). Shorter forms are accepted with a port or when
	// followed by a URL path slash (127.1/path, 0xa9fea9fe/path,
	// 2852039166/path), while bare numbers, versions (1.2.3), file names
	// (file.0x1), port mappings (8080:80), timestamps (12:30), and slices
	// (a[0:3], a[1:3]) stay ignored. Explicit 0.0.0.0/8 address forms
	// (0:port, 0x0:port, 0.0:port, 00.00.00.00) are preserved because Linux
	// connects 0.0.0.0 to local loopback.
	if canIPv4Forms {
		var cmdCtx *cmdScanContext
		cmdCtxBuilt := false
		needEmbeddedScan := false
		var skippedNumericTargets []Target
		getCmdCtx := func() *cmdScanContext {
			if !fromCommand {
				return nil
			}
			if !cmdCtxBuilt {
				cmdCtxBuilt = true
				cmdCtx = buildCommandScanContextWithBudget(s, l.producerBudget())
			}
			return cmdCtx
		}
		checkIPv4Form := func(start, end int) bool {
			host, port, hasPort := strings.Cut(string(b[start:end]), ":")
			dots := strings.Count(host, ".")
			if start > 0 {
				switch prev := b[start-1]; {
				case isWord(prev), prev == '.', prev == '\\':
					return false
				case prev == ':':
					// Allow colon-delimited 4-part non-standard IPv4 quads
					// (e.g. --resolve host:80:0177.0.0.1, proxy:0x7f.0.0.1).
					// IPv4-mapped IPv6 literals were already consumed above.
					if dots != 3 {
						return false
					}
				case prev == '-':
					// A name-version token (app-1.2.3.4) or hyphenated path
					// segment (/tmp/artex-test-tmp-144289742/) is not an
					// address; a shell expansion (${x-127.1:8080}) is.
					if hasVersionPrefix(b, start) {
						return false
					}
				case prev == '/':
					// //host is a protocol-relative URL; a single / starts a path.
					// A /dev/tcp path is read by its own rule above.
					if start < 2 || b[start-2] != '/' {
						return false
					}
				}
			}
			if !endsToken(b, end) || end < len(b) && b[end] == ':' {
				return false
			}
			hasPathSlash := end < len(b) && b[end] == '/'
			if !hasPort && dots != 3 && !hasPathSlash {
				return false
			}
			isHex := strings.HasPrefix(host, "0x") || strings.HasPrefix(host, "0X")
			isNumericDenomCandidate := false
			if !hasPort && dots != 3 && hasPathSlash {
				if !validShorterSlashPrefix(b, start) {
					return false
				}
				if ctx := getCmdCtx(); ctx != nil {
					if ctx.suppressesShortSlash(start, end) {
						return false
					}
					if !isHex && isNumericDenominator(b, end) && !ctx.inURLClient(start, end) {
						// Record the need for embedded scanning before raw-host
						// validation rejects 0.0.0.0/8 fragments such as "1/255"
						// in "printf 'curl 127.%s\n' 1/255 | sh".
						needEmbeddedScan = true
						if !ctx.isBudgetExhausted() {
							isNumericDenomCandidate = true
						}
					}
				} else if !isHex && isNumericDenominator(b, end) {
					return false
				}
			}
			kind, addr, ok := normalizeHost(host, true)
			if !ok || kind != TargetIP {
				return false
			}
			if strings.HasPrefix(addr, "0.") {
				inBracket := start > 0 && b[start-1] == '['
				switch {
				case dots == 3:
					// Explicit 4-part quad (e.g. 00.00.00.00).
				case hasPort && (dots > 0 || isHex):
					// Explicit 0.0.0.0/8 host:port (0x0:8787, 0.0:8787).
				case hasPort && host == "0" && !inBracket:
					// Explicit bare 0:port (curl 0:8787/api/health), excluding
					// slices ([0:3]) and non-network timestamp/port-mapping
					// operands (date -d 'today 0:30', docker run -p 0:80).
					if ctx := getCmdCtx(); ctx != nil && ctx.suppressesZeroPort(start, end) {
						return false
					}
				case hasPathSlash && isHex:
					// Explicit hex 0x0/path.
				default:
					return false
				}
			}
			t := Target{Kind: TargetIP, Host: addr}
			if hasPort {
				if t.Port = validPort(port); t.Port == 0 {
					return false
				}
			}
			if isNumericDenomCandidate {
				skippedNumericTargets = append(skippedNumericTargets, t)
				return false
			}
			l.add(t)
			return true
		}
		// Step manually so a rejected "port:firstOctet" match (e.g. "80:0177" in
		// "host:80:0177.0.0.1") resumes after its ":" instead of swallowing the
		// following 4-part non-standard IPv4 literal.
		for pos := 0; pos < len(b); {
			loc := reIPv4Forms.FindIndex(b[pos:])
			if loc == nil {
				break
			}
			start, end := pos+loc[0], pos+loc[1]
			if checkIPv4Form(start, end) {
				blank(start, end)
				pos = end
				continue
			}
			if colon := bytes.IndexByte(b[start:end], ':'); colon >= 0 {
				pos = start + colon + 1
			} else {
				pos = end
			}
		}
		// Propagate producer/expansion budget exhaustion so callers fail closed
		// instead of treating a truncated target scan as complete.
		if cmdCtx != nil && cmdCtx.isBudgetExhausted() {
			reason := cmdCtx.budget.reason()
			if reason == "" {
				reason = incompleteBudgetReason
			}
			l.markIncomplete(reason)
		}
		// When a shorter IPv4/numeric-path token (e.g. 127.1/255 or a suffix
		// operand like 1/255 in "printf 'curl 127.%s\n' 1/255 | sh") appeared
		// outside an outer URL-client span, inspect embedded shell command
		// views (bash -c, bash <<<, echo '...' | sh, eval, etc.) so embedded
		// URL clients retain numeric URL paths while arithmetic like
		// print(1.0/255) or $((1/255)) stays excluded. If expansion or scan
		// budgets are exhausted (or nesting exceeds maxEmbeddedCmdDepth), fail
		// closed by retaining valid skipped numeric-path targets and marking
		// the target scan incomplete.
		if fromCommand && needEmbeddedScan && cmdCtx != nil {
			failClosed := cmdCtx.isBudgetExhausted()
			if len(cmdCtx.embeddedCmds) > 0 {
				hasUnscanned := false
				for _, sub := range cmdCtx.embeddedCmds {
					if sub != s {
						hasUnscanned = true
						break
					}
				}
				if hasUnscanned && depth >= maxEmbeddedCmdDepth {
					failClosed = true
					l.markIncomplete(incompleteDepthReason)
				} else if hasUnscanned {
					for _, sub := range cmdCtx.embeddedCmds {
						if sub == s {
							continue
						}
						if l.embeddedScans >= maxEmbeddedCmdScans {
							failClosed = true
							l.markIncomplete(incompleteScanReason)
							break
						}
						l.embeddedScans++
						subList := targetList{embeddedScans: l.embeddedScans, budget: l.producerBudget()}
						subList.scanWithDepth(sub, depth+1, true)
						l.embeddedScans = subList.embeddedScans
						for _, t := range subList.targets {
							l.add(t)
						}
						for _, u := range subList.urls {
							if !slices.Contains(l.urls, u) {
								l.urls = append(l.urls, u)
							}
						}
						if subList.incompleteReason != "" {
							failClosed = true
							l.markIncomplete(subList.incompleteReason)
						}
						if l.producerBudget().isExhausted() {
							failClosed = true
							l.markIncomplete(l.producerBudget().reason())
							break
						}
					}
				}
			}
			if failClosed {
				if l.incompleteReason == "" {
					l.markIncomplete(incompleteBudgetReason)
				}
				for _, t := range skippedNumericTargets {
					l.add(t)
				}
			}
		}
	}
	if canHostPort {
		each(reHostPort, func(m []int) bool {
			start, end := m[0], m[1]
			// Not the tail of a longer word, a path or an address, and not the head of
			// a version number (name:1.25).
			if start > 0 && (isWord(b[start-1]) || strings.IndexByte(`.-/\`, b[start-1]) >= 0) {
				return false
			}
			if !endsToken(b, end) {
				return false
			}
			host, port, _ := strings.Cut(string(b[start:end]), ":")
			n := validPort(port)
			_, host, ok := normalizeHost(host, false)
			if n == 0 || !ok {
				return false
			}
			l.add(Target{Kind: TargetDomain, Host: host, Port: n})
			return true
		})
	}
}

// knownNetworkSchemes are URI schemes whose authority names a network host
// even when written as a single dotless label with no explicit port (such as
// "ssh://buildbox/repo" or "redis://cache"). Compound transport schemes
// containing '+' (git+ssh, svn+ssh, mongodb+srv, etc.) are also kept.
var knownNetworkSchemes = strSet(
	// Web, HTTP, WebSocket, Gopher, WebDAV
	"http", "https", "ws", "wss", "h2", "h2c", "h3", "gopher", "gophers",
	"webdav", "webdavs", "dav", "davs",
	// File transfer, remote access, shells, network shares
	"ftp", "ftps", "ftpes", "sftp", "tftp", "scp", "ssh", "telnet", "telnets",
	"rlogin", "rsh", "rexec", "rdp", "vnc", "spice", "smb", "smbs", "cifs",
	"nfs", "afp", "rsync", "file",
	// Raw transports and proxies
	"tcp", "tcp4", "tcp6", "udp", "udp4", "udp6", "tls", "ssl", "dtls",
	"quic", "sctp", "socks", "socks4", "socks4a", "socks5", "socks5h", "proxy",
	// Databases, caches, search, coordination
	"redis", "rediss", "valkey", "valkeys", "memcached",
	"postgres", "postgresql", "pg", "mysql", "mysqlx", "mariadb",
	"mongodb", "mssql", "sqlserver", "oracle", "clickhouse",
	"cockroach", "cockroachdb", "cassandra", "couchdb", "couchbase",
	"elasticsearch", "opensearch", "neo4j", "neo4js", "bolt", "bolts",
	"influxdb", "etcd", "consul", "zk", "zookeeper",
	// Messaging, streaming, RPC, media, chat
	"amqp", "amqps", "mqtt", "mqtts", "nats", "stomp", "stomps",
	"kafka", "pulsar", "grpc", "grpcs", "thrift",
	"rtsp", "rtsps", "rtmp", "rtmps", "mms", "sip", "sips", "xmpp", "irc", "ircs",
	// Directory, auth, DNS, mail, network management
	"ldap", "ldaps", "ldapi", "kerberos", "krb5",
	"dns", "doh", "dot", "doq", "ntp", "snmp", "syslog", "whois", "finger", "dict",
	"imap", "imaps", "smtp", "smtps", "pop", "pop3", "pop3s", "nntp", "nntps", "sieve",
	// VCS, containers, IoT, printing, gateway, distributed storage
	"git", "svn", "hg", "bzr", "docker", "oci", "kube", "k8s",
	"coap", "coaps", "ipp", "ipps", "lpd", "ajp", "fastcgi", "fcgi", "scgi", "uwsgi",
	"s3", "gs", "az", "hdfs", "webhdfs", "swebhdfs",
)

// scanIntent extracts network targets carried by an Android intent URI
// (intent://host/path#Intent;scheme=...;S.browser_fallback_url=...;end or
// intent:#Intent;...;end). An intent URI without a network scheme or fallback
// URL (for example a package-only or custom app-scheme intent) yields no target
// unless its authority is an IP literal, CIDR, localhost, or carries an explicit
// port. Returns whether the intent authority itself matched a target.
func (l *targetList) scanIntent(full, authority, rest string, depth int) bool {
	var innerScheme string
	var fallbacks []string
	pathPart := rest
	if intentIdx := indexASCIIFold(rest, "#intent;"); intentIdx >= 0 {
		pathPart = rest[:intentIdx]
		spec := rest[intentIdx+len("#intent;"):]
		for part := range strings.SplitSeq(spec, ";") {
			if strings.EqualFold(part, "end") {
				break
			}
			k, v, ok := strings.Cut(part, "=")
			if !ok {
				continue
			}
			if decoded, err := url.PathUnescape(v); err == nil {
				v = decoded
			}
			v = strings.TrimSpace(v)
			switch {
			case strings.EqualFold(k, "scheme"):
				if validURIScheme(v) {
					innerScheme = toLowerFast(v)
				}
			case strings.EqualFold(k, "S.browser_fallback_url"):
				if v != "" {
					fallbacks = append(fallbacks, v)
				}
			}
		}
	}
	authorityFound := false
	if authority != "" {
		effScheme := "intent://"
		if innerScheme != "" && innerScheme != "intent" {
			effScheme = innerScheme + "://"
		}
		for _, host := range urlHosts(authority) {
			if t, ok := NormalizeTarget(effScheme + host); ok && (t.Kind != TargetDomain || extractableURLHostname(t.Host)) && !appSchemeLabel(effScheme, t) {
				l.add(t)
				authorityFound = true
			}
		}
		if authorityFound {
			if innerScheme != "" && innerScheme != "intent" {
				l.urls = append(l.urls, effScheme+authority+pathPart)
			} else {
				l.urls = append(l.urls, full)
			}
		}
	}
	if depth < 2 {
		for _, fb := range fallbacks {
			l.scanWithDepth(fb, depth+1, false)
		}
	}
	return authorityFound
}

// validURIScheme reports whether s conforms to RFC 3986 scheme syntax:
// ALPHA *( ALPHA / DIGIT / "+" / "-" / "." ).
func validURIScheme(s string) bool {
	if len(s) == 0 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		isAlpha := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
		if i == 0 {
			if !isAlpha {
				return false
			}
			continue
		}
		if !(isAlpha || c >= '0' && c <= '9' || c == '+' || c == '-' || c == '.') {
			return false
		}
	}
	return true
}

// appSchemeLabel reports whether a URL's authority is an application URI label
// (Android content provider, package-only intent, reverse-DNS OAuth scheme, or
// custom deep-link scheme without a port) rather than a network host a client
// connects to.
//
// Fail-closed invariants:
//   - Never drops an IP literal, CIDR, localhost, or any URI with an explicit port.
//   - Never drops any known network scheme (http, https, ssh, redis, postgres,
//     ftp, ws, tcp, socks5, ldap, ...) or compound transport scheme containing '+'.
//   - For custom schemes other than Android content:// and intent://, never drops
//     a dotted host (e.g. "custom://api.example.com/x"); only a single dotless
//     callback/route label without a port (e.g. "com.example.app://oauth",
//     "myapp://callback") is dropped.
func appSchemeLabel(scheme string, t Target) bool {
	if t.Kind != TargetDomain || t.Host == "localhost" || t.Port != 0 {
		return false
	}
	s := toLowerFast(strings.TrimSuffix(scheme, "://"))
	if s == "content" || s == "intent" {
		return true
	}
	if strings.IndexByte(t.Host, '.') >= 0 {
		return false
	}
	if knownNetworkSchemes[s] || strings.IndexByte(s, '+') >= 0 {
		return false
	}
	return true
}

// containsASCIIFold reports whether s contains needle (which must be lowercase ASCII)
// ignoring ASCII letter case, with zero allocations.
func containsASCIIFold(s, needle string) bool {
	return indexASCIIFold(s, needle) >= 0
}

// indexASCIIFold returns the index of the first instance of needle (which must be
// lowercase ASCII) in s, ignoring ASCII letter case, or -1 if absent.
func indexASCIIFold(s, needle string) int {
	if len(needle) == 0 || len(s) < len(needle) {
		return -1
	}
	first := needle[0]
	limit := len(s) - len(needle)
	for i := 0; i <= limit; i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c != first {
			continue
		}
		match := true
		for j := 1; j < len(needle); j++ {
			cj := s[i+j]
			if cj >= 'A' && cj <= 'Z' {
				cj += 'a' - 'A'
			}
			if cj != needle[j] {
				match = false
				break
			}
		}
		if match {
			return i
		}
	}
	return -1
}

// endsToken reports whether the token that ends before b[i] really ends there:
// what follows is not a word character and not a dot that continues a name or
// a number.
func endsToken(b []byte, i int) bool {
	if i >= len(b) {
		return true
	}
	if isWord(b[i]) {
		return false
	}
	return b[i] != '.' || i+1 >= len(b) || !isWord(b[i+1])
}

func isWord(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_'
}

// hasVersionPrefix reports whether a dotted-quad at b[start:] is the version
// component of a name/version or name-version token (such as Chrome/156.0.0.0,
// Edg/156.0.0.0, or app-1.2.3.4).
//
// The name before the separator must start at a plain word boundary. Text that
// shell syntax or quoting can make the shell read differently is not a version
// prefix: ${x-192.0.2.10} and $x-192.0.2.10 are expansions whose value is the
// address, and a quoted /dev/tcp path (a quote between /dev/ and tcp) is still
// the /dev/tcp path, so the address stays a target there.
func hasVersionPrefix(b []byte, start int) bool {
	if start < 2 {
		return false
	}
	sep := b[start-1]
	if sep != '/' && sep != '-' {
		return false
	}
	i := start - 2
	hasLetter := false
	for i >= 0 && (isWord(b[i]) || b[i] == '-' || b[i] == '.') {
		if b[i] >= 'a' && b[i] <= 'z' || b[i] >= 'A' && b[i] <= 'Z' {
			hasLetter = true
		}
		i--
	}
	if !hasLetter {
		return false
	}
	if sep == '-' && i >= 0 && b[i] == '/' {
		return true
	}
	return versionBoundaryOK(b, i)
}

// validShorterSlashPrefix reports whether the byte preceding a shorter
// slash-delimited IPv4 form (such as 127.1/api/health) is a plausible URL or
// argument boundary rather than an arithmetic or grouping operator such as "(".
func validShorterSlashPrefix(b []byte, start int) bool {
	if start == 0 {
		return true
	}
	switch b[start-1] {
	case ' ', '\t', '\n', '\r', '\'', '"', '=', '@', ',', ';', '|', '{', '/', '-':
		return true
	}
	return false
}

// isNumericDenominator reports whether the slice beginning at b[slash] ("/") is
// a pure numeric denominator (e.g. "/255", "/255.0") with no further URL path,
// query, or fragment delimiters, as in floating-point arithmetic (1.0/255).
func isNumericDenominator(b []byte, slash int) bool {
	p := slash + 1
	hasDigit := false
	for p < len(b) && ((b[p] >= '0' && b[p] <= '9') || b[p] == '.') {
		if b[p] >= '0' && b[p] <= '9' {
			hasDigit = true
		}
		p++
	}
	if !hasDigit || !endsToken(b, p) {
		return false
	}
	if p < len(b) && (b[p] == '/' || b[p] == '?' || b[p] == '#') {
		return false
	}
	return true
}

// versionBoundaryOK reports whether the name/version token starts at a plain
// text boundary. A quote is accepted only when the token it opens also starts
// at such a boundary, so a quoted /dev/tcp path still resolves to the /dev/tcp
// word. Shell punctuation such as !, *, ?, +, @, ~, {, }, $, (, ), [, ], a
// backtick or a backslash is not a boundary: the text after it can be expanded
// into a different word, so the quad must stay a target.
func versionBoundaryOK(b []byte, i int) bool {
	for i >= 0 && (b[i] == '\'' || b[i] == '"') {
		i--
	}
	if i < 0 {
		return true
	}
	switch b[i] {
	case ' ', '\t', '\n', '\r', '\v', '\f', '=', ',', ';':
		return true
	}
	return false
}

// validPort returns the port s names, 0 when it is not one.
func validPort(s string) int {
	n, err := strconv.Atoi(s)
	if err != nil || n < 1 || n > 65535 {
		return 0
	}
	return n
}
