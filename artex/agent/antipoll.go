package agent

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"regexp"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/intercept"
)

// ErrPollLoopDetected is returned when a worker repeats identical read-only
// polls interleaved with sleep/Sleep instead of escalating via ask_operator.
var ErrPollLoopDetected = errors.New("polling loop detected: repeated identical read-only polls with sleep; stop polling and use ask_operator to request a fresh instance")

// pollLoopDefaultRepeat is the number of identical read-only polls, with a
// sleep between them, that pauses the run. Bash and WebFetch have always used
// 3. ARTEX_ANTIPOLL_REPEAT overrides it for every poll (2–100); an unset or
// invalid value keeps 3. The failure loop has its own knob, ARTEX_FAILLOOP_REPEAT.
const pollLoopDefaultRepeat = 3

func pollLoopRepeatThreshold() int {
	return envIntInRange("ARTEX_ANTIPOLL_REPEAT", pollLoopDefaultRepeat, 2, 100)
}

// envIntInRange reads key as a base-10 integer inside [min, max]. Empty,
// non-numeric, and out-of-range values return def so a bad setting cannot
// disable the guard or fire on the first call.
func envIntInRange(key string, def, min, max int) int {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return def
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < min || n > max {
		return def
	}
	return n
}

var (
	bashSleepRe      = regexp.MustCompile(`(?i)(?:^|[;&|\s])sleep\s+[0-9]+`)
	bashOnlySleepRe  = regexp.MustCompile(`(?i)^\s*(?:sleep\s+[0-9]+(?:\s*[;&|]+\s*)?)+\s*$`)
	pySleepRe        = regexp.MustCompile(`\bsleep\s*\(`)
	pyOnlySleepRe    = regexp.MustCompile(`^\s*(?:(?:import\s+time|from\s+time\s+import\s+sleep)[\s;]+)?(?:(?:time\.)?sleep\s*\([^()]*\)[\s;]*)+$`)
	bashMutateHintRe = regexp.MustCompile(`(?i)(?:^|\s)(?:-X|--request)\s*=*\s*["']?(?:POST|PUT|PATCH|DELETE)\b|(?:-d|--data|--data-raw|--data-binary|-F|--form)(?:\s|=)`)
	untrustedFenceRe = regexp.MustCompile(`(?m)^<<<(?:END_)?UNTRUSTED_OUTPUT [^\r\n]+>>>>\r?\n?`)

	// extraSleepNameRe matches a wait that only burns time, on the tool name
	// (sleep, browser_wait_for_timeout). A selector wait is a
	// poll, not a sleep, so "wait" alone is not listed.
	extraSleepNameRe = regexp.MustCompile(`(?i)(?:^|_)(?:sleep|wait_for_timeout)(?:$|_)`)
	// extraMutateNameRe matches a tool name segment that changes the target
	// (click, type, submit, …). It is the generic write side of the poll
	// guard: any such call resets the streak the way a Bash POST does.
	// Camoufox is not special-cased; the verb is.
	extraMutateNameRe = regexp.MustCompile(`(?i)(?:^|_)(?:` +
		`click|dblclick|double_click|doubleclick|type|fill|press|keydown|keyup|` +
		`submit|upload|delete|remove|create|update|insert|drop|post|put|patch|` +
		`drag|tap|swipe|check|uncheck|hover|select|select_option|set_input|send_keys|sendkeys` +
		`)(?:$|_)`)
)

// extraMutatingMethods are HTTP methods that write. GET, HEAD, and an empty
// method stay reads, matching WebFetch.
var extraMutatingMethods = map[string]bool{
	"POST": true, "PUT": true, "PATCH": true, "DELETE": true,
}

// extraMutatingActions are parameter values (action/op/operation) that write
// even when the tool name itself is generic (mcp__browser__act).
var extraMutatingActions = map[string]bool{
	"click": true, "dblclick": true, "double_click": true, "doubleclick": true,
	"type": true, "fill": true, "press": true, "keydown": true, "keyup": true,
	"submit": true, "upload": true, "delete": true, "remove": true,
	"create": true, "update": true, "insert": true, "drop": true,
	"post": true, "put": true, "patch": true, "drag": true, "tap": true,
	"swipe": true, "check": true, "uncheck": true, "hover": true,
	"select": true, "select_option": true, "set_input": true,
	"send_keys": true, "sendkeys": true,
}

// executeExtraToolName is the wrapper the model uses for every deferred custom
// tool and every MCP tool. The capture path sees this name, not the inner one.
const executeExtraToolName = "ExecuteExtraTool"

type pollPending struct {
	sig         string
	requireHash bool
}

type pollLoopDetector struct {
	pending      map[string]pollPending // toolUseID -> read-only poll
	lastSig      string
	lastRespHash string
	sawSleep     bool
	repeats      int
}

func newPollLoopDetector() *pollLoopDetector {
	return &pollLoopDetector{pending: map[string]pollPending{}}
}

// pollCall is the classification of one tool use. sleep marks a wait.
// reset drops the streak (a write, or a tool that is not a poll). sig is the
// canonical read signature; requireHash demands the response body match, as
// Bash and WebFetch always do.
type pollCall struct {
	sleep       bool
	reset       bool
	sig         string
	requireHash bool
}

func (d *pollLoopDetector) onToolUse(toolUseID, toolName, inputJSON string) {
	if d == nil {
		return
	}
	call := classifyPollCall(toolName, inputJSON)
	if call.sleep {
		d.sawSleep = true
	}
	// A pure wait has neither a signature nor a reset. Anything else with no
	// signature is not a poll and drops the streak, including a Bash command
	// that both sleeps and mutates (sleep is set, then cleared by reset).
	if call.sig == "" && !call.sleep {
		call.reset = true
	}
	if call.reset {
		d.reset()
		return
	}
	if call.sig != "" {
		d.pending[toolUseID] = pollPending{sig: call.sig, requireHash: call.requireHash}
	}
}

// classifyPollCall decides whether a tool use is a sleep, a read poll, or a
// streak reset. Bash and WebFetch keep their historical signatures. An
// ExecuteExtraTool call is judged on the tool it runs, just like a direct call.
func classifyPollCall(toolName, inputJSON string) pollCall {
	inner, params, wrapped := unwrapExecuteExtraTool(toolName, inputJSON)
	if wrapped {
		toolName, inputJSON = inner, params
	}
	switch toolName {
	case "Sleep":
		return pollCall{sleep: true}
	case "Bash":
		return classifyBashPoll(inputJSON)
	case "py_exec":
		return classifyPyExecPoll(inputJSON)
	case "WebFetch":
		return classifyWebFetchPoll(inputJSON)
	}
	if toolName == executeExtraToolName || platformToolResetsPoll(toolName) {
		return pollCall{reset: true}
	}
	auto := wrapped && !intercept.DeferrableBuiltin(toolName) // a direct call of such a tool is no poll
	return classifyExtraPoll(toolName, inputJSON, auto || extraToolParticipates(toolName))
}

func builtinPollTool(name string) bool {
	switch name {
	case "Sleep", "Bash", "WebFetch":
		return true
	default:
		return false
	}
}

// platformToolResetsPoll lists platform tools whose direct calls are not
// target polls. SearchExtraTools is discovery, not a browser read. Extending
// the guard to every ExecuteExtraTool inner name would otherwise count them.
func platformToolResetsPoll(name string) bool {
	switch name {
	case "SearchExtraTools", "ask_operator", "record_fact", "record_coverage",
		"Skill", "TodoWrite", "knowledge_lookup",
		"Read", "Write", "Edit", "MultiEdit", "LS", "Glob", "Grep",
		"report_finding", "insert_assets", "report_planning_wait":
		return true
	default:
		return false
	}
}

func classifyBashPoll(inputJSON string) pollCall {
	var in struct {
		Command string `json:"command"`
	}
	_ = json.Unmarshal([]byte(inputJSON), &in)
	cmd := strings.TrimSpace(in.Command)
	call := pollCall{}
	if bashSleepRe.MatchString(cmd) {
		call.sleep = true
		if bashOnlySleepRe.MatchString(cmd) {
			return call
		}
	}
	if cmd == "" || bashMutateHintRe.MatchString(cmd) {
		call.reset = true
		return call
	}
	call.sig = "Bash:" + strings.Join(strings.Fields(cmd), " ")
	call.requireHash = true
	return call
}

func classifyPyExecPoll(inputJSON string) pollCall {
	var in struct {
		Code    string `json:"code"`
		Session string `json:"session"`
		Reset   bool   `json:"reset"`
	}
	_ = json.Unmarshal([]byte(inputJSON), &in)
	call := pollCall{sleep: pySleepRe.MatchString(in.Code)}
	if pyOnlySleepRe.MatchString(in.Code) {
		return call
	}
	_, mutating := intercept.ClassifyHTTPAction("py_exec", []byte(inputJSON), "", "")
	if strings.TrimSpace(in.Code) == "" || in.Reset || mutating {
		call.reset = true
		return call
	}
	// The same code in another session can do something else.
	call.sig = "py_exec:" + cmp.Or(in.Session, "default") + ":" + strings.Join(strings.Fields(in.Code), " ")
	call.requireHash = true
	return call
}

func classifyWebFetchPoll(inputJSON string) pollCall {
	var in struct {
		URL    string `json:"url"`
		Method string `json:"method"`
	}
	_ = json.Unmarshal([]byte(inputJSON), &in)
	m := strings.ToUpper(strings.TrimSpace(in.Method))
	if m != "" && m != "GET" && m != "HEAD" {
		call := pollCall{reset: true}
		return call
	}
	return pollCall{
		sig:         "WebFetch:" + strings.TrimSpace(in.URL),
		requireHash: true,
	}
}

func pollToolListed(key, name string) bool {
	for entry := range strings.SplitSeq(os.Getenv(key), ",") {
		entry = strings.TrimSpace(entry)
		if entry != "" && strings.EqualFold(entry, name) {
			return true
		}
	}
	return false
}

// classifyExtraPoll builds the signature of one MCP or other extra tool:
// lower-cased tool name plus a canonical JSON fingerprint of its parameters.
// A write resets. A pure wait only sets the sleep bit.
func classifyExtraPoll(name, paramsJSON string, autoClassify bool) pollCall {
	name = strings.ToLower(strings.TrimSpace(name))
	// The server identifies the call, but only the tool describes the action.
	tool := name
	if qualified, ok := strings.CutPrefix(name, "mcp__"); ok {
		// The boundary must be unique, even for overlapping separators in "___".
		i := strings.Index(qualified, "__")
		if i <= 0 || i+2 == len(qualified) || i != strings.LastIndex(qualified, "__") {
			return pollCall{reset: true}
		}
		tool = qualified[i+2:]
	}
	// Exact full names override heuristics. A conflicting write must break the streak.
	switch {
	case pollToolListed("ARTEX_ANTIPOLL_MUTATE_TOOLS", name):
		return pollCall{reset: true}
	case pollToolListed("ARTEX_ANTIPOLL_WAIT_TOOLS", name):
		return pollCall{sleep: true}
	case pollToolListed("ARTEX_ANTIPOLL_READ_TOOLS", name):
		// Use the normal read signature below, regardless of name or input hints.
	case !autoClassify:
		return pollCall{reset: true}
	case extraSleepNameRe.MatchString(tool):
		return pollCall{sleep: true}
	case extraCallMutates(tool, paramsJSON):
		return pollCall{reset: true}
	}
	return pollCall{
		sig:         name + ":" + canonicalToolInput(paramsJSON),
		requireHash: pollExtraRequireResponseHash(),
	}
}

// A changed response can indicate progress, even for browser reads.
func pollExtraRequireResponseHash() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("ARTEX_ANTIPOLL_EXTRA_RESPONSE_HASH"))) {
	case "0", "false", "off", "no":
		return false
	default:
		return true
	}
}

// extraToolParticipates selects direct calls for automatic classification
// and name normalization in the failure guard. The mcp__ prefix
// is matched case-insensitively. ARTEX_ANTIPOLL_EXTRA_TOOLS is a comma-separated
// list of exact names or prefixes (a trailing *): browser_* covers
// browser_navigate. Unset means only ExecuteExtraTool inners and mcp__* names.
func extraToolParticipates(name string) bool {
	name = strings.TrimSpace(name)
	if strings.HasPrefix(strings.ToLower(name), "mcp__") {
		return true
	}
	for _, p := range strings.Split(os.Getenv("ARTEX_ANTIPOLL_EXTRA_TOOLS"), ",") {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if strings.HasSuffix(p, "*") {
			prefix := strings.TrimSuffix(p, "*")
			if prefix != "" && strings.HasPrefix(name, prefix) {
				return true
			}
			continue
		}
		if name == p {
			return true
		}
	}
	return false
}

// unwrapExecuteExtraTool returns the inner tool and its params JSON. ok is
// false when toolName is not the wrapper or the wrapper names no inner tool.
// Missing params become {} so an omitted object and an empty one share a
// fingerprint. The shape matches intercept.UnwrapExtraTool.
func unwrapExecuteExtraTool(toolName, inputJSON string) (inner, params string, ok bool) {
	if toolName != executeExtraToolName {
		return "", "", false
	}
	var in struct {
		ToolName string          `json:"tool_name"`
		Params   json.RawMessage `json:"params"`
	}
	if json.Unmarshal([]byte(inputJSON), &in) != nil {
		return "", "", false
	}
	inner = strings.TrimSpace(in.ToolName)
	if inner == "" || inner == executeExtraToolName {
		return "", "", false
	}
	params = strings.TrimSpace(string(in.Params))
	if params == "" || params == "null" {
		params = "{}"
	}
	return inner, params, true
}

func extraCallMutates(toolName, paramsJSON string) bool {
	if extraMutateNameRe.MatchString(toolName) {
		return true
	}
	var v any
	if json.Unmarshal([]byte(paramsJSON), &v) != nil {
		return false
	}
	return jsonHasMutatingSignal(v, 0)
}

func jsonHasMutatingSignal(v any, depth int) bool {
	if depth > 8 || v == nil {
		return false
	}
	switch t := v.(type) {
	case map[string]any:
		for k, child := range t {
			lk := strings.ToLower(strings.TrimSpace(k))
			switch lk {
			case "method", "http_method", "httpmethod", "verb", "request_method":
				if s, ok := child.(string); ok && extraMutatingMethods[strings.ToUpper(strings.TrimSpace(s))] {
					return true
				}
			case "action", "op", "operation":
				if s, ok := child.(string); ok && extraMutatingActions[strings.ToLower(strings.TrimSpace(s))] {
					return true
				}
			}
			if jsonHasMutatingSignal(child, depth+1) {
				return true
			}
		}
	case []any:
		for _, child := range t {
			if jsonHasMutatingSignal(child, depth+1) {
				return true
			}
		}
	}
	return false
}

// canonicalFailIdentity is the (tool, input) pair the failure loop counts.
// ExecuteExtraTool is reduced to the inner tool and its params, and an MCP or
// configured extra name is lower-cased, so formatting and the wrapper envelope
// do not hide a repeated failure. Bash, WebFetch, and other direct platform
// tools keep the names they have always had.
func canonicalFailIdentity(toolName, inputJSON string) (tool, input string) {
	name, input := strings.TrimSpace(toolName), inputJSON
	unwrapped := false
	if inner, params, ok := unwrapExecuteExtraTool(toolName, inputJSON); ok {
		name, input = strings.TrimSpace(inner), params
		unwrapped = true
	}
	if extraToolParticipates(name) || (unwrapped && !builtinPollTool(name) && !platformToolResetsPoll(name) && !intercept.DeferrableBuiltin(name)) {
		name = strings.ToLower(name)
	}
	return name, canonicalToolInput(input)
}

func (d *pollLoopDetector) onToolResult(toolUseID, output string, isError bool) bool {
	if d == nil {
		return false
	}
	call, ok := d.pending[toolUseID]
	delete(d.pending, toolUseID)
	if !ok || isError {
		return false
	}
	normOut := strings.TrimSpace(untrustedFenceRe.ReplaceAllString(output, ""))
	h := sha256.Sum256([]byte(normOut))
	respHash := hex.EncodeToString(h[:])
	same := call.sig == d.lastSig && (!call.requireHash || respHash == d.lastRespHash)
	if same {
		if d.sawSleep {
			d.repeats++
			d.sawSleep = false
			d.lastRespHash = respHash
			if d.repeats >= pollLoopRepeatThreshold() {
				return true
			}
		}
		return false
	}
	d.lastSig = call.sig
	d.lastRespHash = respHash
	d.repeats = 1
	d.sawSleep = false
	return false
}

func (d *pollLoopDetector) reset() {
	d.lastSig = ""
	d.lastRespHash = ""
	d.repeats = 0
	d.sawSleep = false
}
