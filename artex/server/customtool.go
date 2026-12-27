package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/egress"
	"github.com/Autumn-27/artex/guard"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/notify"
	"github.com/Autumn-27/artex/sandbox"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

// This file implements the custom tool executor (docs/custom-tool-design.md). tools rows
// with system=false are dispatched by kind: command (render the command → reuse the Bash
// low-level run), script (Python only; write a temp file, pass parameters via stdin JSON
// + env TOOL_*, use the configured interpreter), http (native request + optional proxy). Like traffic/orchestration tools they need no seeding (they already live in the tools table); they are injected via hostTools and filtered by binding.

// ---------- custom tool CRUD ----------

type customToolReq struct {
	Key         string          `json:"key"`
	Description string          `json:"description"`
	Schema      json.RawMessage `json:"schema"`
	Agents      []string        `json:"agents"`
	Enabled     bool            `json:"enabled"`
	Kind        string          `json:"kind"` // command | script | http
	Exec        json.RawMessage `json:"exec"`
	Deferred    bool            `json:"deferred"`
}

var reToolKey = reAgentKey // same rule as agent key: starts with a lowercase letter, lowercase letters/digits/underscores only

func (s *Server) pgCreateCustomTool(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req customToolReq
	if err := decode(w, r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	req.Key = strings.TrimSpace(req.Key)
	if !reToolKey.MatchString(req.Key) {
		writeErr(w, 400, "key must start with a lowercase letter and contain only lowercase letters/digits/underscores")
		return
	}
	if req.Kind != "command" && req.Kind != "script" && req.Kind != "http" && req.Kind != "shell" {
		writeErr(w, 400, "kind must be command / script / http / shell")
		return
	}
	if req.Kind == "http" && !hasSchemaProps(req.Schema) {
		writeErr(w, 400, "http tools must provide a parameter JSON Schema (cannot be left empty)")
		return
	}
	if err := db.ValidateToolSchemaRequired(req.Schema); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if exist, _ := pg.GetTool(req.Key); exist != nil {
		writeErr(w, 409, "this key already exists (built-in or custom tool)")
		return
	}
	var err error
	if req.Exec, err = unmaskToolExec("", nil, req.Kind, req.Exec); err != nil { // nothing stored: a placeholder is refused
		writeErr(w, 400, err.Error())
		return
	}
	if err := pg.CreateCustomTool(&db.Tool{
		Key: req.Key, Description: req.Description, Schema: req.Schema, Agents: req.Agents,
		Enabled: req.Enabled, Kind: req.Kind, Exec: req.Exec, Deferred: req.Deferred,
	}); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"key": req.Key})
}

func (s *Server) pgUpdateCustomTool(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	key := r.PathValue("key")
	existing, err := pg.GetTool(key)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if existing == nil || existing.System {
		writeErr(w, 400, "only custom tools can be edited")
		return
	}
	var req customToolReq
	if err := decode(w, r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if req.Kind != "command" && req.Kind != "script" && req.Kind != "http" && req.Kind != "shell" {
		writeErr(w, 400, "kind must be command / script / http / shell")
		return
	}
	if missingHTTPPropsOnUpdate(req.Kind, req.Schema) {
		writeErr(w, 400, "http tools must provide a parameter JSON Schema (cannot be left empty)")
		return
	}
	if req.Exec, err = unmaskToolExec(existing.Kind, existing.Exec, req.Kind, req.Exec); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if err := pg.UpdateCustomTool(&db.Tool{
		Key: key, Description: req.Description, Schema: req.Schema, Agents: req.Agents,
		Enabled: req.Enabled, Kind: req.Kind, Exec: req.Exec, Deferred: req.Deferred,
	}); err != nil {
		if errors.Is(err, db.ErrInvalidToolSchema) {
			writeErr(w, 400, err.Error())
			return
		}
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *Server) pgDeleteCustomTool(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	key := r.PathValue("key")
	if err := pg.DeleteCustomTool(key); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"deleted": key})
}

// testToolReq is a dry-run request from the editor: run the given (possibly unsaved)
// exec spec with sample params, without persisting the tool. Same executor path as a
// real tool call — it runs arbitrary command/script/http on the server, which the
// custom-tool feature already allows, so no new capability is granted.
type testToolReq struct {
	Key    string          `json:"key"`  // the saved tool being edited, if any: its stored values replace placeholders
	Kind   string          `json:"kind"` // command | script | http
	Exec   json.RawMessage `json:"exec"`
	Params map[string]any  `json:"params"`
}

// pgTestCustomTool executes an exec spec once and returns its raw output + error
// flag, so the editor can debug a tool before saving it. Per-kind timeouts still
// apply from the exec spec (with defaults); the outer ceiling is a hard backstop.
func (s *Server) pgTestCustomTool(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req testToolReq
	dec := json.NewDecoder(r.Body)
	dec.UseNumber()
	if err := dec.Decode(&req); err != nil {
		writeErr(w, 400, "invalid request body")
		return
	}
	var storedKind string
	var stored json.RawMessage
	if req.Key != "" {
		t, err := pg.GetTool(req.Key)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		if t != nil && !t.System {
			storedKind, stored = t.Kind, t.Exec
		}
	}
	var err error
	if req.Exec, err = unmaskToolExec(storedKind, stored, req.Kind, req.Exec); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	params := req.Params
	if params == nil {
		params = map[string]any{}
	}
	typed, _ := json.Marshal(params)
	s.noteTypedKeys(req.Exec, typed) // the log of tool calls shows this one
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Minute)
	defer cancel()
	tc := &actool.ToolContext{WorkingDir: s.m.dir} // run in the project dir, like a real call
	// The agent hook never sees this call: the rules that guard a worker's
	// command, script or request are evaluated here, on the text the endpoint is
	// about to run, and a matched deny or ask refuses it.
	if field, text := testToolRendered(req.Kind, req.Exec, params); field != "" {
		if msg, blocked := s.gateTestTool(ctx, req.Key, field, text); blocked {
			writeJSON(w, 200, map[string]any{"output": msg, "is_error": true})
			return
		}
	}
	var res actool.Result
	switch req.Kind {
	case "command":
		res, _ = s.runCommandTool(ctx, "test", req.Exec, params, tc)
	case "script":
		res, _ = s.runScriptTool(ctx, "test", req.Exec, params, tc)
	case "http":
		res, _ = s.runHTTPTool(ctx, "test", req.Exec, params, tc)
	case "shell":
		writeErr(w, 400, "shell-kind tools are bash environment declarations with no executable content")
		return
	default:
		writeErr(w, 400, "unknown tool kind: "+req.Kind)
		return
	}
	writeJSON(w, 200, map[string]any{"output": res.Flatten(), "is_error": res.IsError})
}

// testToolRendered returns the input field and the exact text the test endpoint
// will run for an exec spec: the rendered command, the script's code, or the
// rendered URL. The field matches the one the agent's tool input uses, so a
// rule written against a tool_input key reads the same text here.
func testToolRendered(kind string, execRaw json.RawMessage, params map[string]any) (field, text string) {
	switch kind {
	case "command":
		var spec commandExec
		_ = json.Unmarshal(execRaw, &spec)
		return "command", renderTemplate(spec.Command, params, shellQuote)
	case "script":
		var spec scriptExec
		_ = json.Unmarshal(execRaw, &spec)
		return "code", spec.Code
	case "http":
		var spec httpExec
		_ = json.Unmarshal(execRaw, &spec)
		return "url", renderTemplate(spec.URL, params, identity)
	}
	return "", ""
}

// gateTestTool evaluates the intercept rules on what the test endpoint is about
// to run, before it dispatches. The panel is an operator action, but the call
// runs the same command, script or request a worker would: a deny or ask rule
// that stops the worker must stop the test too, and the decision is written to
// the intercept audit. The test has no conversation or task, so an ask opens a
// background pending row (conv id 0), as a worker call does; without an
// approval the call is refused.
func (s *Server) gateTestTool(ctx context.Context, toolName, field, text string) (string, bool) {
	if s.m == nil || s.m.interceptor == nil {
		return "", false
	}
	if toolName == "" {
		toolName = "test"
	}
	input, _ := json.Marshal(map[string]string{field: text})
	ic := s.m.interceptor
	ctx = intercept.WithCall(ctx, toolName, input)
	// Built-in deny rules decide first, as on the agent path; the rest of the
	// rule set follows. An unreadable store answers deny, and the call refuses.
	dec, matched := ic.MatchBuiltin(toolName, input)
	if !matched {
		dec, matched = ic.Match(toolName, input)
	}
	if !matched {
		return "", false
	}
	switch dec.Action {
	case "deny":
		ic.Log(ctx, intercept.ConvIDFromContext(ctx), dec, toolName, input, "denied")
		return guard.BlockMessage(dec.Message), true
	case "ask":
		if !ic.HandleAsk(ctx, intercept.ConvIDFromContext(ctx), dec, toolName, input) {
			return guard.BlockMessage("manual approval not granted (user rejected or approval timed out)"), true
		}
	case "allow":
		// Record a rule-approved test call, as the agent path records a rule allow.
		ic.Log(ctx, intercept.ConvIDFromContext(ctx), dec, toolName, input, "allowed")
	}
	return "", false
}

// ---------- Python interpreter (detect + persist + override) ----------

const settingPythonInterp = "python_interpreter"

// detectPython finds a python interpreter absolute path (python3 preferred).
func detectPython() string {
	for _, c := range []string{"python3", "python"} {
		if p, err := exec.LookPath(c); err == nil {
			return p
		}
	}
	return ""
}

// pythonInterpreter resolves the interpreter: user-set > stored auto-detect > live
// detect. "" only when truly none found.
func (s *Server) pythonInterpreter() string {
	if v, ok, _ := s.m.pg.GetSetting(settingPythonInterp); ok && strings.TrimSpace(v) != "" {
		return strings.TrimSpace(v)
	}
	return detectPython()
}

// pyExecCommand is the command line of the py_exec interpreter: the Python of the
// custom tools, under the identity, environment and no_new_privs of the agent's Bash.
func (s *Server) pyExecCommand(ctx context.Context, args []string) (string, []string, error) {
	interp := s.pythonInterpreter()
	if interp == "" {
		return "", nil, errors.New("python3 was not found on this host; use Bash")
	}
	return execDropCommand(s.execPriv.forRun(ctx), interp, args)
}

// seedPythonInterpreter stores the auto-detected interpreter on startup if unset
// (never clobbers a user-set value).
func (s *Server) seedPythonInterpreter() {
	if v, ok, _ := s.m.pg.GetSetting(settingPythonInterp); ok && strings.TrimSpace(v) != "" {
		return
	}
	if p := detectPython(); p != "" {
		_ = s.m.pg.SetSetting(settingPythonInterp, p)
		slog.Info("[custom-tool] auto-detected python interpreter", "path", p)
	}
}

// ---------- exec spec ----------

type commandExec struct {
	Command   string `json:"command"`
	TimeoutMs int    `json:"timeout_ms"`
}
type scriptExec struct {
	Code      string `json:"code"`
	TimeoutMs int    `json:"timeout_ms"`
}
type httpExec struct {
	Method            string            `json:"method"`
	URL               string            `json:"url"`
	Headers           map[string]string `json:"headers"`
	Body              string            `json:"body"`
	TimeoutMs         int               `json:"timeout_ms"`
	Proxy             string            `json:"proxy"`
	UseRecordingProxy bool              `json:"use_recording_proxy"`
}

// toolExecFlags are the response-only *_set flags of maskToolExec; never stored.
var toolExecFlags = []string{"headers_set", "proxy_set", "body_set"}

// maskToolExec is what the API shows of a custom tool's exec: every header value,
// the proxy and the body become the placeholder, each with a *_set flag.
func maskToolExec(raw json.RawMessage) json.RawMessage {
	var e map[string]any
	if json.Unmarshal(raw, &e) != nil || e == nil {
		return raw
	}
	if h, ok := e["headers"].(map[string]any); ok {
		set := false
		for k, v := range h {
			if v != "" {
				h[k], set = notify.MaskedPrefix, true
			}
		}
		e["headers_set"] = set
	}
	for _, k := range []string{"proxy", "body"} {
		if s, ok := e[k].(string); ok {
			e[k], e[k+"_set"] = maskedSecret(s), s != ""
		}
	}
	if u, ok := e["url"].(string); ok {
		e["url"] = maskURLUserinfoPassword(u)
	}
	out, _ := json.Marshal(e)
	return out
}

// unmaskToolExec puts the stored value back for every header, proxy or body sent
// as the placeholder, so a client echoing the list response keeps the stored
// secret; an explicit value replaces it and "" clears it. A placeholder with
// nothing stored to keep (stored nil on create) is refused. As for the MCP env,
// a stored secret is only kept for the destination it was configured for: when
// the url (exact string) or the kind changes, a placeholder is refused.
func unmaskToolExec(storedKind string, stored json.RawMessage, kind string, in json.RawMessage) (json.RawMessage, error) {
	var e, old map[string]any
	if json.Unmarshal(in, &e) != nil || e == nil {
		return in, nil // not an object: stored or refused as before
	}
	_ = json.Unmarshal(stored, &old)
	changed, kept := false, false
	for _, k := range toolExecFlags {
		if _, ok := e[k]; ok {
			delete(e, k)
			changed = true
		}
	}
	oldHeaders, _ := old["headers"].(map[string]any)
	headers, _ := e["headers"].(map[string]any)
	for k, v := range headers {
		if s, ok := v.(string); !ok || !isMaskedSecret(s) {
			continue
		}
		prev, ok := oldHeaders[k]
		if !ok {
			return nil, fmt.Errorf("header %q: masked value but nothing stored to keep", k)
		}
		headers[k], changed, kept = prev, true, true
	}
	for _, k := range []string{"proxy", "body"} {
		if s, ok := e[k].(string); !ok || !isMaskedSecret(s) {
			continue
		}
		prev, _ := old[k].(string)
		if prev == "" {
			return nil, fmt.Errorf("%s: masked value but nothing stored to keep", k)
		}
		e[k], changed, kept = prev, true, true
	}
	oldURL, _ := old["url"].(string)
	newURL, _ := e["url"].(string)
	oldProxy, _ := old["proxy"].(string)
	newProxy, _ := e["proxy"].(string)
	oldRecording, _ := old["use_recording_proxy"].(bool)
	newRecording, _ := e["use_recording_proxy"].(bool)
	if kept {
		if oldURL != newURL || storedKind != kind || oldRecording != newRecording {
			return nil, fmt.Errorf("destination or recording proxy changed while a stored secret was kept: re-enter the masked header/proxy/body or clear it; stored secrets are not sent to a new destination")
		}
		// Clearing the configured proxy sends the request to the tool's fixed
		// destination, not to a third party. Switching to another proxy does not
		// have that guarantee.
		if newProxy != "" && newProxy != oldProxy {
			return nil, fmt.Errorf("proxy changed while a stored secret was kept: re-enter the masked header/body or clear it; stored secrets are not sent to a new proxy")
		}
	}
	if kind == "http" {
		if err := validateHTTPToolExec(e); err != nil {
			return nil, err
		}
	}
	if !changed {
		return in, nil
	}
	return json.Marshal(e)
}

func timeoutOr(ms, def int) time.Duration {
	if ms <= 0 {
		return time.Duration(def) * time.Millisecond
	}
	return time.Duration(ms) * time.Millisecond
}

// ---------- common tool construction ----------

// customTool wraps a built custom tool with the eligibility loaded from its DB
// row so ToolResolve's catalog-failure fallback can enforce enabled, binding,
// and sandbox rules before applying the OperatorTool retention marker.
type customTool struct {
	actool.CoreTool
	enabled  bool
	agents   []string
	kind     string
	deferred bool
}

// AcceptsRawInput forwards the wrapped tool's opt-out of the harness schema check.
func (c *customTool) AcceptsRawInput() bool {
	r, ok := c.CoreTool.(interface{ AcceptsRawInput() bool })
	return ok && r.AcceptsRawInput()
}

func (c *customTool) eligible(agentKey string, noSandbox bool) bool {
	if !c.enabled || !contains(c.agents, agentKey) {
		return false
	}
	if noSandbox && (c.kind == "command" || c.kind == "script" || c.kind == "http") {
		return false
	}
	return true
}

// customTools builds CoreTools for every user-defined (system=false) tool row.
// shell-kind tools are environment hints only — they surface in the Bash tool
// description via ToolResolve and do NOT create callable tool entries here.
func (s *Server) customTools() ([]actool.CoreTool, error) {
	rows, err := s.m.pg.ListCustomTools()
	if err != nil {
		return nil, err
	}
	out := make([]actool.CoreTool, 0, len(rows))
	for _, t := range rows {
		if t.Kind == "shell" {
			continue // shell hints are handled by ToolResolve → Bash description
		}
		out = append(out, s.buildCustomTool(t))
	}
	return out, nil
}

// buildCustomTool turns one custom-tool row into a CoreTool. Empty schema → a thin
// {args:string} (thin-wrapper tool), so command/http templates can use {args}.
func (s *Server) buildCustomTool(t *db.Tool) actool.CoreTool {
	schema := ensureSchema(t.Schema)
	key, kind, execRaw := t.Key, t.Kind, t.Exec
	run := func(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
		var params map[string]any
		if len(in) > 0 {
			dec := json.NewDecoder(bytes.NewReader(in))
			dec.UseNumber()
			_ = dec.Decode(&params)
		}
		if params == nil {
			params = map[string]any{}
		}
		switch kind {
		case "command":
			return s.runCommandTool(ctx, key, execRaw, params, tc)
		case "script":
			return s.runScriptTool(ctx, key, execRaw, params, tc)
		case "http":
			return s.runHTTPTool(ctx, key, execRaw, params, tc)
		default:
			return actool.Errorf("unknown custom tool kind: " + kind), nil
		}
	}
	built := actool.Build(actool.Spec{
		Name: key, Description: t.Description, Schema: schema,
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: run,
	})
	return &customTool{
		CoreTool: built,
		enabled:  t.Enabled,
		agents:   slices.Clone(t.Agents),
		kind:     t.Kind,
		deferred: t.Deferred,
	}
}

// A replacement HTTP schema must have properties. Leave malformed documents
// (e.g. a legacy []) to UpdateCustomTool, which can only restrict access when
// the stored schema matches. This applies to both UI and agent updates.
func missingHTTPPropsOnUpdate(kind string, raw json.RawMessage) bool {
	return kind == "http" && !hasSchemaProps(raw) && db.ValidateToolSchemaRequired(raw) == nil
}

// hasSchemaProps reports whether raw is a JSON-Schema object with ≥1 property.
// http tools require an explicit schema (the auto {args} shell can't name the
// {param} placeholders in URL/headers/body), so an empty schema is rejected.
func hasSchemaProps(raw json.RawMessage) bool {
	var m, props map[string]json.RawMessage
	return json.Unmarshal(raw, &m) == nil && json.Unmarshal(m["properties"], &props) == nil && len(props) > 0
}

// ensureSchema returns the tool's schema, or a thin {args:string} when none given.
func ensureSchema(raw json.RawMessage) map[string]any {
	var m map[string]any
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &m)
	}
	props, _ := m["properties"].(map[string]any)
	if len(props) > 0 {
		return m
	}
	return map[string]any{
		"type": "object",
		"properties": map[string]any{
			"args": map[string]any{"type": "string", "description": "command/parameters (free text)"},
		},
	}
}

// ---------- command: render the command → reuse the Bash low-level run ----------

func (s *Server) runCommandTool(ctx context.Context, key string, execRaw json.RawMessage, params map[string]any, tc *actool.ToolContext) (actool.Result, error) {
	var spec commandExec
	_ = json.Unmarshal(execRaw, &spec)
	if strings.TrimSpace(spec.Command) == "" {
		return actool.Errorf("command is empty"), nil
	}
	cmd := renderTemplate(spec.Command, params, shellQuote)
	// The hook saw the parameters, not the command they render: the target gate
	// reads the rendered command here, also without the quoting of the parameters.
	if res := intercept.GateRenderedCommand(ctx, key, cmd, renderTemplate(spec.Command, params, identity)); res.Code != "" {
		return actool.Errorf(guard.TargetBlockMessage(res)), nil
	}
	if err := intercept.CheckStatefulTool(ctx, key, nil, cmd, ""); err != nil {
		return actool.Errorf(err.Error()), nil
	}
	// Reuse the low-level run Bash also uses (via the Bash CoreTool.Call): it
	// automatically inherits the safety floor/timeout/proxy env/output overflow. The tool is a peer of Bash sharing that low level, not routed through the Bash tool for the model to call.
	bashIn := commandToolBashInput(cmd, spec.TimeoutMs)
	// Keep the actor's mutation lease fresh: the command can outlast its TTL. It
	// starts before the timeout below, so it also covers the cleanup after it.
	defer intercept.StartStatefulHeartbeat(ctx)()
	if spec.TimeoutMs > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, timeoutOr(spec.TimeoutMs, 120000))
		defer cancel()
	}
	var res actool.Result
	var err error
	if agent.SandboxRequired() {
		workDir := ""
		var env []string
		if tc != nil {
			workDir = tc.WorkingDir
			env = tc.Env
		}
		sresp, serr := agent.ExecInSandbox(ctx, []string{"bash", "-c", cmd}, workDir, spec.TimeoutMs, env)
		if serr != nil {
			res = actool.Errorf(fmt.Sprintf("sandbox command tool failed (ARTEX_SANDBOX=required, no local fallback): %v", serr))
		} else {
			out := agent.FormatSandboxOutput(sresp.Stdout, sresp.Stderr)
			if sresp.ExitCode != 0 || sresp.TimedOut {
				res = actool.Errorf(fmt.Sprintf("%s\n\n[exit code %d]", actool.Capture(tc, out), sresp.ExitCode))
			} else {
				res = actool.Text(actool.Capture(tc, out))
			}
		}
	} else {
		res, err = keepsHosts(actool.NewBash()).Call(ctx, bashIn, tc) // AutoAR: keepsHosts
	}
	if err == nil && !res.IsError {
		intercept.RecordStatefulReadOnly(ctx, key, nil, cmd, "")
	}
	return res, err
}

// commandToolBashInput is the Bash input a command tool runs on the host. Bash
// applies its own 120s default when timeout_ms is absent, which would cut a
// longer tool timeout short.
func commandToolBashInput(cmd string, timeoutMs int) json.RawMessage {
	args := map[string]any{"command": cmd}
	if timeoutMs > 0 {
		args["timeout_ms"] = timeoutMs
	}
	in, _ := json.Marshal(args)
	return in
}

// ---------- script (Python only): temp file + stdin JSON + env ----------

func (s *Server) runScriptTool(ctx context.Context, key string, execRaw json.RawMessage, params map[string]any, tc *actool.ToolContext) (actool.Result, error) {
	var spec scriptExec
	_ = json.Unmarshal(execRaw, &spec)
	if strings.TrimSpace(spec.Code) == "" {
		return actool.Errorf("script code is empty"), nil
	}
	// The script's code can name a target (a URL or an IP literal in it); the hook
	// read only the call's parameters. The target gate reads the script here, as
	// the command tool's rendered command is read, and refuses a target the task
	// has not approved before any of the script runs.
	if res := intercept.GateRenderedCommand(ctx, key, spec.Code); res.Code != "" {
		return actool.Errorf(guard.TargetBlockMessage(res)), nil
	}
	interp := s.pythonInterpreter()
	if interp == "" {
		return actool.Errorf("no python interpreter configured or detected (set it in system settings)"), nil
	}
	workDir := s.m.dir
	var sessionEnv []string
	if tc != nil {
		if tc.WorkingDir != "" {
			workDir = tc.WorkingDir
		}
		sessionEnv = tc.Env
	}
	rawParams, _ := json.Marshal(params)
	if err := intercept.CheckStatefulTool(ctx, key, rawParams, spec.Code, ""); err != nil {
		return actool.Errorf(err.Error()), nil
	}
	var body string
	var err error
	if agent.SandboxRequired() {
		// Stage script code and params JSON as temporary workspace files (via os.OpenRoot
		// to block symlink escape) so large scripts/params never hit argv E2BIG.
		sresp, serr := execScriptInSandbox(ctx, key, spec.Code, rawParams, workDir, spec.TimeoutMs, sessionEnv)
		if serr != nil {
			err = fmt.Errorf("sandbox script tool failed (ARTEX_SANDBOX=required, no local fallback): %w", serr)
		} else {
			body = formatSandboxScriptOutput(sresp)
			if sresp.ExitCode != 0 || sresp.TimedOut {
				err = fmt.Errorf("[exit code %d]", sresp.ExitCode)
			}
		}
	} else {
		body, err = execPython(ctx, interp, key, spec.Code, params, workDir, sessionEnv, timeoutOr(spec.TimeoutMs, 120000), s.execPriv.forRun(ctx))
	}
	if err != nil {
		msg := err.Error()
		if strings.TrimSpace(body) != "" {
			msg = actool.Capture(tc, body) + "\n" + msg
		}
		return actool.Errorf(msg), nil
	}
	intercept.RecordStatefulReadOnly(ctx, key, rawParams, spec.Code, "")
	return actool.Text(actool.Capture(tc, body)), nil
}

// formatSandboxScriptOutput is a sandboxed script tool's output before the
// caller's single actool.Capture: the worker's own policy diagnostics first (a
// script that prints a lot must not hide the warning), then the script's output.
// Capturing here too would spill the same output twice.
func formatSandboxScriptOutput(resp sandbox.ExecResponse) string {
	return agent.FormatSandboxOutput(resp.Stdout, resp.Stderr)
}

// execPython writes the code to a temp .py under workDir/.tools, runs it via interp
// with the params JSON on stdin + scalar params mirrored to TOOL_<NAME> env, and
// returns combined stdout+stderr. A script that times out or exits non-zero returns
// an error next to the output it printed. Standalone + testable.
// When agent processes run as the executor, the script goes to priv.ScriptDir
// instead: the executor can write workDir, so it could make workDir/.tools a
// symlink and have the server, which is root, create and chown a file through it.
func execPython(ctx context.Context, interp, key, code string, params map[string]any, workDir string, sessionEnv []string, timeout time.Duration, priv ExecPrivilege) (string, error) {
	toolsDir := filepath.Join(workDir, ".tools")
	if priv.Enabled {
		if priv.ScriptDir == "" {
			return "", errors.New("the executor script directory is not prepared")
		}
		toolsDir = priv.ScriptDir
	} else if err := os.MkdirAll(toolsDir, 0o755); err != nil {
		return "", err
	}
	f, err := os.CreateTemp(toolsDir, key+"-*.py")
	if err != nil {
		return "", err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if _, err := f.WriteString(code); err != nil {
		f.Close()
		return "", err
	}
	f.Close()
	if err := prepareExecScript(priv, tmp); err != nil {
		return "", err
	}

	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	argv := []string{interp, "-P", tmp}
	if priv.FileGID != 0 { // the umask of the other processes of a hunt (runowner.go)
		argv = append([]string{"/bin/sh", "-c", `umask 007; exec "$0" "$@"`}, argv...)
	}
	c := exec.CommandContext(runCtx, argv[0], argv[1:]...)
	c.Dir = workDir
	// The allowlist as the executor (execenv_unix.go), then the session proxy env.
	c.Env = append(agentProcessEnv(priv), sessionEnv...)
	for k, v := range params { // scalar params mirrored as TOOL_<NAME>
		if sv, ok := scalarStr(v); ok {
			c.Env = append(c.Env, "TOOL_"+strings.ToUpper(k)+"="+sv)
		}
	}
	applyExecCredential(c, priv) // after c.Env: it sets the executor's HOME there
	pj, _ := json.Marshal(params)
	c.Stdin = bytes.NewReader(pj) // parameter JSON goes via stdin
	out, err := c.CombinedOutput()
	if err != nil {
		if runCtx.Err() == context.DeadlineExceeded {
			err = errors.New("... [terminated on timeout] ...")
		} else {
			err = fmt.Errorf("[exit: %w]", err)
		}
	}
	return string(out), err
}

// ---------- http: native request + proxy ----------

// httpToolTransportHook is an optional test hook invoked in runHTTPTool right
// after the call's transport is built, allowing deterministic tests of an
// operator state change during the call (always nil in production).
var httpToolTransportHook func()

func (s *Server) runHTTPTool(ctx context.Context, key string, execRaw json.RawMessage, params map[string]any, tc *actool.ToolContext) (actool.Result, error) {
	var spec httpExec
	_ = json.Unmarshal(execRaw, &spec)
	method := strings.ToUpper(strings.TrimSpace(spec.Method))
	if method == "" {
		method = "GET"
	}
	rawURL := renderTemplate(spec.URL, params, identity)
	if strings.TrimSpace(rawURL) == "" {
		return actool.Errorf("http url is empty"), nil
	}
	// A tool with stored headers or body may only send them to the origin it was
	// configured for: the scheme, host and port of the url template cannot be
	// parameters, and the rendered url must stay on that origin.
	secretOrigin, originErr := httpToolSecretOrigin(spec, rawURL)
	if originErr != nil {
		return actool.Errorf(originErr.Error()), nil
	}
	// The proxy of the call is chosen once, from the operator's capture and
	// global proxy state as it is now. The scope check and the gate of the
	// tool's own proxy, the transport and its dialer all use this one choice:
	// a change of that state during the call cannot leave the transport on
	// the tool's own proxy with a check or a pinned dialer that was skipped
	// because another read saw the recording or global proxy.
	toolProxy := s.chooseHTTPToolProxy(spec)
	// ARTEX_SANDBOX=required: the request leaves from the panel process, not from
	// the task's worker container and its egress proxy. The task's egress policy,
	// the one WebFetch enforces, applies here to the URL, to every redirect hop
	// and to every connection (see sandboxHTTPTransport); a refusal is final,
	// there is no direct fallback.
	var sbPolicy *sandbox.EgressPolicy
	var policyFn func(context.Context) *sandbox.EgressPolicy
	if agent.EgressEnforced() {
		policyFn = func(callCtx context.Context) *sandbox.EgressPolicy {
			if _, ok := agent.SandboxRunInfoFromContext(callCtx); ok {
				return agent.SandboxEgressPolicy(callCtx)
			}
			return agent.SandboxEgressPolicy(ctx)
		}
		sbPolicy = policyFn(ctx)
		if err := sbPolicy.CheckURL(ctx, rawURL); err != nil {
			return actool.Errorf("sandbox http tool blocked: " + err.Error()), nil
		}
		// With the gate on, the tool's own proxy is a target too (below). It
		// must be in the egress scope first, so a proxy the sandbox would refuse
		// at the dial opens no approval request. CheckURL reads the host and
		// accepts web schemes only, so a socks5 proxy is checked as http.
		if proxy := toolProxy.own; proxy != "" && intercept.GateOn(ctx) {
			if u, err := url.Parse(gateProxyURL(proxy)); err == nil && u.Host != "" {
				if err := sbPolicy.CheckURL(ctx, "http://"+u.Host+"/"); err != nil {
					return actool.Errorf("sandbox http tool blocked: tool proxy: " + err.Error()), nil
				}
			}
		}
	}
	// The hook saw the parameters, not the URL they render (nor a URL written in
	// the template): the target gate reads the rendered URL here, before the
	// tool's own timeout starts, so a wait for an approval does not consume it.
	if res := intercept.GateRenderedURL(ctx, key, rawURL); res.Code != "" {
		return actool.Errorf(guard.TargetBlockMessage(res)), nil
	}
	// The tool's own proxy is a connection the panel opens too: with the gate
	// on it is a target, as a proxy named on a Bash command line is, and the
	// dial is checked again (httpToolTransport, or sandboxHTTPTransport in
	// required mode). Gate off, it is not checked, like the tool URL itself,
	// which may name a loopback or private address in that mode. In required
	// mode too: the sandbox scope says where the panel may connect, not which
	// targets the operator approved.
	if proxy := toolProxy.own; proxy != "" {
		// The proxy is a direct hop: ARTEX dials it itself, so its pin binds
		// the addresses the approval resolved, not the name alone.
		if res := intercept.GateRenderedURL(intercept.WithDirectHop(ctx), key, gateProxyURL(proxy)); res.Code != "" {
			return actool.Errorf(guard.TargetBlockMessage(res)), nil
		}
	}
	if err := intercept.CheckStatefulTool(ctx, key, nil, rawURL, method); err != nil {
		return actool.Errorf(err.Error()), nil
	}
	var bodyReader io.Reader
	if spec.Body != "" {
		bodyReader = strings.NewReader(renderTemplate(spec.Body, params, identity))
	}
	runCtx, cancel := context.WithTimeout(ctx, timeoutOr(spec.TimeoutMs, 30000))
	defer cancel()
	req, err := http.NewRequestWithContext(runCtx, method, rawURL, bodyReader)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	for k, v := range spec.Headers {
		req.Header.Set(k, renderTemplate(v, params, identity))
	}
	client := &http.Client{Timeout: timeoutOr(spec.TimeoutMs, 30000)}
	// Every redirect hop goes through the target gate, as the rendered URL did.
	client.CheckRedirect = intercept.RedirectCheck(key)
	if intercept.ApplyAssessmentUserAgent(req) {
		client.CheckRedirect = assessmentRedirectCheck(client.CheckRedirect)
	}
	if err := intercept.IdentifyRequest(req); err != nil {
		return actool.Errorf(err.Error()), nil
	}
	if sbPolicy != nil {
		client.CheckRedirect = sandboxRedirectCheck(policyFn, client.CheckRedirect)
	}
	if secretOrigin != "" {
		client.CheckRedirect = secretOriginRedirectCheck(secretOrigin, client.CheckRedirect)
	}
	// The current egress governor paces every request and redirect hop per host
	// under the noise profile (off by default: the base transport itself). It is
	// resolved per request, so a changed profile applies to the next call.
	var base http.RoundTripper = http.DefaultTransport
	if toolProxy.own == "" && toolProxy.caFile != "" && !agent.SandboxRequired() {
		if ri := agent.RunInfoFrom(ctx); ri.TaskID > 0 {
			toolProxy.url = agent.RecordingProxyTaskURLFor(toolProxy.url, strconv.FormatInt(ri.TaskID, 10), false)
		}
	}
	tr, recorder := s.httpToolTransport(ctx, key, toolProxy)
	if httpToolTransportHook != nil {
		httpToolTransportHook()
	}
	if sbPolicy != nil {
		// The gate is not read here: in a call with a target scope the tool's
		// own proxy is always dialled through the pinned dialer, which reads the
		// gate at the dial and, with the gate off there, dials the address the
		// sandbox allowed. A gate switched off now and back on before the
		// connection cannot leave the proxy dialled without it.
		var proxyDial func(ctx context.Context, network, addr, at string) (net.Conn, error)
		if _, scoped := intercept.TargetScopeFromContext(ctx); scoped && toolProxy.own != "" {
			proxyDial = intercept.PinnedDialerDirectAt(key)
		}
		// Through the recording proxy (use_recording_proxy with capture on)
		// the transport dials the proxy, not the target: that hop is opened
		// without the egress check. The tool's own proxy stays a checked hop.
		hop := ""
		if toolProxy.own == "" {
			hop = agent.SandboxProxyHop(toolProxy.url)
		}
		tr = sandboxHTTPTransportVia(tr, policyFn, hop, proxyDial)
	}
	if tr != nil {
		base = tr
		if emit := intercept.TaskActivityEmitter(ctx); recorder && emit != nil {
			observer := &nativeHTTPObserver{base: tr, origin: req.URL}
			base = observer
			defer func() {
				for _, receipt := range observer.receipts {
					emit(db.Activity{Kind: "native_http_response_id", Tool: key, Metadata: encodeJSON(receipt)})
				}
			}()
		}
	}
	client.Transport = egress.Current().Transport(key, base)
	resp, err := client.Do(req)
	if err != nil {
		return actool.Errorf("request failed: " + err.Error()), nil
	}
	defer resp.Body.Close()
	intercept.RecordStatefulReadOnly(ctx, key, nil, rawURL, method)
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	out := map[string]any{"status": resp.StatusCode, "body": string(respBody)}
	b, _ := json.Marshal(out)
	return actool.Text(actool.Capture(tc, string(b))), nil
}

// httpToolHasSecrets reports whether an HTTP tool carries stored values the API
// masks: any non-empty header value or body, or a credential in the url's
// userinfo. A password written as https://user:pass@host is a stored secret
// too, and a tool saved before the save-time refusal below still carries one.
func httpToolHasSecrets(spec httpExec) bool {
	for _, v := range spec.Headers {
		if strings.TrimSpace(v) != "" {
			return true
		}
	}
	if strings.TrimSpace(spec.Body) != "" {
		return true
	}
	return urlCarriesUserinfo(spec.URL)
}

// urlCarriesUserinfo reports whether the authority of a tool url names a user,
// which is where a credential would sit: https://user:pass@host/. The authority
// is read as text because a url template may carry a {param} in the host, which
// url.Parse refuses, and such a template is allowed for a tool without stored
// secrets.
func urlCarriesUserinfo(raw string) bool {
	_, rest, ok := urlAuthoritySplit(strings.TrimSpace(raw))
	if !ok {
		return false
	}
	authority := rest
	if end := strings.IndexAny(rest, "/?#"); end >= 0 {
		authority = rest[:end]
	}
	return strings.Contains(authority, "@")
}

// isURLScheme reports whether s is a url scheme: a letter followed by letters,
// digits, '+', '-' or '.'. A "://" that sits inside a path, query or fragment
// ("{base}/v1?next=https://...") belongs to that text, not to a scheme.
func isURLScheme(s string) bool {
	// A template may stand in for the scheme itself: "{scheme}://svc:pw@host" is a
	// url with an authority, and the credential in it has to be seen.
	if len(s) > 1 && s[0] == '{' && s[len(s)-1] == '}' {
		return true
	}
	if s == "" || !((s[0] >= 'a' && s[0] <= 'z') || (s[0] >= 'A' && s[0] <= 'Z')) {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			c == '+' || c == '-' || c == '.' {
			continue
		}
		return false
	}
	return true
}

// urlAuthoritySplit splits a url into the text before its authority and the
// authority with everything after it. A network-path reference ("//host/path")
// has no scheme and still carries an authority, which url.Parse also recognized.
func urlAuthoritySplit(s string) (head, rest string, ok bool) {
	// The leading "//" is checked first: a network-path url can carry a "://" of
	// its own inside its query ("//svc:pw@host/v1?next=https://other"), and
	// finding that one first would put the authority in the wrong place.
	if strings.HasPrefix(s, "//") {
		return "//", s[2:], true
	}
	if i := strings.Index(s, "://"); i >= 0 && isURLScheme(s[:i]) {
		return s[:i+3], s[i+3:], true
	}
	return "", "", false
}

// maskURLUserinfoPassword replaces the password of a tool url's userinfo, so a
// row stored before the save-time refusal does not show it in the console. The
// user name stays: it names the account the tool used.
//
// The authority is read as text, not through url.Parse: a legacy row may carry a
// host template ("https://svc:pw@{host}/v1"), which does not parse, and a parsed
// url would also re-encode a path parameter ("/v1/{id}" becomes "/v1/%7Bid%7D")
// in the value the editor hands back to the operator. Only the password changes.
func maskURLUserinfoPassword(raw string) string {
	s := strings.TrimSpace(raw)
	head, rest, ok := urlAuthoritySplit(s)
	if !ok {
		return raw
	}
	authority, tail := rest, ""
	if end := strings.IndexAny(rest, "/?#"); end >= 0 {
		authority, tail = rest[:end], rest[end:]
	}
	at := strings.LastIndex(authority, "@")
	if at < 0 {
		return raw
	}
	userinfo := authority[:at]
	colon := strings.Index(userinfo, ":")
	if colon < 0 {
		return raw // a user name without a password
	}
	return head + userinfo[:colon] + ":" + maskedSecret("url") + "@" + authority[at+1:] + tail
}

// validateHTTPToolExec refuses a secret-bearing HTTP tool whose url authority is
// parameterized. The stored headers and body would otherwise follow the rendered
// host to any third party.
func validateHTTPToolExec(e map[string]any) error {
	raw, err := json.Marshal(e)
	if err != nil {
		return nil
	}
	var spec httpExec
	if json.Unmarshal(raw, &spec) != nil {
		return errors.New("invalid HTTP tool exec")
	}
	// A credential in the url is shown in clear, follows a parameterized host
	// to any third party, and makes https://api.example.com@evil.example look
	// like the host it is not. A header value is masked and pinned to a fixed
	// origin, so that is where a credential belongs.
	if urlCarriesUserinfo(spec.URL) {
		return errors.New("a custom HTTP tool cannot carry a credential in its url: put it in a header, which the API masks and pins to the tool's origin")
	}
	if !httpToolHasSecrets(spec) {
		return nil
	}
	if _, ok := fixedHTTPOrigin(spec.URL); !ok {
		return errors.New("an HTTP tool with stored headers or body needs a fixed origin: the url scheme, host and port cannot contain parameters")
	}
	return nil
}

// httpToolSecretOrigin returns the origin a secret-bearing HTTP tool must stay
// on, or "" when the tool carries no stored header or body.
func httpToolSecretOrigin(spec httpExec, rawURL string) (string, error) {
	if !httpToolHasSecrets(spec) {
		return "", nil
	}
	fixed, ok := fixedHTTPOrigin(spec.URL)
	if !ok {
		return "", errors.New("this HTTP tool sends stored headers or body, so its url must have a fixed scheme, host and port (no parameters)")
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return "", errors.New("http url is invalid")
	}
	rendered, err := canonicalOrigin(u)
	if err != nil || rendered != fixed {
		return "", fmt.Errorf("this HTTP tool sends stored headers or body, so the rendered url must stay on %s", fixed)
	}
	return fixed, nil
}

// fixedHTTPOrigin returns the canonical origin of a url template whose scheme,
// host and port are literal. ok is false when a parameter or an invalid url
// makes the destination dynamic.
func fixedHTTPOrigin(template string) (string, bool) {
	u, err := url.Parse(strings.TrimSpace(template))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "", false
	}
	if strings.ContainsAny(u.Scheme, "{}") || strings.ContainsAny(u.Host, "{}") ||
		(u.User != nil && strings.ContainsAny(u.User.String(), "{}")) {
		return "", false
	}
	origin, err := canonicalOrigin(u)
	if err != nil {
		return "", false
	}
	return origin, true
}

// canonicalOrigin normalizes scheme, host case and default port, so a redirect
// is same-origin only when it keeps all three.
func canonicalOrigin(u *url.URL) (string, error) {
	scheme := strings.ToLower(strings.TrimSpace(u.Scheme))
	if scheme != "http" && scheme != "https" {
		return "", fmt.Errorf("scheme %q is not http or https", u.Scheme)
	}
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if host == "" {
		return "", errors.New("url has no host")
	}
	port := u.Port()
	if (scheme == "http" && port == "80") || (scheme == "https" && port == "443") {
		port = ""
	}
	if port != "" {
		return scheme + "://" + net.JoinHostPort(host, port), nil
	}
	if strings.Contains(host, ":") {
		return scheme + "://[" + host + "]", nil
	}
	return scheme + "://" + host, nil
}

// secretOriginRedirectCheck refuses a redirect hop that leaves the origin the
// tool's stored headers and body were configured for.
func secretOriginRedirectCheck(origin string, check func(*http.Request, []*http.Request) error) func(*http.Request, []*http.Request) error {
	return func(req *http.Request, via []*http.Request) error {
		next, err := canonicalOrigin(req.URL)
		if err != nil || next != origin {
			return errors.New("redirect to a different origin refused: this HTTP tool sends stored headers or body")
		}
		return check(req, via)
	}
}

// assessmentRedirectCheck sheds the generated identifier on the first redirect
// to another origin. net/http copies headers from the initial request for each
// hop, so check the previous hop to keep the identifier off after that point.
func assessmentRedirectCheck(check func(*http.Request, []*http.Request) error) func(*http.Request, []*http.Request) error {
	return func(req *http.Request, via []*http.Request) error {
		previous := via[len(via)-1]
		if previous.Header.Get("User-Agent") == "" || !config.SameAssessmentOrigin(previous.URL, req.URL) {
			req.Header.Del("User-Agent")
		}
		return check(req, via)
	}
}

// sandboxRedirectCheck refuses a redirect hop to a URL the task's egress policy
// does not allow, before check runs: the call fails instead of following it.
// The policy is resolved on every hop, so an approval or a revocation that lands
// while the call is in flight applies to the redirect it governs.
func sandboxRedirectCheck(policy func(context.Context) *sandbox.EgressPolicy, check func(*http.Request, []*http.Request) error) func(*http.Request, []*http.Request) error {
	return func(req *http.Request, via []*http.Request) error {
		pol := policy(req.Context())
		if pol == nil {
			return errors.New("sandbox http tool blocked redirect: missing task egress policy")
		}
		if err := pol.CheckURL(req.Context(), req.URL.String()); err != nil {
			return fmt.Errorf("sandbox http tool blocked redirect: %w", err)
		}
		return check(req, via)
	}
}

// sandboxHTTPTransport makes every connection of an http tool call go through
// the WebFetch sandbox dialer, which checks the host against the policy and
// dials only the IP it resolved and allowed. tr is httpToolTransport's result:
// with a proxy, the proxy is the connection checked; a direct call drops the
// environment proxy so the dialer sees the target, and keeps the pinned dialer
// of a gated scope underneath. Keep-alive is off on every one of them, proxy or
// not: no connection outlives the call it was checked for. The policy is
// resolved on every dial, like the redirect check, so a scope change while the
// call is in flight is enforced on the next connection.
//
// proxyDial is set for the tool's own proxy in a call with a target scope,
// whatever the gate state when the transport is built
// (intercept.PinnedDialerDirectAt): it opens each connection in place of tr's
// dialer, given the proxy name and the address the sandbox dialer allowed. It
// reads the gate at the dial: gate off, it dials that address; gate on, the
// gate decides on the name as outside required mode. Under a pin, a grant or a
// stored exemption the proxy is dialled at that address only when it is one
// the decision compared, so a name that answers another in-scope address after
// the approval is not dialled. A derived exemption does not compare: it dials
// the address the sandbox dialer allowed.
func sandboxHTTPTransport(tr *http.Transport, policy func(context.Context) *sandbox.EgressPolicy, proxyDial func(ctx context.Context, network, addr, at string) (net.Conn, error)) *http.Transport {
	return sandboxHTTPTransportVia(tr, policy, "", proxyDial)
}

// sandboxHTTPTransportVia is sandboxHTTPTransport for a transport whose proxy
// is the recording proxy at hop (agent.SandboxProxyHop): the connection to
// exactly hop is not checked against the policy, every other one is.
func sandboxHTTPTransportVia(tr *http.Transport, policy func(context.Context) *sandbox.EgressPolicy, hop string, proxyDial func(ctx context.Context, network, addr, at string) (net.Conn, error)) *http.Transport {
	if tr == nil {
		base, ok := http.DefaultTransport.(*http.Transport)
		if !ok {
			base = &http.Transport{}
		}
		tr = base.Clone()
		tr.Proxy = nil
	}
	tr.DisableKeepAlives = true
	baseDial := tr.DialContext
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		pol := policy(ctx)
		if pol == nil {
			return nil, errors.New("sandbox http tool blocked: missing task egress policy")
		}
		dial := baseDial
		if proxyDial != nil {
			dial = func(ctx context.Context, network, at string) (net.Conn, error) {
				return proxyDial(ctx, network, addr, at)
			}
		}
		return agent.SandboxScopeDialContextVia("http tool", pol, hop, dial)(ctx, network, addr)
	}
	return tr
}

// httpToolTransport is the transport of one http tool call, or nil
// (http.DefaultTransport). A call through a proxy keeps httpProxyTransport: it
// dials the proxy, which makes the connection to the target. A direct call in
// a gated scope connects through the pinned dialer, to addresses a pin covers;
// so does the tool's own proxy outside required mode. In required mode the
// proxy was gated in runHTTPTool and the sandbox dialer connects only to the
// in-scope address it resolved, and with the gate on only through the gate's
// pinned dialer (sandboxHTTPTransport). proxy is the call's choice from
// chooseHTTPToolProxy, the one runHTTPTool checked.
func (s *Server) httpToolTransport(ctx context.Context, key string, proxy httpToolProxy) (*http.Transport, bool) {
	if tr, recorder := s.httpProxyTransport(proxy); tr != nil {
		if intercept.GateOn(ctx) && !agent.EgressEnforced() && proxy.own != "" {
			// The proxy hop is direct: the dial resolves and pins its addresses,
			// so a proxy name that later answers another address is refused.
			tr.DialContext = intercept.PinnedDialerDirect(key)
			tr.DisableKeepAlives = true
		}
		return tr, recorder
	}
	if !intercept.GateOn(ctx) {
		return nil, false
	}
	base, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		base = &http.Transport{}
	}
	tr := base.Clone()
	// An environment proxy would be dialled instead of the target.
	tr.Proxy = nil
	tr.DialContext = intercept.PinnedDialer(key, true)
	// One request per call: no idle connection outlives the call.
	tr.DisableKeepAlives = true
	return tr, false
}

// httpToolProxy is the proxy one http tool call goes through, read once per
// call (see chooseHTTPToolProxy).
type httpToolProxy struct {
	url    string // the proxy URL, "" when the call is direct
	caFile string // the recording proxy's CA certificate, when url is that proxy
	own    string // url when it is the tool's own exec.proxy, else ""
}

// chooseHTTPToolProxy chooses the proxy of an http tool call from its exec
// and the operator's state: use_recording_proxy routes through the recording
// proxy and trusts its CA while capture is on, else through the global proxy
// when one is set. own is the tool's own exec.proxy when the call goes
// through it, "" when the call is direct or goes through the recording or
// global proxy, endpoints the gate exempts as configured.
func (s *Server) chooseHTTPToolProxy(spec httpExec) httpToolProxy {
	if spec.UseRecordingProxy {
		if tr := s.m.Traffic(); tr != nil && s.m.TrafficEnabled() {
			return httpToolProxy{url: proxyURLString(tr.ProxyAddr()), caFile: tr.CACertPath()}
		}
		if addr := proxyURLString(s.m.GlobalProxy()); addr != "" {
			return httpToolProxy{url: addr}
		}
	}
	proxy := proxyURLString(spec.Proxy)
	if _, err := url.Parse(proxy); err != nil {
		return httpToolProxy{} // direct
	}
	return httpToolProxy{url: proxy, own: proxy}
}

// httpProxyTransport builds a Transport for the call's proxy, or nil (direct).
// The recording proxy's transport trusts its CA.
func (s *Server) httpProxyTransport(proxy httpToolProxy) (*http.Transport, bool) {
	if proxy.url == "" {
		return nil, false
	}
	pu, err := url.Parse(proxy.url)
	if err != nil {
		return nil, false
	}
	tr := &http.Transport{Proxy: http.ProxyURL(pu)}
	caFile := proxy.caFile
	if caFile != "" {
		// Keep recorded HTTP requests on separate connections across redirects.
		tr.DisableKeepAlives = true
		if pem, err := os.ReadFile(caFile); err == nil {
			pool := x509.NewCertPool()
			if pool.AppendCertsFromPEM(pem) {
				tr.TLSClientConfig = &tls.Config{RootCAs: pool}
			}
		}
	}
	// This is the same selection that built the transport. A global or
	// explicitly configured proxy can have the very same loopback address.
	ip, _ := netip.ParseAddr(pu.Hostname())
	return tr, caFile != "" && pu.User == nil && ip.Unmap().IsLoopback()
}

// gateProxyURL is a tool proxy as the gate reads it: without credentials,
// since the gate records the URL it checks, and with the port net/http dials
// for a socks5 proxy that names none. "" (no host) fails closed in the gate.
func gateProxyURL(proxy string) string {
	u, err := url.Parse(proxyWithoutCredentials(proxy))
	if err != nil || u.Host == "" {
		return ""
	}
	if s := strings.ToLower(u.Scheme); (s == "socks5" || s == "socks5h") && u.Port() == "" {
		u.Host = strings.TrimSuffix(u.Host, ":") + ":1080" // u.Host keeps IPv6 brackets
	}
	return u.String()
}

// proxyURLString returns a proxy address as a URL: a bare host:port gets
// "http://", an address that already has a scheme (as ProxyAddr returns it) is
// kept as is.
func proxyURLString(s string) string {
	s = strings.TrimSpace(s)
	if s == "" || strings.Contains(s, "://") {
		return s
	}
	return "http://" + s
}

// ---------- helpers ----------

func identity(s string) string { return s }

// shellQuote single-quotes a value for safe shell interpolation.
func shellQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// renderTemplate replaces each {name} in the original template. The inserted
// text is not scanned again, so a value that contains {other} stays literal.
func renderTemplate(tmpl string, params map[string]any, quote func(string) string) string {
	var b strings.Builder
	b.Grow(len(tmpl))
	for i := 0; i < len(tmpl); {
		start := strings.IndexByte(tmpl[i:], '{')
		if start < 0 {
			b.WriteString(tmpl[i:])
			break
		}
		start += i
		b.WriteString(tmpl[i:start])
		end := strings.IndexByte(tmpl[start+1:], '}')
		if end < 0 {
			b.WriteString(tmpl[start:])
			break
		}
		end += start + 1
		name := tmpl[start+1 : end]
		if v, ok := params[name]; ok {
			b.WriteString(quote(valToStr(v)))
			i = end + 1
			continue
		}
		b.WriteByte('{')
		i = start + 1
	}
	return b.String()
}

// valToStr renders a param value: scalars as-is, arrays/objects as compact JSON.
func valToStr(v any) string {
	if sv, ok := scalarStr(v); ok {
		return sv
	}
	b, _ := json.Marshal(v)
	return string(b)
}

// scalarStr returns (string, true) for scalar values, ("", false) for arrays/objects.
func scalarStr(v any) (string, bool) {
	switch x := v.(type) {
	case string:
		return x, true
	case bool:
		return fmt.Sprintf("%t", x), true
	case json.Number:
		// Integers keep every digit; 80.0 and 1e3 still render as 80 and 1000.
		if strings.ContainsAny(x.String(), ".eE") {
			if f, err := x.Float64(); err == nil {
				return scalarStr(f)
			}
		}
		return x.String(), true
	case float64:
		if x == float64(int64(x)) {
			return fmt.Sprintf("%d", int64(x)), true
		}
		return fmt.Sprintf("%g", x), true
	case nil:
		return "", true
	default:
		return "", false
	}
}

// execScriptInSandbox stages a custom Python script and its JSON parameters into
// symlink-confined temporary files inside the task workspace and invokes python3
// with a short fixed-length argv (preventing E2BIG on large scripts or inputs).
func execScriptInSandbox(ctx context.Context, key, code string, rawParams []byte, workDir string, timeoutMS int, sessionEnv []string) (sandbox.ExecResponse, error) {
	info, ok := agent.SandboxRunInfoFromContext(ctx)
	baseDir := info.TaskDir
	if !ok || strings.TrimSpace(baseDir) == "" {
		baseDir = workDir
	}
	if strings.TrimSpace(baseDir) == "" {
		return sandbox.ExecResponse{}, errors.New("sandbox script tool: missing task workspace directory")
	}
	if err := os.MkdirAll(baseDir, 0o775); err != nil {
		return sandbox.ExecResponse{}, fmt.Errorf("sandbox script tool: mkdir workspace: %w", err)
	}
	root, err := os.OpenRoot(baseDir)
	if err != nil {
		return sandbox.ExecResponse{}, fmt.Errorf("sandbox script tool: open workspace root: %w", err)
	}
	defer root.Close()

	var nonce [8]byte
	_, _ = rand.Read(nonce[:])
	tag := hex.EncodeToString(nonce[:])
	scriptName := ".artex-tool-" + tag + ".py"
	paramsName := ".artex-tool-" + tag + ".json"

	writeFile := func(name string, data []byte) error {
		f, err := root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
		if err != nil {
			return err
		}
		_, werr := f.Write(data)
		cerr := f.Close()
		if werr != nil {
			return werr
		}
		return cerr
	}
	if err := writeFile(scriptName, []byte(code)); err != nil {
		return sandbox.ExecResponse{}, fmt.Errorf("sandbox script tool: stage script: %w", err)
	}
	defer root.Remove(scriptName)
	if err := writeFile(paramsName, rawParams); err != nil {
		return sandbox.ExecResponse{}, fmt.Errorf("sandbox script tool: stage params: %w", err)
	}
	defer root.Remove(paramsName)

	wrapper := "import sys; p, s = sys.argv[1], sys.argv[2]; sys.stdin = open(p, 'r', encoding='utf-8'); code = open(s, 'r', encoding='utf-8').read(); exec(compile(code, '<custom-tool>', 'exec'), {'__name__': '__main__'})"
	argv := []string{"python3", "-P", "-c", wrapper, "/workspace/" + paramsName, "/workspace/" + scriptName}
	return agent.ExecInSandbox(ctx, argv, workDir, timeoutMS, sessionEnv)
}
