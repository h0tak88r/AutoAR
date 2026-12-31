package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"slices"
	"strings"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
	"github.com/google/uuid"
)

// sharedBrowserToolNote is appended to the description of every browser MCP tool
// while the shared browser is on, so the model knows the operator can see and
// take over the page, and what to do at a CAPTCHA.
const sharedBrowserToolNote = "\nThis browser is shared with the human operator, who watches it live and can take over. " +
	"At a CAPTCHA, a \"verify you are human\" page, an email/SMS code or a 2FA prompt: do not try to solve or bypass it; " +
	"call ask_operator (attach a screenshot) and the operator completes it in this same browser, then continue after their reply."

// isSharedBrowserMCP reports whether an MCP row is the browser MCP the shared
// browser takes over: the seeded "browser" server running Playwright MCP.
func isSharedBrowserMCP(m *db.MCPServer) bool {
	if m == nil || m.Name != browserMCPName || m.Transport != "stdio" {
		return false
	}
	line := m.Command + " " + strings.Join(jsonStrSlice(m.Args), " ")
	return strings.Contains(line, "playwright-mcp") || strings.Contains(line, "@playwright/mcp")
}

// browserMCPProxy reads the proxy that syncBrowserMCPProxy put on the row, and
// the recording proxy CA PEM path (NODE_EXTRA_CA_CERTS) when capture is on.
// Chromium trusts only that CA's SPKI pin (--ignore-certificate-errors-spki-list)
// rather than disabling certificate verification globally.
func browserMCPProxy(args []string, env map[string]string) (proxy string, caCertPath string) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--proxy-server" && i+1 < len(args) {
			proxy = args[i+1]
			i++
		} else if v, ok := strings.CutPrefix(a, "--proxy-server="); ok {
			proxy = v
		}
	}
	if proxy != "" && env != nil {
		caCertPath = strings.TrimSpace(env["NODE_EXTRA_CA_CERTS"])
	}
	return proxy, caCertPath
}

// browserMCPRowWithProxy returns a per-run copy of the browser MCP row whose
// --proxy-server is replaced with proxyURL. The copy is never persisted, so
// task-scoped credentials do not enter the stored/listed MCP configuration.
func browserMCPRowWithProxy(m *db.MCPServer, proxyURL string) *db.MCPServer {
	if m == nil || strings.TrimSpace(proxyURL) == "" {
		return m
	}
	cp := *m
	args := stripProxyArgs(decodeStrSlice(m.Args))
	args = append(args, "--proxy-server", proxyURL)
	cp.Args = encodeJSON(args)
	return &cp
}

// browserMCPRowWithCaptureCAPin returns a per-run copy of the Playwright MCP
// row that trusts the recording CA by its SPKI pin via PLAYWRIGHT_MCP_CONFIG.
// Chromium ignores Node's NODE_EXTRA_CA_CERTS; without the pin HTTPS navigation
// fails when capture is on. An administrator-supplied config is left untouched.
func browserMCPRowWithCaptureCAPin(m *db.MCPServer) (*db.MCPServer, func(), error) {
	if m == nil {
		return m, nil, nil
	}
	env := decodeStrMap(m.Env)
	caPath := strings.TrimSpace(env["NODE_EXTRA_CA_CERTS"])
	if caPath == "" || strings.TrimSpace(env["PLAYWRIGHT_MCP_CONFIG"]) != "" {
		return m, nil, nil
	}
	for _, a := range jsonStrSlice(m.Args) {
		if a == "--config" || strings.HasPrefix(a, "--config=") {
			return m, nil, nil
		}
	}
	spki, err := certSPKIHash(caPath)
	if err != nil {
		return nil, nil, err
	}
	cfg, err := json.Marshal(map[string]any{
		"browser": map[string]any{
			"launchOptions": map[string]any{
				"args": []string{"--ignore-certificate-errors-spki-list=" + spki},
			},
		},
	})
	if err != nil {
		return nil, nil, err
	}
	f, err := os.CreateTemp("", "artex-playwright-mcp-*.json")
	if err != nil {
		return nil, nil, err
	}
	name := f.Name()
	cleanup := func() { _ = os.Remove(name) }
	if _, err := f.Write(cfg); err != nil {
		_ = f.Close()
		cleanup()
		return nil, nil, err
	}
	if err := f.Chmod(0o644); err != nil {
		_ = f.Close()
		cleanup()
		return nil, nil, err
	}
	if err := f.Close(); err != nil {
		cleanup()
		return nil, nil, err
	}
	cp := *m
	env["PLAYWRIGHT_MCP_CONFIG"] = name
	cp.Env = encodeJSON(env)
	return &cp, cleanup, nil
}

// isPreparedSharedBrowserMCP reports whether the row is the known Playwright
// browser MCP pointed at the per-run authenticated CDP proxy. Requiring a
// loopback endpoint prevents this exception from becoming a general stdio
// escape hatch in ARTEX_SANDBOX=required mode.
func isPreparedSharedBrowserMCP(m *db.MCPServer) bool {
	if !isSharedBrowserMCP(m) {
		return false
	}
	args := jsonStrSlice(m.Args)
	for i := 0; i < len(args); i++ {
		endpoint := ""
		if args[i] == "--cdp-endpoint" && i+1 < len(args) {
			i++
			endpoint = args[i]
		} else if v, ok := strings.CutPrefix(args[i], "--cdp-endpoint="); ok {
			endpoint = v
		}
		if endpoint == "" {
			continue
		}
		u, err := url.Parse(endpoint)
		if err != nil || u.Scheme != "ws" || u.Hostname() != "127.0.0.1" || u.Port() == "" ||
			u.User != nil || u.RawQuery != "" || u.Fragment != "" {
			return false
		}
		parts := strings.Split(strings.Trim(u.Path, "/"), "/")
		return len(parts) == 4 && parts[0] == "cdp" && parts[1] != "" && parts[2] == "devtools" && parts[3] == "browser"
	}
	return false
}

// sharedBrowserMCPArgs rewrites the browser MCP's arguments to drive the shared
// browser: launch options that no longer apply (headless, isolated profile, proxy,
// a browser binary or profile of its own) are dropped, and --cdp-endpoint is set
// to ARTEX's per-run authenticated CDP proxy endpoint.
func sharedBrowserMCPArgs(args []string, endpoint string) []string {
	withValue := map[string]bool{
		"--proxy-server": true, "--proxy-bypass": true, "--user-data-dir": true, "--cdp-endpoint": true,
		"--executable-path": true, "--storage-state": true, "--device": true, "--user-agent": true,
	}
	flags := map[string]bool{"--headless": true, "--isolated": true, "--headed": true}
	out := make([]string, 0, len(args)+2)
	for i := 0; i < len(args); i++ {
		a := args[i]
		name, _, hasEq := strings.Cut(a, "=")
		if flags[name] {
			continue
		}
		if withValue[name] {
			if !hasEq {
				i++ // its value is the next argument
			}
			continue
		}
		out = append(out, a)
	}
	return append(out, "--cdp-endpoint", endpoint)
}

// browserRunHolder names the agent run for the browser lease: the worker intent
// when there is one (the key ask_operator uses too), else the task and agent, the
// chat session, or a per-run id.
func browserRunHolder(ri agent.RunInfo, agentKey string) (key, label string) {
	switch {
	case ri.TaskID != 0 && ri.IntentID != 0:
		return fmt.Sprintf("t%d/i%d", ri.TaskID, ri.IntentID), fmt.Sprintf("task %d · intent %d (%s)", ri.TaskID, ri.IntentID, agentKey)
	case ri.TaskID != 0:
		return fmt.Sprintf("t%d/%s", ri.TaskID, agentKey), fmt.Sprintf("task %d (%s)", ri.TaskID, agentKey)
	case ri.SessionID != "":
		return "chat/" + ri.SessionID, fmt.Sprintf("chat (%s)", agentKey)
	}
	return "run/" + uuid.NewString(), agentKey
}

// browserProfileScope returns the isolated profile directory name for a run:
// per task ("task-<id>"), per chat session ("session-<sanitized>"), or a fresh
// ephemeral scope when neither is present. Different tasks and sessions never
// share cookies, storage, or history.
func browserProfileScope(ri agent.RunInfo) string {
	switch {
	case ri.TaskID != 0:
		return fmt.Sprintf("task-%d", ri.TaskID)
	case strings.TrimSpace(ri.SessionID) != "":
		return "session-" + sanitizeProfileScope(ri.SessionID)
	}
	return "run-" + sanitizeProfileScope(uuid.NewString())
}

// sanitizeProfileScope restricts a profile scope segment to [A-Za-z0-9_-]
// (max 64 bytes) so untrusted session IDs can never traverse out of ProfileDir.
func sanitizeProfileScope(in string) string {
	var b strings.Builder
	for i := 0; i < len(in) && b.Len() < 64; i++ {
		c := in[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' {
			b.WriteByte(c)
		} else {
			b.WriteByte('_')
		}
	}
	out := strings.Trim(b.String(), "_-")
	if out == "" {
		return "default"
	}
	return out
}

func sharedBrowserToolBaseName(name string) string {
	if i := strings.LastIndex(name, "__"); i >= 0 {
		name = name[i+2:]
	}
	return strings.ToLower(strings.TrimSpace(name))
}

// blockedSharedBrowserSandboxTool reports Playwright MCP tools that execute
// arbitrary JavaScript or intercept/rewrite routes without structured URL
// parameters. Blocking them in ARTEX_SANDBOX=required mode prevents indirect
// prompt injection from synthesizing navigations outside the URL guard.
func blockedSharedBrowserSandboxTool(base string) bool {
	switch base {
	case "browser_evaluate", "browser_add_init_script", "browser_route", "evaluate_js":
		return true
	}
	return false
}

func blockedSharedBrowserTool(name string) bool {
	base := sharedBrowserToolBaseName(name)
	switch base {
	case "browser_run_code", "browser_run_code_unsafe", "browser_file_upload",
		"browser_drop", "browser_pdf_save", "browser_start_tracing",
		"browser_stop_tracing", "browser_install":
		return true
	}
	if agent.SandboxRequired() && blockedSharedBrowserSandboxTool(base) {
		return true
	}
	return false
}

func filterSharedBrowserTools(tools []actool.CoreTool) []actool.CoreTool {
	return slices.DeleteFunc(tools, func(t actool.CoreTool) bool { return blockedSharedBrowserTool(t.Name()) })
}

// sharedBrowserTool wraps one browser MCP tool with the shared-browser gate:
// operator control, the one-run-at-a-time lease, and the CAPTCHA handoff.
type sharedBrowserTool struct {
	actool.CoreTool
	b      *sharedBrowser
	holder string
	label  string
}

func (t *sharedBrowserTool) Call(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	if blockedSharedBrowserTool(t.Name()) {
		if agent.SandboxRequired() && blockedSharedBrowserSandboxTool(sharedBrowserToolBaseName(t.Name())) {
			return actool.Errorf("tool is disabled for the shared browser in sandbox mode"), nil
		}
		return actool.Errorf("tool is disabled for the shared browser"), nil
	}
	if err := rejectSharedBrowserFilesystemArgs(t.Name(), in); err != nil {
		return actool.Errorf(err.Error()), nil
	}
	if agent.SandboxRequired() {
		if err := sandboxCheckBrowserInput(ctx, t.Name(), in); err != nil {
			return actool.Errorf(fmt.Sprintf("sandbox browser navigation blocked: %v", err)), nil
		}
	}
	if t.b != nil {
		if refusal := t.b.AgentGate(ctx, t.holder, t.label, t.Name()); refusal != "" {
			return actool.Errorf(refusal), nil
		}
	}
	return t.CoreTool.Call(ctx, in, tc)
}

// rejectSharedBrowserFilesystemArgs refuses any non-empty filesystem-path
// argument on shared-browser MCP tools. Playwright MCP runs on the panel host
// (cwd /app) under the executor uid, so relative or absolute paths like
// filename="data/exec-home/..." would write attacker-controlled bytes outside
// the task sandbox. Omitting filename returns snapshots, screenshots, and
// network/console captures inline.
func rejectSharedBrowserFilesystemArgs(toolName string, raw json.RawMessage) error {
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil
	}
	var parsed any
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return fmt.Errorf("shared browser tool input must be valid JSON: %w", err)
	}
	isCookieTool := strings.Contains(strings.ToLower(toolName), "cookie")
	var walk func(v any) error
	walk = func(v any) error {
		switch x := v.(type) {
		case map[string]any:
			for k, val := range x {
				if isSharedBrowserFilesystemKey(k, isCookieTool) && sharedBrowserArgNonEmpty(val) {
					return fmt.Errorf("shared browser tool argument %q is disabled: panel filesystem paths are not allowed (omit %q to receive output inline)", k, k)
				}
				if err := walk(val); err != nil {
					return err
				}
			}
		case []any:
			for _, item := range x {
				if err := walk(item); err != nil {
					return err
				}
			}
		}
		return nil
	}
	return walk(parsed)
}

func isSharedBrowserFilesystemKey(key string, isCookieTool bool) bool {
	norm := strings.ToLower(strings.TrimSpace(key))
	norm = strings.ReplaceAll(norm, "-", "_")
	switch norm {
	case "filename", "file_name", "filepath", "file_path", "paths",
		"output", "output_path", "outputpath", "output_file", "outputfile",
		"output_dir", "outputdir", "save_path", "savepath",
		"download_path", "downloadpath", "directory", "dir":
		return true
	case "path", "file":
		return !isCookieTool
	}
	return false
}

func sharedBrowserArgNonEmpty(v any) bool {
	if v == nil {
		return false
	}
	switch x := v.(type) {
	case string:
		return strings.TrimSpace(x) != ""
	case []any:
		return len(x) > 0
	default:
		return true
	}
}

// sandboxCheckBrowserInput extracts every URL argument from a browser MCP tool
// invocation and enforces the task's sandbox.EgressPolicy (deny by default;
// blocks non-scope IPs, IMDS, loopback, RFC1918, non-scope domains, task block
// rules, and dangerous schemes like file:// or chrome://).
func sandboxCheckBrowserInput(ctx context.Context, toolName string, raw json.RawMessage) error {
	policy := agent.SandboxEgressPolicy(ctx)
	urls := extractBrowserInputURLs(toolName, raw)
	for _, u := range urls {
		if err := policy.CheckURL(ctx, u); err != nil {
			return err
		}
	}
	return nil
}

func extractBrowserInputURLs(toolName string, raw json.RawMessage) []string {
	var parsed any
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return nil
	}
	var out []string
	seen := map[string]bool{}
	add := func(s string) {
		s = strings.TrimSpace(s)
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	navTool := strings.Contains(strings.ToLower(toolName), "navigat") ||
		strings.Contains(strings.ToLower(toolName), "goto") ||
		strings.Contains(strings.ToLower(toolName), "open")
	var walk func(key string, v any)
	walk = func(key string, v any) {
		switch x := v.(type) {
		case map[string]any:
			for k, val := range x {
				walk(strings.ToLower(k), val)
			}
		case []any:
			for _, item := range x {
				walk(key, item)
			}
		case string:
			s := strings.TrimSpace(x)
			if s == "" {
				return
			}
			if key == "url" || key == "href" || key == "uri" || key == "target_url" || key == "target" {
				add(s)
				return
			}
			low := strings.ToLower(s)
			if strings.HasPrefix(low, "http://") || strings.HasPrefix(low, "https://") ||
				strings.HasPrefix(low, "ws://") || strings.HasPrefix(low, "wss://") ||
				strings.HasPrefix(low, "file://") || strings.HasPrefix(low, "chrome://") ||
				strings.HasPrefix(low, "javascript:") || strings.HasPrefix(low, "vbscript:") ||
				strings.HasPrefix(low, "data:") || (navTool && strings.Contains(s, "://")) {
				add(s)
			}
		}
	}
	walk("", parsed)
	return out
}

// AcceptsRawInput forwards the wrapped tool's opt-out of the harness schema check.
func (t *sharedBrowserTool) AcceptsRawInput() bool {
	r, ok := t.CoreTool.(interface{ AcceptsRawInput() bool })
	return ok && r.AcceptsRawInput()
}

// prepareSharedBrowserMCP starts (or reuses) the shared browser for the run's
// isolated task/session profile, issues a per-run authenticated CDP proxy token,
// and returns a copy of the MCP row pointed at that authenticated endpoint plus
// a revoke callback for cleanup. ok is false when the browser could not start.
func prepareSharedBrowserMCP(ctx context.Context, b *sharedBrowser, m *db.MCPServer, ri agent.RunInfo, holder string) (*db.MCPServer, bool, func()) {
	if b == nil || m == nil {
		return nil, false, nil
	}
	args := jsonStrSlice(m.Args)
	proxy, caCertPath := browserMCPProxy(args, jsonStrMap(m.Env))
	scope := browserProfileScope(ri)
	taskID := strings.TrimSpace(agent.TrafficTaskIDFrom(ctx))
	if taskID == "" && ri.TaskID != 0 {
		taskID = fmt.Sprint(ri.TaskID)
	}
	if taskID == "" {
		if sbInfo, ok := agent.SandboxRunInfoFromContext(ctx); ok {
			taskID = strings.TrimSpace(sbInfo.TaskID)
		}
	}
	if agent.SandboxRequired() && (taskID == "" || taskID == "0" || b.cfg.TaskProxy == nil) {
		logExecOnce("[browser] shared browser unavailable in sandbox mode without a task-scoped policy proxy, browser tools disabled")
		return nil, false, nil
	}
	if err := b.EnsureTask(ctx, scope, proxy, caCertPath, holder, taskID); err != nil {
		if b.cfg.Headed {
			// Explicit headed mode must not silently run the stock private
			// headless browser when the shared display/browser is unavailable.
			logExecOnce("[browser] shared browser unavailable in headed mode, browser tools disabled: %v", err)
			return nil, false, nil
		}
		if agent.SandboxRequired() {
			// Required sandbox mode must not fall back to an unguarded browser
			// when the task-proxied shared browser cannot be prepared.
			logExecOnce("[browser] shared browser unavailable in sandbox mode, browser tools disabled: %v", err)
			return nil, false, nil
		}
		logSharedBrowserFallback(err)
		return m, false, nil
	}
	endpoint, revoke, err := b.IssueMCPEndpoint(holder)
	if err != nil {
		if b.cfg.Headed {
			logExecOnce("[browser] shared browser unavailable in headed mode, browser tools disabled: %v", err)
			return nil, false, nil
		}
		if agent.SandboxRequired() {
			logExecOnce("[browser] shared browser unavailable in sandbox mode, browser tools disabled: %v", err)
			return nil, false, nil
		}
		logSharedBrowserFallback(err)
		return m, false, nil
	}
	cp := *m
	cp.Args = encodeJSON(sharedBrowserMCPArgs(args, endpoint))
	return &cp, true, revoke
}

// logSharedBrowserFallback logs a failed shared-browser start once per distinct
// error, so a missing Chromium does not repeat on every agent run.
func logSharedBrowserFallback(err error) {
	logExecOnce("[browser] shared browser unavailable, agents fall back to a private headless browser: %v", err)
}
