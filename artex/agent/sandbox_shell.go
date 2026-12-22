package agent

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Autumn-27/artex/landlock"
	"github.com/Autumn-27/artex/sandbox"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

// SandboxInteractiveShellEnv opts a deployment into tmux-backed interactive
// PTY tools (shell_open/send/read/close/list) inside ARTEX_SANDBOX=required
// worker containers. Off by default so sandbox deployments keep the Bash-only
// interception surface unless an operator explicitly opts in.
const SandboxInteractiveShellEnv = "ARTEX_SANDBOX_INTERACTIVE_SHELL"

// SandboxInteractiveShellEnabled reports whether ARTEX_SANDBOX_INTERACTIVE_SHELL
// is explicitly enabled (1/true/on/yes, case-insensitive).
func SandboxInteractiveShellEnabled() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(SandboxInteractiveShellEnv))) {
	case "1", "true", "on", "yes":
		return true
	}
	return false
}

const (
	sandboxShellMaxSessions  = 8
	sandboxShellDefRows      = 24
	sandboxShellDefCols      = 80
	sandboxShellMinRows      = 8
	sandboxShellMaxRows      = 120
	sandboxShellMinCols      = 40
	sandboxShellMaxCols      = 240
	sandboxShellDefLines     = 200
	sandboxShellMaxLines     = 500
	sandboxShellDefBytes     = 8192
	sandboxShellMaxBytes     = 65536
	sandboxShellDefQuietMS   = 1500
	sandboxShellMaxQuietMS   = 10000
	sandboxShellDefTimeoutMS = 15000
	sandboxShellMaxTimeoutMS = 30000
	sandboxShellPollInterval = 250 * time.Millisecond
	sandboxShellMaxHexBytes  = 1024
	sandboxShellHexChunkSize = 256
)

var (
	sandboxShellSessionSeq atomic.Uint64
	sandboxShellIDRe       = regexp.MustCompile(`^s[0-9]{1,8}$`)
	sandboxShellTaskIDRe   = regexp.MustCompile(`^[A-Za-z0-9_-]{1,48}$`)
)

// sandboxShellKeyMap translates norma's named interactive keys into tmux
// send-keys names. Unknown keys are rejected.
var sandboxShellKeyMap = map[string]string{
	"ctrl+c":    "C-c",
	"ctrl+d":    "C-d",
	"ctrl+z":    "C-z",
	"ctrl+l":    "C-l",
	"ctrl+a":    "C-a",
	"ctrl+e":    "C-e",
	"ctrl+u":    "C-u",
	"ctrl+k":    "C-k",
	"enter":     "Enter",
	"return":    "Enter",
	"tab":       "Tab",
	"esc":       "Escape",
	"escape":    "Escape",
	"up":        "Up",
	"down":      "Down",
	"left":      "Left",
	"right":     "Right",
	"backspace": "BSpace",
	"delete":    "DC",
	"home":      "Home",
	"end":       "End",
	"pageup":    "PPage",
	"pagedown":  "NPage",
	"space":     "Space",
}

// SandboxShellSessionTools returns the five interactive-shell tools
// (shell_open, shell_send, shell_read, shell_close, shell_list) backed by tmux
// running inside the task's isolated worker container via ExecInSandbox.
//
// Unlike actool.ShellSessionTools (which spawns local PTYs on the panel host),
// every call here executes inside the worker container (uid 10001, read-only
// rootfs, per-task network and egress proxy) and fails closed if sandbox mode
// is not active or no task sandbox context is present.
func SandboxShellSessionTools() []actool.CoreTool {
	return []actool.CoreTool{
		newSandboxShellOpen(),
		newSandboxShellSend(),
		newSandboxShellRead(),
		newSandboxShellClose(),
		newSandboxShellList(),
	}
}

func sandboxShellSocket(taskID string) string {
	if sandboxShellTaskIDRe.MatchString(taskID) {
		return "/tmp/artex-shell-" + taskID + ".sock"
	}
	sum := sha256.Sum256([]byte(taskID))
	return "/tmp/artex-shell-" + hex.EncodeToString(sum[:8]) + ".sock"
}

// exactSessionTarget returns tmux's exact-match session selector ("=s1"),
// preventing prefix collisions (e.g. "s1" matching "s10").
func exactSessionTarget(sid string) string { return "=" + sid }

// exactPaneTarget returns tmux's exact-match session-pane selector ("=s1:").
func exactPaneTarget(sid string) string { return "=" + sid + ":" }

func sandboxShellContext(ctx context.Context) (SandboxRunInfo, string, error) {
	if actool.InteractiveShellDisabled() {
		return SandboxRunInfo{}, "", errors.New("interactive shell is globally disabled (AGENT_CORE_DISABLE_INTERACTIVE_SHELL)")
	}
	if !SandboxRequired() {
		return SandboxRunInfo{}, "", errors.New("sandbox interactive shell requires ARTEX_SANDBOX=required")
	}
	info, ok := SandboxRunInfoFromContext(ctx)
	if !ok || info.TaskID == "" {
		return SandboxRunInfo{}, "", fmt.Errorf("%w: interactive shell requires a task sandbox context (no local fallback)", sandbox.ErrMissingSandboxContext)
	}
	return info, sandboxShellSocket(info.TaskID), nil
}

// One tool call can span several worker responses. Keep the warning local
// to this call and separate from both the pane and untrusted stderr text.
type shellDegradedKey struct{}

func sandboxShellExec(ctx context.Context, argv []string, tc *actool.ToolContext, timeoutMS int) (sandbox.ExecResponse, error) {
	workDir := ""
	var env []string
	if tc != nil {
		workDir = tc.WorkingDir
		env = tc.Env
	}
	if timeoutMS <= 0 {
		timeoutMS = 10000
	}
	// tmux can outlive the request. Its server, panes and cleanup must
	// never inherit or require temporary task directory approvals.
	if info, ok := SandboxRunInfoFromContext(ctx); ok {
		info.PinPathGrants = nil
		ctx = context.WithValue(ctx, sandboxCtxKey{}, info)
	}
	resp, err := ExecInSandbox(ctx, argv, workDir, timeoutMS, env)
	if err == nil && strings.Contains(resp.Stderr, landlock.DegradedNotice) {
		if flag, ok := ctx.Value(shellDegradedKey{}).(*atomic.Bool); ok {
			flag.Store(true)
		}
		noteWorkerDegradation(ctx)
	}
	return resp, err
}

// sandboxRefusal reports the worker wrapper's own refusal when the command never
// ran, so a stricter mode on a host that cannot enforce it is not reported as a
// missing tmux session. It returns nil for an ordinary tmux result.
func sandboxRefusal(resp sandbox.ExecResponse) error {
	if !strings.Contains(resp.Stderr, landlock.RefusedNotice) {
		return nil
	}
	line := strings.TrimSpace(resp.Stderr)
	if i := strings.IndexByte(line, '\n'); i >= 0 {
		line = strings.TrimSpace(line[:i])
	}
	if line == "" {
		line = "the worker refused to run the command"
	}
	return errors.New(line)
}

// degradedNoticeLog keeps the per-task warning to one line. Interactive tmux
// results drop stderr (the pane is the payload), so without this the operator
// would never learn that a worker on an incapable host runs unconfined; the
// warning goes to the panel log, never into the terminal contents. The set is
// bounded so a long runner lifetime cannot grow it without limit.
var degradedNoticeLog = struct {
	mu    sync.Mutex
	seen  map[string]bool
	order []string
}{seen: map[string]bool{}}

const degradedNoticeLimit = 512

func noteWorkerDegradation(ctx context.Context) {
	info, ok := SandboxRunInfoFromContext(ctx)
	if !ok {
		return
	}
	l := &degradedNoticeLog
	l.mu.Lock()
	if l.seen[info.TaskID] {
		l.mu.Unlock()
		return
	}
	l.seen[info.TaskID] = true
	l.order = append(l.order, info.TaskID)
	if len(l.order) > degradedNoticeLimit {
		delete(l.seen, l.order[0])
		l.order = l.order[1:]
	}
	l.mu.Unlock()
	log.Printf("[sandbox] task %s: the worker cannot enforce the filesystem policy; its commands run without confinement (set ARTEX_LANDLOCK=required to fail closed)", info.TaskID)
}

func sandboxShellTool(name, desc string, schema map[string]any, readOnly bool, run func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error)) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: name, Description: desc, Schema: schema,
		ReadOnly:   func(json.RawMessage) bool { return readOnly },
		Concurrent: func(json.RawMessage) bool { return false },
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, input json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
			return run(context.WithValue(ctx, shellDegradedKey{}, new(atomic.Bool)), input, tc)
		},
	})
}

func sandboxShellJSON(ctx context.Context, v map[string]any) (actool.Result, error) {
	if flag, ok := ctx.Value(shellDegradedKey{}).(*atomic.Bool); ok && flag.Load() {
		v["landlock_warning"] = "Worker reported that Landlock was not applied. Filesystem confinement may be unavailable."
	}
	b, err := json.Marshal(v)
	if err != nil {
		return actool.Errorf("marshal: " + err.Error()), nil
	}
	return actool.Text(string(b)), nil
}

func clampInt(v, def, lo, hi int) int {
	if v <= 0 {
		return def
	}
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

func validSandboxSessionID(id string) bool {
	return sandboxShellIDRe.MatchString(id)
}

func parseHexBytesArg(hexArgs []string) ([]string, error) {
	if len(hexArgs) > sandboxShellMaxHexBytes {
		return nil, fmt.Errorf("hex payload exceeds max %d bytes", sandboxShellMaxHexBytes)
	}
	out := make([]string, 0, len(hexArgs))
	for _, raw := range hexArgs {
		s := strings.TrimSpace(raw)
		s = strings.TrimPrefix(strings.TrimPrefix(s, "0x"), "0X")
		if len(s) == 0 || len(s) > 2 {
			return nil, fmt.Errorf("invalid hex byte: %q", raw)
		}
		v, err := strconv.ParseUint(s, 16, 8)
		if err != nil {
			return nil, fmt.Errorf("invalid hex byte: %q", raw)
		}
		out = append(out, fmt.Sprintf("%02x", v))
	}
	return out, nil
}

// bytesToTmuxHex encodes raw bytes as two-digit lowercase hex tokens for
// `tmux send-keys -H`, which bypasses tmux's command-separator (trailing ';')
// and key-name parsers completely.
func bytesToTmuxHex(data []byte) []string {
	out := make([]string, len(data))
	for i, b := range data {
		out[i] = fmt.Sprintf("%02x", b)
	}
	return out
}

// buildEncodedBashLaunch returns a bash -c launcher string that decodes a
// base64-encoded command and execs it. Using base64 guarantees the argv passed
// to tmux new-session contains no ';' or '\;' tokens for tmux to strip.
func buildEncodedBashLaunch(command string) string {
	b64 := base64.StdEncoding.EncodeToString([]byte(command))
	return fmt.Sprintf(`cmd=$(printf %%s %s | base64 -d) && exec bash -c "$cmd"`, b64)
}

type sandboxTmuxSession struct {
	SessionID string `json:"session_id"`
	Running   bool   `json:"running"`
	Command   string `json:"command,omitempty"`
}

func hasSandboxTmuxSession(ctx context.Context, sock, sid string, tc *actool.ToolContext) (bool, error) {
	resp, err := sandboxShellExec(ctx, []string{"tmux", "-S", sock, "has-session", "-t", exactSessionTarget(sid)}, tc, 5000)
	if err != nil {
		return false, err
	}
	if refusal := sandboxRefusal(resp); refusal != nil {
		return false, refusal
	}
	return resp.ExitCode == 0, nil
}

func listSandboxTmuxSessions(ctx context.Context, sock string, tc *actool.ToolContext) ([]sandboxTmuxSession, error) {
	resp, err := sandboxShellExec(ctx, []string{
		"tmux", "-S", sock, "list-sessions", "-F", "#{session_name}\t#{pane_dead}\t#{pane_current_command}",
	}, tc, 5000)
	if err != nil {
		return nil, err
	}
	if resp.ExitCode != 0 {
		combined := strings.ToLower(resp.Stderr + resp.Stdout)
		if strings.Contains(combined, "no server running") || strings.Contains(combined, "no such file") || strings.Contains(combined, "failed to connect") {
			return nil, nil
		}
		return nil, fmt.Errorf("tmux list-sessions failed (exit %d): %s", resp.ExitCode, strings.TrimSpace(resp.Stderr))
	}
	var out []sandboxTmuxSession
	for _, line := range strings.Split(strings.TrimSpace(resp.Stdout), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		parts := strings.SplitN(line, "\t", 3)
		sid := parts[0]
		if !validSandboxSessionID(sid) {
			continue
		}
		dead := len(parts) > 1 && parts[1] == "1"
		cmd := ""
		if len(parts) > 2 {
			cmd = parts[2]
		}
		out = append(out, sandboxTmuxSession{
			SessionID: sid,
			Running:   !dead,
			Command:   cmd,
		})
	}
	return out, nil
}

func captureSandboxTmuxPane(ctx context.Context, sock, sid string, tc *actool.ToolContext, screen bool, maxLines, maxBytes int) (output string, running bool, exitCode *int, truncated bool, err error) {
	exists, err := hasSandboxTmuxSession(ctx, sock, sid, tc)
	if err != nil {
		return "", false, nil, false, err
	}
	if !exists {
		return "", false, nil, false, fmt.Errorf("session not found: %s", sid)
	}
	stResp, err := sandboxShellExec(ctx, []string{
		"tmux", "-S", sock, "display-message", "-p", "-t", exactPaneTarget(sid), "#{pane_dead}\t#{pane_dead_status}",
	}, tc, 5000)
	if err != nil {
		return "", false, nil, false, err
	}
	if refusal := sandboxRefusal(stResp); refusal != nil {
		return "", false, nil, false, refusal
	}
	if stResp.ExitCode != 0 || strings.TrimSpace(stResp.Stdout) == "" {
		return "", false, nil, false, fmt.Errorf("session not found: %s", sid)
	}
	parts := strings.SplitN(strings.TrimSpace(stResp.Stdout), "\t", 2)
	dead := len(parts) > 0 && parts[0] == "1"
	running = !dead
	if dead && len(parts) > 1 && parts[1] != "" {
		if n, parseErr := strconv.Atoi(parts[1]); parseErr == nil {
			exitCode = &n
		}
	}

	argv := []string{"tmux", "-S", sock, "capture-pane", "-p", "-J", "-t", exactPaneTarget(sid)}
	if !screen {
		argv = append(argv, "-S", fmt.Sprintf("-%d", maxLines))
	}
	capResp, err := sandboxShellExec(ctx, argv, tc, 5000)
	if err != nil {
		return "", running, exitCode, false, err
	}
	if capResp.ExitCode != 0 {
		return "", running, exitCode, false, fmt.Errorf("capture-pane failed (exit %d): %s", capResp.ExitCode, strings.TrimSpace(capResp.Stderr))
	}
	out := capResp.Stdout
	if len(out) > maxBytes {
		out = out[len(out)-maxBytes:]
		truncated = true
	}
	return out, running, exitCode, truncated, nil
}

func waitSandboxTmuxSettled(ctx context.Context, sock, sid string, tc *actool.ToolContext, pr *regexp.Regexp, quietMS, timeoutMS int) (output string, doneBy string, running bool, exitCode *int, truncated bool, err error) {
	deadline := time.Now().Add(time.Duration(timeoutMS) * time.Millisecond)
	quietDur := time.Duration(quietMS) * time.Millisecond
	var lastOut string
	lastChange := time.Now()
	first := true
	for {
		out, run, ec, trunc, capErr := captureSandboxTmuxPane(ctx, sock, sid, tc, false, sandboxShellDefLines, sandboxShellDefBytes)
		if capErr != nil {
			return "", "error", false, nil, false, capErr
		}
		if first || out != lastOut {
			lastOut = out
			lastChange = time.Now()
			first = false
		}
		if !run {
			return out, "exit", false, ec, trunc, nil
		}
		if pr != nil && pr.MatchString(strings.TrimRight(out, "\r\n")) {
			return out, "prompt", true, nil, trunc, nil
		}
		if time.Since(lastChange) >= quietDur {
			return out, "quiet", true, nil, trunc, nil
		}
		if time.Now().After(deadline) {
			return out, "timeout", true, nil, trunc, nil
		}
		select {
		case <-ctx.Done():
			return out, "cancelled", run, ec, trunc, ctx.Err()
		case <-time.After(sandboxShellPollInterval):
		}
	}
}

func sendTmuxHexChunks(ctx context.Context, sock, sid string, hexTokens []string, tc *actool.ToolContext) error {
	for i := 0; i < len(hexTokens); i += sandboxShellHexChunkSize {
		end := min(i+sandboxShellHexChunkSize, len(hexTokens))
		argv := append([]string{"tmux", "-S", sock, "send-keys", "-t", exactPaneTarget(sid), "-H"}, hexTokens[i:end]...)
		resp, err := sandboxShellExec(ctx, argv, tc, 5000)
		if err != nil {
			return err
		}
		if resp.ExitCode != 0 {
			return fmt.Errorf("tmux send-keys failed (exit %d): %s", resp.ExitCode, strings.TrimSpace(resp.Stderr+resp.Stdout))
		}
	}
	return nil
}

func newSandboxShellOpen() actool.CoreTool {
	desc := "Open a persistent interactive PTY session inside the task's isolated worker container (for ssh, python3 REPL, interactive nc, or installed interactive CLIs). Returns session_id. Use Bash for one-shot commands. mode: interactive (wait for initial prompt/silence) | hands-free (default, return immediately and poll with shell_read). Always call shell_close when done."
	schema := obj(map[string]any{
		"command":          str("interactive program to run inside the worker container, e.g. 'python3 -i', 'ssh user@host', or 'nc host port'"),
		"mode":             str("interactive | hands-free (default)"),
		"prompt_regex":     str("optional regex matching the prompt at the end of output to stop waiting early"),
		"rows":             map[string]any{"type": "integer", "description": "optional PTY rows (8-120, default 24)"},
		"cols":             map[string]any{"type": "integer", "description": "optional PTY columns (40-240, default 80)"},
		"quiet_ms":         map[string]any{"type": "integer", "description": "optional silence threshold in ms for interactive mode (default 1500, max 10000)"},
		"startup_grace_ms": map[string]any{"type": "integer", "description": "optional wait cap in ms for interactive mode (default 15000, max 30000)"},
	}, "command")
	return sandboxShellTool("shell_open", desc, schema, false, func(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
		info, sock, err := sandboxShellContext(ctx)
		if err != nil {
			return actool.Errorf("Error: " + err.Error()), nil
		}
		var a struct {
			Command        string `json:"command"`
			Mode           string `json:"mode"`
			PromptRegex    string `json:"prompt_regex"`
			Rows           int    `json:"rows"`
			Cols           int    `json:"cols"`
			QuietMs        int    `json:"quiet_ms"`
			StartupGraceMs int    `json:"startup_grace_ms"`
		}
		if err := json.Unmarshal(in, &a); err != nil {
			return actool.Errorf("invalid shell_open arguments: " + err.Error()), nil
		}
		if strings.TrimSpace(a.Command) == "" {
			return actool.Errorf("command is required"), nil
		}
		mode := strings.TrimSpace(a.Mode)
		if mode == "" {
			mode = "hands-free"
		}
		switch mode {
		case "hands-free", "interactive":
		case "dispatch", "monitor":
			return actool.Errorf("mode " + mode + " is not supported in sandbox mode; use interactive or hands-free"), nil
		default:
			return actool.Errorf("mode must be interactive or hands-free"), nil
		}
		var pr *regexp.Regexp
		if a.PromptRegex != "" {
			re, reErr := regexp.Compile(a.PromptRegex)
			if reErr != nil {
				return actool.Errorf("invalid prompt_regex: " + reErr.Error()), nil
			}
			pr = re
		}
		existing, err := listSandboxTmuxSessions(ctx, sock, tc)
		if err != nil {
			return actool.Errorf("failed to inspect interactive sessions: " + err.Error()), nil
		}
		if len(existing) >= sandboxShellMaxSessions {
			return actool.Errorf(fmt.Sprintf("maximum concurrent interactive sessions reached (%d); close an existing session with shell_close first", sandboxShellMaxSessions)), nil
		}

		sid := fmt.Sprintf("s%d", sandboxShellSessionSeq.Add(1))
		rows := clampInt(a.Rows, sandboxShellDefRows, sandboxShellMinRows, sandboxShellMaxRows)
		cols := clampInt(a.Cols, sandboxShellDefCols, sandboxShellMinCols, sandboxShellMaxCols)
		workDir := ""
		if tc != nil {
			workDir = tc.WorkingDir
		}
		cWorkdir := containerWorkdir(info.TaskDir, workDir)

		// Atomically enable global window remain-on-exit BEFORE spawning the
		// session so commands that exit immediately stay readable via shell_read,
		// and pass the command base64-encoded so tmux never strips trailing ';'.
		resp, err := sandboxShellExec(ctx, []string{
			"tmux", "-S", sock, "-f", "/dev/null",
			"set-option", "-gw", "remain-on-exit", "on", ";",
			"new-session", "-d",
			"-s", sid,
			"-x", strconv.Itoa(cols),
			"-y", strconv.Itoa(rows),
			"-c", cWorkdir,
			"--", "bash", "-c", buildEncodedBashLaunch(a.Command),
		}, tc, 10000)
		if err != nil {
			return actool.Errorf("failed to open sandbox session: " + err.Error()), nil
		}
		if resp.ExitCode != 0 {
			return actool.Errorf(fmt.Sprintf("failed to open sandbox session (exit %d): %s", resp.ExitCode, strings.TrimSpace(resp.Stderr+resp.Stdout))), nil
		}

		if mode == "hands-free" {
			_, running, ec, _, capErr := captureSandboxTmuxPane(ctx, sock, sid, tc, false, 10, 1024)
			res := map[string]any{"session_id": sid, "state": "running", "running": true}
			if capErr == nil && !running {
				res["state"] = "exited"
				res["running"] = false
				if ec != nil {
					res["exit_code"] = *ec
				}
			}
			return sandboxShellJSON(ctx, res)
		}
		quietMS := clampInt(a.QuietMs, sandboxShellDefQuietMS, 250, sandboxShellMaxQuietMS)
		waitCapMS := clampInt(a.StartupGraceMs, sandboxShellDefTimeoutMS, 500, sandboxShellMaxTimeoutMS)
		out, by, running, ec, trunc, err := waitSandboxTmuxSettled(ctx, sock, sid, tc, pr, quietMS, waitCapMS)
		if err != nil {
			return actool.Errorf("session opened (" + sid + ") but initial read failed: " + err.Error()), nil
		}
		res := map[string]any{
			"session_id": sid,
			"state":      "running",
			"done_by":    by,
			"output":     out,
			"running":    running,
			"truncated":  trunc,
		}
		if !running {
			res["state"] = "exited"
			if ec != nil {
				res["exit_code"] = *ec
			}
		}
		return sandboxShellJSON(ctx, res)
	})
}

func newSandboxShellSend() actool.CoreTool {
	desc := "Send input or keys to a sandbox interactive session. Supports text (byte-exact), submit (Enter), named keys (ctrl+c/ctrl+d/enter/tab/esc/up/down/left/right), hex bytes, and bracketed paste. wait=true (default) waits for prompt/silence and returns the updated pane output."
	schema := obj(map[string]any{
		"session_id":   str("session id returned by shell_open"),
		"text":         str("literal text to type (no automatic Enter)"),
		"submit":       map[string]any{"type": "boolean", "description": "append Enter after text"},
		"keys":         map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "named keys: ctrl+c, ctrl+d, enter, tab, esc, up, down, left, right"},
		"hex":          map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "raw bytes in hex, e.g. ['0x1b','0x5b','0x41']"},
		"paste":        str("multi-line bracketed paste payload"),
		"wait":         map[string]any{"type": "boolean", "description": "wait synchronously for prompt or silence (default true)"},
		"prompt_regex": str("optional prompt regex to stop waiting early"),
		"quiet_ms":     map[string]any{"type": "integer", "description": "silence threshold in ms (default 1500, max 10000)"},
		"timeout_ms":   map[string]any{"type": "integer", "description": "hard wait timeout in ms (default 15000, max 30000)"},
	}, "session_id")
	return sandboxShellTool("shell_send", desc, schema, false, func(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
		_, sock, err := sandboxShellContext(ctx)
		if err != nil {
			return actool.Errorf("Error: " + err.Error()), nil
		}
		var a struct {
			SessionID   string   `json:"session_id"`
			Text        string   `json:"text"`
			Paste       string   `json:"paste"`
			PromptRegex string   `json:"prompt_regex"`
			Submit      bool     `json:"submit"`
			Keys        []string `json:"keys"`
			Hex         []string `json:"hex"`
			Wait        *bool    `json:"wait"`
			QuietMs     int      `json:"quiet_ms"`
			TimeoutMs   int      `json:"timeout_ms"`
		}
		if err := json.Unmarshal(in, &a); err != nil {
			return actool.Errorf("invalid shell_send arguments: " + err.Error()), nil
		}
		if !validSandboxSessionID(a.SessionID) {
			return actool.Errorf("invalid session_id: " + a.SessionID), nil
		}
		if a.Text == "" && !a.Submit && len(a.Keys) == 0 && len(a.Hex) == 0 && a.Paste == "" {
			return actool.Errorf("nothing to send (give at least one of text/submit/keys/hex/paste)"), nil
		}
		var pr *regexp.Regexp
		if a.PromptRegex != "" {
			re, reErr := regexp.Compile(a.PromptRegex)
			if reErr != nil {
				return actool.Errorf("invalid prompt_regex: " + reErr.Error()), nil
			}
			pr = re
		}
		tmuxKeys := make([]string, 0, len(a.Keys))
		for _, k := range a.Keys {
			mapped, ok := sandboxShellKeyMap[strings.ToLower(strings.TrimSpace(k))]
			if !ok {
				return actool.Errorf("unknown key: " + k), nil
			}
			tmuxKeys = append(tmuxKeys, mapped)
		}
		hexBytes, err := parseHexBytesArg(a.Hex)
		if err != nil {
			return actool.Errorf(err.Error()), nil
		}

		// Verify exact session exists and is running before sending input.
		_, running, ec, _, err := captureSandboxTmuxPane(ctx, sock, a.SessionID, tc, false, 10, 1024)
		if err != nil {
			return actool.Errorf(err.Error()), nil
		}
		if !running {
			codeStr := "unknown"
			if ec != nil {
				codeStr = strconv.Itoa(*ec)
			}
			return actool.Errorf("session has ended (exit " + codeStr + "); use shell_read to read the tail of the output, or shell_close"), nil
		}

		sendArgv := func(argv []string) error {
			resp, execErr := sandboxShellExec(ctx, argv, tc, 5000)
			if execErr != nil {
				return execErr
			}
			if resp.ExitCode != 0 {
				return fmt.Errorf("tmux send-keys failed (exit %d): %s", resp.ExitCode, strings.TrimSpace(resp.Stderr+resp.Stdout))
			}
			return nil
		}

		if a.Text != "" {
			if err := sendTmuxHexChunks(ctx, sock, a.SessionID, bytesToTmuxHex([]byte(a.Text)), tc); err != nil {
				return actool.Errorf(err.Error()), nil
			}
		}
		if a.Submit {
			if err := sendArgv([]string{"tmux", "-S", sock, "send-keys", "-t", exactPaneTarget(a.SessionID), "Enter"}); err != nil {
				return actool.Errorf(err.Error()), nil
			}
		}
		if len(tmuxKeys) > 0 {
			argv := append([]string{"tmux", "-S", sock, "send-keys", "-t", exactPaneTarget(a.SessionID)}, tmuxKeys...)
			if err := sendArgv(argv); err != nil {
				return actool.Errorf(err.Error()), nil
			}
		}
		if len(hexBytes) > 0 {
			if err := sendTmuxHexChunks(ctx, sock, a.SessionID, hexBytes, tc); err != nil {
				return actool.Errorf(err.Error()), nil
			}
		}
		if a.Paste != "" {
			bracketed := "\x1b[200~" + a.Paste + "\x1b[201~"
			if err := sendTmuxHexChunks(ctx, sock, a.SessionID, bytesToTmuxHex([]byte(bracketed)), tc); err != nil {
				return actool.Errorf(err.Error()), nil
			}
		}

		wait := a.Wait == nil || *a.Wait
		if !wait {
			return sandboxShellJSON(ctx, map[string]any{"session_id": a.SessionID, "sent": true, "running": true})
		}
		quietMS := clampInt(a.QuietMs, sandboxShellDefQuietMS, 250, sandboxShellMaxQuietMS)
		timeoutMS := clampInt(a.TimeoutMs, sandboxShellDefTimeoutMS, 500, sandboxShellMaxTimeoutMS)
		out, by, run, exitC, trunc, err := waitSandboxTmuxSettled(ctx, sock, a.SessionID, tc, pr, quietMS, timeoutMS)
		if err != nil {
			return actool.Errorf("input sent but reading output failed: " + err.Error()), nil
		}
		res := map[string]any{
			"session_id": a.SessionID,
			"output":     out,
			"done_by":    by,
			"running":    run,
			"truncated":  trunc,
		}
		if exitC != nil {
			res["exit_code"] = *exitC
		}
		return sandboxShellJSON(ctx, res)
	})
}

func newSandboxShellRead() actool.CoreTool {
	desc := "Read output from a sandbox interactive session without sending input. view=stream (default) captures recent scrollback lines; view=screen captures the visible terminal viewport."
	schema := obj(map[string]any{
		"session_id": str("session id"),
		"view":       str("stream (default) | screen"),
		"max_lines":  map[string]any{"type": "integer", "description": "maximum scrollback lines in stream view (1-500, default 200)"},
		"max_bytes":  map[string]any{"type": "integer", "description": "maximum bytes to return (256-65536, default 8192)"},
	}, "session_id")
	return sandboxShellTool("shell_read", desc, schema, true, func(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
		_, sock, err := sandboxShellContext(ctx)
		if err != nil {
			return actool.Errorf("Error: " + err.Error()), nil
		}
		var a struct {
			SessionID string `json:"session_id"`
			View      string `json:"view"`
			MaxLines  int    `json:"max_lines"`
			MaxBytes  int    `json:"max_bytes"`
		}
		if err := json.Unmarshal(in, &a); err != nil {
			return actool.Errorf("invalid shell_read arguments: " + err.Error()), nil
		}
		if !validSandboxSessionID(a.SessionID) {
			return actool.Errorf("invalid session_id: " + a.SessionID), nil
		}
		view := strings.TrimSpace(a.View)
		if view == "" {
			view = "stream"
		}
		if view != "stream" && view != "screen" {
			return actool.Errorf("view must be stream or screen"), nil
		}
		maxLines := clampInt(a.MaxLines, sandboxShellDefLines, 1, sandboxShellMaxLines)
		maxBytes := clampInt(a.MaxBytes, sandboxShellDefBytes, 256, sandboxShellMaxBytes)
		out, running, ec, trunc, err := captureSandboxTmuxPane(ctx, sock, a.SessionID, tc, view == "screen", maxLines, maxBytes)
		if err != nil {
			return actool.Errorf(err.Error()), nil
		}
		res := map[string]any{
			"session_id": a.SessionID,
			"view":       view,
			"output":     out,
			"running":    running,
			"truncated":  trunc,
		}
		if ec != nil {
			res["exit_code"] = *ec
		}
		return sandboxShellJSON(ctx, res)
	})
}

func newSandboxShellClose() actool.CoreTool {
	schema := obj(map[string]any{"session_id": str("session id")}, "session_id")
	return sandboxShellTool("shell_close", "Close a sandbox interactive session (kills the tmux session and its processes inside the worker container).", schema, false, func(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
		_, sock, err := sandboxShellContext(ctx)
		if err != nil {
			return actool.Errorf("Error: " + err.Error()), nil
		}
		var a struct {
			SessionID string `json:"session_id"`
		}
		if err := json.Unmarshal(in, &a); err != nil {
			return actool.Errorf("invalid shell_close arguments: " + err.Error()), nil
		}
		if !validSandboxSessionID(a.SessionID) {
			return actool.Errorf("invalid session_id: " + a.SessionID), nil
		}
		exists, err := hasSandboxTmuxSession(ctx, sock, a.SessionID, tc)
		if err != nil {
			return actool.Errorf("failed to inspect session: " + err.Error()), nil
		}
		if !exists {
			return actool.Errorf("session not found: " + a.SessionID), nil
		}
		resp, err := sandboxShellExec(ctx, []string{"tmux", "-S", sock, "kill-session", "-t", exactSessionTarget(a.SessionID)}, tc, 5000)
		if err != nil {
			return actool.Errorf("failed to close session: " + err.Error()), nil
		}
		if refusal := sandboxRefusal(resp); refusal != nil {
			return actool.Errorf("failed to close session: " + refusal.Error()), nil
		}
		if resp.ExitCode != 0 {
			return actool.Errorf("session not found: " + a.SessionID), nil
		}
		return sandboxShellJSON(ctx, map[string]any{"session_id": a.SessionID, "closed": true})
	})
}

func newSandboxShellList() actool.CoreTool {
	schema := obj(map[string]any{})
	return sandboxShellTool("shell_list", "List active sandbox interactive sessions for the current task.", schema, true, func(ctx context.Context, _ json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
		_, sock, err := sandboxShellContext(ctx)
		if err != nil {
			return actool.Errorf("Error: " + err.Error()), nil
		}
		sessions, err := listSandboxTmuxSessions(ctx, sock, tc)
		if err != nil {
			return actool.Errorf("failed to list sessions: " + err.Error()), nil
		}
		if sessions == nil {
			sessions = []sandboxTmuxSession{}
		}
		return sandboxShellJSON(ctx, map[string]any{"sessions": sessions})
	})
}
