package brain

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/h0tak88r/AutoAR/internal/db"
)

// Claude Code (the `claude` CLI) runs on the operator's own Claude plan, through
// the one-year token `claude setup-token` prints. The plan is one person's, so
// the provider only ever serves calls an admin started themselves (WithAdmin):
// members, MCP clients and background jobs keep the normal provider chain, and
// it can never be the active provider or a fallback.
const (
	ClaudeCodeID       = "claudecode"
	ClaudeCodeTokenEnv = "CLAUDE_CODE_OAUTH_TOKEN"
	ClaudeCodeModelEnv = "CLAUDE_CODE_MODEL"
	// ClaudeCodeBinEnv overrides the CLI path (default: "claude" on PATH).
	ClaudeCodeBinEnv = "CLAUDE_CODE_BIN"

	claudeCodeMaxPrompt = 9 << 20 // the CLI refuses piped stdin over 10MB
	claudeCodeMaxOutput = 8 << 20
)

var claudeCodeProvider = Provider{
	ID:           ClaudeCodeID,
	Name:         "Claude Code (your plan)",
	KeyEnv:       ClaudeCodeTokenEnv,
	ModelEnv:     ClaudeCodeModelEnv,
	DefaultModel: "opus",
	KeyURL:       "https://code.claude.com/docs/en/authentication#generate-a-long-lived-token",
	adminOnly:    true,
	cli:          true,
}

// claudeCodeSlots caps concurrent CLI processes, each a full Claude Code runtime of
// some hundred MB. A hunt whose workers run on Claude asks for about six at once.
var claudeCodeSlots = make(chan struct{}, 8)

type adminCtxKey struct{}

// WithAdmin marks ctx as belonging to a call an admin started themselves, which
// lets admin-only providers (Claude Code) serve it.
func WithAdmin(ctx context.Context) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, adminCtxKey{}, true)
}

// IsAdmin reports whether ctx carries the WithAdmin mark.
func IsAdmin(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	v, _ := ctx.Value(adminCtxKey{}).(bool)
	return v
}

// errAdminOnly is returned when an admin-only provider is asked to serve a call
// no admin started.
var errAdminOnly = errors.New("admin-only provider")

// claudeCodeResult is the part of the CLI's result object we read.
type claudeCodeResult struct {
	Type         string  `json:"type"`
	Subtype      string  `json:"subtype"`
	IsError      bool    `json:"is_error"`
	Result       string  `json:"result"`
	StopReason   string  `json:"stop_reason"`
	APIStatus    int     `json:"api_error_status"`
	TotalCostUSD float64 `json:"total_cost_usd"`
	Usage        struct {
		InputTokens              int `json:"input_tokens"`
		OutputTokens             int `json:"output_tokens"`
		CacheCreationInputTokens int `json:"cache_creation_input_tokens"`
		CacheReadInputTokens     int `json:"cache_read_input_tokens"`
	} `json:"usage"`
	ModelUsage map[string]json.RawMessage `json:"modelUsage"` // keyed by model name
}

// cliCall is one run of the claude CLI. format holds the input and output
// format flags; stdin must match them. With a schema, Claude answers through the
// CLI's StructuredOutput tool, or with text when it leaves that tool out.
type cliCall struct {
	model, system, stdin, feature string
	schema                        string
	format                        []string
	env                           []string // added to the CLI's environment
	timeout                       time.Duration
}

// claudeCodeReply runs one `claude -p` completion.
func (p Provider) claudeCodeReply(ctx context.Context, system string, messages []Message, opt Options) (Reply, error) {
	if opt.JSON {
		system = strings.TrimSpace(system + "\n\nReply with one JSON object only: no prose and no code fences.")
	}
	res, _, err := p.runCLI(ctx, cliCall{model: p.Model(), system: system, stdin: flattenForCLI(messages),
		// stream-json, unlike json, also says how much of the plan is used.
		feature: opt.Feature, format: []string{"--output-format", "stream-json", "--verbose"}, timeout: opt.Timeout})
	if err != nil {
		return Reply{}, err
	}
	text := strings.TrimSpace(res.Result)
	if opt.JSON {
		text = stripCodeFence(text)
	}
	return Reply{Text: text}, nil
}

// errNoCLI means the claude program is not on this machine.
var errNoCLI = errors.New("the claude CLI is not installed in this image")

// ready returns the plan token and the CLI's path, or what is missing.
// It checks the env token first, then the pool of subscription accounts.
func (p Provider) ready() (token, path string, err error) {
	token = p.Key()
	var poolID int64
	if token == "" {
		token, poolID = nextPlanToken()
	}
	if token == "" {
		return "", "", fmt.Errorf("%w: %s has no token — run `claude setup-token` and save it in Settings ▸ AI Providers, or add a Claude plan in Settings ▸ Claude Plans", errNotConfigured, p.Name)
	}
	bin := strings.TrimSpace(os.Getenv(ClaudeCodeBinEnv))
	if bin == "" {
		bin = "claude"
	}
	if path, err = exec.LookPath(bin); err != nil {
		return "", "", fmt.Errorf("%s: %w (%v)", p.Name, errNoCLI, err)
	}
	if poolID > 0 {
		go func() { _ = db.TouchClaudePlan(poolID) }()
	}
	return token, path, nil
}

// runCLI runs the CLI once with every tool, MCP server, setting file and
// session write turned off: AutoAR feeds it target-controlled text (HTTP
// responses, scan output), so it must not be able to act on the host. It
// returns the result object and everything the CLI printed.
func (p Provider) runCLI(ctx context.Context, call cliCall) (claudeCodeResult, []byte, error) {
	var none claudeCodeResult
	if !IsAdmin(ctx) {
		return none, nil, fmt.Errorf("%s: %w — it only serves calls an admin starts", p.Name, errAdminOnly)
	}
	token, path, err := p.ready()
	if err != nil {
		return none, nil, err
	}
	if len(call.stdin) > claudeCodeMaxPrompt {
		return none, nil, fmt.Errorf("%s: prompt is %d bytes, over the CLI's stdin cap", p.Name, len(call.stdin))
	}
	timeout := call.timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	select {
	case claudeCodeSlots <- struct{}{}:
		defer func() { <-claudeCodeSlots }()
	case <-ctx.Done():
		return none, nil, fmt.Errorf("%s: waiting for a free slot: %w", p.Name, ctx.Err())
	}

	// A fresh HOME per call: no user settings, CLAUDE.md, hooks, plugins or
	// MCP config can load, and nothing outlives the call.
	home, err := os.MkdirTemp("", "autoar-claude-")
	if err != nil {
		return none, nil, fmt.Errorf("%s: %w", p.Name, err)
	}
	defer os.RemoveAll(home)
	sysFile := filepath.Join(home, "system.txt")
	if err := os.WriteFile(sysFile, []byte(call.system), 0o600); err != nil {
		return none, nil, fmt.Errorf("%s: %w", p.Name, err)
	}
	args := append([]string{"-p"}, call.format...)
	args = append(args, "--model", call.model,
		"--tools", "", "--disallowedTools", "mcp__*", "--strict-mcp-config",
		"--no-session-persistence", "--max-turns", "1",
		"--system-prompt-file", sysFile)
	if call.schema != "" {
		args = append(args, "--json-schema", call.schema)
	}

	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Dir = home
	cmd.WaitDelay = 5 * time.Second
	// Only what the CLI needs: AutoAR's own secrets stay out of the child, and
	// ANTHROPIC_API_KEY (which would outrank the token) is never passed.
	cmd.Env = []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + home,
		"CLAUDE_CONFIG_DIR=" + filepath.Join(home, ".claude"),
		ClaudeCodeTokenEnv + "=" + token,
		"DISABLE_AUTOUPDATER=1",
		"DISABLE_TELEMETRY=1",
		"CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1",
		"CLAUDE_CODE_SKIP_PROMPT_HISTORY=1",
		// "@/path" in a prompt would otherwise make the CLI read that file.
		"CLAUDE_CODE_DISABLE_ATTACHMENTS=1",
		"TERM=dumb",
	}
	cmd.Env = append(cmd.Env, call.env...)
	cmd.Stdin = strings.NewReader(call.stdin)
	var stdout, stderr limitedBuffer
	stdout.max, stderr.max = claudeCodeMaxOutput, 64<<10
	cmd.Stdout, cmd.Stderr = &stdout, &stderr

	start := time.Now()
	runErr := cmd.Run()
	claudePlan.note(token, stdout.Bytes(), time.Now())
	res, parseErr := parseClaudeCodeResult(stdout.Bytes())
	if parseErr == nil && call.schema != "" && res.Subtype == "error_max_turns" {
		// Claude did not call StructuredOutput, or the CLI did not accept the
		// call, and the one turn is used up. What it wrote is still its answer.
		res.IsError, res.Subtype = false, "success"
		if text, uses := cliSaid(stdout.Bytes()); text != "" || len(uses) == 0 {
			res.Result = text
		} else {
			res.Result = "{}" // the answer is in the calls
		}
	}

	u := Usage{Time: start, Provider: p.ID, Model: cliAnsweredModel(stdout.Bytes()), Feature: call.feature,
		LatencyMS: time.Since(start).Milliseconds()}
	if u.Model == "" {
		u.Model = res.answeredModel(call.model)
	}
	if parseErr == nil {
		u.PromptTokens = res.Usage.InputTokens + res.Usage.CacheReadInputTokens + res.Usage.CacheCreationInputTokens
		u.CacheHitTokens = res.Usage.CacheReadInputTokens
		u.CompletionTokens = res.Usage.OutputTokens
		// Plan usage, not billed per token: no cost is recorded.
	}
	var callErr error
	switch {
	case ctx.Err() != nil:
		callErr = ctx.Err()
	case parseErr != nil && runErr != nil:
		callErr = fmt.Errorf("claude exited: %v: %s", runErr, truncate(strings.TrimSpace(stderr.String()), maxErrorDetail))
	case parseErr != nil:
		callErr = parseErr
	case res.IsError || (res.Subtype != "" && res.Subtype != "success"):
		callErr = classifyClaudeError(res, stdout.Bytes(), time.Now())
	case strings.TrimSpace(res.Result) == "" && res.StopReason == "refusal":
		callErr = &ClaudeError{Refused: true, msg: "the request was declined"}
	case strings.TrimSpace(res.Result) == "":
		callErr = errors.New("claude returned an empty reply")
	}
	if callErr != nil {
		callErr = scrubKey(callErr, token)
		u.Error = truncate(callErr.Error(), 300)
		emitUsage(u)
		return none, nil, fmt.Errorf("%s (%s): %w", p.Name, call.model, callErr)
	}
	u.OK = true
	emitUsage(u)
	return res, stdout.Bytes(), nil
}

// answeredModel is the model Claude Code reports using. A call can touch a
// small helper model too, so the list only decides when it names one model.
func (r claudeCodeResult) answeredModel(asked string) string {
	if len(r.ModelUsage) == 1 {
		for m := range r.ModelUsage {
			return firstNonEmpty(strings.TrimSpace(m), asked)
		}
	}
	return asked
}

// parseClaudeCodeResult reads the CLI's single JSON result object; a stray
// line before it (a warning) is skipped.
func parseClaudeCodeResult(raw []byte) (claudeCodeResult, error) {
	var res claudeCodeResult
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 {
		return res, errors.New("claude printed no result")
	}
	if err := json.Unmarshal(raw, &res); err == nil && res.Type == "result" {
		return res, nil
	}
	lines := bytes.Split(raw, []byte("\n"))
	for i := len(lines) - 1; i >= 0; i-- {
		line := bytes.TrimSpace(lines[i])
		if len(line) == 0 || line[0] != '{' {
			continue
		}
		if err := json.Unmarshal(line, &res); err == nil && res.Type == "result" {
			return res, nil
		}
	}
	return claudeCodeResult{}, fmt.Errorf("claude printed no JSON result: %s", truncate(string(raw), maxErrorDetail))
}

// flattenForCLI turns a conversation into one prompt: `claude -p` takes a
// single message. One user turn (every current caller) passes through as is.
func flattenForCLI(messages []Message) string {
	if len(messages) == 1 && messages[0].Role == "user" {
		return messages[0].Content
	}
	var b strings.Builder
	for _, m := range messages {
		role := strings.ToLower(strings.TrimSpace(m.Role))
		if role == "" {
			role = "user"
		}
		fmt.Fprintf(&b, "[%s]\n%s\n\n", role, m.Content)
	}
	return strings.TrimSpace(b.String())
}

// stripCodeFence unwraps a reply wrapped in one ``` fence.
func stripCodeFence(s string) string {
	t := strings.TrimSpace(s)
	if !strings.HasPrefix(t, "```") || !strings.HasSuffix(t, "```") || len(t) < 6 {
		return s
	}
	t = strings.TrimSuffix(strings.TrimPrefix(t, "```"), "```")
	if i := strings.IndexByte(t, '\n'); i >= 0 && !strings.ContainsAny(t[:i], "{[") {
		t = t[i+1:] // drop the language tag line
	}
	return strings.TrimSpace(t)
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

// limitedBuffer keeps the first max bytes and drops the rest.
type limitedBuffer struct {
	bytes.Buffer
	max int
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	if room := b.max - b.Len(); room > 0 {
		if len(p) > room {
			b.Buffer.Write(p[:room])
		} else {
			b.Buffer.Write(p)
		}
	}
	return len(p), nil
}
