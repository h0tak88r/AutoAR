package brain

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const fakeClaudeOK = `{"type":"result","subtype":"success","is_error":false,"result":"from-claude","usage":{"input_tokens":10,"output_tokens":2,"cache_read_input_tokens":5,"cache_creation_input_tokens":1}}`

// fakeClaude installs a stand-in `claude` CLI that records its arguments,
// environment, working directory, stdin and system-prompt file into dir, then
// runs tail (shell). The tests never reach the real CLI or a real plan.
func fakeClaude(t *testing.T, tail string) (dir string) {
	t.Helper()
	dir = t.TempDir()
	script := `#!/bin/sh
d='` + dir + `'
printf '%s\n' "$@" > "$d/args"
env > "$d/env"
pwd > "$d/pwd"
cat > "$d/stdin"
prev=""
for a in "$@"; do
  if [ "$prev" = "--system-prompt-file" ]; then cat "$a" > "$d/system"; fi
  prev="$a"
done
` + tail + "\n"
	path := filepath.Join(dir, "claude")
	if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv(ClaudeCodeBinEnv, path)
	t.Setenv(ClaudeCodeTokenEnv, "cc-fixture-token")
	t.Setenv(ClaudeCodeModelEnv, "")
	return dir
}

func printJSON(obj string) string { return "cat <<'JSON'\n" + obj + "\nJSON" }

func ranFake(dir string) bool {
	_, err := os.Stat(filepath.Join(dir, "args"))
	return err == nil
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// apiProvider points the active provider (DeepSeek) at a server answering text.
func apiProvider(t *testing.T, text string) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"choices":[{"message":{"role":"assistant","content":"`+text+`"}}]}`)
	}))
	t.Cleanup(srv.Close)
	withProvider(t, "deepseek", func(p *Provider) { p.endpoint = srv.URL })
	t.Setenv(ProviderEnv, "")
	t.Setenv(FallbackEnv, "")
	t.Setenv("DEEPSEEK_API_KEY", "sk-test")
}

func TestClaudeCodeServesOnlyAdminCalls(t *testing.T) {
	dir := fakeClaude(t, printJSON(fakeClaudeOK))
	apiProvider(t, "from-api")

	out, err := Complete(context.Background(), "sys", "hi", Options{})
	if err != nil || out != "from-api" {
		t.Fatalf("non-admin call = %q, %v; want the active provider", out, err)
	}
	if ranFake(dir) {
		t.Fatal("a call no admin started ran the Claude Code CLI")
	}
	out, err = Complete(WithAdmin(context.Background()), "sys", "hi", Options{})
	if err != nil || out != "from-claude" {
		t.Fatalf("admin call = %q, %v; want Claude Code first", out, err)
	}
}

func TestClaudeCodeFailureFallsBackToChain(t *testing.T) {
	fakeClaude(t, printJSON(`{"type":"result","subtype":"success","is_error":true,"result":"You've hit your session limit · resets 3:45pm"}`)+"\nexit 1")
	apiProvider(t, "from-api")
	out, err := Complete(WithAdmin(context.Background()), "sys", "hi", Options{})
	if err != nil || out != "from-api" {
		t.Fatalf("admin call after a Claude Code limit = %q, %v; want the active provider", out, err)
	}
}

func TestClaudeCodeRunsSandboxed(t *testing.T) {
	dir := fakeClaude(t, printJSON(`{"type":"result","subtype":"success","is_error":false,"result":"`+"```json\\n{\\\"ok\\\":true}\\n```"+`"}`))
	t.Setenv("ANTHROPIC_API_KEY", "sk-parent-key")
	t.Setenv("DEEPSEEK_API_KEY", "sk-parent-deepseek")
	p, _ := ProviderByID(ClaudeCodeID)

	r, err := p.ChatReply(WithAdmin(context.Background()), "be terse", []Message{{Role: "user", Content: "the prompt"}}, Options{JSON: true})
	if err != nil {
		t.Fatalf("ChatReply: %v", err)
	}
	if r.Text != `{"ok":true}` {
		t.Fatalf("reply = %q, want the code fence stripped", r.Text)
	}
	args := strings.Split(strings.TrimRight(readFile(t, filepath.Join(dir, "args")), "\n"), "\n")
	argAfter := func(flag string) (string, bool) {
		for i := 0; i+1 < len(args); i++ {
			if args[i] == flag {
				return args[i+1], true
			}
		}
		return "", false
	}
	if args[0] != "-p" {
		t.Fatalf("first arg = %q, want -p", args[0])
	}
	for flag, want := range map[string]string{"--tools": "", "--disallowedTools": "mcp__*", "--model": "opus", "--output-format": "stream-json", "--max-turns": "1"} {
		if got, ok := argAfter(flag); !ok || got != want {
			t.Errorf("%s = %q (present %v), want %q", flag, got, ok, want)
		}
	}
	joined := " " + strings.Join(args, " ") + " "
	for _, flag := range []string{" --strict-mcp-config ", " --no-session-persistence "} {
		if !strings.Contains(joined, flag) {
			t.Errorf("missing %s in %q", strings.TrimSpace(flag), joined)
		}
	}
	if strings.Contains(joined, " --bare ") {
		t.Error("--bare ignores CLAUDE_CODE_OAUTH_TOKEN")
	}
	env := readFile(t, filepath.Join(dir, "env"))
	if !strings.Contains(env, "CLAUDE_CODE_OAUTH_TOKEN=cc-fixture-token\n") {
		t.Error("token not passed to the CLI")
	}
	for _, leaked := range []string{"ANTHROPIC_API_KEY", "DEEPSEEK_API_KEY", "sk-parent"} {
		if strings.Contains(env, leaked) {
			t.Errorf("parent secret %s reached the CLI env", leaked)
		}
	}
	home, _ := os.UserHomeDir()
	if strings.Contains(env, "HOME="+home+"\n") {
		t.Error("CLI ran with the real HOME; settings and CLAUDE.md could load")
	}
	if got := readFile(t, filepath.Join(dir, "stdin")); got != "the prompt" {
		t.Errorf("stdin = %q", got)
	}
	if sys := readFile(t, filepath.Join(dir, "system")); !strings.HasPrefix(sys, "be terse") || !strings.Contains(sys, "JSON object only") {
		t.Errorf("system prompt file = %q", sys)
	}
	if _, err := os.Stat(strings.TrimSpace(readFile(t, filepath.Join(dir, "pwd")))); err == nil {
		t.Error("the per-call HOME was not removed")
	}
}

func TestClaudeCodeRefusesNonAdminDirectCall(t *testing.T) {
	dir := fakeClaude(t, printJSON(fakeClaudeOK))
	p, _ := ProviderByID(ClaudeCodeID)
	if _, err := p.ChatReply(context.Background(), "s", []Message{{Role: "user", Content: "x"}}, Options{}); !errors.Is(err, errAdminOnly) {
		t.Fatalf("err = %v, want errAdminOnly", err)
	}
	if ranFake(dir) {
		t.Fatal("CLI ran for a non-admin call")
	}
}

func TestClaudeCodeScrubsTokenFromErrors(t *testing.T) {
	fakeClaude(t, `echo "auth failed for $CLAUDE_CODE_OAUTH_TOKEN" >&2; exit 1`)
	p, _ := ProviderByID(ClaudeCodeID)
	_, err := p.ChatReply(WithAdmin(context.Background()), "s", []Message{{Role: "user", Content: "x"}}, Options{})
	if err == nil || strings.Contains(err.Error(), "cc-fixture-token") {
		t.Fatalf("err = %v, want an error without the token", err)
	}
}

func TestClaudeCodeIsNeverActiveOrFallback(t *testing.T) {
	t.Setenv(ProviderEnv, ClaudeCodeID)
	if got := Active().ID; got == ClaudeCodeID {
		t.Fatal("Claude Code became the active provider")
	}
	if _, err := NormalizeFallback("openrouter," + ClaudeCodeID); err == nil {
		t.Fatal("Claude Code accepted as a fallback")
	}
	t.Setenv(FallbackEnv, ClaudeCodeID+",openrouter")
	for _, p := range Fallbacks() {
		if p.ID == ClaudeCodeID {
			t.Fatal("Claude Code listed in Fallbacks()")
		}
	}
	p, ok := ProviderByID(ClaudeCodeID)
	if !ok || !p.AdminOnly() || p.SupportsTools() || p.SupportsModelList() {
		t.Fatalf("registry entry = %+v", p)
	}
}

func TestParseClaudeCodeResultSkipsNoise(t *testing.T) {
	res, err := parseClaudeCodeResult([]byte("warning: something\n" + fakeClaudeOK + "\n"))
	if err != nil || res.Result != "from-claude" || res.Usage.CacheReadInputTokens != 5 {
		t.Fatalf("res = %+v, err = %v", res, err)
	}
	if _, err := parseClaudeCodeResult([]byte("not json")); err == nil {
		t.Fatal("garbage parsed")
	}
}

func TestClaudeCodeAnsweredModel(t *testing.T) {
	for usage, want := range map[string]string{
		`{"claude-real-9":{}}`:             "claude-real-9",
		`{"claude-real-9":{},"helper":{}}`: "opus", // several: the one asked for
		`{}`:                               "opus",
	} {
		var r claudeCodeResult
		if err := json.Unmarshal([]byte(`{"type":"result","modelUsage":`+usage+`}`), &r); err != nil {
			t.Fatal(err)
		}
		if got := r.answeredModel("opus"); got != want {
			t.Errorf("%s: %q, want %q", usage, got, want)
		}
	}
}
