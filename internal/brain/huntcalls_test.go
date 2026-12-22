package brain

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestParseClaudeReset(t *testing.T) {
	now := time.Date(2026, 12, 22, 13, 0, 0, 0, time.UTC)
	for text, want := range map[string]string{
		"You've hit your session limit · resets 3:45pm (UTC)":         "2026-12-22T15:45:00Z",
		"You've hit your session limit · resets 12am (UTC)":           "2026-12-23T00:00:00Z",
		"You've hit your weekly limit · resets Dec 24 at 3pm (UTC)":   "2026-12-24T15:00:00Z",
		"You've hit your weekly limit · resets Jan 2, 9am (UTC)":      "2027-01-02T09:00:00Z",
		"You've hit your session limit · resets 5pm (Africa/Nairobi)": "2026-12-22T14:00:00Z",
		"Claude AI usage limit reached|1766422800":                    "2025-12-22T17:00:00Z",
		"You've hit your session limit":                               "",
	} {
		got := ""
		if r := parseClaudeReset(text, now); !r.IsZero() {
			got = r.UTC().Format(time.RFC3339)
		}
		if got != want {
			t.Errorf("%q: %s, want %s", text, got, want)
		}
	}
}

func TestClassifyClaudeError(t *testing.T) {
	at := func(text, out string) *ClaudeError {
		return classifyClaudeError(claudeCodeResult{Result: text}, []byte(out), time.Now())
	}
	e := at("limit", `{"type":"rate_limit_event","rate_limit_info":{"status":"rejected","resetsAt":1800000000,"rateLimitType":"seven_day_opus"}}`)
	if !e.Limited || !e.ModelOnly || e.ResetsAt.Unix() != 1800000000 {
		t.Errorf("rejected event = %+v", e)
	}
	if e = at("overloaded", `{"type":"rate_limit_event","rate_limit_info":{"status":"allowed_warning","resetsAt":1800000000}}`); e.Limited {
		t.Errorf("a warning is not a limit: %+v", e)
	}
	if e = at("Prompt is too long", ""); e.Limited || e.Refused || e.Auth {
		t.Errorf("other error = %+v", e)
	}
}

func TestRunClaudeCodeKeepsTheIsolation(t *testing.T) {
	dir := fakeClaude(t, printJSON(`{"type":"assistant","message":{"model":"claude-x-1"}}`+"\n"+fakeClaudeOK))
	t.Setenv("DEEPSEEK_API_KEY", "sk-parent-deepseek")
	call := ClaudeCall{Model: "claude-x", System: "sys", Blocks: []string{"a", "b"}}
	if _, err := RunClaudeCode(context.Background(), call); !errors.Is(err, errAdminOnly) || ranFake(dir) {
		t.Fatalf("without an admin: %v", err)
	}
	r, err := RunClaudeCode(WithAdmin(context.Background()), call)
	if err != nil || r.Text != "from-claude" || r.Model != "claude-x-1" || r.PromptTokens != 16 || r.CachedTokens != 5 {
		t.Fatalf("reply = %+v, %v", r, err)
	}
	env := readFile(t, filepath.Join(dir, "env"))
	if strings.Contains(env, "sk-parent") || !strings.Contains(env, "CLAUDE_CODE_DISABLE_ATTACHMENTS=1") {
		t.Errorf("env = %s", env)
	}
	if args := readFile(t, filepath.Join(dir, "args")); !strings.Contains(args, "--tools\n\n--disallowedTools\nmcp__*\n--strict-mcp-config\n") {
		t.Errorf("args = %s", args)
	}
	if in := readFile(t, filepath.Join(dir, "stdin")); in != `{"type":"user","message":{"role":"user","content":[{"type":"text","text":"a"},{"type":"text","text":"b"}]}}`+"\n" {
		t.Errorf("stdin = %s", in)
	}
}

func TestScrub(t *testing.T) {
	t.Setenv("DEEPSEEK_API_KEY", "plainkey1234")
	p, _ := ProviderByID("deepseek")
	got := p.Scrub("bad plainkey1234, sk-or-v1-0123456789, ****abcd in the user_message field")
	if strings.Contains(got, "1234") || strings.Contains(got, "abcd") || !strings.Contains(got, "user_message") {
		t.Fatalf("Scrub = %q", got)
	}
}
