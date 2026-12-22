package huntllm

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

// TestLivePromptCache plays one planning round of six calls against the real
// claude CLI and prints what each call read from the prompt cache. It uses the
// plan of whoever is signed in, so it only runs when asked to:
//
//	HUNT_LIVE_CLAUDE_MODEL=claude-haiku-5-5 CLAUDE_CODE_BIN=... CLAUDE_CODE_OAUTH_TOKEN=... \
//	  go test -run TestLivePromptCache -v ./internal/huntllm
func TestLivePromptCache(t *testing.T) {
	model := os.Getenv("HUNT_LIVE_CLAUDE_MODEL")
	if model == "" {
		t.Skip("HUNT_LIVE_CLAUDE_MODEL is not set")
	}
	const turns = 6
	token, bin := os.Getenv("CLAUDE_CODE_OAUTH_TOKEN"), os.Getenv("CLAUDE_CODE_BIN")
	r := newRig(t, nil)
	t.Setenv("CLAUDE_CODE_OAUTH_TOKEN", token)
	t.Setenv("CLAUDE_CODE_BIN", bin)

	// Text no earlier run can have put in the cache, in the sizes of a real round.
	salt := fmt.Sprint(time.Now().UnixNano())
	filler := func(name string, lines int) string {
		var b strings.Builder
		for i := range lines {
			fmt.Fprintf(&b, "%s %s: endpoint /api/%s/%d answered 200 with an order list of account %d.\n", salt, name, name, i, i*7)
		}
		return b.String()
	}
	msgs := []map[string]any{
		{"role": "system", "content": "You plan the test of a demo shop. Every message of yours calls note once, with a sentence of at most ten words about the newest data, and writes no other text. Never stop doing that.\n" + filler("manual", 250)},
		{"role": "user", "content": "This round's situation:\n" + filler("situation", 120) + "Begin."},
	}
	tools := json.RawMessage(`[{"type":"function","function":{"name":"note","description":"Saves a note.","parameters":{"type":"object","properties":{"text":{"type":"string"}},"required":["text"]}}}]`)
	var in, cached int
	for i := range turns {
		body, _ := marshal(map[string]any{"model": model, "messages": msgs, "tools": tools, "tool_choice": "required"})
		start := time.Now()
		a := r.post(t, "admin", string(body))
		var rep struct {
			Choices []struct {
				Message map[string]any `json:"message"`
			} `json:"choices"`
			Usage struct {
				Prompt  int `json:"prompt_tokens"`
				Output  int `json:"completion_tokens"`
				Details struct {
					Cached int `json:"cached_tokens"`
				} `json:"prompt_tokens_details"`
			} `json:"usage"`
		}
		if err := json.Unmarshal([]byte(a.body), &rep); err != nil || len(rep.Choices) == 0 {
			t.Fatalf("call %d: %d %s", i+1, a.status, clip(a.body, 500))
		}
		in, cached = in+rep.Usage.Prompt, cached+rep.Usage.Details.Cached
		t.Logf("call %d: %6d input, %6d from the cache, %5d new, %4d output, %.1fs", i+1, rep.Usage.Prompt, rep.Usage.Details.Cached,
			rep.Usage.Prompt-rep.Usage.Details.Cached, rep.Usage.Output, time.Since(start).Seconds())
		msg := rep.Choices[0].Message
		msgs = append(msgs, msg)
		calls, _ := msg["tool_calls"].([]any)
		if len(calls) == 0 {
			t.Fatalf("call %d called no tool: %s", i+1, clip(a.body, 500))
		}
		for _, c := range calls {
			msgs = append(msgs, map[string]any{"role": "tool", "tool_call_id": c.(map[string]any)["id"],
				"content": filler(fmt.Sprint("result", i), 40)})
		}
	}
	t.Logf("%s: %d input, %d from the cache, %d new", model, in, cached, in-cached)
}
