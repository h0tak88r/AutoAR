package sidequestion

import (
	"strings"
	"testing"

	"github.com/Autumn-27/norma/llm"
)

// A replayed thinking block, a redacted-thinking payload and a Gemini thought
// signature carry no text, so a text-only estimate sees them as free even
// though the provider receives them on every later turn and bills them as
// input. 12 KB of each is about 3000 tokens at four bytes per token.
func TestEstimateInputTokensCountsReplayOnlyBytes(t *testing.T) {
	payload := strings.Repeat("x", 12000)
	request := func(blocks ...llm.ContentBlock) llm.CompletionRequest {
		return llm.CompletionRequest{Messages: []llm.Message{{Role: llm.RoleAssistant, Content: blocks}}}
	}
	cases := []struct {
		name  string
		req   llm.CompletionRequest
		block llm.ContentBlock
	}{
		{
			name:  "thinking signature",
			req:   request(llm.ContentBlock{Type: llm.BlockThinking, Thinking: "reasoning", Signature: payload}),
			block: llm.ContentBlock{Type: llm.BlockThinking, Thinking: "reasoning"},
		},
		{
			name:  "redacted thinking payload",
			req:   request(llm.ContentBlock{Type: llm.BlockRedactedThinking, Data: payload}),
			block: llm.ContentBlock{Type: llm.BlockRedactedThinking},
		},
		{
			name:  "tool call thought signature",
			req:   request(llm.ContentBlock{Type: llm.BlockToolUse, ID: "call-1", Name: "search", Input: []byte(`{"q":"x"}`), ThoughtSignature: payload}),
			block: llm.ContentBlock{Type: llm.BlockToolUse, ID: "call-1", Name: "search", Input: []byte(`{"q":"x"}`)},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			without := EstimateInputTokens(request(tc.block))
			got := EstimateInputTokens(tc.req) - without
			if got < 3000 {
				t.Fatalf("12 KB of %s added %d tokens, want at least 3000 (without=%d with=%d)", tc.name, got, without, EstimateInputTokens(tc.req))
			}
		})
	}
}

// The same bytes nested in a tool result are counted once, not twice: the
// payload adds its own bytes at four per token and then the estimator's 4/3
// safety factor, and the framing cost is identical on both sides.
func TestEstimateInputTokensCountsNestedReplayBytesOnce(t *testing.T) {
	payload := strings.Repeat("y", 8000)
	nested := func(data string) llm.CompletionRequest {
		return llm.CompletionRequest{Messages: []llm.Message{{Role: llm.RoleUser, Content: []llm.ContentBlock{{
			Type:    llm.BlockToolResult,
			Content: []llm.ContentBlock{{Type: llm.BlockRedactedThinking, Data: data}},
		}}}}}
	}
	want := len(payload) / 4 * 4 / 3
	if got := EstimateInputTokens(nested(payload)) - EstimateInputTokens(nested("")); got != want {
		t.Fatalf("a nested redacted payload added %d tokens, want %d", got, want)
	}
}
