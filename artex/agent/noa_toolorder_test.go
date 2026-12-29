package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/Autumn-27/norma/agentcore"
	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/noa"
	"github.com/Autumn-27/norma/noaadapter"
	"github.com/Autumn-27/norma/tool"
)

func brokenNoaProjection() []llm.Message {
	return []llm.Message{
		llm.UserText("task"),
		{Role: llm.RoleAssistant, Content: []llm.ContentBlock{
			llm.TextBlock("starting"),
			{Type: llm.BlockToolUse, ID: "call_1", Name: "node_detail"},
			{Type: llm.BlockToolUse, ID: "call_2", Name: "Bash"},
		}},
		llm.UserText("[noa summary] older work"),
		{Role: llm.RoleUser, Content: []llm.ContentBlock{
			llm.ToolResultText("call_1", "result 1", false),
			llm.ToolResultText("call_2", "result 2", false),
		}},
		{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("done")}},
	}
}

func TestOrderNoaToolResultsMovesSummaryAfterToolResults(t *testing.T) {
	t.Parallel()
	in := brokenNoaProjection()
	got := orderNoaToolResults(in)

	if len(got) != len(in) {
		t.Fatalf("message count changed: got %d want %d", len(got), len(in))
	}
	if got[2].Role != llm.RoleUser || !hasToolResult(got[2]) {
		t.Fatalf("user message after tool_use is not the tool result: %+v", got[2])
	}
	if got[2].Content[0].Type != llm.BlockToolResult || got[2].Content[0].ToolUseID != "call_1" {
		t.Fatalf("tool results not first: %+v", got[2].Content)
	}
	if got[3].Text() != "[noa summary] older work" {
		t.Fatalf("summary message was not preserved after the tool result: %+v", got[3])
	}
	if in[2].Text() != "[noa summary] older work" {
		t.Fatalf("input slice/message was mutated: %+v", in[2])
	}
}

func TestOrderNoaToolResultsFixesMixedUserMessage(t *testing.T) {
	t.Parallel()
	in := []llm.Message{
		{Role: llm.RoleAssistant, Content: []llm.ContentBlock{
			{Type: llm.BlockToolUse, ID: "call_1", Name: "node_detail"},
		}},
		{Role: llm.RoleUser, Content: []llm.ContentBlock{
			llm.TextBlock("summary first"),
			llm.ToolResultText("call_1", "ok", false),
			llm.TextBlock("more text"),
		}},
	}
	got := orderNoaToolResults(in)
	blocks := got[1].Content
	if len(blocks) != 3 {
		t.Fatalf("content block count = %d, want 3", len(blocks))
	}
	if blocks[0].Type != llm.BlockToolResult || blocks[0].ToolUseID != "call_1" {
		t.Fatalf("tool_result block not first: %+v", blocks)
	}
	if blocks[1].Text != "summary first" || blocks[2].Text != "more text" {
		t.Fatalf("non-result block order changed: %+v", blocks)
	}
}

func TestOrderNoaToolResultsLeavesValidOrderAlone(t *testing.T) {
	t.Parallel()
	in := []llm.Message{
		{Role: llm.RoleAssistant, Content: []llm.ContentBlock{
			{Type: llm.BlockToolUse, ID: "call_1", Name: "node_detail"},
		}},
		{Role: llm.RoleUser, Content: []llm.ContentBlock{
			llm.ToolResultText("call_1", "ok", false),
		}},
	}
	got := orderNoaToolResults(in)
	if got[1].Content[0].Type != llm.BlockToolResult || got[1].Content[0].ToolUseID != "call_1" {
		t.Fatalf("valid order changed: %+v", got[1])
	}
}

type toolOrderTestCompactor struct {
	preCalls int
	viewed   []llm.Message
}

func (c *toolOrderTestCompactor) Pre(_ context.Context, msgs []llm.Message, _ int) []llm.Message {
	c.preCalls++
	return msgs
}
func (c *toolOrderTestCompactor) Reactive(_ context.Context, msgs []llm.Message) ([]llm.Message, bool) {
	return msgs, false
}
func (c *toolOrderTestCompactor) IsOverflow(error) bool { return false }
func (c *toolOrderTestCompactor) View(_ context.Context, msgs []llm.Message) []llm.Message {
	c.viewed = msgs
	return msgs
}

func TestEnableNoaWrapsContextViewWithToolResultOrder(t *testing.T) {
	base := &toolOrderTestCompactor{}
	withNoaEnable(t, func(opts *agentcore.Options, _ noaadapter.Options) error {
		opts.Compactor = base
		return nil
	})
	opts := &agentcore.Options{Provider: &countingProvider{}}
	enableNoa(opts, func() bool { return true }, t.TempDir(), "tool-order", nil)

	cv, ok := opts.Compactor.(harness.ContextView)
	if !ok {
		t.Fatalf("wrapped compactor %T does not implement harness.ContextView", opts.Compactor)
	}
	got := cv.View(context.Background(), brokenNoaProjection())
	if got[2].Role != llm.RoleUser || !hasToolResult(got[2]) {
		t.Fatalf("View did not repair tool_result ordering: %+v", got)
	}
	opts.Compactor.Pre(context.Background(), nil, 0)
	if base.preCalls != 1 {
		t.Fatalf("Pre was not delegated: calls=%d", base.preCalls)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// captureAnthropicMessages runs msgs through Norma's real Anthropic provider
// serialization and returns the decoded messages array from the wire JSON body.
func captureAnthropicMessages(t *testing.T, msgs []llm.Message) []llm.Message {
	t.Helper()
	var captured []byte
	p, err := llm.NewProvider(llm.Config{
		Format:     llm.FormatAnthropic,
		BaseURL:    "https://anthropic.invalid",
		APIKey:     "test-key",
		Model:      "claude-sonnet-4-5",
		MaxRetries: -1,
		HTTPClient: &http.Client{
			Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				var rerr error
				captured, rerr = io.ReadAll(r.Body)
				if rerr != nil {
					return nil, rerr
				}
				respBody := `{"id":"msg_1","type":"message","role":"assistant","content":[{"type":"text","text":"ok"}],"stop_reason":"end_turn","usage":{"input_tokens":1,"output_tokens":1}}`
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     http.Header{"Content-Type": []string{"application/json"}},
					Body:       io.NopCloser(strings.NewReader(respBody)),
				}, nil
			}),
		},
	})
	if err != nil {
		t.Fatalf("llm.NewProvider(anthropic): %v", err)
	}
	if _, _, _, err := p.Complete(context.Background(), llm.CompletionRequest{
		Messages:  msgs,
		MaxTokens: 64,
	}); err != nil {
		t.Fatalf("anthropicProvider.Complete: %v", err)
	}
	var payload struct {
		Messages []llm.Message `json:"messages"`
	}
	if err := json.Unmarshal(captured, &payload); err != nil {
		t.Fatalf("unmarshal Anthropic body: %v\nbody=%s", err, string(captured))
	}
	return payload.Messages
}

// assertAnthropicToolPairing verifies strict Anthropic invariants on the wire:
// alternating roles, every tool_use answered in the immediately following user
// message, and every tool_result placed before any non-tool_result block.
func assertAnthropicToolPairing(t *testing.T, wire []llm.Message) {
	t.Helper()
	for i, m := range wire {
		if i > 0 && wire[i-1].Role == m.Role {
			t.Fatalf("adjacent same-role messages at %d and %d (%s)", i-1, i, m.Role)
		}
		if m.Role != llm.RoleAssistant {
			continue
		}
		var useIDs []string
		for _, b := range m.Content {
			if b.Type == llm.BlockToolUse {
				useIDs = append(useIDs, b.ID)
			}
		}
		if len(useIDs) == 0 {
			continue
		}
		if i+1 >= len(wire) || wire[i+1].Role != llm.RoleUser {
			t.Fatalf("assistant tool_use message %d (%v) not immediately followed by user message", i, useIDs)
		}
		next := wire[i+1]
		seenNonResult := false
		gotResults := map[string]bool{}
		for bi, b := range next.Content {
			if b.Type == llm.BlockToolResult {
				if seenNonResult {
					t.Fatalf("user message %d has tool_result %q at block %d after non-result block: %+v", i+1, b.ToolUseID, bi, next.Content)
				}
				gotResults[b.ToolUseID] = true
			} else {
				seenNonResult = true
			}
		}
		for _, id := range useIDs {
			if !gotResults[id] {
				t.Fatalf("tool_use %q in message %d missing tool_result in immediately following user message %d: %+v", id, i, i+1, next.Content)
			}
		}
	}
}

func findCompressTool(t *testing.T, tools []tool.CoreTool) tool.CoreTool {
	t.Helper()
	for _, tl := range tools {
		if tl.Name() == noa.CompressToolName {
			return tl
		}
	}
	t.Fatalf("Compress tool not registered in opts.Tools")
	return nil
}

func TestNoaRealCompressionSplitAssistantTurnLiveAndReload(t *testing.T) {
	t.Parallel()
	archiveRoot := t.TempDir()
	sessionID := "split-turn-reload"
	longMiddle := strings.Repeat("detailed intermediate analysis for host alpha.example ", 160) // ~8480 chars
	summaryBody := "Compressed the verbose intermediate analysis between the two tool calls for host alpha.example while keeping both tool calls active."

	// Enough trailing turns and tokens (> PreserveRecentMessages=5 and
	// PreserveRecentTokens=5000) so m00003 sits outside NOA's protected tail.
	tailPad := strings.Repeat("recent trailing context for follow-up verification ", 120) // ~6120 chars
	history := []llm.Message{
		llm.UserText("inspect host alpha.example and collect details"),
		{Role: llm.RoleAssistant, Content: []llm.ContentBlock{
			{Type: llm.BlockToolUse, ID: "call_A", Name: "node_detail", Input: json.RawMessage(`{"id":1}`)},
			llm.TextBlock(longMiddle),
			{Type: llm.BlockToolUse, ID: "call_B", Name: "list_findings", Input: json.RawMessage(`{"host":"alpha.example"}`)},
		}},
		{Role: llm.RoleUser, Content: []llm.ContentBlock{
			llm.ToolResultText("call_A", "node 1 details", false),
			llm.ToolResultText("call_B", "finding lookup failed", true),
		}},
		{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("step 1 complete " + tailPad)}},
		llm.UserText("continue to step 2 " + tailPad),
		{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("step 2 complete " + tailPad)}},
		llm.UserText("continue to step 3 " + tailPad),
		{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("step 3 complete " + tailPad)}},
		llm.UserText("continue to step 4"),
		{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("step 4 complete")}},
	}

	origJSON, err := json.Marshal(history)
	if err != nil {
		t.Fatalf("marshal orig history: %v", err)
	}

	opts := &agentcore.Options{Provider: &countingProvider{}}
	enableNoa(opts, func() bool { return true }, archiveRoot, sessionID, nil)
	cv, ok := opts.Compactor.(harness.ContextView)
	if !ok {
		t.Fatalf("compactor %T does not implement harness.ContextView", opts.Compactor)
	}

	// First View populates NOA's ref map (m00001=user, m00002=call_A, m00003=longMiddle, m00004=call_B).
	_ = cv.View(context.Background(), history)

	compressTool := findCompressTool(t, opts.Tools)
	compressArgs, err := json.Marshal(map[string]any{
		"content": []map[string]string{
			{
				"topic":   "Middle assistant notes",
				"startId": "m00003",
				"endId":   "m00003",
				"summary": summaryBody,
			},
		},
	})
	if err != nil {
		t.Fatalf("marshal compress args: %v", err)
	}
	res, err := compressTool.Call(context.Background(), compressArgs, &tool.ToolContext{ToolUseID: "compress_1"})
	if err != nil {
		t.Fatalf("Compress tool error: %v", err)
	}
	if res.IsError {
		t.Fatalf("Compress tool returned error result: %+v", res.Content)
	}
	panelText := ""
	for _, b := range res.Content {
		panelText += b.Text
	}
	if !strings.Contains(panelText, "b1(T1)=m00003") {
		t.Fatalf("expected Compress to create block b1 for m00003, got panel:\n%s", panelText)
	}

	verifyView := func(label string, viewMsgs []llm.Message) {
		t.Helper()
		wire := captureAnthropicMessages(t, viewMsgs)
		assertAnthropicToolPairing(t, wire)

		if len(wire) < 3 {
			t.Fatalf("%s: unexpected wire message count %d", label, len(wire))
		}
		asst := wire[1]
		if asst.Role != llm.RoleAssistant {
			t.Fatalf("%s: wire[1] role=%s, want assistant", label, asst.Role)
		}
		var callIDs []string
		for _, b := range asst.Content {
			if b.Type == llm.BlockToolUse {
				callIDs = append(callIDs, b.ID)
			}
		}
		if len(callIDs) != 2 || callIDs[0] != "call_A" || callIDs[1] != "call_B" {
			t.Fatalf("%s: expected call_A and call_B reunited in wire[1], got calls=%v blocks=%+v", label, callIDs, asst.Content)
		}

		user := wire[2]
		if user.Role != llm.RoleUser {
			t.Fatalf("%s: wire[2] role=%s, want user", label, user.Role)
		}
		if len(user.Content) < 3 {
			t.Fatalf("%s: wire[2] expected [result A, result B, summary], got %+v", label, user.Content)
		}
		if user.Content[0].Type != llm.BlockToolResult || user.Content[0].ToolUseID != "call_A" || user.Content[0].IsError {
			t.Fatalf("%s: wire[2].Content[0] want non-error result call_A, got %+v", label, user.Content[0])
		}
		if user.Content[1].Type != llm.BlockToolResult || user.Content[1].ToolUseID != "call_B" || !user.Content[1].IsError {
			t.Fatalf("%s: wire[2].Content[1] want error result call_B, got %+v", label, user.Content[1])
		}
		if user.Content[2].Type != llm.BlockText || !strings.HasPrefix(user.Content[2].Text, noa.SummaryHeader) || !strings.Contains(user.Content[2].Text, summaryBody) {
			t.Fatalf("%s: wire[2].Content[2] want NOA summary after tool results, got %+v", label, user.Content[2])
		}
	}

	// Confirm the raw NOA projection actually splits call_A and call_B across
	// the synthetic summary before our wrapper repairs it.
	nc, ok := opts.Compactor.(*noaCompactor)
	if !ok {
		t.Fatalf("compactor %T is not *noaCompactor", opts.Compactor)
	}
	rawView := nc.view(context.Background(), history)
	if len(rawView) < 5 ||
		rawView[1].Role != llm.RoleAssistant ||
		rawView[2].Role != llm.RoleUser || !strings.HasPrefix(rawView[2].Text(), noa.SummaryHeader) ||
		rawView[3].Role != llm.RoleAssistant {
		t.Fatalf("expected raw NOA view to split assistant turn across synthetic summary, got %+v", rawView[:min(len(rawView), 5)])
	}

	// 1. Live view after compression.
	liveView := cv.View(context.Background(), history)
	verifyView("live", liveView)

	// 2. Reloaded session from disk (fresh enableNoa on same archiveRoot + sessionID).
	reloadedOpts := &agentcore.Options{Provider: &countingProvider{}}
	enableNoa(reloadedOpts, func() bool { return true }, archiveRoot, sessionID, nil)
	reloadedCV, ok := reloadedOpts.Compactor.(harness.ContextView)
	if !ok {
		t.Fatalf("reloaded compactor %T does not implement harness.ContextView", reloadedOpts.Compactor)
	}
	reloadedView := reloadedCV.View(context.Background(), history)
	verifyView("reloaded", reloadedView)

	// 3. Original history must remain completely untouched.
	afterJSON, err := json.Marshal(history)
	if err != nil {
		t.Fatalf("marshal after history: %v", err)
	}
	if !bytes.Equal(origJSON, afterJSON) {
		t.Fatalf("input history was mutated")
	}
}

func TestOrderNoaToolResultsStablyPartitionsContiguousMixedUserRun(t *testing.T) {
	t.Parallel()
	in := []llm.Message{
		llm.UserText("task"),
		{Role: llm.RoleAssistant, Content: []llm.ContentBlock{
			{Type: llm.BlockToolUse, ID: "call_A", Name: "node_detail", Input: json.RawMessage(`{}`)},
			{Type: llm.BlockToolUse, ID: "call_B", Name: "list_findings", Input: json.RawMessage(`{}`)},
		}},
		llm.UserText(noa.SummaryHeader + "\nsummary text"),
		{Role: llm.RoleUser, Content: []llm.ContentBlock{
			llm.ToolResultText("call_A", "result A", false),
			llm.TextBlock("mid note"),
		}},
		{Role: llm.RoleUser, Content: []llm.ContentBlock{
			llm.ToolResultText("call_B", "result B err", true),
		}},
		{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("done")}},
	}

	inJSON, err := json.Marshal(in)
	if err != nil {
		t.Fatalf("marshal input: %v", err)
	}

	got := orderNoaToolResults(in)
	wire := captureAnthropicMessages(t, got)
	assertAnthropicToolPairing(t, wire)

	blocks := wire[2].Content
	if len(blocks) != 4 {
		t.Fatalf("expected 4 blocks in merged Anthropic user message, got %d: %+v", len(blocks), blocks)
	}
	if blocks[0].Type != llm.BlockToolResult || blocks[0].ToolUseID != "call_A" || blocks[0].IsError {
		t.Fatalf("block 0 want non-error tool_result call_A, got %+v", blocks[0])
	}
	if blocks[1].Type != llm.BlockToolResult || blocks[1].ToolUseID != "call_B" || !blocks[1].IsError {
		t.Fatalf("block 1 want error tool_result call_B, got %+v", blocks[1])
	}
	if blocks[2].Type != llm.BlockText || blocks[2].Text != noa.SummaryHeader+"\nsummary text" {
		t.Fatalf("block 2 want summary text first among non-results, got %+v", blocks[2])
	}
	if blocks[3].Type != llm.BlockText || blocks[3].Text != "mid note" {
		t.Fatalf("block 3 want mid note second among non-results, got %+v", blocks[3])
	}

	// Idempotent on second pass and non-mutating on input.
	got2 := orderNoaToolResults(got)
	wire2 := captureAnthropicMessages(t, got2)
	b1, _ := json.Marshal(wire)
	b2, _ := json.Marshal(wire2)
	if !bytes.Equal(b1, b2) {
		t.Fatalf("second pass changed output:\nfirst:  %s\nsecond: %s", b1, b2)
	}
	afterInJSON, _ := json.Marshal(in)
	if !bytes.Equal(inJSON, afterInJSON) {
		t.Fatalf("input slice was mutated")
	}
}

func TestOrderNoaToolResultsDoesNotMergeDistinctTurnsOrCrossUserInstruction(t *testing.T) {
	t.Parallel()
	orig := []llm.Message{
		llm.UserText("start"),
		{Role: llm.RoleAssistant, Content: []llm.ContentBlock{
			{Type: llm.BlockToolUse, ID: "call_1", Name: "node_detail", Input: json.RawMessage(`{}`)},
		}},
		{Role: llm.RoleUser, Content: []llm.ContentBlock{
			llm.ToolResultText("call_1", "res 1", false),
		}},
		llm.UserText("real user instruction"),
		{Role: llm.RoleAssistant, Content: []llm.ContentBlock{
			{Type: llm.BlockToolUse, ID: "call_2", Name: "list_findings", Input: json.RawMessage(`{}`)},
		}},
		{Role: llm.RoleUser, Content: []llm.ContentBlock{
			llm.ToolResultText("call_2", "res 2", false),
		}},
	}

	// Even with a synthetic summary injected between distinct turns, calls from
	// separate original turns must not be merged together.
	projected := []llm.Message{
		orig[0],
		orig[1],
		llm.UserText(noa.SummaryHeader + "\nturn 1 summary"),
		orig[2],
		orig[3],
		orig[4],
		orig[5],
	}

	got := orderNoaToolResultsWithHistory(projected, orig)
	wire := captureAnthropicMessages(t, got)
	assertAnthropicToolPairing(t, wire)

	// Assistant turn 1 (wire[1]) keeps only call_1; turn 2 (wire[3]) keeps only call_2.
	if len(wire) != 5 {
		t.Fatalf("expected 5 alternating wire messages, got %d: %+v", len(wire), wire)
	}
	if len(wire[1].Content) != 1 || wire[1].Content[0].ID != "call_1" {
		t.Fatalf("turn 1 assistant altered: %+v", wire[1].Content)
	}
	if len(wire[3].Content) != 1 || wire[3].Content[0].ID != "call_2" {
		t.Fatalf("turn 2 assistant altered: %+v", wire[3].Content)
	}
	// Turn 1 user message has [res 1, summary, real user instruction] in order.
	if len(wire[2].Content) != 3 ||
		wire[2].Content[0].ToolUseID != "call_1" ||
		!strings.HasPrefix(wire[2].Content[1].Text, noa.SummaryHeader) ||
		wire[2].Content[2].Text != "real user instruction" {
		t.Fatalf("turn 1 user message order wrong: %+v", wire[2].Content)
	}
}

func TestOrderNoaToolResultsReunitesLeadingThinkingAndTrailingTextOfSameTurn(t *testing.T) {
	t.Parallel()
	orig := []llm.Message{
		llm.UserText("start"),
		{Role: llm.RoleAssistant, Content: []llm.ContentBlock{
			{Type: llm.BlockThinking, Thinking: "plan", Signature: "sig_1"},
			llm.TextBlock("long pre-call text"),
			{Type: llm.BlockToolUse, ID: "call_1", Name: "node_detail", Input: json.RawMessage(`{}`)},
			llm.TextBlock("long post-call text"),
			llm.TextBlock("short tail note"),
		}},
		{Role: llm.RoleUser, Content: []llm.ContentBlock{
			llm.ToolResultText("call_1", "res 1", false),
		}},
	}

	projected := []llm.Message{
		orig[0],
		{Role: llm.RoleAssistant, Content: []llm.ContentBlock{orig[1].Content[0]}},
		llm.UserText(noa.SummaryHeader + "\nsummary 1"),
		{Role: llm.RoleAssistant, Content: []llm.ContentBlock{orig[1].Content[2]}},
		llm.UserText(noa.SummaryHeader + "\nsummary 2"),
		{Role: llm.RoleAssistant, Content: []llm.ContentBlock{orig[1].Content[4]}},
		orig[2],
	}

	got := orderNoaToolResultsWithHistory(projected, orig)
	if len(got) != 5 {
		t.Fatalf("expected 5 messages (user, reunited assistant, tool_result, summary1, summary2), got %d: %+v", len(got), got)
	}
	asst := got[1]
	if asst.Role != llm.RoleAssistant || len(asst.Content) != 3 {
		t.Fatalf("expected 3 blocks in reunited assistant turn, got %+v", asst)
	}
	if asst.Content[0].Type != llm.BlockThinking || asst.Content[0].Signature != "sig_1" ||
		asst.Content[1].Type != llm.BlockToolUse || asst.Content[1].ID != "call_1" ||
		asst.Content[2].Type != llm.BlockText || asst.Content[2].Text != "short tail note" {
		t.Fatalf("unexpected reunited assistant blocks: %+v", asst.Content)
	}

	wire := captureAnthropicMessages(t, got)
	assertAnthropicToolPairing(t, wire)
	if len(wire[2].Content) != 3 ||
		wire[2].Content[0].ToolUseID != "call_1" ||
		wire[2].Content[1].Text != noa.SummaryHeader+"\nsummary 1" ||
		wire[2].Content[2].Text != noa.SummaryHeader+"\nsummary 2" {
		t.Fatalf("deferred summaries out of order after tool result: %+v", wire[2].Content)
	}
}
