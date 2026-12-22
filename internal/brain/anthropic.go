package brain

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/anthropics/anthropic-sdk-go/v2"
	"github.com/anthropics/anthropic-sdk-go/v2/option"
	"github.com/anthropics/anthropic-sdk-go/v2/packages/param"
)

// The Anthropic API provider calls Claude through the official Go SDK with a
// Claude Console key. The monthly API credits of a Max, Ultra or Team plan can
// pay for it. The credits are one person's, so like Claude Code it serves only
// calls an admin starts (WithAdminRequest) and is never active or a fallback.
const (
	AnthropicID       = "anthropic"
	AnthropicKeyEnv   = "ANTHROPIC_API_KEY"
	AnthropicModelEnv = "ANTHROPIC_MODEL"

	anthropicReplyTokens    = 16000 // reply cap when the caller sets none
	anthropicThinkingTokens = 16000 // added on top: max_tokens counts thinking too
)

type adminRequestCtxKey struct{}

// WithAdminRequest is WithAdmin for a request an admin sent from the dashboard,
// and the only mark that lets a call spend the admin's API credits. WithAdmin
// alone is not enough: the hunt engine puts it on its own calls, and members
// can start hunts.
func WithAdminRequest(ctx context.Context) context.Context {
	return context.WithValue(WithAdmin(ctx), adminRequestCtxKey{}, true)
}

// IsAdminRequest reports whether ctx carries the WithAdminRequest mark.
func IsAdminRequest(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	v, _ := ctx.Value(adminRequestCtxKey{}).(bool)
	return v
}

func (p Provider) anthropicClient() (anthropic.Client, error) {
	key := p.Key()
	if key == "" {
		return anthropic.Client{}, fmt.Errorf("%w: %s has no API key — add it in Settings ▸ AI Providers", errNotConfigured, p.Name)
	}
	// The SDK sends a key as a bearer token, so a plan token pasted here would
	// reach the API too. A plan works only through the claude CLI.
	if strings.HasPrefix(key, "sk-ant-oat") || key == claudeCodeProvider.Key() {
		return anthropic.Client{}, fmt.Errorf("%s has a Claude Code token instead of an API key — create a key in the Claude Console", p.Name)
	}
	return anthropic.NewClient(
		option.WithoutEnvironmentDefaults(), // only the saved key and the real endpoint
		option.WithAPIKey(key),
		option.WithBaseURL(p.endpoint),
		option.WithHTTPClient(httpClient),
	), nil
}

// anthropicReply runs one completion. It streams, so a long reply cannot hit an
// idle timeout on the way.
func (p Provider) anthropicReply(ctx context.Context, system string, messages []Message, opt Options) (Reply, error) {
	if !IsAdminRequest(ctx) {
		return Reply{}, fmt.Errorf("%s: %w — it only serves calls an admin starts", p.Name, errAdminOnly)
	}
	client, err := p.anthropicClient()
	if err != nil {
		return Reply{}, err
	}
	timeout := opt.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	model := p.Model()
	start := time.Now()
	stream := client.Beta.Messages.NewStreaming(ctx, p.anthropicRequest(model, system, messages, opt))
	defer stream.Close()
	var msg anthropic.BetaMessage
	inputs := map[int64]string{} // tool inputs as sent: Accumulate turns a broken one into {}
	for err == nil && stream.Next() {
		event := stream.Current()
		inputs[event.Index] += event.Delta.PartialJSON
		err = msg.Accumulate(event)
	}
	if err == nil {
		err = stream.Err()
	}
	var reply Reply
	if err != nil {
		err = scrubKey(anthropicError(err), p.Key())
	} else {
		reply, err = readAnthropic(msg, inputs, opt)
	}

	u := Usage{Time: start, Provider: p.ID, Model: firstNonEmpty(msg.Model, model), Feature: opt.Feature,
		LatencyMS: time.Since(start).Milliseconds(), OK: err == nil,
		PromptTokens:     int(msg.Usage.InputTokens + msg.Usage.CacheReadInputTokens + msg.Usage.CacheCreationInputTokens),
		CacheHitTokens:   int(msg.Usage.CacheReadInputTokens),
		CompletionTokens: int(msg.Usage.OutputTokens),
		ReasoningTokens:  int(msg.Usage.OutputTokensDetails.ThinkingTokens)}
	if err != nil {
		u.Error = truncate(err.Error(), 300)
	}
	emitUsage(u)
	if err != nil {
		return Reply{}, fmt.Errorf("%s (%s): %w", p.Name, model, err)
	}
	NoteServed(ctx, p.ID, u.Model)
	return reply, nil
}

// preAdaptive matches the Claude models before 4.6, which refuse adaptive
// thinking. They run without thinking.
var preAdaptive = regexp.MustCompile(`^claude-(3|(opus|sonnet|haiku)-4(-[0-5])?(-\d{8})?$)`)

func (p Provider) anthropicRequest(model, system string, messages []Message, opt Options) anthropic.BetaMessageNewParams {
	req := anthropic.BetaMessageNewParams{
		Model: model,
		// When a safety classifier declines the request, the API retries it on
		// the model Anthropic recommends for that kind of refusal.
		Fallbacks: anthropic.BetaFallbacksParamOfDefault(),
		Betas:     []anthropic.AnthropicBeta{anthropic.AnthropicBetaServerSideFallback2026_07_01},
	}
	maxTokens := opt.MaxTokens
	if maxTokens <= 0 {
		maxTokens = anthropicReplyTokens
	}
	if !preAdaptive.MatchString(model) {
		req.Thinking = anthropic.BetaThinkingConfigParamUnion{OfAdaptive: &anthropic.BetaThinkingConfigAdaptiveParam{}}
		maxTokens += anthropicThinkingTokens
	}
	req.MaxTokens = int64(min(maxTokens, p.maxOutput))

	if opt.JSON && len(opt.Tools) == 0 {
		system += "\n\nReply with one JSON object only: no prose and no code fences."
	}
	if system = strings.TrimSpace(system); system != "" {
		// The callers' system prompts are fixed, so this caches them and the tools.
		req.System = []anthropic.BetaTextBlockParam{{Text: system, CacheControl: anthropic.NewBetaCacheControlEphemeralParam()}}
	}
	for _, m := range messages {
		if strings.TrimSpace(m.Content) == "" {
			continue // the API refuses an empty text block
		}
		block := anthropic.NewBetaTextBlock(m.Content)
		if m.Role == "assistant" {
			req.Messages = append(req.Messages, anthropic.BetaMessageParam{OfAssistant: &anthropic.BetaAssistantMessageParam{
				Content: []anthropic.BetaContentBlockParamUnion{block}}})
			continue
		}
		req.Messages = append(req.Messages, anthropic.NewBetaUserMessage(block))
	}
	for _, t := range opt.Tools {
		req.Tools = append(req.Tools, anthropic.BetaToolUnionParam{OfTool: &anthropic.BetaToolParam{
			Name:                t.Name,
			Description:         anthropic.String(t.Description),
			InputSchema:         param.Override[anthropic.BetaToolInputSchemaParam](t.Parameters),
			EagerInputStreaming: anthropic.Bool(true), // readAnthropic checks the input
		}})
	}
	if len(opt.Tools) > 0 {
		// The agent loop runs one call per reply and would drop the others.
		req.ToolChoice = anthropic.BetaToolChoiceUnionParam{OfAuto: &anthropic.BetaToolChoiceAutoParam{
			DisableParallelToolUse: anthropic.Bool(true)}}
	}
	return req
}

// readAnthropic turns a finished message into a Reply. inputs holds the tool
// inputs by block index, exactly as they were streamed.
func readAnthropic(msg anthropic.BetaMessage, inputs map[int64]string, opt Options) (Reply, error) {
	switch msg.StopReason {
	case "":
		return Reply{}, errors.New("the reply was cut off")
	case anthropic.BetaStopReasonRefusal:
		return Reply{}, anthropicRefusal(msg.StopDetails) // what came before it is not an answer
	}
	var text strings.Builder
	var calls []ToolCall
	for i, block := range msg.Content {
		switch block.Type {
		case "text":
			text.WriteString(block.Text)
		case "fallback":
			calls = nil // made by the model that then declined; its text still counts
		case "tool_use":
			calls = append(calls, ToolCall{Name: block.Name, Arguments: firstNonEmpty(inputs[int64(i)], "{}")})
		}
	}
	if msg.StopReason != anthropic.BetaStopReasonToolUse {
		calls = nil // cut off: the last call may be incomplete
	}
	for _, c := range calls {
		if err := checkToolCall(c, opt.Tools); err != nil {
			return Reply{}, err
		}
	}
	reply := Reply{Text: strings.TrimSpace(text.String()), ToolCalls: calls}
	if opt.JSON {
		reply.Text = stripCodeFence(reply.Text)
	}
	if reply.Text == "" && len(calls) == 0 {
		return Reply{}, fmt.Errorf("claude returned an empty reply (%s)", msg.StopReason)
	}
	return reply, nil
}

// checkToolCall refuses a call whose input is not a JSON object or lacks a
// required argument. Eagerly streamed inputs are not checked by the API.
func checkToolCall(c ToolCall, tools []ToolDef) error {
	var args map[string]any
	if json.Unmarshal([]byte(c.Arguments), &args) != nil {
		return fmt.Errorf("claude called %s with broken arguments", c.Name)
	}
	for _, t := range tools {
		if t.Name != c.Name {
			continue
		}
		required, _ := t.Parameters["required"].([]string)
		for _, k := range required {
			if _, ok := args[k]; !ok {
				return fmt.Errorf("claude called %s without %q", c.Name, k)
			}
		}
	}
	return nil
}

func anthropicRefusal(d anthropic.BetaRefusalStopDetails) error {
	msg := "the request was declined"
	if d.Category != "" {
		msg += " (" + string(d.Category) + ")"
	}
	if d.Category == anthropic.BetaRefusalStopDetailsCategoryCyber {
		msg += "; Anthropic can lift this for authorized security work: https://support.claude.com/en/articles/14604842"
	}
	if d.Explanation != "" {
		msg += ": " + truncate(d.Explanation, maxErrorDetail)
	}
	return &ClaudeError{Refused: true, msg: msg}
}

// anthropicError shortens an SDK error to what the operator can act on.
func anthropicError(err error) error {
	var apiErr *anthropic.Error
	if !errors.As(err, &apiErr) {
		return err
	}
	if apiErr.StatusCode < 400 { // sent inside a stream that had already started
		return fmt.Errorf("%s: %s", apiErr.Type(), truncate(apiErr.Message, maxErrorDetail))
	}
	return statusError(apiErr.StatusCode, []byte(apiErr.RawJSON()))
}

// anthropicModels lists the models the key can use, newest first.
func (p Provider) anthropicModels(ctx context.Context) ([]string, error) {
	client, err := p.anthropicClient()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	page, err := client.Models.List(ctx, anthropic.ModelListParams{Limit: anthropic.Int(1000)})
	if err != nil {
		return nil, scrubKey(anthropicError(err), p.Key())
	}
	out := make([]string, 0, len(page.Data))
	for _, m := range page.Data {
		out = append(out, m.ID)
	}
	return out, nil
}
