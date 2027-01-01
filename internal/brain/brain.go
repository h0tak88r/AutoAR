// Package brain is AutoAR's single gateway to LLM providers.
//
// One provider is active at a time, picked by AI_PROVIDER (Settings ▸ AI
// Providers). The official DeepSeek API is the default; OpenCode Zen, OpenCode
// Go, Command Code, OpenScale, Vercel, 100millionseek, OpenRouter, Z.ai and Gemini are
// opt-in alternatives. There is no silent fallback: a request goes to the provider the operator chose,
// and only when the operator lists fallback providers in AI_FALLBACK (empty by
// default) is a failed request retried on those, in that order. Every failure
// in the chain is reported, so a dead key is never hidden by a fallback. The
// provider "free" is the one that switches by itself (see free.go).
//
// Keys and models live in the process env, which the API hydrates from the
// settings DB table at boot (see api.HydrateEnvFromDB), so a key saved from the
// dashboard is used immediately and survives redeploys.
package brain

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/version"
)

// Message is one chat turn. Role is "system", "user" or "assistant".
type Message struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

// Options tunes a single completion. The zero value is a sensible default.
type Options struct {
	// MaxTokens caps the reply length. 0 leaves the provider default; values
	// above the provider's own ceiling are clamped to it.
	MaxTokens int
	// Timeout bounds the answer (retry included). 0 = the provider's own, which is
	// DefaultTimeout for most. A wait for a free slot of an OpenScale plan comes on top.
	Timeout time.Duration
	// JSON asks for a single JSON object reply (DeepSeek/OpenAI-style
	// response_format, Gemini responseMimeType). The prompt must still describe
	// the object — and, for DeepSeek, mention "json".
	JSON bool
	// Feature labels the call in usage metering (agent, report, …).
	Feature string
	// Tools declares functions the model may call natively (OpenAI-style
	// function calling). Providers that support it get them as "tools" (and
	// no JSON mode, which conflicts); the others ignore them and fall back to
	// the prompt's own text protocol. Read the calls with ChatReply.
	Tools []ToolDef
	// Usable reports whether the caller can do something with a reply. The free models
	// go on to the next one when it says no.
	Usable func(text string) bool
}

// ToolDef is one function the model may call.
type ToolDef struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	Parameters  map[string]any `json:"parameters"`
}

// ToolCall is one native function call the model made; Arguments is the
// JSON object text the model wrote.
type ToolCall struct {
	Name      string
	Arguments string
}

// Reply is a completion with any native tool calls. Text may be empty when
// the model only called tools.
type Reply struct {
	Text      string
	ToolCalls []ToolCall
	Model     string // the model that answered, where the provider can choose one

	filtered bool // the provider's content filter cut it
	billed   bool // the provider says it cost money
}

const (
	// ProviderEnv selects the active provider (a Provider.ID).
	ProviderEnv = "AI_PROVIDER"
	// FallbackEnv lists providers (comma-separated IDs) tried in order when the
	// active provider fails. Empty means no fallback.
	FallbackEnv = "AI_FALLBACK"
	// OnlyActiveEnv ("on") sends every AI call to the active provider and to nothing else, the
	// calls of AutoAi runs too: no fallback and no Claude plan, whatever keys are saved.
	OnlyActiveEnv = "AI_ONLY_ACTIVE"
	// DefaultProviderID is used when AI_PROVIDER is unset or unknown.
	DefaultProviderID = "deepseek"
	// DefaultTimeout bounds one completion when Options.Timeout is 0 and the provider
	// has no time of its own.
	DefaultTimeout = 120 * time.Second

	maxResponseBytes = 8 << 20 // upstream bodies are capped before decoding
	maxErrorDetail   = 300     // chars of upstream error text kept in errors
)

// Provider describes one supported LLM backend.
type Provider struct {
	ID           string // stable identifier stored in AI_PROVIDER
	Name         string // display name
	KeyEnv       string // env/settings key holding the API key
	ModelEnv     string // env/settings key holding the model override
	DefaultModel string
	KeyURL       string // where the operator gets a key (UI hint)

	endpoint  string            // chat endpoint; for Gemini a format string taking the model
	moat      string            // chat endpoint while UsesMOAT ("" = the provider has none)
	modelsURL string            // OpenAI-style GET /models listing ("" = unsupported)
	quotaURL  string            // tells what is left for a key ("" = the provider does not say)
	headers   map[string]string // extra request headers
	model     string            // asked for instead of the setting (WithModel)
	key       string            // used instead of the saved ones (WithKey)
	timeout   time.Duration     // in place of DefaultTimeout (0 = that one)
	maxOutput int               // ceiling for max_tokens (0 = never send max_tokens)
	jsonMode  bool              // accepts response_format {"type":"json_object"}
	tools     bool              // native function calling (OpenAI "tools")
	gemini    bool              // Gemini generateContent wire format instead of OpenAI chat
	adminOnly bool              // serves only calls an admin started; never active or a fallback
	cli       bool              // runs the local claude CLI instead of an HTTP API

	anthropic  bool // Anthropic Messages API wire format instead of OpenAI chat
	free       bool // no API of its own: the free models of the others, in turn
	once       bool // no second try at the same model, the caller has others
	noTraining bool // tell OpenRouter to leave out hosts that train on what they get
}

// The headers that name the conversation, for the providers that refuse a call without.
const (
	sessionHeader            = "x-opencode-session"
	commandCodeSessionHeader = "CommandCode-Session-Id"
)

// processSession is the name for calls that are no hunt's conversation.
var processSession = "autoar-" + randomHex(8)

// providers is the registry, in the order the Settings page lists them.
var providers = []Provider{
	{
		ID:           "deepseek",
		Name:         "DeepSeek (official)",
		KeyEnv:       "DEEPSEEK_API_KEY",
		ModelEnv:     "DEEPSEEK_MODEL",
		DefaultModel: "deepseek-flash",
		KeyURL:       "https://platform.deepseek.com/api_keys",
		endpoint:     "https://api.deepseek.com/chat/completions",
		modelsURL:    "https://api.deepseek.com/models",
		quotaURL:     "https://api.deepseek.com/user/balance",
		maxOutput:    8192,
		jsonMode:     true,
		// DeepSeek emits its native tool-call markup (DSML) when a prompt
		// describes tools; without declared tools the API strips the call and
		// leaves fragments ("{}</｜｜DSML｜｜ invoke>") in the content.
		tools: true,
	},
	{
		ID:           "opencode",
		Name:         "OpenCode Zen",
		KeyEnv:       "OPENCODE_API_KEY",
		ModelEnv:     "OPENCODE_MODEL",
		DefaultModel: "deepseek-v4.1-flash-free",
		KeyURL:       "https://opencode.ai/zen",
		endpoint:     "https://opencode.ai/zen/v1/chat/completions",
		modelsURL:    "https://opencode.ai/zen/v1/models",
	},
	{
		// OpenCode Go subscription: its key also serves the "-free" models.
		// The gateway refuses requests without an x-opencode-session header
		// (400 MissingSessionID); one id per process keeps routing stable, and a
		// hunt's conversations have their own (WithSession). It also asks clients
		// for a name of their own.
		ID:           "opencode-go",
		Name:         "OpenCode Go",
		KeyEnv:       "OPENCODE_GO_API_KEY",
		ModelEnv:     "OPENCODE_GO_MODEL",
		DefaultModel: "deepseek-v4.1-flash",
		KeyURL:       "https://opencode.ai/go",
		endpoint:     "https://opencode.ai/zen/go/v1/chat/completions",
		modelsURL:    "https://opencode.ai/zen/go/v1/models",
		quotaURL:     "https://opencode.ai/inference/go/v1/usage",
		headers:      map[string]string{sessionHeader: processSession, "User-Agent": "AutoAR/" + version.Version},
	},
	{
		// Command Code's OpenAI-compatible provider API; ids ending in ":free"
		// are its free models. Its plans answer 400 session_id_required to a call
		// that does not name its conversation (since 2026-12-23).
		ID:           "commandcode",
		Name:         "Command Code",
		KeyEnv:       "COMMANDCODE_API_KEY",
		ModelEnv:     "COMMANDCODE_MODEL",
		DefaultModel: "deepseek/deepseek-v4.1-flash",
		KeyURL:       "https://commandcode.ai",
		endpoint:     "https://api.commandcode.ai/provider/v1/chat/completions",
		moat:         "https://api.commandcode.ai/inference/v1/chat/completions",
		modelsURL:    "https://api.commandcode.ai/provider/v1/models",
		quotaURL:     "https://api.commandcode.ai/alpha/billing/credits",
		headers:      map[string]string{commandCodeSessionHeader: processSession},
	},
	{
		// The key of an Unlimited plan ("sk-openscale-plan-…") answers only for DeepSeek V4.1
		// Flash and never uses the balance (see openscale.go). No API tells the balance or the
		// plan. It writes about 60 tokens a second, so a long report takes 2.5 minutes.
		ID:           "openscale",
		Name:         "OpenScale",
		KeyEnv:       "OPENSCALE_API_KEY",
		ModelEnv:     "OPENSCALE_MODEL",
		DefaultModel: "deepseek/deepseek-v4.1-flash",
		KeyURL:       "https://app.openscale.so/app/keys",
		endpoint:     "https://api.openscale.so/v1/chat/completions",
		modelsURL:    "https://api.openscale.so/v1/models",
		timeout:      5 * time.Minute,
	},
	{
		// Vercel's AI Gateway. Its Token Pass is a monthly allowance that no API tells the
		// rest of. A key made with "Restrict to Token Pass only" uses nothing else.
		ID:           "vercel",
		Name:         "Vercel",
		KeyEnv:       "AI_GATEWAY_API_KEY",
		ModelEnv:     "VERCEL_MODEL",
		DefaultModel: "deepseek/deepseek-v4.1-flash",
		KeyURL:       "https://vercel.com/d?to=%2F%5Bteam%5D%2F%7E%2Fai-gateway%2Fapi-keys&title=AI+Gateway+API+Keys",
		endpoint:     "https://ai-gateway.vercel.sh/v1/chat/completions",
		modelsURL:    "https://ai-gateway.vercel.sh/v1/models",
	},
	{
		// It has one model. Its address is spelled with a single l. Every answer names the
		// tokens left of the day in its headers, that of the model list too.
		ID:           "100millionseek",
		Name:         "100millionseek",
		KeyEnv:       "MILLIONSEEK_API_KEY",
		ModelEnv:     "MILLIONSEEK_MODEL",
		DefaultModel: "deepseek-v4.1-flash-free",
		KeyURL:       "https://100milionseek.top/dashboard",
		endpoint:     "https://100milionseek.top/v1/chat/completions",
		modelsURL:    "https://100milionseek.top/v1/models",
		quotaURL:     "https://100milionseek.top/v1/models",
	},
	{
		ID:           "openrouter",
		Name:         "OpenRouter",
		KeyEnv:       "OPENROUTER_API_KEY",
		ModelEnv:     "OPENROUTER_MODEL",
		DefaultModel: "z-ai/glm-5.3:free",
		KeyURL:       "https://openrouter.ai/keys",
		endpoint:     "https://openrouter.ai/api/v1/chat/completions",
		modelsURL:    "https://openrouter.ai/api/v1/models",
		quotaURL:     "https://openrouter.ai/api/v1/key",
		headers: map[string]string{
			"HTTP-Referer": "https://github.com/h0tak88r/AutoAR",
			"X-Title":      "AutoAR",
		},
	},
	{
		ID:           "zai",
		Name:         "Z.ai (GLM)",
		KeyEnv:       "ZHIPU_API_KEY",
		ModelEnv:     "ZAI_MODEL",
		DefaultModel: "glm-4.5-air",
		KeyURL:       "https://z.ai/manage-apikey/apikey-list",
		endpoint:     "https://api.z.ai/api/coding/paas/v4/chat/completions",
		quotaURL:     "https://api.z.ai/api/monitor/usage/quota/limit",
	},
	{
		ID:           "gemini",
		Name:         "Google Gemini",
		KeyEnv:       "GEMINI_API_KEY",
		ModelEnv:     "GEMINI_MODEL",
		DefaultModel: "gemini-2.5-flash",
		KeyURL:       "https://aistudio.google.com/apikey",
		endpoint:     "https://generativelanguage.googleapis.com/v1beta/models/%s:generateContent",
		gemini:       true,
	},
	{
		ID:           "anthropic",
		Name:         "Claude API",
		KeyEnv:       "ANTHROPIC_API_KEY",
		ModelEnv:     "ANTHROPIC_MODEL",
		DefaultModel: "claude-sonnet-5-6",
		KeyURL:       "https://console.anthropic.com/settings/keys",
		endpoint:     "https://api.anthropic.com/v1/messages",
		maxOutput:    8192,
		anthropic:    true,
		tools:        true,
	},
	{ID: FreeProviderID, Name: "Free models", free: true},
	claudeCodeProvider,
}

// Providers returns the registry (copy) in display order.
func Providers() []Provider {
	return append([]Provider(nil), providers...)
}

// ProviderByID looks a provider up by its ID (case-insensitive).
func ProviderByID(id string) (Provider, bool) {
	id = strings.ToLower(strings.TrimSpace(id))
	for _, p := range providers {
		if p.ID == id {
			return p, true
		}
	}
	return Provider{}, false
}

// MOATEnv set to "on" sends Command Code's calls to the API of its MOAT membership. That
// one takes the money from the account's credits, at the members' prices, and never from
// the plan's allowance.
const MOATEnv = "COMMANDCODE_USE_MOAT"

// UsesMOAT reports whether Command Code is asked over the MOAT API.
func UsesMOAT() bool { return os.Getenv(MOATEnv) == "on" }

// HasMOAT reports whether the provider has a MOAT API to choose.
func (p Provider) HasMOAT() bool { return p.moat != "" }

// chatURL is where the provider takes chat-completions requests.
func (p Provider) chatURL() string {
	if p.moat != "" && UsesMOAT() {
		return p.moat
	}
	return p.endpoint
}

// AdminOnly reports a provider that serves only calls an admin started
// (Claude Code on the admin's own plan). It is never active or a fallback.
func (p Provider) AdminOnly() bool { return p.adminOnly }

// Active returns the provider selected by AI_PROVIDER, or DeepSeek.
func Active() Provider {
	if p, ok := ProviderByID(os.Getenv(ProviderEnv)); ok && !p.adminOnly {
		return p
	}
	p, _ := ProviderByID(DefaultProviderID)
	return p
}

// Fallbacks returns the providers listed in AI_FALLBACK, in order, skipping
// unknown IDs, duplicates and the active provider.
func Fallbacks() []Provider {
	active := Active()
	seen := map[string]bool{active.ID: true}
	var out []Provider
	for _, id := range strings.Split(os.Getenv(FallbackEnv), ",") {
		p, ok := ProviderByID(id)
		if !ok || seen[p.ID] || p.adminOnly {
			continue
		}
		seen[p.ID] = true
		out = append(out, p)
	}
	return out
}

// OnlyActive reports whether the active provider alone may answer.
func OnlyActive() bool { return os.Getenv(OnlyActiveEnv) == "on" }

// Chain is the active provider followed by its fallbacks, unless it is the only one.
func Chain() []Provider {
	if OnlyActive() {
		return []Provider{Active()}
	}
	return append([]Provider{Active()}, Fallbacks()...)
}

// NormalizeFallback validates a comma-separated provider list and returns it
// in canonical form (lower-case IDs, no blanks or duplicates). The error names
// the first unknown ID.
func NormalizeFallback(list string) (string, error) {
	var ids []string
	seen := map[string]bool{}
	for _, raw := range strings.Split(list, ",") {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		p, ok := ProviderByID(raw)
		if !ok {
			return "", fmt.Errorf("unknown provider %q", raw)
		}
		if p.adminOnly {
			return "", fmt.Errorf("%s is admin-only and can't be a fallback", p.ID)
		}
		if !seen[p.ID] {
			seen[p.ID] = true
			ids = append(ids, p.ID)
		}
	}
	return strings.Join(ids, ","), nil
}

// Model returns the configured model override, or the provider default.
func (p Provider) Model() string {
	if p.model != "" {
		return p.model
	}
	if p.free {
		return freeModel()
	}
	if m := strings.TrimSpace(os.Getenv(p.ModelEnv)); m != "" {
		return m
	}
	return p.DefaultModel
}

// Configured reports whether the provider has an API key; the free models use the
// others' keys. The Claude API and Claude plans also have the lists that everybody
// can add their own to.
func (p Provider) Configured() bool {
	switch {
	case p.free:
		return len(freeSources()) > 0
	case p.Key() != "":
		return true
	case p.anthropic:
		return AnthropicPoolSize() > 0
	case p.cli:
		return PlanPoolSize() > 0
	}
	return false
}

// SupportsModelList reports whether ListModels works for this provider.
func (p Provider) SupportsModelList() bool { return p.modelsURL != "" }

// Available reports whether the active provider, or one of its fallbacks, is
// ready to take requests.
func Available() bool {
	for _, p := range Chain() {
		if p.Configured() {
			return true
		}
	}
	return false
}

// errNotConfigured is returned (wrapped) when the active provider has no key.
var errNotConfigured = errors.New("AI provider not configured")

// IsNotConfigured reports whether err means "no API key for the active provider".
func IsNotConfigured(err error) bool { return errors.Is(err, errNotConfigured) }

// Complete sends one system + user prompt to the active provider.
func Complete(ctx context.Context, system, user string, opt Options) (string, error) {
	return Chat(ctx, system, []Message{{Role: "user", Content: user}}, opt)
}

// Chat sends a conversation to the active provider (then its fallbacks) and
// returns the reply text.
func Chat(ctx context.Context, system string, messages []Message, opt Options) (string, error) {
	opt.Tools = nil // text callers never get tool calls
	r, err := ChatReply(ctx, system, messages, opt)
	if err != nil {
		return "", err
	}
	if r.Text == "" {
		p := Active()
		return "", fmt.Errorf("%s (%s): provider returned an empty reply", p.Name, p.Model())
	}
	return r.Text, nil
}

// ChatReply is Chat with native tool calls (see Options.Tools). It tries the
// active provider, then each configured fallback (AI_FALLBACK) in turn; the
// returned error lists every provider's failure. A call an admin started
// (WithAdmin) tries Claude Code first when its token is saved, unless OnlyActive.
func ChatReply(ctx context.Context, system string, messages []Message, opt Options) (Reply, error) {
	chain := Chain()
	if IsAdmin(ctx) && !OnlyActive() && claudeCodeProvider.Configured() {
		chain = append([]Provider{claudeCodeProvider}, chain...)
	}
	var errs []error
	for i, p := range chain {
		if i > 0 && !p.Configured() {
			continue // an unconfigured fallback is skipped, not reported
		}
		if ctx != nil && ctx.Err() != nil {
			break // the caller gave up; don't spend the next provider's quota
		}
		r, err := p.ChatReply(ctx, system, messages, opt)
		if err == nil {
			if r.Text == "" && len(r.ToolCalls) == 0 && i < len(chain)-1 {
				errs = append(errs, fmt.Errorf("%s (%s): provider returned an empty reply", p.Name, p.Model()))
				continue
			}
			return r, nil
		}
		errs = append(errs, err)
	}
	if len(errs) == 1 {
		return Reply{}, errs[0]
	}
	return Reply{}, chainError(errs)
}

// chainError holds the failures of a fallback chain, in order. errors.Is and
// errors.As see every cause.
type chainError []error

func (e chainError) Error() string {
	msgs := make([]string, len(e))
	for i, err := range e {
		msgs[i] = err.Error()
	}
	return strings.Join(msgs, "; then ")
}

func (e chainError) Unwrap() []error { return e }

// SupportsTools reports whether the provider takes native function calls.
func (p Provider) SupportsTools() bool { return p.tools && !p.gemini }

// noToolModels remembers provider/model pairs that rejected "tools" (some
// reasoning models do), so later calls go straight to the text protocol.
var noToolModels sync.Map

func toolsRejected(p Provider, model string) bool {
	_, ok := noToolModels.Load(p.ID + "|" + model)
	return ok
}

// Chat sends a conversation to this specific provider.
func (p Provider) Chat(ctx context.Context, system string, messages []Message, opt Options) (string, error) {
	opt.Tools = nil // text callers never get tool calls
	r, err := p.ChatReply(ctx, system, messages, opt)
	if err != nil {
		return "", err
	}
	if r.Text == "" {
		return "", fmt.Errorf("%s (%s): provider returned an empty reply", p.Name, p.Model())
	}
	return r.Text, nil
}

// ChatReply sends a conversation and returns the text plus native tool calls.
func (p Provider) ChatReply(ctx context.Context, system string, messages []Message, opt Options) (Reply, error) {
	if p.cli {
		return p.claudeCodeReply(ctx, system, messages, opt)
	}
	if p.free {
		return p.freeReply(ctx, system, messages, opt)
	}
	key := p.Key()
	var anthropicPoolID int64
	if key == "" && p.anthropic {
		key, anthropicPoolID = nextAnthropicKey()
	}
	if key == "" {
		return Reply{}, fmt.Errorf("%w: %s has no API key — add it in Settings ▸ AI Providers", errNotConfigured, p.Name)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	model := p.Model()
	if len(opt.Tools) > 0 && toolsRejected(p, model) {
		opt.Tools = nil
	}
	endpoint, body, err := p.buildRequest(model, system, messages, opt)
	if err != nil {
		return Reply{}, err
	}
	// Every call that reaches the network is metered, failures included; a
	// retried 429 is not billed, so only the final attempt is recorded.
	start := time.Now()
	meter := func(raw []byte, callErr error) {
		u := Usage{Time: start, Provider: p.ID, Model: model, Feature: opt.Feature,
			LatencyMS: time.Since(start).Milliseconds(), OK: callErr == nil}
		if callErr != nil {
			u.Error = truncate(callErr.Error(), 300)
		}
		if raw != nil {
			p.usageFields(raw, &u)
		}
		emitUsage(u)
	}

	// One retry on transient upstream trouble (rate limit / overloaded), which
	// DeepSeek in particular returns under load.
	var raw []byte
	others := len(p.Keys()) - 1
	deadline := start.Add(p.answerTime(opt))
	slot := PlanWait{Again: planAgain, Until: planWaitEnd(ctx)}
	hasSlot := false
	// waited takes the time since from out of the answer's.
	waited := func(from time.Time) {
		start = time.Now()
		deadline = deadline.Add(start.Sub(from))
	}
	for attempt := 0; ; attempt++ {
		var status int
		asked := time.Now()
		if !hasSlot && p.WithKey(key).UnlimitedPlan() {
			if err = takePlanSlot(ctx, slot.Until); err == nil {
				hasSlot = true
				defer func() { <-planSlots }()
			} else if key = p.keyWithoutPlan(); key == "" || ctx.Err() != nil {
				return Reply{}, fmt.Errorf("%s (%s): %w", p.Name, model, err)
			}
			waited(asked)
			asked = start
		}
		raw, status, err = p.postUntil(ctx, deadline, endpoint, key, body)
		if err == nil {
			p.worked(key)
			break
		}
		if after, busy := p.planBusy(key, status, err); busy {
			next, gone := slot.Next(ctx, p, key, after)
			if gone != nil {
				err = gone
			}
			if gone != nil || next == "" {
				meter(nil, err)
				return Reply{}, fmt.Errorf("%s (%s): %w", p.Name, model, err)
			}
			key = next
			waited(asked)
			attempt--
			continue
		}
		if rest, ok := refusal(status, err); ok {
			if next := p.Refused(key, rest); next != "" && others > 0 {
				key, attempt = next, -1
				others--
				continue
			}
		}
		// A model that does not take native tools answers 400/422: remember it
		// and resend once with the prompt's text protocol instead.
		if (status == http.StatusBadRequest || status == http.StatusUnprocessableEntity) && len(opt.Tools) > 0 && p.SupportsTools() {
			noToolModels.Store(p.ID+"|"+model, true)
			opt.Tools = nil
			if endpoint, body, err = p.buildRequest(model, system, messages, opt); err != nil {
				return Reply{}, err
			}
			attempt--
			continue
		}
		if attempt > 0 || p.once || !retryable(status) || errors.Is(err, errNotBilled) {
			meter(nil, err)
			if errors.Is(err, errNotBilled) && p.ID == "zai" {
				err = fmt.Errorf("%w — a Z.ai Coding Plan key only covers Z.ai's supported coding tools; calls from AutoAR are billed to the pay-as-you-go balance", err)
			}
			return Reply{}, fmt.Errorf("%s (%s): %w", p.Name, model, err)
		}
		select {
		case <-ctx.Done():
			meter(nil, ctx.Err())
			return Reply{}, fmt.Errorf("%s (%s): %w", p.Name, model, ctx.Err())
		case <-time.After(2 * time.Second):
		}
	}

	reply, err := p.parseReply(raw)
	// Tokens are billed even when the reply is unusable (empty, blocked).
	meter(raw, err)
	if err != nil {
		return Reply{}, fmt.Errorf("%s (%s): %w", p.Name, model, err)
	}
	reply.Model, reply.billed = model, billed(raw)
	if anthropicPoolID > 0 {
		go func() { _ = db.TouchAnthropicKey(anthropicPoolID) }()
	}
	return reply, nil
}

func (p Provider) buildRequest(model, system string, messages []Message, opt Options) (string, []byte, error) {
	maxTokens := opt.MaxTokens
	if p.maxOutput > 0 && maxTokens > p.maxOutput {
		maxTokens = p.maxOutput
	}

	if p.gemini {
		type part struct {
			Text string `json:"text"`
		}
		type content struct {
			Role  string `json:"role,omitempty"`
			Parts []part `json:"parts"`
		}
		req := struct {
			SystemInstruction *content         `json:"systemInstruction,omitempty"`
			Contents          []content        `json:"contents"`
			GenerationConfig  *geminiGenConfig `json:"generationConfig,omitempty"`
		}{}
		if strings.TrimSpace(system) != "" {
			req.SystemInstruction = &content{Parts: []part{{Text: system}}}
		}
		for _, m := range messages {
			role := m.Role
			switch role {
			case "assistant":
				role = "model"
			case "system":
				role = "user" // Gemini only has user/model turns
			}
			req.Contents = append(req.Contents, content{Role: role, Parts: []part{{Text: m.Content}}})
		}
		if maxTokens > 0 || opt.JSON {
			req.GenerationConfig = &geminiGenConfig{MaxOutputTokens: maxTokens}
			if opt.JSON {
				req.GenerationConfig.ResponseMimeType = "application/json"
			}
		}
		b, err := json.Marshal(req)
		return fmt.Sprintf(p.endpoint, url.PathEscape(model)), b, err
	}

	if p.anthropic {
		type anthropicMsg struct {
			Role    string `json:"role"`
			Content string `json:"content"`
		}
		aMsgs := make([]anthropicMsg, 0, len(messages))
		for _, m := range messages {
			if m.Role == "system" {
				continue
			}
			aMsgs = append(aMsgs, anthropicMsg{Role: m.Role, Content: m.Content})
		}
		if len(aMsgs) == 0 {
			aMsgs = append(aMsgs, anthropicMsg{Role: "user", Content: "."})
		}
		mt := maxTokens
		if mt <= 0 {
			mt = 4096
		}
		req := struct {
			Model     string         `json:"model"`
			System    string         `json:"system,omitempty"`
			Messages  []anthropicMsg `json:"messages"`
			MaxTokens int            `json:"max_tokens"`
		}{Model: model, System: strings.TrimSpace(system), Messages: aMsgs, MaxTokens: mt}
		b, err := json.Marshal(req)
		return p.chatURL(), b, err
	}

	msgs := make([]Message, 0, len(messages)+1)
	if strings.TrimSpace(system) != "" {
		msgs = append(msgs, Message{Role: "system", Content: system})
	}
	msgs = append(msgs, messages...)
	type responseFormat struct {
		Type string `json:"type"`
	}
	type routing struct {
		DataCollection string `json:"data_collection"`
	}
	type toolSpec struct {
		Type     string  `json:"type"`
		Function ToolDef `json:"function"`
	}
	req := struct {
		Model          string          `json:"model"`
		Messages       []Message       `json:"messages"`
		MaxTokens      int             `json:"max_tokens,omitempty"`
		ResponseFormat *responseFormat `json:"response_format,omitempty"`
		Tools          []toolSpec      `json:"tools,omitempty"`
		ToolChoice     string          `json:"tool_choice,omitempty"`
		Provider       *routing        `json:"provider,omitempty"`
		Stream         bool            `json:"stream"`
	}{Model: model, Messages: msgs, Stream: false}
	if p.noTraining && p.ID == "openrouter" {
		req.Provider = &routing{DataCollection: "deny"}
	}
	if p.maxOutput > 0 {
		req.MaxTokens = maxTokens
	}
	useTools := len(opt.Tools) > 0 && p.SupportsTools()
	if useTools {
		for _, t := range opt.Tools {
			if t.Parameters == nil {
				t.Parameters = map[string]any{"type": "object", "properties": map[string]any{}}
			}
			req.Tools = append(req.Tools, toolSpec{Type: "function", Function: t})
		}
		req.ToolChoice = "auto"
	}
	if opt.JSON && p.jsonMode && !useTools {
		req.ResponseFormat = &responseFormat{Type: "json_object"}
	}
	b, err := json.Marshal(req)
	return p.chatURL(), b, err
}

// postUntil is post with a time by which the answer must be there.
func (p Provider) postUntil(ctx context.Context, deadline time.Time, endpoint, key string, body []byte) ([]byte, int, error) {
	ctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	return p.post(ctx, endpoint, key, body)
}

// post sends the request and returns the (capped) body. On a non-2xx response
// it returns the status and a readable error that never echoes the API key.
func (p Provider) post(ctx context.Context, endpoint, key string, body []byte) ([]byte, int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	if p.gemini {
		req.Header.Set("x-goog-api-key", key)
	} else if p.anthropic {
		req.Header.Set("x-api-key", key)
		req.Header.Set("anthropic-version", "2023-06-01")
	} else {
		req.Header.Set("Authorization", "Bearer "+key)
	}
	for k, v := range p.headers {
		req.Header.Set(k, v)
	}

	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, 0, scrubKey(err, key)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if err != nil {
		return nil, resp.StatusCode, err
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		e := statusError(resp.StatusCode, raw)
		e.retryAfter = RetryAfter(resp.Header)
		return nil, resp.StatusCode, e
	}
	return raw, resp.StatusCode, nil
}

func (p Provider) parseReply(raw []byte) (Reply, error) {
	var text string
	var calls []ToolCall
	var filtered bool
	if p.gemini {
		var r struct {
			Candidates []struct {
				Content struct {
					Parts []struct {
						Text string `json:"text"`
					} `json:"parts"`
				} `json:"content"`
				FinishReason string `json:"finishReason"`
			} `json:"candidates"`
			PromptFeedback struct {
				BlockReason string `json:"blockReason"`
			} `json:"promptFeedback"`
		}
		if err := json.Unmarshal(raw, &r); err != nil {
			return Reply{}, fmt.Errorf("unreadable response: %w", err)
		}
		if r.PromptFeedback.BlockReason != "" {
			return Reply{}, fmt.Errorf("prompt blocked by provider: %s", r.PromptFeedback.BlockReason)
		}
		if len(r.Candidates) == 0 {
			return Reply{}, errors.New("empty response (no candidates)")
		}
		var sb strings.Builder
		for _, pt := range r.Candidates[0].Content.Parts {
			sb.WriteString(pt.Text)
		}
		text = sb.String()
	} else if p.anthropic {
		var r struct {
			Content []struct {
				Type string `json:"type"`
				Text string `json:"text"`
			} `json:"content"`
			StopReason string `json:"stop_reason"`
			Error      *struct {
				Message string `json:"message"`
			} `json:"error"`
		}
		if err := json.Unmarshal(raw, &r); err != nil {
			return Reply{}, fmt.Errorf("unreadable response: %w", err)
		}
		if r.Error != nil && r.Error.Message != "" {
			return Reply{}, errors.New(truncate(r.Error.Message, maxErrorDetail))
		}
		var sb strings.Builder
		for _, block := range r.Content {
			if block.Type == "text" {
				sb.WriteString(block.Text)
			}
		}
		text = sb.String()
		filtered = r.StopReason == "content_filter"
	} else {
		var r struct {
			Choices []struct {
				Message struct {
					Content          string `json:"content"`
					ReasoningContent string `json:"reasoning_content"`
					ToolCalls        []struct {
						Function struct {
							Name      string `json:"name"`
							Arguments string `json:"arguments"`
						} `json:"function"`
					} `json:"tool_calls"`
				} `json:"message"`
				FinishReason string `json:"finish_reason"`
			} `json:"choices"`
			Error *struct {
				Message string `json:"message"`
			} `json:"error"`
		}
		if err := json.Unmarshal(raw, &r); err != nil {
			return Reply{}, fmt.Errorf("unreadable response: %w", err)
		}
		if r.Error != nil && r.Error.Message != "" {
			return Reply{}, errors.New(truncate(r.Error.Message, maxErrorDetail))
		}
		if len(r.Choices) == 0 {
			return Reply{}, errors.New("empty response (no choices)")
		}
		for _, tc := range r.Choices[0].Message.ToolCalls {
			if name := strings.TrimSpace(tc.Function.Name); name != "" {
				calls = append(calls, ToolCall{Name: name, Arguments: tc.Function.Arguments})
			}
		}
		text = r.Choices[0].Message.Content
		filtered = r.Choices[0].FinishReason == "content_filter"
		// Reasoning models (deepseek-reasoner and the deepseek-flash alias)
		// can exhaust the token budget on reasoning and return an empty
		// content with the whole answer in reasoning_content. Salvage it
		// rather than failing the call; the caller's parser is tolerant.
		if strings.TrimSpace(text) == "" && len(calls) == 0 {
			text = r.Choices[0].Message.ReasoningContent
		}
	}
	text = strings.TrimSpace(thinkRe.ReplaceAllString(text, ""))
	if text == "" && len(calls) == 0 {
		return Reply{}, errors.New("provider returned an empty reply")
	}
	return Reply{Text: text, ToolCalls: calls, filtered: filtered}, nil
}

// geminiGenConfig is Gemini's generationConfig block.
type geminiGenConfig struct {
	MaxOutputTokens  int    `json:"maxOutputTokens,omitempty"`
	ResponseMimeType string `json:"responseMimeType,omitempty"`
}

// TestResult is what Test reports back to the Settings page.
type TestResult struct {
	Provider  string `json:"provider"`
	Name      string `json:"name"`
	Model     string `json:"model"`
	LatencyMS int64  `json:"latency_ms"`
	Reply     string `json:"reply"`
}

// Test sends a tiny prompt to the provider to prove the key and model work.
func (p Provider) Test(ctx context.Context) (TestResult, error) {
	start := time.Now()
	if p.free {
		WakeFree()
	}
	if p.UnlimitedPlan() { // a person waits for this, so a busy plan is told soon
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, 60*time.Second)
		defer cancel()
	}
	reply, err := p.ChatReply(ctx, "You are a connectivity check. Answer with one word.",
		[]Message{{Role: "user", Content: "Reply with the single word: pong"}},
		Options{Timeout: 60 * time.Second, Feature: "test"})
	res := TestResult{Provider: p.ID, Name: p.Name, Model: cmp.Or(reply.Model, p.Model()), LatencyMS: time.Since(start).Milliseconds()}
	if err != nil {
		return res, err
	}
	res.Reply = truncate(reply.Text, 200)
	return res, nil
}

// ListModels returns the model IDs the provider offers (OpenAI-style /models).
func (p Provider) ListModels(ctx context.Context) ([]string, error) {
	listed, err := p.models(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(listed))
	for _, m := range listed {
		out = append(out, m.ID)
	}
	sort.Strings(out)
	if len(out) > 1000 {
		out = out[:1000]
	}
	return out, nil
}

// listedModel is one entry of a provider's model list.
type listedModel struct {
	ID        string   `json:"id"`
	Endpoints []string `json:"supported_endpoints"` // Command Code

	// Raw, so that a list which has something else there can still be read.
	Cost    json.RawMessage `json:"cost"`    // OpenCode
	API     json.RawMessage `json:"api"`     // OpenCode: the APIs it answers on, by name
	Go      json.RawMessage `json:"go"`      // OpenCode Go: whether it trains on what it gets
	Pricing json.RawMessage `json:"pricing"` // OpenRouter

	// How much it reads, whether it takes tools, and what it is, in each list's own words.
	Length       json.RawMessage `json:"context_length"`   // OpenRouter, Command Code
	Window       json.RawMessage `json:"context_window"`   // Vercel
	Limit        json.RawMessage `json:"limit"`            // OpenCode
	Inputs       json.RawMessage `json:"input_modalities"` // OpenScale
	Parameters   json.RawMessage `json:"supported_parameters"`
	Type         json.RawMessage `json:"type"`
	Capabilities json.RawMessage `json:"capabilities"` // OpenCode
}

// models reads the provider's model list, in its order.
func (p Provider) models(ctx context.Context) ([]listedModel, error) {
	if p.modelsURL == "" {
		return nil, fmt.Errorf("%s does not expose a model list — type the model name instead", p.Name)
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.modelsURL, nil)
	if err != nil {
		return nil, err
	}
	key := p.Key()
	if key != "" {
		req.Header.Set("Authorization", "Bearer "+key)
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, scrubKey(err, key)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return nil, statusError(resp.StatusCode, raw)
	}
	var r struct {
		Data []listedModel `json:"data"`
	}
	if err := json.Unmarshal(raw, &r); err != nil {
		return nil, fmt.Errorf("unreadable model list: %w", err)
	}
	out := make([]listedModel, 0, len(r.Data))
	for _, m := range r.Data {
		if m.ID = strings.TrimSpace(m.ID); m.ID != "" {
			out = append(out, m)
		}
	}
	return out, nil
}

// randomHex returns n random bytes as hex (used for per-process ids).
func randomHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("%x", time.Now().UnixNano())
	}
	return hex.EncodeToString(b)
}

// ─── helpers ─────────────────────────────────────────────────────────────────

// httpClient honours HTTPS_PROXY; per-call deadlines come from the context.
var httpClient = &http.Client{Transport: http.DefaultTransport.(*http.Transport).Clone()}

// thinkRe strips <think>…</think> blocks some reasoning models put in content.
var thinkRe = regexp.MustCompile(`(?s)<think>.*?</think>`)

func retryable(status int) bool {
	switch status {
	case http.StatusTooManyRequests, http.StatusInternalServerError,
		http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return true
	}
	return false
}

// ErrorText is the sentence in a provider's error object, "" when raw holds none, like
// the page of a web server. The fields next to it can quote the request.
func ErrorText(raw []byte) string {
	var e struct {
		Error json.RawMessage `json:"error"`
	}
	var obj struct {
		Message string `json:"message"`
	}
	if json.Unmarshal(raw, &e) == nil && json.Unmarshal(e.Error, &obj) != nil {
		_ = json.Unmarshal(e.Error, &obj.Message)
	}
	return obj.Message
}

// statusError turns an upstream error response into a short, actionable error.
func statusError(status int, raw []byte) statusErr {
	detail := ErrorText(raw)
	if detail == "" {
		detail = strings.TrimSpace(string(raw))
	}
	detail = truncate(detail, maxErrorDetail)

	hint := ""
	billing := status == http.StatusPaymentRequired || isBillingRefusal(detail) && !bytes.Contains(raw, []byte(planBusyCode))
	switch {
	case billing:
		// Some providers answer an unpaid call with 429 (Z.ai: code 1113) or 401
		// (OpenCode Zen: CreditsError).
		hint = "insufficient balance — no credit on the account, or this key's plan doesn't cover the call"
	case status == http.StatusUnauthorized || status == http.StatusForbidden:
		hint = "API key rejected — check it in Settings ▸ AI Providers"
	case status == http.StatusTooManyRequests:
		hint = "rate limited by the provider"
	case status == http.StatusNotFound:
		hint = "endpoint or model not found — check the model name"
	}
	msg := fmt.Sprintf("HTTP %d", status)
	if hint != "" {
		msg += " (" + hint + ")"
	}
	if detail != "" {
		msg += ": " + detail
	}
	return statusErr{msg: msg, status: status, billing: billing}
}

// errNotBilled marks a call the provider refused to charge (no credit, or a
// plan that doesn't cover it). Waiting doesn't help, so it is never retried.
var errNotBilled = errors.New("provider refused to bill the call")

// statusErr is a provider's error reply. One about credit matches errNotBilled.
type statusErr struct {
	msg     string
	status  int
	billing bool

	retryAfter time.Duration // what the provider said, for post
}

func (e statusErr) Error() string        { return e.msg }
func (e statusErr) Is(target error) bool { return e.billing && target == errNotBilled }

// billingRefusalRE recognises "no credit / not in your plan" replies, whatever
// status code carries them (Z.ai's 1113 comes as HTTP 429). Plain "quota" is
// left out on purpose: per-minute rate quotas use it too. "No credits were charged"
// ends the refusal of a flagged prompt. "Credits are used up" is Vercel's, with HTTP 403.
var billingRefusalRE = regexp.MustCompile(`(?i)insufficient[ _]?(balance|quota|credit|funds)|resource package|recharge|top[ -]?up|out of credits?|credits are used up|no credits?(?: (?:left|remaining|available|balance|on|in)\b|[.,;!"]|$)|billing|payment (?:required|method)|spending limit`)

func isBillingRefusal(detail string) bool { return billingRefusalRE.MatchString(detail) }

// scrubKey removes the API key from a transport error string, defensively.
func scrubKey(err error, key string) error {
	if err == nil || key == "" || !strings.Contains(err.Error(), key) {
		return err
	}
	return errors.New(strings.ReplaceAll(err.Error(), key, "[redacted]"))
}

func truncate(s string, n int) string {
	s = strings.ToValidUTF8(strings.TrimSpace(s), "")
	if len(s) <= n {
		return s
	}
	return strings.ToValidUTF8(s[:n], "") + "…" // the cut can leave half a character
}
