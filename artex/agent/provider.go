// Package agent wires real LLM-driven planner and work agents (on top of the
// agent-core SDK) to the dual PostgreSQL graph. See the ARTEX architecture design doc
// §4.3 (planner) and §4.4 (work agent).
//
// Provider configuration is read from the environment so the system runs with
// any Anthropic-, OpenAI- or Ollama-format endpoint (the last being keyless).
// If no usable configuration is found — a key for the cloud formats, a base
// URL for keyless Ollama — FromEnv returns ok=false and the exploration engine
// stays idle (an LLM is required).
package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"iter"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/Autumn-27/artex/llmpolicy"
	"github.com/Autumn-27/artex/llmrec"
	"github.com/Autumn-27/norma/agentcore"
	"github.com/Autumn-27/norma/compaction"
	"github.com/Autumn-27/norma/llm"
	acperm "github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
	"github.com/Autumn-27/norma/transcript"
)

// Config describes the LLM backend resolved from the environment.
type Config struct {
	// Zero Options preserves legacy behavior. Explicit options enable affinity.
	llmpolicy.Options
	Format  llm.Format
	BaseURL string
	APIKey  string
	Model   string
	// Proxy routes all LLM requests through the given proxy URL (http/https/socks5,
	// optionally with user:pass@ credentials). Empty means direct — it does NOT
	// fall back to the standard *_PROXY environment variables.
	Proxy string
	// RatePerSecond / RatePerMinute cap the shared request rate across ALL agents
	// using the provider (0 = that window unlimited).
	RatePerSecond float64
	RatePerMinute float64
	// ContextWindowK is the model's context window in K tokens (user-configured).
	// CompactionWindow applies a 32K floor for compaction math; ContextWindowTokens
	// does not, so routing and side-question budgets see the real window. 0 = default.
	ContextWindowK int
	// ThinkingType independently controls the thinking "on/off" field (thinking.type):
	//   "" = don't send (default, compatible with models that don't support the field);
	//   "disabled" = explicitly off; "enabled" = on. Fully decoupled from
	//   ReasoningEffort — some endpoints have no thinking field and activate thinking
	//   via the effort parameter alone, so the two can be set independently.
	ThinkingType string
	// ReasoningEffort independently controls the thinking "effort" field:
	//   "" = don't send (default); "low"/"medium"/"high"/"xhigh"/"max" = the effort level.
	//   Mapped to top-level reasoning_effort for OpenAI, and to output_config.effort
	//   for Anthropic.
	ReasoningEffort string
	// Stream controls whether this profile uses the streaming (SSE) API. true (default)
	// = streaming; false = true non-streaming (send stream:false, get the full JSON in
	// one shot, via Provider.Complete). Non-streaming bypasses some gateways' broken
	// SSE implementations (empty frames, dropped thinking frames), at the cost of
	// losing live progress / live token counts during the run. Mapped to
	// agentcore.Options.NonStreaming = !Stream.
	Stream bool
	// RequestTimeout overrides both LLM stall timers. Zero inherits the
	// separate server defaults. A negative value disables both timers.
	RequestTimeout time.Duration
	// MaxTokens is the per-reply output cap (tokens). 0 = don't send the field and let
	// the server default decide (historical behavior). Unlike ContextWindowK, which is
	// the model's total capacity used only locally to size compaction thresholds and
	// never sent in a request, this value is sent with every request. Mapped to
	// agentcore.Options.MaxTokens.
	MaxTokens int
	// MaxTokensField selects which request field carries MaxTokens, only effective for
	// format=openai:
	//   "" = max_tokens (default); "max_completion_tokens" = the newer field.
	// OpenAI reasoning models (o-series/GPT-5) accept only the latter and reject
	// max_tokens outright with unsupported_parameter, while most compatible gateways
	// accept only the former — so no auto-detection; the user picks per endpoint.
	MaxTokensField string
	// ExtraBody adds top-level fields to OpenAI Responses requests. Empty means
	// the provider sends its normal request unchanged.
	ExtraBody string
	// SessionHeaderKey names the header used in custom mode; its value is the
	// current logical session ID (or a recovered routing binding). Auto mode
	// resolves endpoint defaults, and off sends no session header. A nonempty
	// legacy key with zero Options keeps the original header transport.
	SessionHeaderKey string
	// UserAgent, when non-empty, overrides the User-Agent header on every outbound
	// LLM request built from this config. Empty = don't set it, leaving the Go/Norma
	// default UA untouched (the historical behavior). Validated by ValidateUserAgent.
	UserAgent string
	// CustomHeaders are static Bedrock gateway headers, one Name: Value per line.
	CustomHeaders string
	// Retry holds the retry parameters resolved for this config (profile override →
	// global policy → built-in default, resolved server-side). See RetryConfig for
	// the per-layer semantics; zero values = fully inherit the built-in defaults.
	Retry RetryConfig
	// HTTPTransport, when non-nil, is the base transport of the HTTP client built
	// from this config, in place of a clone of http.DefaultTransport. Proxy is
	// then not applied: the transport carries its own. The server's connection
	// test sets it to dial through its model URL guard.
	HTTPTransport http.RoundTripper
	// RedirectPolicy, when non-nil, vets each redirect that HTTP client follows.
	// An interface rather than a func field keeps Config comparable.
	RedirectPolicy interface {
		CheckRedirect(req *http.Request, via []*http.Request) error
	}
}

// RetryConfig holds the retry parameters that travel with one LLM config. The
// "attempts" of each layer share one semantics: 0 = use the built-in default count;
// negative = disable this layer's retries; >0 = use this value. The "interval" of
// each layer: 0 = keep the layer's original exponential backoff; >0 = use this
// fixed interval instead.
type RetryConfig struct {
	// ConnectAttempts/ConnectInterval: SDK connection retries (connection reset/
	// timeout/429/5xx, before the stream starts), mapped directly to
	// llm.Config.MaxRetries / RetryInterval. Default 3 attempts, exponential from
	// 0.5s (capped at 8s).
	ConnectAttempts int
	ConnectInterval time.Duration
	// EmptyAttempts/EmptyInterval: SDK empty-response retries (completed but no
	// content block, openai format only), mapped to llm.Config.EmptyResponseRetries /
	// EmptyResponseInterval. Default 2 attempts, same exponential ladder.
	EmptyAttempts int
	EmptyInterval time.Duration
	// StreamAttempts/StreamInterval: same-provider safe-window retries — a layer this
	// project adds on top of the SDK, replaying a broken/overloaded/in-stream 429 only
	// when no output has been delivered to the caller yet. Invisible to the SDK;
	// consumed by server/task_llm.go. Default 2 attempts, exponential from 0.5s
	// (capped at 4s).
	StreamAttempts int
	StreamInterval time.Duration
}

// compaction window resolution bounds (in K tokens). Below the floor the
// threshold math (window − summary reserve − buffer) would go non-positive and
// compaction would fire every turn; above the cap it would never fire.
const (
	defaultWindowK = 200  // unset → assume a 200K window (Claude default)
	minWindowK     = 32   // floor so effectiveWindow stays comfortably positive
	maxWindowK     = 1000 // cap at 1M tokens (user request)
)

// FormatOllama marks a LOCAL Ollama server profile. Ollama exposes an
// OpenAI-compatible Chat Completions endpoint (/v1), so on the wire it speaks
// llm.FormatOpenAI; the distinct sentinel matters everywhere a profile must be
// treated as usable WITHOUT an API key — Ollama runs keyless on localhost/LAN.
// See NeedsAPIKey and NewProvider (which maps it onto FormatOpenAI while
// forcing our base-URL/key defaults so an empty key never falls back to
// OpenAI's public endpoint).
const FormatOllama llm.Format = "ollama"
const FormatBedrockGateway llm.Format = "bedrock-gateway"

// DefaultOllamaBaseURL is the base of Ollama's OpenAI-compatible endpoint the
// provider appends /chat/completions to. Must never end up empty: with an
// empty BaseURL, the SDK would fall back to OpenAI's public endpoint.
const DefaultOllamaBaseURL = "http://127.0.0.1:11434/v1"

// ollamaPlaceholderKey is sent as the Bearer token when no key is configured.
// Ollama ignores authorization, but a concrete value keeps the SDK from
// falling back to OPENAI_API_KEY (which would silently ship a real cloud key
// to the local server) and keeps the header stable.
const ollamaPlaceholderKey = "ollama"

// normalizeOllamaBaseURL maps whatever the operator typed onto the /v1 root the
// OpenAI-compatible provider expects: it trims trailing slashes, strips a pasted
// "/chat/completions" suffix, an empty value becomes the local default, and a
// missing "/v1" is appended so the natural "http://host:11434" also works.
// Shared by the saved profile path (ConfigFrom) and the environment path
// (FromEnv): both used to differ, and only the profile path normalized.
func normalizeOllamaBaseURL(raw string) string {
	b := strings.TrimRight(strings.TrimSuffix(strings.TrimRight(strings.TrimSpace(raw), "/ "), "/chat/completions"), "/")
	if b == "" {
		return DefaultOllamaBaseURL
	}
	if !strings.HasSuffix(b, "/v1") {
		b += "/v1"
	}
	return b
}

// NeedsAPIKey reports whether this provider format requires an API key to be
// usable. Ollama (local server) is keyless; every cloud format needs one.
func (c Config) NeedsAPIKey() bool { return c.Format != FormatOllama }

// CompactionWindow returns the model context window in TOKENS for compaction
// thresholds, resolved from the user-configured size (ContextWindowK). 0/unset →
// a 200K default; otherwise clamped to [32K, 1M] so compaction stays effective.
func (c Config) CompactionWindow() int {
	k := c.ContextWindowK
	if k <= 0 {
		k = defaultWindowK
	}
	if k < minWindowK {
		k = minWindowK
	}
	if k > maxWindowK {
		k = maxWindowK
	}
	return k * 1000
}

// ContextWindowTokens returns the model's actual configured context window in
// tokens (0/unset → 200K, capped at 1M) without the 32K compaction-math floor.
// llmpool pre-filtering and sidequestion budgets use this so an 8K/16K profile
// is not treated as 32K — that leak lets an oversize request hit the small
// model, 400, and never fail over (shouldFailover ignores 400s).
func (c Config) ContextWindowTokens() int {
	k := c.ContextWindowK
	if k <= 0 {
		k = defaultWindowK
	}
	if k > maxWindowK {
		k = maxWindowK
	}
	return k * 1000
}

// compactionConfig builds the agent-core compaction config for a context window
// in tokens. agentcore.NewSession wires the summarizer (same provider) when this
// is set on Options.Compaction.
func compactionConfig(windowTokens int) *compaction.Config {
	if windowTokens <= 0 {
		windowTokens = defaultWindowK * 1000
	}
	return &compaction.Config{ContextWindow: windowTokens}
}

// defaultOpenAIResponsesModel is the model used by the openai-responses format
// when none is set. OpenAI shuts gpt-5 down on 2026-12-11 and lists
// gpt-6.2-sol as its replacement (platform deprecations page).
const defaultOpenAIResponsesModel = "gpt-6.2-sol"

// FromEnv resolves the LLM provider config:
//
//	ARTEX_LLM_PROVIDER = anthropic|openai|openai-responses|ollama (default: inferred from keys)
//	ARTEX_LLM_MODEL    = model id        (default: per provider)
//	ARTEX_LLM_BASE_URL = endpoint        (optional; ollama defaults to localhost:11434/v1)
//	ARTEX_LLM_PROXY    = proxy URL        (optional; http/https/socks5)
//	ANTHROPIC_API_KEY / OPENAI_API_KEY         = credentials (unused for ollama)
func FromEnv() (Config, bool) {
	// Case- and space-insensitive: "Ollama" used to miss every case below and
	// fall through to anthropic, sending ANTHROPIC_API_KEY to the Ollama base URL.
	prov := strings.ToLower(strings.TrimSpace(os.Getenv("ARTEX_LLM_PROVIDER")))
	anthKey := os.Getenv("ANTHROPIC_API_KEY")
	oaiKey := os.Getenv("OPENAI_API_KEY")

	if prov == "" {
		switch {
		case anthKey != "":
			prov = "anthropic"
		case oaiKey != "":
			prov = "openai"
		default:
			return Config{}, false
		}
	}

	c := Config{
		BaseURL: os.Getenv("ARTEX_LLM_BASE_URL"),
		Model:   os.Getenv("ARTEX_LLM_MODEL"),
		Proxy:   strings.TrimSpace(os.Getenv("ARTEX_LLM_PROXY")),
		// Streaming by default; ARTEX_LLM_STREAM=false/0/off explicitly switches to
		// non-streaming.
		Stream: !isFalsy(os.Getenv("ARTEX_LLM_STREAM")),
	}
	switch prov {
	case "openai":
		c.Format = llm.FormatOpenAI
		c.APIKey = oaiKey
		if c.Model == "" {
			if openAIUsesOfficialEndpoint(c.BaseURL) {
				c.Model = DefaultOpenAIModel
			} else {
				// Custom gateways keep the old fallback: they may not serve
				// the OpenAI replacement model.
				c.Model = "gpt-4o"
			}
		}
	case "openai-responses":
		c.Format = llm.FormatOpenAIResponses
		c.APIKey = oaiKey
		if c.Model == "" {
			c.Model = defaultOpenAIResponsesModel
		}
	case "ollama":
		c.Format = FormatOllama
		// Deliberately NOT inheriting OPENAI_API_KEY: a local Ollama ignores the
		// bearer token, so the only thing the inheritance could do is ship a real
		// cloud key to the endpoint. A gateway that does require a key can still
		// be configured as a saved profile with an explicit one.
		c.BaseURL = normalizeOllamaBaseURL(c.BaseURL)
		if c.Model == "" {
			c.Model = "llama3.2"
		}
	case "bedrock-gateway":
		c.Format = FormatBedrockGateway
		c.APIKey = strings.TrimSpace(os.Getenv("ARTEX_LLM_API_KEY"))
		c.CustomHeaders = os.Getenv("ARTEX_LLM_CUSTOM_HEADERS")
		if c.BaseURL == "" || c.Model == "" {
			return Config{}, false
		}
	default:
		c.Format = llm.FormatAnthropic
		c.APIKey = anthKey
		if c.Model == "" {
			c.Model = "claude-opus-4-8"
		}
	}
	ApplyOpenAIDefaults(&c)
	// Ollama runs without a key: only the cloud formats gate on one.
	if c.APIKey == "" && c.NeedsAPIKey() {
		return Config{}, false
	}
	return c, true
}

// ConfigFrom builds a Config from UI-provided strings (provider defaults to
// anthropic; model defaults per provider). Inputs are trimmed and the base URL
// is normalized to the API base the provider expects (the provider appends the
// endpoint path itself), so a full endpoint URL is tolerated.
func ConfigFrom(provider, model, baseURL, apiKey, proxy string) Config {
	c := Config{
		Model:   strings.TrimSpace(model),
		BaseURL: strings.TrimRight(strings.TrimSpace(baseURL), "/"),
		APIKey:  strings.TrimSpace(apiKey),
		Proxy:   strings.TrimSpace(proxy),
		Stream:  true, // streaming by default; the caller overrides per profile
	}
	switch strings.TrimSpace(provider) {
	case "openai":
		c.Format = llm.FormatOpenAI
		// provider appends "/chat/completions"; tolerate a full endpoint URL.
		c.BaseURL = strings.TrimRight(strings.TrimSuffix(c.BaseURL, "/chat/completions"), "/")
		if c.Model == "" {
			if openAIUsesOfficialEndpoint(c.BaseURL) {
				c.Model = DefaultOpenAIModel
			} else {
				c.Model = "gpt-4o"
			}
		}
	case "openai-responses":
		c.Format = llm.FormatOpenAIResponses
		// provider appends "/responses"; tolerate a full endpoint URL.
		c.BaseURL = strings.TrimRight(strings.TrimSuffix(c.BaseURL, "/responses"), "/")
		if c.Model == "" {
			c.Model = defaultOpenAIResponsesModel
		}
	case "ollama":
		c.Format = FormatOllama
		// Ollama's OpenAI-compatible endpoint lives at /v1 and the provider
		// appends "/chat/completions". Never leave it empty: an empty BaseURL
		// would let the SDK fall back to OpenAI's public endpoint with this
		// profile's request.
		c.BaseURL = normalizeOllamaBaseURL(c.BaseURL)
		if c.Model == "" {
			c.Model = "llama3.2"
		}
	case "bedrock-gateway":
		c.Format = FormatBedrockGateway
		// No public-provider defaults: an absent URL, model or token fails closed.
		c.BaseURL = strings.TrimRight(strings.TrimSuffix(strings.TrimSuffix(c.BaseURL, "/invoke-with-response-stream"), "/invoke"), "/")
	default:
		c.Format = llm.FormatAnthropic
		// provider appends "/v1/messages".
		c.BaseURL = strings.TrimRight(strings.TrimSuffix(c.BaseURL, "/v1/messages"), "/")
		if c.Model == "" {
			c.Model = "claude-opus-4-8"
		}
	}
	ApplyOpenAIDefaults(&c)
	return c
}

// isFalsy reports whether an env-var string explicitly requests "off". Empty or
// unrecognized → false (so an unset var keeps the streaming default).
func isFalsy(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "0", "false", "off", "no":
		return true
	}
	return false
}

// Provider returns the short provider name
// ("anthropic"/"openai"/"openai-responses"/"ollama").
func (c Config) Provider() string {
	switch c.Format {
	case llm.FormatOpenAI:
		return "openai"
	case llm.FormatOpenAIResponses:
		return "openai-responses"
	case FormatOllama:
		return "ollama"
	case FormatBedrockGateway:
		return "bedrock-gateway"
	}
	return "anthropic"
}

// sameOriginRedirect keeps a model client on the origin it was configured with.
// A cross-origin hop is returned as the final response (3xx) instead of being
// followed, so the request body and credential headers are never replayed at a
// different host.
func sameOriginRedirect(req *http.Request, via []*http.Request) error {
	if len(via) == 0 {
		return nil
	}
	if len(via) >= 10 {
		return errors.New("stopped after 10 redirects")
	}
	origin := via[0].URL
	if !strings.EqualFold(req.URL.Scheme, origin.Scheme) || !strings.EqualFold(req.URL.Host, origin.Host) {
		return http.ErrUseLastResponse
	}
	return nil
}

// NewProvider builds an llm.Provider from the config. When a rate is set, the
// limiter lives on the single provider instance — so planner + all workers +
// main agent (which share this provider) are bounded by one shared rate limit.
func (c Config) NewProvider() (llm.Provider, error) {
	sessionHeader := c.SessionHeaderKey
	if c.Options != (llmpolicy.Options{}) {
		sessionHeader = "" // Affinity owns the header only after explicit opt-in.
	}
	client, err := c.quotaAwareHTTPClient(sessionHeader)
	if err != nil {
		return nil, err
	}
	if c.RedirectPolicy != nil {
		client.CheckRedirect = c.RedirectPolicy.CheckRedirect
	} else {
		// Model requests carry credentials (API key header, Anthropic's custom
		// credential header, provider keys in bodies). Refuse any redirect that
		// leaves the configured origin so a 30x cannot replay them at another
		// host; same-origin redirects still work.
		client.CheckRedirect = sameOriginRedirect
	}
	wireFormat := c.Format
	baseURL := c.BaseURL
	apiKey := c.APIKey
	// Ollama speaks OpenAI's Chat Completions on the wire. Bundle the keyless
	// defaults here so an Ollama config can never leak toward the SDK's env-
	// driven fallbacks: BaseURL to OpenAI's public endpoint, APIKey to
	// OPENAI_API_KEY. A local Ollama ignores the placeholder token; a gateway
	// that requires one carries a real key in the profile.
	if wireFormat == FormatOllama {
		wireFormat = llm.FormatOpenAI
		if strings.TrimSpace(baseURL) == "" {
			baseURL = DefaultOllamaBaseURL
		}
		if strings.TrimSpace(apiKey) == "" {
			apiKey = ollamaPlaceholderKey
		}
	}
	if wireFormat == FormatBedrockGateway {
		headers, err := validateBedrockGateway(baseURL, apiKey, c.Model, c.CustomHeaders)
		if err != nil {
			return nil, err
		}
		wireFormat = llm.FormatAnthropic
		qt := client.Transport.(quotaAwareTransport)
		qt.base = &bedrockGatewayTransport{base: qt.base, baseURL: baseURL, token: apiKey, model: c.Model, headers: headers}
		client.Transport = qt
		client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	}
	openAIReasoningNone := c.Format == llm.FormatOpenAI && strings.EqualFold(strings.TrimSpace(c.ReasoningEffort), DefaultOpenAIReasoningEffort)
	if wireFormat == llm.FormatOpenAI {
		// Keep the compatibility layer outside quotaAwareTransport so the LLM
		// recorder still captures the provider's raw response body.
		client.Transport = openAIContentCompatTransport{base: client.Transport}
		if openAIReasoningNone {
			client.Transport = openAIReasoningEffortNoneTransport{base: client.Transport}
		}
	}
	extraBody, err := ParseExtraBody(c.ExtraBody)
	if err != nil {
		return nil, err
	}
	if len(extraBody) > 0 {
		if wireFormat != llm.FormatOpenAIResponses {
			return nil, errors.New("extra arguments require the OpenAI Responses format")
		}
		client.Transport = extraBodyTransport{base: client.Transport, extraBody: extraBody}
	}
	lc := llm.Config{
		Format:     wireFormat,
		BaseURL:    baseURL,
		APIKey:     apiKey,
		Model:      c.Model,
		HTTPClient: client,
	}
	// The thinking on/off and effort fields are each passed through as-is (empty =
	// the field is not sent). The two are decoupled: send only thinking.type, only
	// effort, both, or neither.
	lc.ThinkingType = c.ThinkingType
	lc.ReasoningEffort = c.ReasoningEffort
	if openAIReasoningNone {
		// Sent by openAIReasoningEffortNoneTransport instead; passing "none" to
		// Norma would enable its thinking-mode message rewriting.
		lc.ReasoningEffort = ""
	}
	// Field-name selection for the output cap (empty = use max_tokens). The cap's
	// VALUE is not here: it travels per round with agentcore.Options.MaxTokens; the
	// provider only decides which key to put it under.
	lc.MaxTokensField = c.MaxTokensField
	// Retry params share the SDK's semantics (attempts: 0=default/negative=off;
	// interval: 0=exponential backoff/>0=fixed), passed through verbatim.
	lc.MaxRetries = c.Retry.ConnectAttempts
	lc.RetryInterval = c.Retry.ConnectInterval
	lc.EmptyResponseRetries = c.Retry.EmptyAttempts
	lc.EmptyResponseInterval = c.Retry.EmptyInterval
	if c.RatePerSecond > 0 || c.RatePerMinute > 0 {
		lc.RateLimit = &llm.RateLimit{PerSecond: c.RatePerSecond, PerMinute: c.RatePerMinute}
	}
	if c.Options == (llmpolicy.Options{}) {
		return llm.NewProvider(lc)
	}
	_, err = attachAffinity(client, &lc, c)
	if err != nil {
		return nil, err
	}
	inner, err := llm.NewProvider(lc)
	if err != nil {
		return nil, err
	}
	return &affinityProvider{inner: inner}, nil
}

// IsQuotaExhaustedMessage reports explicit balance, billing, credit, or
// quota-exhaustion signals; see llmpolicy.IsQuotaExhaustedMessage.
func IsQuotaExhaustedMessage(message string) bool {
	return llmpolicy.IsQuotaExhaustedMessage(message)
}

// IsQuotaExhaustedResponse classifies an HTTP response using its real HTTP
// status code alongside the body; see llmpolicy.IsQuotaExhaustedResponse.
func IsQuotaExhaustedResponse(statusCode int, message string) bool {
	return llmpolicy.IsQuotaExhaustedResponse(statusCode, message)
}

// ParseExtraBody accepts only additional request fields, not fields that ARTEX
// itself owns when constructing a Responses API call.
func ParseExtraBody(raw string) (map[string]json.RawMessage, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	if len(raw) > 4096 {
		return nil, errors.New("extra arguments exceed 4096 bytes")
	}
	var extra map[string]json.RawMessage
	if err := json.Unmarshal([]byte(raw), &extra); err != nil || extra == nil {
		return nil, errors.New("extra arguments must be a JSON object")
	}
	for key := range extra {
		switch key {
		case "model", "input", "instructions", "tools", "tool_choice", "stream", "store", "prompt_cache_key", "max_output_tokens", "previous_response_id", "conversation":
			return nil, fmt.Errorf("extra arguments cannot replace %q", key)
		}
	}
	return extra, nil
}

func mergeExtraBody(req *http.Request, extra map[string]json.RawMessage) (*http.Request, error) {
	if req.Method != http.MethodPost || !strings.HasSuffix(req.URL.Path, "/responses") {
		return req, nil
	}
	if req.Body == nil {
		return nil, errors.New("Responses request has no body")
	}
	raw, err := io.ReadAll(req.Body)
	_ = req.Body.Close()
	if err != nil {
		return nil, fmt.Errorf("read Responses request: %w", err)
	}
	var body map[string]json.RawMessage
	if err := json.Unmarshal(raw, &body); err != nil || body == nil {
		return nil, errors.New("Responses request is not a JSON object")
	}
	for key, value := range extra {
		if current, exists := body[key]; exists {
			var a, b bytes.Buffer
			_ = json.Compact(&a, current)
			_ = json.Compact(&b, value)
			if !bytes.Equal(a.Bytes(), b.Bytes()) {
				return nil, fmt.Errorf("extra arguments cannot replace request field %q", key)
			}
			continue // a same-origin redirect may resend an already-merged body
		}
		body[key] = value
	}
	merged, err := json.Marshal(body)
	if err != nil {
		return nil, fmt.Errorf("encode Responses request: %w", err)
	}
	copy := req.Clone(req.Context())
	copy.Body = io.NopCloser(bytes.NewReader(merged))
	copy.ContentLength = int64(len(merged))
	copy.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(merged)), nil }
	return copy, nil
}

// extraBodyTransport merges profile fields before the inner transport records
// or sends a Responses request. The inner transport is already configured.
type extraBodyTransport struct {
	base      http.RoundTripper
	extraBody map[string]json.RawMessage
}

func (t extraBodyTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	req, err := mergeExtraBody(req, t.extraBody)
	if err != nil {
		return nil, err
	}
	return t.base.RoundTrip(req)
}

// quotaAwareTransport preserves Norma's normal retry behavior except for a 429
// whose body explicitly says the account quota/balance is exhausted. Norma's
// retry loop treats every 429 as transient; normalizing only that response to
// 402 lets a task router fail over immediately while retaining the original
// response body for provider-specific classification and audit logs.
type quotaAwareTransport struct {
	base http.RoundTripper
	// sessionHeaderKey, when non-empty, is the HTTP header name each request
	// carries; its value is the session id read from the request context. Empty
	// disables it. See Config.SessionHeaderKey.
	sessionHeaderKey string
	// userAgent, when non-empty, is set as the User-Agent header on every request.
	// Empty leaves the default UA untouched. See Config.UserAgent.
	userAgent string
}

func (t quotaAwareTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	// Custom session-id header: name is user-configured, value is THIS run's
	// session id (norma stashes it on the context via transcript.WithSessionID).
	// Stable across a session's turns and distinct across sessions — exactly what
	// a session-keyed prompt cache wants. Skipped when no session id is present.
	if t.sessionHeaderKey != "" {
		if sid := transcript.SessionIDFrom(req.Context()); sid != "" {
			req.Header.Set(t.sessionHeaderKey, sid)
		}
	}
	// Custom User-Agent: override only when configured, so an empty value keeps the
	// underlying transport's default UA exactly as before.
	if t.userAgent != "" {
		req.Header.Set("User-Agent", t.userAgent)
	}
	// When LLM recording is on, the Recorder puts a Capture on the context so the
	// raw wire bodies can be persisted. This is the only layer that still sees
	// them: norma builds the request body internally and decodes the SSE response
	// before either reaches the recorder.
	capt := llmrec.CaptureFrom(req.Context())
	capt.SetRequest(requestBodySnapshot(req))

	resp, err := t.base.RoundTrip(req)
	if err != nil || resp == nil {
		return resp, err
	}
	// Tee rather than read: a 200 is an SSE stream that must keep streaming. The
	// 429 branch below reads through this wrapper, so its body lands in the
	// capture before being replaced.
	resp.Body = llmrec.NoteModel(req.Context(), resp.StatusCode, capt.TeeResponse(resp.StatusCode, resp.Body))

	if resp.StatusCode != http.StatusTooManyRequests {
		return resp, nil
	}
	body, readErr := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	resp.Body = io.NopCloser(bytes.NewReader(body))
	resp.ContentLength = int64(len(body))
	if readErr != nil {
		return resp, nil
	}
	if IsQuotaExhaustedResponse(resp.StatusCode, string(body)) {
		resp.StatusCode = http.StatusPaymentRequired
		resp.Status = "402 Payment Required"
	}
	return resp, nil
}

// requestBodySnapshot copies an outgoing request body without consuming it.
// norma builds every model request from a *bytes.Reader, so net/http populates
// GetBody and the copy has no effect on what gets sent.
func requestBodySnapshot(req *http.Request) string {
	if req.GetBody == nil {
		return ""
	}
	rc, err := req.GetBody()
	if err != nil {
		return ""
	}
	defer rc.Close()
	b, err := io.ReadAll(rc)
	if err != nil {
		return ""
	}
	return string(b)
}

// ResponseTimeouts returns the header and idle limits for this profile.
// The server also uses the header limit on its own guarded transport.
// Precedence: the profile's RequestTimeout, then ARTEX_LLM_REQUEST_TIMEOUT
// (one bound for both), then the separate header and idle settings.
func (c Config) ResponseTimeouts() (header, idle time.Duration) {
	if c.RequestTimeout == 0 {
		if timeout := LLMRequestTimeout(); timeout > 0 {
			return timeout, timeout
		}
		return LLMResponseHeaderTimeout(), LLMStreamIdleTimeout()
	}
	timeout := max(c.RequestTimeout, 0)
	return timeout, timeout
}

func (c Config) quotaAwareHTTPClient(sessionHeaderKey string) (*http.Client, error) {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	ApplyLLMTransportTimeouts(transport)
	proxy := strings.TrimSpace(c.Proxy)
	if proxy == "" {
		transport.Proxy = nil // empty = direct; no fallback to the HTTP_PROXY/HTTPS_PROXY env vars
	} else {
		// Validation errors reach API responses and logs: never quote the
		// proxy address, its scheme, or url.Parse's raw error (which quotes
		// its input), since the URL may carry credentials.
		proxyURL, err := url.Parse(proxy)
		if err != nil {
			return nil, errors.New("llm: proxy address is not a valid URL")
		}
		switch proxyURL.Scheme {
		case "http", "https", "socks5":
		case "":
			return nil, errors.New("llm: proxy address is missing a scheme (use http://, https://, or socks5://)")
		default:
			return nil, errors.New("llm: unsupported proxy scheme (use http, https, or socks5)")
		}
		if proxyURL.Host == "" {
			return nil, errors.New("llm: proxy address is missing a host")
		}
		transport.Proxy = http.ProxyURL(proxyURL)
	}
	header, idle := c.ResponseTimeouts()
	base := c.HTTPTransport
	if base == nil {
		transport.ResponseHeaderTimeout = header
		base = transport
	}
	return &http.Client{Transport: quotaAwareTransport{
		base:             newLLMTimeoutTransport(base, header, idle),
		sessionHeaderKey: strings.TrimSpace(sessionHeaderKey),
		userAgent:        strings.TrimSpace(c.UserAgent),
	}}, nil
}

// MaxUserAgentLen bounds a custom User-Agent value. Generous for real UA strings
// while keeping a pathological value out of every outbound request.
const MaxUserAgentLen = 256

// ValidateUserAgent trims a custom User-Agent and returns the cleaned value. An
// empty/blank input is valid and means "no override" (keep the default UA). A
// non-empty value is rejected when it exceeds MaxUserAgentLen or contains any
// control character (including CR/LF, which would allow header injection).
func ValidateUserAgent(raw string) (string, error) {
	ua := strings.TrimSpace(raw)
	if ua == "" {
		return "", nil
	}
	if len(ua) > MaxUserAgentLen {
		return "", fmt.Errorf("user agent too long: %d bytes (max %d)", len(ua), MaxUserAgentLen)
	}
	for _, r := range ua {
		if r < 0x20 || r == 0x7f {
			return "", fmt.Errorf("user agent contains a control character")
		}
	}
	return ua, nil
}

// logTestConnection prints the raw HTTP status code(s) and response body of a
// connection test to the server log, so "click test" leaves a diagnosable trail of
// exactly what the gateway returned — 401 bodies, quota text, empty frames — not
// just the collapsed ok/err the UI shows. Bodies are clipped to keep a chatty
// SSE stream from flooding the log.
func logTestConnection(c Config, capt *llmrec.Capture) {
	attempts := capt.Attempts()
	if c.Format == FormatBedrockGateway {
		if len(attempts) == 0 {
			slog.Warn("[llm-test] bedrock-gateway: no HTTP request was sent")
			return
		}
		for i, a := range attempts {
			slog.Info("[llm-test] bedrock-gateway attempt", "attempt", i+1, "attempts", len(attempts), "status", a.Status)
		}
		return
	}
	if len(attempts) == 0 {
		slog.Warn("[llm-test] no HTTP request was ever sent (config resolution or connection setup failed)",
			"provider", c.Provider(), "model", c.Model, "base_url", c.BaseURL)
		return
	}
	for i, a := range attempts {
		slog.Info("[llm-test] connection attempt",
			"provider", c.Provider(), "model", c.Model, "base_url", c.BaseURL,
			"attempt", i+1, "attempts", len(attempts), "status", a.Status, "response_body", clipBody(a.Body))
	}
}

// clipBody trims a wire body for logging. 4K is plenty to show an error JSON or
// the head of an SSE stream while bounding a runaway response.
func clipBody(s string) string {
	s = strings.TrimSpace(s)
	// One log record per attempt. A body that contains a newline would
	// otherwise look like a second log line.
	s = strings.ReplaceAll(s, "\r\n", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "\r", " ")
	if s == "" {
		return "(empty)"
	}
	const max = 4096
	if len(s) > max {
		return s[:max] + fmt.Sprintf("…(truncated, %d bytes total)", len(s))
	}
	return s
}

// TestConnection makes a minimal real completion to verify the provider/model/
// endpoint/key actually work. Returns the round-trip latency and the model's
// reply text.
func TestConnection(ctx context.Context, c Config) (time.Duration, string, error) {
	prov, err := c.NewProvider()
	if err != nil {
		return 0, "", err
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	// Capture the raw wire messages: what a connection test most needs to see is
	// exactly what the gateway returned (status code + response body), which is gone
	// once norma decodes the response into StreamEvents. quotaAwareTransport finds
	// this Capture on the context and fills in each HTTP attempt's status and body.
	ctx, capt := llmrec.NewCapture(ctx)
	defer logTestConnection(c, capt)
	// A connection test is a one-shot path that bypasses agentcore's session loop, so
	// nobody attaches a session id to the context. For endpoints configured with a
	// SessionHeaderKey (e.g. opencode zen mandates the x-opencode-session header and
	// rejects with 400 MissingSessionID without it), this caused the "conversations
	// work, but clicking test gives a 400" discrepancy. Here we attach a one-time
	// random session id so the test uses the exact same header logic as a real
	// conversation; endpoints without a SessionHeaderKey don't read it, no side
	// effects.
	ctx = transcript.WithSessionID(ctx, "conntest-"+transcript.NewSessionID())
	start := time.Now()
	// MaxTokens must be generous: reasoning models (e.g. deepseek-v4-pro) emit a long
	// stretch of thinking before answering (measured ~2900 tokens even for a one-word
	// "ping"). Given only 32, the model stays stuck "thinking" until it hits the
	// output cap (finish=length) and gets truncated — the connection test still passes
	// (err=nil) but shows as a messy "interrupted/length/resume". Give it enough
	// budget to emit OK cleanly (finish=stop).
	// EscalateMaxTokens stays false: don't raise the cap and retry on truncation, to
	// avoid burning tokens in a resume loop.
	probe := &connTestProvider{inner: prov}
	reply, err := agentcore.Run(ctx, agentcore.Options{
		Provider:       probe,
		SystemPrompt:   []string{"You are a connection test. Just output the two characters OK — no thinking, no explanation, nothing else."},
		Tools:          []actool.CoreTool{}, // not nil: nil means the SDK's unconfined file and shell tools
		PermissionMode: acperm.ModeBypass,
		MaxTurns:       1,
		MaxTokens:      8192,
		NonStreaming:   !c.Stream, // use this profile's real send/receive mode for the connection test
		// Without this the SDK still adds TaskOutput/TaskStop/TaskList/Monitor, and
		// some models answer the test with a call to one of them instead of OK.
		DisableBackgroundTasks: true,
	}, "ping")
	lat := time.Since(start)
	if err != nil {
		if c.Format == FormatBedrockGateway {
			attempts := capt.Attempts()
			if len(attempts) > 0 && attempts[len(attempts)-1].Status >= 400 {
				return lat, "", fmt.Errorf("Bedrock gateway returned HTTP %d", attempts[len(attempts)-1].Status)
			}
			// Only adapter-generated errors are shown; transport errors may carry
			// gateway-supplied text.
			var gwErr *bedrockGatewayError
			if errors.As(err, &gwErr) {
				return lat, "", gwErr
			}
			return lat, "", fmt.Errorf("Bedrock gateway connection failed")
		}
		return lat, "", err
	}
	// Reject tool-call replies (#526): the connection test asks for plain text
	// with no tools; a model answering with a tool call or tool_calls/tool_use
	// finish reason must not be reported as Connected even if it also emitted text.
	if probe.sawToolCall || isToolCallStopReason(probe.stopReason) {
		return lat, "", fmt.Errorf("the model returned a tool call instead of a text reply (finish_reason=%q)", probe.stopReason)
	}
	// err==nil is not enough: requests that go through while the model emits nothing
	// at all really happen (thinking burned the whole budget, the body got swallowed
	// by a safety policy, a compatibility layer dropped the content). Such a config
	// means "no replies" in conversations, yet the test would report success — exactly
	// the discrepancy this check eliminates. No visible body = fail.
	reply = strings.TrimSpace(reply)
	if reply == "" {
		return lat, "", emptyReplyError(probe)
	}
	return lat, reply, nil
}

// emptyReplyError explains a completed call whose visible text was empty.
// Reasoning-only replies and a length stop are named so a thinking model that
// exhausted its budget is not reported as a transport failure.
func emptyReplyError(p *connTestProvider) error {
	reason := strings.TrimSpace(p.stopReason)
	if p.sawThinking {
		switch reason {
		case "max_tokens", "length":
			return fmt.Errorf("the model returned reasoning and no visible content (finish_reason=%q); the token budget was consumed before it wrote a reply", reason)
		case "":
			return fmt.Errorf("the model returned reasoning and no visible content")
		default:
			return fmt.Errorf("the model returned reasoning and no visible content (finish_reason=%q)", reason)
		}
	}
	if reason != "" {
		return fmt.Errorf("the model returned no content (finish_reason=%q)", reason)
	}
	return fmt.Errorf("the model returned no content (the request went through, but no text was returned)")
}

// connTestProvider observes the raw provider response during TestConnection so
// tool-call replies and tool_calls/tool_use stop reasons are rejected (#526).
type connTestProvider struct {
	inner       llm.Provider
	sawToolCall bool
	sawThinking bool
	stopReason  string
}

func (p *connTestProvider) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		for ev, err := range p.inner.Stream(ctx, req) {
			if err == nil {
				if ev.Type == llm.SEToolUseStart {
					p.sawToolCall = true
				}
				if ev.Type == llm.SEThinkingDelta && ev.Text != "" {
					p.sawThinking = true
				}
				if ev.StopReason != "" {
					p.stopReason = ev.StopReason
				}
			}
			if !yield(ev, err) {
				return
			}
		}
	}
}

func (p *connTestProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	msg, stopReason, usage, err := p.inner.Complete(ctx, req)
	if err == nil {
		if len(msg.ToolUses()) > 0 {
			p.sawToolCall = true
		}
		for _, b := range msg.Content {
			if b.Type == llm.BlockThinking && b.Thinking != "" {
				p.sawThinking = true
				break
			}
		}
		if stopReason != "" {
			p.stopReason = stopReason
		}
	}
	return msg, stopReason, usage, err
}

func isToolCallStopReason(stopReason string) bool {
	switch strings.ToLower(strings.TrimSpace(stopReason)) {
	case "tool_use", "tool_calls":
		return true
	default:
		return false
	}
}
