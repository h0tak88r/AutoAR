package agent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"iter"
	"log"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Autumn-27/artex/llmpolicy"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/transcript"
	"github.com/google/uuid"
)

type affinityBudgetKey struct{}
type affinityBudget struct{ used atomic.Bool }

// affinityProvider establishes one recovery budget per logical invocation,
// including all HTTP attempts performed inside Norma.
type affinityProvider struct {
	inner llm.Provider
}

func (p *affinityProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return p.inner.Complete(context.WithValue(ctx, affinityBudgetKey{}, &affinityBudget{}), req)
}
func (p *affinityProvider) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		callCtx := context.WithValue(ctx, affinityBudgetKey{}, &affinityBudget{})
		p.inner.Stream(callCtx, req)(yield)
	}
}

type routeBinding struct {
	id      string
	expires time.Time
}
type affinityTransport struct {
	base           http.RoundTripper
	format, header string
	options        llmpolicy.Options
	mu             sync.Mutex
	routes         map[string]routeBinding
}

const maxAffinityBindings = 4096
const affinityIdleTTL = 24 * time.Hour

// Only rotated IDs occupy the bounded map. A cold/new session uses the existing
// logical ID, preserving the bindings established before this feature.
func (t *affinityTransport) route(key, sid string) string {
	t.mu.Lock()
	defer t.mu.Unlock()
	if b, ok := t.routes[key]; ok {
		if time.Now().Before(b.expires) {
			b.expires = time.Now().Add(affinityIdleTTL)
			t.routes[key] = b
			return b.id
		}
		delete(t.routes, key)
	}
	return sid
}
func (t *affinityTransport) rotate(key, previous string) string {
	t.mu.Lock()
	defer t.mu.Unlock()
	if b, ok := t.routes[key]; ok && b.id != previous && time.Now().Before(b.expires) {
		return b.id
	}
	if t.routes == nil {
		t.routes = make(map[string]routeBinding)
	}
	if len(t.routes) >= maxAffinityBindings {
		var oldest string
		var expiry time.Time
		for k, b := range t.routes {
			if oldest == "" || b.expires.Before(expiry) {
				oldest, expiry = k, b.expires
			}
		}
		delete(t.routes, oldest)
	}
	id := "artex-" + uuid.NewString()
	t.routes[key] = routeBinding{id, time.Now().Add(affinityIdleTTL)}
	return id
}

func (t *affinityTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	policy, err := llmpolicy.Resolve(req.URL.String(), t.format, t.header, t.options)
	if err != nil {
		if req.Body != nil {
			_ = req.Body.Close()
		}
		return nil, err
	}
	sid := transcript.SessionIDFrom(req.Context())
	if sid == "" || !generationRequest(req, t.format) {
		return t.base.RoundTrip(req)
	}
	outgoing := req.Clone(req.Context())
	if policy.PromptCacheKey {
		outgoing, err = withPromptCacheKey(req, sid)
		if err != nil {
			if req.Body != nil {
				_ = req.Body.Close()
			}
			return nil, err
		}
	}
	if policy.SessionHeader == "" {
		return t.base.RoundTrip(outgoing)
	}
	key := strings.ToLower(req.URL.Scheme+"://"+req.URL.Host) + "\x00" + sid
	route := sid
	if policy.RecoverSession {
		route = t.route(key, sid)
	}
	outgoing.Header.Set(policy.SessionHeader, route)
	resp, err := t.base.RoundTrip(outgoing)
	if err != nil || resp == nil || resp.Body == nil || resp.StatusCode != http.StatusGone || !policy.RecoverSession {
		return resp, err
	}
	budget, _ := req.Context().Value(affinityBudgetKey{}).(*affinityBudget)
	if budget == nil || budget.used.Load() || req.GetBody == nil || req.Context().Err() != nil {
		return resp, nil
	}
	// Bound parsing, and preserve the response verbatim on every non-match.
	const maxErrorBody = 64 << 10
	body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxErrorBody+1))
	if readErr != nil || len(body) > maxErrorBody {
		resp.Body = &prefixBody{Reader: io.MultiReader(bytes.NewReader(body), resp.Body), Closer: resp.Body}
		return resp, nil
	}
	_ = resp.Body.Close()
	resp.Body = io.NopCloser(bytes.NewReader(body))
	if !tokenHubSessionExpired(body) || !budget.used.CompareAndSwap(false, true) {
		return resp, nil
	}
	retryBody, err := outgoing.GetBody()
	if err != nil {
		return resp, nil
	}
	if req.Context().Err() != nil {
		_ = retryBody.Close()
		return resp, nil
	}
	next := t.rotate(key, route)
	retry := outgoing.Clone(req.Context())
	retry.Body = retryBody
	retry.Header.Set(policy.SessionHeader, next)
	_ = resp.Body.Close()
	log.Printf("[llm-affinity] platform=tokenhub status=410 code=410001 recovery_attempt=1")
	recovered, err := t.base.RoundTrip(retry)
	status := 0
	if recovered != nil {
		status = recovered.StatusCode
	}
	log.Printf("[llm-affinity] platform=tokenhub recovery_status=%d transport_error=%t", status, err != nil)
	return recovered, err
}

// Norma v0.4.13 serializes requests into replayable JSON bodies. Keep the SDK's
// fields as raw JSON so token limits, large numbers and vendor/tool data survive
// unchanged; only add the request-scoped cache key. Never mutate caller headers
// or reuse a body reader across retries or concurrent invocations.
func withPromptCacheKey(req *http.Request, sid string) (*http.Request, error) {
	if req.GetBody == nil {
		return nil, fmt.Errorf("cache affinity requires a replayable JSON request")
	}
	body, err := req.GetBody()
	if err != nil {
		return nil, err
	}
	data, err := io.ReadAll(body)
	_ = body.Close()
	if err != nil {
		return nil, err
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(data, &fields) != nil || fields == nil {
		return nil, fmt.Errorf("cache affinity requires a JSON object")
	}
	sum := sha256.Sum256([]byte(sid))
	fields["prompt_cache_key"], _ = json.Marshal(hex.EncodeToString(sum[:]))
	data, err = json.Marshal(fields)
	if err != nil {
		return nil, err
	}
	outgoing := req.Clone(req.Context())
	outgoing.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(data)), nil }
	outgoing.Body, _ = outgoing.GetBody()
	outgoing.ContentLength = int64(len(data))
	outgoing.Header.Del("Content-Length")
	if req.Body != nil {
		_ = req.Body.Close()
	}
	return outgoing, nil
}

type prefixBody struct {
	io.Reader
	io.Closer
}

func tokenHubSessionExpired(body []byte) bool {
	var value struct {
		Code  json.RawMessage `json:"code"`
		Error struct {
			Code json.RawMessage `json:"code"`
		} `json:"error"`
	}
	if json.Unmarshal(body, &value) != nil {
		return false
	}
	code := bytes.TrimSpace(value.Code)
	if len(code) == 0 {
		code = bytes.TrimSpace(value.Error.Code)
	}
	return bytes.Equal(code, []byte("410001")) || bytes.Equal(code, []byte(`"410001"`))
}
func generationRequest(req *http.Request, format string) bool {
	if req.Method != http.MethodPost {
		return false
	}
	suffix := map[string]string{"openai": "/chat/completions", "openai-responses": "/responses", "anthropic": "/messages"}[format]
	return suffix != "" && strings.HasSuffix(strings.TrimRight(req.URL.Path, "/"), suffix)
}

// affinityBaseURL mirrors the official Norma v0.4.13 endpoint defaults. The
// resolved URL is also passed to the SDK, keeping preview and runtime aligned.
func affinityBaseURL(format llm.Format, base string) string {
	if base != "" {
		return base
	}
	env, fallback := "OPENAI_BASE_URL", "https://api.openai.com/v1"
	if format == llm.FormatAnthropic {
		env, fallback = "ANTHROPIC_BASE_URL", "https://api.anthropic.com"
	}
	if value := os.Getenv(env); value != "" {
		return value
	}
	return fallback
}

// CachePolicy resolves the same endpoint and options as provider construction.
func (c Config) CachePolicy() (llmpolicy.Policy, error) {
	format, base := c.Format, c.BaseURL
	if format == FormatOllama {
		format = llm.FormatOpenAI
		if strings.TrimSpace(base) == "" {
			base = DefaultOllamaBaseURL
		}
	}
	if format == FormatBedrockGateway {
		format = llm.FormatAnthropic
	}
	effective := affinityBaseURL(format, base)
	options := c.Options
	if options == (llmpolicy.Options{}) {
		options = llmpolicy.Options{SessionHeaderMode: llmpolicy.Off, SessionRecoveryMode: llmpolicy.Off, PromptCacheKeyMode: llmpolicy.Off}
		if strings.TrimSpace(c.SessionHeaderKey) != "" {
			options.SessionHeaderMode = llmpolicy.Custom
		}
	}
	return llmpolicy.Resolve(effective, string(format), c.SessionHeaderKey, options)
}

func attachAffinity(client *http.Client, lc *llm.Config, c Config) (llmpolicy.Policy, error) {
	lc.BaseURL = affinityBaseURL(lc.Format, lc.BaseURL)
	policy, err := llmpolicy.Resolve(lc.BaseURL, string(lc.Format), c.SessionHeaderKey, c.Options)
	if err != nil {
		return policy, err
	}
	client.Transport = &affinityTransport{base: client.Transport, format: string(lc.Format), header: c.SessionHeaderKey, options: c.Options}
	// Preserve any stricter application redirect policy.
	previous := client.CheckRedirect
	client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if previous != nil {
			if err := previous(req, via); err != nil {
				return err
			}
		}
		if len(via) >= 10 {
			return fmt.Errorf("stopped after 10 redirects")
		}
		if len(via) > 0 && (!strings.EqualFold(req.URL.Host, via[0].URL.Host) || req.URL.Scheme != via[0].URL.Scheme) {
			return http.ErrUseLastResponse
		}
		return nil
	}
	return policy, nil
}
