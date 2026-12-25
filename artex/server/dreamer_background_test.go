package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

type dreamerFixtureProvider struct {
	llm.Provider
	complete func(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error)
}

func TestDreamerWorkerStartupContext(t *testing.T) {
	for _, canceledAtStart := range []bool{true, false} {
		t.Run(fmt.Sprintf("canceled_at_start=%t", canceledAtStart), func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if canceledAtStart {
				cancel()
			}
			replacement, stopReplacement := context.WithCancel(context.Background())
			s := &Server{ctx: ctx}
			s.startDreamer()
			t.Cleanup(func() {
				stopReplacement()
				wait, done := context.WithTimeout(context.Background(), 3*time.Second)
				defer done()
				if err := s.Wait(wait); err != nil {
					t.Error("worker cleanup", err)
				}
			})
			// Other server fixtures replace their canceled service context. The
			// worker must still stop with the context it was started with.
			s.ctx = replacement
			cancel()
			wait, done := context.WithTimeout(context.Background(), 3*time.Second)
			defer done()
			if err := s.Wait(wait); err != nil {
				t.Fatal("Dreamer did not stop with its startup context", err)
			}
		})
	}
}

func TestDreamerGuardedProviderRequest(t *testing.T) {
	s, task, profile := dreamerFixture(t)
	id := mustTaskID(t, task.ID)
	var calls atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
		}
		if body["max_tokens"] != float64(99999) || body["stream"] == true || body["tools"] != nil {
			t.Errorf("unexpected request limits: %v", body)
		}
		if _, hasThinking := body["thinking"]; hasThinking {
			t.Errorf("plain OpenAI profile received a thinking field: %v", body["thinking"])
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"id":"fixture","object":"chat.completion","choices":[{"index":0,"message":{"role":"assistant","content":"{\"proposals\":[]}"},"finish_reason":"stop"}],"usage":{"prompt_tokens":11,"completion_tokens":13}}`)
	}))
	defer upstream.Close()
	t.Setenv("OPENAI_BASE_URL", "")
	t.Setenv(LLMPrivateEndpointsEnv, "")
	profile.BaseURL, profile.Streaming, profile.MaxTokens = upstream.URL+"/v1", false, 99999
	if _, err := s.m.pg.SaveProfile(profile); err != nil {
		t.Fatal(err)
	}
	if _, err := task.Store.AppendActivity(db.Activity{Kind: "tool_result", Summary: "3 records omitted"}); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := s.m.pg.SetDreamerEnabled(ctx, id, true); err != nil {
		t.Fatal(err)
	}
	run := func() {
		claim, err := s.m.pg.ClaimDreamerPass(ctx, id)
		if err != nil || claim == nil {
			t.Fatal(claim, err)
		}
		s.runDreamerPass(ctx, task, *claim, nil)
	}
	run()
	if calls.Load() != 0 {
		t.Fatal("blocked model received an HTTP request")
	}
	if _, err := s.m.pg.Exec(`UPDATE task_dreamer_state SET next_at=now() WHERE task_id=$1`, id); err != nil {
		t.Fatal(err)
	}
	t.Setenv(LLMPrivateEndpointsEnv, upstream.Listener.Addr().String())
	run()
	if calls.Load() != 1 {
		t.Fatalf("expected exactly one allowed completion, got %d", calls.Load())
	}
	batches, _, err := s.m.pg.DreamerBatches(ctx, id, 0, 10)
	if err != nil || len(batches) != 1 {
		t.Fatal("real provider did not persist display result", batches, err)
	}
}

func TestDreamerRequestConfig(t *testing.T) {
	for _, tc := range []struct {
		name           string
		cfg            agent.Config
		wantTokens     int
		wantThinking   string
		wantEffort     string
		wantOverridden bool
	}{
		{
			"openai reasoning effort disabled for reflection",
			agent.Config{Format: llm.FormatOpenAI, ReasoningEffort: "high"},
			4096, "disabled", "", true,
		},
		{
			"openai larger profile output cap preserved",
			agent.Config{Format: llm.FormatOpenAI, ReasoningEffort: "high", MaxTokens: 8192},
			8192, "disabled", "", true,
		},
		{
			"openai disabled thinking clears reasoning effort without adding a field",
			agent.Config{Format: llm.FormatOpenAI, ThinkingType: "disabled", ReasoningEffort: "high"},
			4096, "disabled", "", false,
		},
		{
			"openai already disabled with no effort stays unchanged",
			agent.Config{Format: llm.FormatOpenAI, ThinkingType: "disabled"},
			4096, "disabled", "", false,
		},
		{
			"openai explicit thinking enabled is respected",
			agent.Config{Format: llm.FormatOpenAI, ThinkingType: "enabled", ReasoningEffort: "high"},
			4096, "enabled", "high", false,
		},
		{
			"openai plain profile is untouched",
			agent.Config{Format: llm.FormatOpenAI},
			4096, "", "", false,
		},
		{
			"anthropic profile settings are untouched",
			agent.Config{Format: llm.FormatAnthropic, ReasoningEffort: "high"},
			4096, "", "high", false,
		},
		{
			"openai responses profile settings are untouched",
			agent.Config{Format: llm.FormatOpenAIResponses, ReasoningEffort: "high"},
			4096, "", "high", false,
		},
		{
			"ollama profile settings are untouched",
			agent.Config{Format: agent.FormatOllama, ReasoningEffort: "high"},
			4096, "", "high", false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, overridden := dreamerRequestConfig(tc.cfg)
			if got.MaxTokens != tc.wantTokens || got.ThinkingType != tc.wantThinking || got.ReasoningEffort != tc.wantEffort || overridden != tc.wantOverridden {
				t.Fatalf("dreamerRequestConfig = max:%d thinking:%q effort:%q overridden:%v, want max:%d thinking:%q effort:%q overridden:%v",
					got.MaxTokens, got.ThinkingType, got.ReasoningEffort, overridden, tc.wantTokens, tc.wantThinking, tc.wantEffort, tc.wantOverridden)
			}
		})
	}
}

func TestDreamerDisablesThinkingForOpenAIReasoningProfile(t *testing.T) {
	s, task, profile := dreamerFixture(t)
	id := mustTaskID(t, task.ID)
	var calls atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
		}
		if body["max_tokens"] != float64(4096) {
			t.Errorf("max_tokens = %v, want 4096", body["max_tokens"])
		}
		thinking, ok := body["thinking"].(map[string]any)
		if !ok || thinking["type"] != "disabled" {
			t.Errorf("thinking = %v, want disabled", body["thinking"])
		}
		if _, ok := body["reasoning_effort"]; ok {
			t.Errorf("reasoning_effort leaked into Dreamer request: %v", body["reasoning_effort"])
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"id":"fixture","object":"chat.completion","choices":[{"index":0,"message":{"role":"assistant","content":"{\"proposals\":[]}"},"finish_reason":"stop"}],"usage":{"prompt_tokens":11,"completion_tokens":13}}`)
	}))
	defer upstream.Close()
	t.Setenv("OPENAI_BASE_URL", "")
	t.Setenv(LLMPrivateEndpointsEnv, upstream.Listener.Addr().String())
	profile.Format = "openai"
	profile.BaseURL = upstream.URL + "/v1"
	profile.Model = "fixture-model"
	profile.Streaming = false
	profile.MaxTokens = 0
	profile.ThinkingType = ""
	profile.ReasoningEffort = "high"
	if _, err := s.m.pg.SaveProfile(profile); err != nil {
		t.Fatal(err)
	}
	if _, err := task.Store.AppendActivity(db.Activity{Kind: "tool_result", Summary: "3 records omitted"}); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := s.m.pg.SetDreamerEnabled(ctx, id, true); err != nil {
		t.Fatal(err)
	}
	claim, err := s.m.pg.ClaimDreamerPass(ctx, id)
	if err != nil || claim == nil {
		t.Fatal(claim, err)
	}
	s.runDreamerPass(ctx, task, *claim, nil)
	if calls.Load() != 1 {
		t.Fatalf("expected one Dreamer completion, got %d", calls.Load())
	}
	batches, _, err := s.m.pg.DreamerBatches(ctx, id, 0, 10)
	if err != nil || len(batches) != 1 {
		t.Fatalf("Dreamer did not publish its result: %v %v", batches, err)
	}
	stored, err := s.m.pg.ProfileByID(profile.ID)
	if err != nil || stored == nil {
		t.Fatal(err)
	}
	if stored.ThinkingType != "" || stored.ReasoningEffort != "high" {
		t.Fatalf("Dreamer mutated the stored profile: thinking=%q effort=%q", stored.ThinkingType, stored.ReasoningEffort)
	}
}

func TestDreamerStrictGatewayRejectsThinkingField(t *testing.T) {
	for _, rejection := range []string{
		"unknown field: thinking",
		"unknown field: \"thinking\"",
		"parameter 'thinking' is not allowed",
		"thinking is not permitted",
	} {
		t.Run(rejection, func(t *testing.T) {
			s, task, profile := dreamerFixture(t)
			id := mustTaskID(t, task.ID)
			var rejected, accepted atomic.Int32
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var body map[string]any
				if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
					t.Error(err)
				}
				w.Header().Set("Content-Type", "application/json")
				if _, hasThinking := body["thinking"]; hasThinking {
					rejected.Add(1)
					w.WriteHeader(http.StatusBadRequest)
					fmt.Fprintf(w, `{"error":{"message":%q}}`, rejection)
					return
				}
				accepted.Add(1)
				if body["max_tokens"] != float64(4096) || body["reasoning_effort"] != "high" {
					t.Errorf("fallback request did not preserve the profile: %v", body)
				}
				fmt.Fprint(w, `{"id":"fixture","object":"chat.completion","choices":[{"index":0,"message":{"role":"assistant","content":"{\"proposals\":[]}"},"finish_reason":"stop"}],"usage":{"prompt_tokens":11,"completion_tokens":13}}`)
			}))
			defer upstream.Close()
			t.Setenv("OPENAI_BASE_URL", "")
			t.Setenv(LLMPrivateEndpointsEnv, upstream.Listener.Addr().String())
			profile.Format = "openai"
			profile.BaseURL = upstream.URL + "/v1"
			profile.Model = "fixture-model"
			profile.Streaming = false
			profile.MaxTokens = 0
			profile.ThinkingType = ""
			profile.ReasoningEffort = "high"
			if _, err := s.m.pg.SaveProfile(profile); err != nil {
				t.Fatal(err)
			}
			if _, err := task.Store.AppendActivity(db.Activity{Kind: "tool_result", Summary: "3 records omitted"}); err != nil {
				t.Fatal(err)
			}
			ctx := context.Background()
			if err := s.m.pg.SetDreamerEnabled(ctx, id, true); err != nil {
				t.Fatal(err)
			}
			claim, err := s.m.pg.ClaimDreamerPass(ctx, id)
			if err != nil || claim == nil {
				t.Fatal(claim, err)
			}
			s.runDreamerPass(ctx, task, *claim, nil)
			if rejected.Load() != 1 || accepted.Load() != 1 {
				t.Fatalf("strict gateway requests: rejected=%d accepted=%d", rejected.Load(), accepted.Load())
			}
			batches, _, err := s.m.pg.DreamerBatches(ctx, id, 0, 10)
			if err != nil || len(batches) != 1 {
				t.Fatalf("strict gateway did not publish a result: %v %v", batches, err)
			}
			state, err := s.m.pg.DreamerSettings(ctx, id)
			if err != nil || state.InputTokens != 11 || state.OutputTokens != 13 || state.LastError != "" {
				t.Fatalf("strict gateway usage/accounting mismatch: %+v %v", state, err)
			}
		})
	}
}

func TestDreamerStrictGatewayFallbackFailure(t *testing.T) {
	s, task, profile := dreamerFixture(t)
	id := mustTaskID(t, task.ID)
	var rejected, fallback atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
		}
		w.Header().Set("Content-Type", "application/json")
		if _, hasThinking := body["thinking"]; hasThinking {
			rejected.Add(1)
			w.WriteHeader(http.StatusBadRequest)
			fmt.Fprint(w, `{"error":{"message":"unknown field: thinking"}}`)
			return
		}
		fallback.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
		fmt.Fprint(w, `{"error":{"message":"backend unavailable"}}`)
	}))
	defer upstream.Close()
	t.Setenv("OPENAI_BASE_URL", "")
	t.Setenv(LLMPrivateEndpointsEnv, upstream.Listener.Addr().String())
	profile.Format = "openai"
	profile.BaseURL = upstream.URL + "/v1"
	profile.Model = "fixture-model"
	profile.Streaming = false
	profile.MaxTokens = 0
	profile.ThinkingType = ""
	profile.ReasoningEffort = "high"
	if _, err := s.m.pg.SaveProfile(profile); err != nil {
		t.Fatal(err)
	}
	if _, err := task.Store.AppendActivity(db.Activity{Kind: "tool_result", Summary: "3 records omitted"}); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := s.m.pg.SetDreamerEnabled(ctx, id, true); err != nil {
		t.Fatal(err)
	}
	claim, err := s.m.pg.ClaimDreamerPass(ctx, id)
	if err != nil || claim == nil {
		t.Fatal(claim, err)
	}
	s.runDreamerPass(ctx, task, *claim, nil)
	if rejected.Load() != 1 || fallback.Load() != 1 {
		t.Fatalf("fallback failure requests: rejected=%d fallback=%d", rejected.Load(), fallback.Load())
	}
	batches, _, err := s.m.pg.DreamerBatches(ctx, id, 0, 10)
	if err != nil || len(batches) != 0 {
		t.Fatalf("failed fallback published a batch: %v %v", batches, err)
	}
	state, err := s.m.pg.DreamerSettings(ctx, id)
	if err != nil || state.LastError != "reflection_failed" {
		t.Fatalf("failed fallback state: %+v %v", state, err)
	}
}

func TestDreamerStrictGatewayFallbackSharesAttemptBudget(t *testing.T) {
	s, task, profile := dreamerFixture(t)
	id := mustTaskID(t, task.ID)
	var rejected, fallback atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
		}
		w.Header().Set("Content-Type", "application/json")
		if _, hasThinking := body["thinking"]; hasThinking {
			rejected.Add(1)
			w.WriteHeader(http.StatusBadRequest)
			fmt.Fprint(w, `{"error":{"message":"unknown field: thinking"}}`)
			return
		}
		fallback.Add(1)
		fmt.Fprint(w, `{"id":"fixture","object":"chat.completion","choices":[{"index":0,"message":{"role":"assistant","content":"{\"proposals\":[]} {}"},"finish_reason":"stop"}],"usage":{"prompt_tokens":11,"completion_tokens":13}}`)
	}))
	defer upstream.Close()
	t.Setenv("OPENAI_BASE_URL", "")
	t.Setenv(LLMPrivateEndpointsEnv, upstream.Listener.Addr().String())
	profile.Format = "openai"
	profile.BaseURL = upstream.URL + "/v1"
	profile.Model = "fixture-model"
	profile.Streaming = false
	profile.MaxTokens = 0
	profile.ThinkingType = ""
	profile.ReasoningEffort = "high"
	if _, err := s.m.pg.SaveProfile(profile); err != nil {
		t.Fatal(err)
	}
	if _, err := task.Store.AppendActivity(db.Activity{Kind: "tool_result", Summary: "3 records omitted"}); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := s.m.pg.SetDreamerEnabled(ctx, id, true); err != nil {
		t.Fatal(err)
	}
	claim, err := s.m.pg.ClaimDreamerPass(ctx, id)
	if err != nil || claim == nil {
		t.Fatal(claim, err)
	}
	s.runDreamerPass(ctx, task, *claim, nil)
	if rejected.Load() != 1 || fallback.Load() != 2 {
		t.Fatalf("fallback attempt budget not shared: rejected=%d fallback=%d", rejected.Load(), fallback.Load())
	}
	batches, _, err := s.m.pg.DreamerBatches(ctx, id, 0, 10)
	if err != nil || len(batches) != 0 {
		t.Fatalf("invalid fallback response published: %v %v", batches, err)
	}
}

func TestDreamerValidationThinkingFieldDoesNotFallback(t *testing.T) {
	s, task, profile := dreamerFixture(t)
	id := mustTaskID(t, task.ID)
	var calls atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"id":"fixture","object":"chat.completion","choices":[{"index":0,"message":{"role":"assistant","content":"{\"thinking\":\"x\",\"proposals\":[]}"},"finish_reason":"stop"}],"usage":{"prompt_tokens":11,"completion_tokens":13}}`)
	}))
	defer upstream.Close()
	t.Setenv("OPENAI_BASE_URL", "")
	t.Setenv(LLMPrivateEndpointsEnv, upstream.Listener.Addr().String())
	profile.Format = "openai"
	profile.BaseURL = upstream.URL + "/v1"
	profile.Model = "fixture-model"
	profile.Streaming = false
	profile.MaxTokens = 0
	profile.ThinkingType = ""
	profile.ReasoningEffort = "high"
	if _, err := s.m.pg.SaveProfile(profile); err != nil {
		t.Fatal(err)
	}
	if _, err := task.Store.AppendActivity(db.Activity{Kind: "tool_result", Summary: "3 records omitted"}); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := s.m.pg.SetDreamerEnabled(ctx, id, true); err != nil {
		t.Fatal(err)
	}
	claim, err := s.m.pg.ClaimDreamerPass(ctx, id)
	if err != nil || claim == nil {
		t.Fatal(claim, err)
	}
	s.runDreamerPass(ctx, task, *claim, nil)
	if calls.Load() != 3 {
		t.Fatalf("validation failure triggered a fallback: completions=%d", calls.Load())
	}
	batches, _, err := s.m.pg.DreamerBatches(ctx, id, 0, 10)
	if err != nil || len(batches) != 0 {
		t.Fatalf("validation failure published: %v %v", batches, err)
	}
}

func TestDreamerRepairProviderThinkingErrorDoesNotFallback(t *testing.T) {
	s, task, profile := dreamerFixture(t)
	id := mustTaskID(t, task.ID)
	var calls atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		if calls.Load() == 1 {
			fmt.Fprint(w, `{"id":"fixture","object":"chat.completion","choices":[{"index":0,"message":{"role":"assistant","content":"{\"proposals\":[]} {}"},"finish_reason":"stop"}],"usage":{"prompt_tokens":11,"completion_tokens":13}}`)
			return
		}
		w.WriteHeader(http.StatusBadRequest)
		fmt.Fprint(w, `{"error":{"message":"unknown field: thinking"}}`)
	}))
	defer upstream.Close()
	t.Setenv("OPENAI_BASE_URL", "")
	t.Setenv(LLMPrivateEndpointsEnv, upstream.Listener.Addr().String())
	profile.Format = "openai"
	profile.BaseURL = upstream.URL + "/v1"
	profile.Model = "fixture-model"
	profile.Streaming = false
	profile.MaxTokens = 0
	profile.ThinkingType = ""
	profile.ReasoningEffort = "high"
	if _, err := s.m.pg.SaveProfile(profile); err != nil {
		t.Fatal(err)
	}
	if _, err := task.Store.AppendActivity(db.Activity{Kind: "tool_result", Summary: "3 records omitted"}); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := s.m.pg.SetDreamerEnabled(ctx, id, true); err != nil {
		t.Fatal(err)
	}
	claim, err := s.m.pg.ClaimDreamerPass(ctx, id)
	if err != nil || claim == nil {
		t.Fatal(claim, err)
	}
	s.runDreamerPass(ctx, task, *claim, nil)
	if calls.Load() != 2 {
		t.Fatalf("repair-stage provider error triggered a fallback: completions=%d", calls.Load())
	}
	batches, _, err := s.m.pg.DreamerBatches(ctx, id, 0, 10)
	if err != nil || len(batches) != 0 {
		t.Fatalf("repair-stage provider error published: %v %v", batches, err)
	}
}

func TestDreamerClaimUsageCombinesFallbackAttempts(t *testing.T) {
	claim := db.DreamerClaim{}
	setDreamerClaimUsage(&claim, llm.Usage{InputTokens: 11, OutputTokens: 13}, llm.Usage{InputTokens: 17, OutputTokens: 19})
	if claim.InputTokens != 28 || claim.OutputTokens != 32 {
		t.Fatalf("combined usage = %d/%d, want 28/32", claim.InputTokens, claim.OutputTokens)
	}
	setDreamerClaimUsage(&claim, llm.Usage{InputTokens: 5, OutputTokens: 7})
	if claim.InputTokens != 5 || claim.OutputTokens != 7 {
		t.Fatalf("single usage = %d/%d, want 5/7", claim.InputTokens, claim.OutputTokens)
	}
}

func TestDreamerThinkingFieldRejectedClassification(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		want bool
	}{
		{"unknown field 400", errors.New(`dreamer: completion failed: openai: status 400: {"error":{"message":"unknown field: thinking"}}`), true},
		{"JSON escaped field quotes 400", errors.New(`provider: status 400: {"error":{"message":"unknown field: \"thinking\""}}`), true},
		{"unsupported 400", errors.New("provider: status 400: thinking is not supported"), true},
		{"not allowed 400", errors.New("provider: status 400: parameter 'thinking' is not allowed"), true},
		{"not permitted 400", errors.New("provider: status 400: thinking is not permitted"), true},
		{"quoted thinking.type 400", errors.New(`provider: status 400: unknown parameter "thinking.type"`), true},
		{"validation error mentioning thinking", errors.New(`dreamer: invalid response schema: json: unknown field "thinking"`), false},
		{"non-400 thinking error", errors.New("provider: status 500: unknown thinking backend, request_id=req_4001"), false},
		{"unrelated 400", errors.New("provider: status 400: invalid model"), false},
		{"model identifier containing thinking", errors.New("provider: status 400: invalid model: thinking-model"), false},
		{"model identifier ending with thinking", errors.New("provider: status 400: invalid model: example-thinking"), false},
		{"unrelated parameter error mentioning thinking model", errors.New("provider: status 400: invalid parameter max_tokens for thinking-model"), false},
		{"unrelated parameter error with underscore field", errors.New("provider: status 400: unknown parameter \"thinking_enabled\""), false},
		{"thinking field mentioned after unrelated error", errors.New("provider: status 400: invalid parameter max_tokens; thinking disabled"), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := dreamerThinkingFieldRejected(tc.err); got != tc.want {
				t.Fatalf("dreamerThinkingFieldRejected(%v) = %v, want %v", tc.err, got, tc.want)
			}
		})
	}
}

func TestDreamerPreservesMaxCompletionTokensField(t *testing.T) {
	s, task, profile := dreamerFixture(t)
	id := mustTaskID(t, task.ID)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
		}
		if body["max_completion_tokens"] != float64(8192) {
			t.Errorf("max_completion_tokens = %v, want 8192", body["max_completion_tokens"])
		}
		if _, exists := body["max_tokens"]; exists {
			t.Errorf("max_tokens must not accompany max_completion_tokens: %v", body["max_tokens"])
		}
		thinking, ok := body["thinking"].(map[string]any)
		if !ok || thinking["type"] != "disabled" {
			t.Errorf("thinking = %v, want disabled", body["thinking"])
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"id":"fixture","object":"chat.completion","choices":[{"index":0,"message":{"role":"assistant","content":"{\"proposals\":[]}"},"finish_reason":"stop"}],"usage":{"prompt_tokens":11,"completion_tokens":13}}`)
	}))
	defer upstream.Close()
	t.Setenv("OPENAI_BASE_URL", "")
	t.Setenv(LLMPrivateEndpointsEnv, upstream.Listener.Addr().String())
	profile.Format = "openai"
	profile.BaseURL = upstream.URL + "/v1"
	profile.Model = "fixture-model"
	profile.Streaming = false
	profile.MaxTokens = 8192
	profile.MaxTokensField = "max_completion_tokens"
	profile.ThinkingType = ""
	profile.ReasoningEffort = "high"
	if _, err := s.m.pg.SaveProfile(profile); err != nil {
		t.Fatal(err)
	}
	if _, err := task.Store.AppendActivity(db.Activity{Kind: "tool_result", Summary: "3 records omitted"}); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := s.m.pg.SetDreamerEnabled(ctx, id, true); err != nil {
		t.Fatal(err)
	}
	claim, err := s.m.pg.ClaimDreamerPass(ctx, id)
	if err != nil || claim == nil {
		t.Fatal(claim, err)
	}
	s.runDreamerPass(ctx, task, *claim, nil)
	batches, _, err := s.m.pg.DreamerBatches(ctx, id, 0, 10)
	if err != nil || len(batches) != 1 {
		t.Fatalf("Dreamer did not publish with max_completion_tokens: %v %v", batches, err)
	}
}

func TestDreamerOllamaRequestShape(t *testing.T) {
	s, task, profile := dreamerFixture(t)
	id := mustTaskID(t, task.ID)
	var calls atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
		}
		if body["max_tokens"] != float64(4096) {
			t.Errorf("max_tokens = %v, want 4096", body["max_tokens"])
		}
		for _, absent := range []string{"thinking", "reasoning_effort"} {
			if _, exists := body[absent]; exists {
				t.Errorf("Ollama request unexpectedly contains %s: %v", absent, body[absent])
			}
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"id":"fixture","object":"chat.completion","choices":[{"index":0,"message":{"role":"assistant","content":"{\"proposals\":[]}"},"finish_reason":"stop"}],"usage":{"prompt_tokens":11,"completion_tokens":13}}`)
	}))
	defer upstream.Close()
	t.Setenv(LLMPrivateEndpointsEnv, upstream.Listener.Addr().String())
	profile.Format = "ollama"
	profile.BaseURL = upstream.URL + "/v1"
	profile.Model = "fixture-model"
	profile.Streaming = false
	profile.MaxTokens = 0
	profile.ThinkingType = ""
	profile.ReasoningEffort = ""
	if _, err := s.m.pg.SaveProfile(profile); err != nil {
		t.Fatal(err)
	}
	if _, err := task.Store.AppendActivity(db.Activity{Kind: "tool_result", Summary: "3 records omitted"}); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := s.m.pg.SetDreamerEnabled(ctx, id, true); err != nil {
		t.Fatal(err)
	}
	claim, err := s.m.pg.ClaimDreamerPass(ctx, id)
	if err != nil || claim == nil {
		t.Fatal(claim, err)
	}
	s.runDreamerPass(ctx, task, *claim, nil)
	batches, _, err := s.m.pg.DreamerBatches(ctx, id, 0, 10)
	if err != nil || len(batches) != 1 {
		st, _ := s.m.pg.DreamerSettings(ctx, id)
		t.Fatalf("Ollama Dreamer did not publish: %v %v state=%+v calls=%d", batches, err, st, calls.Load())
	}
}

func (p dreamerFixtureProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return p.complete(ctx, req)
}

func dreamerFixture(t *testing.T) (*Server, *Task, *db.LLMProfile) {
	t.Helper()
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	td := t.TempDir()
	s := New(ctx, m, td, td, td)
	t.Cleanup(func() { stopTestServer(t, s, cancel); m.Close() })
	p := &db.LLMProfile{Name: "Dreamer fixture", Format: "openai", BaseURL: "https://models.example/v1", Model: "fixture-model", APIKey: "fixture-key"}
	p.ID, err = m.pg.SaveProfile(p)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.pg.DeleteProfile(p.ID) })
	task, err := m.CreateTask("memory fixture", "review records", &p.ID, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.pg.DeleteTask(mustTaskID(t, task.ID)) })
	if err := m.SetTaskStatus(task.ID, "running"); err != nil {
		t.Fatal(err)
	}
	return s, task, p
}

func TestDreamerBackgroundPublishesOnlyCurrentResults(t *testing.T) {
	for _, mode := range []string{"success", "provider failure", "disable and reenable", "cancel and resume", "model change", "completed", "engine pause"} {
		t.Run(mode, func(t *testing.T) {
			s, task, profile := dreamerFixture(t)
			id := mustTaskID(t, task.ID)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			record, err := task.Store.AppendActivity(db.Activity{Kind: "tool_result", Worker: "worker#1", Summary: "3 records omitted"})
			if err != nil {
				t.Fatal(err)
			}
			if err := s.m.pg.SetDreamerEnabled(ctx, id, true); err != nil {
				t.Fatal(err)
			}
			claim, err := s.m.pg.ClaimDreamerPass(ctx, id)
			if err != nil || claim == nil {
				t.Fatal(claim, err)
			}
			started, release, finished := make(chan struct{}), make(chan struct{}), make(chan struct{})
			provider := dreamerFixtureProvider{complete: func(_ context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
				if len(req.Tools) != 0 || req.MaxTokens != 4096 {
					t.Error("unexpected tools or budget")
				}
				close(started)
				<-release
				usage := llm.Usage{InputTokens: 11, OutputTokens: 13}
				if mode == "provider failure" {
					return llm.Message{}, "", usage, errors.New("fixture failure")
				}
				body := fmt.Sprintf(`{"proposals":[{"kind":"candidate_fact","text":"The record notes three omissions.","evidence":[{"kind":"activity","id":%d,"quote":"3 records omitted"}]}]}`, record)
				return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock(body)}}, "end_turn", usage, nil
			}}
			go func() {
				defer close(finished)
				s.runDreamerPass(s.engine.execContextFor(ctx, task.ID), task, *claim, provider)
			}()
			select {
			case <-started:
			case <-finished:
				t.Fatal("pass ended without calling fixture provider")
			case <-time.After(5 * time.Second):
				t.Fatal("provider did not start")
			}
			switch mode {
			case "disable and reenable":
				s.m.pg.SetDreamerEnabled(context.Background(), id, false)
				s.m.pg.SetDreamerEnabled(context.Background(), id, true)
			case "cancel and resume":
				cancel()
				s.m.pg.SetPaused(id, true)
				s.m.pg.SetPaused(id, false)
			case "model change":
				profile.Model = "changed-fixture"
				if _, err := s.m.pg.SaveProfile(profile); err != nil {
					t.Fatal(err)
				}
			case "completed":
				if err := s.m.SetTaskStatus(task.ID, "done"); err != nil {
					t.Fatal(err)
				}
			case "engine pause":
				s.engine.Pause(task.ID, context.Canceled)
			}
			close(release)
			select {
			case <-finished:
			case <-time.After(5 * time.Second):
				t.Fatal("pass did not stop")
			}
			batches, _, err := s.m.pg.DreamerBatches(context.Background(), id, 0, 10)
			if err != nil {
				t.Fatal(err)
			}
			want := 0
			if mode == "success" {
				want = 1
			}
			if len(batches) != want {
				t.Fatalf("%s published %d batches", mode, len(batches))
			}
			state, err := s.m.pg.DreamerSettings(context.Background(), id)
			if err != nil {
				t.Fatal(err)
			}
			if (mode == "success" && state.Cursor != record) || (mode != "success" && state.Cursor != 0) {
				t.Fatalf("wrong checkpoint: %+v", state)
			}
			if state.InputTokens != 11 || state.OutputTokens != 13 {
				t.Fatalf("failed/canceled usage lost: %+v", state)
			}
		})
	}
}

func TestDreamerCompletedSettlementClearsSettling(t *testing.T) {
	s, task, _ := dreamerFixture(t)
	if err := s.m.SetTaskStatus(task.ID, "done"); err != nil {
		t.Fatal(err)
	}
	owner, marked := s.engine.markSettling(task.ID)
	if !marked {
		t.Fatal("could not mark settling")
	}
	if s.dreamerTaskEligible(task) {
		t.Fatal("actively settling task was Dreamer-eligible")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	s.engine.settleTaskMarked(ctx, task, false, owner)
	if s.engine.isSettling(task.ID) {
		t.Fatal("finished settlement left the settling marker set")
	}
	if !s.dreamerTaskEligible(task) {
		t.Fatal("completed task after settlement was not Dreamer-eligible")
	}
}

func TestSettlingOwnershipSurvivesRevival(t *testing.T) {
	s, task, _ := dreamerFixture(t)
	oldOwner, marked := s.engine.markSettling(task.ID)
	if !marked {
		t.Fatal("could not mark settling")
	}
	// A revival clears the old barrier and a new settlement claims its own.
	s.engine.resetSettledRun(task.ID)
	newOwner, marked := s.engine.markSettling(task.ID)
	if !marked || newOwner == oldOwner {
		t.Fatal("new settlement did not get a distinct owner")
	}
	s.engine.clearSettling(task.ID, oldOwner)
	if !s.engine.isSettling(task.ID) {
		t.Fatal("stale settlement cleared the successor's barrier")
	}
	s.engine.clearSettling(task.ID, newOwner)
	if s.engine.isSettling(task.ID) {
		t.Fatal("owner could not clear its barrier")
	}
}

func TestStaleSettlementDoesNotOverwriteRevivedRun(t *testing.T) {
	s, task, _ := dreamerFixture(t)
	if err := s.m.SetTaskStatus(task.ID, "done"); err != nil {
		t.Fatal(err)
	}
	oldOwner, marked := s.engine.markSettling(task.ID)
	if !marked {
		t.Fatal("could not mark settling")
	}
	s.engine.resetSettledRun(task.ID)
	if err := s.m.SetTaskStatus(task.ID, "running"); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	s.engine.settleTaskMarked(ctx, task, false, oldOwner)
	if got := s.m.TaskStatus(task.ID); got != "running" {
		t.Fatalf("stale settlement overwrote revived status: %q", got)
	}
}

func TestDreamerCompletedTaskPass(t *testing.T) {
	s, task, _ := dreamerFixture(t)
	id := mustTaskID(t, task.ID)
	if err := s.m.SetTaskStatus(task.ID, "done"); err != nil {
		t.Fatal(err)
	}
	if !s.dreamerTaskEligible(task) {
		t.Fatal("completed task was not Dreamer-eligible")
	}
	ctx := context.Background()
	profile, _, err := s.m.pg.DreamerModel(ctx, id)
	if err != nil || profile == nil {
		t.Fatal("completed task model", profile, err)
	}
	record, err := task.Store.AppendActivity(db.Activity{Kind: "tool_result", Worker: "worker#1", Summary: "completed task record"})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.m.pg.SetDreamerEnabled(ctx, id, true); err != nil {
		t.Fatal(err)
	}
	claim, err := s.m.pg.ClaimDreamerPass(ctx, id)
	if err != nil || claim == nil {
		t.Fatal("completed task claim", claim, err)
	}
	body := fmt.Sprintf(`{"proposals":[{"kind":"candidate_fact","text":"Recovered completed task record.","evidence":[{"kind":"activity","id":%d,"quote":"completed task record"}]}]}`, record)
	provider := dreamerFixtureProvider{complete: func(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
		return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock(body)}}, "end_turn", llm.Usage{InputTokens: 7, OutputTokens: 5}, nil
	}}
	s.runDreamerPass(s.dreamerPassContext(ctx, task), task, *claim, provider)
	batches, _, err := s.m.pg.DreamerBatches(ctx, id, 0, 10)
	if err != nil || len(batches) != 1 {
		t.Fatal("completed task candidate batch", batches, err)
	}
	state, err := s.m.pg.DreamerSettings(ctx, id)
	if err != nil || state.Cursor != record || state.InputTokens != 7 || state.OutputTokens != 5 {
		t.Fatal("completed task cursor or usage", state, err)
	}
	if err := s.m.SetTaskStatus(task.ID, "failed"); err != nil {
		t.Fatal(err)
	}
	if s.dreamerTaskEligible(task) {
		t.Fatal("failed task was Dreamer-eligible")
	}
}

func TestDreamerSourceProjection(t *testing.T) {
	s, task, _ := dreamerFixture(t)
	id := mustTaskID(t, task.ID)
	if _, err := s.m.pg.UpsertTaskCredential(id, db.TaskCredentialInput{Domain: "fixture.example", Username: "fixture", Password: "fixture-private-value", Source: "user"}); err != nil {
		t.Fatal(err)
	}
	for range 25 {
		if _, err := task.Store.AppendActivity(db.Activity{Kind: "thinking", Summary: "HIDDEN_REASONING", Detail: "HIDDEN_REASONING"}); err != nil {
			t.Fatal(err)
		}
	}
	record, err := task.Store.AppendActivity(db.Activity{Kind: "tool_result", Worker: "worker#1", Detail: "3 records omitted; password=fixture-private-value", Summary: "record summary"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := task.Store.AppendActivity(db.Activity{Kind: "result", Worker: "dreamer", Detail: "SELF_OUTPUT"}); err != nil {
		t.Fatal(err)
	}
	fact, err := task.Store.AddNode(db.KindFact, map[string]any{"summary": strings.Repeat("record ", 50), "confidence": "observed", "source": "target_response", "provenance": "unverified", "provenance_note": "No independent evidence"}, 0, "confirmed", "worker#1", nil)
	if err != nil {
		t.Fatal(err)
	}
	snapshot, processed, err := s.dreamerSnapshot(context.Background(), task)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(snapshot)
	if strings.Contains(string(raw), "fixture-private-value") || strings.Contains(string(raw), "HIDDEN_REASONING") || strings.Contains(string(raw), "SELF_OUTPUT") {
		t.Fatalf("unsafe projection: %s", raw)
	}
	if len(snapshot.Sources) == 0 || snapshot.Sources[0].ID != record || len(processed) != 1 || processed[0] != record || !strings.Contains(snapshot.Sources[0].Text, "[redacted]") {
		t.Fatalf("source projection incomplete: %+v processed=%v", snapshot, processed)
	}
	found := false
	for _, source := range snapshot.Sources {
		if source.Kind == "fact" && source.ID == fact {
			found = strings.HasSuffix(source.Text, "\nconfidence=observed\nsource=target_response\nprovenance=unverified\nprovenance_note=No independent evidence")
		}
	}
	if !found {
		t.Fatal("truncated fact lost its confidence qualifier")
	}
}

func TestDreamerSettingsRoute(t *testing.T) {
	s, task, _ := dreamerFixture(t)
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	handler := s.Handler()
	check := func(method, body string, status int, want string) {
		t.Helper()
		r := httptest.NewRequest(method, "/api/tasks/"+task.ID+"/dreamer/settings", strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != status || !strings.Contains(w.Body.String(), want) {
			t.Fatalf("%s %s: got %d %s, want %d %q", method, body, w.Code, w.Body, status, want)
		}
	}
	check("GET", "", 200, `"enabled":false`)
	check("GET", "", 200, `"revision":"0"`)
	for _, body := range []string{
		`{}`, `{"enabled":true}`, `{"enabled":"true","revision":"0"}`, `{"enabled":true,"revision":"-1"}`,
		`{"enabled":true,"revision":"0","extra":1}`, `{"enabled":true,"revision":"0"} {}`,
	} {
		check("PUT", body, 400, "")
	}
	check("PUT", `{"enabled":true,"revision":"1"}`, 409, "")
	check("PUT", `{"enabled":true,"revision":"0"}`, 200, `"enabled":true`)

	state, err := s.m.pg.DreamerSettings(t.Context(), mustTaskID(t, task.ID))
	if err != nil || !state.Enabled {
		t.Fatal("enable was not persisted", state, err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	s.dreamer.mu.Lock()
	s.dreamer.taskID, s.dreamer.revision, s.dreamer.cancel = task.ID, state.Revision, cancel
	s.dreamer.mu.Unlock()

	check("PUT", `{"enabled":true,"revision":"0"}`, 200, `"enabled":true`)
	if ctx.Err() != nil {
		t.Fatal("retry canceled the current pass")
	}
	check("PUT", `{"enabled":false,"revision":"1"}`, 200, `"enabled":false`)
	if ctx.Err() == nil {
		t.Fatal("disable did not cancel the current pass")
	}
	check("PUT", `{"enabled":true,"revision":"0"}`, 409, "")
	check("GET", "", 200, `"enabled":false`)
	check("PUT", `{"enabled":true,"revision":"2"}`, 200, `"enabled":true`)
}

func TestDreamerLateActivityCommitAndModelFence(t *testing.T) {
	s, task, profile := dreamerFixture(t)
	id := mustTaskID(t, task.ID)
	ctx := context.Background()
	if err := s.m.pg.SetDreamerEnabled(ctx, id, true); err != nil {
		t.Fatal(err)
	}
	tx, err := s.m.pg.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	var late int64
	if err := tx.QueryRow(`INSERT INTO activity(exploration_id,kind,summary) VALUES($1,'tool_result','late record') RETURNING id`, task.ExpID).Scan(&late); err != nil {
		t.Fatal(err)
	}
	early, err := task.Store.AppendActivity(db.Activity{Kind: "tool_result", Summary: "first committed record"})
	if err != nil {
		t.Fatal(err)
	}
	claim, err := s.m.pg.ClaimDreamerPass(ctx, id)
	if err != nil || claim == nil {
		t.Fatal(claim, err)
	}
	_, processed, err := s.dreamerSnapshot(ctx, task)
	if err != nil || len(processed) != 1 || processed[0] != early || late >= early {
		t.Fatal(processed, late, early, err)
	}
	claim.ActivityIDs = processed
	if ok, err := s.m.pg.PublishDreamerPass(ctx, *claim, early, "", nil, nil); err != nil || !ok {
		t.Fatal(ok, err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	snapshot, processed, err := s.dreamerSnapshot(ctx, task)
	if err != nil || len(processed) != 1 || processed[0] != late || len(snapshot.Sources) == 0 || snapshot.Sources[0].ID != late || snapshot.Sources[0].Text != "late record" {
		t.Fatal("late commit was skipped", snapshot, processed, err)
	}
	if _, err := s.m.pg.Exec(`UPDATE task_dreamer_state SET next_at=now() WHERE task_id=$1`, id); err != nil {
		t.Fatal(err)
	}
	claim, err = s.m.pg.ClaimDreamerPass(ctx, id)
	if err != nil || claim == nil {
		t.Fatal(claim, err)
	}
	claim.ActivityIDs = processed
	claim.Model, claim.ModelRevision, err = s.m.pg.DreamerModel(ctx, id)
	if err != nil || claim.Model == nil {
		t.Fatal(err)
	}
	profile.Model = "replacement-model"
	if _, err := s.m.pg.SaveProfile(profile); err != nil {
		t.Fatal(err)
	}
	if ok, err := s.m.pg.PublishDreamerPass(ctx, *claim, late, "", nil, nil); err != nil || ok {
		t.Fatal("changed model published", ok, err)
	}
	_, processed, err = s.dreamerSnapshot(ctx, task)
	if err != nil || len(processed) != 1 || processed[0] != late {
		t.Fatal("rejected publication consumed source", processed, err)
	}
}

func TestDreamerBlockedReadsHonorDeadline(t *testing.T) {
	s, task, _ := dreamerFixture(t)
	id := mustTaskID(t, task.ID)
	for _, table := range []string{"tasks", "llm_profiles", "task_credentials"} {
		t.Run(table, func(t *testing.T) {
			tx, err := s.m.pg.Begin()
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback()
			if _, err := tx.Exec("LOCK TABLE " + table + " IN ACCESS EXCLUSIVE MODE"); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
			defer cancel()
			done := make(chan error, 1)
			go func() {
				if table == "task_credentials" {
					_, err := s.m.pg.TaskCredentialsContext(ctx, id)
					done <- err
				} else {
					_, _, err := s.m.pg.DreamerModel(ctx, id)
					done <- err
				}
			}()
			select {
			case err := <-done:
				if err == nil || ctx.Err() == nil {
					t.Fatal("blocked read ignored deadline", err)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("blocked read did not stop")
			}
		})
	}
}

func TestDreamerBackgroundWritesBackCandidates(t *testing.T) {
	s, task, _ := dreamerFixture(t)
	id := mustTaskID(t, task.ID)
	ctx := context.Background()
	if err := s.m.pg.SetDreamerEnabled(ctx, id, true); err != nil {
		t.Fatal(err)
	}
	factA, err := task.Store.AddNode(db.KindFact, map[string]any{"summary": "first recorded fact"}, 0, "confirmed", "worker#1", nil)
	if err != nil {
		t.Fatal(err)
	}
	factB, err := task.Store.AddNode(db.KindFact, map[string]any{"summary": "second recorded fact"}, 0, "confirmed", "worker#1", nil)
	if err != nil {
		t.Fatal(err)
	}
	record, err := task.Store.AppendActivity(db.Activity{Kind: "tool_result", Worker: "worker#1", Summary: "3 records omitted"})
	if err != nil {
		t.Fatal(err)
	}
	claim, err := s.m.pg.ClaimDreamerPass(ctx, id)
	if err != nil || claim == nil {
		t.Fatal(claim, err)
	}
	body := fmt.Sprintf(`{"proposals":[
{"kind":"candidate_fact","text":"Recovered: three records omitted.","evidence":[{"kind":"activity","id":%d,"quote":"3 records omitted"}]},
{"kind":"relation","text":"The first fact supersedes the second.","relation":"supersedes","from_fact_id":%d,"to_fact_id":%d,"evidence":[{"kind":"fact","id":%d,"quote":"first recorded fact"},{"kind":"fact","id":%d,"quote":"second recorded fact"}]},
{"kind":"advice","text":"No record covers the omitted details.","evidence":[{"kind":"activity","id":%d,"quote":"3 records omitted"}]}
]}`, record, factA, factB, factA, factB, record)
	provider := dreamerFixtureProvider{complete: func(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
		return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock(body)}}, "end_turn", llm.Usage{InputTokens: 11, OutputTokens: 13}, nil
	}}
	s.runDreamerPass(ctx, task, *claim, provider)
	batches, _, err := s.m.pg.DreamerBatches(ctx, id, 0, 10)
	if err != nil || len(batches) != 1 {
		t.Fatal("candidate batch", batches, err)
	}
	// candidate_fact and relation are recorded as facts; advice opens an intent.
	var factCount int
	if err := s.m.pg.QueryRow(`SELECT count(*) FROM exploration_nodes WHERE exploration_id=$1 AND kind='fact' AND origin='dreamer'`, task.ExpID).Scan(&factCount); err != nil || factCount != 2 {
		t.Fatalf("fact writebacks: %d %v", factCount, err)
	}
	var relation, from, to, evidence, confidence, source, provenance string
	err = s.m.pg.QueryRow(`SELECT payload->>'relation',payload->>'from_fact_id',payload->>'to_fact_id',payload->>'evidence',payload->>'confidence',payload->>'source',payload->>'provenance'
FROM exploration_nodes WHERE exploration_id=$1 AND kind='fact' AND origin='dreamer' AND payload->>'relation' IS NOT NULL`, task.ExpID).Scan(&relation, &from, &to, &evidence, &confidence, &source, &provenance)
	if err != nil || relation != "supersedes" || from != fmt.Sprint(factA) || to != fmt.Sprint(factB) ||
		!strings.Contains(evidence, "first recorded fact") || confidence != "inferred" || source != "inference" || provenance != "unverified" {
		t.Fatalf("relation fact: %q %q %q %q %q %q %q %v", relation, from, to, evidence, confidence, source, provenance, err)
	}
	var intent int64
	var state, summary string
	err = s.m.pg.QueryRow(`SELECT id,state,payload->>'summary' FROM exploration_nodes WHERE exploration_id=$1 AND kind='intent' AND origin='dreamer'`, task.ExpID).Scan(&intent, &state, &summary)
	if err != nil || state != "open" || summary != "No record covers the omitted details." {
		t.Fatalf("advice intent: %d %q %q %v", intent, state, summary, err)
	}
	origin, err := s.m.pg.Exploration(task.ExpID).OriginFactID()
	if err != nil || origin == 0 {
		t.Fatal(origin, err)
	}
	var src int64
	if err := s.m.pg.QueryRow(`SELECT src_id FROM exploration_edges WHERE exploration_id=$1 AND rel='derived_from' AND dst_id=$2`, task.ExpID, intent).Scan(&src); err != nil || src != origin {
		t.Fatalf("intent lineage: %d %d %v", src, origin, err)
	}
}
