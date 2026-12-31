package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"slices"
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
	t.Parallel()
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
	s, task, profile := startedDreamerFixture(t)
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
	s.engine.started.Delete(task.ID)
	run()
	if calls.Load() != 0 {
		t.Fatal("a stopped engine sent a model request")
	}
	if _, err := s.m.pg.Exec(`UPDATE task_dreamer_state SET next_at=now() WHERE task_id=$1`, id); err != nil {
		t.Fatal(err)
	}
	s.engine.started.Store(task.ID, true)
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
	t.Parallel()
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
			"deepseek default thinking disabled for reflection",
			agent.Config{Format: llm.FormatOpenAI, BaseURL: "https://api.deepseek.com", Model: "deepseek-flash"},
			4096, "disabled", "", true,
		},
		{
			"deepseek larger profile output cap preserved",
			agent.Config{Format: llm.FormatOpenAI, BaseURL: "https://API.DeepSeek.com/v1", Model: "deepseek-flash", MaxTokens: 8192},
			8192, "disabled", "", true,
		},
		{
			"deepseek explicit thinking enabled is respected",
			agent.Config{Format: llm.FormatOpenAI, BaseURL: "https://api.deepseek.com", Model: "deepseek-flash", ThinkingType: "enabled"},
			4096, "enabled", "", false,
		},
		{
			"deepseek model on another gateway is untouched",
			agent.Config{Format: llm.FormatOpenAI, BaseURL: "https://gateway.example/v1", Model: "deepseek-flash"},
			4096, "", "", false,
		},
		{
			"deepseek lookalike host is untouched",
			agent.Config{Format: llm.FormatOpenAI, BaseURL: "https://api.deepseek.com.gateway.example/v1", Model: "deepseek-flash"},
			4096, "", "", false,
		},
		{
			"deepseek anthropic format is untouched",
			agent.Config{Format: llm.FormatAnthropic, BaseURL: "https://api.deepseek.com/anthropic", Model: "deepseek-flash"},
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

func TestDreamerRequestConfigResolvesDeepSeekBaseURL(t *testing.T) {
	t.Setenv("OPENAI_BASE_URL", "https://api.deepseek.com")
	got, added := dreamerRequestConfig(agent.Config{Format: llm.FormatOpenAI, Model: "deepseek-flash"})
	if got.ThinkingType != "disabled" || !added {
		t.Fatalf("thinking = %q added = %v, want the provider's resolved base URL to be used", got.ThinkingType, added)
	}
}

func TestDreamerDisablesThinkingForOpenAIReasoningProfile(t *testing.T) {
	s, task, profile := startedDreamerFixture(t)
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
			s, task, profile := startedDreamerFixture(t)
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
			var logBuf bytes.Buffer
			oldLog := log.Writer()
			log.SetOutput(&logBuf)
			defer log.SetOutput(oldLog)
			s.runDreamerPass(ctx, task, *claim, nil)
			log.SetOutput(oldLog)
			if rejected.Load() != 1 || accepted.Load() != 1 {
				t.Fatalf("strict gateway requests: rejected=%d accepted=%d", rejected.Load(), accepted.Load())
			}
			summary := logBuf.String()
			for _, want := range []string{"outcome=published", "failure=none", "fallback=true", "1:provider_rejected/", "2:ok/end_turn/"} {
				if !strings.Contains(summary, want) {
					t.Fatalf("strict gateway diagnostic summary missing %q: %s", want, summary)
				}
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
	s, task, profile := startedDreamerFixture(t)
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
	var logBuf bytes.Buffer
	oldLog := log.Writer()
	log.SetOutput(&logBuf)
	defer log.SetOutput(oldLog)
	s.runDreamerPass(ctx, task, *claim, nil)
	log.SetOutput(oldLog)
	if rejected.Load() != 1 || fallback.Load() != 1 {
		t.Fatalf("fallback failure requests: rejected=%d fallback=%d", rejected.Load(), fallback.Load())
	}
	fallbackLogs := logBuf.String()
	if !strings.Contains(fallbackLogs, "fallback=true") ||
		!strings.Contains(fallbackLogs, "provider_rejected") ||
		!strings.Contains(fallbackLogs, "provider_transport") ||
		!strings.Contains(fallbackLogs, "outcome=reflection_failed") {
		t.Fatalf("fallback diagnostic summary missing expected fields: %s", fallbackLogs)
	}
	for _, forbidden := range []string{"unknown field", "backend unavailable"} {
		if strings.Contains(fallbackLogs, forbidden) {
			t.Fatalf("fallback diagnostic log leaked %q: %s", forbidden, fallbackLogs)
		}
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
	s, task, profile := startedDreamerFixture(t)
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
	s, task, profile := startedDreamerFixture(t)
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
	s, task, profile := startedDreamerFixture(t)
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
	t.Parallel()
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
	t.Parallel()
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
	s, task, profile := startedDreamerFixture(t)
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
	s, task, profile := startedDreamerFixture(t)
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
	return s, task, p
}

// Model a started task without launching background engine loops.
func startedDreamerFixture(t *testing.T) (*Server, *Task, *db.LLMProfile) {
	t.Helper()
	s, task, profile := dreamerFixture(t)
	s.engine.started.Store(task.ID, true)
	t.Cleanup(func() { s.engine.started.Delete(task.ID) })
	return s, task, profile
}

func TestDreamerBackgroundPublishesOnlyCurrentResults(t *testing.T) {
	for _, mode := range []string{"success", "provider failure", "disable and reenable", "cancel and resume", "model change", "completed", "engine pause", "timeout edit", "settlement during publish"} {
		t.Run(mode, func(t *testing.T) {
			s, task, profile := startedDreamerFixture(t)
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
			case "timeout edit":
				// The editor may be waiting for a row held by publication.
				mu := s.engine.taskTimeoutMu(task.ID)
				mu.Lock()
				defer mu.Unlock()
			}
			if mode == "settlement during publish" {
				// Pause the insert after the final provider check, then begin
				// settlement without changing the persisted task status.
				tx, err := s.m.pg.BeginTx(ctx, nil)
				if err != nil {
					t.Fatal(err)
				}
				defer tx.Rollback()
				if _, err := tx.Exec("LOCK TABLE task_dreamer_batches IN ACCESS EXCLUSIVE MODE"); err != nil {
					t.Fatal(err)
				}
				close(release)
				waitForPGLockWaiter(t, s.m.pg, "%INSERT INTO task_dreamer_batches%")
				owner, ok := s.engine.markSettling(task.ID)
				if !ok {
					t.Fatal("could not start settlement")
				}
				defer s.engine.clearSettling(task.ID, owner)
				if err := tx.Rollback(); err != nil {
					t.Fatal(err)
				}
			} else {
				close(release)
			}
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

func TestDreamerEligibleCreatedRunningTask(t *testing.T) {
	s, task, _ := dreamerFixture(t)
	t.Cleanup(func() { s.engine.started.Delete(task.ID) })
	checkActive := func(status string) {
		t.Helper()
		if got := task.lifecycleSnapshot().Status; got != status {
			t.Fatalf("fixture status = %q, want %q", got, status)
		}
		if s.dreamerTaskEligible(task) {
			t.Fatalf("%s task without a started engine was Dreamer-eligible", status)
		}
		s.engine.started.Store(task.ID, true)
		if !s.dreamerTaskEligible(task) {
			t.Fatalf("%s task with a started engine was not Dreamer-eligible", status)
		}
		s.engine.Pause(task.ID, context.Canceled)
		if s.dreamerTaskEligible(task) {
			t.Fatalf("engine-paused %s task was Dreamer-eligible", status)
		}
		s.engine.Resume(task)
		if !s.dreamerTaskEligible(task) {
			t.Fatalf("resumed %s task was not Dreamer-eligible", status)
		}
	}

	checkActive("created")
	if err := s.m.SetTaskStatus(task.ID, "running"); err != nil {
		t.Fatal(err)
	}
	s.engine.started.Delete(task.ID)
	checkActive("running")
	if err := s.m.SetTaskStatus(task.ID, "failed"); err != nil {
		t.Fatal(err)
	}
	if s.dreamerTaskEligible(task) {
		t.Fatal("failed task was Dreamer-eligible")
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

func TestDreamerSourceProjectionSkipsMetaFeedback(t *testing.T) {
	s, task, _ := dreamerFixture(t)
	ctx := context.Background()
	dreamerIntent, err := task.Store.AddNode(db.KindIntent, map[string]any{"summary": "dreamer direction"}, 5, "done", "dreamer", nil)
	if err != nil {
		t.Fatal(err)
	}
	dreamerResponse, err := task.Store.AppendActivity(db.Activity{Kind: "tool_result", Worker: "worker#1", NodeID: &dreamerIntent, Summary: "response to dreamer intent"})
	if err != nil {
		t.Fatal(err)
	}
	normal, err := task.Store.AppendActivity(db.Activity{Kind: "tool_result", Worker: "worker#1", Summary: "independent task activity"})
	if err != nil {
		t.Fatal(err)
	}
	ledger, err := task.Store.AppendActivity(db.Activity{Kind: "result", Worker: "token-ledger", Summary: "Token metering for cancelled intent #1"})
	if err != nil {
		t.Fatal(err)
	}
	recordFactActivity, err := task.Store.AppendActivity(db.Activity{Kind: "tool_use", Worker: "worker#1", Tool: "record_fact", Summary: `record_fact {"summary":"replayed node_detail output"}`, Detail: `{"summary":"replayed node_detail output"}`})
	if err != nil {
		t.Fatal(err)
	}
	addIntentActivity, err := task.Store.AppendActivity(db.Activity{Kind: "tool_result", Worker: "planner", Tool: "add_intent", Summary: "add_intent errors", Detail: `{"errors":{"0":"intent duplicates in-flight intent #3 (\"replayed node_detail output\")"}}`})
	if err != nil {
		t.Fatal(err)
	}
	coordinationActivity, err := task.Store.AppendActivity(db.Activity{Kind: "tool_result", Worker: "worker#1", Tool: "Bash", IsError: true, Summary: "mutation lease conflict", Detail: `mutation lease for host a.example.test is held by intent #3 ("dreamer direction")`, Metadata: json.RawMessage(`{"coordination_error":true}`)})
	if err != nil {
		t.Fatal(err)
	}
	wrapped, err := task.Store.AppendActivity(db.Activity{Kind: "tool_result", Tool: "ExecuteExtraTool", Metadata: json.RawMessage(`{"inner_tool":"list_facts"}`), Summary: "replayed facts"})
	if err != nil {
		t.Fatal(err)
	}
	replayActivity := map[int64]string{wrapped: "list_facts"}
	var replayNodeDetail int64
	for _, tool := range []string{"graph_overview", "list_facts", "node_detail", "list_findings", "list_goals", "get_worker_output", "get_worker_trace", "list_worker_traces", "search_all_worker_traces", "list_planning_continuations", "task_brief", "get_intent_context", "expand_digest", "record_fact", "add_intent", "lease_status", "wait_for_lease"} {
		record, err := task.Store.AppendActivity(db.Activity{Kind: "tool_result", Worker: "worker#1", Tool: tool, Summary: "replayed " + tool})
		if err != nil {
			t.Fatal(err)
		}
		replayActivity[record] = tool
		if tool == "node_detail" {
			replayNodeDetail = record
		}
	}
	inferenceFact, err := task.Store.AddNode(db.KindFact, map[string]any{"summary": "meta inference fact", "confidence": "inferred", "source": "inference", "provenance": "unverified"}, 0, "confirmed", "worker#1", nil)
	if err != nil {
		t.Fatal(err)
	}
	observedFact, err := task.Store.AddNode(db.KindFact, map[string]any{"summary": "observed task fact", "confidence": "observed", "source": "target_response", "provenance": "recorded_activity", "provenance_activity_id": normal}, 0, "confirmed", "worker#1", nil)
	if err != nil {
		t.Fatal(err)
	}
	derivedFact, err := task.Store.AddNode(db.KindFact, map[string]any{"summary": "fact yielded by dreamer intent", "confidence": "observed", "source": "target_response", "provenance": "recorded_activity"}, 0, "confirmed", "worker#1", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := task.Store.Link(dreamerIntent, db.RelYields, derivedFact); err != nil {
		t.Fatal(err)
	}
	regularIntent, err := task.Store.AddNode(db.KindIntent, map[string]any{"summary": "planner direction"}, 5, "done", "planner", nil)
	if err != nil {
		t.Fatal(err)
	}
	regularFact, err := task.Store.AddNode(db.KindFact, map[string]any{"summary": "fact yielded by normal intent", "confidence": "observed", "source": "target_response", "provenance": "recorded_activity"}, 0, "confirmed", "worker#1", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := task.Store.Link(regularIntent, db.RelYields, regularFact); err != nil {
		t.Fatal(err)
	}
	replayProvFact, err := task.Store.AddNode(db.KindFact, map[string]any{"summary": "fact citing replay tool activity", "confidence": "observed", "source": "target_response", "provenance": "recorded_activity", "provenance_activity_id": replayNodeDetail}, 0, "confirmed", "worker#1", nil)
	if err != nil {
		t.Fatal(err)
	}
	snapshot, processed, err := s.dreamerSnapshot(ctx, task)
	if err != nil {
		t.Fatal(err)
	}
	if slices.Contains(processed, dreamerResponse) || slices.Contains(processed, ledger) || slices.Contains(processed, recordFactActivity) || slices.Contains(processed, addIntentActivity) || slices.Contains(processed, coordinationActivity) || !slices.Contains(processed, normal) {
		t.Fatalf("processed meta feedback incorrectly: processed=%v dreamerResponse=%d ledger=%d recordFact=%d addIntent=%d coordination=%d normal=%d",
			processed, dreamerResponse, ledger, recordFactActivity, addIntentActivity, coordinationActivity, normal)
	}
	for record, tool := range replayActivity {
		if slices.Contains(processed, record) {
			t.Fatalf("replay tool %s activity %d was processed", tool, record)
		}
	}
	foundNormal, foundObserved, foundInference, foundDreamerResponse := false, false, false, false
	foundRegular, foundDerived, foundReplay, foundLedger, foundReplayProv, foundRecordFact := false, false, false, false, false, false
	foundAddIntent, foundCoordination := false, false
	for _, source := range snapshot.Sources {
		switch {
		case source.Kind == "activity" && source.ID == dreamerResponse:
			foundDreamerResponse = true
		case source.Kind == "activity" && source.ID == ledger:
			foundLedger = true
		case source.Kind == "activity" && source.ID == recordFactActivity:
			foundRecordFact = true
		case source.Kind == "activity" && source.ID == addIntentActivity:
			foundAddIntent = true
		case source.Kind == "activity" && source.ID == coordinationActivity:
			foundCoordination = true
		case source.Kind == "activity" && source.ID == normal:
			foundNormal = true
		case source.Kind == "activity" && replayActivity[source.ID] != "":
			foundReplay = true
		case source.Kind == "fact" && source.ID == observedFact:
			foundObserved = true
		case source.Kind == "fact" && source.ID == inferenceFact:
			foundInference = true
		case source.Kind == "fact" && source.ID == derivedFact:
			foundDerived = true
		case source.Kind == "fact" && source.ID == regularFact:
			foundRegular = true
		case source.Kind == "fact" && source.ID == replayProvFact:
			foundReplayProv = true
		}
	}
	if foundDreamerResponse || foundLedger || foundRecordFact || foundAddIntent || foundCoordination || foundInference || foundDerived || foundReplay || foundReplayProv || !foundNormal || !foundObserved || !foundRegular {
		t.Fatalf("meta source filter mismatch: dreamerResponse=%v ledger=%v recordFact=%v addIntent=%v coordination=%v inference=%v derived=%v replay=%v replayProv=%v normal=%v observed=%v regular=%v sources=%+v",
			foundDreamerResponse, foundLedger, foundRecordFact, foundAddIntent, foundCoordination, foundInference, foundDerived, foundReplay, foundReplayProv, foundNormal, foundObserved, foundRegular, snapshot.Sources)
	}
}

func TestDreamerSnapshotFiltersInvalidProvenance(t *testing.T) {
	for _, tc := range []struct {
		name      string
		want      bool
		makeValue func(t *testing.T, s *Server, task *Task) any
	}{
		{name: "valid"},
		{name: "malformed", makeValue: func(t *testing.T, s *Server, task *Task) any { return "not-a-number" }},
		{name: "overflow", makeValue: func(t *testing.T, s *Server, task *Task) any { return json.RawMessage("9223372036854775808") }},
		{name: "nonexistent", makeValue: func(t *testing.T, s *Server, task *Task) any { return int64(9_000_000_000) }},
		{name: "coordination", makeValue: func(t *testing.T, s *Server, task *Task) any {
			record, err := task.Store.AppendActivity(db.Activity{Kind: "tool_result", Worker: "worker#1", Tool: "Bash", IsError: true, Summary: "lease conflict", Metadata: json.RawMessage(`{"coordination_error":true}`)})
			if err != nil {
				t.Fatal(err)
			}
			return record
		}},
		{name: "foreign", makeValue: func(t *testing.T, s *Server, task *Task) any {
			other, err := s.m.pg.CreateTask("foreign provenance fixture", "review records", nil, 0, 0)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { s.m.pg.DeleteTask(other.ID) })
			record, err := s.m.pg.Exploration(other.ExplorationID).AppendActivity(db.Activity{Kind: "tool_result", Worker: "worker#1", Tool: "Bash", Summary: "foreign activity"})
			if err != nil {
				t.Fatal(err)
			}
			return record
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, task, _ := dreamerFixture(t)
			normal, err := task.Store.AppendActivity(db.Activity{Kind: "tool_result", Worker: "worker#1", Tool: "Bash", Summary: "normal observation"})
			if err != nil {
				t.Fatal(err)
			}
			value := any(normal)
			if tc.makeValue != nil {
				value = tc.makeValue(t, s, task)
			}
			fact, err := task.Store.AddNode(db.KindFact, map[string]any{
				"summary": "fact with provenance " + tc.name, "confidence": "observed", "source": "target_response",
				"provenance": "recorded_activity", "provenance_activity_id": value,
			}, 0, "confirmed", "worker#1", nil)
			if err != nil {
				t.Fatal(err)
			}
			snapshot, _, err := s.dreamerSnapshot(context.Background(), task)
			if err != nil {
				t.Fatalf("snapshot with %s provenance: %v", tc.name, err)
			}
			found := false
			for _, source := range snapshot.Sources {
				if source.Kind == "fact" && source.ID == fact {
					found = true
				}
			}
			if tc.name == "valid" && !found {
				t.Fatal("fact with eligible provenance activity was dropped")
			}
			if tc.name != "valid" && found {
				t.Fatalf("fact with %s provenance was included", tc.name)
			}
		})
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
	s, task, _ := startedDreamerFixture(t)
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

// dreamerModelText runs the snapshot through the real reflection and returns the
// message a model would read. It fails when the reflection refuses the window.
func dreamerModelText(t *testing.T, snapshot agent.DreamerSnapshot) string {
	t.Helper()
	text := ""
	provider := dreamerFixtureProvider{complete: func(_ context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
		text = req.Messages[0].Text()
		return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock(`{"proposals":[]}`)}}, "end_turn", llm.Usage{}, nil
	}}
	review, _, err := (agent.Dreamer{Enabled: true, Provider: provider}).Reflect(context.Background(), snapshot)
	if err != nil || review == nil {
		t.Fatalf("window of %d sources refused: %v", len(snapshot.Sources), err)
	}
	return text
}

func dreamerSourceText(t *testing.T, snapshot agent.DreamerSnapshot, kind string, id int64) string {
	t.Helper()
	for _, source := range snapshot.Sources {
		if source.Kind == kind && source.ID == id {
			return source.Text
		}
	}
	t.Fatalf("%s %d is missing from the window", kind, id)
	return ""
}

func mustDreamerSnapshot(t *testing.T, s *Server, task *Task) (agent.DreamerSnapshot, []int64) {
	t.Helper()
	snapshot, processed, err := s.dreamerSnapshot(context.Background(), task)
	if err != nil {
		t.Fatal(err)
	}
	return snapshot, processed
}

func mustDreamerActivity(t *testing.T, task *Task, a db.Activity) int64 {
	t.Helper()
	id, err := task.Store.AppendActivity(a)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func mustDreamerFact(t *testing.T, task *Task, payload map[string]any) int64 {
	t.Helper()
	id, err := task.Store.AddNode(db.KindFact, payload, 0, "confirmed", "worker#1", nil)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func TestDreamerLongTextsStayWithinLimits(t *testing.T) {
	s, _, profile := dreamerFixture(t)
	newTask := func(t *testing.T) *Task {
		t.Helper()
		task, err := s.m.CreateTask("memory fixture", "review records", &profile.ID, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { s.m.pg.DeleteTask(mustTaskID(t, task.ID)) })
		return task
	}

	t.Run("whole up to 1500 characters", func(t *testing.T) {
		task := newTask(t)
		long := strings.Repeat("0123456789", 150)
		record := mustDreamerActivity(t, task, db.Activity{Kind: "tool_result", Worker: "worker#1", Detail: long})
		over := mustDreamerActivity(t, task, db.Activity{Kind: "tool_result", Worker: "worker#1", Detail: long + "x"})
		fact := mustDreamerFact(t, task, map[string]any{"summary": "f" + long[1:], "confidence": "observed", "provenance_note": strings.Repeat("n", 193)})
		snapshot, _ := mustDreamerSnapshot(t, s, task)
		if got := dreamerSourceText(t, snapshot, "activity", record); got != long {
			t.Fatalf("a text of 1500 characters was changed: %d bytes", len(got))
		}
		if got := dreamerSourceText(t, snapshot, "activity", over); got != long[:1499]+"\u2026" {
			t.Fatalf("a longer text is not cut to 1500 characters: %d bytes", len(got))
		}
		want := "f" + long[1:] + "\nconfidence=observed\nprovenance_note=" + strings.Repeat("n", 191) + "\u2026"
		if got := dreamerSourceText(t, snapshot, "fact", fact); got != want {
			t.Fatalf("fact text: %d bytes, want %d", len(got), len(want))
		}
		if !strings.Contains(dreamerModelText(t, snapshot), "f"+long[1:]) {
			t.Fatal("the long fact did not reach the model whole")
		}
	})

	// Every record alone must be accepted: a refused window is never consumed and
	// would come back at every pass.
	for name, text := range map[string]string{
		"three-byte characters": strings.Repeat("\u6f22", 1450), // within 1500 characters, over 4096 bytes
		"four-byte characters":  strings.Repeat("\U0001F512", 3000),
		"data marker":           strings.Repeat("ARTEX_DATA ", 400),
		"escaped by JSON":       strings.Repeat("<", 4000),
		"control characters":    strings.Repeat("\x01", 4000),
	} {
		t.Run(name, func(t *testing.T) {
			task := newTask(t)
			worker := strings.Repeat("<", 128)
			if name == "data marker" {
				worker = strings.Repeat("ARTEX_DATA", 12) // over 128 bytes once neutralised
			}
			first := mustDreamerActivity(t, task, db.Activity{Kind: "tool_result", Worker: worker, Detail: text})
			fact := mustDreamerFact(t, task, map[string]any{"summary": text, "confidence": "observed", "source": text, "provenance": text, "provenance_note": text + "end"})
			snapshot, processed := mustDreamerSnapshot(t, s, task)
			if !slices.Equal(processed, []int64{first}) {
				t.Fatalf("the first record was not read: %v", processed)
			}
			got := dreamerSourceText(t, snapshot, "activity", first)
			// Cut by whichever limit comes first, and close to it.
			if n := len([]rune(got)); n > 1500 || len(got) > 4096 || (n < 1490 && len(got) < 4090) || !strings.HasSuffix(got, "\u2026") {
				t.Fatalf("activity text: %d characters, %d bytes", n, len(got))
			}
			dreamerModelText(t, snapshot)
			parts := strings.Split(dreamerSourceText(t, snapshot, "fact", fact), "\n")
			if len(parts) != 5 || parts[1] != "confidence=observed" || !strings.HasSuffix(parts[0], "\u2026") {
				t.Fatalf("fact lost its qualifiers: %d lines", len(parts))
			}
			for i, prefix := range []string{"source=", "provenance=", "provenance_note="} {
				value, ok := strings.CutPrefix(parts[i+2], prefix)
				if !ok || len([]rune(value)) < 180 || len([]rune(value)) > 192 {
					t.Fatalf("qualifier %s has %d characters", prefix, len([]rune(value)))
				}
			}
		})
	}
}

func TestDreamerWindowKeepsRoomForFacts(t *testing.T) {
	s, task, _ := startedDreamerFixture(t)
	id := mustTaskID(t, task.ID)
	var records, facts []int64
	for i := range 20 {
		records = append(records, mustDreamerActivity(t, task, db.Activity{Kind: "tool_result", Worker: "worker#1", Detail: fmt.Sprintf("record %02d ", i) + strings.Repeat("a", 3000)}))
	}
	for i := range 21 {
		facts = append(facts, mustDreamerFact(t, task, map[string]any{"summary": fmt.Sprintf("fact %02d ", i) + strings.Repeat("b", 200), "confidence": "observed"}))
	}
	snapshot, processed := mustDreamerSnapshot(t, s, task)
	var activities []agent.DreamerSource
	var gotFacts []int64
	for _, source := range snapshot.Sources {
		if source.Kind == "activity" {
			activities = append(activities, source)
		} else {
			gotFacts = append(gotFacts, source.ID)
		}
	}
	slices.Reverse(gotFacts)
	if !slices.Equal(gotFacts, facts[1:]) {
		t.Fatalf("window holds facts %v, want the 20 newest %v", gotFacts, facts[1:])
	}
	raw, _ := json.Marshal(activities)
	if len(raw) > 14*1024 || len(raw) < 12*1024 {
		t.Fatalf("activities take %d bytes", len(raw))
	}
	if raw, _ = json.Marshal(snapshot.Sources); len(raw) > 24*1024 {
		t.Fatalf("window takes %d bytes", len(raw))
	}
	if len(processed) != len(activities) || !slices.Equal(processed, records[:len(processed)]) {
		t.Fatalf("processed %v of %v with %d activities in the window", processed, records, len(activities))
	}
	dreamerModelText(t, snapshot)

	// What did not fit is still unread after the pass was published.
	ctx := context.Background()
	if err := s.m.pg.SetDreamerEnabled(ctx, id, true); err != nil {
		t.Fatal(err)
	}
	claim, err := s.m.pg.ClaimDreamerPass(ctx, id)
	if err != nil || claim == nil {
		t.Fatal(claim, err)
	}
	s.runDreamerPass(ctx, task, *claim, dreamerFixtureProvider{complete: func(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
		return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock(`{"proposals":[]}`)}}, "end_turn", llm.Usage{}, nil
	}})
	for range 19 {
		mustDreamerFact(t, task, map[string]any{"summary": strings.Repeat("c", 1400)})
	}
	next, _ := mustDreamerSnapshot(t, s, task)
	if len(next.Sources) == 0 || next.Sources[0].ID != records[len(processed)] {
		t.Fatalf("the next pass does not start at record %d", records[len(processed)])
	}
	if raw, _ = json.Marshal(next.Sources); len(raw) > 24*1024 || len(raw) < 22*1024 {
		t.Fatalf("a window with more facts than fit takes %d bytes", len(raw))
	}
	dreamerSourceText(t, next, "fact", facts[20]) // small enough for what the newer, longer ones left
	dreamerModelText(t, next)
}

func TestDreamerCutLeavesNoPartOfASecret(t *testing.T) {
	const secret = "fixture-private-value"
	// at places the secret so that a cut after n characters falls inside it.
	at := func(before string, n int) string {
		return before + strings.Repeat("a", n-len([]rune(before))-10) + " " + secret + " after"
	}
	s, task, _ := dreamerFixture(t)
	if _, err := s.m.pg.UpsertTaskCredential(mustTaskID(t, task.ID), db.TaskCredentialInput{Domain: "fixture.example", Username: "fixture", Password: secret, Source: "user"}); err != nil {
		t.Fatal(err)
	}
	fenced := "intro line\n```\n" + strings.Repeat("c", 4030) + "\n```\n"
	for name, activity := range map[string]db.Activity{
		"visible cut":        {Detail: at("intro line\n", 1500)},
		"summary read":       {Summary: at("intro line\n", 1024)},
		"after dropped code": {Detail: at(fenced, 4096)},
		"end of the read":    {Detail: at("intro line\n```\n"+strings.Repeat("c", 15848)+"\n```\n", 16384)},
		"one long line":      {Detail: at("intro line ", 16384)},
	} {
		t.Run(name, func(t *testing.T) {
			activity.Kind, activity.Worker = "tool_result", "worker#1"
			record := mustDreamerActivity(t, task, activity)
			t.Cleanup(func() { s.m.pg.Exec(`DELETE FROM activity WHERE id=$1`, record) })
			snapshot, _ := mustDreamerSnapshot(t, s, task)
			got := dreamerSourceText(t, snapshot, "activity", record)
			if strings.Contains(got, "fixture-") {
				t.Fatal("a part of the stored password is readable")
			}
			if !strings.HasPrefix(got, "intro line") {
				t.Fatal("the text before the secret was dropped")
			}
			if name == "one long line" && len([]rune(got)) != 1500 {
				t.Fatalf("a long line shows %d characters", len([]rune(got)))
			}
			dreamerModelText(t, snapshot)
		})
	}
	// The end that is dropped from one long line can start inside a character, which
	// would make the text invalid and the window refused at every pass.
	for shift := range 3 {
		line := "intro line " + strings.Repeat("a", shift) + strings.Repeat("\u6f22", 3000) + " ```" + strings.Repeat("c", 12848) + "``` "
		record := mustDreamerActivity(t, task, db.Activity{Kind: "tool_result", Worker: "worker#1", Detail: at(line, 16384)})
		snapshot, _ := mustDreamerSnapshot(t, s, task)
		if got := dreamerSourceText(t, snapshot, "activity", record); !strings.HasSuffix(got, "\u6f22") || strings.Contains(got, "fixture-") {
			t.Fatalf("shift %d: text of %d bytes does not end in the characters before the code", shift, len(got))
		}
		dreamerModelText(t, snapshot)
		if _, err := s.m.pg.Exec(`DELETE FROM activity WHERE id=$1`, record); err != nil {
			t.Fatal(err)
		}
	}
	// One line that is nearly all code has nothing left to show, and is consumed.
	bare := mustDreamerActivity(t, task, db.Activity{Kind: "tool_result", Worker: "worker#1", Detail: at("intro line ```"+strings.Repeat("c", 15848)+"``` ", 16384)})
	if snapshot, processed := mustDreamerSnapshot(t, s, task); len(snapshot.Sources) != 0 || !slices.Equal(processed, []int64{bare}) {
		t.Fatalf("a line of code: %d sources, processed %v", len(snapshot.Sources), processed)
	}

	fact := mustDreamerFact(t, task, map[string]any{"summary": at("", 1500), "provenance_note": at("", 192)})
	mustDreamerActivity(t, task, db.Activity{Kind: "tool_result", Worker: "worker#1", Detail: "record"})
	snapshot, _ := mustDreamerSnapshot(t, s, task)
	if strings.Contains(dreamerSourceText(t, snapshot, "fact", fact), "fixture-") {
		t.Fatal("a part of the stored password is readable in a fact")
	}
}

func storedPasswords(values ...string) []db.TaskSecret {
	var out []db.TaskSecret
	for _, value := range values {
		out = append(out, db.TaskSecret{Kind: db.SecretPassword, Value: value})
	}
	return out
}

func TestDreamerMaskSecretsBoundaryFragments(t *testing.T) {
	t.Parallel()
	multiline := "fixture-first-line\nfixture-second-line"
	if got := dreamerMaskSecrets("safe\nfixture-first-line\nfixtu", storedPasswords(multiline), true); got != "safe\n[redacted]" {
		t.Fatalf("truncated multiline secret = %q, want %q", got, "safe\n[redacted]")
	}
	if got := dreamerMaskSecrets("safe\nfixture-first-line\nfixtu", storedPasswords(multiline), false); got != "safe\nfixture-first-line\nfixtu" {
		t.Fatalf("non-truncated text unexpectedly stripped prefix: %q", got)
	}
	if got := dreamerMaskSecrets("prefix aba\naba\na", storedPasswords("aba\naba"), true); got != "prefix [redacted]" {
		t.Fatalf("overlapping complete+truncated secret = %q, want %q", got, "prefix [redacted]")
	}
	if got := dreamerMaskSecrets("safe\r\nfixture-first-line\r", storedPasswords(multiline), true); got != "safe\n[redacted]" {
		t.Fatalf("truncated CRLF split = %q, want %q", got, "safe\n[redacted]")
	}
	if got := dreamerMaskSecrets("safe\nfixture-first-line\r\nfixture-second-line\nafter", storedPasswords(multiline), false); got != "safe\n[redacted]\nafter" {
		t.Fatalf("CRLF normalized full match = %q, want %q", got, "safe\n[redacted]\nafter")
	}
	if got := dreamerMaskSecrets("safe\nsecretval-first\r\r\nsecretval-second\nafter", storedPasswords("secretval-first\r\r\nsecretval-second"), false); got != "safe\n[redacted]\nafter" {
		t.Fatalf("double-CR LF raw match = %q, want %q", got, "safe\n[redacted]\nafter")
	}
	if got := dreamerMaskSecrets("safe\nsecretval-first\r\nsecretval-second\nafter", storedPasswords("secretval-first\r\r\nsecretval-second"), false); got != "safe\n[redacted]\nafter" {
		t.Fatalf("double-CR LF secret vs CRLF text = %q, want %q", got, "safe\n[redacted]\nafter")
	}
	if got := dreamerMaskSecrets("safe\nsecretval-first\nsecretval-second\nafter", storedPasswords("secretval-first\r\r\nsecretval-second"), false); got != "safe\n[redacted]\nafter" {
		t.Fatalf("double-CR LF secret vs LF text = %q, want %q", got, "safe\n[redacted]\nafter")
	}
	if got := dreamerMaskSecrets("safe\nsecretval-first\r\r", storedPasswords("secretval-first\r\r\nsecretval-second"), true); got != "safe\n[redacted]" {
		t.Fatalf("double-CR LF truncated before LF = %q, want %q", got, "safe\n[redacted]")
	}
	if got := dreamerMaskSecrets("prefix \u6f22\u5b57\n\u79d8", storedPasswords("\u6f22\u5b57\n\u79d8\u5bc6"), true); got != "prefix [redacted]" {
		t.Fatalf("UTF-8 multiline truncated secret = %q, want %q", got, "prefix [redacted]")
	}
	if got := dreamerMaskSecrets("safe\nsecret\r", storedPasswords("secret\r\n"), true); got != "safe\n[redacted]" {
		t.Fatalf("truncated between CR and LF = %q, want %q", got, "safe\n[redacted]")
	}
	if got := dreamerMaskSecrets("safe\nsecret\r\r", storedPasswords("secret\r\n"), true); got != "safe\n[redacted]" {
		t.Fatalf("truncated after multi-CR before LF = %q, want %q", got, "safe\n[redacted]")
	}
	if got := dreamerMaskSecrets("safe\na\na\r", storedPasswords("a\na\r\n"), true); got != "safe\n[redacted]" {
		t.Fatalf("truncated full suffix takes precedence over proper prefix = %q, want %q", got, "safe\n[redacted]")
	}
	// A key in hexadecimal has any case, whole or cut. A password has its own.
	if got := dreamerMaskSecrets("safe "+mixedCase(fakeAESKey)+" after", []db.TaskSecret{{Kind: db.SecretAES256Key, Value: fakeAESKey}}, false); got != "safe [redacted] after" {
		t.Fatalf("key in mixed case = %q", got)
	}
	for kind, want := range map[string]string{db.SecretAES256Key: "safe [redacted]", db.SecretPassword: "safe 00112233445566778899aABbC"} {
		if got := dreamerMaskSecrets("safe 00112233445566778899aABbC", []db.TaskSecret{{Kind: kind, Value: fakeAESKey}}, true); got != want {
			t.Fatalf("truncated %s = %q, want %q", kind, got, want)
		}
	}
	// So does the first half of a pair LM:NT.
	pair := strings.Repeat("9aB0", 8) + ":" + mixedCase(fakeNTHash)
	for _, truncated := range []bool{false, true} {
		text, want := "svc:1103:"+pair+":::", "svc:1103:[redacted]:::"
		if truncated {
			text, want = text[:len("svc:1103:")+len(pair)-8], "svc:1103:[redacted]"
		}
		if got := dreamerMaskSecrets(text, []db.TaskSecret{{Kind: db.SecretNTHash, Value: fakeNTHash}}, truncated); got != want {
			t.Fatalf("pair, truncated %v = %q, want %q", truncated, got, want)
		}
	}
}

func TestDreamerProjectActivityTextMultilineSecretBoundary(t *testing.T) {
	t.Parallel()
	sqlLeft := func(s string, n int) string {
		r := []rune(s)
		if len(r) <= n {
			return s
		}
		return string(r[:n])
	}
	for _, tc := range []struct {
		name       string
		secret     string
		rawDetail  string
		forbidden  []string
		wantSubstr string
		wantSource bool
	}{
		{
			name:       "two-line secret split after dropped code block",
			secret:     "secretval-first-line\nsecretval-second-line",
			rawDetail:  "safe intro\n```\n" + strings.Repeat("c", 16340) + "\n```\nsecretval-first-line\nsecretval-second-line",
			forbidden:  []string{"secretval-first-line", "secretval-second-line", "secr"},
			wantSource: true,
		},
		{
			name:       "three-line secret split in third line after dropped code block",
			secret:     "alpha-secret-line\nbeta-secret-line\ngamma-secret-line",
			rawDetail:  "safe intro\n```\n" + strings.Repeat("c", 16325) + "\n```\nalpha-secret-line\nbeta-secret-line\ngamma-secret-line",
			forbidden:  []string{"alpha-secret", "beta-secret", "gamma-secret", "gamm"},
			wantSource: true,
		},
		{
			name:       "multiline secret split between CR and LF at read boundary",
			secret:     "secretval-first-line\nsecretval-second-line",
			rawDetail:  "safe intro\n```\n" + strings.Repeat("c", 16344) + "\n```\nsecretval-first-line\r\nsecretval-second-line",
			forbidden:  []string{"secretval-first-line", "secretval-second-line", "secretval-"},
			wantSource: true,
		},
		{
			name:       "single-line secret longer than read tail split on one line",
			secret:     "LONGSECRET-" + strings.Repeat("Z", 10000),
			rawDetail:  "safe intro " + strings.Repeat("a", 7000) + " " + "LONGSECRET-" + strings.Repeat("Z", 10000),
			forbidden:  []string{"LONGSECRET", "ZZZZZZ"},
			wantSource: false,
		},
		{
			name:       "complete record of exact read limit keeps final line",
			secret:     "secretval-first-line\nsecretval-second-line",
			rawDetail:  "safe intro\n```\n" + strings.Repeat("c", 16360) + "\n```\nDONE",
			forbidden:  []string{"secretval-"},
			wantSubstr: "DONE",
			wantSource: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			read := sqlLeft(tc.rawDetail, dreamerReadRunes+1)
			got := dreamerProjectActivityText(read, storedPasswords(tc.secret))
			if tc.wantSource != (got != "") {
				t.Fatalf("dreamerProjectActivityText returned %q, wantSource=%v", got, tc.wantSource)
			}
			for _, frag := range tc.forbidden {
				if strings.Contains(got, frag) {
					t.Fatalf("secret fragment %q survived in projected text: %q", frag, got)
				}
			}
			if !tc.wantSource {
				return
			}
			if !strings.HasPrefix(got, "safe intro") {
				t.Fatalf("safe intro dropped from projected text: %q", got)
			}
			if tc.wantSubstr != "" && !strings.Contains(got, tc.wantSubstr) {
				t.Fatalf("expected %q in projected text: %q", tc.wantSubstr, got)
			}
			snapshot := agent.DreamerSnapshot{
				TaskID: 1,
				Status: "running",
				Sources: []agent.DreamerSource{{
					TaskID:     1,
					Kind:       "activity",
					ID:         1,
					Origin:     "worker#1",
					RecordedAt: time.Now().UTC().Format(time.RFC3339Nano),
					Text:       got,
				}},
			}
			modelText := dreamerModelText(t, snapshot)
			for _, frag := range tc.forbidden {
				if strings.Contains(modelText, frag) {
					t.Fatalf("secret fragment %q survived into text sent to Reflect", frag)
				}
			}
			if !strings.Contains(modelText, "safe intro") {
				t.Fatalf("safe intro missing from text sent to Reflect")
			}
		})
	}
}

func TestDreamerCutLeavesNoPartOfMultilineSecret(t *testing.T) {
	for _, tc := range []struct {
		name       string
		secret     string
		activity   db.Activity
		factSum    string
		factNote   string
		forbidden  []string
		wantSubstr string
		wantSource bool
	}{
		{
			name:   "two-line secret split after dropped code block",
			secret: "secretval-first-line\nsecretval-second-line",
			activity: db.Activity{
				// 15 + 16340 + 5 = 16360 runes before the secret; the 16385-rune SQL read
				// retains "secretval-first-line\nsecr" (25 runes).
				Detail: "safe intro\n```\n" + strings.Repeat("c", 16340) + "\n```\nsecretval-first-line\nsecretval-second-line",
			},
			forbidden:  []string{"secretval-first-line", "secretval-second-line", "secr"},
			wantSource: true,
		},
		{
			name:   "three-line secret split in third line after dropped code block",
			secret: "alpha-secret-line\nbeta-secret-line\ngamma-secret-line",
			activity: db.Activity{
				// 15 + 16325 + 5 = 16345 runes before the secret; SQL read retains
				// "alpha-secret-line\nbeta-secret-line\ngamma" (40 runes).
				Detail: "safe intro\n```\n" + strings.Repeat("c", 16325) + "\n```\nalpha-secret-line\nbeta-secret-line\ngamma-secret-line",
			},
			forbidden:  []string{"alpha-secret", "beta-secret", "gamma-secret", "gamm"},
			wantSource: true,
		},
		{
			name:   "multiline secret split between CR and LF at read boundary",
			secret: "secretval-first-line\nsecretval-second-line",
			activity: db.Activity{
				// 15 + 16344 + 5 = 16364 runes before the secret; 16364 + 20 + 1 = 16385
				// cuts right between '\r' and '\n'.
				Detail: "safe intro\n```\n" + strings.Repeat("c", 16344) + "\n```\nsecretval-first-line\r\nsecretval-second-line",
			},
			forbidden:  []string{"secretval-first-line", "secretval-second-line", "secretval-"},
			wantSource: true,
		},
		{
			name:   "multiline secret split in summary read",
			secret: "secretval-first-line\nsecretval-second-line",
			activity: db.Activity{
				Summary: "safe intro\n```\n" + strings.Repeat("c", 16340) + "\n```\nsecretval-first-line\nsecretval-second-line",
			},
			forbidden:  []string{"secretval-first-line", "secretval-second-line", "secr"},
			wantSource: true,
		},
		{
			name:   "single-line secret longer than read tail split on one line",
			secret: "LONGSECRET-" + strings.Repeat("Z", 10000),
			activity: db.Activity{
				// 11 + 7000 + 1 = 7012 runes before the secret; 9373 runes of the
				// 10011-rune secret sit inside the 16385-rune SQL read, exceeding dreamerReadTail (8192).
				Detail: "safe intro " + strings.Repeat("a", 7000) + " " + "LONGSECRET-" + strings.Repeat("Z", 10000),
			},
			forbidden:  []string{"LONGSECRET", "ZZZZZZ"},
			wantSource: false,
		},
		{
			name:   "complete record of exact read limit keeps final line",
			secret: "secretval-first-line\nsecretval-second-line",
			activity: db.Activity{
				// 15 + 16360 + 5 + 4 = 16384 runes exactly.
				Detail: "safe intro\n```\n" + strings.Repeat("c", 16360) + "\n```\nDONE",
			},
			forbidden:  []string{"secretval-"},
			wantSubstr: "DONE",
			wantSource: true,
		},
		{
			name:       "interior double-CR LF password masked across activity, fact summary, and qualifier",
			secret:     "secretval-first\r\r\nsecretval-second",
			activity:   db.Activity{Detail: "safe intro secretval-first\r\nsecretval-second"},
			factSum:    "copied raw secretval-first\r\r\nsecretval-second and crlf secretval-first\r\nsecretval-second and lf secretval-first\nsecretval-second",
			factNote:   "qual secretval-first\r\nsecretval-second",
			forbidden:  []string{"secretval-first", "secretval-second"},
			wantSource: true,
		},
		{
			name:       "ordinary CRLF password masked in fact summary and qualifier",
			secret:     "secretval-crlf-one\r\nsecretval-crlf-two",
			activity:   db.Activity{Detail: "safe intro"},
			factSum:    "copied credential secretval-crlf-one\r\nsecretval-crlf-two observed",
			factNote:   "note secretval-crlf-one\nsecretval-crlf-two",
			forbidden:  []string{"secretval-crlf-one", "secretval-crlf-two"},
			wantSource: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, task, _ := dreamerFixture(t)
			if _, err := s.m.pg.UpsertTaskCredential(mustTaskID(t, task.ID), db.TaskCredentialInput{
				Domain: "fixture.example", Username: "fixture", Password: tc.secret, Source: "user",
			}); err != nil {
				t.Fatal(err)
			}
			var factID int64
			if tc.factSum != "" {
				payload := map[string]any{"summary": tc.factSum}
				if tc.factNote != "" {
					payload["provenance_note"] = tc.factNote
				}
				factID = mustDreamerFact(t, task, payload)
			}
			activity := tc.activity
			activity.Kind, activity.Worker = "tool_result", "worker#1"
			record := mustDreamerActivity(t, task, activity)
			snapshot, processed := mustDreamerSnapshot(t, s, task)
			if !slices.Equal(processed, []int64{record}) {
				t.Fatalf("activity %d not processed: %v", record, processed)
			}
			if tc.wantSource != (len(snapshot.Sources) > 0) {
				t.Fatalf("len(snapshot.Sources) = %d, wantSource=%v", len(snapshot.Sources), tc.wantSource)
			}
			if !tc.wantSource {
				return
			}
			got := dreamerSourceText(t, snapshot, "activity", record)
			for _, frag := range tc.forbidden {
				if strings.Contains(got, frag) {
					t.Fatalf("secret fragment %q survived in source text: %q", frag, got)
				}
			}
			if !strings.HasPrefix(got, "safe intro") {
				t.Fatalf("safe intro dropped from source text: %q", got)
			}
			if tc.wantSubstr != "" && !strings.Contains(got, tc.wantSubstr) {
				t.Fatalf("expected %q in source text: %q", tc.wantSubstr, got)
			}
			if factID != 0 {
				factText := dreamerSourceText(t, snapshot, "fact", factID)
				for _, frag := range tc.forbidden {
					if strings.Contains(factText, frag) {
						t.Fatalf("secret fragment %q survived in fact text: %q", frag, factText)
					}
				}
			}
			modelText := dreamerModelText(t, snapshot)
			for _, frag := range tc.forbidden {
				if strings.Contains(modelText, frag) {
					t.Fatalf("secret fragment %q survived into text sent to Reflect", frag)
				}
			}
			if !strings.Contains(modelText, "safe intro") {
				t.Fatalf("safe intro missing from text sent to Reflect")
			}
		})
	}
}

// dreamerNotified drains the wake-up channel of a task and reports whether it
// held a token.
func dreamerNotified(task *Task) bool {
	select {
	case <-task.notify:
		return true
	default:
		return false
	}
}

func TestDreamerRelationsAreLinkedToTheirFactsWithoutWakeup(t *testing.T) {
	s, task, _ := startedDreamerFixture(t)
	id := mustTaskID(t, task.ID)
	ctx := context.Background()
	if err := s.m.pg.SetDreamerEnabled(ctx, id, true); err != nil {
		t.Fatal(err)
	}
	var facts []int64
	for i := range 5 {
		facts = append(facts, mustDreamerFact(t, task, map[string]any{"summary": fmt.Sprintf("recorded fact %d", i)}))
	}
	mustDreamerActivity(t, task, db.Activity{Kind: "tool_result", Worker: "worker#1", Summary: "3 records omitted"})
	claim, err := s.m.pg.ClaimDreamerPass(ctx, id)
	if err != nil || claim == nil {
		t.Fatal(claim, err)
	}
	var proposals, want []string
	for i, relation := range []string{"supports", "contradicts", "duplicates", "supersedes"} {
		from, to := i, i+1
		if i%2 == 1 {
			from, to = to, from // from the newer to the older fact as well as the reverse
		}
		proposals = append(proposals, fmt.Sprintf(`{"kind":"relation","text":"link %d","relation":%q,"from_fact_id":%d,"to_fact_id":%d,"evidence":[{"kind":"fact","id":%d,"quote":"recorded fact %d"},{"kind":"fact","id":%d,"quote":"recorded fact %d"}]}`,
			i, relation, facts[from], facts[to], facts[from], from, facts[to], to))
		for _, end := range []int64{facts[from], facts[to]} {
			want = append(want, fmt.Sprintf("%d derived_from (%d %s %d)", end, facts[from], relation, facts[to]))
		}
	}
	dreamerNotified(task)
	s.runDreamerPass(ctx, task, *claim, dreamerFixtureProvider{complete: func(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
		return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock(`{"proposals":[` + strings.Join(proposals, ",") + `]}`)}}, "end_turn", llm.Usage{}, nil
	}})
	edges, err := task.Store.Edges(0)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, edge := range edges {
		if !slices.Contains(facts, edge.From) {
			continue
		}
		node, err := task.Store.GetNode(edge.To)
		if err != nil || node == nil || node.Kind != db.KindFact {
			t.Fatalf("edge %+v leads to %+v (%v)", edge, node, err)
		}
		var p struct {
			Relation   string `json:"relation"`
			FromFactID int64  `json:"from_fact_id"`
			ToFactID   int64  `json:"to_fact_id"`
		}
		if err := json.Unmarshal(node.Payload, &p); err != nil {
			t.Fatal(err)
		}
		got = append(got, fmt.Sprintf("%d %s (%d %s %d)", edge.From, edge.Rel, p.FromFactID, p.Relation, p.ToFactID))
	}
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Fatalf("edges %q, want %q", got, want)
	}
	if dreamerNotified(task) {
		t.Fatal("relations alone woke the task")
	}
}

func TestDreamerWakesTaskOnlyForAnInsertedIntent(t *testing.T) {
	s, task, _ := startedDreamerFixture(t)
	id := mustTaskID(t, task.ID)
	ctx := context.Background()
	if err := s.m.pg.SetDreamerEnabled(ctx, id, true); err != nil {
		t.Fatal(err)
	}
	if _, err := task.Store.AddNode(db.KindIntent, map[string]any{"summary": "known direction"}, 5, "done", "planner", nil); err != nil {
		t.Fatal(err)
	}
	for _, step := range []struct {
		name, advice string
		during       func() // runs while the model answers
		lastError    string
		wake         bool
	}{
		{name: "duplicate", advice: "known  direction"},
		{name: "canceled", advice: "canceled direction", lastError: "canceled", during: func() {
			if _, err := s.m.pg.Exec(`UPDATE task_dreamer_state SET lease_until=now()-interval '1 second' WHERE task_id=$1`, id); err != nil {
				t.Fatal(err)
			}
		}},
		// The transaction fails after the intent row was written.
		{name: "rolled back", advice: "lost direction", lastError: "storage_error", during: func() {
			if _, err := s.m.pg.Exec(fmt.Sprintf(`CREATE FUNCTION dreamer_fixture_fail() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'fixture'; END $$;
CREATE TRIGGER dreamer_fixture_fail BEFORE INSERT ON task_dreamer_activity FOR EACH ROW WHEN (NEW.task_id=%d) EXECUTE FUNCTION dreamer_fixture_fail()`, id)); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "inserted", advice: "new direction", wake: true},
	} {
		record := mustDreamerActivity(t, task, db.Activity{Kind: "tool_result", Worker: "worker#1", Summary: "note of " + step.name})
		if _, err := s.m.pg.Exec(`UPDATE task_dreamer_state SET next_at=now()-interval '1 minute' WHERE task_id=$1`, id); err != nil {
			t.Fatal(err)
		}
		claim, err := s.m.pg.ClaimDreamerPass(ctx, id)
		if err != nil || claim == nil {
			t.Fatal(step.name, claim, err)
		}
		dreamerNotified(task)
		s.runDreamerPass(ctx, task, *claim, dreamerFixtureProvider{complete: func(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
			if step.during != nil {
				step.during()
			}
			body := fmt.Sprintf(`{"proposals":[{"kind":"advice","text":%q,"evidence":[{"kind":"activity","id":%d,"quote":"note of %s"}]}]}`, step.advice, record, step.name)
			return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock(body)}}, "end_turn", llm.Usage{}, nil
		}})
		if _, err := s.m.pg.Exec(`DROP FUNCTION IF EXISTS dreamer_fixture_fail() CASCADE`); err != nil {
			t.Fatal(err)
		}
		state, err := s.m.pg.DreamerSettings(ctx, id)
		if err != nil || state.LastError != step.lastError {
			t.Fatalf("%s: last error %q, want %q (%v)", step.name, state.LastError, step.lastError, err)
		}
		if got := dreamerNotified(task); got != step.wake {
			t.Fatalf("%s: woke the task = %v, want %v", step.name, got, step.wake)
		}
	}
}
