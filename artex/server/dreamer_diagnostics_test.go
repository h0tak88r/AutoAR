package server

import (
	"bytes"
	"context"
	"errors"
	"log"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

func TestDreamerPassDiagnosticLogSafety(t *testing.T) {
	s, task, _ := startedDreamerFixture(t)
	id := mustTaskID(t, task.ID)
	const canary = "CANARY_PRIVATE_SOURCE_AND_PROVIDER_BODY"
	mustDreamerActivity(t, task, db.Activity{Kind: "tool_result", Worker: "worker#1", Summary: canary})
	ctx := context.Background()
	if err := s.m.pg.SetDreamerEnabled(ctx, id, true); err != nil {
		t.Fatal(err)
	}
	claim, err := s.m.pg.ClaimDreamerPass(ctx, id)
	if err != nil || claim == nil {
		t.Fatal(claim, err)
	}
	var buf bytes.Buffer
	oldWriter := log.Writer()
	log.SetOutput(&buf)
	defer log.SetOutput(oldWriter)
	s.runDreamerPass(ctx, task, *claim, dreamerFixtureProvider{complete: func(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
		return llm.Message{}, "", llm.Usage{InputTokens: 11, OutputTokens: 13}, errors.New("status 429 " + canary)
	}})
	log.SetOutput(oldWriter)
	logs := buf.String()
	var summaries []string
	for _, l := range strings.Split(logs, "\n") {
		if strings.Contains(l, "[dreamer] outcome=") {
			summaries = append(summaries, l)
		}
	}
	if len(summaries) != 1 {
		t.Fatalf("got %d Dreamer pass summaries, want exactly one", len(summaries))
	}
	fields := strings.Fields(summaries[0])
	for _, want := range []string{
		"outcome=reflection_failed",
		"failure=provider_rate_limit",
		"fallback=false",
		"proposals=0",
		"activities=1",
		"attempts=1",
		"attempt_detail=1:provider_rate_limit/none/in=11/out=13/bytes=0/think=false",
	} {
		if !slices.Contains(fields, want) {
			t.Errorf("summary missing %q: %s", want, summaries[0])
		}
	}
	for _, forbidden := range []string{canary, "status 429", "completion failed", "task=", "max_tokens="} {
		if strings.Contains(logs, forbidden) {
			t.Errorf("diagnostic log leaked %q: %s", forbidden, logs)
		}
	}
}

func TestDreamerPassDiagnosticSummaryTable(t *testing.T) {
	base := func() dreamerPassDiagnostic {
		return dreamerPassDiagnostic{started: time.Now(), activitySources: 2, factSources: 1, snapshotBytes: 1234}
	}
	attemptOK := agent.DreamerAttemptDiagnostic{Attempt: 1, StopReason: "end_turn", InputTokens: 10, OutputTokens: 5, AnswerBytes: 20}
	attemptBad := agent.DreamerAttemptDiagnostic{Attempt: 1, Category: "quote_mismatch", StopReason: "end_turn", InputTokens: 7, OutputTokens: 3, AnswerBytes: 42}
	check := func(t *testing.T, summary string, wants, forbids []string) {
		t.Helper()
		for _, want := range wants {
			if !strings.Contains(" "+summary+" ", " "+want+" ") {
				t.Errorf("summary missing %q: %s", want, summary)
			}
		}
		for _, forbid := range forbids {
			if strings.Contains(summary, forbid) {
				t.Errorf("summary leaked %q: %s", forbid, summary)
			}
		}
		if strings.Contains(summary, "task=") || strings.Contains(summary, "max_tokens=") {
			t.Errorf("summary contains forbidden identifiers/config: %s", summary)
		}
	}

	t.Run("duplicate input", func(t *testing.T) {
		d := base()
		d.proposals = 1
		d.attempts = []agent.DreamerAttemptDiagnostic{attemptOK}
		check(t, d.summary("", false), []string{"outcome=duplicate failure=none", "fallback=false", "attempts=1"}, nil)
	})
	t.Run("first attempt success", func(t *testing.T) {
		d := base()
		d.batchInserted = true
		d.proposals = 1
		d.attempts = []agent.DreamerAttemptDiagnostic{attemptOK}
		check(t, d.summary("", false), []string{
			"[dreamer] outcome=published failure=none", "fallback=false", "proposals=1", "attempts=1",
			"attempt_detail=1:ok/end_turn/in=10/out=5/bytes=20/think=false",
		}, nil)
	})
	t.Run("repair success", func(t *testing.T) {
		d := base()
		d.batchInserted = true
		d.proposals = 2
		d.attempts = []agent.DreamerAttemptDiagnostic{attemptBad, {Attempt: 2, StopReason: "stop", InputTokens: 11, OutputTokens: 6, AnswerBytes: 70}}
		check(t, d.summary("", false), []string{
			"outcome=published failure=none", "attempts=2",
			"attempt_detail=1:quote_mismatch/end_turn/in=7/out=3/bytes=42/think=false;2:ok/stop/in=11/out=6/bytes=70/think=false",
		}, nil)
	})
	t.Run("fallback success clears prior failure", func(t *testing.T) {
		d := base()
		d.batchInserted = true
		d.proposals = 1
		d.addAgentDiagnostics(agent.DreamerDiagnostics{
			Attempts:        []agent.DreamerAttemptDiagnostic{{Attempt: 1, Category: "provider_rejected", InputTokens: 2, OutputTokens: 1}},
			FailureCategory: "provider_rejected",
		})
		d.addAgentDiagnostics(agent.DreamerDiagnostics{Attempts: []agent.DreamerAttemptDiagnostic{attemptOK}})
		d.fallbackUsed = true
		check(t, d.summary("", false), []string{
			"outcome=published failure=none", "fallback=true", "attempts=2",
			"attempt_detail=1:provider_rejected/none/in=2/out=1/bytes=0/think=false;2:ok/end_turn/in=10/out=5/bytes=20/think=false",
		}, []string{"failure=provider_rejected"})
	})
	t.Run("zero attempts no sources", func(t *testing.T) {
		d := base()
		check(t, d.summary("", true), []string{
			"outcome=no_sources failure=none", "attempts=0", "attempt_detail=none",
		}, nil)
	})
	t.Run("cancellation", func(t *testing.T) {
		d := base()
		check(t, d.summary("canceled", false), []string{"outcome=canceled failure=canceled", "attempt_detail=none"}, nil)
	})
	t.Run("publication failures", func(t *testing.T) {
		for _, code := range []string{"storage_error", "commit_unknown", "model_unavailable", "source_error"} {
			d := base()
			check(t, d.summary(code, false), []string{"outcome=" + code + " failure=" + code}, nil)
		}
	})
	t.Run("malicious enum strings", func(t *testing.T) {
		d := base()
		d.failure = "CANARY-FAILURE"
		d.attempts = []agent.DreamerAttemptDiagnostic{{Attempt: 1, Category: "CANARY-CATEGORY", StopReason: "CANARY-STOP\n", InputTokens: -1, OutputTokens: -2, AnswerBytes: -3}}
		check(t, d.summary("published", false), []string{
			"outcome=published failure=unknown", "attempt_detail=1:other/other/in=-1/out=-2/bytes=-3/think=false",
		}, []string{"CANARY", "\n"})
	})
	t.Run("unknown outcome", func(t *testing.T) {
		d := base()
		check(t, d.summary("CANARY-OUTCOME", false), []string{"outcome=other failure=other"}, []string{"CANARY"})
	})
}
