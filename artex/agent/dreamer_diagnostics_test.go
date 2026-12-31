package agent

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/norma/llm"
)

func TestDreamerDiagnosticsRepairAttempts(t *testing.T) {
	t.Parallel()
	broken := strings.Replace(dreamerValidResponse, "Later report contains all records", "Later report has every record", 1)
	calls := 0
	d := Dreamer{Enabled: true, Provider: dreamerProvider{complete: func(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
		calls++
		if calls == 1 {
			msg := llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{
				{Type: llm.BlockThinking, Thinking: "hidden reasoning"},
				llm.TextBlock(broken),
			}}
			return msg, "end_turn", llm.Usage{InputTokens: 10, OutputTokens: 5}, nil
		}
		return dreamerMessage(dreamerValidResponse), "end_turn", llm.Usage{InputTokens: 20, OutputTokens: 7}, nil
	}}}
	result, usage, diag, err := d.ReflectWithDiagnostics(context.Background(), dreamerSnapshot())
	if err != nil || result == nil || len(result.Proposals) != 3 {
		t.Fatalf("result=%+v err=%v", result, err)
	}
	if usage.InputTokens != 30 || usage.OutputTokens != 12 {
		t.Fatalf("usage=%+v", usage)
	}
	if diag.ActivitySources != 1 || diag.FactSources != 2 || diag.SnapshotBytes == 0 || diag.MaxTokens != 4096 || diag.FailureCategory != "" {
		t.Fatalf("diagnostics=%+v", diag)
	}
	if len(diag.Attempts) != 2 {
		t.Fatalf("attempts=%+v", diag.Attempts)
	}
	first, second := diag.Attempts[0], diag.Attempts[1]
	if first.Attempt != 1 || first.Category != dreamerCategoryQuoteMismatch || first.StopReason != "end_turn" ||
		first.InputTokens != 10 || first.OutputTokens != 5 || first.AnswerBytes != len(broken) || !first.HasThinking {
		t.Fatalf("first attempt=%+v", first)
	}
	if second.Attempt != 2 || second.Category != "" || second.StopReason != "end_turn" ||
		second.InputTokens != 20 || second.OutputTokens != 7 || second.HasThinking {
		t.Fatalf("second attempt=%+v", second)
	}
}

func TestDreamerDiagnosticsValidationCategories(t *testing.T) {
	t.Parallel()
	cite := `"evidence":[{"kind":"activity","id":3,"quote":"delta"}]`
	factCite := `"evidence":[{"kind":"fact","id":1,"quote":"alpha"}]`
	valid := `{"proposals":[{"kind":"candidate_fact","text":"ok",` + cite + `}]}`
	threeAdvice := `{"proposals":[` + strings.Repeat(`{"kind":"advice","text":"x",`+cite+`},`, 2) + `{"kind":"advice","text":"y",` + cite + `}]}`
	tests := []struct {
		name string
		body string
		want string
	}{
		{"invalid json", "{", dreamerCategoryInvalidJSON},
		{"invalid schema", `{"proposals":[],"extra":1}`, dreamerCategoryInvalidSchema},
		{"missing proposals", `{"other":[]}`, dreamerCategoryInvalidSchema},
		{"too many proposals", `{"proposals":[` + strings.Repeat(`{"kind":"candidate_fact","text":"x",`+cite+`},`, 6) + `{"kind":"candidate_fact","text":"y",` + cite + `}]}`, dreamerCategoryInvalidSchema},
		{"text too long", `{"proposals":[{"kind":"candidate_fact","text":"` + strings.Repeat("x", 1025) + `",` + cite + `}]}`, dreamerCategorySizeLimit},
		{"invalid utf8", "{\"proposals\":[{\"kind\":\"candidate_fact\",\"text\":\"\xff\"," + cite + "}]}", dreamerCategoryInvalidEncoding},
		{"no citations", `{"proposals":[{"kind":"candidate_fact","text":"x","evidence":[]}]}`, dreamerCategoryCitationInvalid},
		{"unknown citation", `{"proposals":[{"kind":"candidate_fact","text":"x","evidence":[{"kind":"fact","id":99,"quote":"alpha"}]}]}`, dreamerCategoryCitationInvalid},
		{"empty quote", `{"proposals":[{"kind":"candidate_fact","text":"x","evidence":[{"kind":"fact","id":1,"quote":""}]}]}`, dreamerCategoryCitationInvalid},
		{"quote too long", `{"proposals":[{"kind":"candidate_fact","text":"x","evidence":[{"kind":"fact","id":1,"quote":"` + strings.Repeat("a", 513) + `"}]}]}`, dreamerCategorySizeLimit},
		{"quote mismatch", strings.Replace(valid, "delta", "gamma", 1), dreamerCategoryQuoteMismatch},
		{"relation fields on fact", `{"proposals":[{"kind":"candidate_fact","text":"x","relation":"supports",` + cite + `}]}`, dreamerCategoryInvalidSchema},
		{"candidate without activity", `{"proposals":[{"kind":"candidate_fact","text":"x",` + factCite + `}]}`, dreamerCategoryCitationInvalid},
		{"advice without activity", `{"proposals":[{"kind":"advice","text":"x",` + factCite + `}]}`, dreamerCategoryCitationInvalid},
		{"too much advice", threeAdvice, dreamerCategoryAdviceLimit},
		{"bad relation", `{"proposals":[{"kind":"relation","text":"x","relation":"supports","from_fact_id":1,"to_fact_id":2,"evidence":[{"kind":"fact","id":1,"quote":"alpha"}]}]}`, dreamerCategoryRelationInvalid},
		{"unknown kind", `{"proposals":[{"kind":"other","text":"x",` + cite + `}]}`, dreamerCategoryInvalidSchema},
	}
	snapshot := DreamerSnapshot{TaskID: 7, Status: "running", Sources: []DreamerSource{
		{TaskID: 7, Kind: "fact", ID: 1, Origin: "worker", Text: "alpha"},
		{TaskID: 7, Kind: "fact", ID: 2, Origin: "worker", Text: "beta"},
		{TaskID: 7, Kind: "activity", ID: 3, Origin: "worker", Text: "delta"},
	}}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			d := Dreamer{Enabled: true, MaxAttempts: 1, Provider: dreamerProvider{complete: func(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
				return dreamerMessage(tc.body), "end_turn", llm.Usage{OutputTokens: 3}, nil
			}}}
			result, _, diag, err := d.ReflectWithDiagnostics(context.Background(), snapshot)
			if err == nil || result != nil {
				t.Fatalf("result=%+v err=%v", result, err)
			}
			if diag.FailureCategory != tc.want || len(diag.Attempts) != 1 || diag.Attempts[0].Category != tc.want {
				t.Fatalf("want category %q, diagnostics=%+v", tc.want, diag)
			}
			if diag.Attempts[0].StopReason != "end_turn" || diag.Attempts[0].AnswerBytes != len(tc.body) {
				t.Fatalf("attempt diagnostics=%+v", diag.Attempts[0])
			}
		})
	}
	// An oversized answer is rejected as a size limit without repairing.
	d := Dreamer{Enabled: true, MaxAttempts: 3, Provider: dreamerProvider{complete: func(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
		return dreamerMessage(strings.Repeat("x", 32*1024+1)), "end_turn", llm.Usage{}, nil
	}}}
	_, _, diag, err := d.ReflectWithDiagnostics(context.Background(), snapshot)
	if err == nil || diag.FailureCategory != dreamerCategorySizeLimit || len(diag.Attempts) != 1 || diag.Attempts[0].AnswerBytes != 32*1024+1 {
		t.Fatalf("oversized diagnostics=%+v err=%v", diag, err)
	}
}

type dreamerTimeoutError struct{}

func (dreamerTimeoutError) Error() string { return "fixture timeout" }
func (dreamerTimeoutError) Timeout() bool { return true }

func TestDreamerDiagnosticsCompletionCategories(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name      string
		msg       llm.Message
		stop      string
		err       error
		want      string
		wantStop  string
		wantThink bool
		wantCalls int
	}{
		{"provider timeout", llm.Message{}, "", dreamerTimeoutError{}, dreamerCategoryProviderTimeout, "none", false, 1},
		{"header timeout sentinel", llm.Message{}, "", &llmTimeoutError{sentinel: ErrLLMResponseHeaderTimeout, timeout: time.Second}, dreamerCategoryProviderTimeout, "none", false, 1},
		{"stream idle timeout sentinel", llm.Message{}, "", &llmTimeoutError{sentinel: ErrLLMStreamIdleTimeout, timeout: time.Second}, dreamerCategoryProviderTimeout, "none", false, 1},
		{"status beats prose timeout", llm.Message{}, "", errors.New("status 400: unsupported timeout field"), dreamerCategoryProviderRejected, "none", false, 1},
		{"status 5xx beats prose timeout", llm.Message{}, "", errors.New("status 503: timeout"), dreamerCategoryProviderTransport, "none", false, 1},
		{"provider rate limit", llm.Message{}, "", errors.New("status 429: too many requests"), dreamerCategoryProviderRateLimit, "none", false, 1},
		{"provider rejected", llm.Message{}, "", errors.New("status 400: unknown field"), dreamerCategoryProviderRejected, "none", false, 1},
		{"provider transport", llm.Message{}, "", errors.New("connection reset by peer"), dreamerCategoryProviderTransport, "none", false, 1},
		{"provider other", llm.Message{}, "", errors.New("fixture failure"), dreamerCategoryProviderError, "none", false, 1},
		{"max tokens", dreamerMessage(`{"proposals":[]}`), "max_tokens", nil, dreamerCategoryOutputTruncated, "max_tokens", false, 1},
		{"length", dreamerMessage(`{"proposals":[]}`), "length", nil, dreamerCategoryOutputTruncated, "max_tokens", false, 1},
		{"unexpected stop", dreamerMessage(`{"proposals":[]}`), "weird", nil, dreamerCategoryUnexpectedStop, "other", false, 1},
		{"tool call", llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock(`{"proposals":[]}`), {Type: llm.BlockToolUse, ID: "1", Name: "Bash"}}}, "end_turn", nil, dreamerCategoryToolCall, "end_turn", false, 1},
		{"tool_use stop", dreamerMessage(`{"proposals":[]}`), "tool_use", nil, dreamerCategoryToolCall, "tool_use", false, 1},
		{"thinking success", llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{Type: llm.BlockThinking, Thinking: "hidden"}, llm.TextBlock(`{"proposals":[]}`)}}, "end_turn", nil, "", "end_turn", true, 1},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			d := Dreamer{Enabled: true, Provider: dreamerProvider{complete: func(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
				calls++
				return tc.msg, tc.stop, llm.Usage{InputTokens: 4, OutputTokens: 2}, tc.err
			}}}
			_, _, diag, err := d.ReflectWithDiagnostics(context.Background(), dreamerSnapshot())
			if tc.want == "" {
				if err != nil || calls != tc.wantCalls {
					t.Fatalf("success err=%v calls=%d", err, calls)
				}
			} else if err == nil || calls != tc.wantCalls {
				t.Fatalf("failure err=%v calls=%d", err, calls)
			}
			if diag.FailureCategory != tc.want || len(diag.Attempts) != 1 {
				t.Fatalf("diagnostics=%+v want=%q", diag, tc.want)
			}
			a := diag.Attempts[0]
			if a.Category != tc.want || a.StopReason != tc.wantStop || a.InputTokens != 4 || a.OutputTokens != 2 || a.HasThinking != tc.wantThink {
				t.Fatalf("attempt=%+v", a)
			}
		})
	}
}

func TestDreamerDiagnosticsContextCategories(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	d := Dreamer{Enabled: true, Provider: dreamerProvider{complete: func(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
		t.Fatal("canceled snapshot must not call provider")
		return llm.Message{}, "", llm.Usage{}, nil
	}}}
	_, _, diag, err := d.ReflectWithDiagnostics(ctx, dreamerSnapshot())
	if !errors.Is(err, context.Canceled) || diag.FailureCategory != dreamerCategoryCanceled || len(diag.Attempts) != 0 {
		t.Fatalf("diagnostics=%+v err=%v", diag, err)
	}

	deadlineCtx, cancelDeadline := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancelDeadline()
	_, _, diag, err = d.ReflectWithDiagnostics(deadlineCtx, dreamerSnapshot())
	if !errors.Is(err, context.DeadlineExceeded) || diag.FailureCategory != dreamerCategoryDeadline || len(diag.Attempts) != 0 {
		t.Fatalf("deadline diagnostics=%+v err=%v", diag, err)
	}

	// Cancellation observed after a provider returns is recorded on that attempt.
	ctx, cancel = context.WithCancel(context.Background())
	d = Dreamer{Enabled: true, Provider: dreamerProvider{complete: func(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
		cancel()
		return dreamerMessage(`{"proposals":[]}`), "end_turn", llm.Usage{OutputTokens: 2}, nil
	}}}
	_, _, diag, err = d.ReflectWithDiagnostics(ctx, dreamerSnapshot())
	if !errors.Is(err, context.Canceled) || diag.FailureCategory != dreamerCategoryCanceled || len(diag.Attempts) != 1 || diag.Attempts[0].Category != dreamerCategoryCanceled {
		t.Fatalf("post-provider cancel diagnostics=%+v err=%v", diag, err)
	}
}

func TestDreamerDiagnosticsSourceValidation(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	d := Dreamer{Enabled: true, Provider: dreamerProvider{complete: func(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
		return dreamerMessage(`{"proposals":[]}`), "end_turn", llm.Usage{}, nil
	}}}
	_, _, diag, err := d.ReflectWithDiagnostics(ctx, DreamerSnapshot{TaskID: 0, Status: "running", Sources: []DreamerSource{{Kind: "activity", ID: 1, Text: "x"}}})
	if err == nil || diag.FailureCategory != dreamerCategoryInvalidSource || len(diag.Attempts) != 0 {
		t.Fatalf("invalid source diagnostics=%+v err=%v", diag, err)
	}
	// Each source fits the per-source limit; seven sources exceed the 24 KiB window.
	large := strings.Repeat("x", 4000)
	sources := make([]DreamerSource, 0, 7)
	for i := int64(1); i <= 7; i++ {
		sources = append(sources, DreamerSource{TaskID: 7, Kind: "activity", ID: i, Origin: "worker", Text: large})
	}
	_, _, diag, err = d.ReflectWithDiagnostics(ctx, DreamerSnapshot{TaskID: 7, Status: "running", Sources: sources})
	if err == nil || diag.FailureCategory != dreamerCategorySizeLimit || len(diag.Attempts) != 0 {
		t.Fatalf("size limit diagnostics=%+v err=%v", diag, err)
	}
}

func TestDreamerDiagnosticsMultipleTextBlocks(t *testing.T) {
	t.Parallel()
	msg := llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{
		llm.TextBlock(`{"proposals":`),
		llm.TextBlock(`[]}`),
	}}
	d := Dreamer{Enabled: true, Provider: dreamerProvider{complete: func(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
		return msg, "end_turn", llm.Usage{OutputTokens: 4}, nil
	}}}
	result, _, diag, err := d.ReflectWithDiagnostics(context.Background(), dreamerSnapshot())
	if err != nil || result == nil || len(result.Proposals) != 0 || len(diag.Attempts) != 1 || diag.Attempts[0].AnswerBytes != len(`{"proposals":[]}`) {
		t.Fatalf("result=%+v diagnostics=%+v err=%v", result, diag, err)
	}
}
