package agent

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/norma/llm"
)

// scriptedDreamer answers with the given texts in turn and keeps the requests.
func scriptedDreamer(t *testing.T, requests *[]llm.CompletionRequest, answers ...string) Dreamer {
	return Dreamer{Enabled: true, Provider: dreamerProvider{complete: func(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
		if len(*requests) == len(answers) {
			t.Fatalf("more than %d completions", len(answers))
		}
		if deadline, ok := ctx.Deadline(); !ok || time.Until(deadline) > 2*time.Minute {
			t.Fatal("every completion must be under the one deadline")
		}
		*requests = append(*requests, req)
		return dreamerMessage(answers[len(*requests)-1]), "end_turn", llm.Usage{InputTokens: 10, OutputTokens: 5, CacheReadTokens: 3, CacheWriteTokens: 2}, nil
	}}}
}

func TestDreamerRepairsARefusedAnswerWithTheExactError(t *testing.T) {
	t.Parallel()
	broken := strings.Replace(dreamerValidResponse, "Later report contains all records", "Later report has every record", 1)
	var requests []llm.CompletionRequest
	got, usage, err := scriptedDreamer(t, &requests, broken, dreamerValidResponse).Reflect(context.Background(), dreamerSnapshot())
	if err != nil || got == nil || len(got.Proposals) != 3 || got.Status != "candidate" || got.Origin != "dreamer" {
		t.Fatalf("result=%+v error=%v", got, err)
	}
	if usage != (llm.Usage{InputTokens: 20, OutputTokens: 10, CacheReadTokens: 6, CacheWriteTokens: 4}) {
		t.Fatalf("usage is not the sum of both completions: %+v", usage)
	}
	if len(requests) != 2 || len(requests[0].Messages) != 1 || len(requests[1].Messages) != 3 {
		t.Fatalf("unexpected conversation: %d requests", len(requests))
	}
	second := requests[1]
	if second.MaxTokens != 4096 || len(second.Tools) != 0 || !slices.Equal(second.System, requests[0].System) || second.Messages[0].Text() != requests[0].Messages[0].Text() {
		t.Fatalf("the repair changed the request: %+v", second)
	}
	if second.Messages[1].Role != llm.RoleAssistant || second.Messages[1].Text() != broken {
		t.Fatalf("the refused answer is not in the conversation: %+v", second.Messages[1])
	}
	if repair := second.Messages[2]; repair.Role != llm.RoleUser || !strings.Contains(repair.Text(), "proposal 2, citation 1: the quote is not an exact excerpt of fact 12") {
		t.Fatalf("the repair does not carry the error: %s", repair.Text())
	}
}

func TestDreamerRepairKeepsConfiguredMaxTokens(t *testing.T) {
	t.Parallel()
	broken := strings.Replace(dreamerValidResponse, "Later report contains all records", "Later report has every record", 1)
	var requests []llm.CompletionRequest
	d := Dreamer{Enabled: true, MaxTokens: 8192, Provider: dreamerProvider{complete: func(_ context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
		requests = append(requests, req)
		if len(requests) == 1 {
			return dreamerMessage(broken), "end_turn", llm.Usage{InputTokens: 10, OutputTokens: 5}, nil
		}
		return dreamerMessage(dreamerValidResponse), "end_turn", llm.Usage{InputTokens: 10, OutputTokens: 5}, nil
	}}}
	if got, _, err := d.Reflect(context.Background(), dreamerSnapshot()); err != nil || got == nil {
		t.Fatalf("result=%+v error=%v", got, err)
	}
	if len(requests) != 2 || requests[0].MaxTokens != 8192 || requests[1].MaxTokens != 8192 {
		t.Fatalf("repair changed configured MaxTokens: %+v", requests)
	}
}

func TestDreamerDoesNotRepairOversizedAnswer(t *testing.T) {
	t.Parallel()
	var requests []llm.CompletionRequest
	oversized := strings.Repeat("x", 32*1024+1)
	got, usage, err := scriptedDreamer(t, &requests, oversized).Reflect(context.Background(), dreamerSnapshot())
	if got != nil || err == nil || !strings.Contains(err.Error(), "oversized") {
		t.Fatalf("result=%+v error=%v", got, err)
	}
	if len(requests) != 1 || usage.OutputTokens != 5 {
		t.Fatalf("oversized answer was repaired: requests=%d usage=%+v", len(requests), usage)
	}
}

func TestDreamerRepairIsBoundedAndReturnsTheLastError(t *testing.T) {
	t.Parallel()
	quote := strings.Replace(dreamerValidResponse, "3 records were omitted", "no records were omitted", 1)
	id := strings.Replace(dreamerValidResponse, `"id":11`, `"id":999`, 1)
	var requests []llm.CompletionRequest
	got, usage, err := scriptedDreamer(t, &requests, "{", id, quote).Reflect(context.Background(), dreamerSnapshot())
	if got != nil || err == nil || !strings.Contains(err.Error(), "proposal 1, citation 1: the quote is not an exact excerpt of activity 11") {
		t.Fatalf("result=%+v error=%v", got, err)
	}
	if len(requests) != 3 || usage.OutputTokens != 15 {
		t.Fatalf("%d completions, usage %+v", len(requests), usage)
	}
	if last := requests[2].Messages; len(last) != 5 || !strings.Contains(last[2].Text(), "invalid response schema: unexpected EOF") ||
		!strings.Contains(last[4].Text(), `proposal 1, citation 1: no supplied source has kind "activity" and id 999`) {
		t.Fatalf("the third request does not carry both errors: %+v", last)
	}
}

func TestDreamerRepairOfAnEmptyAnswerSendsNoEmptyMessage(t *testing.T) {
	t.Parallel()
	var requests []llm.CompletionRequest
	got, _, err := scriptedDreamer(t, &requests, " \n", `{"proposals":[]}`).Reflect(context.Background(), dreamerSnapshot())
	if err != nil || got == nil {
		t.Fatalf("result=%+v error=%v", got, err)
	}
	if text := requests[1].Messages[1].Text(); text != "(empty answer)" {
		t.Fatalf("assistant turn %q", text)
	}
}

func TestDreamerRepairOfBrokenUTF8SendsValidText(t *testing.T) {
	t.Parallel()
	var requests []llm.CompletionRequest
	if _, _, err := scriptedDreamer(t, &requests, "a\xffb", `{"proposals":[]}`).Reflect(context.Background(), dreamerSnapshot()); err != nil {
		t.Fatal(err)
	}
	if text := requests[1].Messages[1].Text(); text != "ab" {
		t.Fatalf("assistant turn %q", text)
	}
}

func TestDreamerDoesNotRepairProviderErrorsToolCallsOrCutAnswers(t *testing.T) {
	t.Parallel()
	failure := errors.New("fixture failure")
	for name, second := range map[string]func() (llm.Message, string, llm.Usage, error){
		"provider error": func() (llm.Message, string, llm.Usage, error) {
			return llm.Message{}, "", llm.Usage{OutputTokens: 1}, failure
		},
		"tool call": func() (llm.Message, string, llm.Usage, error) {
			msg := dreamerMessage(`{"proposals":[]}`)
			msg.Content = append(msg.Content, llm.ContentBlock{Type: llm.BlockToolUse, ID: "x", Name: "Bash"})
			return msg, "end_turn", llm.Usage{OutputTokens: 1}, nil
		},
		"cut answer": func() (llm.Message, string, llm.Usage, error) {
			return dreamerMessage(`{"proposals":[]}`), "max_tokens", llm.Usage{OutputTokens: 1}, nil
		},
	} {
		t.Run(name, func(t *testing.T) {
			calls := 0
			d := Dreamer{Enabled: true, Provider: dreamerProvider{complete: func(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
				if calls++; calls == 1 {
					return dreamerMessage("{"), "end_turn", llm.Usage{OutputTokens: 4}, nil
				}
				return second()
			}}}
			got, usage, err := d.Reflect(context.Background(), dreamerSnapshot())
			if got != nil || err == nil || calls != 2 || usage.OutputTokens != 5 || (name == "provider error") != errors.Is(err, failure) {
				t.Fatalf("result=%+v usage=%+v calls=%d error=%v", got, usage, calls, err)
			}
		})
	}
}

func TestDreamerRepairStopsWhenTheTaskIsCanceled(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	calls := 0
	d := Dreamer{Enabled: true, Provider: dreamerProvider{complete: func(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
		if calls++; calls == 2 {
			cancel()
		}
		return dreamerMessage("{"), "end_turn", llm.Usage{OutputTokens: 4}, nil
	}}}
	got, usage, err := d.Reflect(ctx, dreamerSnapshot())
	if got != nil || !errors.Is(err, context.Canceled) || calls != 2 || usage.OutputTokens != 8 {
		t.Fatalf("result=%+v usage=%+v calls=%d error=%v", got, usage, calls, err)
	}
}

func TestDreamerErrorsNameTheItem(t *testing.T) {
	t.Parallel()
	index := map[dreamerSourceKey]string{{"fact", 1}: "alpha beta", {"fact", 2}: "gamma", {"activity", 3}: "delta"}
	cite := `"evidence":[{"kind":"fact","id":1,"quote":"alpha"}]`
	for name, tc := range map[string]struct{ item, want string }{
		"no text":           {`{"kind":"advice","text":" ",` + cite + `}`, "proposal 2: expected text of 1 to 1024 bytes and 1 to 4 citations"},
		"blank quote":       {`{"kind":"advice","text":"x","evidence":[{"kind":"fact","id":1,"quote":"alpha"},{"kind":"fact","id":1,"quote":""}]}`, "proposal 2, citation 2: the quote must be 1 to 512 bytes of text"},
		"relation fields":   {`{"kind":"advice","text":"x","relation":"supports",` + cite + `}`, "proposal 2: only a relation may have relation, from_fact_id or to_fact_id"},
		"no activity":       {`{"kind":"candidate_fact","text":"x",` + cite + `}`, "proposal 2: a candidate_fact must cite an activity"},
		"one fact":          {`{"kind":"relation","text":"x","relation":"supports","from_fact_id":1,"to_fact_id":2,` + cite + `}`, "proposal 2: a relation must cite both of its two distinct facts"},
		"unknown relation":  {`{"kind":"relation","text":"x","relation":"beats","from_fact_id":1,"to_fact_id":2,"evidence":[{"kind":"fact","id":1,"quote":"alpha"},{"kind":"fact","id":2,"quote":"gamma"}]}`, "proposal 2: relation must be supports, contradicts, duplicates or supersedes"},
		"unknown kind":      {`{"kind":"order","text":"x",` + cite + `}`, "proposal 2: kind must be candidate_fact, relation or advice"},
		"long unknown kind": {`{"kind":"advice","text":"x","evidence":[{"kind":"` + strings.Repeat("k", 90) + `","id":1,"quote":"alpha"}]}`, `no supplied source has kind "` + strings.Repeat("k", 40) + `" and id 1`},
		"unknown field":     {`{"kind":"advice","text":"x","run":1,` + cite + `}`, `invalid response schema: json: unknown field "run"`},
	} {
		_, err := parseDreamerReview(`{"proposals":[{"kind":"candidate_fact","text":"ok","evidence":[{"kind":"activity","id":3,"quote":"delta"}]},`+tc.item+`]}`, index)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want %q", name, err, tc.want)
		}
	}
	if _, err := parseDreamerReview(`{"`+strings.Repeat("f", 900)+`":1}`, index); err == nil || len(err.Error()) > 260 {
		t.Errorf("the schema error is not bounded: %d bytes", len(err.Error()))
	}
}
