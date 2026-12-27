package agent

import (
	"context"
	"errors"
	"fmt"
	"iter"
	"log/slog"
	"regexp"
	"strings"
	"sync/atomic"

	"github.com/Autumn-27/norma/compaction"
	"github.com/Autumn-27/norma/llm"
)

// Norma puts a summary in the place of a long conversation, whatever came back: also one that
// ends in the middle, and an empty one. Then the agent has forgotten what it did.
//
// wholeSummaries makes an error of such a reply. Norma asks once more, now with more room for
// the answer, and when that fails too it leaves the conversation as it is. After three such
// failures it stops asking in this run. The run goes on with all it knows, and ends with its
// checkpoint when the model takes no more.

// The system text of Norma's summary requests (compaction/summarizer.go). A test asks through
// Norma itself, so it fails when a new version words it differently.
const summaryRequestText = "You are a helpful AI assistant tasked with summarizing conversations."

const (
	summaryRoomLimit = 64000 // output tokens, unless Norma asks for more itself
	summaryRoomTimes = 4     // of what Norma asks for: 20,000 tokens at most
)

var (
	summaryAnalysis = regexp.MustCompile(`(?s)<analysis>.*?</analysis>`)
	summaryTags     = strings.NewReplacer("<summary>", "", "</summary>", "")
)

type wholeSummaries struct {
	inner llm.Provider
	times atomic.Int64 // how many times the room Norma asks for; 0 is once
}

func newWholeSummaries(p llm.Provider) llm.Provider {
	if p == nil {
		return nil
	}
	return &wholeSummaries{inner: p}
}

func isSummaryRequest(req llm.CompletionRequest) bool {
	return len(req.Tools) == 0 && len(req.System) == 1 && req.System[0] == summaryRequestText
}

// widen gives the request the room that an earlier summary of this session lacked.
func (p *wholeSummaries) widen(req *llm.CompletionRequest) (wider bool) {
	n := req.MaxTokens * int(max(p.times.Load(), 1))
	if n = min(n, max(summaryRoomLimit, req.MaxTokens)); n > req.MaxTokens {
		req.MaxTokens = n
		return true
	}
	return false
}

// check returns the error of a reply that cannot stand for the conversation.
func (p *wholeSummaries) check(text, stop string) error {
	var err error
	switch {
	case stop == "max_tokens" || stop == "length":
		p.times.Store(min(max(p.times.Load(), 1)*2, summaryRoomTimes))
		err = errors.New("it was cut off at the output limit")
	case IsRefusalStop(stop):
		err = errors.New("the model refused")
	case strings.TrimSpace(summaryTags.Replace(summaryAnalysis.ReplaceAllString(text, ""))) == "":
		err = errors.New("it is empty")
	default:
		return nil
	}
	err = fmt.Errorf("the summary of the conversation was not used: %w", err)
	slog.Warn("[agent] "+err.Error(), "characters", len(text))
	return err
}

// failed is what Norma hears of a request that failed. When only the wider one did not fit, it
// must not cut the start of the conversation off: the next request asks for the usual room.
func (p *wholeSummaries) failed(err error, wider bool) error {
	if !wider {
		return err
	}
	p.times.Store(1)
	if compaction.IsOverflow(err) {
		return errors.New("the model does not take a summary request with more room for the answer")
	}
	return err
}

func (p *wholeSummaries) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	if !isSummaryRequest(req) {
		return p.inner.Stream(ctx, req)
	}
	return func(yield func(llm.StreamEvent, error) bool) {
		wider := p.widen(&req)
		var text strings.Builder
		stop := ""
		for ev, err := range p.inner.Stream(ctx, req) {
			if err != nil {
				yield(ev, p.failed(err, wider))
				return
			}
			if ev.Type == llm.SETextDelta {
				text.WriteString(ev.Text)
			}
			if ev.StopReason != "" {
				stop = ev.StopReason
			}
			if !yield(ev, nil) {
				return
			}
		}
		err := ctx.Err() // a paused run can end the reply without an error
		if err == nil || stop != "" {
			err = p.check(text.String(), stop)
		}
		if err != nil {
			yield(llm.StreamEvent{}, err)
		}
	}
}

func (p *wholeSummaries) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	if !isSummaryRequest(req) {
		return p.inner.Complete(ctx, req)
	}
	wider := p.widen(&req)
	msg, stop, usage, err := p.inner.Complete(ctx, req)
	if err != nil {
		return msg, stop, usage, p.failed(err, wider)
	}
	return msg, stop, usage, p.check(msg.Text(), stop)
}
