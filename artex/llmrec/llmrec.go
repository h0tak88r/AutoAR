// Package llmrec implements a recording decorator for llm.Provider. It intercepts
// every Stream call, captures the full request and accumulated response, and
// persists them to PostgreSQL for later inspection.
package llmrec

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"io"
	"iter"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/transcript"
)

// errStreamAbandoned marks a stream whose consumer stopped reading before
// message_stop while its context was still live. The call did not complete,
// so it is metered as an error rather than inferred from ctx.Err().
var errStreamAbandoned = errors.New("llmrec: consumer stopped reading before message_stop")

type taskIDContextKey struct{}
type workerContextKey struct{}

// WithTaskID attaches the owning task registry id to an LLM call. Session ids
// are based on exploration ids, which are not interchangeable with task ids.
func WithTaskID(ctx context.Context, taskID string) context.Context {
	taskID = strings.TrimSpace(taskID)
	if taskID == "" {
		return ctx
	}
	return context.WithValue(ctx, taskIDContextKey{}, taskID)
}

// TaskIDFrom returns the explicit task registry id attached by the task runtime.
func TaskIDFrom(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	taskID, _ := ctx.Value(taskIDContextKey{}).(string)
	return strings.TrimSpace(taskID)
}

// WithWorker overrides the agent-lane ("worker") label for an LLM call. The lane
// is normally parsed from the transcript session id (exp<N>-<role>); calls made
// outside the engine's worker/planner sessions — e.g. the intercept fallback judge
// — carry no such session, so they attach their lane explicitly here. This lets the
// usage ledger single out that spend (worker='judge') for the config page.
func WithWorker(ctx context.Context, worker string) context.Context {
	worker = strings.TrimSpace(worker)
	if worker == "" {
		return ctx
	}
	return context.WithValue(ctx, workerContextKey{}, worker)
}

// workerFrom returns the explicit lane override, or "" when none is set.
func workerFrom(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	worker, _ := ctx.Value(workerContextKey{}).(string)
	return strings.TrimSpace(worker)
}

type usageSinkContextKey struct{}
type profileUsageSinkContextKey struct{}

// WithUsageSink attaches a callback that receives the usage of every metered
// call made under ctx — the same value, at the same point, as the llm_usage row.
// The task runtime uses it to meter run budgets.
func WithUsageSink(ctx context.Context, sink func(llm.Usage)) context.Context {
	return context.WithValue(ctx, usageSinkContextKey{}, sink)
}

// WithProfileUsageSink attaches a callback that receives the LLM profile name
// and usage of every metered call made under ctx, at the same point as the
// llm_usage row.
func WithProfileUsageSink(ctx context.Context, sink func(profileName string, usage llm.Usage)) context.Context {
	return context.WithValue(ctx, profileUsageSinkContextKey{}, sink)
}

type stopSinkContextKey struct{}

// WithStopSink attaches a callback that receives the stop reason of every call
// made under ctx that completes normally, once per call, after the provider's
// last event ("" when the provider reported none). The harness keeps the stop
// reason only long enough to decide whether a turn used tools, so a host that
// must tell a provider refusal (Anthropic stop_reason "refusal", or
// finish_reason "content_filter" on OpenAI-compatible endpoints) from an
// ordinary end of turn observes it here.
func WithStopSink(ctx context.Context, sink func(stopReason string)) context.Context {
	return context.WithValue(ctx, stopSinkContextKey{}, sink)
}

// reportStop hands stopReason to the ctx stop sink, if one is attached.
func reportStop(ctx context.Context, stopReason string) {
	if sink, _ := ctx.Value(stopSinkContextKey{}).(func(string)); sink != nil {
		sink(stopReason)
	}
}

// Recorder wraps an llm.Provider and records every completion call.
type Recorder struct {
	inner llm.Provider
	pg    *db.DB
	model string // model name (from config, not in CompletionRequest)
	prof  string // LLM profile name (from llm_profiles)
	// thinkingType / reasoningEffort are the config-level thinking params (thinking
	// toggle / thinking effort). norma's buildBody() injects them from the provider
	// config into the actual HTTP body; they never appear on CompletionRequest, so
	// the Recorder carries its own copy here and writes it into the recording.
	thinkingType    string
	reasoningEffort string
	enabled         func() bool // reports whether recording is currently on; nil = always record
	format          llm.Format  // provider wire format, for gen_ai.provider.name; see WithFormat
	// contextWindowK is the profile's configured context window in K tokens
	// (0 = unset) for the first-turn prompt-budget warning; see
	// WithContextWindowK and prompt_budget.go.
	contextWindowK int
	// budget is the prompt-budget warn-once record; see PromptBudgetDedup.
	// budgetOnce lazily gives a Recorder built without one its own record.
	budget     *PromptBudgetDedup
	budgetOnce sync.Once
}

// Wrap returns a Provider that records calls to pg when enabled() reports true.
// profName is the LLM profile name (e.g. "default"); may be empty. thinkingType /
// reasoningEffort are the config-level thinking params actually sent to the API
// (empty = not sent). A nil enabled predicate records unconditionally.
func Wrap(inner llm.Provider, pg *db.DB, model, profName, thinkingType, reasoningEffort string, enabled func() bool) *Recorder {
	return &Recorder{
		inner: inner, pg: pg, model: model, prof: profName,
		thinkingType: thinkingType, reasoningEffort: reasoningEffort, enabled: enabled,
	}
}

// parseSession extracts task id and worker role from session strings like
// "exp1-worker-i3" → ("1", "worker") or "exp2-planner" → ("2", "planner").
func parseSession(s string) (taskID, worker string) {
	// format: exp<N>-<role>[-suffix]
	if !strings.HasPrefix(s, "exp") {
		return "", ""
	}
	rest := s[3:] // after "exp"
	// split task number
	i := strings.IndexByte(rest, '-')
	if i < 0 {
		return rest, ""
	}
	taskID = rest[:i]
	rest = rest[i+1:]
	// worker role is up to the next '-' (e.g. "worker" from "worker-i3")
	if j := strings.IndexByte(rest, '-'); j >= 0 {
		worker = rest[:j]
	} else {
		worker = rest
	}
	return taskID, worker
}

// Stream implements llm.Provider. It delegates to the inner provider, accumulates
// the streamed events to reconstruct the response, and records the full exchange.
//
// The session identifier (e.g. "exp1-worker-i3") is carried on ctx by the norma
// harness via transcript.WithSessionID; reading it per-call is race-free even when
// planner and multiple workers share one Recorder instance.
func (r *Recorder) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	ctx, c := r.startCall(ctx, req)

	return func(yield func(llm.StreamEvent, error) bool) {
		endCall := beginCall(c.session, c.taskID, c.worker, r.model)
		var (
			firstOutputMs *int
			textBuf       strings.Builder
			thinkingBuf   strings.Builder
			usage         llm.Usage
			stopReason    string
			complete      bool
		)
		spanCtx, span := r.startSpan(ctx, c.session, c.taskID, c.worker)
		captureText := c.recordBodies || captureContent(span)
		captureThinking := c.recordBodies || captureReasoning(span)

		finished := false
		finish := func(err error) {
			if finished {
				return
			}
			finished = true
			endCall(c.answer.get())
			r.endSpan(span, usage, stopReason, textBuf.String(), thinkingBuf.String(), err)
			c.finish(ctx, usage, stopReason, textBuf.String(), thinkingBuf.String(), err, firstOutputMs)
		}
		defer func() { finish(ctx.Err()) }()

		for ev, err := range fitStream(r.inner.Stream(spanCtx, req), req.Tools) {
			if err != nil {
				finish(err)
				yield(ev, err)
				return
			}
			// Observe before yielding. A consumer can stop on this event.
			if firstOutputMs == nil && hasStreamOutput(ev) {
				elapsed := int(time.Since(c.start).Milliseconds())
				firstOutputMs = &elapsed
			}
			// Always track usage (cheap); accumulate text/thinking only for bodies
			// or for a span that captures content.
			// message_start carries the input side (input + cache) and is added.
			// Since Norma v0.4.7 message_delta also echoes that input side next to the
			// output, so it is folded with llm.Usage.MergeEcho (max on echoed fields,
			// sum on output), as llm.Accumulator does; Add would count the input and
			// cache twice. An output-only delta folds the same either way.
			switch ev.Type {
			case llm.SETextDelta:
				if captureText {
					textBuf.WriteString(ev.Text)
				}
			case llm.SEThinkingDelta:
				if captureThinking {
					thinkingBuf.WriteString(ev.Text)
				}
			case llm.SEMessageStart:
				usage.Add(ev.Usage)
			case llm.SEMessageDelta:
				if ev.StopReason != "" {
					stopReason = ev.StopReason
					// Responses emits its final reason without a message_stop.
					if r.format == llm.FormatOpenAIResponses {
						complete = true
					}
				}
				usage.MergeEcho(ev.Usage)
			case llm.SEMessageStop:
				complete = true
			}
			if !yield(ev, err) {
				// The consumer stopped early. Decide the status here from what
				// is known, not later in the deferred finish: the call only
				// counts as "ok" if the final event arrived and ctx is live.
				switch {
				case ctx.Err() != nil:
					finish(ctx.Err())
				case !complete:
					finish(errStreamAbandoned)
				default:
					finish(nil)
				}
				return
			}
		}

		reportStop(ctx, stopReason)
		// These adapters can return clean EOF on a truncated event stream.
		// Record the failure without changing the events delivered to callers.
		if !complete && (r.format == llm.FormatAnthropic || r.format == llm.FormatOpenAIResponses) {
			finish(io.ErrUnexpectedEOF)
			return
		}
		finish(nil)
	}
}

// Ignore empty deltas, framing and usage-only events. Only the time is saved.
func hasStreamOutput(ev llm.StreamEvent) bool {
	switch ev.Type {
	case llm.SETextDelta, llm.SEThinkingDelta, llm.SEToolInputJSON:
		return ev.Text != ""
	case llm.SEToolUseStart:
		return ev.ToolName != ""
	}
	return false
}

// Complete implements the atomic completion path while preserving the same
// usage metering, normalized body recording and raw wire capture as Stream.
func (r *Recorder) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	ctx, c := r.startCall(ctx, req)
	endCall := beginCall(c.session, c.taskID, c.worker, r.model)
	defer endCall("") // also when the provider panics
	spanCtx, span := r.startSpan(ctx, c.session, c.taskID, c.worker)
	msg, stopReason, usage, err := r.inner.Complete(spanCtx, req)
	fitMessage(msg, req.Tools)
	endCall(c.answer.get())
	r.endCompleteSpan(span, msg, stopReason, usage, err)
	if err == nil {
		reportStop(ctx, stopReason)
	}
	var text, thinking string
	if c.recordBodies {
		text, thinking = msg.Text(), thinkingText(msg)
	}
	c.finish(ctx, usage, stopReason, text, thinking, err, nil)
	return msg, stopReason, usage, err
}

type recordedCall struct {
	r              *Recorder
	req            llm.CompletionRequest
	recordBodies   bool
	collectContext bool
	start          time.Time
	session        string
	taskID         string
	worker         string
	expID          int64
	ctxMetrics     ContextMetrics
	reqBody        string
	capt           *Capture
	answer         *answered // the model that answered
}

func (r *Recorder) startCall(ctx context.Context, req llm.CompletionRequest) (context.Context, *recordedCall) {
	// Body recording (the heavy debug trace: full request/response) is gated by the
	// llm_record setting. Lightweight usage metering always runs — it powers token
	// stats and must be complete even for interrupted/failed runs, so it is NOT
	// gated. Only body serialization + response accumulation are skipped when off.
	c := &recordedCall{
		r:              r,
		req:            req,
		recordBodies:   r.enabled == nil || r.enabled(),
		collectContext: ContextTelemetryEnabled(),
		start:          time.Now(),
		session:        transcript.SessionIDFrom(ctx),
	}
	parsedID, worker := parseSession(c.session)
	if ov := workerFrom(ctx); ov != "" {
		worker = ov
	}
	c.worker = worker
	c.expID = db.ParseExpID(parsedID)
	c.taskID = TaskIDFrom(ctx)
	if c.taskID == "" {
		// Backward compatibility for non-task callers. For task calls, the task
		// runtime always supplies the registry id explicitly.
		c.taskID = parsedID
	}

	if c.collectContext {
		c.ctxMetrics = MeasureContext(req)
		// Warning only, before the request goes out; reuses the telemetry
		// measurement above instead of sizing the request again (#2078).
		r.maybeWarnPromptBudget(c)
	}

	// Serialize the request only when storing bodies (this is the expensive part).
	// Alongside it, attach a Capture so the HTTP transport can hand back the
	// untouched wire bodies — the normalized view below cannot reconstruct them
	// (tool schemas are dropped, tool_use blocks never reach this layer, and the
	// SSE framing is already decoded). See capture.go.
	if c.recordBodies {
		c.reqBody = r.serializeRequest(req)
		ctx, c.capt = NewCapture(ctx)
	}
	ctx, c.answer = withAnswered(ctx)
	return ctx, c
}

func (c *recordedCall) finish(ctx context.Context, usage llm.Usage, stopReason, text, thinking string, err error, firstOutputMs *int) {
	status := "ok"
	if err != nil {
		status = "error"
	}
	// Lightweight metering row — always written.
	c.r.recordUsage(ctx, c.taskID, c.expID, c.worker, c.session, c.answer.get(), usage, int(time.Since(c.start).Milliseconds()), status, firstOutputMs)
	// Context size telemetry (on by default) — independent of recordBodies.
	if c.collectContext {
		c.r.recordContext(c.taskID, c.worker, c.ctxMetrics, usage, status)
	}
	// Heavy trace row — only when body recording is on.
	if c.recordBodies {
		c.r.record(c.req, c.session, c.taskID, c.worker, c.answer.get(), c.reqBody, c.capt, c.start, text, thinking, usage, stopReason, err)
	}
}

func thinkingText(msg llm.Message) string {
	var b strings.Builder
	for _, block := range msg.Content {
		if block.Type == llm.BlockThinking && block.Thinking != "" {
			b.WriteString(block.Thinking)
		}
	}
	return b.String()
}

// recordUsage appends one lightweight metering row to llm_usage (no bodies). Skips
// zero-token calls with no model, which carry nothing worth metering. The ctx
// usage sink (if any) sees these calls even when no PostgreSQL recorder is set
// (r.pg == nil), so a budget also counts calls that are not persisted.
func (r *Recorder) recordUsage(ctx context.Context, taskID string, expID int64, worker, session, answered string, usage llm.Usage, latencyMs int, status string, firstOutputMs *int) {
	if r.model == "" && usage.InputTokens == 0 && usage.OutputTokens == 0 &&
		usage.CacheReadTokens == 0 && usage.CacheWriteTokens == 0 {
		return
	}
	if sink, _ := ctx.Value(usageSinkContextKey{}).(func(llm.Usage)); sink != nil {
		sink(usage)
	}
	if sink, _ := ctx.Value(profileUsageSinkContextKey{}).(func(string, llm.Usage)); sink != nil {
		sink(r.prof, usage)
	}
	if r.pg == nil {
		return
	}
	err := r.pg.InsertLLMUsage(&db.LLMUsage{
		TaskID:        taskID,
		ExplorationID: expID,
		Worker:        worker,
		SessionID:     session,
		Model:         cmp.Or(answered, r.model),
		ProfileName:   r.prof,
		LatencyMs:     latencyMs,
		TTFTMs:        firstOutputMs,
		InputTokens:   usage.InputTokens,
		OutputTokens:  usage.OutputTokens,
		CacheRead:     usage.CacheReadTokens,
		CacheWrite:    usage.CacheWriteTokens,
		Status:        status,
	})
	if err != nil {
		slog.Error("[llmusage] insert failed", "err", err)
	}
}

// record persists one LLM call to PostgreSQL before the provider stream returns.
// Keeping the write inside the owning task operation means task deletion can
// drain calls and then remove records without a late async insert recreating one.
func (r *Recorder) record(req llm.CompletionRequest, session, taskID, worker, answered, reqBody string, capt *Capture, start time.Time, text, thinking string, usage llm.Usage, stopReason string, streamErr error) {
	latency := int(time.Since(start).Milliseconds())
	status := "ok"
	errMsg := ""
	if streamErr != nil {
		status = "error"
		errMsg = streamErr.Error()
	}

	// Build response body JSON.
	resp := map[string]any{
		"text":        text,
		"stop_reason": stopReason,
		"usage": map[string]int{
			"input_tokens":       usage.InputTokens,
			"output_tokens":      usage.OutputTokens,
			"cache_read_tokens":  usage.CacheReadTokens,
			"cache_write_tokens": usage.CacheWriteTokens,
		},
	}
	if thinking != "" {
		resp["thinking"] = thinking
	}
	respBody, _ := json.Marshal(resp)

	// model is not in CompletionRequest: the reply names it, else the configured one
	model := cmp.Or(answered, r.model)

	rec := &db.LLMRecord{
		SessionID:    session,
		TaskID:       taskID,
		Worker:       worker,
		Model:        model,
		ProfileName:  r.prof,
		LatencyMs:    latency,
		InputTokens:  usage.InputTokens,
		OutputTokens: usage.OutputTokens,
		CacheRead:    usage.CacheReadTokens,
		CacheWrite:   usage.CacheWriteTokens,
		Status:       status,
		Error:        errMsg,
		RequestBody:  reqBody,
		ResponseBody: string(respBody),
		// Raw wire bodies; empty when the transport did not fill the Capture
		// (e.g. a provider dialing through a client without the capture hook, or
		// a call that failed before any HTTP request went out).
		RawRequest:  capt.RawRequest(),
		RawResponse: capt.RawResponse(),
	}

	if err := r.pg.InsertLLMRecord(rec); err != nil {
		slog.Error("[llmrec] insert failed", "err", err)
	}
}

// serializeRequest builds a JSON representation of the completion request.
func (r *Recorder) serializeRequest(req llm.CompletionRequest) string {
	m := map[string]any{
		"system":     req.System,
		"messages":   req.Messages,
		"max_tokens": req.MaxTokens,
	}
	// Record the thinking params actually sent on this call. type takes the effective
	// value: the per-request override req.Thinking wins over the config-level
	// thinkingType (matching norma buildBody's decision — e.g. compaction summaries
	// force disabled); effort has no per-request override, so the config value is
	// used directly. When both are empty, no thinking field is written.
	effType := r.thinkingType
	if req.Thinking != "" {
		effType = req.Thinking
	}
	if effType != "" || r.reasoningEffort != "" {
		m["thinking"] = map[string]string{"type": effType, "effort": r.reasoningEffort}
	}
	if len(req.Tools) > 0 {
		// Store tool names only (full schemas are huge).
		names := make([]string, len(req.Tools))
		for i, t := range req.Tools {
			names[i] = t.Name
		}
		m["tools"] = names
		m["tools_count"] = len(req.Tools)
	}
	if req.Temperature != nil {
		m["temperature"] = *req.Temperature
	}
	if len(req.Stop) > 0 {
		m["stop"] = req.Stop
	}
	b, _ := json.Marshal(m)
	return string(b)
}
