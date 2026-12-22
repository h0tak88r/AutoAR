package huntllm

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/h0tak88r/AutoAR/internal/brain"
)

type step struct{ provider, model string }

// workerChain is tried in order. OpenCode Go is left out on purpose: its terms
// limit it to coding agents (opencode.ai/docs/console/go, "Where can I use it?").
var workerChain = []step{
	{"openrouter", "deepseek/deepseek-v4.1-flash-1214"},
	{"commandcode", "deepseek/deepseek-v4.1-flash"},
	{"opencode", "deepseek-v4.1-flash"},
	{"deepseek", "deepseek-flash"},
}

const (
	pauseAccount   = 30 * time.Minute // 401, 402: someone has to fix the account
	pauseRefused   = 5 * time.Minute  // 403, 404
	pauseTransient = 20 * time.Second // 429, 5xx, timeouts, connection errors
	maxPause       = 10 * time.Minute // cap on a provider's Retry-After

	maxReply     = 64 << 20
	maxErrorBody = 64 << 10
)

var (
	errFirstByte = errors.New("no answer in time")
	errIdle      = errors.New("the answer stopped halfway")
)

// failure is why one provider did not answer; the next one may.
type failure struct {
	reason string
	pause  time.Duration
}

func (f *failure) Error() string { return f.reason }

// worker answers with the first provider of the chain that can. When all of them
// are only cooling down from a passing fault, it waits once for the first to be
// ready: a hiccup must not fail an agent's turn.
func (g *Gateway) worker(ctx context.Context, req *request, out *output) error {
	tried, err := g.chain(ctx, req, out)
	var ce *callError
	if tried || !errors.As(err, &ce) || ce.retryAfter <= 0 || ce.retryAfter > g.waitOut {
		return err
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(ce.retryAfter):
	}
	_, err = g.chain(ctx, req, out)
	return err
}

// chain goes through the providers once. tried is false when it had none to ask.
func (g *Gateway) chain(ctx context.Context, req *request, out *output) (tried bool, err error) {
	var reasons []string
	var retry time.Duration
	for _, s := range workerChain {
		p, ok := g.provider(s.provider)
		if !ok {
			continue
		}
		if !p.Configured() {
			reasons = append(reasons, p.Name+": no API key saved")
			continue
		}
		var wait time.Duration
		if off, yes := g.pausedNow(p.ID, p.Key()); yes {
			wait = off.until.Sub(g.now())
			reasons = append(reasons, fmt.Sprintf("%s: skipped for %s after %s", p.Name, max(wait, time.Second).Round(time.Second), off.reason))
		} else {
			tried = true
			err := g.try(ctx, p, s.model, req, out)
			var f *failure
			if !errors.As(err, &f) {
				return tried, err // answered, cancelled, or not the provider's fault
			}
			wait = f.pause
			g.pauseFor(p.ID, p.Key(), f.reason, f.pause)
			reasons = append(reasons, p.Name+": "+f.reason)
		}
		if retry == 0 || wait < retry {
			retry = wait
		}
	}
	return tried, &callError{status: http.StatusServiceUnavailable, retryAfter: retry,
		msg: "no worker model is available. " + strings.Join(reasons, "; ")}
}

// try sends the request to one provider. It returns nil when the answer was
// sent, a *failure when the next provider should be tried, a *callError when
// the call is over.
func (g *Gateway) try(ctx context.Context, p brain.Provider, model string, req *request, out *output) error {
	drop := g.fieldsRejectedBy(p.ID)
	for {
		field, err := g.send(ctx, p, model, req, out, drop)
		if field == "" {
			return err
		}
		drop[field] = true
	}
}

// send makes one HTTP call. dropField names a request field the provider
// rejected; the caller repeats the call without it.
func (g *Gateway) send(ctx context.Context, p brain.Provider, model string, req *request, out *output, drop stringSet) (dropField string, err error) {
	body, err := req.body(model, drop)
	if err != nil {
		return "", err
	}
	start := time.Now()
	u := brain.Usage{Time: start, Provider: p.ID, Model: model, Feature: req.feature}
	defer func() {
		u.LatencyMS = time.Since(start).Milliseconds()
		if u.OK = err == nil && dropField == ""; !u.OK {
			if err != nil {
				u.Error = clip(err.Error(), 300)
			} else {
				u.Error = "field not accepted: " + dropField
			}
		}
		brain.RecordUsage(u)
	}()

	callCtx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	limit := g.wholeBody
	if req.stream {
		limit = g.firstByte
	}
	timer := time.AfterFunc(limit, func() { cancel(errFirstByte) })
	defer timer.Stop()

	// netFailure explains a broken connection: the caller's own end comes first.
	netFailure := func(err error) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if cause := context.Cause(callCtx); errors.Is(cause, errFirstByte) || errors.Is(cause, errIdle) {
			return &failure{cause.Error(), pauseTransient}
		}
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return &failure{"connection failed: " + clip(p.Scrub(err.Error()), 200), pauseTransient}
	}

	resp, err := p.OpenChat(callCtx, body, req.stream)
	if err != nil {
		return "", netFailure(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, maxErrorBody))
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		if field := g.rejectedField(p.ID, resp.StatusCode, raw, req, drop); field != "" {
			return field, nil
		}
		return "", statusFailure(p, resp.StatusCode, raw, resp.Header)
	}
	if req.stream {
		return "", g.forwardStream(p, model, resp, timer, cancel, netFailure, out, &u)
	}

	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxReply+1))
	if err != nil {
		return "", netFailure(err)
	}
	if len(raw) > maxReply {
		return "", &failure{"the reply is too large", pauseTransient}
	}
	p.ReadUsage(raw, &u)
	c, err := readChunk(raw)
	switch {
	case err != nil:
		return "", &failure{"unreadable reply", pauseTransient}
	case c.failed():
		return "", bodyFailure(p, c, raw)
	case c.choices == 0:
		return "", &failure{"empty reply", pauseTransient}
	}
	reply, err := c.withModel(model)
	if err != nil {
		return "", &failure{"unreadable reply", pauseTransient}
	}
	out.reply(p.ID+"/"+model, reply)
	return "", nil
}

// forwardStream copies the provider's SSE stream to the engine, event by event.
// Until the first real chunk arrives a failure moves on to the next provider;
// after it, a failure cuts the engine's stream.
func (g *Gateway) forwardStream(p brain.Provider, model string, resp *http.Response, timer *time.Timer,
	cancel context.CancelCauseFunc, netFailure func(error) error, out *output, u *brain.Usage) error {
	if ct := resp.Header.Get("Content-Type"); strings.HasPrefix(ct, "application/json") {
		raw, err := io.ReadAll(io.LimitReader(resp.Body, maxErrorBody))
		if err != nil {
			return netFailure(err)
		}
		if c, err := readChunk(raw); err == nil && c.failed() {
			return bodyFailure(p, c, raw)
		}
		return &failure{"the reply is not a stream", pauseTransient}
	}
	sent, finished := false, false
	broken := func(err error) error {
		if !sent {
			return err
		}
		var f *failure
		if !errors.As(err, &f) {
			return err
		}
		g.pauseFor(p.ID, p.Key(), f.reason, f.pause)
		return &callError{status: http.StatusBadGateway, msg: p.Name + " failed during its answer: " + f.reason}
	}
	var idle *time.Timer
	defer func() {
		if idle != nil {
			idle.Stop()
		}
	}()
	rd := bufio.NewReaderSize(io.LimitReader(resp.Body, maxReply), 64<<10)
	for {
		line, err := rd.ReadBytes('\n')
		if err != nil && err != io.EOF {
			err = netFailure(err)
			var f *failure
			if finished && errors.As(err, &f) {
				return out.event([]byte("[DONE]")) // only the end marker is missing
			}
			return broken(err)
		}
		if idle != nil {
			idle.Reset(g.idle)
		}
		line = bytes.TrimSpace(line)
		data, isData := bytes.CutPrefix(line, []byte("data:"))
		data = bytes.TrimSpace(data)
		switch {
		case isData && string(data) == "[DONE]":
			if !sent {
				return &failure{"empty reply", pauseTransient}
			}
			return out.event(data)
		case isData && len(data) > 0:
			c, cerr := readChunk(data)
			if cerr != nil {
				if err == io.EOF {
					break // cut off in the middle of a line
				}
				return broken(&failure{"unreadable reply", pauseTransient})
			}
			if c.failed() {
				return broken(bodyFailure(p, c, data))
			}
			if c.usage {
				p.ReadUsage(data, u)
			}
			finished = finished || c.finished
			chunk, cerr := c.withModel(model)
			if cerr != nil {
				return broken(&failure{"unreadable reply", pauseTransient})
			}
			if !sent {
				if !timer.Stop() {
					return netFailure(errFirstByte) // the timer won the race
				}
				idle = time.AfterFunc(g.idle, func() { cancel(errIdle) })
				out.answer(p.ID + "/" + model)
				sent = true
			}
			if werr := out.event(chunk); werr != nil {
				return clientGone{werr}
			}
		case sent && len(line) > 0 && line[0] == ':':
			if werr := out.comment(); werr != nil {
				return clientGone{werr}
			}
		}
		if err == io.EOF {
			if !sent {
				return &failure{"empty reply", pauseTransient}
			}
			if !finished {
				return broken(&failure{"the connection closed early", pauseTransient})
			}
			return out.event([]byte("[DONE]"))
		}
	}
}

// clientGone means the engine's side of the connection broke.
type clientGone struct{ error }

// chunk is a chat-completions reply or one streamed piece of it.
type chunk struct {
	fields   map[string]json.RawMessage
	choices  int
	finished bool
	usage    bool
	code     int  // HTTP-like status inside an error object
	isError  bool // the provider answered 200 with an error object
}

func readChunk(raw []byte) (*chunk, error) {
	c := &chunk{}
	if err := json.Unmarshal(raw, &c.fields); err != nil || c.fields == nil {
		return nil, errors.New("not a JSON object")
	}
	var choices []struct {
		FinishReason *string `json:"finish_reason"`
	}
	if v := c.fields["choices"]; len(v) > 0 {
		if err := json.Unmarshal(v, &choices); err != nil {
			return nil, err
		}
	}
	c.choices = len(choices)
	for _, ch := range choices {
		c.finished = c.finished || (ch.FinishReason != nil && *ch.FinishReason != "")
	}
	present := func(k string) bool { v := c.fields[k]; return len(v) > 0 && string(v) != "null" }
	c.usage = present("usage")
	if c.isError = present("error"); c.isError {
		var e struct {
			Code   any `json:"code"`
			Status any `json:"status"`
		}
		_ = json.Unmarshal(c.fields["error"], &e)
		for _, v := range []any{e.Code, e.Status} {
			if n, err := strconv.Atoi(fmt.Sprint(v)); err == nil && n >= 400 && n <= 599 {
				c.code = n
				break
			}
		}
	}
	return c, nil
}

func (c *chunk) failed() bool { return c.isError }

func (c *chunk) withModel(model string) ([]byte, error) {
	name, err := json.Marshal(model)
	if err != nil {
		return nil, err
	}
	c.fields["model"] = name
	return marshal(c.fields)
}

// bodyFailure is an error object inside a 200 reply. It always moves on: the
// provider accepted the request and then failed.
func bodyFailure(p brain.Provider, c *chunk, raw []byte) error {
	status := c.code
	if status == 0 {
		status = http.StatusBadGateway
	}
	err := statusFailure(p, status, raw, nil)
	var ce *callError
	if errors.As(err, &ce) {
		return &failure{ce.msg, pauseTransient}
	}
	return err
}

// unknownModelRE spots a missing model reported as a plain 400.
var unknownModelRE = regexp.MustCompile(`(?i)\bmodel\b.{0,80}(?:not (?:found|exist|supported|available|valid)|does not exist|unknown|unsupported)|(?:unknown|invalid|unsupported) model|no endpoints? found`)

// statusFailure decides what an HTTP error means: move on to the next provider,
// or end the call because the request itself is wrong.
func statusFailure(p brain.Provider, status int, raw []byte, h http.Header) error {
	err, billing := p.ReplyError(status, raw)
	switch {
	case billing || status == http.StatusUnauthorized:
		return &failure{err.Error(), pauseAccount}
	case status == http.StatusForbidden || status == http.StatusNotFound:
		return &failure{err.Error(), pauseRefused}
	case status == http.StatusTooManyRequests || status == http.StatusRequestTimeout || status >= 500:
		pause := pauseTransient
		if s, perr := strconv.Atoi(h.Get("Retry-After")); perr == nil && s > 0 {
			pause = min(time.Duration(min(s, 86400))*time.Second, maxPause)
		}
		return &failure{err.Error(), pause}
	case unknownModelRE.MatchString(err.Error()):
		return &failure{err.Error(), pauseRefused}
	case status < 400: // a redirect the client did not follow
		return &failure{err.Error(), pauseRefused}
	}
	return &callError{status: status, msg: p.Name + ": " + err.Error()}
}

// optionalFields can be left out of a request without changing its meaning.
var optionalFields = []string{"prompt_cache_key", "stream_options", "parallel_tool_calls", "reasoning_effort",
	"thinking", "store", "metadata", "user", "service_tier", "max_completion_tokens", "max_tokens"}

func (g *Gateway) fieldsRejectedBy(id string) stringSet {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := stringSet{}
	for f := range g.dropped[id] {
		out[f] = true
	}
	return out
}

// rejectedField names the optional field a 400 or 422 complains about, if the
// request has it. The gateway remembers it for the provider's next calls, except
// for the output cap: that one depends on the value.
func (g *Gateway) rejectedField(id string, status int, raw []byte, req *request, drop stringSet) string {
	if status != http.StatusBadRequest && status != http.StatusUnprocessableEntity {
		return ""
	}
	for _, f := range optionalFields {
		if _, has := req.fields[f]; !has || drop[f] || !fieldNamed(raw, f) {
			continue
		}
		if !strings.HasPrefix(f, "max_") {
			g.mu.Lock()
			if g.dropped[id] == nil {
				g.dropped[id] = stringSet{}
			}
			g.dropped[id][f] = true
			g.mu.Unlock()
		}
		return f
	}
	return ""
}

// fieldNamed reports whether raw names field as a word of its own; "user" and
// "store" are also English, so those must be quoted.
func fieldNamed(raw []byte, field string) bool {
	q := regexp.QuoteMeta(field)
	if strings.Contains(field, "_") {
		return regexp.MustCompile(`\b` + q + `\b`).Match(raw)
	}
	return regexp.MustCompile("[\"'`]" + q + "\\\\?[\"'`]").Match(raw)
}
