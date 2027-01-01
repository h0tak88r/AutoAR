package huntllm

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/h0tak88r/AutoAR/internal/brain"
)

type step struct{ provider, model string }

var vercel = step{"vercel", "deepseek/deepseek-v4.1-flash"}

// providers are asked in this order: the plans of the first three are paid for already,
// the others bill every call.
var providers = []step{
	{"commandcode", "deepseek/deepseek-v4.1-flash"},
	{"openscale", "deepseek/deepseek-v4.1-flash"},
	vercel,
	{"openrouter", "deepseek/deepseek-v4.1-flash-1214"},
	{"opencode", "deepseek-v4.1-flash"},
	{"deepseek", "deepseek-flash"},
}

// workerChain is tried in order: the plans that are switched on, then the others.
func workerChain() []step {
	if brain.OnlyActive() {
		return []step{onlyStep()}
	}
	var chain []step
	if UsesOpenCodeGo() {
		chain = append(chain, step{"opencode-go", "deepseek-v4.1-flash"})
	}
	if UsesMillionSeek() { // before Vercel: its tokens are gone at the end of the day
		chain = append(chain, step{"100millionseek", "deepseek-v4.1-flash-free"})
	}
	if UsesVercel() {
		chain = append(chain, vercel)
	}
	for _, s := range providers {
		if !slices.Contains(chain, s) {
			chain = append(chain, s)
		}
	}
	return chain
}

// onlyStep is the active provider when it is the only one, with the model that the chain has
// for it, else with its own.
func onlyStep() step {
	p := brain.Active()
	for _, s := range append([]step{{"opencode-go", "deepseek-v4.1-flash"}, {"100millionseek", "deepseek-v4.1-flash-free"}}, providers...) {
		if s.provider == p.ID {
			return s
		}
	}
	return step{p.ID, p.Model()}
}

// billedAs is the name of the model that the engine keeps with a call. It works out from
// it what a hunt cost (artex/db/autoar_cost.go): Vercel has no peak hours, Command Code's
// MOAT is cheaper, OpenScale has its own prices, and its Unlimited plan bills no call. A name
// that starts with "claude-" is a call on the Claude plan.
func billedAs(p brain.Provider, model string) string {
	switch {
	case p.ID == vercel.provider:
		return "vercel/" + model
	case p.UnlimitedPlan():
		return "openscale-plan/" + model
	case p.ID == "openscale":
		return "openscale/" + model
	case p.ID == "commandcode" && brain.UsesMOAT():
		return "moat/" + model
	case isClaude(model):
		return p.ID + "/" + model
	}
	return model
}

// chainModel is the model of the chain, by the name the settings have for it.
func chainModel() string {
	if _, _, worker := Models(); !isClaude(worker) {
		return worker
	}
	return DefaultWorkerModel
}

const (
	pauseAccount   = 30 * time.Minute // 401, 402: someone has to fix the account
	pauseRefused   = 5 * time.Minute  // 403, 404, a model it does not have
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
	kind   string // one of the kinds of Outage
}

func (f *failure) Error() string { return f.reason }

// ofKey tells a failure that another key of the provider may not have. A 403 is one even
// when its text does not name the key.
func (f *failure) ofKey() bool { return f.kind != Down || strings.HasPrefix(f.reason, "HTTP 403") }

// passes tells a failure that ends by itself from one of the account, the key or the model.
func (f *failure) passes() bool {
	return f.kind == Limited || f.kind == Down && f.pause != pauseRefused
}

// slotsTaken reports that the OpenScale plan of p's key answers as many calls as it does at
// once. That says nothing against the provider: the next call may find a slot.
func slotsTaken(p brain.Provider, f *failure) bool {
	return f.kind == Limited && strings.HasPrefix(f.reason, "HTTP 429") && p.UnlimitedPlan()
}

// said is the pause that the provider asked for, 0 when it named none.
func (f *failure) said() time.Duration {
	if f.pause == pauseTransient {
		return 0
	}
	return f.pause
}

// passing is a failure that is over in a moment.
func passing(reason string) *failure { return &failure{reason, pauseTransient, Down} }

// worker answers with the first provider of the chain that can. When all of them
// are only cooling down from a passing fault, it waits once for the first to be
// ready: a hiccup must not fail an agent's turn.
func (g *Gateway) worker(ctx context.Context, req *request, out *output) error {
	if req.only != nil {
		return g.alone(ctx, *req.only, req, out)
	}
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

// alone answers with the one provider and model that the call is bound to. It waits out what
// passes until the call's time is over, and the other calls hear nothing of that: no pause, and
// no notice that all models are out. A fault that needs a person ends the call.
func (g *Gateway) alone(ctx context.Context, s step, req *request, out *output) error {
	p, ok := g.provider(s.provider)
	if !ok || !p.TakesChat() || !p.Configured() {
		return noneLeft(0, cmp.Or(p.Name, s.provider)+": no API key saved")
	}
	s.model = cmp.Or(s.model, p.Model())
	id, name := s.ownPause(), p.Name
	if id != p.ID {
		name = s.model + " on " + p.Name
	}
	for n := 0; ; n++ {
		key := p.Key()
		lost := stopped{id: p.ID, name: p.Name}
		if lost.pause, _ = g.pausedNow(p.ID, key); !lost.needsPerson() {
			lost.id, lost.name = id, name
			lost.pause, _ = g.pausedNow(id, key)
		}
		if !lost.needsPerson() {
			used, err := g.tryKeys(ctx, p, key, s.model, req, out)
			var f *failure
			if !errors.As(err, &f) {
				if err == nil && id == p.ID {
					g.answered(used, id, Workers)
				} else if err == nil {
					g.answered(used, id)
				}
				return err
			}
			if f.passes() {
				out.keepAlive(g.keepAlive)
				select {
				case <-ctx.Done():
					return ctx.Err()
				case <-time.After(brain.AskAgainIn(g.askAgain, n, f.said())):
				}
				continue
			}
			lost.pause = g.setAside(p, id, used, f)
		}
		g.tellLost([]stopped{lost}, "")
		return noneLeft(lost.until.Sub(g.now()), lost.name+": "+lost.reason)
	}
}

// noneLeft ends a call that no model answers.
func noneLeft(retry time.Duration, why string) *callError {
	return &callError{status: http.StatusServiceUnavailable, retryAfter: retry, msg: noModel, detail: "no worker model is available. " + why}
}

// chain goes through the providers once. tried is false when it had none to ask.
func (g *Gateway) chain(ctx context.Context, req *request, out *output) (tried bool, err error) {
	var reasons, refusals []string
	var refused *callError
	var lost []stopped
	var retry time.Duration
	steps := workerChain()
	if first := req.first; first != nil {
		steps = append([]step{*first}, slices.DeleteFunc(steps, func(s step) bool { return s == *first })...)
	}
	for _, s := range steps {
		p, ok := g.provider(s.provider)
		if !ok {
			continue
		}
		id, name := s.ownPause(), p.Name
		if id != p.ID {
			name = s.model + " on " + p.Name
		}
		if !p.Configured() {
			reasons = append(reasons, name+": no API key saved")
			continue
		}
		if !p.TakesChat() { // only when it is the only one
			reasons = append(reasons, name+" cannot run agents")
			continue
		}
		var wait time.Duration
		key := p.Key() // the one this call uses: another can be saved meanwhile
		off, yes := g.pausedNow(p.ID, key)
		if !yes {
			off, yes = g.pausedNow(id, key)
		}
		if yes {
			wait = off.until.Sub(g.now())
			reasons = append(reasons, fmt.Sprintf("%s: skipped for %s after %s", name, max(wait, time.Second).Round(time.Second), off.reason))
		} else {
			tried = true
			key, err = g.tryKeys(ctx, p, key, s.model, req, out)
			var f *failure
			var ce *callError
			if errors.As(err, &ce) && ce.status < 500 {
				// The next provider may take what this one refuses: they differ in their
				// limits and in how strictly they read a tool's schema.
				if refused == nil {
					refused = ce
				}
				refusals = append(refusals, ce.msg)
				reasons = append(reasons, ce.detail)
				continue
			}
			if !errors.As(err, &f) {
				switch {
				case err != nil: // cancelled, or cut off halfway
				case id != p.ID:
					g.answered(key, id) // which tells nothing about the workers' model
				default:
					g.answered(key, p.ID, Workers)
				}
				if err == nil {
					g.tellLost(lost, name)
				}
				return tried, err
			}
			if slotsTaken(p.WithKey(key), f) {
				off = pause{g.now().Add(f.pause), key, f.reason, f.kind} // the other calls wait for a slot themselves
			} else {
				off = g.setAside(p, id, key, f)
			}
			wait = off.until.Sub(g.now())
			reasons = append(reasons, name+": "+f.reason)
		}
		lost = append(lost, stopped{id, name, off})
		if retry == 0 || wait < retry {
			retry = wait
		}
	}
	why := strings.Join(reasons, "; ")
	if refused == nil && req.declined {
		// Only this request finds no model: the hunt has nothing to wait for.
		refused = &callError{status: http.StatusUnprocessableEntity}
		refusals = []string{"the model declined this request"}
	}
	if refused != nil {
		g.tellLost(lost, "")
		// The engine has to change the request, for example shorten it.
		return tried, &callError{status: refused.status, msg: strings.Join(refusals, "; "), detail: why}
	}
	if !req.claudeWorks {
		g.tellAllOut(lost)
	}
	return tried, noneLeft(retry, why)
}

// noModel is all the engine hears about an outage.
const noModel = "No AI model is available right now. An admin sees why in Settings, AI Providers."

// tryKeys asks one provider, with key and then with its other keys for as long as it
// refuses them. While an OpenScale plan has no free slot the call waits for one. used is
// the last key.
func (g *Gateway) tryKeys(ctx context.Context, p brain.Provider, key, model string, req *request, out *output) (used string, err error) {
	keys, first := p.Keys(), key
	own := step{p.ID, model}.ownPause() != p.ID
	start := time.Now()
	for others := len(keys) - 1; ; others-- {
		err = g.try(ctx, p.WithKey(key), model, req, out)
		var f *failure
		if !errors.As(err, &f) || !f.ofKey() {
			return key, err
		}
		if slotsTaken(p.WithKey(key), f) {
			next, gone := g.nextSlot(ctx, p, key, req, out, f)
			if gone == nil && next != "" {
				key = next
				others++ // it was not refused
				continue
			}
			if gone != nil {
				err = gone
			}
			brain.RecordUsage(brain.Usage{Time: start, Provider: p.ID, Model: model, Feature: req.feature,
				LatencyMS: time.Since(start).Milliseconds(), Error: clip(err.Error(), 300)})
			return key, err
		}
		if own && f.kind != BadKey { // the key may still answer for the other agents' models
			if others <= 0 {
				return first, err
			}
			key = keys[(slices.Index(keys, key)+1)%len(keys)]
			continue
		}
		next := p.Refused(key, g.rest(f))
		if next == "" || others <= 0 {
			return key, err
		}
		key = next
	}
}

// nextSlot waits before the next try at a plan without a free slot and returns the key for it
// (see brain.PlanWait.Next).
func (g *Gateway) nextSlot(ctx context.Context, p brain.Provider, key string, req *request, out *output, f *failure) (string, error) {
	out.keepAlive(g.keepAlive)
	if req.slots == nil {
		limit := g.slotWait
		if req.only != nil {
			limit = 2 * g.callLimit // the end of ctx comes first
		}
		req.slots = &brain.PlanWait{Again: g.askAgain, Until: time.Now().Add(limit)}
	}
	return req.slots.Next(ctx, p, key, f.said())
}

func (g *Gateway) rest(f *failure) brain.Rest {
	return brain.Rest{Kind: f.kind, Reason: f.reason, Until: g.now().Add(f.pause)}
}

// setAside pauses id, a provider that failed with key or one model of it. When all its keys
// rest, the pause ends with the first of these rests.
func (g *Gateway) setAside(p brain.Provider, id, key string, f *failure) pause {
	if first := p.Key(); f.ofKey() && first != key {
		if r, ok := p.Resting(first); ok {
			key, f = first, &failure{r.Reason, r.Until.Sub(g.now()), r.Kind}
		}
	}
	return g.pauseFor(id, key, f)
}

// try sends the request to one provider. It returns nil when the answer was
// sent, a *failure when the next provider should be tried, a *callError when
// the call is over.
func (g *Gateway) try(ctx context.Context, p brain.Provider, model string, req *request, out *output) error {
	drop := g.fieldsRejectedBy(p.ID + "/" + model)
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
		if f := (*failure)(nil); errors.As(err, &f) && slotsTaken(p, f) {
			return // nothing was billed, and tryKeys records it when the call gives up
		}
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
			return passing(cause.Error())
		}
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return passing("connection failed: " + clip(p.Scrub(err.Error()), 200))
	}

	resp, err := p.WithSession(req.session).OpenChat(callCtx, body, req.stream)
	if err != nil {
		return "", netFailure(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, maxErrorBody))
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		if field := g.rejectedField(p.ID+"/"+model, resp.StatusCode, raw, req, drop); field != "" {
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
		return "", passing("the reply is too large")
	}
	p.ReadUsage(raw, &u)
	c, err := readChunk(raw)
	switch {
	case err != nil:
		return "", passing("unreadable reply")
	case c.failed():
		return "", bodyFailure(p, c, raw)
	case c.broken:
		return "", passing(brokenOff)
	case c.choices == 0:
		return "", passing("empty reply")
	}
	reply, err := c.withModel(billedAs(p, model))
	if err != nil {
		return "", passing("unreadable reply")
	}
	out.reply(p.ID+"/"+model, reply)
	return "", nil
}

// forwardStream copies the provider's SSE stream to the engine, event by event.
// Until the first real chunk arrives a failure moves on to the next provider;
// after it, a failure cuts the engine's stream. Tool calls are held back until the
// answer is complete: the engine runs one as soon as it has read it, but keeps
// nothing of an answer that was cut, so its agent would send the same request again.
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
		return passing("the reply is not a stream")
	}
	sent, finished := false, false
	var held [][]byte
	broken := func(err error) error {
		if !sent {
			return err
		}
		var f *failure
		if !errors.As(err, &f) {
			return err
		}
		id := step{p.ID, model}.ownPause()
		own := id != p.ID && f.kind != BadKey
		if key := p.Key(); own || !f.ofKey() || p.WithKey("").Refused(key, g.rest(f)) == "" {
			g.setAside(p.WithKey(""), id, key, f)
		}
		return &callError{status: http.StatusBadGateway, msg: "the model's answer broke off", detail: p.Name + " failed during its answer: " + f.reason}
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
				return passing("empty reply")
			}
			if werr := out.events(held); werr != nil {
				return clientGone{werr}
			}
			return out.event(data)
		case isData && len(data) > 0:
			c, cerr := readChunk(data)
			if cerr != nil {
				if err == io.EOF {
					break // cut off in the middle of a line
				}
				return broken(passing("unreadable reply"))
			}
			if c.failed() {
				return broken(bodyFailure(p, c, data))
			}
			if c.usage {
				p.ReadUsage(data, u)
			}
			if c.broken {
				return broken(passing(brokenOff))
			}
			finished = finished || c.finished
			chunk, cerr := c.withModel(billedAs(p, model))
			if cerr != nil {
				return broken(passing("unreadable reply"))
			}
			if !sent {
				if !timer.Stop() {
					return netFailure(errFirstByte) // the timer won the race
				}
				idle = time.AfterFunc(g.idle, func() { cancel(errIdle) })
				out.answer(p.ID + "/" + model)
				sent = true
			}
			held = append(held, chunk)
			if !finished && (c.toolCalls || len(held) > 1) {
				err := out.comment()
				if err != nil {
					return clientGone{err}
				}
				break
			}
			if werr := out.events(held); werr != nil {
				return clientGone{werr}
			}
			held = nil
		case sent && len(line) > 0 && line[0] == ':':
			if werr := out.comment(); werr != nil {
				return clientGone{werr}
			}
		}
		if err == io.EOF {
			if !sent {
				return passing("empty reply")
			}
			if !finished {
				return broken(passing("the connection closed early"))
			}
			return out.event([]byte("[DONE]"))
		}
	}
}

// brokenOff words a finish reason that says the answer is not whole.
const brokenOff = "the model was stopped halfway"

// clientGone means the engine's side of the connection broke.
type clientGone struct{ error }

// chunk is a chat-completions reply or one streamed piece of it.
type chunk struct {
	fields    map[string]json.RawMessage
	choices   int
	finished  bool
	broken    bool // it finished because the provider gave up halfway
	toolCalls bool
	usage     bool
	code      int  // HTTP-like status inside an error object
	isError   bool // the provider answered 200 with an error object
}

func readChunk(raw []byte) (*chunk, error) {
	c := &chunk{}
	if err := json.Unmarshal(raw, &c.fields); err != nil || c.fields == nil {
		return nil, errors.New("not a JSON object")
	}
	var choices []struct {
		FinishReason *string `json:"finish_reason"`
		Delta        struct {
			ToolCalls []json.RawMessage `json:"tool_calls"`
		} `json:"delta"`
	}
	if v := c.fields["choices"]; len(v) > 0 {
		if err := json.Unmarshal(v, &choices); err != nil {
			return nil, err
		}
	}
	c.choices = len(choices)
	for _, ch := range choices {
		c.toolCalls = c.toolCalls || len(ch.Delta.ToolCalls) > 0
		if ch.FinishReason == nil || *ch.FinishReason == "" {
			continue
		}
		c.finished = true
		switch *ch.FinishReason {
		case "insufficient_system_resource", "aborted", "error": // the first two are DeepSeek's, the last OpenRouter's
			c.broken = true
		}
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
		return passing(ce.msg)
	}
	return err
}

// unknownModelRE spots a missing model reported as a plain 400.
var unknownModelRE = regexp.MustCompile(`(?i)\bmodel\b.{0,80}(?:not (?:found|exist|supported|available|valid|included)|does not exist|unknown|unsupported)|(?:unknown|invalid|unsupported) model|no endpoints? found`)

var (
	// emptyRE is what only an empty account says. The brain package also takes words
	// like "billing" for it, which a rate limit's text can hold in a link.
	emptyRE = regexp.MustCompile(`(?i)insufficient[ _]?(?:balance|quota|credit|funds)|(?:out of|no|not enough) credits?\b|spending limit|payment method`)
	// keyRE tells a 403 about the key from one about the request.
	keyRE = regexp.MustCompile(`(?i)\b(?:key|plan|subscription|permission|credential)s?\b`)
)

// statusFailure decides what an HTTP error means: move on to the next provider,
// or give the request back because it is wrong itself.
func statusFailure(p brain.Provider, status int, raw []byte, h http.Header) error {
	if status == http.StatusUnauthorized && unknownModelRE.Match(raw) {
		status = http.StatusNotFound // OpenCode Zen answers 401 for a model it does not have
	}
	err, billing := p.ReplyError(status, raw)
	why, wait := err.Error(), cmp.Or(min(brain.RetryAfter(h), maxPause), retryAfterIn(raw))
	// A provider that says when to come back is not out of credit, unless it says so.
	empty := billing && (wait == 0 || status != http.StatusPaymentRequired && emptyRE.Match(raw))
	if billing && !empty {
		why = fmt.Sprintf("HTTP %d (rate limited by the provider)", status)
	}
	if wait == 0 {
		wait = pauseTransient
	}
	switch {
	case empty:
		return &failure{why, pauseAccount, NoCredit}
	case status == http.StatusUnauthorized:
		return &failure{why, pauseAccount, BadKey}
	case status == http.StatusForbidden && keyRE.MatchString(brain.ErrorText(raw)):
		return &failure{why, pauseRefused, BadKey}
	case status == http.StatusForbidden || status == http.StatusNotFound:
		return &failure{why, pauseRefused, Down}
	case billing || status == http.StatusTooManyRequests:
		return &failure{why, wait, Limited}
	case status == http.StatusRequestTimeout || status >= 500:
		return &failure{why, wait, Down}
	case unknownModelRE.MatchString(why):
		return &failure{why, pauseRefused, Down}
	case status < 400: // a redirect the client did not follow
		return &failure{why, pauseRefused, Down}
	}
	return &callError{status: status, msg: why, detail: p.Name + ": " + why}
}

var retryAfterRE = regexp.MustCompile(`"retry_after_s"\s*:\s*([0-9.]+)`)

// retryAfterIn reads the seconds from 100millionseek's error object, which has them for
// its limit of calls a minute.
func retryAfterIn(raw []byte) time.Duration {
	if m := retryAfterRE.FindSubmatch(raw); m != nil {
		if s, err := strconv.ParseFloat(string(m[1]), 64); err == nil {
			return time.Duration(min(s, maxPause.Seconds()) * float64(time.Second))
		}
	}
	return 0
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

// reasoningField is set in every earlier answer when a provider asks for it. One
// in thinking mode wants its reasoning back with the answers of the conversation,
// but those of Claude and of models that did not think have none.
const reasoningField = "reasoning_content"

// rejectedField names the field a 400 or 422 complains about, if the request can
// be sent without it (reasoningField: with it). The gateway remembers it for the
// next calls of this model, except for the output cap: that one depends on the value.
func (g *Gateway) rejectedField(id string, status int, raw []byte, req *request, drop stringSet) string {
	if status != http.StatusBadRequest && status != http.StatusUnprocessableEntity {
		return ""
	}
	for _, f := range append([]string{reasoningField}, optionalFields...) {
		_, has := req.fields[f]
		if f == reasoningField {
			_, has = withReasoning(req.fields["messages"])
		}
		if !has || drop[f] || !fieldNamed(raw, f) {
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

// withReasoning adds a stand-in for the reasoning to the answers without one, and
// reports whether there were any.
func withReasoning(messages json.RawMessage) (json.RawMessage, bool) {
	var list []map[string]json.RawMessage
	if json.Unmarshal(messages, &list) != nil {
		return messages, false
	}
	added := false
	for _, m := range list {
		var have string
		_ = json.Unmarshal(m[reasoningField], &have)
		if string(m["role"]) == `"assistant"` && have == "" {
			m[reasoningField], added = json.RawMessage(`"(not kept)"`), true
		}
	}
	if !added {
		return messages, false
	}
	out, err := marshal(list)
	return out, err == nil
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
