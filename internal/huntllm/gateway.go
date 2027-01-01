package huntllm

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/h0tak88r/AutoAR/internal/brain"
)

// Headers the engine sends with every model call, and the one it gets back.
const (
	HeaderTask     = "X-Autoar-Task"
	HeaderAgent    = "X-Autoar-Agent"
	HeaderRole     = "X-Autoar-Started-By-Role"
	HeaderServedBy = "X-Autoar-Served-By"
	// HeaderPlanCalls comes with the calls of agents that plan on their own (not
	// with a person's chat): how many Claude has answered for this hunt so far.
	HeaderPlanCalls = "X-Autoar-Plan-Calls"
	// HeaderPlanLimit names the limit when it is the reason that Claude was not asked.
	HeaderPlanLimit = "X-Autoar-Plan-Limit"
)

const maxBody = 25 << 20

// Gateway answers the engine's model calls. Create it with New.
type Gateway struct {
	// Notify tells AutoAR's users that a Claude agent runs on the worker model for a
	// passing reason. It is called at most once an hour.
	Notify func(title, body string)
	// Tell reports an outage once; key is "<provider id or Workers>/<what>". Only the
	// body names a provider. When Tell returns false, the next call that meets the outage
	// reports it again.
	// Recovered is called when that provider answers again.
	Tell      func(key, title, body string) bool
	Recovered func(id string)
	// Only binds all model calls of a hunt to one provider and one model, whatever model the
	// engine asks for. It gets the hunt's id; provider "" is a hunt that is not bound. Set it
	// before the first call.
	Only func(task string) (provider, model string)

	provider    func(id string) (brain.Provider, bool)
	callLimit   time.Duration // one call, retries included
	claudeLimit time.Duration // Claude's part of it; the rest is for the worker chain
	firstByte   time.Duration // until a streaming provider's first chunk
	wholeBody   time.Duration // until a non-streaming provider's full reply
	idle        time.Duration // between two lines of a stream
	keepAlive   time.Duration // between comments while the CLI thinks
	waitOut     time.Duration // longest cooldown a call waits for instead of failing
	slotWait    time.Duration // how long a call waits for a free slot of an OpenScale plan
	askAgain    time.Duration // between two tries of a call that waits, about
	now         func() time.Time

	mu         sync.Mutex
	paused     map[string]pause     // provider id, or "claude" + model
	dropped    map[string]stringSet // provider id -> request fields it rejects
	notifiedAt time.Time
	told       stringSet // keys of Tell, until the provider answers
	well       stringSet // providers that answered last time
	outSince   time.Time // since when no worker model answers
	allOut     bool      // that is an outage by now
}

type stringSet map[string]bool

// New returns a gateway over the brain package's providers.
func New() *Gateway {
	return &Gateway{
		provider:    brain.ProviderByID,
		callLimit:   15 * time.Minute,
		claudeLimit: 10 * time.Minute,
		firstByte:   60 * time.Second,
		wholeBody:   5 * time.Minute,
		idle:        2 * time.Minute,
		keepAlive:   10 * time.Second,
		waitOut:     2 * time.Minute, // covers a per-minute rate limit
		slotWait:    2 * time.Minute,
		askAgain:    3 * time.Second,
		now:         time.Now,
		paused:      map[string]pause{},
		dropped:     map[string]stringSet{},
		told:        stringSet{},
		well:        stringSet{},
	}
}

// pause keeps a provider out of the chain for a while. It ends early when the
// key changes: a new key deserves a new try.
type pause struct {
	until  time.Time
	key    string
	reason string
	kind   string
}

func (g *Gateway) pauseFor(id, key string, f *failure) pause {
	g.mu.Lock()
	defer g.mu.Unlock()
	until := g.now().Add(f.pause)
	if p := g.paused[id]; p.key == key && p.until.After(until) {
		return p
	}
	g.paused[id] = pause{until: until, key: key, reason: f.reason, kind: f.kind}
	return g.paused[id]
}

func (g *Gateway) pausedNow(id, key string) (pause, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	p, ok := g.paused[id]
	if !ok || p.key != key || !g.now().Before(p.until) {
		return pause{}, false
	}
	return p, true
}

// request is one parsed chat-completions call.
type request struct {
	fields  map[string]json.RawMessage
	model   string
	stream  bool
	usage   bool // the client asked for a usage chunk
	feature string
	session string // the same for every call of one conversation
	picked  bool   // a person chose the model for this agent
	first   *step  // that model, unless it is one on the Claude plan
	only    *step  // the one that may answer, see Gateway.Only
	slots   *brain.PlanWait

	// What is known of Claude, which was asked first: it declined this request, and it
	// can take the next one.
	declined, claudeWorks bool
}

func parseRequest(raw []byte) (*request, error) {
	var head struct {
		Model    string            `json:"model"`
		Stream   bool              `json:"stream"`
		Messages []json.RawMessage `json:"messages"`
		Options  struct {
			IncludeUsage bool `json:"include_usage"`
		} `json:"stream_options"`
	}
	req := &request{}
	if err := json.Unmarshal(raw, &head); err != nil {
		return nil, errors.New("the request is not a chat-completions JSON object")
	}
	if err := json.Unmarshal(raw, &req.fields); err != nil || req.fields == nil {
		return nil, errors.New("the request is not a chat-completions JSON object")
	}
	if len(head.Messages) == 0 {
		return nil, errors.New("messages is empty")
	}
	if !modelIDRE.MatchString(head.Model) {
		return nil, errors.New("model is missing or not a model id")
	}
	req.model, req.stream, req.usage = head.Model, head.Stream, head.Options.IncludeUsage
	// A conversation only grows, so its first two messages name it.
	start := sha256.Sum256(bytes.Join([][]byte{head.Messages[0], head.Messages[min(1, len(head.Messages)-1)]}, nil))
	req.session = "autoar-" + hex.EncodeToString(start[:8])
	return req, nil
}

// body is the request as one provider gets it: unchanged, except for the model
// name and the fields that provider rejects.
func (r *request) body(model string, drop stringSet) ([]byte, error) {
	out := make(map[string]json.RawMessage, len(r.fields))
	for k, v := range r.fields {
		if !drop[k] {
			out[k] = v
		}
	}
	if drop[reasoningField] {
		out["messages"], _ = withReasoning(out["messages"])
	}
	name, err := json.Marshal(model)
	if err != nil {
		return nil, err
	}
	out["model"] = name
	return marshal(out)
}

// marshal encodes without escaping <, > and &, which prompts are full of.
func marshal(v any) ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimRight(b.Bytes(), "\n"), nil
}

// callError ends a call with an HTTP status. msg goes to the engine, which shows it
// to everybody who can open the hunt: no provider, no account, no plan. detail has
// them, for AutoAR's log. Neither holds secrets.
type callError struct {
	status      int
	msg, detail string
	retryAfter  time.Duration
}

func (e *callError) Error() string { return cmp.Or(e.detail, e.msg) }

// ChatCompletions serves POST /chat/completions. The caller has checked the
// engine's token.
func (g *Gateway) ChatCompletions(w http.ResponseWriter, r *http.Request) {
	out := newOutput(w)
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBody))
	if err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			out.fail(&callError{status: http.StatusRequestEntityTooLarge, msg: "the request is larger than 25 MB"})
			return
		}
		out.fail(&callError{status: http.StatusBadRequest, msg: "the request body could not be read"})
		return
	}
	req, err := parseRequest(raw)
	if err != nil {
		out.fail(&callError{status: http.StatusBadRequest, msg: err.Error()})
		return
	}
	if pick, ok := SplitPick(req.model); ok {
		req.picked, req.model = true, pick.Model
		if s := pick.step(); s.provider != brain.ClaudeCodeID && !shutOut(s.provider) {
			req.first = &s
		}
	}
	if g.Only != nil {
		if provider, model := g.Only(r.Header.Get(HeaderTask)); provider != "" {
			req.only = &step{provider, model}
		}
	}
	req.feature = feature(r.Header.Get(HeaderAgent))
	out.stream = req.stream
	ctx, cancel := context.WithTimeout(r.Context(), g.callLimit)
	defer cancel()
	// A client that stops reading must not hold the call past its limit.
	_ = out.rc.SetWriteDeadline(time.Now().Add(g.callLimit + time.Minute))
	defer func() { _ = out.rc.SetWriteDeadline(time.Time{}) }()
	defer out.endKeepAlive()

	why := "" // why Claude did not answer
	models, limit := planModels(r.Header, req)
	if limit > 0 {
		why = fmt.Sprintf("this AutoAi run has used its %d planning calls on the Claude plan", limit)
		w.Header().Set(HeaderPlanLimit, strconv.Itoa(limit))
	}
	if len(models) > 0 {
		out.keepAlive(g.keepAlive)
	}
	for _, model := range models {
		reason, cerr := g.claude(ctx, model, req, out)
		if err = cerr; err != nil {
			break
		}
		if reason == "" {
			g.answered(g.claudeKey(), brain.ClaudeCodeID, brain.ClaudeCodeID+"/"+model)
			if why != "" {
				g.notifyFallback(req, why, model)
			}
			return
		}
		why = cmp.Or(why, reason)
		req.claudeWorks = g.claudeBlocked(model) == ""
		if req.declined = reason == declined; req.declined {
			break // it is not taken to the next Claude model
		}
	}
	if err == nil {
		err = g.worker(ctx, req, out)
	}
	switch {
	case err == nil:
		if why != "" {
			g.notifyFallback(req, why, chainModel())
		}
	case r.Context().Err() != nil:
		out.abort() // the client is gone
	case ctx.Err() != nil:
		out.fail(&callError{status: http.StatusGatewayTimeout, msg: fmt.Sprintf("no model answered within %s", g.callLimit)})
	default:
		if why != "" {
			why = req.model + " did not answer: " + why + ". "
		}
		log.Printf("[hunt-llm] task %q, %s: %s%v", clip(r.Header.Get(HeaderTask), 40), req.feature, why, err)
		out.fail(err)
	}
}

// planModels returns the models on the Claude plan that may answer the call, in order: the one
// it asks for, then the workers' in its place. limit is the hunt's limit on planning calls when
// that is used up.
func planModels(h http.Header, req *request) (models []string, limit int) {
	model := req.model
	if brain.OnlyActive() || req.only != nil || req.first != nil || !isClaude(model) || h.Get(HeaderRole) != "admin" || OnPlan() && !req.picked {
		return nil, 0
	}
	_, _, worker := Models()
	calls, _ := strconv.Atoi(h.Get(HeaderPlanCalls))
	if limit = PlanMaxCalls(); limit == 0 || calls < limit || model == worker {
		models, limit = []string{model}, 0
	}
	if isClaude(worker) && model != worker {
		models = append(models, worker)
	}
	return models, limit
}

// notifyFallback reports that the plan did not answer and what did: once when that
// lasts, like a usage limit, else at most once an hour.
func (g *Gateway) notifyFallback(req *request, why, by string) {
	log.Printf("[hunt-llm] %s: %s answered by %s: %s", req.feature, req.model, by, why)
	title := "AutoAi planner is running on the worker model"
	if _, _, worker := Models(); req.picked {
		title = "A model you chose for an AutoAi agent does not answer"
	} else if req.model == worker {
		title = "AutoAi workers are running on " + by
	}
	body := fmt.Sprintf("%s did not answer: %s. %s answers in its place until it does.", req.model, why, by)
	switch id, off := g.claudePaused(req.model); {
	case id != "" && off.reason == why:
		what := off.kind
		if what == BadKey {
			body += " Save a new token in Settings, AI Providers."
		} else if off.until.Sub(g.now()) > 24*time.Hour {
			what = "week" // a longer limit is news even after a short one
		}
		g.tell(id, what, title, body)
		return
	case brain.ClaudeCodeReady() != nil:
		g.tell(brain.ClaudeCodeID, "setup", title, body)
		return
	}
	g.mu.Lock()
	now := g.now()
	due := g.notifiedAt.IsZero() || now.Sub(g.notifiedAt) >= time.Hour
	if due {
		g.notifiedAt = now
	}
	g.mu.Unlock()
	if due && g.Notify != nil {
		g.Notify(title, body)
	}
}

// Models serves GET /models: what can answer right now. A caller that says it
// works for a member does not see the plan's models.
func (g *Gateway) Models(w http.ResponseWriter, r *http.Request) {
	type entry struct {
		ID      string `json:"id"`
		Object  string `json:"object"`
		OwnedBy string `json:"owned_by"`
	}
	list := []entry{}
	planner, brainstorm, worker := Models()
	add := func(id, owner string) {
		for _, e := range list {
			if e.ID == id {
				return
			}
		}
		list = append(list, entry{id, "model", owner})
	}
	if role := r.Header.Get(HeaderRole); role == "" || role == "admin" {
		for _, m := range []string{planner, brainstorm, worker} {
			if isClaude(m) && g.claudeBlocked(m) == "" {
				add(m, brain.ClaudeCodeID)
			}
		}
	}
	for _, p := range Picks() {
		if p.Provider != OwnProfile && (p.Provider != brain.ClaudeCodeID || r.Header.Get(HeaderRole) == "admin") && g.PickTrouble(p) == "" {
			add(p.ID(), p.Provider)
		}
	}
	for _, s := range workerChain() {
		p, ok := g.provider(s.provider)
		if !ok || !p.Configured() {
			continue
		}
		if _, off := g.pausedNow(p.ID, p.Key()); off {
			continue
		}
		for _, m := range []string{planner, brainstorm, worker} {
			if !isClaude(m) {
				add(m, p.ID)
			}
		}
		break
	}
	writeJSON(w, http.StatusOK, map[string]any{"object": "list", "data": list})
}

// feature names the call in the AI usage log.
func feature(agent string) string {
	agent = strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '-', r == '_':
			return r
		case r >= 'A' && r <= 'Z':
			return r + 'a' - 'A'
		}
		return -1
	}, agent)
	if agent == "" {
		agent = "other"
	}
	return "hunt-" + clip(agent, 40)
}

// clip cuts s to n bytes. Postgres takes no text with half a character in it.
func clip(s string, n int) string {
	if len(s) > n {
		s = s[:n]
	}
	return strings.ToValidUTF8(s, "")
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	b, err := marshal(v)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(b)
}

// WriteError answers with an OpenAI-style error object.
func WriteError(w http.ResponseWriter, status int, msg string) {
	kind := "server_error"
	if status < 500 {
		kind = "invalid_request_error"
	}
	writeJSON(w, status, map[string]any{"error": map[string]any{"message": msg, "type": kind, "code": strconv.Itoa(status)}})
}
