package jepa

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Advice codes: why the model would hold a call back.
const (
	CodePredictedNoop  = "predicted_noop"
	CodePredictedBlock = "predicted_block"
)

const (
	exchangeQueue = 128              // recorded exchanges waiting to be read
	saveEvery     = 64               // exchanges of a task between two saves of its counts
	saveRetry     = 30 * time.Second // time without a save of its own after one that failed
	holdMemory    = 10 * time.Minute // time during which a call held once is not held again
	maxHeld       = 1024             // calls remembered as held
	breakerPause  = 5 * time.Second  // time without a call after consecutive failures of the service
	healthEvery   = 10 * time.Second // least time between two health calls
	// Hold thresholds calibrated offline on the 50,603-transition replay of
	// tasks 395-398. PNoop >= 0.95 with Uncertainty <= TauUncertain holds 17,842
	// transitions with 205 false positives (98.85% precision); PBlock never
	// rose above 0.0104 on that checkpoint, so the block branch stays dormant
	// there but remains for checkpoints that predict refusals.
	holdNoopProb  = 0.95
	holdBlockProb = 0.90
)

// Exchange is one recorded exchange, as the capture chain hands it over.
type Exchange struct {
	ID         string
	Task       int64
	Host       string
	Template   string // path of the URL with its variable parts folded
	Request    Request
	Status     int
	MIME       string
	Headers    []Header // of the response
	Body       []byte   // first bytes of the decoded response body
	Checkpoint bool     // the answer is a bot checkpoint or a filter page
}

// Call is a request a worker is about to send, once the target gate and the
// approvals have let it through.
type Call struct {
	Task     int64
	Asset    int64
	Host     string
	Template string
	Request  Request
}

// Advice is what the model says of a call before it runs.
type Advice struct {
	Hold    bool
	Code    string // CodePredictedNoop or CodePredictedBlock when Hold is set
	Score   Score
	Utility float32
	Asset   int64
	Actor   string
}

// Signal is a verified surprise: an answer the model was sure of and got
// wrong, that passed the noise gate. Every field is a number, a fixed word
// or an identifier the panel made itself.
type Signal struct {
	Task        int64
	Asset       int64
	Actor       string
	Endpoint    string // opaque name of the route
	Exchange    string // id of the archived exchange
	Code        string // one of the Code* reason codes
	Surprise    float32
	Uncertainty float32
}

// Hooks are how the engine reaches the rest of the panel. Each one may be
// nil. They are called from the engine's own goroutine or from the caller of
// Flush and Close, never while the engine holds its lock.
type Hooks struct {
	// Resolve returns the asset of a host for a task, 0 when the task has none.
	Resolve func(task int64, host string) int64
	// Signal receives a verified surprise.
	Signal func(Signal)
	// Save adds a task's new counts to its stored ones. When it returns an
	// error the engine keeps those counts and hands them over again later,
	// with what the task gathered meanwhile.
	Save func(task int64, d Delta) error
}

// Status is what the engine reports of itself. It never holds the token.
type Status struct {
	Mode                  string           `json:"mode"`
	Recording             bool             `json:"recording"`
	Service               string           `json:"service"` // off, closed, open or half_open
	LastError             string           `json:"last_error,omitempty"`
	Failures              int64            `json:"failures"`
	Model                 string           `json:"model,omitempty"`
	Trained               bool             `json:"trained"`
	TimeoutMS             int64            `json:"timeout_ms"`
	ClientFailures        int64            `json:"client_failures"`
	ClientTimeouts        int64            `json:"client_timeouts"`
	ObserveFailures       int64            `json:"observe_failures"`
	ObserveDropped        int64            `json:"observe_dropped"`
	ObserveBreakerSkips   int64            `json:"observe_breaker_skips"`
	ObserveBreakerDropped int64            `json:"observe_breaker_dropped"`
	Written               int64            `json:"transitions_written"`
	Dropped               int64            `json:"transitions_dropped"`
	Unread                int64            `json:"exchanges_dropped"`
	Totals                Counters         `json:"totals"`
	SuppressedReasons     map[string]int64 `json:"suppressed_reasons,omitempty"`
}

// Engine reads what the capture chain recorded, keeps the archive the
// trainer reads, asks the service what it thinks, and raises a signal when a
// confident prediction was wrong.
type Engine struct {
	cfg   Config
	hooks Hooks
	cl    *client // nil when the mode is off
	sink  *sink   // nil when nothing is recorded
	salt  [32]byte
	now   func() time.Time

	qmu    sync.RWMutex
	closed bool
	queue  chan Exchange
	done   chan struct{}
	unread atomic.Int64

	lastHealth            atomic.Int64
	observeFailures       atomic.Int64
	observeDropped        atomic.Int64
	observeBreakerSkips   atomic.Int64
	observeBreakerDropped atomic.Int64

	mu                sync.Mutex
	tasks             map[int64]*taskState
	total             Counters
	suppressedReasons map[string]int64     // surprises held back, by hold reason
	held              map[string]time.Time // calls held back once, until when they are let through
	evicted           map[int64]Delta      // unsaved counts of tasks the engine no longer follows
	saveAfter         time.Time            // the last save failed: the engine starts none of its own before
}

type savedDelta struct {
	task int64
	d    Delta
}

// New starts an engine for a configuration that is Enabled. root is the
// private directory of the archive: it is only used when cfg.Record is set,
// and it stays the caller's to close, after the engine.
func New(cfg Config, root *os.Root, hooks Hooks) (*Engine, error) {
	return newEngine(cfg, root, hooks, time.Now)
}

func newEngine(cfg Config, root *os.Root, hooks Hooks, now func() time.Time) (*Engine, error) {
	e := &Engine{
		cfg: cfg, hooks: hooks, now: now,
		queue: make(chan Exchange, exchangeQueue), done: make(chan struct{}),
		tasks: map[int64]*taskState{}, suppressedReasons: map[string]int64{},
		held: map[string]time.Time{}, evicted: map[int64]Delta{},
	}
	for _, reason := range suppressReasons {
		e.suppressedReasons[reason] = 0
	}
	if _, err := rand.Read(e.salt[:]); err != nil {
		return nil, err
	}
	if cfg.Mode != ModeOff {
		cl, err := newClient(cfg.URL, cfg.Token, cfg.Timeout, breakerPause)
		if err != nil {
			return nil, err
		}
		cl.now = now
		e.cl = cl
	}
	if cfg.Record {
		if root == nil {
			return nil, errors.New("jepa: recording needs a directory")
		}
		e.sink = newSink(root, now)
	}
	go e.run()
	return e, nil
}

// Close reads what is queued, saves the counts and stops the engine.
func (e *Engine) Close() {
	e.qmu.Lock()
	if e.closed {
		e.qmu.Unlock()
		return
	}
	e.closed = true
	close(e.queue)
	e.qmu.Unlock()
	<-e.done
	e.save(true)
	if e.sink != nil {
		e.sink.close()
	}
	if e.cl != nil {
		e.cl.close()
	}
}

// Observe queues one recorded exchange and returns at once. With a full
// queue the exchange is dropped and counted. The engine reads x later: the
// caller hands its slices over and does not reuse them.
func (e *Engine) Observe(x Exchange) {
	if x.Task <= 0 {
		return
	}
	e.qmu.RLock()
	defer e.qmu.RUnlock()
	if e.closed {
		return
	}
	select {
	case e.queue <- x:
	default:
		e.unread.Add(1)
	}
}

func (e *Engine) run() {
	defer close(e.done)
	for x := range e.queue {
		batch := []Exchange{x}
	fill:
		for len(batch) < maxBatch {
			select {
			case y, ok := <-e.queue:
				if !ok {
					break fill
				}
				batch = append(batch, y)
			default:
				break fill
			}
		}
		e.process(batch)
		e.save(false)
	}
}

// read is one exchange read into its cell.
type read struct {
	x       Exchange
	st      *taskState
	c       *cell
	key     cellKey
	act     Action
	prev    Observation
	next    Observation
	noop    bool
	blocked bool
	in      gateInput
}

func (e *Engine) process(batch []Exchange) {
	now := e.now()
	reads := make([]read, 0, len(batch))
	for _, x := range batch {
		var asset int64
		if e.hooks.Resolve != nil {
			asset = e.hooks.Resolve(x.Task, x.Host)
		}
		act, echo := ActionOf(x.Request)
		sh := ShapeOf(x.Status, x.MIME, x.Headers, x.Body, echo)
		block := BlockOf(x.Status, x.Checkpoint)
		r := read{
			x: x, act: act, blocked: block != BlockNone,
			key: cellKey{asset, e.actorOf(x.Request.Headers), endpointKey(x.Request.Method, x.Host, x.Template)},
		}
		e.mu.Lock()
		r.st = e.task(x.Task, now)
		r.prev, r.next, r.noop, r.in, r.c = r.st.step(r.key, sh, x.Status, act.AuthTier, block)
		r.st.unsaved.Counters.Observed++
		e.total.Observed++
		e.mu.Unlock()
		if e.sink != nil {
			e.sink.offer(Transition{
				V: WireVersion, TS: now.Unix(), Task: x.Task, Host: plain(strings.ToLower(x.Host), 255),
				Exchange: plain(x.ID, 64), Obs: r.prev, Act: act, Next: r.next,
				Creds: CredentialsOf(x.Request.Headers, x.Headers), Blocked: r.blocked, Noop: r.noop,
			})
		}
		reads = append(reads, r)
	}
	if e.cl == nil {
		return
	}
	items := make([]observeItem, len(reads))
	for i, r := range reads {
		items[i] = observeItem{Obs: r.prev, Act: r.act, Next: r.next}
	}
	outs, info, err := e.cl.observe(context.Background(), items)
	if err != nil {
		if errors.Is(err, errUnavailable) {
			e.observeBreakerSkips.Add(1)
			e.observeBreakerDropped.Add(int64(len(reads)))
		} else {
			e.observeFailures.Add(1)
			e.observeDropped.Add(int64(len(reads)))
		}
		return
	}
	if !info.Trained {
		return
	}
	var signals []Signal
	e.mu.Lock()
	for i, out := range outs {
		r := &reads[i]
		if e.tasks[r.x.Task] != r.st {
			continue // the task left the engine in the meantime
		}
		r.st.unsaved.Calibration.add(out, r.noop, r.blocked)
		if out.Surprise < e.cfg.TauSurprise || out.Uncertainty > e.cfg.TauUncertain {
			continue
		}
		if reason := r.st.hold(r.key, r.c, r.in, now); reason != "" {
			r.st.unsaved.Counters.Suppressed++
			e.total.Suppressed++
			e.suppressedReasons[reason]++
			continue
		}
		r.st.spend(r.key, r.c, now)
		r.st.unsaved.Counters.Surprises++
		e.total.Surprises++
		signals = append(signals, Signal{
			Task: r.x.Task, Asset: r.key.asset, Actor: r.key.actor, Endpoint: r.key.endpoint,
			Exchange: plain(r.x.ID, 64), Code: r.in.code, Surprise: out.Surprise, Uncertainty: out.Uncertainty,
		})
	}
	e.mu.Unlock()
	if e.hooks.Signal != nil {
		for _, s := range signals {
			e.hooks.Signal(s)
		}
	}
}

// Utility is the worth of running a call, from what the model predicts of
// it: what it would change and what it would teach, less the odds that the
// target refuses it or that nothing happens.
func Utility(s Score) float32 {
	return s.Shift + s.Uncertainty - s.PBlock - s.PNoop
}

// shouldHold is the calibrated gate on the model probabilities: a confident
// no-op or refusal prediction holds the call back, while Uncertainty keeps its
// own upper bound at the caller. Utility remains reported for diagnostics.
func shouldHold(s Score) bool {
	if s.PBlock >= holdBlockProb && s.PBlock > s.PNoop {
		return true
	}
	return s.PNoop >= holdNoopProb
}

// Advise asks the model about a call before it runs. ok is false when the
// model has nothing to say: the mode is not active, the call names no asset
// of its task, the service is down, slow or untrained, the same call was
// already held back once, or the task used up its holds. A held call is not a
// refused one: the caller lets its repeat through.
func (e *Engine) Advise(ctx context.Context, c Call) (adv Advice, ok bool) {
	if e.cfg.Mode != ModeActive || c.Task <= 0 || c.Asset <= 0 {
		return Advice{}, false
	}
	act, _ := ActionOf(c.Request)
	key := cellKey{c.Asset, e.actorOf(c.Request.Headers), endpointKey(c.Request.Method, c.Host, c.Template)}
	raw, _ := json.Marshal(act)
	repeat := hashKey(strings.Join([]string{
		strconv.FormatInt(c.Task, 10), strconv.FormatInt(key.asset, 10), key.actor, key.endpoint, string(raw),
	}, "\x00"))
	now := e.now()
	obs := blank(key, act.AuthTier)
	e.mu.Lock()
	if until, again := e.held[repeat]; again && now.Before(until) {
		e.mu.Unlock()
		return Advice{}, false
	}
	if st := e.tasks[c.Task]; st != nil {
		if st.holds >= maxHoldsPerTask {
			// A model that would hold every call costs a task a bounded number of them.
			e.mu.Unlock()
			return Advice{}, false
		}
		if cl := st.cells[key]; cl != nil && cl.visits > 0 {
			obs = cl.last
		}
	}
	e.mu.Unlock()

	scores, info, err := e.cl.scoreBatch(ctx, []scoreItem{{Obs: obs, Act: act}})
	if err != nil || !info.Trained {
		return Advice{}, false
	}
	adv = Advice{Score: scores[0], Utility: Utility(scores[0]), Asset: key.asset, Actor: key.actor}
	adv.Hold = adv.Score.Uncertainty <= e.cfg.TauUncertain && shouldHold(adv.Score)

	now = e.now()
	e.mu.Lock()
	defer e.mu.Unlock()
	st := e.task(c.Task, now)
	st.unsaved.Counters.Advised++
	e.total.Advised++
	if !adv.Hold {
		return adv, true
	}
	if until, again := e.held[repeat]; again && now.Before(until) {
		// Another call for the same request claimed the one-time hold while
		// this one was being scored: let this call run.
		adv.Hold = false
		return adv, true
	}
	if len(e.held) >= maxHeld {
		for k, until := range e.held {
			if !now.Before(until) {
				delete(e.held, k)
			}
		}
	}
	if len(e.held) >= maxHeld || st.holds >= maxHoldsPerTask {
		// Nothing would remember that this call was held, or calls scored at
		// the same time used the last holds of the task: let it run.
		adv.Hold = false
		return adv, true
	}
	e.held[repeat] = now.Add(holdMemory)
	st.holds++
	if adv.Score.PBlock >= holdBlockProb && adv.Score.PBlock > adv.Score.PNoop {
		adv.Code = CodePredictedBlock
		st.unsaved.Counters.PrunedBlock++
		e.total.PrunedBlock++
	} else {
		adv.Code = CodePredictedNoop
		st.unsaved.Counters.PrunedNoop++
		e.total.PrunedNoop++
	}
	return adv, true
}

// Flush saves the counts of a task now, so that a reader of the stored ones
// sees them up to date.
func (e *Engine) Flush(task int64) {
	e.mu.Lock()
	d := e.evicted[task]
	delete(e.evicted, task)
	if st := e.tasks[task]; st != nil {
		d, st.unsaved = d.plus(st.unsaved), Delta{}
	}
	e.mu.Unlock()
	if d != (Delta{}) {
		e.hand([]savedDelta{{task, d}})
	}
}

// Status reports the state of the engine. It asks the service for its
// health at most once every healthEvery, so that the state shown follows
// the service even when no traffic flows.
func (e *Engine) Status(ctx context.Context) Status {
	s := Status{
		Mode: e.cfg.Mode, Recording: e.sink != nil, Service: "off",
		TimeoutMS: e.cfg.Timeout.Milliseconds(), Unread: e.unread.Load(),
	}
	if e.sink != nil {
		s.Written, s.Dropped = e.sink.written.Load(), e.sink.dropped.Load()
	}
	if e.cl != nil {
		now := e.now()
		if last := e.lastHealth.Load(); now.UnixNano()-last >= int64(healthEvery) && e.lastHealth.CompareAndSwap(last, now.UnixNano()) {
			_ = e.cl.health(ctx)
		}
		s.Service, s.LastError = e.cl.snapshot(now)
		s.Failures = e.cl.br.failures.Load()
		s.ClientFailures, s.ClientTimeouts = e.cl.stats()
		if info := e.cl.info.Load(); info != nil {
			s.Model, s.Trained = info.Model, info.Trained
		}
	}
	s.ObserveFailures = e.observeFailures.Load()
	s.ObserveDropped = e.observeDropped.Load()
	s.ObserveBreakerSkips = e.observeBreakerSkips.Load()
	s.ObserveBreakerDropped = e.observeBreakerDropped.Load()
	e.mu.Lock()
	s.Totals = e.total
	s.SuppressedReasons = make(map[string]int64, len(e.suppressedReasons))
	for reason, n := range e.suppressedReasons {
		s.SuppressedReasons[reason] = n
	}
	e.mu.Unlock()
	return s
}

// task returns the state of a task, making room for it when the engine
// already follows maxTasks of them. e.mu is held.
func (e *Engine) task(id int64, now time.Time) *taskState {
	st := e.tasks[id]
	if st == nil {
		if len(e.tasks) >= maxTasks {
			oldest := int64(0)
			for k, v := range e.tasks {
				if oldest == 0 || v.used.Before(e.tasks[oldest].used) {
					oldest = k
				}
			}
			if d := e.tasks[oldest].unsaved; d != (Delta{}) {
				e.evicted[oldest] = e.evicted[oldest].plus(d)
			}
			delete(e.tasks, oldest)
		}
		st = newTaskState()
		e.tasks[id] = st
	}
	st.used = now
	return st
}

// save hands the unsaved counts to the Save hook: those of every task when
// all is set, otherwise those of the tasks that gathered enough of them and
// of the tasks the engine no longer follows. Without all it does nothing for
// saveRetry after a save that failed: a store that is down is not asked again
// after every batch.
func (e *Engine) save(all bool) {
	e.mu.Lock()
	if !all && e.now().Before(e.saveAfter) {
		e.mu.Unlock()
		return
	}
	var out []savedDelta
	for id, d := range e.evicted {
		out = append(out, savedDelta{id, d})
	}
	clear(e.evicted)
	for id, st := range e.tasks {
		if d := st.unsaved; d != (Delta{}) && (all || d.Counters.Observed >= saveEvery) {
			out = append(out, savedDelta{id, d})
			st.unsaved = Delta{}
		}
	}
	e.mu.Unlock()
	e.hand(out)
}

// hand gives each of out to the Save hook, without the lock. When the hook
// fails, the store is not asked for the rest: what was not saved goes back to
// the engine, added to what its task gathered meanwhile, or kept aside when
// the engine no longer follows the task, and the next save hands it over
// again. Counts are moved, never copied, and added, never written over, so
// each reaches the store once. One case stays open: a save that failed after
// the store had applied it is counted twice, which only a key per save would
// rule out.
func (e *Engine) hand(out []savedDelta) {
	if e.hooks.Save == nil {
		return
	}
	for i, s := range out {
		if e.hooks.Save(s.task, s.d) == nil {
			continue
		}
		e.mu.Lock()
		for _, s := range out[i:] {
			if st := e.tasks[s.task]; st != nil {
				st.unsaved = st.unsaved.plus(s.d)
			} else {
				e.evicted[s.task] = e.evicted[s.task].plus(s.d)
			}
		}
		e.saveAfter = e.now().Add(saveRetry)
		e.mu.Unlock()
		return
	}
}

// actorOf names who sent a request without keeping what proves it: "anon"
// without credentials, otherwise a keyed hash of the Authorization header
// or API key, or of the cookies when there is neither. The key is drawn at
// start and never stored, so the name says nothing of the credentials and
// two runs of the panel give two names to the same actor.
func (e *Engine) actorOf(headers []Header) string {
	var direct, cookies []string
	for _, h := range headers {
		switch strings.ToLower(strings.TrimSpace(h.Name)) {
		case "authorization", "x-api-key":
			direct = append(direct, strings.TrimSpace(h.Value))
		case "cookie":
			for pair := range strings.SplitSeq(h.Value, ";") {
				if pair = strings.TrimSpace(pair); pair != "" {
					cookies = append(cookies, pair)
				}
			}
		}
	}
	material := direct
	if len(material) == 0 {
		material = cookies
	}
	if len(material) == 0 {
		return ActorAnon
	}
	slices.Sort(material)
	mac := hmac.New(sha256.New, e.salt[:])
	mac.Write([]byte(strings.Join(material, "\n")))
	return "a-" + hex.EncodeToString(mac.Sum(nil)[:6])
}

// endpointKey is the opaque name of a route: no part of the URL can be read
// back from it.
func endpointKey(method, host, template string) string {
	return hashKey(methodName(method) + " " + strings.ToLower(host) + " " + template)
}
