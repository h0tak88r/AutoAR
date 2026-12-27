package traffic

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/egress"
	"github.com/Autumn-27/artex/jepa"
	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
)

const (
	// BashPreemptRepeatEnv configures how many consecutive stagnant responses
	// on one endpoint stop an active Bash tool call. Set to 0 or "off" to
	// disable Bash loop preemption.
	BashPreemptRepeatEnv     = "ARTEX_BASH_PREEMPT_REPEAT"
	defaultBashPreemptRepeat = 80
	bashPreemptDurationKeep  = 64
	bashPreemptLatencyWarmup = 8
	bashPreemptMaxEndpoints  = 64
	bashPreemptMaxBodyBytes  = 64 << 10 // matches Observed body cap
	bashCallOwnersKeep       = 4096
)

// BashPreemptRepeat returns ARTEX_BASH_PREEMPT_REPEAT, returning 0 when
// explicitly disabled ("0" or "off") and defaulting to 80 when unset or invalid.
func BashPreemptRepeat() int {
	raw := strings.TrimSpace(os.Getenv(BashPreemptRepeatEnv))
	if raw == "" {
		return defaultBashPreemptRepeat
	}
	if raw == "0" || strings.EqualFold(raw, "off") {
		return 0
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 1 || n > 1000000 {
		return defaultBashPreemptRepeat
	}
	return n
}

func validBashCallToken(s string) bool {
	if len(s) < 16 || len(s) > 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func newBashCallToken() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic("traffic: crypto/rand failed: " + err.Error())
	}
	return hex.EncodeToString(b[:])
}

type bashEndpointKey struct {
	Host     string
	Method   string
	Template string
}

func bashKeyFor(method string, u *url.URL) (bashEndpointKey, bool) {
	if u == nil || strings.TrimSpace(u.Host) == "" {
		return bashEndpointKey{}, false
	}
	return bashEndpointKey{
		Host:     strings.ToLower(strings.TrimSpace(u.Host)),
		Method:   strings.ToUpper(strings.TrimSpace(method)),
		Template: db.TemplatePath(u.EscapedPath()),
	}, true
}

// BashLoopSample is one response attributed to a task and active Bash call.
// It carries no request headers or query string.
type BashLoopSample struct {
	TaskID        string
	CallToken     string
	ExchangeID    string
	Method        string
	Host          string
	Template      string
	Status        int
	ContentType   string
	Header        http.Header
	Body          []byte
	BodyTruncated bool
	DurationMS    int64
}

type bashEndpointState struct {
	has           bool
	status        int
	skeleton      string
	headerFP      string
	location      string
	body          []byte
	contentType   string
	bodyTruncated bool
	lastExchange  string
	lastSeq       uint64
	streak        int
	durations     []int64
}

type bashPreemptInfo struct {
	Key        bashEndpointKey
	Status     int
	Skeleton   string
	HeaderFP   string
	Count      int
	Threshold  int
	ExchangeID string
}

// BashLoopCall is the handle for one active Bash tool call tracked by BashLoopGuard.
type BashLoopCall struct {
	token     string
	guard     *BashLoopGuard
	taskID    string
	cancel    func()
	finished  bool
	endpoints map[bashEndpointKey]*bashEndpointState
	preempted map[bashEndpointKey]bashPreemptInfo
	primary   *bashPreemptInfo
	notes     []string            // told to the agent with the result of the call
	noted     map[string]struct{} // keys of these notes
	stopped   map[string]struct{} // hosts (egress.HostKey) a not-found storm closed to the call
	parallel  bool                // runs code that sends requests in parallel (wire_hints.go)
	sent      map[uint64]int      // changing requests of such a call
	own       ownExchanges        // AutoAR (autoar_own.go)
}

// Token returns the per-call hex attribution token for this Bash call.
func (c *BashLoopCall) Token() string {
	if c == nil {
		return ""
	}
	return c.token
}

// BashLoopGuard tracks active Bash tool calls and their stagnant response
// streaks. The recording proxy feeds it responses attributed to a specific
// Bash call; once an active call crosses the threshold on one endpoint the
// guard invokes that call's cancel callback and answers its later requests on
// that endpoint with a synthetic 429 instead of forwarding the HTTP request
// upstream.
type BashLoopGuard struct {
	mu      sync.Mutex
	repeat  int
	seq     uint64
	enabled bool
	tellOwn bool // AutoAR (autoar_own.go)
	calls   map[string]map[string]*BashLoopCall

	// owners says which intent started a call. It outlives the call: a command
	// left in the background still belongs to its intent.
	owners     map[string]int64 // task + "\x00" + token
	ownerOrder []string         // oldest first, at most bashCallOwnersKeep
}

// SetCaptureEnabled updates whether traffic capture is active. Disabling
// drops all active call state so re-enabling cannot revive an old streak or
// synthetic refusal.
func (g *BashLoopGuard) SetCaptureEnabled(on bool) {
	if g == nil {
		return
	}
	g.mu.Lock()
	g.enabled = on
	if !on {
		g.calls = map[string]map[string]*BashLoopCall{}
	}
	g.mu.Unlock()
}

// ResetCalls drops every registered call and its preemption state.
func (g *BashLoopGuard) ResetCalls() {
	if g == nil {
		return
	}
	g.mu.Lock()
	g.calls = map[string]map[string]*BashLoopCall{}
	g.mu.Unlock()
}

// NewBashLoopGuard builds a guard using BashPreemptRepeat.
func NewBashLoopGuard() *BashLoopGuard {
	return newBashLoopGuard(BashPreemptRepeat())
}

// BashLoopGuard returns this Traffic's guard, creating it on first use.
func (t *Traffic) BashLoopGuard() *BashLoopGuard {
	if t == nil {
		return nil
	}
	if g := t.bashLoop.Load(); g != nil {
		return g
	}
	t.bashLoopOnce.Do(func() {
		t.bashLoop.Store(NewBashLoopGuard())
	})
	return t.bashLoop.Load()
}

func (t *Traffic) bashLoopGuardIfSet() *BashLoopGuard {
	if t == nil {
		return nil
	}
	return t.bashLoop.Load()
}

// newEndpointLocked returns a fresh endpoint state for key, evicting the least
// recently observed endpoint when the call already holds the configured cap.
// Callers hold g.mu.
func (g *BashLoopGuard) newEndpointLocked(call *BashLoopCall, key bashEndpointKey) *bashEndpointState {
	if len(call.endpoints) >= bashPreemptMaxEndpoints {
		var oldestKey bashEndpointKey
		var oldestSeq uint64
		first := true
		for k, v := range call.endpoints {
			if first || v.lastSeq < oldestSeq {
				oldestKey, oldestSeq, first = k, v.lastSeq, false
			}
		}
		if !first {
			delete(call.endpoints, oldestKey)
		}
	}
	st := &bashEndpointState{}
	call.endpoints[key] = st
	return st
}

func newBashLoopGuard(repeat int) *BashLoopGuard {
	if repeat < 0 {
		repeat = defaultBashPreemptRepeat
	}
	return &BashLoopGuard{
		repeat:  repeat,
		enabled: true,
		calls:   map[string]map[string]*BashLoopCall{},
	}
}

// BeginBashCall registers an active Bash call for taskID and returns its
// handle with a cryptographically random callToken. cancel is called at most
// once when the call crosses the repeat threshold on an endpoint. Returns nil
// when capture or loop preemption is disabled.
func (g *BashLoopGuard) BeginBashCall(taskID string, cancel func()) *BashLoopCall {
	if g == nil {
		return nil
	}
	taskID = strings.TrimSpace(taskID)
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.enabled || g.repeat <= 0 {
		return nil
	}
	token := newBashCallToken()
	call := &BashLoopCall{
		token:     token,
		guard:     g,
		taskID:    taskID,
		cancel:    cancel,
		endpoints: map[bashEndpointKey]*bashEndpointState{},
		preempted: map[bashEndpointKey]bashPreemptInfo{},
	}
	if taskID != "" {
		if g.calls == nil {
			g.calls = map[string]map[string]*BashLoopCall{}
		}
		if g.calls[taskID] == nil {
			g.calls[taskID] = map[string]*BashLoopCall{}
		}
		g.calls[taskID][token] = call
	}
	return call
}

// BeginBashCallForIntent is BeginBashCall for a call that the intent intentID of
// the task makes, so that IntentOf can name it from the token.
func (g *BashLoopGuard) BeginBashCallForIntent(taskID string, intentID int64, cancel func()) *BashLoopCall {
	call := g.BeginBashCall(taskID, cancel)
	if call == nil || call.taskID == "" || intentID <= 0 {
		return call
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.owners == nil {
		g.owners = map[string]int64{}
	}
	if len(g.ownerOrder) >= bashCallOwnersKeep {
		delete(g.owners, g.ownerOrder[0])
		g.ownerOrder = g.ownerOrder[1:]
	}
	key := call.taskID + "\x00" + call.token
	g.owners[key] = intentID
	g.ownerOrder = append(g.ownerOrder, key)
	return call
}

// IntentOf returns the intent whose Bash call the token names, 0 when unknown.
func (g *BashLoopGuard) IntentOf(taskID, callToken string) int64 {
	if g == nil || taskID == "" || callToken == "" {
		return 0
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.owners[taskID+"\x00"+callToken]
}

// Finish unregisters the call and returns its compact preemption digest when
// the call was preempted, or "" otherwise.
func (c *BashLoopCall) Finish() string {
	if c == nil || c.guard == nil {
		return ""
	}
	g := c.guard
	g.mu.Lock()
	defer g.mu.Unlock()
	if c.finished {
		return ""
	}
	c.finished = true
	if calls := g.calls[c.taskID]; calls != nil {
		delete(calls, c.token)
		if len(calls) == 0 {
			delete(g.calls, c.taskID)
		}
	}
	notes := c.notes
	if c.primary != nil {
		notes = append([]string{bashPreemptDigest(*c.primary)}, notes...)
	}
	if own := c.own.note(); own != "" { // AutoAR
		notes = append(notes, own)
	}
	return strings.Join(notes, "\n")
}

// addNote adds text to the result of an active Bash call, once per key. It reports
// whether the call is still active.
func (g *BashLoopGuard) addNote(taskID, callToken, key, text string) bool {
	if g == nil {
		return false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	call := g.calls[taskID][callToken]
	if call != nil {
		call.note(key, text)
	}
	return call != nil
}

func (c *BashLoopCall) note(key, text string) {
	if _, ok := c.noted[key]; ok {
		return
	}
	if c.noted == nil {
		c.noted = map[string]struct{}{}
	}
	c.noted[key] = struct{}{}
	c.notes = append(c.notes, text)
}

// stopCall stops an active Bash call and answers what it still sends to host.
func (g *BashLoopGuard) stopCall(taskID, callToken, host, text string) {
	if g == nil {
		return
	}
	g.mu.Lock()
	call := g.calls[taskID][callToken]
	if call == nil {
		g.mu.Unlock()
		return
	}
	call.note("stop "+host, text)
	if call.stopped == nil {
		call.stopped = map[string]struct{}{}
	}
	call.stopped[host] = struct{}{}
	cancel := call.cancel
	call.cancel = nil
	g.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

func (g *BashLoopGuard) hasActiveCall(taskID, callToken string) bool {
	if g == nil || taskID == "" || callToken == "" {
		return false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.enabled || g.repeat <= 0 {
		return false
	}
	call := g.calls[taskID][callToken]
	return call != nil && !call.finished
}

// ResetEndpoint clears tracked streak state for one endpoint of an active Bash
// call, for example when a proxy rewrite rule modified the exchange.
func (g *BashLoopGuard) ResetEndpoint(taskID, callToken, method string, u *url.URL) {
	if g == nil {
		return
	}
	taskID = strings.TrimSpace(taskID)
	callToken = strings.TrimSpace(callToken)
	if taskID == "" || callToken == "" {
		return
	}
	key, ok := bashKeyFor(method, u)
	if !ok {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.enabled || g.repeat <= 0 {
		return
	}
	call := g.calls[taskID][callToken]
	if call == nil || call.finished || call.primary != nil {
		return
	}
	delete(call.endpoints, key)
}

// ObserveResponse records one response against only the matching active Bash
// call (taskID, CallToken) and preempts it when one endpoint reaches the
// configured threshold.
func (g *BashLoopGuard) ObserveResponse(s BashLoopSample) {
	if g == nil {
		return
	}
	taskID := strings.TrimSpace(s.TaskID)
	callToken := strings.TrimSpace(s.CallToken)
	if taskID == "" || callToken == "" {
		return
	}
	key := bashEndpointKey{
		Host:     strings.ToLower(strings.TrimSpace(s.Host)),
		Method:   strings.ToUpper(strings.TrimSpace(s.Method)),
		Template: strings.TrimSpace(s.Template),
	}
	if key.Host == "" {
		return
	}
	if !g.hasActiveCall(taskID, callToken) {
		return
	}
	mime := strings.TrimSpace(s.ContentType)
	if mime == "" && s.Header != nil {
		mime = s.Header.Get("Content-Type")
	}
	location := ""
	if s.Header != nil {
		location = s.Header.Get("Location")
	}
	sh := jepa.ShapeOf(s.Status, mime, jepaHeaders(s.Header), s.Body, nil)

	var cancelFn func()
	g.mu.Lock()
	if g.enabled && g.repeat > 0 {
		call := g.calls[taskID][callToken]
		if call != nil && !call.finished && call.primary == nil {
			st := call.endpoints[key]
			if st == nil {
				st = g.newEndpointLocked(call, key)
			}
			g.seq++
			st.lastSeq = g.seq
			bodyTruncated := s.BodyTruncated
			curBody := s.Body
			if len(curBody) > bashPreemptMaxBodyBytes {
				curBody = curBody[:bashPreemptMaxBodyBytes]
				bodyTruncated = true
			}
			sigChanged := !st.has || st.status != s.Status || st.skeleton != sh.Skeleton || st.headerFP != sh.HeaderFP
			novel := sigChanged
			if !novel && s.Status >= 300 && s.Status < 400 && st.location != location {
				novel = true
			}
			if !novel && ((s.Status >= 200 && s.Status < 300) || (s.Status >= 400 && s.Status < 600)) && st.status == s.Status && st.skeleton == sh.Skeleton {
				if bodyTruncated || st.bodyTruncated {
					// A truncated body cannot prove the response is unchanged, so it
					// breaks the stagnant streak instead of counting toward it.
					novel = true
				} else {
					delta := CompactOKValues(st.body, curBody, mime)
					if len(delta.ChangedFields) > 0 || delta.Truncated {
						novel = true
					}
				}
			}
			if !novel && len(st.durations) >= bashPreemptLatencyWarmup {
				med := medianOf(st.durations)
				limit := med * 3
				if alt := med + 250; alt > limit {
					limit = alt
				}
				if s.DurationMS > limit {
					novel = true
				}
			}
			st.durations = appendBoundedDuration(st.durations, s.DurationMS, bashPreemptDurationKeep)
			if sigChanged {
				st.streak = 1
			} else if novel {
				st.streak = 0
			} else {
				st.streak++
			}
			st.has = true
			st.status = s.Status
			st.skeleton = sh.Skeleton
			st.headerFP = sh.HeaderFP
			st.location = location
			st.body = append(st.body[:0], curBody...)
			st.contentType = mime
			st.bodyTruncated = bodyTruncated
			st.lastExchange = s.ExchangeID
			if st.streak >= g.repeat {
				// The delay of a time-based extraction is its answer: only the
				// answers since it last changed speed are identical.
				if run, oracle := latencyRun(st.durations); oracle {
					st.streak = min(st.streak, run)
				}
			}
			if st.streak >= g.repeat {
				info := bashPreemptInfo{
					Key: key, Status: s.Status, Skeleton: sh.Skeleton, HeaderFP: sh.HeaderFP,
					Count: st.streak, Threshold: g.repeat, ExchangeID: s.ExchangeID,
				}
				call.preempted[key] = info
				cp := info
				call.primary = &cp
				cancelFn = call.cancel
				call.cancel = nil
			}
		}
	}
	g.mu.Unlock()
	if cancelFn != nil {
		cancelFn()
	}
}

// PreemptResponse returns the synthetic 429 for a request on an endpoint where
// the specific active Bash call (taskID, callToken) was preempted, or nil.
func (g *BashLoopGuard) PreemptResponse(taskID, callToken, method string, u *url.URL) *mproxy.Response {
	if g == nil {
		return nil
	}
	taskID = strings.TrimSpace(taskID)
	callToken = strings.TrimSpace(callToken)
	if taskID == "" || callToken == "" {
		return nil
	}
	key, ok := bashKeyFor(method, u)
	if !ok {
		return nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.enabled || g.repeat <= 0 {
		return nil
	}
	call := g.calls[taskID][callToken]
	if call == nil || call.finished {
		return nil
	}
	if info, ok := call.preempted[key]; ok {
		return proxyRefusal(fmt.Sprintf("[ARTEX-PROXY: loop preempted after %d identical responses]", info.Threshold))
	}
	if _, ok := call.stopped[egress.HostKey(u)]; ok {
		return proxyRefusal("[ARTEX-PROXY: command stopped, not-found storm]")
	}
	return nil
}

// proxyRefusal answers a request that is not forwarded to the target.
func proxyRefusal(body string) *mproxy.Response {
	return &mproxy.Response{
		StatusCode: http.StatusTooManyRequests,
		Header: http.Header{
			"Content-Type":   []string{"text/plain; charset=utf-8"},
			"Content-Length": []string{strconv.Itoa(len(body))},
		},
		Body: []byte(body),
	}
}

// observeRecorded feeds one recorded proxy exchange into the guard.
func (g *BashLoopGuard) observeRecorded(id, taskID, callToken string, rq requestView, rs responseView, durationMs int64) {
	if g == nil || id == "" || taskID == "" || callToken == "" || rq.url == nil {
		return
	}
	key, ok := bashKeyFor(rq.method, rq.url)
	if !ok {
		return
	}
	if !g.hasActiveCall(taskID, callToken) {
		return
	}
	body, truncated := observedBodyWithTruncation(rs.header, rs.body)
	mime := ""
	if rs.header != nil {
		mime = rs.header.Get("Content-Type")
	}
	g.ObserveResponse(BashLoopSample{
		TaskID: taskID, CallToken: callToken, ExchangeID: id, Method: key.Method, Host: key.Host, Template: key.Template,
		Status: rs.status, ContentType: mime, Header: rs.header, Body: body, BodyTruncated: truncated,
		DurationMS: durationMs,
	})
}

func jepaHeaders(h http.Header) []jepa.Header {
	if len(h) == 0 {
		return nil
	}
	keys := make([]string, 0, len(h))
	for k := range h {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var out []jepa.Header
	for _, k := range keys {
		for _, v := range h[k] {
			out = append(out, jepa.Header{Name: k, Value: v})
		}
	}
	return out
}

func appendBoundedDuration(values []int64, v int64, max int) []int64 {
	if max < 1 {
		max = 1
	}
	if len(values) >= max {
		copy(values, values[len(values)-max+1:])
		values = values[:max-1]
	}
	return append(values, v)
}

func bashPreemptDigest(info bashPreemptInfo) string {
	method := boundedOneLine(info.Key.Method, 16)
	template := boundedOneLine(info.Key.Template, 120)
	host := boundedOneLine(info.Key.Host, 120)
	skeleton := boundedOneLine(info.Skeleton, 64)
	exchange := boundedOneLine(info.ExchangeID, 32)
	return fmt.Sprintf("[ARTEX proxy loop preemption] Endpoint %s %s%s stagnated for %d identical responses (status %d, skeleton %s, last exchange_id %s). The Bash command was stopped; change angle or input instead of repeating it, and record a negative fact if this direction is exhausted.",
		method, host, template, info.Count, info.Status, skeleton, exchange)
}

func boundedOneLine(s string, max int) string {
	s = strings.Join(strings.Fields(s), " ")
	if max <= 0 {
		return s
	}
	runes := []rune(s)
	if len(runes) > max {
		return string(runes[:max])
	}
	return s
}
