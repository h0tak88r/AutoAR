package server

import (
	"context"
	"encoding/json"
	"log"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/Autumn-27/artex/traffic"
)

// The CDP proxy passes every event of a run to its client. The observer here also
// reads which requests the pages made, and hands their shape to the traffic store:
// the recording proxy has no trace of a request that was blocked, cached or failed.
// It sends nothing to the browser, changes no frame and never makes one wait: what
// the queue does not take is dropped and counted.

// cdpHarvestEnv switches the observer off with 0, false, off or no.
const cdpHarvestEnv = "ARTEX_CDP_HARVEST"

const (
	cdpHarvestQueue      = 256
	cdpHarvestQueueBytes = 16 << 20 // an event carries the body of a POST
	cdpHarvestScopeTTL   = 30 * time.Second
)

// cdpHarvestHooks is what the observer needs of the server.
type cdpHarvestHooks struct {
	// Scope returns whether the operator allowed a host for a task.
	Scope  func(taskID int64) (func(host string) bool, error)
	Record func(taskID int64, r traffic.BrowserRequest)
}

type cdpHarvestEvent struct {
	taskID int64
	method string
	params json.RawMessage
}

type cdpHarvest struct {
	hooks cdpHarvestHooks
	now   func() time.Time
	stop  context.CancelFunc
	done  chan struct{} // closed when the worker has ended

	queue       chan cdpHarvestEvent
	queuedBytes atomic.Int64
	dropped     atomic.Int64 // events the queue did not take
	scopeErrors atomic.Int64 // scopes that could not be read

	// The scope last read, used by the worker only. The browser serves one task at a
	// time.
	scopeTask int64
	scopeAt   time.Time
	scope     func(host string) bool
}

func cdpHarvestEnabled() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(cdpHarvestEnv))) {
	case "off", "0", "false", "no":
		return false
	}
	return true
}

// newCDPHarvest starts the observer of one CDP proxy. It is nil, and every method
// of it does nothing, without hooks or when the variable turns it off.
func newCDPHarvest(parent context.Context, hooks *cdpHarvestHooks, now func() time.Time) *cdpHarvest {
	if hooks == nil || !cdpHarvestEnabled() {
		return nil
	}
	ctx, stop := context.WithCancel(parent)
	h := &cdpHarvest{hooks: *hooks, now: now, stop: stop, done: make(chan struct{}), queue: make(chan cdpHarvestEvent, cdpHarvestQueue)}
	go h.run(ctx)
	return h
}

func (h *cdpHarvest) close() {
	if h != nil {
		h.stop()
	}
}

// offer runs on the path of every event. params must not be changed afterwards.
func (h *cdpHarvest) offer(taskID int64, method string, params json.RawMessage) {
	if method != "Network.requestWillBeSent" && method != "Network.webSocketCreated" || h == nil || taskID == 0 {
		return
	}
	size := int64(len(params))
	if h.queuedBytes.Add(size) <= cdpHarvestQueueBytes {
		select {
		case h.queue <- cdpHarvestEvent{taskID, method, params}:
			return
		default:
		}
	}
	h.queuedBytes.Add(-size)
	h.dropped.Add(1)
}

func (h *cdpHarvest) run(ctx context.Context) {
	defer close(h.done)
	for {
		select {
		case <-ctx.Done():
			if d, e := h.dropped.Load(), h.scopeErrors.Load(); d > 0 || e > 0 {
				log.Printf("[browser] request observer ended: %d event(s) dropped, %d scope read(s) failed", d, e)
			}
			return
		case ev := <-h.queue:
			h.handle(ev)
			h.queuedBytes.Add(-int64(len(ev.params)))
		}
	}
}

func (h *cdpHarvest) handle(ev cdpHarvestEvent) {
	var p struct {
		Type        string `json:"type"`
		URL         string `json:"url"` // of a WebSocket
		DocumentURL string `json:"documentURL"`
		Request     struct {
			URL      string `json:"url"`
			Method   string `json:"method"`
			PostData string `json:"postData"`
		} `json:"request"`
	}
	if json.Unmarshal(ev.params, &p) != nil {
		return
	}
	r := traffic.BrowserRequest{Type: p.Type, URL: p.Request.URL, Method: p.Request.Method, Page: p.DocumentURL, PostData: p.Request.PostData, At: h.now()}
	if ev.method == "Network.webSocketCreated" {
		r = traffic.BrowserRequest{Type: "WebSocket", URL: p.URL, At: r.At}
	}
	if !h.inScope(ev.taskID, r.URL) {
		return
	}
	if !h.inScope(ev.taskID, r.Page) {
		r.Page = ""
	}
	h.hooks.Record(ev.taskID, r)
}

// inScope reports whether the host of a URL is one that the operator allowed for the
// task. A scope that cannot be read allows none until it is read again.
func (h *cdpHarvest) inScope(taskID int64, rawURL string) bool {
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" {
		return false
	}
	if now := h.now(); taskID != h.scopeTask || now.Sub(h.scopeAt) >= cdpHarvestScopeTTL {
		scope, err := h.hooks.Scope(taskID)
		if err != nil {
			h.scopeErrors.Add(1)
			scope = nil
		}
		h.scopeTask, h.scopeAt, h.scope = taskID, now, scope
	}
	return h.scope != nil && h.scope(u.Hostname())
}

// cdpHarvestTask returns the task in a holder of browserRunHolder, 0 for a run
// without a task.
func cdpHarvestTask(holder string) int64 {
	task, _, ok := strings.Cut(holder, "/")
	digits, isTask := strings.CutPrefix(task, "t")
	if !ok || !isTask {
		return 0
	}
	id, err := strconv.ParseInt(digits, 10, 64)
	if err != nil || id < 0 {
		return 0
	}
	return id
}

// cdpHarvestHooks connects the observer with the scope and the traffic store. With
// capture off no tool reads that store, so nothing is kept.
func (s *Server) cdpHarvestHooks() *cdpHarvestHooks {
	if s.m.traffic == nil {
		return nil
	}
	return &cdpHarvestHooks{
		Scope: s.cdpHarvestScope,
		Record: func(taskID int64, r traffic.BrowserRequest) {
			if s.m.TrafficEnabled() {
				s.m.traffic.RecordBrowserRequest(taskID, r)
			}
		},
	}
}

// cdpHarvestScope reads what the operator approved for the task: domains, exact hosts
// and networks, as the sandbox lets them pass.
func (s *Server) cdpHarvestScope(taskID int64) (func(host string) bool, error) {
	grants, err := s.m.pg.TaskEgressGrants(taskID)
	if err != nil {
		return nil, err
	}
	return func(host string) bool {
		return egressGranted(strings.TrimSuffix(strings.ToLower(host), "."), grants)
	}, nil
}
