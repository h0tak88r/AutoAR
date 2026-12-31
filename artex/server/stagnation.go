package server

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/jepa"
	"github.com/Autumn-27/artex/sandbox"
	"github.com/Autumn-27/artex/traffic"
)

// egressAuditScanEvery bounds how often the incremental egress audit reader
// looks for new transport failures.
const egressAuditScanEvery = 500 * time.Millisecond

// linkWarning is one asynchronous advisory produced by the traffic observer.
type linkWarning struct {
	stagnation *traffic.StagnationEvent
	health     *traffic.TargetHealthEvent
}

// stagnationLink connects the traffic observer to the stagnation and
// target-health trackers and dispatches warnings asynchronously, keeping the
// capture path non-blocking.
type stagnationLink struct {
	m       *Manager
	tracker *traffic.StagnationTracker
	health  *traffic.TargetHealthTracker
	mu      sync.Mutex
	queue   []linkWarning
	wake    chan struct{}
	sem     chan struct{}
	wg      sync.WaitGroup
	done    chan struct{}
	closed  bool

	onUnreachable func(traffic.TargetHealthEvent)

	auditMu      sync.Mutex
	auditCursors map[string]*egressAuditCursor
	auditStop    chan struct{}
	auditWG      sync.WaitGroup

	banResets map[string]uint64 // auditLoop only: resumes seen per banned task
	banScans  int
}

func newStagnationLink(m *Manager, tracker *traffic.StagnationTracker) *stagnationLink {
	l := &stagnationLink{
		m: m, tracker: tracker, health: traffic.NewTargetHealthTracker(),
		wake: make(chan struct{}, 1), sem: make(chan struct{}, 4), done: make(chan struct{}),
		auditCursors: map[string]*egressAuditCursor{}, auditStop: make(chan struct{}),
	}
	if m != nil {
		for _, t := range m.List() {
			if t != nil && t.ID != "" {
				l.markStartupTask(t.ID)
			}
		}
	}
	go l.run()
	l.auditWG.Add(1)
	go l.auditLoop()
	return l
}

func (l *stagnationLink) signalLocked() {
	select {
	case l.wake <- struct{}{}:
	default:
	}
}

func (l *stagnationLink) run() {
	defer close(l.done)
	for {
		l.mu.Lock()
		if len(l.queue) == 0 {
			if l.closed {
				l.mu.Unlock()
				return
			}
			l.mu.Unlock()
			<-l.wake
			continue
		}
		w := l.queue[0]
		l.queue = l.queue[1:]
		l.mu.Unlock()
		l.sem <- struct{}{}
		go func(w linkWarning) {
			defer func() {
				<-l.sem
				l.wg.Done()
			}()
			l.handleQueued(w)
		}(w)
	}
}

func (l *stagnationLink) auditLoop() {
	defer l.auditWG.Done()
	l.scanEgressAudit()
	ticker := time.NewTicker(egressAuditScanEvery)
	defer ticker.Stop()
	for {
		select {
		case <-l.auditStop:
			return
		case <-ticker.C:
			l.scanEgressAudit()
			l.scanBans()
		}
	}
}

func (l *stagnationLink) stop() {
	if l == nil {
		return
	}
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		<-l.done
		l.auditWG.Wait()
		l.wg.Wait()
		return
	}
	l.closed = true
	close(l.auditStop)
	l.signalLocked()
	l.mu.Unlock()
	<-l.done
	l.auditWG.Wait()
	l.wg.Wait()
}

func (l *stagnationLink) wait() {
	l.wg.Wait()
}

func (l *stagnationLink) setUnreachableHandler(fn func(traffic.TargetHealthEvent)) {
	if l == nil {
		return
	}
	l.mu.Lock()
	l.onUnreachable = fn
	l.mu.Unlock()
}

func (l *stagnationLink) unreachableHandler() func(traffic.TargetHealthEvent) {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.onUnreachable
}

// startStagnation attaches the detector to the traffic observer. It runs
// independently of JEPA and does nothing when there is no traffic store.
func (m *Manager) startStagnation() {
	if m.traffic == nil {
		return
	}
	l := newStagnationLink(m, traffic.NewStagnationTracker(0))
	m.stagnation = l
	m.traffic.AddObserver(l.observed)
	m.traffic.AddTransportObserver(l.observedTransport)
}

// bashLoopHooks registers the Bash calls of an intent with the recording proxy.
func bashLoopHooks(tr *traffic.Traffic) agent.BashLoopHooks {
	return agent.BashLoopHooks{Begin: func(taskID string, intentID int64, cancel func()) agent.BashLoopSession {
		call := tr.BashLoopGuard().BeginBashCallForIntent(taskID, intentID, cancel)
		if call == nil {
			return agent.BashLoopSession{}
		}
		tok := call.Token()
		return agent.BashLoopSession{
			CallToken: tok,
			ProxyURL: func(rawURL string) string {
				return tr.BashCallProxyURL(rawURL, taskID, tok)
			},
			Command: func(command string) { tr.ObserveBashCommand(call, command) },
			Finish:  call.Finish,
		}
	}}
}

// markStartupTask records a task loaded from persistence at server startup so
// its existing egress audit history is skipped; tasks created after startup are
// read from offset zero by scanEgressAudit.
func (l *stagnationLink) markStartupTask(id string) {
	if l == nil || id == "" {
		return
	}
	l.auditMu.Lock()
	defer l.auditMu.Unlock()
	if l.auditCursors == nil {
		l.auditCursors = make(map[string]*egressAuditCursor)
	}
	if _, ok := l.auditCursors[id]; ok {
		return
	}
	dataDir := ""
	if l.m != nil {
		dataDir = l.m.dir
	}
	l.auditCursors[id] = newStartupEgressCursor(dataDir, id)
}

func observedURLScheme(o traffic.Observed) string {
	raw := strings.TrimSpace(o.URL)
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return strings.ToLower(strings.TrimSpace(u.Scheme))
}

// targetHealthHost returns canonical host:port for a health sample. The URL
// supplies the default port when the host has none, so normal exchanges and
// transport failures meet under the same (task, host:port) key.
func targetHealthHost(o traffic.Observed) string {
	if raw := strings.TrimSpace(o.URL); raw != "" {
		if u, err := url.Parse(raw); err == nil && u.Host != "" {
			if host := jepaHost(u); host != "" {
				return host
			}
		}
	}
	return strings.ToLower(strings.TrimSpace(o.Host))
}

func (l *stagnationLink) queueHealthLocked(hev traffic.TargetHealthEvent) {
	if l == nil || l.closed {
		return
	}
	hevCopy := hev
	l.wg.Add(1)
	l.queue = append(l.queue, linkWarning{health: &hevCopy})
	l.signalLocked()
}

func (l *stagnationLink) observed(o traffic.Observed) {
	if l == nil || o.TaskID == "" {
		return
	}
	if _, err := strconv.ParseInt(o.TaskID, 10, 64); err != nil {
		return
	}
	host := o.Host
	if host == "" {
		host = o.Template
	}
	contentType := o.RespHeader.Get("Content-Type")
	sh := jepa.ShapeOf(o.Status, contentType, jepaHeaders(o.RespHeader), o.RespBody, nil)
	l.countHostRequest(o)
	relaxed := l.m.ctfTask(o.TaskID)
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return
	}
	var ev traffic.StagnationEvent
	if !relaxed {
		ev = l.tracker.Observe(traffic.StagnationSample{
			TaskID: o.TaskID, IntentID: o.IntentID, Host: host, Method: o.Method, Template: o.Template,
			ExchangeID: o.ID, StatusCode: o.Status, Skeleton: sh.Skeleton, HeaderFP: sh.HeaderFP,
			ContentType: contentType, Body: o.RespBody, BodyTruncated: o.RespBodyTruncated,
			DurationMS: o.DurationMS,
		})
	}
	if ev.Warn {
		evCopy := ev
		l.wg.Add(1)
		l.queue = append(l.queue, linkWarning{stagnation: &evCopy})
		l.signalLocked()
	}
	if l.health != nil {
		hev, warn := l.health.Observe(traffic.TargetHealthSample{
			TaskID: o.TaskID, Host: targetHealthHost(o), Method: o.Method, Template: o.Template,
			StatusCode: o.Status, ExchangeID: o.ID, Scheme: observedURLScheme(o), At: o.At,
			Path: observedPath(o), Query: strings.Contains(o.URL, "?"), ReqBody: len(o.ReqBody) > 0,
			ReqHeader: o.ReqHeader, Header: o.RespHeader,
			Body: o.RespBody, Truncated: o.RespBodyTruncated, Duration: time.Duration(o.DurationMS) * time.Millisecond,
			NoBan: relaxed,
		})
		if warn {
			l.queueHealthLocked(hev)
		}
	}
	l.mu.Unlock()
}

// observedTransport feeds task-attributed transport failures that produced no
// response (wire tool errors and recording-proxy CONNECT/request errors) into
// the host:port transport health counter. The actual status is forwarded
// unchanged (0 for dial/read errors, 502 for the proxy synthetic response), and
// the capture path never blocks.
func (l *stagnationLink) observedTransport(o traffic.Observed) {
	if l == nil || o.TaskID == "" || l.health == nil {
		return
	}
	if _, err := strconv.ParseInt(o.TaskID, 10, 64); err != nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return
	}
	hev, warn := l.health.ObserveTransport(traffic.TargetHealthSample{
		TaskID: o.TaskID, Host: targetHealthHost(o), Method: o.Method, Template: o.Template,
		StatusCode: o.Status, ExchangeID: o.ID, Transport: true, Source: o.Source,
		Scheme: observedURLScheme(o), At: o.At,
	})
	if warn {
		l.queueHealthLocked(hev)
	}
}

// scanEgressAudit incrementally reads egress-audit/<task>/egress.jsonl and
// feeds decision=error records into the transport health counter. Deny and
// resolve_failed records are policy decisions, not target failures. The
// per-host hasHealthy gate in TargetHealthTracker drops SOCKS5/port-probing
// errors on a host:port that never answered a healthy response.
func (l *stagnationLink) scanEgressAudit() {
	if l == nil || l.m == nil || l.m.dir == "" || l.health == nil {
		return
	}
	tasks := l.m.List()
	l.auditMu.Lock()
	defer l.auditMu.Unlock()
	if l.auditCursors == nil {
		l.auditCursors = make(map[string]*egressAuditCursor)
	}
	for _, t := range tasks {
		if t == nil || t.ID == "" || isTerminalStatus(t.lifecycleSnapshot().Status) {
			continue
		}
		cur := l.auditCursors[t.ID]
		if cur == nil {
			cur = &egressAuditCursor{pendingNew: true}
			l.auditCursors[t.ID] = cur
		}
		entries, err := readNewEgressLog(l.m.dir, t.ID, cur)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if e.Decision != sandbox.EgressDecisionError {
				continue
			}
			l.observeEgressEntry(t.ID, e)
		}
	}
}

func (l *stagnationLink) observeEgressEntry(taskID string, e sandbox.EgressLogEntry) {
	if l == nil || l.health == nil || e.Decision != sandbox.EgressDecisionError {
		return
	}
	host := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(e.Host)), ".")
	if host == "" || e.Port <= 0 || e.Port > 65535 {
		return
	}
	at := time.Time{}
	if ts := strings.TrimSpace(e.TS); ts != "" {
		if parsed, err := time.Parse(time.RFC3339Nano, ts); err == nil {
			at = parsed
		}
	}
	status := 0
	if strings.Contains(strings.ToLower(e.Protocol), "http") {
		status = 502
	}
	eventID := fmt.Sprintf("%s|%d|%s|%s|%s", e.TS, e.Port, host, e.Protocol, e.Decision)
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return
	}
	hev, warn := l.health.ObserveTransport(traffic.TargetHealthSample{
		TaskID: taskID, Host: net.JoinHostPort(host, strconv.Itoa(e.Port)),
		StatusCode: status, ExchangeID: eventID, Transport: true,
		Source: "audit:" + e.Protocol, At: at,
	})
	if warn {
		l.queueHealthLocked(hev)
	}
}

func (l *stagnationLink) handleQueued(w linkWarning) {
	switch {
	case w.stagnation != nil:
		l.handleStagnation(*w.stagnation)
	case w.health != nil:
		l.handleTargetHealth(*w.health)
	}
}

func (l *stagnationLink) handleStagnation(ev traffic.StagnationEvent) {
	if l == nil || l.m == nil {
		return
	}
	msg := stagnationWarningText(ev)
	taskID, err := strconv.ParseInt(ev.Key.TaskID, 10, 64)
	if err == nil && taskID > 0 && l.m.assets != nil {
		// Frontier marking is best effort for goal-mode tasks: they have no
		// coverage_frontier rows, so MarkFrontierStalled returns 0 there and
		// must never silence the worker warning. Coverage-mode tasks keep the
		// original gate: no warning when there is no open matching cell or the
		// marker could not be written.
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		updated, markErr := l.m.assets.MarkFrontierStalled(ctx, taskID, ev.Key.Host, ev.Key.Template, ev.ExchangeID)
		cancel()
		if markErr != nil {
			log.Printf("[stagnation] task %d: mark frontier stalled: %v", taskID, markErr)
		}
		coverageMode := false
		if t, ok := l.m.Task(ev.Key.TaskID); ok && t != nil && strings.EqualFold(t.TaskMode, db.TaskModeCoverage) {
			coverageMode = true
		}
		if coverageMode && (markErr != nil || updated == 0) {
			return
		}
	}
	if l.tracker != nil && !l.tracker.EventCurrent(ev) {
		// Progress or a changing oracle arrived after the tier event was
		// queued; do not veto a later call with a stale warning.
		return
	}
	e := l.m.engine.Load()
	switch {
	case e == nil:
	case ev.Key.IntentID > 0:
		// Only the intent that repeats itself. An error means that it has ended.
		_ = e.WarnWork(ev.Key.IntentID, msg)
	default:
		e.WarnTask(ev.Key.TaskID, msg)
	}
}

// intentStarted gives an intent that starts running a clean budget on every
// endpoint. The samples that no intent could be found for can only be its own from
// now on when it runs alone, so their streak starts again as well; while others
// run it goes on, or a new intent would hide their loop.
func (l *stagnationLink) intentStarted(taskID string, intentID int64, alone bool) {
	if l == nil {
		return
	}
	l.tracker.ForgetIntent(taskID, intentID)
	l.m.traffic.ForgetReconRuns(taskID, intentID)
	if alone {
		l.tracker.ForgetIntent(taskID, 0)
	}
}

// intentEnded drops the streaks of an intent that stopped running.
func (l *stagnationLink) intentEnded(taskID string, intentID int64) {
	if l == nil {
		return
	}
	l.tracker.ForgetIntent(taskID, intentID)
	l.m.traffic.ForgetReconRuns(taskID, intentID)
}

func (l *stagnationLink) handleTargetHealth(ev traffic.TargetHealthEvent) {
	if l == nil || l.m == nil {
		return
	}
	if ev.Ban != "" && ev.Ban != traffic.BanStarted {
		l.handleBan(ev)
		return
	}
	if l.health != nil && !l.health.EventCurrent(ev) {
		// Recovery or a newer outage was observed while this event waited in
		// the queue; do not publish a stale warning or hint.
		return
	}
	msg := targetHealthWarningText(ev)
	if e := l.m.engine.Load(); e != nil {
		e.WarnTask(ev.TaskID, msg)
	}
	taskID, err := strconv.ParseInt(ev.TaskID, 10, 64)
	if err != nil || taskID <= 0 {
		return
	}
	t, ok := l.m.Task(ev.TaskID)
	if !ok || t == nil || t.Store == nil {
		l.fireUnreachable(ev)
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	persisted := true
	if _, err := t.Store.AddNodeContext(ctx, db.KindHint, map[string]any{
		"text": msg, "source": "target_health",
	}, 0, "active", "target_health", nil); err != nil {
		// Still wake the planner with the warning text when persistence failed;
		// the worker warning is already queued and retrying on every outage
		// warning would duplicate it.
		persisted = false
		log.Printf("[target-health] task %d: write planner hint: %v", taskID, err)
	}
	if l.health != nil && !l.health.EventCurrent(ev) {
		// The host recovered while the hint write was waiting; do not deliver
		// the stale outage warning to the planner in either path.
		return
	}
	if persisted {
		t.NotifyHint("target_health", []string{msg})
	} else {
		t.NotifyTransientHealthHint("target_health", []string{msg}, ev.TaskID, ev.Host, ev.Outage)
	}
	l.fireUnreachable(ev)
}

func (l *stagnationLink) fireUnreachable(ev traffic.TargetHealthEvent) {
	if !ev.Unreachable {
		return
	}
	if fn := l.unreachableHandler(); fn != nil {
		fn(ev)
	}
}

var errTargetHealthOutageStale = errors.New("target health outage no longer current")

// pauseTaskForTargetHealth stops a task cleanly when its target host is
// escalated to unreachable by the transport-health counter. Before pausing it
// runs the active liveness probe, skips the pause when another target of the
// task remains healthy, revalidates the outage after acquiring concMu, and
// re-arms escalation if pause persistence fails.
func (s *Server) pauseTaskForTargetHealth(ev traffic.TargetHealthEvent) {
	if s != nil && s.m != nil && ev.Ban != "" {
		s.handleTargetBan(ev)
		return
	}
	if s == nil || s.m == nil || !ev.Unreachable {
		return
	}
	t, ok := s.m.Task(ev.TaskID)
	if !ok || t == nil {
		return
	}
	planResets := t.planResets.Load()
	probeCtx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	pause := s.shouldPauseForTargetHealth(probeCtx, ev)
	cancel()
	if !pause {
		return
	}
	lifecycle := t.lifecycleSnapshot()
	if isTerminalStatus(lifecycle.Status) || lifecycle.Paused {
		return
	}
	_, err := s.applyTaskControlWithCauseCheck(t, "pause", agent.AbortTargetUnhealthy, func() error {
		if s.m.stagnation == nil || s.m.stagnation.health == nil || !s.m.stagnation.health.EventCurrent(ev) {
			return errTargetHealthOutageStale
		}
		if t.planResets.Load() != planResets {
			return errTargetHealthOutageStale
		}
		if s.m.stagnation.health.OtherHealthyTarget(ev.TaskID, ev.Host) {
			s.m.stagnation.health.ResetEscalation(ev.TaskID, ev.Host, ev.Outage)
			return errTargetHealthOutageStale
		}
		return nil
	})
	if err == nil {
		return
	}
	if errors.Is(err, errTargetHealthOutageStale) {
		return
	}
	log.Printf("[target-health] task %s pause: %v", ev.TaskID, err)
	if s.m.stagnation != nil && s.m.stagnation.health != nil {
		s.m.stagnation.health.ResetEscalation(ev.TaskID, ev.Host, ev.Outage)
	}
}

// healthOutageCurrent reports whether a transient health warning still refers
// to the host's active outage generation.
func (m *Manager) healthOutageCurrent(taskID, host string, outage uint64) bool {
	if m == nil || m.stagnation == nil || m.stagnation.health == nil {
		return true
	}
	return m.stagnation.health.OutageCurrent(taskID, host, outage)
}

// filterStaleTransientHints drops replayed target-health warnings whose outage
// recovered or was superseded while the warning waited for another round.
func (e *Engine) filterStaleTransientHints(evs []agent.TriggerEvent) []agent.TriggerEvent {
	if len(evs) == 0 {
		return evs
	}
	out := make([]agent.TriggerEvent, 0, len(evs))
	for _, ev := range evs {
		if ev.Kind == "hint" && ev.HintTransient && ev.HintOrigin == "target_health" && ev.HealthOutage > 0 &&
			!e.m.healthOutageCurrent(ev.HealthTaskID, ev.HealthHost, ev.HealthOutage) {
			continue
		}
		out = append(out, ev)
	}
	return out
}

func stagnationWarningText(ev traffic.StagnationEvent) string {
	method := oneLineBounded(ev.Key.Method, 16)
	template := oneLineBounded(ev.Key.Template, 120)
	return fmt.Sprintf("Endpoint %s %s repeated the same status class and response structure %d times in a row without a new signature (warning tier %d, archived exchange %s). Vary one input or change approach instead of repeating the request; record a negative fact if the direction is exhausted.",
		method, template, ev.Consecutive, ev.Tier, oneLineBounded(ev.ExchangeID, 32))
}

func targetHealthWarningText(ev traffic.TargetHealthEvent) string {
	if ev.Ban != "" {
		return banText(ev)
	}
	statusText := fmt.Sprintf("HTTP %d", ev.LastStatusCode)
	if ev.LastStatusCode == 0 {
		statusText = "transport error"
	}
	if ev.Transport {
		if ev.Unreachable {
			return fmt.Sprintf("[Target health] Target host %s is unreachable after %d additional transport failures in %ds with no successful response (last %s, exchange %s). The task is being paused to stop blind retries; verify the target before resuming.",
				oneLineBounded(ev.Host, 120), ev.Consecutive, int(traffic.TargetHealthTransportEscalateWindow/time.Second),
				statusText, oneLineBounded(ev.LastExchangeID, 32))
		}
		return fmt.Sprintf("[Target health] Target host %s had %d transport failures in %ds after answering normally (last %s, exchange %s). The service may have crashed or become unavailable: verify the target is still reachable with one read-only request before continuing, and if it is down stop blind fuzzing and record the outage as a fact.",
			oneLineBounded(ev.Host, 120), ev.Consecutive, int(traffic.TargetHealthTransportWindow/time.Second),
			statusText, oneLineBounded(ev.LastExchangeID, 32))
	}
	shown := make([]string, 0, 4)
	for _, route := range ev.Routes {
		if len(shown) == 4 {
			break
		}
		if r := oneLineBounded(route, 80); r != "" {
			shown = append(shown, r)
		}
	}
	routeText := strings.Join(shown, ", ")
	if len(ev.Routes) > len(shown) {
		routeText += fmt.Sprintf(", +%d more", len(ev.Routes)-len(shown))
	}
	return fmt.Sprintf("[Target health] Target host %s returned %d consecutive gateway/failure responses across %d distinct routes (%s; last %s, exchange %s). The service may have crashed or become unavailable: verify the target is still reachable with one read-only request before continuing, and if it is down stop blind fuzzing and record the outage as a fact.",
		oneLineBounded(ev.Host, 120), ev.Consecutive, len(ev.Routes), routeText, statusText, oneLineBounded(ev.LastExchangeID, 32))
}

func oneLineBounded(s string, max int) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > max {
		s = s[:max]
	}
	return s
}
