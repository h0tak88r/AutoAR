package traffic

import (
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// TargetHealthMinFailures is how many consecutive gateway failures a
	// previously healthy target host must accumulate before the tracker raises
	// a warning for application 502/503/504 responses.
	TargetHealthMinFailures = 15
	// TargetHealthMinRoutes requires the failing gateway responses to span more
	// than one route, so a single deliberately broken endpoint does not look
	// like an outage of the whole host.
	TargetHealthMinRoutes = 2
	// TargetHealthTransportMinFailures is how many transport failures a target
	// host:port must accumulate within TargetHealthTransportWindow, after it has
	// answered a healthy response, before the transport warning fires.
	TargetHealthTransportMinFailures = 5
	// TargetHealthTransportWindow bounds the transport warning counter.
	TargetHealthTransportWindow = 30 * time.Second
	// TargetHealthTransportEscalateFailures is how many additional transport
	// failures within TargetHealthTransportEscalateWindow escalate a warned host
	// to unreachable. Escalation also requires at least this much real elapsed
	// time since the warning, so one concurrent burst cannot warn and escalate.
	TargetHealthTransportEscalateFailures = 10
	// TargetHealthTransportEscalateWindow is both the minimum real clock delay
	// between warning and escalation and the window of additional failures.
	TargetHealthTransportEscalateWindow = 15 * time.Second
	// targetHealthTransportDedupWindow bounds the one-to-one pairing of reports
	// from different transport sources that describe the same attempt.
	targetHealthTransportDedupWindow = time.Second
	maxTargetHealthHosts             = 1024
)

// TargetHealthSample is one response or transport failure observed for a task
// target host. StatusCode 0 means a transport failure without an HTTP response.
// Transport marks a failure from the transport path (proxy dial/CONNECT/request
// error, wire tool, or egress audit) rather than an application HTTP response.
// At is the event time; zero uses the tracker clock.
type TargetHealthSample struct {
	TaskID     string
	Host       string
	Method     string
	Template   string
	StatusCode int
	ExchangeID string
	Transport  bool
	Source     string
	Scheme     string
	At         time.Time

	// The rest is read for the ban detection only (target_ban.go).
	Path      string        // path of the request, "" when unknown
	Query     bool          // the request had a query
	ReqBody   bool          // the request had a body
	ReqHeader http.Header   // to tell an anonymous request
	Header    http.Header   // response headers, for Retry-After
	Body      []byte        // response body
	Truncated bool          // Body is not the whole body
	Duration  time.Duration // from the request to At, 0 when unknown
	NoBan     bool          // the task does not pause for bans: read nothing for one
}

// TargetHealthEvent reports an outage warning. The historical gateway path
// warns after 15 consecutive 502/503/504 responses across at least two routes.
// The transport path warns after 5 transport failures in 30s on a host:port
// that has answered healthily, then reports Unreachable after at least 15s of
// real clock time and 10 additional failures in a 15s window without any
// successful response.
type TargetHealthEvent struct {
	TaskID         string
	Host           string
	Outage         uint64
	Consecutive    int
	Routes         []string
	LastStatusCode int
	LastExchangeID string
	Transport      bool
	Unreachable    bool
	Scheme         string

	// Ban names the step of a ban of this client by the host, "" for the
	// outage events above (target_ban.go).
	Ban        BanStep
	Until      time.Time // end of the cooldown
	Stated     bool      // the host gave the end itself, with Retry-After
	PlanResets uint64    // task planResets when BanPauseDue was decided
}

type targetHealthKey struct {
	taskID string
	host   string
}

type transportFailureMark struct {
	at     time.Time
	source string
	id     string
	paired bool
}

type targetHealthState struct {
	hasHealthy     bool
	failures       int
	outage         uint64
	routes         map[string]struct{}
	warned         bool
	lastStatus     int
	lastExchangeID string

	// Host-level transport failure tracking, keyed by (task, host:port).
	lastHealthyAt      time.Time
	scheme             string
	transportRecent    []transportFailureMark
	transportSeen      map[string]time.Time
	transportWarned    bool
	transportWarnedAt  time.Time
	transportOutage    uint64
	transportEscalated bool
	escalationRecent   []time.Time

	ban *targetBan  // active ban of this client, nil without one
	run banEvidence // what could become one
}

// TargetHealthTracker detects a target that answered normally and then turned
// into a sustained gateway or transport failure (for example a crashed service
// behind a proxy returning 502). It is keyed by (task, host:port) for transport
// failures and by (task, host) for application responses. Transport failures
// are never counted or escalated before a healthy baseline (<500 response).
type TargetHealthTracker struct {
	mu         sync.Mutex
	hosts      map[targetHealthKey]*targetHealthState
	nextOutage uint64
	now        func() time.Time
}

// NewTargetHealthTracker builds an empty target-health tracker.
func NewTargetHealthTracker() *TargetHealthTracker {
	return &TargetHealthTracker{hosts: map[targetHealthKey]*targetHealthState{}, now: time.Now}
}

func targetGatewayFailure(status int) bool {
	return status == 502 || status == 503 || status == 504
}

func targetHealthyResponse(status int) bool {
	return status > 0 && status < 500
}

func (t *TargetHealthTracker) nowTime() time.Time {
	if t != nil && t.now != nil {
		return t.now()
	}
	return time.Now()
}

func normalizePortNumber(port string) (string, bool) {
	n, err := strconv.Atoi(strings.TrimSpace(port))
	if err != nil || n <= 0 || n > 65535 {
		return "", false
	}
	return strconv.Itoa(n), true
}

func normalizeTargetHost(host string) string {
	host = strings.ToLower(strings.TrimSpace(host))
	if h, p, err := net.SplitHostPort(host); err == nil {
		if norm, ok := normalizePortNumber(p); ok {
			return net.JoinHostPort(strings.TrimSuffix(h, "."), norm)
		}
	}
	return strings.TrimSuffix(host, ".")
}

func normalizeTargetScheme(scheme string) string {
	switch strings.ToLower(strings.TrimSpace(scheme)) {
	case "http":
		return "http"
	case "https":
		return "https"
	}
	return ""
}

func (t *TargetHealthTracker) stateLocked(key targetHealthKey) *targetHealthState {
	if t.hosts == nil {
		t.hosts = map[targetHealthKey]*targetHealthState{}
	}
	st := t.hosts[key]
	if st == nil {
		if len(t.hosts) >= maxTargetHealthHosts {
			for k := range t.hosts {
				delete(t.hosts, k)
				break
			}
		}
		st = &targetHealthState{}
		t.hosts[key] = st
	}
	return st
}

func resetHealthyLocked(st *targetHealthState, now time.Time) {
	st.hasHealthy = true
	st.lastHealthyAt = now
	st.failures = 0
	st.routes = nil
	st.warned = false
	st.transportWarned = false
	st.transportWarnedAt = time.Time{}
	st.transportOutage = 0
	st.transportEscalated = false
	st.transportRecent = nil
	st.escalationRecent = nil
	st.transportSeen = nil
}

// Observe records one application HTTP response and reports a warning when the
// gateway failure threshold is first crossed for that host.
func (t *TargetHealthTracker) Observe(s TargetHealthSample) (TargetHealthEvent, bool) {
	if t == nil {
		return TargetHealthEvent{}, false
	}
	taskID := strings.TrimSpace(s.TaskID)
	host := normalizeTargetHost(s.Host)
	if taskID == "" || host == "" {
		return TargetHealthEvent{}, false
	}
	now := s.At
	if now.IsZero() {
		now = t.nowTime()
	}
	key := targetHealthKey{taskID: taskID, host: host}

	t.mu.Lock()
	defer t.mu.Unlock()
	st := t.stateLocked(key)
	if scheme := normalizeTargetScheme(s.Scheme); scheme != "" {
		st.scheme = scheme
	}
	st.lastStatus = s.StatusCode
	st.lastExchangeID = s.ExchangeID

	var ban TargetHealthEvent
	banChanged := false
	if !s.NoBan {
		ban, banChanged = t.observeBanLocked(key, st, s, now)
	}
	if !targetGatewayFailure(s.StatusCode) || st.ban != nil {
		// Any non-gateway response breaks the consecutive gateway run. Only a
		// real status below 500 marks the host healthy, resets any transport
		// outage, and re-arms the once-per-outage warning.
		st.failures = 0
		st.routes = nil
		if targetHealthyResponse(s.StatusCode) {
			resetHealthyLocked(st, now)
		}
		return ban, banChanged
	}

	st.failures++
	route := strings.TrimSpace(s.Template)
	if route == "" {
		route = "/"
	}
	if method := strings.ToUpper(strings.TrimSpace(s.Method)); method != "" {
		route = method + " " + route
	}
	if st.routes == nil {
		st.routes = map[string]struct{}{}
	}
	if len(st.routes) < 64 {
		st.routes[route] = struct{}{}
	}
	if !st.hasHealthy || st.warned || st.failures < TargetHealthMinFailures || len(st.routes) < TargetHealthMinRoutes {
		return TargetHealthEvent{}, false
	}
	st.warned = true
	t.nextOutage++
	st.outage = t.nextOutage
	routes := make([]string, 0, len(st.routes))
	for r := range st.routes {
		routes = append(routes, r)
	}
	sort.Strings(routes)
	return TargetHealthEvent{
		TaskID:         taskID,
		Host:           host,
		Outage:         st.outage,
		Consecutive:    st.failures,
		Routes:         routes,
		LastStatusCode: st.lastStatus,
		LastExchangeID: st.lastExchangeID,
	}, true
}

// canonicalTransportHost insists on an explicit normalized host:port key so
// two ports of the same host can never share a transport counter, and a bare
// hostname never enters the transport path.
func canonicalTransportHost(host string) (string, bool) {
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" {
		return "", false
	}
	h, p, err := net.SplitHostPort(host)
	h = strings.TrimSuffix(strings.TrimSpace(h), ".")
	if err != nil || h == "" || p == "" {
		return "", false
	}
	norm, ok := normalizePortNumber(p)
	if !ok {
		return "", false
	}
	return net.JoinHostPort(h, norm), true
}

func absDuration(d time.Duration) time.Duration {
	if d < 0 {
		return -d
	}
	return d
}

func pruneTransportMarks(marks []transportFailureMark, now time.Time, window time.Duration) []transportFailureMark {
	if len(marks) == 0 {
		return marks
	}
	anchor := now
	for _, m := range marks {
		if m.at.After(anchor) {
			anchor = m.at
		}
	}
	cutoff := anchor.Add(-window)
	out := marks[:0]
	for _, m := range marks {
		if !m.at.Before(cutoff) {
			out = append(out, m)
		}
	}
	return out
}

// pruneEscalationTimes keeps a sorted event-time window anchored at the newest
// failure. Late audit records can arrive with a timestamp older than failures
// already recorded; anchoring at the newest event prevents ten failures that
// span more than the window from being counted together.
func pruneEscalationTimes(times []time.Time, window time.Duration) []time.Time {
	if len(times) == 0 {
		return times
	}
	sort.Slice(times, func(i, j int) bool { return times[i].Before(times[j]) })
	cutoff := times[len(times)-1].Add(-window)
	out := times[:0]
	for _, at := range times {
		if !at.Before(cutoff) {
			out = append(out, at)
		}
	}
	return out
}

// transportSourcesMayPair reports whether two different reporters can describe
// the same HTTP attempt: the recording proxy ("proxy") and one of the sandbox
// egress proxy capture-chain protocols. A SOCKS5 dial or another protocol is
// independent and must never be suppressed by a nearby proxy failure.
func transportSourcesMayPair(a, b string) bool {
	if a == b {
		return false
	}
	isHTTPCapture := func(s string) bool {
		switch s {
		case "proxy", "audit:capture-https-connect", "audit:capture-http", "audit:https-connect", "audit:http":
			return true
		}
		return false
	}
	return isHTTPCapture(a) && isHTTPCapture(b)
}

// ObserveTransport records a transport failure (proxy CONNECT/request error,
// wire tool transport error, or egress audit error) keyed by (task, host:port).
// Failures before the host has answered with a <500 response are ignored, so
// port scans and SOCKS5 probing on an unproven endpoint never warn or escalate.
func (t *TargetHealthTracker) ObserveTransport(s TargetHealthSample) (TargetHealthEvent, bool) {
	if t == nil {
		return TargetHealthEvent{}, false
	}
	taskID := strings.TrimSpace(s.TaskID)
	host, ok := canonicalTransportHost(s.Host)
	if taskID == "" || !ok {
		return TargetHealthEvent{}, false
	}
	now := s.At
	if now.IsZero() {
		now = t.nowTime()
	}
	source := strings.TrimSpace(s.Source)
	if source == "" {
		source = "transport"
	}
	key := targetHealthKey{taskID: taskID, host: host}

	t.mu.Lock()
	defer t.mu.Unlock()
	st := t.hosts[key]
	if st == nil || !st.hasHealthy {
		// Never store, count or escalate reconnaissance/connect errors before a
		// healthy response has been observed for this exact task and host:port.
		// Not creating a state here also keeps port scans from evicting real
		// target entries from the bounded tracker map.
		return TargetHealthEvent{}, false
	}
	// Once an outage has escalated, every later failure is already covered by
	// the pending pause: return before touching the history (which would be
	// quadratic under a failing target). A healthy <500 response clears this.
	if st.transportEscalated {
		return TargetHealthEvent{}, false
	}
	// Records read asynchronously from the egress audit can be older than a
	// healthy response that already reset the outage; never let them recreate an
	// outage that happened before recovery.
	if !st.lastHealthyAt.IsZero() && now.Before(st.lastHealthyAt) {
		return TargetHealthEvent{}, false
	}
	if scheme := normalizeTargetScheme(s.Scheme); scheme != "" {
		st.scheme = scheme
	}
	st.lastStatus = s.StatusCode
	st.lastExchangeID = s.ExchangeID

	st.transportRecent = pruneTransportMarks(st.transportRecent, now, TargetHealthTransportWindow)
	if s.ExchangeID != "" {
		idKey := source + "\x00" + s.ExchangeID
		if seen, ok := st.transportSeen[idKey]; ok && absDuration(now.Sub(seen)) <= 2*TargetHealthTransportWindow {
			return TargetHealthEvent{}, false
		}
		if st.transportSeen == nil {
			st.transportSeen = map[string]time.Time{}
		}
		if len(st.transportSeen) >= 128 {
			for k, at := range st.transportSeen {
				if absDuration(now.Sub(at)) > 2*TargetHealthTransportWindow {
					delete(st.transportSeen, k)
				}
			}
			if len(st.transportSeen) >= 128 {
				clear(st.transportSeen)
			}
		}
		st.transportSeen[idKey] = now
	}
	// Pair at most one accepted mark from a compatible other source within the
	// short window: the proxy and egress direct leg describe the same attempt,
	// while independent failures (including SOCKS5) still count separately.
	for i := range st.transportRecent {
		m := &st.transportRecent[i]
		if m.paired || !transportSourcesMayPair(m.source, source) {
			continue
		}
		if absDuration(now.Sub(m.at)) <= targetHealthTransportDedupWindow {
			m.paired = true
			return TargetHealthEvent{}, false
		}
	}

	st.transportRecent = append(st.transportRecent, transportFailureMark{at: now, source: source, id: s.ExchangeID})
	st.transportRecent = pruneTransportMarks(st.transportRecent, now, TargetHealthTransportWindow)
	if !st.transportWarned {
		if len(st.transportRecent) < TargetHealthTransportMinFailures {
			return TargetHealthEvent{}, false
		}
		st.transportWarned = true
		warnedAt := now
		for _, m := range st.transportRecent {
			if m.at.After(warnedAt) {
				warnedAt = m.at
			}
		}
		st.transportWarnedAt = warnedAt
		st.escalationRecent = nil
		t.nextOutage++
		st.transportOutage = t.nextOutage
		return TargetHealthEvent{
			TaskID: taskID, Host: host, Outage: st.transportOutage,
			Consecutive: len(st.transportRecent), LastStatusCode: st.lastStatus,
			LastExchangeID: st.lastExchangeID, Transport: true, Scheme: st.scheme,
		}, true
	}
	// Hardening against one concurrent burst: escalation cannot happen before
	// 15s of real event time have elapsed since the warning, and only failures
	// observed after that delay enter the 10-failures-in-15s window.
	if now.Sub(st.transportWarnedAt) < TargetHealthTransportEscalateWindow {
		return TargetHealthEvent{}, false
	}
	st.escalationRecent = append(st.escalationRecent, now)
	st.escalationRecent = pruneEscalationTimes(st.escalationRecent, TargetHealthTransportEscalateWindow)
	if len(st.escalationRecent) < TargetHealthTransportEscalateFailures {
		return TargetHealthEvent{}, false
	}
	st.transportEscalated = true
	return TargetHealthEvent{
		TaskID: taskID, Host: host, Outage: st.transportOutage,
		Consecutive: len(st.escalationRecent), LastStatusCode: st.lastStatus,
		LastExchangeID: st.lastExchangeID, Transport: true, Unreachable: true, Scheme: st.scheme,
	}, true
}

// RecoverTransport marks a host:port healthy after an active liveness probe
// answered <500, clearing the current transport outage only when ev's outage
// generation is still current.
func (t *TargetHealthTracker) RecoverTransport(taskID, host string, outage uint64) bool {
	if t == nil {
		return false
	}
	taskID = strings.TrimSpace(taskID)
	host, ok := canonicalTransportHost(host)
	if taskID == "" || !ok {
		return false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	st := t.hosts[targetHealthKey{taskID: taskID, host: host}]
	if st == nil || !st.transportWarned || st.transportOutage != outage {
		return false
	}
	resetHealthyLocked(st, t.nowTime())
	return true
}

// ResetEscalation re-arms an escalated outage after task-control persistence
// failed, so the next qualifying failure (or a retry) can emit Unreachable
// again. It never clears the warning or the healthy baseline.
func (t *TargetHealthTracker) ResetEscalation(taskID, host string, outage uint64) bool {
	if t == nil {
		return false
	}
	taskID = strings.TrimSpace(taskID)
	host, ok := canonicalTransportHost(host)
	if taskID == "" || !ok {
		return false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	st := t.hosts[targetHealthKey{taskID: taskID, host: host}]
	if st == nil || !st.transportWarned || st.transportOutage != outage {
		return false
	}
	st.transportEscalated = false
	st.escalationRecent = nil
	return true
}

// OtherHealthyTarget reports whether the task has another host:port with a
// healthy baseline and no active gateway/transport outage. It is used before
// pausing an entire task for one unreachable host.
func (t *TargetHealthTracker) OtherHealthyTarget(taskID, exceptHost string) bool {
	if t == nil {
		return false
	}
	taskID = strings.TrimSpace(taskID)
	except, _ := canonicalTransportHost(exceptHost)
	t.mu.Lock()
	defer t.mu.Unlock()
	for key, st := range t.hosts {
		if key.taskID != taskID || key.host == except || st == nil {
			continue
		}
		if st.hasHealthy && !st.warned && !st.transportWarned && !st.transportEscalated {
			return true
		}
	}
	return false
}

// EventCurrent reports whether ev still describes the host's current outage.
// A healthy or non-failure response resets the failure streak and advances the
// outage generation, so a queued event cannot publish after recovery.
func (t *TargetHealthTracker) EventCurrent(ev TargetHealthEvent) bool {
	return t.OutageCurrent(ev.TaskID, ev.Host, ev.Outage)
}

// OutageCurrent reports whether the given host outage generation is still the
// host's active warning outage.
func (t *TargetHealthTracker) OutageCurrent(taskID, host string, outage uint64) bool {
	if t == nil {
		return true
	}
	taskID = strings.TrimSpace(taskID)
	if canon, ok := canonicalTransportHost(host); ok {
		host = canon
	} else {
		host = normalizeTargetHost(host)
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	st := t.hosts[targetHealthKey{taskID: taskID, host: host}]
	if st == nil {
		return false
	}
	if st.warned && st.outage == outage || st.ban != nil && st.ban.id == outage {
		return true
	}
	return st.transportWarned && st.transportOutage == outage
}
