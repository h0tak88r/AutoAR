package server

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/traffic"
)

const (
	targetHealthProbeAttempts = 2
	targetHealthProbeSpacing  = 2 * time.Second
	targetHealthProbeTimeout  = 3 * time.Second
	maxProbeStatusLineBytes   = 8 << 10
)

type targetLivenessDial func(ctx context.Context, host string, port int) (net.Conn, error)

type targetLivenessPinnedDial func(ctx context.Context, host string, port int) (net.Conn, netip.Addr, error)

var errTargetProbeBlocked = errors.New("target health probe blocked by target gate or block rule")

// probeTargetLiveness runs the pre-pause active liveness check: two TCP/HEAD
// attempts spaced two seconds apart, each with a three-second deadline, through
// the task's pinned sandbox egress dialer and configured upstream proxy. It
// returns true as soon as one attempt receives an HTTP status below 500 on the
// endpoint's observed scheme.
func (s *Server) probeTargetLiveness(ctx context.Context, ev traffic.TargetHealthEvent) bool {
	if s != nil && s.targetHealthProbe != nil {
		return s.targetHealthProbe(ctx, ev.TaskID, ev.Host, ev.Scheme)
	}
	return s.probeTargetLivenessDefault(ctx, ev)
}

func probeTargetScheme(scheme string, port int) string {
	switch strings.ToLower(strings.TrimSpace(scheme)) {
	case "http":
		return "http"
	case "https":
		return "https"
	}
	switch port {
	case 443:
		return "https"
	case 80:
		return "http"
	}
	return ""
}

func probeTargetURL(scheme, host string, port int) string {
	if scheme == "" {
		scheme = probeTargetScheme("", port)
		if scheme == "" {
			scheme = "http"
		}
	}
	return scheme + "://" + net.JoinHostPort(host, strconv.Itoa(port)) + "/"
}

func (s *Server) probeTargetLivenessDefault(ctx context.Context, ev traffic.TargetHealthEvent) bool {
	dial, scheme, ok := s.targetProbeDial(ctx, ev)
	return ok && probeTargetLivenessWithDial(s.withProbeScope(ctx, ev.TaskID), ev.Host, scheme, dial, waitProbeSpacing)
}

// withProbeScope names the task a probe is for, whose program may demand a header.
func (s *Server) withProbeScope(ctx context.Context, taskID string) context.Context {
	if s == nil || s.m == nil {
		return ctx
	}
	if t, ok := s.m.Task(strings.TrimSpace(taskID)); ok && t != nil {
		return intercept.WithTargetScope(ctx, t.targetScope(0))
	}
	return ctx
}

// probeHeaders is h with what the program demands of every request, as it goes out.
func probeHeaders(ctx context.Context, h http.Header) (string, error) {
	var b strings.Builder
	task, _ := intercept.TargetScopeFromContext(ctx)
	err := errors.Join(intercept.Identify(ctx, task.TaskID, 0, h), h.Write(&b))
	return b.String(), err
}

// targetProbeDial opens connections to the host of ev the way the task may reach
// it: target gate, block rules, sandbox egress policy and upstream proxy. An error
// that wraps errTargetProbeBlocked means that nothing was sent.
func (s *Server) targetProbeDial(ctx context.Context, ev traffic.TargetHealthEvent) (dial targetLivenessDial, scheme string, ok bool) {
	pinnedDial, scheme, ok := s.targetProbeDialPinned(ctx, ev)
	if !ok {
		return nil, "", false
	}
	return func(dctx context.Context, h string, p int) (net.Conn, error) {
		conn, _, err := pinnedDial(dctx, h, p)
		return conn, err
	}, scheme, true
}

// targetProbeDialPinned is targetProbeDial returning the concrete pinned IP
// selected and dialed for each connection so callers can recheck that exact
// destination immediately before writing request bytes.
func (s *Server) targetProbeDialPinned(ctx context.Context, ev traffic.TargetHealthEvent) (dial targetLivenessPinnedDial, scheme string, ok bool) {
	if s == nil || s.m == nil || s.m.pg == nil {
		return nil, "", false
	}
	taskID := strings.TrimSpace(ev.TaskID)
	if taskID == "" {
		return nil, "", false
	}
	if _, err := strconv.ParseInt(taskID, 10, 64); err != nil {
		return nil, "", false
	}
	task, found := s.m.Task(taskID)
	if !found || task == nil {
		return nil, "", false
	}
	scope := task.targetScope(0)
	_, portStr, err := net.SplitHostPort(ev.Host)
	if err != nil {
		return nil, "", false
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		return nil, "", false
	}
	// taskSandboxRunInfo attaches the RefreshScope/ResolveDeny callbacks, so
	// SandboxEgressPolicy reloads the current approved scope and block rules on
	// every Check instead of reusing a startup snapshot.
	info := taskSandboxRunInfo(s.m.pg, s.m.dir, taskID)
	pctx := agent.WithSandboxRunInfo(ctx, info)
	if agent.NetworkGuarded() {
		id, _ := strconv.ParseInt(taskID, 10, 64)
		pctx = agent.WithRunInfo(pctx, agent.RunInfo{TaskID: id})
	}
	pol := agent.SandboxEgressPolicy(pctx)
	if pol == nil {
		return nil, "", false
	}
	var routeDial func(context.Context, string, string) (net.Conn, error)
	if proxy := strings.TrimSpace(s.m.GlobalProxy()); proxy != "" {
		open, err := traffic.ProxyDialer(proxyURLString(proxy))
		if err != nil {
			return nil, "", false
		}
		routeDial = open
	} else {
		d := &net.Dialer{Timeout: targetHealthProbeTimeout, KeepAlive: 30 * time.Second}
		routeDial = d.DialContext
	}
	// PinnedDialerVia applies the task's Target Gate (and block rules) to the
	// dialed address and opens only addresses that decision compared. The
	// sandbox policy check runs first and records the pinned IP as the sandbox
	// identity, so a name that rebinds between the two lookups is rejected by
	// the gate instead of dialed.
	// It dials as the tool that probeTargetGateAllowed asks for, so both decide alike.
	gateDial := intercept.PinnedDialerVia("WebFetch", true, routeDial)
	scheme = probeTargetScheme(ev.Scheme, port)
	return func(dctx context.Context, h string, p int) (net.Conn, netip.Addr, error) {
		if !s.probeTargetGateAllowed(dctx, taskID, h, p, scheme) {
			return nil, netip.Addr{}, errTargetProbeBlocked
		}
		pinned, err := pol.Check(dctx, h, p, "target_health")
		if err != nil {
			return nil, netip.Addr{}, fmt.Errorf("%w: %w", errTargetProbeBlocked, err)
		}
		blocked, err := s.probeTargetBlocked(dctx, taskID, h, p, pinned.String(), p, scheme)
		if err != nil {
			return nil, netip.Addr{}, fmt.Errorf("%w: %w", errTargetProbeBlocked, err)
		}
		if blocked {
			return nil, netip.Addr{}, errTargetProbeBlocked
		}
		dctx = intercept.WithSandboxIdentity(dctx, h, pinned)
		dctx = intercept.WithTargetScope(dctx, scope)
		conn, err := gateDial(dctx, "tcp", net.JoinHostPort(pinned.String(), strconv.Itoa(p)))
		if err != nil {
			return nil, netip.Addr{}, err
		}
		return conn, pinned, nil
	}, scheme, true
}

// probeTargetGateAllowed applies the task's Target Gate (when enabled) to the
// probe URL without creating an approval request or logging a new request: the
// target must already be covered by its rules, exemptions, grants or pin.
func (s *Server) probeTargetGateAllowed(ctx context.Context, taskID, host string, port int, scheme string) bool {
	return s.probeTargetGateAllowedPinned(ctx, taskID, host, port, scheme, "", netip.Addr{})
}

func (s *Server) probeTargetGateAllowedPinned(ctx context.Context, taskID, host string, port int, scheme, rawURL string, pinned netip.Addr) bool {
	if s == nil || s.m == nil || s.m.pg == nil {
		return false
	}
	tid, err := strconv.ParseInt(taskID, 10, 64)
	if err != nil || tid <= 0 {
		return false
	}
	t, ok := s.m.Task(taskID)
	if !ok || t == nil {
		return false
	}
	if !t.targetGate.Load() {
		return true
	}
	if s.m.interceptor == nil {
		return false
	}
	scope := t.targetScope(0)
	if rawURL == "" {
		rawURL = probeTargetURL(scheme, host, port)
	}
	if pinned.IsValid() {
		reqs, res := s.m.interceptor.CheckPinnedURL(intercept.WithTargetScope(ctx, scope), scope, "WebFetch", rawURL, host, port, pinned)
		return res.Code == "" && len(reqs) == 0
	}
	input, err := json.Marshal(map[string]string{"url": rawURL})
	if err != nil {
		return false
	}
	reqs, res := s.m.interceptor.CheckTargets(intercept.WithTargetScope(ctx, scope), scope, "WebFetch", input)
	return res.Code == "" && len(reqs) == 0
}

// probeTargetBlocked checks global and task block rules against the probe URL,
// hostname and pinned address. URL and fuzzy-IP rules are gate-only in the
// sandbox egress policy, so this closes that gap for the panel-originated HEAD.
func (s *Server) probeTargetBlocked(ctx context.Context, taskID, host string, port int, pinnedHost string, pinnedPort int, scheme string) (bool, error) {
	if s == nil || s.m == nil || s.m.pg == nil {
		return true, errors.New("no database")
	}
	tid, err := strconv.ParseInt(taskID, 10, 64)
	if err != nil || tid <= 0 {
		return true, errors.New("invalid task id")
	}
	rules, _, err := s.m.pg.Assets().HuntRules(tid)
	if err != nil {
		return true, err
	}
	if pinnedPort <= 0 || pinnedPort > 65535 {
		return true, errors.New("invalid pinned port")
	}
	return probeTargetRuleBlocked(rules, host, port, pinnedHost, scheme), nil
}

func probeTargetRuleBlocked(rules []db.AssetInterceptRule, host string, port int, pinnedHost, scheme string) bool {
	domains := []string{}
	ips := []string{}
	if h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), "."); h != "" {
		if net.ParseIP(h) != nil {
			ips = append(ips, h)
		} else {
			domains = append(domains, h)
		}
	}
	if p := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(pinnedHost)), "."); p != "" {
		if net.ParseIP(p) != nil {
			ips = append(ips, p)
		} else {
			domains = append(domains, p)
		}
	}
	urls := []string{}
	if scheme == "" {
		urls = []string{probeTargetURL("http", host, port), probeTargetURL("https", host, port)}
	} else {
		urls = []string{probeTargetURL(scheme, host, port)}
	}
	_, _, hit := db.MatchAssetInterceptRules(rules, domains, ips, urls)
	return hit
}

func waitProbeSpacing(ctx context.Context, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
		return true
	case <-ctx.Done():
		return false
	}
}

func probeTargetLivenessWithDial(ctx context.Context, hostPort, scheme string, dial targetLivenessDial, wait func(context.Context, time.Duration) bool) bool {
	host, portStr, err := net.SplitHostPort(hostPort)
	if err != nil {
		return false
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		return false
	}
	scheme = probeTargetScheme(scheme, port)
	for attempt := 0; attempt < targetHealthProbeAttempts; attempt++ {
		if attempt > 0 && !wait(ctx, targetHealthProbeSpacing) {
			return false
		}
		if ctx.Err() != nil {
			return false
		}
		actx, cancel := context.WithTimeout(ctx, targetHealthProbeTimeout)
		var status int
		switch scheme {
		case "https":
			status = probeHTTPHead(actx, host, port, dial, true)
		case "http":
			status = probeHTTPHead(actx, host, port, dial, false)
		default:
			// Unknown scheme: try TLS first so a TLS listener's plaintext 400
			// protocol rejection is never mistaken for an application answer.
			status = probeHTTPHead(actx, host, port, dial, true)
			if status == 0 && actx.Err() == nil {
				status = probeHTTPHead(actx, host, port, dial, false)
			}
		}
		cancel()
		if status > 0 && status < 500 {
			return true
		}
	}
	return false
}

// probeTLSUnverified opens TLS without a check of the certificate: the probe asks
// only whether the target answers, and many targets have one that nobody signed.
func probeTLSUnverified(ctx context.Context, conn net.Conn, host string) (net.Conn, error) {
	tc := tls.Client(conn, &tls.Config{ServerName: host, InsecureSkipVerify: true})
	return tc, tc.HandshakeContext(ctx)
}

func probeHTTPHead(ctx context.Context, host string, port int, dial targetLivenessDial, useTLS bool) int {
	conn, err := dial(ctx, host, port)
	if err != nil {
		return 0
	}
	defer conn.Close()
	deadline := time.Now().Add(targetHealthProbeTimeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = conn.SetDeadline(deadline)
	c := net.Conn(conn)
	if useTLS {
		if c, err = probeTLSUnverified(ctx, conn, host); err != nil {
			return 0
		}
	}
	hostHeader := net.JoinHostPort(host, strconv.Itoa(port))
	own, err := probeHeaders(ctx, http.Header{})
	if err != nil {
		return 0
	}
	if _, err := io.WriteString(c, "HEAD / HTTP/1.0\r\nHost: "+hostHeader+"\r\n"+own+"Connection: close\r\n\r\n"); err != nil {
		return 0
	}
	line, err := bufio.NewReader(io.LimitReader(c, maxProbeStatusLineBytes)).ReadString('\n')
	if err != nil {
		return 0
	}
	fields := strings.Fields(strings.TrimSpace(line))
	if len(fields) < 2 || !strings.HasPrefix(fields[0], "HTTP/") {
		return 0
	}
	code, err := strconv.Atoi(fields[1])
	if err != nil {
		return 0
	}
	return code
}

// shouldPauseForTargetHealth applies the pre-pause active liveness check,
// clears the transport outage when the target answers, re-arms escalation when
// a healthy sibling defers the pause, and refuses to pause an entire task while
// another target host:port remains healthy and active.
func (s *Server) shouldPauseForTargetHealth(ctx context.Context, ev traffic.TargetHealthEvent) bool {
	if s == nil || s.m == nil || s.m.stagnation == nil || s.m.stagnation.health == nil {
		return false
	}
	health := s.m.stagnation.health
	if !health.EventCurrent(ev) {
		return false
	}
	if s.probeTargetLiveness(ctx, ev) {
		health.RecoverTransport(ev.TaskID, ev.Host, ev.Outage)
		return false
	}
	if health.OtherHealthyTarget(ev.TaskID, ev.Host) {
		health.ResetEscalation(ev.TaskID, ev.Host, ev.Outage)
		return false
	}
	return true
}
