package server

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/norma/llm"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/llmrec"
	"github.com/Autumn-27/artex/traffic"
)

// What the engine does with a host that banned this client (traffic/target_ban.go):
// intents on it stay open, intents on the other hosts run, one light request at the
// end of the cooldown reopens it, and the task is paused only when no useful work is
// left before the ban ends. The state lives in memory. After a restart it is learned
// again from the first refused requests; a pause and the hints are stored.

const (
	banFrontier     = 200             // open intents looked at while a host is banned
	banPauseEvery   = 10              // audit scans (egressAuditScanEvery) between two looks at a pause
	banDeadlineSlot = 5 * time.Minute // a ban that ends later than this before the deadline leaves no useful time
	banMaxIdle      = 6 * time.Hour   // longest wait of a task without a deadline
	banCheckTimeout = 10 * time.Second
	banCheckMaxRead = 64 << 10
)

func observedPath(o traffic.Observed) string {
	u, err := url.Parse(o.URL)
	if err != nil {
		return ""
	}
	if u.Path == "" {
		return "/"
	}
	return u.Path
}

// scanBans runs in auditLoop. It asks for the checks that are due, for a new check
// after the operator resumed a task, and for a pause when nothing is left to do.
func (l *stagnationLink) scanBans() {
	if l == nil || l.m == nil || l.health == nil {
		return
	}
	e := l.m.engine.Load()
	if e == nil {
		return
	}
	l.banScans++
	resets := map[string]uint64{}
	for _, id := range l.health.BannedTasks() {
		t, ok := l.m.Task(id)
		if !ok || t == nil {
			continue
		}
		now := t.planResets.Load()
		seen, known := l.banResets[id]
		if !known {
			seen = now
		}
		resets[id] = seen
		if !e.dispatching(t) {
			continue
		}
		if seen != now {
			l.health.RecheckBans(id)
			resets[id] = now
		}
		for _, ev := range l.health.DueBanChecks(id) {
			l.queueHealth(ev)
		}
		if l.banScans%banPauseEvery == 0 {
			if ev, _, due := e.banPauseDue(t); due && ev.PlanResets == now {
				l.queueHealth(ev)
			}
		}
	}
	l.banResets = resets
}

func (l *stagnationLink) queueHealth(ev traffic.TargetHealthEvent) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.queueHealthLocked(ev)
}

func (l *stagnationLink) handleBan(ev traffic.TargetHealthEvent) {
	if ev.Ban == traffic.BanLifted {
		l.banLifted(ev)
		return
	}
	if fn := l.unreachableHandler(); fn != nil {
		fn(ev)
	}
}

// banLifted wakes the planner. The text is not stored: the graph keeps the hint of
// the ban, and host_cooldowns shows what still holds.
func (l *stagnationLink) banLifted(ev traffic.TargetHealthEvent) {
	log.Printf("[target-health] task %s: %s no longer refuses this client", ev.TaskID, oneLineBounded(ev.Host, 120))
	if t, ok := l.m.Task(ev.TaskID); ok && t != nil {
		t.NotifyHint("target_health", []string{banText(ev)})
	}
}

func banText(ev traffic.TargetHealthEvent) string {
	host := oneLineBounded(ev.Host, 120)
	if ev.Ban == traffic.BanLifted {
		return fmt.Sprintf("[Target health] %s answers this client again after its ban. Its open intents run again.", host)
	}
	reason := "it answers the same refusal on pages that opened before"
	if ev.Stated {
		reason = "it asked for this pause with Retry-After"
	}
	return fmt.Sprintf("[Target health] %s banned this client (HTTP %d): %s. ARTEX starts no new intent on it until %s, then asks it once with one light request. Stop sending requests to this host now, do not wait for it in a command and do not look for a way around the ban. Record what you have; if work is left there, record a fact with outcome incomplete and a checkpoint, then go on with another host or end the run.",
		host, ev.LastStatusCode, reason, ev.Until.UTC().Format(time.RFC3339))
}

// dispatching reports whether the task may start work now.
func (e *Engine) dispatching(t *Task) bool {
	lifecycle := t.lifecycleSnapshot()
	return !e.IsPaused(t.ID) && !lifecycle.Paused && !lifecycle.Queued && !isTerminalStatus(lifecycle.Status) &&
		!e.isSettling(t.ID) && !e.IsDeleting(t.ID)
}

// banHold is the state of the bans of a task at one moment.
type banHold struct {
	bans      []traffic.TargetBan
	answering []string // host:port that answer now
	hosts     taskHosts
	all       bool // every host in play is banned
}

func hostPort(s string) (string, int) {
	h, p, err := net.SplitHostPort(s)
	if err != nil {
		return strings.Trim(strings.ToLower(s), "[]"), 0
	}
	n, _ := strconv.Atoi(p)
	return strings.ToLower(h), n
}

// banned reports whether the host is banned. A target without a port is banned when
// one port of the host is and no other port answers.
func (h *banHold) banned(name string, port int) bool {
	hit := false
	for _, b := range h.bans {
		if bn, bp := hostPort(b.Host); bn == name && (port == 0 || port == bp) {
			hit = true
		}
	}
	if !hit || port != 0 {
		return hit
	}
	return !slices.ContainsFunc(h.answering, func(a string) bool { n, _ := hostPort(a); return n == name })
}

// taskHosts is what the goal and the scope of a task say about its hosts.
type taskHosts struct {
	targets []intercept.Target // named in the goal, and the exact hosts of the scope
	scope   []db.TaskScope     // declared rows that cover hosts
	unread  bool               // the scope could not be read
}

// bareHosts returns the host names that text writes without a scheme. Names after a
// slash or an at sign, and file names, are left out.
func bareHosts(text string) []string {
	var out []string
	for i := 0; i < len(text); {
		if !isHostByte(text[i]) {
			i++
			continue
		}
		start := i
		for i < len(text) && isHostByte(text[i]) {
			i++
		}
		if start > 0 && strings.IndexByte("/@", text[start-1]) >= 0 {
			continue
		}
		name := strings.ToLower(strings.Trim(text[start:i], ".-"))
		if tail := name[strings.LastIndexByte(name, '.')+1:]; tail != name && bareTLDRe.MatchString(tail) && !bareFileRe.MatchString(tail) {
			out = append(out, name)
		}
	}
	return out
}

var (
	bareTLDRe  = regexp.MustCompile(`^(?:[a-z]{2,}|xn--[a-z0-9-]+)$`)
	bareFileRe = regexp.MustCompile(`^(?:php\d?|html?|js|json|txt|xml|aspx?|jspx?|css|ya?ml|ini|conf|log|bak|sql|csv|pdf|git|env|jar|war|exe)$`)
)

func (e *Engine) taskHosts(t *Task) taskHosts {
	th := taskHosts{}
	for _, tg := range commandTargets(t.Goal) {
		if tg.Kind != intercept.TargetCIDR {
			th.targets = append(th.targets, tg)
		}
	}
	for _, name := range bareHosts(t.Goal) {
		th.targets = append(th.targets, intercept.Target{Host: name})
	}
	id, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil || e.m == nil || e.m.assets == nil {
		return th
	}
	rows, err := e.m.assets.ListTaskScope(id)
	if err != nil {
		log.Printf("[target-health] task %s: read scope: %v", t.ID, err)
		th.unread = true
	}
	th.addScope(rows)
	return th
}

// addScope adds the scope rows: the declared ones first, since an exact row that ARTEX
// added for an asset counts only when they cover it.
func (th *taskHosts) addScope(rows []db.TaskScope) {
	for _, r := range rows {
		if r.Source != "auto" && (r.Domain != "" || r.Net != "") {
			th.scope = append(th.scope, r)
		}
	}
	for _, r := range rows {
		host := ""
		switch r.Kind {
		case "subdomain", "exact_host":
			host = strings.ToLower(r.Domain)
		case "ip":
			if p, err := netip.ParsePrefix(r.Net); err == nil && p.IsSingleIP() {
				host = p.Addr().Unmap().String()
			}
		}
		if host != "" && th.inScope(host) {
			th.targets = append(th.targets, intercept.Target{Host: host})
		}
	}
}

func (th *taskHosts) inScope(host string) bool {
	addr, addrErr := netip.ParseAddr(host)
	for _, r := range th.scope {
		if r.Net != "" {
			if p, err := netip.ParsePrefix(r.Net); err == nil && addrErr == nil && p.Contains(addr.Unmap()) {
				return true
			}
			continue
		}
		if d := strings.ToLower(r.Domain); host == d || r.Kind == "root_domain" && strings.HasSuffix(host, "."+d) {
			return true
		}
	}
	return false
}

// inPlay reports whether a host the task contacted is one of its targets, and not a
// third party such as a package mirror. Without any declared target every host is.
func (th *taskHosts) inPlay(host string) bool {
	name, _ := hostPort(host)
	return len(th.targets) == 0 && len(th.scope) == 0 || th.names(name) || th.inScope(name)
}

func (th *taskHosts) names(host string) bool {
	return slices.ContainsFunc(th.targets, func(tg intercept.Target) bool { return tg.Host == host })
}

// banHold returns nil when no host of the task is banned.
func (e *Engine) banHold(t *Task) *banHold {
	if e.m == nil || e.m.stagnation == nil {
		return nil
	}
	bans, answering := e.m.stagnation.health.Bans(t.ID)
	if len(bans) == 0 {
		return nil
	}
	h := &banHold{bans: bans, answering: answering, hosts: e.taskHosts(t)}
	h.all = !h.hosts.unread && !slices.ContainsFunc(h.hosts.targets, func(tg intercept.Target) bool { return !h.banned(tg.Host, tg.Port) }) &&
		!slices.ContainsFunc(answering, h.hosts.inPlay)
	return h
}

// intentTargets returns the hosts an intent is about: its assets, else the URLs and
// addresses of its summary, else the host names in it that keep accepts.
func (e *Engine) intentTargets(in *db.Node, keep func(name string) bool) []intercept.Target {
	var out []intercept.Target
	_, surfaces := e.intentFrontierTargets(in)
	for _, s := range surfaces {
		if strings.Contains(s, "://") {
			out = append(out, commandTargets(s)...)
		} else {
			name, port := hostPort(s)
			out = append(out, intercept.Target{Host: name, Port: port})
		}
	}
	if len(out) > 0 {
		return out
	}
	summary := intentSummaryOf(in)
	if out = commandTargets(summary); len(out) > 0 {
		return out
	}
	for _, name := range bareHosts(summary) {
		if keep(name) {
			out = append(out, intercept.Target{Host: name})
		}
	}
	return out
}

// knows reports whether name is a host of the task, and not any dotted word.
func (h *banHold) knows(name string) bool {
	same := func(host string) bool { n, _ := hostPort(host); return n == name }
	return h.hosts.names(name) || h.hosts.inScope(name) || slices.ContainsFunc(h.answering, same) ||
		slices.ContainsFunc(h.bans, func(b traffic.TargetBan) bool { return same(b.Host) })
}

// intentHeld reports whether an intent waits for a ban: every host it is about is
// banned. One that names no host waits only when every host in play is banned.
func (e *Engine) intentHeld(h *banHold, in *db.Node) bool {
	targets := e.intentTargets(in, h.knows)
	if len(targets) == 0 {
		return h.all
	}
	return !slices.ContainsFunc(targets, func(tg intercept.Target) bool { return !h.banned(tg.Host, tg.Port) })
}

// allHeld reports whether every open intent waits for a ban.
func (e *Engine) allHeld(h *banHold, open []*db.Node) bool {
	return !slices.ContainsFunc(open, func(in *db.Node) bool { return !e.intentHeld(h, in) })
}

func (t *Task) hasPendingTriggers() bool {
	t.trigMu.Lock()
	defer t.trigMu.Unlock()
	return len(t.pendingTriggers) > 0
}

// allFrontierHeld paginates through the entire open (or ready open) frontier
// and reports whether every intent in it is held by h.
func (e *Engine) allFrontierHeld(t *Task, h *banHold, readyOnly bool) (bool, error) {
	var (
		page []*db.Node
		err  error
	)
	if readyOnly {
		page, err = t.Store.ReadyFrontier(banFrontier)
	} else {
		page, err = t.Store.Frontier(banFrontier)
	}
	for err == nil && len(page) > 0 {
		if !e.allHeld(h, page) {
			return false, nil
		}
		if len(page) < banFrontier {
			return true, nil
		}
		last := page[len(page)-1]
		if readyOnly {
			page, err = t.Store.ReadyFrontierAfter(last.Priority, last.ID, banFrontier)
		} else {
			page, err = t.Store.FrontierAfter(last.Priority, last.ID, banFrontier)
		}
	}
	return err == nil, err
}

// banHoldsPlanning reports whether a planner round would only spend tokens: every
// host in play is banned, every ready intent waits for that, and nothing happened
// that the planner has not read. A result, a finding, the notice of the ban or a word
// of the operator lets a round through.
func (e *Engine) banHoldsPlanning(t *Task) bool {
	h := e.banHold(t)
	if h == nil || !h.all || t.hasPendingTriggers() {
		return false
	}
	held, err := e.allFrontierHeld(t, h, true)
	return err == nil && held
}

// banPauseDue reports whether the task should be paused for its bans, with the
// reason for the operator: every host in play is banned, nothing runs or can run, and
// the first ban ends too late for the time limit of the task, or after a very long
// wait when it has none. A ban the operator resumed the task under never pauses it
// again.
func (e *Engine) banPauseDue(t *Task) (traffic.TargetHealthEvent, string, bool) {
	resets := t.planResets.Load()
	h := e.banHold(t)
	if h == nil || !h.all || e.ActiveLLMCalls(t.ID) > 0 || t.hasPendingTriggers() {
		return traffic.TargetHealthEvent{}, "", false
	}
	first, since := h.bans[0], h.bans[0].Since
	for _, b := range h.bans {
		if b.NoPause {
			return traffic.TargetHealthEvent{}, "", false
		}
		if b.Until.Before(first.Until) {
			first = b
		}
		if b.Since.After(since) {
			since = b.Since // from here on nothing was left
		}
	}
	limit := since.Add(banMaxIdle)
	why := fmt.Sprintf("a run without a time limit waits at most %d hours", int(banMaxIdle/time.Hour))
	if dl := e.taskDeadline(t); dl > 0 {
		limit = time.Unix(dl, 0).Add(-banDeadlineSlot)
		why = "the time limit of the run leaves no useful time after that"
	}
	if first.Until.Before(limit) {
		return traffic.TargetHealthEvent{}, "", false
	}
	// Scheduled intents count: one on another host will run at its time.
	if held, err := e.allFrontierHeld(t, h, false); err != nil || !held {
		return traffic.TargetHealthEvent{}, "", false
	}
	hosts := make([]string, 0, 4)
	for _, b := range h.bans[:min(len(h.bans), 4)] {
		hosts = append(hosts, fmt.Sprintf("%s (HTTP %d, until %s)", oneLineBounded(b.Host, 120), b.Status, b.Until.UTC().Format(time.RFC3339)))
	}
	if n := len(h.bans) - len(hosts); n > 0 {
		hosts = append(hosts, fmt.Sprintf("%d more", n))
	}
	reason := fmt.Sprintf("Paused: every target host in play banned this client, %s, and %s. Resume the run when the ban is over: it then asks each host once and goes on where it stopped.", strings.Join(hosts, ", "), why)
	return traffic.TargetHealthEvent{TaskID: t.ID, Host: first.Host, Outage: first.Outage, Ban: traffic.BanPauseDue, Until: first.Until, PlanResets: resets}, reason, true
}

// handleTargetBan does the two steps that need the server.
func (s *Server) handleTargetBan(ev traffic.TargetHealthEvent) {
	switch ev.Ban {
	case traffic.BanCheckDue:
		s.checkTargetBan(ev)
	case traffic.BanPauseDue:
		s.pauseTaskForBan(ev)
	}
}

func (s *Server) checkTargetBan(ev traffic.TargetHealthEvent) {
	if s == nil || s.m == nil || s.m.stagnation == nil || s.m.stagnation.health == nil {
		return
	}
	t, ok := s.m.Task(ev.TaskID)
	if !ok || t == nil || s.engine == nil || !s.engine.dispatching(t) {
		s.m.stagnation.health.CancelBanCheck(ev)
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), banCheckTimeout)
	defer cancel()
	check := s.targetBanCheck
	if check == nil {
		check = s.sendBanCheck
	}
	out, ok := s.m.stagnation.health.FinishBanCheck(ev, check(ctx, ev))
	if !ok {
		return
	}
	if out.Ban == traffic.BanLifted {
		s.m.stagnation.banLifted(out)
		return
	}
	log.Printf("[target-health] task %s: %s still refuses this client, next check at %s", ev.TaskID, oneLineBounded(ev.Host, 120), out.Until.UTC().Format(time.RFC3339))
}

// sendBanCheck sends one GET / without credentials to a host whose cooldown is over.
func (s *Server) sendBanCheck(ctx context.Context, ev traffic.TargetHealthEvent) traffic.BanCheck {
	dial, scheme, ok := s.targetProbeDial(ctx, ev)
	if !ok {
		return traffic.BanCheck{NotSent: true}
	}
	return banCheckWithDial(s.withProbeScope(ctx, ev.TaskID), ev.Host, scheme, dial)
}

func banCheckWithDial(ctx context.Context, target, scheme string, dial targetLivenessDial) traffic.BanCheck {
	host, port := hostPort(target)
	conn, err := dial(ctx, host, port)
	if err != nil {
		return traffic.BanCheck{NotSent: errors.Is(err, errTargetProbeBlocked)}
	}
	defer conn.Close()
	if d, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(d)
	}
	name, tls := net.JoinHostPort(host, strconv.Itoa(port)), scheme == "https"
	if tls && port == 443 || !tls && port == 80 {
		name = strings.TrimSuffix(name, ":"+strconv.Itoa(port))
	}
	if tls {
		if conn, err = probeTLSUnverified(ctx, conn, host); err != nil {
			return traffic.BanCheck{}
		}
	}
	own, err := probeHeaders(ctx, http.Header{"User-Agent": {"artex-health-check"}, "Accept": {"*/*"}})
	if err != nil {
		return traffic.BanCheck{NotSent: true}
	}
	if _, err := io.WriteString(conn, "GET / HTTP/1.1\r\nHost: "+name+"\r\n"+own+"Connection: close\r\n\r\n"); err != nil {
		return traffic.BanCheck{}
	}
	resp, err := http.ReadResponse(bufio.NewReader(io.LimitReader(conn, banCheckMaxRead)), &http.Request{Method: http.MethodGet})
	if err != nil {
		return traffic.BanCheck{}
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return traffic.BanCheck{Status: resp.StatusCode, Header: resp.Header, Body: body}
}

func (s *Server) pauseTaskForBan(ev traffic.TargetHealthEvent) {
	t, ok := s.m.Task(ev.TaskID)
	if !ok || t == nil || !s.engine.dispatching(t) {
		return
	}
	if t.planResets.Load() != ev.PlanResets {
		return
	}
	_, reason, due := s.engine.banPauseDue(t)
	if !due {
		return
	}
	cause := agent.Causef("target_unhealthy", "Every target host in play banned this client", "%s", reason)
	_, err := s.applyTaskControlWithCauseCheck(t, "pause", cause, func() error {
		// The operator may have resumed the task, or a host may answer again.
		if _, _, due := s.engine.banPauseDue(t); !due || t.planResets.Load() != ev.PlanResets {
			return errTargetHealthOutageStale
		}
		return nil
	})
	if errors.Is(err, errTargetHealthOutageStale) {
		return
	}
	if err != nil {
		log.Printf("[target-health] task %s pause for a ban: %v", t.ID, err)
		return
	}
	s.engine.emitActivity(t, db.Activity{Worker: "system", Kind: "text", IsError: true, Summary: reason})
}

// hostBudget returns the meter of spend per host of a task.
func (e *Engine) hostBudget(taskID string) *agent.HostBudget {
	v, ok := e.hostBudgets.Load(taskID)
	if !ok {
		v, _ = e.hostBudgets.LoadOrStore(taskID, &agent.HostBudget{})
	}
	return v.(*agent.HostBudget)
}

// countHostRequest counts one request of a running intent for the spend per host.
func (l *stagnationLink) countHostRequest(o traffic.Observed) {
	if l.m == nil || o.IntentID <= 0 {
		return
	}
	if e := l.m.engine.Load(); e != nil {
		e.hostBudget(o.TaskID).Request(o.IntentID, targetHealthHost(o))
	}
}

// meterHosts meters a worker run for the spend per host, with or without a budget.
// done charges the run to the hosts it sent requests to, and wires late cost
// reconciliation from meter into the same host allocation. The cost is known only
// when the task has a cost budget.
func (e *Engine) meterHosts(ctx context.Context, taskID string, intentID int64, meter *agent.IntentMeter) (_ context.Context, done func(agent.WriteCounts)) {
	hb := e.hostBudget(taskID)
	hb.Start(intentID)
	run := agent.NewSpendMeter()
	ctx = llmrec.WithUsageSink(ctx, func(u llm.Usage) { run.Record(u) })
	return ctx, func(wrote agent.WriteCounts) {
		spent := run.Spent()
		if meter == nil {
			hb.Finish(intentID, spent, wrote)
			return
		}
		var (
			mu    sync.Mutex
			alloc *agent.HostAllocation
			late  int64
		)
		spent.CostMicros = meter.OnCostReconciled(func(costMicros int64) {
			mu.Lock()
			a := alloc
			if a == nil {
				late += costMicros
				mu.Unlock()
				return
			}
			mu.Unlock()
			hb.AddCostMicros(a, costMicros)
		})
		a := hb.FinishAllocation(intentID, spent, wrote)
		if a == nil {
			return
		}
		mu.Lock()
		alloc = a
		pending := late
		late = 0
		mu.Unlock()
		if pending > 0 {
			hb.AddCostMicros(a, pending)
		}
	}
}

// withHostSignals gives a planner round the bans and the budget pressure of the hosts, and
// the branches of its work that are over their budget.
func (e *Engine) withHostSignals(ctx context.Context, t *Task) context.Context {
	var s agent.HostSignals
	if h := e.banHold(t); h != nil {
		for _, b := range h.bans {
			s.Cooldowns = append(s.Cooldowns, agent.HostCooldown{Host: b.Host, Until: b.Until, Status: b.Status, Stated: b.Stated})
		}
	}
	th := e.taskHosts(t)
	s.Pressure = e.hostBudget(t.ID).Pressure(th.inPlay)
	qctx, cancel := context.WithTimeout(ctx, puctQueryTime)
	defer cancel()
	s.Spent = e.spentBranches(qctx, t)
	return agent.WithHostSignals(ctx, s)
}

// intentHighPressure reports whether every host in is about has high budget pressure.
func (e *Engine) intentHighPressure(in *db.Node, high []string) bool {
	if len(high) == 0 {
		return false
	}
	targets := e.intentTargets(in, func(string) bool { return true })
	return len(targets) > 0 && !slices.ContainsFunc(targets, func(tg intercept.Target) bool {
		return !slices.ContainsFunc(high, func(h string) bool {
			name, port := hostPort(h)
			return name == tg.Host && (tg.Port == 0 || tg.Port == port)
		})
	})
}

// orderByHostBudget moves an intent behind the others of the same priority when every
// host it is about has a high budget pressure. No intent is dropped.
func (e *Engine) orderByHostBudget(t *Task, ready []*db.Node) []*db.Node {
	b := e.hostBudget(t.ID)
	high := b.HighHosts()
	if len(ready) < 2 || len(high) == 0 {
		return ready
	}
	late := map[int64]int{}
	for _, in := range ready {
		if e.intentHighPressure(in, high) {
			late[in.ID] = 1
		}
	}
	slices.SortStableFunc(ready, func(a, b *db.Node) int {
		if a.Priority != b.Priority {
			return b.Priority - a.Priority
		}
		return late[a.ID] - late[b.ID]
	})
	return ready
}
