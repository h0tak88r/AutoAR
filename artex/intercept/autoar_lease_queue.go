package intercept

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"maps"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"mvdan.cc/sh/v3/syntax"
)

// The line for a host. In ARTEX the first check that changes something on a host keeps it
// until its run ends, because every tool call of it renews the lease. Here the checks that
// wait stand in line, and a holder that has sent no change for LeaseHandOver, and has none
// running, passes the host to the first of them. Two checks never change one host at the
// same time, and no check compares with a state that another one changed without being told:
// it has to read the host again first.
//
// Everything is guarded by StatefulTargetGuard.mu, which is held for no call out of this
// package but the one that asks whether a command in the background still runs.

// hostLine is what the guard knows about a host of a task besides its lease.
type hostLine struct {
	waiting []leaseWaiter
	passed  map[int64]passedLease // by the former holder, until it has the host again
	knows   map[int64]uint64      // intent -> when it last read the host, or first had it
	// The last intent that had the host or changed it, and the last one that was another.
	last, other hostChange
}

type leaseWaiter struct {
	intentID int64
	summary  string
}

type passedLease struct {
	to   int64 // the intent that got it
	told bool  // the former holder knows
}

type hostChange struct {
	intentID int64
	at       uint64 // of StatefulTargetGuard.order
}

// leaseActor is one running intent.
type leaseActor struct {
	taskID   string
	intentID int64
	claims   map[string]bool // hosts it was started to change
	refused  map[string]bool // hosts it was refused and did not get since
	waited   bool            // it was refused one in this run
	calls    []*statefulCall // its tool calls that run now
}

// statefulCall is something of an intent that runs and may change a host.
type statefulCall struct {
	key   string
	tool  string
	begin time.Time
	at    uint64
	ended bool
	// Its end is told for certain, or it lasts until the run ends. Any other call counts for
	// the TTL at most: a call that is refused after the hook of the guard has no end.
	kept  bool
	alive func() bool // asks a command in the background
}

func (c *statefulCall) running(now time.Time, ttl time.Duration) bool {
	switch {
	case c.ended:
		return false
	case c.alive != nil:
		return c.alive()
	}
	return c.kept || now.Sub(c.begin) < ttl
}

func actorKey(taskID string, intentID int64) string {
	return taskID + "\x00" + strconv.FormatInt(intentID, 10)
}

func (g *StatefulTargetGuard) line(key string) *hostLine {
	l := g.lines[key]
	if l == nil {
		l = &hostLine{passed: map[int64]passedLease{}, knows: map[int64]uint64{}}
		g.lines[key] = l
	}
	return l
}

func (g *StatefulTargetGuard) actor(taskID string, intentID int64) *leaseActor {
	key := actorKey(taskID, intentID)
	a := g.actors[key]
	if a == nil {
		a = &leaseActor{taskID: taskID, intentID: intentID, claims: map[string]bool{}, refused: map[string]bool{}}
		g.actors[key] = a
	}
	return a
}

// changed notes that the state of a host may be another one from now on.
func (g *StatefulTargetGuard) changed(key string, intentID int64) {
	g.order++
	l := g.line(key)
	if l.last.intentID != intentID {
		l.other = l.last
	}
	l.last = hostChange{intentID, g.order}
}

// outdated returns the other intent that had or changed the host since intentID last read
// it, 0 when none did. One that never read it has nothing to compare with.
func (g *StatefulTargetGuard) outdated(key string, intentID int64) int64 {
	l := g.line(key)
	c := l.last
	if c.intentID == intentID {
		c = l.other
	}
	if known, ok := l.knows[intentID]; !ok || c.at <= known {
		return 0
	}
	return c.intentID
}

// stand puts an intent that was refused the host at the end of the line.
func (g *StatefulTargetGuard) stand(key, taskID string, to leaseWaiter) {
	l := g.line(key)
	if !slices.ContainsFunc(l.waiting, func(w leaseWaiter) bool { return w.intentID == to.intentID }) {
		l.waiting = append(l.waiting, to)
	}
	a := g.actor(taskID, to.intentID)
	a.refused[strings.TrimPrefix(key, taskID+"\x00")], a.waited = true, true
}

func (g *StatefulTargetGuard) leave(key string, intentID int64) {
	if l := g.lines[key]; l != nil {
		l.waiting = slices.DeleteFunc(l.waiting, func(w leaseWaiter) bool { return w.intentID == intentID })
	}
}

// got notes that an intent asked for the host and has it.
func (g *StatefulTargetGuard) got(key, taskID string, intentID int64) {
	delete(g.actor(taskID, intentID).refused, strings.TrimPrefix(key, taskID+"\x00"))
}

// passOn gives the host to the first one in line, when it is free, when its holder gave no
// sign of life for the TTL, or when the holder has sent no change for LeaseHandOver.
func (g *StatefulTargetGuard) passOn(key string, now time.Time, ttl time.Duration) {
	l := g.lines[key]
	for l != nil && len(l.waiting) > 0 {
		next, holder := l.waiting[0], g.leases[key]
		if holder.intentID == next.intentID {
			l.waiting = l.waiting[1:]
			continue
		}
		if holder.intentID != 0 {
			if nonNegDuration(now.Sub(holder.lastBeat)) < ttl && !g.idle(key, now, ttl) {
				return
			}
			taskID, host, _ := strings.Cut(key, "\x00")
			slog.Info("[stateful-guard] a mutation lease passes to the next in line",
				"task_id", taskID, "host", host, "old_holder_intent_id", holder.intentID, "new_holder_intent_id", next.intentID)
		}
		g.grant(key, next, now)
		return
	}
}

// idle reports whether the holder of a host has sent no change for LeaseHandOver and has
// none running.
func (g *StatefulTargetGuard) idle(key string, now time.Time, ttl time.Duration) bool {
	entry, over := g.leases[key], false
	entry.calls = slices.DeleteFunc(entry.calls, func(c *statefulCall) bool {
		if c.running(now, ttl) {
			return false
		}
		over = over || c.alive != nil
		return true
	})
	if over { // a command in the background ended since somebody looked last
		entry.lastChange = now
		g.changed(key, entry.intentID)
	}
	g.leases[key] = entry
	return len(entry.calls) == 0 && now.Sub(entry.lastChange) >= LeaseHandOver
}

// grant gives the host to an intent that does not have it.
func (g *StatefulTargetGuard) grant(key string, to leaseWaiter, now time.Time) {
	l := g.line(key)
	if old := g.leases[key]; old.intentID != 0 {
		l.passed[old.intentID] = passedLease{to: to.intentID}
		g.changed(key, old.intentID) // it had the host until now
	}
	delete(l.passed, to.intentID)
	g.leave(key, to.intentID)
	g.leases[key] = mutationLease{intentID: to.intentID, summary: to.summary, acquiredAt: now, lastBeat: now, lastChange: now}
	g.changed(key, to.intentID)
	if _, ok := l.knows[to.intentID]; !ok {
		l.knows[to.intentID] = g.order
	}
	// One that needs several hosts gets them one after the other. The time of those it has
	// starts again, or two such intents would take them from each other for ever.
	taskID, _, _ := strings.Cut(key, "\x00")
	for k, entry := range g.held(taskID, to.intentID) {
		entry.lastChange = now
		g.leases[k] = entry
	}
}

// held are the leases of an intent by their keys.
func (g *StatefulTargetGuard) held(taskID string, intentID int64) map[string]mutationLease {
	out := map[string]mutationLease{}
	for k, entry := range g.leases {
		if entry.intentID == intentID && strings.HasPrefix(k, taskID+"\x00") {
			out[k] = entry
		}
	}
	return out
}

// beginChange is called when an intent that has all of hosts is about to change them. It
// refuses when another one had or changed one of them since the intent read it last.
func (g *StatefulTargetGuard) beginChange(actor StatefulActor, hosts []string, runsOn bool) error {
	if actor.IntentID <= 0 {
		return nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.clockNow()
	for _, h := range hosts {
		if by := g.outdated(canonicalGuardKey(actor.TaskID, h), actor.IntentID); by != 0 {
			return fmt.Errorf("fresh read-only request required for host %s: %s", canonicalHost(h), readAgain(by))
		}
	}
	calls := slices.Clone(g.actor(actor.TaskID, actor.IntentID).calls)
	if runsOn {
		calls = append(calls, &statefulCall{key: "runs on", kept: true})
	}
	for _, h := range hosts {
		key := canonicalGuardKey(actor.TaskID, h)
		entry, ok := g.leases[key]
		if !ok || entry.intentID != actor.IntentID {
			continue
		}
		entry.lastChange = now
		entry.calls = slices.DeleteFunc(slices.Clone(entry.calls), func(c *statefulCall) bool {
			return slices.ContainsFunc(calls, func(d *statefulCall) bool { return c == d || c.key == d.key && c.key == "runs on" })
		})
		entry.calls = append(entry.calls, calls...)
		g.leases[key] = entry
		g.changed(key, actor.IntentID)
	}
	return nil
}

func readAgain(by int64) string {
	return fmt.Sprintf("intent #%d had this host since you last read it, so its state may have changed. Send a read-only GET to it before your next change, and compare only with what that one shows", by)
}

// wantsRead is what an intent that got the host is told when it has to read it again first.
func (g *StatefulTargetGuard) wantsRead(taskID, host string, intentID int64, got bool) string {
	if !got {
		return ""
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if by := g.outdated(canonicalGuardKey(taskID, host), intentID); by != 0 {
		return readAgain(by)
	}
	return ""
}

// passedTo is the intent that the lease of intentID passed to, 0 when it did not. The
// caller tells it.
func (g *StatefulTargetGuard) passedTo(taskID, host string, intentID int64) int64 {
	g.mu.Lock()
	defer g.mu.Unlock()
	l := g.line(canonicalGuardKey(taskID, host))
	p, ok := l.passed[intentID]
	if ok {
		p.told = true
		l.passed[intentID] = p
	}
	return p.to
}

// tellPassed refuses the first read of a former holder that does not know yet that its
// host passed on: what it reads now may show the changes of the other one. The answer to
// a change tells it by itself.
func (g *StatefulTargetGuard) tellPassed(actor StatefulActor, action statefulAction) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, h := range action.hosts {
		if slices.Contains(action.mutationHosts, h) {
			continue
		}
		if l := g.lines[canonicalGuardKey(actor.TaskID, h)]; l != nil {
			if p, ok := l.passed[actor.IntentID]; ok && !p.told {
				p.told = true
				l.passed[actor.IntentID] = p
				return fmt.Errorf("the reservation of host %s passed to intent #%d after two minutes without a change. What you read there from now on may show its changes, so do not compare it with what you read before. This request was not sent. Send it again to read the host as it is now; to go on with your own changes, call wait_for_lease and then read the state again", canonicalHost(h), p.to)
			}
		}
	}
	return nil
}

// leaveLine takes back the wait of an intent for a host.
func (g *StatefulTargetGuard) leaveLine(taskID, host string, intentID int64) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.leave(canonicalGuardKey(taskID, host), intentID)
}

// readHosts notes that an intent has read hosts with the call that ends now. What another
// one changed while the call ran, it may not have seen.
func (g *StatefulTargetGuard) readHosts(actor StatefulActor, hosts []string, tool string, input json.RawMessage) {
	if actor.IntentID <= 0 {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	at := g.order
	if a := g.actors[actorKey(actor.TaskID, actor.IntentID)]; a != nil {
		if c := a.call(toolCallKey(tool, input), tool); c != nil {
			at = c.at
		} else if len(a.calls) > 0 {
			at = a.calls[0].at // inside a call of another name
		}
	}
	for _, h := range hosts {
		l := g.line(canonicalGuardKey(actor.TaskID, h))
		l.knows[actor.IntentID] = max(l.knows[actor.IntentID], at)
	}
}

func toolCallKey(tool string, input json.RawMessage) string { return tool + "\x00" + string(input) }

// call is the running call with this key, else the oldest one of the same tool.
func (a *leaseActor) call(key, tool string) *statefulCall {
	var first *statefulCall
	for _, c := range a.calls {
		if c.key == key {
			return c
		}
		if first == nil && c.tool == tool {
			first = c
		}
	}
	return first
}

func (g *StatefulTargetGuard) open(actor StatefulActor, c *statefulCall) {
	g.mu.Lock()
	defer g.mu.Unlock()
	c.begin, c.at = g.clockNow(), g.order
	a, ttl := g.actor(actor.TaskID, actor.IntentID), g.effectiveTTL()
	a.calls = slices.DeleteFunc(a.calls, func(o *statefulCall) bool { return !o.running(c.begin, ttl) })
	a.calls = append(a.calls, c)
}

func (g *StatefulTargetGuard) close(actor StatefulActor, find func(a *leaseActor) *statefulCall) {
	g.mu.Lock()
	defer g.mu.Unlock()
	a := g.actors[actorKey(actor.TaskID, actor.IntentID)]
	if a == nil {
		return
	}
	c := find(a)
	if c == nil {
		return
	}
	c.ended = true
	a.calls = slices.DeleteFunc(a.calls, func(o *statefulCall) bool { return o == c })
	now := g.clockNow()
	for k, entry := range g.held(actor.TaskID, actor.IntentID) {
		if slices.Contains(entry.calls, c) {
			entry.calls = slices.DeleteFunc(slices.Clone(entry.calls), func(o *statefulCall) bool { return o == c })
			entry.lastChange = now
			g.leases[k] = entry
			g.changed(k, actor.IntentID)
		}
	}
}

// justChanged is how long before StartStatefulHeartbeat the check for its requests may lie.
const justChanged = 5 * time.Second

// attach lets c keep the hosts that the intent is changing now.
func (g *StatefulTargetGuard) attach(actor StatefulActor, c *statefulCall) {
	g.mu.Lock()
	defer g.mu.Unlock()
	now, ttl := g.clockNow(), g.effectiveTTL()
	for k, entry := range g.held(actor.TaskID, actor.IntentID) {
		if slices.ContainsFunc(entry.calls, func(o *statefulCall) bool { return o.running(now, ttl) }) ||
			c.alive == nil && now.Sub(entry.lastChange) < justChanged {
			entry.calls = append(slices.Clone(entry.calls), c)
			g.leases[k] = entry
		}
	}
}

// BeginStatefulCall and EndStatefulCall stand around every tool call: a host that a call
// changes stays with its intent until the call ends.
func BeginStatefulCall(ctx context.Context, toolName string, input json.RawMessage) {
	if g, actor, ok := activeStatefulActor(ctx); ok && actor.IntentID > 0 {
		g.open(actor, &statefulCall{key: toolCallKey(toolName, input), tool: toolName})
	}
}

func EndStatefulCall(ctx context.Context, toolName string, input json.RawMessage) {
	if g, actor, ok := activeStatefulActor(ctx); ok && actor.IntentID > 0 {
		g.close(actor, func(a *leaseActor) *statefulCall { return a.call(toolCallKey(toolName, input), toolName) })
	}
}

// beginOperation is the same for StartStatefulHeartbeat, which says for certain when the
// operation ends.
func (g *StatefulTargetGuard) beginOperation(actor StatefulActor) (end func()) {
	if actor.IntentID <= 0 {
		return func() {}
	}
	c := &statefulCall{kept: true}
	g.open(actor, c)
	g.attach(actor, c)
	return func() { g.close(actor, func(*leaseActor) *statefulCall { return c }) }
}

// KeepStatefulHosts is called before a tool call ends that leaves a command running in the
// background: the hosts that the call changes stay with the intent while alive reports true.
func KeepStatefulHosts(ctx context.Context, alive func() bool) {
	if g, actor, ok := activeStatefulActor(ctx); ok && actor.IntentID > 0 {
		g.attach(actor, &statefulCall{alive: alive})
	}
}

// detachers are programs that go on after the command that started them.
var detachers = []string{"at", "batch", "daemonize", "screen", "setsid", "start-stop-daemon", "systemd-run", "tmux"}

// runsOn reports whether what a call starts may still run when the call has ended, and
// nobody can tell how long: it was typed into a terminal, given to Monitor, or the command
// sends a part of itself to the background. Then the host stays with the intent as in
// ARTEX, until its run ends.
//
// The command of a command tool comes alone, without an input: ARTEX renders it first.
func runsOn(toolName string, input json.RawMessage, rendered, method string) bool {
	if input == nil && method == "" && rendered != "" {
		return detaches(rendered, 0)
	}
	if inner, innerInput, ok := UnwrapExtraTool(toolName, input); ok {
		toolName, input = inner, innerInput
	}
	switch toolName {
	case "shell_open", "shell_send", "Monitor":
		return true
	}
	cmd, ok := extractShellCommandText(toolName, input, "")
	return ok && detaches(cmd, 0)
}

func detaches(cmd string, depth int) bool {
	f, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(cmd), "")
	if err != nil {
		return true
	}
	detached, back, waits := false, -1, -1 // the last part in the background, and the last wait for all of them
	syntax.Walk(f, func(node syntax.Node) bool {
		switch n := node.(type) {
		case *syntax.Stmt:
			if n.Background || n.Coprocess || n.Disown {
				back = max(back, int(n.Pos().Offset()))
			}
		case *syntax.CallExpr:
			if len(n.Args) == 0 {
				break
			}
			prog := path.Base(n.Args[0].Lit())
			detached = detached || slices.Contains(detachers, prog)
			if prog == "wait" && len(n.Args) == 1 {
				waits = max(waits, int(n.Pos().Offset()))
			}
			for _, arg := range n.Args[1:] {
				if depth < 3 && isShellWrapper(prog) {
					if text := renderWordUnquotedShallow(arg); strings.Contains(text, "&") {
						detached = detached || detaches(text, depth+1)
					}
				}
			}
		}
		return true
	})
	return detached || back > waits
}

// What the engine asks when it hands out intents.

// ClaimHosts notes that an intent starts that will change hosts. Until its run ends it
// counts like one in line for them, but only for HostsTaken: it has no place in the line
// before it asks for the host.
func (g *StatefulTargetGuard) ClaimHosts(taskID string, intentID int64, hosts []string) {
	if g == nil || taskID == "" || intentID <= 0 || len(hosts) == 0 {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	a := g.actor(taskID, intentID)
	for _, h := range hosts {
		a.claims[canonicalHost(h)] = true
	}
}

// Quiet reports whether no intent of the task has, wants or was started to change a host.
func (g *StatefulTargetGuard) Quiet(taskID string) bool {
	if g == nil {
		return true
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, a := range g.actors {
		if a.taskID == taskID && len(a.claims) > 0 {
			return false
		}
	}
	for k := range g.leases {
		if strings.HasPrefix(k, taskID+"\x00") {
			return false
		}
	}
	for k, l := range g.lines {
		if len(l.waiting) > 0 && strings.HasPrefix(k, taskID+"\x00") {
			return false
		}
	}
	return true
}

// HostsTaken reports whether another intent has one of hosts, stands in line for it or was
// started to change it.
func (g *StatefulTargetGuard) HostsTaken(taskID string, intentID int64, hosts []string) bool {
	if g == nil {
		return false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	now, ttl := g.clockNow(), g.effectiveTTL()
	for _, h := range hosts {
		key := canonicalGuardKey(taskID, h)
		if holder := g.leases[key]; holder.intentID != 0 && holder.intentID != intentID && nonNegDuration(now.Sub(holder.lastBeat)) < ttl {
			return true
		}
		if g.lineOfOthers(key, intentID) {
			return true
		}
		for _, a := range g.actors {
			if a.taskID == taskID && a.intentID != intentID && a.claims[canonicalHost(h)] {
				return true
			}
		}
	}
	return false
}

func (g *StatefulTargetGuard) lineOfOthers(key string, intentID int64) bool {
	l := g.lines[key]
	return l != nil && slices.ContainsFunc(l.waiting, func(w leaseWaiter) bool { return w.intentID != intentID })
}

// HostsFree reports whether an intent would get all of hosts now if it asked for them.
func (g *StatefulTargetGuard) HostsFree(taskID string, intentID int64, hosts []string) bool {
	if g == nil {
		return true
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	now, ttl := g.clockNow(), g.effectiveTTL()
	for _, h := range hosts {
		key := canonicalGuardKey(taskID, h)
		if g.lineOfOthers(key, intentID) {
			return false
		}
		if holder := g.leases[key]; holder.intentID != 0 && holder.intentID != intentID &&
			nonNegDuration(now.Sub(holder.lastBeat)) < ttl && !g.idle(key, now, ttl) {
			return false
		}
	}
	return true
}

// TakeHosts gives an intent all of hosts that it can have now, and a place in line for the
// others. It reports whether it has them all.
func (g *StatefulTargetGuard) TakeHosts(taskID string, intentID int64, summary string, hosts []string) bool {
	all := true
	for _, h := range hosts {
		ok := false
		for range 2 { // the first time only stands in line behind a holder that is idle
			if ok, _ = g.acquireMutationLeaseStatusCtx(context.Background(), taskID, h, intentID, summary); ok {
				break
			}
		}
		all = all && ok
	}
	return all
}

// HostsRefused returns the hosts that a running intent was refused and did not get since,
// and whether it was refused any in this run.
func (g *StatefulTargetGuard) HostsRefused(taskID string, intentID int64) (hosts []string, waited bool) {
	if g == nil {
		return nil, false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	a := g.actors[actorKey(taskID, intentID)]
	if a == nil {
		return nil, false
	}
	return slices.Sorted(maps.Keys(a.refused)), a.waited
}

// forget takes an intent whose run ended out of every line. What it knew of the hosts
// stays: when it runs again it goes on from there. g.mu is held.
func (g *StatefulTargetGuard) forget(taskID string, intentID int64) {
	for k, l := range g.lines {
		if strings.HasPrefix(k, taskID+"\x00") {
			g.leave(k, intentID)
			delete(l.passed, intentID)
		}
	}
	delete(g.actors, actorKey(taskID, intentID))
}
