package intercept

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"path"
	"regexp"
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
	passed  map[int64]passedLease // by the former holder, until it is told or has the host again
	knows   map[int64]uint64      // intent -> when it last read the host, or first had it
	// The last intent that had the host or changed it, and the last one that was another.
	last, other hostChange
}

type leaseWaiter struct {
	intentID int64
	summary  string
}

type passedLease struct {
	to   int64 // the intent that got it, 0 when the run of the holder ended with it
	told bool  // the former holder knows that another one had it
}

type hostChange struct {
	intentID int64
	at       uint64 // of StatefulTargetGuard.order
}

// leaseActor is one running intent.
type leaseActor struct {
	taskID   string
	intentID int64
	run      string               // its claim in the database, "" while that is not known
	claims   map[string]bool      // hosts it was started to change
	refused  map[string]bool      // hosts it was refused and did not get since
	got      map[string]time.Time // when it asked for a host last and had it, by the clock of the database
	calls    []*statefulCall      // its tool calls that run now
	hidden   []*statefulCall      // what may be changing any of its hosts now, see autoar_hidden_change.go
}

// knownRun is what this guard, whose memory begins with the engine, knows of the runs of an
// intent.
type knownRun struct {
	resumed bool // it goes on from a conversation that is older than the guard
	told    bool // and it knows that others may have changed the hosts meanwhile
}

// leaseNews tells an intent that another one had or changed its host.
type leaseNews string

func (n leaseNews) Error() string { return string(n) }

// LeaseNews is what err tells an intent about another one that had or changed its host, ""
// for every other error. A tool that shows no errors has to show this: it is said once.
func LeaseNews(err error) string {
	var news leaseNews
	var conflict *LeaseConflictError
	switch {
	case errors.As(err, &news):
		return string(news)
	case errors.As(err, &conflict) && conflict.Passed != "":
		return conflict.Error()
	}
	return ""
}

// LeaseStop is why a tool stopped that shows no errors, with the news in err.
func LeaseStop(why string, err error) string {
	if news := LeaseNews(err); news != "" {
		return why + ": " + news
	}
	return why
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
		a = &leaseActor{taskID: taskID, intentID: intentID, claims: map[string]bool{}, refused: map[string]bool{}, got: map[string]time.Time{}}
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
	g.actor(taskID, to.intentID).refused[strings.TrimPrefix(key, taskID+"\x00")] = true
}

func (g *StatefulTargetGuard) leave(key string, intentID int64) {
	if l := g.lines[key]; l != nil {
		l.waiting = slices.DeleteFunc(l.waiting, func(w leaseWaiter) bool { return w.intentID == intentID })
	}
}

// got notes that an intent asked for the host and has it.
func (g *StatefulTargetGuard) got(key, taskID string, intentID int64) {
	a, host := g.actor(taskID, intentID), strings.TrimPrefix(key, taskID+"\x00")
	delete(a.refused, host)
	a.got[host] = time.Now()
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

// idle reports whether the holder of a host has sent no change for LeaseHandOver, and has
// none running and nothing else that may change it.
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
	taskID, _, _ := strings.Cut(key, "\x00")
	return len(entry.calls) == 0 && !g.hides(taskID, entry.intentID, now, ttl) && now.Sub(g.leases[key].lastChange) >= LeaseHandOver
}

// hides reports whether something of an intent runs that may change any of its hosts.
func (g *StatefulTargetGuard) hides(taskID string, intentID int64, now time.Time, ttl time.Duration) bool {
	a := g.actors[actorKey(taskID, intentID)]
	if a == nil {
		return false
	}
	over := false
	a.hidden = slices.DeleteFunc(a.hidden, func(c *statefulCall) bool {
		if c.running(now, ttl) {
			return false
		}
		over = over || c.alive != nil
		return true
	})
	if over {
		g.changedAll(taskID, intentID, now)
	}
	return len(a.hidden) > 0
}

// changedAll notes that an intent may have changed every host it has.
func (g *StatefulTargetGuard) changedAll(taskID string, intentID int64, now time.Time) {
	for k, entry := range g.held(taskID, intentID) {
		entry.lastChange = now
		g.leases[k] = entry
		g.changed(k, intentID)
	}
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
	taskID, _, _ := strings.Cut(key, "\x00")
	if _, ok := l.knows[to.intentID]; !ok && !g.runs[actorKey(taskID, to.intentID)].resumed {
		l.knows[to.intentID] = g.order
	}
	// One that needs several hosts gets them one after the other. The time of those it has
	// starts again, or two such intents would take them from each other for ever.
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

// beginChange is called when an intent that has all of hosts is about to change them, or with
// hidden any host it has. It refuses when another one had or changed one of hosts since the
// intent read it last.
func (g *StatefulTargetGuard) beginChange(actor StatefulActor, hosts []string, hidden, runsOn bool) error {
	if actor.IntentID <= 0 {
		return nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.clockNow()
	for _, h := range hosts {
		if why := g.needsRead(actor.TaskID, h, actor.IntentID); why != "" {
			return leaseNews(fmt.Sprintf("fresh read-only request required for host %s: %s", canonicalHost(h), why))
		}
	}
	a := g.actor(actor.TaskID, actor.IntentID)
	calls := slices.Clone(a.calls)
	if runsOn {
		calls = append(calls, &statefulCall{key: "runs on", kept: true})
	}
	if hidden {
		a.hidden = withCalls(a.hidden, calls)
		g.changedAll(actor.TaskID, actor.IntentID, now)
	}
	for _, h := range hosts {
		key := canonicalGuardKey(actor.TaskID, h)
		entry, ok := g.leases[key]
		if !ok || entry.intentID != actor.IntentID {
			continue
		}
		entry.lastChange = now
		entry.calls = withCalls(entry.calls, calls)
		g.leases[key] = entry
		g.changed(key, actor.IntentID)
	}
	return nil
}

// withCalls adds more to calls, each once.
func withCalls(calls, more []*statefulCall) []*statefulCall {
	out := slices.DeleteFunc(slices.Clone(calls), func(c *statefulCall) bool {
		return slices.ContainsFunc(more, func(d *statefulCall) bool { return c == d || c.key == d.key && c.key == "runs on" })
	})
	return append(out, more...)
}

// needsRead says why an intent has to read a host again before it changes it, "" when it
// need not.
func (g *StatefulTargetGuard) needsRead(taskID, host string, intentID int64) string {
	const again = ", so its state may have changed. Send a read-only GET to it before your next change, and compare only with what that one shows"
	key := canonicalGuardKey(taskID, host)
	if by := g.outdated(key, intentID); by != 0 {
		return fmt.Sprintf("intent #%d had this host since you last read it", by) + again
	}
	run := g.runs[actorKey(taskID, intentID)]
	if _, ok := g.line(key).knows[intentID]; ok || !run.resumed {
		return ""
	}
	run.told = true
	g.runs[actorKey(taskID, intentID)] = run
	return "the hunt engine was started again since you began, and nobody knows which intents had this and other hosts before" + again
}

// wantsRead is what an intent that got the host is told when it has to read it again first.
func (g *StatefulTargetGuard) wantsRead(taskID, host string, intentID int64, got bool) string {
	if !got {
		return ""
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.needsRead(taskID, host, intentID)
}

// passedTo says who has a host since the intent had it, "" when it did not have it. The
// caller tells the intent.
func (g *StatefulTargetGuard) passedTo(taskID, host string, intentID int64) string {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.news(canonicalGuardKey(taskID, host), intentID)
}

func (g *StatefulTargetGuard) news(key string, intentID int64) (why string) {
	l := g.line(key)
	p, ok := l.passed[intentID]
	if !ok {
		return ""
	}
	_, host, _ := strings.Cut(key, "\x00")
	if p.to != 0 {
		why = fmt.Sprintf("The reservation of host %s passed to intent #%d after two minutes without a change", host, p.to)
	} else if by := g.outdated(key, intentID); by != 0 {
		why = fmt.Sprintf("Intent #%d had host %s since your last run ended", by, host)
	}
	p.told = p.told || why != ""
	l.passed[intentID] = p
	return why
}

// tellPassed refuses the first read of a former holder that does not know yet that another
// one has its host or had it: what it reads now may show the changes of that one. The answer
// to a change tells it by itself. A call that may change any host is refused once too, and so
// is the first one of a run that goes on after the engine was started again.
func (g *StatefulTargetGuard) tellPassed(actor StatefulActor, action statefulAction) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	tell := func(key string) string {
		if l := g.lines[key]; l == nil || l.passed[actor.IntentID].told {
			return ""
		}
		return g.news(key, actor.IntentID)
	}
	reads := false
	for _, h := range action.hosts {
		if slices.Contains(action.mutationHosts, h) {
			continue
		}
		reads = true
		if why := tell(canonicalGuardKey(actor.TaskID, h)); why != "" {
			return leaseNews(why + ". What you read there from now on may show its changes, so do not compare it with what you read before. This request was not sent. Send it again to read the host as it is now; to go on with your own changes, call wait_for_lease and then read the state again")
		}
	}
	if action.hidden {
		var all []string
		for _, key := range slices.Sorted(maps.Keys(g.lines)) {
			if !strings.HasPrefix(key, actor.TaskID+"\x00") {
				continue
			}
			if why := tell(key); why != "" {
				all = append(all, why)
			}
		}
		if len(all) > 0 {
			return leaseNews(strings.Join(all, ". ") + ". Nobody can see whether this call changes something there, so it did not run. If it does, call wait_for_lease first and then read the state again. If it does not, send it again")
		}
	}
	key := actorKey(actor.TaskID, actor.IntentID)
	if run := g.runs[key]; run.resumed && !run.told && (reads || action.hidden) {
		run.told = true
		g.runs[key] = run
		return leaseNews("The hunt engine was started again since you began, and other intents may have changed the hosts of this task meanwhile. Do not compare what you read from now on with what you read before. This call did not run: send it again. Before your next change on a host, send a read-only GET to it")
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
	is := func(o *statefulCall) bool { return o == c }
	a.calls = slices.DeleteFunc(a.calls, is)
	now := g.clockNow()
	if slices.ContainsFunc(a.hidden, is) {
		a.hidden = slices.DeleteFunc(a.hidden, is)
		g.changedAll(actor.TaskID, actor.IntentID, now)
	}
	for k, entry := range g.held(actor.TaskID, actor.IntentID) {
		if slices.Contains(entry.calls, c) {
			entry.calls = slices.DeleteFunc(slices.Clone(entry.calls), is)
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
	if g.hides(actor.TaskID, actor.IntentID, now, ttl) {
		a := g.actor(actor.TaskID, actor.IntentID)
		a.hidden = append(a.hidden, c)
	}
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
	case "py_exec": // its session goes on, and a thread with it
		code := declaredFields(input).Code
		return pyThreadRe.MatchString(code) && !strings.Contains(code, ".join(")
	}
	cmd, ok := extractShellCommandText(toolName, input, "")
	return ok && detaches(cmd, 0)
}

var pyThreadRe = regexp.MustCompile(`\b(?:Thread|Timer|Process)\s*\([\s\S]*\.\s*start\s*\(`)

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

// ClaimHosts notes that an intent starts that will change hosts; run is its claim in the
// database. Until its run ends it counts like one in line for them, but only for HostsTaken:
// it has no place in the line before it asks for the host.
func (g *StatefulTargetGuard) ClaimHosts(taskID string, intentID int64, run string, hosts []string) {
	if g == nil || taskID == "" || intentID <= 0 {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	a := g.actor(taskID, intentID)
	if a.run != "" && a.run != run {
		// Its last run lost the claim and has not ended yet. The hosts stay with the intent,
		// and what that run still does counts until it ends.
		clear(a.claims)
		clear(a.refused)
		clear(a.got)
	}
	a.run = run
	for _, h := range hosts {
		a.claims[canonicalHost(h)] = true
	}
}

// RunStarts is called before the first tool call of a run. goesOn says that it goes on from
// an earlier conversation. When this guard saw no run of the intent, that one is older than
// the engine, and nobody knows any more who had the hosts since.
func (g *StatefulTargetGuard) RunStarts(taskID string, intentID int64, goesOn bool) {
	if g == nil || taskID == "" || intentID <= 0 {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if _, seen := g.runs[actorKey(taskID, intentID)]; !seen {
		g.runs[actorKey(taskID, intentID)] = knownRun{resumed: goesOn}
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
// others. It reports whether it has them all. The caller tells the intent that others may
// have changed them.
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
		g.passedTo(taskID, h, intentID)
	}
	return all
}

// RunHosts is what became of the hosts that a run asked for.
type RunHosts struct {
	Refused []string             // it was refused these and did not get them since
	Got     map[string]time.Time // when it asked last for one of these and had it
}

// RunHosts looks at a run before it is released.
func (g *StatefulTargetGuard) RunHosts(taskID string, intentID int64) RunHosts {
	if g == nil {
		return RunHosts{}
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	a := g.actors[actorKey(taskID, intentID)]
	if a == nil {
		return RunHosts{}
	}
	return RunHosts{slices.Sorted(maps.Keys(a.refused)), maps.Clone(a.got)}
}

// ReleaseRun does the same as ReleaseIntent for the run with this claim. When the intent was
// claimed again meanwhile, everything belongs to its next run and stays.
func (g *StatefulTargetGuard) ReleaseRun(taskID string, intentID int64, run string) {
	if g == nil || taskID == "" || intentID <= 0 {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if a := g.actors[actorKey(taskID, intentID)]; a == nil || a.run == "" || a.run == run {
		g.release(taskID, intentID)
	}
}

// release frees the hosts of an intent whose run ended, and takes it out of every line. What
// it knew of the hosts stays, and that it had them: when it runs again it goes on from there,
// and has to hear when another one had them meanwhile. g.mu is held.
func (g *StatefulTargetGuard) release(taskID string, intentID int64) {
	for k := range g.held(taskID, intentID) {
		g.changed(k, intentID) // it had the host until now
		g.line(k).passed[intentID] = passedLease{}
		delete(g.leases, k)
	}
	for k, l := range g.lines {
		if strings.HasPrefix(k, taskID+"\x00") {
			g.leave(k, intentID)
			if l.passed[intentID].told {
				delete(l.passed, intentID)
			}
		}
	}
	delete(g.actors, actorKey(taskID, intentID))
}
