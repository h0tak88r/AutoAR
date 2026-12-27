package server

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"log"
	"maps"
	"slices"
	"strings"
	"sync"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	actool "github.com/Autumn-27/norma/tool"
)

// What the engine does about the reservation of hosts (intercept/autoar_lease_queue.go).
// A check that will change a host starts when no other one has the host or is about to, as
// long as anything else can run. A check that ended without the host it waited for goes on
// later. ARTEX hands out checks by priority alone, and they waited for each other.

// hostClaims is what a hunt keeps to hand out its checks.
type hostClaims struct {
	mu    sync.Mutex // one claim at a time: two workers do not take two checks that change one host
	hosts map[int64]claimHosts
}

type claimHosts struct {
	payload string
	hosts   []string
}

// hostUse is what a check says about the hosts it changes.
type hostUse struct {
	Summary      string   `json:"summary"`
	WaitForLease bool     `json:"wait_for_lease"`
	Waited       []string `json:"lease_hosts"` // it was put back because it did not get these
	Tries        int      `json:"lease_tries"`
}

func hostUseOf(in *db.Node) hostUse {
	var u hostUse
	_ = json.Unmarshal(in.Payload, &u) // a field of another type is skipped, the others are kept
	return u
}

func (u hostUse) putBack() bool { return u.Waited != nil }

// hostTurn looks at the checks for one claim.
type hostTurn struct {
	e     *Engine
	t     *Task
	guard *intercept.StatefulTargetGuard
	busy  bool // a host is reserved, or a running check is about to change one
	known func(name string) bool
	over  bool       // a check was passed over
	left  []*db.Node // of these the ones to take when nothing else is left
	waits []*db.Node // and those that were put back and whose host is not free yet
}

// hostTurn begins a claim; done ends it.
func (e *Engine) hostTurn(t *Task) *hostTurn {
	h := &hostTurn{e: e, t: t, guard: e.statefulGuardForTask(t)}
	if h.guard != nil {
		t.hostClaims.mu.Lock()
		h.busy, h.known = !h.guard.Quiet(t.ID), e.knownHosts(t, h.guard)
	}
	return h
}

func (h *hostTurn) done() {
	if h.guard != nil {
		h.t.hostClaims.mu.Unlock()
	}
}

// knownHosts tells the hosts of a hunt from any other dotted word.
func (e *Engine) knownHosts(t *Task, guard *intercept.StatefulTargetGuard) func(name string) bool {
	hosts := sync.OnceValue(func() taskHosts { return e.taskHosts(t) })
	return func(name string) bool {
		if guard.HasBaseline(t.ID, name) {
			return true
		}
		th := hosts()
		return th.names(name) || th.inScope(name)
	}
}

// changes returns the hosts that a check will change, nil for one that reads or names none.
func (h *hostTurn) changes(in *db.Node) []string {
	u := hostUseOf(in)
	if len(u.Waited) > 0 {
		return u.Waited
	}
	if !u.WaitForLease && !u.putBack() && !agent.IntentLooksMutating(u.Summary) {
		return nil
	}
	c := &h.t.hostClaims
	if seen, ok := c.hosts[in.ID]; ok && seen.payload == string(in.Payload) {
		return seen.hosts
	}
	hosts := hostNames(h.e.intentTargets(in, h.known))
	if len(hosts) > 0 {
		if c.hosts == nil || len(c.hosts) > 5*banFrontier {
			c.hosts = map[int64]claimHosts{}
		}
		c.hosts[in.ID] = claimHosts{string(in.Payload), hosts}
	}
	return hosts
}

func hostNames(targets []intercept.Target) (names []string) {
	for _, tg := range targets {
		if tg.Kind != intercept.TargetCIDR && tg.Host != "" && !slices.Contains(names, tg.Host) {
			names = append(names, tg.Host)
		}
	}
	return names
}

// taken reports whether in changes a host that is reserved or that a running check is about
// to change.
func (h *hostTurn) taken(in *db.Node) bool {
	if !h.busy {
		return false
	}
	hosts := h.changes(in)
	return len(hosts) > 0 && h.guard.HostsTaken(h.t.ID, in.ID, hosts)
}

// passes reports whether another check goes first, because the host of in is taken. It
// keeps in for rest.
func (h *hostTurn) passes(in *db.Node) bool {
	if !h.taken(in) {
		return false
	}
	hosts := h.changes(in)
	h.over = true
	// One that was put back has nothing to do without its host: it read what it could.
	list := &h.left
	if hostUseOf(in).putBack() && !h.guard.HostsFree(h.t.ID, in.ID, hosts) {
		list = &h.waits
	}
	if len(*list) < banFrontier {
		*list = append(*list, in)
	}
	return true
}

// rest are the checks that were passed over, in the order to take them when nothing else is
// left: they read what they can, and stand in line for the host. slow ones come last among
// those of the same priority.
//
// While a check that was put back waits for a host, new ones that would stand in the same line
// and matter no more are left out. Else they keep that line full: its turn never comes, or it
// starts, waits in vain once more and has used up its tries.
func (h *hostTurn) rest(slow func(in *db.Node) bool) []*db.Node {
	later := map[int64]int{}
	for _, in := range h.left {
		if slow(in) {
			later[in.ID] = 1
		}
	}
	order := func(a, b *db.Node) int {
		return cmp.Or(b.Priority-a.Priority, later[a.ID]-later[b.ID])
	}
	slices.SortStableFunc(h.left, order)
	return slices.DeleteFunc(h.left, func(in *db.Node) bool {
		return !hostUseOf(in).putBack() && slices.ContainsFunc(h.waits, func(w *db.Node) bool {
			return w.Priority >= in.Priority && slices.ContainsFunc(h.changes(in), func(host string) bool { return slices.Contains(h.changes(w), host) })
		})
	})
}

// take notes that the check in starts with the claim run.
func (h *hostTurn) take(in *db.Node, run string) {
	if h.guard != nil {
		h.guard.ClaimHosts(h.t.ID, in.ID, run, h.changes(in))
	}
}

// leaseMessageID starts the request id of what the engine tells a check that was put back.
const leaseMessageID = noAnswerID + "lease-"

// leaseMessage takes the hosts for a check that was put back, and is its next message.
func (e *Engine) leaseMessage(t *Task, in *db.Node) (requestID, message string) {
	u := hostUseOf(in)
	if !u.putBack() {
		return "", ""
	}
	now := "Ask for the reservation of the host you waited for again with wait_for_lease."
	if len(u.Waited) > 0 {
		hosts := strings.Join(u.Waited, " and ")
		if guard := e.statefulGuardForTask(t); guard == nil || guard.TakeHosts(t.ID, in.ID, u.Summary, u.Waited) {
			now = hosts + " is free now and reserved for you."
		} else {
			now = "You stand in line for " + hosts + ": call wait_for_lease for it."
		}
	}
	return fmt.Sprintf("%s%d-%d", leaseMessageID, in.ID, u.Tries), "This is from the engine, not from a person: your last run ended while another intent had the reservation you needed. " + now +
		" Go on with the part of your work that waited for it, and only that: what you did and recorded before stays. Other intents may have changed the host since, so send a fresh read-only request to it before your first change. Then record the result and finish."
}

// leaseEnd is what a check that ends still needs of the hosts it asked for.
type leaseEnd struct {
	again bool     // it needs one
	hosts []string // the hosts, empty when nobody knows which
	got   []int64  // its blocked facts whose host it had afterwards
}

// leaseLeft looks at a check whose run has ended. It needs a host that it was refused, and
// one that a blocked fact of it waits for, when it did not have that host after it wrote the
// fact: the host passed on before, or it only looked who has it. When the planner has made
// a new check of such a fact meanwhile, that one does the rest.
func (e *Engine) leaseLeft(t *Task, in *db.Node, run intercept.RunHosts) (left leaseEnd) {
	guard := e.statefulGuardForTask(t)
	if guard == nil {
		return left
	}
	need := func(host string) {
		if !slices.Contains(left.hosts, host) {
			left.hosts = append(left.hosts, host)
		}
	}
	for _, host := range run.Refused {
		need(host)
	}
	left.again = len(left.hosts) > 0
	facts, err := t.Store.LeaseNeeds(context.Background(), in.ID)
	if err != nil {
		log.Printf("[lease] task %s intent #%d: its blocked facts could not be read: %v", t.ID, in.ID, err)
	}
	if len(facts) == 0 {
		return left
	}
	if slices.ContainsFunc(facts, func(f db.LeaseNeed) bool { return f.Taken }) {
		return leaseEnd{}
	}
	known := e.knownHosts(t, guard)
	for _, f := range facts {
		hosts := hostsNamed(f.Need, known)
		if len(hosts) == 0 { // then it is about those the run asked for
			hosts = append(slices.Sorted(maps.Keys(run.Got)), run.Refused...)
		}
		late := slices.DeleteFunc(slices.Clone(hosts), func(host string) bool { return run.Got[host].After(f.Since) })
		if len(hosts) > 0 && len(late) == 0 {
			left.got = append(left.got, f.Fact)
			continue
		}
		left.again = true
		for _, host := range late {
			need(host)
		}
	}
	if left.again && len(left.hosts) == 0 {
		left.hosts = hostNames(e.intentTargets(in, known))
	}
	return left
}

// hostsNamed are the hosts of the hunt in what a check says that it needs.
func hostsNamed(need string, known func(name string) bool) (hosts []string) {
	for _, name := range append(hostNames(commandTargets(need)), bareHosts(need)...) {
		if known(name) && !slices.Contains(hosts, name) {
			hosts = append(hosts, name)
		}
	}
	return hosts
}

// putBackForLease puts a check back in the queue whose run ended without hosts that it
// needs. It reports false when the check ends for good.
func (e *Engine) putBackForLease(t *Task, name string, in *db.Node, token string, left leaseEnd) bool {
	if !left.again || e.isSettling(t.ID) {
		return false
	}
	try, err := t.Store.PutBackForLease(context.Background(), in.ID, token, left.hosts, left.got)
	if err != nil {
		log.Printf("[worker %s] task %s intent #%d could not be put back for its host: %v", name, t.ID, in.ID, err)
	}
	if try == 0 {
		return false
	}
	hosts := cmp.Or(strings.Join(left.hosts, " and "), "its host")
	log.Printf("[worker %s] task %s intent #%d ended without %s, back in the queue (%d of %d)", name, t.ID, in.ID, hosts, try, db.LeaseTries)
	e.emitActivity(t, db.Activity{NodeID: &in.ID, Worker: "system", Kind: "text",
		Summary: fmt.Sprintf("Another check had %s reserved when this one ended. It is back in the queue and goes on when the host is free (%d of %d).", hosts, try, db.LeaseTries)})
	e.touch(t.ID)
	return true
}

// leaseWaitOver is called when a check has ended for good.
func (e *Engine) leaseWaitOver(t *Task, in *db.Node, left leaseEnd) {
	if len(left.got) == 0 && !hostUseOf(in).putBack() {
		return
	}
	if err := t.Store.LeaseWaitOver(context.Background(), in.ID, left.got); err != nil {
		log.Printf("[lease] task %s intent #%d: its wait for a host could not be closed: %v", t.ID, in.ID, err)
	}
}

// putBackFinished puts the checks back that have finished, and say that they need nothing
// but the reservation of a host. It is called when a hunt starts or resumes.
func (e *Engine) putBackFinished(t *Task) {
	guard := e.statefulGuardForTask(t)
	if guard == nil || t.Store == nil {
		return
	}
	known := e.knownHosts(t, guard)
	ids, err := t.Store.PutBackFinishedForLease(context.Background(), func(in *db.Node, need string) []string {
		if hosts := hostsNamed(need, known); len(hosts) > 0 {
			return hosts
		}
		return hostNames(e.intentTargets(in, known))
	})
	if err != nil {
		log.Printf("[lease] task %s: checks that only waited for a host: %v", t.ID, err)
	}
	if len(ids) == 0 {
		return
	}
	log.Printf("[lease] task %s: %d check(s) that only waited for a host are back in the queue: %v", t.ID, len(ids), ids)
	e.emitActivity(t, db.Activity{Worker: "system", Kind: "text",
		Summary: fmt.Sprintf("%d finished checks had only waited for the reservation of a host. They are back in the queue and go on when it is free.", len(ids))})
	t.Store.WakeWorkers()
}

// hostKeeper is Bash. A command of it that goes on in the background keeps the host that it
// changes reserved until it ends.
type hostKeeper struct{ actool.CoreTool }

func keepsHosts(t actool.CoreTool) actool.CoreTool {
	if t.Name() != "Bash" {
		return t
	}
	return &hostKeeper{t}
}

func (t *hostKeeper) AcceptsRawInput() bool {
	r, ok := t.CoreTool.(interface{ AcceptsRawInput() bool })
	return ok && r.AcceptsRawInput()
}

func (t *hostKeeper) Call(ctx context.Context, input json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	if tc == nil || tc.Tasks == nil {
		return t.CoreTool.Call(ctx, input, tc)
	}
	runs := func(id string) bool {
		task, ok := tc.Tasks.Get(id)
		return ok && !task.Status.Terminal()
	}
	before := map[string]bool{}
	for _, task := range tc.Tasks.List() {
		before[task.ID] = task.Backgrounded
	}
	res, err := t.CoreTool.Call(ctx, input, tc)
	for _, task := range tc.Tasks.List() {
		if task.Backgrounded && !before[task.ID] && runs(task.ID) {
			intercept.KeepStatefulHosts(ctx, func() bool { return runs(task.ID) })
		}
	}
	return res, err
}
