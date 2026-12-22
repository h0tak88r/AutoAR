package intercept

import (
	"context"
	"encoding/json"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// A bug bounty target is a live product with many users, not a lab machine with
// one state. The mutation lease still keeps two workers from changing the same
// test accounts at once, but when AutoAR runs the engine
//   - the turn is per host and test account: what a change leaves behind belongs to
//     the account that made it, so workers with different accounts do not wait for
//     each other,
//   - requests that only sign in or only ask (GraphQL queries, searches) are free,
//   - a holder that has changed nothing for a while makes room for the next one; a
//     changing call that still runs keeps the turn, up to the lease's time limit,
//   - a blocked call waits here for its turn instead of failing at once, which
//     cost the worker several model calls.

const (
	huntLeaseIdle = 30 * time.Second // after the holder's last change
	huntLeaseWait = 90 * time.Second // how long a call waits for its turn
	huntLeasePoll = 250 * time.Millisecond
)

var huntLeases atomic.Bool

// SetHuntLeases turns these rules on or off. The server turns them on when AutoAR
// runs it.
func SetHuntLeases(on bool) { huntLeases.Store(on) }

// HuntLeases reports whether they are on.
func HuntLeases() bool { return huntLeases.Load() }

// blocks reports whether the lease still keeps others off the host.
func (l mutationLease) blocks(now time.Time, ttl time.Duration) bool {
	if nonNegDuration(now.Sub(l.lastBeat)) >= ttl {
		return false
	}
	idle := nonNegDuration(now.Sub(l.lastChange))
	return !huntLeases.Load() || idle < huntLeaseIdle || len(l.calls) > 0 && idle < ttl
}

// blocker returns the lease of another run that keeps intentID off lane. The lease of
// a whole host stands for every account on it: its run works with accounts nobody
// has named yet.
func (g *StatefulTargetGuard) blocker(taskID, lane string, intentID int64, now time.Time, ttl time.Duration) (string, mutationLease, bool) {
	for k, l := range g.leases {
		held, ok := strings.CutPrefix(k, taskID+"\x00")
		if !ok || l.intentID == 0 || l.intentID == intentID || !l.blocks(now, ttl) {
			continue
		}
		if held == lane || strings.HasPrefix(held, lane+laneSep) || strings.HasPrefix(lane, held+laneSep) {
			return held, l, true
		}
	}
	return "", mutationLease{}, false
}

// laneSep stands between the host and the account in the name of a lease.
const laneSep = " as "

// retestIntents is where the lease ids of retests begin, above every intent's.
const retestIntents = 1 << 62

// WithRetestActor lets the retest of conversationID take turns with the workers of
// the hunt taskID. It has no intent.
func WithRetestActor(ctx context.Context, taskID string, conversationID int64) context.Context {
	return WithStatefulActor(ctx, taskID, retestIntents+conversationID)
}

// runAccounts are the test accounts one run works with.
type runAccounts struct {
	mu    sync.Mutex
	names []string
	in    func(text string) []string // the accounts of the hunt that a text names now
	uses  func(text string) []string // those a call sends something as, none when it does not show
}

// WithStatefulAccounts names the test accounts the run on ctx works with. One that it
// saves or signs in to later joins them. in tells which accounts a text names, uses
// which ones a call sends something as; both may be nil.
func WithStatefulAccounts(ctx context.Context, accounts []string, in, uses func(text string) []string) context.Context {
	a, ok := StatefulActorFromContext(ctx)
	if !ok {
		return ctx
	}
	a.accounts = &runAccounts{names: slices.Clone(accounts), in: in, uses: uses}
	return context.WithValue(ctx, statefulActorKey{}, a)
}

// AccountOf is the account that a saved login belongs to: a saved session counts as
// its account.
func AccountOf(login string) string {
	return strings.ToLower(strings.TrimPrefix(strings.TrimSpace(login), "session:"))
}

// SavedAccount notes that the run on ctx saved login: it works with it from now on.
func SavedAccount(ctx context.Context, login string) {
	if a, ok := StatefulActorFromContext(ctx); ok {
		a.accounts.join(AccountOf(login))
	}
}

func (r *runAccounts) list() []string {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.names)
}

func (r *runAccounts) join(names ...string) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, n := range names {
		if n != "" && !slices.Contains(r.names, n) {
			r.names = append(r.names, n)
		}
	}
}

// callText is what a call runs or sends, as it reads there.
func callText(input json.RawMessage, rendered string) string {
	if rendered != "" {
		return rendered
	}
	var in struct {
		Command string `json:"command"`
	}
	if json.Unmarshal(input, &in) == nil && in.Command != "" {
		return in.Command
	}
	return string(input)
}

// signsIn lets the accounts join that a call signs in to.
func (r *runAccounts) signsIn(text string) {
	if r != nil && r.in != nil && signInPathRe.MatchString(text) {
		r.join(r.in(text)...)
	}
}

// of returns the accounts whose turn a call needs. The direction of a run also names
// those whose data must only stay closed, so what the call shows counts first.
func (r *runAccounts) of(text string) []string {
	if r != nil && r.uses != nil {
		if used := r.uses(text); len(used) > 0 {
			return used
		}
	}
	return r.list()
}

// lanes returns the leases a run needs to change something on hosts: one for each
// of its accounts, or the host's own when the hunt has no accounts.
func lanes(hosts, accounts []string) []string {
	if len(accounts) == 0 {
		return hosts
	}
	out := make([]string, 0, len(hosts)*len(accounts))
	for _, h := range hosts {
		for _, a := range accounts {
			out = append(out, canonicalHost(h)+laneSep+a)
		}
	}
	return out
}

// waitForLanes is WaitForMutationLease for a run that works with test accounts.
func (g *StatefulTargetGuard) waitForLanes(ctx context.Context, a StatefulActor, host string, maxWait time.Duration) WaitLeaseResult {
	began := time.Now()
	ok, _, st := g.awaitLeases(ctx, a, lanes([]string{host}, a.accounts.list()), "", maxWait)
	return WaitLeaseResult{
		Acquired:                ok,
		Host:                    host,
		HolderIntentID:          st.HolderIntentID,
		WaitedSeconds:           int64(time.Since(began) / time.Second),
		LastHeartbeatAgeSeconds: st.LastHeartbeatAgeSeconds,
		TTLSeconds:              st.TTLSeconds,
		Stale:                   st.Stale,
	}
}

// changeKey names a tool call: its end has nothing else in common with its start.
func changeKey(toolName string, input json.RawMessage, rendered string) string {
	return toolName + "\x00" + string(input) + "\x00" + rendered
}

// callEnded ends the changing call named call on every lease that a holds for it.
// changed is whether the time without a change starts now.
func (g *StatefulTargetGuard) callEnded(a StatefulActor, call string, changed bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	for k, l := range g.leases {
		i := slices.Index(l.calls, call)
		if i < 0 || l.intentID != a.IntentID || !strings.HasPrefix(k, a.TaskID+"\x00") {
			continue
		}
		l.calls = slices.Delete(slices.Clone(l.calls), i, i+1)
		if changed {
			l.lastChange = g.clockNow()
		}
		g.leases[k] = l
	}
}

// EndStatefulCall ends a call that CheckStatefulTool let through and that failed, was
// cancelled or was refused after that. It does nothing for a call that has ended.
func EndStatefulCall(ctx context.Context, toolName string, input json.RawMessage, renderedText string) {
	g := StatefulGuardFromContext(ctx)
	if a, ok := StatefulActorFromContext(ctx); ok && g != nil {
		g.callEnded(a, changeKey(toolName, input, renderedText), false)
	}
}

// targetsOf drops the hosts that a command only prints or sends, like the address in
// an SSRF check: those the hunt has not read yet when it also names one it has, and
// the addresses of the engine's own machine.
func (g *StatefulTargetGuard) targetsOf(taskID string, hosts []string) []string {
	var read, others []string
	for _, h := range hosts {
		ip, err := netip.ParseAddr(h)
		switch {
		case h == "localhost", err == nil && (ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsUnspecified()):
		case g.HasBaseline(taskID, h):
			read = append(read, h)
		default:
			others = append(others, h)
		}
	}
	if len(read) > 0 {
		return read
	}
	return others
}

// awaitLeases waits for its turn on hosts and returns like acquire.
func (g *StatefulTargetGuard) awaitLeases(ctx context.Context, a StatefulActor, hosts []string, call string, wait time.Duration) (bool, string, LeaseStatus) {
	end := time.Now().Add(wait)
	tick := time.NewTicker(huntLeasePoll)
	defer tick.Stop()
	for {
		ok, host, st := g.acquire(ctx, a.TaskID, hosts, a.IntentID, call)
		if ok || time.Now().After(end) {
			return ok, host, st
		}
		select {
		case <-ctx.Done():
			return ok, host, st
		case <-tick.C:
		}
	}
}

const (
	signInPath = `log[-_]?in|sign[-_]?in|authenticate|auth|sessions?|(?:oauth2?|connect|auth)/(?:access[-_]?)?token`
	pathEnd    = `/?(?:["'\s?#;)\\]|$)`
)

var (
	// Where one request of a command or script starts.
	requestStartRe = regexp.MustCompile(`\b(?:curl|wget|fetch)\b|\.(?:get|post|put|patch|delete|head)\s*\(|\bhttp\.Post`)
	// The end of the path of a request that signs in or searches.
	askingPathRe = regexp.MustCompile(`(?i)/(?:` + signInPath + `|(?:auth|token|sessions?|oauth2?)/refresh|refresh[-_]?token|_?search)` + pathEnd)
	signInPathRe = regexp.MustCompile(`(?i)/(?:` + signInPath + `)` + pathEnd)
	graphQLRe    = regexp.MustCompile(`(?i)/graphql` + pathEnd)
	// Headers and bodies name other addresses, which are not the request's own.
	requestValueRe = regexp.MustCompile(`(?:^|\s)(?:-H|--header|-e|--referer|-d|--data[\w-]*|--json|-F|--form[\w-]*)[\s=]*(?:\\"[^"]*"|"[^"]*"|'[^']*'|\S+)`)
	otherChangeRe  = regexp.MustCompile(`(?i)(?:\b|-\w*X)(?:PUT|PATCH|DELETE)\b|\.(?:put|patch|delete)\s*\(`)
)

// onlyAsks reports whether every changing request in text only signs in or only
// asks for data. What it cannot tell apart counts as a change.
func onlyAsks(text string) bool {
	starts := requestStartRe.FindAllStringIndex(text, -1)
	if len(starts) == 0 || changesSomething(text[:starts[0][0]]) {
		return false
	}
	for i, s := range starts {
		end := len(text)
		if i+1 < len(starts) {
			end = starts[i+1][0]
		}
		if req := text[s[0]:end]; changesSomething(req) && !asks(req) {
			return false
		}
	}
	return true
}

func asks(req string) bool {
	if otherChangeRe.MatchString(req) {
		return false
	}
	target := requestValueRe.ReplaceAllString(req, " ")
	return askingPathRe.MatchString(target) || graphQLRe.MatchString(target) && !strings.Contains(strings.ToLower(req), "mutation")
}

// changesSomething reports whether a command or script has a request with a
// changing method or a body.
func changesSomething(text string) bool {
	return mutatingMethodFlagRe.MatchString(text) ||
		mutatingBodyFlagRe.MatchString(text) ||
		curlAttachedBodyRe.MatchString(text) ||
		mutatingScriptCallRe.MatchString(text)
}
