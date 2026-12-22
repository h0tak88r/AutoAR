package intercept

import (
	"context"
	"net/netip"
	"regexp"
	"strings"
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
//   - a holder that has changed nothing for a while makes room for the next one,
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
	return !huntLeases.Load() || nonNegDuration(now.Sub(l.lastChange)) < huntLeaseIdle
}

// laneSep stands between the host and the account in the name of a lease.
const laneSep = " as "

// WithStatefulAccounts names the test accounts the run on ctx works with. uses may be nil.
func WithStatefulAccounts(ctx context.Context, accounts []string, uses func(command string) []string) context.Context {
	a, ok := StatefulActorFromContext(ctx)
	if !ok {
		return ctx
	}
	a.Accounts, a.Uses = accounts, uses
	return context.WithValue(ctx, statefulActorKey{}, a)
}

// accountsOf returns the accounts whose turn a command needs. The direction of a run
// also names those whose data must only stay closed, so what the command shows counts first.
func (a StatefulActor) accountsOf(command string) []string {
	if a.Uses != nil {
		if used := a.Uses(command); len(used) > 0 {
			return used
		}
	}
	return a.Accounts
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
	ok, _, st := g.awaitLeases(ctx, a, lanes([]string{host}, a.Accounts), maxWait)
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

// changed notes that the holder of the leases on hosts has just changed something.
func (g *StatefulTargetGuard) changed(taskID string, hosts []string, intentID int64) {
	if g == nil {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, h := range hosts {
		key := canonicalGuardKey(taskID, h)
		for k, l := range g.leases {
			if l.intentID == intentID && (k == key || strings.HasPrefix(k, key+laneSep)) {
				l.lastChange = g.clockNow()
				g.leases[k] = l
			}
		}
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

// awaitLeases waits for its turn on hosts and returns like AcquireMutationLeasesStatus.
func (g *StatefulTargetGuard) awaitLeases(ctx context.Context, a StatefulActor, hosts []string, wait time.Duration) (bool, string, LeaseStatus) {
	end := time.Now().Add(wait)
	tick := time.NewTicker(huntLeasePoll)
	defer tick.Stop()
	for {
		ok, host, st := g.AcquireMutationLeasesStatus(a.TaskID, hosts, a.IntentID)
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

var (
	// Where one request of a command or script starts.
	requestStartRe = regexp.MustCompile(`\b(?:curl|wget|fetch)\b|\.(?:get|post|put|patch|delete|head)\s*\(|\bhttp\.Post`)
	// The end of the path of a request that signs in or searches.
	askingPathRe = regexp.MustCompile(`(?i)/(?:log[-_]?in|sign[-_]?in|authenticate|auth|sessions?|(?:oauth2?|connect|auth)/(?:access[-_]?)?token|(?:auth|token|sessions?|oauth2?)/refresh|refresh[-_]?token|_?search)/?(?:["'\s?#;)\\]|$)`)
	graphQLRe    = regexp.MustCompile(`(?i)/graphql/?(?:["'\s?#;)\\]|$)`)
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
