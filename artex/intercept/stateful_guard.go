package intercept

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"mvdan.cc/sh/v3/syntax"
)

const (
	// StatefulGuardEnv controls whether the per-(task, host) stateful target
	// guard is active ("on" by default; "off"/"false"/"0"/"no" disables it).
	StatefulGuardEnv = "ARTEX_STATEFUL_GUARD"
	// StatefulLeaseTTLEnv sets the heartbeat inactivity TTL in integer seconds
	// before a held mutation lease becomes stale and reclaimable (default 900).
	StatefulLeaseTTLEnv = "ARTEX_STATEFUL_LEASE_TTL_S"
	// DefaultStatefulLeaseTTL is 900s (15m): provides a 300s safety margin over
	// Norma's 600s maximum Bash tool timeout so a single legitimate long tool
	// call cannot lose its lease mid-call while a pathological hang (ignoring
	// context past 900s) still frees the host.
	//
	// Residual risk: if a subprocess ignores cancellation and remains in-flight
	// past the 900s TTL, another intent may take over the lease; any subsequent
	// mutation call from the old holder is rejected once the new holder owns it.
	DefaultStatefulLeaseTTL    = 900 * time.Second
	maxStatefulLeaseTTLSeconds = 86400 // 24h cap to prevent time.Duration overflow

	DefaultLeaseWait     = 120 * time.Second
	MaxLeaseWait         = 300 * time.Second
	leaseSummaryMaxRunes = 160

	// LeaseHandOver is how long the holder of a host may send no change to it before the
	// host passes to the best one in line (AutoAR, autoar_lease_queue.go).
	LeaseHandOver = 120 * time.Second
)

// StatefulGuardEnabled reports whether the stateful target guard is enabled
// (default on; disabled only by ARTEX_STATEFUL_GUARD=off|false|0|no,
// case-insensitive).
func StatefulGuardEnabled() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(StatefulGuardEnv))) {
	case "0", "false", "off", "no":
		return false
	default:
		return true
	}
}

// StatefulLeaseTTL returns the mutation-lease heartbeat TTL configured via
// ARTEX_STATEFUL_LEASE_TTL_S (integer seconds), defaulting to 900s.
// Zero, negative, non-numeric, or oversized values (>86400s) fall back safely
// to DefaultStatefulLeaseTTL without disabling the guard or overflowing.
func StatefulLeaseTTL() time.Duration {
	raw := strings.TrimSpace(os.Getenv(StatefulLeaseTTLEnv))
	if raw == "" {
		return DefaultStatefulLeaseTTL
	}
	secs, err := strconv.Atoi(raw)
	if err != nil || secs <= 0 || secs > maxStatefulLeaseTTLSeconds {
		return DefaultStatefulLeaseTTL
	}
	return time.Duration(secs) * time.Second
}

// LeaseStatus describes an active (or stale) per-host mutation lease.
type LeaseStatus struct {
	Host                    string    `json:"host"`
	HolderIntentID          int64     `json:"holder_intent_id"`
	HolderIntentSummary     string    `json:"holder_intent_summary,omitempty"`
	AcquiredAt              time.Time `json:"acquired_at"`
	AgeSeconds              int64     `json:"age_seconds"`
	LastHeartbeat           time.Time `json:"last_heartbeat"`
	LastHeartbeatAgeSeconds int64     `json:"last_heartbeat_age_seconds"`
	TTLSeconds              int64     `json:"ttl_seconds"`
	Stale                   bool      `json:"stale"`
}

// WaitLeaseResult is returned by WaitForMutationLease / the wait_for_lease tool.
type WaitLeaseResult struct {
	Acquired                bool   `json:"acquired"`
	Host                    string `json:"host"`
	HolderIntentID          int64  `json:"holder_intent_id"`
	HolderIntentSummary     string `json:"holder_intent_summary,omitempty"`
	WaitedSeconds           int64  `json:"waited_s"`
	LastHeartbeatAgeSeconds int64  `json:"last_heartbeat_age_s"`
	TTLSeconds              int64  `json:"ttl_s"`
	Stale                   bool   `json:"stale"`
	Note                    string `json:"note,omitempty"` // AutoAR: what to do before the first change
}

type mutationLease struct {
	intentID   int64
	summary    string
	acquiredAt time.Time
	lastBeat   time.Time
	lastChange time.Time       // AutoAR, and below
	calls      []*statefulCall // what may be changing the host now
}

// StatefulTargetGuard enforces two per-(task, host) safety invariants on
// stateful targets, completely independent of the MITM traffic store:
//  1. Pre-mutation baseline gate: any mutating HTTP call is refused until at
//     least one read-only GET/HEAD call to that task+host has completed.
//  2. Mutation lease: only one intent per task may hold the mutation lease for
//     a given host at a time (scoped to the intent run, kept alive by tool
//     heartbeats up to ARTEX_STATEFUL_LEASE_TTL_S); read-only calls remain parallel.
type StatefulTargetGuard struct {
	mu        sync.Mutex
	leases    map[string]mutationLease // taskID+"\x00"+host -> lease entry
	baselines map[string]bool          // taskID+"\x00"+host -> true once read-only GET completed
	now       func() time.Time

	// AutoAR, see autoar_lease_queue.go.
	lines   map[string]*hostLine   // taskID+"\x00"+host
	actors  map[string]*leaseActor // actorKey
	order   uint64                 // counts what changed on the hosts
	runs    map[string]knownRun    // actorKey
	lined   bool                   // UseLine
	signIns map[string][]signIn    // taskID+"\x00"+host
}

func NewStatefulTargetGuard() *StatefulTargetGuard {
	return &StatefulTargetGuard{
		leases:    map[string]mutationLease{},
		baselines: map[string]bool{},
		now:       time.Now,
		lines:     map[string]*hostLine{},
		actors:    map[string]*leaseActor{},
		runs:      map[string]knownRun{},
		signIns:   map[string][]signIn{},
	}
}

// SetClock overrides the clock used for lease timestamps and staleness checks (tests).
func (g *StatefulTargetGuard) SetClock(fn func() time.Time) {
	if g == nil || fn == nil {
		return
	}
	g.mu.Lock()
	g.now = fn
	g.mu.Unlock()
}

func (g *StatefulTargetGuard) clockNow() time.Time {
	if g.now != nil {
		return g.now().UTC()
	}
	return time.Now().UTC()
}

func (g *StatefulTargetGuard) effectiveTTL() time.Duration {
	return StatefulLeaseTTL()
}

// EffectiveTTL returns the heartbeat TTL currently applied by this guard.
func (g *StatefulTargetGuard) EffectiveTTL() time.Duration {
	if g == nil {
		return StatefulLeaseTTL()
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.effectiveTTL()
}

type statefulGuardKey struct{}
type statefulActorKey struct{}

// StatefulActor identifies the task and intent executing a tool call.
type StatefulActor struct {
	TaskID        string
	IntentID      int64
	IntentSummary string
}

func WithStatefulGuard(ctx context.Context, g *StatefulTargetGuard) context.Context {
	if g == nil {
		return ctx
	}
	return context.WithValue(ctx, statefulGuardKey{}, g)
}

func StatefulGuardFromContext(ctx context.Context) *StatefulTargetGuard {
	g, _ := ctx.Value(statefulGuardKey{}).(*StatefulTargetGuard)
	return g
}

func WithStatefulActor(ctx context.Context, taskID string, intentID int64) context.Context {
	return WithStatefulActorSummary(ctx, taskID, intentID, "")
}

// WithStatefulActorSummary is WithStatefulActor plus the intent's one-line
// summary, which mutation-lease diagnostics show to blocked workers.
func WithStatefulActorSummary(ctx context.Context, taskID string, intentID int64, summary string) context.Context {
	return context.WithValue(ctx, statefulActorKey{}, StatefulActor{
		TaskID:        taskID,
		IntentID:      intentID,
		IntentSummary: summary,
	})
}

func StatefulActorFromContext(ctx context.Context) (StatefulActor, bool) {
	a, ok := ctx.Value(statefulActorKey{}).(StatefulActor)
	return a, ok && a.TaskID != ""
}

func canonicalHost(host string) string {
	h := strings.ToLower(strings.TrimSpace(host))
	return strings.TrimSuffix(h, ".")
}

func canonicalGuardKey(taskID, host string) string {
	return taskID + "\x00" + canonicalHost(host)
}

func nonNegDuration(d time.Duration) time.Duration {
	if d < 0 {
		return 0
	}
	return d
}

// compactLeaseSummary sanitizes, collapses whitespace, and caps the holder
// summary so lease diagnostics stay one short line and cannot carry platform
// voice or invisible runes into model-facing errors.
func compactLeaseSummary(summary string) string {
	return SanitizeLeaseSummary(summary)
}

func actorIntentSummary(ctx context.Context, taskID string, intentID int64) string {
	if ctx == nil || intentID <= 0 {
		return ""
	}
	actor, ok := StatefulActorFromContext(ctx)
	if !ok || actor.TaskID != taskID || actor.IntentID != intentID {
		return ""
	}
	return compactLeaseSummary(actor.IntentSummary)
}

func buildLeaseStatus(host string, entry mutationLease, now time.Time, ttl time.Duration) LeaseStatus {
	heldAge := nonNegDuration(now.Sub(entry.acquiredAt))
	beatAge := nonNegDuration(now.Sub(entry.lastBeat))
	return LeaseStatus{
		Host:                    canonicalHost(host),
		HolderIntentID:          entry.intentID,
		HolderIntentSummary:     entry.summary,
		AcquiredAt:              entry.acquiredAt.UTC(),
		AgeSeconds:              int64(heldAge / time.Second),
		LastHeartbeat:           entry.lastBeat.UTC(),
		LastHeartbeatAgeSeconds: int64(beatAge / time.Second),
		TTLSeconds:              int64(ttl / time.Second),
		Stale:                   beatAge >= ttl,
	}
}

// RecordBaseline records that a read-only baseline request succeeded for host
// in taskID.
func (g *StatefulTargetGuard) RecordBaseline(taskID, host string) {
	if g == nil || taskID == "" || strings.TrimSpace(host) == "" {
		return
	}
	g.mu.Lock()
	g.baselines[canonicalGuardKey(taskID, host)] = true
	g.mu.Unlock()
}

// HasBaseline reports whether a read-only baseline has been recorded for host
// in taskID.
func (g *StatefulTargetGuard) HasBaseline(taskID, host string) bool {
	if g == nil || taskID == "" || strings.TrimSpace(host) == "" {
		return false
	}
	g.mu.Lock()
	ok := g.baselines[canonicalGuardKey(taskID, host)]
	g.mu.Unlock()
	return ok
}

// AcquireMutationLease acquires the per-(taskID, host) mutation lease for
// intentID (re-entrant for the same intentID). Returns false and the holding
// intentID if another non-stale intent currently holds the lease.
func (g *StatefulTargetGuard) AcquireMutationLease(taskID, host string, intentID int64) (bool, int64) {
	ok, status := g.AcquireMutationLeaseStatus(taskID, host, intentID)
	return ok, status.HolderIntentID
}

// AcquireMutationLeaseStatus behaves like AcquireMutationLease and also returns
// the full LeaseStatus for diagnostics and conflict reporting.
func (g *StatefulTargetGuard) AcquireMutationLeaseStatus(taskID, host string, intentID int64) (bool, LeaseStatus) {
	return g.acquireMutationLeaseStatusCtx(context.Background(), taskID, host, intentID, "")
}

func (g *StatefulTargetGuard) acquireMutationLeaseStatusCtx(ctx context.Context, taskID, host string, intentID int64, summary string) (bool, LeaseStatus) {
	if g == nil || taskID == "" || strings.TrimSpace(host) == "" || intentID <= 0 {
		return true, LeaseStatus{}
	}
	summary = compactLeaseSummary(summary)
	chost := canonicalHost(host)
	key := taskID + "\x00" + chost
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.clockNow()
	ttl := g.effectiveTTL()

	if ctx != nil && ctx.Err() != nil {
		if entry, ok := g.leases[key]; ok && entry.intentID != 0 {
			return false, buildLeaseStatus(chost, entry, now, ttl)
		}
		return false, LeaseStatus{
			Host:       chost,
			TTLSeconds: int64(ttl / time.Second),
		}
	}

	me := g.asks(key, taskID, intentID, summary, now) // AutoAR
	if by, ok := g.first(key, me, now, ttl); ok {
		g.refuse(key, taskID, me)
		return false, buildLeaseStatus(chost, by, now, ttl)
	}
	if entry, ok := g.leases[key]; ok && entry.intentID != 0 {
		if entry.intentID == intentID {
			entry.lastBeat = now
			if summary != "" {
				entry.summary = summary
			}
			g.leases[key] = entry
			g.got(key, taskID, intentID) // AutoAR
			return true, buildLeaseStatus(chost, entry, now, ttl)
		}
		beatAge := nonNegDuration(now.Sub(entry.lastBeat))
		if beatAge < ttl {
			return true, g.passOn(key, taskID, me, now, ttl) // AutoAR
		}
		heldAge := nonNegDuration(now.Sub(entry.acquiredAt))
		slog.Warn("[stateful-guard] taking over stale mutation lease",
			"task_id", taskID,
			"host", chost,
			"old_holder_intent_id", entry.intentID,
			"new_holder_intent_id", intentID,
			"held_age_s", int64(heldAge/time.Second),
			"last_heartbeat_age_s", int64(beatAge/time.Second),
			"ttl_s", int64(ttl/time.Second),
		)
	}

	g.grant(key, me, now) // AutoAR
	g.got(key, taskID, intentID)
	return true, buildLeaseStatus(chost, g.leases[key], now, ttl)
}

// AcquireMutationLeasesStatus acquires the per-(taskID, host) mutation leases
// for all hosts atomically under a single lock. If any host is held by another
// non-stale intent, no new leases are acquired and the first conflicting host
// and its LeaseStatus are returned. Already-held leases for intentID are left
// intact.
func (g *StatefulTargetGuard) AcquireMutationLeasesStatus(taskID string, hosts []string, intentID int64) (bool, string, LeaseStatus) {
	return g.acquireMutationLeasesStatus(taskID, hosts, intentID, "")
}

func (g *StatefulTargetGuard) acquireMutationLeasesStatus(taskID string, hosts []string, intentID int64, summary string) (bool, string, LeaseStatus) {
	if g == nil || taskID == "" || intentID <= 0 || len(hosts) == 0 {
		return true, "", LeaseStatus{}
	}
	summary = compactLeaseSummary(summary)
	chosts := make([]string, 0, len(hosts))
	seen := make(map[string]bool, len(hosts))
	for _, h := range hosts {
		ch := canonicalHost(h)
		if ch == "" || seen[ch] {
			continue
		}
		seen[ch] = true
		chosts = append(chosts, ch)
	}
	if len(chosts) == 0 {
		return true, "", LeaseStatus{}
	}

	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.clockNow()
	ttl := g.effectiveTTL()

	for _, chost := range chosts {
		key := taskID + "\x00" + chost
		me := g.asks(key, taskID, intentID, summary, now) // AutoAR
		if by, ok := g.first(key, me, now, ttl); ok {
			g.refuse(key, taskID, me)
			return false, chost, buildLeaseStatus(chost, by, now, ttl)
		}
	}

	var last LeaseStatus
	for _, chost := range chosts {
		key := taskID + "\x00" + chost
		me := g.asks(key, taskID, intentID, summary, now) // AutoAR
		g.got(key, taskID, intentID)
		if entry, ok := g.leases[key]; ok && entry.intentID != 0 {
			if entry.intentID == intentID {
				entry.lastBeat, entry.lastChange = now, now
				if summary != "" {
					entry.summary = summary
				}
				g.leases[key] = entry
				last = buildLeaseStatus(chost, entry, now, ttl)
				continue
			}
			heldAge := nonNegDuration(now.Sub(entry.acquiredAt))
			beatAge := nonNegDuration(now.Sub(entry.lastBeat))
			if beatAge < ttl { // AutoAR
				last = g.passOn(key, taskID, me, now, ttl)
				continue
			}
			slog.Warn("[stateful-guard] taking over stale mutation lease",
				"task_id", taskID,
				"host", chost,
				"old_holder_intent_id", entry.intentID,
				"new_holder_intent_id", intentID,
				"held_age_s", int64(heldAge/time.Second),
				"last_heartbeat_age_s", int64(beatAge/time.Second),
				"ttl_s", int64(ttl/time.Second),
			)
		}
		g.grant(key, me, now) // AutoAR
		last = buildLeaseStatus(chost, g.leases[key], now, ttl)
	}
	return true, "", last
}

// WaitForMutationLease polls the internal guard (never the network) until the
// lease for (taskID, host) is free/stale/acquired by intentID or maxWait expires.
func (g *StatefulTargetGuard) WaitForMutationLease(ctx context.Context, taskID, host string, intentID int64, maxWait, pollInterval time.Duration) WaitLeaseResult {
	chost := canonicalHost(host)
	if maxWait <= 0 {
		maxWait = DefaultLeaseWait
	}
	if maxWait > MaxLeaseWait {
		maxWait = MaxLeaseWait
	}
	if pollInterval <= 0 {
		pollInterval = 250 * time.Millisecond
	}
	selfSummary := actorIntentSummary(ctx, taskID, intentID)
	if !StatefulGuardEnabled() || g == nil || taskID == "" || chost == "" {
		ttlS := int64(StatefulLeaseTTL() / time.Second)
		if g != nil {
			ttlS = int64(g.EffectiveTTL() / time.Second)
		}
		return WaitLeaseResult{
			Acquired:            true,
			Host:                chost,
			HolderIntentID:      intentID,
			HolderIntentSummary: selfSummary,
			TTLSeconds:          ttlS,
		}
	}

	startWall := time.Now()
	startClock := g.clockNowSnapshot()
	elapsedSeconds := func() int64 {
		wallS := int64(time.Since(startWall) / time.Second)
		clkS := int64(nonNegDuration(g.clockNowSnapshot().Sub(startClock)) / time.Second)
		if clkS > wallS {
			return clkS
		}
		return wallS
	}

	inspectOnly := func() WaitLeaseResult {
		sts := g.LeaseStatuses(taskID, chost)
		ttlS := int64(g.EffectiveTTL() / time.Second)
		if len(sts) == 0 {
			return WaitLeaseResult{
				Acquired:      false,
				Host:          chost,
				WaitedSeconds: elapsedSeconds(),
				TTLSeconds:    ttlS,
			}
		}
		st := sts[0]
		return WaitLeaseResult{
			Acquired:                false,
			Host:                    chost,
			HolderIntentID:          st.HolderIntentID,
			HolderIntentSummary:     st.HolderIntentSummary,
			WaitedSeconds:           elapsedSeconds(),
			LastHeartbeatAgeSeconds: st.LastHeartbeatAgeSeconds,
			TTLSeconds:              st.TTLSeconds,
			Stale:                   st.Stale,
		}
	}

	tryOnce := func() (WaitLeaseResult, bool) {
		if intentID > 0 {
			ok, st := g.acquireMutationLeaseStatusCtx(ctx, taskID, chost, intentID, selfSummary)
			return WaitLeaseResult{
				Acquired:                ok,
				Host:                    chost,
				HolderIntentID:          st.HolderIntentID,
				HolderIntentSummary:     st.HolderIntentSummary,
				WaitedSeconds:           elapsedSeconds(),
				LastHeartbeatAgeSeconds: st.LastHeartbeatAgeSeconds,
				TTLSeconds:              st.TTLSeconds,
				Stale:                   st.Stale,
				Note:                    g.wantsRead(taskID, chost, st.HolderIntentID, ok),
			}, ok
		}
		sts := g.LeaseStatuses(taskID, chost)
		ttlS := int64(g.EffectiveTTL() / time.Second)
		if len(sts) == 0 {
			return WaitLeaseResult{
				Acquired:      true,
				Host:          chost,
				WaitedSeconds: elapsedSeconds(),
				TTLSeconds:    ttlS,
			}, true
		}
		st := sts[0]
		return WaitLeaseResult{
			Acquired:                st.Stale,
			Host:                    chost,
			HolderIntentID:          st.HolderIntentID,
			HolderIntentSummary:     st.HolderIntentSummary,
			WaitedSeconds:           elapsedSeconds(),
			LastHeartbeatAgeSeconds: st.LastHeartbeatAgeSeconds,
			TTLSeconds:              st.TTLSeconds,
			Stale:                   st.Stale,
		}, st.Stale
	}

	if ctx.Err() != nil {
		return inspectOnly()
	}

	for {
		res, done := tryOnce()
		if done {
			return res
		}
		rem := maxWait - time.Since(startWall)
		if rem <= 0 {
			g.leaveLine(taskID, chost, intentID) // AutoAR
			return res
		}
		step := pollInterval
		if rem < step {
			step = rem
		}
		timer := time.NewTimer(step)
		select {
		case <-ctx.Done():
			timer.Stop()
			g.leaveLine(taskID, chost, intentID) // AutoAR
			return inspectOnly()
		case <-timer.C:
		}
	}
}

func (g *StatefulTargetGuard) clockNowSnapshot() time.Time {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.clockNow()
}

// Heartbeat refreshes lastBeat on all active mutation leases currently held by
// (taskID, intentID). Does nothing for hosts held by a different intent.
func (g *StatefulTargetGuard) Heartbeat(taskID string, intentID int64) {
	if g == nil || taskID == "" || intentID <= 0 {
		return
	}
	prefix := taskID + "\x00"
	g.mu.Lock()
	now := g.clockNow()
	for k, entry := range g.leases {
		if strings.HasPrefix(k, prefix) && entry.intentID == intentID {
			entry.lastBeat = now
			g.leases[k] = entry
		}
	}
	g.mu.Unlock()
}

func activeStatefulActor(ctx context.Context) (*StatefulTargetGuard, StatefulActor, bool) {
	if !StatefulGuardEnabled() {
		return nil, StatefulActor{}, false
	}
	g := StatefulGuardFromContext(ctx)
	actor, ok := StatefulActorFromContext(ctx)
	if g == nil || !ok {
		return nil, StatefulActor{}, false
	}
	return g, actor, true
}

// StartStatefulHeartbeat keeps the actor's mutation leases fresh while a long
// operation is in flight. The returned stop function must be called when the
// operation finishes; it does nothing when the guard or actor is absent.
func StartStatefulHeartbeat(ctx context.Context) func() {
	noop := func() {}
	g, actor, ok := activeStatefulActor(ctx)
	if !ok {
		return noop
	}
	interval := g.EffectiveTTL() / 3
	if interval <= 0 || interval > 30*time.Second {
		interval = 30 * time.Second
	}
	if interval < 50*time.Millisecond {
		interval = 50 * time.Millisecond
	}
	stopCh := make(chan struct{})
	done := make(chan struct{})
	end := g.beginOperation(actor) // AutoAR: the hosts it changes stay with the actor until then
	go func() {
		defer close(done)
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-stopCh:
				return
			case <-ticker.C:
				g.Heartbeat(actor.TaskID, actor.IntentID)
			}
		}
	}()
	var once sync.Once
	return func() {
		once.Do(func() {
			close(stopCh)
			<-done
			end()
		})
	}
}

// TouchStatefulHeartbeat refreshes the lease heartbeat for the actor on ctx if
// both guard and actor are present and the stateful guard is enabled.
func TouchStatefulHeartbeat(ctx context.Context) {
	g, actor, ok := activeStatefulActor(ctx)
	if !ok {
		return
	}
	g.Heartbeat(actor.TaskID, actor.IntentID)
}

// LeaseStatuses returns sorted lease status entries for taskID (optionally
// filtered to a single canonical host when hostFilter is non-empty).
func (g *StatefulTargetGuard) LeaseStatuses(taskID, hostFilter string) []LeaseStatus {
	if g == nil || taskID == "" {
		return []LeaseStatus{}
	}
	prefix := taskID + "\x00"
	filter := canonicalHost(hostFilter)
	g.mu.Lock()
	now := g.clockNow()
	ttl := g.effectiveTTL()
	out := make([]LeaseStatus, 0, len(g.leases))
	for k, entry := range g.leases {
		if !strings.HasPrefix(k, prefix) || entry.intentID <= 0 {
			continue
		}
		host := strings.TrimPrefix(k, prefix)
		if filter != "" && host != filter {
			continue
		}
		out = append(out, buildLeaseStatus(host, entry, now, ttl))
	}
	g.mu.Unlock()
	slices.SortFunc(out, func(a, b LeaseStatus) int {
		return strings.Compare(a.Host, b.Host)
	})
	return out
}

// ReleaseIntent releases all mutation leases held by (taskID, intentID), and its places in
// the lines for others.
func (g *StatefulTargetGuard) ReleaseIntent(taskID string, intentID int64) {
	if g == nil || taskID == "" || intentID <= 0 {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.release(taskID, intentID) // AutoAR
}

var (
	// Flags are case-sensitive: curl -x is the proxy, -f fails on HTTP errors
	// and -D dumps headers; none of them sends a body. --method is wget's.
	// -X is also matched at the end of a short-option cluster, since curl parses
	// -sSX POST as -s -S -X POST (and -fsSLX DELETE, -sSXPATCH likewise). The
	// letters before the X are the no-argument short-option class the DELETE
	// deny rule uses (db.go curlDeletePattern), so a value-taking option cannot
	// sit mid-cluster: -oX POST is the output file, not a method, and lowercase
	// -x stays the proxy.
	mutatingMethodFlagRe = regexp.MustCompile(`(?:^|\s)(?:(?-i:-[0-46BGIJLMNORSVZafgijklnpqsv#]*X)|--request|--method)\s*=*\s*\\?["']?(?i:POST|PUT|PATCH|DELETE)\b`)
	// A method override header changes what the server does with the request, so
	// a GET carrying one is not read-only. methodOverrideMutating below
	// classifies the complete header value: a literal mutating method
	// counts, a literal read-only method (GET, HEAD, OPTIONS) does not,
	// and a value that only exists at run time is unknown, so it counts
	// however the expansion is spelled ($METHOD, $1, $(printf POST),
	// backticks, P"$M").
	// The name may follow an escaped line ending in a printf format
	// (\r\nX-HTTP-Method-Override: POST), where the n of \n is a word
	// character and \b would never match before the name.
	methodOverrideHeaderRe = regexp.MustCompile(`(?i)(?:^|[^A-Za-z0-9_-]|\\[rn])(x-http-method-override|x-method-override|x-http-method)(["']?)\s*:\s*`)
	// A raw request line written into a command, for example through a pipe to
	// nc, openssl s_client or a here-document, is a real request even though no
	// HTTP client program appears in the command.
	mutatingRawRequestLineRe = regexp.MustCompile(`(?i)(?:^|[\s"'])(?:POST|PUT|PATCH|DELETE)\s+[^\s"']+\s+HTTP/[0-9]+\.[0-9]+`)
	// A short flag takes its value attached or separate (-d@body.json, -d'{}').
	// --json, curl -T/--upload-file and wget's --post-data/--post-file (and its
	// --body-data/--body-file synonyms) send a body too. This combined pattern
	// is only for the unparseable-text fallback, where the program is unknown
	// and the guard fails closed; parsed commands use the per-client patterns
	// below, because -d and -F mean something else for several clients:
	// wget -d is debug output and -F forces HTML, HTTPie and xh use -d for
	// download and -F for follow-redirects, and sqlmap -d takes a direct
	// database connection string. None of those sends a request body, so a
	// read-only download must not need the mutation lease.
	mutatingBodyFlagRe     = regexp.MustCompile(`(?:^|\s)(?:-d|-F|--data[\w-]*|--json|--form[\w-]*|--upload-file|--post-data|--post-file|--body-data|--body-file)(?:[\s=@'"{\\]|$)`)
	mutatingLongBodyFlagRe = regexp.MustCompile(`(?:^|\s)(?:--data[\w-]*|--json|--form[\w-]*|--upload-file|--post-data|--post-file|--body-data|--body-file)(?:[\s=@'"{\\]|$)`)
	mutatingDashDBodyRe    = regexp.MustCompile(`(?:^|\s)-d(?:[\s=@'"{\\]|$)`)
	mutatingDashFBodyRe    = regexp.MustCompile(`(?:^|\s)-F(?:[\s=@'"{\\]|$)`)
	// curl also takes the value fully attached, with no separator at all
	// (-dfoo=1, -Tshell.php, -Ffile=@payload), and bundles no-argument short
	// flags in one word, so the body flag can sit at the end of a cluster
	// (-sd a=1, -sF f=@payload, -sT shell.php, -sda=1). Among curl's short
	// flags only d, F and T send a body, and each is the only flag with that
	// letter. The letters before it are the same no-argument short-option
	// class the clustered -X pattern above uses, so a value-taking option
	// cannot sit mid-cluster: in -sod the d is the output file, and a value
	// that merely contains a d, F or T (-sDheaders.txt) is not a body flag.
	// Only curl parses these as values: wget's -T is a timeout and its -d is
	// debug output, and HTTPie and xh use -d for download and -F for
	// follow-redirects, so this stays scoped to a curl invocation.
	curlShortBodyRe = regexp.MustCompile(`\bcurl(?:ie)?\b[^;&|]*\s-[0-46BGIJLMNORSVZafgijklnpqsv#]*[dFT]`)
	// A urlopen body is not matched here: data= inside the quoted URL is
	// query text, not an argument, and only the argument scan in
	// scriptPositionalMethodMutating tells the two apart.
	mutatingScriptCallRe = regexp.MustCompile(`(?i)(?:\.(?:post|put|patch|delete)\s*\(|http\.Post|method\s*[=:]\s*["'](?:POST|PUT|PATCH|DELETE)["'])`)
	// The option sequence must consume the values of value-taking options
	// (--timeout 5, -a user:pass), or the value is read as the first
	// positional and an explicit method after it is missed. Parsed commands
	// use httpieArgsMutating; this pattern is the shallow-text fallback.
	httpieMutatingRe = regexp.MustCompile(`(?i)(?:^|[;&|]\s*)(?:https?|xh)\s+(?:--(?:auth|auth-type|aws-auth|bearer|boundary|cert|cert-key|ciphers|connect-timeout|default-scheme|dns-servers|format-options|history-print|interface|max-headers|max-redirects|output|pretty|print|proxy|raw|read-timeout|resolve|response-charset|response-mime|session|session-read-only|ssl|style|timeout|verify)(?:=\S+|\s+\S+)\s+|-[aops](?:\S+|\s+\S+)\s+|--?[\w-]+(?:=\S+)?\s+)*(?:POST|PUT|PATCH|DELETE)\b`)
	scriptURLRe      = regexp.MustCompile(`(?i)https?://[^\s"'<>\\)\]]+`)

	androidAMSubcmds = strSet(
		"start", "start-activity", "startservice", "start-service",
		"start-foreground-service", "stopservice", "stop-service",
		"broadcast", "instrument", "force-stop", "kill", "kill-all",
		"make-uid-idle", "monitor", "hang", "restart", "idle-maintenance",
		"screen-compat", "package-importance", "to-uri", "to-intent-uri",
		"to-app-uri", "switch-user", "start-user", "stop-user",
		"get-current-user", "profile", "dumpheap", "set-debug-app",
		"clear-debug-app", "send-trim-memory", "capabilities",
	)
	androidContentSubcmds = strSet(
		"query", "insert", "update", "delete", "call", "read", "write", "gettype",
	)
	adbRemoteHTTPClients = strSet(
		"curl", "wget", "wget2", "http", "https", "xh", "httpie",
		"python", "python2", "python3", "node", "perl", "ruby", "php",
		"nc", "ncat", "socat", "openssl", "fetch", "lwp-request",
	)
	// httpClientProgs are CLI programs whose HTTP method/body flags (-d, -F,
	// --json, --data*, --form*, --upload-file, --post-data, -X POST, etc.)
	// indicate a mutating HTTP request. Non-HTTP CLI utilities (tr, cut,
	// base64, grep, awk, nmap, nuclei, httpx, test/[) use those same flag
	// letters for non-HTTP semantics (delete chars, delimiter, decode, fixed
	// strings, field separator, fast scan, JSON output, directory test).
	httpClientProgs = strSet(
		"curl", "wget", "wget2", "http", "https", "xh", "httpie", "curlie",
		"grpcurl", "hurl", "fetch", "lwp-request",
		"ffuf", "wfuzz", "sqlmap",
	)
	httpieClientProgs = strSet("http", "https", "xh", "httpie")
	// Clients where -d sends a request body. wget, HTTPie, xh and sqlmap are
	// absent on purpose (see the body-flag patterns above); hurl, fetch and
	// lwp-request stay in both sets so unknown flag meanings fail closed.
	dashDBodyClients = strSet(
		"curl", "curlie", "grpcurl", "ffuf", "wfuzz",
		"hurl", "fetch", "lwp-request",
	)
	// Clients where -F sends a multipart form body: only curl and its
	// wrapper. ffuf, wfuzz and grpcurl have no such -F.
	dashFBodyClients = strSet(
		"curl", "curlie",
		"hurl", "fetch", "lwp-request",
	)
	// scriptInterpreterProgs execute inline scripts or heredocs that can issue
	// mutating HTTP calls (requests.post, http.Post, fetch method:POST, etc.).
	scriptInterpreterProgs = strSet(
		"python", "python2", "python3",
		"node", "nodejs", "deno", "bun",
		"perl", "ruby", "php", "go", "pwsh", "powershell",
	)
)

func isScriptInterpreter(prog string) bool {
	if scriptInterpreterProgs[prog] {
		return true
	}
	for _, prefix := range []string{"python", "php", "ruby", "perl"} {
		if strings.HasPrefix(prog, prefix) && len(prog) > len(prefix) {
			c := prog[len(prefix)]
			if c >= '0' && c <= '9' {
				return true
			}
		}
	}
	return false
}

// httpieLongValueOptions are the HTTPie and xh long options that take a
// value, attached (--timeout=5) or as the next argument (--timeout 5). The
// value must be consumed before looking for the method, or it is read as the
// first positional and an explicit method after it is missed.
var httpieLongValueOptions = strSet(
	"auth", "auth-type", "aws-auth", "bearer", "boundary", "cert", "cert-key",
	"ciphers", "connect-timeout", "default-scheme", "dns-servers",
	"format-options", "history-print", "interface", "max-headers",
	"max-redirects", "output", "pretty", "print", "proxy", "raw",
	"read-timeout", "resolve", "response-charset", "response-mime", "session",
	"session-read-only", "ssl", "style", "timeout", "verify",
)

// httpieDataItem reports whether a request item sends a body: name=value
// (string field), name:=value (raw JSON) and field@file (form upload) do;
// name==value (query parameter) and Name:value (header) do not. The first
// unescaped separator decides, so a header or query value that contains an
// equals sign is not a body field.
func httpieDataItem(tok string) bool {
	for i := 0; i < len(tok); i++ {
		switch tok[i] {
		case '\\':
			i++
		case ':':
			// name:=value is a raw JSON field; Name:value is a header.
			return i > 0 && i+1 < len(tok) && tok[i+1] == '='
		case '=':
			// name==value is a query parameter; name=value is a body field.
			return i > 0 && (i+1 >= len(tok) || tok[i+1] != '=')
		case '@':
			return i > 0 && i+1 < len(tok)
		}
	}
	return false
}

// httpieWordUnknown reports whether a word's value is only settled
// when it runs, so HTTPie receives something the classifier cannot
// read as fixed text: a parsed expansion, an env -S reference, a
// decoded word carrying a live expansion (a brace-expanded $ITEM
// keeps Literal set, with expands recording the live part), or the
// remainder of a truncated brace expansion. A quoted spelling
// ('$ITEM') carries none of these and stays literal.
func httpieWordUnknown(w callWord) bool {
	return !w.Literal || w.envExpands || w.expands || w.braceTruncated
}

// httpieLocalOnly reports whether an HTTPie invocation only builds
// its request locally, reading the argv after brace expansion so a
// group that builds --offline ({--offline,q==1}) counts the same as
// the plain flag.
func httpieLocalOnly(prog string, rest []callWord) bool {
	if expanded, changed := expandBraceCallWords(rest); changed {
		rest = expanded
	}
	mutating, localOnly := httpieArgsMutating(prog, rest)
	return localOnly && !mutating
}

// httpieArgsMutating reports whether an HTTPie or xh invocation sends a
// mutating request. The syntax is http [options] [METHOD] URL [items]: an
// explicit mutating method mutates, and so do body items or --raw when the
// method is omitted, because HTTPie and xh then infer POST. An explicit
// read-only method stays read-only even with body items, and plain
// downloads, query items and headers stay read-only. The local-only modes
// (--offline, and xh --curl and --curl-long, which print the curl
// command instead of sending) never infer a POST from body items; an
// explicit method keeps its result. The resets differ by client: xh
// applies --no-offline, --no-curl and --no-curl-long in token order,
// while HTTPie applies --no-offline after parsing all arguments, so
// the reset wins there even when --offline comes later. The second
// result reports a local-only mode, so the caller can skip the shallow
// body-flag patterns (--form, --json) for it as well. A truncated
// brace expansion marker stands for every omitted word, not one: an
// option that consumes it as its value still leaves the words after
// that value unenumerated, and a local-only mode is only proven when
// the omitted suffix cannot hold a reset option. After -- the omitted
// words are items and cannot reset anything; for xh a reset before a
// later --offline does not cancel it either, while HTTPie applies
// --no-offline wherever it sits.
func httpieArgsMutating(prog string, rest []callWord) (mutating bool, localOnlyMode bool) {
	var positionals []callWord
	hasBody := false
	offline := false
	noOffline := false
	curlMode := false
	curlLongMode := false
	offlineAt, curlAt, curlLongAt := -1, -1, -1
	var markerAt []int
	markerConsumed := false
	isXH := prog == "xh"
	localOnly := func() bool {
		return (offline && (isXH || !noOffline)) || curlMode || curlLongMode
	}
	provenLocalOnly := func() bool {
		markerAfter := func(at int) bool {
			for _, m := range markerAt {
				if m > at {
					return true
				}
			}
			return false
		}
		if offline {
			if isXH {
				if !markerAfter(offlineAt) {
					return true
				}
			} else if !noOffline && len(markerAt) == 0 {
				return true
			}
		}
		if curlMode && !markerAfter(curlAt) {
			return true
		}
		return curlLongMode && !markerAfter(curlLongAt)
	}
	endOfOptions := false
	for i := 0; i < len(rest); i++ {
		w := rest[i]
		if w.braceTruncated && !endOfOptions {
			markerAt = append(markerAt, i)
		}
		if endOfOptions || httpieWordUnknown(w) {
			// A word built at run time still occupies a positional slot, so
			// a literal item after it is not read as the method or URL.
			positionals = append(positionals, w)
			continue
		}
		tok := w.Value
		switch {
		case tok == "--":
			endOfOptions = true
		case strings.HasPrefix(tok, "--"):
			name, _, hasValue := strings.Cut(tok[2:], "=")
			if name == "raw" {
				hasBody = true
			}
			switch name {
			case "offline":
				offline = true
				offlineAt = i
			case "no-offline":
				offline = false
				noOffline = true
			case "curl":
				curlMode = true
				curlAt = i
			case "no-curl":
				curlMode = false
			case "curl-long":
				curlLongMode = true
				curlLongAt = i
			case "no-curl-long":
				curlLongMode = false
			}
			if httpieLongValueOptions[name] && !hasValue && i+1 < len(rest) {
				if rest[i+1].braceTruncated {
					markerAt = append(markerAt, i+1)
					markerConsumed = true
				}
				i++
			}
		case len(tok) > 1 && tok[0] == '-':
			// Short-option cluster. The value-taking letters (auth, output,
			// print, style) end the cluster: the rest of the token is the
			// value, or the next argument is when the letter comes last.
			for j := 1; j < len(tok); j++ {
				if strings.IndexByte("aops", tok[j]) < 0 {
					continue
				}
				if j == len(tok)-1 && i+1 < len(rest) {
					if rest[i+1].braceTruncated {
						markerAt = append(markerAt, i+1)
						markerConsumed = true
					}
					i++
				}
				break
			}
		default:
			positionals = append(positionals, w)
		}
	}

	if len(positionals) >= 2 && httpieWordUnknown(positionals[0]) && httpieURLLike(positionals[1]) {
		// The URL comes second, so the expanded word before it is the
		// method, and it may be a mutating one.
		return !provenLocalOnly(), provenLocalOnly()
	}

	items := positionals
	if len(positionals) >= 2 && !httpieWordUnknown(positionals[0]) {
		if isMutatingHTTPMethod(positionals[0].Value) {
			return true, provenLocalOnly()
		}
		switch strings.ToUpper(strings.TrimSpace(positionals[0].Value)) {
		case "GET", "HEAD", "OPTIONS", "TRACE":
			return false, provenLocalOnly()
		}
		if httpieMethodLike(positionals[0].Value) {
			// A custom explicit method: the URL follows it, then the items.
			// Body items with a custom method still send a body.
			items = positionals[2:]
		} else {
			// The first positional is the URL; the rest are request items.
			items = positionals[1:]
		}
	} else if len(positionals) >= 1 {
		items = positionals[1:]
	}
	if provenLocalOnly() {
		return false, true
	}
	if markerConsumed || localOnly() {
		// The marker was consumed as one option value, so the
		// omitted words after that value may hold a body item,
		// or the local-only mode above is unproven because the
		// omitted suffix may reset it and then send a body.
		return true, false
	}
	if hasBody {
		return true, false
	}
	for _, item := range items {
		if !httpieWordUnknown(item) {
			if httpieDataItem(item.Value) {
				return true, false
			}
			continue
		}
		// An item built at run time (name=$VALUE, $ITEM) has no literal
		// value to classify, but HTTPie still receives whatever it
		// expands to. Fail closed unless the literal prefix already
		// fixes it as a query parameter or a header.
		if !httpieExpandedItemClearlyNonBody(item) {
			return true, false
		}
	}
	return false, false
}

// httpieExpandedItemClearlyNonBody reports whether a request item that
// contains a run-time expansion is already fixed as a query parameter
// (name==value) or a header (Name:value) by the literal text before the
// expansion. Anything else may expand into a body item: name=$VALUE and
// name:=$VALUE are body fields, and a separator that only appears inside
// the expansion (or right after it, as in Name:$VALUE expanding to
// Name:=value) cannot be ruled out. The word is rendered with shell
// quotes removed, because the shell removes them before HTTPie sees the
// item: count:"$VALUE" is count:$VALUE and can still expand to the raw
// JSON body item count:=3, while Authorization:"Bearer $TOKEN" keeps
// its fixed header prefix. An unquoted expansion word-splits, so
// Authorization:Bearer$TOKEN with a space in the token adds a
// further item the header prefix does not fix, and that item can be
// a body field: no prefix exempts a splitting word. A quoted $@
// or ${a[@]} splits the same way, one word per positional
// parameter or element. A quoted scalar expansion and a quoted $*
// stay one word behind their prefix, and a glob match keeps the
// prefix too, so both stay exempt.
func httpieExpandedItemClearlyNonBody(item callWord) bool {
	if item.splits || (item.word != nil && syntaxWordSplits(item.word.Parts)) {
		return false
	}
	if item.braceTruncated {
		// The remainder of a truncated brace expansion may
		// hold a body item; no prefix fixes its kind.
		return false
	}
	tok := item.Value
	if !item.envExpands && !item.expands {
		if item.word == nil {
			return false
		}
		tok = renderWordUnquotedShallow(item.word)
	}
	for i := 0; i < len(tok); i++ {
		switch tok[i] {
		case '\\':
			i++
		case '$', '`', '*', '?', '[', '{':
			// The expansion starts before any separator fixed the kind.
			return false
		case ':':
			// Name:value is a header only when a literal character other
			// than "=" follows; name:=value is a raw JSON body field.
			return i > 0 && i+1 < len(tok) && tok[i+1] != '=' &&
				!strings.ContainsRune("$`*?[{", rune(tok[i+1]))
		case '=':
			// name==value is a query parameter; name=value is a body field.
			return i > 0 && i+1 < len(tok) && tok[i+1] == '='
		case '@':
			return false
		}
	}
	return false
}

// httpieURLLike reports whether the word after an expanded first positional
// reads as the URL rather than as a request item. An item is a name followed by
// a separator, so a word with no separator, or with a slash before it, is a URL.
// A query parameter is the exception: its name may hold a slash (filter/name==1).
func httpieURLLike(w callWord) bool {
	tok := w.Value
	if !w.Literal && w.word != nil {
		tok = renderWordUnquotedShallow(w.word)
	}
	i := strings.IndexAny(tok, ":=@")
	if i >= 0 && strings.HasPrefix(tok[i:], "==") && !strings.Contains(tok[:i], "?") {
		return false
	}
	if i < 0 || strings.Contains(tok[:i], "/") {
		return true
	}
	if tok[i] != ':' {
		return false
	}
	name, value := tok[:i], tok[i+1:]
	if name == "" || strings.HasPrefix(value, "//") {
		return true // :8080/path is HTTPie's shorthand for localhost
	}
	port, _, _ := strings.Cut(value, "/")
	return isAllDigits(port) && (name == "localhost" || strings.Contains(name, "."))
}

// httpieMethodLike reports whether a positional reads as an explicit HTTP
// method token (uppercase letters and hyphens), as HTTPie parses it, rather
// than as a URL.
func httpieMethodLike(tok string) bool {
	if len(tok) < 2 {
		return false
	}
	for i := 0; i < len(tok); i++ {
		if (tok[i] < 'A' || tok[i] > 'Z') && tok[i] != '-' {
			return false
		}
	}
	return true
}

// sqlmapDirectMode reports whether a sqlmap invocation connects directly to
// a database (-d connection string) with no HTTP target option, so it sends
// no HTTP request at all. Such a run must not need the mutation lease, and
// its completion is not evidence of an HTTP GET baseline for the database
// host.
func sqlmapDirectMode(rest []callWord) bool {
	direct := false
	for _, w := range rest {
		if !w.Literal {
			continue
		}
		tok := w.Value
		switch {
		case tok == "-d" || (strings.HasPrefix(tok, "-d") && !strings.HasPrefix(tok, "--")):
			direct = true
		case tok == "-u" || tok == "-r" || tok == "-m" || tok == "-l" ||
			tok == "-g" || tok == "-c" ||
			strings.HasPrefix(tok, "--url") || strings.HasPrefix(tok, "--request-file") ||
			strings.HasPrefix(tok, "--bulk-file") || strings.HasPrefix(tok, "--log-file") ||
			strings.HasPrefix(tok, "--google-dork") || strings.HasPrefix(tok, "--config-file"):
			return false
		}
	}
	return direct
}

// shellAssignNameRe matches the variable name at the start of an
// assignment word: DB=value, DB+=value, or a bare DB (export DB).
var shellAssignNameRe = regexp.MustCompile(`^([A-Za-z_][A-Za-z0-9_]*)(\+?=|$)`)

// hostTextSegment is one piece of rendered shell text that may be scanned
// for HTTP hosts when part of a command is skipped as non-HTTP. A segment
// with assignVar set is a single assignment (one of several in a compound
// assignment statement, one argument of export, or one loop item), so it
// can be filtered on its own when its value feeds only a skipped
// invocation such as a sqlmap direct connection or a local-only HTTPie
// request. pos orders statements and loop word lists as they appear.
type hostTextSegment struct {
	text      string
	assignVar string
	pos       int
	// plainAssign marks a plain NAME=value assignment (not append,
	// not a bare export name, not a prefix assignment or positional
	// argument supplied to a nested shell), and unconditional marks
	// one that runs on every path through the command. A read after
	// such an assignment reads this value, not a parent shell value.
	plainAssign   bool
	unconditional bool
	// overwrites marks an assignment that definitely replaces the
	// previous value for every later read: a plain unconditional
	// assignment, or a loop item from a guaranteed non-empty list
	// in a loop that itself runs unconditionally (the body reads
	// the item and the last item persists after the loop). A
	// temporary or conditional assignment does not overwrite, so
	// the parent value stays live past it.
	overwrites bool
	// temporary marks a value supplied to one statement only (a
	// prefix assignment, an env wrapper assignment, or a nested
	// shell positional argument). Only reads by that statement can
	// keep it alive; a later read of the same name reads the
	// parent value.
	temporary bool
}

// shellVarUse is one read of a shell variable. skipped marks a read by a
// skipped non-HTTP invocation. segment is the index of the assignment
// segment whose value reads the variable (DB2=$DB), or -1 for a read by
// an ordinary statement: such a read only counts as non-HTTP when the
// assignment it feeds is itself filtered out.
type shellVarUse struct {
	name    string
	pos     int
	skipped bool
	segment int
	// local marks a read of a value supplied by the same statement
	// (a nested shell positional parameter or prefix assignment), so
	// it is not a read of a parent shell variable of the same name.
	local bool
}

// collectParamRefs returns the shell variables expanded in the given
// words, including positional parameters ($1, $@, $*, $#), so a nested
// shell payload reports how it reads the arguments supplied to it.
// Reading the AST keeps single-quoted text and script payloads from
// counting as variable reads.
func collectParamRefs(words ...*syntax.Word) []string {
	var refs []string
	for _, w := range words {
		if w == nil {
			continue
		}
		syntax.Walk(w, func(n syntax.Node) bool {
			if p, ok := n.(*syntax.ParamExp); ok && p.Param != nil {
				name := p.Param.Value
				if name != "" && (name[0] == '_' ||
					(name[0] >= 'A' && name[0] <= 'Z') ||
					(name[0] >= 'a' && name[0] <= 'z') ||
					(name[0] >= '0' && name[0] <= '9') ||
					name == "@" || name == "*" || name == "#") {
					refs = append(refs, name)
				}
			}
			return true
		})
	}
	return refs
}

// envParamRe matches a ${NAME} reference, the only form env -S expands.
var envParamRe = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)\}`)

// envParamRefs returns the variables env -S expands in the given words. Those
// words come from its string, so there is no parsed word to read them from.
func envParamRefs(words ...callWord) []string {
	var refs []string
	for _, w := range words {
		if !w.envExpands {
			continue
		}
		for _, m := range envParamRe.FindAllStringSubmatch(w.Value, -1) {
			refs = append(refs, m[1])
		}
	}
	return refs
}

// isPositionalName reports whether a parameter name is a positional
// parameter of the current shell: $0, $1, ..., $@, $*, or $#.
func isPositionalName(name string) bool {
	if name == "@" || name == "*" || name == "#" {
		return true
	}
	if name == "" {
		return false
	}
	for i := 0; i < len(name); i++ {
		if name[i] < '0' || name[i] > '9' {
			return false
		}
	}
	return true
}

// wordGuaranteesField reports whether a loop item word always
// expands to at least one field, so the loop body runs and the loop
// variable is assigned. A literal or quoted part guarantees a field,
// as does a quoted expansion other than "$@", which expands to
// nothing when there are no positional parameters. A bare unquoted
// expansion or command substitution may expand to nothing.
func wordGuaranteesField(w *syntax.Word) bool {
	if w == nil {
		return false
	}
	for _, part := range w.Parts {
		switch p := part.(type) {
		case *syntax.Lit:
			if p.Value != "" {
				return true
			}
		case *syntax.SglQuoted:
			return true
		case *syntax.DblQuoted:
			guaranteed := true
			for _, qp := range p.Parts {
				if param, ok := qp.(*syntax.ParamExp); ok && param.Param != nil &&
					param.Param.Value == "@" {
					guaranteed = false
				}
				if lit, ok := qp.(*syntax.Lit); ok && lit.Value != "" {
					return true
				}
			}
			if guaranteed {
				return true
			}
		case *syntax.ArithmExp:
			return true
		}
	}
	return false
}

// assignValueWords returns the words an assignment value is built from.
func assignValueWords(a *syntax.Assign) []*syntax.Word {
	if a == nil {
		return nil
	}
	if a.Value != nil {
		return []*syntax.Word{a.Value}
	}
	if a.Array != nil {
		var words []*syntax.Word
		for _, elem := range a.Array.Elems {
			if elem != nil && elem.Value != nil {
				words = append(words, elem.Value)
			}
		}
		return words
	}
	return nil
}

// redirInlineWord returns the inline input word carried by a heredoc (<<EOF)
// or here-string (<<< word) redirection, or nil for file/fd redirections.
func redirInlineWord(r *syntax.Redirect) *syntax.Word {
	if r == nil {
		return nil
	}
	if r.Hdoc != nil {
		return r.Hdoc
	}
	if r.Op == syntax.WordHdoc && r.Word != nil {
		return r.Word
	}
	return nil
}

// callParamRefs returns the variables a statement expands, including
// prefix assignment values, heredocs, and here-strings.
func callParamRefs(call *syntax.CallExpr, stmt *syntax.Stmt) []string {
	var words []*syntax.Word
	for _, a := range call.Assigns {
		words = append(words, assignValueWords(a)...)
	}
	words = append(words, call.Args...)
	if stmt != nil {
		for _, r := range stmt.Redirs {
			if w := redirInlineWord(r); w != nil {
				words = append(words, w)
			}
		}
	}
	return collectParamRefs(words...)
}

// renderAssignSegment renders one assignment for host scanning.
func renderAssignSegment(a *syntax.Assign) string {
	if a == nil || a.Name == nil {
		return ""
	}
	if a.Naked {
		return a.Name.Value
	}
	op := "="
	if a.Append {
		op = "+="
	}
	if a.Array != nil {
		var parts []string
		for _, elem := range a.Array.Elems {
			if elem != nil && elem.Value != nil {
				parts = append(parts, renderWordShallow(elem.Value))
			}
		}
		return a.Name.Value + op + "(" + strings.Join(parts, " ") + ")"
	}
	return a.Name.Value + op + renderWordShallow(a.Value)
}

// isAssignmentBuiltin reports whether a command only assigns variables:
// export, readonly, declare, local, or typeset.
func isAssignmentBuiltin(words []callWord) bool {
	if len(words) == 0 || !words[0].Literal {
		return false
	}
	switch path.Base(words[0].Value) {
	case "export", "readonly", "declare", "local", "typeset":
		return true
	}
	return false
}

// droppedHostSegments marks assignment segments whose value is read only
// by skipped non-HTTP invocations before the variable is assigned again.
// The check is per assignment and use-sensitive: in
// DB=mysql://... URL=https://... only the DB segment drops, a reused
// name keeps the value that fed an HTTP command, and a value read by
// both sqlmap and curl is preserved. Reads through another assignment
// (DB2=$DB) follow that assignment, so chains drop together. Only an
// assignment that definitely overwrites ends a value's lifetime: a
// temporary prefix assignment (URL=preview bash -c '...') or a
// conditional one (if false; then URL=alternate; fi) leaves the parent
// value live for later reads, while a temporary value itself is read
// only by its own statement.
func droppedHostSegments(segments []hostTextSegment, uses []shellVarUse) []bool {
	dropped := make([]bool, len(segments))
	for changed := true; changed; {
		changed = false
		for i, seg := range segments {
			if dropped[i] || seg.assignVar == "" {
				continue
			}
			// The value lives until the next assignment to the same
			// variable in a later statement or loop that definitely
			// overwrites it. A temporary or conditional assignment
			// does not end the lifetime, so a later read can still
			// reach this value and counts for both segments, which
			// over-collects in the safe direction. Assignments in
			// the same statement (including loop items, which are
			// alternatives for one assignment) share its pos.
			next := -1
			for j := i + 1; j < len(segments); j++ {
				if segments[j].assignVar == seg.assignVar && segments[j].pos > seg.pos &&
					segments[j].overwrites {
					next = j
					break
				}
			}
			skippedUse := false
			otherUse := false
			for _, use := range uses {
				if use.name != seg.assignVar {
					continue
				}
				if use.segment >= 0 {
					// A read in an assignment value reads the
					// value live at that point: after this
					// segment, up to and including the next
					// assignment statement, whose right-hand
					// sides still see the old value. A read in
					// this segment itself (X=$X, X+=...) reads
					// the previous value, not this one. A
					// temporary value is only read by an
					// assignment in its own statement.
					if use.segment <= i || (next >= 0 && use.segment > next) ||
						(seg.temporary && segments[use.segment].pos > seg.pos) {
						continue
					}
					if dropped[use.segment] {
						skippedUse = true
					} else {
						otherUse = true
					}
					continue
				}
				// A use in the same statement as the segment
				// counts when the segment is a value supplied
				// to that statement (a nested shell positional
				// argument or prefix assignment read by the
				// payload). Assignment statements record
				// their own value reads as segment uses above,
				// so no same-statement read of an old value
				// reaches this branch. A temporary value ends
				// with its statement, so a later read of the
				// same name reads the parent value instead.
				if use.pos < seg.pos || (next >= 0 && use.pos >= segments[next].pos) ||
					(seg.temporary && use.pos > seg.pos) {
					continue
				}
				if use.skipped {
					skippedUse = true
				} else {
					otherUse = true
				}
			}
			if skippedUse && !otherUse {
				dropped[i] = true
				changed = true
			}
		}
	}
	return dropped
}

// shellUseSummary splits variable reads into those only a skipped
// invocation makes and those any other statement makes, so a nested
// sh -c or eval payload can report how it reads outer variables. A
// read that follows an unconditional plain assignment in this shell
// reads the assigned value, not the outer one, so it is not reported;
// reads before such an assignment, and reads reachable on a path
// without one (the assignment is conditional), still are.
func shellUseSummary(segments []hostTextSegment, uses []shellVarUse, dropped []bool) (skippedOnly, other map[string]bool) {
	skipped := map[string]bool{}
	other = map[string]bool{}
	for _, use := range uses {
		if use.local {
			continue
		}
		shadowed := false
		for _, seg := range segments {
			if seg.assignVar == use.name && seg.plainAssign &&
				seg.unconditional && seg.pos < use.pos {
				shadowed = true
				break
			}
		}
		if shadowed {
			continue
		}
		if use.segment >= 0 {
			if dropped[use.segment] {
				skipped[use.name] = true
			} else {
				other[use.name] = true
			}
		} else if use.skipped {
			skipped[use.name] = true
		} else {
			other[use.name] = true
		}
	}
	skippedOnly = map[string]bool{}
	for name := range skipped {
		if !other[name] {
			skippedOnly[name] = true
		}
	}
	return skippedOnly, other
}

// commandMatchesMutatingHTTP evaluates whether one parsed shell simple command
// (after unwrapping wrappers such as env/timeout/sudo/xargs/exec/busybox) issues
// a mutating HTTP request. Method/body CLI flags are only applied to HTTP client
// programs; script interpreters are checked for mutating HTTP API calls and
// embedded HTTP client invocations inside script payload arguments only.
func commandMatchesMutatingHTTP(prog string, rest []callWord, shallow string, stmt *syntax.Stmt, depth int, budget *runnerExpansionBudget) bool {
	return commandMatchesMutatingHTTPTexts(prog, rest, shallow, shallow, shallow, stmt, depth, budget)
}

// commandMatchesMutatingHTTPTexts is commandMatchesMutatingHTTP with
// the three texts its checks read kept apart. shallow is the effective
// command text for the script and exec-wrapper branches. flagText is
// built from the unwrapped client's own words, so a wrapper option
// value that merely looks like a client flag (the loader's
// --argv0 --data=foo) is not read as one. rawText is the whole
// statement, which the method-override and raw-request-line checks
// still read: neither is a client flag, and both mutate whatever
// program carries them.
func commandMatchesMutatingHTTPTexts(prog string, rest []callWord, shallow, flagText, rawText string, stmt *syntax.Stmt, depth int, budget *runnerExpansionBudget) bool {
	p := strings.ToLower(strings.TrimSpace(prog))
	if p == "" {
		return textMatchesMutatingHTTP(shallow)
	}
	// A method override header or a raw request line mutates whatever program
	// carries it: neither is a client flag, so the per-program checks below
	// would read the command as read-only. The override check reads a
	// rendering that keeps command substitutions as an unknown-value
	// placeholder: the shallow rendering removes them, which would
	// leave an empty, read-only-looking override value behind.
	overrideText := rawText
	if stmt != nil {
		overrideText = renderStmtSubst(stmt, substPlaceholder)
	}
	if methodOverrideMutating(overrideText) || mutatingRawRequestLineRe.MatchString(rawText) {
		return true
	}
	// libwww-perl's POST/PUT/DELETE programs send a mutating method by name, and
	// lwp-request takes it from -m/--method.
	if mutatingPerlLWP(p, rest) {
		return true
	}
	if httpClientProgs[p] {
		// A brace group builds its words before the client runs:
		// {-d,x=1} arrives as -d and x=1, {{a},-d=1} as {a} and
		// -d=1. Expand it in the argv the checks read, and in a
		// rendering of that argv for the flag patterns, so each
		// expanded word is seen as the word it is. A group bash
		// does not expand ({a},-d=1, {}) stays one literal word.
		if expanded, changed := expandBraceCallWords(rest); changed {
			rest = expanded
			flagText += "\n" + renderReadingText(p, rest)
		}
		if httpieClientProgs[p] {
			if mutating, localOnly := httpieArgsMutating(p, rest); mutating {
				return true
			} else if localOnly {
				// Local-only modes send nothing, so the shallow
				// body-flag patterns below must not infer a POST
				// either. An explicit mutating method already
				// returned true above.
				return false
			}
		}
		// A truncated brace expansion leaves the rest of the argv
		// unenumerated: the retained prefix is not a complete
		// read-only argv, because the remainder may hold the body
		// flag or body item.
		if braceTruncatedMutating(p, rest) {
			return true
		}
		if mutatingMethodFlagRe.MatchString(flagText) ||
			mutatingLongBodyFlagRe.MatchString(flagText) ||
			httpieMutatingRe.MatchString(flagText) {
			return true
		}
		if dashDBodyClients[p] && mutatingDashDBodyRe.MatchString(flagText) {
			return true
		}
		if dashFBodyClients[p] && mutatingDashFBodyRe.MatchString(flagText) {
			return true
		}
		// Attached values (-dfoo=1) and clustered body flags (-sd) are curl
		// syntax; only apply them when the parsed program is curl or its
		// wrapper, not when the word curl merely appears in another
		// client's arguments.
		if (p == "curl" || p == "curlie") && curlShortBodyRe.MatchString(flagText) {
			return true
		}
		// A config file, an abbreviated long option and a curl --expand-
		// form send the same mutating request under spellings the literal
		// patterns above do not match.
		if configFileOrAbbreviatedOptionMutating(p, rest) {
			return true
		}
		// An attached body value the shallow text quotes as one word
		// (-d'a b', --data='a b') or expands (-d"$BODY") hides the
		// option from the patterns above, which need whitespace
		// before it. The argv still spells the option out.
		if argvBodyOptionMutating(p, rest) {
			return true
		}
		return false
	}
	if isScriptInterpreter(p) {
		for _, payload := range extractScriptPayloads(p, rest, stmt) {
			if scriptPayloadMatchesMutatingHTTP(p, payload, depth, budget) {
				return true
			}
		}
		return false
	}
	// find's -exec and GNU parallel's command list keep their child as a
	// separate argv, which the shell parser never descends into. A substitution
	// keeps its place there, so `parallel -P $(nproc) curl` still has an operand
	// between -P and curl.
	if stmt != nil {
		if _, ok := stmt.Cmd.(*syntax.CallExpr); ok {
			shallow = renderStmtSubst(stmt, substPlaceholder)
		}
	}
	return mutatingThroughExecWrapper(shallow, budget)
}

// readingMutatesHTTP reports whether one reading of a statement behind a wrapper
// sends a mutating request, itself or through adb shell, sh -c or eval.
func readingMutatesHTTP(r wrappedCommand, shallow string, stmt *syntax.Stmt, depth int, budget *runnerExpansionBudget) bool {
	_, mutating := readingHTTPAction(r, shallow, stmt, depth, budget)
	return mutating
}

// readingHTTPAction is readingMutatesHTTP with the destinations the
// reading itself decodes: a secondary launcher reading (a chained
// send-keys whose hexadecimal bytes spell the request) names its host
// nowhere in the statement text, so returning only the verdict would
// leave the mutation with no host to baseline. Hosts the statement
// text already names are collected from its segment as before.
func readingHTTPAction(r wrappedCommand, shallow string, stmt *syntax.Stmt, depth int, budget *runnerExpansionBudget) (hosts []string, mutating bool) {
	rawText := shallow
	if r.text != "" {
		// A wrapper or launcher supplied this command: its own
		// option values in the statement text are not the
		// child's flags, so the flag checks read the rendered
		// reading. The override and raw-request checks keep
		// the whole statement.
		shallow = r.text
	}
	if r.prog == "adb" {
		isShell, remote := adbShellRemoteWords(r.rest)
		if !isShell {
			return nil, false
		}
		hosts, mutating, _ := adbShellHTTPAction(remote, depth+1, budget)
		return hosts, mutating
	}
	payload, payloadIdx, ok := extractShellDashCParts(r.prog, r.rest)
	if ok && r.runnerShell {
		// Only the effective runner payload counts, with the shell
		// arguments it references: an overridden command option in
		// the original words is not part of this reading.
		payload = shellPayloadWithArgs(payload, r.rest[payloadIdx+1:])
	}
	if !ok {
		payload, ok = extractEvalPayload(r.prog, r.rest)
	}
	if ok {
		payloadDepth := depth + 1
		if r.runnerShell {
			payloadDepth = depth
			done, entered := budget.enter()
			if !entered {
				// The runner nesting bound is reached, so the
				// payload stays unclassified. That is not a
				// read-only verdict: a text pattern miss
				// would miss an HTTPie body item, so the
				// reading counts as a possible mutation.
				return nil, true
			}
			defer done()
		}
		if subHosts, subMut, subSkipped, parsed, incomplete, _, _, _ := classifyShellCommandWithBudget(payload, payloadDepth, budget); parsed {
			hosts = append(hosts, subHosts...)
			if r.runnerShell && !subSkipped {
				// As for the first reading, a runner
				// payload is decoded text the statement
				// may not spell out, so its destinations
				// come from the payload itself. A skipped
				// invocation keeps the filtered child
				// list as the verdict.
				extractHostsFromText(payload, func(h string) {
					hosts = append(hosts, h)
				})
			}
			return hosts, subMut || incomplete
		}
		if textMatchesMutatingHTTP(payload) {
			extractHostsFromText(payload, func(h string) {
				hosts = append(hosts, h)
			})
			return hosts, true
		}
		// A nonempty payload that did not classify is not a
		// read-only verdict either: the text patterns miss an
		// implicit HTTPie body item.
		return nil, strings.TrimSpace(payload) != ""
	}
	if prog := strings.ToLower(wrapperProgramBase(r.prog)); prog == "find" || prog == "parallel" {
		// The exec child may itself be a launcher whose decoded
		// destination appears in neither the statement nor this
		// reading's rendered text as a URL.
		hosts, mutating, _ := execWrapperHTTPAction(shallow, budget)
		return hosts, mutating
	}
	return nil, commandMatchesMutatingHTTPTexts(r.prog, r.rest, shallow, shallow, rawText, stmt, depth, budget)
}

// argvBodyOptionMutating reports whether the argv of an HTTP client
// carries a body option the shallow-text patterns cannot see: an
// attached value with a space (-d'a b', --data='a b') is quoted as one
// word in a launcher reading's rendered text, and an attached
// expansion (-d"$BODY") renders as its fixed prefix only. The scan
// reads option positions with the same arity tables the config-file
// scanner uses, so a value that merely looks like a body option
// (curl -H '-da b') is not read as one, and an option after -- is an
// operand. prog is already lower-cased.
func argvBodyOptionMutating(prog string, rest []callWord) bool {
	switch prog {
	case "curl", "curlie":
		return tableBodyOptionMutating(curlOptions, "dFT", rest)
	case "wget", "wget2":
		return tableBodyOptionMutating(wgetOptions, "", rest)
	}
	if httpieClientProgs[prog] || prog == "sqlmap" {
		// HTTPie reads its own argv in httpieArgsMutating, and
		// sqlmap -d is a database connection, not a body.
		return false
	}
	// The remaining clients have no option table here. The next word
	// is skipped only after an option known to take a value for this
	// client, so a header value in the separate form (-H '-da b',
	// --header '-da b', -header '-da b') stays a value, while a
	// boolean flag before the body option (grpcurl -v -d'a b',
	// ffuf -s, wfuzz -c, --plaintext) does not hide it. An unknown
	// option does not skip either: its value may be misread as a body
	// option, which fails closed, where skipping could hide a real
	// body behind a boolean flag.
	for i := 0; i < len(rest); i++ {
		tok := wordPrefix(rest[i])
		if rest[i].Literal && tok == "--" {
			return false
		}
		if strings.HasPrefix(tok, "--") {
			name, _, hasVal := strings.Cut(tok[2:], "=")
			if longBodyOptionName(name) && (hasVal || rest[i].Literal || strings.HasSuffix(tok, "=")) {
				return true
			}
			if !hasVal && longValueOptionName(name) {
				i++ // the next word is this option's value
			}
			continue
		}
		if len(tok) >= 2 && tok[0] == '-' {
			if (dashDBodyClients[prog] && attachedShortBody(tok, 'd')) ||
				(dashFBodyClients[prog] && attachedShortBody(tok, 'F')) {
				return true
			}
			if len(tok) == 2 {
				if strings.IndexByte(shortValueOptions[prog], tok[1]) >= 0 {
					i++ // the next word is this option's value
				}
			} else if name, _, hasVal := strings.Cut(tok[1:], "="); !hasVal && longValueOptionName(name) {
				// The Go flag style these clients also accept:
				// -header takes the next word as its value.
				i++
			}
		}
	}
	return false
}

// shortValueOptions lists, per client without an option table, the
// lone short options that take the next word as their value. The
// letter meanings differ per client (-s is silent in ffuf but a delay
// in wfuzz, -c is colour in wfuzz but a config file in curl, which
// has its own table), so the sets cannot be merged. Boolean flags
// such as -v are absent on purpose: the word after them is read as an
// option in its own right.
var shortValueOptions = map[string]string{
	"grpcurl":     "dH",
	"ffuf":        "bdeHoptuwxX",
	"wfuzz":       "bdefHopRstz",
	"hurl":        "AEHbcjmoux",
	"fetch":       "BbfioSTw",
	"lwp-request": "Cmop",
}

// longValueOptionName reports whether a long option name (spelled with
// one dash or two) takes the next word as its value for the clients
// without an option table. Unlike short letters, a long name means
// the same thing across these clients (a header, a cookie, a proxy),
// so one set serves all of them. Boolean names such as verbose,
// plaintext and insecure are absent on purpose.
func longValueOptionName(name string) bool {
	switch name {
	case "header", "rpc-header", "reflect-header", "cookie", "user",
		"url", "wordlist", "method", "proxy", "replay-proxy", "output",
		"format", "authority", "cacert", "cert", "key", "servername",
		"user-agent", "import-path", "proto", "protoset",
		"connect-timeout", "max-time", "max-msg-sz", "timeout",
		"threads", "delay", "rate", "extensions", "encoder", "payload",
		"recursion-depth", "config", "request", "request-proto",
		"input-cmd", "input-shell", "debug-log", "maxtime",
		"maxtime-job", "file", "size", "wait", "credentials", "jobs",
		"max-redirs", "retry", "variable", "file-root",
		// ffuf and wfuzz filter and autocalibration options, spelled
		// with one dash by ffuf and two by wfuzz.
		"acc", "ach", "acs", "fc", "fs", "fw", "fl", "fr", "fmode",
		"mc", "ms", "mw", "ml", "mr", "mmode", "od", "of",
		"hc", "hs", "hw", "hl", "hr", "sc", "ss", "sw", "sl", "sh":
		return true
	}
	return false
}

// longBodyOptionName reports whether a long option name sends a
// request body, the names mutatingLongBodyFlagRe matches in text.
func longBodyOptionName(name string) bool {
	switch name {
	case "json", "upload-file", "post-data", "post-file", "body-data", "body-file":
		return true
	}
	return strings.HasPrefix(name, "data") || strings.HasPrefix(name, "form")
}

// attachedShortBody reports whether tok is a short body option with
// its value attached in a form the text patterns miss: the bare
// prefix of an expansion (-d"$BODY" reads as -d) or a value holding
// a space (-d'a b'). A plain attached value (-dfoo, -debug) is left
// to the text patterns, which already decide it.
func attachedShortBody(tok string, flag byte) bool {
	if len(tok) < 2 || tok[0] != '-' || tok[1] != flag {
		return false
	}
	return len(tok) == 2 || strings.ContainsAny(tok[2:], " \t")
}

// tableBodyOptionMutating is argvBodyOptionMutating for a client with
// an option table: bodyShorts are its short options that send a body
// (curl -d, -F and -T; wget has none, its -d is debug output), and
// the table's data options and upload-file are the long forms. The
// walk follows valueOptionNext, so an attached expansion that may be
// empty is read both ways, as in the config-file scanner.
func tableBodyOptionMutating(opts commandOptionSet, bodyShorts string, rest []callWord) bool {
	visited := make(map[int]bool)
	stack := []int{0}
	for len(stack) > 0 {
		i := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if i >= len(rest) || visited[i] {
			continue
		}
		visited[i] = true
		w := rest[i]
		tok := wordPrefix(w)
		if w.Literal && tok == "--" {
			continue
		}
		next := []int{i + 1}
		if strings.HasPrefix(tok, "--") {
			name, _, hasVal := strings.Cut(tok[2:], "=")
			if (opts.longData[name] && name != "url-query") || name == "upload-file" {
				return true
			}
			if !hasVal && longOptionTakesValue(opts, name) {
				next = valueOptionNext(rest, i)
			}
		} else if strings.HasPrefix(tok, "-") && len(tok) >= 2 {
			for j := 1; j < len(tok); j++ {
				if strings.IndexByte(bodyShorts, tok[j]) >= 0 {
					return true
				}
				if opts.shortArgs[tok[j]] || opts.shortData[tok[j]] {
					// A value-taking option ends the
					// bundle; with no attached value it
					// consumes the next word.
					if j == len(tok)-1 {
						next = valueOptionNext(rest, i)
					}
					break
				}
				if !opts.shortFlags[tok[j]] {
					break
				}
			}
		}
		stack = append(stack, next...)
	}
	return false
}

// clientMutatesHTTP reports whether words, a command line found in a script,
// may run an HTTP client that sends a mutating request.
func clientMutatesHTTP(words []callWord, text string, depth int, budget *runnerExpansionBudget) bool {
	readings, incomplete := unwrapReadings(words)
	return incomplete || slices.ContainsFunc(readings, func(r wrappedCommand) bool {
		// The flag checks read the unwrapped client's own words,
		// joined without quoting: a wrapper option value in the
		// group text is not a client flag, while a concatenated
		// fragment ("curl " + "-X POST ") still spells its flags
		// out across the join. The override and raw-request
		// checks keep the whole group text.
		flagText := joinClientFlagWords(r.prog, r.rest)
		return httpClientProgs[strings.ToLower(r.prog)] && commandMatchesMutatingHTTPTexts(r.prog, r.rest, text, flagText, text, nil, depth, budget)
	})
}

// joinClientFlagWords renders a script-found client's argv for the
// flag patterns: the program and its words joined with spaces, each
// word as written. A word built at run time contributes its fixed
// literal prefix, so an attached option (--data="$BODY" in shell
// text, a fragment here) keeps the option the patterns look for.
func joinClientFlagWords(prog string, rest []callWord) string {
	parts := make([]string, 0, len(rest)+1)
	parts = append(parts, prog)
	for _, w := range rest {
		v := w.Value
		if !w.Literal {
			v = wordPrefix(w)
		}
		parts = append(parts, v)
	}
	return strings.Join(parts, " ")
}

func extractScriptPayloads(prog string, rest []callWord, stmt *syntax.Stmt) []string {
	var payloads []string
	isPHP := prog == "php" || strings.HasPrefix(prog, "php")
	isPS := prog == "pwsh" || prog == "powershell"
	isPy := prog == "python" || strings.HasPrefix(prog, "python")

	addWord := func(w callWord) {
		var val string
		if w.Literal {
			val = w.Value
		} else if w.word != nil {
			val = renderWordUnquotedShallow(w.word)
		}
		if strings.TrimSpace(val) != "" {
			payloads = append(payloads, val)
		}
	}

	endOfFlags := false
	for i := 0; i < len(rest); i++ {
		w := rest[i]
		if endOfFlags || !w.Literal {
			addWord(w)
			continue
		}
		tok := w.Value
		if tok == "--" {
			endOfFlags = true
			continue
		}
		if !strings.HasPrefix(tok, "-") || tok == "-" {
			addWord(w)
			continue
		}
		lower := strings.ToLower(tok)
		if strings.HasPrefix(lower, "--eval=") {
			if orig := tok[len("--eval="):]; strings.TrimSpace(orig) != "" {
				payloads = append(payloads, orig)
			}
			continue
		}
		if strings.HasPrefix(lower, "--print=") {
			if orig := tok[len("--print="):]; strings.TrimSpace(orig) != "" {
				payloads = append(payloads, orig)
			}
			continue
		}
		if isPS {
			if strings.HasPrefix(lower, "-command=") {
				if orig := tok[len("-command="):]; strings.TrimSpace(orig) != "" {
					payloads = append(payloads, orig)
				}
				continue
			}
			if strings.HasPrefix(lower, "--command=") {
				if orig := tok[len("--command="):]; strings.TrimSpace(orig) != "" {
					payloads = append(payloads, orig)
				}
				continue
			}
			if lower == "-c" || lower == "-command" || lower == "--command" {
				if i+1 < len(rest) {
					addWord(rest[i+1])
					i++
				}
				continue
			}
		}
		switch tok {
		case "-c", "-e", "-E", "-p", "--eval", "--print":
			if i+1 < len(rest) {
				addWord(rest[i+1])
				i++
			}
			continue
		case "-r", "-R", "-B", "-F":
			if isPHP {
				if i+1 < len(rest) {
					addWord(rest[i+1])
					i++
				}
				continue
			}
		}
		// Attached inline-code forms like python3 -c'code', perl -e'code', php -r'code'.
		if !strings.HasPrefix(tok, "--") && len(tok) > 2 {
			if isPy && strings.HasPrefix(tok, "-c") {
				payloads = append(payloads, tok[2:])
				continue
			}
			if !isPy && !isPS && (strings.HasPrefix(tok, "-e") || strings.HasPrefix(tok, "-E")) {
				payloads = append(payloads, tok[2:])
				continue
			}
			if isPHP && strings.HasPrefix(tok, "-r") {
				payloads = append(payloads, tok[2:])
				continue
			}
			// Combined short flags ending with an inline-code option, e.g.
			// python3 -dc '...' or perl -ne '...' or ruby -pe '...'.
			last := tok[len(tok)-1]
			if (isPy && last == 'c') || (!isPy && !isPS && (last == 'e' || last == 'E')) || (isPHP && last == 'r') {
				if i+1 < len(rest) {
					addWord(rest[i+1])
					i++
				}
				continue
			}
		}
		// Known non-code interpreter flags that consume a separate argument.
		switch tok {
		case "-W", "-X", "-m", "--require", "--check-hash-based-pycs":
			if i+1 < len(rest) {
				i++
			}
			continue
		case "-r":
			if !isPHP && i+1 < len(rest) {
				i++
			}
			continue
		}
		// Other interpreter flags (such as python3 -d, -u, -v) are skipped.
	}

	if stmt != nil {
		for _, r := range stmt.Redirs {
			if r.Hdoc != nil {
				if h := strings.TrimSpace(renderWordShallow(r.Hdoc)); h != "" {
					payloads = append(payloads, h)
				}
			}
		}
	}
	return payloads
}

type scriptLiteralSpan struct {
	value string
	start int
	end   int
}

func extractScriptLiterals(s string) []scriptLiteralSpan {
	var out []scriptLiteralSpan
	n := len(s)
	for i := 0; i < n; {
		c := s[i]
		if c != '"' && c != '\'' && c != '`' {
			i++
			continue
		}
		start := i
		// Triple-quoted strings (Python/Groovy/etc.).
		if (c == '"' || c == '\'') && i+2 < n && s[i+1] == c && s[i+2] == c {
			quote := s[i : i+3]
			i += 3
			contentStart := i
			endIdx := strings.Index(s[i:], quote)
			if endIdx >= 0 {
				out = append(out, scriptLiteralSpan{
					value: s[contentStart : i+endIdx],
					start: start,
					end:   i + endIdx + 3,
				})
				i += endIdx + 3
				continue
			}
			break
		}
		i++
		var sb strings.Builder
		closed := false
		for i < n {
			ch := s[i]
			if ch == '\\' && i+1 < n && c != '`' {
				next := s[i+1]
				switch next {
				case '"', '\'', '\\':
					sb.WriteByte(next)
				default:
					sb.WriteByte(ch)
					sb.WriteByte(next)
				}
				i += 2
				continue
			}
			if ch == c {
				i++
				closed = true
				break
			}
			sb.WriteByte(ch)
			i++
		}
		if closed {
			out = append(out, scriptLiteralSpan{
				value: sb.String(),
				start: start,
				end:   i,
			})
		}
	}
	return out
}

// isCommandWrapperName reports whether prog runs the rest of its own argv as a
// command, so unwrapReadings can step past it. The runners that take the
// command as text (su, runuser, script and sg, and watch without -x) are
// stepped past by runnerCommandReadings instead, and parallel keeps its
// child after its own template syntax (see parallelChild).
func isCommandWrapperName(prog string) bool {
	switch prog {
	case "time", "busybox":
		return true
	case "su", "runuser", "script", "parallel":
		return false
	}
	_, ok := wrapperSpecs[prog]
	return ok
}

func scriptPayloadMatchesMutatingHTTP(prog, payload string, depth int, budget *runnerExpansionBudget) bool {
	if mutatingScriptCallRe.MatchString(payload) || oneLinerNamesMutatingCall(payload) || scriptPositionalMethodMutating(payload) || curlShortBodyRe.MatchString(payload) || configFileTextMutating(payload) {
		return true
	}
	if depth >= 3 {
		return false
	}
	if prog == "pwsh" || prog == "powershell" {
		if _, subMut, _, subOK, subIncomplete, _, _, _ := classifyShellCommandWithBudget(payload, depth+1, budget); subOK && (subMut || subIncomplete) {
			return true
		}
	}
	spans := extractScriptLiterals(payload)
	for _, sp := range spans {
		lit := strings.TrimSpace(sp.value)
		if lit == "" {
			continue
		}
		if _, subMut, _, subOK, subIncomplete, _, _, _ := classifyShellCommandWithBudget(lit, depth+1, budget); subOK {
			if subMut || subIncomplete {
				return true
			}
			continue
		}
		// Fallback for partial shell strings inside script concatenation that fail bash parsing.
		fields := strings.Fields(lit)
		if len(fields) > 0 {
			words := make([]callWord, len(fields))
			for i, f := range fields {
				words[i] = callWord{Value: f, Literal: true, AssignLike: hasAssignPrefix(f)}
			}
			if clientMutatesHTTP(words, lit, depth+1, budget) {
				return true
			}
		}
	}
	// Inspect argv-style literal sequences such as subprocess.run(["curl", "-X", "POST", url])
	// or concatenated shell strings like "curl " + "-X POST ".
	for i := 0; i < len(spans); i++ {
		first := strings.TrimSpace(spans[i].value)
		if first == "" {
			continue
		}
		firstTok := canonicalWrapperProg(strings.ToLower(path.Base(first)))
		if !httpClientProgs[firstTok] && !isCommandWrapperName(firstTok) {
			continue
		}
		group := []callWord{{Value: first, Literal: true}}
		rawParts := []string{first}
		for j := i + 1; j < len(spans); j++ {
			between := payload[spans[j-1].end:spans[j].start]
			if strings.ContainsAny(between, ";\n|&") {
				break
			}
			val := strings.TrimSpace(spans[j].value)
			if val == "" {
				continue
			}
			group = append(group, callWord{Value: val, Literal: true, AssignLike: hasAssignPrefix(val)})
			rawParts = append(rawParts, val)
		}
		if len(group) < 2 {
			continue
		}
		if clientMutatesHTTP(group, strings.Join(rawParts, " "), depth+1, budget) {
			return true
		}
	}
	return false
}

// methodOverrideMutating reports whether text carries a method
// override header whose complete value is a mutating method or needs
// runtime expansion. The value is read as one token, so an expansion
// anywhere in it ($(printf POST), `printf POST`, $1, P"$M") makes it
// unknown and it fails closed, while a literal GET, HEAD or OPTIONS
// stays read-only and prose after a literal value is not part of it.
func methodOverrideMutating(text string) bool {
	for _, loc := range methodOverrideHeaderRe.FindAllStringSubmatchIndex(text, -1) {
		rest := text[loc[1]:]
		if loc[4] >= 0 && loc[5] > loc[4] {
			// A quoted header name before the colon is not by
			// itself a dict or object entry: in shell text
			// "X-HTTP-Method-Override":"$METHOD" is one header
			// word built by concatenation, and the value expands
			// before curl sends it. Dictionary parsing, where
			// the value is the one string after the colon and a
			// neighboring entry after a comma is not part of it,
			// runs only when the surrounding syntax establishes
			// a mapping entry (see overrideEntryContext). A
			// brace group in shell argument position is brace
			// expansion building header words, so its value
			// keeps the entry boundary but expands like shell
			// text. A plain shell header keeps the shell-value
			// reading, with no enclosing quote: the name's
			// quote pair closed before the colon, so the value
			// starts outside it.
			value, unknown, literal, consumed := dictOverrideValueToken(rest)
			switch overrideEntryContext(text, loc) {
			case overrideMappingEntry:
				// The mapping context alone decides, not
				// whether the value happens to end at an
				// entry terminator: "P" + suffix is an
				// expression whose complete value is only
				// known at run time, and discarding that
				// unknown result for want of a comma or
				// brace after it read the override as the
				// literal prefix. A literal value followed
				// by anything but a terminator is the same
				// shape ("GET" if cond else "POST"), so it
				// fails closed too.
				if unknown || !overrideEntryTerminator(rest, consumed) {
					return true
				}
				if value == "" {
					continue
				}
				if !literal && (strings.ContainsAny(value, "$`") || strings.Contains(value, "{{")) {
					return true
				}
				if isMutatingHTTPMethod(strings.Trim(value, "\"'\\,;}])")) {
					return true
				}
				continue
			case overrideBraceExpansionEntry:
				if overrideEntryTerminator(rest, consumed) {
					if unknown || strings.ContainsAny(value, "$`") ||
						strings.Contains(value, "{{") ||
						isMutatingHTTPMethod(strings.Trim(value, "\"'\\,;}])")) {
						return true
					}
					continue
				}
			}
			if overrideReadingMutating(rest, 0) {
				return true
			}
			continue
		}
		if overrideReadingMutating(rest, 0) {
			return true
		}
		// A quote right before the header name may enclose the
		// header string, so the value starts inside that quote
		// and its closing quote is not an opening value quote:
		// curl -H "X-HTTP-Method-Override: "POST and
		// curl -H 'X-HTTP-Method-Override: POST'"" both pass a
		// literal POST. The same quote can instead close a
		// previous word or belong to a nested script string, and
		// the text alone cannot always tell, so both readings are
		// checked and either mutating reading fails closed. A
		// literal GET stays read-only under both.
		if loc[2] > 0 && (text[loc[2]-1] == '\'' || text[loc[2]-1] == '"') &&
			overrideReadingMutating(rest, text[loc[2]-1]) {
			return true
		}
	}
	return false
}

// overrideEntryKind is the group a quoted override header name sits
// in, as established by the syntax before it.
type overrideEntryKind int

const (
	overrideNoEntry overrideEntryKind = iota
	overrideMappingEntry
	overrideBraceExpansionEntry
)

// overrideEntryContext classifies the quoted header name at loc by
// the syntax before it, independently of how its value ends. The
// opening quote must follow the brace that opens the group or the
// comma after a previous entry inside such a brace; the brace then
// decides whether the group is a dict or object literal
// (headers={...}) or shell brace expansion building header words
// (curl -H {"X-HTTP-Method-Override":"$METHOD",unused}). Anything
// else is plain shell concatenation. The backward search for the
// opening brace is bounded like the value scan, so repeated header
// text cannot make it quadratic; an entry whose brace sits past
// the bound keeps the shell reading and fails closed. The search
// is string-aware: punctuation inside a neighboring entry's
// strings ({"X-Note":";","X-HTTP-Method-Override":"PO" "ST"}, or a
// brace inside a neighboring value) is data, not syntax, so it
// neither ends the search nor counts toward brace depth. When the
// header name itself is written with escaped quotes, as in a dict
// inside a double-quoted script string, the neighboring delimiters
// are escaped the same way and still delimit their strings;
// otherwise an escaped quote inside a neighboring string does not
// end it.
func overrideEntryContext(text string, loc []int) overrideEntryKind {
	if loc[2] == 0 {
		return overrideNoEntry
	}
	open := text[loc[2]-1]
	if open != text[loc[4]] {
		return overrideNoEntry
	}
	start := loc[2] - 1
	escaped := start > 0 && text[start-1] == '\\'
	if escaped {
		start--
	}
	i := start - 1
	for i >= 0 && (text[i] == ' ' || text[i] == '\t' || text[i] == '\r' || text[i] == '\n') {
		i--
	}
	if i < 0 {
		return overrideNoEntry
	}
	switch text[i] {
	case '{':
		return overrideBraceContext(text, i)
	case ',':
		var braceDepth, parenDepth, bracketDepth int
		var quote byte
		for k := i - 1; k >= 0 && i-k <= maxOverrideValueScan; k-- {
			c := text[k]
			if quote != 0 {
				if c == quote && (escaped || !overrideQuoteEscaped(text, k)) {
					quote = 0
				}
				continue
			}
			switch c {
			case '\'', '"', '`':
				quote = c
			case '}':
				braceDepth++
			case '{':
				if braceDepth == 0 {
					return overrideBraceContext(text, k)
				}
				braceDepth--
			case ')':
				parenDepth++
			case '(':
				if parenDepth == 0 {
					return overrideNoEntry
				}
				parenDepth--
			case ']':
				bracketDepth++
			case '[':
				if bracketDepth == 0 {
					return overrideNoEntry
				}
				bracketDepth--
			case ';':
				if braceDepth == 0 && parenDepth == 0 && bracketDepth == 0 {
					return overrideNoEntry
				}
			}
		}
	}
	return overrideNoEntry
}

// overrideQuoteEscaped reports whether the quote at i is escaped by
// an odd run of backslashes.
func overrideQuoteEscaped(text string, i int) bool {
	n := 0
	for i-1-n >= 0 && text[i-1-n] == '\\' {
		n++
	}
	return n%2 == 1
}

// overrideEntryTerminator reports whether the value ending at
// consumed in rest ends where an entry ends, at a comma or the
// closing brace, allowing whitespace and a comment between the
// value and the terminator. The skip stays inside the value scan
// bound, so a long comment cannot make repeated headers rescan it.
func overrideEntryTerminator(rest string, consumed int) bool {
	j := consumed
	for j < len(rest) && j-consumed <= maxOverrideValueScan {
		for j < len(rest) && (rest[j] == ' ' || rest[j] == '\t' || rest[j] == '\r' || rest[j] == '\n') {
			j++
		}
		switch {
		case j < len(rest) && rest[j] == '#',
			j+1 < len(rest) && rest[j] == '/' && rest[j+1] == '/':
			for j < len(rest) && rest[j] != '\n' && j-consumed <= maxOverrideValueScan {
				j++
			}
		case j+1 < len(rest) && rest[j] == '/' && rest[j+1] == '*':
			limit := consumed + maxOverrideValueScan
			if limit > len(rest) {
				limit = len(rest)
			}
			if j+2 > limit {
				return false
			}
			end := strings.Index(rest[j+2:limit], "*/")
			if end < 0 {
				return false
			}
			j += 2 + end + 2
		default:
			return j < len(rest) && (rest[j] == ',' || rest[j] == '}')
		}
	}
	return false
}

// overrideBraceContext classifies the brace at i. A mapping brace
// sits in expression position: after an assignment, a delimiter, a
// quote or an operator (headers={...}, fetch(url, {...}),
// headers: {...}, '{"X-HTTP-Method-Override":...}'), or after a
// keyword that takes an expression (return {...}). A brace in
// shell argument position is brace expansion building words,
// whether attached to a word (curl -H{"a":"b",...}), following a
// command or option word (curl -H {"X-HTTP-Method-Override":
// "$METHOD",unused}, where the quoted key after the comma does not
// make it a dict either), attached to a long option
// (--header={...}), or opening a command after a separator. The
// shell reading fails closed on an expanded value while keeping a
// literal read-only alternative read-only.
func overrideBraceContext(text string, i int) overrideEntryKind {
	if i == 0 {
		return overrideMappingEntry
	}
	if c := text[i-1]; c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' ||
		c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.' || c == '/' || c == '$' {
		return overrideBraceExpansionEntry
	}
	j := i - 1
	for j >= 0 && (text[j] == ' ' || text[j] == '\t' || text[j] == '\r' || text[j] == '\n') {
		j--
	}
	if j < 0 {
		return overrideMappingEntry
	}
	switch c := text[j]; {
	case c == '=':
		// headers={...} assigns a dict; --header={...} is a
		// shell word whose brace group expands.
		k := j - 1
		for k >= 0 && (text[k] == ' ' || text[k] == '\t') {
			k--
		}
		end := k
		for k >= 0 && (text[k] >= 'a' && text[k] <= 'z' || text[k] >= 'A' && text[k] <= 'Z' ||
			text[k] >= '0' && text[k] <= '9' || text[k] == '-' || text[k] == '_') {
			k--
		}
		if end > k && text[k+1] == '-' {
			return overrideBraceExpansionEntry
		}
		return overrideMappingEntry
	case strings.IndexByte("(:,[", c) >= 0:
		return overrideMappingEntry
	case c == '\'' || c == '"' || c == '`':
		return overrideMappingEntry
	case strings.IndexByte("?!~+*%<>", c) >= 0:
		return overrideMappingEntry
	case c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '_':
		k := j
		for k >= 0 && (text[k] >= 'a' && text[k] <= 'z' || text[k] >= 'A' && text[k] <= 'Z' ||
			text[k] >= '0' && text[k] <= '9' || text[k] == '_') {
			k--
		}
		switch text[k+1 : j+1] {
		case "return", "yield", "await", "throw", "case":
			return overrideMappingEntry
		}
		return overrideBraceExpansionEntry
	default:
		return overrideBraceExpansionEntry
	}
}

// overrideReadingMutating classifies one override value reading,
// with enclosing as the quote the value starts inside, if any.
func overrideReadingMutating(rest string, enclosing byte) bool {
	value, unknown := overrideValueToken(rest, enclosing)
	if unknown {
		return true
	}
	if value == "" {
		return false
	}
	if strings.ContainsAny(value, "$`") || strings.Contains(value, "{{") {
		return true
	}
	return isMutatingHTTPMethod(strings.Trim(value, "\"'\\,;}])"))
}

// maxOverrideValueScan bounds how much text one override value scan
// reads. A value that does not terminate within the bound (an
// unmatched parenthesis, quote or backtick in repeated header text)
// is unknown and fails closed, instead of every repeated header
// rescanning the remaining suffix. Real method values and the
// expansions that produce them sit far inside the bound.
const maxOverrideValueScan = 4096

// overrideValueToken reads one header value from the text after the
// colon, as the one shell word or raw header line it is written as.
// enclosing is the quote the header name was written inside, if any,
// so the value starts in that quote context and the header's closing
// quote ends that segment instead of opening a value quote that
// swallows the next word. Adjacent quoted and unquoted segments are
// one value, so the scan continues through them until an unquoted
// separator and the quote delimiters are not part of the value:
// ""$METHOD, "P"$M" and "PO"ST classify by their complete value, not
// by their first segment. Spaces inside a command substitution or
// backticks stay in the value for the same reason. An escaped line
// ending ends the value, so a raw request written with printf
// escapes (POST\r\n) classifies by the method before the escape.
// unknown reports a value the shell would expand before sending (an
// unquoted glob, bracket patterns included) or one that does not
// terminate within maxOverrideValueScan; both fail closed. A quoted
// glob is literal text.
func overrideValueToken(rest string, enclosing byte) (value string, unknown bool) {
	var buf strings.Builder
	quote := enclosing
	depth := 0
	inBackticks := false
	scan := rest
	if len(scan) > maxOverrideValueScan {
		scan = scan[:maxOverrideValueScan]
	}
	for i := 0; i < len(scan); i++ {
		c := scan[i]
		if c == '\\' && escapedLineEnding(scan[i:]) {
			return buf.String(), unknown
		}
		switch quote {
		case '\'':
			if c == '\'' {
				quote = 0
			} else {
				buf.WriteByte(c)
			}
			continue
		case '"':
			switch {
			case c == '"':
				quote = 0
			case c == '\\' && i+1 < len(scan) && strings.IndexByte(`"$`+"`"+`\`, scan[i+1]) >= 0:
				i++
				buf.WriteByte(scan[i])
			default:
				buf.WriteByte(c)
			}
			continue
		}
		switch {
		case c == '\'' || c == '"':
			// A quote right before a separator after value text
			// closes the quoted string the header was written
			// in ('X-HTTP-Method-Override: POST' URL), so the
			// value ends there instead of swallowing the next
			// word as a quoted segment. The value was quoted,
			// so a glob character in it is literal text.
			if buf.Len() > 0 && (i+1 >= len(scan) || isOverrideSeparator(scan[i+1])) {
				return buf.String(), i+1 >= len(scan) && len(rest) > len(scan)
			}
			quote = c
		case c == '`':
			inBackticks = !inBackticks
			buf.WriteByte(c)
		case c == '\\' && i+1 < len(scan):
			// An escaped character is literal value text: it
			// opens no quote, ends no word and expands no glob.
			i++
			buf.WriteByte(scan[i])
		case c == '(' && !inBackticks:
			depth++
			buf.WriteByte(c)
		case c == ')' && !inBackticks:
			if depth > 0 {
				depth--
			}
			buf.WriteByte(c)
		case isOverrideSeparator(c) && depth == 0 && !inBackticks:
			return buf.String(), unknown
		default:
			if c == '*' || c == '?' {
				unknown = true
			}
			if c == '[' {
				if n, overflow := bracketGlobLen(scan[i:]); n > 0 || overflow {
					unknown = true
				}
			}
			buf.WriteByte(c)
		}
	}
	if len(rest) > maxOverrideValueScan {
		return buf.String(), true
	}
	return buf.String(), unknown
}

func isOverrideSeparator(c byte) bool {
	switch c {
	case ' ', '\t', '\n', '\r', ';', '&', '|':
		return true
	}
	return false
}

// maxBracketGlobScan bounds the bracket pattern scan. Real character
// classes and ranges sit far inside it; the bound keeps repeated
// unmatched brackets from rescanning the remaining text each time.
const maxBracketGlobScan = 256

// bracketGlobLen returns the length of the bracket glob pattern at
// the start of s, brackets included, or 0 when s does not start with
// one. A leading ! or ^ negates the class and a ] right after the
// opening (or the negation) is a literal member, as in the shell. A
// pattern holding whitespace, a quote, an expansion or a shell
// separator is not one word's glob: in script text that spelling is
// a list or array literal (["curl", "-X", "POST"]), whose brackets
// delimit the elements instead. overflow reports a class that is
// still glob-shaped when the scan bound runs out: the closing
// bracket may sit past the bound and the shell can still expand the
// class (P[<256 letters including O>]ST expands to POST), so the
// caller must fail closed instead of reading the value as a literal.
// The bound itself is preserved; the scan never searches past it.
func bracketGlobLen(s string) (n int, overflow bool) {
	if len(s) < 3 || s[0] != '[' {
		return 0, false
	}
	i := 1
	if s[i] == '!' || s[i] == '^' {
		i++
	}
	if i < len(s) && s[i] == ']' {
		i++
	}
	start := i
	for ; i < len(s) && i <= maxBracketGlobScan; i++ {
		c := s[i]
		if c == ']' {
			if i == start {
				return 0, false
			}
			return i + 1, false
		}
		if strings.IndexByte(" \t\r\n'\"`$\\;&|(){}<>", c) >= 0 {
			return 0, false
		}
	}
	if i < len(s) {
		return 0, true
	}
	return 0, false
}

// dictOverrideValueToken reads the value of a dict or object entry
// ("X-HTTP-Method-Override": "GET", as in a Python headers dict, a
// JavaScript headers object or JSON) from the text after the colon.
// The value is one string, with implicit or + concatenation of
// further strings, and it ends at its closing quote: a neighboring
// entry after a comma is outside the value even when no space
// follows the comma, so headers={"X-HTTP-Method-Override":"GET",
// "X-Note":"$M"} stays read-only. literal reports a quoted value,
// whose $ is literal text rather than an expansion, and consumed is
// where the value ends in rest, so the caller can check that an
// entry terminator follows it. An f-string or template
// interpolation, a concatenation with a non-string, an unquoted
// glob, a non-string value that is not a literal method name (a
// variable holding the method) and an unterminated string are
// unknown and fail closed. Every scan here stays inside
// maxOverrideValueScan: a value that does not terminate within the
// bound is unknown, instead of every repeated header name rescanning
// the remaining suffix. Shell concatenation stays with
// overrideValueToken: this reader's result only counts where
// overrideEntryContext establishes a mapping or brace-expansion
// entry.
func dictOverrideValueToken(rest string) (value string, unknown, literal bool, consumed int) {
	limit := len(rest)
	if limit > maxOverrideValueScan {
		limit = maxOverrideValueScan
	}
	var buf strings.Builder
	i := 0
	segments := 0
	for {
		for i < limit && (rest[i] == ' ' || rest[i] == '\t' || rest[i] == '\r' || rest[i] == '\n') {
			i++
		}
		if i >= limit {
			return buf.String(), true, false, i
		}
		segment, n, segUnknown, ok := dictStringSegment(rest[i:limit])
		if !ok {
			if segments > 0 {
				// Concatenated with something that is not a
				// string literal, so the complete value is
				// only known at run time.
				return buf.String(), true, false, i
			}
			j := i
			for j < limit && strings.IndexByte(" \t\r\n,})]", rest[j]) < 0 {
				j++
			}
			if j >= limit && j < len(rest) && strings.IndexByte(" \t\r\n,})]", rest[j]) < 0 {
				// The token does not terminate within the
				// bound, so its complete value is unknown.
				return rest[i:j], true, false, j
			}
			token := rest[i:j]
			if strings.ContainsAny(token, "*?") || (strings.Contains(token, "[") && bracketGlobIn(token)) {
				return token, true, false, j
			}
			if !isMutatingHTTPMethod(token) && !isReadOnlyHTTPMethod(token) {
				return token, true, false, j
			}
			return token, false, false, j
		}
		buf.WriteString(segment)
		segments++
		i += n
		if segUnknown {
			return buf.String(), true, false, i
		}
		j := i
		for j < limit && (rest[j] == ' ' || rest[j] == '\t') {
			j++
		}
		if j < limit && rest[j] == '+' {
			i = j + 1
			continue
		}
		if j < limit {
			if _, _, _, ok := dictStringSegment(rest[j:limit]); ok {
				i = j
				continue
			}
		}
		return buf.String(), false, true, i
	}
}

// isReadOnlyHTTPMethod reports whether method is a literal read-only
// method name.
func isReadOnlyHTTPMethod(method string) bool {
	switch strings.ToUpper(strings.TrimSpace(method)) {
	case "GET", "HEAD", "OPTIONS":
		return true
	default:
		return false
	}
}

// bracketGlobIn reports whether s holds a bracket glob pattern, or a
// bracket class that runs past the scan bound and may still expand.
func bracketGlobIn(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] == '[' {
			if n, overflow := bracketGlobLen(s[i:]); n > 0 || overflow {
				return true
			}
		}
	}
	return false
}

// dictStringSegment reads one string literal at the start of s: a
// Python, JavaScript or JSON quoted string, with an optional Python
// prefix (f, r, b, u) or a JavaScript template literal. It returns
// the literal text and the bytes consumed. unknown reports an
// interpolation inside the string or a string that never closes.
func dictStringSegment(s string) (value string, n int, unknown, ok bool) {
	i := 0
	fString, raw := false, false
	for i < 2 && i < len(s) && strings.IndexByte("fFrRbBuU", s[i]) >= 0 {
		if s[i] == 'f' || s[i] == 'F' {
			fString = true
		}
		if s[i] == 'r' || s[i] == 'R' {
			raw = true
		}
		i++
	}
	if i >= len(s) || (s[i] != '\'' && s[i] != '"' && s[i] != '`') || (s[i] == '`' && i > 0) {
		return "", 0, false, false
	}
	quote := s[i]
	quoteLen := 1
	if quote != '`' && i+2 < len(s) && s[i+1] == quote && s[i+2] == quote {
		quoteLen = 3
	}
	var buf strings.Builder
	j := i + quoteLen
	for j < len(s) {
		c := s[j]
		if c == '\\' && j+1 < len(s) {
			if raw {
				buf.WriteByte(c)
			}
			buf.WriteByte(s[j+1])
			j += 2
			continue
		}
		if quoteLen == 3 && j+2 < len(s) && s[j] == quote && s[j+1] == quote && s[j+2] == quote {
			return buf.String(), j + 3, unknown, true
		}
		if quoteLen == 1 && c == quote {
			return buf.String(), j + 1, unknown, true
		}
		if quote == '`' && c == '$' && j+1 < len(s) && s[j+1] == '{' {
			unknown = true
		}
		if fString && (c == '{' || c == '}') {
			if j+1 < len(s) && s[j+1] == c {
				buf.WriteByte(c)
				j += 2
				continue
			}
			unknown = true
		}
		buf.WriteByte(c)
		j++
	}
	return buf.String(), len(s), true, true
}

// escapedLineEnding reports whether s starts with an escaped line
// ending as written in a printf format or a script string: \r, \n,
// the doubled-backslash spellings, and the hex and octal forms.
func escapedLineEnding(s string) bool {
	for _, esc := range []string{`\r`, `\n`, `\\r`, `\\n`, `\x0d`, `\x0a`, `\x0D`, `\x0A`, `\015`, `\012`} {
		if strings.HasPrefix(s, esc) {
			return true
		}
	}
	return false
}

func textMatchesMutatingHTTP(text string) bool {
	return mutatingMethodFlagRe.MatchString(text) ||
		methodOverrideMutating(text) ||
		mutatingRawRequestLineRe.MatchString(text) ||
		mutatingBodyFlagRe.MatchString(text) ||
		curlShortBodyRe.MatchString(text) ||
		configFileTextMutating(text) ||
		mutatingScriptCallRe.MatchString(text) ||
		oneLinerNamesMutatingCall(text) ||
		scriptPositionalMethodMutatingShallow(text) ||
		httpieMutatingRe.MatchString(text)
}

func isMutatingHTTPMethod(method string) bool {
	switch strings.ToUpper(strings.TrimSpace(method)) {
	case "POST", "PUT", "PATCH", "DELETE":
		return true
	default:
		return false
	}
}

func extractShellCommandText(toolName string, input json.RawMessage, renderedText string) (string, bool) {
	if inner, innerInput, ok := UnwrapExtraTool(toolName, input); ok {
		toolName, input = inner, innerInput
	}
	if renderedText != "" {
		return renderedText, true
	}
	if len(input) == 0 {
		return "", false
	}
	switch toolName {
	case "Bash", "shell_open", "Monitor":
		if cmd := declaredFields(input).Command; cmd != "" {
			return cmd, true
		}
	case "shell_send":
		f := declaredFields(input)
		var parts []string
		if f.Text != "" {
			parts = append(parts, f.Text)
		}
		if f.Paste != "" {
			parts = append(parts, f.Paste)
		}
		if decoded := decodeDeclaredHex(f.Hex); decoded != "" {
			parts = append(parts, decoded)
		}
		if len(parts) > 0 {
			return strings.Join(parts, "\n"), true
		}
	}
	return "", false
}

// wrappedCommand is one reading of a command line that starts with wrappers: the
// program, its arguments, and the words in front of it, which are the wrappers
// with their options and assignments, those from an env -S string included.
type wrappedCommand struct {
	prog           string
	rest, wrappers []callWord
	// runnerShell reports that prog is the sh a runner reading supplied
	// for its command text, not a shell the source wrote. Its payload
	// is part of the same statement, so classifying it spends no
	// nesting depth: a watch at the depth boundary still reads as the
	// command it runs, where the synthetic sh spent the last level
	// and the payload was left unclassified.
	runnerShell bool
	// text is the reading rendered as a command line, set when a
	// wrapper or launcher supplied the command: the statement text
	// still holds their own options, whose values (a setenv note, a
	// session name, the loader's --argv0 value) are not the child's
	// flags, so flag checks read this instead. Host attribution
	// keeps the statement text.
	text string
	// progExpands reports that the program word holds a live
	// expansion, as opposed to quoted text that merely spells one.
	// An env -S ${NAME} the env process expands counts too: the
	// program is only known when it runs either way.
	progExpands bool
}

// maxRunnerExpansions bounds how deeply runner command lines nest
// inside one another during one classification. A runner payload
// spends no shell nesting depth, so without a separate bound a long
// watch chain reparses the remaining command at every level and the
// work grows quadratically in its length. The bound is on nesting,
// not on the number of runner statements: a statement returns its
// expansion when its payload is classified, so runner statements
// side by side each expand on their own and only a chain nested
// past the bound is left unclassified. That remainder is incomplete
// classification, carried separately from a confirmed read: it
// needs a baseline and a lease like a possible mutation, and it
// records no baseline evidence.
const maxRunnerExpansions = 8

type runnerExpansionBudget struct {
	left int
}

func newRunnerExpansionBudget() *runnerExpansionBudget {
	return &runnerExpansionBudget{left: maxRunnerExpansions}
}

// enter takes one level of runner nesting for the classification of
// one payload. The returned function gives it back and must run
// when that classification returns, so sibling statements are not
// charged for it. ok is false when the nesting bound is already
// reached and the payload stays unclassified.
func (b *runnerExpansionBudget) enter() (done func(), ok bool) {
	if b == nil {
		return func() {}, true
	}
	if b.left <= 0 {
		return nil, false
	}
	b.left--
	return func() { b.left++ }, true
}

// queuedReading is one command line waiting to be unwrapped, with
// whether a launcher supplied it. A queued launcher reading (the
// second subcommand of a chained tmux sequence) must keep that mark:
// dequeued without it, its rendered text stays empty and its flag
// checks read the whole statement, where a launcher option value
// such as a window name can look like the child's flags.
type queuedReading struct {
	words    []callWord
	launcher bool
}

// unwrapReadings returns every command the words may run. There is more than one
// when a wrapper has an option its table does not know, which may or may not
// take the next word as its value. The first reading takes such an option as a
// flag. incomplete reports that some readings were left out, so a caller that
// looks for a mutation has to assume there is one.
func unwrapReadings(words []callWord) (readings []wrappedCommand, incomplete bool) {
	for queue := []queuedReading{{words: words}}; len(queue) > 0; queue = queue[1:] {
		if len(readings) >= argvMaxWrapperCandidates {
			return readings, true
		}
		r, others, truncated := unwrapWrapperWords(queue[0])
		readings = append(readings, r)
		queue = append(queue, others...)
		incomplete = incomplete || truncated
	}
	return readings, incomplete
}

// braceTruncatedCount counts the truncated-expansion markers in words.
func braceTruncatedCount(words []callWord) int {
	n := 0
	for _, w := range words {
		if w.braceTruncated {
			n++
		}
	}
	return n
}

// braceTruncatedDropped reports whether a step that turned before
// into the after readings consumed a truncation marker along the
// way, as an option operand or as the command text itself. The
// omitted words the marker stands for were never read, so no
// reading built from the visible suffix is complete. A marker
// that survives into a reading is not dropped: that reading's
// own checks judge it, so an explicit read-only method or a
// proven offline mode behind a launcher keeps its verdict.
func braceTruncatedDropped(before []callWord, after ...[]callWord) bool {
	kept := 0
	for _, words := range after {
		kept += braceTruncatedCount(words)
	}
	return braceTruncatedCount(before) > kept
}

// unwrapWrapperWords returns the first reading of words, and the command lines
// the other readings start from. truncated reports that more were left out.
func unwrapWrapperWords(queued queuedReading) (cmd wrappedCommand, others []queuedReading, truncated bool) {
	words := queued.words
	// Rendered text arrives as whitespace fragments with quote syntax
	// still on; regroup it into the argv the shell passes before any
	// dispatch, so a quoted tmux payload is one argument again.
	words = decodeRenderedWords(words)
	// prefix accumulates the wrapper words stripped so far, plus the
	// environment assignments a launcher supplies. Each word is
	// stripped once, so nested launchers stay linear: a bwrap reading
	// is a suffix of the argv it came from and is reused as is, never
	// copied into a rebuilt slice. A direct runner reading is an
	// unchanged suffix too, and the stripped runner words do not
	// become wrappers.
	var prefix []callWord
	launcher := queued.launcher
	defer func() {
		cmd.wrappers = prefix
		cmd.runnerShell = len(words) > 0 && words[0].runnerShell
		cmd.progExpands = len(words) > 0 && (words[0].expands || words[0].envExpands)
		if launcher || len(prefix) > 0 {
			cmd.text = renderReadingText(cmd.prog, cmd.rest)
		}
	}()
	for len(words) > 0 {
		if words[0].braceTruncated {
			// The program itself is among the omitted words,
			// so no reading of the retained suffix is complete.
			return wrappedCommand{rest: words}, others, true
		}
		if words[0].word != nil {
			// A brace group in command position expands before
			// the program runs: {curl,-d} URL runs curl with
			// -d, {echo,curl} -d URL only prints. Expand it
			// when the first word it produces is fixed text,
			// so the reading names the program that runs and
			// a truncated remainder stays marked in the rest.
			// A first word built at run time ({$CMD,curl},
			// {P*,curl}) keeps the unknown-program reading.
			// A group of implicit empty alternatives only
			// ({,}) produces no word, so the next word is
			// the program.
			if expanded, ok, braceTruncated := braceExpandedWords(words[0].word); ok {
				if len(expanded) == 0 {
					words = slices.Concat(appendBraceWords(nil, expanded, braceTruncated), words[1:])
					continue
				}
				if expanded[0].Value != "" && !expanded[0].expands {
					words = slices.Concat(appendBraceWords(nil, expanded, braceTruncated), words[1:])
					continue
				}
			}
		}
		if !words[0].Literal {
			if words[0].word != nil && len(words[0].word.Parts) == 1 {
				if lit, ok := words[0].word.Parts[0].(*syntax.Lit); ok && path.Base(lit.Value) == "[" {
					return wrappedCommand{prog: "[", rest: words[1:]}, others, truncated
				}
			}
			base, ok := programBase(words[0].word)
			if !ok {
				return wrappedCommand{rest: words}, others, truncated
			}
			return wrappedCommand{prog: base, rest: words[1:]}, others, truncated
		}
		prog := canonicalWrapperProg(path.Base(words[0].Value))
		rest := words[1:]
		if next, more, ok := runnerCommandReadings(prog, rest); ok {
			// The runner takes its command as text, or watch joins its
			// arguments into one, so the reading is the shell command
			// line it runs, in the shape the sh -c handling expects.
			// A truncation marker the runner consumed as an option
			// operand or as the command text itself leaves the
			// omitted words unread, so the visible suffix is not a
			// complete reading.
			truncated = truncated || more || braceTruncatedDropped(rest, next...)
			words = next[0]
			for _, other := range next[1:] {
				others = append(others, queuedReading{words: other})
			}
			continue
		} else if braceTruncatedCount(rest) > 0 {
			switch prog {
			case "su", "runuser", "script", "sg", "watch":
				// No fixed command was read, and the omitted
				// words may hold the command option and its
				// payload.
				truncated = true
			}
		}
		if next, ok := launcherCommandReadings(prog, rest); ok {
			// tmux and bwrap run a command of their own shape:
			// the reading is that command, and a chained tmux
			// sequence contributes one reading per subcommand.
			// The launcher's own words leave the prefix, except
			// its environment assignments, which the child
			// reads and host filtering must see by name. A
			// truncation marker consumed as a launcher option
			// operand (bwrap --chdir, a tmux session name)
			// leaves the omitted words, which hold the rest
			// of the options and the real child, unread: the
			// visible suffix is not a complete reading. A
			// marker that survives into a reading is that
			// child's to judge.
			var readings [][]callWord
			for _, reading := range next {
				readings = append(readings, reading.words, reading.env)
			}
			truncated = truncated || braceTruncatedDropped(rest, readings...)
			launcher = true
			prefix = append(prefix, next[0].env...)
			words = next[0].words
			for _, other := range next[1:] {
				if len(other.env) > 0 {
					// Carry the assignments into the
					// queued reading as an env prefix,
					// so its wrappers name them too.
					others = append(others, queuedReading{launcher: true, words: slices.Concat(
						[]callWord{{Value: "env", Literal: true}}, other.env, other.words)})
				} else {
					others = append(others, queuedReading{words: other.words, launcher: true})
				}
			}
			continue
		}
		if (prog == "bwrap" || prog == "tmux") && braceTruncatedCount(rest) > 0 {
			// No fixed command was read, and the omitted words
			// may hold the rest of the launcher options and
			// the command it runs.
			truncated = true
		}
		if !isCommandWrapperName(prog) {
			return wrappedCommand{prog: prog, rest: rest}, others, truncated
		}
		// A brace group in the wrapper's arguments expands
		// before the wrapper runs: sudo {-u,root,curl} passes
		// -u, root and curl, so the expanded words are wrapper
		// options and the wrapped command. Selecting the group
		// itself as the command candidate would expand it only
		// after stripping and read -u as the program.
		if expanded, changed := expandBraceCallWords(rest); changed {
			rest = expanded
			words = slices.Concat(words[:1], expanded)
		}
		switch prog {
		case "time":
			i := 0
			for i < len(rest) && rest[i].Literal && strings.HasPrefix(rest[i].Value, "-") {
				if rest[i].Value == "--" {
					i++
					break
				}
				i++
			}
			prefix = append(prefix, words[:1+i]...)
			words = rest[i:]
			continue
		case "busybox":
			if len(rest) == 0 || (rest[0].Literal && strings.HasPrefix(rest[0].Value, "-")) {
				return wrappedCommand{prog: prog, rest: rest}, others, truncated
			}
			prefix = append(prefix, words[:1]...)
			words = rest
			continue
		case "env":
			if split, ok := envSplitStringWords(rest); ok {
				// A marker consumed as the split string
				// itself leaves the command it held among
				// the omitted words.
				truncated = truncated || braceTruncatedDropped(rest, split)
				words = split
				continue
			}
		}
		candidates, more := wrappedCandidates(prog, rest)
		truncated = truncated || more
		for _, candidate := range candidates {
			// Stripping that consumes the truncation marker
			// as an option value leaves the wrapped command
			// itself among the omitted words, so the reading
			// is incomplete even when a candidate remains.
			if len(candidate) <= len(rest) && slices.ContainsFunc(rest[:len(rest)-len(candidate)], func(w callWord) bool { return w.braceTruncated }) {
				truncated = true
				break
			}
		}
		if len(candidates) == 0 {
			return wrappedCommand{prog: prog, rest: rest}, others, truncated
		}
		if stripped := len(words) - len(candidates[0]); stripped > 0 {
			prefix = append(prefix, words[:stripped]...)
		}
		words = candidates[0]
		for _, candidate := range candidates[1:] {
			others = append(others, queuedReading{words: candidate, launcher: launcher})
		}
	}
	return wrappedCommand{}, others, truncated
}

// runnerCommandReadings returns the command lines a runner that takes its
// command as text may run: su, runuser and script with -c or --command, sg
// with its command after the group name, and watch without -x, which joins
// its remaining arguments with spaces and runs them through sh -c, so a
// quoted or compound command is one shell command line rather than an argv.
// runuser -u USER without -c runs its command directly, as a wrapper. The
// argv deny and ask rules already unwrap all of these (runnerMatchesArgv,
// sgMatchesArgv and the watch case in callMatchesArgv); without the same
// step here a mutating request behind one was classified read-only. ok is
// false when the runner runs no fixed command: an interactive su, a script
// typescript with no -c, or a command built at run time.
func runnerCommandReadings(prog string, rest []callWord) (next [][]callWord, truncated, ok bool) {
	switch prog {
	case "su", "runuser", "script":
		payload, shellArgs, direct, found, hasUser, blocked := runnerCommandPayload(prog, rest)
		if found {
			next = [][]callWord{shellCommandWords(payload, shellArgs...)}
			if len(direct) > 0 {
				next = append(next, direct)
			}
			return next, false, true
		}
		if len(direct) > 0 {
			return [][]callWord{direct}, false, true
		}
		if prog == "runuser" && hasUser && !blocked {
			candidates, more := stripOneWrapperCandidates(prog, rest)
			candidates = slices.DeleteFunc(candidates, func(c []callWord) bool { return len(c) == 0 })
			if len(candidates) > 0 {
				return candidates, more, true
			}
		}
	case "sg":
		if payload, found := sgCommandPayload(rest); found {
			return [][]callWord{shellCommandWords(payload)}, false, true
		}
	case "watch":
		candidates, more := wrappedCandidates(prog, rest)
		for _, candidate := range candidates {
			if len(candidate) == 0 {
				continue
			}
			if watchUsesExec(rest[:len(rest)-len(candidate)]) {
				next = append(next, candidate)
				continue
			}
			payload, _ := evalPayload(candidate)
			next = append(next, shellCommandWords(payload))
		}
		if len(next) > 0 {
			return next, more, true
		}
	}
	return nil, false, false
}

// shellCommandWords is the word slice for sh -c payload, the shape
// extractShellDashCParts reads. Args are the positional arguments the
// runner passes to the shell after the payload, kept alongside it so a
// target the payload reads as $1 is collected like a direct sh -c one.
func shellCommandWords(payload string, args ...callWord) []callWord {
	words := []callWord{
		{Value: "sh", Literal: true, runnerShell: true},
		{Value: "-c", Literal: true},
		{Value: payload, Literal: true},
	}
	return append(words, args...)
}

// runnerCommandPayload finds the effective -c or --command command line
// of a su, runuser or script invocation, with the positional arguments
// the shell receives after it. The option may follow the user name, and
// a repeated command option replaces the earlier one, so every word is
// scanned and the last command line wins, in separated, attached and
// long forms alike. A value-taking option consumes its value, so a
// shell or timing file named like the flag is not read as one. The
// positional words are the user name and then the shell arguments, in
// order wherever the options sit among them; script's positional word
// is its typescript file, not a shell argument. A -- ends the runner
// options: runuser then runs the rest directly and script reads it as
// the typescript, while su still passes the words after the user name
// to the shell, where a leading -c is the shell command, alone or in
// a flag bundle such as -lc. hasUser reports a runuser user option,
// which is what lets runuser run a command directly instead. direct
// is that direct reading when a command word follows the user option
// and a command option follows the command word: with non-permuting
// option parsing (POSIXLY_CORRECT) runuser stops at the command word
// and the later -c belongs to the command, while the default
// permuting parse takes it as the runner command, so both readings
// are returned and neither is assumed. blocked reports a command
// option whose effective payload is built at run time or missing, so
// the caller does not fall back to reading the invocation as a
// direct command beyond the direct reading above.
func runnerCommandPayload(prog string, args []callWord) (payload string, shellArgs, direct []callWord, found, hasUser, blocked bool) {
	spec := wrapperSpecs[prog]
	var positionals []callWord
	commandSeen := false
	firstDirect := -1
	i := 0
	setPayload := func(word *callWord) {
		commandSeen = true
		if firstDirect >= 0 && direct == nil {
			direct = args[firstDirect:]
		}
		if word != nil && word.Literal {
			payload, found, blocked = word.Value, true, false
			payload, i = joinQuotedPayloadFragments(payload, args, i)
		} else {
			payload, found, blocked = "", false, true
		}
	}
scan:
	for ; i < len(args); i++ {
		if !args[i].Literal {
			if prog == "runuser" && hasUser && firstDirect < 0 {
				firstDirect = i
			}
			positionals = append(positionals, args[i])
			continue
		}
		tok := args[i].Value
		switch {
		case tok == "--":
			if prog == "su" {
				positionals = append(positionals, args[i+1:]...)
			}
			break scan
		case tok == "-":
			// A login shell flag, not the user name.
		case strings.HasPrefix(tok, "--"):
			name, val, hasVal := strings.Cut(tok[2:], "=")
			switch {
			case name == "command" || name == "session-command":
				if hasVal {
					setPayload(&callWord{Value: val, Literal: true})
				} else if i+1 < len(args) {
					i++
					setPayload(&args[i])
				} else {
					setPayload(nil)
				}
			default:
				hasUser = hasUser || name == "user"
				if !hasVal && spec.longArg[name] {
					i++
				}
			}
		case strings.HasPrefix(tok, "-"):
			for j := 1; j < len(tok); j++ {
				ch := tok[j]
				if ch == 'c' {
					if j+1 < len(tok) {
						setPayload(&callWord{Value: tok[j+1:], Literal: true})
					} else if i+1 < len(args) {
						i++
						setPayload(&args[i])
					} else {
						setPayload(nil)
					}
					break
				}
				if strings.IndexByte(spec.shortArg, ch) >= 0 {
					hasUser = hasUser || ch == 'u'
					if j+1 == len(tok) {
						i++
					}
					break
				}
			}
		default:
			if prog == "runuser" && hasUser && firstDirect < 0 {
				firstDirect = i
			}
			positionals = append(positionals, args[i])
		}
	}
	if prog == "su" && !commandSeen && len(positionals) >= 2 &&
		positionals[1].Literal && shellFlagBundleHasC(positionals[1].Value) {
		// The -c reached the shell itself, past a --: su -- root -c
		// command, or in a bundle such as su -- root -lc command.
		// The words after the payload are its arguments.
		commandSeen = true
		if len(positionals) >= 3 && positionals[2].Literal {
			payload, found, blocked = positionals[2].Value, true, false
			var consumed int
			payload, consumed = joinQuotedPayloadFragments(payload, positionals, 2)
			shellArgs = positionals[consumed+1:]
		} else {
			payload, found, blocked = "", false, true
		}
		return payload, shellArgs, nil, found, hasUser, blocked
	}
	if !found {
		return "", nil, direct, false, hasUser, blocked
	}
	switch prog {
	case "runuser":
		if hasUser {
			shellArgs = positionals
		} else if len(positionals) > 0 {
			shellArgs = positionals[1:]
		}
	case "su":
		if len(positionals) > 0 {
			shellArgs = positionals[1:]
		}
	}
	return payload, shellArgs, direct, true, hasUser, false
}

// shellFlagBundleHasC reports whether a shell flag word carries -c,
// alone or in a short-option bundle such as -lc, the rule
// extractShellDashCParts applies to a shell the source wrote.
func shellFlagBundleHasC(tok string) bool {
	return strings.HasPrefix(tok, "-") && !strings.HasPrefix(tok, "--") &&
		strings.ContainsRune(tok[1:], 'c')
}

// joinQuotedPayloadFragments rejoins a quoted command line that the
// word splitter spread over several words, as a find -exec child
// arrives: the payload word at args[i] opens a quote that only a
// later word closes, and the words between are part of the payload,
// not runner options or positional arguments. It returns the joined
// payload and the index of its last fragment. A payload that does not
// start with a quote is already one word and is returned unchanged,
// so a command line with an unmatched quote inside it keeps the
// shell arguments that follow it. A word the shell parser already
// bounded is likewise one argument, however its decoded text reads,
// and so is a word env -S already split and decoded: only raw,
// whitespace-split words (a find -exec child) can be fragments of one
// quoted payload. For an attached command option args[i] is the
// option word itself, which carries the same parsed boundary.
func joinQuotedPayloadFragments(payload string, args []callWord, i int) (string, int) {
	if i >= 0 && i < len(args) && (args[i].word != nil || args[i].bounded) {
		return payload, i
	}
	trimmed := strings.TrimSpace(payload)
	if !strings.HasPrefix(trimmed, "'") && !strings.HasPrefix(trimmed, `"`) &&
		!strings.HasPrefix(trimmed, "$'") && !strings.HasPrefix(trimmed, `$"`) {
		return payload, i
	}
	// Track the quote state as fragments arrive and accumulate them
	// in a builder: rescanning and recopying the joined payload for
	// every fragment made a long unclosed payload quadratic. The
	// scan is escape-aware, so an escaped quote neither opens nor
	// closes one and the words after it stay runner options, which
	// keeps a repeated command option effective.
	var joined strings.Builder
	joined.WriteString(payload)
	var quotes quoteScanner
	quotes.scan(payload)
	for quotes.open != 0 && i+1 < len(args) {
		i++
		joined.WriteByte(' ')
		joined.WriteString(args[i].Value)
		quotes.scan(args[i].Value)
	}
	return joined.String(), i
}

// sgCommandPayload finds the command line of an sg invocation: sg [-] group
// [-c] command, which sg runs through sh -c with or without the flag. Words
// after the first command word are joined the way the shell receives them.
func sgCommandPayload(args []callWord) (string, bool) {
	i := 0
	if i < len(args) && args[i].Literal && args[i].Value == "-" {
		i++
	}
	if i >= len(args) {
		return "", false
	}
	i++ // group name, fixed or built at run time
	if i >= len(args) || !args[i].Literal {
		return "", false
	}
	if tok := args[i].Value; tok == "-c" {
		if i+1 < len(args) && args[i+1].Literal {
			payload, _ := joinQuotedPayloadFragments(args[i+1].Value, args, i+1)
			return payload, true
		}
		return "", false
	} else if strings.HasPrefix(tok, "-c") {
		payload, _ := joinQuotedPayloadFragments(tok[2:], args, i)
		return payload, true
	}
	payload, opaque := evalPayload(args[i:])
	if opaque && len(args[i:]) == 1 {
		return "", false
	}
	return payload, true
}

// renderReadingText renders one reading as a command line for the flag
// checks: the program and its arguments, each quoted when it holds
// anything a shell would split or expand, so a payload word with spaces
// stays one word and a flag spelled inside a value stays a value. A
// word built at run time keeps an expansion marker (see
// renderReadingWord), so a value only the shell knows, such as the
// method in a wrapped find or parallel child (curl -X "$METHOD"),
// still reads as unknown when the rendered child is classified,
// instead of as the literal text the quoting would make of it.
func renderReadingText(prog string, rest []callWord) string {
	parts := make([]string, 0, len(rest)+1)
	parts = append(parts, shellQuoteReadingWord(prog))
	for _, w := range rest {
		parts = append(parts, renderReadingWord(w, httpieClientProgs[strings.ToLower(wrapperProgramBase(prog))]))
	}
	return strings.Join(parts, " ")
}

// renderReadingWord renders one argument of a reading. A fixed word
// is quoted as written, so quoted text that merely spells an
// expansion ('$METHOD', 'P*') stays literal. A word with a live
// expansion, or one the parser left non-literal, renders as its
// fixed text (the whole decoded word, or the literal prefix of a
// parsed word, which keeps an attached option such as -d"$BODY" or
// --data="$BODY" visible to the flag checks) followed by an opaque
// expansion in the same word. The placeholder carries the unknown
// remainder without spelling the original expansion back into a
// command line the classifier reparses, and it keeps the word one
// argument, so a flag inside a value stays a value. The exception is
// an HTTPie word whose expansion reaches the program as several
// words (unquoted, or a quoted $@ or ${a[@]}): its placeholder
// stays unquoted, so the reparsed child keeps the split
// and the fixed query or header prefix does not exempt the extra
// items the split can add.
func renderReadingWord(w callWord, httpie bool) string {
	if w.Literal && !w.expands && !w.envExpands {
		return shellQuoteReadingWord(w.Value)
	}
	v := w.Value
	if !w.Literal {
		v = wordPrefix(w)
	}
	if httpie && (w.splits || (w.word != nil && syntaxWordSplits(w.word.Parts))) {
		return shellQuoteReadingWord(v) + `$__opaque`
	}
	return shellQuoteReadingWord(v) + `"$__opaque"`
}

func shellQuoteReadingWord(v string) string {
	if v == "" {
		return "''"
	}
	safe := true
	for i := 0; i < len(v); i++ {
		c := v[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			strings.IndexByte("_@%+=:,./-", c) >= 0 {
			continue
		}
		safe = false
		break
	}
	if safe {
		return v
	}
	return "'" + strings.ReplaceAll(v, "'", `'\''`) + "'"
}

// wrappedCandidates is stripOneWrapperCandidates for a wrapper that also reads
// options after an assignment: sudo A=1 -u root id.
func wrappedCandidates(prog string, args []callWord) (out [][]callWord, truncated bool) {
	out, truncated = stripOneWrapperCandidates(prog, args)
	for i := 0; wrapperSpecs[prog].skipAssigns && i < len(out); {
		if !isWrapperOption(prog, out[i][0]) {
			i++
			continue
		}
		next, more := stripOneWrapperCandidates(prog, out[i])
		out = slices.Replace(out, i, i+1, next...)
		truncated = truncated || more
		if len(out) > argvMaxWrapperCandidates {
			return out[:argvMaxWrapperCandidates], true
		}
	}
	return out, truncated
}

// isWrapperOption reports whether stripOneWrapperCandidates reads w as an option
// of prog. A bare "-" is one only for env.
func isWrapperOption(prog string, w callWord) bool {
	if w.Value == "-" {
		return w.Literal && wrapperSpecs[prog].allowBareMin
	}
	return w.Literal && strings.HasPrefix(w.Value, "-")
}

// envSplitStringWords returns the command line that env -S/--split-string
// builds: env itself, the options before the string (--argv0 may name a host),
// the words of the string, then the arguments after it. env
// reads its own options and assignments from the string too, so the result
// starts with env again. ok is false when args carry no fixed split string.
func envSplitStringWords(args []callWord) (words []callWord, ok bool) {
	spec := wrapperSpecs["env"]
	for i := 0; i < len(args) && args[i].Literal; i++ {
		before, tok := args[:i], args[i].Value
		if tok == "--" || !strings.HasPrefix(tok, "-") {
			return nil, false
		}
		text, attached, found := "", false, false
		if name, isLong := strings.CutPrefix(tok, "--"); isLong {
			name, text, attached = strings.Cut(name, "=")
			if name == "help" || name == "version" {
				return nil, false
			}
			found = name == "split-string"
			if !found && !attached && spec.longArg[name] {
				i++
			}
		} else if j := strings.IndexAny(tok, "S"+spec.shortArg); j > 0 {
			// The first option in a bundle that takes a value takes the rest
			// of the word, or the next word when nothing is left.
			text, attached = tok[j+1:], j+1 < len(tok)
			found = tok[j] == 'S'
			if !found && !attached {
				i++
			}
		}
		if !found {
			continue
		}
		if !attached {
			i++
			if i >= len(args) || !args[i].Literal {
				return nil, false
			}
			text = args[i].Value
		}
		env := []callWord{{Value: "env", Literal: true}}
		return slices.Concat(env, before, splitStringWords(text), args[i+1:]), true
	}
	return nil, false
}

// splitStringWords splits text by the rules of GNU env -S. They differ from the
// shell's: operators are plain text, \_ is a blank, \n and the like are
// characters of the word, \c drops the rest and a # that starts a word begins a
// comment. A word env expands ${NAME} in is not
// literal, except one with blanks: that is a payload such as sh -c's, which has
// to stay readable.
func splitStringWords(text string) []callWord {
	var words []callWord
	var sb strings.Builder
	inWord, expands := false, false
	flush := func() {
		if inWord {
			v := sb.String()
			literal := !expands || strings.ContainsAny(v, " \t\n")
			words = append(words, callWord{Value: v, Literal: literal, AssignLike: hasAssignPrefix(v), envExpands: expands, bounded: true})
		}
		sb.Reset()
		inWord, expands = false, false
	}
	var quote byte
	for i := 0; i < len(text); i++ {
		c := text[i]
		switch {
		case c == '\\' && i+1 < len(text):
			i++
			e := text[i]
			switch {
			case quote == '\'' && e != '\\' && e != '\'':
				sb.WriteByte('\\')
				sb.WriteByte(e)
			case quote == 0 && e == '_':
				flush()
				continue
			case quote == 0 && e == 'c':
				flush()
				return words
			case strings.IndexByte("_fnrtv", e) >= 0:
				sb.WriteByte(" \f\n\r\t\v"[strings.IndexByte("_fnrtv", e)])
			default:
				sb.WriteByte(e)
			}
			inWord = true
		case quote != 0 && c == quote:
			quote = 0
		case quote == 0 && (c == '\'' || c == '"'):
			quote = c
			inWord = true
		case quote == 0 && strings.IndexByte(" \t\n\v\f\r", c) >= 0:
			flush()
		case quote == 0 && c == '#' && !inWord:
			return words
		default:
			if quote != '\'' && strings.HasPrefix(text[i:], "${") {
				expands = true
			}
			sb.WriteByte(c)
			inWord = true
		}
	}
	flush()
	return words
}

// adbShellRemoteWords parses adb global flags and reports whether the command
// is an adb shell/exec-out invocation along with its remote command arguments.
func adbShellRemoteWords(args []callWord) (isShell bool, remote []callWord) {
	i := 0
	for i < len(args) {
		if !args[i].Literal {
			break
		}
		tok := args[i].Value
		if tok == "--" {
			i++
			break
		}
		switch tok {
		case "-s", "-t", "-H", "-P", "-L", "--one-device":
			i += 2
			continue
		case "-a", "-d", "-e", "-v", "--version":
			i++
			continue
		}
		if strings.HasPrefix(tok, "-") {
			// Attached value forms like -semulator-5554 or --one-device=foo.
			i++
			continue
		}
		break
	}
	if i >= len(args) || !args[i].Literal {
		return false, nil
	}
	sub := args[i].Value
	if sub != "shell" && sub != "exec-out" {
		return false, nil
	}
	j := i + 1
	for j < len(args) && args[j].Literal {
		tok := args[j].Value
		if tok == "--" {
			j++
			break
		}
		if tok == "-e" {
			j += 2
			continue
		}
		if tok == "-n" || tok == "-T" || tok == "-t" || tok == "-x" {
			j++
			continue
		}
		break
	}
	return true, args[min(j, len(args)):]
}

func isDirectAndroidCommand(prog string, args []callWord) bool {
	if len(args) == 0 || !args[0].Literal {
		return false
	}
	switch prog {
	case "am":
		return androidAMSubcmds[args[0].Value]
	case "content":
		return androidContentSubcmds[args[0].Value]
	default:
		return false
	}
}

func extractShellDashCPayload(prog string, args []callWord) (string, bool) {
	payload, _, ok := extractShellDashCParts(prog, args)
	return payload, ok
}

// extractShellDashCParts also returns the index of the payload
// argument in args, so the caller can tell the words supplied to the
// nested shell (the $0 name and positional arguments after the
// payload) from the payload text itself.
func extractShellDashCParts(prog string, args []callWord) (string, int, bool) {
	if !isShellWrapper(prog) {
		return "", -1, false
	}
	for i := 0; i < len(args); i++ {
		if !args[i].Literal {
			return "", -1, false
		}
		tok := args[i].Value
		if tok == "--" {
			return "", -1, false
		}
		if !strings.HasPrefix(tok, "-") {
			return "", -1, false
		}
		if tok == "-c" || tok == "--command" {
			if i+1 < len(args) && args[i+1].Literal {
				return args[i+1].Value, i + 1, true
			}
			return "", -1, false
		}
		if val, ok := strings.CutPrefix(tok, "--command="); ok {
			return val, i, true
		}
		if tok == "-o" || tok == "-O" {
			i++
			continue
		}
		// Combined short flags like -ec or -lc.
		if !strings.HasPrefix(tok, "--") && strings.ContainsRune(tok[1:], 'c') {
			if i+1 < len(args) && args[i+1].Literal {
				return args[i+1].Value, i + 1, true
			}
			return "", -1, false
		}
	}
	return "", -1, false
}

func extractEvalPayload(prog string, args []callWord) (string, bool) {
	if prog != "eval" || len(args) == 0 {
		return "", false
	}
	if args[0].Literal && args[0].Value == "--" {
		args = args[1:]
	}
	if len(args) == 0 {
		return "", false
	}
	parts := make([]string, 0, len(args))
	for _, w := range args {
		if w.Literal {
			parts = append(parts, w.Value)
		} else if w.word != nil {
			parts = append(parts, renderWordUnquotedShallow(w.word))
		}
	}
	payload := strings.TrimSpace(strings.Join(parts, " "))
	if payload == "" {
		return "", false
	}
	return payload, true
}

func unescapeBashDblQuoteLit(s string) string {
	if !strings.ContainsRune(s, '\\') {
		return s
	}
	var sb strings.Builder
	sb.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			switch s[i+1] {
			case '"', '\\', '$', '`':
				sb.WriteByte(s[i+1])
				i++
				continue
			}
		}
		sb.WriteByte(s[i])
	}
	return sb.String()
}

func renderWordUnquotedShallow(w *syntax.Word) string {
	if w == nil {
		return ""
	}
	printer := syntax.NewPrinter()
	var sb strings.Builder
	for _, part := range w.Parts {
		switch p := part.(type) {
		case *syntax.CmdSubst, *syntax.ProcSubst:
			continue
		case *syntax.DblQuoted:
			for _, qp := range p.Parts {
				switch q := qp.(type) {
				case *syntax.CmdSubst, *syntax.ProcSubst:
					continue
				case *syntax.Lit:
					sb.WriteString(unescapeBashDblQuoteLit(q.Value))
				default:
					_ = printer.Print(&sb, qp)
				}
			}
		case *syntax.SglQuoted:
			sb.WriteString(p.Value)
		default:
			_ = printer.Print(&sb, part)
		}
	}
	return sb.String()
}

func renderWordShallow(w *syntax.Word) string {
	return renderWordSubst(w, "")
}

// renderWordSubst renders a word with subst in place of each command or process
// substitution.
func renderWordSubst(w *syntax.Word, subst string) string {
	if w == nil {
		return ""
	}
	printer := syntax.NewPrinter()
	var sb strings.Builder
	for _, part := range w.Parts {
		switch p := part.(type) {
		case *syntax.CmdSubst, *syntax.ProcSubst:
			sb.WriteString(subst)
		case *syntax.DblQuoted:
			sb.WriteByte('"')
			for _, qp := range p.Parts {
				switch qp.(type) {
				case *syntax.CmdSubst, *syntax.ProcSubst:
					sb.WriteString(subst)
				default:
					_ = printer.Print(&sb, qp)
				}
			}
			sb.WriteByte('"')
		default:
			_ = printer.Print(&sb, part)
		}
	}
	return sb.String()
}

func renderStmtShallow(stmt *syntax.Stmt) string {
	return renderStmtSubst(stmt, "")
}

func renderStmtSubst(stmt *syntax.Stmt, subst string) string {
	if stmt == nil {
		return ""
	}
	var parts []string
	if call, ok := stmt.Cmd.(*syntax.CallExpr); ok {
		for _, a := range call.Assigns {
			if a.Name != nil && a.Value != nil {
				parts = append(parts, a.Name.Value+"="+renderWordSubst(a.Value, subst))
			}
		}
		for _, w := range call.Args {
			parts = append(parts, renderWordSubst(w, subst))
		}
	}
	for _, r := range stmt.Redirs {
		if w := redirInlineWord(r); w != nil {
			parts = append(parts, renderWordSubst(w, subst))
		}
	}
	return strings.Join(parts, " ")
}

func extractHostsFromText(text string, addHost func(string)) {
	if text == "" {
		return
	}
	var l targetList
	l.scan(text)
	for _, t := range l.targets {
		addHost(t.Host)
	}
	for _, raw := range scriptURLRe.FindAllString(text, 16) {
		if u, err := url.Parse(raw); err == nil && u.Hostname() != "" {
			addHost(u.Hostname())
		}
	}
}

func joinRemoteWords(words []callWord) string {
	parts := make([]string, 0, len(words))
	for _, w := range words {
		if w.Literal {
			parts = append(parts, w.Value)
		} else if w.word != nil {
			parts = append(parts, renderWordShallow(w.word))
		}
	}
	return strings.Join(parts, " ")
}

// adbShellHTTPAction inspects the remote command passed to `adb shell` /
// `adb exec-out`. Android device commands (am, content, pm, dumpsys, logcat,
// etc.) are not HTTP actions; only explicit HTTP/script clients invoked inside
// the device shell (e.g. `adb shell "curl -X POST ..."`) are classified.
// httpClient reports whether such a client runs at all, even when its
// host comes from a variable and no host is collected here. A local-only
// HTTPie request (--offline, xh --curl/--curl-long) sends nothing, so it contributes
// neither a host nor a mutation.
func adbShellHTTPAction(remoteWords []callWord, depth int, budget *runnerExpansionBudget) (hosts []string, mutating bool, httpClient bool) {
	if len(remoteWords) == 0 {
		return nil, false, false
	}
	remoteCmd := joinRemoteWords(remoteWords)
	if strings.TrimSpace(remoteCmd) == "" {
		return nil, false, false
	}
	if depth > 3 {
		// The nesting depth ran out with command text still
		// unclassified. That is not a read-only verdict, so it
		// fails closed as a possible mutation of the hosts named.
		var out []string
		extractHostsFromText(remoteCmd, func(h string) { out = append(out, h) })
		return out, true, true
	}
	f, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(remoteCmd), "")
	if err != nil {
		// Unparseable inner shell (e.g. unmatched quotes in a deeplink URI):
		// only treat as HTTP if the first token is an HTTP/script client.
		readings, incomplete := unwrapReadings(remoteWords)
		if incomplete || slices.ContainsFunc(readings, func(r wrappedCommand) bool { return adbRemoteHTTPClients[r.prog] }) {
			var out []string
			extractHostsFromText(remoteCmd, func(h string) { out = append(out, h) })
			return out, incomplete || textMatchesMutatingHTTP(remoteCmd), true
		}
		return nil, false, false
	}
	var outHosts []string
	syntax.Walk(f, func(n syntax.Node) bool {
		stmt, ok := n.(*syntax.Stmt)
		if !ok {
			return true
		}
		call, ok := stmt.Cmd.(*syntax.CallExpr)
		if !ok || len(call.Args) == 0 {
			return true
		}
		words := make([]callWord, len(call.Args))
		for i, a := range call.Args {
			words[i] = callWordOf(a)
			words[i].word = a
		}
		readings, incomplete := androidRemoteReadings(words)
		if incomplete {
			mutating, httpClient = true, true
			extractHostsFromText(renderStmtShallow(stmt), func(h string) { outHosts = append(outHosts, h) })
		}
		for _, r := range readings {
			prog, rest := r.prog, r.rest
			payload, ok := extractShellDashCPayload(prog, rest)
			if !ok {
				payload, ok = extractEvalPayload(prog, rest)
			}
			if ok {
				// A runner-supplied shell is part of the same
				// statement, so it spends no nesting depth and
				// charges the shared runner budget instead, as
				// in readingMutatesHTTP. Past that budget the
				// payload stays unclassified and fails closed.
				payloadDepth := depth + 1
				done := func() {}
				if r.runnerShell {
					payloadDepth = depth
					var entered bool
					done, entered = budget.enter()
					if !entered {
						mutating, httpClient = true, true
						extractHostsFromText(payload, func(h string) { outHosts = append(outHosts, h) })
						continue
					}
				}
				subHosts, subMut, subClient := adbShellHTTPAction([]callWord{{Value: payload, Literal: true}}, payloadDepth, budget)
				done()
				outHosts = append(outHosts, subHosts...)
				if subMut {
					mutating = true
				}
				if subClient {
					httpClient = true
				}
				continue
			}
			if adbRemoteHTTPClients[prog] {
				if httpieClientProgs[strings.ToLower(prog)] && httpieLocalOnly(strings.ToLower(prog), rest) {
					continue
				}
				httpClient = true
				rendered := renderStmtShallow(stmt)
				if keptWords, _, stdinDataOnly, filtered := filterHTTPClientHostWords(prog, rest); filtered && len(readings) == 1 && !incomplete {
					parts := make([]string, 0, len(call.Assigns)+len(r.wrappers)+len(keptWords)+1)
					for _, a := range call.Assigns {
						if s := renderAssignSegment(a); s != "" {
							parts = append(parts, s)
						}
					}
					for _, w := range r.wrappers {
						if s := renderCallWordHostText(w); s != "" {
							parts = append(parts, s)
						}
					}
					if prog != "" {
						parts = append(parts, prog)
					}
					for _, w := range keptWords {
						if s := renderCallWordHostText(w); s != "" {
							parts = append(parts, s)
						}
					}
					if !stdinDataOnly && stmt != nil {
						for _, redir := range stmt.Redirs {
							if w := redirInlineWord(redir); w != nil {
								if s := renderWordShallow(w); s != "" {
									parts = append(parts, s)
								}
							}
						}
					}
					extractHostsFromText(strings.Join(parts, " "), func(h string) { outHosts = append(outHosts, h) })
				} else {
					extractHostsFromText(rendered, func(h string) { outHosts = append(outHosts, h) })
				}
				flagText := rendered
				if r.text != "" {
					flagText = r.text
				}
				if commandMatchesMutatingHTTPTexts(prog, rest, rendered, flagText, rendered, stmt, depth, budget) {
					mutating = true
				}
			}
		}
		return true
	})
	return outHosts, mutating, httpClient
}

// androidRemoteReadings is unwrapReadings for a command inside `adb shell`: it
// also steps past su and run-as to find the executed binary.
func androidRemoteReadings(words []callWord) (out []wrappedCommand, incomplete bool) {
	readings, incomplete := unwrapReadings(words)
	for _, r := range readings {
		rest := r.rest
		i := 0
		switch r.prog {
		case "su":
			for i < len(rest) && rest[i].Literal {
				tok := rest[i].Value
				if tok == "-c" && i+1 < len(rest) && rest[i+1].Literal {
					break
				}
				if tok != "0" && tok != "root" && !strings.HasPrefix(tok, "-") {
					break
				}
				i++
			}
			if i+1 < len(rest) && rest[i].Literal && rest[i].Value == "-c" {
				out = append(out, wrappedCommand{prog: "sh", rest: []callWord{{Value: "-c", Literal: true}, rest[i+1]}})
				continue
			}
		case "run-as":
			// run-as <package> [--user <id>] <cmd...>
			if i < len(rest) {
				i++ // skip package name
			}
			for i < len(rest) && rest[i].Literal && strings.HasPrefix(rest[i].Value, "-") {
				if rest[i].Value == "--user" {
					i += 2
					continue
				}
				i++
			}
		default:
			out = append(out, r)
			continue
		}
		inner, more := androidRemoteReadings(rest[min(i, len(rest)):])
		out = append(out, inner...)
		incomplete = incomplete || more
	}
	if len(out) > argvMaxWrapperCandidates {
		return out[:argvMaxWrapperCandidates], true
	}
	return out, incomplete
}

// classifyShellCommand analyzes a shell command AST so Android adb/am/content
// invocations are not misclassified as HTTP mutations, while compound commands
// and nested HTTP invocations remain strictly classified. Statements that
// send no HTTP request (adb deeplinks, sqlmap direct database connections,
// local-only HTTPie requests) are skipped for host collection, so they
// record no baseline; hosts from real HTTP statements in the same compound
// command are preserved. incomplete reports that a runner payload
// nested past the expansion bound stayed unclassified, so the
// result is not a confirmed read even when mutating is false.
// skippedOnlyVars and otherUseVars report how the command reads
// variables, for a caller whose assignment feeds a nested sh -c or
// eval payload.
func classifyShellCommand(cmd string, depth int) (hosts []string, mutating bool, skippedNonHTTP bool, ok bool, incomplete bool, skippedOnlyVars, otherUseVars map[string]bool) {
	hosts, mutating, skippedNonHTTP, ok, incomplete, skippedOnlyVars, otherUseVars, _ = classifyShellCommandWithBudget(cmd, depth, newRunnerExpansionBudget())
	return
}

func classifyShellCommandWithBudget(cmd string, depth int, budget *runnerExpansionBudget) (hosts []string, mutating bool, skippedNonHTTP bool, ok bool, incomplete bool, skippedOnlyVars, otherUseVars map[string]bool, hasLiveHTTP bool) {
	if depth > 3 || strings.TrimSpace(cmd) == "" {
		return nil, false, false, false, false, nil, nil, false
	}
	f, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(cmd), "")
	if err != nil {
		return nil, false, false, false, false, nil, nil, false
	}

	var extraHosts []string
	// segments holds the rendered text of each statement that was not
	// skipped, split per assignment where a statement only assigns.
	// uses records every variable read, so an assignment whose value
	// feeds only a skipped invocation (DB=...; sqlmap -d "$DB") is not
	// scanned for HTTP hosts either: the assignment sends no HTTP
	// request, and its database URI is not baseline evidence.
	var segments []hostTextSegment
	var uses []shellVarUse
	pos := 0
	// conditionalRanges holds the source spans that may not run, or
	// run in a subshell whose assignments do not persist: branches,
	// loops, function bodies, pipelines and && / || chains, command
	// and process substitutions, subshells, and background jobs. An
	// assignment outside every span runs unconditionally, so a later
	// read cannot reach a parent shell value of the same name. The
	// check is conservative: an assignment inside a span is treated
	// as conditional even when it always runs there.
	type sourceRange struct {
		lo, hi    int
		forClause bool
	}
	var conditionalRanges []sourceRange
	syntax.Walk(f, func(n syntax.Node) bool {
		switch node := n.(type) {
		case *syntax.ForClause:
			conditionalRanges = append(conditionalRanges,
				sourceRange{int(n.Pos().Offset()), int(n.End().Offset()), true})
		case *syntax.IfClause, *syntax.WhileClause,
			*syntax.CaseClause, *syntax.FuncDecl, *syntax.Subshell,
			*syntax.CmdSubst, *syntax.ProcSubst, *syntax.BinaryCmd:
			conditionalRanges = append(conditionalRanges,
				sourceRange{lo: int(n.Pos().Offset()), hi: int(n.End().Offset())})
		case *syntax.Stmt:
			if node.Background || node.Coprocess {
				conditionalRanges = append(conditionalRanges,
					sourceRange{lo: int(n.Pos().Offset()), hi: int(n.End().Offset())})
			}
		}
		return true
	})
	// addSegment records a non-assignment segment, or a temporary
	// value supplied to one statement when assignVar is set (a
	// prefix assignment, an env wrapper assignment, or a nested
	// shell positional argument).
	addSegment := func(text, assignVar string) int {
		segments = append(segments, hostTextSegment{
			text: text, assignVar: assignVar, pos: pos,
			temporary: assignVar != "",
		})
		return len(segments) - 1
	}
	// loopOverwrites reports whether a loop item assignment at
	// offset definitely replaces the previous value: the item list
	// guarantees at least one iteration, and the loop itself is not
	// inside any conditional span other than its own for clause, so
	// it runs and the last item persists after it.
	loopOverwrites := func(offset int, items []*syntax.Word) bool {
		guaranteed := false
		for _, item := range items {
			if wordGuaranteesField(item) {
				guaranteed = true
				break
			}
		}
		if !guaranteed {
			return false
		}
		own := -1
		for i, r := range conditionalRanges {
			if r.forClause && offset >= r.lo && offset < r.hi &&
				(own < 0 || r.hi-r.lo < conditionalRanges[own].hi-conditionalRanges[own].lo) {
				own = i
			}
		}
		for i, r := range conditionalRanges {
			if i != own && offset >= r.lo && offset < r.hi {
				return false
			}
		}
		return true
	}
	// addAssignSegment records an assignment segment; offset is the
	// assignment source offset, used to tell unconditional plain
	// assignments from conditional ones. loopCertain marks a loop
	// item assignment that definitely overwrites, per
	// loopOverwrites.
	addAssignSegment := func(text, assignVar string, offset int, plain, loopCertain bool) int {
		unconditional := plain && offset >= 0
		if unconditional {
			for _, r := range conditionalRanges {
				if offset >= r.lo && offset < r.hi {
					unconditional = false
					break
				}
			}
		}
		segments = append(segments, hostTextSegment{
			text: text, assignVar: assignVar, pos: pos,
			plainAssign: plain, unconditional: unconditional,
			overwrites: unconditional || (plain && loopCertain),
		})
		return len(segments) - 1
	}
	addUses := func(refs []string, skipped bool, segment int) {
		for _, ref := range refs {
			uses = append(uses, shellVarUse{name: ref, pos: pos, skipped: skipped, segment: segment})
		}
	}
	// addPrefixAssignSegments splits the prefix assignments of a
	// nested shell statement into one segment each, so a value read
	// only by a skipped preview inside the payload is filtered like
	// any other assignment. It returns the segment index per prefix
	// assignment, for tying the value reads to their segment.
	addPrefixAssignSegments := func(call *syntax.CallExpr) []int {
		idxs := make([]int, len(call.Assigns))
		for i, a := range call.Assigns {
			if a.Name == nil {
				idxs[i] = -1
				continue
			}
			idxs[i] = addSegment(renderAssignSegment(a), a.Name.Value)
		}
		return idxs
	}
	// addWrapperWords handles the words unwrapWrapperWords stripped
	// before the nested shell or eval program (env assignments,
	// timeout durations, sudo options). It returns the assignment
	// names among them, whose values the payload reads as local
	// values. When segment is set, each word also becomes a host
	// segment, assignments under their variable name, so a value
	// supplied through a wrapper is filtered by payload reads the
	// same way as a prefix assignment.
	addWrapperWords := func(wrappers []callWord, segment bool) map[string]bool {
		localNames := map[string]bool{}
		for _, w := range wrappers {
			text := w.Value
			if !w.Literal && w.word != nil {
				text = renderWordShallow(w.word)
			}
			if w.AssignLike {
				if m := shellAssignNameRe.FindStringSubmatch(text); m != nil {
					localNames[m[1]] = true
					if segment {
						idx := addSegment(text, m[1])
						addUses(envParamRefs(w), false, idx)
						if w.word != nil {
							addUses(collectParamRefs(w.word), false, idx)
						}
					}
					continue
				}
			}
			if segment {
				addSegment(text, "")
				addUses(envParamRefs(w), false, -1)
				if w.word != nil {
					addUses(collectParamRefs(w.word), false, -1)
				}
			}
		}
		return localNames
	}
	// addPayloadUses records how a nested sh -c or eval payload reads
	// variables, plus the prefix assignment and heredoc reads of the
	// outer statement itself. positionalCount is the number of
	// positional arguments supplied to a nested shell, or -1 for
	// eval, whose positional parameters are the current shell ones.
	// Reads of supplied positional parameters and prefix assignment
	// values are local to the statement, not reads of parent
	// variables. assignSegIdx, when set, ties each prefix assignment
	// value read to its segment.
	addPayloadUses := func(call *syntax.CallExpr, stmt *syntax.Stmt, subSkippedOnly, subOther map[string]bool, positionalCount int, assignSegIdx []int, localNames map[string]bool) {
		prefixNames := map[string]bool{}
		for _, a := range call.Assigns {
			if a.Name != nil {
				prefixNames[a.Name.Value] = true
			}
		}
		record := func(name string, skipped bool) {
			if positionalCount >= 0 && (name == "@" || name == "*") {
				// $@ and $* read every supplied positional
				// argument.
				for i := 1; i <= positionalCount; i++ {
					uses = append(uses, shellVarUse{
						name: strconv.Itoa(i), pos: pos,
						skipped: skipped, segment: -1, local: true,
					})
				}
				return
			}
			local := prefixNames[name] || localNames[name] ||
				(positionalCount >= 0 && isPositionalName(name))
			uses = append(uses, shellVarUse{
				name: name, pos: pos, skipped: skipped,
				segment: -1, local: local,
			})
		}
		for name := range subOther {
			record(name, false)
		}
		for name := range subSkippedOnly {
			record(name, true)
		}
		if assignSegIdx != nil {
			for i, a := range call.Assigns {
				addUses(collectParamRefs(assignValueWords(a)...), false, assignSegIdx[i])
				if a.Append && a.Name != nil {
					// URL+=value also reads the previous value.
					addUses([]string{a.Name.Value}, false, assignSegIdx[i])
				}
			}
		} else {
			var words []*syntax.Word
			for _, a := range call.Assigns {
				words = append(words, assignValueWords(a)...)
			}
			addUses(collectParamRefs(words...), false, -1)
		}
		if stmt != nil {
			for _, r := range stmt.Redirs {
				if w := redirInlineWord(r); w != nil {
					addUses(collectParamRefs(w), false, -1)
				}
			}
		}
	}
	// addAssignmentSegments splits an assignment-only statement or an
	// assignment builtin into one segment per assignment, recording the
	// variables each value reads. Append and bare-name forms also read
	// the previous value.
	addAssignList := func(assigns []*syntax.Assign) {
		for _, a := range assigns {
			if a.Name == nil {
				// A naked declare argument: an option or a value
				// built at run time, not an assignment segment.
				addSegment(renderWordShallow(a.Value), "")
				addUses(collectParamRefs(assignValueWords(a)...), false, -1)
				continue
			}
			idx := addAssignSegment(renderAssignSegment(a), a.Name.Value,
				int(a.Pos().Offset()), !a.Append && !a.Naked, false)
			addUses(collectParamRefs(assignValueWords(a)...), false, idx)
			if a.Append || a.Naked {
				addUses([]string{a.Name.Value}, false, idx)
			}
		}
	}
	addAssignmentSegments := func(call *syntax.CallExpr, words []callWord, stmt *syntax.Stmt) {
		if len(call.Args) == 0 {
			addAssignList(call.Assigns)
		} else {
			addAssignList(call.Assigns)
			for i, w := range words[1:] {
				text := w.Value
				if !w.Literal && w.word != nil {
					text = renderWordShallow(w.word)
				}
				m := shellAssignNameRe.FindStringSubmatch(text)
				if m == nil {
					addSegment(text, "")
					continue
				}
				idx := addAssignSegment(text, m[1],
					int(call.Args[i+1].Pos().Offset()), m[2] == "=", false)
				if call.Args[i+1] != nil {
					addUses(collectParamRefs(call.Args[i+1]), false, idx)
				}
				if m[2] != "=" {
					// DB+=value and bare DB read the previous value.
					addUses([]string{m[1]}, false, idx)
				}
			}
		}
		if stmt != nil {
			for _, r := range stmt.Redirs {
				if w := redirInlineWord(r); w != nil {
					addSegment(renderWordShallow(w), "")
				}
			}
		}
	}
	addHeredocSegments := func(stmt *syntax.Stmt) {
		for _, r := range stmt.Redirs {
			if w := redirInlineWord(r); w != nil {
				addSegment(renderWordShallow(w), "")
			}
		}
	}

	prints := terminalPrints(f)
	syntax.Walk(f, func(n syntax.Node) bool {
		if wi, ok := n.(*syntax.WordIter); ok {
			// Loop items assign the loop variable, so they filter
			// like any other assignment: items feeding only a
			// skipped invocation are not HTTP evidence, and a
			// later loop reusing the name is judged on its own
			// uses.
			pos++
			if wi.Name != nil {
				for _, item := range wi.Items {
					offset := int(item.Pos().Offset())
					idx := addAssignSegment(renderWordShallow(item), wi.Name.Value,
						offset, true, loopOverwrites(offset, wi.Items))
					addUses(collectParamRefs(item), false, idx)
				}
			}
			return true
		}
		stmt, ok := n.(*syntax.Stmt)
		if !ok {
			return true
		}
		if decl, ok := stmt.Cmd.(*syntax.DeclClause); ok {
			// export, readonly, declare, local, and typeset parse
			// as a declare clause, one assignment per argument.
			pos++
			addAssignList(decl.Assigns)
			addAssignList(decl.Args)
			addHeredocSegments(stmt)
			return true
		}
		call, ok := stmt.Cmd.(*syntax.CallExpr)
		if !ok {
			return true
		}
		pos++
		if len(call.Args) == 0 {
			// Assignment-only statement (e.g. OUT=$(adb ...) or URL=https://...).
			addAssignmentSegments(call, nil, stmt)
			return true
		}
		words := make([]callWord, len(call.Args))
		for i, a := range call.Args {
			words[i] = callWordOf(a)
			words[i].word = a
		}
		readings, readingsIncomplete := unwrapReadings(words)
		prog, rest, wrappers := readings[0].prog, readings[0].rest, readings[0].wrappers
		refs := slices.Concat(callParamRefs(call, stmt), envParamRefs(wrappers...), envParamRefs(rest...))
		// The first reading is classified below. When another one mutates, or
		// some were left out, the statement counts as a mutation of every host
		// it names. Every reading is classified, not just until the
		// first mutation: a secondary launcher reading can decode a
		// destination the statement text never names, and its hosts
		// have to reach the baseline check too.
		secondaryMutating := readingsIncomplete
		stmtShallow := renderStmtShallow(stmt)
		for _, r := range readings[1:] {
			hosts, mut := readingHTTPAction(r, stmtShallow, stmt, depth, budget)
			// Hosts are kept whether or not the reading mutates: a
			// read-only secondary reading decodes a destination the
			// statement text never names, and dropping it would
			// leave the completed read with no baseline to record.
			extraHosts = append(extraHosts, hosts...)
			if mut {
				secondaryMutating = true
			}
		}
		if secondaryMutating {
			mutating = true
			hasLiveHTTP = true
			addSegment(stmtShallow, "")
			addUses(refs, false, -1)
		}

		if prog == "adb" {
			skippedNonHTTP = true
			httpClient := false
			if isShell, remote := adbShellRemoteWords(rest); isShell {
				subHosts, subMut, subClient := adbShellHTTPAction(remote, depth+1, budget)
				extraHosts = append(extraHosts, subHosts...)
				if subMut {
					mutating = true
				}
				httpClient = subClient
				if subClient {
					hasLiveHTTP = true
				}
			}
			// A deeplink variable feeds no HTTP request; a variable
			// handed to a real HTTP client inside adb shell does.
			addUses(refs, !httpClient, -1)
			return true
		}

		if isDirectAndroidCommand(prog, rest) {
			skippedNonHTTP = true
			addUses(refs, true, -1)
			return true
		}

		if payload, payloadIdx, hasPayload := extractShellDashCParts(prog, rest); hasPayload {
			// A runner reading supplies this sh for its command
			// text, so the payload is part of this statement and
			// spends no nesting depth. A shell the source wrote
			// spends one level, as before.
			payloadDepth := depth + 1
			done := func() {}
			expand := true
			if readings[0].runnerShell {
				payloadDepth = depth
				done, expand = budget.enter()
				if !expand {
					// The runner nesting bound is reached,
					// so this payload stays unclassified.
					// Carry that as incomplete, separate
					// from a confirmed read: the text
					// check below may still prove a
					// mutation, but a miss, an HTTPie
					// body item for one, must not
					// authorize the payload as a read or
					// let its hosts record a baseline,
					// offline preview hosts included.
					incomplete = true
				}
			}
			var subHosts []string
			var subMut, subSkipped, subOK, subIncomplete, subLiveHTTP bool
			var subSkippedOnly, subOther map[string]bool
			if expand {
				subHosts, subMut, subSkipped, subOK, subIncomplete, subSkippedOnly, subOther, subLiveHTTP = classifyShellCommandWithBudget(payload, payloadDepth, budget)
				done()
				incomplete = incomplete || subIncomplete || (!subOK && strings.TrimSpace(payload) != "")
			}
			if !subOK && textMatchesMutatingHTTP(shellPayloadWithArgs(payload, rest[payloadIdx+1:])) {
				mutating = true
				hasLiveHTTP = true
			}
			if subOK {
				if subMut {
					mutating = true
				}
				if subLiveHTTP {
					hasLiveHTTP = true
				}
				extraHosts = append(extraHosts, subHosts...)
				if readings[0].runnerShell && !subSkipped {
					// A runner reading supplies this payload
					// as decoded text the statement may not
					// spell out (send-keys hexadecimal
					// bytes, an expanded run-shell
					// positional), so its destinations are
					// collected from the payload itself.
					// When the payload skips an invocation,
					// the filtered child list above is the
					// verdict and the raw text would put
					// the preview host back.
					extractHostsFromText(payload, func(h string) {
						extraHosts = append(extraHosts, h)
					})
				}
				// The words after the payload are the $0 name
				// and the positional arguments supplied to
				// the nested shell.
				positionalCount := len(rest) - payloadIdx - 2
				if positionalCount < 0 {
					positionalCount = 0
				}
				var assignSegIdx []int
				if subSkipped {
					skippedNonHTTP = true
					extraHosts = append(extraHosts, subHosts...)
					// Trusting only the filtered child host
					// list would erase a real destination
					// supplied to this shell as a literal
					// positional argument or prefix
					// assignment: the child reads it as
					// $1 or $URL, so it never appears in
					// the child list. Segment every word
					// supplied to the shell instead, one
					// per positional parameter and prefix
					// assignment, so each is filtered by
					// how the payload reads it: a value
					// read only by the skipped preview
					// drops, a value feeding a real
					// request keeps its host.
					assignSegIdx = addPrefixAssignSegments(call)
					for j, w := range rest {
						if j == payloadIdx {
							continue
						}
						text := w.Value
						if !w.Literal && w.word != nil {
							text = renderWordShallow(w.word)
						}
						if j > payloadIdx {
							idx := addSegment(text, strconv.Itoa(j-payloadIdx-1))
							addUses(envParamRefs(w), false, idx)
							if w.word != nil {
								addUses(collectParamRefs(w.word), false, idx)
							}
						} else {
							addSegment(text, "")
							addUses(envParamRefs(w), false, -1)
							if w.word != nil {
								addUses(collectParamRefs(w.word), false, -1)
							}
						}
					}
					addHeredocSegments(stmt)
				} else if shallow := renderStmtShallow(stmt); shallow != "" {
					addSegment(shallow, "")
				}
				localNames := addWrapperWords(wrappers, subSkipped)
				addPayloadUses(call, stmt, subSkippedOnly, subOther, positionalCount, assignSegIdx, localNames)
				return true
			}
		}

		if payload, hasPayload := extractEvalPayload(prog, rest); hasPayload {
			subHosts, subMut, subSkipped, subOK, subIncomplete, subSkippedOnly, subOther, subLiveHTTP := classifyShellCommandWithBudget(payload, depth+1, budget)
			incomplete = incomplete || subIncomplete || (!subOK && strings.TrimSpace(payload) != "")
			if subOK {
				if subMut {
					mutating = true
				}
				if subLiveHTTP {
					hasLiveHTTP = true
				}
				extraHosts = append(extraHosts, subHosts...)
				var assignSegIdx []int
				if subSkipped {
					skippedNonHTTP = true
					extraHosts = append(extraHosts, subHosts...)
					// As with a nested shell, a prefix
					// assignment feeding a real request
					// in the payload keeps its host, and
					// one read only by the skipped
					// preview drops.
					assignSegIdx = addPrefixAssignSegments(call)
					addHeredocSegments(stmt)
					// When the outer shell expanded variables into the eval
					// string before the child parsed it (e.g. eval "curl -d \"\$U\" '$U'"),
					// the inner parser sees literal '$U' and cannot tell an
					// outer expansion from its own skipped-only reads; always
					// keep outer arg refs live when the eval payload ran a
					// live HTTP client.
					if subLiveHTTP {
						for _, ref := range collectParamRefs(call.Args...) {
							addUses([]string{ref}, false, -1)
						}
					}
				} else if shallow := renderStmtShallow(stmt); shallow != "" {
					addSegment(shallow, "")
				}
				localNames := addWrapperWords(wrappers, subSkipped)
				addPayloadUses(call, stmt, subSkippedOnly, subOther, -1, assignSegIdx, localNames)
				return true
			}
			if textMatchesMutatingHTTP(payload) {
				mutating = true
				hasLiveHTTP = true
			}
		}

		shallow := renderStmtShallow(stmt)
		// Flag checks read the selected reading when a wrapper or
		// launcher supplied it: their option values in the
		// statement text are not the child's flags. The statement
		// text stays the host segment below, and the override and
		// raw-request checks still read it whole.
		mutationText := shallow
		if readings[0].text != "" {
			mutationText = readings[0].text
		}
		execExcluded := false
		if base := strings.ToLower(wrapperProgramBase(prog)); base == "find" || base == "parallel" {
			// The exec child may be a launcher whose decoded
			// destination the statement text never names
			// (send-keys hexadecimal bytes); collect it from
			// the child classification, on the same rendered
			// text commandMatchesMutatingHTTP reads. A
			// read-only child keeps its host too, so the
			// completed read can record its baseline. A child
			// invocation the classification deliberately
			// excluded, an offline preview through another
			// exec wrapper, makes the filtered list the
			// verdict: the statement segment below would put
			// its destination back.
			hosts, _, excluded := execWrapperHTTPAction(renderStmtSubst(stmt, substPlaceholder), budget)
			extraHosts = append(extraHosts, hosts...)
			if excluded {
				execExcluded = true
				skippedNonHTTP = true
			}
		}
		// A direct database connection sends no HTTP request, so like an adb
		// deeplink it is skipped for host collection: it needs no mutation
		// lease, and completing it does not record an HTTP GET baseline for
		// the database host. A mutating flag on the same invocation still
		// counts, so the skip only applies when nothing mutates. The
		// connection string may come from a variable assigned in the same
		// Bash call; that assignment is filtered by its uses below.
		if (strings.EqualFold(prog, "sqlmap") || strings.EqualFold(prog, "sqlmap.py")) &&
			sqlmapDirectMode(rest) &&
			!commandMatchesMutatingHTTPTexts(prog, rest, mutationText, mutationText, shallow, stmt, depth, budget) {
			skippedNonHTTP = true
			addUses(refs, true, -1)
			return true
		}
		// A local-only HTTPie request (--offline, xh --curl or
		// --curl-long) builds the
		// request without sending it, so it is skipped the same way:
		// completing it is not evidence of an HTTP read and records no
		// baseline. An explicit mutating method keeps its result and
		// is not skipped.
		if httpieClientProgs[strings.ToLower(prog)] && httpieLocalOnly(strings.ToLower(prog), rest) {
			skippedNonHTTP = true
			addUses(refs, true, -1)
			return true
		}
		if isAssignmentBuiltin(words) {
			addAssignmentSegments(call, words, stmt)
		} else if execExcluded {
			addUses(refs, true, -1)
		} else if !secondaryMutating && !readingsIncomplete && len(readings) == 1 {
			if keptWords, strippedWords, stdinDataOnly, filtered := filterHTTPClientHostWords(prog, rest); filtered {
				skippedNonHTTP = true
				hasLiveHTTP = true
				for _, a := range call.Assigns {
					addSegment(renderAssignSegment(a), "")
					addUses(collectParamRefs(assignValueWords(a)...), false, -1)
				}
				for _, w := range wrappers {
					if text := renderCallWordHostText(w); text != "" {
						addSegment(text, "")
					}
					addUses(envParamRefs(w), false, -1)
					if w.word != nil {
						addUses(collectParamRefs(w.word), false, -1)
					}
				}
				keptParts := make([]string, 0, len(keptWords)+1)
				if prog != "" {
					keptParts = append(keptParts, prog)
				}
				for _, w := range keptWords {
					if text := renderCallWordHostText(w); text != "" {
						keptParts = append(keptParts, text)
					}
					addUses(envParamRefs(w), false, -1)
					if w.word != nil {
						addUses(collectParamRefs(w.word), false, -1)
					}
				}
				if len(keptParts) > 0 {
					addSegment(strings.Join(keptParts, " "), "")
				}
				for _, w := range strippedWords {
					addUses(envParamRefs(w), true, -1)
					if w.word != nil {
						addUses(collectParamRefs(w.word), true, -1)
					}
				}
				if stmt != nil {
					for _, r := range stmt.Redirs {
						w := redirInlineWord(r)
						if w == nil {
							continue
						}
						if stdinDataOnly {
							addUses(collectParamRefs(w), true, -1)
						} else {
							addSegment(renderWordShallow(w), "")
							addUses(collectParamRefs(w), false, -1)
						}
					}
				}
			} else {
				if p := strings.ToLower(strings.TrimSpace(prog)); httpClientProgs[p] || isScriptInterpreter(p) {
					hasLiveHTTP = true
				}
				addSegment(shallow, "")
				// A value that is only shown reaches no host.
				addUses(refs, prints[stmt], -1)
			}
		} else {
			if p := strings.ToLower(strings.TrimSpace(prog)); httpClientProgs[p] || isScriptInterpreter(p) {
				hasLiveHTTP = true
			}
			addSegment(shallow, "")
			addUses(refs, false, -1)
		}
		if commandMatchesMutatingHTTPTexts(prog, rest, mutationText, mutationText, shallow, stmt, depth, budget) {
			mutating = true
			hasLiveHTTP = true
		}
		return true
	})

	dropped := droppedHostSegments(segments, uses)
	skippedOnlyVars, otherUseVars = shellUseSummary(segments, uses, dropped)
	seen := map[string]bool{}
	addHost := func(h string) {
		h = canonicalHost(h)
		if h == "" || seen[h] {
			return
		}
		seen[h] = true
		hosts = append(hosts, h)
	}
	for _, h := range extraHosts {
		addHost(h)
	}
	if !skippedNonHTTP {
		// Only the destinations a nested or runner reading decoded
		// travel back: the caller scans the statement text itself
		// for the rest.
		return hosts, mutating, false, true, incomplete, skippedOnlyVars, otherUseVars, hasLiveHTTP
	}

	// Collect hosts only from non-skipped parts of the AST and any inner
	// HTTP invocations inside adb shell / sh -c. Assignment segments
	// whose value feeds only a skipped invocation are dropped one by
	// one, so an HTTP assignment sharing the statement, the variable
	// name, or the loop variable keeps its host.
	for i, seg := range segments {
		if dropped[i] {
			continue
		}
		extractHostsFromText(seg.text, addHost)
	}
	return hosts, mutating, true, true, incomplete, skippedOnlyVars, otherUseVars, hasLiveHTTP
}

// curlExtraBoolLongFlags covers common no-argument curl long options not listed
// in target_command.go's curlOptions.longFlags, so stateful-guard payload host
// filtering does not fall back to raw scanning when they appear alongside -d/-H.
var curlExtraBoolLongFlags = nameSet(
	"next location-trusted post301 post302 post303 anyauth basic digest ntlm " +
		"negotiate proxytunnel http0.9 ignore-content-length suppress-connect-headers " +
		"disallow-username-in-url no-npn tcp-fastopen no-clobber",
)

func stripExpandPrefix(name string) string {
	for {
		next, ok := strings.CutPrefix(name, "expand-")
		if !ok {
			return name
		}
		name = next
	}
}

func renderCallWordHostText(w callWord) string {
	if !w.Literal && w.word != nil {
		return renderWordShallow(w.word)
	}
	return w.Value
}

// wordIsSingleShellArg reports whether w is guaranteed to produce exactly one
// runtime argv element (no IFS word splitting, no unquoted glob/brace
// expansion, and no multi-word array/positional expansion like "$@" or
// "${arr[@]}"). Used by filterHTTPClientHostWords so any word that could shift
// argument boundaries at runtime fails closed to the full host scan.
func wordIsSingleShellArg(w callWord) bool {
	if w.word == nil {
		return w.Literal && !w.envExpands
	}
	for _, part := range w.word.Parts {
		switch p := part.(type) {
		case *syntax.Lit:
			if strings.ContainsAny(p.Value, "*?[{") {
				return false
			}
		case *syntax.SglQuoted:
			// Single quotes prevent splitting, globbing, and expansion.
		case *syntax.DblQuoted:
			multi := false
			syntax.Walk(p, func(n syntax.Node) bool {
				if multi {
					return false
				}
				// Command substitutions run in their own subshell and produce one
				// quoted argument string in the outer word, so do not descend into
				// their internal parameter expansions (syntax.Walk of the outer
				// file still inspects them as statements).
				if _, isCmd := n.(*syntax.CmdSubst); isCmd {
					return false
				}
				param, ok := n.(*syntax.ParamExp)
				if !ok {
					return true
				}
				if (param.Param != nil && param.Param.Value == "@") ||
					param.Names == syntax.NamesPrefixWords ||
					(param.Index != nil && arithmIsAtSubscript(param.Index)) {
					multi = true
					return false
				}
				return true
			})
			if multi {
				return false
			}
		default:
			// Unquoted parameter expansion, command/process substitution,
			// arithmetic expansion, brace expansion, or extglob can split
			// into zero or multiple runtime arguments.
			return false
		}
	}
	return true
}

func arithmIsAtSubscript(expr syntax.ArithmExpr) bool {
	w, ok := expr.(*syntax.Word)
	if !ok || len(w.Parts) != 1 {
		return false
	}
	lit, ok := w.Parts[0].(*syntax.Lit)
	return ok && lit.Value == "@"
}

// filterHTTPClientHostWords splits the argument list of a curl, curlie, wget,
// or wget2 invocation into kept destination/option words and stripped request
// body/header value words for stateful-guard host extraction. Only options
// whose values are sent inside the HTTP request payload or headers (never TCP
// destinations) are stripped; URLs, proxies, resolve/connect-to overrides, and
// config files are always kept. Any unknown option, ambiguous non-literal
// option name, word that can split or shift runtime argument boundaries, or
// missing required value fails closed and returns changed=false.
//
// This affects only StatefulTargetGuard baseline/lease host extraction; the
// target gate reads the same split under its own rules (readSentValues).
func filterHTTPClientHostWords(prog string, rest []callWord) (kept, stripped []callWord, stdinDataOnly, changed bool) {
	kept, stripped, stdinDataOnly, ok := splitHTTPClientWords(prog, rest, false)
	if !ok || len(stripped) == 0 {
		return rest, nil, false, false
	}
	return kept, stripped, stdinDataOnly, true
}

// splitHTTPClientWords is the option walk of filterHTTPClientHostWords. ok is
// false when a word could not be read. A word that holds the value of an option
// names that option as it is written, one letter for a short one. Only with
// requestTarget is --request-target an option it knows.
func splitHTTPClientWords(prog string, rest []callWord, requestTarget bool) (kept, stripped []callWord, stdinDataOnly, ok bool) {
	p := strings.ToLower(strings.TrimSpace(prog))
	isCurl := false
	switch p {
	case "curl", "curl.exe", "curlie", "curlie.exe":
		isCurl = true
	case "wget", "wget.exe", "wget2", "wget2.exe":
		isCurl = false
	default:
		return rest, nil, false, false
	}

	isStrippedDataLong := func(name string) bool {
		if isCurl {
			return curlOptions.longData[stripExpandPrefix(name)]
		}
		return wgetOptions.longData[name]
	}
	isStrippedLong := func(name string) bool {
		if isStrippedDataLong(name) {
			return true
		}
		base := name
		if isCurl {
			base = stripExpandPrefix(name)
		}
		switch base {
		case "header", "referer", "user-agent":
			return true
		case "cookie":
			return isCurl
		}
		return false
	}
	isNonStrippedValueLong := func(name string) bool {
		if isStrippedLong(name) {
			return false
		}
		if isCurl {
			base := stripExpandPrefix(name)
			return curlOptions.longArgs[base] || base == "variable" || base == "config" || requestTarget && base == "request-target"
		}
		return wgetOptions.longArgs[name] || name == "config"
	}
	isBoolLong := func(name string) bool {
		if isCurl {
			if curlOptions.longFlags[name] || curlExtraBoolLongFlags[name] {
				return true
			}
			if base, ok := strings.CutPrefix(name, "no-"); ok {
				return curlOptions.longFlags[base] || curlExtraBoolLongFlags[base]
			}
			return false
		}
		return wgetOptions.longFlags[name]
	}
	isStrippedDataShort := func(c byte) bool {
		return isCurl && curlOptions.shortData[c]
	}
	isStrippedShort := func(c byte) bool {
		if isCurl {
			return curlOptions.shortData[c] || c == 'H' || c == 'e' || c == 'A' || c == 'b'
		}
		return c == 'U'
	}
	isNonStrippedValueShort := func(c byte) bool {
		if isStrippedShort(c) {
			return false
		}
		if isCurl {
			return curlOptions.shortArgs[c]
		}
		return wgetOptions.shortArgs[c]
	}
	isBoolShort := func(c byte) bool {
		if isCurl {
			return curlOptions.shortFlags[c] || c == ':'
		}
		return wgetOptions.shortFlags[c]
	}
	// checkNonBodyStdin marks sawNonBodyStdin when a non-body option may read
	// stdin (config files, curl --variable ...@-, or any non-output option with
	// "-" / "@-" or a non-literal value that could resolve to stdin).
	isOutputOnlyLong := func(name string) bool {
		base := name
		if isCurl {
			base = stripExpandPrefix(name)
		}
		switch base {
		case "output", "dump-header", "cookie-jar", "output-document", "output-file", "append-output", "save-cookies":
			return true
		}
		return false
	}
	isOutputOnlyShort := func(c byte) bool {
		if isCurl {
			return c == 'o' || c == 'D' || c == 'c'
		}
		return c == 'o' || c == 'O' || c == 'a'
	}
	valueReadsStdin := func(v string, literal bool) bool {
		if !literal {
			return true
		}
		return v == "-" || strings.Contains(v, "@-")
	}

	kept = make([]callWord, 0, len(rest))
	keep := func(w callWord, option string) {
		w.option = option
		kept = append(kept, w)
	}
	strip := func(w callWord, option string) {
		w.option = option
		stripped = append(stripped, w)
	}
	endOfOptions := false
	sawStdinData := false
	sawNonBodyStdin := false
	// sawAmbiguousOptWord becomes true if a non-literal argument with no fixed
	// non-dash prefix (e.g. "$OPT") appears while options are still parsed.
	// Such a word could expand to an option that consumes the next argument
	// (-d, -o, -K) and shifts later option boundaries, so any stripped option
	// after it fails closed and stdin is not treated as body-only.
	sawAmbiguousOptWord := false

	for i := 0; i < len(rest); i++ {
		w := rest[i]
		if !wordIsSingleShellArg(w) {
			return rest, nil, false, false
		}
		if endOfOptions {
			kept = append(kept, w)
			continue
		}
		if !w.Literal {
			tok := wordPrefix(w)
			if w.envExpands {
				tok, _, _ = strings.Cut(tok, "${")
			}
			if strings.HasPrefix(tok, "--") {
				name, _, hasEq := strings.Cut(tok[2:], "=")
				if !hasEq {
					return rest, nil, false, false
				}
				if isStrippedLong(name) {
					if sawAmbiguousOptWord {
						return rest, nil, false, false
					}
					strip(w, name)
					continue
				}
				if isNonStrippedValueLong(name) {
					base := name
					if isCurl {
						base = stripExpandPrefix(name)
					}
					if base == "config" || base == "variable" || !isOutputOnlyLong(name) {
						sawNonBodyStdin = true
					}
					keep(w, name)
					continue
				}
				return rest, nil, false, false
			}
			if strings.HasPrefix(tok, "-") && len(tok) >= 2 {
				handled := false
				for j := 1; j < len(tok); j++ {
					c := tok[j]
					switch {
					case isStrippedShort(c):
						if sawAmbiguousOptWord {
							return rest, nil, false, false
						}
						// If an expansion immediately follows the option letter and
						// can expand to empty with more words following, the client
						// consumes the next word as its value and shifts all
						// subsequent option boundaries; fail closed.
						if j == len(tok)-1 && attachedExpansionMayBeEmpty(w) && i+1 < len(rest) {
							return rest, nil, false, false
						}
						strip(w, string(c))
						handled = true
					case isNonStrippedValueShort(c):
						if !isOutputOnlyShort(c) {
							sawNonBodyStdin = true
						}
						if j == len(tok)-1 && attachedExpansionMayBeEmpty(w) {
							return rest, nil, false, false
						}
						keep(w, string(c))
						handled = true
					case isBoolShort(c):
						if j == len(tok)-1 {
							return rest, nil, false, false
						}
					default:
						return rest, nil, false, false
					}
					if handled {
						break
					}
				}
				if !handled {
					return rest, nil, false, false
				}
				continue
			}
			if tok == "" || strings.HasPrefix(tok, "-") {
				// No fixed non-dash prefix (empty or bare "-" before an expansion
				// like "-$OPT"): runtime value could be an option such as -d, -o, or -K.
				sawAmbiguousOptWord = true
				sawNonBodyStdin = true
			}
			kept = append(kept, w)
			continue
		}

		tok := w.Value
		if tok == "--" {
			kept = append(kept, w)
			endOfOptions = true
			continue
		}
		if tok == "-" || !strings.HasPrefix(tok, "-") {
			kept = append(kept, w)
			continue
		}
		if strings.HasPrefix(tok, "--") {
			name, val, hasEq := strings.Cut(tok[2:], "=")
			switch {
			case isStrippedLong(name):
				if sawAmbiguousOptWord {
					return rest, nil, false, false
				}
				if hasEq {
					if isCurl && isStrippedDataLong(name) && val == "@-" {
						sawStdinData = true
					}
					strip(w, name)
				} else {
					if i+1 >= len(rest) || !wordIsSingleShellArg(rest[i+1]) {
						return rest, nil, false, false
					}
					if isCurl && isStrippedDataLong(name) && rest[i+1].Literal && rest[i+1].Value == "@-" {
						sawStdinData = true
					}
					kept = append(kept, w)
					strip(rest[i+1], name)
					i++
				}
			case isNonStrippedValueLong(name):
				base := name
				if isCurl {
					base = stripExpandPrefix(name)
				}
				keep(w, name)
				if hasEq {
					if base == "config" || base == "variable" || (!isOutputOnlyLong(name) && valueReadsStdin(val, true)) {
						sawNonBodyStdin = true
					}
				} else {
					if i+1 >= len(rest) || !wordIsSingleShellArg(rest[i+1]) {
						return rest, nil, false, false
					}
					if base == "config" || base == "variable" || (!isOutputOnlyLong(name) && valueReadsStdin(rest[i+1].Value, rest[i+1].Literal)) {
						sawNonBodyStdin = true
					}
					keep(rest[i+1], name)
					i++
				}
			case isBoolLong(name):
				if hasEq {
					return rest, nil, false, false
				}
				kept = append(kept, w)
			default:
				return rest, nil, false, false
			}
			continue
		}

		// Short option cluster.
		clusterDone := false
		for j := 1; j < len(tok); j++ {
			c := tok[j]
			switch {
			case isStrippedShort(c):
				if sawAmbiguousOptWord {
					return rest, nil, false, false
				}
				if j < len(tok)-1 {
					if isStrippedDataShort(c) && tok[j+1:] == "@-" {
						sawStdinData = true
					}
					strip(w, string(c))
				} else {
					if i+1 >= len(rest) || !wordIsSingleShellArg(rest[i+1]) {
						return rest, nil, false, false
					}
					if isStrippedDataShort(c) && rest[i+1].Literal && rest[i+1].Value == "@-" {
						sawStdinData = true
					}
					kept = append(kept, w)
					strip(rest[i+1], string(c))
					i++
				}
				clusterDone = true
			case isNonStrippedValueShort(c):
				keep(w, string(c))
				if j < len(tok)-1 {
					if (isCurl && c == 'K') || (!isOutputOnlyShort(c) && valueReadsStdin(tok[j+1:], true)) {
						sawNonBodyStdin = true
					}
				} else {
					if i+1 >= len(rest) || !wordIsSingleShellArg(rest[i+1]) {
						return rest, nil, false, false
					}
					if (isCurl && c == 'K') || (!isOutputOnlyShort(c) && valueReadsStdin(rest[i+1].Value, rest[i+1].Literal)) {
						sawNonBodyStdin = true
					}
					keep(rest[i+1], string(c))
					i++
				}
				clusterDone = true
			case isBoolShort(c):
				// continue cluster
			default:
				return rest, nil, false, false
			}
			if clusterDone {
				break
			}
		}
		if !clusterDone {
			kept = append(kept, w)
		}
	}
	return kept, stripped, sawStdinData && !sawNonBodyStdin, true
}

// statefulAction is the host classification of one HTTP-ish tool call. A
// mutating request only requires a baseline and mutation lease on the host it
// actually mutates; read-only requests in the same race are not charged.
// incomplete is a classification that could not confirm a read, because
// it ran out of runner nesting bound or a nested payload did not parse
// or ran out of shell nesting depth: its hosts need a baseline and a
// lease like a possible mutation, and completing it records no baseline.
type statefulAction struct {
	hosts         []string
	mutationHosts []string
	mutating      bool
	hidden        bool     // AutoAR: it may change hosts that it does not name
	signsIn       []string // AutoAR: hosts where it signs in, and with which accounts
	accounts      []string
	incomplete    bool
}

func (a *statefulAction) addHost(host string) {
	h := canonicalHost(host)
	if h == "" {
		return
	}
	for _, existing := range a.hosts {
		if existing == h {
			return
		}
	}
	a.hosts = append(a.hosts, h)
}

func (a *statefulAction) addMutationHost(host string) {
	h := canonicalHost(host)
	if h == "" {
		return
	}
	a.mutating = true
	for _, existing := range a.mutationHosts {
		if existing == h {
			return
		}
	}
	a.mutationHosts = append(a.mutationHosts, h)
}

type wireHeaderShape struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type wireRequestShape struct {
	Method                string            `json:"method"`
	URL                   string            `json:"url"`
	RawWire               string            `json:"raw_wire"`
	Headers               []wireHeaderShape `json:"headers"`
	Body                  string            `json:"body"`
	TLSServerName         string            `json:"tls_server_name"`
	TimeoutMS             int               `json:"timeout_ms"`
	AllowAmbiguousFraming *bool             `json:"allow_ambiguous_framing"`
	Requests              json.RawMessage   `json:"requests"`
	DesyncProbe           json.RawMessage   `json:"desync_probe"`
	WAFDifferential       json.RawMessage   `json:"waf_differential"`
}

// wireRawRequestLineRe finds request-line shaped runs anywhere in raw bytes,
// including a method hidden after another HTTP/1.1 token on the same line.
var wireRawRequestLineRe = regexp.MustCompile(`(?i)(?:^|[[:space:]])([^[:space:]]+)[[:space:]]+[^[:space:]]+[[:space:]]+HTTP/[0-9]+\.[0-9]+`)

// structuredWireBoundaryVerified reports whether a structured RawHTTP/RaceHTTP
// request is safely read-only: no body and no framing header that can hide or
// smuggle additional request bytes.
func structuredWireBoundaryVerified(r wireRequestShape) bool {
	if r.Body != "" {
		return false
	}
	contentLengths := 0
	for _, h := range r.Headers {
		name := strings.ToLower(strings.TrimSpace(h.Name))
		switch name {
		case "transfer-encoding":
			return false
		case "content-length":
			contentLengths++
			if contentLengths > 1 {
				return false
			}
			n, err := strconv.ParseUint(strings.TrimSpace(h.Value), 10, 63)
			if err != nil || n != 0 {
				return false
			}
		}
	}
	return true
}

// rawWireBoundaryVerified reports whether raw contains one request whose header
// block and body framing have an unambiguous boundary. Any Transfer-Encoding,
// duplicate/invalid Content-Length, missing header terminator, or trailing bytes
// after the declared body is treated as ambiguous.
func rawWireBoundaryVerified(raw string) bool {
	head := ""
	body := ""
	best := -1
	sepLen := 0
	for _, sep := range []string{"\r\n\r\n", "\n\n", "\r\r"} {
		if i := strings.Index(raw, sep); i >= 0 && (best < 0 || i < best) {
			best = i
			sepLen = len(sep)
		}
	}
	if best < 0 {
		return false
	}
	head = raw[:best]
	body = raw[best+sepLen:]
	head = strings.ReplaceAll(head, "\r\n", "\n")
	head = strings.ReplaceAll(head, "\r", "\n")
	lines := strings.Split(head, "\n")
	if len(lines) == 0 {
		return false
	}
	first := strings.Fields(lines[0])
	if len(first) < 3 || !strings.HasPrefix(strings.ToUpper(first[2]), "HTTP/") {
		return false
	}
	var contentLengths []uint64
	for _, line := range lines[1:] {
		if line == "" {
			continue
		}
		colon := strings.IndexByte(line, ':')
		if colon <= 0 {
			return false
		}
		name := strings.ToLower(strings.TrimSpace(line[:colon]))
		value := strings.TrimSpace(line[colon+1:])
		switch name {
		case "transfer-encoding":
			return false
		case "content-length":
			n, err := strconv.ParseUint(value, 10, 63)
			if err != nil {
				return false
			}
			contentLengths = append(contentLengths, n)
		}
	}
	if len(contentLengths) > 1 {
		return false
	}
	if len(contentLengths) == 0 {
		return len(body) == 0
	}
	return uint64(len(body)) == contentLengths[0]
}

// inspectRawWire extracts every HTTP request-line method found in raw_wire
// bytes and whether the request boundary could be verified. A smuggled request
// hidden inside a body or ambiguous framing must never be classified read-only.
func inspectRawWire(raw string) ([]string, bool) {
	if strings.TrimSpace(raw) == "" {
		return nil, true
	}
	var methods []string
	seen := map[string]bool{}
	addMethod := func(m string) {
		m = strings.ToUpper(strings.TrimSpace(m))
		if m != "" && !seen[m] {
			seen[m] = true
			methods = append(methods, m)
		}
	}
	// Always classify the actual first request line, including custom method
	// tokens that the broader scanner below cannot spell.
	line := raw
	if i := strings.IndexAny(raw, "\r\n"); i >= 0 {
		line = raw[:i]
	}
	if fields := strings.Fields(line); len(fields) > 0 {
		addMethod(fields[0])
	}
	for _, match := range wireRawRequestLineRe.FindAllStringSubmatch(raw, -1) {
		if len(match) >= 2 {
			addMethod(match[1])
		}
	}
	return methods, rawWireBoundaryVerified(raw)
}

func classifyWireHTTPAction(toolName string, input json.RawMessage) (statefulAction, error) {
	var action statefulAction
	if len(input) == 0 {
		return action, fmt.Errorf("%s input is missing", toolName)
	}
	addRequest := func(method, rawURL string) error {
		method = strings.ToUpper(strings.TrimSpace(method))
		if method == "" {
			method = "GET"
		}
		rawURL = strings.TrimSpace(rawURL)
		if rawURL == "" {
			return fmt.Errorf("%s request URL is missing", toolName)
		}
		u, err := url.Parse(rawURL)
		if err != nil {
			return fmt.Errorf("%s request has an invalid URL: %w", toolName, err)
		}
		if u.User != nil {
			return fmt.Errorf("%s request URL must not carry user info", toolName)
		}
		if s := strings.ToLower(u.Scheme); s != "http" && s != "https" {
			return fmt.Errorf("%s request URL must use http or https", toolName)
		}
		t, ok := NormalizeTarget(rawURL)
		if !ok || t.Host == "" {
			return fmt.Errorf("%s request has an unreadable target host %q", toolName, rawURL)
		}
		action.addHost(t.Host)
		switch method {
		case "GET", "HEAD", "OPTIONS":
		default:
			action.addMutationHost(t.Host)
		}
		return nil
	}
	addShape := func(r wireRequestShape) error {
		if methods, verified := inspectRawWire(r.RawWire); len(methods) > 0 {
			for _, method := range methods {
				if err := addRequest(method, r.URL); err != nil {
					return err
				}
			}
			if !verified {
				// Ambiguous framing or a boundary we cannot verify must require
				// the mutation baseline and lease without rewriting the bytes.
				if err := addRequest("AMBIGUOUS", r.URL); err != nil {
					return err
				}
			}
			return nil
		}
		method := strings.TrimSpace(r.Method)
		if method == "" && strings.TrimSpace(r.RawWire) != "" {
			return fmt.Errorf("%s raw_wire has no readable request method", toolName)
		}
		if err := addRequest(method, r.URL); err != nil {
			return err
		}
		upper := strings.ToUpper(strings.TrimSpace(method))
		if upper == "" || upper == "GET" || upper == "HEAD" || upper == "OPTIONS" {
			if !structuredWireBoundaryVerified(r) {
				// Structured headers/body carry the same smuggling surface as
				// raw_wire bytes; ambiguous shapes require a mutation lease.
				if err := addRequest("AMBIGUOUS", r.URL); err != nil {
					return err
				}
			}
		}
		return nil
	}
	if toolName == "RawHTTP" {
		var raw struct {
			Method                string            `json:"method"`
			URL                   string            `json:"url"`
			RawWire               string            `json:"raw_wire"`
			Headers               []wireHeaderShape `json:"headers"`
			Body                  string            `json:"body"`
			TLSServerName         string            `json:"tls_server_name"`
			TimeoutMS             int               `json:"timeout_ms"`
			AllowAmbiguousFraming *bool             `json:"allow_ambiguous_framing"`
			Requests              json.RawMessage   `json:"requests"`
			DesyncProbe           json.RawMessage   `json:"desync_probe"`
			WAFDifferential       json.RawMessage   `json:"waf_differential"`
		}
		if err := json.Unmarshal(input, &raw); err != nil {
			return action, fmt.Errorf("invalid RawHTTP input: %w", err)
		}
		hasRequestFields := func(r wireRequestShape) bool {
			if strings.TrimSpace(r.URL) != "" || strings.TrimSpace(r.RawWire) != "" ||
				r.Body != "" || len(r.Headers) > 0 || strings.TrimSpace(r.TLSServerName) != "" {
				return true
			}
			m := strings.ToUpper(strings.TrimSpace(r.Method))
			return m != "" && m != "GET"
		}
		isPlaceholderItem := func(r wireRequestShape) bool {
			return !hasRequestFields(r) && (r.TimeoutMS <= 0 || r.TimeoutMS == 5000)
		}
		var hasNestedModes func(wireRequestShape) bool
		hasNestedModes = func(r wireRequestShape) bool {
			if len(r.Requests) > 0 && strings.TrimSpace(string(r.Requests)) != "null" {
				var nestedReqs []wireRequestShape
				if err := json.Unmarshal(r.Requests, &nestedReqs); err == nil {
					for _, nr := range nestedReqs {
						if !isPlaceholderItem(nr) || hasNestedModes(nr) {
							return true
						}
					}
				}
			}
			if len(r.DesyncProbe) > 0 && strings.TrimSpace(string(r.DesyncProbe)) != "null" {
				var ndp struct {
					Carrier      wireRequestShape  `json:"carrier"`
					Smuggled     *wireRequestShape `json:"smuggled"`
					Follower     *wireRequestShape `json:"follower"`
					SmuggledHost string            `json:"smuggled_host"`
					Variants     []string          `json:"variants"`
				}
				if err := json.Unmarshal(r.DesyncProbe, &ndp); err != nil ||
					!(isPlaceholderItem(ndp.Carrier) && !hasNestedModes(ndp.Carrier) &&
						(ndp.Smuggled == nil || (isPlaceholderItem(*ndp.Smuggled) && !hasNestedModes(*ndp.Smuggled))) &&
						(ndp.Follower == nil || (isPlaceholderItem(*ndp.Follower) && !hasNestedModes(*ndp.Follower))) &&
						strings.TrimSpace(ndp.SmuggledHost) == "" && len(ndp.Variants) == 0) {
					return true
				}
			}
			if len(r.WAFDifferential) > 0 && strings.TrimSpace(string(r.WAFDifferential)) != "null" {
				var nwd struct {
					BenignBaseline *wireRequestShape `json:"benign_baseline"`
					BlockedProbe   *wireRequestShape `json:"blocked_probe"`
					Variants       []string          `json:"variants"`
				}
				if err := json.Unmarshal(r.WAFDifferential, &nwd); err != nil ||
					!((nwd.BenignBaseline == nil || (isPlaceholderItem(*nwd.BenignBaseline) && !hasNestedModes(*nwd.BenignBaseline))) &&
						(nwd.BlockedProbe == nil || (isPlaceholderItem(*nwd.BlockedProbe) && !hasNestedModes(*nwd.BlockedProbe))) &&
						len(nwd.Variants) == 0) {
					return true
				}
			}
			return false
		}
		topLevel := wireRequestShape{
			Method:                raw.Method,
			URL:                   raw.URL,
			RawWire:               raw.RawWire,
			Headers:               raw.Headers,
			Body:                  raw.Body,
			TLSServerName:         raw.TLSServerName,
			TimeoutMS:             raw.TimeoutMS,
			AllowAmbiguousFraming: raw.AllowAmbiguousFraming,
		}
		hasTopLevel := hasRequestFields(topLevel)
		var reqList []wireRequestShape
		hasRequests := false
		if len(raw.Requests) > 0 && string(raw.Requests) != "null" {
			if err := json.Unmarshal(raw.Requests, &reqList); err == nil {
				for _, r := range reqList {
					if !isPlaceholderItem(r) || hasNestedModes(r) {
						hasRequests = true
						break
					}
				}
			}
		}
		var wd struct {
			BenignBaseline *wireRequestShape `json:"benign_baseline"`
			BlockedProbe   *wireRequestShape `json:"blocked_probe"`
			Variants       []string          `json:"variants"`
		}
		hasWAF := false
		if len(raw.WAFDifferential) > 0 && string(raw.WAFDifferential) != "null" {
			if err := json.Unmarshal(raw.WAFDifferential, &wd); err != nil {
				return action, fmt.Errorf("invalid RawHTTP waf_differential: %w", err)
			}
			wdPlaceholder := (wd.BenignBaseline == nil || (isPlaceholderItem(*wd.BenignBaseline) && !hasNestedModes(*wd.BenignBaseline))) &&
				(wd.BlockedProbe == nil || (isPlaceholderItem(*wd.BlockedProbe) && !hasNestedModes(*wd.BlockedProbe))) &&
				len(wd.Variants) == 0
			hasWAF = !wdPlaceholder
		}
		if len(raw.DesyncProbe) > 0 && string(raw.DesyncProbe) != "null" {
			var dp struct {
				Carrier      wireRequestShape  `json:"carrier"`
				Smuggled     *wireRequestShape `json:"smuggled"`
				Follower     *wireRequestShape `json:"follower"`
				SmuggledHost string            `json:"smuggled_host"`
				Variants     []string          `json:"variants"`
			}
			if err := json.Unmarshal(raw.DesyncProbe, &dp); err != nil {
				return action, fmt.Errorf("invalid RawHTTP desync_probe: %w", err)
			}
			dpPlaceholder := isPlaceholderItem(dp.Carrier) && !hasNestedModes(dp.Carrier) &&
				(dp.Smuggled == nil || (isPlaceholderItem(*dp.Smuggled) && !hasNestedModes(*dp.Smuggled))) &&
				(dp.Follower == nil || (isPlaceholderItem(*dp.Follower) && !hasNestedModes(*dp.Follower))) &&
				strings.TrimSpace(dp.SmuggledHost) == "" &&
				len(dp.Variants) == 0
			if !dpPlaceholder {
				if hasRequests || hasWAF || hasTopLevel {
					return action, fmt.Errorf("RawHTTP must pass either desync_probe or the top-level single/sequence fields, not both")
				}
				if strings.TrimSpace(dp.Carrier.URL) == "" {
					return action, fmt.Errorf("RawHTTP desync_probe carrier URL is missing")
				}
				if dp.Smuggled == nil || dp.Follower == nil {
					return action, fmt.Errorf("RawHTTP desync_probe requires carrier, smuggled and follower")
				}
				if len(dp.Variants) > 6 {
					return action, fmt.Errorf("RawHTTP desync_probe has too many variants")
				}
				// A compiled probe embeds arbitrary smuggled request bytes on the
				// carrier connection; treat it as an ambiguous mutation on carrier.
				if err := addRequest("AMBIGUOUS", dp.Carrier.URL); err != nil {
					return action, err
				}
				return action, nil
			}
		}
		if hasWAF {
			if hasRequests || hasTopLevel {
				return action, fmt.Errorf("RawHTTP must pass either waf_differential or the top-level single/sequence fields, not both")
			}
			if wd.BenignBaseline == nil || wd.BlockedProbe == nil {
				return action, fmt.Errorf("RawHTTP waf_differential requires benign_baseline and blocked_probe")
			}
			if strings.TrimSpace(wd.BenignBaseline.URL) == "" || strings.TrimSpace(wd.BlockedProbe.URL) == "" {
				return action, fmt.Errorf("RawHTTP waf_differential baseline/probe URL is missing")
			}
			if len(wd.Variants) > 24 {
				return action, fmt.Errorf("RawHTTP waf_differential has too many variants")
			}
			if err := addShape(*wd.BenignBaseline); err != nil {
				return action, err
			}
			if err := addShape(*wd.BlockedProbe); err != nil {
				return action, err
			}
			// Compiled variants can carry bodies and chunked framing; require the
			// mutation lease on the pinned blocked_probe authority.
			if err := addRequest("AMBIGUOUS", wd.BlockedProbe.URL); err != nil {
				return action, err
			}
			return action, nil
		}
		if hasRequests {
			if hasTopLevel {
				return action, fmt.Errorf("RawHTTP must pass either requests or the top-level single-request fields, not both")
			}
			if len(reqList) > 4 {
				return action, fmt.Errorf("RawHTTP requests must contain 1..4 requests, got %d", len(reqList))
			}
			for _, r := range reqList {
				if err := addShape(r); err != nil {
					return action, err
				}
			}
			return action, nil
		}
		if err := addShape(topLevel); err != nil {
			return action, err
		}
		return action, nil
	}
	var raw struct {
		Requests      []wireRequestShape `json:"requests"`
		Single        *wireRequestShape  `json:"single"`
		Count         int                `json:"count"`
		Mode          string             `json:"mode"`
		Rounds        int                `json:"rounds"`
		BetweenRounds *wireRequestShape  `json:"between_rounds"`
	}
	if err := json.Unmarshal(input, &raw); err != nil {
		return action, fmt.Errorf("invalid RaceHTTP input: %w", err)
	}
	switch strings.TrimSpace(raw.Mode) {
	case "", "last_byte_h1", "h2_single_packet":
	default:
		return action, fmt.Errorf("RaceHTTP has unknown mode %q", raw.Mode)
	}
	rounds := raw.Rounds
	if rounds == 0 {
		rounds = 1
	}
	if rounds < 1 || rounds > 25 {
		return action, fmt.Errorf("RaceHTTP rounds must be 1..25, got %d", rounds)
	}
	if raw.BetweenRounds != nil && rounds < 2 {
		return action, fmt.Errorf("RaceHTTP between_rounds requires rounds >= 2")
	}
	if len(raw.Requests) > 0 && raw.Single != nil {
		return action, fmt.Errorf("RaceHTTP must pass either requests or single, not both")
	}
	perRound := 0
	if len(raw.Requests) > 0 {
		if len(raw.Requests) < 2 || len(raw.Requests) > 32 {
			return action, fmt.Errorf("RaceHTTP requests must contain 2..32 requests, got %d", len(raw.Requests))
		}
		for _, r := range raw.Requests {
			if err := addShape(r); err != nil {
				return action, err
			}
		}
		perRound = len(raw.Requests)
	} else {
		if raw.Single == nil {
			return action, fmt.Errorf("RaceHTTP requests or single is required")
		}
		n := raw.Count
		if n == 0 {
			n = 2
		}
		if n < 2 || n > 32 {
			return action, fmt.Errorf("RaceHTTP count must be 2..32, got %d", n)
		}
		if err := addShape(*raw.Single); err != nil {
			return action, err
		}
		perRound = n
	}
	if raw.BetweenRounds != nil {
		if strings.TrimSpace(raw.BetweenRounds.URL) == "" && strings.TrimSpace(raw.BetweenRounds.RawWire) == "" {
			return action, fmt.Errorf("RaceHTTP between_rounds URL is missing")
		}
		if err := addShape(*raw.BetweenRounds); err != nil {
			return action, err
		}
	}
	total := rounds * perRound
	if raw.BetweenRounds != nil {
		total += rounds - 1
	}
	if total > 256 {
		return action, fmt.Errorf("RaceHTTP total requests (%d rounds x %d + between) exceed 256", rounds, perRound)
	}
	return action, nil
}

func classifyHTTPActionDetailed(toolName string, input json.RawMessage, renderedText string, explicitMethod string) (statefulAction, error) {
	if toolName == "RawHTTP" || toolName == "RaceHTTP" {
		return classifyWireHTTPAction(toolName, input)
	}
	input, renderedText = withoutCallbacks(toolName, input), string(withoutCallbacks(toolName, []byte(renderedText)))
	hosts, mutating, incomplete := classifyHTTPActionOther(toolName, input, renderedText, explicitMethod)
	action := statefulAction{hosts: hosts, mutating: mutating, incomplete: incomplete}
	if mutating || incomplete {
		action.mutationHosts = append([]string(nil), changedHosts(toolName, input, renderedText, explicitMethod, hosts)...) // AutoAR
	}
	return action, nil
}

// ClassifyHTTPAction extracts target hosts and whether the action performs a
// mutating HTTP request across WebFetch, Bash/shell tools, and custom tools
// (including runScriptTool). RawHTTP/RaceHTTP are classified only from their
// declared URL fields; invalid wire input returns no hosts and mutating=true
// so legacy callers fail closed. A classification left incomplete by the
// runner nesting bound also reports mutating=true: it is not a confirmed
// read, and callers with only this verdict must fail closed on it.
func ClassifyHTTPAction(toolName string, input json.RawMessage, renderedText string, explicitMethod string) (hosts []string, mutating bool) {
	action, err := classifyHTTPActionDetailed(toolName, input, renderedText, explicitMethod)
	if err != nil {
		return nil, true
	}
	return action.hosts, action.mutating || action.incomplete
}

func classifyHTTPActionOther(toolName string, input json.RawMessage, renderedText string, explicitMethod string) (hosts []string, mutating bool, incomplete bool) {
	seen := map[string]bool{}
	addHost := func(h string) {
		h = canonicalHost(h)
		if h == "" || seen[h] {
			return
		}
		seen[h] = true
		hosts = append(hosts, h)
	}

	if explicitMethod != "" {
		if len(input) > 0 {
			for _, t := range ExtractTargets(toolName, input) {
				addHost(t.Host)
			}
		}
		if renderedText != "" {
			extractHostsFromText(renderedText, addHost)
		}
		return hosts, isMutatingHTTPMethod(explicitMethod), false
	}

	if toolName == "WebFetch" {
		if len(input) > 0 {
			for _, t := range ExtractTargets(toolName, input) {
				addHost(t.Host)
			}
		}
		if renderedText != "" {
			extractHostsFromText(renderedText, addHost)
		}
		var in struct {
			Method string `json:"method"`
		}
		_ = json.Unmarshal(input, &in)
		return hosts, isMutatingHTTPMethod(in.Method), false
	}

	budget := newRunnerExpansionBudget()
	if cmd, isShell := extractShellCommandText(toolName, input, renderedText); isShell {
		astHosts, astMut, skippedNonHTTP, parsed, astIncomplete, _, _, _ := classifyShellCommandWithBudget(cmd, 0, budget)
		// A raw request line or a method override header mutates whatever
		// program carries it, including one the walk does not read as an HTTP
		// client (openssl s_client, nc, a here-string), so the command text is
		// checked directly as well.
		if mutatingRawRequestLineRe.MatchString(cmd) || methodOverrideMutating(cmd) {
			astMut = true
		}
		if parsed {
			if skippedNonHTTP {
				for _, h := range astHosts {
					addHost(h)
				}
				return hosts, astMut, astIncomplete
			}
			// Destinations a nested or runner reading decoded
			// (send-keys hexadecimal bytes, an expanded
			// positional) may not appear in the rendered text.
			for _, h := range astHosts {
				addHost(h)
			}
			if len(input) > 0 {
				for _, t := range ExtractTargets(toolName, input) {
					addHost(t.Host)
				}
			}
			if renderedText != "" {
				extractHostsFromText(renderedText, addHost)
			}
			return hosts, astMut, astIncomplete
		}
	}

	if len(input) > 0 {
		for _, t := range ExtractTargets(toolName, input) {
			addHost(t.Host)
		}
	}
	if inner, innerInput, _ := UnwrapExtraTool(toolName, input); inner == "py_exec" {
		// The JSON text escapes the quotes that the patterns for scripts need, so
		// the code is read decoded, as the script of python3 -c is.
		code := declaredFields(innerInput).Code
		return hosts, scriptPayloadMatchesMutatingHTTP("python", code, 0, budget) ||
			mutatingRawRequestLineRe.MatchString(code) || methodOverrideMutating(code), false
	}
	if renderedText != "" {
		extractHostsFromText(renderedText, addHost)
	}
	text := renderedText
	if text == "" && len(input) > 0 {
		text = string(input)
	}
	// The text and child paths report an unclassified runner payload
	// as a possible mutation directly, so no incomplete verdict is
	// left to carry here.
	execHosts, execMutating, _ := execWrapperHTTPAction(text, budget)
	for _, h := range execHosts {
		addHost(h)
	}
	mutating = textMatchesMutatingHTTP(text) || execMutating
	return hosts, mutating, false
}

// LeaseConflictError is the structured coordination error returned when a
// mutating call conflicts with another intent's active per-host mutation lease.
// Its model-facing text includes the holder intent summary, so Dreamer marks the
// resulting activity with coordination_error metadata and excludes it.
type LeaseConflictError struct {
	Host                    string
	HolderIntentID          int64
	HolderIntentSummary     string
	AgeSeconds              int64
	LastHeartbeatAgeSeconds int64
	TTLSeconds              int64
	Passed                  string // AutoAR: what the one that asks is told when it had the lease before
}

func (e *LeaseConflictError) Error() string {
	summaryNote := ""
	if summary := SanitizeLeaseSummary(e.HolderIntentSummary); summary != "" {
		summaryNote = fmt.Sprintf(" (%q)", summary)
	}
	passedNote := ""
	if e.Passed != "" {
		passedNote = ". " + e.Passed + "; wait for it, then read the state again"
	}
	return fmt.Sprintf(
		"mutation lease for host %s is held by intent #%d%s (held %ds, last heartbeat %ds ago, ttl %ds); "+
			"call lease_status or wait_for_lease (never sleep in Bash), do read-only work on this host, or report blocked if it remains stuck%s",
		e.Host, e.HolderIntentID, summaryNote, e.AgeSeconds, e.LastHeartbeatAgeSeconds, e.TTLSeconds, passedNote,
	)
}

// CheckStatefulTool enforces the pre-mutation baseline gate and per-(task, host)
// mutation lease using the StatefulTargetGuard and StatefulActor on ctx. Only
// hosts with a mutating or unclassified request need a baseline or a lease.
func CheckStatefulTool(ctx context.Context, toolName string, input json.RawMessage, renderedText string, explicitMethod string) error {
	g, actor, ok := activeStatefulActor(ctx)
	if !ok {
		return nil
	}
	action, err := requireStatefulBaselines(ctx, g, actor, toolName, input, renderedText, explicitMethod)
	if err != nil {
		return err
	}
	mutationHosts := action.mutationHosts
	if len(mutationHosts) == 0 && !action.hidden {
		return g.beginSignIn(ctx, actor, action, toolName, input) // AutoAR
	}
	if acquired, conflictHost, st := g.acquireMutationLeasesStatus(actor.TaskID, mutationHosts, actor.IntentID, actor.IntentSummary); !acquired {
		err := &LeaseConflictError{
			Host:                    conflictHost,
			HolderIntentID:          st.HolderIntentID,
			HolderIntentSummary:     st.HolderIntentSummary,
			AgeSeconds:              st.AgeSeconds,
			LastHeartbeatAgeSeconds: st.LastHeartbeatAgeSeconds,
			TTLSeconds:              st.TTLSeconds,
			Passed:                  g.passedTo(actor.TaskID, conflictHost, actor.IntentID),
		}
		markCoordinationError(ctx, toolName, err.Error())
		return err
	}
	if err := g.beginChange(actor, mutationHosts, action.hidden, runsOn(toolName, input, renderedText, explicitMethod)); err != nil { // AutoAR
		markCoordinationError(ctx, toolName, err.Error())
		return err
	}
	return g.beginSignIn(ctx, actor, action, toolName, input)
}

// CheckStatefulBaseline enforces only the pre-mutation baseline check. Wire
// tools use it in the pre-tool hook so a malformed or later rejected call
// cannot acquire a host lease before the tool validates batch shape and egress;
// the tool handler runs CheckStatefulTool after validation and acquires leases.
func CheckStatefulBaseline(ctx context.Context, toolName string, input json.RawMessage, renderedText string, explicitMethod string) error {
	g, actor, ok := activeStatefulActor(ctx)
	if !ok {
		return nil
	}
	_, err := requireStatefulBaselines(ctx, g, actor, toolName, input, renderedText, explicitMethod)
	return err
}

func requireStatefulBaselines(ctx context.Context, g *StatefulTargetGuard, actor StatefulActor, toolName string, input json.RawMessage, renderedText, explicitMethod string) (statefulAction, error) {
	g.Heartbeat(actor.TaskID, actor.IntentID)
	action, err := classifyHTTPActionDetailed(toolName, input, renderedText, explicitMethod)
	if err != nil {
		return action, fmt.Errorf("cannot verify %s request for stateful execution: %w", toolName, err)
	}
	for _, h := range action.mutationHosts {
		if !g.HasBaseline(actor.TaskID, h) {
			return action, fmt.Errorf("pre-mutation baseline required for host %s: perform a read-only GET baseline before mutating state", h)
		}
	}
	action = withoutSoftCalls(toolName, input, renderedText, explicitMethod, action) // AutoAR
	if err := g.tellPassed(actor, action); err != nil {                              // AutoAR
		markCoordinationError(ctx, toolName, err.Error())
		return action, err
	}
	return action, nil
}

// RecordStatefulReadOnly records a baseline snapshot for each host touched by a
// completed non-mutating HTTP call, and refreshes the holder's heartbeat. An
// incomplete classification records nothing: its hosts were not inspected,
// so they are not baseline evidence.
func RecordStatefulReadOnly(ctx context.Context, toolName string, input json.RawMessage, renderedText string, explicitMethod string) {
	g, actor, ok := activeStatefulActor(ctx)
	if !ok {
		return
	}
	g.Heartbeat(actor.TaskID, actor.IntentID)
	action, err := classifyHTTPActionDetailed(toolName, input, renderedText, explicitMethod)
	if err != nil || action.mutating || action.incomplete || len(action.hosts) == 0 {
		return
	}
	for _, h := range action.hosts {
		g.RecordBaseline(actor.TaskID, h)
	}
	g.readHosts(actor, action.hosts, toolName, input) // AutoAR
}
