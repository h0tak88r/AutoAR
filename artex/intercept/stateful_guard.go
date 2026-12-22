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

	DefaultLeaseWait = 120 * time.Second
	MaxLeaseWait     = 300 * time.Second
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
	WaitedSeconds           int64  `json:"waited_s"`
	LastHeartbeatAgeSeconds int64  `json:"last_heartbeat_age_s"`
	TTLSeconds              int64  `json:"ttl_s"`
	Stale                   bool   `json:"stale"`
}

type mutationLease struct {
	intentID   int64
	acquiredAt time.Time
	lastBeat   time.Time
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
}

func NewStatefulTargetGuard() *StatefulTargetGuard {
	return &StatefulTargetGuard{
		leases:    map[string]mutationLease{},
		baselines: map[string]bool{},
		now:       time.Now,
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
	TaskID   string
	IntentID int64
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
	return context.WithValue(ctx, statefulActorKey{}, StatefulActor{TaskID: taskID, IntentID: intentID})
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

func buildLeaseStatus(host string, entry mutationLease, now time.Time, ttl time.Duration) LeaseStatus {
	heldAge := nonNegDuration(now.Sub(entry.acquiredAt))
	beatAge := nonNegDuration(now.Sub(entry.lastBeat))
	return LeaseStatus{
		Host:                    canonicalHost(host),
		HolderIntentID:          entry.intentID,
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
	return g.acquireMutationLeaseStatusCtx(context.Background(), taskID, host, intentID)
}

func (g *StatefulTargetGuard) acquireMutationLeaseStatusCtx(ctx context.Context, taskID, host string, intentID int64) (bool, LeaseStatus) {
	if g == nil || taskID == "" || strings.TrimSpace(host) == "" || intentID <= 0 {
		return true, LeaseStatus{}
	}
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

	if entry, ok := g.leases[key]; ok && entry.intentID != 0 {
		if entry.intentID == intentID {
			entry.lastBeat = now
			g.leases[key] = entry
			return true, buildLeaseStatus(chost, entry, now, ttl)
		}
		beatAge := nonNegDuration(now.Sub(entry.lastBeat))
		if beatAge < ttl {
			return false, buildLeaseStatus(chost, entry, now, ttl)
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

	entry := mutationLease{
		intentID:   intentID,
		acquiredAt: now,
		lastBeat:   now,
	}
	g.leases[key] = entry
	return true, buildLeaseStatus(chost, entry, now, ttl)
}

// AcquireMutationLeasesStatus acquires the per-(taskID, host) mutation leases
// for all hosts atomically under a single lock. If any host is held by another
// non-stale intent, no new leases are acquired and the first conflicting host
// and its LeaseStatus are returned. Already-held leases for intentID are left
// intact.
func (g *StatefulTargetGuard) AcquireMutationLeasesStatus(taskID string, hosts []string, intentID int64) (bool, string, LeaseStatus) {
	if g == nil || taskID == "" || intentID <= 0 || len(hosts) == 0 {
		return true, "", LeaseStatus{}
	}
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
		entry, ok := g.leases[key]
		if !ok || entry.intentID == 0 || entry.intentID == intentID {
			continue
		}
		beatAge := nonNegDuration(now.Sub(entry.lastBeat))
		if beatAge < ttl {
			return false, chost, buildLeaseStatus(chost, entry, now, ttl)
		}
	}

	var last LeaseStatus
	for _, chost := range chosts {
		key := taskID + "\x00" + chost
		if entry, ok := g.leases[key]; ok && entry.intentID != 0 {
			if entry.intentID == intentID {
				entry.lastBeat = now
				g.leases[key] = entry
				last = buildLeaseStatus(chost, entry, now, ttl)
				continue
			}
			heldAge := nonNegDuration(now.Sub(entry.acquiredAt))
			beatAge := nonNegDuration(now.Sub(entry.lastBeat))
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
		entry := mutationLease{
			intentID:   intentID,
			acquiredAt: now,
			lastBeat:   now,
		}
		g.leases[key] = entry
		last = buildLeaseStatus(chost, entry, now, ttl)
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
	if !StatefulGuardEnabled() || g == nil || taskID == "" || chost == "" {
		ttlS := int64(StatefulLeaseTTL() / time.Second)
		if g != nil {
			ttlS = int64(g.EffectiveTTL() / time.Second)
		}
		return WaitLeaseResult{
			Acquired:       true,
			Host:           chost,
			HolderIntentID: intentID,
			TTLSeconds:     ttlS,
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
			WaitedSeconds:           elapsedSeconds(),
			LastHeartbeatAgeSeconds: st.LastHeartbeatAgeSeconds,
			TTLSeconds:              st.TTLSeconds,
			Stale:                   st.Stale,
		}
	}

	tryOnce := func() (WaitLeaseResult, bool) {
		if intentID > 0 {
			ok, st := g.acquireMutationLeaseStatusCtx(ctx, taskID, chost, intentID)
			return WaitLeaseResult{
				Acquired:                ok,
				Host:                    chost,
				HolderIntentID:          st.HolderIntentID,
				WaitedSeconds:           elapsedSeconds(),
				LastHeartbeatAgeSeconds: st.LastHeartbeatAgeSeconds,
				TTLSeconds:              st.TTLSeconds,
				Stale:                   st.Stale,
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

// StartStatefulHeartbeat keeps the actor's mutation leases fresh while a long
// operation is in flight. The returned stop function must be called when the
// operation finishes; it does nothing when the guard or actor is absent.
func StartStatefulHeartbeat(ctx context.Context) func() {
	noop := func() {}
	if !StatefulGuardEnabled() {
		return noop
	}
	g := StatefulGuardFromContext(ctx)
	actor, ok := StatefulActorFromContext(ctx)
	if g == nil || !ok {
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
		})
	}
}

// TouchStatefulHeartbeat refreshes the lease heartbeat for the actor on ctx if
// both guard and actor are present and the stateful guard is enabled.
func TouchStatefulHeartbeat(ctx context.Context) {
	if !StatefulGuardEnabled() {
		return
	}
	g := StatefulGuardFromContext(ctx)
	actor, ok := StatefulActorFromContext(ctx)
	if g == nil || !ok {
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

// ReleaseIntent releases all mutation leases held by (taskID, intentID).
func (g *StatefulTargetGuard) ReleaseIntent(taskID string, intentID int64) {
	if g == nil || taskID == "" || intentID <= 0 {
		return
	}
	prefix := taskID + "\x00"
	g.mu.Lock()
	for k, entry := range g.leases {
		if strings.HasPrefix(k, prefix) && entry.intentID == intentID {
			delete(g.leases, k)
		}
	}
	g.mu.Unlock()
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
	// A short flag takes its value attached or separate (-d@body.json, -d'{}').
	// --json, curl -T/--upload-file and wget's --post-data/--post-file send a
	// body too.
	mutatingBodyFlagRe = regexp.MustCompile(`(?:^|\s)(?:-d|-F|--data[\w-]*|--json|--form[\w-]*|--upload-file|--post-data|--post-file)(?:[\s=@'"{\\]|$)`)
	// curl also takes the value fully attached, with no separator at all
	// (-dfoo=1, -Tshell.php, -Ffile=@payload). Among curl's short flags only d, F
	// and T send a body, and each is the only flag with that letter, so the
	// letter right after the dash is unambiguous; a value that merely contains a
	// d, F or T (-Dheaders.txt) is not. Only curl parses these as values: wget's
	// -T is a timeout, so this stays scoped to a curl invocation.
	curlAttachedBodyRe   = regexp.MustCompile(`\bcurl\b[^;&|]*\s-[dFT]`)
	mutatingScriptCallRe = regexp.MustCompile(`(?i)(?:\.(?:post|put|patch|delete)\s*\(|http\.Post|method\s*[=:]\s*["'](?:POST|PUT|PATCH|DELETE)["']|urlopen\s*\([^)]*data\s*=)`)
	httpieMutatingRe     = regexp.MustCompile(`(?i)(?:^|[;&|]\s*)(?:https?|xh)\s+(?:--?[\w-]+(?:=\S+)?\s+)*(?:POST|PUT|PATCH|DELETE)\b`)
	scriptURLRe          = regexp.MustCompile(`(?i)https?://[^\s"'<>\\)\]]+`)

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
		"curl", "wget", "http", "https", "xh", "httpie",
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
		"curl", "wget", "http", "https", "xh", "httpie", "curlie",
		"grpcurl", "hurl", "fetch", "lwp-request",
		"ffuf", "wfuzz", "sqlmap",
	)
	httpieClientProgs = strSet("http", "https", "xh", "httpie")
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

func httpieArgsMutating(rest []callWord) bool {
	for _, w := range rest {
		if !w.Literal {
			continue
		}
		tok := w.Value
		if strings.HasPrefix(tok, "-") {
			continue
		}
		return isMutatingHTTPMethod(tok)
	}
	return false
}

// commandMatchesMutatingHTTP evaluates whether one parsed shell simple command
// (after unwrapping wrappers such as env/timeout/sudo/xargs/exec/busybox) issues
// a mutating HTTP request. Method/body CLI flags are only applied to HTTP client
// programs; script interpreters are checked for mutating HTTP API calls and
// embedded HTTP client invocations inside script payload arguments only.
func commandMatchesMutatingHTTP(prog string, rest []callWord, shallow string, stmt *syntax.Stmt, depth int) bool {
	p := strings.ToLower(strings.TrimSpace(prog))
	if p == "" {
		return textMatchesMutatingHTTP(shallow)
	}
	// libwww-perl's POST/PUT/DELETE programs send a mutating method by name, and
	// lwp-request takes it from -m/--method.
	if mutatingPerlLWP(p, rest) {
		return true
	}
	if httpClientProgs[p] {
		if httpieClientProgs[p] && httpieArgsMutating(rest) {
			return true
		}
		return mutatingMethodFlagRe.MatchString(shallow) ||
			mutatingBodyFlagRe.MatchString(shallow) ||
			curlAttachedBodyRe.MatchString(shallow) ||
			httpieMutatingRe.MatchString(shallow)
	}
	if isScriptInterpreter(p) {
		for _, payload := range extractScriptPayloads(p, rest, stmt) {
			if scriptPayloadMatchesMutatingHTTP(p, payload, depth) {
				return true
			}
		}
		return false
	}
	// find's -exec and GNU parallel's command list keep their child as a
	// separate argv, which the shell parser never descends into.
	return mutatingThroughExecWrapper(shallow)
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

func isCommandWrapperName(prog string) bool {
	switch prog {
	case "env", "timeout", "command", "nohup", "time", "nice", "sudo", "stdbuf", "xargs", "exec", "busybox":
		return true
	default:
		return false
	}
}

func scriptPayloadMatchesMutatingHTTP(prog, payload string, depth int) bool {
	if mutatingScriptCallRe.MatchString(payload) || oneLinerNamesMutatingCall(payload) || curlAttachedBodyRe.MatchString(payload) {
		return true
	}
	if depth >= 3 {
		return false
	}
	if prog == "pwsh" || prog == "powershell" {
		if _, subMut, _, subOK := classifyShellCommand(payload, depth+1); subOK && subMut {
			return true
		}
	}
	spans := extractScriptLiterals(payload)
	for _, sp := range spans {
		lit := strings.TrimSpace(sp.value)
		if lit == "" {
			continue
		}
		if _, subMut, _, subOK := classifyShellCommand(lit, depth+1); subOK {
			if subMut {
				return true
			}
			continue
		}
		// Fallback for partial shell strings inside script concatenation that fail bash parsing.
		fields := strings.Fields(lit)
		if len(fields) > 0 {
			words := make([]callWord, len(fields))
			for i, f := range fields {
				words[i] = callWord{Value: f, Literal: true}
			}
			uProg, uRest := unwrapSimpleCommand(words)
			if httpClientProgs[strings.ToLower(uProg)] && commandMatchesMutatingHTTP(uProg, uRest, lit, nil, depth+1) {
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
		firstTok := strings.ToLower(path.Base(first))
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
			group = append(group, callWord{Value: val, Literal: true})
			rawParts = append(rawParts, val)
		}
		if len(group) < 2 {
			continue
		}
		uProg, uRest := unwrapSimpleCommand(group)
		joined := strings.Join(rawParts, " ")
		if httpClientProgs[strings.ToLower(uProg)] && commandMatchesMutatingHTTP(uProg, uRest, joined, nil, depth+1) {
			return true
		}
	}
	return false
}

func textMatchesMutatingHTTP(text string) bool {
	return mutatingMethodFlagRe.MatchString(text) ||
		mutatingBodyFlagRe.MatchString(text) ||
		curlAttachedBodyRe.MatchString(text) ||
		mutatingScriptCallRe.MatchString(text) ||
		oneLinerNamesMutatingCall(text) ||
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

func unwrapSimpleCommand(words []callWord) (string, []callWord) {
	for len(words) > 0 {
		if !words[0].Literal {
			if words[0].word != nil && len(words[0].word.Parts) == 1 {
				if lit, ok := words[0].word.Parts[0].(*syntax.Lit); ok && path.Base(lit.Value) == "[" {
					return "[", words[1:]
				}
			}
			base, ok := programBase(words[0].word)
			if !ok {
				return "", words
			}
			return base, words[1:]
		}
		prog := path.Base(words[0].Value)
		rest := words[1:]
		switch prog {
		case "env":
			i := 0
			for i < len(rest) {
				if rest[i].AssignLike {
					i++
					continue
				}
				if !rest[i].Literal {
					break
				}
				tok := rest[i].Value
				if tok == "--" {
					i++
					break
				}
				if tok == "-u" || tok == "-C" || tok == "--unset" || tok == "--chdir" {
					i += 2
					continue
				}
				if strings.HasPrefix(tok, "-") {
					i++
					continue
				}
				break
			}
			words = rest[min(i, len(rest)):]
		case "timeout":
			i := 0
			for i < len(rest) && rest[i].Literal {
				tok := rest[i].Value
				if tok == "--" {
					i++
					break
				}
				if tok == "-k" || tok == "-s" || tok == "--kill-after" || tok == "--signal" {
					i += 2
					continue
				}
				if strings.HasPrefix(tok, "-") {
					i++
					continue
				}
				break
			}
			// Skip timeout duration argument.
			if i < len(rest) {
				i++
			}
			words = rest[min(i, len(rest)):]
		case "command", "nohup", "time":
			i := 0
			for i < len(rest) && rest[i].Literal && strings.HasPrefix(rest[i].Value, "-") {
				if rest[i].Value == "--" {
					i++
					break
				}
				i++
			}
			words = rest[min(i, len(rest)):]
		case "nice":
			i := 0
			for i < len(rest) && rest[i].Literal {
				tok := rest[i].Value
				if tok == "-n" || tok == "--adjustment" {
					i += 2
					continue
				}
				if strings.HasPrefix(tok, "-") {
					i++
					continue
				}
				break
			}
			words = rest[min(i, len(rest)):]
		case "sudo":
			i := 0
			for i < len(rest) && rest[i].Literal {
				tok := rest[i].Value
				if tok == "--" {
					i++
					break
				}
				if tok == "-u" || tok == "-g" || tok == "-C" || tok == "-p" || tok == "-h" {
					i += 2
					continue
				}
				if strings.HasPrefix(tok, "-") {
					i++
					continue
				}
				break
			}
			words = rest[min(i, len(rest)):]
		case "stdbuf":
			i := 0
			for i < len(rest) && rest[i].Literal {
				tok := rest[i].Value
				if tok == "-i" || tok == "-o" || tok == "-e" {
					i += 2
					continue
				}
				if strings.HasPrefix(tok, "-") {
					i++
					continue
				}
				break
			}
			words = rest[min(i, len(rest)):]
		case "exec":
			i := 0
			for i < len(rest) && rest[i].Literal {
				tok := rest[i].Value
				if tok == "--" {
					i++
					break
				}
				if tok == "-a" {
					i += 2
					continue
				}
				if strings.HasPrefix(tok, "-") {
					i++
					continue
				}
				break
			}
			if i >= len(rest) {
				return prog, rest
			}
			words = rest[min(i, len(rest)):]
		case "busybox":
			if len(rest) == 0 || (rest[0].Literal && strings.HasPrefix(rest[0].Value, "-")) {
				return prog, rest
			}
			words = rest
		case "xargs":
			i := 0
			for i < len(rest) && rest[i].Literal {
				tok := rest[i].Value
				if tok == "--" {
					i++
					break
				}
				switch tok {
				case "-a", "-d", "-E", "-I", "-L", "-n", "-P", "-s",
					"--arg-file", "--delimiter",
					"--max-lines", "--max-args", "--max-procs", "--max-chars",
					"--process-slot-var":
					i += 2
					continue
				}
				if strings.HasPrefix(tok, "-") {
					i++
					continue
				}
				break
			}
			if i >= len(rest) {
				return prog, rest
			}
			words = rest[min(i, len(rest)):]
		default:
			return prog, rest
		}
	}
	return "", nil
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
	return true, args[j:]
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
	if !isShellWrapper(prog) {
		return "", false
	}
	for i := 0; i < len(args); i++ {
		if !args[i].Literal {
			return "", false
		}
		tok := args[i].Value
		if tok == "--" {
			return "", false
		}
		if !strings.HasPrefix(tok, "-") {
			return "", false
		}
		if tok == "-c" || tok == "--command" {
			if i+1 < len(args) && args[i+1].Literal {
				return args[i+1].Value, true
			}
			return "", false
		}
		if val, ok := strings.CutPrefix(tok, "--command="); ok {
			return val, true
		}
		if tok == "-o" || tok == "-O" {
			i++
			continue
		}
		// Combined short flags like -ec or -lc.
		if !strings.HasPrefix(tok, "--") && strings.ContainsRune(tok[1:], 'c') {
			if i+1 < len(args) && args[i+1].Literal {
				return args[i+1].Value, true
			}
			return "", false
		}
	}
	return "", false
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
			sb.WriteByte('"')
			for _, qp := range p.Parts {
				switch qp.(type) {
				case *syntax.CmdSubst, *syntax.ProcSubst:
					continue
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
	if stmt == nil {
		return ""
	}
	var parts []string
	if call, ok := stmt.Cmd.(*syntax.CallExpr); ok {
		for _, a := range call.Assigns {
			if a.Name != nil && a.Value != nil {
				parts = append(parts, a.Name.Value+"="+renderWordShallow(a.Value))
			}
		}
		for _, w := range call.Args {
			parts = append(parts, renderWordShallow(w))
		}
	}
	for _, r := range stmt.Redirs {
		if r.Hdoc != nil {
			parts = append(parts, renderWordShallow(r.Hdoc))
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
func adbShellHTTPAction(remoteWords []callWord, depth int) (hosts []string, mutating bool) {
	if len(remoteWords) == 0 || depth > 3 {
		return nil, false
	}
	remoteCmd := joinRemoteWords(remoteWords)
	if strings.TrimSpace(remoteCmd) == "" {
		return nil, false
	}
	f, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(remoteCmd), "")
	if err != nil {
		// Unparseable inner shell (e.g. unmatched quotes in a deeplink URI):
		// only treat as HTTP if the first token is an HTTP/script client.
		prog, _ := unwrapSimpleCommand(remoteWords)
		if adbRemoteHTTPClients[prog] {
			var out []string
			extractHostsFromText(remoteCmd, func(h string) { out = append(out, h) })
			return out, textMatchesMutatingHTTP(remoteCmd)
		}
		return nil, false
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
		prog, rest := unwrapAndroidRemoteCommand(words)
		if payload, ok := extractShellDashCPayload(prog, rest); ok {
			subHosts, subMut := adbShellHTTPAction([]callWord{{Value: payload, Literal: true}}, depth+1)
			outHosts = append(outHosts, subHosts...)
			if subMut {
				mutating = true
			}
			return true
		}
		if payload, ok := extractEvalPayload(prog, rest); ok {
			subHosts, subMut := adbShellHTTPAction([]callWord{{Value: payload, Literal: true}}, depth+1)
			outHosts = append(outHosts, subHosts...)
			if subMut {
				mutating = true
			}
			return true
		}
		if adbRemoteHTTPClients[prog] {
			rendered := renderStmtShallow(stmt)
			extractHostsFromText(rendered, func(h string) { outHosts = append(outHosts, h) })
			if commandMatchesMutatingHTTP(prog, rest, rendered, stmt, depth) {
				mutating = true
			}
		}
		return true
	})
	return outHosts, mutating
}

// unwrapAndroidRemoteCommand strips common wrappers inside `adb shell`
// (`su`, `run-as`, `env`, `timeout`, etc.) to find the executed binary.
func unwrapAndroidRemoteCommand(words []callWord) (string, []callWord) {
	for len(words) > 0 {
		prog, rest := unwrapSimpleCommand(words)
		switch prog {
		case "su":
			i := 0
			for i < len(rest) && rest[i].Literal {
				tok := rest[i].Value
				if tok == "-c" && i+1 < len(rest) && rest[i+1].Literal {
					return "sh", []callWord{{Value: "-c", Literal: true}, rest[i+1]}
				}
				if tok == "0" || tok == "root" || strings.HasPrefix(tok, "-") {
					i++
					continue
				}
				break
			}
			words = rest[i:]
		case "run-as":
			// run-as <package> [--user <id>] <cmd...>
			i := 0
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
			words = rest[i:]
		default:
			return prog, rest
		}
	}
	return "", nil
}

// classifyShellCommand analyzes a shell command AST so Android adb/am/content
// invocations are not misclassified as HTTP mutations, while compound commands
// and nested HTTP invocations remain strictly classified.
func classifyShellCommand(cmd string, depth int) (hosts []string, mutating bool, skippedNonHTTP bool, ok bool) {
	if depth > 3 || strings.TrimSpace(cmd) == "" {
		return nil, false, false, false
	}
	f, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(cmd), "")
	if err != nil {
		return nil, false, false, false
	}

	var extraHosts []string
	var nonSkippedTexts []string

	syntax.Walk(f, func(n syntax.Node) bool {
		stmt, ok := n.(*syntax.Stmt)
		if !ok {
			return true
		}
		call, ok := stmt.Cmd.(*syntax.CallExpr)
		if !ok {
			return true
		}
		if len(call.Args) == 0 {
			// Assignment-only statement (e.g. OUT=$(adb ...) or URL=https://...).
			if shallow := renderStmtShallow(stmt); shallow != "" {
				nonSkippedTexts = append(nonSkippedTexts, shallow)
			}
			return true
		}
		words := make([]callWord, len(call.Args))
		for i, a := range call.Args {
			words[i] = callWordOf(a)
			words[i].word = a
		}
		prog, rest := unwrapSimpleCommand(words)

		if prog == "adb" {
			skippedNonHTTP = true
			if isShell, remote := adbShellRemoteWords(rest); isShell {
				subHosts, subMut := adbShellHTTPAction(remote, depth+1)
				extraHosts = append(extraHosts, subHosts...)
				if subMut {
					mutating = true
				}
			}
			return true
		}

		if isDirectAndroidCommand(prog, rest) {
			skippedNonHTTP = true
			return true
		}

		if payload, hasPayload := extractShellDashCPayload(prog, rest); hasPayload {
			subHosts, subMut, subSkipped, subOK := classifyShellCommand(payload, depth+1)
			if subOK {
				if subMut {
					mutating = true
				}
				if subSkipped {
					skippedNonHTTP = true
					extraHosts = append(extraHosts, subHosts...)
				} else if shallow := renderStmtShallow(stmt); shallow != "" {
					nonSkippedTexts = append(nonSkippedTexts, shallow)
				}
				return true
			}
		}

		if payload, hasPayload := extractEvalPayload(prog, rest); hasPayload {
			subHosts, subMut, subSkipped, subOK := classifyShellCommand(payload, depth+1)
			if subOK {
				if subMut {
					mutating = true
				}
				if subSkipped {
					skippedNonHTTP = true
					extraHosts = append(extraHosts, subHosts...)
				} else if shallow := renderStmtShallow(stmt); shallow != "" {
					nonSkippedTexts = append(nonSkippedTexts, shallow)
				}
				return true
			}
			if textMatchesMutatingHTTP(payload) {
				mutating = true
			}
		}

		shallow := renderStmtShallow(stmt)
		nonSkippedTexts = append(nonSkippedTexts, shallow)
		if commandMatchesMutatingHTTP(prog, rest, shallow, stmt, depth) {
			mutating = true
		}
		return true
	})

	if !skippedNonHTTP {
		return nil, mutating, false, true
	}

	// Collect hosts only from non-skipped parts of the AST and any inner HTTP
	// invocations inside adb shell / sh -c, plus loop word lists.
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
	for _, text := range nonSkippedTexts {
		extractHostsFromText(text, addHost)
	}
	syntax.Walk(f, func(n syntax.Node) bool {
		if wi, ok := n.(*syntax.WordIter); ok {
			for _, w := range wi.Items {
				extractHostsFromText(renderWordShallow(w), addHost)
			}
		}
		return true
	})
	return hosts, mutating, true, true
}

// statefulAction is the host classification of one HTTP-ish tool call. A
// mutating request only requires a baseline and mutation lease on the host it
// actually mutates; read-only requests in the same race are not charged.
type statefulAction struct {
	hosts         []string
	mutationHosts []string
	mutating      bool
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
		isPlaceholderItem := func(r wireRequestShape) bool {
			if strings.TrimSpace(r.URL) != "" || strings.TrimSpace(r.RawWire) != "" ||
				r.Body != "" || len(r.Headers) > 0 || strings.TrimSpace(r.TLSServerName) != "" ||
				(r.TimeoutMS > 0 && r.TimeoutMS != 5000) {
				return false
			}
			m := strings.ToUpper(strings.TrimSpace(r.Method))
			return m == "" || m == "GET"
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
		hasTopLevel := !isPlaceholderItem(topLevel)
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
	hosts, mutating := classifyHTTPActionOther(toolName, input, renderedText, explicitMethod)
	action := statefulAction{hosts: hosts, mutating: mutating}
	if mutating {
		action.mutationHosts = append([]string(nil), hosts...)
	}
	return action, nil
}

// ClassifyHTTPAction extracts target hosts and whether the action performs a
// mutating HTTP request across WebFetch, Bash/shell tools, and custom tools
// (including runScriptTool). RawHTTP/RaceHTTP are classified only from their
// declared URL fields; invalid wire input returns no hosts and mutating=true
// so legacy callers fail closed.
func ClassifyHTTPAction(toolName string, input json.RawMessage, renderedText string, explicitMethod string) (hosts []string, mutating bool) {
	action, err := classifyHTTPActionDetailed(toolName, input, renderedText, explicitMethod)
	if err != nil {
		return nil, true
	}
	return action.hosts, action.mutating
}

func classifyHTTPActionOther(toolName string, input json.RawMessage, renderedText string, explicitMethod string) (hosts []string, mutating bool) {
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
		return hosts, isMutatingHTTPMethod(explicitMethod)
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
		return hosts, isMutatingHTTPMethod(in.Method)
	}

	if cmd, isShell := extractShellCommandText(toolName, input, renderedText); isShell {
		astHosts, astMut, skippedNonHTTP, parsed := classifyShellCommand(cmd, 0)
		if parsed {
			if skippedNonHTTP {
				for _, h := range astHosts {
					addHost(h)
				}
				return hosts, astMut
			}
			if len(input) > 0 {
				for _, t := range ExtractTargets(toolName, input) {
					addHost(t.Host)
				}
			}
			if renderedText != "" {
				extractHostsFromText(renderedText, addHost)
			}
			return hosts, astMut
		}
	}

	if len(input) > 0 {
		for _, t := range ExtractTargets(toolName, input) {
			addHost(t.Host)
		}
	}
	if renderedText != "" {
		extractHostsFromText(renderedText, addHost)
	}
	text := renderedText
	if text == "" && len(input) > 0 {
		text = string(input)
	}
	mutating = textMatchesMutatingHTTP(text) || mutatingThroughExecWrapper(text)
	return hosts, mutating
}

// CheckStatefulTool enforces the pre-mutation baseline gate and per-(task, host)
// mutation lease using the StatefulTargetGuard and StatefulActor on ctx. Only
// hosts with a mutating request need a baseline or a lease.
func CheckStatefulTool(ctx context.Context, toolName string, input json.RawMessage, renderedText string, explicitMethod string) error {
	if !StatefulGuardEnabled() {
		return nil
	}
	g := StatefulGuardFromContext(ctx)
	actor, ok := StatefulActorFromContext(ctx)
	if g == nil || !ok {
		return nil
	}
	g.Heartbeat(actor.TaskID, actor.IntentID)
	action, err := classifyHTTPActionDetailed(toolName, input, renderedText, explicitMethod)
	if err != nil {
		return fmt.Errorf("cannot verify %s request for stateful execution: %w", toolName, err)
	}
	if len(action.mutationHosts) == 0 {
		return nil
	}
	for _, h := range action.mutationHosts {
		if !g.HasBaseline(actor.TaskID, h) {
			return fmt.Errorf("pre-mutation baseline required for host %s: perform a read-only GET baseline before mutating state", h)
		}
	}
	if acquired, conflictHost, st := g.AcquireMutationLeasesStatus(actor.TaskID, action.mutationHosts, actor.IntentID); !acquired {
		return fmt.Errorf(
			"mutation lease for host %s is held by intent #%d (held %ds, last heartbeat %ds ago, ttl %ds); "+
				"call lease_status or wait_for_lease (never sleep in Bash), do read-only work on this host, or report blocked if it remains stuck",
			conflictHost, st.HolderIntentID, st.AgeSeconds, st.LastHeartbeatAgeSeconds, st.TTLSeconds,
		)
	}
	return nil
}

// CheckStatefulBaseline enforces only the pre-mutation baseline check. Wire
// tools use it in the pre-tool hook so a malformed or later rejected call
// cannot acquire a host lease before the tool validates batch shape and egress;
// the tool handler runs CheckStatefulTool after validation and acquires leases.
func CheckStatefulBaseline(ctx context.Context, toolName string, input json.RawMessage, renderedText string, explicitMethod string) error {
	if !StatefulGuardEnabled() {
		return nil
	}
	g := StatefulGuardFromContext(ctx)
	actor, ok := StatefulActorFromContext(ctx)
	if g == nil || !ok {
		return nil
	}
	g.Heartbeat(actor.TaskID, actor.IntentID)
	action, err := classifyHTTPActionDetailed(toolName, input, renderedText, explicitMethod)
	if err != nil {
		return fmt.Errorf("cannot verify %s request for stateful execution: %w", toolName, err)
	}
	for _, h := range action.mutationHosts {
		if !g.HasBaseline(actor.TaskID, h) {
			return fmt.Errorf("pre-mutation baseline required for host %s: perform a read-only GET baseline before mutating state", h)
		}
	}
	return nil
}

// RecordStatefulReadOnly records a baseline snapshot for each host touched by a
// completed non-mutating HTTP call, and refreshes the holder's heartbeat.
func RecordStatefulReadOnly(ctx context.Context, toolName string, input json.RawMessage, renderedText string, explicitMethod string) {
	if !StatefulGuardEnabled() {
		return
	}
	g := StatefulGuardFromContext(ctx)
	actor, ok := StatefulActorFromContext(ctx)
	if g == nil || !ok {
		return
	}
	g.Heartbeat(actor.TaskID, actor.IntentID)
	action, err := classifyHTTPActionDetailed(toolName, input, renderedText, explicitMethod)
	if err != nil || action.mutating || len(action.hosts) == 0 {
		return
	}
	for _, h := range action.hosts {
		g.RecordBaseline(actor.TaskID, h)
	}
}
