package server

import (
	"container/heap"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"
)

// Login attempts are limited per client bucket, never per account: a per-account
// lockout would let anyone lock the admin out by failing on purpose.
const (
	loginMaxAttempts       = 10               // attempts allowed per client bucket per window
	loginWindow            = time.Minute      // the counting window
	loginBaseBlock         = time.Minute      // length of the first block
	loginMaxBlock          = 15 * time.Minute // cap on the block; an entry idle this long is dropped
	loginSweepEvery        = time.Minute      // how often stale entries are swept
	loginMaxEntries        = 10000            // hard cap on tracked buckets
	loginGlobalMaxAttempts = 60               // global attempt burst per window across all buckets
	loginGlobalRefillCost  = loginWindow / loginGlobalMaxAttempts
	loginGlobalWaitGrace   = 5 * time.Second // grace window for a throttled bucket to claim its retry turn
)

type loginEntry struct {
	key           string
	attempts      int
	windowStart   time.Time
	blockedUntil  time.Time
	block         time.Duration // current block length; doubles on every new block or blocked attempt
	lastSeen      time.Time
	unblockedIdx  int
	inUnblocked   bool
	blockedIdx    int
	inBlocked     bool
	waitTier      uint8 // 0 = not waiting, 1 = throttled once, 2 = confirmed retry waiter
	waitAttempts  int   // snapshot of attempts while tracked as a waiter
	waitSeq       uint64
	waitNextRetry time.Time
	waitUntil     time.Time
	waitHeapIdx   int
	inWaitHeap    bool
	waitPrev      *loginEntry
	waitNext      *loginEntry
}

type unblockedLoginHeap []*loginEntry

func (h unblockedLoginHeap) Len() int           { return len(h) }
func (h unblockedLoginHeap) Less(i, j int) bool { return h[i].lastSeen.Before(h[j].lastSeen) }
func (h unblockedLoginHeap) Swap(i, j int) {
	h[i], h[j] = h[j], h[i]
	h[i].unblockedIdx = i
	h[j].unblockedIdx = j
}
func (h *unblockedLoginHeap) Push(x any) {
	e := x.(*loginEntry)
	e.unblockedIdx = len(*h)
	e.inUnblocked = true
	*h = append(*h, e)
}
func (h *unblockedLoginHeap) Pop() any {
	old := *h
	n := len(old)
	e := old[n-1]
	old[n-1] = nil
	e.unblockedIdx = -1
	e.inUnblocked = false
	*h = old[:n-1]
	return e
}

type blockedLoginHeap []*loginEntry

func (h blockedLoginHeap) Len() int           { return len(h) }
func (h blockedLoginHeap) Less(i, j int) bool { return h[i].blockedUntil.Before(h[j].blockedUntil) }
func (h blockedLoginHeap) Swap(i, j int) {
	h[i], h[j] = h[j], h[i]
	h[i].blockedIdx = i
	h[j].blockedIdx = j
}
func (h *blockedLoginHeap) Push(x any) {
	e := x.(*loginEntry)
	e.blockedIdx = len(*h)
	e.inBlocked = true
	*h = append(*h, e)
}
func (h *blockedLoginHeap) Pop() any {
	old := *h
	n := len(old)
	e := old[n-1]
	old[n-1] = nil
	e.blockedIdx = -1
	e.inBlocked = false
	*h = old[:n-1]
	return e
}

type waiterExpiryHeap []*loginEntry

func (h waiterExpiryHeap) Len() int           { return len(h) }
func (h waiterExpiryHeap) Less(i, j int) bool { return h[i].waitUntil.Before(h[j].waitUntil) }
func (h waiterExpiryHeap) Swap(i, j int) {
	h[i], h[j] = h[j], h[i]
	h[i].waitHeapIdx = i
	h[j].waitHeapIdx = j
}
func (h *waiterExpiryHeap) Push(x any) {
	e := x.(*loginEntry)
	e.waitHeapIdx = len(*h)
	e.inWaitHeap = true
	*h = append(*h, e)
}
func (h *waiterExpiryHeap) Pop() any {
	old := *h
	n := len(old)
	e := old[n-1]
	old[n-1] = nil
	e.waitHeapIdx = -1
	e.inWaitHeap = false
	*h = old[:n-1]
	return e
}

// loginBucketKey maps a client IP to its rate-limit bucket key. IPv6 clients
// are bucketed by /64 so rotating host bits within one allocation cannot
// bypass the limit; IPv4-mapped IPv6 addresses are unmapped to IPv4 /32, and
// IPv6 zones are stripped. Non-IP keys (such as token buckets) pass through.
func loginBucketKey(ip string) string {
	if strings.HasPrefix(ip, pwdLimitTokenPrefix) {
		return ip
	}
	addr, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil {
		return ip
	}
	addr = addr.Unmap().WithZone("")
	if addr.Is6() {
		return netip.PrefixFrom(addr, 64).Masked().String()
	}
	return addr.String()
}

// loginLimiter counts login attempts per client bucket (IPv4 /32 or IPv6 /64)
// and enforces a global token-bucket budget across all buckets. Past
// loginMaxAttempts in one loginWindow the bucket is blocked for loginBaseBlock;
// every attempt while blocked, and every later block, doubles the block up to
// loginMaxBlock. When the global budget is exhausted, attempts receive a short
// bounded wait so distributed guessing slows down without locking out
// legitimate operators. State is in memory only and swept of idle entries, so
// a restart clears it.
type loginLimiter struct {
	mu               sync.Mutex
	now              func() time.Time
	entries          map[string]*loginEntry
	unblocked        unblockedLoginHeap
	blocked          blockedLoginHeap
	lastSweep        time.Time
	globalBudget     time.Duration
	globalLastRefill time.Time
	waitSeq          uint64
	waitExpiry       waiterExpiryHeap
	tier1Count       [loginMaxAttempts]int
	tier2Count       [loginMaxAttempts]int
	tier2Head        [loginMaxAttempts]*loginEntry
	tier2Tail        [loginMaxAttempts]*loginEntry
}

func newLoginLimiter(now func() time.Time) *loginLimiter {
	return &loginLimiter{
		now:          now,
		entries:      map[string]*loginEntry{},
		globalBudget: loginWindow,
	}
}

func (l *loginLimiter) refillGlobalLocked(now time.Time) {
	if l.globalLastRefill.IsZero() {
		l.globalLastRefill = now
		return
	}
	if elapsed := now.Sub(l.globalLastRefill); elapsed > 0 {
		l.globalBudget = min(l.globalBudget+elapsed, loginWindow)
	}
	l.globalLastRefill = now
}

func (l *loginLimiter) unlinkTier2Locked(e *loginEntry) {
	a := e.waitAttempts
	if e.waitPrev != nil {
		e.waitPrev.waitNext = e.waitNext
	} else {
		l.tier2Head[a] = e.waitNext
	}
	if e.waitNext != nil {
		e.waitNext.waitPrev = e.waitPrev
	} else {
		l.tier2Tail[a] = e.waitPrev
	}
	e.waitPrev = nil
	e.waitNext = nil
	l.tier2Count[a]--
}

func (l *loginLimiter) appendTier2Locked(e *loginEntry, attempts int) {
	e.waitAttempts = attempts
	e.waitPrev = l.tier2Tail[attempts]
	e.waitNext = nil
	if l.tier2Tail[attempts] != nil {
		l.tier2Tail[attempts].waitNext = e
	} else {
		l.tier2Head[attempts] = e
	}
	l.tier2Tail[attempts] = e
	l.tier2Count[attempts]++
}

func (l *loginLimiter) removeWaiterLocked(e *loginEntry) {
	if e.waitTier == 0 {
		return
	}
	switch e.waitTier {
	case 1:
		l.tier1Count[e.waitAttempts]--
	case 2:
		l.unlinkTier2Locked(e)
	}
	if e.inWaitHeap {
		heap.Remove(&l.waitExpiry, e.waitHeapIdx)
	}
	e.waitTier = 0
	e.waitAttempts = 0
	e.waitSeq = 0
	e.waitNextRetry = time.Time{}
	e.waitUntil = time.Time{}
}

func (l *loginLimiter) expireWaitersLocked(now time.Time) {
	for len(l.waitExpiry) > 0 && !now.Before(l.waitExpiry[0].waitUntil) {
		l.removeWaiterLocked(l.waitExpiry[0])
	}
}

func (l *loginLimiter) syncWaiterAttemptsLocked(e *loginEntry) {
	if e.waitTier == 0 || e.waitAttempts == e.attempts {
		return
	}
	switch e.waitTier {
	case 1:
		l.tier1Count[e.waitAttempts]--
		e.waitAttempts = e.attempts
		l.tier1Count[e.waitAttempts]++
	case 2:
		l.unlinkTier2Locked(e)
		l.waitSeq++
		e.waitSeq = l.waitSeq
		l.appendTier2Locked(e, e.attempts)
	}
}

// waitersAheadLocked counts other live globally-throttled buckets with strictly
// higher fair-admission priority than e (capped at loginGlobalMaxAttempts).
// Buckets with fewer admitted attempts in the current window always go first;
// within the same attempt count, confirmed retrying waiters (waitTier == 2)
// are served in FIFO order ahead of new or first-throttled callers.
func (l *loginLimiter) waitersAheadLocked(e *loginEntry) int {
	ahead := 0
	for a := 0; a < e.attempts; a++ {
		ahead += l.tier1Count[a] + l.tier2Count[a]
		if ahead >= loginGlobalMaxAttempts {
			return loginGlobalMaxAttempts
		}
	}
	if e.waitTier < 2 {
		ahead += l.tier2Count[e.attempts]
		if ahead >= loginGlobalMaxAttempts {
			return loginGlobalMaxAttempts
		}
		return ahead
	}
	for cur := l.tier2Head[e.attempts]; cur != nil && cur != e; cur = cur.waitNext {
		ahead++
		if ahead >= loginGlobalMaxAttempts {
			return loginGlobalMaxAttempts
		}
	}
	return ahead
}

func (l *loginLimiter) recordWaiterLocked(e *loginEntry, now time.Time, wait time.Duration) {
	retryAt := now.Add(min(wait, loginGlobalRefillCost))
	until := now.Add(wait + loginGlobalWaitGrace)
	switch e.waitTier {
	case 0:
		e.waitTier = 1
		e.waitAttempts = e.attempts
		e.waitNextRetry = retryAt
		e.waitUntil = until
		l.tier1Count[e.waitAttempts]++
		heap.Push(&l.waitExpiry, e)
	case 1:
		if !now.Before(e.waitNextRetry) {
			l.tier1Count[e.waitAttempts]--
			e.waitTier = 2
			l.waitSeq++
			e.waitSeq = l.waitSeq
			l.appendTier2Locked(e, e.attempts)
			e.waitNextRetry = time.Time{}
		}
		if until.After(e.waitUntil) {
			e.waitUntil = until
			heap.Fix(&l.waitExpiry, e.waitHeapIdx)
		}
	case 2:
		if until.After(e.waitUntil) {
			e.waitUntil = until
			heap.Fix(&l.waitExpiry, e.waitHeapIdx)
		}
	}
}

func (l *loginLimiter) promoteExpiredBlocksLocked(now time.Time) {
	for len(l.blocked) > 0 && !now.Before(l.blocked[0].blockedUntil) {
		e := heap.Pop(&l.blocked).(*loginEntry)
		if !e.inUnblocked {
			heap.Push(&l.unblocked, e)
		}
	}
}

func (l *loginLimiter) setBlockedLocked(e *loginEntry) {
	l.removeWaiterLocked(e)
	if e.inUnblocked {
		heap.Remove(&l.unblocked, e.unblockedIdx)
	}
	if e.inBlocked {
		heap.Fix(&l.blocked, e.blockedIdx)
	} else {
		heap.Push(&l.blocked, e)
	}
}

func (l *loginLimiter) setUnblockedLocked(e *loginEntry) {
	if e.inBlocked {
		heap.Remove(&l.blocked, e.blockedIdx)
	}
	if e.inUnblocked {
		heap.Fix(&l.unblocked, e.unblockedIdx)
	} else {
		heap.Push(&l.unblocked, e)
	}
}

// allow records one attempt from ip. It returns 0 when the attempt may go on,
// otherwise how long the caller must wait.
func (l *loginLimiter) allow(ip string) time.Duration {
	key := loginBucketKey(ip)
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	l.sweep(now)
	e := l.entries[key]
	if e == nil {
		if len(l.entries) >= loginMaxEntries {
			l.evictOldest()
		}
		e = &loginEntry{key: key, windowStart: now, lastSeen: now}
		l.entries[key] = e
		heap.Push(&l.unblocked, e)
	} else if e.key == "" {
		e.key = key
	}
	e.lastSeen = now
	if now.Before(e.blockedUntil) {
		e.block = min(2*e.block, loginMaxBlock)
		e.blockedUntil = now.Add(e.block)
		l.setBlockedLocked(e)
		return e.block
	}
	l.setUnblockedLocked(e)
	if now.Sub(e.windowStart) >= loginWindow {
		e.attempts, e.windowStart = 0, now
	}
	if e.attempts >= loginMaxAttempts {
		if e.block == 0 {
			e.block = loginBaseBlock
		} else {
			e.block = min(2*e.block, loginMaxBlock)
		}
		e.blockedUntil = now.Add(e.block)
		e.attempts, e.windowStart = 0, now
		l.setBlockedLocked(e)
		return e.block
	}
	// Charge the global token bucket for client buckets (skipping token sub-keys
	// so passwordChangeWait does not double-charge a single request). Reserve
	// replenished units for higher-priority waiting buckets so sustained
	// competing traffic cannot starve an unrelated operator's retry.
	if !strings.HasPrefix(key, pwdLimitTokenPrefix) {
		l.refillGlobalLocked(now)
		l.expireWaitersLocked(now)
		l.syncWaiterAttemptsLocked(e)
		ahead := l.waitersAheadLocked(e)
		needed := time.Duration(ahead+1) * loginGlobalRefillCost
		if l.globalBudget < needed {
			wait := min(needed-l.globalBudget, loginWindow)
			l.recordWaiterLocked(e, now, wait)
			return wait
		}
		l.globalBudget -= loginGlobalRefillCost
		l.removeWaiterLocked(e)
	}
	e.attempts++
	return 0
}

// reset forgets ip, after a successful login. A blocked bucket never reaches
// the password check, so this only runs outside a block.
func (l *loginLimiter) reset(ip string) {
	key := loginBucketKey(ip)
	l.mu.Lock()
	defer l.mu.Unlock()
	e := l.entries[key]
	if e == nil {
		return
	}
	l.removeWaiterLocked(e)
	if e.inUnblocked {
		heap.Remove(&l.unblocked, e.unblockedIdx)
	}
	if e.inBlocked {
		heap.Remove(&l.blocked, e.blockedIdx)
	}
	delete(l.entries, key)
}

// sweep drops entries idle for loginMaxBlock, at most once per loginSweepEvery.
// Such an entry is never blocked: a block ends at most loginMaxBlock after the
// attempt that set it.
func (l *loginLimiter) sweep(now time.Time) {
	if now.Sub(l.lastSweep) < loginSweepEvery {
		return
	}
	l.lastSweep = now
	if len(l.unblocked)+len(l.blocked) == len(l.entries) {
		l.promoteExpiredBlocksLocked(now)
		for len(l.unblocked) > 0 && now.Sub(l.unblocked[0].lastSeen) >= loginMaxBlock {
			e := heap.Pop(&l.unblocked).(*loginEntry)
			l.removeWaiterLocked(e)
			delete(l.entries, e.key)
		}
		return
	}
	for ip, e := range l.entries {
		if now.Sub(e.lastSeen) >= loginMaxBlock {
			l.removeWaiterLocked(e)
			if e.inUnblocked {
				heap.Remove(&l.unblocked, e.unblockedIdx)
			}
			if e.inBlocked {
				heap.Remove(&l.blocked, e.blockedIdx)
			}
			delete(l.entries, ip)
		}
	}
}

// evictOldest drops the least recently seen entry that is not inside a block.
// A block that is still running stays, so filling the map cannot clear an
// active lockout. When every entry is blocked, the one whose block ends soonest
// is the one that goes.
func (l *loginLimiter) evictOldest() {
	now := l.now()
	if len(l.unblocked)+len(l.blocked) == len(l.entries) {
		l.promoteExpiredBlocksLocked(now)
		if len(l.unblocked) > 0 {
			e := heap.Pop(&l.unblocked).(*loginEntry)
			l.removeWaiterLocked(e)
			delete(l.entries, e.key)
			return
		}
		if len(l.blocked) > 0 {
			e := heap.Pop(&l.blocked).(*loginEntry)
			l.removeWaiterLocked(e)
			delete(l.entries, e.key)
			return
		}
		return
	}
	var oldest string
	var at time.Time
	found := false
	for ip, e := range l.entries {
		if now.Before(e.blockedUntil) {
			continue
		}
		if !found || e.lastSeen.Before(at) {
			oldest, at, found = ip, e.lastSeen, true
		}
	}
	if !found {
		var until time.Time
		for ip, e := range l.entries {
			if oldest == "" || e.blockedUntil.Before(until) {
				oldest, until = ip, e.blockedUntil
			}
		}
	}
	if oldest != "" {
		if e := l.entries[oldest]; e != nil {
			l.removeWaiterLocked(e)
			if e.inUnblocked {
				heap.Remove(&l.unblocked, e.unblockedIdx)
			}
			if e.inBlocked {
				heap.Remove(&l.blocked, e.blockedIdx)
			}
		}
		delete(l.entries, oldest)
	}
}

// peerIP is the host part of the TCP peer address.
func peerIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// clientIP is the address login attempts are counted against. It is the TCP
// peer unless the peer is in trusted: then X-Forwarded-For is read from the
// right, past trusted hops, and the first untrusted hop is the client. Entries
// left of that hop come from the client itself and are never used, so a client
// cannot pick its own bucket. With trusted empty the header is ignored.
func clientIP(r *http.Request, trusted []netip.Prefix) string {
	peer := peerIP(r)
	addr, err := netip.ParseAddr(peer)
	if err != nil || !isTrusted(addr, trusted) {
		return peer
	}
	hops := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
	for _, raw := range slices.Backward(hops) {
		hop, err := netip.ParseAddr(strings.TrimSpace(raw))
		if err != nil {
			break // keep the last address a trusted proxy reported
		}
		addr = hop
		if !isTrusted(addr, trusted) {
			break
		}
	}
	return addr.Unmap().WithZone("").String()
}

func isTrusted(a netip.Addr, trusted []netip.Prefix) bool {
	a = a.Unmap().WithZone("")
	for _, p := range trusted {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// ParseTrustedProxies parses ARTEX_TRUSTED_PROXIES: comma-separated CIDRs (a
// bare address means that one host). Empty means no trusted proxy.
func ParseTrustedProxies(s string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for f := range strings.SplitSeq(s, ",") {
		f = strings.TrimSpace(f)
		if f == "" {
			continue
		}
		if p, err := netip.ParsePrefix(f); err == nil {
			out = append(out, p.Masked())
			continue
		}
		a, err := netip.ParseAddr(f)
		if err != nil || a.Zone() != "" {
			return nil, fmt.Errorf("%q is not a CIDR or an IP address", f)
		}
		a = a.Unmap()
		out = append(out, netip.PrefixFrom(a, a.BitLen()))
	}
	return out, nil
}

// WithTrustedProxies sets the proxies whose X-Forwarded-For the login rate
// limit reads (see clientIP).
func WithTrustedProxies(p []netip.Prefix) Option {
	return func(s *Server) { s.trustedProxies = p }
}
