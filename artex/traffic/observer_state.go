package traffic

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unique"
)

// The planner reads the passive signals of every declared host at each round. A
// leadState keeps, for one task, the parsed rows of the newest exchanges of these
// hosts, so that a round only reads what was recorded since the last one. The
// database is the source: exchanges without a task, rewritten and imported ones and
// those of an earlier run are in it, and none of them passes an observer.
//
// One goroutine per task catches up with the database, on demand, and ends when it
// has. A read waits for it within its context and folds what is there.
const (
	leadTaskBytes = 64 << 20
	leadAllBytes  = 128 << 20
	leadMaxStates = 64
	// Rows are parsed in small groups: each has bodies of up to 256 KiB.
	leadParseGroup = 32

	// New traffic is parsed a little later and at most a tenth of the time.
	leadWakeDelay  = time.Second
	leadPauseShare = 9
	// Nothing is parsed ahead for a task that no planner has read for this long.
	leadIdle = 30 * time.Minute

	leadRowBytes    = 1200 // of a row without its lists and texts
	leadWindowBytes = 128  // one host-port window and its map entry, without its key strings or refs
	leadRefBytes    = 32   // one leadRef entry in a window slice
)

// SignalTarget is one host that a task declares, with its subdomains when it is a
// domain.
type SignalTarget struct {
	Host              string
	IncludeSubdomains bool
}

var (
	errLeadsClosed  = errors.New("traffic store is closed")
	errLeadsEvicted = errors.New("task lead state was evicted")
)

// leadStore holds the states of all tasks. Its mutex covers the schedule and the
// sizes, never a query, and is not taken together with that of a state.
type leadStore struct {
	t      *Traffic
	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	mu     sync.Mutex
	closed bool
	states map[int64]*leadState

	// The bounds, and a hook that tests set: it sees the rows of each body query.
	taskBytes, allBytes, maxStates int
	wakeDelay                      time.Duration
	beforeParse                    func(ctx context.Context, rowIDs []int64)
}

type leadState struct {
	store  *leadStore
	taskID string

	// Under store.mu. asked counts the reads and wakes, served is the last of them
	// that a finished run has covered. active pins the state against eviction while
	// callers hold it; evicted prevents an evicted state from starting untracked work.
	readAt        time.Time
	bytes         int
	active        int
	evicted       bool
	running       bool
	asked, served uint64
	read          uint64        // the last of asked that was a read
	err           error         // of the run that ended last
	kick          chan struct{} // a read cuts a pause short
	rest          time.Time     // until then nothing is parsed ahead
	done          chan struct{} // closed at the end of a run
	cancel        context.CancelFunc

	mu      sync.Mutex
	gen     uint64 // of the signal cache when the rows were read
	targets []leadTarget
	reindex bool   // the windows have to be built from the whole task
	cursor  int64  // rowid up to which they are
	covered uint64 // the last of asked whose exchanges are all in the windows
	hosts   map[leadWindowKey]*leadWindow
	version uint64
	size    int
	shared  map[any]int // texts of the rows and how many rows hold them
	floor   leadRef     // rows up to it were dropped for space
	warned  bool
	results map[leadTarget]*leadResult
}

type leadWindowKey struct {
	host, port string
}

func windowMetaSize(key leadWindowKey) int {
	return leadWindowBytes + len(key.host) + len(key.port)
}

type leadTarget struct {
	host, port string
	subdomains bool
}

func (lt leadTarget) matches(host, port string) bool {
	if lt.port != "" && port != lt.port {
		return false
	}
	return host == lt.host || lt.subdomains && strings.HasSuffix(host, "."+lt.host)
}

// leadRef is one exchange of a window. row is nil until it is parsed.
type leadRef struct {
	ts, rowID int64
	id        uint64
	row       *signalRow
}

func (r leadRef) newer(o leadRef) int {
	if r.ts != o.ts {
		if r.ts > o.ts {
			return -1
		}
		return 1
	}
	return int(max(-1, min(1, o.rowID-r.rowID)))
}

// leadWindow is the newest signalScanLimit exchanges of one host, newest first.
type leadWindow struct {
	refs    []leadRef
	version uint64
	heard   uint64 // the last of asked for which the messages of all its streams were read
}

func (w *leadWindow) hasStreams() bool {
	return slices.ContainsFunc(w.refs, func(r leadRef) bool { return r.row != nil && r.row.stream.ref != nil })
}

func (w *leadWindow) pending() int {
	n := 0
	for _, r := range w.refs {
		if r.row == nil {
			n++
		}
	}
	return n
}

func (w *leadWindow) hasStaleStateTwin(sessGen uint64) bool {
	for _, r := range w.refs {
		if r.row != nil && r.row.stateTwin != nil && r.row.stateTwin.sessGen != sessGen {
			return true
		}
	}
	return false
}

// leadResult is the last complete fold of one target. Nobody writes to it once it is
// in results.
type leadResult struct {
	version, oob, sess uint64
	signals            []PassiveSignal
	flows, ai, speed   []PassiveSignal
}

func newLeadStore(t *Traffic) *leadStore {
	s := &leadStore{t: t, states: map[int64]*leadState{}, taskBytes: leadTaskBytes, allBytes: leadAllBytes, maxStates: leadMaxStates, wakeDelay: leadWakeDelay}
	s.ctx, s.cancel = context.WithCancel(context.Background())
	return s
}

// close stops the goroutines and waits for them.
func (s *leadStore) close() {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.closed = true
	s.mu.Unlock()
	s.cancel()
	s.wg.Wait()
}

// TaskLeads returns the passive signals of the exchanges that the task or no task
// recorded with the targets, at most limit (and signalMaxLimit) for each host, and
// the leads across its exchanges (lead_flow.go). It waits for new traffic to be parsed
// until ctx ends. unfinished counts the targets that were not ready then: they answer
// with their last complete signals, or with those of the exchanges parsed so far.
func (t *Traffic) TaskLeads(ctx context.Context, taskID int64, targets []SignalTarget, limit int) (signals []PassiveSignal, unfinished int, err error) {
	if t == nil || t.db == nil || t.leads == nil {
		return nil, 0, errors.New("traffic store is not initialized")
	}
	var wanted []leadTarget
	for _, tgt := range targets {
		host, port, err := normalizeSearchHost(tgt.Host)
		if err != nil {
			continue
		}
		lt := leadTarget{host, port, tgt.IncludeSubdomains && net.ParseIP(host) == nil && port == ""}
		if !slices.Contains(wanted, lt) {
			wanted = append(wanted, lt)
		}
	}
	if len(wanted) == 0 {
		return nil, 0, nil
	}
	st, release, err := t.leads.acquire(taskID)
	if err != nil {
		return nil, 0, err
	}
	defer release()
	st.setTargets(wanted)
	ticket, err := st.catchUpWithin(ctx)

	taskIDs := []int64{taskID}
	store, oobGen := t.oob.Load(), uint64(0)
	if store != nil {
		oobGen = store.Generation()
	}
	var flows, ai, speed []PassiveSignal
	for _, tgt := range wanted {
		display := tgt.host
		if tgt.port != "" {
			display = net.JoinHostPort(tgt.host, tgt.port)
		}
		res, ready := st.result(tgt, display, ticket, oobGen, oobPassiveSignals(store, taskIDs, tgt.host, tgt.port, tgt.subdomains, display))
		if !ready {
			unfinished++
		}
		signals = append(signals, firstOfEachHost(res.signals, limit)...)
		flows, ai, speed = append(flows, res.flows...), append(ai, res.ai...), append(speed, res.speed...)
	}
	signals = append(signals, capLeads(flows, flowLeadMax)...)
	signals = append(signals, capLeads(ai, aiLeadMax)...)
	return append(signals, capLeads(t.withoutKnownTiming(taskID, speed), speedLeadMax)...), unfinished, err
}

// firstOfEachHost returns the first limit signals of each host. A target can stand for
// many hosts, and one cut for all of them would hide the new leads of one behind the
// old ones of the others.
func firstOfEachHost(signals []PassiveSignal, limit int) []PassiveSignal {
	n := map[string]int{}
	var out []PassiveSignal
	for _, sig := range signals {
		if n[sig.Host]++; n[sig.Host] <= limit {
			out = append(out, sig)
		}
	}
	return out
}

// withoutKnownTiming leaves out the routes that the causal analyzer reports for their
// timing already.
func (t *Traffic) withoutKnownTiming(taskID int64, leads []PassiveSignal) []PassiveSignal {
	if len(leads) == 0 {
		return nil
	}
	bare := func(host string) string {
		host, _ = deceptionAuthorityParts(host)
		return host
	}
	known := map[string]bool{}
	for _, sig := range t.CausalSignalsForTask(taskID) {
		if sig.Kind == "TIMING_ANOMALY" {
			known[bare(sig.Host)+"|"+sig.Method+"|"+leadRoute(sig.Template)] = true
		}
	}
	return slices.DeleteFunc(leads, func(sig PassiveSignal) bool { return known[bare(sig.Host)+"|"+sig.Method+"|"+sig.Template] })
}

// capLeads merges the leads of overlapping targets and keeps the ones seen most.
func capLeads(leads []PassiveSignal, limit int) []PassiveSignal {
	byKey := map[string]*PassiveSignal{}
	for _, sig := range leads {
		if prev := byKey[sig.Key]; prev == nil || prev.Count < sig.Count {
			byKey[sig.Key] = &sig
		}
	}
	out := sortedLeads(byKey)
	return out[:min(len(out), limit)]
}

// state returns the state of a task for a read, and makes room for a new one.
func (s *leadStore) state(taskID int64) (*leadState, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, errLeadsClosed
	}
	st := s.states[taskID]
	if st == nil {
		st = &leadState{store: s, taskID: strconv.FormatInt(taskID, 10), kick: make(chan struct{}, 1), done: make(chan struct{}),
			hosts: map[leadWindowKey]*leadWindow{}, shared: map[any]int{}, results: map[leadTarget]*leadResult{}, reindex: true}
		s.states[taskID] = st
	}
	st.readAt = time.Now()
	s.evictLocked(st)
	return st, nil
}

// acquire pins the task's leadState against eviction until the returned release
// callback is invoked, preventing pre-start or mid-catchup eviction of live callers.
func (s *leadStore) acquire(taskID int64) (*leadState, func(), error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, nil, errLeadsClosed
	}
	st := s.states[taskID]
	if st == nil {
		st = &leadState{store: s, taskID: strconv.FormatInt(taskID, 10), kick: make(chan struct{}, 1), done: make(chan struct{}),
			hosts: map[leadWindowKey]*leadWindow{}, shared: map[any]int{}, results: map[leadTarget]*leadResult{}, reindex: true}
		s.states[taskID] = st
	}
	st.active++
	st.readAt = time.Now()
	s.evictLocked(st)
	release := func() {
		s.mu.Lock()
		st.active--
		st.readAt = time.Now()
		if st.active == 0 {
			s.evictLocked(st)
		}
		s.mu.Unlock()
	}
	return st, release, nil
}

// evictLocked drops the idle states read least recently, other than keep, until
// the rest is within the bounds. States pinned by active callers are never evicted.
func (s *leadStore) evictLocked(keep *leadState) {
	for {
		total := 0
		var oldest *leadState
		var oldestID int64
		for id, st := range s.states {
			total += st.bytes
			if st != keep && st.active == 0 && (oldest == nil || st.readAt.Before(oldest.readAt)) {
				oldest, oldestID = st, id
			}
		}
		if oldest == nil || total <= s.allBytes && len(s.states) <= s.maxStates {
			return
		}
		oldest.evicted = true
		delete(s.states, oldestID)
		if oldest.cancel != nil {
			oldest.cancel()
		}
	}
}

// wake has the states that a new exchange belongs to parse it ahead of the next
// planner round. It runs on the capture path: it only marks them.
func (s *leadStore) wake(taskID string) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, st := range s.states {
		if (taskID == "" || taskID == st.taskID) && time.Since(st.readAt) < leadIdle {
			st.asked++
			s.startLocked(st)
		}
	}
}

func (s *leadStore) startLocked(st *leadState) {
	if st.running || st.evicted || s.closed {
		return
	}
	st.running = true
	ctx, cancel := context.WithCancel(s.ctx)
	st.cancel = cancel
	s.wg.Go(func() {
		defer cancel()
		st.run(ctx)
	})
}

// catchUpWithin has the goroutine cover everything recorded until now and waits for
// it until ctx ends. The ticket it returns tells result what that was.
func (st *leadState) catchUpWithin(ctx context.Context) (ticket uint64, err error) {
	s := st.store
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return 0, errLeadsClosed
	}
	if st.evicted {
		s.mu.Unlock()
		return 0, errLeadsEvicted
	}
	st.active++
	st.asked++
	st.read = st.asked
	ticket = st.asked
	s.startLocked(st)
	select {
	case st.kick <- struct{}{}:
	default:
	}
	for st.running && st.served < ticket {
		done := st.done
		s.mu.Unlock()
		select {
		case <-done:
		case <-ctx.Done():
			s.mu.Lock()
			st.active--
			if st.active == 0 {
				s.evictLocked(st)
			}
			s.mu.Unlock()
			return ticket, nil
		}
		s.mu.Lock()
	}
	err = st.err
	st.active--
	if st.active == 0 {
		s.evictLocked(st)
	}
	s.mu.Unlock()
	return ticket, err
}

// run is the goroutine of a state.
func (st *leadState) run(ctx context.Context) {
	s := st.store
	for {
		s.mu.Lock()
		waiting, pause := st.read > st.served, max(s.wakeDelay, time.Until(st.rest))
		select {
		case <-st.kick: // of a read that is served, or is now
		default:
		}
		s.mu.Unlock()
		if !waiting {
			timer := time.NewTimer(pause)
			select {
			case <-timer.C:
			case <-st.kick:
			case <-ctx.Done():
			}
			timer.Stop()
		}
		s.mu.Lock()
		ticket, forRead := st.asked, st.read > st.served
		s.mu.Unlock()
		start := time.Now()
		err := st.catchUp(ctx, ticket, forRead)

		s.mu.Lock()
		st.rest = time.Now().Add(leadPauseShare * time.Since(start)) // also for the next goroutine
		st.err = err
		if err == nil {
			st.served = ticket
		}
		close(st.done)
		st.done = make(chan struct{})
		if err != nil || st.asked == ticket {
			st.running = false
			s.mu.Unlock()
			return
		}
		s.mu.Unlock()
	}
}

func (t *Traffic) signalCacheGeneration() uint64 {
	t.sigCacheMu.Lock()
	defer t.sigCacheMu.Unlock()
	return t.sigCacheGen
}

func (st *leadState) setTargets(targets []leadTarget) {
	st.mu.Lock()
	defer st.mu.Unlock()
	if slices.Equal(st.targets, targets) {
		return
	}
	st.targets, st.reindex, st.floor = targets, true, leadRef{}
	for tgt := range st.results {
		if !slices.Contains(targets, tgt) {
			delete(st.results, tgt)
		}
	}
}

// catchUp brings the windows up to date with the database and parses their rows,
// newest first and the hosts with the fewest left before the others. It starts again
// when traffic is deleted meanwhile. again repeats rows whose blob was missing or
// whose vault-dependent stateTwin parse predates the current SessionVault generation.
func (st *leadState) catchUp(ctx context.Context, ticket uint64, again bool) error {
	forRead := again
	for {
		if err := st.index(ctx, ticket); err != nil {
			return err
		}
		if again {
			again = false
			if err := st.refresh(ctx); err != nil {
				return err
			}
		}
		for {
			ids, gen := st.nextRows()
			if len(ids) == 0 {
				break
			}
			rows, err := st.parse(ctx, ids)
			if err != nil {
				return err
			}
			st.keep(rows, len(rows) < len(ids), gen)
		}
		curSessGen := st.store.t.Sessions().Generation()
		st.mu.Lock()
		staleVault := forRead && st.hasStaleStateTwinLocked(curSessGen)
		current := !st.reindex && st.gen == st.store.t.signalCacheGeneration() && !staleVault
		st.mu.Unlock()
		if staleVault {
			again = true
		}
		if current {
			return st.readStreams(ctx, ticket)
		}
	}
}

func (st *leadState) hasStaleStateTwinLocked(sessGen uint64) bool {
	for _, w := range st.hosts {
		if w.hasStaleStateTwin(sessGen) {
			return true
		}
	}
	return false
}

// readStreams reads the messages of the newest streams of each host again when one
// was added. A stream that the budget left out or cut short is for the next pass, and
// the one that waited longest comes first there. One that had the whole budget for
// itself is not read again.
func (st *leadState) readStreams(ctx context.Context, ticket uint64) error {
	t := st.store.t
	hosts := map[*leadWindow][]*signalRow{}
	st.mu.Lock()
	for _, w := range st.hosts {
		rows := make([]*signalRow, 0, len(w.refs))
		for _, r := range w.refs {
			rows = append(rows, r.row)
		}
		hosts[w] = newestStreams(rows)
	}
	st.mu.Unlock()
	for w, streams := range hosts {
		slices.SortStableFunc(streams, func(a, b *signalRow) int { return b.stream.waits - a.stream.waits })
		budget, all := streamSignalBytes, true
		for _, row := range streams {
			last, err := t.streamStamp(ctx, row.id)
			if err != nil {
				return err
			}
			if last == row.stream.last {
				continue
			}
			whole := budget == streamSignalBytes
			signals, err := t.streamSignals(ctx, *row.stream.ref, &budget)
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if budget == 0 && !whole {
				row.stream.waits++
				all = false
				continue
			}
			row.stream.waits = 0
			if err != nil {
				last = 0 // a stored message is missing: it may be back at the next pass
			}
			st.mu.Lock()
			if !slices.Equal(signals, row.stream.signals) {
				st.release(row)
				row.stream.signals = signals
				st.hold(row)
				w.version = st.nextVersion()
			}
			row.stream.last = last
			st.mu.Unlock()
		}
		if all {
			st.mu.Lock()
			w.heard = ticket
			st.mu.Unlock()
		}
	}
	st.bound()
	return nil
}

// refresh parses again the rows of the windows whose exchange can say more now
// than when it was read, or whose vault-dependent stateTwin parse predates the
// current SessionVault generation.
func (st *leadState) refresh(ctx context.Context) error {
	sessGen := st.store.t.Sessions().Generation()
	st.mu.Lock()
	gen := st.gen
	var ids []int64
	var staleVault map[int64]bool
	for _, w := range st.hosts {
		for _, r := range w.refs {
			if r.row == nil {
				continue
			}
			vaultChanged := r.row.stateTwin != nil && r.row.stateTwin.sessGen != sessGen
			if r.row.blobMissing || vaultChanged {
				ids = append(ids, r.rowID)
				if vaultChanged {
					if staleVault == nil {
						staleVault = map[int64]bool{}
					}
					staleVault[r.rowID] = true
				}
			}
		}
	}
	st.mu.Unlock()
	for group := range slices.Chunk(ids, leadParseGroup) {
		rows, err := st.parse(ctx, group)
		if err != nil {
			return err
		}
		gone := len(rows) < len(group)
		kept := slices.DeleteFunc(rows, func(r *signalRow) bool {
			return r.blobMissing && !staleVault[r.rowID]
		})
		st.keep(kept, gone, gen)
	}
	return nil
}

// index reads which exchanges the windows hold, without their bodies: the whole task
// the first time and after its targets changed, then only what was recorded since.
// Then the windows cover the reads and wakes up to ticket.
func (st *leadState) index(ctx context.Context, ticket uint64) error {
	t := st.store.t
	gen := t.signalCacheGeneration()
	st.mu.Lock()
	cleared := false
	if st.gen != gen {
		st.gen, st.reindex, st.cursor, st.floor = gen, true, 0, leadRef{}
		clear(st.hosts)
		clear(st.shared)
		clear(st.results)
		st.size = 0
		cleared = true
	}
	all, cursor, targets, floor := st.reindex, st.cursor, st.targets, st.floor
	st.mu.Unlock()
	if cleared {
		st.bound()
	}

	var last int64
	if err := t.db.QueryRowContext(ctx, `SELECT COALESCE(MAX(rowid), 0) FROM exchanges`).Scan(&last); err != nil {
		return err
	}
	if !all && last <= cursor {
		st.mu.Lock()
		st.covered = ticket
		st.mu.Unlock()
		return nil
	}
	q, args := leadIndexAll, []any{st.taskID, last}
	if !all {
		q, args = leadIndexNew, []any{cursor, last}
	}
	rows, err := t.db.QueryContext(ctx, q, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	found := map[leadWindowKey][]leadRef{}
	replaced := map[uint64]bool{} // ids of exchanges that are new, whosever they are
	for rows.Next() {
		var ref leadRef
		var host, rawURL, id, task string
		if err := rows.Scan(&ref.rowID, &ref.ts, &host, &rawURL, &id, &task); err != nil {
			return err
		}
		ref.id = rowHash(id)
		if !all {
			replaced[ref.id] = true
		}
		port := signalURLPort(rawURL)
		if task != "" && task != st.taskID || ref.newer(floor) >= 0 || !slices.ContainsFunc(targets, func(lt leadTarget) bool { return lt.matches(host, port) }) {
			continue
		}
		key := leadWindowKey{host: host, port: port}
		refs := append(found[key], ref)
		if len(refs) >= 2*signalScanLimit {
			refs = newestRefs(refs)
		}
		found[key] = refs
	}
	if err := rows.Err(); err != nil {
		return err
	}

	updated := false
	st.mu.Lock()
	if slices.Equal(st.targets, targets) {
		if all {
			old := st.hosts
			st.hosts = map[leadWindowKey]*leadWindow{}
			parsed := map[int64]*signalRow{}
			for key, w := range old {
				st.size -= windowMetaSize(key) + len(w.refs)*leadRefBytes
				if len(found[key]) == 0 {
					for tgt := range st.results {
						if tgt.matches(key.host, key.port) {
							delete(st.results, tgt)
						}
					}
				}
				for _, r := range w.refs {
					if r.row != nil {
						parsed[r.rowID] = r.row
					}
				}
			}
			for key, refs := range found {
				refs = newestRefs(refs)
				for i := range refs {
					refs[i].row = parsed[refs[i].rowID]
					delete(parsed, refs[i].rowID)
				}
				st.setWindow(key, refs)
			}
			for _, row := range parsed {
				st.release(row)
			}
			st.reindex, st.cursor, st.covered = false, last, ticket
			updated = true
		} else {
			// An exchange recorded under an id that a window holds has taken the place of the
			// old one, and with it a window can have room for an older one.
			reindexed := false
			for _, w := range st.hosts {
				if slices.ContainsFunc(w.refs, func(r leadRef) bool { return replaced[r.id] }) {
					st.reindex = true
					reindexed = true
					break
				}
			}
			if !reindexed {
				for key, refs := range found {
					var merged []leadRef
					if w := st.hosts[key]; w != nil {
						merged = append(merged, w.refs...)
					}
					merged = append(merged, refs...)
					slices.SortFunc(merged, leadRef.newer)
					cut := min(len(merged), signalScanLimit)
					for _, r := range merged[cut:] {
						if r.row != nil {
							st.release(r.row)
						}
					}
					st.setWindow(key, slices.Clone(merged[:cut]))
				}
				st.cursor, st.covered = last, ticket
				updated = true
			}
		}
	}
	st.mu.Unlock()
	if updated {
		st.bound()
	}
	return nil
}

// The first pass goes by the task index; + keeps the bound on rowid from replacing
// it. The later ones start at the end of the table.
const (
	leadIndexAll = `SELECT rowid, COALESCE(ts, 0), COALESCE(lower(host), ''), COALESCE(url, ''), id, task_id FROM exchanges WHERE task_id IN (?, '') AND +rowid <= ?`
	leadIndexNew = `SELECT rowid, COALESCE(ts, 0), COALESCE(lower(host), ''), COALESCE(url, ''), id, task_id FROM exchanges WHERE rowid > ? AND rowid <= ?`
)

func newestRefs(refs []leadRef) []leadRef {
	slices.SortFunc(refs, leadRef.newer)
	return slices.Clone(refs[:min(len(refs), signalScanLimit)])
}

// setWindow replaces the refs of key while keeping st.size in sync with
// retained window and reference metadata. An empty refs slice removes the
// window and invalidates any cached target fold that matched it.
func (st *leadState) setWindow(key leadWindowKey, refs []leadRef) {
	w := st.hosts[key]
	if len(refs) == 0 {
		if w != nil {
			st.size -= windowMetaSize(key) + len(w.refs)*leadRefBytes
			delete(st.hosts, key)
			for tgt := range st.results {
				if tgt.matches(key.host, key.port) {
					delete(st.results, tgt)
				}
			}
		}
		return
	}
	if w == nil {
		w = &leadWindow{}
		st.hosts[key] = w
		st.size += windowMetaSize(key)
	}
	st.size += (len(refs) - len(w.refs)) * leadRefBytes
	w.refs, w.version = refs, st.nextVersion()
}

func (st *leadState) nextVersion() uint64 {
	st.version++
	return st.version
}

// nextRows picks the rows to parse next, and the generation they belong to.
func (st *leadState) nextRows() ([]int64, uint64) {
	st.mu.Lock()
	defer st.mu.Unlock()
	var next *leadWindow
	least := 0
	for _, w := range st.hosts {
		if n := w.pending(); n > 0 && (next == nil || n < least) {
			next, least = w, n
		}
	}
	if next == nil || st.reindex {
		return nil, st.gen
	}
	ids := make([]int64, 0, leadParseGroup)
	for _, r := range next.refs {
		if r.row == nil && len(ids) < leadParseGroup {
			ids = append(ids, r.rowID)
		}
	}
	return ids, st.gen
}

func (st *leadState) parse(ctx context.Context, ids []int64) ([]*signalRow, error) {
	t := st.store.t
	if hook := st.store.beforeParse; hook != nil {
		hook(ctx, ids)
	}
	args := make([]any, 0, len(ids)+2)
	args = append(args, signalMaxBodyParse, signalMaxBodyParse)
	for _, id := range ids {
		args = append(args, id)
	}
	rows, err := t.db.QueryContext(ctx, `SELECT `+signalRowColumns+`
FROM exchanges e
LEFT JOIN exchange_bodies b ON b.id = e.id
WHERE e.rowid IN (?`+strings.Repeat(", ?", len(ids)-1)+`)`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*signalRow
	for rows.Next() {
		x, err := scanSignalExchange(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t.parseSignalRow(ctx, x, x.host, true, nil))
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
	}
	return out, rows.Err()
}

// keep puts parsed rows into their windows, unless the traffic was deleted since they
// were picked. When one of those picked is gone from the database, or its rowid is
// another exchange now, the windows are built again.
func (st *leadState) keep(rows []*signalRow, gone bool, gen uint64) {
	st.mu.Lock()
	if st.gen == gen {
		st.reindex = st.reindex || gone
		for _, row := range rows {
			w, i, found := st.hosts[leadWindowKey{host: row.host, port: row.port}], 0, false
			if w != nil {
				i, found = slices.BinarySearchFunc(w.refs, leadRef{ts: row.ts, rowID: row.rowID}, leadRef.newer)
			}
			if !found {
				st.reindex = true
				continue
			}
			if old := w.refs[i].row; old != nil {
				st.release(old)
			}
			w.refs[i].row = row
			st.hold(row)
			w.version = st.nextVersion()
		}
	}
	st.mu.Unlock()
	st.bound()
}

// bound drops the oldest rows of a state that is too large and has the store count
// the rest.
func (st *leadState) bound() {
	st.mu.Lock()
	for st.size > st.store.taskBytes && st.dropOldest() {
	}
	size := st.size
	st.mu.Unlock()

	s := st.store
	s.mu.Lock()
	if !st.evicted {
		st.bytes = size
		s.evictLocked(st)
	}
	s.mu.Unlock()
}

// dropOldest drops the oldest tenth of the rows of a state that is too large alone.
func (st *leadState) dropOldest() bool {
	var refs []leadRef
	for _, w := range st.hosts {
		refs = append(refs, w.refs...)
	}
	if len(refs) < 2 {
		return false
	}
	slices.SortFunc(refs, leadRef.newer)
	st.floor = refs[min(len(refs)*9/10, len(refs)-1)]
	for key, w := range st.hosts {
		n, _ := slices.BinarySearchFunc(w.refs, st.floor, leadRef.newer)
		if n == len(w.refs) {
			continue
		}
		for _, r := range w.refs[n:] {
			if r.row != nil {
				st.release(r.row)
			}
		}
		st.setWindow(key, slices.Clone(w.refs[:n]))
	}
	if !st.warned {
		st.warned = true
		slog.Warn("[traffic] the passive signals of a task leave out its oldest exchanges: their parsed form is too large", "task_id", st.taskID, "kept", len(refs)*9/10)
	}
	return true
}

func (st *leadState) hold(row *signalRow) {
	st.size += row.ownSize()
	row.texts(func(text any, size int) {
		if st.shared[text]++; st.shared[text] == 1 {
			st.size += size
		}
	})
}

func (st *leadState) release(row *signalRow) {
	st.size -= row.ownSize()
	row.texts(func(text any, size int) {
		if st.shared[text]--; st.shared[text] == 0 {
			delete(st.shared, text)
			st.size -= size
		}
	})
}

// ownSize estimates the memory that only this row holds.
func (r *signalRow) ownSize() int {
	x, d := r.access, r.decoy
	return leadRowBytes + len(r.id) + len(r.host) + len(r.tmpl) + len(d.path) + len(d.authority) + len(d.headers.server) + len(d.headers.powered) + len(x.login) + len(x.unknown) +
		8*(len(r.signals)+len(r.stream.signals)+len(d.active)+len(d.unrendered)+len(d.mentioned)+len(d.state.keys)+len(d.state.written)+
			len(x.authTokens)+len(x.apiKeyTokens)+len(x.cookies)+len(x.set)+len(x.cleared)+len(x.revoked)+len(x.handed)+len(r.leads.own)) +
		24*(len(r.leads.given)+len(r.leads.named)) + r.stateTwin.approxSize()
}

// texts yields the texts that rows share, with the memory each takes once.
func (r *signalRow) texts(yield func(text any, size int)) {
	const entry = 100 // in the map of the state and in that of package unique
	for _, list := range [][]unique.Handle[PassiveSignal]{r.signals, r.stream.signals} {
		for _, h := range list {
			sig := h.Value()
			yield(h, entry+200+len(sig.Template)+len(sig.Param)+len(sig.Detail))
		}
	}
	for _, list := range [][]unique.Handle[string]{r.decoy.active, r.decoy.unrendered, r.decoy.mentioned, {r.leads.route, r.leads.aiCats, r.leads.aiSigns}} {
		for _, h := range list {
			yield(h, entry+len(h.Value()))
		}
	}
	for _, list := range [][]objectID{r.leads.given, r.leads.named} {
		for _, id := range list {
			yield(id.field, entry+len(id.field.Value()))
		}
	}
}

// result folds the rows of one target, or returns the last fold when nothing changed
// since. A target is ready when the windows are still those of its read, cover what
// ticket stands for, and have all their rows parsed. One that is not keeps its last
// complete result; without one it answers with the rows parsed so far. A target whose
// stream messages are not all read yet answers with its new rows, but is not done.
func (st *leadState) result(tgt leadTarget, display string, ticket uint64, oobGen uint64, oobSignals []PassiveSignal) (leadResult, bool) {
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.gen != st.store.t.signalCacheGeneration() {
		return leadResult{signals: oobSignals}, false // the traffic was deleted
	}
	sessGen := uint64(0)
	if v := st.store.t.Sessions(); v != nil {
		sessGen = v.Generation()
	}
	res := leadResult{oob: oobGen, sess: sessGen}
	ready, heard := !st.reindex && st.covered >= ticket && slices.Contains(st.targets, tgt), true
	var refs []leadRef
	for key, w := range st.hosts {
		if !tgt.matches(key.host, key.port) {
			continue
		}
		res.version = max(res.version, w.version)
		ready = ready && w.pending() == 0 && !w.hasStaleStateTwin(sessGen)
		heard = heard && (w.heard >= ticket || !w.hasStreams())
		refs = append(refs, w.refs...)
	}
	last := st.results[tgt]
	if last != nil && last.sess == sessGen && (!ready || last.version == res.version && last.oob == oobGen) {
		return *last, ready && heard
	}
	slices.SortFunc(refs, leadRef.newer)
	if !tgt.subdomains && len(refs) > signalScanLimit {
		refs = refs[:signalScanLimit]
	}
	rows := make([]*signalRow, 0, len(refs))
	for _, r := range refs {
		if r.row != nil {
			rows = append(rows, r.row)
		}
	}
	fold := foldSignalRows(rows, display, tgt.port, !ready, oobSignals, st.store.t.Sessions())
	res.signals = firstOfEachHost(fold.signals, signalMaxLimit)
	if ready {
		res.flows, res.ai, res.speed = objectFlowLeads(rows, fold.access), aiSurfaceLeads(rows, fold.access), twoSpeedLeads(rows, fold.access)
		st.results[tgt] = &res
	}
	return res, ready && heard
}
