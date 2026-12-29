package agent

// cold-digest §4/§5/§7: the Compactor ties the pure algorithms (coldgraph.go)
// to the store (db/digest.go) and the LLM. It runs in two modes:
//
//	maintain — cheap, synchronous, once per planner round: bump round_no,
//	           recompute hot/cold, stamp/clear cold_since_round (§2.3). This is
//	           the bookkeeping the planner does anyway; it never calls the LLM.
//	minor/major — background, off the planner hot path (§7): group cold nodes
//	           and compress each ≥2 block into a digest via the LLM. minor folds
//	           only the not-yet-covered cold set (tiered append); major re-derives
//	           the whole grouping from source and merges fragments (§5.1/§5.2),
//	           reusing bodies whose signature is unchanged (§5.3).
//
// Concurrency: one compaction per task at a time (mutex), ≥cooldown between runs,
// and a batch-wide liveness check before replacement. A revival during
// preparation leaves the old digests intact for a fresh pass.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/llmpolicy"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/transcript"
)

// Compactor performs background cold-node compaction for many explorations.
type Compactor struct {
	prov     llm.Provider
	model    string
	params   coldParams
	n, m     int           // minor / major thresholds (§7 N=20, M=8)
	cooldown time.Duration // min gap between compactions per task (§7 60s)
	maxDur   time.Duration // hard cap on one background compaction

	maxTokensFn func() int // resolver: the profile's per-reply output cap (nil/0 = none)
	windowFn    func() int // resolver: the model's context window (nil/0 = unknown)

	mu      sync.Mutex
	running map[int64]bool
	lastRun map[int64]time.Time
	pending map[int64]int // exp id → off-threshold retries left for an incomplete pass
}

// maxCompactionPendingRetries bounds how many times an incomplete pass is
// retried off-threshold before falling back to the normal n/m triggers.
const maxCompactionPendingRetries = 3

// NewCompactor builds a compactor. prov/model are used for the §4 body LLM call
// (same model the agent runs on, per §4). A nil Compactor is a safe no-op.
func NewCompactor(prov llm.Provider, model string) *Compactor {
	return &Compactor{
		prov:     prov,
		model:    model,
		params:   defaultColdParams(),
		n:        20,
		m:        8,
		cooldown: 60 * time.Second,
		maxDur:   5 * time.Minute,
		running:  map[int64]bool{},
		lastRun:  map[int64]time.Time{},
		pending:  map[int64]int{},
	}
}

const (
	// compactionMaxTokens is the output cap of one compaction summary when the
	// profile sets none. Models that think by default spend their thinking from the
	// same budget, so it is far more than the summary needs.
	compactionMaxTokens = 8192
	// compactionMinTokens is the least a summary gets, whatever the profile says.
	compactionMinTokens = 1500
)

// SetWindow wires a resolver for the context window of the model. The default cap
// takes at most a quarter of it, which leaves room for the input on small models.
func (c *Compactor) SetWindow(fn func() int) {
	if c == nil {
		return
	}
	c.windowFn = fn
}

// SetMaxTokens wires a resolver for the profile's per-reply output cap. A cap the
// profile sets is the summary's cap, down to compactionMinTokens (#1413).
func (c *Compactor) SetMaxTokens(fn func() int) {
	if c == nil {
		return
	}
	c.maxTokensFn = fn
}

func (c *Compactor) maxTokens() int {
	if c.maxTokensFn != nil {
		if n := c.maxTokensFn(); n > 0 {
			return max(n, compactionMinTokens)
		}
	}
	if c.windowFn != nil {
		if w := c.windowFn(); w > 0 {
			return max(min(compactionMaxTokens, w/4), compactionMinTokens)
		}
	}
	return compactionMaxTokens
}

// OnPlannerRound is the single entry the planner calls each wake-up. It bumps the
// round, maintains the cold stamps synchronously, then (if a threshold is hit and
// no compaction is running / cooling down) launches a background compaction that
// outlives this planner round.
func (c *Compactor) OnPlannerRound(ctx context.Context, ts *db.ExplorationStore) {
	if c == nil || c.prov == nil || ts == nil {
		return
	}
	round, uncompressed, activeDigests, err := c.maintain(ts)
	if err != nil {
		slog.Warn("[compaction] maintain failed", "exp", ts.ID(), "err", err)
		return
	}
	threshold := uncompressed >= c.n || activeDigests >= c.m
	needMinor, needMajor := c.needsRun(ts.ID(), uncompressed, activeDigests)
	if !needMinor && !needMajor {
		return
	}
	if !c.tryStart(ts.ID()) {
		return // already running, or within cooldown — the derived state is eventually consistent; compress next round
	}
	go func() {
		defer c.finish(ts.ID())
		bg, cancel := context.WithTimeout(context.WithoutCancel(ctx), c.maxDur)
		defer cancel()
		// Compression is a bare provider call (compress calls prov.Complete directly) and
		// does not go through agentcore's session loop, so the ctx carries no session id;
		// gateways that do prompt caching / sticky routing by session-id header
		// (opencode zen returns 400 when x-opencode-session is missing) would not get it.
		// Here we attach an id that is stable per exploration: all compression requests
		// of one exploration share it, so the header is present, and llmrec can attribute
		// this call's tokens back to that exploration (previously unrecordable).
		bg = transcript.WithSessionID(bg, fmt.Sprintf("exp%d-compactor", ts.ID()))
		var complete bool
		if needMajor {
			complete = c.major(bg, ts)
		} else {
			complete = c.minor(bg, ts)
		}
		c.noteRun(ts.ID(), complete, !threshold)
	}()
	_ = round
}

// Pending work needs a major pass to regroup both covered and uncovered nodes.
func (c *Compactor) needsRun(expID int64, uncompressed, activeDigests int) (minor, major bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return uncompressed >= c.n, activeDigests >= c.m || c.pending[expID] > 0
}

// Only runs below both thresholds spend the retry allowance.
func (c *Compactor) noteRun(expID int64, complete, pendingOnly bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	switch {
	case complete || (pendingOnly && c.pending[expID] <= 1):
		delete(c.pending, expID)
	case pendingOnly:
		c.pending[expID]--
	case c.pending[expID] == 0:
		c.pending[expID] = maxCompactionPendingRetries
	}
}

// maintain bumps round_no, recomputes hot/cold over the whole graph, and applies
// the cold_since_round stamp/clear ops (§2.3). Returns the new round plus the
// counts that drive the trigger: how many eligible-cold nodes are not yet covered
// (minor) and how many active digests exist (major).
func (c *Compactor) maintain(ts *db.ExplorationStore) (round int64, uncompressed, activeDigests int, err error) {
	round, err = ts.BumpRound()
	if err != nil {
		return
	}
	g, err := loadColdGraphOnly(ts)
	if err != nil {
		return
	}
	stamps, err := ts.ColdStamps()
	if err != nil {
		return
	}
	hot := g.hotSet()
	structCold := g.structuralCold(hot)
	ops := computeStampOps(structCold, stamps, round)
	if err = ts.ApplyStampOps(toDBStampOps(ops)); err != nil {
		return
	}
	applyStampsInPlace(stamps, ops)
	elig := g.eligibleCold(structCold, stamps, round, c.params)
	// Reuse digest coverage and active digest counts already captured in g
	// instead of issuing redundant CoveredMembers() and ActiveDigests() queries
	// on every planner round.
	covered := g.coveredSet()
	for id := range elig {
		if !covered[id] {
			uncompressed++
		}
	}
	activeDigests = g.activeDigestCount()
	return
}

// minor folds the not-yet-covered eligible-cold set into new digest segments
// (tiered append, §5). Existing digests are untouched. Returns true when every
// planned block was folded (or nothing needed folding).
func (c *Compactor) minor(ctx context.Context, ts *db.ExplorationStore) bool {
	round, cvers, g, _, nodeByID, stamps, err := loadColdSnapshot(ts)
	if err != nil {
		return false
	}
	covered := g.coveredSet()
	hot := g.hotSet()
	elig := g.eligibleCold(g.structuralCold(hot), stamps, round, c.params)
	uncompressed := map[int64]bool{}
	for id := range elig {
		if !covered[id] {
			uncompressed[id] = true
		}
	}
	blocks := g.group(uncompressed, stamps, c.params)
	if len(blocks) == 0 {
		return true // this batch has no ≥2 connected/shared-parent block — nothing to fold (§7)
	}
	complete := true
	for _, b := range blocks {
		if ctx.Err() != nil {
			return false // run budget spent: leave the rest for the next round instead of logging every block as failed
		}
		p, failure := c.prepareBlock(ctx, ts, g, b, nodeByID, cvers, 1)
		if failure != nil || !replaceBatch(ctx, ts, nodeByID, nil, []db.PreparedDigest{p}) {
			complete = false
		}
	}
	// A minor may have pushed the segment count over M → merge in the same run.
	if ctx.Err() != nil {
		return false
	}
	if ad, e := ts.ActiveDigests(); e == nil && len(ad) >= c.m {
		if !c.major(ctx, ts) {
			complete = false
		}
	}
	return complete
}

// major re-derives the whole grouping from source over ALL eligible-cold nodes
// (§5.1 re-compress from source), then reconciles against the active digests by signature:
// unchanged blocks keep their digest (no LLM), stale digests are superseded, and
// new/changed blocks are compressed afresh. This is where tiered fragments of one
// direction merge and where "later became connected" blocks unify (§5.2).
// Returns true when every batch was committed (or there was nothing to do).
func (c *Compactor) major(ctx context.Context, ts *db.ExplorationStore) bool {
	round, cvers, g, nodes, nodeByID, stamps, err := loadColdSnapshot(ts)
	if err != nil {
		return false
	}
	var active []*db.Node
	for _, n := range nodes {
		if n.Kind == db.KindDigest && n.State == db.StateDigestActive {
			active = append(active, n)
		}
	}
	hot := g.hotSet()
	elig := g.eligibleCold(g.structuralCold(hot), stamps, round, c.params)
	blocks := g.group(elig, stamps, c.params)

	bySig := map[string]*db.Node{}
	for _, d := range active {
		sig, _ := digestSigGen(d)
		bySig[sig] = d
	}
	desired := map[string]bool{}
	var toCreate []block
	for _, b := range blocks {
		sig := blockSignature(b, cvers)
		desired[sig] = true
		if _, ok := bySig[sig]; ok {
			continue // unchanged → reuse the existing digest, skip LLM (§5.3)
		}
		toCreate = append(toCreate, b)
	}
	// Each connected set of stale digests and replacement blocks must commit
	// together (#1452). A block is represented by its first member ID, which
	// cannot collide with a digest ID (only facts and intents are folded).
	keys := map[int64]bool{}
	blockOf := map[int64]int64{}
	for _, b := range toCreate {
		keys[b.Members[0]] = true
		for _, m := range b.Members {
			blockOf[m] = b.Members[0]
		}
	}
	var stale []*db.Node
	for _, d := range active {
		sig, _ := digestSigGen(d)
		if !desired[sig] {
			stale = append(stale, d)
			keys[d.ID] = true
		}
	}

	uf := newUnionFind(keys)
	generation := map[int64]int{}
	for _, d := range stale {
		_, gen := digestSigGen(d)
		members := g.covers[d.ID]
		if len(members) == 0 {
			members = digestMemberIDs(d)
		}
		for _, m := range members {
			if key, ok := blockOf[m]; ok {
				uf.union(d.ID, key)
				generation[key] = max(generation[key], gen)
			}
		}
	}

	type majorBatch struct {
		stale  []int64
		blocks []block
	}
	// Keep connected replacements together. Retire stale-only digests last.
	var batches []*majorBatch
	byRoot := map[int64]*majorBatch{}
	batchFor := func(id int64) *majorBatch {
		root := uf.find(id)
		if byRoot[root] == nil {
			byRoot[root] = &majorBatch{}
			batches = append(batches, byRoot[root])
		}
		return byRoot[root]
	}
	for _, b := range toCreate {
		bt := batchFor(b.Members[0])
		bt.blocks = append(bt.blocks, b)
	}
	// A single pre-upgrade digest can span an entire run. Commit smaller
	// independent batches first, preserving block order for equal sizes.
	sort.SliceStable(batches, func(i, j int) bool {
		return len(batches[i].blocks) < len(batches[j].blocks)
	})
	for _, d := range stale {
		bt := batchFor(d.ID)
		bt.stale = append(bt.stale, d.ID)
	}
	complete := true
	for _, bt := range batches {
		if ctx.Err() != nil {
			return false // run budget spent: remaining batches stay untouched for the next round
		}
		prepared, err := c.prepareBlocks(ctx, ts, g, bt.blocks, nodeByID, cvers, generation)
		if err != nil {
			if ctx.Err() != nil {
				return false // run budget spent: leave this whole batch (stale + blocks) untouched
			}
			complete = false
			continue
		}
		if !replaceBatch(ctx, ts, nodeByID, bt.stale, prepared) {
			complete = false
		}
	}
	return complete
}

// compactionPrepareConcurrency bounds how many blocks of one major batch are
// compressed at once. A batch can hold the replacement blocks for a large
// pre-upgrade digest; preparing them sequentially can exceed the whole-pass
// budget, aborting before replaceBatch and retrying the same batch forever.
const compactionPrepareConcurrency = 8

// prepareBlocks compresses the blocks of one major batch with bounded
// concurrency, preserving input order in the result. The first error cancels
// the remaining calls; the caller then leaves the batch's stale digests
// untouched so a later round can retry it.
func (c *Compactor) prepareBlocks(ctx context.Context, ts *db.ExplorationStore, g *coldGraph, blocks []block, nodeByID map[int64]*db.Node, cvers map[int64]int, generation map[int64]int) ([]db.PreparedDigest, error) {
	if err := ctx.Err(); err != nil {
		logCompactionBatchAborted(ts, len(blocks), 0, err)
		return nil, err
	}
	prepared := make([]db.PreparedDigest, len(blocks))
	if len(blocks) == 1 {
		p, failure := c.prepareBlock(ctx, ts, g, blocks[0], nodeByID, cvers, generation[blocks[0].Members[0]]+1)
		if failure != nil {
			logCompactionBatchAborted(ts, len(blocks), 0, failure.ctxErr)
			return nil, failure.err
		}
		if err := ctx.Err(); err != nil {
			logCompactionBatchAborted(ts, len(blocks), 1, err)
			return nil, err
		}
		prepared[0] = p
		return prepared, nil
	}
	workers := min(compactionPrepareConcurrency, len(blocks))
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	jobs := make(chan int)
	var wg sync.WaitGroup
	var firstErr error
	var once sync.Once
	var preparedCount atomic.Int32
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				if runCtx.Err() != nil {
					return
				}
				p, failure := c.prepareBlock(runCtx, ts, g, blocks[i], nodeByID, cvers, generation[blocks[i].Members[0]]+1)
				if failure != nil {
					// A canceled sibling must not win the race to record the failure.
					if failure.ctxErr == nil {
						once.Do(func() {
							firstErr = failure.err
							cancel()
						})
					}
					return
				}
				prepared[i] = p
				preparedCount.Add(1)
			}
		}()
	}
feed:
	for i := range blocks {
		select {
		case jobs <- i:
		case <-runCtx.Done():
			break feed
		}
	}
	close(jobs)
	wg.Wait()
	if firstErr != nil {
		logCompactionBatchAborted(ts, len(blocks), int(preparedCount.Load()), nil)
		return nil, firstErr
	}
	if err := ctx.Err(); err != nil {
		logCompactionBatchAborted(ts, len(blocks), int(preparedCount.Load()), err)
		return nil, err
	}
	return prepared, nil
}

// Only fixed codes reach the log. Provider errors can contain request or response data.
func logCompactionBatchAborted(ts *db.ExplorationStore, blocks, prepared int, ctxErr error) {
	reason, code := "block_error", "compression_failed"
	switch ctxErr {
	case context.DeadlineExceeded:
		reason, code = "run_budget", "deadline_exceeded"
	case context.Canceled:
		reason, code = "context_canceled", "canceled"
	}
	expID := int64(0)
	if ts != nil {
		expID = ts.ID()
	}
	slog.Warn("[compaction] batch aborted",
		"exp", expID,
		"blocks", blocks,
		"prepared", prepared,
		"reason", reason,
		"err", code)
}

type compactionBlockFailure struct {
	err    error
	ctxErr error // set only when the returned error matches the block context
}

func (c *Compactor) prepareBlock(ctx context.Context, ts *db.ExplorationStore, g *coldGraph, b block, nodeByID map[int64]*db.Node, cvers map[int64]int, generation int) (db.PreparedDigest, *compactionBlockFailure) {
	body, err := c.compress(ctx, g, b, nodeByID)
	if err != nil {
		// A concurrent cancellation cannot explain an unrelated provider error.
		// A provider's own timeout also need not exhaust the run budget.
		if ctxErr := ctx.Err(); ctxErr != nil && errors.Is(err, ctxErr) {
			return db.PreparedDigest{}, &compactionBlockFailure{err: err, ctxErr: ctxErr}
		}
		expID := int64(0)
		if ts != nil {
			expID = ts.ID()
		}
		slog.Warn("[compaction] compress failed", "exp", expID, "block", b.Members)
		return db.PreparedDigest{}, &compactionBlockFailure{err: err}
	}
	payload := digestPayload(body, b, nodeByID, generation, blockSignature(b, cvers))
	return db.PreparedDigest{Payload: payload, MemberIDs: b.Members}, nil
}

// Check all members after the last block has been prepared. A body describes
// its entire block, so dropping revived IDs would leave stale text behind.
// Keep the previous coverage instead and regroup on the next pass.
func replaceBatch(ctx context.Context, ts *db.ExplorationStore, source map[int64]*db.Node, stale []int64, prepared []db.PreparedDigest) bool {
	if ctx.Err() != nil {
		return false
	}
	if len(prepared) > 0 {
		fresh, latest, err := loadColdGraph(ts)
		if err != nil {
			return false
		}
		hot := fresh.hotSet()
		for _, p := range prepared {
			for _, id := range p.MemberIDs {
				old, now := source[id], latest[id]
				if hot[id] || old == nil || now == nil || old.State != now.State ||
					old.Origin != now.Origin || !bytes.Equal(old.Payload, now.Payload) {
					return false
				}
			}
		}
	}
	slices.Sort(stale)
	if err := ts.ReplaceDigestsContext(ctx, stale, prepared); err != nil {
		slog.Warn("[compaction] replace digests failed", "exp", ts.ID(), "err", err)
		return false
	}
	return true
}

// tryStart acquires the per-task compaction lock, honoring the cooldown.
func (c *Compactor) tryStart(expID int64) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.running[expID] {
		return false
	}
	if t, ok := c.lastRun[expID]; ok && time.Since(t) < c.cooldown {
		return false
	}
	c.running[expID] = true
	return true
}

func (c *Compactor) finish(expID int64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.running[expID] = false
	c.lastRun[expID] = time.Now()
}

// --- helpers: db ↔ coldgraph ---

// allColdGraphRows is the effectively unbounded row limit used when reading
// the full exploration graph for cold-node compression and revival checks.
const allColdGraphRows = 1 << 30

func loadColdSnapshot(ts *db.ExplorationStore) (round int64, cvers map[int64]int, g *coldGraph, nodes []*db.Node, nodeByID map[int64]*db.Node, stamps map[int64]*int64, err error) {
	if round, err = ts.RoundNo(); err != nil {
		return
	}
	// Never tag an old payload with a newer version if the two reads race.
	if cvers, err = ts.ContentVersions(); err != nil {
		return
	}
	if g, nodes, nodeByID, err = loadColdGraphWithNodes(ts); err != nil {
		return
	}
	stamps, err = ts.ColdStamps()
	return
}

// loadColdGraphOnly reads the exploration's nodes + edges and builds only the
// cold-graph view, avoiding the id→node index allocation when callers do not
// inspect payloads.
func loadColdGraphOnly(ts *db.ExplorationStore) (*coldGraph, error) {
	nodes, err := ts.Nodes(allColdGraphRows)
	if err != nil {
		return nil, err
	}
	edges, err := ts.Edges(allColdGraphRows)
	if err != nil {
		return nil, err
	}
	return buildColdGraph(nodes, edges), nil
}

// loadColdGraphWithNodes reads the exploration's nodes + edges and builds the
// cold-graph view, retaining the ordered nodes slice and an id→node index.
func loadColdGraphWithNodes(ts *db.ExplorationStore) (*coldGraph, []*db.Node, map[int64]*db.Node, error) {
	nodes, err := ts.Nodes(allColdGraphRows)
	if err != nil {
		return nil, nil, nil, err
	}
	edges, err := ts.Edges(allColdGraphRows)
	if err != nil {
		return nil, nil, nil, err
	}
	byID := make(map[int64]*db.Node, len(nodes))
	for _, n := range nodes {
		byID[n.ID] = n
	}
	return buildColdGraph(nodes, edges), nodes, byID, nil
}

// loadColdGraph reads the exploration's nodes + edges and builds the cold-graph
// view plus an id→node index (for summaries/payload during compression).
func loadColdGraph(ts *db.ExplorationStore) (*coldGraph, map[int64]*db.Node, error) {
	g, _, byID, err := loadColdGraphWithNodes(ts)
	return g, byID, err
}

func toDBStampOps(ops []stampOp) []db.StampOp {
	out := make([]db.StampOp, len(ops))
	for i, o := range ops {
		out[i] = db.StampOp{ID: o.ID, Set: o.Set, Round: o.Round}
	}
	return out
}

// applyStampsInPlace folds the just-applied ops into the in-memory stamp map so
// eligibility can be computed immediately without a re-read.
func applyStampsInPlace(stamps map[int64]*int64, ops []stampOp) {
	for _, o := range ops {
		if o.Set {
			r := o.Round
			stamps[o.ID] = &r
		} else {
			stamps[o.ID] = nil
		}
	}
}

// --- helpers: digest payload ---

// digestPayload builds the digest node payload (cold-digest §1): the body, the
// member ids split by kind (restore cache; source of truth is the covers edges),
// the anchor ids, the generation, and the change-detection signature.
func digestPayload(body string, b block, nodeByID map[int64]*db.Node, generation int, signature string) map[string]any {
	var facts, intents []int64
	for _, m := range b.Members {
		if n := nodeByID[m]; n != nil && n.Kind == db.KindIntent {
			intents = append(intents, m)
		} else {
			facts = append(facts, m)
		}
	}
	return map[string]any{
		"body":       body,
		"member_ids": map[string]any{"facts": facts, "intents": intents},
		"anchor_ids": b.Anchors,
		"generation": generation,
		"signature":  signature,
	}
}

func digestSigGen(n *db.Node) (string, int) {
	var p struct {
		Signature  string `json:"signature"`
		Generation int    `json:"generation"`
	}
	_ = json.Unmarshal(n.Payload, &p)
	return p.Signature, p.Generation
}

func digestMemberIDs(n *db.Node) []int64 {
	var p struct {
		MemberIDs struct {
			Facts   []int64 `json:"facts"`
			Intents []int64 `json:"intents"`
		} `json:"member_ids"`
	}
	_ = json.Unmarshal(n.Payload, &p)
	return append(append([]int64{}, p.MemberIDs.Facts...), p.MemberIDs.Intents...)
}

// --- helpers: compression input + LLM (§4) ---

func nodeSummary(n *db.Node) string {
	if n == nil {
		return ""
	}
	var p map[string]any
	if json.Unmarshal(n.Payload, &p) == nil {
		if s, ok := p["summary"].(string); ok {
			return s
		}
		if t, ok := p["text"].(string); ok {
			return t
		}
	}
	return ""
}

func nodeConfidence(n *db.Node) string {
	if n == nil {
		return ""
	}
	var p map[string]any
	if json.Unmarshal(n.Payload, &p) == nil {
		if c, ok := p["confidence"].(string); ok {
			return c
		}
	}
	return ""
}

// nodeSource returns a fact's declared source ("" when it has none).
func nodeSource(n *db.Node) string {
	if n == nil {
		return ""
	}
	var p map[string]any
	if json.Unmarshal(n.Payload, &p) == nil {
		if s, ok := p["source"].(string); ok {
			return s
		}
	}
	return ""
}

// buildCompressionInput renders the connected sub-graph for the §4 prompt:
// member nodes (summary + id + kind + state + confidence + source + origin), the internal blood
// edges among members, and — for a §3.1 shared-parent group — the anchor parents
// as context ("common parent #p"), which are NOT members.
// Sanitize untrusted node fields before applying byte budgets so marker or
// platform-voice expansion is accounted for up front instead of dropping member
// lines or fixed context sections during the final safety cap.
// Reserve every member's identity, provenance and minimum summary before
// spending bytes on edges and anchors. Split leftover bytes among summaries.
func buildCompressionInput(g *coldGraph, b block, nodeByID map[int64]*db.Node) string {
	memberSet := make(map[int64]bool, len(b.Members))
	for _, m := range b.Members {
		memberSet[m] = true
	}
	type memberLine struct{ prefix, attrs, sum string }
	lines := make([]memberLine, 0, len(b.Members))
	fixedLen := 0
	for _, m := range b.Members {
		n := nodeByID[m]
		kind := "fact"
		if n != nil && n.Kind == db.KindIntent {
			kind = "intent"
		}
		state := ""
		if n != nil {
			state = neutraliseData(n.State)
		}
		// provenance (#124, F4): source is the fact's declared source, origin the
		// writer recorded by the server. Each field is sanitized and bounded first
		// so marker expansion or a runaway metadata value cannot crowd out the
		// member's summary.
		var attrs []string
		if conf := neutraliseData(nodeConfidence(n)); conf != "" {
			attrs = append(attrs, "confidence="+truncateToBudget(conf, maxCompressionConfidenceBytes, "…"))
		}
		if src := neutraliseData(nodeSource(n)); src != "" {
			attrs = append(attrs, "source="+truncateToBudget(src, maxCompressionSourceBytes, "…"))
		}
		if n != nil {
			if origin := neutraliseData(n.Origin); origin != "" {
				attrs = append(attrs, "origin="+truncateToBudget(origin, maxCompressionOriginBytes, "…"))
			}
		}
		attrsSuffix := ""
		if len(attrs) > 0 {
			attrsSuffix = " (" + strings.Join(attrs, ", ") + ")"
		}
		prefix := fmt.Sprintf("- #%d [%s/%s]", m, kind, state)
		// line bytes = len(prefix) + 1 (space) + len(summary) + len(attrs) + 1 (newline)
		fixedLen += len(prefix) + len(attrsSuffix) + 2
		lines = append(lines, memberLine{prefix: prefix, attrs: attrsSuffix, sum: neutraliseData(nodeSummary(n))})
	}

	// Fixed section: internal edges among members.
	var fixed strings.Builder
	var edgeLines []string
	for _, m := range b.Members {
		for _, to := range g.children[m] {
			if memberSet[to] {
				edgeLines = append(edgeLines, fmt.Sprintf("- #%d yields/derives→ #%d", m, to))
			}
		}
	}
	if len(edgeLines) > 0 {
		sort.Strings(edgeLines)
		edgeLines = slices.Compact(edgeLines) // one line per parent→child pair, whatever the relation
		fixed.WriteString("\n[Lineage edges between members (parent→child)]:\n")
		fixed.WriteString(strings.Join(edgeLines, "\n"))
		fixed.WriteByte('\n')
	}
	// Fixed section: anchors (context only).
	if len(b.Anchors) > 0 {
		fixed.WriteString("\n[Common parents / context anchors (not members; only used to understand which intent these results were explored from)]:\n")
		anchors := b.Anchors[:min(len(b.Anchors), maxCompressionAnchors)]
		for _, a := range anchors {
			n := nodeByID[a]
			state := ""
			if n != nil {
				state = neutraliseData(n.State)
			}
			summary := truncateToBudget(neutraliseData(nodeSummary(n)), maxCompressionAnchorBytes, compressionSummaryMarker)
			fmt.Fprintf(&fixed, "- #%d [%s] %s\n", a, state, summary)
		}
		if omitted := len(b.Anchors) - len(anchors); omitted > 0 {
			fmt.Fprintf(&fixed, "- (%d more anchors omitted)\n", omitted)
		}
	}

	const memberHeader = "[Member nodes (to be compressed)]:\n"
	available := max(0, maxCompressionInputBytes-len(memberHeader)-len(compressionCutMarker)-fixedLen)
	contextBudget := max(0, available-maxCompressionMinSummaryBytes*len(lines))
	fixedText := truncateTextToBudget(fixed.String(), contextBudget, compressionFixedMarker)
	perSummary := min(maxCompressionSummaryBytes, (available-len(fixedText))/max(1, len(lines)))

	var sb strings.Builder
	sb.WriteString(memberHeader)
	for _, ln := range lines {
		fmt.Fprintf(&sb, "%s %s%s\n", ln.prefix, truncateToBudget(ln.sum, perSummary, compressionSummaryMarker), ln.attrs)
	}
	sb.WriteString(fixedText)
	return capCompressionInput(sb.String())
}

// Byte limits apply to the rendered block, independent of model tokenization.
const (
	maxCompressionSummaryBytes    = 4096 // per-member summary cap before the block-wide budget
	maxCompressionAnchorBytes     = 1024 // per-anchor summary cap (anchors are context only)
	maxCompressionAnchors         = 12
	maxCompressionConfidenceBytes = 64 // per-member provenance field caps
	maxCompressionSourceBytes     = 256
	maxCompressionOriginBytes     = 64
	maxCompressionMinSummaryBytes = 64 // summary space reserved before edges and anchors
	maxCompressionInputBytes      = 96 * 1024
	compressionCutMarker          = "\n[input truncated to fit the model context]\n"
	compressionSummaryMarker      = "…[truncated]"
	compressionFixedMarker        = "…[context truncated]\n"
)

// Include the marker in the UTF-8 byte budget when there's room for it.
func truncateToBudget(s string, limit int, marker string) string {
	if limit <= 0 {
		return ""
	}
	if len(s) <= limit {
		return s
	}
	if limit <= len(marker) {
		marker = ""
	}
	cut := limit - len(marker)
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + marker
}

// Prefer complete lines for multi-line sections, even when a single line is huge.
func truncateTextToBudget(s string, limit int, marker string) string {
	if len(s) > limit && limit > len(marker) {
		if end := strings.LastIndexByte(s[:limit-len(marker)], '\n'); end >= 0 {
			return s[:end+1] + marker
		}
	}
	return truncateToBudget(s, limit, marker)
}

func capCompressionInput(s string) string {
	return truncateTextToBudget(s, maxCompressionInputBytes, compressionCutMarker)
}

// compress runs the §4 body LLM call on one block. Uses the same model the agent
// runs on without forcing thinking.type="disabled" (models such as Claude Sonnet
// 5.5 reject {"type":"disabled"} with HTTP 400; inheriting the profile's working
// thinking setting avoids sending an unsupported parameter, #550).
func (c *Compactor) compress(ctx context.Context, g *coldGraph, b block, nodeByID map[int64]*db.Node) (string, error) {
	env := newDataEnvelope()
	// Untrusted node fields are already sanitized before budgeting inside
	// buildCompressionInput; keep this final pass as a defense-in-depth safety
	// net in case truncation or fixed boundaries ever re-form a marker while
	// ensuring env.wrap still closes cleanly.
	bounded := capCompressionInput(neutraliseData(buildCompressionInput(g, b, nodeByID)))
	userInput := strings.TrimLeft(env.intro(), "\n") + "\n\n" + env.wrap("compaction_input", bounded)
	req := llm.CompletionRequest{
		System:    []string{compressionSystem},
		Messages:  []llm.Message{llm.UserText(userInput)},
		MaxTokens: c.maxTokens(),
	}
	msg, stop, _, err := c.prov.Complete(ctx, req)
	if err != nil && ctx.Err() == nil && llmpolicy.IsThinkingBetweenToolsError(err) && !llmpolicy.IsThinkingCompatibilityRetried(err) {
		req.Thinking = "between_tools"
		msg, stop, _, err = c.prov.Complete(ctx, req)
	}
	if err != nil {
		return "", err
	}
	if stop == "max_tokens" || stop == "length" {
		return "", fmt.Errorf("compaction summary truncated (%s)", stop)
	}
	body := strings.TrimSpace(msg.Text())
	if body == "" {
		return "", fmt.Errorf("empty body from model")
	}
	return body, nil
}

// compressionSystem is the compactor's full system prompt: the §4 body prompt plus
// the code-owned untrusted-data tail shared with the planner (#124).
const compressionSystem = compressionSystemPrompt + untrustedDataRules + compactorDataRule

// compressionSystemPrompt is the §4 body prompt.
const compressionSystemPrompt = `You are compressing a group of [interconnected] exploration nodes into one consolidated conclusion (body), so the planner can quickly grasp "what this area has already established".

The input is a connected sub-graph:
- Nodes: each line is the summary (one sentence) of an intent or a fact, with id, kind (intent/fact), state, and confidence (if any).
- Relations: lineage edges between nodes (A derived from B / A yields B), explaining how they chain together.
- If nodes share no direct lineage edge but belong to the same upstream intent (given separately as "common parent #p"), consolidate them as "what this intent (#p) explored" — common parents are only context anchors, not members to compress.

Write the body accordingly:
1. Synthesize, don't enumerate: follow the relations to chain the causality (which fact spawned which intent, which intent produced which conclusion), telling "what this area of exploration concluded" — do not copy each summary verbatim.
2. Preserve distinctions: state differing conclusions separately; don't blend them into one vague sentence.
3. Preserve evidence strength: mark conclusions carrying confidence as observed / inferred; for inferred negative/doubtful conclusions, point out they are only inferences and can be rechecked — don't write them as settled facts.
4. Include ids: annotate each conclusion with its source node ids (e.g. "…(#12,#28)"), so the planner can restore the original nodes by id.
5. State positively, write only what the input contains: no speculation, no judgments absent from the input.
6. Length adapts to content: short when there are few conclusions, long enough when there are many distinct ones — but overall significantly shorter than the sum of all input summaries.

Output only the body text itself.`
