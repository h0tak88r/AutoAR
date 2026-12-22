package jepa

import (
	"slices"
	"time"
)

// ActorAnon is the actor of a request without credentials.
const ActorAnon = "anon"

// Reason codes of a signal: what changed where the model expected the
// answer it knew.
const (
	CodeStructuralShift = "structural_shift"
	CodeStatusShift     = "status_shift"
	CodeNewRoute        = "new_route"
)

// Reasons hold gives for a surprise that raised no signal. Status exposes
// the count of each in memory.
const (
	suppressNoAsset       = "no_asset"
	suppressNewRouteNoise = "new_route_noise"
	suppressNoShift       = "no_shift"
	suppressUnstructured  = "unstructured"
	suppressChurn         = "churn"
	suppressCellLimit     = "cell_limit"
	suppressCellCooldown  = "cell_cooldown"
	suppressCellBudget    = "cell_budget"
	suppressScopeCooldown = "scope_cooldown"
	suppressScopeBudget   = "scope_budget"
	suppressTaskBudget    = "task_budget"
)

var suppressReasons = []string{
	suppressNoAsset,
	suppressNewRouteNoise,
	suppressNoShift,
	suppressUnstructured,
	suppressChurn,
	suppressCellLimit,
	suppressCellCooldown,
	suppressCellBudget,
	suppressScopeCooldown,
	suppressScopeBudget,
	suppressTaskBudget,
}

const (
	maxTasks           = 32               // tasks followed at once
	maxCellsPerTask    = 2048             // cells followed for one task
	churnWindow        = 6                // answers of a cell remembered
	churnDistinct      = 4                // distinct structures among them that mean noise
	newRouteShift      = 0.5              // distance from the usual answers that makes a first answer notable
	cellCooldown       = 2 * time.Minute  // quiet time of a cell after a signal
	scopeCooldown      = 20 * time.Second // quiet time of an actor on an asset after a signal
	maxSignalsPerCell  = 3
	maxSignalsPerScope = 8
	maxSignalsPerTask  = 20
	maxHoldsPerTask    = 32 // calls of one task the model holds back
)

// cellKey names one cell: what one actor saw of one route of one asset.
type cellKey struct {
	asset    int64
	actor    string
	endpoint string
}

// scopeKey names what one actor saw of one asset, all routes together.
type scopeKey struct {
	asset int64
	actor string
}

type cell struct {
	last       Observation
	visits     int
	recent     [churnWindow]string // structures of the last answers
	lastSignal time.Time
	signals    int
}

type scope struct {
	usual      []float32 // what the actor usually sees of the asset
	lastSignal time.Time
	signals    int
}

// Counters count what the engine did.
type Counters struct {
	Observed    int64 `json:"observed"`     // exchanges read
	Advised     int64 `json:"advised"`      // calls scored before they ran
	PrunedNoop  int64 `json:"pruned_noop"`  // calls held back as predicted without effect
	PrunedBlock int64 `json:"pruned_block"` // calls held back as predicted refused
	Surprises   int64 `json:"surprises"`    // signals raised
	Suppressed  int64 `json:"suppressed"`   // surprises over the threshold that raised no signal
}

// Calibration compares what the model predicted with what the target
// answered. A prediction counts from one half up.
type Calibration struct {
	Compared       int64   `json:"compared"`    // transitions compared with a prediction
	NoopHit        int64   `json:"noop_hit"`    // predicted without effect, and nothing changed
	NoopMiss       int64   `json:"noop_miss"`   // nothing changed, and it was not predicted
	NoopFalse      int64   `json:"noop_false"`  // predicted without effect, and something changed
	BlockHit       int64   `json:"block_hit"`   // predicted refused, and refused
	BlockMiss      int64   `json:"block_miss"`  // refused, and it was not predicted
	BlockFalse     int64   `json:"block_false"` // predicted refused, and answered
	UncertaintySum float64 `json:"uncertainty_sum"`
	SurpriseSum    float64 `json:"surprise_sum"`
}

func (c *Calibration) add(out Outcome, noop, blocked bool) {
	c.Compared++
	c.UncertaintySum += float64(out.Uncertainty)
	c.SurpriseSum += float64(out.Surprise)
	switch predicted := out.PNoop >= 0.5; {
	case predicted && noop:
		c.NoopHit++
	case noop:
		c.NoopMiss++
	case predicted:
		c.NoopFalse++
	}
	switch predicted := out.PBlock >= 0.5; {
	case predicted && blocked:
		c.BlockHit++
	case blocked:
		c.BlockMiss++
	case predicted:
		c.BlockFalse++
	}
}

// Delta is what a task's counts gained since they were last saved.
type Delta struct {
	Counters    Counters
	Calibration Calibration
}

// plus returns d with the counts of o added.
func (d Delta) plus(o Delta) Delta {
	d.Counters.Observed += o.Counters.Observed
	d.Counters.Advised += o.Counters.Advised
	d.Counters.PrunedNoop += o.Counters.PrunedNoop
	d.Counters.PrunedBlock += o.Counters.PrunedBlock
	d.Counters.Surprises += o.Counters.Surprises
	d.Counters.Suppressed += o.Counters.Suppressed
	d.Calibration.Compared += o.Calibration.Compared
	d.Calibration.NoopHit += o.Calibration.NoopHit
	d.Calibration.NoopMiss += o.Calibration.NoopMiss
	d.Calibration.NoopFalse += o.Calibration.NoopFalse
	d.Calibration.BlockHit += o.Calibration.BlockHit
	d.Calibration.BlockMiss += o.Calibration.BlockMiss
	d.Calibration.BlockFalse += o.Calibration.BlockFalse
	d.Calibration.UncertaintySum += o.Calibration.UncertaintySum
	d.Calibration.SurpriseSum += o.Calibration.SurpriseSum
	return d
}

type taskState struct {
	cells   map[cellKey]*cell
	scopes  map[scopeKey]*scope
	unsaved Delta
	signals int
	holds   int
	used    time.Time
}

func newTaskState() *taskState {
	return &taskState{cells: map[cellKey]*cell{}, scopes: map[scopeKey]*scope{}}
}

// gateInput is what the gate knows of an answer besides the model's numbers.
type gateInput struct {
	code        string // what changed, "" when nothing did
	structured  bool   // the answer has a structure to compare
	churning    bool   // the cell answers with another structure every time
	status      int    // HTTP status of the answer
	stateSignal bool   // a Set-Cookie, Location or WWW-Authenticate header is present
}

// blank is what a cell shows before its first answer.
func blank(key cellKey, tier int) Observation {
	return Observation{
		Asset: key.asset, Actor: key.actor, Endpoint: key.endpoint,
		BodyKind: BodyEmpty, Sketch: make([]float32, SketchDim), AuthTier: tier, Block: BlockNone,
	}
}

// step reads one answer into its cell. It returns what the cell showed
// before, what it shows now, whether nothing changed, and what the gate
// needs. c is nil when the task already follows too many cells.
func (st *taskState) step(key cellKey, sh Shape, status, tier int, block string) (prev, next Observation, noop bool, in gateInput, c *cell) {
	c = st.cells[key]
	if c == nil && len(st.cells) < maxCellsPerTask {
		c = &cell{}
		st.cells[key] = c
	}
	prev = blank(key, tier)
	visits := 0
	if c != nil && c.visits > 0 {
		prev, visits = c.last, c.visits
	}
	sk := scopeKey{key.asset, key.actor}
	sc := st.scopes[sk]
	next = Observation{
		Asset: key.asset, Actor: key.actor, Endpoint: key.endpoint,
		Status: status, BodyKind: sh.Kind, Skeleton: sh.Skeleton, HeaderFP: sh.HeaderFP, Sketch: sh.Sketch,
		Size: sh.Size, Entropy: sh.Entropy, AuthTier: tier, Block: block, Visits: visits + 1,
	}
	switch {
	case visits > 0:
		next.Diff = Distance(sh.Sketch, prev.Sketch)
	case sc != nil:
		next.Diff = Distance(sh.Sketch, sc.usual)
	default:
		next.Diff = 1
	}

	in.structured = sh.Kind != BodyBinary && sh.Entropy < 3
	in.status = status
	in.stateSignal = sh.StateSignal
	switch {
	case visits == 0:
		if sc != nil && next.Diff >= newRouteShift {
			in.code = CodeNewRoute
		}
	case next.Skeleton != prev.Skeleton:
		in.code = CodeStructuralShift
	case next.Status/100 != prev.Status/100:
		in.code = CodeStatusShift
	}
	noop = visits > 0 && next.Skeleton == prev.Skeleton && next.Status == prev.Status && next.HeaderFP == prev.HeaderFP

	if c != nil {
		seen := append([]string{sh.Skeleton}, c.recent[:min(c.visits, churnWindow)]...)
		slices.Sort(seen)
		in.churning = len(slices.Compact(seen)) >= churnDistinct
		c.recent[c.visits%churnWindow] = sh.Skeleton
		c.visits++
		c.last = next
	}
	switch {
	case sc != nil:
		for i := range sc.usual {
			sc.usual[i] = 0.8*sc.usual[i] + 0.2*sh.Sketch[i]
		}
	case len(st.scopes) < maxCellsPerTask:
		st.scopes[sk] = &scope{usual: slices.Clone(sh.Sketch)}
	}
	return prev, next, noop, in, c
}

// hold says why a surprise over the threshold raises no signal, "" when it
// does. A signal needs a known asset and an answer that changed, with a
// structure to compare, from a cell that does not change at every answer.
// It also respects the quiet times and the budgets of the cell, of the
// actor on the asset and of the task, so that a target that answers with
// something new forever cannot raise signals forever.
func (st *taskState) hold(key cellKey, c *cell, in gateInput, now time.Time) string {
	sc := st.scopes[scopeKey{key.asset, key.actor}]
	switch {
	case key.asset == 0:
		return suppressNoAsset
	case in.code == "":
		return suppressNoShift
	case in.code == CodeNewRoute && (in.status == 400 || in.status == 404) && !in.stateSignal:
		return suppressNewRouteNoise
	case !in.structured:
		return suppressUnstructured
	case in.churning:
		return suppressChurn
	case c == nil || sc == nil:
		return suppressCellLimit
	case !c.lastSignal.IsZero() && now.Sub(c.lastSignal) < cellCooldown:
		return suppressCellCooldown
	case c.signals >= maxSignalsPerCell:
		return suppressCellBudget
	case !sc.lastSignal.IsZero() && now.Sub(sc.lastSignal) < scopeCooldown:
		return suppressScopeCooldown
	case sc.signals >= maxSignalsPerScope:
		return suppressScopeBudget
	case st.signals >= maxSignalsPerTask:
		return suppressTaskBudget
	}
	return ""
}

// spend charges one signal to the cell, to the actor on the asset and to
// the task. hold returned "" for the same key.
func (st *taskState) spend(key cellKey, c *cell, now time.Time) {
	sc := st.scopes[scopeKey{key.asset, key.actor}]
	c.lastSignal, sc.lastSignal = now, now
	c.signals++
	sc.signals++
	st.signals++
}
