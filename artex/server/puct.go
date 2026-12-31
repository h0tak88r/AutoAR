package server

import (
	"cmp"
	"context"
	"log"
	"slices"
	"strconv"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/jepa"
)

// The claim of the intent that promises most (db.PuctOrder), in place of the plain order
// by priority and age, once a task has recorded outcomes, signals or a branch over its
// turn budget. In every other case claimPuct claims nothing and claimNext goes on as
// without it.

const (
	puctReady      = 200              // ready intents ranked
	puctCandidates = 20               // of them given to one claim: other workers can be faster
	puctQueryTime  = 10 * time.Second // well inside the lease of a claim
	puctPlainTurn  = 5                // after so many outcomes the plain order has its turn
)

// claimPuct claims the best ready intent of the planner. Any other intent, one that a
// person asked for or the first of a task, keeps its place in the plain order: only what
// waits ahead of it is ranked. The plain order also has its turn after every fifth outcome:
// work that the score holds back would else wait for as long as other work gains something.
func (e *Engine) claimPuct(t *Task, name string, hold *banHold, high []string, taken ...func(in *db.Node) bool) (*db.Node, string, time.Time) {
	if !db.PuctSchedulerEnabled() {
		return nil, "", time.Time{}
	}
	ready, err := t.Store.ReadyFrontier(puctReady)
	if err != nil || len(ready) < 2 {
		return nil, "", time.Time{}
	}
	if hold != nil {
		ready = slices.DeleteFunc(ready, func(in *db.Node) bool { return e.intentHeld(hold, in) })
	}
	for _, skip := range taken { // AutoAR: a check that has to wait is left to claimNext
		ready = slices.DeleteFunc(ready, skip)
	}
	ready = e.orderByHostBudget(t, ready) // what the plain order puts behind an intent of a person stays there
	if i := slices.IndexFunc(ready, func(in *db.Node) bool { return in.Origin != "planner" }); i >= 0 {
		ready = ready[:i]
	}
	if len(ready) < 2 {
		return nil, "", time.Time{}
	}
	ctx, cancel := context.WithTimeout(context.Background(), puctQueryTime)
	defer cancel()
	state := db.PuctState{Signals: e.puctSignalsOf(t.ID), Pressure: map[string]bool{}}
	var finished int
	if state.Outcomes, finished, err = t.Store.PuctOutcomes(ctx); err != nil {
		log.Printf("[worker %s] task %s: intents are not ranked: %v", name, t.ID, err)
		return nil, "", time.Time{}
	}
	if finished%puctPlainTurn == puctPlainTurn-1 {
		return nil, "", time.Time{}
	}
	spent, budget := e.spentBranches(ctx, t), agent.VerifyBudgetTurns()
	if len(state.Outcomes)+len(state.Signals)+len(spent) == 0 {
		return nil, "", time.Time{}
	}
	running, err := t.Store.RunningIntents(ctx)
	if err != nil {
		log.Printf("[worker %s] task %s: intents are not ranked: %v", name, t.ID, err)
		return nil, "", time.Time{}
	}
	for _, h := range high {
		state.Pressure[db.PuctHost(h)] = true
	}
	paths := e.puctPaths(t, slices.Concat(ready, running))
	state.Running = paths[len(ready):]
	items := make([]db.PuctItem, len(ready))
	for i, in := range ready {
		items[i] = db.PuctItem{Path: paths[i], Priority: in.Priority, Cuts: agent.BranchCuts(spent, in, paths[i], budget)}
	}
	order := db.PuctOrder(items, state, puctCandidates)
	if len(order) == 0 {
		return nil, "", time.Time{}
	}
	ids := make([]int64, len(order))
	for i, k := range order {
		ids[i] = ready[k].ID
	}
	claimedAt := time.Now()
	in, token, err := t.Store.ClaimRankedIntent(name, ids)
	if err != nil {
		log.Printf("[worker %s] task %s: ranked claim: %v", name, t.ID, err)
	}
	if in == nil {
		return nil, "", time.Time{}
	}
	if in.ID != ready[0].ID {
		log.Printf("[worker %s] task %s intent #%d ranked before #%d", name, t.ID, in.ID, ready[0].ID)
	}
	return in, token, claimedAt
}

// spentBranches returns the hypotheses and places of a task that used up their budget of
// model turns since their last verified result. On an error there are none.
func (e *Engine) spentBranches(ctx context.Context, t *Task) []agent.SpentBranch {
	budget := agent.VerifyBudgetTurns()
	if budget == 0 {
		return nil
	}
	runs, err := t.Store.RecentIntentTurns(ctx)
	turns, intents := 0, make([]*db.Node, len(runs))
	for i, r := range runs {
		turns += len(r.UsageAt)
		intents[i] = r.Intent
	}
	var hypotheses []*db.Node
	if err == nil && turns > budget {
		hypotheses, err = t.Store.FactsBySubtypeContext(ctx, db.FactSubtypeHypothesis)
	}
	if err != nil {
		log.Printf("[planner] task %s: turns per hypothesis not read: %v", t.ID, err)
	}
	if err != nil || turns <= budget {
		return nil
	}
	return agent.SpentBranches(runs, e.puctPaths(t, intents), hypotheses, budget)
}

// puctPaths returns the places of intents, with one query for all their assets. The first
// asset of an intent names its host, else its text does as for a ban (intentTargets).
func (e *Engine) puctPaths(t *Task, intents []*db.Node) []db.PuctPath {
	var ids []int64
	for _, in := range intents {
		ids = append(ids, agent.IntentAssetIDs(in)...)
	}
	slices.Sort(ids)
	labels := map[int64]string{}
	if e.m != nil && e.m.assets != nil {
		// Without the assets the text still places an intent.
		assets, _ := e.m.assets.GetByIDs(slices.Compact(ids))
		for _, a := range assets {
			labels[a.ID] = puctLabel(a)
		}
	}
	known := e.taskHosts(t)
	paths := make([]db.PuctPath, len(intents))
	for i, in := range intents {
		var host, label string
		for _, id := range agent.IntentAssetIDs(in) {
			label = labels[id]
			if host, _ = db.PuctSurface(label); host != "" {
				break
			}
		}
		if host == "" {
			for _, tg := range e.intentTargets(in, func(name string) bool { return known.names(name) || known.inScope(name) }) {
				if tg.Kind != intercept.TargetCIDR {
					host = tg.Host
					break
				}
			}
		}
		paths[i] = agent.IntentPuctPath(in.Payload, host, label)
	}
	return paths
}

// recordPuct stores what an intent gained, while this run still holds its claim and before
// it is settled to state. A failure costs the ranking one run and nothing else.
func (e *Engine) recordPuct(t *Task, name string, intent *db.Node, token, state string) {
	if !db.PuctSchedulerEnabled() {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), puctQueryTime)
	defer cancel()
	if _, err := t.Store.RecordIntentOutcome(ctx, intent.ID, token, state, e.puctPaths(t, []*db.Node{intent})[0]); err != nil {
		log.Printf("[worker %s] task %s intent #%d: outcome not recorded: %v", name, t.ID, intent.ID, err)
	}
}

func (e *Engine) puctSignalsOf(taskID string) []db.PuctSignal {
	signals, _ := e.puctSignals.Load(taskID)
	out, _ := signals.([]db.PuctSignal)
	return out
}

// taskPuctSignals gives the coverage frontier (db.SetPuctSignals) the signals of a task.
func (e *Engine) taskPuctSignals(taskID int64) []db.PuctSignal {
	return e.puctSignalsOf(strconv.FormatInt(taskID, 10))
}

// notePuctSignals returns signals, which a planner calls once a round, so that each round
// also refreshes the signs its task is ranked by. They live in memory until the next round
// or the end of the task: a claim reads no traffic. After a restart they are missing until
// the first round.
func (s *Server) notePuctSignals(signals func(int64) []agent.PassiveSignalSummary) func(int64) []agent.PassiveSignalSummary {
	return func(taskID int64) []agent.PassiveSignalSummary {
		passive := signals(taskID)
		if db.PuctSchedulerEnabled() {
			s.engine.puctSignals.Store(strconv.FormatInt(taskID, 10),
				slices.Concat(agent.PuctSignalsOf(passive), agent.SourceLeadSignals(s.m.assets, taskID), s.m.jepaPuctSignals(taskID)))
		}
		return passive
	}
}

// jepaPuctSignals returns a sign for each host the world model was surprised by. Nothing
// is read unless its mode is active: in shadow mode nothing may act on its results.
func (m *Manager) jepaPuctSignals(taskID int64) []db.PuctSignal {
	if m.jepa == nil || m.jepa.mode != jepa.ModeActive {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), puctQueryTime)
	defer cancel()
	surprises, err := m.pg.JepaSurprises(ctx, taskID, db.MaxJepaSurprises)
	if err != nil {
		log.Printf("[jepa] task %d: surprises are not ranked by: %v", taskID, err)
		return nil
	}
	worth := map[int64]float64{}
	var ids []int64
	for _, s := range surprises {
		if s.AssetID == nil { // deleted since then
			continue
		}
		ids = append(ids, *s.AssetID)
		// A surprise has no upper bound. 1 is where a signal starts by default, and counts half.
		worth[*s.AssetID] = max(worth[*s.AssetID], 0.5*float64(s.Surprise)/(1+float64(s.Surprise)))
	}
	assets, err := m.assets.GetByIDs(ids)
	if err != nil {
		log.Printf("[jepa] task %d: surprises are not ranked by: %v", taskID, err)
		return nil
	}
	var out []db.PuctSignal
	for _, a := range assets {
		if host, _ := db.PuctSurface(puctLabel(a)); host != "" {
			out = append(out, db.PuctSignal{Host: host, Kind: "jepa_surprise", Weight: worth[a.ID]})
		}
	}
	return out
}

// puctLabel is the name a coverage cell has for an asset: its URL, else its host.
func puctLabel(a *db.Asset) string { return cmp.Or(a.URL, a.Domain, a.IP, a.RootDomain) }
