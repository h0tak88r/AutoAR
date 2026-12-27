package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/jackc/pgx/v5/pgconn"
)

// Tournament: when the planner's newest direction got stuck, or a strong capability lies
// unused, two or three workers follow that one objective at the same time, each from an
// angle of its own. The first branch that shows it ends the others. The branches are open
// intents like any other (db/tournament.go), so worker slots, budget, scope, approvals
// and leases apply to them unchanged. Off by default.
const (
	HypothesisTournamentEnv  = "ARTEX_HYPOTHESIS_TOURNAMENT"   // off, on (3 branches), 2 or 3
	HypothesisLLMProfilesEnv = "ARTEX_HYPOTHESIS_LLM_PROFILES" // profile id or exact name per branch, comma separated

	tournamentTimeout = 10 * time.Second
)

// tournamentBranches returns how many branches a tournament of the task may have, 0 = the
// task holds none. The launch option is read once per task and process.
func (e *Engine) tournamentBranches(ctx context.Context, t *Task) int {
	n := t.branches.Load()
	if n == nil {
		opts, err := t.Store.LaunchOptions(ctx)
		if err != nil && !errors.Is(err, sql.ErrNoRows) { // a task of an old release has no origin node
			log.Printf("[tournament] task %s: cannot read the launch options: %v", t.ID, err)
			return 0
		}
		if n = opts.HypothesisBranches; n == nil {
			unset := -1
			n = &unset
		}
		t.branches.Store(n)
	}
	if *n >= 0 {
		return tournamentSize(strconv.Itoa(*n))
	}
	return tournamentSize(os.Getenv(HypothesisTournamentEnv))
}

func tournamentSize(setting string) int {
	switch strings.ToLower(strings.TrimSpace(setting)) {
	case "on", "3":
		return db.MaxBranches
	case "2":
		return 2
	}
	return 0
}

// branchProfile returns the LLM profile set for the branch that intent is, "" = none.
func branchProfile(intent *db.Node) (setting, branch string) {
	if branch = agent.BranchName(intent); branch == "" {
		return "", ""
	}
	profiles := strings.Split(os.Getenv(HypothesisLLMProfilesEnv), ",")
	if i := int(branch[0] - 'A'); i < len(profiles) {
		setting = strings.TrimSpace(profiles[i])
	}
	if setting == "0" {
		setting = ""
	}
	return setting, branch
}

// openTournament puts a tournament on the graph when one is due, so that the planning
// round about to start sees its branches. ctx is the one of that round. It reports
// whether the task may hold tournaments at all. A failure only means that the task goes
// on without one.
func (e *Engine) openTournament(ctx context.Context, t *Task) bool {
	n := e.tournamentBranches(ctx, t)
	if n == 0 {
		return false
	}
	if n = min(n, e.m.Workers()); n < db.MinBranches || !e.dispatching(t) || e.budgetBlocksClaim(t.ID) {
		return true
	}
	objective, summary, reason, err := e.tournamentObjective(ctx, t)
	if err != nil {
		log.Printf("[tournament] task %s: cannot look for an objective: %v", t.ID, err)
	}
	if err != nil || objective == nil {
		return true
	}
	assets, _ := e.intentFrontierTargets(objective)
	if err := e.tournamentRefused(ctx, t, objective, summary, assets); err != nil {
		log.Printf("[tournament] task %s: none on #%d: %v", t.ID, objective.ID, err)
		return true
	}
	ids, err := t.Store.OpenTournament(ctx, objective, summary, assets, n)
	if err != nil {
		log.Printf("[tournament] task %s: cannot open one on #%d: %v", t.ID, objective.ID, err)
	}
	if len(ids) == 0 {
		return true
	}
	t.Store.WakeWorkers()
	e.traceTournament(t, objective.ID, fmt.Sprintf("tournament: %d branches %v follow objective #%d from different angles: %s", len(ids), ids, objective.ID, reason))
	return true
}

// tournamentObjective returns the objective that is due, nil when there is none, with the
// direction of its branches and the reason for the operator.
func (e *Engine) tournamentObjective(ctx context.Context, t *Task) (objective *db.Node, summary, reason string, err error) {
	if objective, err = t.Store.StalledObjective(ctx); err != nil {
		return nil, "", "", err
	}
	if objective != nil {
		// The objective has ended and is counted with the others: id 0 keeps it from
		// being counted once more as the intent about to run.
		stalls, host, err := e.hostStalls(ctx, t, &db.Node{Payload: objective.Payload, Anchors: objective.Anchors})
		if err != nil {
			return nil, "", "", err
		}
		if stalls >= escalationAfterStalls() {
			if host != "" {
				host = " on " + oneLineBounded(host, 120)
			}
			return objective, intentSummaryOf(objective), fmt.Sprintf("%d finished intents%s in a row brought no result", stalls, host), nil
		}
		stuck, err := planningStuck(ctx, t)
		if err != nil {
			return nil, "", "", err
		}
		if stuck {
			return objective, intentSummaryOf(objective), "the last planning round queued no work on the same input", nil
		}
	}
	// A capability has to be older than the last planning round: the planner has the
	// first chance to use it.
	seen, ok := e.planSeen.Load(t.ID)
	if !ok {
		return nil, "", "", nil
	}
	untried, err := t.Store.UntriedCapabilities(ctx, seen.(int64))
	if err != nil || len(untried) == 0 {
		return nil, "", "", err
	}
	id, summary, err := agent.CapabilityObjective(t.Store, untried)
	if err != nil || id == 0 {
		return nil, "", "", err
	}
	objective, err = t.Store.TournamentObjective(ctx, id)
	return objective, summary, "a verified capability of high value has not been used", err
}

// planningStuck reports whether the last planning round queued no work and nothing has
// changed since.
func planningStuck(ctx context.Context, t *Task) (bool, error) {
	progress, err := t.Store.PlanningProgress(ctx)
	if err != nil || progress.State != "stalled" {
		return false, err
	}
	now, err := t.Store.PlanningSnapshot(ctx)
	return err == nil && now.Fingerprint == progress.Fingerprint, err
}

// tournamentRefused applies to the direction summary what applies to a new intent of the
// planner, and to an open one before a worker takes it.
func (e *Engine) tournamentRefused(ctx context.Context, t *Task, objective *db.Node, summary string, assets []int64) error {
	if strings.TrimSpace(summary) == "" {
		return errors.New("the objective has no summary")
	}
	branch := &db.Node{Payload: objective.Payload, Anchors: objective.Anchors}
	if objective.Kind != db.KindIntent {
		branch.Payload, _ = json.Marshal(map[string]any{"summary": summary})
	}
	if h := e.banHold(t); h != nil && e.intentHeld(h, branch) {
		return errors.New("its hosts are banned at the moment")
	}
	if len(assets) > 0 {
		taskID, _ := strconv.ParseInt(t.ID, 10, 64)
		hits, err := e.m.assets.CheckAssetsIntercept(taskID, assets)
		if err != nil {
			return fmt.Errorf("asset interception check failed: %w", err)
		}
		if len(hits) > 0 {
			return fmt.Errorf("its assets failed the test-scope check: %s", hits[0].Describe())
		}
	}
	var parents []int64 // nothing was derived from a capability yet
	if objective.Kind == db.KindIntent {
		origin, err := t.Store.OriginFactID() // add_intent does not count it as a parent
		if err != nil {
			return err
		}
		edges, err := t.Store.EdgesTouching([]int64{objective.ID})
		if err != nil {
			return err
		}
		for _, edge := range edges {
			if edge.Rel == db.RelDerivedFrom && edge.To == objective.ID && edge.From != origin {
				parents = append(parents, edge.From)
			}
		}
	}
	return agent.CheckTournamentObjective(ctx, t.Store, summary, assets, parents)
}

// settleTournaments decides the tournaments of the task in which a branch has shown the
// objective, and cancels the runs of the branches that lost. It keeps its own short
// deadline, because it also runs when the run around it was cancelled. It never waits for
// the runs it cancels. When it fails, the next call makes up for it: the claim sweep and
// the end of every branch call it.
func (e *Engine) settleTournaments(t *Task) {
	ctx, cancel := context.WithTimeout(context.Background(), tournamentTimeout)
	defer cancel()
	decided, halted, err := t.Store.SettleTournaments(ctx, agent.FindingDoubts())
	// It gives up when another writer holds a branch, and has let go of its own locks then.
	for busy := (*pgconn.PgError)(nil); errors.As(err, &busy) && busy.Code == "55P03" && ctx.Err() == nil; {
		decided, halted, err = t.Store.SettleTournaments(ctx, agent.FindingDoubts())
	}
	if err != nil {
		log.Printf("[tournament] task %s: cannot settle: %v", t.ID, err)
		return
	}
	e.workMu.Lock()
	for _, id := range halted {
		if run := e.work[id]; run != nil {
			run.cancel(agent.AbortSiblingWon)
		}
	}
	e.workMu.Unlock()
	for _, d := range decided {
		e.traceTournament(t, d.Winner, fmt.Sprintf("tournament: branch %s (#%d) showed objective #%d, %d other branches stopped", d.Branch, d.Winner, d.Objective, d.Stopped))
	}
}

func (e *Engine) traceTournament(t *Task, node int64, summary string) {
	log.Printf("[tournament] task %s: %s", t.ID, summary)
	e.emitActivity(t, db.Activity{NodeID: &node, Worker: "system", Kind: "text", Summary: summary})
}
