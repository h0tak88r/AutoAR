// Package hunt is the Hunt Run engine: the loop that drives one autonomous
// audit over the shared run-graph (db.HuntRun / HuntNode / HuntEdge).
//
// The coordination model is a blackboard, not agent-to-agent messaging (the
// model Bug Bunny and ARTEX both use): a planner reads the graph and queues
// intents; worker agents claim queued intents from the frontier, run them, and
// write facts and candidate findings back; a validator proves each candidate
// before it counts as a finding. Agents never talk to each other — the graph is
// the message bus, the work queue, and the memory, all at once.
//
// This file owns the loop and the role interfaces. The concrete planner /
// worker / validator that call a model and hit the target live behind these
// interfaces (so they are swappable and testable): the worker is the existing
// autoar-hunter, the validator the autoar-validator + 7-Question Gate, and the
// planner an Opus orchestrator. Nothing here makes a network request or calls a
// model directly.
package hunt

import (
	"context"
	"errors"
	"fmt"

	"github.com/h0tak88r/AutoAR/internal/captchasolver"
	"github.com/h0tak88r/AutoAR/internal/db"
)

// Planner reads the run-graph and queues new intents (scoped checks), plus any
// goals or hints. It is the only node that emits intents. It returns how many
// intents it queued this call; 0 means "nothing more to plan right now".
type Planner interface {
	Plan(ctx context.Context, runID string) (queued int, err error)
}

// Worker runs one claimed intent against the target and writes what it learned
// back to the graph — facts (including negative ones) and candidate findings,
// linked to the intent. It returns how many tool calls it spent, which the
// engine charges against the run's budget.
type Worker interface {
	Execute(ctx context.Context, runID string, intent *db.HuntNode) (toolCalls int, err error)
}

// Validator proves or rejects one queued candidate finding: it re-runs the PoC
// and sets the finding node to verified or rejected. A finding counts only once
// a Validator has verified it.
type Validator interface {
	Verify(ctx context.Context, runID string, finding *db.HuntNode) error
}

// Models records which model each role uses. The planner and validator run on
// Opus (planning and proof need the reasoning); workers run on a cheaper model;
// a cyber-classifier refusal falls back to Opus 4.6. The concrete role clients
// read this; the engine only carries it.
type Models struct {
	Planner       string
	Worker        string
	Validator     string
	Compactor     string
	CyberFallback string
}

// DefaultModels is the roster from the engine plan: Opus (via admin subscription)
// orchestrates and proves; DeepSeek V4.1 Flash does the cheap high-volume
// worker checks; Opus 4.6 handles cyber-classifier refusal fallback.
func DefaultModels() Models {
	return Models{
		Planner:       "subscription:claude-opus+mythos",
		Worker:        "deepseek-ai/DeepSeek-V4.1-Flash-1214",
		Validator:     "subscription:claude-opus+mythos",
		Compactor:     "deepseek-ai/DeepSeek-V4.1-Flash-1214",
		CyberFallback: "claude-opus-4-6",
	}
}

// Engine runs the loop. Planner, Worker and Validator are required.
type Engine struct {
	Planner   Planner
	Worker    Worker
	Validator Validator

	// WorkerName labels the claims this engine makes (the worker column on an
	// intent). With one engine process it is informational; the atomic claim in
	// the store already makes several workers safe.
	WorkerName string
	// MaxIterations bounds plan→drain→validate cycles so a misbehaving planner
	// can't loop forever. 0 uses a sane default.
	MaxIterations int
	// Logf, when set, receives one line per significant step.
	Logf func(format string, args ...any)
	// OnOperatorNeeded, when set, is called once when a run pauses for a human
	// operator to solve a bot-challenge (the operator take-over path), with the
	// run id and a ready-to-surface message. Used to notify the operator (UI run
	// state, Discord).
	OnOperatorNeeded func(runID, message string)
	// CaptchaSolver, when set, enables auto-solving CAPTCHAs via a third-party
	// service instead of pausing for the operator. Falls back to operator
	// take-over when solving fails. Admin-only setting.
	CaptchaSolver *captchasolver.Solver
}

const defaultMaxIterations = 1000

func (e *Engine) logf(format string, args ...any) {
	if e.Logf != nil {
		e.Logf(format, args...)
	}
}

// Run drives one Hunt Run to completion: it loops plan → drain the intent
// frontier (claim + execute) → validate candidate findings, until the planner
// stops producing work and the frontier is empty, the budget is spent, or the
// iteration cap is hit. It returns the terminal run status.
//
// The run is marked running at the start and done/failed at the end. Cancelling
// ctx pauses the run (resumable) and returns ctx.Err().
func (e *Engine) Run(ctx context.Context, runID string) (string, error) {
	if e.Planner == nil || e.Worker == nil || e.Validator == nil {
		return "", errors.New("hunt engine: planner, worker and validator are all required")
	}
	run, err := db.GetRun(runID)
	if err != nil {
		return "", err
	}
	if run == nil {
		return "", fmt.Errorf("hunt engine: run %q not found", runID)
	}
	maxIter := e.MaxIterations
	if maxIter <= 0 {
		maxIter = defaultMaxIterations
	}
	worker := e.WorkerName
	if worker == "" {
		worker = "engine"
	}
	if err := db.SetRunStatus(runID, db.RunRunning); err != nil {
		return "", err
	}

	finish := func(status string) (string, error) {
		if serr := db.SetRunStatus(runID, status); serr != nil {
			return status, serr
		}
		e.logf("run %s finished: %s", runID, status)
		return status, nil
	}

	for iter := 0; iter < maxIter; iter++ {
		if err := ctx.Err(); err != nil {
			_ = db.SetRunStatus(runID, db.RunPaused)
			return db.RunPaused, err
		}

		// 1. Plan: the planner reads the graph and queues new intents.
		planned, err := e.Planner.Plan(ctx, runID)
		if err != nil {
			if ctx.Err() != nil { // cancelled mid-plan → pause, not fail
				_ = db.SetRunStatus(runID, db.RunPaused)
				return db.RunPaused, ctx.Err()
			}
			_, _ = finish(db.RunFailed)
			return db.RunFailed, fmt.Errorf("planner: %w", err)
		}
		e.logf("run %s iter %d: planned %d intent(s)", runID, iter, planned)

		// 2. Drain the frontier: claim and execute queued intents.
		worked := 0
		exhausted := false
		for {
			if err := ctx.Err(); err != nil {
				_ = db.SetRunStatus(runID, db.RunPaused)
				return db.RunPaused, err
			}
			intent, err := db.ClaimNextIntent(runID, worker)
			if err != nil {
				if ctx.Err() != nil {
					_ = db.SetRunStatus(runID, db.RunPaused)
					return db.RunPaused, ctx.Err()
				}
				_, _ = finish(db.RunFailed)
				return db.RunFailed, fmt.Errorf("claim: %w", err)
			}
			if intent == nil {
				break // frontier empty
			}
			worked++
			calls, execErr := e.Worker.Execute(ctx, runID, intent)
			if execErr != nil {
				// Bot-challenge detected: try auto-solving if a solver is
				// configured, otherwise pause for the human operator.
				var opErr *OperatorNeededError
				if errors.As(execErr, &opErr) {
					if e.CaptchaSolver != nil {
						solveType := ChallengeToSolverType(opErr.Challenge.Kind)
						if solveType != "" {
							e.logf("run %s: auto-solving %s challenge", runID, opErr.Challenge.Kind)
							_, solveErr := e.CaptchaSolver.Solve(ctx, captchasolver.Request{Type: solveType})
							if solveErr == nil {
								e.logf("run %s: challenge auto-solved, re-queuing intent", runID)
								_ = db.UpdateNode(intent.ID, db.HuntNodeEdit{Status: ptr(db.NodeQueued), Worker: ptr("")})
								_, _ = db.AddNode(db.HuntNode{
									RunID:  runID,
									Kind:   db.NodeFact,
									Title:  "auto-solved " + opErr.Challenge.Kind + " challenge",
									Body:   "CAPTCHA auto-solved via " + string(e.CaptchaSolver.Backend) + " service",
									Status: db.NodeDone,
								})
								continue
							}
							e.logf("run %s: auto-solve failed (%v), falling back to operator", runID, solveErr)
						}
					}
					if perr := e.pauseForOperator(runID, intent, opErr.Challenge); perr != nil {
						_, _ = finish(db.RunFailed)
						return db.RunFailed, fmt.Errorf("operator-needed: %w", perr)
					}
					return db.RunOperatorNeeded, nil
				}
				// A failed check does not fail the run: record it as blocked and
				// move on, the way a human hunter parks a stuck lead.
				_ = db.UpdateNode(intent.ID, db.HuntNodeEdit{Status: ptr(db.NodeBlocked)})
				e.logf("run %s: intent %s blocked: %v", runID, intent.ID, execErr)
			} else {
				// If the worker left the intent running, close it.
				if cur, _ := db.GetNode(intent.ID); cur != nil && cur.Status == db.NodeRunning {
					_ = db.UpdateNode(intent.ID, db.HuntNodeEdit{Status: ptr(db.NodeDone)})
				}
			}
			if calls > 0 {
				used, done, aerr := db.AddRunToolCalls(runID, calls)
				if aerr != nil {
					_, _ = finish(db.RunFailed)
					return db.RunFailed, fmt.Errorf("budget: %w", aerr)
				}
				if done {
					e.logf("run %s: budget spent (%d calls)", runID, used)
					exhausted = true
					break
				}
			}
		}

		// 3. Validate: prove or reject each queued candidate finding.
		cands, err := db.ListNodes(db.HuntNodeFilter{RunID: runID, Kind: db.NodeFinding, Status: db.NodeQueued})
		if err != nil {
			_, _ = finish(db.RunFailed)
			return db.RunFailed, fmt.Errorf("list candidates: %w", err)
		}
		for _, f := range cands {
			if err := e.Validator.Verify(ctx, runID, f); err != nil {
				// A validator error leaves the candidate queued for a later pass;
				// it does not fail the run.
				e.logf("run %s: validate %s errored: %v", runID, f.ID, err)
			}
		}

		if exhausted {
			return finish(db.RunDone)
		}
		// 4. Stop when the planner queued nothing and the frontier was empty:
		// goals are closed (or there is nothing left to try).
		if planned == 0 && worked == 0 {
			return finish(db.RunDone)
		}
	}
	e.logf("run %s hit the iteration cap (%d)", runID, maxIter)
	return finish(db.RunDone)
}

// pauseForOperator moves the run into the operator_needed state after the worker
// hit a bot-challenge it must not solve. It records the challenge as a fact on
// the run-graph (so the exploration view shows why the run paused), re-queues the
// intent that was blocked (so resume re-runs it once the operator has solved the
// challenge), sets the run status, and fires the OnOperatorNeeded signal. It
// never touches the challenge itself.
func (e *Engine) pauseForOperator(runID string, intent *db.HuntNode, ch BotChallenge) error {
	target := ""
	if run, _ := db.GetRun(runID); run != nil {
		target = run.Target
	}
	msg := OperatorNeededMessage(target, ch)

	// Record the pause reason on the graph.
	fact, err := db.AddNode(db.HuntNode{
		RunID:  runID,
		Kind:   db.NodeFact,
		Title:  "operator needed: " + ch.Kind + " challenge",
		Body:   msg,
		Status: db.NodeDone,
	})
	if err != nil {
		return err
	}
	if intent != nil {
		_, _ = db.AddEdge(runID, intent.ID, fact.ID, db.EdgeYields)
		// Re-queue the blocked intent and clear its worker so resume re-claims it.
		_ = db.UpdateNode(intent.ID, db.HuntNodeEdit{Status: ptr(db.NodeQueued), Worker: ptr("")})
	}

	if err := db.SetRunStatus(runID, db.RunOperatorNeeded); err != nil {
		return err
	}
	e.logf("run %s: operator needed (%s challenge) — paused for a human; agent did not attempt to solve it", runID, ch.Kind)
	if e.OnOperatorNeeded != nil {
		e.OnOperatorNeeded(runID, msg)
	}
	return nil
}

func ptr[T any](v T) *T { return &v }
