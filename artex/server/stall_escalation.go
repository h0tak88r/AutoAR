package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/norma/llm"
)

// Stall escalation: when the last finished intents on a host gave no verified fact or
// capability and no finding, the next worker on it runs on a second LLM profile, and so
// does the planning round after rounds that led nowhere. This is not the advance of the
// task's profile chain after failed calls (llmFailStreakThreshold): the chain does not
// move, and nothing is stored, so the first intent that brings a result also brings the
// normal profile back.
const (
	EscalationLLMProfileEnv  = "ARTEX_ESCALATION_LLM_PROFILE"  // profile id, else exact name; empty or 0 = off
	EscalationAfterStallsEnv = "ARTEX_ESCALATION_AFTER_STALLS" // 1 to 20

	defaultEscalationAfterStalls = 2
	maxEscalationAfterStalls     = 20

	// defaultTurnMaxTokens is the output cap Norma sends for a turn when the session
	// sets none.
	defaultTurnMaxTokens = 32768
)

func escalationAfterStalls() int {
	n, err := strconv.Atoi(strings.TrimSpace(os.Getenv(EscalationAfterStallsEnv)))
	if err != nil || n < 1 || n > maxEscalationAfterStalls {
		return defaultEscalationAfterStalls
	}
	return n
}

// stallEscalation is the escalation of one worker run or planning round. It travels in
// the run's context, so only the calls of that run see it.
type stallEscalation struct {
	route     profileRoute
	s         *Server
	task      *Task
	intentID  int64 // 0 = a planning round
	profileID int64
	normalID  int64 // what the run falls back to, 0 = environment configuration
	// Output caps of a turn: the one the session sends and the profile's own.
	sessionCap, ownCap int
	off                atomic.Bool
}

// profileRoute says why a run is on a second profile, for its traces.
type profileRoute struct{ mode, label, profile string }

var stallRoute = profileRoute{mode: "stall_escalation", label: "stall escalation", profile: "escalation"}

type stallEscalationKey struct{}

// stallEscalationFrom returns the escalation of the run, nil when it has none or fell
// back already.
func stallEscalationFrom(ctx context.Context) *stallEscalation {
	esc, _ := ctx.Value(stallEscalationKey{}).(*stallEscalation)
	if esc == nil || esc.off.Load() {
		return nil
	}
	return esc
}

// escalationSetting returns the escalation profile set for the task, empty = off. byName:
// the setting may be the name of a profile.
func escalationSetting(ctx context.Context, t *Task) (setting string, byName bool) {
	opts, err := t.Store.LaunchOptions(ctx)
	if err != nil && !errors.Is(err, sql.ErrNoRows) { // a task of an old release has no origin node
		log.Printf("[stall-escalation] task %s: cannot read the launch options: %v", t.ID, err)
		return "", false
	}
	setting = strings.TrimSpace(os.Getenv(EscalationLLMProfileEnv))
	if opts.EscalationLLMProfileID != nil {
		setting = strconv.FormatInt(*opts.EscalationLLMProfileID, 10)
	}
	if setting == "0" {
		setting = ""
	}
	return setting, opts.EscalationLLMProfileID == nil
}

// withStallEscalation puts the worker run of intent on the escalation profile when the
// task has one and the last intents on a host of intent led nowhere. In every other case
// it returns ctx.
func (s *Server) withStallEscalation(ctx context.Context, t *Task, intent *db.Node) context.Context {
	if setting, branch := branchProfile(intent); setting != "" {
		return s.escalate(ctx, t, stallRoute, setting, true, "worker", intent.ID,
			fmt.Sprintf("the start of tournament branch %s, which has a profile of its own", branch))
	}
	setting, byName := escalationSetting(ctx, t)
	if setting == "" {
		return ctx
	}
	stalls, host, err := s.engine.hostStalls(ctx, t, intent)
	if err != nil {
		log.Printf("[stall-escalation] task %s: cannot count the intents without result: %v", t.ID, err)
		return ctx
	}
	threshold := escalationAfterStalls()
	if stalls < threshold {
		return ctx
	}
	if host != "" {
		host = " on " + oneLineBounded(host, 120)
	}
	return s.escalate(ctx, t, stallRoute, setting, byName, "worker", intent.ID,
		fmt.Sprintf("%d finished intents%s in a row without a verified fact, capability or finding (threshold %d)", stalls, host, threshold))
}

// hostStalls counts the finished intents without a result since the last one with a
// result, for each host that intent names, and returns the largest count and its host.
// An intent on other hosts only is skipped: it says nothing about this one. An intent
// that names no host counts for every host. When intent itself names none, the count is
// the one of the whole task.
func (e *Engine) hostStalls(ctx context.Context, t *Task, intent *db.Node) (int, string, error) {
	known := e.taskHosts(t)
	hostsOf := func(in *db.Node) (hosts []string) {
		for _, tg := range e.intentTargets(in, func(name string) bool { return known.names(name) || known.inScope(name) }) {
			if tg.Kind != intercept.TargetCIDR {
				hosts = append(hosts, tg.Host)
			}
		}
		return hosts
	}
	hosts := hostsOf(intent)
	if len(hosts) == 0 {
		n, err := t.Store.StalledIntents(ctx, intent.ID)
		return n, "", err
	}
	last, err := t.Store.EndedIntents(ctx, intent.ID)
	if err != nil {
		return 0, "", err
	}
	stalls, gained := make([]int, len(hosts)), make([]bool, len(hosts))
	for _, in := range last {
		if !slices.Contains(gained, false) {
			break
		}
		named := hostsOf(&db.Node{Payload: in.Payload})
		if len(named) == 0 {
			named = hostsOf(&db.Node{Anchors: in.Anchors})
		}
		for i, host := range hosts {
			if gained[i] || len(named) > 0 && !slices.Contains(named, host) {
				continue
			}
			if in.Gained {
				gained[i] = true
			} else {
				stalls[i]++
			}
		}
	}
	most := slices.Index(stalls, slices.Max(stalls))
	return stalls[most], hosts[most], nil
}

// withPlannerEscalation puts a planning round on the escalation profile when the task has
// one and the rounds before it led nowhere: they queued no work on the same input, or
// their overview kept asking to reassess the hypothesis. It only reads the state that the
// rounds left.
func (s *Server) withPlannerEscalation(ctx context.Context, t *Task, planner *agent.Planner) context.Context {
	setting, byName := escalationSetting(ctx, t)
	if setting == "" {
		return ctx
	}
	threshold := escalationAfterStalls()
	if n := planner.ReassessmentRounds(); n >= threshold {
		return s.escalate(ctx, t, stallRoute, setting, byName, "planner", 0,
			fmt.Sprintf("%d planning rounds in a row with a hypothesis to reassess (threshold %d)", n, threshold))
	}
	// The MaxPlanningFailures-th failed round is the last one until new input arrives.
	threshold = min(threshold, db.MaxPlanningFailures-1)
	progress, err := t.Store.PlanningProgress(ctx)
	if err == nil && (progress.State != "stalled" || progress.Failures < threshold) {
		return ctx
	}
	var now db.PlanningSnapshot
	if err == nil {
		now, err = t.Store.PlanningSnapshot(ctx)
	}
	if err != nil {
		log.Printf("[stall-escalation] task %s: cannot read the planning state: %v", t.ID, err)
		return ctx
	}
	if now.Fingerprint != progress.Fingerprint {
		return ctx
	}
	return s.escalate(ctx, t, stallRoute, setting, byName, "planner", 0,
		fmt.Sprintf("%d failed planning rounds in a row on the same input (threshold %d)", progress.Failures, threshold))
}

// escalate returns the context of a run of agentKey on the second profile of route, or ctx
// when the run has to stay on its normal one.
func (s *Server) escalate(ctx context.Context, t *Task, route profileRoute, setting string, byName bool, agentKey string, intentID int64, reason string) context.Context {
	runtime := &taskLLMRuntime{s: s, taskID: t.ID, agentKey: agentKey}
	normal, err := runtime.currentFor(ctx)
	if err != nil {
		return ctx // the run fails on it as it does without escalation
	}
	esc := &stallEscalation{route: route, s: s, task: t, intentID: intentID, normalID: normal.sourceID}
	if esc.profileID, err = s.escalationProfileID(setting, byName); err != nil {
		esc.stayNormal(fmt.Errorf("the %s setting: %w", route.profile, err))
		return ctx
	}
	if esc.profileID == esc.normalID {
		return ctx
	}
	_, cfg, ok := s.providerForProfile(esc.profileID)
	if !ok {
		esc.stayNormal(esc.unusable())
		return ctx
	}
	if s.llmHealth.IsOpen(esc.profileID) {
		esc.stayNormal(fmt.Errorf("the %s profile is cooling down after failed calls", route.profile))
		return ctx
	}
	esc.sessionCap, esc.ownCap = turnMaxTokens(runtime.maxTokens()), turnMaxTokens(cfg.MaxTokens)
	next, previous := s.llmAuditProfile(esc.profileID), s.llmAuditProfile(esc.normalID)
	esc.trace(fmt.Sprintf("%s: %s runs on %s instead of %s after %s",
		route.label, esc.run(), llmAuditProfileLabel(next), llmAuditProfileLabel(previous), reason), reason, previous, next)
	ctx = context.WithValue(ctx, stallEscalationKey{}, esc)
	return agent.WithSecondModel(ctx, func() (agent.SecondModel, bool) {
		return agent.SecondModel{Window: cfg.CompactionWindow(), NonStreaming: !cfg.Stream}, !esc.off.Load()
	})
}

func (e *stallEscalation) unusable() error {
	return fmt.Errorf("the %s profile is missing or cannot be used", e.route.profile)
}

// escalationProfileID resolves the setting to a stored profile. byName also accepts an
// exact profile name; an id wins over a name made of digits.
func (s *Server) escalationProfileID(setting string, byName bool) (int64, error) {
	if id, err := strconv.ParseInt(setting, 10, 64); err == nil {
		p, err := s.m.pg.ProfileByID(id)
		if err != nil {
			return 0, err
		}
		if p != nil {
			return id, nil
		}
	}
	if byName {
		profiles, err := s.m.pg.ListProfiles()
		if err != nil {
			return 0, err
		}
		for _, p := range profiles {
			if p.Name == setting {
				return p.ID, nil
			}
		}
	}
	return 0, fmt.Errorf("no LLM profile matches %q", setting)
}

func turnMaxTokens(configured int) int {
	if configured > 0 {
		return configured
	}
	return defaultTurnMaxTokens
}

// apply puts the escalation profile into sel. It returns false when the run stays on its
// normal profile. profileID stays 0: a failure here never moves the task's chain.
func (e *stallEscalation) apply(sel *taskLLMSelection) bool {
	if e == nil {
		return false
	}
	prov, cfg, ok := e.s.providerForProfile(e.profileID)
	if !ok {
		e.giveUp(e.unusable())
		return false
	}
	sel.provider, sel.retry, sel.escalation = prov, cfg.Retry, e
	sel.sourceID, sel.healthProfileID = e.profileID, e.profileID
	return true
}

// request gives an escalated call the profile's own output cap. The session keeps the
// cap of the normal profile, which a call replayed after a fallback needs. A call with a
// smaller cap of its own, such as a compaction summary, keeps it.
func (e *stallEscalation) request(req llm.CompletionRequest) llm.CompletionRequest {
	if e != nil && (req.MaxTokens == e.sessionCap || req.MaxTokens > e.ownCap) {
		req.MaxTokens = e.ownCap
	}
	return req
}

// fallBack ends the escalation of the run after a failed call and reports whether it
// did. The caller may then replay the request on the normal profile, provided that
// nothing was delivered.
func (e *stallEscalation) fallBack(ctx context.Context, cause error) bool {
	if e == nil || ctx.Err() != nil {
		return false
	}
	e.giveUp(cause)
	return true
}

func (e *stallEscalation) giveUp(cause error) {
	if e.off.CompareAndSwap(false, true) {
		e.stayNormal(cause)
	}
}

// stayNormal records that the run uses its normal profile although escalation was due.
func (e *stallEscalation) stayNormal(cause error) {
	if e.s == nil {
		return
	}
	previous, next := e.s.llmAuditProfile(e.profileID), e.s.llmAuditProfile(e.normalID)
	e.trace(fmt.Sprintf("%s: %s uses its normal profile %s: %v",
		e.route.label, e.run(), llmAuditProfileLabel(next), cause), cause.Error(), previous, next)
}

// run names the run for the operator.
func (e *stallEscalation) run() string {
	if e.intentID == 0 {
		return "this planning round"
	}
	return fmt.Sprintf("intent #%d", e.intentID)
}

func (e *stallEscalation) trace(summary, reason string, previous, next *llmAuditProfile) {
	metadata, _ := json.Marshal(llmActivityMetadata{LLMTransition: llmTransitionAudit{
		Mode: e.route.mode, Reason: reason, Previous: previous, Next: next,
	}})
	var node *int64
	if e.intentID != 0 {
		node = &e.intentID
	}
	e.s.engine.emitActivity(e.task, db.Activity{NodeID: node, Worker: "system", Kind: "llm_switch", Summary: summary, Detail: reason, Metadata: metadata})
	log.Printf("[%s] task %s: %s", strings.ReplaceAll(e.route.label, " ", "-"), e.task.ID, summary)
}
