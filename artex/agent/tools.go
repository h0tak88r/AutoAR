package agent

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"path"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/Autumn-27/artex/cvss"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/knowledge"
	acperm "github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

// compactIntents distills intents to {id, summary, state, asset_ids, parents,
// yields} so the planner sees both the direction and its LINEAGE — parents (the
// upstream nodes it derived from: facts/intents/findings) and yields (the facts/
// findings it produced) — without pulling full payloads. parentsOf/yieldsOf are
// built from the exploration edges in graph_overview.
// normalizeDirection fingerprints an intent summary for stagnation detection:
// case-folded, all digits collapsed to '#', whitespace collapsed. Two intents
// aimed at the same thing with different IDs/counts/URLs fingerprint the same.
func normalizeDirection(summary string) string {
	var b strings.Builder
	digit := false
	for _, r := range strings.ToLower(strings.Join(strings.Fields(summary), " ")) {
		if r >= '0' && r <= '9' {
			if !digit {
				b.WriteByte('#')
			}
			digit = true
			continue
		}
		digit = false
		b.WriteRune(r)
	}
	return b.String()
}

// detectStagnation (ouroboros take, #99) flags directions whose normalized
// summary repeats stagnationMinRepeats times among finished intents while no
// finding has been produced since the FIRST attempt at that direction: the
// planner is grinding the same shape of work without yield. Pure function over
// (finished intents, findings) so it is unit-testable without a store.
const stagnationMinRepeats = 3

func detectStagnation(done, findings []*db.Node) []map[string]any {
	type dir struct {
		firstID int64
		repeats int
		summary string
	}
	dirs := map[string]*dir{}
	order := []string{}
	for _, n := range done {
		var payload map[string]any
		_ = json.Unmarshal(n.Payload, &payload)
		summ, _ := payload["summary"].(string)
		if strings.TrimSpace(summ) == "" {
			continue
		}
		fp := normalizeDirection(summ)
		if fp == "" {
			continue
		}
		d, ok := dirs[fp]
		if !ok {
			d = &dir{firstID: n.ID, summary: summ}
			dirs[fp] = d
			order = append(order, fp)
		}
		if n.ID < d.firstID {
			d.firstID = n.ID
			d.summary = summ
		}
		d.repeats++
	}
	var out []map[string]any
	for _, fp := range order {
		d := dirs[fp]
		if d.repeats < stagnationMinRepeats {
			continue
		}
		produced := false
		for _, f := range findings {
			if f.ID > d.firstID {
				produced = true
				break
			}
		}
		if produced {
			continue
		}
		out = append(out, map[string]any{
			"direction": d.summary,
			"repeats":   d.repeats,
			"since":     d.firstID,
		})
		if len(out) >= 3 {
			break
		}
	}
	return out
}

func compactIntents(ns []*db.Node, parentsOf, yieldsOf map[int64][]int64) []map[string]any {
	out := make([]map[string]any, 0, len(ns))
	for _, n := range ns {
		var p map[string]any
		_ = json.Unmarshal(n.Payload, &p)
		m := map[string]any{"id": n.ID, "summary": p["summary"], "state": n.State}
		if n.Inherited {
			m["source_task_id"] = n.SourceTaskID
			m["inherited"] = true
		}
		// asset_ids is the structured "which assets this direction covers" signal for
		// dedup; fall back to legacy payload keys (target_ids plural, then target_id
		// single) so intents stored before the rename still surface their anchors.
		if tg, ok := p["asset_ids"]; ok && tg != nil {
			m["asset_ids"] = tg
		} else if tg, ok := p["target_ids"]; ok && tg != nil {
			m["asset_ids"] = tg
		} else if tg, ok := p["target_id"]; ok && tg != nil && tg != "" {
			m["asset_ids"] = []any{tg}
		}
		if ps := parentsOf[n.ID]; len(ps) > 0 {
			m["parents"] = ps // upstream: which nodes this intent derived from (multiple facts can jointly produce one intent)
		}
		if ys := yieldsOf[n.ID]; len(ys) > 0 {
			m["yields"] = ys // downstream: which facts/findings this intent produced
		}
		if n.Origin == db.OriginTournament {
			describeBranch(m, p)
		}
		out = append(out, m)
	}
	return out
}

// ToolSet exposes the PG-backed dual graph (asset + exploration) to an LLM agent.
// One ToolSet is created per planner/worker run; per-run signals live here.
type ToolSet struct {
	planningOutcome planningOutcome
	findingRecorder FindingRecorder
	// triage, if set, is an advisory decision-model client used for closed-list
	// judgements (currently the duplicate check in report_finding). nil = the
	// judgement is left to the main model, exactly as before. See agent/triage.go.
	triage TriageClient
	// trafficProofChecker verifies that a bound snapshot's source_traffic_id
	// exists in the live capture store during prove_goal. Planner.Plan wires it
	// from the finding recorder; nil or any error fails closed.
	trafficProofChecker func(ctx context.Context, trafficID string) (bool, error)
	// taskTrafficChecker verifies that a traffic id cited by record_coverage
	// exists in the live capture store and is owned by taskID (rejecting
	// unowned and cross-task exchanges).
	taskTrafficChecker func(ctx context.Context, taskID int64, trafficID string) (bool, error)
	as                 *db.AssetStore   // asset store (optional; nil = asset tools not available)
	cs                 *db.CompanyStore // company store (optional)
	ts                 *db.ExplorationStore
	statefulGuard      *intercept.StatefulTargetGuard
	strictGateConstant *bool
	ctfMode            bool // task in ctf mode: no reporter agent runs
	worker             string
	// resolvedTools is the set of tool names left after this run's tool
	// resolution (AugmentTools). nil means availability is unknown (cross-task
	// delegation or direct test calls), so hint text omits tool names.
	resolvedTools map[string]struct{}
	proxyAddr     string
	proxyCACert   string
	taskID        int64 // PG tasks.id; 0 when unknown (tests / orchestrator cross-task reads)
	unreachable   func(ctx context.Context, host string) string
	// coverageDisabled mirrors tasks.coverage_enabled=false. Stored inverted so the
	// zero value (all existing ToolSet constructions) means ENABLED — matching the
	// DB default (true). When true: graphOverviewData drops the coverage block, the
	// auto-scope hook (insertAssets) is skipped, and add_task_scope/list_untested_assets
	// are filtered out of the agent's tool list. The scope field stays regardless.
	coverageDisabled bool
	// frontierSummaryFn overrides DB frontier loading in unit tests.
	frontierSummaryFn func(int64) (*db.CoverageFrontierReport, error)
	// workBase is the data directory the run directories live in, the base of the
	// file tools (defaultTools). ingest_bbot opens its file through the run's working
	// directory below it; empty = the tool refuses every path.
	workBase string
	// ownerNode is the exploration node that writes attach to: assets this run
	// touches get anchored to it as lineage/provenance (NOT visibility — the asset
	// graph is global and shared). Worker = its claimed intent; planner = begin root.
	ownerNode int64
	GoalMet   bool
	Reason    string
	writes    WriteCounts
	writesMu  sync.Mutex
	// killWork, if set, terminates a running work by intent id (engine callback,
	// wired by the planner). nil = the kill_work tool reports unavailable.
	killWork func(intentID int64) error
	// steerWork, if set, queues a mid-run course-correction for the work running an
	// intent id (engine callback, wired by the planner): the worker injects it before
	// its next tool call and re-plans, without being killed. nil = tool unavailable.
	steerWork func(intentID int64, msg string) error
	// emptyFacts, if set, is told of each list_facts call that found nothing and returns
	// what the model reads in its place (plannerRoleHooks.emptyFacts). "" = the empty page.
	emptyFacts func() string
	// enrich, if set, receives async auto-completion triggers (DNS resolve for a
	// domain, HTTP probe for a site). nil = no engine enrichment.
	enrich EnrichTrigger
	// notify, if set, wakes the task's planner after a graph change that should be
	// re-planned promptly (currently: a new hint). nil = no wake (the hint is still
	// stored and read on the next round triggered by other events). debounced.
	notify func()
	// notifyFinding, if set, wakes the task's planner when this run reports a finding,
	// carrying (intentID, summary, duplicate) so the round can spell out which intent
	// found what and distinguish newly created findings from duplicate reports.
	// Wired for workers; nil elsewhere -> falls back to notify (bare wake).
	notifyFinding func(intentID int64, summary string, duplicate bool)
	// resumeTask, if set, revives the task after a graph change that should make a
	// stopped task run again (currently: set_goals adds a goal). It flips a terminal/
	// paused task back to running and (re)starts the engine loops — a plain notify()
	// can't, because the planner's terminal gate swallows wakes. Wired ONLY for the
	// main agent (human steering); nil for the goals decomposer and workers.
	resumeTask func()
	// notifyGoal, if set, wakes the planner AND records ONE "human added N goals: …"
	// trigger for a whole set_goals call (batch-aware — one call, one trigger, not
	// one per goal) so the next round spells out the added goals (instead of the
	// planner having to spot new open goals in the overview). Wired ONLY for the main
	// agent; nil for the goals decomposer (round-0 has no running planner to inform)
	// and workers → those fall back to the bare notify.
	notifyGoal func(texts []string)
	// notifyHint, if set, wakes the planner AND records ONE "<origin> added N strategic
	// hints: …" trigger for a whole add_hint call (batch-aware — one call, one
	// trigger) so the next round is told the round was fired by a new hint and spells
	// the hint out, instead of the planner having to spot it folded into the graph
	// overview. origin is the ToolSet's worker (human, orchestrator, or an agent name).
	// Wired for the main agent + cross-task orchestration; nil elsewhere → falls back
	// to the bare notify.
	notifyHint func(origin string, texts []string)
}

// SetNotifyGoal wires the goal-add trigger callback (see ToolSet.notifyGoal). Set only
// by the main-agent chat, so runtime-added goals are announced to the planner by name.
func (t *ToolSet) SetNotifyGoal(fn func([]string)) { t.notifyGoal = fn }

// SetNotifyHint wires the hint-add trigger callback (see ToolSet.notifyHint). Set by
// the main-agent chat and cross-task orchestration, so a runtime-added hint fires a
// planner round announced by name instead of a bare wake.
func (t *ToolSet) SetNotifyHint(fn func(string, []string)) { t.notifyHint = fn }

// SetResumeTask wires the task-revive callback (see ToolSet.resumeTask). Set only by
// the main-agent chat, so runtime-added goals can pull a finished task back to running.
func (t *ToolSet) SetResumeTask(fn func()) { t.resumeTask = fn }

// SetNotify wires the planner-wake callback (see ToolSet.notify). Set by callers
// that hold the task handle (main-agent chat, cross-task orchestration).
func (t *ToolSet) SetNotify(fn func()) { t.notify = fn }

// SetNotifyFinding wires the finding-wake callback (see ToolSet.notifyFinding).
func (t *ToolSet) SetNotifyFinding(fn func(int64, string, bool)) { t.notifyFinding = fn }

// EnrichTrigger is the enrichment engine seen from the tool layer (see package
// enrich). Kept as an interface here to avoid coupling agent → enrich.
type EnrichTrigger interface {
	ResolveDomain(ctx context.Context, id int64, host string)
	ProbeSite(ctx context.Context, id int64, url string)
}

// WriteCounts breaks down what a worker persisted this run, by node kind, so the
// engine can log an accurate "wrote back" summary instead of lumping assets and
// findings under "facts" (record_fact → Facts, insert_assets → Assets,
// report_finding → Findings; each element of a batch counts once).
type WriteCounts struct {
	Facts    int
	Assets   int
	Findings int
}

// Total is every node persisted this run, regardless of kind — the
// "explored but persisted nothing" signal (Total == 0).
func (w WriteCounts) Total() int { return w.Facts + w.Assets + w.Findings }

// String renders the per-kind breakdown for logs, e.g. "facts=1 assets=25 findings=0".
func (w WriteCounts) String() string {
	return fmt.Sprintf("facts=%d assets=%d findings=%d", w.Facts, w.Assets, w.Findings)
}

// Writes reports what this run wrote back, split by node kind (so the engine can
// tell "explored but persisted nothing" apart from a completed intent, and log an
// honest breakdown instead of calling assets/findings "facts").
func (t *ToolSet) Writes() WriteCounts {
	t.writesMu.Lock()
	defer t.writesMu.Unlock()
	return t.writes
}

// countWrite adds one to a field of t.writes. A cancelled run returns while its last
// tool call may still be writing, so the count is locked.
func (t *ToolSet) countWrite(field *int) {
	t.writesMu.Lock()
	defer t.writesMu.Unlock()
	*field++
}

func NewToolSet(ts *db.ExplorationStore, worker string) *ToolSet {
	return &ToolSet{ts: ts, worker: worker}
}

// Deprecated: shared proxy captures cannot establish the source of a task fact.
func (t *ToolSet) SetFactTraffic(FactTrafficLookup) {}

// SetTaskID sets the PG task id on this ToolSet so that report_finding can
// dual-write to the standalone findings table (which survives task deletion).
func (t *ToolSet) SetTaskID(id int64) { t.taskID = id }

// SetProxy wires the same task egress proxy and CA used by WebFetch into
// built-in reference lookups.
func (t *ToolSet) SetProxy(addr, caCert string) { t.proxyAddr, t.proxyCACert = addr, caCert }

// SetStatefulGuard wires the per-engine stateful target guard so graph_overview
// and lease_status can inspect live per-host mutation leases for this task.
func (t *ToolSet) SetStatefulGuard(g *intercept.StatefulTargetGuard) { t.statefulGuard = g }

// SetGateConstantStrict overrides per-task strict vs shadow mode for gate_constant.
func (t *ToolSet) SetGateConstantStrict(strict bool) { t.strictGateConstant = &strict }

func (t *ToolSet) statefulLeaseOverview() []intercept.LeaseStatus {
	if !intercept.StatefulGuardEnabled() || t.statefulGuard == nil || t.taskID <= 0 {
		return nil
	}
	return t.statefulGuard.LeaseStatuses(strconv.FormatInt(t.taskID, 10), "")
}

// SetCoverageEnabled records whether this task has the asset-coverage feature on
// (default enabled). Passing false makes graphOverviewData omit the coverage block
// and DropCoverageTools filter the two coverage-only tools out of the agent's tool
// list. It does NOT stop scope accumulation: insertAssets' auto-scope hook runs
// either way, because task_scope is the task's range boundary (the filter basis for
// asset queries), not merely a coverage denominator.
func (t *ToolSet) SetCoverageEnabled(enabled bool) { t.coverageDisabled = !enabled }

// CoverageDisabled reports whether the coverage feature is off for this task.
func (t *ToolSet) CoverageDisabled() bool { return t.coverageDisabled }

// coverageOnlyTools are the LLM tools that only make sense when asset coverage is
// on. When the feature is off they are filtered out of the agent's tool list so
// they neither pollute the prompt nor let the model build a disabled denominator.
// add_task_scope is deliberately NOT here: task_scope is the task's range boundary
// (the filter basis for asset queries), not merely a coverage denominator, so the
// agents that own scope definition keep it either way — in lockstep with
// insertAssets' auto-scope hook, which also runs regardless of the switch.
var coverageOnlyTools = map[string]bool{"list_untested_assets": true, "record_coverage": true}

// DropCoverageTools returns tools with the coverage-only ones removed when this
// task has the feature disabled; otherwise it returns tools unchanged.
func (t *ToolSet) DropCoverageTools(tools []actool.CoreTool) []actool.CoreTool {
	if !t.coverageDisabled {
		return tools
	}
	out := tools[:0:0]
	for _, tool := range tools {
		if coverageOnlyTools[tool.Name()] {
			continue
		}
		out = append(out, tool)
	}
	return out
}

// Cross-task reuse: exported accessors returning the per-task tool logic bound to
// THIS ToolSet's store. Host-side orchestration tools build a ToolSet for an
// arbitrary task, then Call these — so cross-task reads/hint reuse the exact
// same logic as the in-task tools. (readTool ignores ToolContext, so Call(…,nil)
// is safe; add_hint is a writeTool but also doesn't deref the context here.)
func (t *ToolSet) GraphOverviewTool() actool.CoreTool      { return t.graphOverview() }
func (t *ToolSet) ListFindingsTool() actool.CoreTool       { return t.listFindings() }
func (t *ToolSet) GetWorkerTraceTool() actool.CoreTool     { return t.getWorkerTrace() }
func (t *ToolSet) ListWorkerTracesTool() actool.CoreTool   { return t.listWorkerTraces() }
func (t *ToolSet) SearchWorkerTracesTool() actool.CoreTool { return t.searchAllWorkerTraces() }
func (t *ToolSet) NodeDetailTool() actool.CoreTool         { return t.nodeDetail() }
func (t *ToolSet) AddHintTool() actool.CoreTool            { return t.addHint() }
func (t *ToolSet) SetGoalsTool() actool.CoreTool           { return t.setGoals() }
func (t *ToolSet) SetConstraintsTool() actool.CoreTool     { return t.setConstraints() }

// SetEnrich wires the async enrichment engine (DNS/HTTP auto-completion).
func (t *ToolSet) SetEnrich(e EnrichTrigger) { t.enrich = e }

// SetOwnerNode sets the exploration node that writes anchor to (worker: its
// intent node; planner/main: the begin root). Assets created/referenced while
// ownerNode is set are anchored to it as lineage (not visibility).
func (t *ToolSet) SetOwnerNode(id int64) { t.ownerNode = id }

// SetWorkBase sets the data directory the run directories live in (see
// ToolSet.workBase): the same base the run's file tools are confined under.
func (t *ToolSet) SetWorkBase(base string) { t.workBase = base }

// anchorOwner records a lineage edge from this run's owner node to an asset
// (no-op if unset). Provenance only — the asset graph is global and shared, so
// this no longer affects which assets a task can read.
func (t *ToolSet) anchorOwner(assetID int64) {
	if t.ts != nil && t.ownerNode > 0 && assetID > 0 {
		_ = t.ts.Anchor(t.ownerNode, assetID)
	}
}

// pid parses an id that may arrive as a JSON number or string ("" / 0 → 0).
func pid(raw json.RawMessage) int64 {
	if len(raw) == 0 {
		return 0
	}
	var n int64
	if json.Unmarshal(raw, &n) == nil {
		return n
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		v, _ := strconv.ParseInt(strings.TrimSpace(s), 10, 64)
		return v
	}
	return 0
}

// pidList parses a list of ids (number|string), dropping zeros/invalids.
func pidList(raw []json.RawMessage) []int64 {
	var out []int64
	for _, r := range raw {
		if v := pid(r); v > 0 {
			out = append(out, v)
		}
	}
	return out
}

func obj(props map[string]any, required ...string) map[string]any {
	m := map[string]any{"type": "object", "properties": props}
	// Blank names are dropped, and "required" is omitted when nothing is left:
	// strict providers reject "required": [""] and fail every run carrying the tool.
	req := make([]string, 0, len(required))
	for _, r := range required {
		if strings.TrimSpace(r) != "" {
			req = append(req, r)
		}
	}
	if len(req) > 0 {
		m["required"] = req
	}
	return m
}
func str(desc string) map[string]any { return map[string]any{"type": "string", "description": desc} }
func intp(desc string) map[string]any {
	return map[string]any{"type": "integer", "description": desc}
}
func idp(desc string) map[string]any {
	return map[string]any{"type": "integer", "description": desc}
}

func readTool(name, desc string, schema map[string]any, run func(context.Context, json.RawMessage) (actool.Result, error)) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: name, Description: desc, Schema: schema,
		ReadOnly:    func(json.RawMessage) bool { return true },
		Concurrent:  func(json.RawMessage) bool { return true },
		Permissions: func(context.Context, json.RawMessage, acperm.Context) acperm.Decision { return acperm.Allowed() },
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			return run(ctx, in)
		},
	})
}

func writeTool(name, desc string, schema map[string]any, run func(context.Context, json.RawMessage) (actool.Result, error)) actool.CoreTool {
	return buildWriteTool(name, desc, schema, false, run)
}

// writeRawTool is writeTool for a handler that validates its own input: the
// harness skips its schema check (Spec.RawInput), so the published schema can
// be stricter (required properties) than the legacy shapes the handler still
// accepts, and refusals carry the handler's own message instead of the
// SDK's generic one.
func writeRawTool(name, desc string, schema map[string]any, run func(context.Context, json.RawMessage) (actool.Result, error)) actool.CoreTool {
	return buildWriteTool(name, desc, schema, true, run)
}

func buildWriteTool(name, desc string, schema map[string]any, raw bool, run func(context.Context, json.RawMessage) (actool.Result, error)) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: name, Description: desc, Schema: schema, RawInput: raw,
		Permissions: func(context.Context, json.RawMessage, acperm.Context) acperm.Decision { return acperm.Allowed() },
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			return run(ctx, in)
		},
	})
}

// readExpTool / writeExpTool build a domain tool whose handler dereferences the
// task-bound ExplorationStore. Two ToolSets carry a nil store: the catalog's
// seed-only shell (never called) and the server-level one behind buildDomainReg,
// which the tools table can bind to ANY agent — including ones that never run
// inside a task (auto/pentest/reporter/custom agents/side questions). Refusing
// there keeps a mis-bound tool a bad tool call; without the guard it was a nil
// deref, and tool handlers run on the harness's own goroutine, so the panic is out
// of reach of every recover() in the server and kills the whole process.
func (t *ToolSet) readExpTool(name, desc string, schema map[string]any, run func(context.Context, json.RawMessage) (actool.Result, error)) actool.CoreTool {
	return readTool(name, desc, schema, t.needExploration(name, run))
}

func (t *ToolSet) writeExpTool(name, desc string, schema map[string]any, run func(context.Context, json.RawMessage) (actool.Result, error)) actool.CoreTool {
	return writeTool(name, desc, schema, t.needExploration(name, run))
}

// writeExpToolRaw is writeExpTool with the harness schema check skipped (see
// writeRawTool); the handler validates the input itself.
func (t *ToolSet) writeExpToolRaw(name, desc string, schema map[string]any, run func(context.Context, json.RawMessage) (actool.Result, error)) actool.CoreTool {
	return writeRawTool(name, desc, schema, t.needExploration(name, run))
}

// needExploration wraps a handler so it only runs with an exploration store.
// Tools that degrade more usefully than "unavailable" (report_finding points at
// add_task_hint, set_goals/set_constraints at the task itself) keep their own
// bespoke guard instead.
func (t *ToolSet) needExploration(name string, run func(context.Context, json.RawMessage) (actool.Result, error)) func(context.Context, json.RawMessage) (actool.Result, error) {
	return func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
		if t.ts == nil {
			return actool.Errorf(name + " requires a task context (exploration graph): the current agent is not running inside a task, so the task's exploration graph is unavailable and this tool cannot be used. Use it inside a task, or switch to a cross-task read tool that takes a task_id (get_task_node_detail / list_task_findings / get_task_graph etc.)."), nil
		}
		return run(ctx, in)
	}
}

func jsonResult(v any) (actool.Result, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	return actool.Text(string(ownLines(b))), nil // AutoAR: autoar_planner.go
}

// --- read tools (planner + worker) ---

func (t *ToolSet) graphOverview() actool.CoreTool {
	return t.readExpTool("graph_overview",
		"(Exploration graph) full situational snapshot: asset counts, sites without endpoints, frontier, findings, hints (strategic hints from the human/main agent - must be incorporated when generating intents), recent_facts, recent_done_intents, cold_digests, related_tasks, and planning_continuations. Call on demand when the round prompt uses a compact control-state view, when you need a fresh mid-round snapshot, or from mainagent/chat.",
		obj(map[string]any{}),
		func(ctx context.Context, _ json.RawMessage) (actool.Result, error) {
			return overviewResult(t.graphOverviewDataFor(ctx, true)) // AutoAR
		})
}

// graphOverviewData computes the distilled situational snapshot shared by the
// graph_overview tool and the planner's wake-up prompt (which pre-injects it so
// the model needn't spend a turn calling the tool — every plan round starts with
// an empty context and always needs this first).
func (t *ToolSet) graphOverviewData() map[string]any {
	return t.graphOverviewDataFor(context.Background(), true)
}

// overviewTaskFields returns the graph_overview fields that describe the task
// rather than a window of its graph: the goal nodes, the hints, the task and its
// goal, and the task credentials. graphOverviewDataFor starts from them and the
// worker intent projection renders them next to its own frame, so both worker
// launch contexts carry the same operator text.
func (t *ToolSet) overviewTaskFields(ctx context.Context) map[string]any {
	out := map[string]any{}
	// goals summary folded in so the planner needn't call list_goals each round.
	goals, _ := t.ts.PlanningGoalsContext(ctx, 100)
	gsum := make([]map[string]any, 0, len(goals))
	for _, g := range goals {
		var p map[string]any
		_ = json.Unmarshal(g.Payload, &p)
		text, _ := p["text"].(string)
		text = strings.TrimSpace(text)
		if text == "" {
			continue
		}
		gsum = append(gsum, map[string]any{"id": g.ID, "state": g.State, "text": text})
	}
	out["goals"] = gsum
	// hints: strategic hints attached to the graph by the human/main agent via
	// add_hint; folded in so the planner reads them every round when generating
	// intents (otherwise they'd be write-only).
	// Those of the operator and of the orchestrator have the first claim on the places:
	// other hints, such as the outage warnings a target can cause, never push them out.
	hints, _ := t.ts.ListByKind(db.KindHint, overviewHintsRead)
	hints = authSelect(hints, func(h *db.Node) bool { return h.Origin == operatorHintOrigin || h.Origin == "orchestrator" },
		overviewHintsCap, overviewAgentHintsCap)
	hsum := make([]map[string]any, 0, len(hints))
	for _, h := range hints {
		var p map[string]any
		_ = json.Unmarshal(h.Payload, &p)
		// origin lets the user-message renderers keep the operator's own hints
		// outside the data envelope (#124, F3).
		hint := map[string]any{"id": h.ID, "state": h.State, "text": p["text"], "origin": h.Origin}
		if findingTrafficBindingEnabled() && p["traffic_refs"] != nil {
			hint["traffic_refs"] = p["traffic_refs"]
		}
		hsum = append(hsum, hint)
	}
	out["hints"] = hsum
	// the original task (root) so the planner always has it, not just the
	// decomposed goals.
	if description, goal, err := t.ts.Root(); err == nil {
		task := map[string]any{}
		if d := strings.TrimSpace(description); d != "" {
			task["description"] = d
		}
		if g := strings.TrimSpace(goal); g != "" {
			task["goal"] = g
		}
		if len(task) > 0 {
			out["task"] = task
		}
	}
	// Task credentials (#3): test account metadata for this target (no plaintext
	// passwords in prompt overviews). Surfaced every round so authenticated testing
	// fetches matching passwords on demand via list_task_credentials(domain=...)
	// instead of re-registering, and so accounts this run registers get saved back.
	if creds := t.taskCredentialOverview(); creds != nil {
		out["task_credentials"] = creds
		out["task_credentials_note"] = "test accounts for this task (metadata only; passwords are withheld from the overview); when testing an endpoint on a listed domain, call list_task_credentials(domain=...) to retrieve the password for that matching domain only — NEVER send credentials to a different or unrelated domain; entries with has_password=false and no secret_kinds mean you must register that account first (strong unique password) and record it via save_task_credential; ALWAYS record accounts you register via save_task_credential"
	}
	return out
}

const overviewEdgesCap = 5000

var subtypeFieldBytes = []byte(`"subtype"`)

// overviewGraphData bundles the single-fetch graph state needed to render an
// exploration overview without scanning exploration_edges twice or issuing
// redundant Nodes/ActiveDigests/DigestMembers queries.
type overviewGraphData struct {
	edges      []db.Edge
	hidden     func(int64) bool
	coldNodes  []*db.Node
	coldCovers map[int64][]int64
}

func capOverviewEdges(edges []db.Edge) []db.Edge {
	if len(edges) > overviewEdgesCap {
		return edges[:overviewEdgesCap]
	}
	return edges
}

// loadOverviewGraph queries CoveredMembers first so explorations without active
// digests skip the full Nodes+Edges cold-graph scan altogether, and explorations
// with active digests share a single exploration_edges scan between lineage maps
// and §6 render-time hot-set revival.
func loadOverviewGraph(ts *db.ExplorationStore) overviewGraphData {
	covered, coveredErr := ts.CoveredMembers()
	if coveredErr != nil || len(covered) == 0 {
		edges, _ := ts.Edges(overviewEdgesCap)
		return overviewGraphData{
			edges:  edges,
			hidden: func(int64) bool { return false },
		}
	}
	edges, edgesErr := ts.Edges(allColdGraphRows)
	if edgesErr != nil {
		return overviewGraphData{
			hidden: func(id int64) bool { _, c := covered[id]; return c },
		}
	}
	nodes, nodesErr := ts.Nodes(allColdGraphRows)
	if nodesErr != nil {
		return overviewGraphData{
			edges:  capOverviewEdges(edges),
			hidden: func(id int64) bool { _, c := covered[id]; return c },
		}
	}
	cg := buildColdGraph(nodes, edges)
	hotAtRender := cg.hotSet()
	return overviewGraphData{
		edges:      capOverviewEdges(edges),
		hidden:     func(id int64) bool { _, c := covered[id]; return c && !hotAtRender[id] },
		coldNodes:  nodesSortedByID(nodes),
		coldCovers: cg.covers,
	}
}

func buildOverviewLineage(edges []db.Edge) (parentsOf, yieldsOf map[int64][]int64, factFrom map[int64]int64) {
	parentEdges, yieldEdges := 0, 0
	for _, e := range edges {
		switch e.Rel {
		case db.RelDerivedFrom, db.RelSpawns:
			parentEdges++
		case db.RelYields:
			yieldEdges++
		}
	}
	parentsOf = make(map[int64][]int64, parentEdges)
	yieldsOf = make(map[int64][]int64, yieldEdges/2)
	factFrom = make(map[int64]int64, yieldEdges)
	for _, e := range edges {
		switch e.Rel {
		case db.RelDerivedFrom, db.RelSpawns: // upstream: derived_from (fact/finding/intent→intent) or spawns (origin fact→goal, legacy begin→intent)
			parentsOf[e.To] = append(parentsOf[e.To], e.From)
		case db.RelYields: // intent --yields--> fact/finding
			yieldsOf[e.From] = append(yieldsOf[e.From], e.To)
			factFrom[e.To] = e.From
		}
	}
	return parentsOf, yieldsOf, factFrom
}

// coldDigestsFromGraph renders cold_digests + cold_digests_more directly from
// the already-loaded full-graph nodes and active-digest covers map, avoiding
// ActiveDigests() and N+1 DigestMembers() queries while matching coldDigestsRecent.
func coldDigestsFromGraph(nodes []*db.Node, covers map[int64][]int64, cap int) (shown []map[string]any, moreIDs []int64) {
	type dg struct {
		id        int64
		entry     map[string]any
		freshness int64
	}
	var items []dg
	for _, d := range nodes {
		if d.Kind != db.KindDigest || d.State != db.StateDigestActive {
			continue
		}
		var p struct {
			Body string `json:"body"`
		}
		_ = json.Unmarshal(d.Payload, &p)
		ms := covers[d.ID]
		var fresh int64
		if len(ms) > 0 {
			fresh = ms[0]
			for _, m := range ms[1:] {
				if m > fresh {
					fresh = m
				}
			}
		}
		items = append(items, dg{
			id:        d.ID,
			entry:     map[string]any{"id": d.ID, "body": p.Body, "member_count": len(ms)},
			freshness: fresh,
		})
	}
	if len(items) == 0 {
		return nil, nil
	}
	sort.Slice(items, func(i, j int) bool { return items[i].freshness > items[j].freshness })
	for i, it := range items {
		if i < cap {
			shown = append(shown, it.entry)
		} else {
			moreIDs = append(moreIDs, it.id)
		}
	}
	return shown, moreIDs
}

func nodesSortedByID(nodes []*db.Node) []*db.Node {
	if slices.IsSortedFunc(nodes, func(a, b *db.Node) int { return cmp.Compare(a.ID, b.ID) }) {
		return nodes
	}
	out := slices.Clone(nodes)
	slices.SortFunc(out, func(a, b *db.Node) int { return cmp.Compare(a.ID, b.ID) })
	return out
}

func selectFrontier(openIntents []*db.Node, limit int) []*db.Node {
	if len(openIntents) == 0 || limit <= 0 {
		return nil
	}
	fr := slices.Clone(openIntents)
	slices.SortFunc(fr, func(a, b *db.Node) int {
		if a.Priority != b.Priority {
			return cmp.Compare(b.Priority, a.Priority)
		}
		return cmp.Compare(a.ID, b.ID)
	})
	if len(fr) > limit {
		fr = fr[:limit]
	}
	return fr
}

// filterProvenNodes filters out held capabilities whose proving findings were
// all rejected, invoking keep only on nodes that can be capabilities so
// ordinary facts incur zero extra json.Unmarshal overhead.
func filterProvenNodes(nodes []*db.Node, keep func(*db.Node) bool) []*db.Node {
	var kept []*db.Node
	for i, n := range nodes {
		if n != nil && n.Kind == db.KindFact && bytes.Contains(n.Payload, subtypeFieldBytes) && !keep(n) {
			if kept == nil {
				kept = make([]*db.Node, 0, len(nodes)-1)
				kept = append(kept, nodes[:i]...)
			}
			continue
		}
		if kept != nil {
			kept = append(kept, n)
		}
	}
	if kept == nil {
		return nodes
	}
	return kept
}

type overviewFactLedgers struct {
	heldCap    []map[string]any
	reqCap     []map[string]any
	closedCap  []map[string]any
	gateConsts []map[string]any
	openHyp    []map[string]any
	closedHyp  []map[string]any
}

func (l *overviewFactLedgers) appendCapability(n *db.Node, p capabilityPayload) {
	m := map[string]any{
		"id":       n.ID,
		"holder":   p.Holder,
		"verb":     p.Verb,
		"object":   p.Object,
		"verified": p.Verified,
	}
	if p.Precondition != "" {
		m["precondition"] = p.Precondition
	}
	switch p.Status {
	case "required":
		l.reqCap = append(l.reqCap, m)
	case "closed":
		m["close_reason"] = p.CloseReason
		l.closedCap = append(l.closedCap, m)
	default:
		l.heldCap = append(l.heldCap, m)
	}
}

func (l *overviewFactLedgers) appendGateConstant(n *db.Node, gp gateConstantPayload) {
	l.gateConsts = append(l.gateConsts, map[string]any{
		"id":           n.ID,
		"host":         gp.Host,
		"path":         gp.Path,
		"status":       gp.Status,
		"length":       gp.Length,
		"body_hash":    gp.BodyHash,
		"sample_count": gp.SampleCount,
		"summary":      gp.Summary,
	})
}

func (l *overviewFactLedgers) appendHypothesis(n *db.Node, p hypothesisPayload) {
	m := map[string]any{
		"id":         n.ID,
		"hypothesis": p.Hypothesis,
	}
	if p.Direction != "" {
		m["direction"] = p.Direction
	}
	if p.Status == "closed" {
		m["close_reason"] = p.CloseReason
		l.closedHyp = append(l.closedHyp, m)
	} else {
		l.openHyp = append(l.openHyp, m)
	}
}

func (t *ToolSet) graphOverviewDataFor(ctx context.Context, planning bool) map[string]any {
	out := t.overviewTaskFields(ctx)
	if ready, err := t.ts.CountReadyIntents(); err == nil {
		out["frontier_ready"] = ready
	}
	if planning {
		t.planningFocusOverview(ctx, out)
	}
	// lineage from the exploration edges + cold-digest §6 render-time revival
	// check: load edges ONCE (skipping the full cold-graph scan completely when
	// no active digests cover any members).
	og := loadOverviewGraph(t.ts)
	parentsOf, yieldsOf, factFrom := buildOverviewLineage(og.edges)
	hidden := og.hidden

	const (
		openIntentsCap = 30
		allIntentsCap  = 300
		runningCap     = 200
		pausedCap      = 100
		openAllCap     = 200
		kindPageCap    = 1000
	)
	var (
		fr            []*db.Node
		frErr         error
		all           []*db.Node
		allErr        error
		running       []*db.Node
		runningTotal  int
		runningErr    error
		paused        []*db.Node
		pausedTotal   int
		pausedErr     error
		doneTotal     int
		doneTotalErr  error
		fo            int
		foErr         error
		openAll       []*db.Node
		openTotal     int
		openErr       error
		openLoaded    bool
		vulnNodes     []*db.Node
		vulnTruncated bool
		vulnErr       error
		factNodes     []*db.Node
		factTruncated bool
		factErr       error
		ledgers       overviewFactLedgers
		ledgersReady  bool
		allCapNodes   []*db.Node // populated in id-DESC when og.coldNodes != nil
	)
	keepFact := t.newProofKeeper()

	if og.coldNodes != nil {
		// Full node snapshot already loaded for §6 hot-set revival: derive all
		// kind-partitioned slices, counts, and subtype ledgers in one reverse
		// (id-DESC) pass instead of issuing 13+ redundant SQL queries.
		var allOpen []*db.Node
		var totalVulns, totalFacts int
		for i := len(og.coldNodes) - 1; i >= 0; i-- {
			n := og.coldNodes[i]
			switch n.Kind {
			case db.KindIntent:
				if len(all) < allIntentsCap {
					all = append(all, n)
				}
				switch n.State {
				case "open":
					allOpen = append(allOpen, n)
					openTotal++
					if len(openAll) < openAllCap {
						openAll = append(openAll, n)
					}
				case "running":
					runningTotal++
					if len(running) < runningCap {
						running = append(running, n)
					}
				case "paused":
					pausedTotal++
					if len(paused) < pausedCap {
						paused = append(paused, n)
					}
				case "done", "blocked", "exhausted":
					doneTotal++
				}
			case db.KindFinding:
				totalVulns++
				if len(vulnNodes) < kindPageCap {
					vulnNodes = append(vulnNodes, n)
				}
			case db.KindFact:
				totalFacts++
				if len(factNodes) < kindPageCap {
					factNodes = append(factNodes, n)
				}
				if bytes.Contains(n.Payload, subtypeFieldBytes) {
					if hp, ok := isHypothesisNode(n); ok {
						ledgers.appendHypothesis(n, hp)
					} else if cp, ok := isCapabilityNode(n); ok {
						if keepFact(n) {
							allCapNodes = append(allCapNodes, n)
							ledgers.appendCapability(n, cp)
						}
					} else if gp, ok := isGateConstantNode(n); ok {
						ledgers.appendGateConstant(n, gp)
					}
				}
			}
		}
		fr = selectFrontier(allOpen, openIntentsCap)
		fo = openTotal
		openLoaded = true
		vulnTruncated = totalVulns > kindPageCap
		factTruncated = totalFacts > kindPageCap
		ledgersReady = true
	} else {
		all, allErr = t.ts.ListByKind(db.KindIntent, allIntentsCap)
		if allErr == nil && len(all) < allIntentsCap {
			// Fewer than 300 intents exist in this exploration, so `all` already
			// holds every intent in id-DESC order.
			var allOpen []*db.Node
			for _, n := range all {
				switch n.State {
				case "open":
					allOpen = append(allOpen, n)
					openTotal++
					if len(openAll) < openAllCap {
						openAll = append(openAll, n)
					}
				case "running":
					runningTotal++
					if len(running) < runningCap {
						running = append(running, n)
					}
				case "paused":
					pausedTotal++
					if len(paused) < pausedCap {
						paused = append(paused, n)
					}
				case "done", "blocked", "exhausted":
					doneTotal++
				}
			}
			fr = selectFrontier(allOpen, openIntentsCap)
			fo = openTotal
			openLoaded = true
		} else {
			fr, frErr = t.ts.Frontier(openIntentsCap) // priority DESC, id ASC: top N by priority; real total is in frontier_open
			running, runningTotal, runningErr = t.ts.NodesPage(db.NodeFilter{Kinds: []string{db.KindIntent}, States: []string{"running"}}, 1, runningCap)
			paused, pausedTotal, pausedErr = t.ts.NodesPage(db.NodeFilter{Kinds: []string{db.KindIntent}, States: []string{"paused"}}, 1, pausedCap)
			doneTotal, doneTotalErr = t.ts.CountFinishedIntents()
			fo, foErr = t.ts.CountOpenIntents()
		}
		vulnNodes, vulnTruncated, vulnErr = t.ts.ListByKindPage(db.KindFinding, 0, kindPageCap)
		factNodes, factTruncated, factErr = t.ts.ListByKindPage(db.KindFact, 0, kindPageCap) // newest first
	}

	out["open_intents"] = compactIntents(fr, parentsOf, yieldsOf)
	if planning {
		t.wholeQueue(out, fr) // AutoAR
	}
	var runningFallback, recentDone []*db.Node
	for _, n := range all {
		switch n.State {
		case "running":
			runningFallback = append(runningFallback, n)
		case "done", "blocked", "exhausted":
			if hidden(n.ID) {
				continue // in a cold_digest and still cold — shown via cold_digests (§6.2)
			}
			recentDone = append(recentDone, n) // newest first (all is id-DESC); folded ones are dropped, output truncated to the latest N
		}
	}
	if runningErr != nil {
		running = runningFallback
	}
	out["running_intents"] = compactIntents(running, parentsOf, yieldsOf)
	// Paused work used to disappear from open/running/recent_done altogether,
	// making the planner unable to cite the human hold and prone to redispatch.
	// Filter in SQL, so an old paused intent is not hidden by newer terminal work.
	if pausedErr != nil {
		out["paused_intents_error"] = "Paused work could not be read; do not infer that the queue is empty."
	} else {
		out["paused_intents"] = compactIntents(paused, parentsOf, yieldsOf)
		out["paused_intents_total"] = pausedTotal
		out["paused_work_instruction"] = "Human-paused work must not be duplicated or silently resumed. If remaining work depends on it, report_planning_wait using its ID. A pause is not completion."
	}
	// done_intents_total: the total number of finished intents (done/blocked/exhausted),
	// named in parallel with recent_done_intents — the latter is just its newest windowed
	// view. Side by side the two keys are self-describing: "you're seeing N of total", so
	// the planner doesn't mistake "not shown" for "never dispatched" when deduping, with
	// no extra explanation needed in the prompt.
	if doneTotalErr == nil {
		out["done_intents_total"] = doneTotal
	}
	// frontier_open: the real total of open intents (open_intents is just the top-N-by-priority truncated view).
	if foErr == nil {
		out["frontier_open"] = fo
	} else {
		out["frontier_open"] = len(fr)
	}
	// findings (confirmed vulns) and facts (worker exploration results) are
	// now distinct node kinds. recent_facts surfaces fact summaries (esp.
	// negative results) so the planner sees them in one call; full content
	// via node_detail(id).
	// findings_total is what goal judgment reads. A false_positive, duplicate,
	// or ignored triage label is not an open finding, so it does not count.
	// finding_list still shows those rows, with status, so the planner can see them.
	out["findings_total"] = countActionableFindings(vulnNodes)
	out["facts"] = len(factNodes) // number of exploration facts/conclusions (including negative conclusions)
	factNodes = filterProvenNodes(factNodes, keepFact)
	var olderRecorded []*db.Node // behind the window of factNodes
	if factTruncated {
		olderRecorded = t.olderRecordedFacts(factNodes)
	}
	// Planner-only directives (stagnation_warning and unlocked_chains): gated
	// behind planning=true so workers never receive pivot/close directives in
	// renderWorkerGraphOverview.
	if planning {
		// Fetch authoritative open intents in SQL when not already captured from
		// the full node set or a complete <300-intent page.
		if !openLoaded {
			openAll, openTotal, openErr = t.ts.NodesPage(db.NodeFilter{Kinds: []string{db.KindIntent}, States: []string{"open"}}, 1, openAllCap)
		}
		activeIntents := make([]*db.Node, 0, len(openAll)+len(running)+len(paused))
		seenActive := make(map[int64]bool, len(openAll)+len(running)+len(paused))
		addActive := func(nodes []*db.Node) {
			for _, in := range nodes {
				if in != nil && !seenActive[in.ID] {
					seenActive[in.ID] = true
					activeIntents = append(activeIntents, in)
				}
			}
		}
		if openErr == nil {
			addActive(openAll)
		} else {
			addActive(fr)
		}
		addActive(running)
		if pausedErr == nil {
			addActive(paused)
		}
		overviewIncomplete := frErr != nil || allErr != nil || foErr != nil ||
			openErr != nil || runningErr != nil || pausedErr != nil ||
			vulnErr != nil || factErr != nil ||
			vulnTruncated || factTruncated ||
			len(openAll) < openTotal || len(running) < runningTotal || len(paused) < pausedTotal ||
			(foErr == nil && fo > len(openAll))
		// Attack-chain rules (see UnlockedChain):
		// deterministic precondition -> next-hop leads derived from verified capabilities,
		// confirmed findings, observed surfaces, and credential metadata (no passwords).
		credsMeta, _ := out["task_credentials"].([]map[string]any)
		chainFacts := factNodes
		history := chainHistory{intents: all, yieldsOf: yieldsOf}
		if factTruncated {
			var withOlderCaps []*db.Node
			if og.coldNodes != nil {
				if len(factNodes) == 0 {
					withOlderCaps = allCapNodes
				} else {
					oldest := factNodes[len(factNodes)-1].ID
					if i := slices.IndexFunc(allCapNodes, func(n *db.Node) bool { return n.ID < oldest }); i >= 0 {
						withOlderCaps = slices.Concat(factNodes, allCapNodes[i:])
					} else {
						withOlderCaps = factNodes
					}
				}
			} else {
				withOlderCaps = t.withOlderCapabilities(factNodes)
			}
			chainFacts = t.withClosingFacts(slices.Concat(withOlderCaps, olderRecorded, t.olderSurfaceFacts(factNodes)), history)
		}
		chains, allChains := selectUnlockedChains(chainFacts, vulnNodes, activeIntents, credsMeta, history, func(room int) []UnlockedChain {
			return variantSweeps(chainFacts, t.worthSweeping(vulnNodes), activeIntents, history, room,
				func() []sweepRoute { return collectSweepRoutes(t.as, t.taskID) })
		})
		if len(chains) > 0 {
			out["unlocked_chains"] = chains
		}
		if expgraphEnabled() {
			gapFacts := chainFacts
			if factTruncated {
				gapFacts = t.withAllGadgets(chainFacts, og.coldNodes)
			}
			offered := offeredChains(allChains, chainFacts, vulnNodes, history)
			if gaps := gapChains(gapFacts, vulnNodes, activeIntents, offered, history); len(gaps) > 0 {
				out["gap_chains"] = gaps
			}
		}
		if state := t.attackState(ctx, nil).overview(); state != nil {
			out["attack_state"] = state
		}
		// Stagnation & early-stopping surfacing (#99): repeated directions with no
		// finding, verified capability or verified fact since their first attempt,
		// and host streaks that brought nothing (see detectInfoGainStagnation).
		// Self-describing payload framed inside dataEnvelope.
		stale := detectInfoGainStagnationWithOptions(recentDone, factNodes, vulnNodes, stagnationOverviewContext{
			UnlockedChains: allChains,
			ActiveIntents:  activeIntents,
			ViewIncomplete: overviewIncomplete,
		})
		if len(stale) > 0 {
			out["stagnation_warning"] = map[string]any{
				"directions":  stale,
				"instruction": stagnationWarningInstruction(stale),
			}
		}
		activeIncomplete := openErr != nil || runningErr != nil || pausedErr != nil ||
			len(openAll) < openTotal || len(running) < runningTotal || len(paused) < pausedTotal ||
			(foErr == nil && fo > len(openAll))
		if reassess := oneWarning(t.buildHypothesisReassessment( // AutoAR
			activeIntents, factNodes, vulnNodes,
			factTruncated, vulnTruncated,
			factErr, vulnErr,
			activeIncomplete,
			parentsOf, yieldsOf,
		), len(stale) > 0); reassess != nil {
			out["hypothesis_reassessment"] = reassess
		}
	}
	// findings are the task's highest-value output → the overview carries the latest
	// window (≤10 entries; vulnNodes is id-DESC, i.e. newest first) so the planner sees
	// the recently confirmed findings at a glance each round when judging goals; use
	// list_findings for the full/older set. Each entry keeps {id, summary,
	// status?, from_intent?}: status is the triage label mirrored onto the
	// node, and from_intent is the intent that produced this finding.
	// evidence/assets/vulnclass/severity/state etc. remain available via
	// list_findings / node_detail(id).
	const findingListCap = 10
	findingList := make([]map[string]any, 0, findingListCap)
	for _, n := range vulnNodes {
		if len(findingList) >= findingListCap {
			break
		}
		var fp map[string]any
		_ = json.Unmarshal(n.Payload, &fp)
		m := map[string]any{"id": n.ID, "summary": fp["summary"]}
		if st, ok := fp["status"].(string); ok && strings.TrimSpace(st) != "" {
			m["status"] = st
		}
		if from := factFrom[n.ID]; from > 0 {
			m["from_intent"] = from // which intent produced this finding
		}
		findingList = append(findingList, m)
	}
	out["finding_list"] = findingList
	// recent_facts: the latest window (≤N) of non-folded facts (factNodes is id-DESC,
	// i.e. newest first). Ones folded into a digest and still cold (hidden) go through
	// cold_digests and aren't repeated here. Most places are for facts tied to recorded
	// work (authSelect). Each entry {id, summary, origin?, source?, from_intent?,
	// confidence?}; details like evidence via node_detail(id). The others via list_facts.
	type eligibleFact struct {
		node *db.Node
		auth bool
	}
	collectLedgersInLoop := !ledgersReady && factErr == nil && !factTruncated
	factScan := factNodes
	if len(olderRecorded) > 0 {
		factScan = slices.Concat(factNodes, olderRecorded)
	}
	eligible := make([]eligibleFact, 0, len(factScan))
	unverified := 0
	for _, n := range factScan {
		if n != nil && n.Kind == db.KindFact && bytes.Contains(n.Payload, subtypeFieldBytes) {
			if hp, isHyp := isHypothesisNode(n); isHyp {
				if collectLedgersInLoop {
					ledgers.appendHypothesis(n, hp)
				}
				continue
			}
			if cp, isCap := isCapabilityNode(n); isCap {
				if collectLedgersInLoop {
					ledgers.appendCapability(n, cp)
				}
				continue
			}
			if gp, isGate := isGateConstantNode(n); isGate {
				if collectLedgersInLoop {
					ledgers.appendGateConstant(n, gp)
				}
				continue // gate_constants has it; a target can cause any number of them
			}
		}
		if hidden(n.ID) {
			continue // folded into a digest and still cold — see cold_digests
		}
		auth := authenticatedFact(n)
		eligible = append(eligible, eligibleFact{node: n, auth: auth})
		if !auth {
			unverified++
		}
	}
	if collectLedgersInLoop {
		ledgersReady = true
	}
	if left := unverified - recentUnverifiedFactsCap; left > 0 {
		out["recent_facts_unverified_left_out"] = left
	}
	recentFacts := make([]map[string]any, 0, recentFactsCap)
	for _, ef := range authSelect(eligible, func(e eligibleFact) bool { return e.auth }, recentFactsCap, recentUnverifiedFactsCap) {
		m := compactFact(ef.node) // summary capped at factSummaryMax (#124, F3)
		if from := factFrom[ef.node.ID]; from > 0 {
			m["from_intent"] = from // which intent produced this fact
		}
		recentFacts = append(recentFacts, m)
	}
	out["recent_facts"] = recentFacts
	if exposure := sourceExposures.overview(t.taskID); exposure != nil {
		out["source_exposure"] = exposure
	}
	// recent_done_intents: the latest window (≤N) of non-folded finished intents
	// (recentDone is already id-DESC). For older ones see the done_intents_total count
	// + node_detail(id).
	const recentDoneCap = 12
	if len(recentDone) > recentDoneCap {
		recentDone = recentDone[:recentDoneCap]
	}
	out["recent_done_intents"] = compactIntents(recentDone, parentsOf, yieldsOf)
	// cold-digest §6.1: the folded cold region's digest bodies, newest-member first,
	// capped at N; truncated older digests are given as bare ids (still expandable via
	// expand_digest) so the cold region's only exit doesn't grow without bound.
	const coldDigestsCap = 15
	var cds []map[string]any
	var more []int64
	if og.coldNodes != nil {
		cds, more = coldDigestsFromGraph(og.coldNodes, og.coldCovers, coldDigestsCap)
	} else {
		cds, more = coldDigestsRecent(t.ts, coldDigestsCap)
	}
	if len(cds) > 0 {
		out["cold_digests"] = cds // [{id, body, member_count}] — read body directly (§6.1)
		if len(more) > 0 {
			out["cold_digests_more"] = more // ids of truncated older digests; expand with expand_digest(id)
		}
	}
	// Direct source tasks are a live, read-only blackboard view. Keep their
	// summaries in a separate field so their intents never enter this task's
	// frontier or get mistaken for locally claimable work.
	if ledgersReady {
		putLedger(out, "capabilities_held", ledgers.heldCap)
		putLedger(out, "capabilities_required", ledgers.reqCap)
		putLedger(out, "capabilities_closed", ledgers.closedCap)
		putLedger(out, "gate_constants", ledgers.gateConsts)
		putLedger(out, "open_hypotheses", ledgers.openHyp)
		putLedger(out, "closed_hypotheses", ledgers.closedHyp)
	} else {
		heldCap, reqCap, closedCap := t.capabilityOverview()
		putLedger(out, "capabilities_held", heldCap)
		putLedger(out, "capabilities_required", reqCap)
		putLedger(out, "capabilities_closed", closedCap)
		putLedger(out, "gate_constants", t.gateConstantOverview())
		openHyp, closedHyp := t.hypothesisOverview()
		putLedger(out, "open_hypotheses", openHyp)
		putLedger(out, "closed_hypotheses", closedHyp)
	}
	out["related_tasks"] = t.relatedTaskOverviews()
	// coverage: a rough reference for asset test coverage — among the assets inside
	// the scope (task_scope), the share touched by facts + by_type (total/tested per
	// type). To see the concrete untested assets, the agent calls list_untested_assets
	// on demand and judges itself. Only available in a task context.
	// When the asset-coverage feature is off (coverageDisabled): keep only host_count
	// (awareness of the target host count) and drop the coverage metrics
	// denominator/tested/pct/by_type/note — avoids polluting the context and doesn't
	// invite the hidden add_task_scope/list_untested_assets.
	if t.as != nil && t.ts != nil && t.taskID > 0 {
		{
			m := map[string]any{}
			if !t.coverageDisabled {
				if cov, err := t.as.TaskCoverageWithSources(t.taskID); err == nil {
					m["denominator"] = cov.Denominator
					m["tested"] = cov.Tested
					m["by_type"] = cov.ByType
					m["note"] = "coverage = asset test coverage (including endpoints and all kinds of related assets), a rough estimate for reference only: includes the current task's and directly related tasks' scopes and fact anchors; related scopes are read-only. Container-type assets/mass enumeration skew it low — don't take it as fully tested; use add_task_scope to extend this task's scope, list_untested_assets to see untested assets [usually no need to call list_untested_assets; just proceed with the task];"
					if cov.Denominator == 0 {
						m["pct"] = nil
						m["status"] = "scope not anchored"
					} else {
						m["pct"] = cov.Pct
					}
				}
			}
			if hosts, err := t.as.HostsByTaskWithSources(t.taskID); err == nil {
				// Only the host count is given; the host list is no longer flattened into
				// graph_overview (in large-scope tasks that's a lot of repeated strings every
				// round, of limited value to planning decisions); query concrete hosts via
				// list_assets on demand.
				m["host_count"] = len(hosts)
			}
			if len(m) > 0 {
				out["coverage"] = m
			}
		}
	}
	if leases := t.statefulLeaseOverview(); len(leases) > 0 {
		out["mutation_leases"] = leases
	}
	// Main chat also requests the full overview, but has no planning round.
	if planning && t.worker == "planner" && t.ts != nil {
		waitCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		if active, err := t.ts.HasRunnableOrRunningIntentContext(waitCtx); err != nil {
			out["wait_candidates_error"] = "Wait prerequisites could not be read; do not infer that none exist."
		} else if !active {
			if candidates, more, err := t.ts.PlanningWaitCandidates(waitCtx, time.Now(), 5); err != nil {
				out["wait_candidates_error"] = "Wait prerequisites could not be read; do not infer that none exist."
			} else {
				out["wait_candidates"] = candidates
				out["wait_candidates_has_more"] = more
			}
		}
	}
	return out
}

func inheritedMap(m map[string]any, sourceTaskID int64) map[string]any {
	m["source_task_id"] = sourceTaskID
	m["inherited"] = true
	return m
}

const (
	relatedOverviewTotalTextRunes      = 48_000
	relatedOverviewMaxTextPerSource    = 8_000
	relatedOverviewMaxGoalsPerSource   = 8
	relatedOverviewMaxHintsPerSource   = 6
	relatedOverviewMaxFactsPerSource   = 12
	relatedOverviewMaxFindingsPerTask  = 6
	relatedOverviewMaxIntentsPerTask   = 8
	relatedOverviewMaxScopePerSource   = 12
	relatedOverviewMaxDigestsPerSource = 6
)

// overviewTextBudget bounds inherited prompt text while preserving a fair slice
// for every direct source. Full evidence remains available through the on-demand
// read tools, so truncation here does not discard persisted blackboard data.
type overviewTextBudget struct {
	remaining int
	truncated bool
}

func relatedOverviewBudgetForSources(sourceCount int) int {
	if sourceCount <= 0 {
		return 0
	}
	if sourceCount > db.MaxTaskSourceCount {
		sourceCount = db.MaxTaskSourceCount
	}
	perSource := min(relatedOverviewTotalTextRunes/sourceCount, relatedOverviewMaxTextPerSource)
	return perSource
}

func (b *overviewTextBudget) take(value any, fieldLimit int) string {
	var text string
	switch value := value.(type) {
	case string:
		text = strings.TrimSpace(value)
	case nil:
		return ""
	default:
		text = strings.TrimSpace(fmt.Sprint(value))
	}
	if text == "" {
		return ""
	}
	if b.remaining <= 0 || fieldLimit <= 0 {
		b.truncated = true
		return ""
	}
	runes := []rune(text)
	limit := min(fieldLimit, b.remaining)
	if len(runes) > limit {
		b.truncated = true
		if limit == 1 {
			text = "…"
		} else {
			text = string(runes[:limit-1]) + "…"
		}
		runes = []rune(text)
	}
	b.remaining -= len(runes)
	return text
}

func recentTerminalIntents(store *db.ExplorationStore, limit int) []*db.Node {
	if limit <= 0 {
		return []*db.Node{}
	}
	const batch = 300
	cursor := int64(0)
	out := make([]*db.Node, 0, limit)
	for len(out) < limit {
		page, more, err := store.ListByKindPage(db.KindIntent, cursor, batch)
		if err != nil || len(page) == 0 {
			break
		}
		for _, intent := range page {
			switch intent.State {
			case "done", "blocked", "exhausted", "stopped":
				out = append(out, intent)
			}
			if len(out) >= limit {
				break
			}
		}
		if !more {
			break
		}
		cursor = page[len(page)-1].ID
	}
	return out
}

func recentTerminalIntentsFromFirstPage(store *db.ExplorationStore, firstPage []*db.Node, firstErr error, limit int) []*db.Node {
	if limit <= 0 {
		return []*db.Node{}
	}
	if firstErr != nil {
		return recentTerminalIntents(store, limit)
	}
	const batch = 300
	out := make([]*db.Node, 0, limit)
	for _, intent := range firstPage {
		if inheritedIntentSummaryState(intent.State) {
			out = append(out, intent)
			if len(out) >= limit {
				return out
			}
		}
	}
	if len(firstPage) < batch {
		return out
	}
	cursor := firstPage[len(firstPage)-1].ID
	for len(out) < limit {
		page, more, err := store.ListByKindPage(db.KindIntent, cursor, batch)
		if err != nil || len(page) == 0 {
			break
		}
		for _, intent := range page {
			if inheritedIntentSummaryState(intent.State) {
				out = append(out, intent)
				if len(out) >= limit {
					break
				}
			}
		}
		if !more {
			break
		}
		cursor = page[len(page)-1].ID
	}
	return out
}

// relatedTaskOverviews distills persistent blackboard state from direct source
// tasks. It intentionally reads each source's local store methods, never its own
// related sources, so inheritance is one level only.
func (t *ToolSet) relatedTaskOverviews() []map[string]any {
	sources, err := t.ts.DirectSourceStores()
	if err != nil {
		return []map[string]any{}
	}
	if len(sources) > db.MaxTaskSourceCount {
		sources = sources[:db.MaxTaskSourceCount]
	}
	perSourceTextBudget := relatedOverviewBudgetForSources(len(sources))
	keepFact := t.newProofKeeper()
	out := make([]map[string]any, 0, len(sources))
	for _, source := range sources {
		ts := source.Store
		// §2 cross-task: render the source task's OWN folded view — fold out the
		// members it has already folded, and surface its cold_digests read-only.
		// Load edges once and reuse the cold-graph snapshot when active digests exist.
		og := loadOverviewGraph(ts)
		hidden := og.hidden
		budget := overviewTextBudget{remaining: perSourceTextBudget}
		item := map[string]any{
			"source_task_id": source.Task.TaskID,
			"inherited":      true,
			"task": map[string]any{
				"description": budget.take(source.Task.Description, 800),
				"goal":        budget.take(source.Task.Goal, 800),
				"status":      source.Task.Status,
			},
		}
		parentsOf, yieldsOf, factFrom := buildOverviewLineage(og.edges)

		var (
			stats         map[string]int
			statsErr      error
			goals         []*db.Node
			hints         []*db.Node
			facts         []*db.Node
			findings      []*db.Node
			intentNodes   []*db.Node
			recentDoneRaw []*db.Node
		)
		if og.coldNodes != nil {
			stats = make(map[string]int)
			for i := len(og.coldNodes) - 1; i >= 0; i-- {
				n := og.coldNodes[i]
				stats[n.Kind]++
				switch n.Kind {
				case db.KindGoal:
					if len(goals) < relatedOverviewMaxGoalsPerSource {
						goals = append(goals, n)
					}
				case db.KindHint:
					if len(hints) < relatedOverviewMaxHintsPerSource {
						hints = append(hints, n)
					}
				case db.KindFact:
					if len(facts) < relatedOverviewMaxFactsPerSource {
						facts = append(facts, n)
					}
				case db.KindFinding:
					if len(findings) < relatedOverviewMaxFindingsPerTask {
						findings = append(findings, n)
					}
				case db.KindIntent:
					if len(intentNodes) < 300 {
						intentNodes = append(intentNodes, n)
					}
					if len(recentDoneRaw) < relatedOverviewMaxIntentsPerTask && inheritedIntentSummaryState(n.State) {
						recentDoneRaw = append(recentDoneRaw, n)
					}
				}
			}
		} else {
			stats, statsErr = ts.Stats()
			goals, _ = ts.ListByKind(db.KindGoal, relatedOverviewMaxGoalsPerSource)
			hints, _ = ts.ListByKind(db.KindHint, relatedOverviewMaxHintsPerSource)
			facts, _ = ts.ListByKind(db.KindFact, relatedOverviewMaxFactsPerSource)
			findings, _ = ts.ListByKind(db.KindFinding, relatedOverviewMaxFindingsPerTask)
			var intentErr error
			intentNodes, intentErr = ts.ListByKind(db.KindIntent, 300)
			recentDoneRaw = recentTerminalIntentsFromFirstPage(ts, intentNodes, intentErr, relatedOverviewMaxIntentsPerTask)
		}

		goalSummary := make([]map[string]any, 0, len(goals))
		for _, goal := range goals {
			var payload map[string]any
			_ = json.Unmarshal(goal.Payload, &payload)
			goalSummary = append(goalSummary, inheritedMap(map[string]any{
				"id": goal.ID, "state": goal.State, "text": budget.take(payload["text"], 400),
			}, source.Task.TaskID))
		}
		item["goals"] = goalSummary

		hintSummary := make([]map[string]any, 0, len(hints))
		for _, hint := range hints {
			var payload map[string]any
			_ = json.Unmarshal(hint.Payload, &payload)
			hintSummary = append(hintSummary, inheritedMap(map[string]any{
				"id": hint.ID, "state": hint.State, "text": budget.take(payload["text"], 400),
			}, source.Task.TaskID))
		}
		item["hints"] = hintSummary

		terminalIntent := make(map[int64]bool, len(intentNodes))
		for _, intent := range intentNodes {
			terminalIntent[intent.ID] = inheritedIntentSummaryState(intent.State)
		}
		item["facts"] = len(facts)
		item["findings"] = len(findings)
		if statsErr == nil {
			item["facts"] = stats[db.KindFact]
			item["findings"] = stats[db.KindFinding]
			if stats[db.KindGoal] > len(goals) || stats[db.KindHint] > len(hints) ||
				stats[db.KindFact] > len(facts) || stats[db.KindFinding] > len(findings) {
				budget.truncated = true
			}
		}
		recentFindings := make([]map[string]any, 0, len(findings))
		for _, finding := range findings {
			entry := inheritedMap(compactFinding(finding), source.Task.TaskID)
			entry["summary"] = budget.take(entry["summary"], 400)
			recentFindings = append(recentFindings, entry)
		}
		item["recent_findings"] = recentFindings
		recentFacts := make([]map[string]any, 0, len(facts))
		for _, fact := range facts {
			if hidden(fact.ID) {
				continue // folded into this source's cold_digests — shown there (§2/§6.2)
			}
			if bytes.Contains(fact.Payload, subtypeFieldBytes) && !keepFact(fact) {
				continue // held capability whose proving findings are all false_positive
			}
			m := inheritedMap(compactNode(fact), source.Task.TaskID)
			m["summary"] = budget.take(m["summary"], 400)
			if from := factFrom[fact.ID]; from > 0 && terminalIntent[from] {
				m["from_intent"] = from
			}
			recentFacts = append(recentFacts, m)
		}
		item["recent_facts"] = recentFacts

		recentDone := recentDoneRaw[:0] // in-place filter: drop this source's folded intents (§2)
		for _, intent := range recentDoneRaw {
			if hidden(intent.ID) {
				continue
			}
			recentDone = append(recentDone, intent)
		}
		for _, intent := range recentDone {
			intent.Inherited = true
			intent.SourceTaskID = source.Task.TaskID
		}
		intentResults := compactIntents(recentDone, parentsOf, yieldsOf)
		for i, intent := range recentDone {
			intentResults[i]["summary"] = budget.take(intentResults[i]["summary"], 400)
			acts, _, err := ts.ActivityPageForTerminalIntent(intent.ID, 0, 20)
			if err != nil {
				continue
			}
			var resultSummary, textFallback string
			for _, activity := range acts {
				switch activity.Kind {
				case "result":
					resultSummary = activity.Summary
				case "text":
					textFallback = activity.Summary
				}
			}
			if resultSummary == "" {
				resultSummary = textFallback
			}
			if resultSummary != "" {
				intentResults[i]["result_summary"] = budget.take(resultSummary, 800)
			}
		}
		item["recent_intent_results"] = intentResults
		// §2 cross-task: the source task's folded cold region, read-only, newest-member
		// first & capped like the current task's. Members (and overflow digests) are
		// resolvable via expand_digest(id)/node_detail(id), which search source tasks.
		var cds []map[string]any
		var more []int64
		if og.coldNodes != nil {
			cds, more = coldDigestsFromGraph(og.coldNodes, og.coldCovers, relatedOverviewMaxDigestsPerSource)
		} else {
			cds, more = coldDigestsRecent(ts, relatedOverviewMaxDigestsPerSource)
		}
		if len(cds) > 0 {
			for _, cd := range cds {
				cd["inherited"] = true
				cd["source_task_id"] = source.Task.TaskID
			}
			item["cold_digests"] = cds
			if len(more) > 0 {
				item["cold_digests_more"] = more // ids of truncated older digests; expand with expand_digest(id)
			}
		}
		if statsErr == nil {
			item["node_stats"] = stats
		}

		if t.as != nil {
			if scopeRows, err := t.as.ListTaskScope(source.Task.TaskID); err == nil && len(scopeRows) > 0 {
				scopeCount := len(scopeRows)
				if len(scopeRows) > relatedOverviewMaxScopePerSource {
					scopeRows = scopeRows[:relatedOverviewMaxScopePerSource]
					budget.truncated = true
				}
				scope := make([]map[string]any, 0, len(scopeRows))
				for _, row := range scopeRows {
					entry := map[string]any{"kind": row.Kind, "source": budget.take(row.Source, 300)}
					switch {
					case row.Domain != "":
						entry["value"] = budget.take(row.Domain, 400)
					case row.Net != "":
						entry["value"] = budget.take(row.Net, 400)
					case row.Value != "":
						entry["value"] = budget.take(row.Value, 400)
					case row.CompanyID != nil:
						entry["company_id"] = *row.CompanyID
					}
					scope = append(scope, entry)
				}
				item["asset_scope"] = scope
				item["asset_scope_count"] = scopeCount
			}
			if coverage, err := t.as.TaskCoverage(source.Task.TaskID, source.Task.ExplorationID); err == nil {
				item["asset_coverage"] = map[string]any{
					"denominator": coverage.Denominator,
					"tested":      coverage.Tested,
					"pct":         coverage.Pct,
					"by_type":     coverage.ByType,
				}
			}
		}
		if budget.truncated {
			item["summary_truncated"] = true
		}
		out = append(out, item)
	}
	return out
}

func inheritedIntentSummaryState(state string) bool {
	switch state {
	case "done", "blocked", "exhausted", "stopped":
		return true
	default:
		return false
	}
}

// compactNode distills any exploration node to id + summary + state, dropping the
// big detail/evidence (fetch that on demand via node_detail). It also carries the
// provenance (#124, F4): origin is the writer recorded by the server (worker-N,
// planner, human, orchestrator), source is the declared source of a fact.
func compactNode(n *db.Node) map[string]any {
	var p map[string]any
	_ = json.Unmarshal(n.Payload, &p)
	m := map[string]any{"id": n.ID, "state": n.State, "summary": p["summary"]}
	if n.Origin != "" {
		m["origin"] = n.Origin
	}
	if s, ok := p["source"].(string); ok && s != "" {
		m["source"] = s
	}
	if prov, ok := p["provenance"].(string); ok && prov != "" {
		m["provenance"] = prov
		if id, ok := p["provenance_activity_id"]; ok && id != nil {
			m["provenance_activity_id"] = id
		}
	}
	addProofState(m, n, p)
	if n.Inherited {
		inheritedMap(m, n.SourceTaskID)
	}
	return m
}

// compactFinding is compactNode plus the vuln-specific class, canonical CWE
// when known, normalized severity, CVSS vector/score/rating when a valid
// vector is mirrored onto the node, and triage status.
func compactFinding(n *db.Node) map[string]any {
	var p map[string]any
	_ = json.Unmarshal(n.Payload, &p)
	m := map[string]any{"id": n.ID, "state": n.State, "summary": p["summary"]}
	if n.Inherited {
		inheritedMap(m, n.SourceTaskID)
	}
	if vc, ok := p["vulnclass"]; ok && vc != nil && vc != "" {
		m["vulnclass"] = vc
		if class, ok := vc.(string); ok {
			if cwe := knowledge.CanonicalCWE(class); cwe != "" {
				m["cwe"] = cwe
			}
		}
	}
	if sv, ok := p["severity"].(string); ok {
		m["severity"] = db.NormalizeSeverity(sv)
	}
	if raw, ok := p["cvss_vector"].(string); ok && raw != "" {
		if v, err := cvss.Parse(raw); err == nil {
			m["cvss_vector"] = v.String()
			m["cvss_score"] = v.Score()
			m["cvss_rating"] = v.Rating()
		}
	}
	if st, ok := p["status"]; ok && st != nil && st != "" {
		m["status"] = st
	}
	return m
}

func findingPayloadStatus(n *db.Node) string {
	var p map[string]any
	_ = json.Unmarshal(n.Payload, &p)
	st, _ := p["status"].(string)
	return strings.ToLower(strings.TrimSpace(st))
}

// findingTriageBlocksGoal is true when the finding's triage label says it is
// not a vulnerability to close a goal on. Delegates to db.FindingStatusInvalidatesGoal
// so prove_goal and DB goal-reopen logic share one list and cannot drift (#269).
func findingTriageBlocksGoal(status string) bool {
	return db.FindingStatusInvalidatesGoal(status)
}

func countActionableFindings(nodes []*db.Node) int {
	n := 0
	for _, node := range nodes {
		if !findingTriageBlocksGoal(findingPayloadStatus(node)) {
			n++
		}
	}
	return n
}

func (t *ToolSet) listFindings() actool.CoreTool {
	return t.readExpTool("list_findings", "List the [confirmed findings] of this task and directly related tasks (compact: id+task_id+intent_id+vulnclass+cwe when known+severity+cvss_vector/cvss_score/cvss_rating when scored+summary+state+status). Related-task entries carry source_task_id/inherited=true and are read-only. Only findings here; for ordinary exploration facts use list_facts, for details node_detail(id).",
		obj(map[string]any{}),
		func(context.Context, json.RawMessage) (actool.Result, error) {
			f, _ := t.ts.ListByKindWithSources(db.KindFinding, 500)
			if err := t.ts.PopulateFindingTrafficIDs(f); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			intentOf, _ := t.ts.FindingIntentsWithSources() // finding id -> the intent id that produced it
			taskID := t.taskID
			if taskID <= 0 {
				taskID, _ = t.ts.TaskID()
			}
			out := make([]map[string]any, 0, len(f))
			for _, n := range f {
				m := compactFinding(n)
				if n.FindingID > 0 {
					m["finding_id"], m["finding_node_id"], m["traffic_count"] = n.FindingID, n.ID, n.TrafficCount
				}
				if n.Inherited {
					m["task_id"] = n.SourceTaskID
				} else {
					m["task_id"] = taskID
				}
				if iid, ok := intentOf[n.ID]; ok {
					m["intent_id"] = iid
				}
				out = append(out, m)
			}
			return jsonResult(out)
		})
}

// factsPageSize is the default page size for list_facts. Facts pile up on long
// tasks; returning all of them at once (the old behaviour) could blow up the
// context, so default to the newest page and let the agent page/filter for more.
const factsPageSize = 20

// toolPageMax is the largest page an agent list tool will return or allocate.
// list_facts already stops at 100. The same ceiling keeps a model-supplied
// limit from becoming a slice allocation or an unbounded query.
const toolPageMax = 100

// toolOffsetMax bounds a model-supplied SQL offset. The page size is already
// capped; this stops a huge offset from turning one call into a long scan.
const toolOffsetMax = 1_000_000

// toolPageIndexMax bounds the page number used with a capped page size so the
// offset multiplication cannot overflow.
const toolPageIndexMax = 10_000

func clampToolLimit(n, def int) int {
	if n <= 0 {
		return def
	}
	if n > toolPageMax {
		return toolPageMax
	}
	return n
}

func clampToolOffset(n int) int {
	if n < 0 {
		return 0
	}
	if n > toolOffsetMax {
		return toolOffsetMax
	}
	return n
}

func clampToolPage(n int) int {
	if n <= 0 {
		return 1
	}
	if n > toolPageIndexMax {
		return toolPageIndexMax
	}
	return n
}

func (t *ToolSet) listFacts() actool.CoreTool {
	return t.readExpTool("list_facts", "Page through the [exploration facts/conclusions] of this task and directly related tasks, newest first (compact: id+summary+state+origin+source; full text via node_detail(id)). All parameters optional: limit (default 20, max 100), before (cursor; pass previous next_before for an older page; omit/0 = newest), q (keyword filter over full stored summaries). Returns {facts, total, has_more, next_before}. Once an unfiltered call returns has_more=false, all facts are listed; only use q to search beyond truncated summaries (use traffic_search for raw HTTP text). Related-task entries carry source_task_id/inherited=true and are read-only. For findings see list_findings.",
		obj(map[string]any{
			"limit":  intp("number of entries to return, default 20, max 100"),
			"before": idp("pagination cursor: return only older facts with id below this value; omit or 0 = the newest page"),
			"q":      str("filter facts by summary keyword (case-insensitive); omit = no filter"),
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Limit  int             `json:"limit"`
				Before json.RawMessage `json:"before"`
				Q      string          `json:"q"`
			}
			_ = json.Unmarshal(in, &a)
			limit := a.Limit
			if limit <= 0 {
				limit = factsPageSize
			}
			if limit > 100 {
				limit = 100
			}
			f, hasMore, total, err := t.ts.ListByKindPageWithSources(db.KindFact, pid(a.Before), limit, strings.TrimSpace(a.Q))
			if err != nil {
				return actool.Result{}, err
			}
			if total == 0 && t.emptyFacts != nil {
				if refusal := t.emptyFacts(); refusal != "" {
					return actool.Errorf(refusal), nil
				}
			}
			out := make([]map[string]any, 0, len(f))
			for _, n := range f {
				out = append(out, compactFact(n))
			}
			res := map[string]any{"facts": out, "total": total, "has_more": hasMore}
			if hasMore && len(f) > 0 {
				res["next_before"] = f[len(f)-1].ID // pass it back to get the next (older) page
			}
			return jsonResult(res)
		})
}

// factSummaryMax caps a fact summary in list_facts output and in the overview's
// recent_facts (#124, F3). Facts carry one-line conclusions, but nothing enforces
// brevity; a runaway summary must not bloat a whole page, nor carry a long
// payload into every planner and worker message. Full text stays available via
// node_detail(id).
const factSummaryMax = 160

// compactFact is compactNode with the summary rune-capped for list_facts and
// recent_facts, so they stay bounded regardless of how long any summary grew.
func compactFact(n *db.Node) map[string]any {
	m := compactNode(n)
	if s, ok := m["summary"].(string); ok && len([]rune(s)) > factSummaryMax {
		m["summary"] = string([]rune(s)[:factSummaryMax]) + "…"
		m["summary_truncated"] = true
	}
	attachCompactFactScope(m, n)
	return m
}

func (t *ToolSet) nodeDetail() actool.CoreTool {
	return t.readExpTool("node_detail", nodeDetailDescription, nodeDetailSchema(),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				ID  json.RawMessage   `json:"id"`
				IDs []json.RawMessage `json:"ids"`
			}
			_ = json.Unmarshal(in, &a)
			id := pid(a.ID)
			if ids := pidList(a.IDs); len(ids) > 0 {
				if id > 0 {
					ids = append([]int64{id}, ids...)
				}
				return t.nodeDetails(ids)
			}
			if id <= 0 {
				return actool.Errorf("id is required (or ids for several nodes)"), nil
			}
			n, err := t.ts.GetNodeWithSources(id)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if n == nil {
				return actool.Errorf(fmt.Sprintf("exploration node %d not found. If you meant an asset, use list_assets (assets and exploration nodes are different id spaces; an asset id cannot be passed to node_detail).", id)), nil
			}
			if err := t.ts.PopulateFindingTrafficIDs([]*db.Node{n}); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(n) // full payload incl. detail / evidence, plus explicit finding IDs
		})
}

// --- planner write tools ---

// intentItem is one exploration direction of an add_intent batch/single call.
type intentItem struct {
	NotBefore    string            `json:"not_before"`
	Summary      string            `json:"summary"`
	AssetIDs     []json.RawMessage `json:"asset_ids"`
	ParentIDs    []json.RawMessage `json:"parent_ids"`
	Priority     int               `json:"priority"`
	HypothesisID json.RawMessage   `json:"hypothesis_id"`
	NewEvidence  string            `json:"new_evidence"`
	ReopenReason string            `json:"reopen_reason"`
	Gains        []json.RawMessage `json:"gains"`
	Consumes     []json.RawMessage `json:"consumes"`
	WaitForLease bool              `json:"wait_for_lease,omitempty"`
}

const (
	intentAssetHintLimit      = 10
	intentAssetHintFetchLimit = 20
	intentAssetHintLabelMax   = 80
	intentAssetHintByteCap    = 1024
)

type invalidIntentAssetIDsError struct {
	msg string
}

func (e *invalidIntentAssetIDsError) Error() string {
	if e == nil {
		return ""
	}
	return e.msg
}

func isIntentAssetAnchorError(err error) bool {
	if err == nil {
		return false
	}
	var missing *db.MissingAnchorAssetsError
	if errors.As(err, &missing) {
		return true
	}
	var invalid *invalidIntentAssetIDsError
	return errors.As(err, &invalid)
}

func sanitizeAssetHintText(s string, maxRunes int) string {
	var b strings.Builder
	b.Grow(len(s))
	lastSpace := false
	for _, r := range s {
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			if b.Len() > 0 && !lastSpace {
				b.WriteByte(' ')
				lastSpace = true
			}
			continue
		}
		b.WriteRune(r)
		lastSpace = false
	}
	out := strings.TrimSpace(b.String())
	if maxRunes <= 0 {
		return out
	}
	runes := []rune(out)
	if len(runes) <= maxRunes {
		return out
	}
	if maxRunes <= 3 {
		return string(runes[:maxRunes])
	}
	return string(runes[:maxRunes-3]) + "..."
}

func sanitizeIntentAssetToken(raw json.RawMessage) string {
	s := strings.TrimSpace(string(raw))
	var unquoted string
	if json.Unmarshal(raw, &unquoted) == nil {
		s = unquoted
	}
	return sanitizeAssetHintText(s, 64)
}

// parsePositiveInt64 parses a strictly positive int64 from a JSON integer or
// base-10 integer string, rejecting floats, booleans, nulls, non-numeric
// strings, non-positive values, and int64 overflow.
func parsePositiveInt64(raw json.RawMessage) (int64, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return 0, false
	}
	var n int64
	if err := json.Unmarshal(trimmed, &n); err == nil {
		return n, n > 0
	}
	var s string
	if err := json.Unmarshal(trimmed, &s); err == nil {
		s = strings.TrimSpace(s)
		if s == "" {
			return 0, false
		}
		v, err := strconv.ParseInt(s, 10, 64)
		if err == nil && v > 0 {
			return v, true
		}
	}
	return 0, false
}

// parseIntentAssetIDs parses positive integer asset IDs (JSON numbers or
// integer strings), preserving first-seen order without duplicates. Unlike
// pidList it rejects hostnames, wildcards, zeros, negatives, floats, nulls,
// and overflowing integers with an actionable error instead of silently
// dropping or saturating them.
func parseIntentAssetIDs(raw []json.RawMessage) ([]int64, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	ids := make([]int64, 0, len(raw))
	seen := make(map[int64]bool, len(raw))
	for i, value := range raw {
		id, ok := parsePositiveInt64(value)
		if !ok {
			got := sanitizeIntentAssetToken(value)
			if got != "" {
				return nil, &invalidIntentAssetIDsError{
					msg: fmt.Sprintf("asset_ids[%d] must be a positive integer asset ID, not a hostname, wildcard, or non-integer (got %q); use existing integer asset IDs from list_assets or omit asset_ids for initial recon", i, got),
				}
			}
			return nil, &invalidIntentAssetIDsError{
				msg: fmt.Sprintf("asset_ids[%d] must be a positive integer asset ID; use existing integer asset IDs from list_assets or omit asset_ids for initial recon", i),
			}
		}
		if !seen[id] {
			seen[id] = true
			ids = append(ids, id)
		}
	}
	return ids, nil
}

// parseIntentParentIDs strictly validates parent_ids so non-integer or
// non-positive elements (e.g. floats, nulls, strings, overflowing numbers) are
// rejected instead of silently dropped into a top-level intent.
func parseIntentParentIDs(raw []json.RawMessage) ([]int64, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	ids := make([]int64, 0, len(raw))
	seen := make(map[int64]bool, len(raw))
	for i, value := range raw {
		id, ok := parsePositiveInt64(value)
		if !ok {
			got := sanitizeIntentAssetToken(value)
			if got != "" {
				return nil, fmt.Errorf("parent_ids[%d] must be a positive integer fact/finding node ID (got %q)", i, got)
			}
			return nil, fmt.Errorf("parent_ids[%d] must be a positive integer fact/finding node ID", i)
		}
		if !seen[id] {
			seen[id] = true
			ids = append(ids, id)
		}
	}
	return ids, nil
}

// parseIntentHypothesisID strictly validates an optional hypothesis_id when
// present and non-null, rejecting floats, strings, zero/negative values, and
// overflowing integers instead of silently ignoring them.
func parseIntentHypothesisID(raw json.RawMessage) (int64, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return 0, nil
	}
	id, ok := parsePositiveInt64(trimmed)
	if !ok {
		got := sanitizeIntentAssetToken(trimmed)
		if got != "" {
			return 0, fmt.Errorf("hypothesis_id must be a positive integer node ID (got %q)", got)
		}
		return 0, fmt.Errorf("hypothesis_id must be a positive integer node ID")
	}
	return id, nil
}

func firstNonEmptyAssetField(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func compactAssetLabel(a *db.Asset) string {
	if a == nil {
		return ""
	}
	var raw string
	switch a.Type {
	case "root_domain", "subdomain":
		raw = firstNonEmptyAssetField(a.Domain, a.RootDomain)
	case "ip":
		raw = a.IP
	case "app":
		raw = firstNonEmptyAssetField(a.AppName, a.BundleID)
	case "service":
		raw = a.URL
		if raw == "" {
			host := firstNonEmptyAssetField(a.Domain, a.IP)
			if host != "" && a.Port != nil && *a.Port > 0 {
				raw = net.JoinHostPort(host, strconv.Itoa(*a.Port))
			} else {
				raw = firstNonEmptyAssetField(host, a.ServiceName)
			}
		}
	case "endpoint":
		raw = firstNonEmptyAssetField(a.URL, a.Domain)
	default:
		raw = firstNonEmptyAssetField(a.URL, a.Domain, a.IP, a.AppName, a.RootDomain, a.ServiceName)
	}
	return sanitizeAssetHintText(raw, intentAssetHintLabelMax)
}

func formatValidTaskAssetsHint(assets []*db.Asset, hasMore bool) string {
	const emptyHint = "this task currently has no registered assets; omit asset_ids for initial recon or register assets first via insert_assets"
	if len(assets) == 0 {
		return emptyHint
	}
	sorted := make([]*db.Asset, 0, len(assets))
	for _, a := range assets {
		if a != nil && a.ID > 0 {
			sorted = append(sorted, a)
		}
	}
	if len(sorted) == 0 {
		return emptyHint
	}
	slices.SortFunc(sorted, func(a, b *db.Asset) int {
		if a.ID < b.ID {
			return -1
		}
		if a.ID > b.ID {
			return 1
		}
		return 0
	})
	if len(sorted) > intentAssetHintLimit {
		sorted = sorted[:intentAssetHintLimit]
		hasMore = true
	}

	const (
		prefixExact = "valid assets in this task: ["
		prefixMore  = "valid assets in this task (showing %d; use list_assets to search others): ["
	)
	maxBodyBytes := intentAssetHintByteCap - len(fmt.Sprintf(prefixMore, intentAssetHintLimit)) - 1
	entries := make([]string, 0, len(sorted))
	bodyBytes := 0
	for _, a := range sorted {
		typ := sanitizeAssetHintText(a.Type, 24)
		label := compactAssetLabel(a)
		var entry string
		switch {
		case typ != "" && label != "":
			entry = fmt.Sprintf("#%d %s %s", a.ID, typ, label)
		case typ != "":
			entry = fmt.Sprintf("#%d %s", a.ID, typ)
		case label != "":
			entry = fmt.Sprintf("#%d %s", a.ID, label)
		default:
			entry = fmt.Sprintf("#%d", a.ID)
		}
		addBytes := len(entry)
		if len(entries) > 0 {
			addBytes += 2 // ", "
		}
		if len(entries) > 0 && bodyBytes+addBytes > maxBodyBytes {
			hasMore = true
			break
		}
		entries = append(entries, entry)
		bodyBytes += addBytes
	}
	if hasMore {
		return fmt.Sprintf(prefixMore, len(entries)) + strings.Join(entries, ", ") + "]"
	}
	return prefixExact + strings.Join(entries, ", ") + "]"
}

func formatFetchedTaskAssetsHint(assets []*db.Asset, fetchedAny, fetchedFull bool) string {
	if len(assets) == 0 && fetchedAny {
		if fetchedFull {
			return "use list_assets to search valid assets in this task"
		}
		return "all registered assets in this task are currently blocked by intercept rules; use list_assets to inspect task assets or omit asset_ids"
	}
	hasMore := fetchedFull || len(assets) > intentAssetHintLimit
	if len(assets) > intentAssetHintLimit {
		assets = assets[:intentAssetHintLimit]
	}
	return formatValidTaskAssetsHint(assets, hasMore)
}

// validTaskAssetsHint queries bounded, non-intercepted assets in this task's
// scope so add_intent can give the planner real IDs to recover from fabricated
// or invalid asset_ids. It strictly requires t.taskID > 0 so it never reads
// global unscoped assets across tasks.
func (t *ToolSet) validTaskAssetsHint() string {
	if t.as == nil || t.taskID <= 0 {
		return ""
	}
	assets, err := t.as.QueryDSLInScope("", "", t.taskID, intentAssetHintFetchLimit, 0)
	if err != nil {
		return ""
	}
	if len(assets) == 0 {
		scopes, scopeErr := t.as.ListTaskScopeWithSources(t.taskID)
		if scopeErr != nil {
			return ""
		}
		hasApprovedScope := false
		for _, sc := range scopes {
			if sc.ApprovedByOperator {
				hasApprovedScope = true
				break
			}
		}
		if !hasApprovedScope {
			assets, err = t.as.QueryByTask(t.taskID, "", intentAssetHintFetchLimit, 0)
			if err != nil {
				return ""
			}
		}
	}
	fetchedAny := len(assets) > 0
	fetchedFull := len(assets) >= intentAssetHintFetchLimit
	if fetchedAny {
		ids := make([]int64, 0, len(assets))
		for _, a := range assets {
			if a != nil && a.ID > 0 {
				ids = append(ids, a.ID)
			}
		}
		hits, err := t.as.CheckAssetsIntercept(t.taskID, ids)
		if err != nil {
			return ""
		}
		if len(hits) > 0 {
			blocked := make(map[int64]bool, len(hits))
			for _, h := range hits {
				if h.Asset != nil {
					blocked[h.Asset.ID] = true
				}
			}
			filtered := assets[:0]
			for _, a := range assets {
				if a != nil && a.ID > 0 && !blocked[a.ID] {
					filtered = append(filtered, a)
				}
			}
			assets = filtered
		}
	}
	return formatFetchedTaskAssetsHint(assets, fetchedAny, fetchedFull)
}

// workspacePathPrefix matches /workspace/main or /workspace/i<N> prefixes in
// intent summaries so each workspace reference is inspected independently,
// including multiple references joined by commas, semicolons, pipes, or brackets.
var workspacePathPrefix = regexp.MustCompile(`/workspace/(?:main|i[0-9]+)`)

func isWorkspaceLeftDelim(c byte) bool {
	return strings.IndexByte(" \t\r\n\f\v`'\"([{=,;|:>", c) >= 0
}

func isWorkspaceRightDelim(c byte) bool {
	return strings.IndexByte(" \t\r\n\f\v`'\"])},;|:>", c) >= 0
}

func isWorkspaceTrailPunct(c byte) bool {
	return strings.IndexByte(".,:;!?", c) >= 0
}

func isTaskUploadWorkspacePath(raw string) bool {
	if strings.ContainsRune(raw, '\\') {
		return false
	}
	if slices.Contains(strings.Split(raw, "/"), "..") {
		return false
	}
	clean := path.Clean(raw)
	return clean == "/workspace/main/uploads" || strings.HasPrefix(clean, "/workspace/main/uploads/")
}

func containsPrivateIntentWorkspace(summary string) bool {
	rawMatches := workspacePathPrefix.FindAllStringIndex(summary, -1)
	matches := make([][2]int, 0, len(rawMatches))
	for _, loc := range rawMatches {
		if loc[0] == 0 || isWorkspaceLeftDelim(summary[loc[0]-1]) {
			matches = append(matches, [2]int{loc[0], loc[1]})
		}
	}
	for i, loc := range matches {
		start, prefixEnd := loc[0], loc[1]
		if prefixEnd == len(summary) || summary[prefixEnd] != '/' {
			// Bare /workspace/main or /workspace/i<N>: require a right boundary
			// so /workspace/main.go or /workspace/i42.bak are not treated as dirs.
			if prefixEnd < len(summary) {
				next := summary[prefixEnd]
				if !isWorkspaceRightDelim(next) {
					if !isWorkspaceTrailPunct(next) || (prefixEnd+1 < len(summary) && !isWorkspaceRightDelim(summary[prefixEnd+1])) {
						continue
					}
				}
			}
			return true
		}
		// Extend through the path until whitespace, quote/closing bracket, or
		// the start of the next /workspace/... reference.
		end := prefixEnd
		limit := len(summary)
		if i+1 < len(matches) {
			limit = matches[i+1][0]
		}
		for end < limit && strings.IndexByte(" \t\r\n\f\v`'\"])}", summary[end]) < 0 {
			end++
		}
		// Strip sentence-ending punctuation without stripping path dot segments ("." or "..").
		trimmed := summary[start:end]
		for len(trimmed) > 0 && isWorkspaceTrailPunct(trimmed[len(trimmed)-1]) {
			if trimmed[len(trimmed)-1] == '.' && (strings.HasSuffix(trimmed, "/.") || strings.HasSuffix(trimmed, "/..")) {
				break
			}
			trimmed = trimmed[:len(trimmed)-1]
		}
		if isTaskUploadWorkspacePath(trimmed) {
			continue
		}
		return true
	}
	return false
}

// addOneIntent creates one intent node, links its upstream lineage, and returns the id.
// Constraint: an intent may anchor only on confirmed knowledge — every parent_id must
// be an existing fact/finding node (cannot attach to other intents/goals/hints). Leave
// parent_ids empty for a top-level brand-new direction; it falls back to the origin
// fact. This enforces at the creation path that "every intent links to a fact node and
// is finding-driven rather than planned out of thin air".
const defaultMaxIntentSummaryRunes = 1200

// validateIntentSummary enforces the concise summary cap and refuses explicit
// references to tools that are removed when asset coverage is disabled.
func validateIntentSummary(summary string, coverageEnabled bool) error {
	trimmed := strings.TrimSpace(summary)
	if trimmed == "" {
		return fmt.Errorf("summary must not be empty")
	}
	if n := utf8.RuneCountInString(summary); n > defaultMaxIntentSummaryRunes {
		return fmt.Errorf("intent summary is too long (%d chars, max %d); condense it to one concise direction sentence or split it into separate intents", n, defaultMaxIntentSummaryRunes)
	}
	if !coverageEnabled {
		for tool := range coverageOnlyTools {
			if containsStandaloneIdent(trimmed, tool) {
				return fmt.Errorf("intent summary references %s, which is disabled for this task (coverage is off); rewrite the direction without that tool", tool)
			}
		}
	}
	return nil
}

func containsStandaloneIdent(s, ident string) bool {
	isIdent := func(b byte) bool {
		return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_'
	}
	for start := 0; start < len(s); {
		idx := strings.Index(s[start:], ident)
		if idx < 0 {
			return false
		}
		pos := start + idx
		end := pos + len(ident)
		leftOK := pos == 0 || !isIdent(s[pos-1])
		rightOK := end == len(s) || !isIdent(s[end])
		if leftOK && rightOK {
			return true
		}
		start = pos + 1
	}
	return false
}

func (t *ToolSet) addOneIntent(it intentItem) (int64, error) {
	if err := validateIntentSummary(it.Summary, !t.coverageDisabled); err != nil {
		return 0, err
	}
	if containsPrivateIntentWorkspace(it.Summary) {
		return 0, errors.New("intent summary names a private workspace directory (/workspace/main or /workspace/i<N>); use /workspace/main/uploads/<file> for uploaded task files, ../shared/<file> for shared task files, or remove the private path from the worker instructions")
	}
	anchors, err := parseIntentAssetIDs(it.AssetIDs)
	if err != nil {
		return 0, err
	}
	parents, err := parseIntentParentIDs(it.ParentIDs)
	if err != nil {
		return 0, err
	}
	if _, err := parseIntentHypothesisID(it.HypothesisID); err != nil {
		return 0, err
	}
	reopenedHypothesisID, reopenHypothesis, err := t.checkClosedHypothesis(it)
	if err != nil {
		return 0, err
	}
	if err := t.checkActiveLeaseForNewIntent(it); err != nil {
		return 0, err
	}
	gateWarn, err := t.checkGateConstantIntent(it)
	if err != nil {
		return 0, err
	}
	capWarn, err := t.checkIntentCapabilities(it)
	if err != nil {
		return 0, err
	}
	// Validate anchors first (before creating the node, so a bad anchor leaves no orphan intent).
	for _, pidv := range parents {
		n, err := t.ts.GetNodeWithSources(pidv)
		if err != nil || n == nil {
			return 0, fmt.Errorf("parent_id %d does not exist in this task or directly related tasks: parent_ids must be ids of existing [fact/finding] nodes; leave parent_ids empty for a top-level brand-new direction", pidv)
		}
		if n.Kind != db.KindFact && n.Kind != db.KindFinding {
			return 0, fmt.Errorf("parent_id %d is a %q node and cannot anchor an intent: intents can only anchor on confirmed [fact/finding] nodes, not on intents/goals/hints; leave parent_ids empty for a top-level brand-new direction", pidv, n.Kind)
		}
		if err := checkIntentParent(n); err != nil {
			return 0, err
		}
	}
	priority := it.Priority
	if priority == 0 {
		priority = 5
	}
	// Asset interception: if the assets bound to an intent hit the system's asset
	// interception rules, the intent is forbidden from being dispatched.
	if t.as != nil && len(anchors) > 0 {
		hits, err := t.as.CheckAssetsIntercept(t.taskID, anchors)
		if err != nil {
			return 0, fmt.Errorf("asset interception check failed: %w", err)
		}
		if len(hits) > 0 {
			var b strings.Builder
			fmt.Fprintf(&b, "the assets bound to intent \"%s\" failed the test-scope check; stop testing the related assets:", it.Summary)
			for _, h := range hits {
				fmt.Fprintf(&b, "\n - %s", h.Describe())
			}
			return 0, fmt.Errorf("%s", b.String())
		}
	}
	// Duplicate dispatch: refuse a direction an in-flight intent already
	// covers (#1193). Prompt-only dedup let the planner run two workers
	// on the same PoC; the server now enforces it.
	if err := t.checkDuplicateIntent(it); err != nil {
		return 0, err
	}
	payload := map[string]any{"summary": it.Summary}
	if it.NotBefore != "" {
		payload["not_before"] = it.NotBefore
	}
	if len(anchors) > 0 {
		payload["asset_ids"] = anchors
	}
	if id := pid(it.HypothesisID); id > 0 {
		payload["hypothesis_id"] = id
	} else if reopenedHypothesisID > 0 {
		payload["hypothesis_id"] = reopenedHypothesisID
	}
	if len(it.Gains) > 0 {
		payload["gains"] = it.Gains
	}
	if len(it.Consumes) > 0 {
		payload["consumes"] = it.Consumes
	}
	if it.WaitForLease {
		payload["wait_for_lease"] = true
	}
	if capWarn != "" {
		payload["capability_shadow_warning"] = capWarn
	}
	if gateWarn != "" {
		payload["gate_constant_shadow_warning"] = gateWarn
	}
	priority = t.followUpPriority(parents, priority) // AutoAR
	origin := "planner"
	if t.worker == "human" { // the chat of a person: not ranked with the planner's work
		origin = t.worker
	}
	id, err := t.ts.AddIntent(payload, priority, anchors, origin)
	if err != nil {
		return 0, err
	}
	if reopenHypothesis != nil {
		reopenHypothesis()
	}
	// upstream lineage: link each (validated) fact/finding parent → this intent, so
	// "multiple facts combine into one new intent" is expressible.
	for _, parent := range parents {
		_ = t.ts.Link(parent, db.RelDerivedFrom, id)
	}
	// a top-level intent (no explicit parent) connects to the origin fact, so every
	// intent still traces back to a fact node — at task start the only fact is the
	// origin, and the first intents derive from it.
	if len(parents) == 0 {
		if origin, _ := t.ts.OriginFactID(); origin > 0 {
			_ = t.ts.Link(origin, db.RelDerivedFrom, id)
		}
	}
	return id, nil
}

const addIntentToolDescription = "Generate [exploration directions] into the frontier and link them into the exploration graph. An intent is an open exploration direction, not a fixed type — describe freely in one summary sentence what to explore/verify/exploit.\n" +
	"★Batch preferred: put multiple new directions filtered in one round into the intents array in a single submission (saves round trips vs. one call per item). Returns an ids array, same length and order as intents (failed items get id=0, details in errors). For a single intent, omit intents and pass the top-level summary.\n" +
	"Future-scheduled work: when an action must wait for a future time or service window, set not_before instead of creating a worker intent that sleeps or polls until the time arrives. Before adding one, reuse an existing matching future intent instead of duplicating it. Worker runs have a fixed wall-clock budget; sleeping consumes it and ends as exhausted. Call report_planning_wait citing the scheduled intent only when no ready or running work remains.\n" +
	"Stateful targets: check mutation_leases / lease_status before dispatching a competing mutating intent on an already-leased host (prefer read-only work, wait, or kill_work if stale)."

const addIntentNotBeforeDescription = "Optional RFC3339 timestamp with timezone; the intent is not dispatched before it is due. Use this for future time/window waits (checkpoints, service-hours gates, rate windows) instead of sleeping or polling inside a worker intent. Reuse an existing matching future intent; call report_planning_wait citing it (and other real prerequisites) only when no ready or running work remains."

func (t *ToolSet) addIntent() actool.CoreTool {
	return t.writeExpToolRaw("add_intent", addIntentToolDescription,
		obj(map[string]any{
			"intents":        map[string]any{"type": "array", "description": "[Prefer this] array of exploration directions to add, processed in order. Each element has the same fields as the top-level ones below (summary/asset_ids/parent_ids/priority). The returned ids match this array in length and order.", "items": map[string]any{"type": "object"}},
			"summary":        str("[single] one sentence describing this exploration direction: what to do + why. Just write the direction clearly; asset ids are not required."),
			"asset_ids":      map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "the [target asset ids] this direction tests/attacks (**pass whenever possible**, 0/1/many; these are asset ids from list_assets, not exploration node ids): which assets (sites/endpoints/parameters/hosts etc.) this direction targets. Whenever the direction revolves around concrete assets, be sure to pass them — it is the structured marker of 'which targets this exploration hits', used for coverage dedup and linking the intent into the asset lineage. Leave empty only for pure global recon with truly no concrete target assets."},
			"not_before":     str(addIntentNotBeforeDescription),
			"parent_ids":     map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "upstream anchor ids (optional, 0/1/many): which [confirmed fact/finding] nodes this direction is synthesized from. **Only existing fact/finding node ids may be passed — not intents/goals/hints** — an intent must anchor on confirmed knowledge, finding-driven rather than planned out of thin air. Pass several when multiple facts jointly produce one new intent; leave empty for a top-level brand-new recon direction (it is automatically attached to the task's origin fact)."},
			"priority":       intp("priority 0-10, default 5"),
			"hypothesis_id":  idp("optional: hypothesis node id this intent tests"),
			"new_evidence":   str("required when reopening a closed hypothesis"),
			"reopen_reason":  str("required when reopening a closed hypothesis"),
			"gains":          map[string]any{"type": "array", "description": "capabilities this intent aims to acquire (capability ids or {verb,object} objects)", "items": map[string]any{}},
			"consumes":       map[string]any{"type": "array", "description": "capabilities this intent depends on (capability ids or {verb,object} objects)", "items": map[string]any{}},
			"wait_for_lease": map[string]any{"type": "boolean", "description": "set true when queuing a mutating intent intentionally onto a host with an active mutation lease so the worker calls wait_for_lease first"},
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if trimmed := bytes.TrimSpace(in); len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
				return actool.Errorf("invalid add_intent input: expected a JSON object"), nil
			}
			var a struct {
				Intents    []intentItem `json:"intents"`
				intentItem              // single mode: top-level summary/asset_ids/parent_ids/priority
			}
			if err := json.Unmarshal(in, &a); err != nil {
				msg := "invalid add_intent input: " + err.Error()
				if strings.Contains(err.Error(), "asset_ids") {
					if hint := t.validTaskAssetsHint(); hint != "" {
						msg += "; " + hint
					}
				}
				return actool.Errorf(msg), nil
			}
			batch := len(a.Intents) > 0
			items := a.Intents
			if !batch {
				items = []intentItem{a.intentItem}
			}

			ids := make([]int64, len(items))
			errs := map[string]string{}
			createdAny := false
			assetAnchorErr := false
			for i, it := range items {
				id, err := t.addOneIntent(it)
				if err != nil {
					errs[strconv.Itoa(i)] = err.Error()
					if isIntentAssetAnchorError(err) {
						assetAnchorErr = true
					}
					continue
				}
				ids[i] = id
				createdAny = true
			}

			// A human drops an intent directly via the main agent → if the task is done
			// (the goalless branch with no open goals), pull it back to running so a
			// worker can claim this intent. resumeTask is wired only by the main agent's
			// Chat (SetResumeTask); the planner's ToolSet has nil, so this section is a
			// no-op when the planner itself calls add_intent and doesn't disturb its
			// normal intent production. The intent node is already created above (open),
			// so it won't be misjudged as drained on revival.
			if createdAny && t.resumeTask != nil {
				t.resumeTask()
			}
			if createdAny {
				t.ts.WakeWorkers()
			}

			var assetHint string
			if assetAnchorErr {
				assetHint = t.validTaskAssetsHint()
			}

			if !batch { // single: keep the original return
				if e, bad := errs["0"]; bad {
					if assetHint != "" {
						return actool.Errorf(e + "; " + assetHint), nil
					}
					return actool.Errorf(e), nil
				}
				return actool.Text(fmt.Sprintf("intent created: %d", ids[0])), nil
			}
			out := map[string]any{"ids": ids}
			if len(errs) > 0 {
				out["errors"] = errs
			}
			if assetHint != "" {
				// JSON keys marshal alphabetically, so "available_task_assets" sorts
				// ahead of "errors" and "ids" and survives truncated failure previews.
				out["available_task_assets"] = assetHint
			}
			return jsonResult(out)
		})
}

func (t *ToolSet) listGoals() actool.CoreTool {
	return t.readExpTool("list_goals", "List task goal nodes. With no arguments, returns up to 100 goals with open goals first. For all older/open goals use state=open, page and limit; that paginated form returns goals,total,has_more,next_page.",
		listGoalsSchema(),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				State       string
				Page, Limit int
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid goal query"), nil
			}
			if a.State == "" && a.Page == 0 && a.Limit == 0 {
				g, err := t.ts.PlanningGoals(100)
				if err != nil {
					return actool.Result{}, err
				}
				return jsonResult(g)
			}
			if a.State != "" && a.State != "open" && a.State != "met" {
				return actool.Errorf("state must be open or met"), nil
			}
			if a.Page < 1 {
				a.Page = 1
			}
			if a.Limit <= 0 {
				a.Limit = 100
			}
			if a.Limit > 200 {
				a.Limit = 200
			}
			filter := db.NodeFilter{Kinds: []string{db.KindGoal}}
			if a.State != "" {
				filter.States = []string{a.State}
			}
			goals, total, err := t.ts.NodesPage(filter, a.Page, a.Limit)
			if err != nil {
				return actool.Result{}, err
			}
			more := a.Page*a.Limit < total
			out := map[string]any{"goals": goals, "total": total, "has_more": more}
			if more {
				out["next_page"] = a.Page + 1
			}
			return jsonResult(out)
		})
}

// SetTrafficProofChecker wires a live capture-store verifier used by prove_goal
// when checking a finding's bound traffic_ref, and by record_coverage for the
// traffic ids its evidence cites. Returning an error fails closed.
func (t *ToolSet) SetTrafficProofChecker(fn func(ctx context.Context, trafficID string) (bool, error)) {
	t.trafficProofChecker = fn
}

// SetTaskTrafficChecker wires a task-scoped live capture verifier used by
// record_coverage so cited traffic ids must belong to the current task.
func (t *ToolSet) SetTaskTrafficChecker(fn func(ctx context.Context, taskID int64, trafficID string) (bool, error)) {
	t.taskTrafficChecker = fn
}

// normalizeOperatorMatchText collapses runs of whitespace and lowercases text
// so prove_goal can verify that an operator_input fact's summary is contained
// in its verified human-message evidence without extrapolating new claims.
func normalizeOperatorMatchText(s string) string {
	return strings.Join(strings.Fields(strings.ToLower(s)), " ")
}

func (t *ToolSet) proveGoal() actool.CoreTool {
	return t.writeExpTool("prove_goal", "Call when you judge that a finding/fact proves a goal met: links the evidence node to the goal node and marks the goal met. Evidence must belong to this task (facts or findings from linked tasks cannot close this task's goals). A finding closes a goal ONLY when it has at least one server-verified bound traffic_ref whose host matches the finding's asset (recomputed from current bindings, so traffic bound asynchronously by the reporter agent or attached on a later report_finding call counts); an unbound finding stays recorded and visible but cannot close a goal. Non-HTTP goals (TCP, DNS, cloud without packets) can close with an observed task-scoped tool_output fact tied to a recorded tool_result activity in this task, or an observed operator_input fact that quotes a human message in this task. Facts with missing, unverified, or legacy provenance fail closed. A finding whose triage status is false_positive, duplicate, or ignored is refused. Any other evidence is refused and the goal stays open. A goal the operator has waived (abandoned) is already settled and cannot be proven met.",
		obj(map[string]any{
			"goal_id":     idp("goal node id"),
			"evidence_id": idp("id of the finding/fact node that proves it"),
			"reason":      str("why this evidence satisfies the goal"),
		}, "goal_id", "evidence_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				GoalID     json.RawMessage `json:"goal_id"`
				EvidenceID json.RawMessage `json:"evidence_id"`
				Reason     string          `json:"reason"`
			}
			_ = json.Unmarshal(in, &a)
			goal, ev := pid(a.GoalID), pid(a.EvidenceID)
			if goal == 0 || ev == 0 {
				return actool.Errorf("goal_id and evidence_id are required"), nil
			}
			goalNode, err := t.ts.GetNode(goal)
			if err != nil || goalNode == nil || goalNode.Kind != db.KindGoal {
				return actool.Errorf("goal_id must be a goal node of this task (related-task goals are read-only)"), nil
			}
			// An operator waiver is a human sign-off that settles the goal without
			// verified evidence. The agent must not reopen it or relabel it met.
			if goalNode.State == "abandoned" {
				return actool.Errorf(fmt.Sprintf("prove_goal refused: goal %d was settled by an operator waiver; it cannot be marked met", goal)), nil
			}
			// Task-local only: evidence from a linked/source task must never close this task's goal.
			evidenceNode, err := t.ts.GetNode(ev)
			if err != nil || evidenceNode == nil || (evidenceNode.Kind != db.KindFact && evidenceNode.Kind != db.KindFinding) {
				return actool.Errorf("evidence_id must be a fact/finding node of this task (evidence from linked tasks cannot close this task's goals)"), nil
			}
			// A fact proves a goal only when it was directly observed AND carries
			// server-verified task-scoped provenance (#124, F5, #602): missing,
			// unverified, or retired provenance fails closed and keeps the goal open.
			cp, isCap := isCapabilityNode(evidenceNode)
			var fence *db.FindingProofFence
			if isCap {
				if !cp.Verified || cp.Status != "held" {
					return actool.Errorf(fmt.Sprintf("prove_goal refused: capability #%d is unverified (requires a proving finding, fact, or traffic reference)", ev)), nil
				}
				// Capabilities remain verified for chain planning, but closing a
				// goal requires at least one underlying task-local proving fact or
				// finding to pass prove_goal's own verification gates.
				proven := false
				var lastReason string
				for _, pidv := range cp.ProvingIDs {
					pn, perr := t.ts.GetNode(pidv)
					if perr != nil || pn == nil || (pn.Kind != db.KindFact && pn.Kind != db.KindFinding) {
						lastReason = fmt.Sprintf("proving node %d is not a fact or finding of this task", pidv)
						continue
					}
					if _, nestedCap := isCapabilityNode(pn); nestedCap {
						lastReason = fmt.Sprintf("proving node %d is another capability, not a direct fact or finding", pidv)
						continue
					}
					reason, proofFence := t.validateGoalProof(ctx, goalNode, pn)
					if reason != "" {
						lastReason = reason
						continue
					}
					fence = proofFence
					proven = true
					break
				}
				if !proven {
					if lastReason == "" {
						lastReason = "capability has no proving finding or fact of this task"
					}
					return actool.Errorf(fmt.Sprintf("prove_goal refused: capability #%d cannot close goal %d (%s). Goal %d stays open: prove it with a verified finding backed by bound traffic, or a task-scoped observed tool_output/operator_input fact.", ev, goal, lastReason, goal)), nil
				}
			} else if reason, proofFence := t.validateGoalProof(ctx, goalNode, evidenceNode); reason != "" {
				return actool.Errorf(reason), nil
			} else {
				fence = proofFence
			}
			// The goal write is conditional on the evidence version that
			// passed verification: if the evidence changed in between (for
			// example the qualifying binding was corrected to baseline),
			// refuse and leave the goal open for re-verification.
			marked, err := t.ts.LinkAndMarkGoalMet(ctx, ev, goal, fence)
			if err != nil {
				return actool.Errorf(fmt.Sprintf("prove_goal refused (fail-closed): goal %d could not be marked met (%v). Goal %d stays open.", goal, err, goal)), nil
			}
			if !marked {
				return actool.Errorf(fmt.Sprintf("prove_goal refused: the evidence for goal %d changed during verification, so the verified proof no longer holds. Goal %d stays open: re-check the finding's bound traffic and call prove_goal again.", goal, goal)), nil
			}
			// Each time a goal is marked met, check whether [all goals] of this task are
			// met; if so, automatically judge the task complete (set GoalMet) — no need to
			// rely on the model explicitly calling goal_met.
			if goals, err := t.ts.ListByKind(db.KindGoal, 1000); err == nil && len(goals) > 0 {
				allMet := true
				for _, g := range goals {
					// abandoned is settled too (operator waiver): it must not keep the
					// task from completing now that every remaining goal is met.
					if g.State != "met" && g.State != "abandoned" {
						allMet = false
						break
					}
				}
				if allMet {
					blocker, ferr := t.coverageFrontierBlocker()
					if ferr != nil {
						return actool.Errorf(fmt.Sprintf("goal %d marked met, but coverage frontier check failed (%v); task stays open", goal, ferr)), nil
					}
					if blocker != "" {
						return actool.Text(fmt.Sprintf("goal %d marked met; task stays open because %s", goal, blocker)), nil
					}
					t.GoalMet = true
					t.Reason = fmt.Sprintf("all %d goals are met (last triggered by goal %d)", len(goals), goal)
					return actool.Text(fmt.Sprintf("goal %d marked met; all goals of this task are met — the task is automatically judged complete", goal)), nil
				}
			}
			return actool.Text(fmt.Sprintf("goal %d marked met", goal)), nil
		})
}

// validateGoalEvidenceNode enforces prove_goal's fail-closed provenance and
// traffic-binding checks on a direct fact or finding node. Returning "" means
// the node independently proves the goal; otherwise the refusal message is
// returned. For a finding it also returns the evidence-version fence the
// goal write must be conditional on, so an evidence edit landing after
// verification (for example correcting the qualifying binding to baseline)
// cannot leave the goal marked met on superseded evidence.
func (t *ToolSet) validateGoalEvidenceNode(ctx context.Context, goal int64, evidenceNode *db.Node) (string, *db.FindingProofFence) {
	ev := evidenceNode.ID
	var fence *db.FindingProofFence
	if evidenceNode.Kind == db.KindFact {
		var fp map[string]any
		_ = json.Unmarshal(evidenceNode.Payload, &fp)
		provRaw, _ := fp["provenance"].(string)
		prov := strings.ToLower(strings.TrimSpace(provRaw))
		switch prov {
		case factProvenanceOperator, factProvenanceRecorded:
			// Allowed provenances; validated against source and task activity below.
		case factProvenanceUnverified:
			note, _ := fp["provenance_note"].(string)
			if note == "" {
				note = "its evidence is not tied to a recorded activity"
			}
			return fmt.Sprintf("prove_goal refused: fact %d is unverified (%s). Goal %d stays open: use a verified finding, a task-scoped observed tool_output fact tied to recorded tool_result activity, or a fact backed by a recorded operator message.", ev, note, goal), nil
		default:
			return fmt.Sprintf("prove_goal refused (fail-closed): fact %d has missing or unverified provenance %q. Goal %d stays open: prove it with a verified finding, a task-scoped observed tool_output fact tied to recorded tool_result activity, or an operator_input fact.", ev, provRaw, goal), nil
		}
		confidence, _ := fp["confidence"].(string)
		if strings.ToLower(strings.TrimSpace(confidence)) != "observed" {
			if confidence == "" {
				confidence = "none"
			}
			return fmt.Sprintf("prove_goal refused: fact %d has confidence %q, and a fact proves a goal only when its confidence is \"observed\". Goal %d stays open: prove it with a finding backed by verified bound traffic, a task-scoped observed tool_output fact, or an operator_input fact.", ev, confidence, goal), nil
		}
		sourceRaw, _ := fp["source"].(string)
		source := strings.ToLower(strings.TrimSpace(sourceRaw))
		// A fact whose declared source is the target's own response is not
		// authoritative (#124, F4): the target could have planted it.
		if source == factSourceTargetResponse {
			return fmt.Sprintf("prove_goal refused: fact %d has source \"target_response\" (its content comes from the target, which could have planted it), and such a fact never proves a goal. Goal %d stays open: prove it with a finding backed by verified bound traffic or with a verified task-scoped tool_output/operator_input fact.", ev, goal), nil
		}
		// Verify source matches provenance and references an actual activity of THIS task.
		var wantOperator bool
		switch {
		case source == factSourceOperatorInput && prov == factProvenanceOperator:
			wantOperator = true
		case source == factSourceToolOutput && prov == factProvenanceRecorded:
			wantOperator = false
		default:
			return fmt.Sprintf("prove_goal refused (fail-closed): fact %d source %q with provenance %q cannot prove a goal. Goal %d stays open: use a verified finding, a task-scoped recorded tool_output fact, or an operator_input fact.", ev, sourceRaw, provRaw, goal), nil
		}
		var actID int64
		if rawID, ok := fp["provenance_activity_id"].(float64); ok && rawID > 0 {
			actID = int64(rawID)
		}
		okAct, err := t.ts.ActivityMatchesProvenanceContext(ctx, actID, wantOperator)
		if err != nil {
			return fmt.Sprintf("prove_goal refused (fail-closed): fact %d activity verification unavailable (%v). Goal %d stays open.", ev, err, goal), nil
		}
		if !okAct {
			return fmt.Sprintf("prove_goal refused (fail-closed): fact %d is not backed by a matching recorded activity in this task. Goal %d stays open.", ev, goal), nil
		}
		// Every evidence line of a tool_output fact must be in the tool
		// result it is tied to, checked again here so a fact stored
		// before that rule, or by any other path, cannot carry free text.
		if !wantOperator {
			evidenceRaw, _ := fp["evidence"].(string)
			quoted, fits := factQuotedLines(evidenceRaw)
			holds, err := t.ts.ToolResultContainsQuotedLinesContext(ctx, actID, quoted)
			if err != nil {
				return fmt.Sprintf("prove_goal refused (fail-closed): fact %d evidence verification unavailable (%v). Goal %d stays open.", ev, err, goal), nil
			}
			if !fits || len(quoted) == 0 || !holds {
				return fmt.Sprintf("prove_goal refused (fail-closed): a line of fact %d's evidence is not in the tool result it is tied to. Goal %d stays open: record a fact whose every evidence line quotes that tool output verbatim.", ev, goal), nil
			}
		}
		// For operator_input facts, prevent a benign real operator quote in
		// evidence from smuggling an unrelated summary claim (e.g. "admin access
		// granted"): the normalized summary must appear inside the verified
		// operator evidence quote. tool_output paths stay unchanged.
		if source == factSourceOperatorInput {
			summaryRaw, _ := fp["summary"].(string)
			evidenceRaw, _ := fp["evidence"].(string)
			normSummary := normalizeOperatorMatchText(summaryRaw)
			normEvidence := normalizeOperatorMatchText(evidenceRaw)
			if normSummary == "" || normEvidence == "" || !strings.Contains(normEvidence, normSummary) {
				return fmt.Sprintf("prove_goal refused (fail-closed): operator_input fact %d summary %q is not contained in its verified operator evidence quote. Goal %d stays open: quote the operator's actual statement in summary without extrapolating.", ev, summaryRaw, goal), nil
			}
		}
	}
	if evidenceNode.Kind == db.KindFinding {
		triage := findingPayloadStatus(evidenceNode)
		if findingTriageBlocksGoal(triage) {
			return fmt.Sprintf("prove_goal refused: finding %d has status %q, and a false_positive, duplicate, or ignored finding never proves a goal. Goal %d stays open: prove it with a confirmed finding or with an observed fact.", ev, triage, goal), nil
		}
		// A finding closes a goal only when server-side verification confirms at least
		// one bound traffic_ref matching the finding's asset host (#124, P4.3).
		// Lookup errors fail closed; unbound findings remain saved and visible.
		check, err := t.ts.VerifyFindingProofForNode(ctx, evidenceNode.ID, t.trafficProofChecker)
		if err != nil {
			return fmt.Sprintf("prove_goal refused (fail-closed): finding %d proof verification unavailable (%v). Goal %d stays open.", ev, err, goal), nil
		}
		if !check.Proven && t.ctfMode {
			return fmt.Sprintf("prove_goal refused: finding %d cannot close goal %d (%s). No reporter agent runs on this task: attach verified traffic_refs via report_finding on the same finding, or prove the goal with an observed tool_output fact tied to a recorded tool_result. Goal %d stays open.", ev, goal, check.Reason, goal), nil
		}
		if !check.Proven {
			return fmt.Sprintf("prove_goal refused: finding %d cannot close goal %d (%s). The finding remains recorded and visible; wait for the reporter agent to bind verified traffic (check get_finding_traffic) or attach verified traffic_refs via report_finding on the same finding (do not search for bind_finding_traffic, which is reporter-only, and do not register a duplicate finding). For non-HTTP goals, prove with an observed tool_output fact tied to a recorded tool_result or an operator_input fact backed by a recorded operator message. Goal %d stays open.", ev, goal, check.Reason, goal), nil
		}
		if refusal := t.decoyGoalRefusal(ctx, goal, ev, check.ProofTrafficIDs); refusal != "" {
			return refusal, nil
		}
		fence = &db.FindingProofFence{FindingID: check.FindingID, EvidenceVersion: check.EvidenceVersion}
	}
	return "", fence
}

func (t *ToolSet) goalMet() actool.CoreTool {
	return t.writeExpTool("goal_met", "[End the entire task immediately] - succeeds only when the task has no open goal nodes (a task with no formal goal nodes, or after every goal is already marked met). If any goal is still open, this tool refuses and keeps the task open: prove each open goal with prove_goal(goal_id, evidence_id, reason), which completes the task automatically once the last goal is met. Do not call goal_met just to end a planning round when waiting on workers or dispatching 0 intents.",
		obj(map[string]any{"reason": str("grounds for completion (must be evidence that the goals are truly met, not a round-ending reason like 'no new directions this round')")}, "reason"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct{ Reason string }
			_ = json.Unmarshal(in, &a)
			// goal_met ends the task only when no goal node is open (#124, F5). A task
			// without goal nodes keeps the old behavior.
			if isRouteExhaustionClaim(a.Reason) {
				if gerr := missingDiscoveryCoverageErrorForClaim(t.ts, a.Reason); gerr != nil {
					return actool.Errorf(gerr.Error()), nil
				}
			}
			goals, err := t.ts.ListByKind(db.KindGoal, 1000)
			if err != nil {
				return actool.Errorf("goal_met refused: the goals of this task could not be read (" + err.Error() + "); the task stays open"), nil
			}
			open := 0
			for _, g := range goals {
				// abandoned is settled (operator waiver), so it is not open.
				if g.State != "met" && g.State != "abandoned" {
					open++
				}
			}
			if open > 0 {
				return actool.Errorf(fmt.Sprintf("goal_met refused: %d of %d goals of this task are still open; the task stays open. Prove each one with prove_goal(goal_id, evidence_id, reason): the task completes automatically when its last goal is marked met.", open, len(goals))), nil
			}
			blocker, ferr := t.coverageFrontierBlocker()
			if ferr != nil {
				return actool.Errorf("goal_met refused (fail-closed): coverage frontier check failed (" + ferr.Error() + "); the task stays open"), nil
			}
			if blocker != "" {
				return actool.Errorf("goal_met refused: " + blocker), nil
			}
			t.GoalMet = true
			t.Reason = a.Reason
			return actool.Text("acknowledged: goal marked met"), nil
		})
}

// --- worker write tools ---

// decodeCVSSVectorInput decodes the optional cvss_vector argument of
// report_finding. It is decoded separately from the rest of the input
// (writeRawTool disables schema validation, so a model can send a number
// like 9.8 or an object instead of a vector string): absent, null, and
// blank mean no vector and no error; a valid string is returned in
// canonical form; anything else — a malformed string or a non-string
// value — is rejected as cvssErr with no vector, so the caller can drop
// the optional metadata and still record the finding.
func decodeCVSSVectorInput(raw json.RawMessage) (vector, cvssErr string) {
	if len(raw) == 0 {
		return "", ""
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return "", "invalid CVSS vector: cvss_vector must be a string containing a CVSS v3.1 base vector (e.g. \"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H\"), not a number, object, array, or boolean"
	}
	if strings.TrimSpace(s) == "" {
		return "", ""
	}
	canonical, err := cvss.Canonical(s)
	if err != nil {
		return "", err.Error()
	}
	return canonical, ""
}

// cvssErrorWithOutcome ties a rejected-vector diagnostic to what actually
// happened to the report: a newly recorded finding was saved without the
// vector, while a duplicate suppression registered nothing new and did not
// change the existing finding's CVSS vector (its CVSS state is neither
// established nor changed by the rejected submission). The claim is scoped
// to CVSS metadata only: a duplicate report can still bind new traffic
// evidence to the existing finding (bindDuplicateTraffic).
func cvssErrorWithOutcome(cvssErr string, duplicate bool) string {
	if cvssErr == "" {
		return ""
	}
	if duplicate {
		return cvssErr + "; the submitted CVSS vector was dropped, no new finding was registered, and the existing finding's CVSS vector was not updated"
	}
	return cvssErr + "; the finding was recorded without a CVSS vector"
}

func (t *ToolSet) addFinding() actool.CoreTool {
	return writeRawTool("report_finding", "Record a confirmed finding, with evidence providing verifiable proof such as command output and logs. In a task context, pass the current intent_id. The returned finding_id is the standalone finding record ID; finding_node_id is the exploration node ID (the first line keeps that node number). A finding without bound traffic stays recorded and visible, but cannot close a goal via prove_goal until verified traffic matching its asset host is bound (for non-HTTP goals, prove with an observed tool_output fact tied to a recorded tool_result or an operator_input fact backed by a recorded operator message).", obj(map[string]any{
		"vulnclass": str("vulnerability class"), "name": str("concise vulnerability name/title"), "severity": str("critical|high|medium|low"), "summary": str("finding summary"),
		"intent_id": idp("the current task's intent id"), "asset_ids": map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "affected asset ids"},
		"evidence":         str("evidence/PoC text"),
		"evidence_hint_id": idp("optional: the hint node ID in this task corresponding to this finding; automatically carries its structured traffic_refs; cannot reference an inherited hint or another finding's hint"),
		"traffic_refs": map[string]any{"type": "array", "description": "optional; for HTTP/HTTPS findings, first search and verify entry by entry that the requests/responses actually support the finding's conclusion, then fill in real IDs in reproduction order. For TCP and other non-HTTP findings, or when nothing was captured or no exact record is found, omit or pass [] — it does not block reporting; explain why in evidence and provide other verifiable evidence. Don't guess IDs, infer association by domain/time, or re-probe just to pad the packet count. Roles: baseline = normal control / proof = vulnerability proof / verification = supplementary verification / supporting = auxiliary evidence.",
			"items": obj(map[string]any{"traffic_id": str("a real traffic ID returned by traffic_search"), "role": map[string]any{"type": "string", "enum": []string{"baseline", "proof", "verification", "supporting"}}, "note": str("how this traffic supports the finding's conclusion")}, "traffic_id")},
		"cvss_vector":          str("optional: CVSS v3.1 base vector, e.g. CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H. The score and rating are computed from the vector; never supply a score. An invalid vector is dropped with an error note and the finding is still recorded; severity stays as given either way."),
		"counterevidence":      str("optional: what you tested that did not work (variants, paths, or bypasses that were blocked or came back negative). Fill it when your confidence is not high; omitting it never blocks reporting."),
		"confidence_rationale": str("optional: why the conclusion holds (which observation rules out the benign explanation). Fill it when your confidence is not high; omitting it never blocks reporting."),
		"grants":               capabilityGrantsSchema(),
		"force_register":       map[string]any{"type": "boolean", "description": "optional: register even though the advisory duplicate check would suppress this finding. Use it only after a suppression when the new evidence is in fact a distinct defect (different endpoint, parameter or root cause); the suppression answer says so and names the finding it matched."},
	}, "vulnclass", "name", "severity", "summary"), func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
		var a struct {
			VulnClass, Name, Title, Severity, Summary, Evidence string
			CVSSVector                                          json.RawMessage   `json:"cvss_vector"`
			Counterevidence                                     string            `json:"counterevidence"`
			ConfidenceRationale                                 string            `json:"confidence_rationale"`
			ForceRegister                                       bool              `json:"force_register"`
			Grants                                              []capabilityGrant `json:"grants"`
			IntentID                                            json.RawMessage   `json:"intent_id"`
			AssetIDs                                            []json.RawMessage `json:"asset_ids"`
			TrafficRefs                                         []db.TrafficRef   `json:"traffic_refs"`
			EvidenceHintID                                      json.RawMessage   `json:"evidence_hint_id"`
		}
		if err := json.Unmarshal(in, &a); err != nil {
			return actool.Errorf(err.Error()), nil
		}
		if strings.TrimSpace(a.Name) == "" {
			a.Name = a.Title
		}
		a.Name = db.ResolveFindingName(a.Name, a.Summary, a.VulnClass)
		if t.ts == nil {
			return actool.Errorf("report_finding requires a task context; from a platform conversation, hand the finding to the corresponding task via add_task_hint with the existing traffic_refs in the hint, and let the task agent register it. Already-registered findings can be bound later via bind_finding_traffic."), nil
		}
		if answer, empty := emptyFinding(a.Name, a.Severity); empty {
			return answer, nil
		}
		if answer, low := t.lowNotReported(a.Severity, a.CVSSVector); low { // AutoAR: autoar_bug_hunt.go
			return answer, nil
		}
		// Auto-binding off: ignore the evidence params instead of rejecting the call.
		// stripTrafficParameters already removes them from the advertised schema, but
		// models routinely emit fields anyway — failing here would discard a confirmed
		// finding over a stray parameter. The success path below reports evidence_status
		// "not_bound" with the "off; link manually on the page" note, which is what the
		// caller needs.
		if !findingTrafficBindingEnabled() {
			a.TrafficRefs, a.EvidenceHintID = nil, nil
		}
		// A model routinely emits "evidence_hint_id": 0 (or null/"") meaning "absent",
		// or passes a stale/non-hint node ID. Because evidence_hint_id is optional and
		// findings without bound traffic are valid (the report agent binds traffic later),
		// a stale or non-local hint ID must degrade cleanly to whatever valid explicit
		// traffic_refs were passed (including none) instead of discarding the finding (#550).
		hintID := pid(a.EvidenceHintID)
		var ignoredHintNote string
		refs, err := t.findingRefsFromHint(hintID, a.TrafficRefs)
		if err != nil {
			if errors.Is(err, errEvidenceHintNotFound) {
				degraded, derr := db.NormalizeTrafficRefs(a.TrafficRefs)
				if derr != nil {
					return actool.Errorf(derr.Error()), nil
				}
				refs = degraded
				ignoredHintNote = fmt.Sprintf("Ignored stale or non-local evidence_hint_id=%d; finding recorded without hint references.", hintID)
			} else if degraded, derr := db.NormalizeTrafficRefs(a.TrafficRefs); derr == nil && len(degraded) > 0 {
				refs = degraded
			} else {
				return actool.Errorf(err.Error()), nil
			}
		}
		// A report that began is finished, also when a sibling branch wins meanwhile.
		ctx, done := finishReport(ctx)
		defer done()
		// The cited exchanges are read before anything is recorded or granted
		// (agent/impact_oracle.go).
		impact := t.checkFindingImpact(ctx, db.RecordFindingInput{VulnClass: a.VulnClass, Name: a.Name}, refs)
		repair := t.pocRepair(ctx, db.RecordFindingInput{VulnClass: a.VulnClass, Name: a.Name}, refs, impact)
		if impact.refuse != "" {
			return actool.Errorf(impactPrefix + impact.refuse + " The finding was NOT registered." + impactAdvice + repair.refusal()), nil
		}
		if impact.doubt != "" {
			a.Counterevidence = strings.TrimSpace(a.Counterevidence + "\n" + impactPrefix + impact.doubt)
		}
		decoyDoubt := t.checkFindingDecoys(ctx, a.Name, refs)
		if decoyDoubt != "" {
			a.Counterevidence = strings.TrimSpace(a.Counterevidence + "\n" + decoyPrefix + decoyDoubt)
		}
		if pid(a.IntentID) <= 0 { // as for facts: a tournament is decided by what a branch yielded
			a.IntentID = strconv.AppendInt(nil, t.runningIntent(), 10)
		}
		// Call it before anything wakes the planner, whose next round is computed
		// from the grants. A duplicate proves the same powers as the finding it
		// repeats, which must be in this task's graph to prove anything here.
		grantOn := func(node int64) []map[string]any {
			if len(a.Grants) == 0 {
				return nil
			}
			if n, err := t.ts.GetNode(node); err != nil || n == nil || n.Kind != db.KindFinding {
				return nil
			}
			return t.grantCapabilities(a.Grants, node, pid(a.IntentID), true, a.Summary, pidList(a.AssetIDs))
		}
		// A bad CVSS vector must never lose a confirmed finding: validate
		// here, drop an invalid or non-string vector, record the finding
		// without it, and report the rejection in the result. Severity is
		// untouched.
		cvssVector, cvssErr := decodeCVSSVectorInput(a.CVSSVector)
		input := db.RecordFindingInput{TaskID: t.taskID, ExplorationID: t.ts.ID(), IntentID: pid(a.IntentID), VulnClass: a.VulnClass, Name: a.Name, Severity: a.Severity, Summary: a.Summary, Evidence: a.Evidence, Worker: t.worker, AssetIDs: pidList(a.AssetIDs), Counterevidence: a.Counterevidence, ConfidenceRationale: a.ConfidenceRationale, CVSSVector: cvssVector}
		// Advisory dedup (agent/triage.go): a decision model answers "same defect as
		// an already registered finding?" in one small request instead of a
		// main-model turn. A confident duplicate is not registered a second time —
		// the caller is told which finding to extend. Every failure path (no client,
		// no existing findings, transport error, low confidence) falls through to
		// the normal registration below.
		//
		// force_register is the way back out of a wrong suppression: without it the
		// advice "register it again if it is distinct" is unactionable, because the
		// retry hits the same check and is suppressed again.
		if a.ForceRegister {
			slog.Info("[triage] override: force_register set, registering without duplicate check", "candidate", a.Name)
		} else if dup, ok := t.knownFinding(input); ok { // AutoAR: autoar_same_finding.go
			res := map[string]any{
				"duplicate_of_finding_id":      dup.FindingID,
				"duplicate_of_finding_node_id": dup.NodeID,
				"dedup_source":                 "fingerprint",
				"fingerprint":                  dup.Fingerprint,
				"evidence_status":              "duplicate_not_registered",
				"note": fmt.Sprintf("Deterministic fingerprint (%s) matched already registered finding_id %d (exploration node %d), so no new finding was created. "+
					"To extend that finding with new evidence, call update_finding_report with finding_id=%d (it addresses the NODE id, not the findings-table id). "+
					"If the new evidence is in fact a distinct defect (different endpoint, parameter or root cause), call report_finding again with force_register=true.",
					dup.Fingerprint, dup.FindingID, dup.NodeID, dup.NodeID),
			}
			if cvssErr != "" {
				res["cvss_error"] = cvssErrorWithOutcome(cvssErr, true)
			}
			if granted := grantOn(dup.NodeID); len(granted) > 0 {
				res["capability_grants"] = granted
			}
			if impact.doubt != "" {
				res["impact_check"] = impact.doubt
			}
			if repair != nil {
				res["repair"] = repair
			}
			if decoyDoubt != "" {
				res["decoy_check"] = decoyDoubt
			}
			t.joinFinding(ctx, res, dup, input) // AutoAR
			bound := t.improveDuplicate(ctx, res, dup.FindingID, a.Evidence, refs, impact.doubt+decoyDoubt)
			t.bindDuplicateTrafficForFinding(ctx, res, dup.FindingID, input, refs, impact.doubt, decoyDoubt, bound)
			raw, _ := json.Marshal(res)
			return actool.Text(fmt.Sprintf("finding matched existing finding_id %d (node %d, fingerprint %s) — not registered again\n%s", dup.FindingID, dup.NodeID, dup.Fingerprint, raw)), nil
		} else if ans, ok := t.triageDuplicate(ctx, input); ok && triageDuplicateHit(ans) {
			res := map[string]any{
				"duplicate_of_finding_id":      ans.DuplicateOf,
				"duplicate_of_finding_node_id": ans.DuplicateOfNode,
				"triage_confidence":            ans.Confidence,
				"evidence_status":              "duplicate_not_registered",
				"note": fmt.Sprintf("Triage matched this finding to already registered finding_id %d (exploration node %d), so no new finding was created. "+
					"To extend that finding, call update_finding_report with finding_id=%d (it addresses the NODE id, not the findings-table id). "+
					"If the new evidence is in fact a distinct defect (different endpoint, parameter or root cause), call report_finding again with force_register=true.",
					ans.DuplicateOf, ans.DuplicateOfNode, ans.DuplicateOfNode),
			}
			if cvssErr != "" {
				res["cvss_error"] = cvssErrorWithOutcome(cvssErr, true)
			}
			if granted := grantOn(ans.DuplicateOfNode); len(granted) > 0 {
				res["capability_grants"] = granted
			}
			if impact.doubt != "" {
				res["impact_check"] = impact.doubt
			}
			if repair != nil {
				res["repair"] = repair
			}
			if decoyDoubt != "" {
				res["decoy_check"] = decoyDoubt
			}
			bound := t.improveDuplicate(ctx, res, ans.DuplicateOf, a.Evidence, refs, impact.doubt+decoyDoubt)
			t.bindDuplicateTrafficForFinding(ctx, res, ans.DuplicateOf, input, refs, impact.doubt, decoyDoubt, bound)
			raw, _ := json.Marshal(res)
			return actool.Text(fmt.Sprintf("finding matched to existing finding_id %d (node %d, triage confidence %.2f) — not registered again\n%s", ans.DuplicateOf, ans.DuplicateOfNode, ans.Confidence, raw)), nil
		}
		var recorded *db.RecordedFinding
		if t.findingRecorder != nil {
			recorded, err = t.findingRecorder.Record(ctx, input, refs)
		} else if len(refs) > 0 {
			return actool.Errorf("traffic evidence store unavailable; the finding was NOT registered"), nil
		} else {
			recorded, err = t.ts.RecordFinding(ctx, input)
		}
		if err != nil {
			return actool.Errorf(err.Error()), nil
		}
		granted := grantOn(recorded.NodeID)
		if t.notifyFinding != nil {
			iid := input.IntentID
			if iid <= 0 {
				iid = t.ownerNode
			}
			t.notifyFinding(iid, a.Summary, false)
		}
		if t.notify != nil {
			t.notify()
		}
		t.countWrite(&t.writes.Findings)
		// Keep the first line's node-ID contract for existing reporter triggers.
		for i := range recorded.Traffic.Bindings {
			recorded.Traffic.Bindings[i].Snapshot.ReqHead = ""
			recorded.Traffic.Bindings[i].Snapshot.RespHead = ""
		}
		result := struct {
			*db.RecordedFinding
			EvidenceStatus string `json:"evidence_status"`
			EvidenceNote   string `json:"evidence_note,omitempty"`
			ImpactCheck    string `json:"impact_check,omitempty"`
			DecoyCheck     string `json:"decoy_check,omitempty"`

			Repair           *pocRepair       `json:"repair,omitempty"`
			CapabilityGrants []map[string]any `json:"capability_grants,omitempty"`
			CVSSError        string           `json:"cvss_error,omitempty"`
		}{RecordedFinding: recorded, EvidenceStatus: "bound", CapabilityGrants: granted, CVSSError: cvssErrorWithOutcome(cvssErr, false)}
		if len(recorded.Traffic.Bindings) == 0 {
			result.EvidenceStatus = "not_bound"
			result.EvidenceNote = "Finding saved without bound traffic (recorded and visible, but cannot close a goal via prove_goal until verified traffic matching its asset is bound). The reporter agent binds matching HTTP traffic asynchronously (check get_finding_traffic), or traffic can be bound on the findings page; do not call bind_finding_traffic (reporter-only) and do not create the finding again. For non-HTTP goals, prove the goal with an observed tool_output fact tied to a recorded tool_result or an operator_input fact backed by a recorded operator message."
			if t.ctfMode {
				result.EvidenceNote = ctfUnboundFindingNote
			}
			if !findingTrafficBindingEnabled() {
				result.EvidenceNote = "Finding saved without bound traffic. Automatic agent traffic binding is off: this finding remains visible but cannot close a goal unless traffic is bound manually later (or a non-HTTP goal is proven with an observed tool_output fact tied to a recorded tool_result or an operator_input fact backed by a recorded operator message)."
			}
		}
		if ignoredHintNote != "" {
			if result.EvidenceNote != "" {
				result.EvidenceNote = ignoredHintNote + " " + result.EvidenceNote
			} else {
				result.EvidenceNote = ignoredHintNote
			}
		}
		result.ImpactCheck = impact.doubt
		result.DecoyCheck = decoyDoubt
		result.Repair = repair
		raw, _ := json.Marshal(result)
		return actool.Text(fmt.Sprintf("finding recorded: %d\n%s", recorded.NodeID, raw)), nil
	})
}

// bindDuplicateTraffic adds the verified traffic of a report that was refused
// as a duplicate to the finding it duplicates, and says in res what became of
// it. Without it the references went away with the refused report, and the
// existing finding could stay without the bound traffic prove_goal asks for.
// The recorder refuses a finding of another task, and an exchange that is not
// this task's: res then carries the reason and the report stays a duplicate.
func (t *ToolSet) bindDuplicateTraffic(ctx context.Context, res map[string]any, findingID, intentID int64, summary string, refs []db.TrafficRef, impactDoubt, decoyDoubt string) {
	t.bindDuplicateTrafficWithBound(ctx, res, findingID, intentID, summary, refs, impactDoubt, decoyDoubt, nil)
}

func (t *ToolSet) bindDuplicateTrafficWithBound(ctx context.Context, res map[string]any, findingID, intentID int64, summary string, refs []db.TrafficRef, impactDoubt, decoyDoubt string, bound *db.FindingTraffic) {
	t.bindDuplicateTrafficForFinding(ctx, res, findingID, db.RecordFindingInput{IntentID: intentID, Summary: summary}, refs, impactDoubt, decoyDoubt, bound)
}

func (t *ToolSet) bindDuplicateTrafficForFinding(ctx context.Context, res map[string]any, findingID int64, in db.RecordFindingInput, refs []db.TrafficRef, impactDoubt, decoyDoubt string, bound *db.FindingTraffic) {
	if len(refs) == 0 {
		return
	}
	list := bound
	if list == nil {
		binder, ok := t.findingRecorder.(DuplicateTrafficBinder)
		if !ok {
			res["traffic_refs_status"] = "not_bound"
			res["traffic_refs_note"] = "The traffic_refs of this report were not added to the existing finding: no traffic evidence store is available."
			return
		}
		var err error
		list, err = binder.BindForTask(ctx, t.taskID, findingID, refs)
		if err != nil {
			res["traffic_refs_status"] = "not_bound"
			res["traffic_refs_note"] = "The traffic_refs of this report were not added to the existing finding: " + err.Error()
			return
		}
	}
	res["traffic_refs_status"] = "bound_to_existing_finding"
	res["existing_finding_bound_traffic"] = len(list.Bindings)
	existingRoleByTraffic := make(map[string]string, len(list.Bindings))
	for _, b := range list.Bindings {
		if sid := strings.TrimSpace(b.Snapshot.SourceTrafficID); sid != "" {
			existingRoleByTraffic[sid] = b.Role
		}
	}
	var unchanged []map[string]string
	var unchangedNotes []string
	committedRefs := make([]db.TrafficRef, 0, len(refs))
	hasCommittedProof := false
	for _, ref := range refs {
		tid := strings.TrimSpace(ref.TrafficID)
		committedRole, ok := existingRoleByTraffic[tid]
		if !ok {
			continue
		}
		if committedRole != ref.Role {
			unchanged = append(unchanged, map[string]string{
				"traffic_id":     ref.TrafficID,
				"existing_role":  committedRole,
				"requested_role": ref.Role,
			})
			unchangedNotes = append(unchangedNotes, fmt.Sprintf("%s is already bound with role %q (role was not changed to %q)", ref.TrafficID, committedRole, ref.Role))
		}
		committedRef := ref
		committedRef.Role = committedRole
		committedRefs = append(committedRefs, committedRef)
		if (ref.Role == "proof" || ref.Role == "verification") && (committedRole == "proof" || committedRole == "verification") {
			hasCommittedProof = true
		}
	}
	if len(unchanged) > 0 {
		res["unchanged_binding_roles"] = unchanged
		res["traffic_refs_note"] = "Existing binding roles were not changed: " + strings.Join(unchangedNotes, "; ") + ". An operator must edit the existing binding role via PATCH /api/exploration/findings/{id}/traffic/{binding_id}."
		if hasCommittedProof {
			if impactDoubt == "" {
				if v := t.checkFindingImpact(ctx, in, committedRefs); v.doubt != "" {
					impactDoubt = v.doubt
					res["impact_check"] = impactDoubt
				} else if v.refuse != "" {
					impactDoubt = v.refuse
					res["impact_check"] = impactDoubt
				}
			}
			if decoyDoubt == "" {
				if d := t.checkFindingDecoys(ctx, in.Name, committedRefs); d != "" {
					decoyDoubt = d
					res["decoy_check"] = decoyDoubt
				}
			}
		}
	}
	if impactDoubt != "" && t.ts != nil {
		if err := t.ts.AppendFindingCounterevidenceForTask(ctx, t.taskID, findingID, impactPrefix+impactDoubt); err != nil {
			slog.Warn("[impact] failed to persist impact warning on duplicate finding", "finding_id", findingID, "err", err)
		}
	}
	if decoyDoubt != "" && t.ts != nil {
		if err := t.ts.AppendFindingCounterevidenceForTask(ctx, t.taskID, findingID, decoyPrefix+decoyDoubt); err != nil {
			slog.Warn("[decoy] failed to persist decoy warning on duplicate finding", "finding_id", findingID, "err", err)
		}
	}
	if t.notifyFinding != nil {
		intentID := in.IntentID
		if intentID <= 0 {
			intentID = t.ownerNode
		}
		if t.ts != nil && hasCommittedProof {
			var answered []string
			if impactDoubt == "" && decoyDoubt == "" {
				answered = FindingDoubts()
			}
			result, err := t.ts.BranchReported(ctx, intentID, findingID, answered...)
			if err != nil {
				slog.Warn("[tournament] report of a branch not noted", "intent_id", intentID, "finding_id", findingID, "err", err)
			}
			if result {
				t.countWrite(&t.writes.Findings)
			}
		}
		t.notifyFinding(intentID, in.Summary, true)
	}
	if t.notify != nil {
		t.notify()
	}
}

// recordFact writes a general exploration RESULT/conclusion (not a vuln, not a
// new asset) into the EXPLORATION graph, chained to the intent that produced it.
// This is the home for observations and — importantly — negative results
// ("port closed", "param not injectable", "no login found"). Such conclusions
// must NOT be stuffed into the asset graph via upsert_asset.
// factItem is one fact of a record_fact batch/single call.
type factItem struct {
	Outcome          string                `json:"outcome"`
	Checkpoint       string                `json:"checkpoint"`
	RevisitCondition string                `json:"revisit_condition"`
	TestDimension    string                `json:"test_dimension"`
	ObservationScope *FactObservationScope `json:"observation_scope,omitempty"`
	Summary          string                `json:"summary"`
	Detail           string                `json:"detail"`
	Evidence         string                `json:"evidence"`   // one line of key evidence (command + key output lines) supporting the conclusion, for later verification
	Confidence       string                `json:"confidence"` // observed (seen directly) | inferred (inferred from phenomena)
	Source           string                `json:"source"`     // where the content came from, one of factSources; empty = inference
	IntentID         json.RawMessage       `json:"intent_id"`
	AssetIDs         []json.RawMessage     `json:"asset_ids"`
	TestedAssetIDs   []json.RawMessage     `json:"tested_asset_ids"`
	Grants           []capabilityGrant     `json:"grants"`            // see grantFromFact
	ProjectInvariant string                `json:"project_invariant"` // one of projectInvariantKinds
	FunctionalGadget string                `json:"functional_gadget"` // one of gadgetKinds
}

// Fact sources (#124, F4): where a fact's content came from, as declared by the
// agent that recorded it. The writer itself is the node's origin column, set by
// the server, never by this field.
const (
	factSourceTargetResponse  = "target_response"   // content the target itself returned (pages, headers, error bodies)
	factSourceToolOutput      = "tool_output"       // a tool's own result about the target (port states, scanner verdicts)
	factSourceThirdPartyIntel = "third_party_intel" // external sources: OSINT, CVE databases, public reports
	factSourceOperatorInput   = "operator_input"    // given by the human operator
	factSourceInference       = "inference"         // the agent's own reasoning; the default
)

var factSources = []string{factSourceTargetResponse, factSourceToolOutput, factSourceThirdPartyIntel, factSourceOperatorInput, factSourceInference}

// Fact provenance (#124, row 1): the source above is declared by the agent, so
// on its own it cannot distinguish an observation from a claim. The server ties
// each fact to a recorded activity of its intent and stores the result beside
// the payload; only a tie (or an explicit operator statement) is authoritative.
const (
	factProvenanceRecorded   = "recorded_activity" // evidence quoted from this intent's activity
	factProvenanceOperator   = "operator_input"    // told to the agent by the human operator
	factProvenanceUnverified = "unverified"        // evidence is missing or its source is uncertain
)

// FactTrafficLookup is the legacy shared capture lookup accepted by SetFactTraffic.
type FactTrafficLookup interface {
	ResponseContaining(lines []string, fromTS, toTS int64) (id string, ok bool, err error)
}

// factEvidenceMinRunes keeps trivial fragments (a bare tool name, "200 OK")
// from tying a fact to unrelated activity. A real evidence line quotes the
// output; a paraphrase matches nothing, which fails safe (unverified, not
// authoritative).
const factEvidenceMinRunes = 12

// factEvidenceMaxLines bounds the lookup cost of one record_fact item.
const factEvidenceMaxLines = 20

// factEvidenceLines splits a fact's one-line evidence into the substantive lines
// the server can look for verbatim in the intent's recorded activity.
func factEvidenceLines(evidence string) []string {
	out := make([]string, 0, 4)
	seen := map[string]bool{}
	for raw := range strings.SplitSeq(evidence, "\n") {
		line := strings.TrimSpace(raw)
		if len([]rune(line)) < factEvidenceMinRunes || seen[line] {
			continue
		}
		seen[line] = true
		out = append(out, line)
		if len(out) == factEvidenceMaxLines {
			break
		}
	}
	return out
}

// factQuotedLines returns every non-blank line of a fact's evidence, trimmed,
// once each. A tool_output fact is tied to a tool result only when that result
// holds all of them (db.EvidenceLinesIn). ok is false when the evidence has
// more than factEvidenceMaxLines such lines.
func factQuotedLines(evidence string) (lines []string, ok bool) {
	seen := map[string]bool{}
	for raw := range strings.SplitSeq(evidence, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || seen[line] {
			continue
		}
		seen[line] = true
		lines = append(lines, line)
	}
	return lines, len(lines) <= factEvidenceMaxLines
}

// factProvenance can identify an activity in this intent. A shared-recorder
// text match cannot establish which task sent an exchange.
func (t *ToolSet) factProvenance(source, evidence string, intent int64) (status string, activityID int64, note string) {
	if intent <= 0 || t.ts == nil {
		return factProvenanceUnverified, 0, "no intent was recorded, so no activity could corroborate the evidence"
	}
	lines := factEvidenceLines(evidence)
	if len(lines) == 0 {
		return factProvenanceUnverified, 0, "evidence is missing or too short to quote a recorded activity; a fact proves a goal only when its evidence is tied to one"
	}
	if source == factSourceOperatorInput {
		id, err := t.ts.OperatorActivityContainingQuote(intent, strings.TrimSpace(evidence))
		if err != nil || id == 0 {
			return factProvenanceUnverified, 0, "the evidence does not quote a verified operator message in this intent"
		}
		return factProvenanceOperator, id, ""
	}
	if source == factSourceToolOutput {
		quoted, fits := factQuotedLines(evidence)
		if !fits {
			return factProvenanceUnverified, 0, fmt.Sprintf("evidence has more than %d lines; quote only the few output lines that prove the fact, each exactly as the tool printed it", factEvidenceMaxLines)
		}
		id, _, ok, echoed, incomplete, err := t.ts.ToolResultActivityContainingEvidence(intent, lines, quoted)
		if err != nil {
			return factProvenanceUnverified, 0, "the recorded tool activity could not be read, so the evidence is unverified"
		}
		if echoed {
			return factProvenanceUnverified, 0, "the quoted tool output also appears in the input of an earlier tool call of this task (a heredoc, echo, printf, or a file written and read back), and text written into a tool's input is not an observation; quote output the tool produced, not text it was given"
		}
		if incomplete {
			return factProvenanceUnverified, 0, "a line of the evidence is not in the recorded tool_result that holds the rest: every evidence line must quote that one tool output verbatim (a line under 12 characters must be a whole output line); put the command and any commentary in detail, not in evidence"
		}
		if !ok {
			return factProvenanceUnverified, 0, "evidence does not quote any line of this intent's recorded tool_result activity; quote the tool output verbatim instead of paraphrasing it"
		}
		return factProvenanceRecorded, id, ""
	}
	id, _, ok, err := t.ts.ActivityContainingEvidence(intent, lines)
	if err != nil {
		return factProvenanceUnverified, 0, "the recorded activity could not be read, so the evidence is unverified"
	}
	if !ok {
		return factProvenanceUnverified, 0, "evidence does not quote any line of this intent's recorded activity; quote the output verbatim instead of paraphrasing it"
	}
	if source == factSourceTargetResponse {
		return factProvenanceRecorded, id, ""
	}
	return factProvenanceUnverified, id, "the recorded activity does not establish the source of the quoted text"
}

// normalizeFactSource returns the stored source for a record_fact input: empty
// means inference, a value outside factSources is an error.
func normalizeFactSource(s string) (string, error) {
	norm := strings.ToLower(strings.TrimSpace(s))
	if norm == "" {
		return factSourceInference, nil
	}
	for _, v := range factSources {
		if norm == v {
			return v, nil
		}
	}
	return "", fmt.Errorf("source %q is not valid: use one of %s (omit it for inference)", s, strings.Join(factSources, ", "))
}

// recordOneFact writes one fact node and links it to the intent (intent->yields->fact).
// defaultIntent is the default intent for batch mode (used when this item gives no
// intent_id).
func (t *ToolSet) recordOneFact(it factItem, defaultIntent int64) (int64, error) {
	id, _, err := t.recordOneFactWithAudit(it, defaultIntent)
	return id, err
}

func (t *ToolSet) recordOneFactWithAudit(it factItem, defaultIntent int64) (int64, factNegationAudit, error) {
	if strings.TrimSpace(it.Summary) == "" {
		return 0, factNegationAudit{}, fmt.Errorf("summary must not be empty: every fact, including each batch item, requires its own one-sentence summary")
	}
	source, err := normalizeFactSource(it.Source)
	if err != nil {
		return 0, factNegationAudit{}, err
	}
	anchors, err := it.factAssetAnchors()
	if err != nil {
		return 0, factNegationAudit{}, err
	}
	intent := pid(it.IntentID)
	if intent <= 0 {
		intent = defaultIntent
	}
	if intent > 0 {
		node, err := t.ts.GetNode(intent)
		if err != nil || node == nil || node.Kind != db.KindIntent {
			return 0, factNegationAudit{}, fmt.Errorf("intent_id must be an intent of this task (related-task intents are read-only)")
		}
	}
	// Tie the claim to recorded work before storing it (#124 row 1). A fact the
	// server cannot corroborate loses the authority its declared source and
	// confidence imply: it is stored as inference/inferred and marked unverified,
	// so prove_goal refuses it even if the model labelled it observed.
	confidence := strings.TrimSpace(it.Confidence)
	prov, provActivity, provNote := t.factProvenance(source, it.Evidence, intent)
	if prov == factProvenanceUnverified {
		if source == factSourceTargetResponse || source == factSourceToolOutput || source == factSourceOperatorInput {
			source = factSourceInference
		}
		if strings.EqualFold(confidence, "observed") {
			confidence = "inferred"
		}
	}
	// A fact may cite a hook refusal only when the platform issued it to this
	// intent, and may never smuggle task-wide platform limits or internal
	// planner control-tool directives from untrusted output. Otherwise the fact
	// is kept as unverified target content with markers quoted
	// (platform_voice.go), so it proves no goal and justifies no wait.
	pv := t.inspectPlatformVoice(intent, prov == factProvenanceOperator, it.Summary, it.Detail, it.Evidence, it.Checkpoint, it.RevisitCondition, it.TestDimension)
	if pv.forged || pv.smuggled {
		note := forgedHookRefusalNote
		if !pv.forged {
			note = smuggledPlatformControlNote
		}
		source, prov, provActivity, provNote = factSourceTargetResponse, factProvenanceUnverified, 0, note
		if strings.EqualFold(confidence, "observed") {
			confidence = "inferred"
		}
		it.Summary, it.Detail, it.Evidence = quoteHookRefusals(it.Summary), quoteHookRefusals(it.Detail), quoteHookRefusals(it.Evidence)
		it.Checkpoint, it.RevisitCondition = quoteHookRefusals(it.Checkpoint), quoteHookRefusals(it.RevisitCondition)
		it.TestDimension = quoteHookRefusals(it.TestDimension)
	} else if pv.verifiedCite && prov == factProvenanceUnverified {
		// Every platform refusal cited by the fact matched a harness-recorded
		// refusal on this intent (with no smuggling), so mark provenance as
		// recorded without promoting source or confidence for prove_goal.
		prov, provNote = factProvenanceRecorded, ""
	}
	// A tool_output fact the server tied to a recorded tool_result of this intent
	// is an observation the server itself verified: factProvenance returns
	// factProvenanceRecorded for source=tool_output only when every evidence line
	// is in one tool_result and none was echoed from a tool input. When the caller
	// left the confidence empty, set it to observed so the fact can prove a goal:
	// prove_goal already accepts exactly this shape (source tool_output, provenance
	// recorded_activity), so the "observed" label is the only thing the model still
	// has to supply, and the item schema marks confidence optional. The source and
	// provenance checks keep inference, target_response, third_party_intel,
	// operator_input and unverified ties out; a confidence the caller set stays as
	// given.
	if confidence == "" && source == factSourceToolOutput && prov == factProvenanceRecorded {
		confidence = "observed"
	}
	payload := map[string]any{"summary": it.Summary, "source": source, "provenance": prov}
	if it.Outcome != "" && it.Outcome != "verified" && it.Outcome != "negative" && it.Outcome != "blocked" && it.Outcome != "incomplete" {
		return 0, factNegationAudit{}, fmt.Errorf("invalid fact outcome")
	}
	scope, err := normalizeFactObservationScope(it.ObservationScope)
	if err != nil {
		return 0, factNegationAudit{}, err
	}
	if err := checkProjectInvariant(it.ProjectInvariant); err != nil {
		return 0, factNegationAudit{}, err
	}
	if it.ProjectInvariant != "" {
		payload["subtype"], payload["invariant_kind"] = db.FactSubtypeProjectInvariant, it.ProjectInvariant
	}
	if err := checkFunctionalGadget(it.FunctionalGadget, it.ProjectInvariant); err != nil {
		return 0, factNegationAudit{}, err
	}
	if it.FunctionalGadget != "" {
		payload["subtype"], payload["gadget_kind"] = db.FactSubtypeFunctionalGadget, it.FunctionalGadget
	}
	for key, value := range map[string]string{"outcome": it.Outcome, "checkpoint": it.Checkpoint, "revisit_condition": it.RevisitCondition, "test_dimension": it.TestDimension} {
		if strings.TrimSpace(value) == "" {
			continue
		}
		if key == "checkpoint" {
			// A budget checkpoint is stored in a fact other agents can read. It
			// often quotes the unfinished command line, so apply deterministic
			// checkpoint redaction before persisting it.
			value = redactCheckpointText(value)
		}
		payload[key] = value
	}
	if scope != nil {
		payload["observation_scope"] = scope
	}
	if isNegativeOrBlockingFact(it.Outcome, it.Summary, it.Detail, factNegationAudit{}, AuditNegationClaim(it.Summary)) {
		var sessionScopes []sessionScopeObservation
		if scope != nil || provActivity > 0 {
			sessionScopes = sessionScopeObservationsForFact(t.ts, intent, provActivity)
		}
		if scope != nil || len(sessionScopes) > 0 {
			vs := factVerifiedScope(scope, sessionScopes)
			payload["verified_scope"] = vs.Label()
			payload["verified_scope_data"] = vs
		}
	}
	if it.Detail != "" {
		payload["detail"] = it.Detail
	}
	if e := strings.TrimSpace(it.Evidence); e != "" {
		payload["evidence"] = e
	}
	if confidence != "" {
		payload["confidence"] = confidence
	}
	if provActivity > 0 {
		payload["provenance_activity_id"] = provActivity
	}
	if provNote != "" {
		payload["provenance_note"] = provNote
	}
	negAudit := t.auditFactNegation(it.Summary)
	applyFactNegationAudit(payload, negAudit)
	// a fact is its OWN node kind (distinct from a vuln finding). Write the
	// intent->yields edge in the same transaction so the fact cannot be observed
	// without its lineage (and Dreamer cannot mistake it for independent input).
	var id int64
	if intent > 0 {
		id, err = t.ts.AddNodeWithLinks(db.KindFact, payload, 5, "confirmed", t.worker, anchors, db.NodeLink{From: intent, Rel: db.RelYields})
	} else {
		id, err = t.ts.AddNode(db.KindFact, payload, 5, "confirmed", t.worker, anchors)
	}
	if err != nil {
		return 0, factNegationAudit{}, err
	}
	t.countWrite(&t.writes.Facts)
	return id, negAudit, nil
}

func formatRecordFactResult(batch bool, ids []int64, errs map[string]string, scopeWarnings []string, maxOpenCells int) (actool.Result, error) {
	if !batch { // single: keep the original return
		if e, bad := errs["0"]; bad {
			return actool.Errorf(e), nil
		}
		if len(scopeWarnings) > 0 {
			warnOut := map[string]any{
				"id":                  ids[0],
				"scope_audit_warning": scopeWarnings[0],
			}
			if maxOpenCells > 0 {
				warnOut["open_cells_for_class"] = maxOpenCells
			}
			raw, _ := json.Marshal(warnOut)
			return actool.Text(fmt.Sprintf("fact recorded: %d\n%s", ids[0], raw)), nil
		}
		return actool.Text(fmt.Sprintf("fact recorded: %d", ids[0])), nil
	}
	out := map[string]any{"ids": ids}
	if len(scopeWarnings) > 0 {
		out["scope_audit_warning"] = strings.Join(scopeWarnings, " | ")
		if maxOpenCells > 0 {
			out["open_cells_for_class"] = maxOpenCells
		}
	}
	if len(errs) > 0 {
		out["errors"] = errs
		out["retry_instruction"] = "Retry only failed indices with complete facts, including summary. Successful indices were already saved; do not retry them."
	}
	result, err := jsonResult(out)
	result.IsError = len(errs) > 0
	return result, err
}

// runningIntent is the intent this ToolSet works for (the worker's claimed
// intent, set by SetOwnerNode), or 0 when the owner node is not an intent
// (planner: the task root) or unknown.
func (t *ToolSet) runningIntent() int64 {
	id, _ := t.runningIntentContext(context.Background())
	return id
}

func (t *ToolSet) runningIntentContext(ctx context.Context) (int64, error) {
	if t.ts == nil || t.ownerNode <= 0 {
		return 0, nil
	}
	node, err := t.ts.GetNodeContext(ctx, t.ownerNode)
	if err != nil || node == nil || node.Kind != db.KindIntent {
		return 0, err
	}
	return node.ID, nil
}

func (t *ToolSet) recordFact() actool.CoreTool {
	return t.writeExpToolRaw("record_fact", "Write an exploration [fact/conclusion] into the exploration graph, linked to the intent that produced it (intent_id). Used to record exploration results — both [positive conclusions] like fingerprinting/enumeration, and [negative conclusions] like 'port closed'/'parameter not injectable'/'no login entry found'.\n"+
		"⚠️Multiple observations from one exploration must be [consolidated into ONE fact], not split into many; whenever they can be merged into one fact, use one: summary = a one-sentence summary of this conclusion, detail = the related details (may contain multiple concrete items). Example: a fingerprinting intent → one fact {summary:'identified the tech stack and response characteristics of site X', detail:'nginx 1.25 / Vue3 / 200 / title=.. / body_len=..'}, rather than one fact each for status code, fingerprint, and title. One intent usually produces exactly one fact; splitting too finely bloats the graph endlessly.\n"+
		"★facts is the only parameter: facts:[{...}] with one item per [mutually distinct] conclusion, usually exactly one item. Returns an ids array, same length and order as facts. An item without intent_id is linked to the intent you are running.\n"+
		"⚠️Write only conclusions you [actually saw] in tool output — don't extrapolate. evidence and confidence keep inaccurate conclusions from polluting the graph:\n"+
		"  · evidence = [one line] of key evidence supporting this conclusion: the one or two most proving output lines, copied verbatim from one tool output, **keep it brief**; the command and other details belong in detail, and large output blocks do not belong here.\n"+
		"  · confidence = observed (seen directly in output) | inferred (inferred from phenomena).\n"+
		"  · source = where the content came from: target_response (content the target itself returned: page bodies, headers, error messages, banners, even when a tool fetched it) | tool_output (a tool's own result about the target: port states, scanner verdicts, status codes, timings) | third_party_intel (OSINT, CVE databases, public reports) | operator_input (given by the human operator) |       inference (your own reasoning; the default when omitted). Any other value is refused.\n"+
		"  · **evidence is checked against this intent's recorded activity**: every evidence line must appear verbatim in the one tool output it quotes (a line under 12 characters must be a whole output line), and text you wrote into a tool's input does not count. Shell and other free-text tool output can relay a target's words and cannot prove a goal by themselves. For operator_input, quote the operator's message to this intent.\n"+
		"  · **Negative conclusions** (not injectable / port closed / no entry found / 403 denied, etc.) state only \"observation + tentative reading\" — state what you actually saw, set outcome=\"negative\", and fill observation_scope ({host, path, method, actor, status_code, untested_dimensions}) so a single-actor or single-method failure is never misread as closing untested identities or methods; whether to abandon the direction is for the planner to decide globally; always provide evidence, mark inferred when the means weren't exhausted or the evidence is weak (including probed only once, looks-like), and mark observed only when truly exhausted and directly seen."+
		recordFactContractNote,
		recordFactSchema(),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			a, batch, err := decodeRecordFactInput(in)
			if err != nil {
				return actool.Errorf("invalid record_fact input: " + err.Error() + "; no facts were written"), nil
			}
			items := a.Facts
			if !batch {
				items = []factItem{a.factItem}
			}
			// Default intent of the items: a legacy top-level intent_id, else the
			// intent this worker is running (the published schema has no top level).
			defaultIntent := pid(a.factItem.IntentID)
			if defaultIntent <= 0 {
				defaultIntent = t.runningIntent()
			}

			ids := make([]int64, len(items))
			errs := map[string]string{}
			var scopeWarnings []string
			maxOpenCells := 0
			var granted []map[string]any
			for i, it := range items {
				if isRouteExhaustionClaim(it.Summary + " " + it.Detail) {
					claimTxt := it.Summary + " " + it.Detail + " " + it.Evidence
					if gerr := missingDiscoveryCoverageErrorForClaim(t.ts, claimTxt); gerr != nil {
						errs[strconv.Itoa(i)] = gerr.Error()
						continue
					}
				}
				id, negAudit, err := t.recordOneFactWithAudit(it, defaultIntent)
				if err != nil {
					errs[strconv.Itoa(i)] = err.Error()
					continue
				}
				ids[i] = id
				intent := pid(it.IntentID)
				if intent <= 0 {
					intent = defaultIntent
				}
				granted = append(granted, t.grantFromFact(it.Grants, id, intent)...)
				if negAudit.Warning != "" {
					scopeWarnings = append(scopeWarnings, negAudit.Warning)
					if negAudit.OpenCellsForClass > maxOpenCells {
						maxOpenCells = negAudit.OpenCellsForClass
					}
				}
			}

			res, err := formatRecordFactResult(batch, ids, errs, scopeWarnings, maxOpenCells)
			if err == nil && len(granted) > 0 {
				raw, _ := json.Marshal(granted)
				isError := res.IsError
				res = actool.Text(res.Flatten() + "\ncapability grants: " + string(raw))
				res.IsError = isError
			}
			return res, err
		})
}

type hintItem struct {
	Text        string            `json:"text"`
	AssetIDs    []json.RawMessage `json:"asset_ids"`
	TrafficRefs []db.TrafficRef   `json:"traffic_refs"`
}

// addOneHint attaches a hint node (active) to the exploration graph, optionally
// anchored to assets; returns the id. Its origin is t.worker, the agent that wrote
// it: "human" for the main-agent chat, "orchestrator" for cross-task orchestration.
func (t *ToolSet) addOneHint(it hintItem) (int64, error) {
	if len(it.TrafficRefs) > 0 && !findingTrafficBindingEnabled() {
		return 0, fmt.Errorf("automatic agent traffic binding is off; the hint carrying traffic_refs was not saved — enable it in system settings, or hand over text only")
	}
	if strings.TrimSpace(it.Text) == "" {
		return 0, fmt.Errorf("text must not be empty")
	}
	var anchors []int64
	for _, raw := range it.AssetIDs {
		if tid := pid(raw); tid > 0 {
			anchors = append(anchors, tid)
		}
	}
	refs, err := db.NormalizeTrafficRefs(it.TrafficRefs)
	if err != nil {
		return 0, err
	}
	payload := map[string]any{"text": it.Text}
	if len(refs) > 0 {
		payload["traffic_refs"] = refs
	}
	// Waking the planner is not done here per item — addHint fires it once after the
	// whole batch is written (carrying the hint texts), so one add_hint with multiple
	// hints doesn't spam the planner's trigger lines one by one.
	return t.ts.AddNode(db.KindHint, payload, 0, "active", t.worker, anchors)
}

type goalItem struct {
	Text      string `json:"text"`
	VulnClass string `json:"vulnclass"`
}

// addOneGoal attaches a goal node (open) to the exploration graph: linked to the
// task root (origin fact, rel spawns). origin comes from t.worker (default system):
// the goals decomposer's writes record "goals", the main agent's runtime writes
// record "human". Waking the planner is done once by setGoals after the whole batch
// (see below); this only persists.
func (t *ToolSet) addOneGoal(it goalItem) (int64, error) {
	text := strings.TrimSpace(it.Text)
	if text == "" {
		return 0, fmt.Errorf("text must not be empty")
	}
	payload := map[string]any{"text": text}
	if vc := strings.TrimSpace(it.VulnClass); vc != "" {
		payload["vulnclass"] = vc
	}
	origin := t.worker
	if origin == "" {
		origin = "system"
	}
	id, err := t.ts.AddNode(db.KindGoal, payload, 0, "open", origin, nil)
	if err != nil {
		return 0, err
	}
	if of, _ := t.ts.OriginFactID(); of > 0 && id > 0 {
		_ = t.ts.Link(of, db.RelSpawns, id) // goals descend from the task root (origin fact)
	}
	return id, nil
}

// setGoals adds exploration goals (goal nodes) to [this task]. It is both the goal
// decomposer's submission tool and the main agent's tool for adding goals at runtime
// — the same managed tool, with description/schema editable in the web UI and
// bindable per agent.
func (t *ToolSet) setGoals() actool.CoreTool {
	return writeTool("set_goals",
		"Add exploration goals (goals) to [this task]. A goal = a final deliverable/verifiable result, not an attack step or recon action.\n"+
			"★Batch preferred: put multiple goals in the goals array in a single submission; the returned ids match it in length and order (failed items get id=0, details in errors). For a single goal, omit goals and pass the top-level text.\n"+
			"vulnclass is optional: the corresponding vulnerability class (e.g. SQLi/IDOR); leave empty for business-logic goals. Whether a goal is met is judged and marked met by the system; this tool only adds.",
		obj(map[string]any{
			"task_id":   str("optional: target task id (required when called from a task-less chat agent such as Auto)"),
			"goals":     map[string]any{"type": "array", "description": "[Prefer this] array of goals to add, processed in order. Each element: text (required, an independently verifiable final goal) + vulnclass (optional). The returned ids match this array in length and order.", "items": map[string]any{"type": "object"}},
			"text":      str("[single] one independently verifiable final goal"),
			"vulnclass": str("[single] the corresponding vulnerability class (if clear), e.g. SQLi/IDOR; may be empty for business-logic goals"),
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.ts == nil {
				return actool.Errorf("set_goals is not enabled: ExplorationStore is not initialized"), nil
			}
			var a struct {
				Goals    []goalItem `json:"goals"`
				goalItem            // single mode: top-level text/vulnclass
			}
			_ = json.Unmarshal(in, &a)
			batch := len(a.Goals) > 0
			items := a.Goals
			if !batch {
				items = []goalItem{a.goalItem}
			}

			ids := make([]int64, len(items))
			errs := map[string]string{}
			var addedTexts []string
			for i, it := range items {
				id, err := t.addOneGoal(it)
				if err != nil {
					errs[strconv.Itoa(i)] = err.Error()
					continue
				}
				ids[i] = id
				addedTexts = append(addedTexts, strings.TrimSpace(it.Text))
			}
			if len(addedTexts) > 0 {
				// Wake the planner (once for the whole batch). Prefer notifyGoal: one
				// set_goals records a single "human added N goals: …" trigger instead of
				// spamming one per item; the decomposer/worker don't have this callback →
				// fall back to plain notify (the decomposer's round-0 doesn't even have
				// notify wired, i.e. a no-op, because the planner hasn't started yet).
				switch {
				case t.notifyGoal != nil:
					t.notifyGoal(addedTexts)
				case t.notify != nil:
					t.notify()
				}
				// The main agent adds a goal at runtime → pull a completed/paused task back
				// to running (the terminal gate swallows plain notifies; an explicit revive
				// is required). Only mainagent has this callback wired; decomposer/worker are nil.
				if t.resumeTask != nil {
					t.resumeTask()
				}
			}

			if !batch { // single: keep the original return
				if e, bad := errs["0"]; bad {
					return actool.Errorf(e), nil
				}
				return actool.Text(fmt.Sprintf("goal added: %d", ids[0])), nil
			}
			out := map[string]any{"ids": ids}
			if len(errs) > 0 {
				out["errors"] = errs
			}
			return jsonResult(out)
		})
}

type constraintItem struct {
	Text string `json:"text"`
	Type string `json:"type"` // allow | deny
}

// addOneConstraint persists one operation constraint into task_constraints. origin
// comes from t.worker (default system): the decomposer writes "goals", the main
// agent writes "human".
func (t *ToolSet) addOneConstraint(it constraintItem) (int64, error) {
	text := strings.TrimSpace(it.Text)
	if text == "" {
		return 0, fmt.Errorf("text must not be empty")
	}
	kind := strings.TrimSpace(strings.ToLower(it.Type))
	if kind == "" {
		kind = "deny" // default to deny: more conservative when the type is unmarked
	}
	if kind != "allow" && kind != "deny" {
		return 0, fmt.Errorf("type must be allow or deny")
	}
	return t.ts.AddConstraint(kind, text, t.worker)
}

// setConstraints adds operation constraints to [this task] (allow = what's permitted
// / deny = what's forbidden). It is both the goal decomposer's round-0
// constraint-extraction submission tool and the main agent's tool for adding
// constraints at runtime — the same managed tool, with description/schema editable
// in the web UI and bindable per agent. Constraints are injected into the
// planner/worker system prompts to bound exploration.
func (t *ToolSet) setConstraints() actool.CoreTool {
	return writeTool("set_constraints",
		"Add operation constraints to [this task] to bound exploration: type=allow (operations permitted) or deny (operations forbidden).\n"+
			"A constraint = a rule about 'which operations may/may not be performed' (e.g. 'test only the current port, don't scan others' / 'no write operations on the production database' / 'passive reconnaissance only') — not a goal, not an attack step.\n"+
			"★Batch preferred: put multiple constraints in the constraints array in a single submission; the returned ids match it in length and order (failed items get id=0, details in errors). For a single constraint, omit constraints and pass the top-level text/type.\n"+
			"Register only constraints [explicitly stated] in the task goal/description — don't invent any; when unsure about the type, use deny (more conservative).",
		obj(map[string]any{
			"task_id":     str("optional: target task id (required when called from a task-less chat agent such as Auto)"),
			"constraints": map[string]any{"type": "array", "description": "[Prefer this] array of constraints to add, processed in order. Each element: text (required, one constraint) + type (allow|deny). The returned ids match this array in length and order.", "items": map[string]any{"type": "object"}},
			"text":        str("[single] the content of one operation constraint"),
			"type":        str("[single] allow or deny; defaults to deny when omitted"),
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.ts == nil {
				return actool.Errorf("set_constraints is not enabled: ExplorationStore is not initialized"), nil
			}
			var a struct {
				Constraints    []constraintItem `json:"constraints"`
				constraintItem                  // single mode: top-level text/type
			}
			_ = json.Unmarshal(in, &a)
			batch := len(a.Constraints) > 0
			items := a.Constraints
			if !batch {
				items = []constraintItem{a.constraintItem}
			}
			ids := make([]int64, len(items))
			errs := map[string]string{}
			for i, it := range items {
				id, err := t.addOneConstraint(it)
				if err != nil {
					errs[strconv.Itoa(i)] = err.Error()
					continue
				}
				ids[i] = id
			}
			if !batch { // single: keep the simple return
				if e, bad := errs["0"]; bad {
					return actool.Errorf(e), nil
				}
				return actool.Text(fmt.Sprintf("constraint added: %d", ids[0])), nil
			}
			out := map[string]any{"ids": ids}
			if len(errs) > 0 {
				out["errors"] = errs
			}
			return jsonResult(out)
		})
}

func (t *ToolSet) addHint() actool.CoreTool {
	return t.writeExpTool("add_hint", "Attach a strategic hint to the exploration graph; the planner reads it the next time it generates intents. The hint is stored with the calling agent as its origin (human for the main-agent chat, orchestrator for cross-task orchestration, otherwise the agent's name).\n"+
		"★Batch preferred: put multiple hints in the hints array in a single submission (saves round trips vs. one call per item). Returns an ids array, same length and order as hints (failed items get id=0, details in errors). For a single hint, omit hints and pass the top-level text.",
		obj(map[string]any{
			"hints":        map[string]any{"type": "array", "description": "[Prefer this] array of hints to add, processed in order. Each element has the same fields as the top-level ones below (text/asset_ids/traffic_refs). The returned ids match this array in length and order.", "items": obj(map[string]any{"text": str("hint content"), "asset_ids": map[string]any{"type": "array", "items": map[string]any{"type": "integer"}}, "traffic_refs": HintTrafficSchema()})},
			"text":         str("[single] hint content, e.g. 'focus on post-auth endpoints'"),
			"traffic_refs": HintTrafficSchema(),
			"asset_ids":    map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "asset ids to anchor (optional, 0/1/many)"},
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Hints    []hintItem `json:"hints"`
				hintItem            // single mode: top-level text/asset_ids
			}
			_ = json.Unmarshal(in, &a)
			batch := len(a.Hints) > 0
			items := a.Hints
			if !batch {
				items = []hintItem{a.hintItem}
			}

			ids := make([]int64, len(items))
			errs := map[string]string{}
			var addedTexts []string
			for i, it := range items {
				id, err := t.addOneHint(it)
				if err != nil {
					errs[strconv.Itoa(i)] = err.Error()
					continue
				}
				ids[i] = id
				addedTexts = append(addedTexts, strings.TrimSpace(it.Text))
			}
			if len(addedTexts) > 0 {
				// Wake the planner (once for the whole batch). Prefer notifyHint: one
				// add_hint records a single "<origin> added N strategic hints: …" trigger,
				// so the planner knows "this round was fired by a new hint", who wrote it,
				// and sees its content; when the callback isn't wired, fall back to plain
				// notify (bare wake; the hint is still folded into the graph for it to read).
				switch {
				case t.notifyHint != nil:
					t.notifyHint(t.worker, addedTexts)
				case t.notify != nil:
					t.notify()
				}
			}

			if !batch { // single: keep the original return
				if e, bad := errs["0"]; bad {
					return actool.Errorf(e), nil
				}
				return actool.Text(fmt.Sprintf("hint added: %d", ids[0])), nil
			}
			out := map[string]any{"ids": ids}
			if len(errs) > 0 {
				out["errors"] = errs
			}
			return jsonResult(out)
		})
}

// killWorkTool lets the planner terminate a single running work (by intent id).
func (t *ToolSet) killWorkTool() actool.CoreTool {
	return t.writeExpTool("kill_work", "Terminate a running intent (work). Used to stop off-track/meaningless exploration; the terminated intent is marked stopped and won't be re-claimed automatically. Check what it's doing with get_worker_output before deciding.",
		obj(map[string]any{"intent_id": idp("the id of the intent to terminate (= the work handle)")}, "intent_id"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.killWork == nil {
				return actool.Errorf("kill_work is currently unavailable"), nil
			}
			var a struct {
				IntentID json.RawMessage `json:"intent_id"`
			}
			_ = json.Unmarshal(in, &a)
			id := pid(a.IntentID)
			if id <= 0 {
				return actool.Errorf("intent_id is required"), nil
			}
			node, err := t.ts.GetNode(id)
			if err != nil || node == nil || node.Kind != db.KindIntent {
				return actool.Errorf("intent_id must be an intent of this task (related-task intents are read-only)"), nil
			}
			if err := t.killWork(id); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return actool.Text(fmt.Sprintf("termination signal sent to the work of intent %d", id)), nil
		})
}

// steerWorkTool lets the planner inject a mid-run course-correction into a running
// work WITHOUT killing it: the message reaches the worker before its next tool call,
// which re-plans its next step (already-gathered context is kept). For in-intent
// nudges ("stop doing X, focus on Y"); if the whole direction is wrong use kill_work
// + a new intent.
func (t *ToolSet) steerWorkTool() actool.CoreTool {
	return t.writeExpTool("steer_work", "Inject a course-correction instruction into a running intent (work) in real time, without interrupting it or losing progress: the worker receives your instruction before its next action and adjusts accordingly. For [in-intent] corrections like 'stop doing X, focus on Y'; if the whole direction is wrong, use kill_work and dispatch a new intent instead. Check what it's doing with get_worker_output first.",
		obj(map[string]any{
			"intent_id": idp("the id of the intent to steer (= the work handle)"),
			"message":   str("the course-correction instruction for the worker — state clearly what to stop and what to turn to"),
		}, "intent_id", "message"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.steerWork == nil {
				return actool.Errorf("steer_work is currently unavailable"), nil
			}
			var a struct {
				IntentID json.RawMessage `json:"intent_id"`
				Message  string          `json:"message"`
			}
			_ = json.Unmarshal(in, &a)
			id := pid(a.IntentID)
			if id <= 0 {
				return actool.Errorf("intent_id is required"), nil
			}
			node, err := t.ts.GetNode(id)
			if err != nil || node == nil || node.Kind != db.KindIntent {
				return actool.Errorf("intent_id must be an intent of this task (related-task intents are read-only)"), nil
			}
			if strings.TrimSpace(a.Message) == "" {
				return actool.Errorf("message is required"), nil
			}
			if err := t.steerWork(id, a.Message); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			out := fmt.Sprintf("course-correction instruction injected into the work of intent %d (takes effect at its next step)", id)
			// The intent now follows these chains too: without this they would be
			// offered again while it runs, and never close if it ends negative.
			for _, chain := range chainIDsIn(a.Message) {
				if err := t.ts.AddSteeredChain(id, chain); err != nil {
					out += fmt.Sprintf("; chain %s could not be attached to it: %v", chain, err)
					continue
				}
				out += fmt.Sprintf("; it now carries chain %s", chain)
			}
			return actool.Text(out), nil
		})
}

// setResolvedTools records the tool names left after this run's catalog and
// resolver filtering. Leaving it unset marks availability as unknown, so the
// lookup error stays neutral instead of naming tools the caller may not have.
func (t *ToolSet) setResolvedTools(tools []actool.CoreTool) {
	names := make(map[string]struct{}, len(tools))
	for _, tool := range tools {
		if tool == nil {
			continue
		}
		names[tool.Name()] = struct{}{}
	}
	t.resolvedTools = names
}

// workerIntentLookupError explains why a get_worker_trace/get_worker_output node
// cannot be used as an intent. Unknown ids keep the historical not-found message;
// an existing node of another kind names its kind. Tool hints are added only when
// the run's resolved toolset contains them; if availability is unknown (e.g.
// cross-task delegation) the neutral message names no tools.
func (t *ToolSet) workerIntentLookupError(id int64, node *db.Node) string {
	if node == nil {
		return "intent_id does not belong to this task or its directly related tasks"
	}
	if node.Kind == db.KindIntent {
		return ""
	}
	kind := strings.TrimSpace(node.Kind)
	msg := fmt.Sprintf("node %d is not an intent; pass an intent node id", id)
	if kind != "" {
		msg = fmt.Sprintf("node %d is a %s, not an intent; pass an intent node id", id, kind)
	}
	if t == nil || t.resolvedTools == nil {
		return msg
	}
	_, hasTaskBrief := t.resolvedTools["task_brief"]
	_, hasNodeDetail := t.resolvedTools["node_detail"]
	_, hasListFindings := t.resolvedTools["list_findings"]
	if hasTaskBrief {
		msg += " from task_brief"
	}
	var hints []string
	if hasNodeDetail {
		hints = append(hints, fmt.Sprintf("node_detail(%d) reads this node", id))
	}
	if hasListFindings && kind == db.KindFinding {
		hints = append(hints, "list_findings lists findings")
	}
	if len(hints) > 0 {
		msg += " (" + strings.Join(hints, "; ") + ")"
	}
	return msg
}

// getWorkerOutput returns a work's final (or as-of-abort) conclusion text by intent id.
func (t *ToolSet) getWorkerOutput() actool.CoreTool {
	return t.readExpTool("get_worker_output", "Fetch the final output conclusion of an intent (work) in this task or a directly related task. Related-task results carry source_task_id/inherited=true and are read-only. A normally finished work returns its summary; a terminated (stopped)/failed work returns its last output as of abort.",
		obj(map[string]any{"intent_id": idp("intent id (= the work handle)")}, "intent_id"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				IntentID json.RawMessage `json:"intent_id"`
			}
			_ = json.Unmarshal(in, &a)
			id := pid(a.IntentID)
			if id <= 0 {
				return actool.Errorf("intent_id is required"), nil
			}
			intentNode, err := t.ts.GetNodeWithSources(id)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if msg := t.workerIntentLookupError(id, intentNode); msg != "" {
				return actool.Errorf(msg), nil
			}
			resultAct, fallback, err := latestWorkerOutputActivity(t.ts, id, true)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			pick := resultAct
			if pick == nil {
				pick = fallback
			}
			if pick == nil {
				if intentNode.Inherited {
					return jsonResult(inheritedMap(map[string]any{
						"intent_id": id, "final_text": "(this work has no output yet)",
					}, intentNode.SourceTaskID))
				}
				return actool.Text("(this work has no output yet)"), nil
			}
			detail, _ := t.ts.ActivityDetailWithSources(pick.ID)
			if detail == "" {
				detail = pick.Summary
			}
			result := workerOutputMap(id, intentNode, pick, detail)
			return jsonResult(result)
		})
}

// traceSteps renders summary-only trace rows, re-truncating each summary to 100
// chars — the stored summary is capped at 200 for the UI transcript; the trace
// tools want it tighter since a whole work's step list is many rows.
func traceSteps(acts []db.Activity) []map[string]any {
	steps := make([]map[string]any, 0, len(acts))
	for i := range acts {
		step := map[string]any{
			"step_id": acts[i].ID, "kind": acts[i].Kind, "tool": acts[i].Tool,
			"is_error": acts[i].IsError, "summary": firstLine(acts[i].Summary, 100),
		}
		if acts[i].Inherited {
			inheritedMap(step, acts[i].SourceTaskID)
		}
		steps = append(steps, step)
	}
	return steps
}

// traceSearchSummaryTimeout bounds the fast summary-only trace search path;
// traceSearchDetailTimeout is the longer budget for explicit full-detail search.
const (
	traceSearchSummaryTimeout = 3 * time.Second
	traceSearchDetailTimeout  = 10 * time.Second
)

func traceKeywordError(ctx context.Context, err error) actool.Result {
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return actool.Errorf("get_worker_trace keyword search timed out; list the intent's steps without q and fetch specific step_ids, or use a narrower keyword")
	}
	return actool.Errorf(err.Error())
}

// getWorkerTrace exposes a work's execution PROCESS (not just its final output):
// list step summaries, keyword-search within one work, or pull full detail of a
// few specific steps. Thinking steps are excluded everywhere.
func (t *ToolSet) getWorkerTrace() actool.CoreTool {
	return t.readExpTool("get_worker_trace",
		"View an intent (work)'s [execution process] (unlike get_worker_output, which gives only the final conclusion). Three usages:\n"+
			"(1) intent_id only: returns a summary stream of the work's steps (summary up to 100 chars, with step_id; just an action outline, no full output);\n"+
			"(2) intent_id + q: returns only the summaries of steps matching the keyword (searches both summaries and full output; still gives only the summary, use (3) for content);\n"+
			fmt.Sprintf("(3) intent_id + step_ids: returns the content (detail) of those steps, at most %d per call; extras are listed in omitted_step_ids. When the steps are too long together, the longest are shortened and marked detail_cut; ask for such a step alone to get it in full.\n", maxTraceStepIDs)+
			"Typical flow: locate the step_ids that matter with (1)/(2), then fetch them together with (3). Thinking steps are excluded. Historical traces of directly related tasks are supported; their results carry source_task_id/inherited=true and are read-only. Prefer this node-scoped lookup when the intent_id is known; use search_all_worker_traces only when the intent is unknown.",
		obj(map[string]any{
			"intent_id": idp("intent id (= the work handle)"),
			"q":         str("keyword: return only steps whose summary/full output matches it (optional; mutually exclusive with step_ids)"),
			"step_ids":  map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": fmt.Sprintf("step_ids to fetch the content of, together in one call (from (1)/(2); at most %d per call, extras are listed in omitted_step_ids)", maxTraceStepIDs)},
			"limit":     intp("return cap for the summary stream/search (optional)"),
		}, "intent_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				IntentID json.RawMessage   `json:"intent_id"`
				Q        string            `json:"q"`
				StepIDs  []json.RawMessage `json:"step_ids"`
				Limit    int               `json:"limit"`
			}
			_ = json.Unmarshal(in, &a)
			id := pid(a.IntentID)
			if id <= 0 {
				return actool.Errorf("intent_id is required"), nil
			}
			// The same deadline covers waiting for a connection, resolving
			// the node and searching its activity, including inherited rows.
			keyword := len(a.StepIDs) == 0 && strings.TrimSpace(a.Q) != ""
			var intentNode *db.Node
			var err error
			if keyword {
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(ctx, traceSearchDetailTimeout)
				defer cancel()
				intentNode, err = t.ts.GetNodeWithSourcesContext(ctx, id)
				if err != nil {
					return traceKeywordError(ctx, err), nil
				}
			} else {
				intentNode, err = t.ts.GetNodeWithSources(id)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
			}
			if msg := t.workerIntentLookupError(id, intentNode); msg != "" {
				return actool.Errorf(msg), nil
			}
			// ③ detail drill-down by step ids, thinking excluded by the store.
			if len(a.StepIDs) > 0 {
				// Over the cap we serve the first N and tell the model exactly which
				// ids were deferred, instead of erroring and forcing it to re-plan.
				ids, omitted := batchIDs(pidList(a.StepIDs), maxTraceStepIDs)
				acts, err := t.ts.ActivityByIDsWithSources(ids)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				steps := make([]map[string]any, 0, len(acts))
				for i := range acts {
					if acts[i].NodeID == nil || *acts[i].NodeID != id || acts[i].Inherited != intentNode.Inherited ||
						(acts[i].Inherited && acts[i].SourceTaskID != intentNode.SourceTaskID) {
						continue
					}
					step := map[string]any{
						"step_id": acts[i].ID, "kind": acts[i].Kind, "tool": acts[i].Tool,
						"is_error": acts[i].IsError, "detail": acts[i].Detail,
					}
					if acts[i].Inherited {
						inheritedMap(step, acts[i].SourceTaskID)
					}
					steps = append(steps, step)
				}
				result := map[string]any{"intent_id": id, "steps": steps, "returned_step_ids": ids}
				var notice []string
				if cut := shortenStepDetails(steps); len(cut) > 0 {
					notice = append(notice, fmt.Sprintf("These steps are too long together: only the beginning of the detail of %v is shown (detail_cut). If you need the rest of one, fetch that step alone.", cut))
				}
				if len(omitted) > 0 {
					// returned_step_ids/omitted_step_ids let the model decide programmatically
					// whether another call is worth it; the notice states the same in prose.
					result["omitted_step_ids"] = omitted
					notice = append(notice, fmt.Sprintf(
						"At most %d steps per call; the %d not fetched are %v. "+
							"If these are enough to locate the issue, no need to fetch the rest; if you really need to continue, call again with those step_ids.",
						maxTraceStepIDs, len(omitted), omitted))
				}
				if len(notice) > 0 {
					result["notice"] = strings.Join(notice, " ")
				}
				if intentNode.Inherited {
					inheritedMap(result, intentNode.SourceTaskID)
				}
				return jsonResult(result)
			}
			// ①/② summary stream, optionally keyword-filtered; 100-char summaries.
			var acts []db.Activity
			if keyword {
				acts, err = t.ts.ActivityTraceSearchWithSourcesContext(ctx, id, a.Q, a.Limit)
				if err != nil {
					return traceKeywordError(ctx, err), nil
				}
			} else {
				acts, err = t.ts.ActivityTraceWithSources(id, a.Limit)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
			}
			result := map[string]any{"intent_id": id, "steps": traceSteps(acts)}
			if intentNode.Inherited {
				inheritedMap(result, intentNode.SourceTaskID)
			}
			return jsonResult(result)
		})
}

// searchAllWorkerTraces keyword-searches EVERY work's process in this task — for
// finding what a worker saw but never wrote back as a fact. Returns only matching
// summaries (≤100 chars), each tagged with its intent_id for follow-up drill-down.
func (t *ToolSet) searchAllWorkerTraces() actool.CoreTool {
	return t.readExpTool("search_all_worker_traces",
		"Keyword-search (q) across the execution traces of this task's other intents - use when task_brief and recorded facts are missing a raw detail (a path, token, or error) that an earlier worker observed. "+
			"Default searches step summaries only (fast); set include_detail=true to also search full step output (slower; use only when summaries do not contain the raw detail). "+
			"Your own intent's steps are automatically excluded (those are already in your context). "+
			"Returns only the matching steps' summaries (summary≤100 chars), each with its intent_id; then fetch full content via get_worker_trace(intent_id, step_ids=[...]).",
		obj(map[string]any{
			"q":              str("keyword (searched in step summaries by default; with include_detail=true also searched in full output)"),
			"include_detail": map[string]any{"type": "boolean", "description": "optional: also search full step output (detail); default false searches summaries only for speed"},
			"limit":          intp("return cap, default 100 (max 100, optional)"),
		}, "q"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Q             string          `json:"q"`
				Limit         int             `json:"limit"`
				IncludeDetail json.RawMessage `json:"include_detail"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid arguments: " + err.Error()), nil
			}
			if strings.TrimSpace(a.Q) == "" {
				return actool.Errorf("q is required"), nil
			}
			includeDetail := false
			if len(a.IncludeDetail) > 0 {
				if strings.TrimSpace(string(a.IncludeDetail)) == "null" {
					return actool.Errorf("invalid arguments: include_detail must be a boolean"), nil
				}
				if err := json.Unmarshal(a.IncludeDetail, &includeDetail); err != nil {
					return actool.Errorf("invalid arguments: include_detail: " + err.Error()), nil
				}
			}
			limit := clampToolLimit(a.Limit, 100)
			timeout := traceSearchSummaryTimeout
			if includeDetail {
				timeout = traceSearchDetailTimeout
			}
			qctx, cancel := context.WithTimeout(ctx, timeout)
			defer cancel()
			// Exclude the caller's own intent's steps (a worker's own trace is already in its context).
			acts, err := t.ts.ActivityTraceSearchAllWithSourcesContext(qctx, t.ownerNode, a.Q, limit, includeDetail)
			if err != nil {
				if errors.Is(err, context.DeadlineExceeded) || errors.Is(qctx.Err(), context.DeadlineExceeded) {
					if includeDetail {
						return actool.Errorf("Trace search timed out while reading summaries and details."), nil
					}
					return actool.Errorf("Trace search timed out while reading summaries."), nil
				}
				return actool.Errorf(err.Error()), nil
			}
			hits := make([]map[string]any, 0, len(acts))
			for i := range acts {
				var intent int64
				if acts[i].NodeID != nil {
					intent = *acts[i].NodeID
				}
				hit := map[string]any{
					"intent_id": intent, "step_id": acts[i].ID, "worker": acts[i].Worker,
					"kind": acts[i].Kind, "tool": acts[i].Tool, "is_error": acts[i].IsError,
					"summary": firstLine(acts[i].Summary, 100),
				}
				if acts[i].Inherited {
					inheritedMap(hit, acts[i].SourceTaskID)
				}
				hits = append(hits, hit)
			}
			searchedFields := []string{"summary"}
			if includeDetail {
				searchedFields = []string{"summary", "detail"}
			}
			result := map[string]any{"query": a.Q, "searched_fields": searchedFields, "hits": hits}
			result["limit_reached"] = len(hits) == limit
			if !includeDetail {
				result["notice"] = "Searched step summaries only (fast). Call again with include_detail=true to also search full step output (slower) if the raw detail is not found."
			}
			return jsonResult(result)
		})
}

// listWorkerTraces gives a worker (which has no graph_overview and can't see the
// intent graph) a lightweight index of the works in this task — intent_id +
// one-line summary + state — so it can DISCOVER which works to inspect via
// get_worker_trace. Without this a worker only knows intent_ids that come back
// from search_all_worker_traces hits. Excludes still-open intents (not yet run →
// no process to inspect).
func (t *ToolSet) listWorkerTraces() actool.CoreTool {
	return t.readExpTool("list_worker_traces",
		"List executed intents in this task (intent_id, summary, and state) when you need to locate a raw worker trace beyond graph_overview and recorded facts; then inspect steps via get_worker_trace(intent_id) and fetch full details with get_worker_trace(intent_id, step_ids=[...]). "+
			"Only executed intents are listed (running/done/exhausted/blocked/stopped), not unstarted open intents.",
		obj(map[string]any{
			"q":     str("filter by summary keyword (optional)"),
			"limit": intp("return cap, default 50, max 100 (optional)"),
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Q     string `json:"q"`
				Limit int    `json:"limit"`
			}
			_ = json.Unmarshal(in, &a)
			limit := clampToolLimit(a.Limit, 50)
			all, err := t.ts.ListByKindWithSources(db.KindIntent, 500)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			q := strings.ToLower(strings.TrimSpace(a.Q))
			out := make([]map[string]any, 0, limit)
			for _, n := range all {
				if n.Inherited && n.State == "running" {
					continue
				}
				switch n.State {
				case "running", "done", "exhausted", "blocked", "stopped": // has run → has a process
				default:
					continue
				}
				var p map[string]any
				_ = json.Unmarshal(n.Payload, &p)
				summary, _ := p["summary"].(string)
				if q != "" && !strings.Contains(strings.ToLower(summary), q) {
					continue
				}
				item := map[string]any{"intent_id": n.ID, "summary": summary, "state": n.State}
				if n.Inherited {
					inheritedMap(item, n.SourceTaskID)
				}
				out = append(out, item)
				if len(out) >= limit {
					break
				}
			}
			return jsonResult(map[string]any{"works": out})
		})
}

// PlannerTools is the read + intent-generation + goal-judgement tool set.
func (t *ToolSet) PlannerTools() []actool.CoreTool {
	return []actool.CoreTool{
		t.networkAccess(), t.pathAccess(), t.graphOverview(), t.leaseStatus(), t.waitForLease(), t.listFindings(), t.listFacts(), t.nodeDetail(), t.knowledgeLookup(), t.cveLookup(),
		// cold-digest §6.1: restore folded cold nodes (digest body → members → detail).
		t.expandDigest(),
		t.getWorkerOutput(), t.getWorkerTrace(), t.searchAllWorkerTraces(), t.listGoals(), t.upsertHypothesis(), t.recordCapability(), t.addIntent(), t.reportPlanningWait(), t.listPlanningContinuations(), t.proveGoal(), t.goalMet(),
		t.killWorkTool(), t.steerWorkTool(),
		// report_finding: if the planner itself has confirmed a finding during
		// situational assessment, it can register it directly (same tool as the worker's).
		t.addFinding(),
		// list_companies: view the company list + scopes + asset counts (to get
		// company_id / understand attribution scopes).
		t.listCompanies(),
		// list_assets: DSL search of the whole asset library while planning
		// (complementing list_untested_assets' "in-scope untested" view with the ability
		// to "query the whole library by domain/fingerprint/port/status code etc.").
		t.listAssets(),
		// add_company_scope: while planning, pull domains/IPs/CIDRs/ICP
		// registrations/keywords into a company's asset scope (matching assets are
		// auto-claimed).
		t.addCompanyScope(),
		// add_task_scope: deliberately pull a whole root domain / whole company / a
		// subdomain / an IP into this task's test scope (the coverage denominator).
		t.addTaskScope(),
		// list_untested_assets: query untested assets in this task's scope on demand
		// (by type + paginated), and decide on supplementary testing yourself.
		t.listUntestedAssets(),
	}
}

// leaseStatus reports the live per-host mutation leases held within this task
// (holder intent, acquired time, age, last heartbeat, and staleness against
// ARTEX_STATEFUL_LEASE_TTL_S). Read-only; shared by planner and workers.
func (t *ToolSet) leaseStatus() actool.CoreTool {
	return readTool("lease_status",
		"Inspect live per-host mutation leases for stateful targets in this task. Shows, per host, the holder intent id and summary, acquired_at, age_seconds, last_heartbeat, last_heartbeat_age_seconds, ttl_seconds, and stale status. Read-only: if another intent holds the lease on a host you need to mutate, do read-only work, wait for it to finish, or ask the planner to kill_work the holder if stale.",
		obj(map[string]any{
			"host": str("optional hostname to filter to (omit to list all active host leases in this task)"),
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Host string `json:"host"`
			}
			if len(in) > 0 {
				_ = json.Unmarshal(in, &a)
			}
			sg := t.statefulGuard
			if sg == nil {
				sg = intercept.StatefulGuardFromContext(ctx)
			}
			taskID := ""
			if t.taskID > 0 {
				taskID = strconv.FormatInt(t.taskID, 10)
			}
			if actor, ok := intercept.StatefulActorFromContext(ctx); ok && actor.TaskID != "" {
				taskID = actor.TaskID
			}
			enabled := intercept.StatefulGuardEnabled()
			ttl := intercept.StatefulLeaseTTL()
			if sg != nil {
				ttl = sg.EffectiveTTL()
			}
			leases := []intercept.LeaseStatus{}
			if enabled && sg != nil && taskID != "" {
				leases = sg.LeaseStatuses(taskID, a.Host)
			}
			return jsonResult(map[string]any{
				"enabled":     enabled,
				"ttl_seconds": int64(ttl / time.Second),
				"leases":      leases,
			})
		})
}

// waitForLease waits server-side on the per-host mutation lease inside
// StatefulTargetGuard (no network polling) so blocked workers wait cleanly
// instead of burning turns or sleeping in Bash.
func (t *ToolSet) waitForLease() actool.CoreTool {
	return readTool("wait_for_lease",
		"Wait server-side (without Bash sleep) for a host's per-task mutation lease to become free, be released, or become stale per ARTEX_STATEFUL_LEASE_TTL_S. Default max_wait_s=120, cap 300. When a worker calls this, it acquires the lease immediately upon availability.",
		obj(map[string]any{
			"host":       str("target hostname whose mutation lease to wait for"),
			"max_wait_s": intp("maximum seconds to wait (default 120, max 300)"),
		}, "host"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Host     string `json:"host"`
				MaxWaitS int    `json:"max_wait_s"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			host := strings.TrimSpace(a.Host)
			if host == "" {
				return actool.Errorf("host is required"), nil
			}
			sg := t.statefulGuard
			if sg == nil {
				sg = intercept.StatefulGuardFromContext(ctx)
			}
			taskID := ""
			if t.taskID > 0 {
				taskID = strconv.FormatInt(t.taskID, 10)
			}
			var intentID int64
			if actor, ok := intercept.StatefulActorFromContext(ctx); ok {
				if actor.TaskID != "" {
					taskID = actor.TaskID
				}
				intentID = actor.IntentID
			}
			maxWait := intercept.DefaultLeaseWait
			if a.MaxWaitS > 0 {
				maxWait = time.Duration(a.MaxWaitS) * time.Second
				if maxWait > intercept.MaxLeaseWait {
					maxWait = intercept.MaxLeaseWait
				}
			}
			res := sg.WaitForMutationLease(ctx, taskID, host, intentID, maxWait, 250*time.Millisecond)
			return jsonResult(res)
		})
}
