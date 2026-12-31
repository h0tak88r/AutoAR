package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

const (
	WorkerMemoryProfileStandard = "standard"
	WorkerMemoryProfileHeavy    = "heavy"
)

// NormalizeWorkerMemoryProfile validates and defaults the task worker memory profile.
func NormalizeWorkerMemoryProfile(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", WorkerMemoryProfileStandard:
		return WorkerMemoryProfileStandard, nil
	case WorkerMemoryProfileHeavy:
		return WorkerMemoryProfileHeavy, nil
	default:
		return "", fmt.Errorf("invalid worker_memory_profile %q (want standard or heavy)", raw)
	}
}

// Task is a row in the task registry (1:1 with an exploration).
type Task struct {
	ID            int64      `json:"id"`
	StartedBy     string     `json:"started_by,omitempty"`      // AutoAR user the task runs for
	StartedByRole string     `json:"started_by_role,omitempty"` // admin | member
	Workers       int        `json:"workers,omitempty"`         // workers at once; 0 = the global setting
	PauseReason   string     `json:"pause_reason,omitempty"`    // why the engine paused the task itself
	Name          string     `json:"name"`                      // optional task name; empty=unnamed
	CategoryID    *int64     `json:"category_id,omitempty"`
	CategoryName  string     `json:"category_name,omitempty"`
	Pinned        bool       `json:"pinned"`
	PinnedAt      *time.Time `json:"pinned_at,omitempty"`
	Description   string     `json:"description"`
	Goal          string     `json:"goal"`
	ExplorationID int64      `json:"exploration_id"`
	Status        string     `json:"status"`
	Paused        bool       `json:"paused"`
	Queued        bool       `json:"queued"`
	QueuedAt      *time.Time `json:"queued_at,omitempty"`
	QueueMode     string     `json:"queue_mode,omitempty"`
	LLMProfileID  *int64     `json:"llm_profile_id,omitempty"`
	// Task-level ordered LLM chain. LLMProfileID remains the compatibility alias
	// for ActiveLLMProfileID while older API clients still send one profile id.
	LLMProfileIDs      []int64 `json:"llm_profile_ids,omitempty"`
	ReadyLLMProfileIDs []int64 `json:"-"`
	ActiveLLMProfileID *int64  `json:"active_llm_profile_id,omitempty"`
	LLMChainRevision   int64   `json:"-"`
	LLMFailoverState   string  `json:"llm_failover_state,omitempty"`
	LLMFailoverReason  string  `json:"llm_failover_reason,omitempty"`
	// LLMRotate: per-intent chain-head rotation switch (#85); false = classic
	// ordered failover from the active head.
	LLMRotate     bool       `json:"llm_rotate"`
	SourceTaskIDs []int64    `json:"source_task_ids,omitempty"`
	CompanyIDs    []int64    `json:"company_ids,omitempty"`
	ParentRef     string     `json:"parent_ref,omitempty"` // parent task id (recorded by orchestration spawn; empty=top level)
	CreatedAt     time.Time  `json:"created_at"`
	CompletedAt   *time.Time `json:"completed_at,omitempty"` // when it entered a terminal state (done/failed/timeout); nil for non-terminal
	// Task-level timeout (see the task-level timeout and wrap-up design doc).
	TimeoutSeconds int        `json:"timeout_seconds"`        // 0=no time limit
	FirstRunAt     *time.Time `json:"first_run_at,omitempty"` // when it first actually started running (not created_at); nil=not yet run
	DeadlineAt     *time.Time `json:"deadline_at,omitempty"`  // = first_run_at + timeout_seconds, shifted forward by paused intervals on resume; nil=unlimited or not yet run
	// planner heartbeat trigger interval (seconds): when this much time has passed since the
	// last plan round ended / the task started, with no trigger in between → trigger a round.
	// Floor = default = 300 (5min); anything lower is raised to 300 (normalized in CreateTask). See docs/planner-trigger-impl-plan.md
	PlanHeartbeatSeconds int `json:"plan_heartbeat_seconds"`
	// PlanQuietMode gates the planner quiet-mode (#86): edge-triggered rounds
	// are skipped while work is in flight and the open-goal set is unchanged.
	PlanQuietMode bool `json:"plan_quiet_mode"`
	// TargetGate is the per-task opt-in of the approval gate for asset targets.
	// false (default) = no gate, behaviour unchanged.
	TargetGate bool `json:"target_gate"`
	// Turbo is the per-task Turbo mode: while it is on, the approval requests of
	// the task are accepted automatically and recorded as decided by Turbo. It
	// is separate from TargetGate: the gate stays on and block rules still
	// refuse. false (default) = every request waits for an operator.
	Turbo bool `json:"turbo"`
	// CoverageEnabled is the master switch of the "asset coverage" feature (default true). When false:
	// do not compute/show test coverage, do not auto-accumulate task_scope (source=auto), do not open
	// add_task_scope/list_untested_assets to the agent, and do not inject the coverage block into the
	// situation view (the scope field is still kept). company associations (task_scope kind=company)
	// are unrelated to this switch and never affected. See db/task_scope.go.
	CoverageEnabled bool `json:"coverage_enabled"`
	// TaskMode selects existential goal completion ("goal", default) vs
	// Active-SLAM exhaustive frontier coverage ("coverage").
	TaskMode string `json:"task_mode"`
	// WorkerMemoryProfile is the immutable per-task worker memory profile.
	WorkerMemoryProfile string   `json:"worker_memory_profile"`
	CoverageProfile     string   `json:"coverage_profile,omitempty"`
	CoverageRiskClasses []string `json:"coverage_risk_classes,omitempty"`
}

// TaskDeleteResult reports optional related-data cleanup performed in the same
// transaction as the task/exploration delete.
type TaskDeleteResult struct {
	AssetsDeleted     int64
	AssetsDetached    int64
	FindingsDeleted   int64
	LLMRecordsDeleted int64
}

// TaskDeletePreparation is produced inside the PostgreSQL deletion transaction
// after asset and anchor writers have been excluded. Prepare callbacks may use
// TrafficHosts to stage an external traffic deletion before PostgreSQL commits.
type TaskDeletePreparation struct {
	ExplorationID int64
	TrafficHosts  []string
}

// IsTerminal reports whether a task status is a terminal (finished) state.
// Single source of truth, replacing the scattered hard-coded done/failed checks.
func IsTerminal(status string) bool {
	return status == "done" || status == "failed" || status == "timeout"
}

// CreateTask creates an exploration + task in one transaction and returns the task.
// timeoutSeconds is the task-level wall-clock budget (0 = no limit); deadline_at is
// stamped later at first real run (see engine), not here.

// DefaultPlanHeartbeatSeconds is the planner heartbeat interval of a task that sets
// none (10min), and the floor when MinPlanHeartbeatEnv is unset.
const DefaultPlanHeartbeatSeconds = 600

// MinPlanHeartbeatEnv lowers (or raises) the floor of the planner heartbeat for
// tasks that need closer supervision. It never goes below lowestPlanHeartbeatFloor,
// to avoid hammering the planner.
const MinPlanHeartbeatEnv = "ARTEX_MIN_PLAN_HEARTBEAT_S"

const lowestPlanHeartbeatFloor = 60

// MinPlanHeartbeatSeconds is the floor of the planner heartbeat interval. A value
// that is no number keeps the default.
func MinPlanHeartbeatSeconds() int {
	n, err := strconv.Atoi(strings.TrimSpace(os.Getenv(MinPlanHeartbeatEnv)))
	if err != nil {
		return DefaultPlanHeartbeatSeconds
	}
	return max(n, lowestPlanHeartbeatFloor)
}

// MaxTaskSourceCount bounds the amount of live inherited context one task can
// pull into every planner/main-agent prompt. Inheritance is intentionally direct
// only; keeping the fan-in bounded also prevents a single create request from
// multiplying graph and asset-context queries without limit.
const MaxTaskSourceCount = 8

// MaxTaskCompanyCount bounds the number of company asset scopes attached to a
// task. Company scopes are prompt context, and their currently attributed
// assets are snapshotted into the task at creation time.
const MaxTaskCompanyCount = 32

const taskCompanyAssetSource = "company"

var (
	ErrTaskCompanyIDsInvalid = errors.New("invalid task company ids")
	ErrTaskCompanyNotFound   = errors.New("task company not found")
)

// NormalizeTaskCompanyIDs validates IDs and removes duplicates while retaining
// the user's first-seen order.
func NormalizeTaskCompanyIDs(ids []int64) ([]int64, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	seen := make(map[int64]struct{}, min(len(ids), MaxTaskCompanyCount))
	normalized := make([]int64, 0, min(len(ids), MaxTaskCompanyCount))
	for _, id := range ids {
		if id <= 0 {
			return nil, fmt.Errorf("%w: company id must be positive", ErrTaskCompanyIDsInvalid)
		}
		if _, exists := seen[id]; exists {
			continue
		}
		seen[id] = struct{}{}
		normalized = append(normalized, id)
		if len(normalized) > MaxTaskCompanyCount {
			return nil, fmt.Errorf("%w: got more than %d unique companies", ErrTaskCompanyIDsInvalid, MaxTaskCompanyCount)
		}
	}
	return normalized, nil
}

// NormalizePlanHeartbeat returns the heartbeat interval to use for sec: the default
// when none is set, and never less than the floor.
func NormalizePlanHeartbeat(sec int) int {
	if sec <= 0 {
		sec = DefaultPlanHeartbeatSeconds
	}
	return max(sec, MinPlanHeartbeatSeconds())
}

func (d *DB) CreateTask(description, goal string, llmProfileID *int64, timeoutSeconds, planHeartbeatSeconds int) (*Task, error) {
	var ids []int64
	if llmProfileID != nil {
		ids = []int64{*llmProfileID}
	}
	return d.CreateTaskWithOptions(description, goal, TaskCreateOptions{
		LLMProfileIDs: ids, TimeoutSeconds: timeoutSeconds, PlanHeartbeatSeconds: planHeartbeatSeconds,
	})
}

// TaskCreateOptions contains the task data that must be committed atomically
// with the task/exploration row.
type TaskCreateOptions struct {
	Name                 string // optional task name; empty=unnamed
	CategoryID           *int64
	SourceTaskIDs        []int64
	CompanyIDs           []int64
	LLMProfileIDs        []int64
	TimeoutSeconds       int
	PlanHeartbeatSeconds int
	// PlanQuietMode is the per-task quiet-mode switch; nil = default on (#86), off
	// for a ctf task.
	PlanQuietMode *bool
	// CoverageEnabled is the "asset coverage" feature switch; nil=default on (true), letting
	// creation paths that do not care about the switch (orchestration spawn, old API) keep the
	// original behavior. Only web task creation can explicitly pass false to turn it off.
	CoverageEnabled *bool
	// TaskMode selects "goal" (default) or "coverage" (Active-SLAM frontier gating).
	TaskMode string
	// WorkerMemoryProfile selects the task worker memory profile (standard|heavy).
	WorkerMemoryProfile string
	CoverageProfile     string
	CoverageRiskClasses []string
	// InterceptRules are task-level asset interception rules, written into task_intercept_rules in the same transaction as the task at creation.
	InterceptRules []TaskInterceptRuleInput
	Credentials    []TaskCredentialInput
	// LLMRotate enables per-intent round-robin rotation of the task's LLM chain
	// heads (#85): each claimed worker intent runs on the next profile in the
	// chain instead of the single active head. nil = off (default), preserving
	// the ordered-failover semantics.
	LLMRotate *bool
	// TargetGate controls the approval gate for asset targets. When nil, it
	// defaults ON for any task with a scope (CompanyIDs or InterceptRules) and
	// OFF for unscoped tasks; pass an explicit false pointer to opt out.
	TargetGate *bool
	// Turbo starts the task in Turbo mode. It is explicit: false (default)
	// leaves every approval request to an operator. TurboChangedBy and
	// TurboClientIP name who asked for it, for the task activity.
	Turbo          bool
	TurboChangedBy string
	TurboClientIP  string
	// Identity is what every request of the task carries, as JSON; empty = nothing.
	Identity []byte
	// CompanyScopeByAgent marks CompanyIDs supplied by an LLM orchestration tool
	// (spawn_task) rather than an authenticated operator. The link is inserted
	// approved_by_operator=false (coverage-only), except for a company whose
	// whole scope inventory the operator approved AND to which the calling
	// task itself holds an operator-approved link (CompanyScopeCallerID): that
	// standing consent is inherited, so chat-spawned tasks stop starting with
	// an empty allowlist against companies the operator configured (#830)
	// while the caller boundary keeps the agent from self-widening reach
	// (#841).
	CompanyScopeByAgent bool
	// CompanyScopeCallerID is the id of the task running spawn_task when
	// CompanyScopeByAgent is set (0 = no task caller: chat session or direct
	// API use). Standing company consent is inherited only for companies the
	// caller task itself holds operator-approved links to; with no task caller
	// nothing is auto-approved (#841, review 6154399166).
	CompanyScopeCallerID int64
	// StartedBy and StartedByRole name the AutoAR user the task runs for; empty
	// without AutoAR.
	StartedBy     string
	StartedByRole string
	// Workers is how many workers the task may have at once; 0 = the global setting.
	Workers int
	// Launch holds the opt-in launch settings, stored with the origin node.
	Launch TaskLaunchOptions
}

// CreateTaskWithOptions creates an exploration, task, direct source relations,
// and the ordered task LLM chain in one transaction.
func (d *DB) CreateTaskWithOptions(description, goal string, opts TaskCreateOptions) (*Task, error) {
	return d.CreateTaskWithContext(context.Background(), description, goal, opts)
}

func (d *DB) CreateTaskWithContext(ctx context.Context, description, goal string, opts TaskCreateOptions) (*Task, error) {
	if len(opts.SourceTaskIDs) > MaxTaskSourceCount {
		return nil, fmt.Errorf("too many source tasks: got %d, maximum is %d", len(opts.SourceTaskIDs), MaxTaskSourceCount)
	}
	companyIDs, err := NormalizeTaskCompanyIDs(opts.CompanyIDs)
	if err != nil {
		return nil, err
	}
	opts.CompanyIDs = companyIDs
	raw, err := d.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer raw.Rollback()
	tx := taskCreationTx{Tx: raw, ctx: ctx}
	var expID int64
	if err := tx.QueryRow(`INSERT INTO explorations(description, goal) VALUES ($1,$2) RETURNING id`, description, goal).Scan(&expID); err != nil {
		return nil, err
	}
	// origin fact: the exploration graph's root, a KindFact node (state='origin')
	// holding the original task description. Goals/intents/findings descend from
	// it, and the seeded target asset is anchored to it as lineage (the asset graph
	// is global and shared, not isolated per task). Being a fact (not a special 'begin' kind) lets every
	// intent uniformly connect to a fact node, including the first ones.
	originPayload, _ := json.Marshal(struct {
		Summary     string `json:"summary"`
		Description string `json:"description"`
		Goal        string `json:"goal"`
		TaskLaunchOptions
	}{"Task origin: " + description + "; Goal: " + goal, description, goal, opts.Launch})
	if _, err := tx.Exec(`
INSERT INTO exploration_nodes(exploration_id, kind, payload, priority, state, origin)
VALUES ($1, 'fact', $2, 0, 'origin', 'system')`, expID, string(originPayload)); err != nil {
		return nil, err
	}
	if opts.TimeoutSeconds < 0 {
		opts.TimeoutSeconds = 0
	}
	opts.PlanHeartbeatSeconds = NormalizePlanHeartbeat(opts.PlanHeartbeatSeconds)
	workerMemoryProfile, err := NormalizeWorkerMemoryProfile(opts.WorkerMemoryProfile)
	if err != nil {
		return nil, err
	}
	opts.WorkerMemoryProfile = workerMemoryProfile
	taskMode, coverageProfile, coverageRiskClasses, err := NormalizeTaskModeAndCoverage(opts.TaskMode, opts.CoverageProfile, opts.CoverageRiskClasses)
	if err != nil {
		return nil, err
	}
	coverageEnabled := taskMode != TaskModeCTF
	if opts.CoverageEnabled != nil {
		coverageEnabled = *opts.CoverageEnabled
	}
	if taskMode == TaskModeCoverage {
		coverageEnabled = true
	}
	riskClassesJSON, _ := json.Marshal(coverageRiskClasses)
	if len(coverageRiskClasses) == 0 {
		riskClassesJSON = []byte("[]")
	}
	var categoryName string
	if opts.CategoryID != nil {
		if *opts.CategoryID <= 0 {
			return nil, fmt.Errorf("%w: category id must be positive", ErrTaskCategoryInvalid)
		}
		if err := tx.QueryRow(`SELECT name FROM task_categories WHERE id=$1`, *opts.CategoryID).Scan(&categoryName); err != nil {
			if err == sql.ErrNoRows {
				return nil, ErrTaskCategoryNotFound
			}
			return nil, err
		}
	}
	var active *int64
	if len(opts.LLMProfileIDs) > 0 {
		id := opts.LLMProfileIDs[0]
		active = &id
	}
	quietMode := taskMode != TaskModeCTF
	if opts.PlanQuietMode != nil {
		quietMode = *opts.PlanQuietMode
	}
	t := &Task{
		Name: opts.Name, CategoryID: opts.CategoryID, CategoryName: categoryName,
		Description: description, Goal: goal, ExplorationID: expID,
		LLMProfileID: active, ActiveLLMProfileID: active,
		LLMProfileIDs:  append([]int64(nil), opts.LLMProfileIDs...),
		SourceTaskIDs:  append([]int64(nil), opts.SourceTaskIDs...),
		CompanyIDs:     append([]int64(nil), opts.CompanyIDs...),
		TimeoutSeconds: opts.TimeoutSeconds, PlanHeartbeatSeconds: opts.PlanHeartbeatSeconds,
		PlanQuietMode:       quietMode,
		CoverageEnabled:     coverageEnabled,
		TaskMode:            taskMode,
		WorkerMemoryProfile: opts.WorkerMemoryProfile,
		CoverageProfile:     coverageProfile,
		CoverageRiskClasses: coverageRiskClasses,
		StartedBy:           opts.StartedBy,
		StartedByRole:       opts.StartedByRole,
		Workers:             opts.Workers,
	}
	rotate := false
	if opts.LLMRotate != nil {
		rotate = *opts.LLMRotate
	}
	t.LLMRotate = rotate
	hasScope := len(opts.CompanyIDs) > 0 || len(opts.InterceptRules) > 0
	targetGateOptOut := false
	if opts.TargetGate != nil {
		t.TargetGate = *opts.TargetGate
		targetGateOptOut = !*opts.TargetGate
	} else {
		t.TargetGate = hasScope
	}
	if err := tx.QueryRow(`
INSERT INTO tasks(name, category_id, description, goal, exploration_id, llm_profile_id, active_llm_profile_id, timeout_seconds, plan_heartbeat_seconds, plan_quiet_mode, coverage_enabled, llm_rotate, target_gate, target_gate_opt_out, task_mode, worker_memory_profile, coverage_profile, coverage_risk_classes, turbo)
VALUES ($1,$2,$3,$4,$5,$6,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18)
RETURNING id, status, paused, created_at`, opts.Name, opts.CategoryID, description, goal, expID, active, opts.TimeoutSeconds, opts.PlanHeartbeatSeconds, quietMode, coverageEnabled, rotate, t.TargetGate, targetGateOptOut, taskMode, opts.WorkerMemoryProfile, coverageProfile, string(riskClassesJSON), opts.Turbo).Scan(&t.ID, &t.Status, &t.Paused, &t.CreatedAt); err != nil {
		return nil, err
	}
	t.Turbo = opts.Turbo
	if opts.StartedBy != "" || opts.StartedByRole != "" || opts.Workers != 0 {
		if _, err := tx.Exec(`UPDATE tasks SET started_by=$2, started_by_role=$3, workers=$4 WHERE id=$1`, t.ID, opts.StartedBy, opts.StartedByRole, opts.Workers); err != nil {
			return nil, err
		}
	}
	if len(opts.Identity) > 0 {
		if _, err := tx.Exec(`UPDATE tasks SET identity=$2 WHERE id=$1`, t.ID, string(opts.Identity)); err != nil {
			return nil, err
		}
	}
	if t.Turbo {
		// A task created in Turbo mode records who asked for it, like a switch
		// made later through the API.
		if err := recordTurboChange(d, tx, expID, t.ID, false, true, opts.TurboChangedBy, opts.TurboClientIP); err != nil {
			return nil, err
		}
	}
	if err := insertTaskRelations(tx, t.ID, opts.SourceTaskIDs); err != nil {
		return nil, err
	}
	if err := insertTaskCompanies(tx, t.ID, opts.CompanyIDs, !opts.CompanyScopeByAgent, opts.CompanyScopeCallerID); err != nil {
		return nil, err
	}
	if err := insertTaskLLMProfiles(tx, t.ID, opts.LLMProfileIDs); err != nil {
		return nil, err
	}
	if err := insertTaskInterceptRules(tx, t.ID, opts.InterceptRules); err != nil {
		return nil, err
	}
	if t.Turbo {
		if err := promoteTaskScopeForTurboTx(tx, t.ID); err != nil {
			return nil, err
		}
	}
	if len(opts.Credentials) > 0 {
		// upsertTaskCredential seals passwords with the active secret box before
		// inserting. A key rotation locks task_credentials, reseals the visible
		// rows, and only then publishes the new box (RotateSecretKey). Hold the
		// rotation mutex shared through commit so this transaction never seals
		// under a box the rotation is about to retire — the same guard proxyPoolTx
		// uses, which keeps creation-time ciphertext readable by later openSecret
		// and re-rotatable. Take ROW EXCLUSIVE before sealing so a rotation (which
		// takes the conflicting SHARE ROW EXCLUSIVE) still orders against these
		// inserts, without blocking unrelated tasks' credential writes that already
		// hold ROW EXCLUSIVE.
		secretKeyMu.RLock()
		defer secretKeyMu.RUnlock()
		if _, err := tx.Exec(`LOCK TABLE task_credentials IN ROW EXCLUSIVE MODE`); err != nil {
			return nil, fmt.Errorf("lock task_credentials: %w", err)
		}
	}
	for _, credential := range opts.Credentials {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if _, err := upsertTaskCredential(ctx, tx, t.ID, credential); err != nil {
			return nil, fmt.Errorf("create task credential: %w", err)
		}
	}
	if len(opts.LLMProfileIDs) == 0 {
		t.LLMFailoverState = "default"
	} else {
		t.LLMFailoverState = "ready"
	}
	return t, tx.Commit()
}

// taskCreationTx binds the request deadline to each statement, including
// advisory lock waits inside shared scope and Turbo helpers.
type taskCreationTx struct {
	*sql.Tx
	ctx context.Context
}

func (q taskCreationTx) Exec(query string, args ...any) (sql.Result, error) {
	return q.ExecContext(q.ctx, query, args...)
}

func (q taskCreationTx) Query(query string, args ...any) (*sql.Rows, error) {
	return q.QueryContext(q.ctx, query, args...)
}

func (q taskCreationTx) QueryRow(query string, args ...any) *sql.Row {
	return q.QueryRowContext(q.ctx, query, args...)
}

func insertTaskCompanies(tx scopeQuerier, taskID int64, companyIDs []int64, approvedByOperator bool, callerTaskID int64) error {
	if len(companyIDs) == 0 {
		return nil
	}
	// Company scope edits rebuild assets.company_id. Serialize the creation-time
	// snapshot with those edits so the task sees one committed attribution state.
	if err := lockCompanyScopeMutation(tx); err != nil {
		return err
	}
	src := "manual"
	if !approvedByOperator {
		src = "agent"
	}
	// #830: migration 0025 made each company-scope row an explicit operator
	// decision, so a company whose whole inventory is operator-approved carries
	// standing operator consent. An LLM-selected company of that kind grants
	// nothing new at spawn: its task link is inserted approved and its grant
	// frozen, exactly as an operator selection would, and chat-spawned tasks
	// stop starting with an empty allowlist against a company the operator
	// configured. A company holding any agent-written (unapproved) row, or with
	// no scope rows at all, stays coverage-only: add_company_scope and invented
	// ids still cannot self-grant. Provenance is kept either way: source stays
	// agent, the approval column records who consented.
	// #841 review 6154399166 adds the trust boundary: that consent only flows
	// to a child through a caller that already reaches the company, so an
	// agent spawn inherits only within the calling task's operator-approved
	// companies, and a spawn with no task caller (chat session, direct API)
	// inherits nothing silently.
	var inherited []int64
	if !approvedByOperator {
		var err error
		inherited, err = companiesInheritableByCallerTx(tx, companyIDs, callerTaskID)
		if err != nil {
			return err
		}
	}
	grantIDs := companyIDs
	if !approvedByOperator {
		grantIDs = inherited
	}
	if grantIDs == nil {
		grantIDs = []int64{}
	}
	var inserted int
	err := tx.QueryRow(`
WITH requested(company_id, position) AS (
    SELECT company_id, position
    FROM unnest($2::bigint[]) WITH ORDINALITY AS requested(company_id, position)
), inserted AS (
    INSERT INTO task_scope(task_id, kind, company_id, source, reason, approved_by_operator)
    SELECT $1, 'company', companies.id, $3, 'associated with company at task creation',
           $4::boolean OR requested.company_id = ANY($5::bigint[])
    FROM requested
    JOIN companies ON companies.id=requested.company_id
    ORDER BY requested.position
    RETURNING company_id
)
SELECT count(*) FROM inserted`, taskID, companyIDs, src, approvedByOperator, grantIDs).Scan(&inserted)
	if err != nil {
		return err
	}
	if inserted != len(companyIDs) {
		return fmt.Errorf("%w: one or more companies do not exist", ErrTaskCompanyNotFound)
	}

	// Updating task_ids fires sync_task_asset_links, which first creates generic
	// source rows. The provenance upsert must therefore run afterwards so the
	// company name and creation-time reason remain visible to operators.
	if _, err := tx.Exec(`
UPDATE assets
SET task_ids=CASE
    WHEN $1=ANY(task_ids) THEN task_ids
    ELSE array_append(task_ids, $1)
END
WHERE company_id=ANY($2::bigint[])`, taskID, companyIDs); err != nil {
		return err
	}
	if _, err := tx.Exec(`
INSERT INTO task_asset_links(task_id, asset_id, source, source_summary)
SELECT $1, asset.id, $3, 'associated with company at task creation: ' || company.name
FROM assets asset
JOIN companies company ON company.id=asset.company_id
WHERE asset.company_id=ANY($2::bigint[])
  AND $1=ANY(asset.task_ids)
ON CONFLICT (task_id, asset_id) DO UPDATE
SET source=EXCLUDED.source,
    source_summary=EXCLUDED.source_summary,
    source_node_id=NULL`, taskID, companyIDs, taskCompanyAssetSource); err != nil {
		return err
	}
	if len(grantIDs) > 0 {
		// Freeze the company inventory this operator decision covers: the
		// sandbox proxy reads the snapshot, not live company_scope/assets. For
		// an agent spawn that is only the inherited companies; the snapshot
		// itself copies 0025-approved rows only.
		if err := snapshotCompanyEgress(tx, taskID, grantIDs); err != nil {
			return err
		}
	}
	return nil
}

// companiesInheritableByCallerTx returns the requested companies whose egress
// inheritance is consented twice over: the company's company_scope inventory
// exists and is entirely operator-approved (the company-level consent
// migration 0025 introduced), AND the calling task holds its own
// operator-approved link to that company (#841, review 6154399166). Selecting
// such a company at spawn introduces no address the operator has not already
// approved for it and no reach the caller did not already have; companies
// without scope rows (an id the LLM invented, or an empty inventory),
// companies holding any unapproved row, and companies the caller cannot reach
// are excluded - promoting those would let the agent widen its own sandbox. A
// callerTaskID of 0 (chat session, direct API) inherits nothing: the child
// starts coverage-only until the operator confirms the link on the task scope.
func companiesInheritableByCallerTx(tx scopeQuerier, companyIDs []int64, callerTaskID int64) ([]int64, error) {
	if len(companyIDs) == 0 || callerTaskID <= 0 {
		return nil, nil
	}
	rows, err := tx.Query(`
SELECT ids.id
FROM unnest($1::bigint[]) AS ids(id)
WHERE EXISTS (SELECT 1 FROM company_scope cs WHERE cs.company_id = ids.id)
  AND NOT EXISTS (SELECT 1 FROM company_scope cs
                  WHERE cs.company_id = ids.id
                    AND cs.approved_by_operator IS DISTINCT FROM TRUE)
  AND EXISTS (SELECT 1 FROM task_scope ts
              WHERE ts.task_id = $2
                AND ts.kind = 'company'
                AND ts.company_id = ids.id
                AND ts.approved_by_operator IS TRUE
                AND ts.source = 'manual')
ORDER BY ids.id`, companyIDs, callerTaskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

func insertTaskRelations(tx scopeQuerier, taskID int64, sourceIDs []int64) error {
	seen := map[int64]bool{}
	for _, sourceID := range sourceIDs {
		if sourceID <= 0 || sourceID == taskID || seen[sourceID] {
			return fmt.Errorf("invalid or duplicate source task id %d", sourceID)
		}
		seen[sourceID] = true
		res, err := tx.Exec(`INSERT INTO task_relations(task_id, source_task_id)
SELECT $1, id FROM tasks WHERE id=$2 AND deleted_at IS NULL`, taskID, sourceID)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return fmt.Errorf("source task %d not found", sourceID)
		}
	}
	return nil
}

func insertTaskLLMProfiles(tx scopeQuerier, taskID int64, profileIDs []int64) error {
	seen := map[int64]bool{}
	for position, profileID := range profileIDs {
		if profileID <= 0 || seen[profileID] {
			return fmt.Errorf("invalid or duplicate LLM profile id %d", profileID)
		}
		seen[profileID] = true
		if _, err := tx.Exec(`INSERT INTO task_llm_profiles(task_id, profile_id, position) VALUES ($1,$2,$3)`, taskID, profileID, position); err != nil {
			return err
		}
	}
	return nil
}

const taskCols = `id, COALESCE(name,''), category_id,
COALESCE((SELECT category.name FROM task_categories category WHERE category.id=tasks.category_id),''),
description, goal, exploration_id, status, paused, queued, queued_at, COALESCE(queue_mode,''), llm_profile_id, active_llm_profile_id, COALESCE(parent_ref,''), pinned_at, created_at, completed_at, COALESCE(timeout_seconds,0), COALESCE(plan_heartbeat_seconds,300), COALESCE(plan_quiet_mode,true), COALESCE(coverage_enabled,true), COALESCE(llm_rotate,false), first_run_at, deadline_at, target_gate, COALESCE(task_mode,'goal'), COALESCE(worker_memory_profile,'standard'), COALESCE(coverage_profile,''), COALESCE(coverage_risk_classes,'[]'::jsonb), turbo, started_by, started_by_role, pause_reason, workers`

func scanTask(sc interface{ Scan(...any) error }) (*Task, error) {
	var t Task
	var rawRiskClasses []byte
	if err := sc.Scan(&t.ID, &t.Name, &t.CategoryID, &t.CategoryName, &t.Description, &t.Goal, &t.ExplorationID, &t.Status, &t.Paused, &t.Queued, &t.QueuedAt, &t.QueueMode, &t.LLMProfileID, &t.ActiveLLMProfileID, &t.ParentRef, &t.PinnedAt, &t.CreatedAt, &t.CompletedAt, &t.TimeoutSeconds, &t.PlanHeartbeatSeconds, &t.PlanQuietMode, &t.CoverageEnabled, &t.LLMRotate, &t.FirstRunAt, &t.DeadlineAt, &t.TargetGate, &t.TaskMode, &t.WorkerMemoryProfile, &t.CoverageProfile, &rawRiskClasses, &t.Turbo, &t.StartedBy, &t.StartedByRole, &t.PauseReason, &t.Workers); err != nil {
		return nil, err
	}
	if len(rawRiskClasses) > 0 {
		_ = json.Unmarshal(rawRiskClasses, &t.CoverageRiskClasses)
	}
	if t.TaskMode == "" {
		t.TaskMode = TaskModeGoal
	}
	if t.WorkerMemoryProfile == "" {
		t.WorkerMemoryProfile = WorkerMemoryProfileStandard
	}
	t.Pinned = t.PinnedAt != nil
	return &t, nil
}

// TaskIdentity is what every request of a task carries, as JSON.
func (d *DB) TaskIdentity(id int64) ([]byte, error) {
	var raw []byte
	err := d.QueryRow(`SELECT identity FROM tasks WHERE id=$1`, id).Scan(&raw)
	return raw, err
}

// SetParentRef records a task's parent task id (orchestration agent spawn_task association).
func (d *DB) SetParentRef(id int64, parentRef string) error {
	_, err := d.Exec(`UPDATE tasks SET parent_ref=NULLIF($2,'') WHERE id=$1`, id, parentRef)
	return err
}

// ListTasks returns alive tasks with pinned tasks first, then newest ids.
func (d *DB) ListTasks() ([]*Task, error) {
	// id is a BIGSERIAL, so tasks created at the same instant still have a stable, unique order.
	rows, err := d.Query(`SELECT ` + taskCols + ` FROM tasks WHERE deleted_at IS NULL
ORDER BY (pinned_at IS NOT NULL) DESC, pinned_at DESC NULLS LAST, id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Task
	for rows.Next() {
		t, err := scanTask(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows.Close()
	if err := d.hydrateTasksContext(out); err != nil {
		return nil, err
	}
	return out, nil
}

// TaskPatch updates task list metadata without changing execution state.
type TaskPatch struct {
	Name   *string
	Pinned *bool
	// PlanQuietMode flips the per-task quiet-mode switch (#86); nil = leave unchanged.
	PlanQuietMode *bool
	// TargetGate flips the per-task target-gate opt-in; nil = leave unchanged.
	TargetGate *bool
	// Turbo flips the per-task Turbo mode; nil = leave unchanged.
	Turbo     *bool
	ChangedBy string
	ClientIP  string
}

// UpdateTaskDescription replaces a task's description. Files attached in the
// new-task form are staged before the task exists, so the description carries a
// staging path; at creation they are promoted into the task's run directory and
// the stored description has to follow them.
// UpdateTaskDescription rewrites a task's description. The exploration root
// carries the same text, written from the description at creation, and the
// planner and worker projections read it from there (ExplorationStore.Root), so
// a description that changed in one table only would leave those readers with
// the old text. Both are updated in one transaction.
func (d *DB) UpdateTaskDescription(id int64, description string) error {
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`UPDATE tasks SET description=$2 WHERE id=$1`, id, description); err != nil {
		return err
	}
	if _, err := tx.Exec(`UPDATE explorations SET description=$2 WHERE id=(SELECT exploration_id FROM tasks WHERE id=$1)`, id, description); err != nil {
		return err
	}
	return tx.Commit()
}

// UpdateTask applies a metadata patch and records target gate and Turbo mode
// changes in task activity.
// Re-pinning an already pinned task preserves its original position.
func (d *DB) UpdateTask(id int64, patch TaskPatch) (*Task, error) {
	if patch.TargetGate == nil && patch.Turbo == nil {
		return updateTask(d, id, patch)
	}
	tx, err := d.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	// Lock the row so concurrent patches record the value they actually replace.
	// The Turbo decisions lock the same row, so a switch off that commits here is
	// never followed by an automatic decision.
	var before, turboBefore bool
	err = tx.QueryRow(`SELECT target_gate, turbo FROM tasks WHERE id=$1 AND deleted_at IS NULL FOR UPDATE`, id).Scan(&before, &turboBefore)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if patch.Turbo != nil {
		// A Turbo switch also orders itself after in-flight Turbo scope
		// decisions on this task (turboCovers); the row lock above comes first,
		// as on every path that takes both.
		if err := lockTaskScopeDecisions(context.Background(), tx, id); err != nil {
			return nil, err
		}
	}
	task, err := updateTask(tx, id, patch)
	if err != nil || task == nil {
		return nil, err
	}
	if before != task.TargetGate {
		metadata, err := json.Marshal(map[string]any{
			"task_id": id, "changed_by": patch.ChangedBy, "client_ip": patch.ClientIP,
			"before": before, "after": task.TargetGate,
		})
		if err != nil {
			return nil, err
		}
		_, err = d.Exploration(task.ExplorationID).appendActivity(tx, Activity{
			Worker: "system", Kind: "target_gate_changed",
			Summary:  fmt.Sprintf("Target gate changed from %t to %t", before, task.TargetGate),
			Metadata: metadata,
		})
		if err != nil {
			return nil, err
		}
	}
	if turboBefore != task.Turbo {
		if err := recordTurboChange(d, tx, task.ExplorationID, id, turboBefore, task.Turbo, patch.ChangedBy, patch.ClientIP); err != nil {
			return nil, err
		}
	}
	if patch.Turbo != nil && *patch.Turbo {
		if err := promoteTaskScopeForTurboTx(tx, id); err != nil {
			return nil, err
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return task, nil
}

// recordTurboChange appends the task activity of a Turbo mode switch: who
// switched it and from where, in the transaction that commits the switch.
func recordTurboChange(d *DB, tx queryRower, explorationID, taskID int64, before, after bool, changedBy, clientIP string) error {
	metadata, err := json.Marshal(map[string]any{
		"task_id": taskID, "changed_by": changedBy, "client_ip": clientIP,
		"before": before, "after": after,
	})
	if err != nil {
		return err
	}
	_, err = d.Exploration(explorationID).appendActivity(tx, Activity{
		Worker: "system", Kind: "turbo_changed",
		Summary:  fmt.Sprintf("Turbo mode changed from %t to %t", before, after),
		Metadata: metadata,
	})
	return err
}

func updateTask(q queryRower, id int64, patch TaskPatch) (*Task, error) {
	task, err := scanTask(q.QueryRow(`UPDATE tasks SET
	name = CASE WHEN $2::boolean THEN $3 ELSE name END,
	pinned_at = CASE
		WHEN $4::boolean IS NULL THEN pinned_at
		WHEN $4::boolean THEN COALESCE(pinned_at, now())
		ELSE NULL
	END,
	plan_quiet_mode = CASE WHEN $5::boolean THEN $6 ELSE plan_quiet_mode END,
	target_gate = CASE WHEN $7::boolean THEN $8 ELSE target_gate END,
	target_gate_opt_out = CASE WHEN $7::boolean THEN (NOT $8) ELSE target_gate_opt_out END,
	turbo = CASE WHEN $9::boolean THEN $10 ELSE turbo END
WHERE id=$1 AND deleted_at IS NULL
RETURNING `+taskCols, id, patch.Name != nil, patch.Name, patch.Pinned, patch.PlanQuietMode != nil, patch.PlanQuietMode, patch.TargetGate != nil, patch.TargetGate, patch.Turbo != nil, patch.Turbo))
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return task, nil
}

// GetTask returns one alive task (nil if not found/deleted).
func (d *DB) GetTask(id int64) (*Task, error) {
	t, err := scanTask(d.QueryRow(`SELECT `+taskCols+` FROM tasks WHERE id=$1 AND deleted_at IS NULL`, id))
	if err != nil {
		if err.Error() == "sql: no rows in result set" {
			return nil, nil
		}
		return nil, err
	}
	if err := d.hydrateTaskContext(t); err != nil {
		return nil, err
	}
	return t, nil
}

// SetPaused persists a task's paused flag.
func (d *DB) SetPaused(id int64, paused bool) error {
	_, err := d.Exec(`UPDATE tasks SET paused=$1, pause_reason='' WHERE id=$2`, paused, id)
	return err
}

// Enqueue places a task at the tail of the persistent admission queue. Repeating
// the operation while it is already queued keeps its original FIFO position.
func (d *DB) Enqueue(id int64, mode string) error {
	if mode != "bootstrap" && mode != "resume" {
		return fmt.Errorf("invalid queue mode %q", mode)
	}
	_, err := d.Exec(`UPDATE tasks
SET queued=true,
    queued_at=CASE WHEN queued THEN COALESCE(queued_at, now()) ELSE now() END,
    queue_mode=CASE
        WHEN queue_mode='bootstrap' OR $2='bootstrap' THEN 'bootstrap'
        ELSE 'resume'
    END
WHERE id=$1`, id, mode)
	return err
}

// Dequeue removes the concurrency hold. clearMode is false when a user pauses a
// queued task, preserving whether its next admission must bootstrap or resume.
func (d *DB) Dequeue(id int64, clearMode bool) error {
	_, err := d.Exec(`UPDATE tasks
SET queued=false,
    queued_at=NULL,
    queue_mode=CASE WHEN $2 THEN '' ELSE queue_mode END
WHERE id=$1`, id, clearMode)
	return err
}

// SetQueued is the compatibility helper used by older callers and tests. New
// scheduling code should use Enqueue/Dequeue so FIFO metadata is explicit.
func (d *DB) SetQueued(id int64, queued bool) error {
	if queued {
		return d.Enqueue(id, "bootstrap")
	}
	return d.Dequeue(id, true)
}

// SetStatus updates a task's lifecycle status. Entering a terminal state
// (done/failed/timeout) stamps completed_at once (COALESCE keeps the first stamp
// stable); moving back to a non-terminal state clears it, so a re-run has no stale
// finish time (and no stale end_reason).
func (d *DB) SetStatus(id int64, status string) error {
	_, err := d.Exec(`
UPDATE tasks
   SET status = $1,
       completed_at = CASE WHEN $1 IN ('done','failed','timeout') THEN COALESCE(completed_at, now()) ELSE NULL END,
       end_reason = CASE WHEN $1 IN ('done','failed','timeout') THEN end_reason ELSE '' END
 WHERE id = $2`, status, id)
	return err
}

// SetTerminalStatusGuarded sets a terminal status only when the task is NOT already
// terminal, so a completed↔timeout race resolves to the first writer (won=true).
// Returns won=false (no error) when another terminal status already stuck — the
// caller then leaves it alone. Non-terminal transitions / re-run still use SetStatus.
// endReason is stored with the status in the same statement (empty = normal end,
// EndReasonBudget = run-budget wrap-up); a losing writer stores nothing.
func (d *DB) SetTerminalStatusGuarded(id int64, status, endReason string) (won bool, err error) {
	res, err := d.Exec(`
UPDATE tasks
   SET status = $1,
       completed_at = COALESCE(completed_at, now()),
       end_reason = $3
 WHERE id = $2 AND status NOT IN ('done','failed','timeout')`, status, id, endReason)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// CompleteTaskIfGoalsSettled persists the task as done only if every goal
// is still settled (none open) at write time. Goal insertion takes a share
// lock on the task row (see AddNodeContext), so a goal created during the
// scan cannot slip past it and commit under a done task. The goal rows are locked for
// the transaction, so a concurrent proof withdrawal that reopens a goal
// either commits first (this call then sees the open goal and refuses,
// leaving the task running for another planning round) or waits until the
// completion has committed. Without the fence, a goal reopened after the
// planner read all goals as settled would still see the task persisted as
// done and its workers cancelled. Returns false, writing nothing, when a
// goal is open, the task is missing, or another terminal status already
// stuck; a task already done with settled goals reports true.
func (d *DB) CompleteTaskIfGoalsSettled(ctx context.Context, id int64) (bool, error) {
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	var expID int64
	var status string
	err = tx.QueryRowContext(ctx, `SELECT exploration_id, status FROM tasks WHERE id=$1 FOR UPDATE`, id).Scan(&expID, &status)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	rows, err := tx.QueryContext(ctx, `SELECT state FROM exploration_nodes
		WHERE exploration_id=$1 AND kind=$2 ORDER BY id FOR UPDATE`, expID, KindGoal)
	if err != nil {
		return false, err
	}
	open := false
	for rows.Next() {
		var state string
		if err := rows.Scan(&state); err != nil {
			rows.Close()
			return false, err
		}
		if state == "open" {
			open = true
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return false, err
	}
	rows.Close()
	if open {
		return false, nil
	}
	if status == "done" {
		return true, tx.Commit()
	}
	if IsTerminal(status) {
		return false, nil
	}
	if _, err := tx.ExecContext(ctx, `
UPDATE tasks
   SET status = 'done',
       completed_at = COALESCE(completed_at, now())
 WHERE id = $1`, id); err != nil {
		return false, err
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return true, nil
}

// SettleTaskTerminal persists the deadline/budget settlement outcome.
// The resource stop always lands with its end reason, but the successful
// done classification (met) is conditioned on the goal state at write
// time: the task row and goal rows are locked in the same order
// CompleteTaskIfGoalsSettled and goal reopening use, so a goal reopened
// after the final planner judged completion settles as timeout instead
// of done, and a reopen that has not committed yet waits. First
// terminal writer wins: an already-terminal task reports its existing
// status with won=false and nothing is written.
func (d *DB) SettleTaskTerminal(ctx context.Context, id int64, met bool, endReason string) (status string, won bool, err error) {
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return "", false, err
	}
	defer tx.Rollback()
	var expID int64
	err = tx.QueryRowContext(ctx, `SELECT exploration_id, status FROM tasks WHERE id=$1 FOR UPDATE`, id).Scan(&expID, &status)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	if IsTerminal(status) {
		return status, false, tx.Commit()
	}
	status = "timeout"
	if met {
		rows, err := tx.QueryContext(ctx, `SELECT state FROM exploration_nodes
			WHERE exploration_id=$1 AND kind=$2 ORDER BY id FOR UPDATE`, expID, KindGoal)
		if err != nil {
			return "", false, err
		}
		open := false
		for rows.Next() {
			var state string
			if err := rows.Scan(&state); err != nil {
				rows.Close()
				return "", false, err
			}
			if state == "open" {
				open = true
			}
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return "", false, err
		}
		rows.Close()
		if !open {
			status = "done"
		}
	}
	if _, err := tx.ExecContext(ctx, `
UPDATE tasks
   SET status = $2,
       completed_at = COALESCE(completed_at, now()),
       end_reason = $3
 WHERE id = $1`, id, status, endReason); err != nil {
		return "", false, err
	}
	if err := tx.Commit(); err != nil {
		return "", false, err
	}
	return status, true, nil
}

// ClearRunEndReason drops the end_reason of a task that is running again (a
// revived run). A terminal task keeps its reason.
func (d *DB) ClearRunEndReason(id int64) error {
	_, err := d.Exec(`UPDATE tasks SET end_reason='' WHERE id=$1 AND end_reason<>'' AND status NOT IN ('done','failed','timeout')`, id)
	return err
}

// StampFirstRun records a task's first-real-run moment and computes its absolute
// deadline (= now + timeoutSeconds). Idempotent: only stamps when first_run_at is
// still NULL, so restarts / re-entries keep the original clock. timeoutSeconds<=0
// leaves deadline_at NULL (no limit). Returns the resulting deadline (nil = unlimited/unchanged).
func (d *DB) StampFirstRun(id int64, timeoutSeconds int) (*time.Time, error) {
	var deadline *time.Time
	err := d.QueryRow(`
UPDATE tasks
   SET first_run_at = COALESCE(first_run_at, now()),
       deadline_at  = CASE
           WHEN first_run_at IS NOT NULL THEN deadline_at            -- already stamped: leave it
           WHEN $2 > 0 THEN now() + make_interval(secs => $2)
           ELSE NULL END
 WHERE id = $1
 RETURNING deadline_at`, id, timeoutSeconds).Scan(&deadline)
	return deadline, err
}

// DeleteTask preserves the historical behavior: remove the task and its
// exploration subgraph while retaining global assets.
func (d *DB) DeleteTask(id int64) error {
	_, err := d.DeleteTaskCascade(id, false, false)
	return err
}

// DeleteTaskCascade hard-deletes a task and its exploration subgraph
// (nodes/edges/activity via ON DELETE CASCADE). Optional standalone findings and
// assets owned only by this task are deleted in the same transaction; shared
// assets are retained and only have this task id detached. deleteLLMRecords is
// optional to preserve callers of the original two-option API.
func (d *DB) DeleteTaskCascade(id int64, deleteAssets, deleteFindings bool, deleteLLMRecords ...bool) (TaskDeleteResult, error) {
	deleteRecords := len(deleteLLMRecords) > 0 && deleteLLMRecords[0]
	return d.DeleteTaskCascadePrepared(id, deleteAssets, deleteFindings, deleteRecords, nil)
}

// DeleteTaskCascadePrepared coordinates reversible external deletion with the
// PostgreSQL cascade. When prepare is non-nil, host ownership is resolved and
// prepare is invoked inside this transaction while asset and anchor writers are
// excluded. The locks remain held through commit, closing the window where a
// host could become shared after its traffic had already been staged.
//
// prepare must only stage reversible work. Any returned error or later database
// error rolls PostgreSQL back; the caller remains responsible for rolling back
// external work that its callback staged successfully.
func (d *DB) DeleteTaskCascadePrepared(
	id int64,
	deleteAssets, deleteFindings, deleteLLMRecords bool,
	prepare func(TaskDeletePreparation) error,
) (TaskDeleteResult, error) {
	var result TaskDeleteResult
	tx, err := d.Begin()
	if err != nil {
		return result, err
	}
	defer tx.Rollback()
	var expID int64
	if err := tx.QueryRow(`SELECT exploration_id FROM tasks WHERE id=$1 FOR UPDATE`, id).Scan(&expID); err != nil {
		if err == sql.ErrNoRows {
			return result, nil // already gone
		}
		return result, err
	}

	// SHARE ROW EXCLUSIVE conflicts with every INSERT/UPDATE/DELETE on these
	// tables and with another coordinated deletion. Taking both in one fixed order
	// prevents phantoms (a distinct asset row for the same host) as well as new
	// ownership/anchor references until the deletion transaction commits.
	if deleteAssets || prepare != nil {
		if _, err := tx.Exec(`LOCK TABLE assets, exploration_anchors IN SHARE ROW EXCLUSIVE MODE`); err != nil {
			return result, err
		}
	}
	if prepare != nil {
		hosts, err := hostsForTaskDeletion(tx, id, expID)
		if err != nil {
			return result, err
		}
		if err := prepare(TaskDeletePreparation{
			ExplorationID: expID,
			TrafficHosts:  hosts,
		}); err != nil {
			return result, err
		}
	}
	if deleteAssets {
		// Ownership is the union of explicit task_ids and this exploration's anchors.
		// An asset is deletable only when no other live task references it through
		// either mechanism. This covers legacy anchor-only seeds without destroying
		// evidence anchored by another task.
		res, err := tx.Exec(`
WITH candidate_assets AS (
  SELECT id FROM assets WHERE $1 = ANY(task_ids)
  UNION
  SELECT ea.asset_id
  FROM exploration_anchors ea
  JOIN exploration_nodes n ON n.id=ea.node_id
  WHERE n.exploration_id=$2
),
deletable AS (
  SELECT a.id
  FROM assets a
  JOIN candidate_assets c ON c.id=a.id
  WHERE NOT EXISTS (
    SELECT 1 FROM tasks t
    WHERE t.id<>$1 AND t.deleted_at IS NULL AND t.id=ANY(a.task_ids)
  ) AND NOT EXISTS (
    SELECT 1
    FROM exploration_anchors ea
    JOIN exploration_nodes n ON n.id=ea.node_id
    JOIN tasks t ON t.exploration_id=n.exploration_id
    WHERE ea.asset_id=a.id AND t.id<>$1 AND t.deleted_at IS NULL
  )
)
DELETE FROM assets a USING deletable d WHERE a.id=d.id`, id, expID)
		if err != nil {
			return result, err
		}
		result.AssetsDeleted, _ = res.RowsAffected()

		res, err = tx.Exec(`UPDATE assets SET task_ids = array_remove(task_ids, $1) WHERE $1 = ANY(task_ids)`, id)
		if err != nil {
			return result, err
		}
		result.AssetsDetached, _ = res.RowsAffected()
	}
	if deleteFindings {
		res, err := tx.Exec(`DELETE FROM findings WHERE task_id = $1`, id)
		if err != nil {
			return result, err
		}
		result.FindingsDeleted, _ = res.RowsAffected()
	}
	if deleteLLMRecords {
		res, err := tx.Exec(`DELETE FROM llm_records WHERE COALESCE(task_id,'')=$1`, strconv.FormatInt(id, 10))
		if err != nil {
			return result, err
		}
		result.LLMRecordsDeleted, _ = res.RowsAffected()
	}
	// llm_usage (the token metering ledger) is intentionally NOT deleted with the
	// task — it is kept as historical accounting even after the task is gone.
	// Target pins and approval rows are kept as history too: the pins are revoked,
	// the open target requests settled, in this transaction.
	if err := revokeTaskPins(tx, id); err != nil {
		return result, err
	}
	if err := settleTaskTargetRequests(tx, id); err != nil {
		return result, err
	}
	if err := deleteCoverageEpochs(tx, id); err != nil {
		return result, err
	}
	if _, err := tx.Exec(`DELETE FROM tasks WHERE id=$1`, id); err != nil {
		return result, err
	}
	if _, err := tx.Exec(`DELETE FROM explorations WHERE id=$1`, expID); err != nil {
		return result, err
	}
	return result, tx.Commit()
}

var (
	ErrTaskNotFound         = errors.New("task not found")
	ErrTaskTerminal         = errors.New("task is terminal")
	ErrTaskTimeoutUnbounded = errors.New("task has no timeout configured")
)

// ExtendTaskTimeout increases timeout_seconds and pushes deadline_at forward by
// addSeconds (or sets deadline_at to now + addSeconds if the task already started)
// for a non-terminal, bounded task. While the task is paused its clock stands at
// paused_at: resuming credits the whole pause back onto deadline_at, so counting
// from now() here would add the pause a second time.
func (d *DB) ExtendTaskTimeout(id int64, addSeconds int) (int, *time.Time, error) {
	if addSeconds <= 0 {
		return 0, nil, fmt.Errorf("seconds must be positive")
	}
	var timeoutSeconds int
	var deadline *time.Time
	err := d.QueryRow(`
UPDATE tasks
   SET timeout_seconds = timeout_seconds + $2,
       deadline_at = CASE
           WHEN deadline_at IS NOT NULL THEN GREATEST(deadline_at, COALESCE(CASE WHEN paused THEN paused_at END, now())) + make_interval(secs => $2)
           WHEN first_run_at IS NOT NULL THEN COALESCE(CASE WHEN paused THEN paused_at END, now()) + make_interval(secs => $2)
           ELSE NULL END
 WHERE id = $1
   AND deleted_at IS NULL
   AND status NOT IN ('done','failed','timeout')
   AND timeout_seconds > 0
 RETURNING timeout_seconds, deadline_at`, id, addSeconds).Scan(&timeoutSeconds, &deadline)
	if errors.Is(err, sql.ErrNoRows) {
		var status string
		var currentTimeout int
		qErr := d.QueryRow(`SELECT status, timeout_seconds FROM tasks WHERE id = $1 AND deleted_at IS NULL`, id).Scan(&status, &currentTimeout)
		if errors.Is(qErr, sql.ErrNoRows) {
			return 0, nil, ErrTaskNotFound
		}
		if qErr != nil {
			return 0, nil, qErr
		}
		if IsTerminal(status) {
			return 0, nil, ErrTaskTerminal
		}
		if currentTimeout <= 0 {
			return 0, nil, ErrTaskTimeoutUnbounded
		}
		return 0, nil, ErrTaskTerminal
	}
	return timeoutSeconds, deadline, err
}

// ClearTaskTimeout removes the configured timeout and its absolute deadline for
// a non-terminal task so it becomes unlimited immediately. It returns
// changed=true only when the row transitioned from having a timeout or deadline
// to unlimited; calling it on an already unlimited non-terminal task returns
// changed=false, nil.
func (d *DB) ClearTaskTimeout(id int64) (bool, error) {
	res, err := d.Exec(`
UPDATE tasks
   SET timeout_seconds = 0,
       deadline_at = NULL
 WHERE id = $1
   AND deleted_at IS NULL
   AND status NOT IN ('done','failed','timeout')
   AND (timeout_seconds > 0 OR deadline_at IS NOT NULL)`, id)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	if n > 0 {
		return true, nil
	}
	var status string
	if err := d.QueryRow(`SELECT status FROM tasks WHERE id = $1 AND deleted_at IS NULL`, id).Scan(&status); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return false, ErrTaskNotFound
		}
		return false, err
	}
	if IsTerminal(status) {
		return false, ErrTaskTerminal
	}
	return false, nil
}
