package server

import (
	"encoding/json"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/cvss"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/knowledge"
	"github.com/Autumn-27/artex/llmpolicy"
	"github.com/Autumn-27/artex/traffic"
)

// DTO/serialization layer: each handler emits EXACTLY the frontend's spec shapes
// (artex/web/src/lib/types.ts). These reshape db package structs so the
// internal DB model never leaks over the API. The db structs and the frontend are
// the canonical contracts; this file maps one onto the other.

func i64s(v int64) string { return strconv.FormatInt(v, 10) }

func rfc3339(t time.Time) string { return t.Format(time.RFC3339) }

// rawString stringifies a json.RawMessage, returning "" for empty/nil so omitempty
// fields drop out.
func rawString(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	return string(raw)
}

// ---- Task (frontend "Task") ---- created_at as RFC3339, plus a derived status.
type TaskDTO struct {
	ID                  string             `json:"id"`
	ExplorationID       int64              `json:"exploration_id"`
	Name                string             `json:"name"` // optional task name; empty = unnamed
	CategoryID          *int64             `json:"category_id,omitempty"`
	CategoryName        string             `json:"category_name,omitempty"`
	Pinned              bool               `json:"pinned"`
	PinnedAt            string             `json:"pinned_at,omitempty"`
	Description         string             `json:"description"`
	Goal                string             `json:"goal"`
	GoalTruncated       bool               `json:"goal_truncated,omitempty"` // only with GET /api/tasks?goal=excerpt: goal is cut
	GoalHash            string             `json:"goal_hash,omitempty"`      // with goal_truncated: identifies the full goal
	Status              string             `json:"status"`                   // created | running | paused | done | failed
	CreatedAt           string             `json:"created_at"`
	CreatedUnix         int64              `json:"created_unix"`       // created_at as unix seconds (for run-duration calc)
	CompletedAt         string             `json:"completed_at"`       // RFC3339 finish time (done/failed); "" if unfinished
	CompletedUnix       int64              `json:"completed_unix"`     // completed_at as unix seconds (0 if unfinished)
	LastActivity        int64              `json:"last_activity_unix"` // unix seconds of the last activity (0 if none)
	Paused              bool               `json:"paused"`
	PauseReason         string             `json:"pause_reason,omitempty"` // why the engine paused the task itself
	EndReason           string             `json:"end_reason,omitempty"`   // why a task failed or the engine ended it; only in the answer for one task
	Queued              bool               `json:"queued"`
	StartedBy           string             `json:"started_by"`      // AutoAR user the task runs for; "" without AutoAR
	StartedByRole       string             `json:"started_by_role"` // admin | member
	Tokens              TokenTotalDTO      `json:"tokens"`          // whole-task token consumption
	GoalsTotal          int                `json:"goals_total"`
	GoalsMet            int                `json:"goals_met"`
	InFlight            int                `json:"in_flight"`                // number of running Workers (intents with state=running)
	Findings            FindingSeverityDTO `json:"findings"`                 // findings registered for this task (findings table, bucketed by severity)
	LLMProfileID        *int64             `json:"llm_profile_id,omitempty"` // LLM profile used for this task; nil = default
	LLMProfileIDs       []int64            `json:"llm_profile_ids"`
	ActiveLLMProfileID  *int64             `json:"active_llm_profile_id,omitempty"`
	LLMRotate           bool               `json:"llm_rotate"`
	LLMFailoverState    string             `json:"llm_failover_state"`
	LLMFailoverReason   string             `json:"llm_failover_reason,omitempty"`
	SourceTaskIDs       []string           `json:"source_task_ids"`
	ArchiveBlockedBy    string             `json:"archive_blocked_by_task_id,omitempty"`
	CompanyIDs          []int64            `json:"company_ids"`
	CoverageEnabled     bool               `json:"coverage_enabled"` // asset coverage feature switch (fixed at creation)
	TaskMode            string             `json:"task_mode"`
	WorkerMemoryProfile string             `json:"worker_memory_profile"`
	CoverageProfile     string             `json:"coverage_profile,omitempty"`
	CoverageRiskClasses []string           `json:"coverage_risk_classes,omitempty"`
	PlanQuietMode       bool               `json:"plan_quiet_mode"` // planner quiet-mode switch (#86), editable mid-run
	TargetGate          bool               `json:"target_gate"`     // approval gate for asset targets, opt-in, editable mid-run
	Turbo               bool               `json:"turbo"`           // Turbo mode: approval requests of the task are accepted automatically; on by default, editable mid-run
	AutoOpenHosts       bool               `json:"auto_open_hosts"` // AutoAR: new hosts open by themselves (autoar_open_hosts.go)
	BugHunt             bool               `json:"bug_hunt"`        // AutoAR: it leaves out what can only end in a low (autoar_bug_hunt.go)
	NoAccounts          bool               `json:"no_accounts"`     // AutoAR: the program allows no accounts (autoar_no_accounts.go)
	TimeoutSeconds      int                `json:"timeout_seconds"` // AutoAR: time limit, 0 = none; without one there is nothing to extend
	Cost                *db.HuntCost       `json:"cost,omitempty"`  // AutoAR: of its model calls (autoar_cost.go)
	// Planner recovery state; task detail only, absent without a planner_progress row.
	Planning *PlanningDTO `json:"planning,omitempty"`
}

// PlanningDTO is a task's planner_progress row: state, why, the consecutive
// failures on unchanged input, and when planning is next checked (null when
// it waits for new input or a Resume).
type PlanningDTO struct {
	State       string  `json:"state"`
	Reason      string  `json:"reason"`
	Failures    int     `json:"failures"`
	NextCheckAt *string `json:"next_check_at"`
}

func planningDTO(p db.PlanningProgress) *PlanningDTO {
	if p.State == "" {
		return nil
	}
	out := &PlanningDTO{State: p.State, Reason: p.Reason, Failures: p.Failures}
	if p.NextCheck != nil {
		next := rfc3339(*p.NextCheck)
		out.NextCheckAt = &next
	}
	return out
}

// FindingSeverityDTO is the per-severity finding count shown in the task list (critical/high/medium/low).
type FindingSeverityDTO struct {
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
}

func applyTaskArchiveBlocker(dto *TaskDTO, blockers map[int64]int64) {
	if dto == nil || len(blockers) == 0 {
		return
	}
	taskID, err := strconv.ParseInt(dto.ID, 10, 64)
	if err != nil {
		return
	}
	applyTaskArchiveBlockerID(dto, blockers[taskID])
}

// applyTaskArchiveBlockerID records dependentID as the task's archive blocker;
// 0 (nothing blocks it) leaves the DTO unchanged.
func applyTaskArchiveBlockerID(dto *TaskDTO, dependentID int64) {
	if dto == nil || dependentID <= 0 {
		return
	}
	dto.ArchiveBlockedBy = strconv.FormatInt(dependentID, 10)
}

// TokenTotalDTO is a whole-task (all agents) token aggregate.
type TokenTotalDTO struct {
	InputTokens      int `json:"input_tokens"`
	OutputTokens     int `json:"output_tokens"`
	CacheReadTokens  int `json:"cache_read_tokens"`
	CacheWriteTokens int `json:"cache_write_tokens"`
}

func tokenTotalDTO(u db.TokenUsage) TokenTotalDTO {
	return TokenTotalDTO{
		InputTokens:      u.InputTokens,
		OutputTokens:     u.OutputTokens,
		CacheReadTokens:  u.CacheReadTokens,
		CacheWriteTokens: u.CacheWriteTokens,
	}
}

func taskDTO(t *Task, status string) TaskDTO {
	lifecycle := t.lifecycleSnapshot()
	llmState := t.llmStateSnapshot()
	sourceIDs := make([]string, 0, len(lifecycle.SourceTaskIDs))
	for _, id := range lifecycle.SourceTaskIDs {
		sourceIDs = append(sourceIDs, i64s(id))
	}
	profileIDs := append(make([]int64, 0, len(llmState.ProfileIDs)), llmState.ProfileIDs...)
	return TaskDTO{
		ID:                  t.ID,
		ExplorationID:       t.ExpID,
		Name:                lifecycle.Name,
		CategoryID:          lifecycle.CategoryID,
		CategoryName:        lifecycle.CategoryName,
		Pinned:              lifecycle.PinnedAt > 0,
		PinnedAt:            completedRFC(lifecycle.PinnedAt),
		Description:         t.Description,
		Goal:                t.goalSnapshot(),
		Status:              status,
		CreatedAt:           rfc3339(time.Unix(t.CreatedAt, 0)),
		CreatedUnix:         t.CreatedAt,
		CompletedAt:         completedRFC(lifecycle.CompletedAt),
		CompletedUnix:       lifecycle.CompletedAt,
		Paused:              lifecycle.Paused,
		TimeoutSeconds:      lifecycle.TimeoutSeconds,
		PauseReason:         lifecycle.PauseReason,
		Queued:              lifecycle.Queued,
		StartedBy:           t.StartedBy,
		StartedByRole:       t.StartedByRole,
		LLMProfileID:        llmState.ProfileID,
		LLMProfileIDs:       profileIDs,
		ActiveLLMProfileID:  llmState.ActiveID,
		LLMRotate:           llmState.Rotate,
		LLMFailoverState:    llmState.FailoverState,
		LLMFailoverReason:   llmState.FailoverReason,
		SourceTaskIDs:       sourceIDs,
		CompanyIDs:          lifecycle.CompanyIDs,
		CoverageEnabled:     t.CoverageEnabled,
		TaskMode:            t.TaskMode,
		WorkerMemoryProfile: t.WorkerMemoryProfile,
		CoverageProfile:     t.CoverageProfile,
		CoverageRiskClasses: t.CoverageRiskClasses,
		PlanQuietMode:       lifecycle.PlanQuietMode,
		TargetGate:          t.targetGate.Load(),
		Turbo:               t.turbo.Load(),
	}
}

// completedRFC renders a unix completion time as RFC3339, or "" when unset (0).
func completedRFC(unix int64) string {
	if unix == 0 {
		return ""
	}
	return rfc3339(time.Unix(unix, 0))
}

// ---- TrafficExchange (frontend "TrafficExchange") ---- ts as RFC3339.
type TrafficExchangeDTO struct {
	ID          string `json:"id"`
	TS          string `json:"ts"`
	Host        string `json:"host"`
	Method      string `json:"method"`
	URL         string `json:"url"`
	Status      int    `json:"status"`
	ContentType string `json:"content_type"`
	RespLen     int    `json:"resp_len"`
	// TaskID is the sandbox task the capture chain recorded the exchange for;
	// empty for panel traffic.
	TaskID    string `json:"task_id,omitempty"`
	Rewritten bool   `json:"rewritten"`
}

func trafficDTOs(ex []traffic.ExchangeMeta) []TrafficExchangeDTO {
	out := make([]TrafficExchangeDTO, 0, len(ex))
	for _, e := range ex {
		out = append(out, TrafficExchangeDTO{
			ID:          e.ID,
			TS:          rfc3339(time.Unix(e.TS, 0)),
			Host:        e.Host,
			Method:      e.Method,
			URL:         e.URL,
			Status:      e.Status,
			ContentType: e.ContentType,
			RespLen:     e.RespLen,
			TaskID:      e.TaskID,
			Rewritten:   e.Rewritten,
		})
	}
	return out
}

// ---- TaskNode (frontend "TaskNode") — frontier, intents, exploration graph nodes ----

type TaskNodeDTO struct {
	ID           string `json:"id"`
	Type         string `json:"type"` // db Node.Kind
	Payload      string `json:"payload,omitempty"`
	Priority     int    `json:"priority"`
	State        string `json:"state"`
	Origin       string `json:"origin"`
	TS           string `json:"ts"`
	SourceTaskID string `json:"source_task_id,omitempty"`
	Inherited    bool   `json:"inherited,omitempty"`
	DeleteReason string `json:"delete_reason,omitempty"` // deletion reason when the intent is soft-deleted (state='deleted')
}

func taskNodeDTO(n *db.Node) TaskNodeDTO {
	d := TaskNodeDTO{
		ID:           i64s(n.ID),
		Type:         n.Kind,
		Payload:      rawString(n.Payload),
		DeleteReason: n.DeleteReason,
		Priority:     n.Priority,
		State:        n.State,
		Origin:       n.Origin,
		TS:           rfc3339(n.CreatedAt),
	}
	if n.SourceTaskID > 0 {
		d.SourceTaskID = i64s(n.SourceTaskID)
	}
	d.Inherited = n.Inherited
	return d
}

// GoalDTO is a goal node with its payload unpacked into text/vulnclass — the shape
// the overview "Goal Management" UI works with (vs TaskNodeDTO which carries raw payload JSON).
type GoalDTO struct {
	ID        string `json:"id"`
	Text      string `json:"text"`
	VulnClass string `json:"vulnclass,omitempty"`
	State     string `json:"state"`
	Origin    string `json:"origin,omitempty"`
	TS        string `json:"ts"`
	// Operator waiver sign-off, present only on a waived goal: who settled it,
	// when, and why. Without these the audit trail was invisible through the API.
	WaivedByOperator bool   `json:"waived_by_operator,omitempty"`
	WaiverReason     string `json:"waiver_reason,omitempty"`
	WaivedBy         string `json:"waived_by,omitempty"`
	WaivedAt         string `json:"waived_at,omitempty"`
}

func goalDTO(n *db.Node) GoalDTO {
	var p struct {
		Text             string `json:"text"`
		VulnClass        string `json:"vulnclass"`
		WaivedByOperator bool   `json:"waived_by_operator"`
		WaiverReason     string `json:"waiver_reason"`
		WaivedBy         string `json:"waived_by"`
		WaivedAt         string `json:"waived_at"`
	}
	_ = json.Unmarshal(n.Payload, &p)
	return GoalDTO{
		ID:               i64s(n.ID),
		Text:             p.Text,
		VulnClass:        p.VulnClass,
		State:            n.State,
		Origin:           n.Origin,
		TS:               rfc3339(n.CreatedAt),
		WaivedByOperator: p.WaivedByOperator,
		WaiverReason:     p.WaiverReason,
		WaivedBy:         p.WaivedBy,
		WaivedAt:         p.WaivedAt,
	}
}

func goalDTOs(in []*db.Node) []GoalDTO {
	out := make([]GoalDTO, 0, len(in))
	for _, n := range in {
		out = append(out, goalDTO(n))
	}
	return out
}

// ConstraintDTO is one operation constraint (allow/deny) for the overview "Constraint Management" UI.
type ConstraintDTO struct {
	ID     string `json:"id"`
	Kind   string `json:"kind"` // allow | deny
	Text   string `json:"text"`
	Origin string `json:"origin,omitempty"`
	TS     string `json:"ts,omitempty"`
}

func taskNodeDTOs(in []*db.Node) []TaskNodeDTO {
	out := make([]TaskNodeDTO, 0, len(in))
	for _, n := range in {
		out = append(out, taskNodeDTO(n))
	}
	return out
}

// ---- Edge (frontend "Edge") — exploration edges and asset edges ----

type EdgeDTO struct {
	Src string `json:"src"`
	Dst string `json:"dst"`
	Rel string `json:"rel"`
}

func edgeDTO(e db.Edge) EdgeDTO {
	return EdgeDTO{Src: i64s(e.From), Dst: i64s(e.To), Rel: e.Rel}
}

func edgeDTOs(in []db.Edge) []EdgeDTO {
	out := make([]EdgeDTO, 0, len(in))
	for _, e := range in {
		out = append(out, edgeDTO(e))
	}
	return out
}

// ---- Coverage asset references ----

type CoverageAssetRefDTO struct {
	ID           int64  `json:"id"`
	Kind         string `json:"kind"`
	State        string `json:"state"`
	Summary      string `json:"summary"`
	SourceTaskID string `json:"source_task_id,omitempty"`
	Inherited    bool   `json:"inherited,omitempty"`
}

func coverageAssetRefDTO(ref db.AssetRef) CoverageAssetRefDTO {
	out := CoverageAssetRefDTO{
		ID: ref.ID, Kind: ref.Kind, State: ref.State, Summary: ref.Summary, Inherited: ref.Inherited,
	}
	if ref.SourceTaskID > 0 {
		out.SourceTaskID = i64s(ref.SourceTaskID)
	}
	return out
}

// ---- Finding (frontend "Finding") ----

type FindingDTO struct {
	TrafficCount          int                        `json:"traffic_count"`
	EvidenceVersion       int64                      `json:"evidence_version"`
	ReportEvidenceVersion int64                      `json:"report_evidence_version"`
	ReportStale           bool                       `json:"report_stale"`
	TrafficBindings       []db.FindingTrafficBinding `json:"traffic_bindings,omitempty"`
	PoELevel              int                        `json:"poe_level"`
	VerificationStatus    string                     `json:"verification_status"`
	VerificationNote      string                     `json:"verification_note"`
	Counterevidence       string                     `json:"counterevidence,omitempty"`      // what was tested and did not work; optional
	ConfidenceRationale   string                     `json:"confidence_rationale,omitempty"` // why the conclusion holds; optional

	ID        string `json:"id"`
	FindingID string `json:"finding_id,omitempty"` // standalone findings-table id â the handle for status updates
	VulnClass string `json:"vulnclass"`
	CWE       string `json:"cwe,omitempty"`
	// CVSS v3.1 base vector and its derived score/rating; all absent when
	// the finding has no vector. Score is a pointer so a scored 0.0 is
	// distinguishable from unscored. Severity stays authoritative: a
	// rating that disagrees with it is shown, never reconciled silently.
	CVSSVector  string   `json:"cvss_vector,omitempty"`
	CVSSScore   *float64 `json:"cvss_score,omitempty"`
	CVSSRating  string   `json:"cvss_rating,omitempty"`
	Name        string   `json:"name"`         // vulnerability name; auto-derived from summary or vulnclass when blank
	Severity    string   `json:"severity"`     // critical | high | medium | low
	Status      string   `json:"status"`       // pending | in_progress | confirmed | resolved | fixed | false_positive | ignored | duplicate | risk_accepted
	ReportState string   `json:"report_state"` // none | submitted | accepted | rejected | duplicate; workflow stage, not a triage verdict
	Summary     string   `json:"summary"`
	Evidence    string   `json:"evidence"`
	ReportHash  string   `json:"report_hash"`      // changes with the report; "" without one
	Report      string   `json:"report,omitempty"` // detailed report (Markdown); returned only by the detail endpoint, empty in lists

	IntentID        string            `json:"intent_id,omitempty"`
	ParamID         string            `json:"param_id,omitempty"`
	TaskID          string            `json:"task_id,omitempty"`
	TaskDescription string            `json:"task_description,omitempty"`
	TaskName        string            `json:"task_name,omitempty"`
	SourceTaskID    string            `json:"source_task_id,omitempty"`
	Inherited       bool              `json:"inherited,omitempty"`
	Assets          []FindingAssetDTO `json:"assets,omitempty"`
	TS              string            `json:"ts"`
}

// FindingAssetDTO is one asset a finding is anchored to, pre-labelled for display.
type FindingAssetDTO struct {
	ID    string `json:"id"`
	Type  string `json:"type"`
	Label string `json:"label"`
}

// assetLabel renders an asset's most identifying field for compact display.
func assetLabel(a *db.Asset) string {
	switch {
	case a.URL != "":
		if a.Method != "" {
			return a.Method + " " + a.URL
		}
		return a.URL
	case a.Domain != "":
		if a.Port != nil && *a.Port > 0 {
			return fmt.Sprintf("%s:%d", a.Domain, *a.Port)
		}
		return a.Domain
	case a.IP != "":
		if a.Port != nil && *a.Port > 0 {
			return net.JoinHostPort(a.IP, strconv.Itoa(*a.Port))
		}
		return a.IP
	case a.AppName != "":
		return a.AppName
	case a.BundleID != "":
		return a.BundleID
	case a.ServiceName != "":
		return a.ServiceName
	case a.RootDomain != "":
		return a.RootDomain
	default:
		return "#" + i64s(a.ID)
	}
}

// findingPayload mirrors the JSON written by the worker's report_finding tool
// (agent/tools.go addFinding): {vulnclass, severity, summary, evidence:{by,poc}}.
type findingPayload struct {
	VulnClass  string          `json:"vulnclass"`
	CVSSVector string          `json:"cvss_vector"`
	Name       string          `json:"name"`
	Title      string          `json:"title"`
	Severity   string          `json:"severity"`
	Summary    string          `json:"summary"`
	Evidence   json.RawMessage `json:"evidence"`
}

// applyCVSS fills the derived CVSS fields from a stored vector. An empty
// or unparseable vector leaves all three absent, like an unknown CWE.
func applyCVSS(d *FindingDTO, vector string) {
	d.CVSSVector, d.CVSSScore, d.CVSSRating = "", nil, ""
	if vector == "" {
		return
	}
	v, err := cvss.Parse(vector)
	if err != nil {
		return
	}
	score := v.Score()
	d.CVSSVector, d.CVSSScore, d.CVSSRating = v.String(), &score, v.Rating()
}

func findingDTO(n *db.Node) FindingDTO {
	var p findingPayload
	_ = json.Unmarshal(n.Payload, &p)
	name := strings.TrimSpace(p.Name)
	if name == "" {
		name = strings.TrimSpace(p.Title)
	}
	name = db.ResolveFindingName(name, p.Summary, p.VulnClass)
	d := FindingDTO{
		ID:        i64s(n.ID),
		VulnClass: p.VulnClass,
		CWE:       knowledge.CanonicalCWE(p.VulnClass),
		Name:      name,
		Severity:  db.NormalizeSeverity(p.Severity),
		Status:    db.FindingPending,
		Summary:   p.Summary,
		Evidence:  rawString(p.Evidence),
		TS:        rfc3339(n.CreatedAt),
	}
	applyCVSS(&d, p.CVSSVector)
	if n.SourceTaskID > 0 {
		d.SourceTaskID = i64s(n.SourceTaskID)
	}
	d.Inherited = n.Inherited
	return d
}

// findingDTOsForTask converts a task's finding nodes to DTOs, stamping each with
// the owning task's id/description so the global findings page can group across tasks.
// meta maps node id → the standalone findings row (id + status + asset ids), so the
// per-task view shows the same triage state and anchored assets as the global page;
// nodes with no row keep the 'pending' default and no finding_id (not editable).
// assets pre-resolves the anchored asset rows for label rendering.
func findingDTOsForTask(t *Task, in []*db.Node, meta map[int64]db.FindingMeta, assets map[int64]*db.Asset) []FindingDTO {
	return findingDTOsForOwner(t.ID, t.Description, in, meta, assets)
}

func findingDTOsForOwner(taskID, description string, in []*db.Node, meta map[int64]db.FindingMeta, assets map[int64]*db.Asset) []FindingDTO {
	out := make([]FindingDTO, 0, len(in))
	for _, n := range in {
		d := findingDTO(n)
		d.TaskID = taskID
		d.TaskDescription = description
		if m, ok := meta[n.ID]; ok {
			d.FindingID = i64s(m.ID)
			d.Status = m.Status
			d.TrafficCount = m.TrafficCount
			d.Assets = findingAssetDTOs(m.AssetIDs, assets)
			// The standalone row is authoritative for the vector; the node
			// payload mirror can lag on rows created before it existed.
			applyCVSS(&d, m.CVSSVector)
		}
		out = append(out, d)
	}
	return out
}

// findingAssetDTOs maps anchored asset ids to display DTOs, skipping ids whose
// asset row is missing (e.g. deleted).
func findingAssetDTOs(ids []int64, assets map[int64]*db.Asset) []FindingAssetDTO {
	var out []FindingAssetDTO
	for _, aid := range ids {
		if a := assets[aid]; a != nil {
			out = append(out, FindingAssetDTO{ID: i64s(a.ID), Type: a.Type, Label: assetLabel(a)})
		}
	}
	return out
}

// findingFromDB converts a standalone DBFinding row to a FindingDTO. task_id and
// task_description are empty when the originating task has been deleted (NULL).
func findingFromDB(f *db.DBFinding, assets map[int64]*db.Asset) FindingDTO {
	status := f.Status
	if status == "" {
		status = db.FindingPending
	}
	reportState := f.ReportState
	if reportState == "" {
		reportState = db.FindingReportNone
	}
	d := FindingDTO{
		ID:           i64s(f.ID),
		FindingID:    i64s(f.ID),
		TrafficCount: f.TrafficCount, EvidenceVersion: f.EvidenceVersion, ReportEvidenceVersion: f.ReportEvidenceVersion,
		ReportStale: f.Report != "" && f.EvidenceVersion != f.ReportEvidenceVersion, TrafficBindings: f.TrafficBindings,
		PoELevel: f.PoELevel, VerificationStatus: f.VerificationStatus, VerificationNote: f.VerificationNote,
		Counterevidence: f.Counterevidence, ConfidenceRationale: f.ConfidenceRationale,
		VulnClass:   f.VulnClass,
		CWE:         knowledge.CanonicalCWE(f.VulnClass),
		Name:        db.ResolveFindingName(f.Name, f.Summary, f.VulnClass),
		Severity:    db.NormalizeSeverity(f.Severity),
		Status:      status,
		ReportState: reportState,
		Summary:     f.Summary,
		Evidence:    f.Evidence,
		ReportHash:  f.ReportHash,
		Report:      f.Report,
		TS:          rfc3339(f.CreatedAt),
	}
	applyCVSS(&d, f.CVSSVector)
	d.Assets = findingAssetDTOs(f.AssetIDs, assets)
	if f.TaskID != nil {
		d.TaskID = i64s(*f.TaskID)
		d.TaskDescription = f.TaskDescription
		d.TaskName = f.TaskName
	}
	if f.NodeID != nil {
		d.IntentID = "" // node_id is the finding node, not the intent; keep IntentID empty
	}
	return d
}

// ---- Activity (frontend "Activity") ----

type ActivityDTO struct {
	Seq          int64           `json:"seq"`                 // db Activity.ID
	IntentID     string          `json:"intent_id,omitempty"` // db NodeID
	Worker       string          `json:"worker"`
	TS           string          `json:"ts"` // db CreatedAt
	Kind         string          `json:"kind"`
	Tool         string          `json:"tool,omitempty"`
	ToolUseID    string          `json:"tool_use_id,omitempty"`
	IsError      bool            `json:"is_error"`
	Summary      string          `json:"summary"`
	Detail       string          `json:"detail,omitempty"`
	Metadata     json.RawMessage `json:"metadata,omitempty"`
	SourceTaskID string          `json:"source_task_id,omitempty"`
	Inherited    bool            `json:"inherited,omitempty"`
	MainSeg      *int            `json:"main_seg,omitempty"` // main-agent conversation segment (nil for non-mainagent rows)
	// token usage (set only on kind='result'); used for per-session token totals.
	InputTokens      *int `json:"input_tokens,omitempty"`
	OutputTokens     *int `json:"output_tokens,omitempty"`
	CacheReadTokens  *int `json:"cache_read_tokens,omitempty"`
	CacheWriteTokens *int `json:"cache_write_tokens,omitempty"`
}

func activityDTO(a db.Activity) ActivityDTO {
	intent := ""
	if a.NodeID != nil {
		intent = i64s(*a.NodeID)
	}
	d := ActivityDTO{
		Seq:              a.ID,
		IntentID:         intent,
		Worker:           a.Worker,
		TS:               rfc3339(a.CreatedAt),
		Kind:             a.Kind,
		Tool:             a.Tool,
		ToolUseID:        a.ToolUseID,
		IsError:          a.IsError,
		Summary:          a.Summary,
		Detail:           a.Detail, // list endpoint leaves this empty (lazy)
		Metadata:         a.Metadata,
		InputTokens:      a.InputTokens,
		OutputTokens:     a.OutputTokens,
		CacheReadTokens:  a.CacheReadTokens,
		CacheWriteTokens: a.CacheWriteTokens,
		MainSeg:          a.MainSeg,
	}
	if a.SourceTaskID > 0 {
		d.SourceTaskID = i64s(a.SourceTaskID)
	}
	d.Inherited = a.Inherited
	return d
}

func activityDTOs(in []db.Activity) []ActivityDTO {
	out := make([]ActivityDTO, 0, len(in))
	for _, a := range in {
		out = append(out, activityDTO(a))
	}
	return out
}

// ---- Agent (frontend "Agent") — string id ----

type AgentDTO struct {
	ID               string `json:"id"`
	Key              string `json:"key"`
	Name             string `json:"name"`
	Description      string `json:"description"`
	Role             string `json:"role"`
	Builtin          bool   `json:"builtin"`
	Enabled          bool   `json:"enabled"`
	MaxTurns         int    `json:"max_turns"`
	RunSecs          int    `json:"run_seconds"`
	WebSearch        bool   `json:"web_search"`
	InteractiveShell bool   `json:"interactive_shell"`
	LLMProfileID     *int64 `json:"llm_profile_id"` // bound LLM profile; null = follow the task/global setting
	// P3 post-trigger handling policy (only meaningful for custom agents).
	TriggerRunMode     string `json:"trigger_run_mode"`
	TriggerMergeMode   string `json:"trigger_merge_mode"`
	TriggerMaxParallel int    `json:"trigger_max_parallel"`
	// binding counts (populated only by the list endpoint) — shown on agent cards.
	McpCount   int `json:"mcp_count"`
	SkillCount int `json:"skill_count"`
	ToolCount  int `json:"tool_count"`
}

func agentDTO(a *db.Agent) AgentDTO {
	return AgentDTO{
		ID:                 i64s(a.ID),
		Key:                a.Key,
		Name:               a.Name,
		Description:        a.Description,
		Role:               a.Role,
		Builtin:            a.Builtin,
		Enabled:            a.Enabled,
		MaxTurns:           a.MaxTurns,
		RunSecs:            a.RunSecs,
		WebSearch:          a.WebSearch,
		InteractiveShell:   a.InteractiveShell,
		LLMProfileID:       a.LLMProfileID,
		TriggerRunMode:     a.TriggerRunMode,
		TriggerMergeMode:   a.TriggerMergeMode,
		TriggerMaxParallel: a.TriggerMaxParallel,
	}
}

func agentDTOs(in []*db.Agent) []AgentDTO {
	out := make([]AgentDTO, 0, len(in))
	for _, a := range in {
		out = append(out, agentDTO(a))
	}
	return out
}

// ---- LLMProfile (frontend "LLMProfile") — string id ----

type LLMProfileDTO struct {
	llmpolicy.Options
	ID              string  `json:"id"`
	Name            string  `json:"name"`
	Format          string  `json:"format"`
	BaseURL         string  `json:"base_url,omitempty"`
	Proxy           string  `json:"proxy,omitempty"` // masked: the placeholder when set
	ProxySet        bool    `json:"proxy_set"`
	Model           string  `json:"model"`
	APIKeyHint      string  `json:"api_key_hint,omitempty"`
	RatePerSecond   float64 `json:"rate_per_second"`
	RatePerMinute   float64 `json:"rate_per_minute"`
	ContextWindowK  int     `json:"context_window_k"`
	ThinkingType    string  `json:"thinking_type"`
	ReasoningEffort string  `json:"reasoning_effort"`
	IsDefault       bool    `json:"is_default"`
	// Pooling (failover) parameters: higher priority is picked first (the active
	// profile is always the chain head); pool_exclude=true excludes it as a failover target, though agents/tasks can still bind it explicitly.
	Priority    int  `json:"priority"`
	PoolExclude bool `json:"pool_exclude"`
	// Send/receive mode: true=streaming (SSE) | false=non-streaming. No omitempty —
	// false must appear in the response, otherwise the frontend cannot read "non-streaming" and the switch falls back to streaming by default.
	Streaming bool `json:"streaming"`
	// Per-reply output cap (0=do not send; the server default applies) and which
	// request field name it uses (''=max_tokens | 'max_completion_tokens', only meaningful for the openai format).
	MaxTokens      int    `json:"max_tokens"`
	MaxTokensField string `json:"max_tokens_field"`
	// LLM response header and idle read timeout in seconds: 0 = inherit server limits, -1 = no timeout, >0 = seconds.
	RequestTimeoutSeconds int    `json:"request_timeout_seconds"`
	ExtraBody             string `json:"extra_body"`
	// Custom session header name: when non-empty, every request carries this HTTP header,
	// its value = the current session/intent's session id. '' = do not send. For gateways that key prompt caching/sticky routing off a session-id header.
	SessionHeaderKey string `json:"session_header_key"`
	// Custom User-Agent: when non-empty, every outbound LLM request overrides its
	// User-Agent header with this value. '' = do not override (keep the default UA).
	UserAgent        string `json:"user_agent"`
	CustomHeadersSet bool   `json:"custom_headers_set"`
	// This profile's retry overrides (connect / empty response / same-provider safe
	// window). Per item attempts: 0=inherit the global policy | -1=disable that retry
	// layer | >0=count; interval_ms: 0=default exponential backoff | >0=use that fixed millisecond interval. All zero = fully follow the global policy, i.e. the historical behavior.
	Retry db.RetryOverride `json:"retry"`
	// Cost ledger prices, EUR per 1M tokens; 0 = unset.
	PriceInputPerM      float64 `json:"price_input_per_m"`
	PriceOutputPerM     float64 `json:"price_output_per_m"`
	PriceCacheReadPerM  float64 `json:"price_cache_read_per_m"`
	PriceCacheWritePerM float64 `json:"price_cache_write_per_m"`
}

func llmProfileDTO(p *db.LLMProfile) LLMProfileDTO {
	return LLMProfileDTO{
		ID:                    i64s(p.ID),
		Name:                  p.Name,
		Format:                p.Format,
		BaseURL:               p.BaseURL,
		Proxy:                 maskedSecret(p.Proxy),
		ProxySet:              p.Proxy != "",
		Model:                 p.Model,
		APIKeyHint:            p.APIKeyHint,
		RatePerSecond:         p.RatePerSecond,
		RatePerMinute:         p.RatePerMinute,
		ContextWindowK:        p.ContextWindowK,
		ThinkingType:          p.ThinkingType,
		ReasoningEffort:       p.ReasoningEffort,
		IsDefault:             p.IsDefault,
		Priority:              p.Priority,
		PoolExclude:           p.PoolExclude,
		Streaming:             p.Streaming,
		MaxTokens:             p.MaxTokens,
		MaxTokensField:        p.MaxTokensField,
		RequestTimeoutSeconds: p.RequestTimeoutSeconds,
		ExtraBody:             p.ExtraBody,
		SessionHeaderKey:      p.SessionHeaderKey,
		UserAgent:             p.UserAgent,
		CustomHeadersSet:      p.CustomHeaders != "",
		Options:               p.Options,
		Retry:                 p.Retry,

		PriceInputPerM:      p.PriceInputPerM,
		PriceOutputPerM:     p.PriceOutputPerM,
		PriceCacheReadPerM:  p.PriceCacheReadPerM,
		PriceCacheWritePerM: p.PriceCacheWritePerM,
	}
}

func llmProfileDTOs(in []*db.LLMProfile) []LLMProfileDTO {
	out := make([]LLMProfileDTO, 0, len(in))
	for _, p := range in {
		out = append(out, llmProfileDTO(p))
	}
	return out
}

// idStrings formats a slice of int64 ids as strings (for visibility agent ids).
func idStrings(in []int64) []string {
	out := make([]string, 0, len(in))
	for _, v := range in {
		out = append(out, i64s(v))
	}
	return out
}
