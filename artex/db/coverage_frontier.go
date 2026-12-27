package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"sort"
	"strings"
	"time"
	"unicode/utf8"
)

// Task execution modes.
const (
	TaskModeGoal     = "goal"     // Existential reachability: stop once goals are proven (default).
	TaskModeCoverage = "coverage" // Active-SLAM coverage: drive uncovered frontier cells to zero.
	// TaskModeCTF is the goal mode for an isolated lab or benchmark: the pacing rules
	// for production targets are off. Scope, egress, credentials and sandbox are not.
	TaskModeCTF = "ctf"
)

// Frontier cell states.
const (
	FrontierStateUntested      = "untested"
	FrontierStateRunning       = "running"
	FrontierStateVerifiedClean = "verified_clean"
	FrontierStateVulnerable    = "vulnerable"
	FrontierStateWaived        = "waived"
	FrontierStateOutOfScope    = "out_of_scope"
)

// Limits bounding coverage frontier memory and DB growth per task.
const (
	MaxFrontierCellsPerTask = 2000
	MaxCoverageRiskClasses  = 32
	MaxCoverageActor        = 128
	maxFrontierActors       = 8
	maxWaiverReason         = 500
)

var (
	ErrTaskModeInvalid        = errors.New("invalid task_mode: must be goal, coverage or ctf")
	ErrCoverageProfileInvalid = errors.New("unknown coverage_profile")
	ErrWaiverReasonRequired   = errors.New("waiver reason is required")
	ErrFrontierInvalidInput   = errors.New("invalid coverage frontier input")
)

var coverageProfiles = map[string][]string{
	"web_api":       {"route_discovery", "authn_authz", "idor_bola", "injection", "ssrf", "business_logic", "misconfig"},
	"auth_access":   {"authn_bypass", "session_mgmt", "idor_bola", "privilege_escalation", "csrf_cors"},
	"recon_surface": {"subdomain_asset", "port_service", "route_discovery", "js_static_secrets", "misconfig"},
	"android_apk": {
		"exported_component", "deeplink", "provider_access", "insecure_config", "hardcoded_secret",
		"insecure_logging", "insecure_storage", "weak_crypto", "webview", "native_code",
		"route_discovery", "authn_authz", "idor_bola", "injection", "ssrf", "business_logic", "misconfig",
	},
}

// CoverageProfileNames returns the sorted list of built-in coverage profile names.
func CoverageProfileNames() []string {
	out := make([]string, 0, len(coverageProfiles))
	for k := range coverageProfiles {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// CoverageProfileClasses returns a copy of the risk classes for a built-in profile.
func CoverageProfileClasses(profile string) ([]string, bool) {
	cls, ok := coverageProfiles[strings.ToLower(strings.TrimSpace(profile))]
	if !ok {
		return nil, false
	}
	out := make([]string, len(cls))
	copy(out, cls)
	return out, true
}

// NormalizeTaskModeAndCoverage validates task_mode, coverage_profile, and custom
// risk_classes. In coverage mode with neither profile nor classes given, it
// defaults to the curated "web_api" profile so the frontier is never empty.
func NormalizeTaskModeAndCoverage(mode, profile string, classes []string) (string, string, []string, error) {
	m := strings.ToLower(strings.TrimSpace(mode))
	if m == "" {
		m = TaskModeGoal
	}
	if m != TaskModeGoal && m != TaskModeCoverage && m != TaskModeCTF {
		return "", "", nil, ErrTaskModeInvalid
	}
	p := strings.ToLower(strings.TrimSpace(profile))
	var merged []string
	if p != "" {
		preset, ok := CoverageProfileClasses(p)
		if !ok {
			return "", "", nil, fmt.Errorf("%w: %q (valid: %s)", ErrCoverageProfileInvalid, p, strings.Join(CoverageProfileNames(), ", "))
		}
		merged = append(merged, preset...)
	}
	for _, raw := range classes {
		for _, c := range CanonicalCoverageRiskAreas(raw) {
			if c == "" {
				continue
			}
			if utf8.RuneCountInString(c) > MaxCoverageRiskArea {
				return "", "", nil, fmt.Errorf("coverage risk class %q exceeds max length %d", c, MaxCoverageRiskArea)
			}
			merged = append(merged, c)
		}
	}
	if m == TaskModeCoverage && len(merged) == 0 {
		p = "web_api"
		merged, _ = CoverageProfileClasses(p)
	}
	// Deduplicate while preserving order, up to MaxCoverageRiskClasses.
	seen := make(map[string]bool, len(merged))
	out := make([]string, 0, len(merged))
	for _, c := range merged {
		if seen[c] {
			continue
		}
		seen[c] = true
		out = append(out, c)
		if len(out) == MaxCoverageRiskClasses {
			break
		}
	}
	return m, p, out, nil
}

// FrontierKey uniquely identifies a cell inside a task's coverage frontier.
// Vector is the entry vector for the surface (empty for the single historical
// web vector); Actor is any caller identity, including app callers such as an
// Android package or adb shell, not only a web account username.
type FrontierKey struct {
	Surface  string `json:"surface"`
	RiskArea string `json:"risk_area"`
	Vector   string `json:"vector,omitempty"`
	Actor    string `json:"actor,omitempty"`
}

// FrontierCell is one row in coverage_frontier.
type FrontierCell struct {
	Surface                  string     `json:"surface"`
	RiskArea                 string     `json:"risk_area"`
	Vector                   string     `json:"vector,omitempty"`
	Actor                    string     `json:"actor,omitempty"`
	RequiresDevice           bool       `json:"requires_device,omitempty"`
	State                    string     `json:"state"`
	AssetID                  int64      `json:"asset_id,omitempty"`
	IntentID                 int64      `json:"intent_id,omitempty"`
	Evidence                 string     `json:"evidence,omitempty"`
	WaiverReason             string     `json:"waiver_reason,omitempty"`
	WaivedBy                 string     `json:"waived_by,omitempty"`
	StagnationCount          int        `json:"stagnation_count,omitempty"`
	LastStagnationExchangeID string     `json:"last_stagnation_exchange_id,omitempty"`
	LastStagnationAt         *time.Time `json:"last_stagnation_at,omitempty"`
	Stalled                  bool       `json:"stalled,omitempty"`
	UpdatedAt                time.Time  `json:"updated_at"`

	// Late: found after the current coverage epoch was frozen (coverage_epochs.go).
	Late bool `json:"late,omitempty"`

	// Rank: place among the cells of the same kind, from 1, 0 when it has none (rankFrontier).
	Rank int `json:"-"`
}

// String formats a compact one-line representation of the cell.
func (c FrontierCell) String() string {
	base := c.RiskArea + " @ " + c.Surface
	if c.Vector != "" {
		base += " [vector=" + c.Vector + "]"
	}
	if c.Actor != "" {
		base += " [actor=" + c.Actor + "]"
	}
	if c.RequiresDevice {
		base += " [device]"
	}
	if c.Stalled || c.StagnationCount > 0 {
		base += " [stalled]"
	}
	return base
}

// CoverageFrontierReport summarizes a task's Active-SLAM frontier.
type CoverageFrontierReport struct {
	TaskMode      string         `json:"task_mode"`
	Profile       string         `json:"coverage_profile,omitempty"`
	RiskClasses   []string       `json:"coverage_risk_classes"`
	CountsByState map[string]int `json:"counts_by_state"`
	OpenCount     int            `json:"open_count"`
	// StaticOpenCount is the number of open cells that can be closed without a
	// device (requires_device=false). It is the stop count for the static phase.
	StaticOpenCount int `json:"static_open_count"`
	// DeviceOpenCount is the number of open cells that require a device.
	DeviceOpenCount int `json:"device_open_count"`
	// TotalCount is the number of frontier rows stored for the task.
	TotalCount int `json:"total_count"`
	// Capped means the stored frontier reached the row cap.
	Capped bool `json:"capped,omitempty"`
	// CandidatesOmitted means ingestion stopped enumerating candidates at the
	// cap, so the frontier is incomplete even when deduplication stored fewer
	// rows than TotalCount's cap.
	CandidatesOmitted bool           `json:"candidates_omitted,omitempty"`
	TopUncovered      []FrontierCell `json:"top_uncovered"`
	StalledCount      int            `json:"stalled_count,omitempty"`

	// Epoch is the current coverage epoch of MaxEpochs, 0 before the first one is
	// frozen. LateOpenCount and LateStaticOpenCount are the open cells found after
	// it was: they do not gate completion.
	Epoch               int `json:"epoch,omitempty"`
	MaxEpochs           int `json:"max_epochs,omitempty"`
	LateOpenCount       int `json:"late_open_count,omitempty"`
	LateStaticOpenCount int `json:"late_static_open_count,omitempty"`
}

// BlockingOpenCount is the number of open cells that gate completion in the
// static phase: cells that do not require a device. Device-required cells are
// still tracked and reported in DeviceOpenCount, but they do not block a static
// run from closing.
func (r *CoverageFrontierReport) BlockingOpenCount() int {
	return r.BlockingOpenCountForDevice(false)
}

// BlockingOpenCountForDevice returns the number of open cells that gate
// completion given whether a live device is available. When hasDevice is true,
// both static and device-required open cells block completion; when false, only
// static open cells block completion. Cells found after the current epoch was
// frozen never do.
func (r *CoverageFrontierReport) BlockingOpenCountForDevice(hasDevice bool) int {
	if r == nil {
		return 0
	}
	if hasDevice {
		return r.OpenCount - r.LateOpenCount
	}
	return r.StaticOpenCount - r.LateStaticOpenCount
}

// FrontierStateForOutcome maps a record_coverage outcome (with evidence/reason)
// to its corresponding coverage_frontier state.
func FrontierStateForOutcome(e CoverageEntry) string {
	switch strings.ToLower(strings.TrimSpace(e.Outcome)) {
	case OutcomeReported:
		return FrontierStateVulnerable
	case OutcomeNoIssueFound:
		if strings.TrimSpace(e.Evidence) != "" {
			return FrontierStateVerifiedClean
		}
		return FrontierStateUntested
	case OutcomeRuledOut, OutcomeNotApplicable:
		if strings.TrimSpace(e.Reason) != "" {
			return FrontierStateOutOfScope
		}
		return FrontierStateUntested
	case OutcomeNeedsFollowUp:
		return FrontierStateUntested
	default:
		return FrontierStateUntested
	}
}

// frontierRiskPriority orders risk areas by workflow stage so discovery precedes
// access-control checks, followed by input/logic checks and custom classes.
func frontierRiskPriority(riskArea string) int {
	switch normRiskArea(riskArea) {
	case "route_discovery", "subdomain_asset", "port_service", "js_static_secrets":
		return 0
	case "authn_authz", "authn_bypass", "session_mgmt", "idor_bola", "privilege_escalation", "csrf_cors",
		"exported_component", "deeplink", "provider_access":
		return 1
	case "injection", "sqli", "xss", "ssrf", "business_logic", "misconfig", "insecure_config", "hardcoded_secret",
		"insecure_logging", "insecure_storage", "weak_crypto", "webview", "native_code":
		return 2
	default:
		return 3
	}
}

// isActorScopedRiskArea reports whether a risk class depends on the caller's
// identity/role and should be materialized per declared task account when
// credentials exist.
func isActorScopedRiskArea(riskArea string) bool {
	switch normRiskArea(riskArea) {
	case "authn_authz", "authn_bypass", "session_mgmt", "idor_bola", "privilege_escalation", "csrf_cors":
		return true
	default:
		return false
	}
}

// BuildFrontierSummary computes a deterministic CoverageFrontierReport from a
// list of frontier cells (pure function for unit tests and DB aggregation).
func BuildFrontierSummary(mode, profile string, riskClasses []string, cells []FrontierCell, topN int) *CoverageFrontierReport {
	if mode == "" {
		mode = TaskModeGoal
	}
	if riskClasses == nil {
		riskClasses = []string{}
	}
	counts := map[string]int{}
	open := make([]FrontierCell, 0)
	staticOpen, deviceOpen, stalledCount := 0, 0, 0
	lateOpen, lateStatic := 0, 0
	for _, c := range cells {
		counts[c.State]++
		if c.StagnationCount > 0 {
			c.Stalled = true
			stalledCount++
		}
		if c.State == FrontierStateUntested || c.State == FrontierStateRunning {
			open = append(open, c)
			if c.RequiresDevice {
				deviceOpen++
			} else {
				staticOpen++
			}
			if c.Late {
				lateOpen++
				if !c.RequiresDevice {
					lateStatic++
				}
			}
		}
	}
	sort.Slice(open, func(i, j int) bool {
		// Prioritize static-closable before device-required so untested device cells
		// never evict blocking running static cells from TopUncovered; then untested
		// before running, stage priority, and deterministic risk_area -> surface -> actor -> vector.
		if open[i].RequiresDevice != open[j].RequiresDevice {
			return !open[i].RequiresDevice
		}
		if open[i].Late != open[j].Late {
			return !open[i].Late
		}
		if open[i].State != open[j].State {
			return open[i].State == FrontierStateUntested
		}
		if ri, rj := open[i].Rank, open[j].Rank; ri != rj {
			return rj == 0 || ri != 0 && ri < rj
		}
		pi, pj := frontierRiskPriority(open[i].RiskArea), frontierRiskPriority(open[j].RiskArea)
		if pi != pj {
			return pi < pj
		}
		if open[i].RiskArea != open[j].RiskArea {
			return open[i].RiskArea < open[j].RiskArea
		}
		if open[i].Surface != open[j].Surface {
			return open[i].Surface < open[j].Surface
		}
		if open[i].Actor != open[j].Actor {
			return open[i].Actor < open[j].Actor
		}
		return open[i].Vector < open[j].Vector
	})
	if topN <= 0 {
		topN = 10
	}
	top := open
	if len(top) > topN {
		top = top[:topN]
	}
	return &CoverageFrontierReport{
		TaskMode:        mode,
		Profile:         profile,
		RiskClasses:     riskClasses,
		CountsByState:   counts,
		OpenCount:       len(open),
		StaticOpenCount: staticOpen,
		DeviceOpenCount: deviceOpen,
		TotalCount:      len(cells),
		Capped:          len(cells) >= MaxFrontierCellsPerTask,
		TopUncovered:    top,
		StalledCount:    stalledCount,

		LateOpenCount:       lateOpen,
		LateStaticOpenCount: lateStatic,
	}
}

func normCoverageActor(actor string) (string, error) {
	a := NormalizeCoverageField(actor)
	if utf8.RuneCountInString(a) > MaxCoverageActor {
		return "", fmt.Errorf("actor too long (max %d)", MaxCoverageActor)
	}
	return a, nil
}

// TaskCoverageConfig returns a task's task_mode, coverage_profile, and risk_classes.
// Missing rows default safely to goal mode.
func (s *AssetStore) TaskCoverageConfig(taskID int64) (mode, profile string, classes []string, err error) {
	return s.TaskCoverageConfigContext(context.Background(), taskID)
}

func (s *AssetStore) TaskCoverageConfigContext(ctx context.Context, taskID int64) (mode, profile string, classes []string, err error) {
	if s == nil || s.db == nil || taskID <= 0 {
		return TaskModeGoal, "", nil, nil
	}
	var rawClasses []byte
	err = s.db.QueryRowContext(ctx, `SELECT COALESCE(task_mode,'goal'), COALESCE(coverage_profile,''), COALESCE(coverage_risk_classes,'[]'::jsonb)
FROM tasks WHERE id=$1`, taskID).Scan(&mode, &profile, &rawClasses)
	if err == sql.ErrNoRows {
		return TaskModeGoal, "", nil, nil
	}
	if err != nil {
		return TaskModeGoal, "", nil, err
	}
	if len(rawClasses) > 0 {
		_ = json.Unmarshal(rawClasses, &classes)
	}
	if mode == "" {
		mode = TaskModeGoal
	}
	return mode, profile, classes, nil
}

type frontierSurface struct {
	Surface        string
	Vector         string
	RequiresDevice bool
	AssetID        int64
}

// normalizeFrontierSeedInputs validates and deduplicates the matrix before it
// reaches SQL so duplicate discovery rows do not consume the cap and anchored
// asset IDs are preferred deterministically.
func normalizeFrontierSeedInputs(surfaces []frontierSurface, riskAreas []string) ([]frontierSurface, []string) {
	type surfaceKey struct{ surface, vector string }
	validSurfaces := make([]frontierSurface, 0, len(surfaces))
	seenSurfaces := make(map[surfaceKey]int, len(surfaces))
	for _, sf := range surfaces {
		surf := NormalizeCoverageField(sf.Surface)
		vector := normCoverageVector(sf.Vector)
		if surf == "" || utf8.RuneCountInString(surf) > MaxCoverageSurface || utf8.RuneCountInString(vector) > MaxCoverageVector {
			continue
		}
		if sf.AssetID < 0 {
			sf.AssetID = 0
		}
		key := surfaceKey{surface: surf, vector: vector}
		if previous, ok := seenSurfaces[key]; ok {
			if validSurfaces[previous].AssetID == 0 && sf.AssetID > 0 {
				validSurfaces[previous].AssetID = sf.AssetID
			}
			validSurfaces[previous].RequiresDevice = validSurfaces[previous].RequiresDevice || sf.RequiresDevice
			continue
		}
		seenSurfaces[key] = len(validSurfaces)
		sf.Surface, sf.Vector = surf, vector
		validSurfaces = append(validSurfaces, sf)
	}

	validRiskAreas := make([]string, 0, len(riskAreas))
	seenRiskAreas := make(map[string]struct{}, len(riskAreas))
	for _, ra := range riskAreas {
		for _, risk := range CanonicalCoverageRiskAreas(ra) {
			if risk == "" || utf8.RuneCountInString(risk) > MaxCoverageRiskArea {
				continue
			}
			if _, ok := seenRiskAreas[risk]; ok {
				continue
			}
			seenRiskAreas[risk] = struct{}{}
			validRiskAreas = append(validRiskAreas, risk)
		}
	}
	return validSurfaces, validRiskAreas
}

// SeedCoverageFrontier inserts untested frontier cells for surfaces x riskAreas
// up to MaxFrontierCellsPerTask. Existing cells are preserved untouched.
func (s *AssetStore) SeedCoverageFrontier(taskID int64, surfaces []frontierSurface, riskAreas []string, actor string) (int, bool, error) {
	if s == nil || s.db == nil || taskID <= 0 || len(surfaces) == 0 || len(riskAreas) == 0 {
		return 0, false, nil
	}
	normActor, err := normCoverageActor(actor)
	if err != nil {
		return 0, false, err
	}
	tx, err := s.db.Begin()
	if err != nil {
		return 0, false, err
	}
	defer tx.Rollback() //nolint:errcheck
	if _, err := tx.Exec(`SELECT 1 FROM tasks WHERE id=$1 FOR UPDATE`, taskID); err != nil {
		return 0, false, err
	}
	var current int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM coverage_frontier WHERE task_id=$1`, taskID).Scan(&current); err != nil {
		return 0, false, err
	}
	validSurfaces, validRiskAreas := normalizeFrontierSeedInputs(surfaces, riskAreas)
	if len(validSurfaces) == 0 || len(validRiskAreas) == 0 {
		return 0, false, tx.Commit()
	}

	surfaceNames := make([]string, len(validSurfaces))
	vectorNames := make([]string, len(validSurfaces))
	requiresDevice := make([]bool, len(validSurfaces))
	assetIDs := make([]int64, len(validSurfaces))
	for i, sf := range validSurfaces {
		surfaceNames[i] = sf.Surface
		vectorNames[i] = sf.Vector
		requiresDevice[i] = sf.RequiresDevice
		assetIDs[i] = sf.AssetID
	}
	var missing int
	if err := tx.QueryRow(`
WITH candidates AS (
    SELECT DISTINCT sf.surface, sf.vector, ra.risk_area
    FROM unnest($2::text[], $3::text[]) AS sf(surface, vector)
    CROSS JOIN unnest($4::text[]) AS ra(risk_area)
)
SELECT COUNT(*)
FROM candidates c
WHERE NOT EXISTS (
    SELECT 1
    FROM coverage_frontier f
    WHERE f.task_id = $1
      AND f.surface = c.surface
      AND f.risk_area = c.risk_area
      AND f.actor = $5
      AND f.vector = c.vector
)`, taskID, surfaceNames, vectorNames, validRiskAreas, normActor).Scan(&missing); err != nil {
		return 0, false, err
	}
	if missing == 0 {
		return 0, false, tx.Commit()
	}
	capacity := MaxFrontierCellsPerTask - current
	if capacity <= 0 {
		return 0, true, tx.Commit()
	}
	candidateCount := missing
	if candidateCount > capacity {
		candidateCount = capacity
	}
	res, err := tx.Exec(`
WITH candidates AS (
    SELECT sf.surface, sf.vector, sf.requires_device, ra.risk_area, sf.asset_id, sf.s_ord, ra.r_ord
    FROM unnest($2::text[], $3::text[], $4::boolean[], $5::bigint[]) WITH ORDINALITY AS sf(surface, vector, requires_device, asset_id, s_ord)
    CROSS JOIN unnest($6::text[]) WITH ORDINALITY AS ra(risk_area, r_ord)
), new_candidates AS (
    SELECT c.surface, c.vector, c.requires_device, c.risk_area, c.asset_id
    FROM candidates c
    WHERE NOT EXISTS (
        SELECT 1
        FROM coverage_frontier f
        WHERE f.task_id = $1
          AND f.surface = c.surface
          AND f.risk_area = c.risk_area
          AND f.actor = $7
          AND f.vector = c.vector
    )
    ORDER BY c.s_ord, c.r_ord
    LIMIT $8
)
INSERT INTO coverage_frontier(task_id, surface, risk_area, actor, vector, requires_device, state, asset_id)
SELECT $1, surface, risk_area, $7, vector, requires_device, 'untested', NULLIF(asset_id, 0)
FROM new_candidates
ON CONFLICT (task_id, surface, risk_area, actor, vector) DO NOTHING`,
		taskID, surfaceNames, vectorNames, requiresDevice, assetIDs, validRiskAreas, normActor, candidateCount)
	if err != nil {
		return 0, false, err
	}
	added64, _ := res.RowsAffected()
	added := int(added64)
	capped := missing > added
	return added, capped, tx.Commit()
}

// effectiveCoverageRiskAreas returns the task's normalized risk classes
// (configured classes union goal vulnclass) and its configured coverage profile
// when the task is in coverage mode.
func (s *AssetStore) effectiveCoverageRiskAreas(taskID int64) ([]string, string, bool, error) {
	mode, profile, configured, err := s.TaskCoverageConfig(taskID)
	if err != nil || mode != TaskModeCoverage {
		return nil, "", false, err
	}
	var goalClasses []string
	if err := s.scanStrings(&goalClasses, `SELECT DISTINCT lower(btrim(n.payload->>'vulnclass')) FROM exploration_nodes n
JOIN tasks t ON t.exploration_id=n.exploration_id
WHERE t.id=$1 AND n.kind='goal' AND COALESCE(btrim(n.payload->>'vulnclass'),'')<>'' ORDER BY 1`, taskID); err != nil {
		return nil, "", false, err
	}
	_, _, riskAreas, err := NormalizeTaskModeAndCoverage(TaskModeCoverage, "", append(append([]string(nil), configured...), goalClasses...))
	if err != nil || len(riskAreas) == 0 {
		return nil, "", false, err
	}
	return riskAreas, profile, true, nil
}

// taskFrontierActors returns the actor identities to materialize for
// actor-scoped risk areas. When the task has no stored test accounts, it
// returns [""] (single actor-agnostic cell). When accounts exist, it returns
// ["anon", <usernames...>] (usernames only, never passwords, capped).
func (s *AssetStore) taskFrontierActors(taskID int64) []string {
	if s == nil || s.db == nil || taskID <= 0 {
		return []string{""}
	}
	var usernames []string
	if err := s.scanStrings(&usernames, `SELECT DISTINCT btrim(username) FROM task_credentials
WHERE task_id=$1 AND btrim(username)<>'' ORDER BY 1 LIMIT $2`, taskID, maxFrontierActors); err != nil || len(usernames) == 0 {
		return []string{""}
	}
	seen := map[string]bool{"anon": true}
	actors := make([]string, 0, len(usernames)+1)
	actors = append(actors, "anon")
	for _, raw := range usernames {
		a, err := normCoverageActor(raw)
		if err != nil || a == "" || seen[strings.ToLower(a)] {
			continue
		}
		seen[strings.ToLower(a)] = true
		actors = append(actors, a)
	}
	return actors
}

// seedFrontierCells seeds non-actor-scoped classes with actor="" and
// actor-scoped classes across each actor returned by taskFrontierActors.
func (s *AssetStore) seedFrontierCells(taskID int64, surfaces []frontierSurface, riskAreas []string) (int, bool, error) {
	if len(surfaces) == 0 || len(riskAreas) == 0 {
		return 0, false, nil
	}
	var generic, actorScoped []string
	for _, ra := range riskAreas {
		if isActorScopedRiskArea(ra) {
			actorScoped = append(actorScoped, ra)
		} else {
			generic = append(generic, ra)
		}
	}
	totalAdded := 0
	capped := false
	if len(generic) > 0 {
		n, c, err := s.SeedCoverageFrontier(taskID, surfaces, generic, "")
		if err != nil {
			return 0, false, err
		}
		totalAdded = n
		capped = c
	}
	if len(actorScoped) > 0 && !capped {
		for _, actor := range s.taskFrontierActors(taskID) {
			n, c, err := s.SeedCoverageFrontier(taskID, surfaces, actorScoped, actor)
			if err != nil {
				return totalAdded, capped, err
			}
			totalAdded += n
			if c {
				capped = true
				break
			}
		}
	}
	return totalAdded, capped, nil
}

// withoutAndroidOnlyRiskAreas drops the APK-only risk classes of the built-in
// android_apk profile so generic HTTP/IP asset seeding does not materialize APK
// component or app-level mobile checks onto web endpoints. The backend API
// risk areas of that profile remain and seed on in-scope host and endpoint
// assets. Non-Android tasks that explicitly configure custom classes (such as
// weak_crypto or insecure_logging) keep their requested classes intact.
func withoutAndroidOnlyRiskAreas(riskAreas []string) []string {
	out := make([]string, 0, len(riskAreas))
	for _, ra := range riskAreas {
		switch normRiskArea(ra) {
		case AndroidRiskExportedComponent, AndroidRiskDeeplink, AndroidRiskProviderAccess, AndroidRiskInsecureConfig, AndroidRiskHardcodedSecret,
			AndroidRiskInsecureLogging, AndroidRiskInsecureStorage, AndroidRiskWeakCrypto, AndroidRiskWebview, AndroidRiskNativeCode:
			continue
		}
		out = append(out, ra)
	}
	return out
}

// RefreshFrontierFromTaskAssets materializes frontier cells for a coverage-mode
// task from its declared in-scope assets x effective risk classes (configured
// classes union goal vulnclass). No-op in goal mode.
func (s *AssetStore) RefreshFrontierFromTaskAssets(taskID int64) (int, bool, error) {
	if s == nil || s.db == nil || taskID <= 0 {
		return 0, false, nil
	}
	riskAreas, err := s.frontierRiskAreas(taskID)
	if err != nil || len(riskAreas) == 0 {
		return 0, false, err
	}
	added, capped, err := s.seedFrontierTargets(taskID, riskAreas, "")
	if err != nil {
		return added, capped, err
	}
	return added, capped, s.advanceCoverageEpoch(taskID, riskAreas)
}

func (s *AssetStore) frontierRiskAreas(taskID int64) ([]string, error) {
	riskAreas, profile, active, err := s.effectiveCoverageRiskAreas(taskID)
	if err != nil || !active {
		return nil, err
	}
	if profile == "android_apk" {
		riskAreas = withoutAndroidOnlyRiskAreas(riskAreas)
	}
	return riskAreas, nil
}

func (s *AssetStore) seedFrontierTargets(taskID int64, riskAreas []string, filter string, args ...any) (int, bool, error) {
	var expID int64
	if err := s.db.QueryRow(`SELECT COALESCE(exploration_id,0) FROM tasks WHERE id=$1`, taskID).Scan(&expID); err != nil {
		return 0, false, err
	}
	surfaces, err := queryList(s.db, func(rows *sql.Rows) (frontierSurface, error) {
		var sf frontierSurface
		err := rows.Scan(&sf.AssetID, &sf.Surface)
		return sf, err
	}, `WITH `+covTargetCTE+`
SELECT id, label FROM target WHERE label <> '' `+filter+` ORDER BY id`, append([]any{taskID, expID}, args...)...)
	if err != nil {
		return 0, false, err
	}
	return s.seedFrontierMatrix(taskID, surfaces, riskAreas)
}

// SeedFrontierAssetsInDeclaredScope seeds frontier cells only for the subset of
// assetIDs that match the task's declared scope (declaredScopeFilter), using the
// normalized label stored in assets rather than raw caller input.
func (s *AssetStore) SeedFrontierAssetsInDeclaredScope(taskID int64, assetIDs []int64) (int, bool, error) {
	if s == nil || s.db == nil || taskID <= 0 || len(assetIDs) == 0 {
		return 0, false, nil
	}
	riskAreas, err := s.frontierRiskAreas(taskID)
	if err != nil || len(riskAreas) == 0 {
		return 0, false, err
	}
	cleanIDs := make([]int64, 0, len(assetIDs))
	seen := make(map[int64]struct{}, len(assetIDs))
	for _, id := range assetIDs {
		if id <= 0 {
			continue
		}
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		cleanIDs = append(cleanIDs, id)
	}
	if len(cleanIDs) == 0 {
		return 0, false, nil
	}
	return s.seedFrontierTargets(taskID, riskAreas, `AND id = ANY($3::bigint[])`, cleanIDs)
}

// SeedFrontierSurfaces seeds explicit assets (for example newly discovered
// assets from a worker run) when the task is in coverage mode. It is
// scope-safe: only assets whose stored row is inside the task's declared
// scope are seeded, using the stored normalized label, so an out-of-scope
// target-derived asset can never create a blocking frontier cell.
func (s *AssetStore) SeedFrontierSurfaces(taskID int64, assets []*Asset) (int, bool, error) {
	if s == nil || s.db == nil || taskID <= 0 || len(assets) == 0 {
		return 0, false, nil
	}
	ids := make([]int64, 0, len(assets))
	for _, a := range assets {
		if a != nil && a.ID > 0 {
			ids = append(ids, a.ID)
		}
	}
	if len(ids) == 0 {
		return 0, false, nil
	}
	return s.SeedFrontierAssetsInDeclaredScope(taskID, ids)
}

// MarkFrontierCellsRunning transitions matching untested frontier cells to
// state='running' for intentID in coverage mode, preventing duplicate parallel
// work on the same cell while a worker is active.
func (s *AssetStore) MarkFrontierCellsRunning(taskID, intentID int64, assetIDs []int64, surfaces []string) (int, error) {
	if s == nil || s.db == nil || taskID <= 0 || intentID <= 0 {
		return 0, nil
	}
	mode, _, _, err := s.TaskCoverageConfig(taskID)
	if err != nil || mode != TaskModeCoverage {
		return 0, err
	}
	cleanIDs := make([]int64, 0, len(assetIDs))
	for _, id := range assetIDs {
		if id > 0 {
			cleanIDs = append(cleanIDs, id)
		}
	}
	cleanSurfaces := make([]string, 0, len(surfaces))
	for _, raw := range surfaces {
		if sf := NormalizeCoverageField(raw); sf != "" {
			cleanSurfaces = append(cleanSurfaces, sf)
		}
	}
	if len(cleanIDs) == 0 && len(cleanSurfaces) == 0 {
		return 0, nil
	}
	res, err := s.db.Exec(`UPDATE coverage_frontier
SET state='running', intent_id=$2, updated_at=now()
WHERE task_id=$1 AND state='untested'
  AND (asset_id = ANY($3::bigint[]) OR surface = ANY($4::text[]))`,
		taskID, intentID, cleanIDs, cleanSurfaces)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return int(n), nil
}

// ReleaseFrontierCellsRunning returns any cells still marked state='running'
// for intentID back to 'untested' when the intent settles without recording a
// terminal coverage outcome on those cells.
func (s *AssetStore) ReleaseFrontierCellsRunning(taskID, intentID int64) (int, error) {
	if s == nil || s.db == nil || taskID <= 0 || intentID <= 0 {
		return 0, nil
	}
	res, err := s.db.Exec(`UPDATE coverage_frontier
SET state='untested', updated_at=now()
WHERE task_id=$1 AND intent_id=$2 AND state='running'`, taskID, intentID)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return int(n), nil
}

// syncFrontierFromEntryTx updates (or inserts in coverage mode) the matching
// coverage_frontier cell inside RecordCoverage's transaction. Waived cells stay
// waived unless a vulnerability is reported. A result that is not proven neither
// closes nor creates a cell.
func syncFrontierFromEntryTx(ctx context.Context, tx *sql.Tx, taskID int64, e CoverageEntry) error {
	var mode string
	if err := tx.QueryRowContext(ctx, `SELECT COALESCE(task_mode,'goal') FROM tasks WHERE id=$1`, taskID).Scan(&mode); err != nil {
		if err == sql.ErrNoRows {
			return nil
		}
		return err
	}
	if skip, err := leavesFrontierAlone(ctx, tx, taskID, e); err != nil || skip {
		return err
	}
	nextState := FrontierStateForOutcome(e)
	res, err := tx.ExecContext(ctx, `UPDATE coverage_frontier
SET state = CASE
      WHEN state = 'waived' AND $6 <> 'vulnerable' THEN state
      ELSE $6
    END,
    intent_id = COALESCE($7, intent_id),
    evidence = CASE WHEN $8 <> '' THEN $8 ELSE evidence END,
    updated_at = now()
WHERE task_id=$1 AND surface=$2 AND risk_area=$3 AND actor=$4 AND vector=$5`,
		taskID, e.Surface, e.RiskArea, e.Actor, e.Vector, nextState, nullID(e.IntentID), e.Evidence)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n > 0 {
		return nil
	}
	// On actor-scoped risk classes (idor_bola, authn_authz, ...), an actor-specific
	// negative or out-of-scope result must NEVER close an actor-agnostic (actor='')
	// cell, because other identities remain untested; only a confirmed vulnerability
	// promotes actor='' there.
	// On generic risk classes (injection, ssrf, route_discovery, misconfig, ...),
	// only the actor='' cell is seeded, so an actor-labeled recording closes it
	// cleanly instead of leaving actor='' permanently open with an orphan cell.
	if e.Actor != "" && (nextState == FrontierStateVulnerable || !isActorScopedRiskArea(e.RiskArea)) {
		res2, err := tx.ExecContext(ctx, `UPDATE coverage_frontier
SET state = CASE
      WHEN state = 'waived' AND $5 <> 'vulnerable' THEN state
      ELSE $5
    END,
    intent_id = COALESCE($6, intent_id),
    evidence = CASE WHEN $7 <> '' THEN $7 ELSE evidence END,
    updated_at = now()
WHERE task_id=$1 AND surface=$2 AND risk_area=$3 AND actor='' AND vector=$4`,
			taskID, e.Surface, e.RiskArea, e.Vector, nextState, nullID(e.IntentID), e.Evidence)
		if err != nil {
			return err
		}
		if n2, _ := res2.RowsAffected(); n2 > 0 {
			return nil
		}
	}
	if mode != TaskModeCoverage {
		return nil
	}
	var current int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM coverage_frontier WHERE task_id=$1`, taskID).Scan(&current); err != nil {
		return err
	}
	if current >= MaxFrontierCellsPerTask {
		return nil
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO coverage_frontier(task_id, surface, risk_area, actor, vector, state, intent_id, evidence)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
ON CONFLICT (task_id, surface, risk_area, actor, vector) DO NOTHING`,
		taskID, e.Surface, e.RiskArea, e.Actor, e.Vector, nextState, nullID(e.IntentID), e.Evidence)
	return err
}

// MarkFrontierStalled records a repeated response signature on the matching
// open frontier cells without changing their state or completion count. It
// increments stagnation_count and stores the last exchange id and time.
func (s *AssetStore) MarkFrontierStalled(ctx context.Context, taskID int64, host, template, exchangeID string) (int, error) {
	if s == nil || s.db == nil || taskID <= 0 {
		return 0, fmt.Errorf("valid task_id is required")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	host = strings.ToLower(strings.TrimSpace(host))
	hostOnly := host
	if h, _, err := net.SplitHostPort(host); err == nil {
		hostOnly = strings.ToLower(h)
	} else if strings.HasPrefix(hostOnly, "[") && strings.HasSuffix(hostOnly, "]") {
		hostOnly = strings.TrimSuffix(strings.TrimPrefix(hostOnly, "["), "]")
	}
	template = strings.TrimSpace(template)
	if hostOnly == "" && template == "" {
		return 0, nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback() //nolint:errcheck
	rows, err := tx.QueryContext(ctx, `SELECT id, surface FROM coverage_frontier
WHERE task_id = $1 AND state IN ('untested', 'running') FOR UPDATE`, taskID)
	if err != nil {
		return 0, err
	}
	var ids []int64
	for rows.Next() {
		var id int64
		var surface string
		if err := rows.Scan(&id, &surface); err != nil {
			rows.Close()
			return 0, err
		}
		if frontierCellMatchesStall(surface, host, hostOnly, template) {
			ids = append(ids, id)
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return 0, err
	}
	rows.Close()
	updated := 0
	for _, id := range ids {
		res, err := tx.ExecContext(ctx, `UPDATE coverage_frontier
SET stagnation_count = stagnation_count + 1,
    last_stagnation_exchange_id = CASE
        WHEN $2 = '' OR COALESCE(last_stagnation_exchange_id, '') = '' OR $2 >= last_stagnation_exchange_id
        THEN $2 ELSE last_stagnation_exchange_id END,
    last_stagnation_at = CASE
        WHEN $2 = '' OR COALESCE(last_stagnation_exchange_id, '') = '' OR $2 >= last_stagnation_exchange_id
        THEN now() ELSE last_stagnation_at END,
    updated_at = now()
WHERE id = $1`, id, strings.TrimSpace(exchangeID))
		if err != nil {
			return 0, err
		}
		n, _ := res.RowsAffected()
		updated += int(n)
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return updated, nil
}

// frontierCellMatchesStall matches URL-shaped surfaces by parsed host and path,
// and host-level surfaces by exact host (with or without a port).
func frontierCellMatchesStall(surface, host, hostOnly, template string) bool {
	surface = strings.TrimSpace(surface)
	if surface == "" {
		return false
	}
	if strings.Contains(surface, "://") {
		u, err := url.Parse(surface)
		if err == nil && u.Host != "" {
			if hostOnly == "" || !strings.EqualFold(u.Hostname(), hostOnly) {
				return false
			}
			trafficPort := ""
			if _, p, splitErr := net.SplitHostPort(host); splitErr == nil {
				trafficPort = p
			}
			if cellPort := u.Port(); cellPort != "" && cellPort != trafficPort {
				return false
			}
			if template == "" {
				return true
			}
			path := u.EscapedPath()
			if path == "" {
				path = "/"
			}
			return path == template || TemplatePath(path) == template
		}
	}
	if hostOnly == "" {
		return false
	}
	return strings.EqualFold(surface, host) || strings.EqualFold(surface, hostOnly)
}

// WaiveFrontierCells marks one or more open frontier cells as waived by an
// operator. A non-empty reason is required.
func (s *AssetStore) WaiveFrontierCells(taskID int64, keys []FrontierKey, reason, waivedBy string) (int, error) {
	if s == nil || s.db == nil || taskID <= 0 {
		return 0, fmt.Errorf("valid task_id is required")
	}
	reason = NormalizeCoverageField(reason)
	if reason == "" {
		return 0, ErrWaiverReasonRequired
	}
	if utf8.RuneCountInString(reason) > maxWaiverReason {
		return 0, fmt.Errorf("%w: waiver reason too long (max %d)", ErrFrontierInvalidInput, maxWaiverReason)
	}
	if len(keys) == 0 {
		return 0, fmt.Errorf("%w: at least one frontier cell is required", ErrFrontierInvalidInput)
	}
	waivedBy = NormalizeCoverageField(waivedBy)
	tx, err := s.db.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback() //nolint:errcheck
	if _, err := tx.Exec(`SELECT 1 FROM tasks WHERE id=$1 FOR UPDATE`, taskID); err != nil {
		return 0, err
	}
	updated := 0
	for _, k := range keys {
		surf := NormalizeCoverageField(k.Surface)
		risk := normRiskArea(k.RiskArea)
		vector := normCoverageVector(k.Vector)
		if utf8.RuneCountInString(vector) > MaxCoverageVector {
			return 0, fmt.Errorf("%w: vector too long (max %d)", ErrFrontierInvalidInput, MaxCoverageVector)
		}
		actor, err := normCoverageActor(k.Actor)
		if err != nil {
			return 0, fmt.Errorf("%w: %v", ErrFrontierInvalidInput, err)
		}
		if surf == "" || risk == "" {
			return 0, fmt.Errorf("%w: surface and risk_area are required for each cell", ErrFrontierInvalidInput)
		}
		res, err := tx.Exec(`UPDATE coverage_frontier
SET state='waived', waiver_reason=$6, waived_by=$7, updated_at=now()
WHERE task_id=$1 AND surface=$2 AND risk_area=$3 AND actor=$4 AND vector=$5 AND state IN ('untested','running')`,
			taskID, surf, risk, actor, vector, reason, waivedBy)
		if err != nil {
			return 0, err
		}
		if n, _ := res.RowsAffected(); n > 0 {
			updated += int(n)
		}
	}
	return updated, tx.Commit()
}

// CoverageFrontierSummary returns the task's Active-SLAM frontier report.
func (s *AssetStore) CoverageFrontierSummary(taskID int64, topN int) (*CoverageFrontierReport, error) {
	if s == nil || s.db == nil || taskID <= 0 {
		return BuildFrontierSummary(TaskModeGoal, "", nil, nil, topN), nil
	}
	mode, profile, classes, err := s.TaskCoverageConfig(taskID)
	if err != nil {
		return nil, err
	}
	epochs, err := readCoverageEpochs(s.db, taskID)
	if err != nil {
		return nil, err
	}
	rows, err := s.db.Query(`SELECT id, surface, risk_area, COALESCE(vector,''), COALESCE(actor,''), requires_device, state, COALESCE(asset_id,0), COALESCE(intent_id,0),
COALESCE(evidence,''), COALESCE(waiver_reason,''), COALESCE(waived_by,''), COALESCE(stagnation_count,0), COALESCE(last_stagnation_exchange_id,''), last_stagnation_at, updated_at
FROM coverage_frontier WHERE task_id=$1 ORDER BY risk_area, surface, actor, vector`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var cells []FrontierCell
	for rows.Next() {
		var c FrontierCell
		var id int64
		var lastStagnation sql.NullTime
		if err := rows.Scan(&id, &c.Surface, &c.RiskArea, &c.Vector, &c.Actor, &c.RequiresDevice, &c.State, &c.AssetID, &c.IntentID, &c.Evidence, &c.WaiverReason, &c.WaivedBy, &c.StagnationCount, &c.LastStagnationExchangeID, &lastStagnation, &c.UpdatedAt); err != nil {
			return nil, err
		}
		if lastStagnation.Valid {
			t := lastStagnation.Time
			c.LastStagnationAt = &t
		}
		c.Stalled = c.StagnationCount > 0
		c.Late = epochs.late(id)
		cells = append(cells, c)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	var omitted bool
	if err := s.db.QueryRow(`SELECT COALESCE((SELECT coverage_candidates_omitted FROM tasks WHERE id=$1), FALSE)`, taskID).Scan(&omitted); err != nil {
		return nil, err
	}
	cells = s.db.shownCells(cells) // AutoAR: before the ranking, so a member's order goes by what is shown
	s.rankFrontier(taskID, cells, topN)
	rep := BuildFrontierSummary(mode, profile, classes, cells, topN)
	rep.CandidatesOmitted = omitted
	if rep.Epoch = len(epochs.Bounds); rep.Epoch > 0 {
		rep.MaxEpochs = MaxCoverageEpochs
	}
	if omitted {
		rep.Capped = true
	}
	return rep, nil
}
