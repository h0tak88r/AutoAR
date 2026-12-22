package db

import (
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"
)

// ErrSourceHostNotInDeclaredScope refuses source-surface frontier seeding for
// a target host that is not covered by a declared task scope root.
var ErrSourceHostNotInDeclaredScope = errors.New("target host is not in the task's declared scope")

// SourceFrontierCell is one frontier candidate derived from static web source
// surface analysis. Vector identifies the source signal (for example
// "source:sqli", "source:rce", or empty for route-level web cells).
type SourceFrontierCell struct {
	Surface  string
	Vector   string
	RiskArea string
	Actor    string
	AssetID  int64
}

// normalizeSourceFrontierCells validates, clamps, expands canonical risk areas,
// and deduplicates a batch of source-derived frontier cells up to
// MaxFrontierCellsPerTask.
func normalizeSourceFrontierCells(cells []SourceFrontierCell) ([]SourceFrontierCell, bool, error) {
	type cellKey struct{ surface, vector, risk, actor string }
	seen := make(map[cellKey]int, min(len(cells), MaxFrontierCellsPerTask))
	clean := make([]SourceFrontierCell, 0, min(len(cells), MaxFrontierCellsPerTask))
	capped := false
	for _, c := range cells {
		surface := ClampCoverageField(NormalizeCoverageField(c.Surface), MaxCoverageSurface)
		vector := ClampCoverageField(normCoverageVector(c.Vector), MaxCoverageVector)
		actor, err := normCoverageActor(c.Actor)
		if err != nil {
			return nil, false, fmt.Errorf("%w: %v", ErrFrontierInvalidInput, err)
		}
		risks := CanonicalCoverageRiskAreas(c.RiskArea)
		if surface == "" || len(risks) == 0 {
			return nil, false, fmt.Errorf("%w: invalid source frontier cell", ErrFrontierInvalidInput)
		}
		if c.AssetID < 0 {
			c.AssetID = 0
		}
		for _, risk := range risks {
			if risk == "" || utf8.RuneCountInString(risk) > MaxCoverageRiskArea {
				return nil, false, fmt.Errorf("%w: invalid source frontier risk area %q", ErrFrontierInvalidInput, risk)
			}
			k := cellKey{surface: surface, vector: vector, risk: risk, actor: actor}
			if idx, ok := seen[k]; ok {
				if clean[idx].AssetID == 0 && c.AssetID > 0 {
					clean[idx].AssetID = c.AssetID
				}
				continue
			}
			if len(clean) >= MaxFrontierCellsPerTask {
				capped = true
				return clean, capped, nil
			}
			seen[k] = len(clean)
			clean = append(clean, SourceFrontierCell{
				Surface:  surface,
				Vector:   vector,
				RiskArea: risk,
				Actor:    actor,
				AssetID:  c.AssetID,
			})
		}
	}
	return clean, capped, nil
}

// IngestSourceSurfaceCells inserts source-derived web frontier candidate cells
// and their ledger observations only when targetHost is covered by a declared
// (non-auto) domain or IP scope root of the task. Existing frontier cells and
// recorded ledger verdicts are never overwritten. Returns frontier cells added,
// ledger observations added, whether the frontier count reached the per-task
// cap (frontierFull), and whether any eligible candidate was omitted (omitted).
func (s *AssetStore) IngestSourceSurfaceCells(taskID int64, targetHost string, cells []SourceFrontierCell, evidence string, candidatesOmitted bool) (added, ledgerAdded int, frontierFull, omitted bool, err error) {
	if s == nil || s.db == nil || taskID <= 0 || len(cells) == 0 {
		return 0, 0, false, false, nil
	}
	evidence = NormalizeCoverageField(evidence)
	if utf8.RuneCountInString(evidence) > MaxCoverageEvidence {
		return 0, 0, false, false, fmt.Errorf("%w: evidence too long (max %d)", ErrFrontierInvalidInput, MaxCoverageEvidence)
	}
	host := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(targetHost)), ".")
	if host == "" {
		return 0, 0, false, false, ErrSourceHostNotInDeclaredScope
	}
	declared, err := s.HostInDeclaredScope(taskID, host)
	if err != nil {
		return 0, 0, false, false, err
	}
	if !declared {
		return 0, 0, false, false, ErrSourceHostNotInDeclaredScope
	}

	clean, normCapped, err := normalizeSourceFrontierCells(cells)
	if err != nil {
		return 0, 0, false, false, err
	}
	omitted = candidatesOmitted || normCapped

	mode, _, _, err := s.TaskCoverageConfig(taskID)
	if err != nil {
		return 0, 0, false, false, err
	}
	if mode != TaskModeCoverage {
		return 0, 0, false, false, nil
	}

	tx, err := s.db.Begin()
	if err != nil {
		return 0, 0, false, false, err
	}
	defer tx.Rollback() //nolint:errcheck
	if _, err := tx.Exec(`SELECT 1 FROM tasks WHERE id=$1 FOR UPDATE`, taskID); err != nil {
		return 0, 0, false, false, err
	}
	var current int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM coverage_frontier WHERE task_id=$1`, taskID).Scan(&current); err != nil {
		return 0, 0, false, false, err
	}
	var ledgerCurrent int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM coverage_ledger WHERE task_id=$1`, taskID).Scan(&ledgerCurrent); err != nil {
		return 0, 0, false, false, err
	}
	for _, c := range clean {
		if current+added >= MaxFrontierCellsPerTask {
			var frontierExists bool
			if err := tx.QueryRow(`SELECT EXISTS (SELECT 1 FROM coverage_frontier
WHERE task_id=$1 AND surface=$2 AND risk_area=$3 AND actor=$4 AND vector=$5)`,
				taskID, c.Surface, c.RiskArea, c.Actor, c.Vector).Scan(&frontierExists); err != nil {
				return 0, 0, false, false, err
			}
			if !frontierExists {
				omitted = true
				continue
			}
		} else {
			res, err := tx.Exec(`INSERT INTO coverage_frontier(task_id, surface, risk_area, actor, vector, requires_device, state, asset_id)
VALUES ($1, $2, $3, $4, $5, FALSE, 'untested', NULLIF($6, 0))
ON CONFLICT (task_id, surface, risk_area, actor, vector) DO NOTHING`,
				taskID, c.Surface, c.RiskArea, c.Actor, c.Vector, c.AssetID)
			if err != nil {
				return 0, 0, false, false, err
			}
			if n, _ := res.RowsAffected(); n > 0 {
				added++
			}
		}
		var ledgerExists bool
		if err := tx.QueryRow(`SELECT EXISTS (SELECT 1 FROM coverage_ledger
WHERE task_id=$1 AND surface=$2 AND risk_area=$3 AND vector=$4)`,
			taskID, c.Surface, c.RiskArea, c.Vector).Scan(&ledgerExists); err != nil {
			return 0, 0, false, false, err
		}
		if ledgerExists || ledgerCurrent >= MaxCoverageRowsPerTask {
			continue
		}
		const reason = "static source surface observation"
		if _, err := tx.Exec(`INSERT INTO coverage_ledger_history(task_id, surface, risk_area, actor, vector, outcome, evidence, reason, worker, intent_id)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,'',NULL)`,
			taskID, c.Surface, c.RiskArea, c.Actor, c.Vector, OutcomeNeedsFollowUp, evidence, reason); err != nil {
			return 0, 0, false, false, err
		}
		if _, err := tx.Exec(`INSERT INTO coverage_ledger(task_id, surface, risk_area, actor, vector, outcome, evidence, reason, worker, intent_id)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,'',NULL)
ON CONFLICT (task_id, surface, risk_area, vector) DO NOTHING`,
			taskID, c.Surface, c.RiskArea, c.Actor, c.Vector, OutcomeNeedsFollowUp, evidence, reason); err != nil {
			return 0, 0, false, false, err
		}
		ledgerCurrent++
		ledgerAdded++
	}
	frontierFull = current+added >= MaxFrontierCellsPerTask || omitted
	if omitted {
		if _, err := tx.Exec(`UPDATE tasks SET coverage_candidates_omitted=TRUE WHERE id=$1`, taskID); err != nil {
			return 0, 0, false, false, err
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, 0, false, false, err
	}
	return added, ledgerAdded, frontierFull, omitted, nil
}

// CoverageFrontierFull reports whether the task's coverage frontier has
// reached MaxFrontierCellsPerTask.
func (s *AssetStore) CoverageFrontierFull(taskID int64) (bool, error) {
	if s == nil || s.db == nil || taskID <= 0 {
		return false, nil
	}
	var current int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM coverage_frontier WHERE task_id=$1`, taskID).Scan(&current); err != nil {
		return false, err
	}
	return current >= MaxFrontierCellsPerTask, nil
}
