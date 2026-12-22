package db

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"unicode/utf8"
)

// ErrAndroidAppNotInDeclaredScope refuses Android frontier seeding for a
// package the task has not declared as an app scope root.
var ErrAndroidAppNotInDeclaredScope = errors.New("Android app package is not in the task's declared scope")

// ClampCoverageField deterministically bounds one normalized coverage field to
// max runes. Overlong values keep a readable prefix and a "~<8 hex>" suffix of
// the SHA-256 of the full value, so hostile APK names never abort ingestion and
// two long values that share a prefix do not collapse silently.
func ClampCoverageField(s string, max int) string {
	if max <= 0 {
		return s
	}
	runes := []rune(s)
	if len(runes) <= max {
		return s
	}
	sum := sha256.Sum256([]byte(s))
	hexSum := hex.EncodeToString(sum[:])
	const suffixLen = 9 // "~" + 8 hex
	if max <= suffixLen {
		return hexSum[:min(max, len(hexSum))]
	}
	return string(runes[:max-suffixLen]) + "~" + hexSum[:8]
}

// Android risk areas seeded by ingest_android_surface and the generic app
// review cells. They match the built-in android_apk coverage profile.
const (
	AndroidRiskExportedComponent = "exported_component"
	AndroidRiskDeeplink          = "deeplink"
	AndroidRiskProviderAccess    = "provider_access"
	AndroidRiskInsecureConfig    = "insecure_config"
	AndroidRiskHardcodedSecret   = "hardcoded_secret"
	AndroidRiskInsecureLogging   = "insecure_logging"
	AndroidRiskInsecureStorage   = "insecure_storage"
	AndroidRiskWeakCrypto        = "weak_crypto"
	AndroidRiskWebview           = "webview"
	AndroidRiskNativeCode        = "native_code"
)

// AndroidFrontierCell is one frontier candidate derived from static Android
// surface analysis. Vector is the entry vector on the component/app surface
// (activity, provider, deeplink, manifest, secret:<kind>); RequiresDevice marks
// a runtime-only cell excluded from the static-phase stop.
type AndroidFrontierCell struct {
	Surface        string
	Vector         string
	RiskArea       string
	Actor          string
	RequiresDevice bool
	AssetID        int64
}

// IngestAndroidSurfaceCells inserts APK-derived frontier candidate cells and
// their ledger observations only when the Android package is a declared
// (non-auto) app scope root of the task. Each new frontier cell gets one
// coverage_ledger observation with outcome needs_follow_up and the supplied
// evidence; an existing ledger cell is never overwritten (a worker's later
// result or a finding stays authoritative). It preserves existing frontier
// cells, normalizes/deduplicates the batch, and returns frontier cells added,
// ledger observations added, and whether the per-task frontier cap was reached.
// candidatesOmitted records that the caller stopped enumerating candidates at
// the cap; that omission is persisted on the task so completion gates still
// see it when deduplication leaves fewer stored rows than the cap. No cell
// outside the declared app package reaches this batch because callers build
// surfaces from the same Surface document, and an undeclared package refuses
// the batch.
func (s *AssetStore) IngestAndroidSurfaceCells(taskID int64, pkg string, cells []AndroidFrontierCell, evidence string, candidatesOmitted bool) (added, ledgerAdded int, capped bool, err error) {
	if s == nil || s.db == nil || taskID <= 0 || len(cells) == 0 {
		return 0, 0, false, nil
	}
	evidence = NormalizeCoverageField(evidence)
	if utf8.RuneCountInString(evidence) > MaxCoverageEvidence {
		return 0, 0, false, fmt.Errorf("%w: evidence too long (max %d)", ErrFrontierInvalidInput, MaxCoverageEvidence)
	}
	normPkg, err := NormalizeAndroidPackage(pkg)
	if err != nil {
		return 0, 0, false, err
	}
	declared, err := s.AppInDeclaredScope(taskID, normPkg)
	if err != nil {
		return 0, 0, false, err
	}
	if !declared {
		return 0, 0, false, ErrAndroidAppNotInDeclaredScope
	}

	type cellKey struct{ surface, vector, risk, actor string }
	seen := make(map[cellKey]int, min(len(cells), MaxFrontierCellsPerTask))
	clean := make([]AndroidFrontierCell, 0, min(len(cells), MaxFrontierCellsPerTask))
	capped = len(cells) > MaxFrontierCellsPerTask
	omitted := candidatesOmitted
	for _, c := range cells {
		if len(clean) >= MaxFrontierCellsPerTask {
			capped = true
			omitted = true
			break
		}
		surface := ClampCoverageField(NormalizeCoverageField(c.Surface), MaxCoverageSurface)
		vector := ClampCoverageField(normCoverageVector(c.Vector), MaxCoverageVector)
		risk := normRiskArea(c.RiskArea)
		actor, err := normCoverageActor(c.Actor)
		if err != nil {
			return 0, 0, false, fmt.Errorf("%w: %v", ErrFrontierInvalidInput, err)
		}
		if surface == "" || risk == "" || utf8.RuneCountInString(risk) > MaxCoverageRiskArea {
			return 0, 0, false, fmt.Errorf("%w: invalid Android frontier cell", ErrFrontierInvalidInput)
		}
		if c.AssetID < 0 {
			c.AssetID = 0
		}
		k := cellKey{surface: surface, vector: vector, risk: risk, actor: actor}
		if i, ok := seen[k]; ok {
			clean[i].RequiresDevice = clean[i].RequiresDevice || c.RequiresDevice
			if clean[i].AssetID == 0 && c.AssetID > 0 {
				clean[i].AssetID = c.AssetID
			}
			continue
		}
		seen[k] = len(clean)
		c.Surface, c.Vector, c.RiskArea, c.Actor = surface, vector, risk, actor
		clean = append(clean, c)
	}

	mode, _, _, err := s.TaskCoverageConfig(taskID)
	if err != nil {
		return 0, 0, false, err
	}
	if mode != TaskModeCoverage {
		return 0, 0, false, nil
	}

	tx, err := s.db.Begin()
	if err != nil {
		return 0, 0, false, err
	}
	defer tx.Rollback() //nolint:errcheck
	if _, err := tx.Exec(`SELECT 1 FROM tasks WHERE id=$1 FOR UPDATE`, taskID); err != nil {
		return 0, 0, false, err
	}
	var current int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM coverage_frontier WHERE task_id=$1`, taskID).Scan(&current); err != nil {
		return 0, 0, false, err
	}
	var ledgerCurrent int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM coverage_ledger WHERE task_id=$1`, taskID).Scan(&ledgerCurrent); err != nil {
		return 0, 0, false, err
	}
	capped = capped || current >= MaxFrontierCellsPerTask
	for _, c := range clean {
		if current+added >= MaxFrontierCellsPerTask {
			var exists bool
			if err := tx.QueryRow(`SELECT EXISTS (SELECT 1 FROM coverage_frontier
WHERE task_id=$1 AND surface=$2 AND risk_area=$3 AND actor=$4 AND vector=$5)`,
				taskID, c.Surface, c.RiskArea, c.Actor, c.Vector).Scan(&exists); err != nil {
				return 0, 0, false, err
			}
			if exists {
				continue
			}
			capped = true
			omitted = true
			break
		}
		res, err := tx.Exec(`INSERT INTO coverage_frontier(task_id, surface, risk_area, actor, vector, requires_device, state, asset_id)
VALUES ($1, $2, $3, $4, $5, $6, 'untested', NULLIF($7, 0))
ON CONFLICT (task_id, surface, risk_area, actor, vector) DO NOTHING`,
			taskID, c.Surface, c.RiskArea, c.Actor, c.Vector, c.RequiresDevice, c.AssetID)
		if err != nil {
			return 0, 0, false, err
		}
		if n, _ := res.RowsAffected(); n > 0 {
			added++
		}
		// Record the static observation once per (task, surface, risk, vector);
		// never overwrite a worker's later outcome. Breaking on the cap above
		// guarantees no ledger row exists without its frontier cell.
		var exists bool
		if err := tx.QueryRow(`SELECT EXISTS (SELECT 1 FROM coverage_ledger
WHERE task_id=$1 AND surface=$2 AND risk_area=$3 AND vector=$4)`,
			taskID, c.Surface, c.RiskArea, c.Vector).Scan(&exists); err != nil {
			return 0, 0, false, err
		}
		if exists || ledgerCurrent >= MaxCoverageRowsPerTask {
			continue
		}
		const reason = "static Android surface observation"
		if _, err := tx.Exec(`INSERT INTO coverage_ledger_history(task_id, surface, risk_area, actor, vector, outcome, evidence, reason, worker, intent_id)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,'',NULL)`,
			taskID, c.Surface, c.RiskArea, c.Actor, c.Vector, OutcomeNeedsFollowUp, evidence, reason); err != nil {
			return 0, 0, false, err
		}
		if _, err := tx.Exec(`INSERT INTO coverage_ledger(task_id, surface, risk_area, actor, vector, outcome, evidence, reason, worker, intent_id)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,'',NULL)
ON CONFLICT (task_id, surface, risk_area, vector) DO NOTHING`,
			taskID, c.Surface, c.RiskArea, c.Actor, c.Vector, OutcomeNeedsFollowUp, evidence, reason); err != nil {
			return 0, 0, false, err
		}
		ledgerCurrent++
		ledgerAdded++
	}
	if omitted {
		if _, err := tx.Exec(`UPDATE tasks SET coverage_candidates_omitted=TRUE WHERE id=$1`, taskID); err != nil {
			return 0, 0, false, err
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, 0, false, err
	}
	return added, ledgerAdded, capped || omitted, nil
}

// MarkCoverageCandidatesOmitted records that a coverage task omitted eligible
// candidate surfaces (such as truncated or oversized static URLs), so
// completion summaries do not treat the retained subset as complete coverage.
func (s *AssetStore) MarkCoverageCandidatesOmitted(taskID int64) error {
	if s == nil || s.db == nil || taskID <= 0 {
		return nil
	}
	_, err := s.db.Exec(`UPDATE tasks SET coverage_candidates_omitted=TRUE WHERE id=$1 AND task_mode=$2`, taskID, TaskModeCoverage)
	return err
}
