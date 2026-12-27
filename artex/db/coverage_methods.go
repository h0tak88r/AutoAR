package db

import (
	"context"
	"database/sql"
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// HTTPVectorPrefix marks the vector of a cell that is about one HTTP method of an
// endpoint, e.g. "http:post". The vector is part of the key of a cell, so a test
// of GET does not cover POST.
const HTTPVectorPrefix = "http:"

var httpMethodVectorRe = regexp.MustCompile(`^(?:http[ :/]+)?(get|head|post|put|patch|delete|options|trace|connect|propfind|proppatch|mkcol|copy|move|lock|unlock|query)$`)

// methodVector returns the vector of an HTTP method however it is written ("POST",
// "http:post"), and "" for anything else.
func methodVector(s string) string {
	if m := httpMethodVectorRe.FindStringSubmatch(strings.ToLower(strings.TrimSpace(s))); m != nil {
		return HTTPVectorPrefix + m[1]
	}
	return ""
}

// CoverageMethodVector returns the vector of the cell that covers riskArea on an
// endpoint called with method. It is empty when the method is unknown, and for the
// risk classes that are about the host or the page and not about one request.
func CoverageMethodVector(method, riskArea string) string {
	if !isMethodScopedRiskArea(riskArea) {
		return ""
	}
	return methodVector(method)
}

func isMethodScopedRiskArea(riskArea string) bool {
	switch normRiskArea(riskArea) {
	case "route_discovery", "subdomain_asset", "port_service", "js_static_secrets", "secrets_leakage":
		return false
	}
	return true
}

// SplitMethodSurface takes the method out of a surface written as a request line
// ("POST https://host/x").
func SplitMethodSurface(surface string) (rest, vector string) {
	first, after, ok := strings.Cut(surface, " ")
	if !ok || first != strings.ToUpper(first) || !strings.HasPrefix(after, "/") && !strings.Contains(after, "://") {
		return surface, ""
	}
	if vector = methodVector(first); vector == "" {
		return surface, ""
	}
	return strings.TrimSpace(after), vector
}

// seedFrontierMatrix seeds the cells of surfaces x riskAreas. An endpoint asset is
// one URL with one method, so its cells carry that method, except for the risk
// classes that do not depend on it.
func (s *AssetStore) seedFrontierMatrix(taskID int64, surfaces []frontierSurface, riskAreas []string) (int, bool, error) {
	var shared, perMethod []string
	for _, ra := range riskAreas {
		if isMethodScopedRiskArea(ra) {
			perMethod = append(perMethod, ra)
		} else {
			shared = append(shared, ra)
		}
	}
	added, sharedCapped, err := s.seedFrontierCells(taskID, surfaces, shared)
	if err != nil {
		return added, sharedCapped, err
	}
	if len(perMethod) == 0 {
		if sharedCapped {
			if omErr := s.MarkCoverageCandidatesOmitted(taskID); omErr != nil {
				return added, sharedCapped, omErr
			}
		}
		return added, sharedCapped, nil
	}
	withMethods, err := s.surfacesWithMethods(surfaces)
	if err != nil {
		return added, sharedCapped, err
	}
	n, methodCapped, err := s.seedFrontierCells(taskID, withMethods, perMethod)
	if err != nil {
		return added + n, sharedCapped || methodCapped, err
	}
	capped := sharedCapped || methodCapped
	if capped {
		if omErr := s.MarkCoverageCandidatesOmitted(taskID); omErr != nil {
			return added + n, capped, omErr
		}
	}
	return added + n, capped, s.settleSharedMethodCells(taskID, !capped)
}

// surfacesWithMethods returns surfaces with the method of their endpoint asset as
// the vector.
func (s *AssetStore) surfacesWithMethods(surfaces []frontierSurface) ([]frontierSurface, error) {
	ids := make([]int64, 0, len(surfaces))
	for _, sf := range surfaces {
		ids = append(ids, sf.AssetID)
	}
	rows, err := s.db.Query(`SELECT id, method FROM assets WHERE id = ANY($1::bigint[]) AND type='endpoint' AND COALESCE(method,'') <> ''`, ids)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	vectors := map[int64]string{}
	for rows.Next() {
		var id int64
		var method string
		if err := rows.Scan(&id, &method); err != nil {
			return nil, err
		}
		vectors[id] = methodVector(method)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := slices.Clone(surfaces)
	for i := range out {
		if out[i].Vector == "" {
			out[i].Vector = vectors[out[i].AssetID]
		}
	}
	return out, nil
}

// settleSharedMethodCells deals with the cells without a method that stand next to
// cells with one, as a task has them that was seeded before methods were told
// apart. One that an operator waived was waived for every method. Untested legacy
// cells are deleted only when deleteLegacyUntested is true (i.e. seeding was not
// capped, so all method successors were materialized).
func (s *AssetStore) settleSharedMethodCells(taskID int64, deleteLegacyUntested bool) error {
	const sameCell = `m.task_id=$1 AND g.task_id=$1 AND g.vector='' AND m.vector LIKE 'http:%'
  AND m.surface=g.surface AND m.risk_area=g.risk_area AND m.actor=g.actor`
	if _, err := s.db.Exec(`UPDATE coverage_frontier m
SET state='waived', waiver_reason=g.waiver_reason, waived_by=g.waived_by, updated_at=now()
FROM coverage_frontier g
WHERE `+sameCell+` AND g.state='waived' AND m.state IN ('untested','running')`, taskID); err != nil {
		return err
	}
	if !deleteLegacyUntested {
		return nil
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	// The older cell takes the method and keeps its id: replaced by a newer one it
	// would leave its coverage epoch (coverage_epochs.go) untested.
	successors, err := queryList(tx, func(rows *sql.Rows) (c struct {
		old, asset int64
		vector     string
	}, err error) {
		err = rows.Scan(&c.old, &c.vector, &c.asset)
		return c, err
	}, `DELETE FROM coverage_frontier d USING (
  SELECT DISTINCT ON (g.id) g.id AS old, m.id AS new
  FROM coverage_frontier g JOIN coverage_frontier m ON `+sameCell+`
  WHERE g.state='untested' AND m.state='untested' AND m.id>g.id ORDER BY g.id, m.id) s
WHERE d.id=s.new RETURNING s.old, d.vector, COALESCE(d.asset_id,0)`, taskID)
	if err != nil {
		return err
	}
	for _, c := range successors {
		if _, err := tx.Exec(`UPDATE coverage_frontier SET vector=$2, asset_id=NULLIF($3,0), updated_at=now() WHERE id=$1`, c.old, c.vector, c.asset); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(`DELETE FROM coverage_frontier g USING coverage_frontier m
WHERE `+sameCell+` AND g.state='untested'`, taskID); err != nil {
		return err
	}
	return tx.Commit()
}

const methodVectorsSQL = `SELECT DISTINCT vector FROM coverage_frontier
WHERE task_id=$1 AND surface=$2 AND risk_area=$3 AND vector LIKE 'http:%' ORDER BY vector`

// OpenCoverageMethods returns the method vectors of a surface and risk class that
// still have an open cell.
func (s *AssetStore) OpenCoverageMethods(taskID int64, surface, riskArea string) ([]string, error) {
	return s.OpenCoverageMethodsContext(context.Background(), taskID, surface, riskArea)
}

func (s *AssetStore) OpenCoverageMethodsContext(ctx context.Context, taskID int64, surface, riskArea string) ([]string, error) {
	surface, _ = SplitMethodSurface(NormalizeCoverageField(surface))
	var out []string
	for _, ra := range CanonicalCoverageRiskAreas(riskArea) {
		vectors, err := queryListContext(ctx, s.db, scanString, `SELECT DISTINCT vector FROM coverage_frontier
WHERE task_id=$1 AND surface=$2 AND risk_area=$3 AND vector LIKE 'http:%' AND state IN ('untested','running') ORDER BY vector`,
			taskID, surface, ra)
		if err != nil {
			return nil, err
		}
		out = append(out, vectors...)
	}
	slices.Sort(out)
	return slices.Compact(out), nil
}

// expandMethodEntries turns a result without a method, on a surface whose cells
// have one, into one entry per method its evidence shows. Without any it stays as
// it is and closes no cell.
func expandMethodEntries(ctx context.Context, q contextQuerier, taskID int64, entries []CoverageEntry) ([]CoverageEntry, error) {
	out := make([]CoverageEntry, 0, len(entries))
	for _, e := range entries {
		if e.Vector != "" || !e.Proven || len(e.ProvenMethods) == 0 {
			out = append(out, e)
			continue
		}
		vectors, err := methodVectorsOf(ctx, q, taskID, e.Surface, e.RiskArea)
		if err != nil {
			return nil, err
		}
		before := len(out)
		for _, v := range vectors {
			if slices.ContainsFunc(e.ProvenMethods, func(m string) bool { return methodVector(m) == v }) {
				one := e
				one.Vector = v
				out = append(out, one)
			}
		}
		if len(out) == before {
			out = append(out, e)
		}
	}
	return out, nil
}

func methodVectorsOf(ctx context.Context, q contextQuerier, taskID int64, surface, riskArea string) ([]string, error) {
	return queryListContext(ctx, q, scanString, methodVectorsSQL, taskID, surface, riskArea)
}

// closesCoverage reports whether an outcome would close a cell.
func closesCoverage(outcome string) bool {
	switch strings.ToLower(strings.TrimSpace(outcome)) {
	case OutcomeReported, OutcomeNoIssueFound, OutcomeRuledOut, OutcomeNotApplicable:
		return true
	}
	return false
}

// leavesFrontierAlone reports whether an entry must not touch the frontier: a
// result that would close a cell but that nothing recorded shows, or one that does
// not say its method on a surface whose cells have one.
func leavesFrontierAlone(ctx context.Context, q contextQuerier, taskID int64, e CoverageEntry) (bool, error) {
	if closesCoverage(e.Outcome) && !e.Proven {
		return true, nil
	}
	if e.Vector != "" {
		return false, nil
	}
	vectors, err := methodVectorsOf(ctx, q, taskID, e.Surface, e.RiskArea)
	if err != nil {
		return false, fmt.Errorf("read the methods of a surface: %w", err)
	}
	return len(vectors) > 0, nil
}
