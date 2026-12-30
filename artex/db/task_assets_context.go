package db

import "strconv"

// directTaskContextCTE is the current task plus exactly its explicitly related
// source tasks. It is deliberately non-recursive.
const directTaskContextCTE = `
context_tasks AS (
  SELECT t.id AS task_id, t.exploration_id
  FROM tasks t
  WHERE t.id=$1 AND t.deleted_at IS NULL
  UNION ALL
  SELECT source.id, source.exploration_id
  FROM task_relations relation
  JOIN tasks source ON source.id=relation.source_task_id AND source.deleted_at IS NULL
  WHERE relation.task_id=$1
)`

// context_domain_rows is the domain-bearing scope active in the current task
// context (current task plus direct source tasks). Shared-IP matching uses it
// only to corroborate that a named host already belongs to declared scope;
// IP/CIDR network rules still come from each query's own scope_rows.
// Materialize just the domain rules once. Inlining this into the correlated
// shared-IP check can repeat the declared-scope lookup for each candidate.
const contextDomainRowsDeclaredCTE = `context_domain_rows AS MATERIALIZED (
  SELECT ts.kind, ts.domain, ts.port
  FROM task_scope ts
  JOIN context_tasks ctx ON ctx.task_id=ts.task_id
  WHERE ts.kind IN ('exact_host','root_domain','subdomain') AND ` + declaredScopeFilter + `
)`

// contextDomainRowsApprovedCTE is the operator-approved variant used by the
// read paths whose scope_rows only include approved rows.
const contextDomainRowsApprovedCTE = `context_domain_rows AS (
  SELECT ts.*
  FROM task_scope ts
  JOIN context_tasks ctx ON ctx.task_id=ts.task_id
  WHERE ts.approved_by_operator=true AND ` + declaredScopeFilter + `
)`

// Hostname comparisons go through the same normalization as DomainKey (trim
// whitespace, lowercase, drop trailing dots) so an imported URL such as
// https://api.example.com./ still matches its approved exact_host row.
const (
	normAssetDomain     = `rtrim(lower(btrim(a.domain)), '.')`
	normAssetRootDomain = `rtrim(lower(btrim(a.root_domain)), '.')`
	normScopeDomain     = `rtrim(lower(btrim(ds.domain)), '.')`
)

// assetEffectivePortSQL derives the numeric port (1..65535, or 0 if none) of a
// service or endpoint asset: a.port when stored, otherwise an explicit :port in
// a.url, otherwise the scheme default (80 for http/ws, 443 for https/wss).
const assetEffectivePortSQL = `COALESCE(
  NULLIF(a.port, 0),
  CASE
    WHEN (regexp_match(COALESCE(a.url, ''), '^[a-zA-Z][a-zA-Z0-9+.-]*://(?:[^/@?#]*@)?(?:\[[^]]+\]|[^/:?#]+):([0-9]{1,5})(?:[/?#]|$)'))[1] IS NOT NULL
     AND ((regexp_match(COALESCE(a.url, ''), '^[a-zA-Z][a-zA-Z0-9+.-]*://(?:[^/@?#]*@)?(?:\[[^]]+\]|[^/:?#]+):([0-9]{1,5})(?:[/?#]|$)'))[1])::integer BETWEEN 1 AND 65535
    THEN ((regexp_match(COALESCE(a.url, ''), '^[a-zA-Z][a-zA-Z0-9+.-]*://(?:[^/@?#]*@)?(?:\[[^]]+\]|[^/:?#]+):([0-9]{1,5})(?:[/?#]|$)'))[1])::integer
    ELSE NULL
  END,
  CASE
    WHEN lower(COALESCE(a.url, '')) LIKE 'https://%' OR lower(COALESCE(a.url, '')) LIKE 'wss://%' THEN 443
    WHEN lower(COALESCE(a.url, '')) LIKE 'http://%' OR lower(COALESCE(a.url, '')) LIKE 'ws://%' THEN 80
    ELSE 0
  END
)`

const (
	assetMatchesScopePortTS = `(ts.port = 0 OR a.type NOT IN ('service','endpoint') OR (` + assetEffectivePortSQL + `) = ts.port)`
	assetMatchesScopePortDS = `(ds.port = 0 OR a.type NOT IN ('service','endpoint') OR (` + assetEffectivePortSQL + `) = ds.port)`
)

// ipScopeAssetBelongsToContext keeps an ip/cidr scope match from pulling
// unrelated global assets that merely share a CDN/edge IP with the task's
// target. Assets that are IP-literal, associated with the task context, or
// covered by a declared domain scope row in context_domain_rows still match;
// named services from another target on the same shared IP do not.
const ipScopeAssetBelongsToContext = `(
  a.domain IS NULL OR try_inet(` + normAssetDomain + `) IS NOT NULL
  OR EXISTS (SELECT 1 FROM context_tasks ctx WHERE ctx.task_id = ANY(a.task_ids))
  OR EXISTS (
    SELECT 1 FROM context_domain_rows ds
    WHERE ` + normScopeDomain + ` <> ''
      AND ` + assetMatchesScopePortDS + `
      AND (
        (ds.kind = 'exact_host' AND ` + normAssetDomain + ` = ` + normScopeDomain + `)
        OR (
          ds.kind IN ('root_domain','subdomain')
          AND (
            ` + normAssetDomain + ` = ` + normScopeDomain + `
            OR ` + normAssetRootDomain + ` = ` + normScopeDomain + `
            OR (a.domain IS NOT NULL AND right(` + normAssetDomain + `, length(` + normScopeDomain + `)+1) = '.' || ` + normScopeDomain + `)
            OR (a.root_domain IS NOT NULL AND right(` + normAssetRootDomain + `, length(` + normScopeDomain + `)+1) = '.' || ` + normScopeDomain + `)
          )
        )
      )
  )
)`

// Match all scoped networks in one pass, even without the optional GiST
// index. OFFSET 0 keeps the correlated shared-IP and per-row port checks
// outside the subquery so PostgreSQL runs them only for matching addresses.
const contextIPMatch = `FROM (
    SELECT * FROM assets
    WHERE EXISTS (SELECT 1 FROM scope_rows WHERE kind IN ('ip','cidr'))
      AND (
        (ip IS NOT NULL AND try_inet(ip) <<= ANY(ARRAY(SELECT net::inet FROM scope_rows WHERE kind IN ('ip','cidr'))))
        OR (domain IS NOT NULL AND try_inet(domain) <<= ANY(ARRAY(SELECT net::inet FROM scope_rows WHERE kind IN ('ip','cidr'))))
      )
    OFFSET 0
  ) a
  WHERE ` + ipScopeAssetBelongsToContext + `
    AND EXISTS (
      SELECT 1 FROM scope_rows ts
      WHERE ts.kind IN ('ip','cidr')
        AND (
          (a.ip IS NOT NULL AND try_inet(a.ip) <<= ts.net)
          OR (a.domain IS NOT NULL AND try_inet(a.domain) <<= ts.net)
        )
        AND ` + assetMatchesScopePortTS + `
    )`

// The uncorrelated EXISTS lets PostgreSQL skip the whole join when there
// are no ICP rules, whichever side it chooses for the outer loop.
const contextICPMatch = `FROM scope_rows ts JOIN assets a ON (
       lower(regexp_replace(COALESCE(a.icp,''), '[[:space:]]+', '', 'g')) = ts.value
       OR lower(regexp_replace(COALESCE(a.app_icp,''), '[[:space:]]+', '', 'g')) = ts.value
  )
  WHERE ts.kind='icp' AND EXISTS (SELECT 1 FROM scope_rows WHERE kind='icp')`

const contextCoverageCTE = directTaskContextCTE + `,
task_companies AS (
  SELECT DISTINCT ts.company_id
  FROM task_scope ts
  JOIN context_tasks ctx ON ctx.task_id=ts.task_id
  WHERE ts.kind='company' AND ts.company_id IS NOT NULL AND ts.approved_by_operator=true
),
scope_rows AS (
  SELECT ts.*
  FROM task_scope ts
  JOIN context_tasks ctx ON ctx.task_id=ts.task_id
  WHERE ` + declaredScopeFilter + `
),
` + contextDomainRowsDeclaredCTE + `,
` + coverageScopeMatches + `,
target AS (
  SELECT a.id, a.type, a.label
  FROM scope_matches a
  WHERE NOT EXISTS (SELECT 1 FROM task_companies)
     OR a.company_id IS NULL
     OR a.company_id IN (SELECT company_id FROM task_companies)
	UNION
	SELECT a.id, a.type,
	       COALESCE(a.url, a.domain, a.ip, a.app_name, a.root_domain, '') AS label
	FROM assets a
	JOIN exploration_anchors ea ON ea.asset_id=a.id
	JOIN exploration_nodes en ON en.id=ea.node_id AND en.kind='fact'
	JOIN context_tasks ctx ON ctx.exploration_id=en.exploration_id
	WHERE NOT EXISTS (SELECT 1 FROM task_companies)
	   OR a.company_id IS NULL
	   OR a.company_id IN (SELECT company_id FROM task_companies)
),
tested AS (
  SELECT DISTINCT ea.asset_id
  FROM exploration_anchors ea
  JOIN exploration_nodes en ON en.id=ea.node_id AND en.kind='fact'
  JOIN assets a ON a.id=ea.asset_id
  JOIN context_tasks ctx ON ctx.exploration_id=en.exploration_id
  WHERE NOT EXISTS (SELECT 1 FROM task_companies)
     OR a.company_id IS NULL
     OR a.company_id IN (SELECT company_id FROM task_companies)
)`

// scopeTargetCTE selects every asset that BELONGS to the current task's (and its
// direct source tasks') operator-approved scope — membership, not literal value:
// a root_domain scope pulls in every subdomain / service / endpoint whose own
// root_domain column equals it; an ip/cidr scope pulls in assets whose ip OR
// IP-literal host falls inside the net. $1 is the task id. Agent/auto rows
// (approved_by_operator=false) are coverage-only and never widen this read path.
// Unlike contextCoverageCTE it carries neither the fact-anchor union nor the
// tested set — it is pure "in declared scope", independent of what has already
// been touched. Used by the agent's list_assets so a query returns the task's
// relevant assets, not the whole shared store.
//
// When the task (or a direct source) is associated with one or more approved
// companies, scope membership is additionally bounded to those companies:
// assets are global and a reused IP:port may still be owned by another company
// from an earlier run, so an ip/cidr/domain rule alone must never surface
// another company's assets in this task's asset library.
//
// A wildcard below a registrable domain (*.eu.example.com) has the scope row of the name
// eu.example.com. What the agents recorded below such a name belongs to the task too, and so
// does what AutoAR told about.
const scopeTargetCTE = `
context_tasks AS (
  SELECT t.id AS task_id
  FROM tasks t
  WHERE t.id=$1 AND t.deleted_at IS NULL
  UNION ALL
  SELECT source.id
  FROM task_relations relation
  JOIN tasks source ON source.id=relation.source_task_id AND source.deleted_at IS NULL
  WHERE relation.task_id=$1
),
task_companies AS (
  SELECT DISTINCT ts.company_id
  FROM task_scope ts
  JOIN context_tasks ctx ON ctx.task_id=ts.task_id
  WHERE ts.kind='company' AND ts.company_id IS NOT NULL AND ts.approved_by_operator=true
),
` + contextDomainRowsApprovedCTE + `,
scope_rows AS (
  SELECT ts.*
  FROM task_scope ts
  JOIN context_tasks ctx ON ctx.task_id=ts.task_id
  WHERE ts.approved_by_operator=true
),
scope_matches AS (
  SELECT a.id, a.company_id
  FROM scope_rows ts JOIN assets a ON a.company_id = ts.company_id
  WHERE ts.kind='company'
  UNION
  SELECT a.id, a.company_id
  FROM scope_rows ts JOIN assets a ON a.root_domain = ts.domain
  WHERE ts.kind='root_domain' AND ` + assetMatchesScopePortTS + `
  UNION
  SELECT a.id, a.company_id
  FROM scope_rows ts JOIN assets a ON a.domain = ts.domain
  WHERE ts.kind='subdomain' AND ` + assetMatchesScopePortTS + `
  UNION
  SELECT a.id, a.company_id
  FROM scope_rows ts JOIN assets a
    ON ` + normAssetDomain + ` <> ''
   AND ` + normAssetDomain + ` = rtrim(lower(btrim(ts.domain)), '.')
  WHERE ts.kind='exact_host' AND ` + assetMatchesScopePortTS + `
  UNION
  SELECT a.id, a.company_id
  FROM scope_rows ts JOIN assets a ON (ts.net >>= try_inet(a.ip) OR ts.net >>= try_inet(a.domain))
  WHERE ts.kind IN ('ip','cidr') AND ` + ipScopeAssetBelongsToContext + ` AND ` + assetMatchesScopePortTS + `
  UNION
  SELECT a.id, a.company_id
  ` + contextICPMatch + `
  UNION
  SELECT a.id, a.company_id
  FROM context_tasks ctx JOIN task_asset_links k ON k.task_id=ctx.task_id JOIN assets a ON a.id=k.asset_id
  WHERE a.extra ? 'autoar' OR EXISTS (SELECT 1 FROM scope_rows ts
    WHERE ts.kind='subdomain' AND right(a.domain, length(ts.domain)+1) = '.'||ts.domain)
),
target AS (
  SELECT a.id
  FROM scope_matches a
  WHERE NOT EXISTS (SELECT 1 FROM task_companies)
     OR a.company_id IS NULL
     OR a.company_id IN (SELECT company_id FROM task_companies)
)`

// ListTaskScopeWithSources returns the current task's scope followed by the
// scopes of its direct source tasks. TaskScope.TaskID preserves provenance.
func (s *AssetStore) ListTaskScopeWithSources(taskID int64) ([]TaskScope, error) {
	rows, err := s.db.Query(`WITH `+directTaskContextCTE+`
SELECT ts.id, ts.task_id, ts.kind, COALESCE(ts.company_id,0), COALESCE(c.name,''), COALESCE(ts.domain,''),
       COALESCE(ts.net::text,''), COALESCE(ts.value,''), COALESCE(ts.port,0), ts.source, COALESCE(ts.reason,''), COALESCE(ts.expanded,false),
       COALESCE(ts.approved_by_operator,false)
FROM task_scope ts
JOIN context_tasks ctx ON ctx.task_id=ts.task_id
LEFT JOIN companies c ON c.id=ts.company_id
ORDER BY CASE WHEN ts.task_id=$1 THEN 0 ELSE 1 END, ts.id`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []TaskScope{}
	for rows.Next() {
		var scope TaskScope
		var companyID int64
		if err := rows.Scan(&scope.ID, &scope.TaskID, &scope.Kind, &companyID, &scope.CompanyName, &scope.Domain, &scope.Net, &scope.Value, &scope.Port, &scope.Source, &scope.Reason, &scope.Expanded, &scope.ApprovedByOperator); err != nil {
			return nil, err
		}
		if companyID > 0 {
			scope.CompanyID = &companyID
		}
		out = append(out, scope)
	}
	return out, rows.Err()
}

// TaskCoverageWithSources computes one coverage view over the union of the
// current task and its direct sources: source scopes and fact-anchored assets
// extend the denominator, while fact anchors count as tested. Auto scope rows
// count only under a declared domain or IP root (declaredScopeFilter), and an
// intent anchor alone (insert_assets, asset_ids) no longer adds an asset. No
// row is copied.
func (s *AssetStore) TaskCoverageWithSources(taskID int64) (*Coverage, error) {
	cov := &Coverage{ByType: []CoverageByType{}}
	_ = s.db.QueryRow(`WITH `+directTaskContextCTE+`
SELECT count(*) FROM task_scope ts JOIN context_tasks ctx ON ctx.task_id=ts.task_id`, taskID).Scan(&cov.ScopeRows)
	return s.readCoverage(cov, `WITH `+contextCoverageCTE+`
SELECT target.type, count(*) AS total,
       count(*) FILTER (WHERE target.id IN (SELECT asset_id FROM tested)) AS tested
FROM target GROUP BY target.type ORDER BY target.type`, taskID)
}

// ListUntestedAssetsWithSources is the direct-source-aware backlog query used
// by inherited tasks. Source fact anchors remove assets from the backlog.
func (s *AssetStore) ListUntestedAssetsWithSources(taskID int64, typ string, limit, offset int) ([]CoverageAsset, int, error) {
	if limit <= 0 {
		limit = 10
	}
	if offset < 0 {
		offset = 0
	}
	typeFilter := ""
	args := []any{taskID}
	if typ != "" {
		typeFilter = " AND target.type = $2"
		args = append(args, typ)
	}
	var total int
	if err := s.db.QueryRow(`WITH `+contextCoverageCTE+`
SELECT count(*) FROM target WHERE target.id NOT IN (SELECT asset_id FROM tested)`+typeFilter, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	pageArgs := append(append([]any{}, args...), limit, offset)
	limitPosition := strconv.Itoa(len(args) + 1)
	offsetPosition := strconv.Itoa(len(args) + 2)
	out, err := queryList(s.db, scanCoverageAsset, `WITH `+contextCoverageCTE+`
SELECT target.id, target.type, target.label FROM target
WHERE target.id NOT IN (SELECT asset_id FROM tested)`+typeFilter+`
ORDER BY target.id LIMIT $`+limitPosition+` OFFSET $`+offsetPosition, pageArgs...)
	return out, total, err
}

// HostsByTaskWithSources resolves exact HTTP host candidates from assets that
// are attached to, anchored by, or in scope for the current task or a direct
// source. Traffic remains global and is not copied. This read helper must not be
// used for destructive task cleanup; HostsByTask intentionally retains that
// narrower, task-owned behavior.
func (s *AssetStore) HostsByTaskWithSources(taskID int64) ([]string, error) {
	return s.queryHosts(`WITH `+directTaskContextCTE+`,
scope_rows AS (
  SELECT ts.*
  FROM task_scope ts
  JOIN context_tasks ctx ON ctx.task_id=ts.task_id
),
`+contextDomainRowsDeclaredCTE+`,
context_assets AS (
  SELECT DISTINCT a.id
  FROM assets a
  WHERE a.task_ids && ARRAY(SELECT task_id FROM context_tasks)
  UNION
  SELECT ea.asset_id
  FROM exploration_anchors ea
  JOIN exploration_nodes en ON en.id=ea.node_id
  JOIN context_tasks ctx ON ctx.exploration_id=en.exploration_id
  UNION
  SELECT a.id
  FROM scope_rows ts JOIN assets a ON a.company_id = ts.company_id
  WHERE ts.kind='company'
  UNION
  SELECT a.id
  FROM scope_rows ts JOIN assets a ON a.root_domain = ts.domain
  WHERE ts.kind='root_domain' AND `+assetMatchesScopePortTS+`
  UNION
  SELECT a.id
  FROM scope_rows ts JOIN assets a ON a.domain = ts.domain
  WHERE ts.kind='subdomain' AND `+assetMatchesScopePortTS+`
  UNION
  SELECT a.id
  `+contextIPMatch+`
  UNION
  SELECT a.id
  `+contextICPMatch+`
)
SELECT COALESCE(a.domain,''), COALESCE(a.ip,''), COALESCE(a.url,'')
FROM assets a JOIN context_assets ctx ON ctx.id=a.id
WHERE NOT EXISTS (
        SELECT 1 FROM task_scope tc
        JOIN context_tasks tctx ON tctx.task_id=tc.task_id
        WHERE tc.kind='company' AND tc.company_id IS NOT NULL AND tc.approved_by_operator=true
      )
   OR a.company_id IS NULL
   OR a.company_id IN (
        SELECT tc.company_id FROM task_scope tc
        JOIN context_tasks tctx ON tctx.task_id=tc.task_id
        WHERE tc.kind='company' AND tc.company_id IS NOT NULL AND tc.approved_by_operator=true
      )`, taskID)
}
