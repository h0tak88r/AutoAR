package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/sandbox"
)

// DecidedByTurbo is the actor class of a decision taken for a task or
// conversation in Turbo mode: the request was accepted automatically, no
// operator clicked. It is written by the functions of this file only, never
// from a request.
const DecidedByTurbo = "turbo"

// ErrTurboNotApplied reports a request Turbo did not decide: its task or
// conversation is not in Turbo mode (or no longer is), the request belongs to
// neither, or it is one only an operator decides. The request is left exactly
// as it was.
var ErrTurboNotApplied = errors.New("turbo does not decide this request")

// turboReason is the decision reason recorded on a classic ask Turbo accepted.
const turboReason = "Turbo approved execution"

// TurboCovers reports whether Turbo would decide the open request id right
// now: it belongs to a task or conversation in Turbo mode and is not marked
// human-only. It takes no lock and decides nothing; ResolveInterceptTurbo and
// ResolveTargetRequestTurbo check again under the lock of the owning row. A
// caller reads it before doing work an automatic decision needs, such as the
// lookup of a name.
func (d *DB) TurboCovers(id int64) (bool, error) {
	return d.TurboCoversContext(context.Background(), id)
}

// TurboCoversContext is TurboCovers honoring ctx cancellation and deadlines.
func (d *DB) TurboCoversContext(ctx context.Context, id int64) (bool, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	var covers bool
	err := d.QueryRowContext(ctx, `SELECT (
	(ip.task_id IS NOT NULL AND COALESCE(t.turbo, false))
	OR (ip.task_id IS NULL AND ip.conversation_id IS NOT NULL AND COALESCE(c.turbo, false))
) AND COALESCE(ip.audit->>'human_only','') <> 'true'
FROM intercept_pending ip
LEFT JOIN tasks t ON ip.task_id IS NOT NULL AND t.id::text = ip.task_id AND t.deleted_at IS NULL
LEFT JOIN conversations c ON ip.task_id IS NULL AND c.id = ip.conversation_id
WHERE ip.id=$1 AND ip.status='pending'`, id).Scan(&covers)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return covers, err
}

// ResolveInterceptTurbo accepts the open classic ask id on behalf of Turbo and
// records it as decided by turbo, with no approver. The owning task or
// conversation row is locked first, as a switch of the mode locks it, so an
// acceptance never commits after the switch off did. ok is false when the row
// is not open; a row Turbo may not decide returns ErrTurboNotApplied and stays
// as it was.
func (d *DB) ResolveInterceptTurbo(id int64) (ok bool, err error) {
	return d.ResolveInterceptTurboContext(context.Background(), id)
}

// ResolveInterceptTurboContext is ResolveInterceptTurbo honoring ctx
// cancellation and deadlines.
func (d *DB) ResolveInterceptTurboContext(ctx context.Context, id int64) (ok bool, err error) {
	if ctx == nil {
		ctx = context.Background()
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	var taskID sql.NullString
	var convID sql.NullInt64
	err = tx.QueryRowContext(ctx, `SELECT task_id, conversation_id FROM intercept_pending
WHERE id=$1 AND status='pending' AND target_key IS NULL`, id).Scan(&taskID, &convID)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if taskID.Valid && taskID.String != "" {
		taskIDValue, err := strconv.ParseInt(taskID.String, 10, 64)
		if err != nil {
			return false, fmt.Errorf("approval request %d: task id %q: %w", id, taskID.String, err)
		}
		// Lock task before pending, matching task deletion's lock order.
		var turbo bool
		err = tx.QueryRowContext(ctx, `SELECT turbo FROM tasks WHERE id=$1 AND deleted_at IS NULL FOR UPDATE`, taskIDValue).Scan(&turbo)
		if errors.Is(err, sql.ErrNoRows) || (err == nil && !turbo) {
			return false, ErrTurboNotApplied
		}
		if err != nil {
			return false, err
		}
	} else if convID.Valid && convID.Int64 > 0 {
		// Lock conversation before pending, matching conversation deletion's lock order.
		var turbo bool
		err = tx.QueryRowContext(ctx, `SELECT turbo FROM conversations WHERE id=$1 FOR UPDATE`, convID.Int64).Scan(&turbo)
		if errors.Is(err, sql.ErrNoRows) || (err == nil && !turbo) {
			return false, ErrTurboNotApplied
		}
		if err != nil {
			return false, err
		}
	} else {
		return false, ErrTurboNotApplied
	}
	var humanOnly bool
	err = tx.QueryRowContext(ctx, `SELECT COALESCE(audit->>'human_only','') = 'true' FROM intercept_pending
WHERE id=$1 AND status='pending' AND target_key IS NULL FOR UPDATE`, id).Scan(&humanOnly)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if humanOnly {
		return false, ErrTurboNotApplied
	}
	if ok, err = resolveInterceptContext(ctx, tx, id, "allowed", "allow", turboReason, DecidedByTurbo, "", ""); err != nil || !ok {
		return false, err
	}
	return true, tx.Commit()
}

// ResolveTargetRequestTurbo accepts the open target request id on behalf of
// Turbo, in the transaction a human approval uses: the displayed addresses (or
// resolved, for a request raised by name) are pinned for the scope, and the row
// and the pin record turbo as the one who decided. For a task in Turbo mode,
// the target host/IP is also promoted into task_scope (respecting hard-deny
// prefixes and asset block rules) so sandbox egress stays in sync. A request
// Turbo may not decide returns ErrTurboNotApplied and stays open; a task whose
// target gate is off gets the system denial a human approval gets
// (ErrTargetGateDisabled).
func (d *DB) ResolveTargetRequestTurbo(id int64, resolved *TargetAddresses) (pin *TargetPin, ok bool, err error) {
	return d.ResolveTargetRequestTurboContext(context.Background(), id, resolved)
}

// ResolveTargetRequestTurboContext is ResolveTargetRequestTurbo honoring ctx
// cancellation and deadlines.
func (d *DB) ResolveTargetRequestTurboContext(ctx context.Context, id int64, resolved *TargetAddresses) (pin *TargetPin, ok bool, err error) {
	return d.resolveTargetRequestContext(ctx, id, true, decisionActor{class: DecidedByTurbo}, resolved, nil)
}

type scopeQuerier interface {
	Query(query string, args ...any) (*sql.Rows, error)
	QueryRow(query string, args ...any) *sql.Row
	Exec(query string, args ...any) (sql.Result, error)
}

func (s *AssetStore) scopeQuerier() scopeQuerier {
	if s.tx != nil {
		return s.tx
	}
	return s.db
}

func (s *AssetStore) execer() egressExecer {
	if s.tx != nil {
		return s.tx
	}
	return s.db
}

func taskTurboEnabled(q scopeQuerier, taskID int64) bool {
	if q == nil || taskID <= 0 {
		return false
	}
	var turbo bool
	if err := q.QueryRow(`SELECT turbo FROM tasks WHERE id=$1 AND deleted_at IS NULL`, taskID).Scan(&turbo); err != nil {
		return false
	}
	return turbo
}

type scopeQuerierContext interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

func loadTaskBlockRulesContext(ctx context.Context, q scopeQuerierContext, taskID int64) ([]AssetInterceptRule, error) {
	if q == nil {
		return nil, errors.New("no database connection")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	block, _, err := huntRules(rulesIn{ctx, q}, taskID)
	return block, err
}

// loadTaskBlockRules returns the global asset_intercept_rules and the
// task-level block rules for taskID using q (either a transaction or *DB).
func loadTaskBlockRules(q scopeQuerier, taskID int64) ([]AssetInterceptRule, error) {
	if q == nil {
		return nil, errors.New("no database connection")
	}
	block, _, err := huntRules(q, taskID)
	return block, err
}

// taskScopeAllowedForTurbo reports whether Turbo mode may auto-approve a
// task_scope entry. It always refuses runner hard-deny prefixes (loopback,
// link-local, IMDS, management overlays, NAT64 forms) and anything matching an
// enabled global or task-level asset block rule.
func taskScopeAllowedForTurbo(blockRules []AssetInterceptRule, kind, domain, netStr, value string, resolvedIPs []string) bool {
	if len(resolvedIPs) > 0 {
		for _, raw := range resolvedIPs {
			addr, err := netip.ParseAddr(strings.TrimSpace(raw))
			if err != nil {
				continue
			}
			if sandbox.IsNeverAllowedIP(addr) {
				return false
			}
		}
		if _, _, hit := MatchAssetInterceptRules(blockRules, nil, resolvedIPs, nil); hit {
			return false
		}
	}
	switch kind {
	case "root_domain", "subdomain", "domain", "exact_host":
		d := strings.TrimSpace(domain)
		if d == "" {
			d = strings.TrimSpace(value)
		}
		if d == "" {
			return false
		}
		if _, _, hit := MatchAssetInterceptRules(blockRules, []string{d}, nil, nil); hit {
			return false
		}
		return true
	case "ip", "cidr":
		raw := strings.TrimSpace(netStr)
		if raw == "" {
			raw = strings.TrimSpace(value)
		}
		if raw != "" && !strings.Contains(raw, "/") {
			raw = ipToHostCIDR(raw)
		}
		pfx, err := netip.ParsePrefix(raw)
		if err != nil {
			return false
		}
		if sandbox.IsNeverAllowedPrefix(pfx) {
			return false
		}
		unmapped := pfx.Addr().Unmap()
		if _, _, hit := MatchAssetInterceptRules(blockRules, nil, []string{unmapped.String()}, nil); hit {
			return false
		}
		if pfx.Addr().Is4In6() && pfx.Bits() >= 96 {
			pfx = netip.PrefixFrom(unmapped, pfx.Bits()-96).Masked()
		} else {
			pfx = pfx.Masked()
		}
		for _, r := range blockRules {
			if !r.Enabled {
				continue
			}
			switch r.Kind {
			case "exact_ip":
				if addr, err := netip.ParseAddr(strings.TrimSpace(r.Pattern)); err == nil && pfx.Contains(addr.Unmap()) {
					return false
				}
			case "cidr":
				if rpfx, err := netip.ParsePrefix(strings.TrimSpace(r.Pattern)); err == nil {
					if rpfx.Addr().Is4In6() && rpfx.Bits() >= 96 {
						rpfx = netip.PrefixFrom(rpfx.Addr().Unmap(), rpfx.Bits()-96)
					}
					if pfx.Overlaps(rpfx.Masked()) {
						return false
					}
				}
			}
		}
		return true
	case "company", "icp", "keyword", "app":
		return true
	default:
		return false
	}
}

// operatorScopeGrants returns the entries the operator approved for a task: its
// approved 'manual' task_scope rows (domains and CIDRs as egress entries, a
// company as kind "company" with the company id, icp/keyword/app as
// themselves) and, under those company grants, the frozen task_scope_egress
// entries that still match one of the company's operator-approved
// company_scope rules. Rows Turbo approved (source 'turbo', or 'auto' rows it
// promoted) are left out, so one Turbo decision can never become the ground for
// the next. Entries migration 0024 grandfathered from company assets or from
// company_scope rules nobody approved keep their egress but anchor nothing.
//
// The task's own grants are protected by the per-task decision lock
// (lockTaskScopeDecisions), which every Turbo decision and every operator
// withdrawal of a task_scope row take. The company_scope rules that qualify a
// snapshot entry belong to the company, not the task, so they are read FOR KEY
// SHARE: an operator replacing them waits for Turbo's decision to commit, and
// a replacement that commits first is not seen.
func operatorScopeGrantsContext(ctx context.Context, q scopeQuerierContext, taskID int64) ([]ScopeEgress, error) {
	if q == nil || taskID <= 0 {
		return nil, nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	var out []ScopeEgress
	read := func(query string) error {
		rows, err := q.QueryContext(ctx, query, taskID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var g ScopeEgress
			if err := rows.Scan(&g.Kind, &g.Value, &g.Port); err != nil {
				return err
			}
			switch g.Kind {
			case "domain", "exact_host":
				g.Value = normalizeGrantDomain(g.Value)
			case "icp", "keyword", "app":
				g.Value = strings.ToLower(strings.TrimSpace(g.Value))
			}
			if g.Value != "" {
				out = append(out, g)
			}
		}
		return rows.Err()
	}
	if err := read(`
SELECT CASE WHEN kind IN ('ip','cidr') THEN 'cidr' WHEN kind IN ('root_domain','subdomain') THEN 'domain' ELSE kind END,
       CASE WHEN kind IN ('ip','cidr') THEN COALESCE(net::text,'')
            WHEN kind='company' THEN COALESCE(company_id,0)::text
            WHEN kind IN ('root_domain','subdomain','exact_host') THEN COALESCE(NULLIF(domain,''), value, '')
            ELSE COALESCE(value,'') END,
       COALESCE(port, 0)
FROM task_scope
WHERE task_id=$1 AND approved_by_operator AND source='manual' AND NOT COALESCE(expanded,false)
  AND kind IN ('root_domain','subdomain','exact_host','ip','cidr','company','icp','keyword','app')`); err != nil {
		return nil, err
	}
	if err := read(`
SELECT e.kind, e.value, 0
FROM task_scope_egress e
JOIN task_scope c ON c.task_id=e.task_id AND c.kind='company' AND c.company_id=e.company_id
JOIN company_scope cs ON cs.company_id=e.company_id AND cs.approved_by_operator
 AND ((e.kind='domain' AND cs.kind='domain' AND lower(trim(cs.domain))=e.value)
   OR (e.kind='cidr' AND cs.kind IN ('ip','cidr') AND cs.net::text=e.value))
WHERE e.task_id=$1 AND c.approved_by_operator AND c.source='manual' AND NOT COALESCE(c.expanded,false)
FOR KEY SHARE OF cs`); err != nil {
		return nil, err
	}
	return out, nil
}

func operatorScopeGrants(q scopeQuerier, taskID int64) ([]ScopeEgress, error) {
	if q == nil || taskID <= 0 {
		return nil, nil
	}
	var out []ScopeEgress
	read := func(query string) error {
		rows, err := q.Query(query, taskID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var g ScopeEgress
			if err := rows.Scan(&g.Kind, &g.Value, &g.Port); err != nil {
				return err
			}
			switch g.Kind {
			case "domain", "exact_host":
				g.Value = normalizeGrantDomain(g.Value)
			case "icp", "keyword", "app":
				g.Value = strings.ToLower(strings.TrimSpace(g.Value))
			}
			if g.Value != "" {
				out = append(out, g)
			}
		}
		return rows.Err()
	}
	if err := read(`
SELECT CASE WHEN kind IN ('ip','cidr') THEN 'cidr' WHEN kind IN ('root_domain','subdomain') THEN 'domain' ELSE kind END,
       CASE WHEN kind IN ('ip','cidr') THEN COALESCE(net::text,'')
            WHEN kind='company' THEN COALESCE(company_id,0)::text
            WHEN kind IN ('root_domain','subdomain','exact_host') THEN COALESCE(NULLIF(domain,''), value, '')
            ELSE COALESCE(value,'') END,
       COALESCE(port, 0)
FROM task_scope
WHERE task_id=$1 AND approved_by_operator AND source='manual' AND NOT COALESCE(expanded,false)
  AND kind IN ('root_domain','subdomain','exact_host','ip','cidr','company','icp','keyword','app')`); err != nil {
		return nil, err
	}
	if err := read(`
SELECT e.kind, e.value, 0
FROM task_scope_egress e
JOIN task_scope c ON c.task_id=e.task_id AND c.kind='company' AND c.company_id=e.company_id
JOIN company_scope cs ON cs.company_id=e.company_id AND cs.approved_by_operator
 AND ((e.kind='domain' AND cs.kind='domain' AND lower(trim(cs.domain))=e.value)
   OR (e.kind='cidr' AND cs.kind IN ('ip','cidr') AND cs.net::text=e.value))
WHERE e.task_id=$1 AND c.approved_by_operator AND c.source='manual' AND NOT COALESCE(c.expanded,false)
FOR KEY SHARE OF cs`); err != nil {
		return nil, err
	}
	return out, nil
}

func normalizeGrantDomain(d string) string {
	d = strings.ToLower(strings.TrimSpace(d))
	d = strings.TrimSuffix(d, ".")
	d = strings.TrimPrefix(d, "*.")
	return strings.TrimPrefix(d, ".")
}

// unmapPrefix turns an IPv4-mapped IPv6 prefix into its IPv4 form and masks it.
func unmapPrefix(p netip.Prefix) netip.Prefix {
	if p.Addr().Is4In6() && p.Bits() >= 96 {
		return netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96).Masked()
	}
	return p.Masked()
}

// grantsCoverScope reports whether a task_scope entry falls inside the given
// grants, with the sandbox proxy's matching rules: a domain is covered by a
// granted domain or any parent of it, and an address or range only when the
// whole of it sits inside one granted CIDR. Entries that open no egress
// A company, icp, keyword or app entry is covered only by the same entry
// approved by the operator: approving a company opens all of its assets, and an
// icp, keyword or app entry steers which assets count as in scope.
func grantsCoverScope(grants []ScopeEgress, kind string, companyID int64, domain, netStr, value string) bool {
	return grantsCoverScopePort(grants, kind, companyID, domain, netStr, value, 0)
}

func grantsCoverScopePort(grants []ScopeEgress, kind string, companyID int64, domain, netStr, value string, port int) bool {
	switch kind {
	case "company":
		want := strconv.FormatInt(companyID, 10)
		for _, g := range grants {
			if companyID > 0 && g.Kind == "company" && g.Value == want {
				return true
			}
		}
		return false
	case "root_domain", "subdomain", "domain":
		d := domain
		if strings.TrimSpace(d) == "" {
			d = value
		}
		d = normalizeGrantDomain(d)
		if d == "" {
			return false
		}
		for _, g := range grants {
			if g.Kind == "domain" && scopePortCovers(g.Port, port) && (d == g.Value || strings.HasSuffix(d, "."+g.Value)) {
				return true
			}
		}
		return false
	case "exact_host":
		d := domain
		if strings.TrimSpace(d) == "" {
			d = value
		}
		d = normalizeGrantDomain(d)
		if d == "" {
			return false
		}
		for _, g := range grants {
			if g.Kind == "exact_host" && scopePortCovers(g.Port, port) && d == g.Value {
				return true
			}
			if g.Kind == "domain" && scopePortCovers(g.Port, port) && (d == g.Value || strings.HasSuffix(d, "."+g.Value)) {
				return true
			}
		}
		return false
	case "ip", "cidr":
		raw := strings.TrimSpace(netStr)
		if raw == "" {
			raw = strings.TrimSpace(value)
		}
		if raw != "" && !strings.Contains(raw, "/") {
			raw = ipToHostCIDR(raw)
		}
		pfx, err := netip.ParsePrefix(raw)
		if err != nil {
			return false
		}
		pfx = unmapPrefix(pfx)
		for _, g := range grants {
			if g.Kind != "cidr" || !scopePortCovers(g.Port, port) {
				continue
			}
			gp, err := netip.ParsePrefix(g.Value)
			if err != nil {
				a, aerr := netip.ParseAddr(g.Value)
				if aerr != nil {
					continue
				}
				gp = netip.PrefixFrom(a, a.BitLen())
			}
			gp = unmapPrefix(gp)
			if gp.Bits() <= pfx.Bits() && gp.Contains(pfx.Addr()) {
				return true
			}
		}
		return false
	case "icp", "keyword", "app":
		v := strings.ToLower(strings.TrimSpace(value))
		if v == "" {
			v = strings.ToLower(strings.TrimSpace(domain))
		}
		for _, g := range grants {
			if v != "" && g.Kind == kind && g.Value == v {
				return true
			}
		}
		return false
	default:
		return false
	}
}

// turboPromotedSourceSQL is the source a row takes when Turbo approves it:
// 'auto' keeps its provenance, 'manual' only when the operator had approved the
// row already, anything else becomes 'turbo'. A 'manual' row the operator never
// approved (restored from an archive older than approved_by_operator) becomes
// 'turbo', so operatorScopeGrants never takes a Turbo approval for the
// operator's.
func turboPromotedSourceSQL(source, approved, expanded string) string {
	return "CASE WHEN " + source + " = 'auto' OR (" + source + " = 'manual' AND " + approved +
		" AND NOT COALESCE(" + expanded + ", false)) THEN " + source + " ELSE 'turbo' END"
}

// turboWithinOperatorScope reports whether a task_scope entry Turbo is about
// to approve already falls inside the scope the operator approved. Turbo
// saves the operator a click for such entries; anything else stays a proposal
// the operator decides on, because the agent reads attacker-controlled content
// and must not be able to widen the engagement's scope on its own.
func turboWithinOperatorScope(q scopeQuerier, taskID int64, ts TaskScope) bool {
	grants, err := operatorScopeGrants(q, taskID)
	if err != nil {
		return false
	}
	var companyID int64
	if ts.CompanyID != nil {
		companyID = *ts.CompanyID
	}
	return grantsCoverScopePort(grants, ts.Kind, companyID, ts.Domain, ts.Net, ts.Value, ts.Port)
}

// taskScopeTurboLockClass is the first key of the per-task advisory lock that
// orders Turbo scope decisions against each other and against the operator's
// withdrawals. The two-int4 key space does not overlap the bigint keys used by
// the other advisory locks.
const taskScopeTurboLockClass = 0x54535450

// lockTaskScopeDecisions takes the per-task decision lock until the end of the
// transaction. Turbo decisions (agent and auto scope, target-gate promotion,
// switching Turbo on or off) and the operator's deletions of task_scope rows
// take it, always after their lock on the tasks row if they take one (a
// task_scope insert takes it through the foreign key), so they run one at a
// time per task:
// a deleted grant is either seen as gone or deleted after Turbo's decision
// commits, and Turbo writers never wait on each other's row locks.
func lockTaskScopeDecisions(ctx context.Context, tx *sql.Tx, taskID int64) error {
	_, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock($1::int4, ($2::bigint % 2147483647)::int4)`, taskScopeTurboLockClass, taskID)
	return err
}

// turboCovers decides, inside tx and under the per-task decision lock, whether
// Turbo may approve ts: the task is still in Turbo mode, no hard-deny range or
// block rule refuses it, and the operator's scope covers it. The decision runs
// under a savepoint: a failed read (a lock timeout, say) is rolled back and
// counts as no approval, so the caller can still write the pending entry or
// the pin. The tasks row lock taken for the flag is kept until commit even when
// Turbo is off, so a switch-on waits for this write and its bulk promotion
// sees the pending row; after a positive decision the decision lock is kept
// too. The error is non-nil only when the transaction cannot be recovered: it
// is then the read error, or the savepoint statement's own.
func turboCovers(tx *sql.Tx, taskID int64, ts TaskScope, resolvedIPs []string) (bool, error) {
	return turboCoversContext(context.Background(), tx, taskID, ts, resolvedIPs)
}

func turboCoversContext(ctx context.Context, tx *sql.Tx, taskID int64, ts TaskScope, resolvedIPs []string) (bool, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if _, err := tx.ExecContext(ctx, `SAVEPOINT turbo_scope_decision`); err != nil {
		return false, err
	}
	ok, err := turboCoversLockedContext(ctx, tx, taskID, ts, resolvedIPs)
	if err != nil {
		if ctx.Err() != nil {
			return false, err
		}
		if _, rbErr := tx.ExecContext(ctx, `ROLLBACK TO SAVEPOINT turbo_scope_decision`); rbErr != nil {
			return false, err
		}
		ok = false
	}
	if _, err := tx.ExecContext(ctx, `RELEASE SAVEPOINT turbo_scope_decision`); err != nil {
		return false, err
	}
	return ok, nil
}

func turboCoversLockedContext(ctx context.Context, tx *sql.Tx, taskID int64, ts TaskScope, resolvedIPs []string) (bool, error) {
	// Read the flag FOR KEY SHARE, before the decision lock: the task_scope
	// write that follows takes this same row lock through its foreign key, and
	// every other path takes the tasks row before the decision lock. A Turbo
	// switch (FOR UPDATE on the row) either commits first and is seen here or
	// waits for this decision to commit.
	var turbo bool
	err := tx.QueryRowContext(ctx, `SELECT turbo FROM tasks WHERE id=$1 AND deleted_at IS NULL FOR KEY SHARE`, taskID).Scan(&turbo)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil || !turbo {
		return false, err
	}
	if err := lockTaskScopeDecisions(ctx, tx, taskID); err != nil {
		return false, err
	}
	blockRules, err := loadTaskBlockRulesContext(ctx, tx, taskID)
	if err != nil {
		return false, err
	}
	if !taskScopeAllowedForTurbo(blockRules, ts.Kind, ts.Domain, ts.Net, ts.Value, resolvedIPs) {
		return false, nil
	}
	grants, err := operatorScopeGrantsContext(ctx, tx, taskID)
	if err != nil {
		return false, err
	}
	var companyID int64
	if ts.CompanyID != nil {
		companyID = *ts.CompanyID
	}
	return grantsCoverScopePort(grants, ts.Kind, companyID, ts.Domain, ts.Net, ts.Value, ts.Port), nil
}

// shouldTurboPromote reports whether Turbo approves ts. Inside a transaction
// (AddAgentScope and AddAutoScope always open one) the whole decision,
// including the flag read, runs in turboCovers; its error means the
// transaction cannot continue. A store without a transaction keeps the
// unlocked check.
func (s *AssetStore) shouldTurboPromote(taskID int64, ts TaskScope) (bool, error) {
	if s.tx != nil {
		return turboCovers(s.tx, taskID, ts, nil)
	}
	q := s.scopeQuerier()
	if !taskTurboEnabled(q, taskID) {
		return false, nil
	}
	blockRules, err := loadTaskBlockRules(q, taskID)
	if err != nil {
		return false, nil
	}
	return taskScopeAllowedForTurbo(blockRules, ts.Kind, ts.Domain, ts.Net, ts.Value, nil) &&
		turboWithinOperatorScope(q, taskID, ts), nil
}

func promoteSingleHostIPContext(ctx context.Context, ex execContexter, taskID int64, netStr string, port int, src string) (bool, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	// Before deleting a legacy single-host cidr twin when an ip row already exists,
	// carry the operator's approval and its manual provenance over to the surviving
	// ip row. Keep an existing manual or auto row's non-empty reason (auto rows
	// carry first-writer asset/intent provenance) and fall back to the cidr twin's
	// reason when empty; only a twin the operator approved carries them.
	if _, err := ex.ExecContext(ctx, `UPDATE task_scope i
		SET source = 'manual',
		    approved_by_operator = TRUE,
		    expanded = FALSE,
		    reason = CASE
		        WHEN i.source IN ('manual', 'auto') THEN COALESCE(NULLIF(i.reason, ''), c.reason)
		        ELSE COALESCE(NULLIF(c.reason, ''), i.reason)
		    END
		FROM task_scope c
		WHERE i.task_id=$1 AND i.net=$2::cidr AND i.port=$3 AND i.kind='ip'
		  AND c.task_id=$1 AND c.net=$2::cidr AND c.port=$3 AND c.kind='cidr'
		  AND c.source = 'manual' AND c.approved_by_operator AND NOT COALESCE(c.expanded, false)`, taskID, netStr, port); err != nil {
		return false, err
	}
	if _, err := ex.ExecContext(ctx, `DELETE FROM task_scope c
		WHERE c.task_id=$1 AND c.net=$2::cidr AND c.port=$3 AND c.kind='cidr'
		  AND EXISTS (SELECT 1 FROM task_scope i
		              WHERE i.task_id=$1 AND i.net=$2::cidr AND i.port=$3 AND i.kind='ip')`, taskID, netStr, port); err != nil {
		return false, err
	}
	var (
		res sql.Result
		err error
	)
	if src == DecidedByTurbo {
		res, err = ex.ExecContext(ctx, `UPDATE task_scope
			SET kind = 'ip',
			    approved_by_operator = TRUE,
			    source = `+turboPromotedSourceSQL("source", "approved_by_operator", "expanded")+`,
			    expanded = FALSE
			WHERE task_id=$1 AND net=$2::cidr AND port=$3 AND kind IN ('ip','cidr')`, taskID, netStr, port)
	} else {
		res, err = ex.ExecContext(ctx, `UPDATE task_scope
			SET kind = 'ip', approved_by_operator = TRUE, source = 'manual', expanded = FALSE
			WHERE task_id=$1 AND net=$2::cidr AND port=$3 AND kind IN ('ip','cidr')`, taskID, netStr, port)
	}
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

func promoteSingleHostIP(ex egressExecer, taskID int64, netStr string, port int, src string) (bool, error) {
	if exc, ok := ex.(execContexter); ok {
		return promoteSingleHostIPContext(context.Background(), exc, taskID, netStr, port, src)
	}
	// Before deleting a legacy single-host cidr twin when an ip row already exists,
	// carry the operator's approval and its manual provenance over to the surviving
	// ip row. Keep an existing manual or auto row's non-empty reason (auto rows
	// carry first-writer asset/intent provenance) and fall back to the cidr twin's
	// reason when empty; only a twin the operator approved carries them.
	if _, err := ex.Exec(`UPDATE task_scope i
		SET source = 'manual',
		    approved_by_operator = TRUE,
		    expanded = FALSE,
		    reason = CASE
		        WHEN i.source IN ('manual', 'auto') THEN COALESCE(NULLIF(i.reason, ''), c.reason)
		        ELSE COALESCE(NULLIF(c.reason, ''), i.reason)
		    END
		FROM task_scope c
		WHERE i.task_id=$1 AND i.net=$2::cidr AND i.port=$3 AND i.kind='ip'
		  AND c.task_id=$1 AND c.net=$2::cidr AND c.port=$3 AND c.kind='cidr'
		  AND c.source = 'manual' AND c.approved_by_operator AND NOT COALESCE(c.expanded, false)`, taskID, netStr, port); err != nil {
		return false, err
	}
	if _, err := ex.Exec(`DELETE FROM task_scope c
		WHERE c.task_id=$1 AND c.net=$2::cidr AND c.port=$3 AND c.kind='cidr'
		  AND EXISTS (SELECT 1 FROM task_scope i
		              WHERE i.task_id=$1 AND i.net=$2::cidr AND i.port=$3 AND i.kind='ip')`, taskID, netStr, port); err != nil {
		return false, err
	}
	var (
		res sql.Result
		err error
	)
	if src == DecidedByTurbo {
		res, err = ex.Exec(`UPDATE task_scope
			SET kind = 'ip',
			    approved_by_operator = TRUE,
			    source = `+turboPromotedSourceSQL("source", "approved_by_operator", "expanded")+`,
			    expanded = FALSE
			WHERE task_id=$1 AND net=$2::cidr AND port=$3 AND kind IN ('ip','cidr')`, taskID, netStr, port)
	} else {
		res, err = ex.Exec(`UPDATE task_scope
			SET kind = 'ip', approved_by_operator = TRUE, source = 'manual', expanded = FALSE
			WHERE task_id=$1 AND net=$2::cidr AND port=$3 AND kind IN ('ip','cidr')`, taskID, netStr, port)
	}
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

func upsertTurboTaskScopeTx(ctx context.Context, tx *sql.Tx, ts TaskScope) error {
	if ts.TaskID <= 0 || ts.Kind == "" {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	ts.Kind = hostPrefixKind(ts.Kind, ts.Net)
	var domainVal, netVal, companyVal, valueVal any
	if ts.Domain != "" {
		domainVal = ts.Domain
	}
	if ts.Net != "" {
		netVal = ts.Net
	}
	if ts.CompanyID != nil && *ts.CompanyID > 0 {
		companyVal = *ts.CompanyID
	}
	if ts.Value != "" {
		valueVal = ts.Value
	}
	src := ts.Source
	if src == "" {
		src = DecidedByTurbo
	}
	query := `
INSERT INTO task_scope(task_id, kind, company_id, domain, net, value, port, source, reason, expanded, approved_by_operator)
VALUES ($1,$2,$3,$4,$5::cidr,$6,$7,$8,NULLIF($9,''),false,true)
ON CONFLICT (task_id, kind, COALESCE(domain,''), COALESCE(net::text,''), COALESCE(company_id,0), COALESCE(value,''), port)
DO UPDATE SET
	approved_by_operator = TRUE,
	source = ` + turboPromotedSourceSQL("task_scope.source", "task_scope.approved_by_operator", "task_scope.expanded") + `,
	expanded = FALSE
WHERE NOT task_scope.approved_by_operator OR task_scope.expanded`
	_, err := tx.ExecContext(ctx, query, ts.TaskID, ts.Kind, companyVal, domainVal, netVal, valueVal, ts.Port, src, ts.Reason)
	return err
}

// promoteTargetForTurboTx records an approved Turbo target in task_scope so
// sandbox egress allows it on the next refresh, while refusing hard-deny ranges,
// asset block rules and any target outside the scope the operator approved.
func promoteTargetForTurboTx(tx *sql.Tx, taskID int64, t *InterceptTarget) error {
	return promoteTargetForTurboTxContext(context.Background(), tx, taskID, t)
}

func promoteTargetForTurboTxContext(ctx context.Context, tx *sql.Tx, taskID int64, t *InterceptTarget) error {
	if taskID <= 0 || t == nil {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	rawHost := strings.TrimPrefix(strings.TrimSuffix(strings.TrimSpace(t.Host), "]"), "[")
	if rawHost == "" {
		return nil
	}
	var ts TaskScope
	if strings.Contains(rawHost, "/") {
		if _, ipnet, err := net.ParseCIDR(rawHost); err == nil {
			netStr := ipnet.String()
			ts = TaskScope{
				TaskID:             taskID,
				Kind:               hostPrefixKind("cidr", netStr),
				Net:                netStr,
				Source:             DecidedByTurbo,
				Reason:             "Turbo approved target",
				ApprovedByOperator: true,
			}
		}
	} else if netStr := ipToHostCIDR(rawHost); netStr != "" {
		ts = TaskScope{
			TaskID:             taskID,
			Kind:               "ip",
			Net:                netStr,
			Source:             DecidedByTurbo,
			Reason:             "Turbo approved target",
			ApprovedByOperator: true,
		}
	} else if d := DomainKey(stripHostPort(rawHost)); d != "" {
		ts = TaskScope{
			TaskID:             taskID,
			Kind:               "subdomain",
			Domain:             d,
			Source:             DecidedByTurbo,
			Reason:             "Turbo approved target",
			ApprovedByOperator: true,
		}
	}
	if ts.Kind == "" {
		return nil
	}
	covered, err := turboCoversContext(ctx, tx, taskID, ts, t.ResolvedIPs)
	if err != nil {
		return err
	}
	if !covered && t.Port > 0 && t.Port <= 65535 {
		ts.Port = t.Port
		covered, err = turboCoversContext(ctx, tx, taskID, ts, t.ResolvedIPs)
		if err != nil {
			return err
		}
	}
	if !covered {
		return nil
	}
	if ts.Kind == "ip" {
		promoted, err := promoteSingleHostIPContext(ctx, tx, taskID, ts.Net, ts.Port, DecidedByTurbo)
		if err != nil {
			return err
		}
		if promoted {
			return nil
		}
	}
	return upsertTurboTaskScopeTx(ctx, tx, ts)
}

// promoteTaskScopeForTurboTx promotes existing unapproved or expanded
// task_scope rows on a Turbo task to approved_by_operator=true (preserving
// 'manual' and 'auto' provenance and setting 'turbo' on agent rows), skipping
// any row covered by hard-deny ranges or active asset block rules and any row
// outside the scope the operator approved.
func promoteTaskScopeForTurboTx(tx scopeQuerier, taskID int64) error {
	if taskID <= 0 {
		return nil
	}
	// Serialize scope-decision promotion with concurrent scope edits, exactly as
	// lockTaskScopeDecisions does. It is taken through the scopeQuerier rather
	// than that helper (which needs a *sql.Tx) so a taskCreationTx still binds
	// the request deadline to the lock wait, cancelling a blocked statement
	// instead of letting it hang.
	if _, err := tx.Exec(`SELECT pg_advisory_xact_lock($1::int4, ($2::bigint % 2147483647)::int4)`, taskScopeTurboLockClass, taskID); err != nil {
		return err
	}
	blockRules, err := loadTaskBlockRules(tx, taskID)
	if err != nil {
		return err
	}
	rows, err := tx.Query(`SELECT id, kind, COALESCE(company_id, 0), COALESCE(domain, ''), COALESCE(net::text, ''), COALESCE(value, ''), COALESCE(port, 0), COALESCE(approved_by_operator, false)
FROM task_scope
WHERE task_id=$1 AND (NOT approved_by_operator OR COALESCE(expanded, false))
ORDER BY id FOR UPDATE`, taskID)
	if err != nil {
		return err
	}
	type pendingRow struct {
		id                 int64
		kind               string
		companyID          int64
		domain             string
		netStr             string
		value              string
		port               int
		approvedByOperator bool
	}
	var list []pendingRow
	for rows.Next() {
		var r pendingRow
		if err := rows.Scan(&r.id, &r.kind, &r.companyID, &r.domain, &r.netStr, &r.value, &r.port, &r.approvedByOperator); err != nil {
			rows.Close()
			return err
		}
		list = append(list, r)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	grants, err := operatorScopeGrants(tx, taskID)
	if err != nil {
		return err
	}
	var promotedCompanies []int64
	seenCompany := map[int64]bool{}
	for _, r := range list {
		if !taskScopeAllowedForTurbo(blockRules, r.kind, r.domain, r.netStr, r.value, nil) {
			continue
		}
		if !grantsCoverScopePort(grants, r.kind, r.companyID, r.domain, r.netStr, r.value, r.port) {
			continue
		}
		if (r.kind == "ip" || r.kind == "cidr") && hostPrefixKind(r.kind, r.netStr) == "ip" {
			if _, err := promoteSingleHostIP(tx, taskID, r.netStr, r.port, DecidedByTurbo); err != nil {
				return err
			}
			continue
		}
		if _, err := tx.Exec(`UPDATE task_scope
			SET approved_by_operator = TRUE,
			    source = `+turboPromotedSourceSQL("source", "approved_by_operator", "expanded")+`,
			    expanded = FALSE
			WHERE id=$1`, r.id); err != nil {
			return err
		}
		if !r.approvedByOperator && r.kind == "company" && r.companyID > 0 && !seenCompany[r.companyID] {
			seenCompany[r.companyID] = true
			promotedCompanies = append(promotedCompanies, r.companyID)
		}
	}
	if len(promotedCompanies) > 0 {
		if err := snapshotCompanyEgress(tx, taskID, promotedCompanies); err != nil {
			return fmt.Errorf("record company egress snapshot: %w", err)
		}
	}
	return nil
}
