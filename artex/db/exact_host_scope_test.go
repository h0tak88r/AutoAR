package db

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"fmt"
	"io"
	"slices"
	"strings"
	"testing"
	"time"
)

type exactHostConnector struct{ queries []string }

func (c *exactHostConnector) Connect(context.Context) (driver.Conn, error) {
	return &exactHostConn{c: c}, nil
}
func (c *exactHostConnector) Driver() driver.Driver { return nil }

type exactHostConn struct{ c *exactHostConnector }

func (c *exactHostConn) Prepare(string) (driver.Stmt, error) { return nil, driver.ErrSkip }
func (c *exactHostConn) Close() error                        { return nil }
func (c *exactHostConn) Begin() (driver.Tx, error)           { return nil, driver.ErrSkip }
func (c *exactHostConn) QueryContext(_ context.Context, query string, _ []driver.NamedValue) (driver.Rows, error) {
	c.c.queries = append(c.c.queries, query)
	switch {
	case strings.Contains(query, "FROM task_scope_egress"):
		return &exactHostRows{cols: []string{"kind", "value", "port"}}, nil
	case strings.Contains(query, "SELECT CASE WHEN kind"):
		return &exactHostRows{
			cols: []string{"kind", "value", "port"},
			rows: [][]driver.Value{{"exact_host", "API.Example.COM.", int64(0)}},
		}, nil
	case strings.Contains(query, "SELECT kind, COALESCE(domain,'')"):
		return &exactHostRows{
			cols: []string{"kind", "domain"},
			rows: [][]driver.Value{{"exact_host", "api.example.com"}},
		}, nil
	default:
		return &exactHostRows{cols: []string{"ok"}}, nil
	}
}

type exactHostRows struct {
	cols []string
	rows [][]driver.Value
	idx  int
}

func (r *exactHostRows) Columns() []string { return r.cols }
func (r *exactHostRows) Close() error      { return nil }
func (r *exactHostRows) Next(dest []driver.Value) error {
	if r.idx >= len(r.rows) {
		return io.EOF
	}
	copy(dest, r.rows[r.idx])
	r.idx++
	return nil
}

func TestExactHostScopeSupport(t *testing.T) {
	t.Parallel()
	if !taskScopeAllowedForTurbo(nil, "exact_host", "api.example.com", "", "", nil) {
		t.Fatal("exact_host should be allowed for Turbo when no block rules match")
	}
	block := []AssetInterceptRule{{Kind: "exact_domain", Pattern: "api.example.com", Enabled: true}}
	if taskScopeAllowedForTurbo(block, "exact_host", "api.example.com", "", "", nil) {
		t.Fatal("exact_host should be rejected by matching domain block rule")
	}

	domainGrants := []ScopeEgress{{Kind: "domain", Value: "example.com"}}
	exactGrants := []ScopeEgress{{Kind: "exact_host", Value: "api.example.com"}}
	if !grantsCoverScope(domainGrants, "exact_host", 0, "api.example.com", "", "") {
		t.Fatal("domain grant should cover exact_host child")
	}
	if !grantsCoverScope(exactGrants, "exact_host", 0, "api.example.com", "", "") {
		t.Fatal("exact_host grant should cover identical exact_host")
	}
	if grantsCoverScope(exactGrants, "exact_host", 0, "sub.api.example.com", "", "") {
		t.Fatal("exact_host grant must not cover child subdomain")
	}
	if grantsCoverScope(exactGrants, "subdomain", 0, "api.example.com", "", "") {
		t.Fatal("exact_host grant must not widen to subdomain scope")
	}

	if !scopeRowCovers(TaskScope{Kind: "root_domain", Domain: "example.com"}, TaskScope{Kind: "exact_host", Domain: "api.example.com"}) {
		t.Fatal("root_domain should cover exact_host child")
	}
	if !scopeRowCovers(TaskScope{Kind: "exact_host", Domain: "api.example.com"}, TaskScope{Kind: "exact_host", Domain: "api.example.com"}) {
		t.Fatal("exact_host should cover identical exact_host")
	}
	if !scopeRowCovers(TaskScope{Kind: "exact_host", Domain: "API.Example.COM."}, TaskScope{Kind: "exact_host", Domain: "api.example.com"}) {
		t.Fatal("exact_host should match normalized trailing-dot/case variants")
	}
	if scopeRowCovers(TaskScope{Kind: "exact_host", Domain: "api.example.com."}, TaskScope{Kind: "exact_host", Domain: "sub.api.example.com"}) {
		t.Fatal("normalized exact_host must not cover child host")
	}
	if scopeRowCovers(TaskScope{Kind: "exact_host", Domain: "."}, TaskScope{Kind: "exact_host", Domain: "."}) {
		t.Fatal("dot-only exact_host must not match")
	}
	if scopeRowCovers(TaskScope{Kind: "exact_host", Domain: "api.example.com"}, TaskScope{Kind: "subdomain", Domain: "api.example.com"}) {
		t.Fatal("exact_host must not cover subdomain")
	}
	if !strings.Contains(declaredScopeFilter, "ts.kind = 'exact_host'") || !strings.Contains(coverageScopeMatches, normAssetDomain) || !strings.Contains(scopeTargetCTE, "ts.kind='exact_host'") {
		t.Fatal("coverage and scopeTarget CTE predicates must guard exact_host kind and normalize domain equality")
	}

	conn := &exactHostConnector{}
	d := &DB{DB: sql.OpenDB(conn)}
	t.Cleanup(func() { _ = d.Close() })

	grants, err := operatorScopeGrants(d, 1)
	if err != nil {
		t.Fatal(err)
	}
	if len(grants) != 1 || grants[0].Kind != "exact_host" || grants[0].Value != "api.example.com" {
		t.Fatalf("operatorScopeGrants = %+v, want [{Kind:exact_host Value:api.example.com}]", grants)
	}

	inScope, err := d.Assets().HostInDeclaredScope(1, "api.example.com")
	if err != nil || !inScope {
		t.Fatalf("HostInDeclaredScope(api.example.com) = (%v, %v), want (true, nil)", inScope, err)
	}
	inScopeSub, err := d.Assets().HostInDeclaredScope(1, "sub.api.example.com")
	if err != nil || inScopeSub {
		t.Fatalf("HostInDeclaredScope(sub.api.example.com) = (%v, %v), want (false, nil)", inScopeSub, err)
	}
}

func TestExactHostCoverageIsolation(t *testing.T) {
	d, assets, _ := testSetup(t)
	t.Cleanup(func() { d.Close() })

	stamp := time.Now().UnixNano()
	exactHost := fmt.Sprintf("exact-%d.example.test", stamp)
	trailingHost := exactHost + "."
	childHost := "www." + exactHost
	deepHost := "sub.api." + exactHost

	task, err := d.CreateTask("exact host coverage isolation", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}

	insert := func(domain, rootDomain, url string) int64 {
		t.Helper()
		var id int64
		if err := d.QueryRow(`INSERT INTO assets(type,domain,root_domain,url,task_ids,last_seen)
			VALUES ('service',NULLIF($1,''),NULLIF($2,''),NULLIF($3,''),'{}'::bigint[],now()) RETURNING id`,
			domain, rootDomain, url).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	idExact := insert(exactHost, exactHost, "https://"+exactHost+"/")
	idTrailing := insert(trailingHost, exactHost, "https://"+trailingHost+"/")
	idChild := insert(childHost, exactHost, "https://"+childHost+"/")
	idDeep := insert(deepHost, exactHost, "https://"+deepHost+"/")
	idEmpty := insert("", "", "")
	t.Cleanup(func() {
		cleanupExec(t, d, `DELETE FROM assets WHERE id=ANY($1::bigint[])`, []int64{idExact, idTrailing, idChild, idDeep, idEmpty})
		cleanupExec(t, d, `DELETE FROM tasks WHERE id=$1`, task.ID)
	})

	if err := assets.upsertTaskScope(TaskScope{TaskID: task.ID, Kind: "exact_host", Domain: exactHost, Source: "manual", ApprovedByOperator: true}); err != nil {
		t.Fatal(err)
	}
	// An auto root_domain row for the same domain must not widen exact_host scope.
	if err := assets.upsertTaskScope(TaskScope{TaskID: task.ID, Kind: "root_domain", Domain: exactHost, Source: "auto"}); err != nil {
		t.Fatal(err)
	}

	wantIDs := []int64{idExact, idTrailing}
	slices.Sort(wantIDs)

	cov, err := assets.TaskCoverage(task.ID, task.ExplorationID)
	if err != nil || cov.Denominator != len(wantIDs) || cov.Tested != 0 {
		t.Fatalf("TaskCoverage = %+v err=%v, want denominator=%d tested=0", cov, err, len(wantIDs))
	}
	untested, total, err := assets.ListUntestedAssets(task.ID, task.ExplorationID, "", 20, 0)
	if err != nil || total != len(wantIDs) {
		t.Fatalf("ListUntestedAssets total=%d rows=%+v err=%v, want %d", total, untested, err, len(wantIDs))
	}
	gotIDs := make([]int64, 0, len(untested))
	for _, a := range untested {
		gotIDs = append(gotIDs, a.ID)
	}
	slices.Sort(gotIDs)
	if !slices.Equal(gotIDs, wantIDs) {
		t.Fatalf("ListUntestedAssets IDs = %v, want %v", gotIDs, wantIDs)
	}

	covSrc, err := assets.TaskCoverageWithSources(task.ID)
	if err != nil || covSrc.Denominator != len(wantIDs) || covSrc.Tested != 0 {
		t.Fatalf("TaskCoverageWithSources = %+v err=%v, want denominator=%d tested=0", covSrc, err, len(wantIDs))
	}
	untestedSrc, totalSrc, err := assets.ListUntestedAssetsWithSources(task.ID, "", 20, 0)
	if err != nil || totalSrc != len(wantIDs) {
		t.Fatalf("ListUntestedAssetsWithSources total=%d rows=%+v err=%v, want %d", totalSrc, untestedSrc, err, len(wantIDs))
	}
	gotSrcIDs := make([]int64, 0, len(untestedSrc))
	for _, a := range untestedSrc {
		gotSrcIDs = append(gotSrcIDs, a.ID)
	}
	slices.Sort(gotSrcIDs)
	if !slices.Equal(gotSrcIDs, wantIDs) {
		t.Fatalf("ListUntestedAssetsWithSources IDs = %v, want %v", gotSrcIDs, wantIDs)
	}

	listed, err := assets.QueryDSLInScope("", "", task.ID, 50, 0)
	if err != nil {
		t.Fatal(err)
	}
	gotListedIDs := make([]int64, 0, len(listed))
	for _, a := range listed {
		gotListedIDs = append(gotListedIDs, a.ID)
	}
	slices.Sort(gotListedIDs)
	if !slices.Equal(gotListedIDs, wantIDs) {
		t.Fatalf("QueryDSLInScope IDs = %v, want %v", gotListedIDs, wantIDs)
	}
}
