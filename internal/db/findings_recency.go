package db

// The findings list's ORDER BY, and the index that serves it.
//
// The list is sorted by "most recently seen", which is not a column: a finding
// re-observed by a scan advances last_seen, while an edit advances updated_at,
// and the page wants whichever is later. Expressed inline that is
//
//	ORDER BY CASE WHEN last_seen > updated_at THEN last_seen ELSE updated_at END DESC, id DESC
//
// which no plain column index can serve. Postgres fell back to a parallel
// sequential scan plus a top-N heapsort over the whole table to return fifty
// rows: 187 ms at 120k findings, on a page that refreshes every 15 seconds.
//
// An index on that exact expression turns it into reading the first fifty
// entries. "Exact" is the catch — the planner matches expression indexes
// textually after normalisation, so the DDL below and the query's ORDER BY are
// both rendered from findingRecencyExpr rather than written out twice.

import (
	"fmt"
	"log"
)

// findingRecencyExpr is the sort key. alias is "f." where the query aliases the
// table and "" in DDL, which takes no alias.
func findingRecencyExpr(alias string) string {
	return fmt.Sprintf("CASE WHEN %[1]slast_seen > %[1]supdated_at THEN %[1]slast_seen ELSE %[1]supdated_at END", alias)
}

// FindingRecencyOrderBy is the list page's ORDER BY clause. id DESC breaks ties
// so paging is stable: without it two findings sharing a timestamp can swap
// places between requests and a row appears on two pages or neither.
func FindingRecencyOrderBy() string {
	return " ORDER BY " + findingRecencyExpr("f.") + " DESC, f.id DESC"
}

// findingRecencyIndexName is versioned by hand. Changing findingRecencyExpr
// without changing this name would leave the old index in place — CREATE INDEX
// IF NOT EXISTS sees the name and skips — and the list would silently go back
// to sequential scans with nothing failing and nothing logged. That exact trap
// is why the search indexes carry an expression digest; this expression is one
// line, so a visible suffix is enough as long as it is bumped alongside.
const findingRecencyIndexName = "idx_findings_recency_v1"

// startFindingRecencyIndexBuild creates the index off the request path.
//
// It joins searchIndexBuild rather than taking its own WaitGroup so that
// waitFindingSearchIndexBuild covers it too: CREATE INDEX CONCURRENTLY holds a
// ShareUpdateExclusiveLock, and a test that drops the findings table underneath
// it fails — silently, because those drops discard their error.
func startFindingRecencyIndexBuild(c triageConn) {
	searchIndexBuild.Add(1)
	go func() {
		defer searchIndexBuild.Done()
		oneIndexBuild.Lock()
		defer oneIndexBuild.Unlock()
		// CONCURRENTLY cannot run inside a transaction and takes a while on a
		// large table, which is the whole reason this is a goroutine.
		ddl := fmt.Sprintf(
			`CREATE INDEX CONCURRENTLY IF NOT EXISTS %s ON findings ((%s) DESC, id DESC)`,
			findingRecencyIndexName, findingRecencyExpr(""))
		if err := c.exec(ddl); err != nil {
			// Not fatal: the list still works, just slowly. Logged because a
			// silently missing index is indistinguishable from a slow database.
			log.Printf("[findings] recency index %s: %v (list sort will use a sequential scan)", findingRecencyIndexName, err)
		}
	}()
}
