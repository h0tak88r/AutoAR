package db

import (
	"crypto/sha256"
	"encoding/hex"
	"log"
	"strings"
	"sync"
)

// The free-text box matches a word against every text column of a finding and
// of its AI review. Expressed as one LIKE over all 27 columns concatenated,
// that cost 1.6 s per query at 120k findings — and ListFindings runs the
// predicate twice (COUNT, then the page), on a 300 ms keystroke debounce.
// A LIKE '%word%' over a concatenation spanning two tables cannot be indexed
// at all, so the only way out is to stop spanning two tables.
//
// The split below rests on one fact about the data: ai_triage is tiny next to
// findings (a couple of thousand reviews against 120k findings), because only
// a reviewed finding has a row there. So the two halves are handled apart:
//
//	findings half — a GIN trigram index on exactly this expression, which
//	                turns the 1.6 s scan into a bitmap index lookup;
//	triage half   — resolved first, on its own, by scanning the small table
//	                for the ids whose review text matches, and feeding those
//	                ids back as an indexed fkey lookup.
//
// Splitting is sound rather than approximate: the combined haystack joined
// the two halves with a space, and a search term never contains whitespace
// (searchTerms splits on it), so no term could ever have straddled the seam.
// A term matches the combined string if and only if it matches one half.

// findingSearchCols are the findings columns the free-text box searches, in
// the order the index expression concatenates them. The order is part of the
// index: changing it invalidates idx_findings_search_trgm, so a column added
// here belongs at the end.
//
// Two columns are deliberately absent. cvss is a REAL and would need a
// per-backend cast to contribute nothing anyone searches for. evidence is raw
// scanner output — challenge pages, base64, long random tokens — and a short
// query hits those by chance: with it in the haystack, "dji sso" returned
// MLflow and Shiro findings whose only connection was those three letters
// sitting inside a random string.
var findingSearchCols = []string{
	"title", "host", "cve", "program", "platform", "severity",
	"status", "source", "module", "template_id", "matched_at", "notes",
	"report_ref", "poc_ref", "scan_id", "fkey", "program_match", "report_md",
}

// triageSearchCols are the AI-review columns the free-text box searches.
var triageSearchCols = []string{
	"verdict", "ai_severity", "reason", "scope", "scope_program",
	"human_verdict", "notify_note", "provider", "model", "report_md",
}

// searchHaystackExpr renders the lowercased concatenation of cols. A table
// alias is applied when given; the index DDL passes none, because an index
// expression names its own table's columns unqualified. Both forms must come
// from this one function or the query will stop matching the index.
//
// COALESCE is not decoration: the AI review is LEFT JOINed, so its columns
// are NULL for an unreviewed finding, and in SQL one NULL makes the whole
// concatenation NULL — without it, every unreviewed finding would silently
// stop matching.
func searchHaystackExpr(cols []string, alias string) string {
	var b strings.Builder
	b.WriteString("LOWER(")
	for i, c := range cols {
		if i > 0 {
			b.WriteString("||' '||")
		}
		b.WriteString("COALESCE(")
		if alias != "" {
			b.WriteString(alias)
			b.WriteByte('.')
		}
		b.WriteString(c)
		b.WriteString(",'')")
	}
	b.WriteString(")")
	return b.String()
}

var (
	// findingOwnHaystack is the findings half, as the query writes it.
	findingOwnHaystack = searchHaystackExpr(findingSearchCols, "f")
	// findingOwnHaystackDDL is the same expression as the index declares it.
	findingOwnHaystackDDL = searchHaystackExpr(findingSearchCols, "")
	// triageOwnHaystack is the AI-review half, aliased for the lookup query.
	triageOwnHaystack = searchHaystackExpr(triageSearchCols, "t2")
	// triageOwnHaystackDDL is the AI-review half as its own index declares it.
	triageOwnHaystackDDL = searchHaystackExpr(triageSearchCols, "")

	// findingSearchHaystack is both halves in one expression, the shape the
	// SQLite backend still uses: SQLite has no trigram index to aim at, and a
	// local database is small enough that the scan does not matter.
	findingSearchHaystack = searchHaystackExpr(findingSearchCols, "f") +
		"||' '||" + searchHaystackExpr(triageSearchCols, "t")
)

// A trigram index only helps while the query's expression is the one it was
// declared on. If a later release adds a column to the haystack, the
// expression changes but an index of the same name already exists, so
// CREATE INDEX IF NOT EXISTS would skip it and every search would quietly
// fall back to the sequential scan this whole file exists to avoid — nothing
// failing, nothing logged, just slow again.
//
// So the name carries a digest of the expression it indexes. A changed
// haystack yields a new name, which is built, and any older index under the
// same prefix is dropped once it is no longer the current one.
func searchIndexName(prefix, expr string) string {
	sum := sha256.Sum256([]byte(expr))
	return prefix + "_" + hex.EncodeToString(sum[:4])
}

const (
	findingSearchIndexPrefix = "idx_findings_search_trgm"
	triageSearchIndexPrefix  = "idx_ai_triage_search_trgm"
)

// searchIndex describes one trigram index to maintain.
type searchIndex struct {
	table  string
	prefix string
	name   string
	expr   string
}

var findingSearchIndexes = []searchIndex{
	{
		table:  "findings",
		prefix: findingSearchIndexPrefix,
		name:   searchIndexName(findingSearchIndexPrefix, findingOwnHaystackDDL),
		expr:   findingOwnHaystackDDL,
	},
	{
		table:  "ai_triage",
		prefix: triageSearchIndexPrefix,
		name:   searchIndexName(triageSearchIndexPrefix, triageOwnHaystackDDL),
		expr:   triageOwnHaystackDDL,
	},
}

// createDDL builds the index. CONCURRENTLY keeps the build off the write
// path, which matters because a scan writes findings continuously.
func (s searchIndex) createDDL() string {
	return `CREATE INDEX CONCURRENTLY IF NOT EXISTS ` + s.name +
		` ON ` + s.table + ` USING gin ((` + s.expr + `) gin_trgm_ops)`
}

// searchPlan carries what the WHERE builder needs to know about one search:
// which backend it is building for, and — on Postgres — which AI-review rows
// each term matched, resolved up front by resolveSearchPlan.
type searchPlan struct {
	pg    bool
	terms []string
	// triageHits[i] holds the ai_triage ids whose own review text contains
	// terms[i]. Empty is the common case and the fast one: the term's
	// predicate is then the indexable findings half alone.
	triageHits [][]string
}

// resolveSearchPlan looks up, for each search term, the AI reviews whose own
// text contains it. One scan of the small ai_triage table per term, which its
// own trigram index reduces to a lookup.
//
// On SQLite it resolves nothing: that backend keeps the combined haystack.
// A failed lookup is not fatal — it is reported, because silently dropping
// the triage half would quietly hide findings the operator searched for.
func resolveSearchPlan(c triageConn, pg bool, q string) (searchPlan, error) {
	p := searchPlan{pg: pg, terms: searchTerms(q)}
	if !pg || len(p.terms) == 0 {
		return p, nil
	}
	p.triageHits = make([][]string, len(p.terms))
	for i, term := range p.terms {
		var ids []string
		err := c.query(
			`SELECT t2.id FROM ai_triage t2 WHERE `+triageOwnHaystack+` LIKE ? ESCAPE '!'`,
			func(r rowScanner) error {
				var id string
				if err := r.Scan(&id); err != nil {
					return err
				}
				if id != "" {
					ids = append(ids, id)
				}
				return nil
			}, "%"+likeEscape(term)+"%")
		if err != nil {
			return searchPlan{}, err
		}
		p.triageHits[i] = ids
	}
	return p, nil
}

// termClauses renders one WHERE clause per search term, with its arguments.
func (p searchPlan) termClauses() ([]string, []any) {
	var clauses []string
	var args []any
	for i, term := range p.terms {
		pattern := "%" + likeEscape(term) + "%"
		if !p.pg {
			clauses = append(clauses, findingSearchHaystack+" LIKE ? ESCAPE '!'")
			args = append(args, pattern)
			continue
		}
		// The findings half alone, which the trigram index serves.
		if len(p.triageHits[i]) == 0 {
			clauses = append(clauses, findingOwnHaystack+" LIKE ? ESCAPE '!'")
			args = append(args, pattern)
			continue
		}
		// The term also appears in some reviews. ORing against a resolved
		// list of ids keeps both sides indexed — Postgres bitmap-ORs the
		// trigram index with idx_findings_fkey. ORing against a subquery
		// instead would force a sequential scan and undo the whole point.
		clauses = append(clauses,
			"("+findingOwnHaystack+" LIKE ? ESCAPE '!' OR (f.fkey <> '' AND f.fkey = ANY(?)))")
		args = append(args, pattern, p.triageHits[i])
	}
	return clauses, args
}

// isPostgres reports whether the active backend is Postgres. Only the shape
// of the search predicate depends on it: SQLite has no trigram index, so it
// keeps the combined haystack and the scan that goes with it.
func isPostgres() bool {
	_, pg := dbInstance.(*PostgresDB)
	return pg
}

// startFindingSearchIndexBuild builds the trigram indexes once per process,
// in the background: the first build on a large table takes tens of seconds.
//
// Every failure is logged and otherwise ignored. pg_trgm needs a privilege
// the database user may not have, and without the extension the index cannot
// be built either — but nothing depends on them. The search predicate is a
// plain LIKE that stays correct unindexed, only slow.
// searchIndexBuild tracks the in-flight index build. Production never waits on
// it — the point is to keep CREATE INDEX CONCURRENTLY off the request path — but
// anything that drops the findings table must, because CONCURRENTLY holds a
// ShareUpdateExclusiveLock and a DROP that collides with it fails.
var searchIndexBuild sync.WaitGroup

// oneIndexBuild lets one build of the findings table run at a time: two at once
// wait for each other, and Postgres ends one of them as a deadlock.
var oneIndexBuild sync.Mutex

// waitFindingSearchIndexBuild blocks until any in-flight index build finishes.
// Call it before dropping or recreating the findings table.
func waitFindingSearchIndexBuild() { searchIndexBuild.Wait() }

func startFindingSearchIndexBuild(c triageConn) {
	searchIndexBuild.Add(1)
	go func() {
		defer searchIndexBuild.Done()
		oneIndexBuild.Lock()
		defer oneIndexBuild.Unlock()
		if err := c.exec(`CREATE EXTENSION IF NOT EXISTS pg_trgm`); err != nil {
			// Expected where the database user is not a superuser.
			log.Printf("[findings] search index: pg_trgm unavailable, search will use a sequential scan: %v", err)
			return
		}
		for _, idx := range findingSearchIndexes {
			retireStaleSearchIndexes(c, idx)
			if err := c.exec(idx.createDDL()); err != nil {
				log.Printf("[findings] search index %s: %v", idx.name, err)
			}
		}
	}()
}

// retireStaleSearchIndexes drops indexes under this index's prefix that are
// no longer wanted: one built for an older haystack, and one left behind
// invalid by an interrupted CONCURRENTLY build — which CREATE INDEX IF NOT
// EXISTS would otherwise accept and never retry.
func retireStaleSearchIndexes(c triageConn, idx searchIndex) {
	type stale struct {
		name   string
		reason string
	}
	var drop []stale
	if err := c.query(
		`SELECT i.relname, x.indisvalid
		   FROM pg_class i
		   JOIN pg_index x ON x.indexrelid = i.oid
		   JOIN pg_class t ON t.oid = x.indrelid
		  WHERE t.relname = ? AND i.relname LIKE ? ESCAPE '!'`,
		func(r rowScanner) error {
			var name string
			var valid bool
			if err := r.Scan(&name, &valid); err != nil {
				return err
			}
			switch {
			case name != idx.name:
				drop = append(drop, stale{name, "built for an earlier version of the search haystack"})
			case !valid:
				drop = append(drop, stale{name, "left invalid by an interrupted build"})
			}
			return nil
		}, idx.table, likeEscape(idx.prefix)+"%"); err != nil {
		log.Printf("[findings] search index %s: listing existing indexes: %v", idx.name, err)
		return
	}
	for _, s := range drop {
		log.Printf("[findings] dropping search index %s (%s)", s.name, s.reason)
		if err := c.exec(`DROP INDEX CONCURRENTLY IF EXISTS ` + s.name); err != nil {
			log.Printf("[findings] dropping search index %s: %v", s.name, err)
		}
	}
}
