package db

import (
	"strings"
	"testing"
)

// The whole speed-up rests on the query's expression being the one the index
// was declared on. Postgres matches an expression index textually-equivalent
// to the predicate; a single column added on one side and not the other, or
// reordered, and the planner silently falls back to the 1.6 s sequential scan
// with nothing failing. This is that guard.
func TestSearchQueryMatchesIndexExpression(t *testing.T) {
	cases := []struct{ name, query, ddl, alias string }{
		{"findings", findingOwnHaystack, findingOwnHaystackDDL, "f."},
		{"ai_triage", triageOwnHaystack, triageOwnHaystackDDL, "t2."},
	}
	for _, c := range cases {
		unaliased := strings.ReplaceAll(c.query, c.alias, "")
		if unaliased != c.ddl {
			t.Errorf("%s: query expression does not match the index expression\n query (alias stripped): %s\n index:                  %s",
				c.name, unaliased, c.ddl)
		}
		if !strings.Contains(c.query, c.alias) {
			t.Errorf("%s: query expression carries no %q alias", c.name, c.alias)
		}
		if strings.Contains(c.ddl, ".") {
			t.Errorf("%s: index expression must name columns unqualified: %s", c.name, c.ddl)
		}
	}

	// The DDL that actually runs must embed those same expressions, and must
	// name an index whose identity is tied to the expression it indexes.
	for _, idx := range findingSearchIndexes {
		ddl := idx.createDDL()
		if !strings.Contains(ddl, idx.expr) {
			t.Errorf("%s: DDL does not contain the expression it indexes:\n%s", idx.name, ddl)
		}
		if !strings.Contains(ddl, " ON "+idx.table+" ") {
			t.Errorf("%s: DDL does not target table %s:\n%s", idx.name, idx.table, ddl)
		}
		if !strings.HasPrefix(idx.name, idx.prefix+"_") {
			t.Errorf("index name %q does not carry its prefix %q", idx.name, idx.prefix)
		}
		if !strings.Contains(ddl, "CONCURRENTLY") {
			t.Errorf("%s: build must be CONCURRENTLY so it does not block scan writes", idx.name)
		}
		if !strings.Contains(ddl, "gin_trgm_ops") {
			t.Errorf("%s: a plain GIN index cannot serve LIKE '%%term%%'", idx.name)
		}
	}
}

// The index name must change when the haystack changes. Without this, a
// release that adds a searched column would leave the old index in place —
// CREATE INDEX IF NOT EXISTS sees the name and skips — and every search would
// silently fall back to a sequential scan.
func TestSearchIndexNameTracksExpression(t *testing.T) {
	a := searchIndexName("idx_x", "LOWER(COALESCE(title,''))")
	b := searchIndexName("idx_x", "LOWER(COALESCE(title,'')||' '||COALESCE(host,''))")
	if a == b {
		t.Errorf("a changed expression produced the same index name %q", a)
	}
	if a != searchIndexName("idx_x", "LOWER(COALESCE(title,''))") {
		t.Error("the same expression produced two different index names")
	}
	// Distinct indexes must not collide.
	if findingSearchIndexes[0].name == findingSearchIndexes[1].name {
		t.Error("the two search indexes share a name")
	}
	// Real index names have a hard length limit in Postgres (63 bytes).
	for _, idx := range findingSearchIndexes {
		if len(idx.name) > 63 {
			t.Errorf("index name %q is %d bytes, over Postgres's 63-byte limit", idx.name, len(idx.name))
		}
	}
}

// Splitting the haystack must not drop a column from what is searched.
func TestSearchHaystackCoversEveryColumn(t *testing.T) {
	for _, c := range findingSearchCols {
		if !strings.Contains(findingOwnHaystack, "f."+c+",") {
			t.Errorf("findings column %q missing from the findings haystack", c)
		}
	}
	for _, c := range triageSearchCols {
		if !strings.Contains(triageOwnHaystack, "t2."+c+",") {
			t.Errorf("ai_triage column %q missing from the triage haystack", c)
		}
	}
	for _, cols := range [][]string{findingSearchCols, triageSearchCols} {
		seen := map[string]bool{}
		for _, c := range cols {
			if seen[c] {
				t.Errorf("column %q listed twice", c)
			}
			seen[c] = true
		}
	}
	// Deliberate exclusions: evidence is raw scanner noise, cvss is a REAL.
	for _, banned := range []string{"evidence", "cvss"} {
		if strings.Contains(findingOwnHaystack, "f."+banned+",") {
			t.Errorf("%q must stay out of the search haystack", banned)
		}
	}
}

// Every COALESCE must be there: ai_triage is LEFT JOINed, and one NULL makes
// a whole SQL concatenation NULL, which would stop unreviewed findings from
// matching anything at all.
func TestSearchHaystackCoalescesEveryColumn(t *testing.T) {
	for _, h := range []string{findingOwnHaystack, triageOwnHaystack, findingOwnHaystackDDL} {
		if n := strings.Count(h, "COALESCE("); n != strings.Count(h, ",'')") {
			t.Errorf("not every column is COALESCEd: %d COALESCE( vs %d ,'')\n%s", n, strings.Count(h, ",'')"), h)
		}
		if !strings.HasPrefix(h, "LOWER(") {
			t.Errorf("haystack is not lowercased: %s", h)
		}
	}
}

func TestSearchPlanClauseShapes(t *testing.T) {
	// No term found in any review: the indexable half alone.
	fast := searchPlan{terms: []string{"dji"}, triageHits: [][]string{nil}, sharedHits: [][]int64{nil}}
	clauses, args := fast.termClauses()
	if len(clauses) != 1 || len(args) != 1 {
		t.Fatalf("fast path: got %d clauses / %d args, want 1 / 1", len(clauses), len(args))
	}
	if strings.Contains(clauses[0], " OR ") {
		t.Errorf("fast path must not OR anything in — that is what blocks the index: %s", clauses[0])
	}
	if !strings.Contains(clauses[0], findingOwnHaystack) || strings.Contains(clauses[0], "t.verdict") {
		t.Errorf("fast path should match the findings half only: %s", clauses[0])
	}
	if args[0] != "%dji%" {
		t.Errorf("pattern = %v, want %%dji%%", args[0])
	}

	// The term also appears in reviews: OR against resolved ids, so
	// both sides stay indexed. A subquery here would force a scan.
	either := searchPlan{terms: []string{"takeover"}, triageHits: [][]string{{"a", "b"}}, sharedHits: [][]int64{nil}}
	clauses, args = either.termClauses()
	if len(clauses) != 1 || len(args) != 2 {
		t.Fatalf("OR path: got %d clauses / %d args, want 1 / 2", len(clauses), len(args))
	}
	if !strings.Contains(clauses[0], "f.fkey = ANY(?)") {
		t.Errorf("OR path must compare against a bound array: %s", clauses[0])
	}
	if strings.Contains(clauses[0], "SELECT") {
		t.Errorf("OR path must not embed a subquery: %s", clauses[0])
	}
	if ids, ok := args[1].([]string); !ok || len(ids) != 2 {
		t.Errorf("second arg = %#v, want the two resolved ids", args[1])
	}
}

// findingWhere redistributes one flat argument list across the clauses by
// counting placeholders, so the count per clause has to be right.
func TestSearchPlanArgsMatchPlaceholders(t *testing.T) {
	for _, p := range []searchPlan{
		{terms: []string{"a", "b"}, triageHits: [][]string{nil, {"x"}}, sharedHits: [][]int64{{7}, nil}},
		{terms: []string{"a", "b", "c"}, triageHits: [][]string{{"x"}, nil, {"y", "z"}}, sharedHits: [][]int64{nil, nil, {7, 8}}},
	} {
		clauses, args := p.termClauses()
		total := 0
		for _, c := range clauses {
			total += strings.Count(c, "?")
		}
		if total != len(args) {
			t.Errorf("terms=%v: %d placeholders but %d args", p.terms, total, len(args))
		}
	}

	// An empty query contributes nothing.
	clauses, args := searchPlan{}.termClauses()
	if len(clauses) != 0 || len(args) != 0 {
		t.Errorf("empty query produced %d clauses / %d args", len(clauses), len(args))
	}
}

// A search term can never straddle the seam between the two halves, which is
// why splitting them is exact rather than approximate.
func TestSearchTermsNeverContainWhitespace(t *testing.T) {
	for _, term := range searchTerms("  DJI   sso\tportal\nadmin  ") {
		if strings.ContainsAny(term, " \t\n\r") {
			t.Errorf("term %q contains whitespace; the haystack split would no longer be exact", term)
		}
		if term != strings.ToLower(term) {
			t.Errorf("term %q is not lowercased to match the LOWER() haystack", term)
		}
	}
	if n := len(searchTerms(strings.Repeat("x ", 50))); n != searchMaxTerms {
		t.Errorf("term count = %d, want it capped at %d", n, searchMaxTerms)
	}
}
