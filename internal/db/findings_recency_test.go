package db

import (
	"strings"
	"testing"
)

// The planner matches an expression index textually after normalisation, so the
// ORDER BY and the index DDL must be the same expression. They are rendered
// from one function precisely so they cannot drift; this pins that they still
// are, because the failure is invisible — the list keeps working and silently
// goes back to a sequential scan over the whole table.
func TestFindingRecencyExpressionIsSharedBySortAndIndex(t *testing.T) {
	bare := findingRecencyExpr("")
	aliased := findingRecencyExpr("f.")

	if bare == aliased {
		t.Fatal("the alias argument does nothing; the DDL form and the query form must differ only by the alias")
	}
	if strings.ReplaceAll(aliased, "f.", "") != bare {
		t.Errorf("stripping the alias from %q should give %q", aliased, bare)
	}
	// Both halves of the CASE must be present in each form, or the sort key is
	// not "the later of the two timestamps" at all.
	for _, form := range []string{bare, aliased} {
		for _, want := range []string{"last_seen", "updated_at", "CASE WHEN", "THEN", "ELSE"} {
			if !strings.Contains(form, want) {
				t.Errorf("%q is missing %q", form, want)
			}
		}
	}

	order := FindingRecencyOrderBy()
	if !strings.Contains(order, aliased) {
		t.Errorf("ORDER BY %q does not contain the shared expression %q", order, aliased)
	}
	// id DESC is what makes paging stable; without it two findings sharing a
	// timestamp can swap between requests and a row lands on two pages or none.
	if !strings.Contains(order, "f.id DESC") {
		t.Errorf("ORDER BY %q is missing the id tie-breaker", order)
	}
	if !strings.Contains(order, aliased+" DESC") {
		t.Errorf("ORDER BY %q must sort the recency expression descending", order)
	}
}

// The index name has to change whenever the expression does, or CREATE INDEX
// IF NOT EXISTS matches the old name, skips, and leaves an index that no longer
// serves the query.
func TestFindingRecencyIndexNameIsVersioned(t *testing.T) {
	if !strings.HasPrefix(findingRecencyIndexName, "idx_findings_recency") {
		t.Errorf("index name %q should stay under the idx_findings_recency prefix", findingRecencyIndexName)
	}
	if !strings.ContainsAny(findingRecencyIndexName, "0123456789") {
		t.Errorf("index name %q carries no version suffix, so changing the expression could not force a rebuild", findingRecencyIndexName)
	}
}

// Writes to findings or ai_triage must move the change counter; anything else
// must leave it alone, or a busy scan writing unrelated tables would defeat
// every cache built on it — and, since query() is hooked as well (an
// INSERT ... RETURNING id is a result query), reads must not move it either.
func TestNoteFindingWriteOnlyCountsRelevantTables(t *testing.T) {
	for _, q := range []string{
		`UPDATE findings SET status = ? WHERE id = ?`,
		`INSERT INTO findings (title) VALUES (?)`,
		`DELETE FROM findings WHERE id = ?`,
		`UPDATE ai_triage SET verdict = ? WHERE fkey = ?`,
		`ALTER TABLE findings ADD COLUMN x TEXT`,
		// The shape CreateFinding actually uses: a write issued through query.
		`INSERT INTO findings (title) VALUES (?) RETURNING id`,
		"\n\t\tUPDATE findings SET last_seen = ? WHERE id = ?",
	} {
		before := FindingsGeneration()
		noteFindingWrite(q)
		if FindingsGeneration() == before {
			t.Errorf("generation did not move for %q", q)
		}
	}
	for _, q := range []string{
		`INSERT INTO scan_artifacts (r2_key) VALUES (?)`,
		`UPDATE settings SET value = ? WHERE key = ?`,
		`DELETE FROM host_ports WHERE host = ?`,
		// query() is hooked too, so reads of the findings tables must NOT
		// count — bumping on a read would retire the cache on every page load,
		// which is the exact opposite of the point.
		`SELECT COUNT(*) FROM findings f WHERE f.status = ?`,
		`  SELECT f.id FROM findings f LEFT JOIN ai_triage t ON t.fkey = f.fkey`,
		"-- a leading comment line\nSELECT * FROM findings",
	} {
		before := FindingsGeneration()
		noteFindingWrite(q)
		if FindingsGeneration() != before {
			t.Errorf("generation moved for unrelated write %q — this defeats caching during a scan", q)
		}
	}
}
