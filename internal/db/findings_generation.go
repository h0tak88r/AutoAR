package db

// A change counter for the findings data, so callers can cache derived values
// without going stale.
//
// The findings page's facet block costs six full passes over a 120k-row table
// plus a public-suffix parse of ~68k hostnames, and the page recomputes it
// every 15 seconds while almost nothing changes between refreshes. Caching it
// needs an invalidation signal, and the honest signal is "did anything write to
// findings or ai_triage".
//
// That signal is taken inside triageConn's exec AND query, rather than by
// calling a Touch() from each of the ten current write sites. Ten hand-placed
// calls is ten chances for the eleventh write path to be added without one,
// and the failure mode is a dashboard quietly showing yesterday's counts.
//
// Both methods, because exec alone is not the chokepoint it looks like:
// CreateFinding issues its INSERT through query, since it needs RETURNING id.
// A test that invalidated through the real CreateFinding caught that; a test
// that poked the counter directly would not have. So query is hooked too, and
// the statement's leading verb decides — query is overwhelmingly SELECTs and
// bumping on those would retire the cache on every read.

import (
	"strings"
	"sync/atomic"
)

// findingsGeneration increments on every write that could change the findings
// facets. Readers cache against its value and recompute when it moves.
var findingsGeneration atomic.Uint64

// FindingsGeneration returns the current value. A cached derivation is valid
// only while this is unchanged.
func FindingsGeneration() uint64 { return findingsGeneration.Load() }

// writeVerbs are the statement verbs that can change what the facets count.
// SELECT is absent on purpose — query runs far more reads than writes, and
// bumping on a read would retire the cache every time the page loaded it.
// WITH is included because a CTE can carry a write in its tail.
var writeVerbs = map[string]bool{
	"INSERT": true, "UPDATE": true, "DELETE": true, "REPLACE": true,
	"MERGE": true, "ALTER": true, "DROP": true, "TRUNCATE": true, "WITH": true,
}

// noteFindingWrite bumps the counter when a statement wrote to findings or
// ai_triage. Both matter: the facets read through a LEFT JOIN onto ai_triage,
// so an AI verdict landing changes the counts without touching findings.
//
// Matching the table is deliberately loose — a substring, not a parsed
// statement. Over-matching costs one recomputation; under-matching serves stale
// numbers, so where the two trade off this errs toward recomputing.
func noteFindingWrite(q string) {
	if !isWriteStatement(q) {
		return
	}
	lower := strings.ToLower(q)
	if !strings.Contains(lower, "finding") && !strings.Contains(lower, "ai_triage") {
		return
	}
	findingsGeneration.Add(1)
}

// isWriteStatement reports whether q's leading verb is one that can change
// rows. Leading whitespace and -- comment lines are skipped, since generated
// SQL in this package is often indented or annotated.
func isWriteStatement(q string) bool {
	for len(q) > 0 {
		q = strings.TrimLeft(q, " \t\r\n")
		if strings.HasPrefix(q, "--") {
			if i := strings.IndexByte(q, '\n'); i >= 0 {
				q = q[i+1:]
				continue
			}
			return false
		}
		break
	}
	verb := q
	if i := strings.IndexAny(verb, " \t\r\n("); i >= 0 {
		verb = verb[:i]
	}
	return writeVerbs[strings.ToUpper(verb)]
}
