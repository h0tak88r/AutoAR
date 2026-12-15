package api

// A cache for the findings page's facet block.
//
// Building it costs six full passes over the findings table plus a
// public-suffix parse of every distinct host — 120k rows and ~68k hosts on this
// deployment, around 600 ms of database time. The page asks for it on every
// request and refreshes every 15 seconds, so almost all of that work recomputes
// an answer that has not changed.
//
// Validity is tied to db.FindingsGeneration(), which moves on any write to
// findings or ai_triage, so an edit is reflected on the very next request
// rather than after a timeout. The age cap is a backstop, not the mechanism:
// it bounds how wrong the page can be if some future write path reaches the
// table without going through the counter.

import (
	"sync"
	"time"

	"github.com/h0tak88r/AutoAR/internal/db"
)

// facetsCacheMaxAge bounds staleness if a write ever escapes the generation
// counter. Short enough that nobody debugs a stale dashboard for long, long
// enough that an idle page refreshing every 15s is still mostly served cached.
const facetsCacheMaxAge = 2 * time.Minute

type facetsCacheEntry struct {
	facets     db.FindingFacets
	generation uint64
	builtAt    time.Time
}

var (
	facetsCacheMu sync.Mutex
	// Keyed by the two inputs that change the answer. Unbounded in principle,
	// but the key space is (scan id seen on this page) x (two booleans) and
	// entries are small, so it is left to grow rather than add an eviction
	// policy that would need its own correctness argument.
	facetsCache = map[string]facetsCacheEntry{}
)

// cachedFindingFacets returns the facet block, building it only when the data
// has changed since the cached copy. The bool reports whether a value is
// available at all; a build error is not cached, so the next request retries.
func cachedFindingFacets(scanID string, hideClosed bool) (db.FindingFacets, bool) {
	return cachedFindingFacetsView(scanID, hideClosed, false)
}

// cachedFindingFacetsView is cachedFindingFacets; excludePrivate is a
// member's view (no findings from private scans), cached apart.
func cachedFindingFacetsView(scanID string, hideClosed, excludePrivate bool) (db.FindingFacets, bool) {
	key := scanID + "\x00"
	if hideClosed {
		key += "1"
	}
	if excludePrivate {
		key += "\x00member"
	}
	gen := db.FindingsGeneration()

	facetsCacheMu.Lock()
	if e, ok := facetsCache[key]; ok && e.generation == gen && time.Since(e.builtAt) < facetsCacheMaxAge {
		facetsCacheMu.Unlock()
		return e.facets, true
	}
	facetsCacheMu.Unlock()

	// Built outside the lock: this is the slow part, and holding the mutex
	// across it would serialise every findings request behind one build. Two
	// requests arriving together may both build, which costs a duplicate query
	// and is still better than turning the page single-file.
	facets, err := db.GetFindingFacetsView(scanID, hideClosed, excludePrivate)
	if err != nil {
		return db.FindingFacets{}, false
	}
	attachTargetFacetsView(&facets, scanID, hideClosed, excludePrivate)

	facetsCacheMu.Lock()
	// Re-read the generation: a write that landed while this was building must
	// not be masked by storing it against the older value, which would keep
	// serving a copy that is already out of date.
	facetsCache[key] = facetsCacheEntry{facets: facets, generation: db.FindingsGeneration(), builtAt: time.Now()}
	facetsCacheMu.Unlock()
	return facets, true
}
