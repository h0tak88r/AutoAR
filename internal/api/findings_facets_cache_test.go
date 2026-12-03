package api

import (
	"testing"
	"time"

	"github.com/h0tak88r/AutoAR/internal/db"
)

// resetFacetsCache clears state between cases so one test cannot see another's
// entries.
func resetFacetsCache(t *testing.T) {
	t.Helper()
	facetsCacheMu.Lock()
	facetsCache = map[string]facetsCacheEntry{}
	facetsCacheMu.Unlock()
}

// The point of the cache is that an unchanged table is not re-queried, and the
// point of tying it to the change counter is that an edit shows up on the very
// next request rather than after a timeout. Both are asserted here, because a
// cache that never invalidates and a cache that never hits are equally wrong
// and look identical from the outside.
func TestFacetsCacheHitsAndInvalidatesOnWrite(t *testing.T) {
	setupUsersTestDB(t)
	resetFacetsCache(t)

	first, ok := cachedFindingFacets("", false)
	if !ok {
		t.Fatal("first build failed")
	}

	facetsCacheMu.Lock()
	entry, present := facetsCache["\x00"]
	facetsCacheMu.Unlock()
	if !present {
		t.Fatal("nothing was cached, so every request would rebuild")
	}
	built := entry.builtAt

	// Second call with nothing written must be served from the entry we just
	// saw — same builtAt proves it was not rebuilt.
	if _, ok := cachedFindingFacets("", false); !ok {
		t.Fatal("second call failed")
	}
	facetsCacheMu.Lock()
	again := facetsCache["\x00"].builtAt
	facetsCacheMu.Unlock()
	if !again.Equal(built) {
		t.Error("the cache rebuilt although nothing changed")
	}

	// A findings write must retire it. Going through the real write path, not
	// by poking the counter, so this also covers the exec hook.
	if err := db.CreateFinding(&db.Finding{Title: "cache invalidation probe", Host: "example.com"}); err != nil {
		t.Fatalf("CreateFinding: %v", err)
	}
	if _, ok := cachedFindingFacets("", false); !ok {
		t.Fatal("post-write build failed")
	}
	facetsCacheMu.Lock()
	rebuilt := facetsCache["\x00"].builtAt
	facetsCacheMu.Unlock()
	if rebuilt.Equal(built) {
		t.Error("the cache was NOT rebuilt after a findings write — the page would show stale counts")
	}
	if first.Total >= facetsFor(t, "", false).Total {
		// One finding was added, so the total must have grown.
		t.Errorf("total did not grow after adding a finding: before=%d", first.Total)
	}
}

func facetsFor(t *testing.T, scanID string, hideClosed bool) db.FindingFacets {
	t.Helper()
	f, ok := cachedFindingFacets(scanID, hideClosed)
	if !ok {
		t.Fatal("facets build failed")
	}
	return f
}

// The age cap is the backstop for a write that reaches the table without going
// through the counter. An entry older than it must not be served.
func TestFacetsCacheRespectsMaxAge(t *testing.T) {
	setupUsersTestDB(t)
	resetFacetsCache(t)

	if _, ok := cachedFindingFacets("", false); !ok {
		t.Fatal("first build failed")
	}
	facetsCacheMu.Lock()
	e := facetsCache["\x00"]
	e.builtAt = time.Now().Add(-facetsCacheMaxAge - time.Second)
	stale := e.builtAt
	facetsCache["\x00"] = e
	facetsCacheMu.Unlock()

	if _, ok := cachedFindingFacets("", false); !ok {
		t.Fatal("rebuild failed")
	}
	facetsCacheMu.Lock()
	got := facetsCache["\x00"].builtAt
	facetsCacheMu.Unlock()
	if got.Equal(stale) {
		t.Error("an entry past facetsCacheMaxAge was served instead of rebuilt")
	}
}

// hideClosed changes the answer, so it must not share a cache entry with the
// unfiltered view.
func TestFacetsCacheKeysOnHideClosed(t *testing.T) {
	setupUsersTestDB(t)
	resetFacetsCache(t)

	if _, ok := cachedFindingFacets("", false); !ok {
		t.Fatal("build failed")
	}
	if _, ok := cachedFindingFacets("", true); !ok {
		t.Fatal("build failed")
	}
	facetsCacheMu.Lock()
	n := len(facetsCache)
	facetsCacheMu.Unlock()
	if n != 2 {
		t.Errorf("cache holds %d entries, want 2 — hideClosed must not share a key", n)
	}
}
