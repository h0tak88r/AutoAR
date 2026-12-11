package api

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

// Tests never wait on the real structured_scopes limiter.
func init() { h1ScopePace = func() {} }

func resetH1ScopeResults(t *testing.T) {
	t.Helper()
	h1ScopeMu.Lock()
	h1ScopeResults = map[string]h1ScopeEntry{}
	h1ScopeMu.Unlock()
	t.Cleanup(func() {
		h1ScopeMu.Lock()
		h1ScopeResults = map[string]h1ScopeEntry{}
		h1ScopeMu.Unlock()
	})
}

func TestH1ScopeRPMStaysUnderTheDocumentedLimit(t *testing.T) {
	for in, want := range map[string]int{"": 40, "0": 40, "abc": 40, "20": 20, "45": 45, "50": 45, "600": 45} {
		t.Setenv("H1_SCOPE_RPM", in)
		if got := h1ScopeRPM(); got != want {
			t.Errorf("H1_SCOPE_RPM=%q → %d, want %d", in, got, want)
		}
	}
}

// The sweep reads every program (falling back to the next account), hands the
// watch batches of h1ScopeSweepBatch as it goes, and skips programs it read
// moments ago.
func TestH1ScopeSweepBatchesFallsBackAndSkipsFresh(t *testing.T) {
	withTestSQLite(t)
	resetH1ScopeResults(t)
	oP, oA, oF, oW := h1SweepPrograms, h1SweepAuths, h1SweepFetch, h1SweepWatch
	t.Cleanup(func() { h1SweepPrograms, h1SweepAuths, h1SweepFetch, h1SweepWatch = oP, oA, oF, oW })

	var progs []ProgramSummary
	for i := 0; i < 31; i++ {
		progs = append(progs, ProgramSummary{Platform: "h1", Handle: fmt.Sprintf("prog%d", i), Name: fmt.Sprintf("Program %d", i)})
	}
	h1SweepPrograms = func() []ProgramSummary { return progs }
	h1SweepAuths = func() []string { return []string{"acct-a", "acct-b"} }
	var calls int32
	h1SweepFetch = func(handle, auth string) (ProgramSummary, bool) {
		atomic.AddInt32(&calls, 1)
		switch {
		case handle == "prog30": // nobody can read it
			return ProgramSummary{}, false
		case handle == "prog7" && auth == "acct-a": // only the second account sees it
			return ProgramSummary{}, false
		}
		return ProgramSummary{Platform: "h1", Handle: handle, ScopeTargets: 3, LatestTarget: handle + ".example.com",
			LatestTargetUpdatedAt: "2026-12-11T10:00:00.000Z", Assets: []string{handle + ".example.com"}}, true
	}
	var batches [][]ProgramSummary
	h1SweepWatch = func(b []ProgramSummary) { batches = append(batches, append([]ProgramSummary(nil), b...)) }

	st := h1ScopeSweepOnce()
	if st.Programs != 31 || st.Read != 30 || st.Failed != 1 || st.Skipped != 0 {
		t.Fatalf("stats = %+v", st)
	}
	if len(batches) != 2 || len(batches[0]) != h1ScopeSweepBatch || len(batches[1]) != 5 {
		t.Fatalf("batch sizes: %d batches %v", len(batches), func() []int {
			var n []int
			for _, b := range batches {
				n = append(n, len(b))
			}
			return n
		}())
	}
	p7 := batches[0][7]
	if p7.Handle != "prog7" || p7.LatestTarget != "prog7.example.com" || p7.Name != "Program 7" || len(p7.Assets) != 1 {
		t.Fatalf("prog7 (second account) not carried with its cached fields: %+v", p7)
	}

	// Straight away again: everything read is fresh, only the failed one retries.
	atomic.StoreInt32(&calls, 0)
	batches = nil
	st = h1ScopeSweepOnce()
	if st.Skipped != 30 || st.Read != 0 || st.Failed != 1 || len(batches) != 0 || atomic.LoadInt32(&calls) != 2 {
		t.Fatalf("second pass: %+v batches=%d calls=%d", st, len(batches), calls)
	}
}

// The warmer reuses a recent sweep read instead of calling H1 again, and
// remembers what it reads itself.
func TestEnrichH1ScopeReusesSweepReads(t *testing.T) {
	withTestSQLite(t)
	resetH1ScopeResults(t)
	t.Setenv("H1_SCOPE_WATCH", "")
	var hits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		fmt.Fprint(w, `{"data":[{"id":"1","attributes":{"asset_identifier":"fresh.example.com","asset_type":"URL","eligible_for_submission":true,"created_at":"2026-12-10T00:00:00.000Z","updated_at":"2026-12-10T00:00:00.000Z"}}],"links":{}}`)
	}))
	defer srv.Close()
	orig := h1APIBase
	h1APIBase = srv.URL
	defer func() { h1APIBase = orig }()

	h1ScopeRemember("swept", ProgramSummary{ScopeTargets: 9, LatestTarget: "swept.example.com", Assets: []string{"swept.example.com"}}, time.Now())
	progs := []ProgramSummary{{Platform: "h1", Handle: "swept"}, {Platform: "h1", Handle: "notyet"}}
	enrichH1ScopeCounts(progs, "dGVzdA==")
	if progs[0].LatestTarget != "swept.example.com" || progs[0].ScopeTargets != 9 || len(progs[0].Assets) != 1 {
		t.Fatalf("sweep read not reused: %+v", progs[0])
	}
	if progs[1].LatestTarget != "fresh.example.com" || atomic.LoadInt32(&hits) != 1 {
		t.Fatalf("unswept program: %+v hits=%d", progs[1], hits)
	}
	if _, ok := h1ScopeRecent("notyet", time.Minute, time.Now()); !ok {
		t.Fatal("the warmer's own read was not remembered for the sweep")
	}

	// With the sweep off, the warmer fetches everything itself.
	t.Setenv("H1_SCOPE_WATCH", "off")
	atomic.StoreInt32(&hits, 0)
	progs = []ProgramSummary{{Platform: "h1", Handle: "swept"}}
	enrichH1ScopeCounts(progs, "dGVzdA==")
	if atomic.LoadInt32(&hits) != 1 {
		t.Fatalf("sweep off: hits=%d, want 1", hits)
	}
}

// The limiter really spaces requests at the configured rate.
func TestH1ScopeLimiterSpacesRequests(t *testing.T) {
	l := newH1ScopeLimiter(600) // one every 100ms
	start := time.Now()
	for i := 0; i < 4; i++ {
		_ = l.Wait(t.Context())
	}
	if d := time.Since(start); d < 250*time.Millisecond {
		t.Fatalf("4 requests at 600/min took %s, want >= 300ms", d)
	}
}
