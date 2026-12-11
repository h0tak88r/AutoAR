package api

// H1 scope sweep: the scope watch for HackerOne programs.
//
// HackerOne publishes a limit of 50 requests per minute on the Hacker API
// structured_scopes endpoint (api.hackerone.com/getting-started-hacker-api,
// "Rate limits"; 429 when exceeded). The programs warmer used to read every
// H1 program's scope in one burst, 10 at a time, once per ~2h20m: far past
// that limit (it leaned on 429 retries), and scope updates reached Discord
// hours late.
//
// Now every structured_scopes request waits on one process-wide limiter
// (H1_SCOPE_RPM, default 40/min, capped at 45 so other clients of the same
// token keep headroom), and this loop walks every H1 program at that pace,
// handing each batch to the scope watch as soon as it is read. An update is
// alerted within one sweep (about 25 minutes for ~950 programs) instead of
// after the next warm. The warmer reuses the sweep's results rather than
// fetching again. H1_SCOPE_WATCH=off turns the sweep off (the warmer then
// fetches scope itself, still through the limiter).

import (
	"context"
	"encoding/base64"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/h0tak88r/AutoAR/internal/accounts"
	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/logger"
	"github.com/h0tak88r/AutoAR/internal/utils"
	"golang.org/x/time/rate"
)

const (
	h1ScopeDefaultRPM   = 40
	h1ScopeMaxRPM       = 45
	h1ScopeSweepBatch   = 25               // programs per scope-watch pass
	h1ScopeSweepFresh   = 10 * time.Minute // skip programs read this recently
	h1ScopeReuseFor     = 3 * time.Hour    // the warmer reuses sweep results this old
	h1ScopeDefaultRest  = 2 * time.Minute
	h1ScopeSweepBootLag = 90 * time.Second
)

// h1ScopeRPM is the requests-per-minute budget for structured_scopes.
func h1ScopeRPM() int {
	n, err := strconv.Atoi(strings.TrimSpace(os.Getenv("H1_SCOPE_RPM")))
	if err != nil || n <= 0 {
		return h1ScopeDefaultRPM
	}
	if n > h1ScopeMaxRPM {
		return h1ScopeMaxRPM
	}
	return n
}

func newH1ScopeLimiter(rpm int) *rate.Limiter {
	return rate.NewLimiter(rate.Every(time.Minute/time.Duration(rpm)), 1)
}

var h1ScopeLimiter = newH1ScopeLimiter(h1ScopeRPM())

// h1ScopePace blocks until the next structured_scopes request may go out.
// A seam: tests replace it.
var h1ScopePace = func() { _ = h1ScopeLimiter.Wait(context.Background()) }

func h1ScopeSweepEnabled() bool {
	return !strings.EqualFold(strings.TrimSpace(os.Getenv("H1_SCOPE_WATCH")), "off")
}

func h1ScopeSweepRest() time.Duration {
	if d, err := time.ParseDuration(strings.TrimSpace(os.Getenv("H1_SCOPE_SWEEP_REST"))); err == nil && d >= 30*time.Second {
		return d
	}
	return h1ScopeDefaultRest
}

type h1ScopeEntry struct {
	s  ProgramSummary // scope fields only
	at time.Time
}

var (
	h1ScopeMu      sync.Mutex
	h1ScopeResults = map[string]h1ScopeEntry{} // lower(handle) → last good read
)

func h1ScopeRemember(handle string, s ProgramSummary, at time.Time) {
	h1ScopeMu.Lock()
	h1ScopeResults[strings.ToLower(handle)] = h1ScopeEntry{s: s, at: at}
	h1ScopeMu.Unlock()
}

// h1ScopeRecent returns the last good read of a program's scope when it is
// younger than maxAge.
func h1ScopeRecent(handle string, maxAge time.Duration, now time.Time) (ProgramSummary, bool) {
	h1ScopeMu.Lock()
	defer h1ScopeMu.Unlock()
	e, ok := h1ScopeResults[strings.ToLower(handle)]
	if !ok || now.Sub(e.at) > maxAge {
		return ProgramSummary{}, false
	}
	return e.s, true
}

// applyH1Scope copies the scope fields of s onto p.
func applyH1Scope(p *ProgramSummary, s ProgramSummary) {
	p.ScopeTargets = s.ScopeTargets
	p.LatestTarget = s.LatestTarget
	p.LatestTargetUpdatedAt = s.LatestTargetUpdatedAt
	p.LatestTargetBrief = s.LatestTargetBrief
	p.Assets = s.Assets
	p.AssetTypes = s.AssetTypes
}

func persistH1Scope(p ProgramSummary) {
	_ = db.UpsertProgramScope(db.PersistedProgramScope{
		Platform: p.Platform, Handle: p.Handle,
		ScopeTargets: p.ScopeTargets, LatestTarget: p.LatestTarget,
		LatestTargetUpdatedAt: p.LatestTargetUpdatedAt, LatestTargetBrief: p.LatestTargetBrief,
	})
}

// Seams for tests.
var (
	h1SweepPrograms = func() []ProgramSummary {
		payload, ok := loadProgramsCache()
		if !ok {
			return nil
		}
		var out []ProgramSummary
		for _, p := range payload.Programs {
			if strings.EqualFold(p.Platform, "h1") && p.Handle != "" {
				out = append(out, p)
			}
		}
		return out
	}
	h1SweepAuths = func() []string {
		var out []string
		for _, a := range accounts.For("h1") {
			out = append(out, base64.StdEncoding.EncodeToString([]byte(a.Username+":"+a.Token)))
		}
		return out
	}
	h1SweepFetch = fetchH1ScopeSummary
	h1SweepWatch = ProgramWatchOnRefresh
)

type h1SweepStats struct {
	Programs, Read, Failed, Skipped int
}

// h1ScopeSweepOnce reads every H1 program's scope once, at the limiter's
// pace, and hands each batch of fresh reads to the scope watch.
func h1ScopeSweepOnce() h1SweepStats {
	var st h1SweepStats
	progs := h1SweepPrograms()
	auths := h1SweepAuths()
	st.Programs = len(progs)
	if len(progs) == 0 || len(auths) == 0 {
		return st
	}
	batch := make([]ProgramSummary, 0, h1ScopeSweepBatch)
	flush := func() {
		if len(batch) > 0 {
			h1SweepWatch(batch)
			batch = batch[:0]
		}
	}
	for _, p := range progs {
		if _, fresh := h1ScopeRecent(p.Handle, h1ScopeSweepFresh, time.Now()); fresh {
			st.Skipped++
			continue
		}
		var s ProgramSummary
		ok := false
		// Try each account until one can see the program's scope.
		for _, auth := range auths {
			if s, ok = h1SweepFetch(p.Handle, auth); ok {
				break
			}
		}
		if !ok {
			st.Failed++
			continue
		}
		st.Read++
		h1ScopeRemember(p.Handle, s, time.Now())
		applyH1Scope(&p, s)
		persistH1Scope(p)
		batch = append(batch, p)
		if len(batch) >= h1ScopeSweepBatch {
			flush()
		}
	}
	flush()
	return st
}

// StartH1ScopeSweep runs the sweep forever: a full pass, a short rest
// (H1_SCOPE_SWEEP_REST, default 2m), again. It waits for the programs cache,
// which the warmer builds on boot.
func StartH1ScopeSweep() {
	if !h1ScopeSweepEnabled() {
		return
	}
	go func() {
		defer utils.RecoverPanic("h1-scope-sweep")
		time.Sleep(h1ScopeSweepBootLag)
		for {
			utils.GuardedRun("h1-scope-sweep:pass", func() {
				if !programWatchEnabled() {
					return
				}
				start := time.Now()
				st := h1ScopeSweepOnce()
				if st.Programs > 0 {
					logger.GetLogger().Infof("[H1-SCOPE] sweep: %d programs, %d read, %d skipped (fresh), %d failed in %s at %d req/min",
						st.Programs, st.Read, st.Skipped, st.Failed, time.Since(start).Round(time.Second), h1ScopeRPM())
				}
			})
			time.Sleep(h1ScopeSweepRest())
		}
	}()
}
