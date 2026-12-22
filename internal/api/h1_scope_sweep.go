package api

// H1 scope sweep: the scope watch for HackerOne programs, and what keeps their
// stored scopes (inventory and catalog) as the platform has them.
//
// HackerOne publishes a limit of 50 requests per minute on the Hacker API
// structured_scopes endpoint. Every such request waits on one process-wide limiter
// (internal/hackerone: H1_SCOPE_RPM, default 40/min), and this loop walks every H1
// program at that pace, stores each program's complete scope, and hands each batch
// to the scope watch as soon as it is read. An update is alerted within one sweep
// (about 25 minutes for ~950 programs). The programs warmer reuses the sweep's
// results rather than fetching again, and the catalog sync leaves HackerOne alone.
// H1_SCOPE_WATCH=off turns the sweep off: those two then read the scopes
// themselves, still through the limiter.

import (
	"cmp"
	"encoding/base64"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/h0tak88r/AutoAR/internal/accounts"
	"github.com/h0tak88r/AutoAR/internal/bbcatalog"
	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/hackerone"
	"github.com/h0tak88r/AutoAR/internal/logger"
	"github.com/h0tak88r/AutoAR/internal/utils"
)

const (
	h1ScopeSweepBatch   = 25               // programs per scope-watch pass
	h1ScopeSweepFresh   = 10 * time.Minute // skip programs read this recently
	h1ScopeReuseFor     = 3 * time.Hour    // the warmer reuses sweep results this old
	h1ScopeDefaultRest  = 2 * time.Minute
	h1ScopeSweepBootLag = 90 * time.Second
	h1ListEvery         = 2 * time.Hour // how often the accounts are asked which programs they see
	// Programs that are not on the Programs page (they pay no bounty) are read
	// twice a day, a hundred per pass at most, to never hold up the scope watch.
	h1OthersEvery = 12 * time.Hour
)

var h1OthersPerPass = 100 // tests lower it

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
	h1SweepWatch = ProgramWatchOnRefresh
)

// What the sweep keeps between two passes.
var (
	h1Listed      []string // the programs the accounts see, with or without bounties
	h1ListedAt    time.Time
	h1ListedFor   string                   // the accounts it was asked of
	h1OthersTried = map[string]time.Time{} // lower(handle) → last attempt
)

// h1SweepList asks every account which programs it sees, every h1ListEvery and when
// the accounts changed. That also keeps each program's account labels right and
// marks the assets of programs that are gone as removed.
func h1SweepList(accts []accounts.Account) []string {
	asked := ""
	for _, a := range accts {
		asked += a.Label + "|" + a.Username + "|" + a.Token + "\n"
	}
	if asked == h1ListedFor && time.Since(h1ListedAt) < h1ListEvery {
		return h1Listed
	}
	res := &bbcatalog.SyncResult{Sources: map[string]int{}}
	h1Listed, h1ListedFor, h1ListedAt = nil, asked, time.Now()
	for _, l := range bbcatalog.ListPrograms("h1", res) {
		h1Listed = append(h1Listed, l.Handle)
	}
	if len(res.Errors) > 0 {
		h1ListedAt = time.Time{} // ask again in the next pass
	}
	res.Announce()
	return h1Listed
}

type h1SweepStats struct {
	Programs, Read, Failed, Skipped, Others int
}

// h1ScopeSweepOnce reads and stores every H1 program's scope once, at the
// limiter's pace, and hands each batch of fresh reads to the scope watch.
func h1ScopeSweepOnce() h1SweepStats {
	var st h1SweepStats
	accts := accounts.For("h1")
	if len(accts) == 0 {
		return st
	}
	listed, progs := h1SweepList(accts), h1SweepPrograms()
	st.Programs = len(progs)
	batch := make([]ProgramSummary, 0, h1ScopeSweepBatch)
	flush := func() {
		if len(batch) > 0 {
			h1SweepWatch(batch)
			batch = batch[:0]
		}
	}
	// read tries each account until one can see the program's scope.
	read := func(handle string) (ProgramSummary, bool) {
		var why []string
		for _, a := range accts {
			s, err := fetchH1ScopeSummary(handle, base64.StdEncoding.EncodeToString([]byte(a.Username+":"+a.Token)))
			if err == nil {
				return s, true
			}
			why = append(why, cmp.Or(a.Label, a.Username)+": "+err.Error())
		}
		st.Failed++
		logger.GetLogger().Warnf("[H1-SCOPE] %s keeps the scope of its last read: %s", handle, strings.Join(why, "; "))
		return ProgramSummary{}, false
	}
	watched := map[string]bool{}
	for _, p := range progs {
		watched[strings.ToLower(p.Handle)] = true
		if _, fresh := h1ScopeRecent(p.Handle, h1ScopeSweepFresh, time.Now()); fresh {
			st.Skipped++
			continue
		}
		s, ok := read(p.Handle)
		if !ok {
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

	stored, err := db.ProgramScopeReads("h1")
	if err != nil {
		return st
	}
	tried := 0
	for _, handle := range listed {
		key := strings.ToLower(handle)
		if watched[key] || time.Since(h1OthersTried[key]) < h1OthersEvery || time.Since(time.Unix(stored[key].ReadAt, 0)) < h1OthersEvery {
			continue
		}
		if tried++; tried > h1OthersPerPass {
			break
		}
		h1OthersTried[key] = time.Now()
		if _, ok := read(handle); ok {
			st.Others++
		}
	}
	return st
}

// StartH1ScopeSweep runs the sweep forever: a full pass, a short rest
// (H1_SCOPE_SWEEP_REST, default 2m), again. The programs it hands to the watch are
// the programs cache's, which the warmer builds on boot.
func StartH1ScopeSweep() {
	if !hackerone.SweepOn() {
		return
	}
	go func() {
		defer utils.RecoverPanic("h1-scope-sweep")
		time.Sleep(h1ScopeSweepBootLag)
		for {
			utils.GuardedRun("h1-scope-sweep:pass", func() {
				start := time.Now()
				st := h1ScopeSweepOnce()
				if st.Read+st.Failed+st.Others > 0 {
					logger.GetLogger().Infof("[H1-SCOPE] sweep: %d programs, %d read, %d skipped (fresh), %d failed, %d others read in %s at %d req/min",
						st.Programs, st.Read, st.Skipped, st.Failed, st.Others, time.Since(start).Round(time.Second), hackerone.ScopeRPM())
				}
			})
			time.Sleep(h1ScopeSweepRest())
		}
	}()
}
