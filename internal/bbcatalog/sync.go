package bbcatalog

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/h0tak88r/AutoAR/internal/bbsa"
	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/hackerone"
	"github.com/h0tak88r/AutoAR/internal/logger"
	"github.com/h0tak88r/AutoAR/internal/utils"
)

// SyncResult summarises a catalog sync.
type SyncResult struct {
	Programs int            `json:"programs"`
	Domains  int            `json:"domains"`
	Sources  map[string]int `json:"sources"`
	Errors   []string       `json:"errors,omitempty"`
	News     []string       `json:"news,omitempty"` // for Announce
}

// fail logs a problem at once, so that it is known even when the sync is killed,
// and keeps it for the summary.
func (r *SyncResult) fail(format string, args ...any) {
	msg := fmt.Sprintf(format, args...)
	logger.GetLogger().Warnf("[CATALOG-SYNC] %s", msg)
	r.Errors = append(r.Errors, msg)
}

func (r *SyncResult) add(o SyncResult) {
	r.Programs += o.Programs
	r.Domains += o.Domains
	for source, n := range o.Sources {
		r.Sources[source] = n
	}
	r.Errors = append(r.Errors, o.Errors...)
	r.News = append(r.News, o.News...)
}

const (
	newsLines = 10 // of one message
	// A program last read longer ago than this changed some time in a gap, which is
	// no news. Nor is one that is not in the catalog: no sync has read it before.
	newsWithin = 48 * time.Hour
)

// changed notes what happened to a program that was last read at that time.
func (r *SyncResult) changed(code string, p db.CatalogProgram, read db.ProgramScopeRead, what string) {
	logger.GetLogger().Infof("[CATALOG-SYNC] %s: %s %s", code, p.Handle, what)
	if p.ID == 0 || time.Since(time.Unix(read.ReadAt, 0)) >= newsWithin {
		return
	}
	line := fmt.Sprintf("%s: %s %s", platforms[code].name, utils.DiscordEscapeTrunc(p.Company, 80), what)
	if p.URL != "" {
		line += " <" + p.URL + ">"
	}
	r.News = append(r.News, line)
}

// Announce sends one message with what the program watch does not see: programs that
// left their platform, and those Intigriti paused, closed or opened again.
func (r *SyncResult) Announce() {
	news := r.News
	if r.News = nil; len(news) == 0 {
		return
	}
	sort.Strings(news)
	if more := len(news) - newsLines; more > 0 {
		news = append(news[:newsLines:newsLines], fmt.Sprintf("and %d more", more))
	}
	utils.TellDiscord("programs_state", utils.DiscordCard{Title: "Bug bounty programs that changed", Text: strings.Join(news, "\n")})
}

// source is one place programs come from. Each is read in a child process of its
// own with its own time limit, so one that is slow, fails or is killed never
// costs another its turn.
type source struct {
	name  string
	limit time.Duration
	sync  func(*SyncResult)
}

// sources in the order they are read, the quick ones first.
var sources = []source{
	{"as93", 5 * time.Minute, syncAs93},
	{bbsa.CatalogSource, 5 * time.Minute, syncBBSA},
	{"it", 20 * time.Minute, func(res *SyncResult) { syncPlatform("it", res) }},
	{"ywh", 20 * time.Minute, func(res *SyncResult) { syncPlatform("ywh", res) }},
	{"bc", 45 * time.Minute, func(res *SyncResult) { syncPlatform("bc", res) }},
	{"h1", 75 * time.Minute, func(res *SyncResult) { syncPlatform("h1", res) }},
}

var (
	syncStateMu sync.Mutex
	syncRunning bool
	lastSync    SyncResult
	lastSyncAt  time.Time
)

// SyncAsync kicks off a catalog sync in the background, in disposable child
// processes (see RunSyncChild). Returns false if one is already running in this
// process. Safe to call from request handlers.
func SyncAsync() bool {
	if !beginSync() {
		return false
	}
	utils.SafeGo("catalog-sync:async", runChildSync)
	return true
}

// RunSyncChild syncs every source, each in a disposable `catalog-sync` child
// process, and blocks until the last one ends. It shares SyncAsync's
// single-flight guard (returns false, doing nothing, when a sync is already
// running) and the result feeds SyncStatus.
func RunSyncChild() bool {
	if !beginSync() {
		return false
	}
	runChildSync()
	return true
}

func beginSync() bool {
	syncStateMu.Lock()
	defer syncStateMu.Unlock()
	if syncRunning {
		return false
	}
	syncRunning = true
	return true
}

func runChildSync() {
	res := SyncResult{Sources: map[string]int{}}
	// Deferred so a panic anywhere below can never leave syncRunning stuck
	// true (which would block every later sync until a restart).
	defer func() {
		if r := recover(); r != nil {
			res.Errors = append(res.Errors, fmt.Sprintf("panic: %v", r))
			logger.GetLogger().Errorf("[CATALOG-SYNC] panic: %v", r)
		}
		syncStateMu.Lock()
		lastSync = res
		lastSyncAt = time.Now()
		syncRunning = false
		syncStateMu.Unlock()
	}()
	for _, s := range sources {
		if !readElsewhere(s.name) {
			res.add(runSource(s))
		}
	}
	res.Announce()
}

// readElsewhere reports whether another reader keeps a source: the server's scope
// sweep reads HackerOne all the time.
func readElsewhere(name string) bool { return name == "h1" && hackerone.SweepOn() }

// runSource syncs one source in a child. The child's own log goes to this
// process's output as it is written: when the child is killed, what went wrong
// before that is there.
func runSource(s source) SyncResult {
	var res SyncResult
	start := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), s.limit)
	defer cancel()
	out, tail, err := RunChild(ctx, []string{"catalog-sync", "--source", s.name}, nil, childLog)
	if len(out) > 0 {
		_ = json.Unmarshal(out, &res)
	}
	took := time.Since(start).Round(time.Second)
	switch {
	case err != nil && errors.Is(ctx.Err(), context.DeadlineExceeded):
		res.fail("%s: stopped at its limit of %s; what it read before that is stored", s.name, s.limit)
	case err != nil:
		res.fail("%s: failed after %s: %v: %s", s.name, took, err, LastLine(tail, 300))
	default:
		logger.GetLogger().Infof("[CATALOG-SYNC] %s: %d programs, %d entries, %d error(s) in %s", s.name, res.Programs, res.Domains, len(res.Errors), took)
	}
	return res
}

// SyncStatus reports whether a sync is running plus the last result/time.
func SyncStatus() (running bool, last SyncResult, at time.Time) {
	syncStateMu.Lock()
	defer syncStateMu.Unlock()
	return syncRunning, lastSync, lastSyncAt
}

// Sync reads one source, or with "" every source that nothing else reads, in this
// process.
//
// Safety rails: one sync of a source at a time across processes (DB lock); a
// source or a program is never replaced by an empty answer, a source never by
// one under half its previous size.
func Sync(name string) (SyncResult, error) {
	res := SyncResult{Sources: map[string]int{}}
	known := name == ""
	for _, s := range sources {
		if s.name != name && (name != "" || readElsewhere(s.name)) {
			continue
		}
		known = true
		release, ok, err := db.TryCatalogSyncLock(s.name)
		if err != nil {
			return res, fmt.Errorf("catalog sync lock: %w", err)
		}
		if !ok {
			res.fail("%s: another sync of it is running", s.name)
			continue
		}
		s.sync(&res)
		release()
	}
	if !known {
		return res, fmt.Errorf("there is no catalog source %q", name)
	}
	return res, nil
}

// syncAs93 replaces the as93 aggregator's programs: real company names for the
// keyword search, no scope.
func syncAs93(res *SyncResult) {
	progs, err := As93Programs()
	if err != nil {
		res.fail("as93: %v", err)
		return
	}
	var list []db.CatalogSourceProgram
	seen := map[string]bool{}
	for _, p := range progs {
		handle := p.Slug
		if handle == "" {
			handle = slugify(p.Company)
		}
		if handle == "" || seen[handle] {
			continue
		}
		seen[handle] = true
		list = append(list, db.CatalogSourceProgram{Program: db.CatalogProgram{
			Company: p.Company, Handle: handle, URL: p.URL,
			Rewards: strings.Join(p.Rewards, ","), SafeHarbor: p.SafeHarbor, OffersBounty: true,
		}})
	}
	replaceSource("as93", list, res)
}

// syncBBSA reads bugbounty.sa: the operator's Notion program database. No API
// exists to sync from, so the database IS the source; a no-op until the Notion
// token and database id are set in Settings.
func syncBBSA(res *SyncResult) {
	if !bbsa.Configured() {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	progs, skipped, err := bbsa.FetchPrograms(ctx)
	switch {
	case err != nil:
		res.fail("%s: %v", bbsa.CatalogSource, err)
	case len(progs) == 0:
		res.fail("%s: the Notion database returned 0 %s programs (%d row(s) are on another platform or unnamed)", bbsa.CatalogSource, bbsa.PlatformName, skipped)
	default:
		storeBBSA(progs, res)
	}
}

// childLog is where a sync child's output goes. Tests replace it.
var childLog io.Writer = os.Stdout
