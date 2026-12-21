package bbcatalog

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/h0tak88r/AutoAR/internal/accounts"
	"github.com/h0tak88r/AutoAR/internal/bbsa"
	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/intigriti"
	"github.com/h0tak88r/AutoAR/internal/logger"
	scopemod "github.com/h0tak88r/AutoAR/internal/scanner/scope"
	"github.com/h0tak88r/AutoAR/internal/utils"
	bbscope "github.com/sw33tLie/bbscope/pkg/scope"
)

// SyncResult summarises a catalog sync.
type SyncResult struct {
	Programs int            `json:"programs"`
	Domains  int            `json:"domains"`
	Sources  map[string]int `json:"sources"`
	Errors   []string       `json:"errors,omitempty"`
}

const (
	// syncChildTimeout bounds one catalog-sync child (a full H1+BC+IT+YWH
	// scope pull is ~30 min on a big account set).
	syncChildTimeout = 45 * time.Minute
	// catalogLockTTL is the SQLite lease length; it outlives the child
	// timeout so a live sync never loses its lock (Postgres uses a session
	// advisory lock that needs no expiry).
	catalogLockTTL = 50 * time.Minute
)

var syncMu sync.Mutex

var (
	syncStateMu sync.Mutex
	syncRunning bool
	lastSync    SyncResult
	lastSyncAt  time.Time
)

// SyncAsync kicks off a catalog sync in the background, in a disposable
// child process (see RunSyncChild). Returns false if one is already running
// in this process. Safe to call from request handlers.
func SyncAsync() bool {
	if !beginSync() {
		return false
	}
	utils.SafeGo("catalog-sync:async", runChildSync)
	return true
}

// RunSyncChild runs one catalog sync in a disposable `catalog-sync` child
// process and blocks until it ends. It shares SyncAsync's single-flight
// guard (returns false, doing nothing, when a sync is already running) and
// the result feeds SyncStatus.
//
// The sync NEVER runs inside the API process: bbscope (used by every
// platform fetch in Sync) calls log.Fatal on HTTP errors, which os.Exit(1)s
// whatever process loads it. A fatal in the child costs one sync; in the API
// it killed every running scan.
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

	ctx, cancel := context.WithTimeout(context.Background(), syncChildTimeout)
	defer cancel()
	out, tail, err := RunChild(ctx, []string{"catalog-sync"}, nil)
	if len(out) > 0 {
		var parsed SyncResult
		if json.Unmarshal(out, &parsed) == nil {
			res = parsed
			if res.Sources == nil {
				res.Sources = map[string]int{}
			}
		}
	}
	if err != nil {
		res.Errors = append(res.Errors, "child: "+err.Error()+": "+LastLine(tail, 300))
		logger.GetLogger().Infof("[CATALOG-SYNC] child failed (bbscope fatal? retrying next tick): %v\n--- child output tail ---\n%s", err, tail)
		return
	}
	logger.GetLogger().Infof("[CATALOG-SYNC] child ok: %d programs, %d domains, sources=%v, %d error(s)",
		res.Programs, res.Domains, res.Sources, len(res.Errors))
}

// SyncStatus reports whether a sync is running plus the last result/time.
func SyncStatus() (running bool, last SyncResult, at time.Time) {
	syncStateMu.Lock()
	defer syncStateMu.Unlock()
	return syncRunning, lastSync, lastSyncAt
}

// Sync rebuilds the catalog: as93 (public/external, bounty-only, no domains) plus
// every authenticated platform account (programs + host-level in/out-of-scope
// entries). It loads bbscope — call it only from the `catalog-sync` child
// (RunSyncChild), never from the API process.
//
// Safety rails: one sync at a time across processes (DB lock); each source is
// replaced in a single transaction; a source is never replaced by an empty
// result or by one under half its previous size (expired tokens make bbscope
// return nil without an error — that used to wipe e.g. all ~217 YWH programs).
func Sync() (SyncResult, error) {
	syncMu.Lock()
	defer syncMu.Unlock()
	res := SyncResult{Sources: map[string]int{}}

	release, ok, err := db.TryCatalogSyncLock(catalogLockTTL)
	if err != nil {
		return res, fmt.Errorf("catalog sync lock: %w", err)
	}
	if !ok {
		return res, errors.New("another catalog sync is running (lock held)")
	}
	defer release()

	// 1. as93 aggregator — keyword source, real company names, no scope.
	if progs, err := As93Programs(); err != nil {
		res.Errors = append(res.Errors, "as93: "+err.Error())
	} else {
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
		replaceSource("as93", list, &res)
	}

	// 2. bugbounty.sa — the operator's Notion program database. No API exists
	// to sync from, so the database IS the source; a no-op until the Notion
	// token and database id are set in Settings.
	if bbsa.Configured() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		progs, skipped, err := bbsa.FetchPrograms(ctx)
		cancel()
		switch {
		case err != nil:
			res.Errors = append(res.Errors, bbsa.CatalogSource+": "+err.Error())
		case len(progs) == 0:
			res.Errors = append(res.Errors, bbsa.CatalogSource+fmt.Sprintf(": the Notion database returned 0 %s programs (%d row(s) are on another platform or unnamed)", bbsa.PlatformName, skipped))
		default:
			replaceSource(bbsa.CatalogSource, bbsa.CatalogPrograms(progs), &res)
		}
	}

	// 3. authenticated platforms — programs + in/out entries from every account.
	plats := []struct {
		code string
		plat scopemod.Platform
	}{
		{"h1", scopemod.PlatformHackerOne},
		{"bc", scopemod.PlatformBugcrowd},
		{"it", scopemod.PlatformIntigriti},
		{"ywh", scopemod.PlatformYesWeHack},
	}
	for _, pl := range plats {
		accts := accounts.For(pl.code)
		if len(accts) == 0 {
			continue
		}
		// Buffer every account's fetch; only a source with real data is
		// replaced, so a fully-expired platform keeps its last-known-good rows.
		var buffered []bbscope.ProgramData
		statusByHandle := map[string]string{} // handle → platform status
		vis := map[string]map[string]bool{}   // handle -> set of labels
		complete := true                      // no enabled account failed or returned empty
		for _, a := range accts {
			if pl.code == "bc" {
				// The account's Hacker API token (scope then comes from the
				// API), or a session AutoAR keeps alive (bbscope's own
				// Bugcrowd sign-in is outdated).
				token, _, detail := accounts.BugcrowdSession(a, false)
				if token == "" {
					complete = false
					res.Errors = append(res.Errors, "bc/"+a.Label+": "+detail)
					continue
				}
				a.Token, a.Email, a.Password = token, "", ""
			}
			// bbscope (used for h1/ywh) log.Fatal()s on an auth error, which
			// os.Exits the whole sync child. A cheap preflight lets a single
			// expired token be skipped instead of killing every other account
			// and the visibility write.
			if ok, detail := preflightAuth(pl.code, a.Username, a.Token); !ok {
				complete = false
				res.Errors = append(res.Errors, pl.code+"/"+a.Label+": skipped — "+detail+" (refresh this account to include its programs)")
				continue
			}

			var progs []bbscope.ProgramData
			var err error

			if pl.code == "it" {
				// Intigriti: use our own client to get status info.
				pws, itErr := intigriti.ProgramsWithStatus(a.Token)
				if itErr != nil {
					err = itErr
				} else {
					for _, pw := range pws {
						progs = append(progs, pw.ProgramData)
						if h := handleFromURL(pw.Url); h != "" {
							statusByHandle[h] = pw.Status
						}
					}
				}
			} else {
				// BBPOnly:false includes vulnerability-disclosure (non-paying)
				// programs in the catalog, not just paid bounties.
				progs, err = scopemod.FetchScope(scopemod.Options{
					Platform: pl.plat, Username: a.Username, Token: a.Token, Email: a.Email, Password: a.Password,
					Categories: "all", Concurrency: 5, BBPOnly: false, IncludeOOS: true,
				})
			}

			if err != nil {
				complete = false
				res.Errors = append(res.Errors, pl.code+"/"+a.Label+": "+err.Error())
				continue
			}
			if len(progs) == 0 {
				// bbscope's YWH/IT clients return nil,nil on a 401.
				complete = false
				res.Errors = append(res.Errors, pl.code+"/"+a.Label+": 0 programs returned (expired token?)")
				continue
			}
			buffered = append(buffered, progs...)
			// Each account's fetch uses its own creds, so the programs it got
			// back are exactly the ones that account can see (private included).
			// Record it under its label, falling back to username then email so an
			// account added without a label still populates the accounts line.
			who := visibilityName(a)
			for _, pd := range progs {
				if h := handleFromURL(pd.Url); h != "" && who != "" {
					if vis[h] == nil {
						vis[h] = map[string]bool{}
					}
					vis[h][who] = true
				}
			}
			// Save visibility after each account. bbscope log.Fatal()s (os.Exit)
			// on an expired token, killing this sync child; with the persist
			// deferred to the end of the loop a single bad account meant the
			// blob was NEVER written. Writing per account keeps every account
			// that fetched before a later fatal.
			if len(vis) > 0 {
				persistProgramAccounts(map[string]map[string][]string{pl.code: sortedVisibility(vis)}, &res)
			}
		}
		if len(buffered) == 0 {
			continue
		}
		catalogList := platformCatalogProgramsWithStatus(buffered, statusByHandle)
		if replaceSourceWithNotify(pl.code, catalogList, &res) && complete {
			// The raw inventory is replaced only when the exact same platform
			// result passed the catalog shrink guard AND every enabled account
			// succeeded. A partial multi-account fetch may still refresh the web
			// catalog, but it must never mark unseen inventory assets removed.
			assets := platformProgramScopeAssets(pl.code, buffered, vis)
			replaceProgramScopeSource(pl.code, assets, &res)
		}
	}
	return res, nil
}

// platformCatalogPrograms turns bbscope programs into catalog rows, merging
// duplicates (the same program seen by several accounts) by handle.
func platformCatalogPrograms(buffered []bbscope.ProgramData) []db.CatalogSourceProgram {
	return platformCatalogProgramsWithStatus(buffered, nil)
}

// platformCatalogProgramsWithStatus is like platformCatalogPrograms but applies
// per-handle status from statusByHandle (Intigriti provides real status;
// bbscope platforms default to "active").
func platformCatalogProgramsWithStatus(buffered []bbscope.ProgramData, statusByHandle map[string]string) []db.CatalogSourceProgram {
	idx := map[string]int{}
	var list []db.CatalogSourceProgram
	for _, pd := range buffered {
		handle := handleFromURL(pd.Url)
		if handle == "" {
			continue
		}
		var doms []db.CatalogDomain
		for _, e := range scopemod.CatalogEntries(pd) {
			doms = append(doms, db.CatalogDomain{Domain: e.Domain, InScope: e.InScope})
		}
		if i, ok := idx[handle]; ok {
			list[i].Domains = mergeCatalogDomains(list[i].Domains, doms)
			continue
		}
		status := "active"
		if statusByHandle != nil {
			if s, ok := statusByHandle[handle]; ok && s != "" {
				status = s
			}
		}
		idx[handle] = len(list)
		list = append(list, db.CatalogSourceProgram{
			Program: db.CatalogProgram{Company: titleize(handle), Handle: handle, URL: scopemod.PublicProgramURL(pd.Url), OffersBounty: true, Status: status},
			Domains: doms,
		})
	}
	return list
}

// replaceSourceWithNotify wraps replaceSource with change detection: it
// snapshots old programs, runs the replace, then sends Discord notifications
// for any status changes (paused/unpaused), new programs, or removed programs.
func replaceSourceWithNotify(code string, list []db.CatalogSourceProgram, res *SyncResult) bool {
	old, err := db.CatalogProgramsBySource(code)
	if err != nil {
		logger.GetLogger().Warnf("[CATALOG-SYNC] could not snapshot %s for change detection: %v", code, err)
		old = nil
	}

	ok := replaceSource(code, list, res)
	if !ok || old == nil {
		return ok
	}

	newByHandle := map[string]db.CatalogSourceProgram{}
	for _, p := range list {
		newByHandle[p.Program.Handle] = p
	}

	var msgs []string
	platformName := platformDisplayName(code)

	// Detect status changes and new programs.
	for handle, sp := range newByHandle {
		newStatus := sp.Program.Status
		if newStatus == "" {
			newStatus = "active"
		}
		if oldProg, existed := old[handle]; existed {
			oldStatus := oldProg.Status
			if oldStatus == "" {
				oldStatus = "active"
			}
			if oldStatus != newStatus {
				msgs = append(msgs, formatStatusChange(platformName, sp.Program, oldStatus, newStatus))
			}
		} else {
			msgs = append(msgs, fmt.Sprintf("**[%s] New program:** %s — %s", platformName, sp.Program.Company, sp.Program.URL))
		}
	}

	// Detect removed programs.
	for handle, oldProg := range old {
		if _, stillExists := newByHandle[handle]; !stillExists {
			msgs = append(msgs, fmt.Sprintf("**[%s] Program removed:** %s — %s", platformName, oldProg.Company, oldProg.URL))
		}
	}

	for _, msg := range msgs {
		logger.GetLogger().Infof("[CATALOG-SYNC] %s", msg)
		utils.SendMonitorWebhook(msg)
	}

	return ok
}

func formatStatusChange(platform string, prog db.CatalogProgram, oldStatus, newStatus string) string {
	var emoji string
	switch newStatus {
	case "paused":
		emoji = "\u23F8\uFE0F"
	case "active":
		emoji = "\u25B6\uFE0F"
	case "closed":
		emoji = "\U0001F512"
	default:
		emoji = "\U0001F504"
	}
	return fmt.Sprintf("%s **[%s] Program %s → %s:** %s — %s", emoji, platform, oldStatus, newStatus, prog.Company, prog.URL)
}

func platformDisplayName(code string) string {
	switch code {
	case "h1":
		return "HackerOne"
	case "bc":
		return "Bugcrowd"
	case "it":
		return "Intigriti"
	case "ywh":
		return "YesWeHack"
	case "as93":
		return "AS93"
	case "bbsa":
		return "BugBountySA"
	default:
		return strings.ToUpper(code)
	}
}

// platformProgramScopeAssets consumes the raw bbscope scope elements BEFORE
// CatalogEntries discards non-web assets. Programs/assets seen through several
// accounts collapse to one logical row, account labels are unioned, and an
// explicit out-of-scope entry wins over an in-scope duplicate.
func platformProgramScopeAssets(platform string, buffered []bbscope.ProgramData, vis map[string]map[string]bool) []db.ProgramScopeAsset {
	labelsByHandle := sortedVisibility(vis)
	byKey := map[string]db.ProgramScopeAsset{}
	for _, pd := range buffered {
		handle := handleFromURL(pd.Url)
		if handle == "" {
			continue
		}
		program := db.ProgramScopeAsset{
			Platform: platform, Handle: handle, ProgramName: titleize(handle),
			ProgramURL: scopemod.PublicProgramURL(pd.Url), Accounts: labelsByHandle[handle], Present: true,
		}
		add := func(elements []bbscope.ScopeElement, inScope bool) {
			for _, element := range elements {
				asset := strings.TrimSpace(element.Target)
				if asset == "" {
					continue
				}
				observed := program
				observed.Asset, observed.AssetType = asset, strings.TrimSpace(element.Category)
				observed.TypeClass = db.NormalizeProgramAssetType(observed.AssetType)
				key := strings.ToLower(handle) + "\x00" + db.ProgramScopeAssetKey(observed)
				cur, ok := byKey[key]
				if !ok {
					cur = observed
					cur.InScope = inScope
					byKey[key] = cur
					continue
				}
				cur.InScope = cur.InScope && inScope
				cur.Accounts = mergeScopeAssetAccounts(cur.Accounts, program.Accounts)
				if cur.ProgramURL == "" {
					cur.ProgramURL = program.ProgramURL
				}
				if cur.AssetType == "" || (!inScope && element.Category != "") {
					cur.AssetType = strings.TrimSpace(element.Category)
					cur.TypeClass = db.NormalizeProgramAssetType(cur.AssetType)
				}
				byKey[key] = cur
			}
		}
		add(pd.InScope, true)
		add(pd.OutOfScope, false)
	}
	keys := make([]string, 0, len(byKey))
	for key := range byKey {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	out := make([]db.ProgramScopeAsset, 0, len(keys))
	for _, key := range keys {
		asset := byKey[key]
		asset.Accounts = mergeScopeAssetAccounts(asset.Accounts)
		out = append(out, asset)
	}
	return out
}

func mergeScopeAssetAccounts(groups ...[]string) []string {
	byKey := map[string]string{}
	for _, group := range groups {
		for _, label := range group {
			label = strings.TrimSpace(label)
			if label == "" {
				continue
			}
			key := strings.ToLower(label)
			if _, ok := byKey[key]; !ok {
				byKey[key] = label
			}
		}
	}
	out := make([]string, 0, len(byKey))
	for _, label := range byKey {
		out = append(out, label)
	}
	sort.Slice(out, func(i, j int) bool { return strings.ToLower(out[i]) < strings.ToLower(out[j]) })
	return out
}

// mergeCatalogDomains unions two entry lists; out-of-scope wins on conflict.
func mergeCatalogDomains(a, b []db.CatalogDomain) []db.CatalogDomain {
	pos := map[string]int{}
	for i, d := range a {
		pos[d.Domain] = i
	}
	for _, d := range b {
		if i, ok := pos[d.Domain]; ok {
			a[i].InScope = a[i].InScope && d.InScope
			continue
		}
		pos[d.Domain] = len(a)
		a = append(a, d)
	}
	return a
}

// replaceAllowed is the shrink guard: never replace a source with nothing,
// and never with fewer than half its current programs (partial fetch,
// expired account) unless CATALOG_SYNC_FORCE=true.
func replaceAllowed(prev, next int) bool {
	if next == 0 {
		return false
	}
	if strings.EqualFold(strings.TrimSpace(os.Getenv("CATALOG_SYNC_FORCE")), "true") {
		return true
	}
	return prev == 0 || next*2 >= prev
}

func replaceSource(code string, list []db.CatalogSourceProgram, res *SyncResult) bool {
	prev, err := db.CatalogSourceCount(code)
	if err != nil {
		res.Errors = append(res.Errors, code+": count: "+err.Error())
		return false
	}
	if !replaceAllowed(prev, len(list)) {
		msg := fmt.Sprintf("%s: kept %d existing program(s) — new fetch had %d (empty or <50%% of previous; CATALOG_SYNC_FORCE=true overrides)", code, prev, len(list))
		res.Errors = append(res.Errors, msg)
		logger.GetLogger().Infof("[CATALOG-SYNC] %s", msg)
		return false
	}
	if err := db.ReplaceCatalogSource(code, list); err != nil {
		res.Errors = append(res.Errors, code+": replace: "+err.Error())
		return false
	}
	res.Sources[code] = len(list)
	res.Programs += len(list)
	for _, p := range list {
		res.Domains += len(p.Domains)
	}
	return true
}

// replaceProgramScopeSource applies the same fail-closed shrink guard to raw
// assets as to programs. A provider can return programs while scope pagination
// failed or was rate-limited; that partial success must not mark most assets
// removed. CATALOG_SYNC_FORCE=true overrides the ratio, never an empty result.
func replaceProgramScopeSource(code string, assets []db.ProgramScopeAsset, res *SyncResult) {
	prev, err := db.CountProgramScopeInventory(code)
	if err != nil {
		res.Errors = append(res.Errors, code+": asset inventory count: "+err.Error())
		return
	}
	if !replaceAllowed(prev, len(assets)) {
		msg := fmt.Sprintf("%s: kept %d existing asset(s) — new fetch had %d (empty or <50%% of previous; CATALOG_SYNC_FORCE=true overrides)", code, prev, len(assets))
		res.Errors = append(res.Errors, msg)
		logger.GetLogger().Infof("[CATALOG-SYNC] %s", msg)
		return
	}
	if err := db.ReplaceProgramScopeInventory(code, assets); err != nil {
		res.Errors = append(res.Errors, code+": asset inventory: "+err.Error())
	}
}

// handleFromURL derives a program handle from its platform URL: the last
// path segment, ignoring a trailing "detail" segment — Intigriti program URLs
// end in /programs/<company>/<handle>/detail, and taking "detail" collapsed
// every IT program into one catalog row.
func handleFromURL(u string) string {
	parsed, err := url.Parse(u)
	if err != nil {
		return ""
	}
	parts := strings.FieldsFunc(parsed.Path, func(r rune) bool { return r == '/' })
	if len(parts) > 1 && strings.EqualFold(parts[len(parts)-1], "detail") {
		parts = parts[:len(parts)-1]
	}
	if len(parts) == 0 {
		return strings.TrimPrefix(parsed.Host, "www.")
	}
	return parts[len(parts)-1]
}

func slugify(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	var b strings.Builder
	for _, r := range s {
		switch {
		case (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9'):
			b.WriteRune(r)
		case r == ' ' || r == '-' || r == '_':
			b.WriteByte('-')
		}
	}
	return strings.Trim(b.String(), "-")
}

func titleize(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

// ProgramAccountsKey is the settings key holding, as JSON, which account labels
// can see each program: "<source>|<handle>" -> ["label", ...]. Built at sync
// time (each account's fetch returns only what it can see), read by the API to
// show, on a finding, which account to submit from.
const ProgramAccountsKey = "bbp_program_accounts"

// visibilityName is how an account appears in a program's "accounts that can
// see this" line: its label, else its username, else its email. The fallbacks
// mean an account added without a label still records visibility (an empty label
// used to drop it silently).
func visibilityName(a accounts.Account) string {
	if s := strings.TrimSpace(a.Label); s != "" {
		return s
	}
	if s := strings.TrimSpace(a.Username); s != "" {
		return s
	}
	return strings.TrimSpace(a.Email)
}

// sortedVisibility flattens handle -> label-set into handle -> sorted labels.
func sortedVisibility(vis map[string]map[string]bool) map[string][]string {
	out := make(map[string][]string, len(vis))
	for h, set := range vis {
		labels := make([]string, 0, len(set))
		for l := range set {
			labels = append(labels, l)
		}
		sort.Strings(labels)
		out[h] = labels
	}
	return out
}

// preflightAuth cheaply verifies a platform token before it reaches bbscope,
// which os.Exits on an auth error. Only h1/ywh go through bbscope (bc uses a
// renewed session, it is native), so everything else is allowed through. A
// transient preflight failure is NOT treated as a bad token — only an explicit
// 401/403 (or a missing token) skips the account.
func preflightAuth(platform, username, token string) (bool, string) {
	var req *http.Request
	switch platform {
	case "h1":
		if token == "" {
			return false, "no token"
		}
		req, _ = http.NewRequest("GET", "https://api.hackerone.com/v1/hackers/programs?page%5Bsize%5D=1", nil)
		req.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(username+":"+token)))
	case "ywh":
		if token == "" {
			return false, "no token"
		}
		req, _ = http.NewRequest("GET", "https://api.yeswehack.com/user", nil)
		req.Header.Set("Authorization", "Bearer "+token)
	default:
		return true, "" // no bbscope on this platform
	}
	req.Header.Set("Accept", "application/json")
	resp, err := (&http.Client{Timeout: 15 * time.Second}).Do(req)
	if err != nil {
		return true, "" // preflight couldn't run — let the fetch try, don't over-skip
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return false, fmt.Sprintf("token rejected (%d)", resp.StatusCode)
	}
	return true, ""
}

// persistProgramAccounts merges this sync's per-source visibility into the
// stored blob, replacing only the sources that actually returned data (a
// platform whose accounts all failed keeps its last-known-good labels).
func persistProgramAccounts(byPlatform map[string]map[string][]string, res *SyncResult) {
	if len(byPlatform) == 0 {
		return
	}
	existing := map[string][]string{}
	if raw, _ := db.GetSetting(ProgramAccountsKey); raw != "" {
		_ = json.Unmarshal([]byte(raw), &existing)
	}
	for src := range byPlatform {
		for k := range existing {
			if strings.HasPrefix(k, src+"|") {
				delete(existing, k)
			}
		}
	}
	for src, m := range byPlatform {
		for h, labels := range m {
			if len(labels) > 0 {
				existing[src+"|"+h] = labels
			}
		}
	}
	b, err := json.Marshal(existing)
	if err != nil {
		res.Errors = append(res.Errors, "program-accounts: "+err.Error())
		return
	}
	if err := db.SetSetting(ProgramAccountsKey, string(b)); err != nil {
		res.Errors = append(res.Errors, "program-accounts save: "+err.Error())
	}
}
