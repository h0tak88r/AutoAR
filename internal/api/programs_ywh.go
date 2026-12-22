package api

import (
	"log"
	"slices"
	"strings"
	"sync"

	"github.com/h0tak88r/AutoAR/internal/accounts"
	"github.com/h0tak88r/AutoAR/internal/bbcatalog"
	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/utils"
	"github.com/h0tak88r/AutoAR/internal/yeswehack"
	"github.com/tidwall/gjson"
)

// fetchYWHPrograms fetches YesWeHack programs (with in-scope assets) across every
// configured YWH account and merges them, so YesWeHack shows up on the Programs
// page and feeds the root pipeline.
//
// This is a NATIVE HTTP client rather than bbscope's YesWeHack client on purpose:
// bbscope calls log.Fatal on any HTTP error, which os.Exit(1)s the whole API
// server — unacceptable for a background warmer that runs every few minutes.
func fetchYWHPrograms(bbpOnly, includeScope bool) ([]ProgramSummary, error) {
	accts := accounts.For("ywh")
	if len(accts) == 0 {
		return nil, nil
	}
	var merged []ProgramSummary
	idx := map[string]int{}
	var firstErr error
	for _, a := range accts {
		token := a.Token
		hasCreds := a.Email != "" && a.Password != ""

		// No stored token but we have login creds → mint a fresh JWT now.
		if token == "" && hasCreds {
			if jwt, err := ywhReauth(a.Email, a.Password, a.TOTPSecret); err == nil {
				token = jwt
				ywhPersistToken(a, jwt)
			} else if firstErr == nil {
				firstErr = err
			}
		}
		if token == "" {
			continue
		}

		progs, err := fetchYWHProgramsWithToken(token, bbpOnly, includeScope)
		// Stored JWT expired (401) → re-authenticate with the stored creds and retry
		// once, persisting the fresh token so the next run reuses it.
		if err != nil && isYWHUnauthorized(err) && hasCreds {
			if jwt, rerr := ywhReauth(a.Email, a.Password, a.TOTPSecret); rerr == nil {
				token = jwt
				ywhPersistToken(a, jwt)
				progs, err = fetchYWHProgramsWithToken(token, bbpOnly, includeScope)
			}
		}
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		merged = mergeProgramsByHandle(merged, idx, progs, a.Label)
	}
	if len(merged) == 0 && firstErr != nil {
		return nil, firstErr
	}
	return merged, nil
}

func isYWHUnauthorized(err error) bool {
	return err != nil && strings.Contains(err.Error(), "(401)")
}

// The catalog sync and a hunt's scope check sign in the same way.
func init() {
	bbcatalog.YWHLogin = func(a accounts.Account) (string, error) {
		jwt, err := ywhReauth(a.Email, a.Password, a.TOTPSecret)
		if err == nil {
			ywhPersistToken(a, jwt)
		}
		return jwt, err
	}
}

// ywhPersistToken saves a freshly-minted JWT back to a DB account so subsequent
// fetches reuse it instead of logging in again.
func ywhPersistToken(a accounts.Account, jwt string) {
	if a.ID > 0 && jwt != "" {
		if err := db.UpdateBBPAccountToken(a.ID, jwt); err != nil {
			log.Printf("[ERROR] failed to cache YWH token for account %d (will re-auth next cycle): %v", a.ID, err)
		}
	}
}

func fetchYWHProgramsWithToken(token string, bbpOnly, includeScope bool) ([]ProgramSummary, error) {
	if token == "" {
		return nil, nil
	}
	// 1. Collect every matching program from the paginated list.
	items, err := yeswehack.Programs(token)
	if err != nil {
		return nil, err
	}
	if bbpOnly {
		items = slices.DeleteFunc(items, func(p yeswehack.Program) bool { return !p.Bounty })
	}

	// 2. Build summaries, fetching per-program scope concurrently (bounded) so the
	//    warmer isn't held up by hundreds of sequential scope requests.
	out := make([]ProgramSummary, len(items))
	var wg sync.WaitGroup
	sem := make(chan struct{}, 8)
	for i, it := range items {
		name := it.Title
		if name == "" {
			name = it.Slug
		}
		out[i] = ProgramSummary{
			Platform:              "ywh",
			Handle:                it.Slug,
			Name:                  name,
			URL:                   "https://yeswehack.com/programs/" + it.Slug,
			State:                 it.Status,
			SubmissionState:       ternaryYWHOpen(it.Status),
			OffersBounties:        it.Bounty,
			ScopeTargets:          it.ScopesCount,
			LatestTargetUpdatedAt: it.LastUpdate,
		}
		if !includeScope {
			continue
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(i int, slug string) {
			defer utils.RecoverPanic("programs:ywh-scope")
			defer wg.Done()
			defer func() { <-sem }()
			if assets, types := fetchYWHProgramScope(token, slug); len(assets) > 0 {
				out[i].Assets = assets
				out[i].AssetTypes = types
				// Keep the list's scopes_count when present so both watch loops
				// (fast: list only; warmer: list + scope) report the same count —
				// the program-watch fingerprint compares it across loops.
				if out[i].ScopeTargets == 0 {
					out[i].ScopeTargets = len(assets)
				}
				out[i].LatestTarget = assets[0]
			}
		}(i, it.Slug)
	}
	wg.Wait()
	return out, nil
}

// fetchYWHProgramScope returns the raw in-scope targets for one program plus
// each one's scope_type. Downstream root extraction (ScopeElementRoots) drops
// mobile/app/source targets by that type, so we pass everything through here.
// Errors are swallowed — a program with no fetched scope simply keeps its
// list-level scopes_count.
func fetchYWHProgramScope(token, slug string) ([]string, []string) {
	if !validProgramHandle(slug) {
		return nil, nil
	}
	scopes, _, body, _ := yeswehack.Scopes(token, slug)
	if body == nil {
		return nil, nil
	}
	metrics, grids, bounty := parseYWHProgramMetrics(slug, body)
	if err := db.SaveProgramMetrics(metrics); err != nil {
		utils.GetLogger().Infof("[WARN] storing YesWeHack metrics for %s: %v", slug, err)
	}
	// The rules are in the same answer: a hunt reads them, as it does HackerOne's.
	if rules := firstNonEmptyStr(gjson.GetBytes(body, "rules").Str, gjson.GetBytes(body, "rules_html").Str); strings.TrimSpace(rules) != "" {
		if _, err := db.SaveProgramPolicies([]db.ProgramPolicy{{Platform: "ywh", Handle: slug, Policy: rules}}); err != nil {
			utils.GetLogger().Infof("[WARN] storing the YesWeHack rules of %s: %v", slug, err)
		}
	}
	var assets, types []string
	var terms []db.ProgramAssetTerm
	for _, sc := range scopes {
		if t := strings.TrimSpace(sc.Scope); t != "" {
			assets = append(assets, t)
			types = append(types, sc.ScopeType)
			term := db.ProgramAssetTerm{Asset: t, AssetType: sc.ScopeType, Eligible: -1}
			if !bounty {
				term.Eligible = 0
			} else if g, ok := grids[strings.ToLower(strings.TrimSpace(sc.AssetValue))]; ok {
				// YWH pays by the asset's value tier: its grid's critical
				// column is the most this asset can pay.
				term.MaxBounty = g.Critical
				if g.Critical > 0 {
					term.Eligible = 1
				}
			}
			terms = append(terms, term)
		}
	}
	saveProgramAssetTerms("ywh", slug, terms)
	return assets, types
}

// parseYWHProgramMetrics reads payout, volume and rules from a YWH program
// detail body. grids maps an asset value tier (very_low..critical) to its
// reward grid; bounty is the program's bounty flag.
func parseYWHProgramMetrics(slug string, body []byte) (db.ProgramMetrics, map[string]db.BountyTable, bool) {
	r := gjson.ParseBytes(body)
	m := db.ProgramMetrics{Platform: "ywh", Handle: slug, Source: "ywh-program", Currency: "EUR"}
	m.BountyMin = r.Get("bounty_reward_min").Float()
	m.BountyMax = r.Get("bounty_reward_max").Float()
	grids := map[string]db.BountyTable{}
	for _, tier := range []string{"very_low", "low", "medium", "high", "critical"} {
		g := r.Get("reward_grid_" + tier)
		t := db.BountyTable{Low: g.Get("bounty_low").Float(), Medium: g.Get("bounty_medium").Float(),
			High: g.Get("bounty_high").Float(), Critical: g.Get("bounty_critical").Float()}
		if t != (db.BountyTable{}) {
			grids[tier] = t
		}
	}
	if def := r.Get("reward_grid_default"); def.Exists() {
		t := db.BountyTable{Low: def.Get("bounty_low").Float(), Medium: def.Get("bounty_medium").Float(),
			High: def.Get("bounty_high").Float(), Critical: def.Get("bounty_critical").Float()}
		if t != (db.BountyTable{}) {
			grids["default"] = t
		}
	}
	// The program's headline table is its best tier.
	for _, tier := range []string{"critical", "high", "default", "medium", "low", "very_low"} {
		if t, ok := grids[tier]; ok {
			tt := t
			m.BountyTable = &tt
			break
		}
	}
	if m.BountyMax == 0 && m.BountyTable != nil {
		m.BountyMax = m.BountyTable.Critical
	}
	intPtr := func(path string) *int {
		if v := r.Get(path); v.Exists() && v.Type == gjson.Number {
			n := int(v.Int())
			return &n
		}
		return nil
	}
	m.TotalReports = intPtr("stats.total_reports")
	m.Reports24h = intPtr("stats.total_reports_last24_hours")
	m.Reports7d = intPtr("stats.total_reports_last7_days")
	m.ReportsMonth = intPtr("stats.total_reports_current_month")
	m.UserAgent = strings.TrimSpace(r.Get("user_agent").Str)
	if v := r.Get("vpn_active"); v.Exists() {
		b := v.Bool()
		m.VPNRequired = &b
	}
	m.AccountAccess = strings.TrimSpace(r.Get("account_access").Str)
	for _, v := range r.Get("qualifying_vulnerability").Array() {
		if s := strings.TrimSpace(v.Str); s != "" {
			m.Qualifying = append(m.Qualifying, s)
		}
	}
	for _, v := range r.Get("non_qualifying_vulnerability").Array() {
		if s := strings.TrimSpace(v.Str); s != "" {
			m.NonQualifying = append(m.NonQualifying, s)
		}
	}
	return m, grids, r.Get("bounty").Bool()
}

// ternaryYWHOpen maps the YWH list-API status code to a SubmissionState:
// "V" (visible/live) is open; anything else is treated as closed so the
// program-watch pause detector can see the transition.
func ternaryYWHOpen(status string) string {
	if strings.TrimSpace(status) == "V" {
		return "open"
	}
	return "closed"
}
