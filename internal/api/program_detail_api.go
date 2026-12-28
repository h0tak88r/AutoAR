package api

import (
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/utils"
)

type programRootCount struct {
	Domain string `json:"domain"`
	Count  int    `json:"count"`
}

type programDiscovered struct {
	Total  int                `json:"total"`
	Roots  []programRootCount `json:"roots"`
	Sample []string           `json:"sample"`
}

// programScopeRoots derives the corpus domain keys to probe from a program's
// in-scope assets: each asset's host (wildcard/scheme/path stripped) and its
// eTLD+1 root. Deduped; an asset that was never scanned simply yields 0 subs.
// programScopeAssets lists a program's in-scope entries.
//
// The program_assets table is the first source, but it is only ever written by
// the scope-change watch, so a program it has not seen yet reads back empty.
// The catalog is the second: it holds the in-scope entries of every synced
// source, so a program that is in the catalog always has its scope here. That
// matters most for a platform whose programs come from a one-shot import
// (bugbounty.sa) — without the fallback, program_info reported no scope at all
// for a program the catalog had just learned 34 hosts for.
//
// Out-of-scope catalog entries are left out: these are the assets to hunt.
// programScopeAssets returns a program's in-scope assets (every type) and the
// web ones among them. The synced scope inventory is the source of truth; the
// legacy program_assets table and the public bounty-targets catalog (which
// lists only part of a private program's scope) are fallbacks for programs
// the inventory has never seen.
func programScopeAssets(platform, handle string) (all, web []string) {
	if inv, err := db.ListProgramInScopeAssets(platform, handle); err == nil && len(inv) > 0 {
		seen := map[string]bool{}
		for _, a := range inv {
			if a.Asset == "" || seen[a.Asset] {
				continue
			}
			seen[a.Asset] = true
			all = append(all, a.Asset)
			if a.TypeClass == "web" || a.TypeClass == "" {
				web = append(web, a.Asset)
			}
		}
		return all, web
	}
	if assets, _ := db.ListProgramScopeAssets(platform + ":" + handle); len(assets) > 0 {
		return assets, assets
	}
	out := programCatalogAssets(platform, handle)
	return out, out
}

func programCatalogAssets(platform, handle string) []string {
	rows, err := db.CatalogProgramsNamed(handle)
	if err != nil {
		return []string{}
	}
	seen := map[string]bool{}
	out := []string{}
	for _, r := range rows {
		// Only the row that belongs to this platform: the same handle can
		// exist under several sources, and another platform's scope is not
		// this program's.
		if p, _ := catalogPlatform(r.Source, r.Handle, r.URL); !strings.EqualFold(p, platform) {
			continue
		}
		doms, err := db.CatalogDomainsOf(r.ID)
		if err != nil {
			continue
		}
		for _, d := range doms {
			if !d.InScope || d.Domain == "" || seen[d.Domain] {
				continue
			}
			seen[d.Domain] = true
			out = append(out, d.Domain)
		}
	}
	return out
}

func programScopeRoots(assets []string) []string {
	seen := map[string]bool{}
	var roots []string
	for _, a := range assets {
		a = strings.ToLower(strings.TrimSpace(a))
		a = strings.TrimPrefix(a, "*.")
		a = strings.TrimPrefix(strings.TrimPrefix(a, "https://"), "http://")
		if i := strings.IndexAny(a, "/?#@:"); i >= 0 {
			a = a[:i]
		}
		a = strings.TrimSuffix(a, ".")
		if a == "" || strings.ContainsAny(a, "* ") || !strings.Contains(a, ".") {
			continue
		}
		cands := []string{a}
		if root, _, ok := utils.ParseSubdomainAndRoot(a); ok && root != a {
			cands = append(cands, root)
		}
		for _, cand := range cands {
			if cand != "" && !seen[cand] {
				seen[cand] = true
				roots = append(roots, cand)
			}
		}
		if len(roots) >= 60 {
			break
		}
	}
	return roots
}

// Program detail for the Programs-tab drawer. Member-safe: the program's stored
// in-scope assets, a count + sample of its findings (members: no private
// scans'), and (admins only: stored secrets) its test-credential STATUS — never a credential login/secret/raw payload.

type programDetailCreds struct {
	Watched   bool   `json:"watched"`
	AutoClaim bool   `json:"auto_claim"`
	Status    string `json:"status,omitempty"`
	ClaimedAt int64  `json:"claimed_at,omitempty"`
}

// h1MetricsWait is how long the panel waits for HackerOne's numbers of a program that
// has none stored: the answer can take 45 s, and the collector holds the same lock.
var h1MetricsWait = 3 * time.Second

func h1MetricsWithin(handle string, wait time.Duration) *db.ProgramMetrics {
	got := make(chan *db.ProgramMetrics, 1)
	utils.SafeGo("h1-metrics:"+handle, func() {
		if m, ok := fetchH1ProgramMetrics(handle); ok {
			got <- &m
			return
		}
		got <- nil
	})
	select {
	case m := <-got:
		return m
	case <-time.After(wait): // it is stored when it comes, for the next opening
		return nil
	}
}

// GET /api/scope/program-detail?platform=&handle=&name=
func apiProgramDetail(c *gin.Context) {
	platform := strings.ToLower(strings.TrimSpace(c.Query("platform")))
	handle := strings.TrimSpace(c.Query("handle"))
	name := strings.TrimSpace(c.Query("name"))
	if !validProgramRef(platform, handle) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "platform and a valid handle are required"})
		return
	}

	// In-scope assets (domains/wildcards) for this program.
	assets, webAssets, excluded := programScopeShown(platform, handle)
	if assets == nil {
		assets = []string{}
	}

	// Findings for this program. f.program may hold the catalog name or the
	// handle depending on how it was resolved, so try the name then the handle
	// and report whichever matches (the drawer jumps to Findings with that value).
	// Members get it too (Findings is shared), without private scans' findings.
	isAdmin := requestIsAdmin(c)
	recent := []db.FindingRef{}
	findingsCount := 0
	matchedProg := name
	tryVals := []string{}
	if name != "" {
		tryVals = append(tryVals, name)
	}
	if handle != "" && !strings.EqualFold(handle, name) {
		tryVals = append(tryVals, handle)
	}
	for _, pv := range tryVals {
		list, total, err := db.ListFindings(db.FindingFilter{Program: pv, Limit: 8, ExcludePrivate: !isAdmin})
		if err != nil || total == 0 {
			continue
		}
		findingsCount = total
		matchedProg = pv
		// Status and severity as the Findings page shows them.
		ids := make([]int64, len(list))
		for i, f := range list {
			ids[i] = f.ID
		}
		refs, _ := db.FindingRefs(ids)
		for _, id := range ids {
			if ref, ok := refs[id]; ok {
				recent = append(recent, ref)
			}
		}
		break
	}
	if matchedProg == "" {
		matchedProg = handle
	}

	// Discovered subdomains: corpus subdomains under this program's scope roots.
	// CountSubdomains/ListSubdomains are per-root indexed lookups, so this is a
	// handful of cheap queries, not a scan of the whole corpus.
	disc := programDiscovered{Roots: []programRootCount{}, Sample: []string{}}
	seenSub := map[string]bool{}
	for _, root := range programScopeRoots(webAssets) {
		n, err := db.CountSubdomains(root)
		if err != nil || n == 0 {
			continue
		}
		disc.Total += n
		disc.Roots = append(disc.Roots, programRootCount{Domain: root, Count: n})
		// Inline sample only from modestly-sized roots (avoid loading a 100k-sub
		// root just to show a few); counts above still reflect everything.
		if len(disc.Sample) < 24 && n <= 5000 {
			if subs, err := db.ListSubdomains(root); err == nil {
				for _, s := range subs {
					if len(disc.Sample) >= 24 {
						break
					}
					if s != "" && !seenSub[s] {
						seenSub[s] = true
						disc.Sample = append(disc.Sample, s)
					}
				}
			}
		}
	}

	// Payout / speed / rules published by the platform. A HackerOne program
	// without a row is asked for here, for a moment; one older than a day is shown as it is
	// and refreshed behind the page, so that opening it does not wait for
	// HackerOne (or for the collector, which holds the same lock).
	var metrics *db.ProgramMetrics
	if m, ok, err := db.GetProgramMetrics(platform, handle); err == nil && ok {
		metrics = &m
	}
	if platform == externalPlatform {
		metrics = externalMetrics(handle)
	} else if platform == "h1" && metrics == nil {
		metrics = h1MetricsWithin(handle, h1MetricsWait)
	} else if platform == "h1" && time.Since(time.Unix(metrics.FetchedAt, 0)) > programMetricsMaxAge {
		utils.SafeGo("h1-metrics:"+handle, func() { fetchH1ProgramMetrics(handle) })
	}

	// The drawer and its Copy all get every entry, where the list above stops at 2,000, and what
	// the program excludes: a scope without it would be tested too widely.
	if whole, err := db.AllProgramInScopeAssets(platform, handle); err == nil && len(whole) > len(assets) {
		assets = huntAssetNames(whole)
		slices.Sort(assets)
		assets = slices.Compact(assets)
	}

	out := gin.H{
		"metrics":       metrics,
		"platform":      platform,
		"handle":        handle,
		"name":          name,
		"assets":        assets,
		"scope_targets": len(assets),
		"out_of_scope":  append([]string{}, excluded...),
		"discovered":    disc,
	}
	out["findings"] = gin.H{
		"count":         findingsCount,
		"recent":        recent,
		"program_value": matchedProg,
	}

	// Hall-of-Fame intelligence (labels + notes + evidence). Not a secret, but
	// the whole Programs surface is operator-only, so it rides along here; nil
	// marshals to null when the program has no row yet.
	intel, _ := db.GetProgramIntel(platform, handle)
	out["intel"] = intel

	// Credential STATUS only, admins only — members don't get the credentials
	// surface, and no secret ever leaves this endpoint.
	if c.GetString("auth_role") == roleAdmin {
		var cd *programDetailCreds
		if watches, err := db.ListCredentialWatches(); err == nil {
			for _, w := range watches {
				if strings.EqualFold(w.Platform, platform) && strings.EqualFold(w.ProgramSlug, handle) {
					cd = &programDetailCreds{Watched: true, AutoClaim: w.AutoClaim}
					break
				}
			}
		}
		if creds, err := db.ListProgramCredentials(platform); err == nil {
			for _, pc := range creds {
				if !strings.EqualFold(pc.ProgramSlug, handle) {
					continue
				}
				if cd == nil {
					cd = &programDetailCreds{}
				}
				cd.Status = pc.Status
				if pc.ClaimedAt > cd.ClaimedAt {
					cd.ClaimedAt = pc.ClaimedAt
				}
			}
		}
		out["credentials"] = cd // nil marshals to null
	}

	c.JSON(http.StatusOK, out)
}
