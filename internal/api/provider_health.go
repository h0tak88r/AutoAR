package api

// Provider health for Settings ▸ Subfinder API keys.
//
// The dashboard used to show a key count and nothing else, which made every
// failure mode look identical: a revoked key, a credential written in a shape
// subfinder's parser rejects, and a source subfinder no longer ships all render
// as "1 key". Three such providers were running dead on this deployment and
// were only found by reading upstream source by hand.
//
// This reports three independent facts per provider, because each catches a
// different failure:
//
//  1. does subfinder still have the source  (passive.NameSourceMap — upstream's
//     own registry, so a dropped source shows up on the next dependency bump);
//  2. is a key configured                   (apikeys, DB-first);
//  3. what happened when it last ran        (subfinder's run statistics, which
//     is the only one of the three that can tell a live key from a dead one).
//
// Deliberately no synthetic vendor probe. Fifteen auth schemes would have to be
// written and then kept correct, and this codebase has repeatedly found that a
// bare status code means nothing without a known-bad control — the same 403 has
// meant "key revoked", "plan does not allow it" and "your IP is blocked at the
// CDN" on three different days. What a real scan observed needs no control.

import (
	"net/http"
	"sort"

	"github.com/gin-gonic/gin"
	"github.com/h0tak88r/AutoAR/internal/apikeys"
	"github.com/h0tak88r/AutoAR/internal/scanner/subdomains"
	"github.com/projectdiscovery/subfinder/v2/pkg/passive"
	"github.com/projectdiscovery/subfinder/v2/pkg/subscraping"
)

// providerHealth is one row of the panel.
type providerHealth struct {
	Source string   `json:"source"`
	Envs   []string `json:"envs"`
	Keys   int      `json:"keys"`
	// Exists is false when AutoAR configures a source subfinder does not have,
	// which is a silent no-op on every scan.
	Exists      bool   `json:"exists"`
	KeyRequired bool   `json:"key_required"`
	Health      string `json:"health"`
	Detail      string `json:"detail"`

	Runs         int    `json:"runs,omitempty"`
	ResultsTotal int    `json:"results_total,omitempty"`
	LastResults  int    `json:"last_results,omitempty"`
	LastErrors   int    `json:"last_errors,omitempty"`
	LastDomain   string `json:"last_domain,omitempty"`
	LastAt       string `json:"last_at,omitempty"`
}

// availableSource is a source subfinder supports that AutoAR has no field for.
type availableSource struct {
	Source      string `json:"source"`
	KeyRequired bool   `json:"key_required"`
}

// classifyProvider turns the three facts into one verdict. The ordering matters:
// a configuration fault outranks runtime evidence, because a key that is never
// sent cannot produce meaningful statistics.
func classifyProvider(p *providerHealth, stat subdomains.SourceStat, haveStat bool) {
	switch {
	case !p.Exists:
		p.Health, p.Detail = "missing", "subfinder has no source by this name — the key is ignored on every scan"
	case p.Keys == 0:
		p.Health, p.Detail = "unconfigured", "no key set"
	case !haveStat || stat.Runs == 0:
		p.Health, p.Detail = "unknown", "configured, but no enumeration has run since health recording was added"
	case stat.ResultsTotal > 0:
		p.Health, p.Detail = "working", "has returned subdomains"
	case stat.Errors > 0:
		p.Health, p.Detail = "failing", "every run errored and it has never returned a subdomain — check the key"
	case stat.Skipped:
		p.Health, p.Detail = "skipped", "subfinder skipped this source — usually a credential it could not parse"
	default:
		p.Health, p.Detail = "quiet", "runs without error but has never returned a subdomain"
	}
}

// apiProviderHealth answers GET /api/settings/provider-health.
func apiProviderHealth(c *gin.Context) {
	stats := subdomains.LoadSourceStats()

	// Group AutoAR's env vars by the source they configure: censys-style pairs
	// and shodan's list+legacy both map several variables onto one source.
	envsBySource := map[string][]string{}
	for env, source := range subdomains.ProviderMap() {
		envsBySource[source] = append(envsBySource[source], env)
	}
	// Shodan is written by its own branch, so it is not in ProviderMap.
	envsBySource["shodan"] = []string{"SHODAN_API_KEYS", "SHODAN_API_KEY"}

	rows := make([]providerHealth, 0, len(envsBySource))
	for source, envs := range envsBySource {
		sort.Strings(envs)
		row := providerHealth{Source: source, Envs: envs}
		// A pair provider is configured only when BOTH halves are set, which is
		// also what the generator requires before it writes anything.
		row.Keys = len(envs)
		for _, e := range envs {
			if len(apikeys.All(e)) == 0 {
				row.Keys = 0
				break
			}
		}
		if row.Keys > 0 && len(envs) == 1 {
			row.Keys = len(apikeys.All(envs[0]))
		}
		if src, ok := passive.NameSourceMap[source]; ok {
			row.Exists = true
			row.KeyRequired = src.KeyRequirement() == subscraping.RequiredKey
		}
		stat, haveStat := stats[source]
		if haveStat {
			row.Runs, row.ResultsTotal = stat.Runs, stat.ResultsTotal
			row.LastResults, row.LastErrors = stat.Results, stat.Errors
			row.LastDomain, row.LastAt = stat.Domain, stat.At
		}
		classifyProvider(&row, stat, haveStat)
		rows = append(rows, row)
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].Source < rows[j].Source })

	// Everything subfinder can use that AutoAR has no field for — the answer to
	// "what else could I plug in", which previously meant reading upstream.
	available := make([]availableSource, 0)
	for name, src := range passive.NameSourceMap {
		if _, configured := envsBySource[name]; configured {
			continue
		}
		if src.KeyRequirement() == subscraping.NoKey {
			continue // keyless sources run already; nothing to configure
		}
		available = append(available, availableSource{Source: name, KeyRequired: src.KeyRequirement() == subscraping.RequiredKey})
	}
	sort.Slice(available, func(i, j int) bool { return available[i].Source < available[j].Source })

	c.JSON(http.StatusOK, gin.H{"providers": rows, "available": available})
}
