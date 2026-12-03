package api

import (
	"testing"

	"github.com/h0tak88r/AutoAR/internal/scanner/subdomains"
	"github.com/projectdiscovery/subfinder/v2/pkg/passive"
)

// The verdict ordering is the whole point of the panel: a configuration fault
// has to outrank runtime evidence, because a key that is never sent cannot
// produce statistics worth reading. A source AutoAR names but subfinder does
// not have must read "missing" even when old statistics are still on file.
func TestClassifyProvider(t *testing.T) {
	for _, tc := range []struct {
		name     string
		row      providerHealth
		stat     subdomains.SourceStat
		haveStat bool
		want     string
	}{
		{"source subfinder dropped outranks stale stats",
			providerHealth{Exists: false, Keys: 2},
			subdomains.SourceStat{Runs: 9, ResultsTotal: 500}, true, "missing"},
		{"no key set",
			providerHealth{Exists: true, Keys: 0}, subdomains.SourceStat{}, false, "unconfigured"},
		{"configured but never run",
			providerHealth{Exists: true, Keys: 1}, subdomains.SourceStat{}, false, "unknown"},
		{"recorded but zero runs is still unknown",
			providerHealth{Exists: true, Keys: 1}, subdomains.SourceStat{Runs: 0}, true, "unknown"},
		{"has returned subdomains",
			providerHealth{Exists: true, Keys: 1},
			subdomains.SourceStat{Runs: 3, ResultsTotal: 12}, true, "working"},
		{"errors and nothing ever returned",
			providerHealth{Exists: true, Keys: 1},
			subdomains.SourceStat{Runs: 3, Errors: 3}, true, "failing"},
		{"errors but it has produced results before is still working",
			providerHealth{Exists: true, Keys: 1},
			subdomains.SourceStat{Runs: 5, Errors: 2, ResultsTotal: 40}, true, "working"},
		{"skipped by subfinder",
			providerHealth{Exists: true, Keys: 1},
			subdomains.SourceStat{Runs: 2, Skipped: true}, true, "skipped"},
		{"runs clean but never finds anything",
			providerHealth{Exists: true, Keys: 1},
			subdomains.SourceStat{Runs: 4}, true, "quiet"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			row := tc.row
			classifyProvider(&row, tc.stat, tc.haveStat)
			if row.Health != tc.want {
				t.Errorf("health = %q, want %q", row.Health, tc.want)
			}
			if row.Detail == "" {
				t.Error("every verdict needs a detail line; the panel shows it on hover")
			}
		})
	}
}

// The panel must not invent providers. Every source it reports as configured
// has to come from the generator's own map, and "available" must be sources
// subfinder really has — otherwise the page would send the operator hunting for
// keys to plug into something that does not exist.
func TestProviderHealthSourcesAreReal(t *testing.T) {
	for env, source := range subdomains.ProviderMap() {
		if _, ok := passive.NameSourceMap[source]; !ok {
			t.Errorf("%s maps to subfinder source %q, which does not exist", env, source)
		}
	}
	if _, ok := passive.NameSourceMap["shodan"]; !ok {
		t.Error(`"shodan" is special-cased in apiProviderHealth but is not a subfinder source`)
	}
}
