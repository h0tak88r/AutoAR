package subdomains

// Per-source health for the passive subdomain sources.
//
// Why this exists: a subfinder provider that is misconfigured, revoked or no
// longer supported fails SILENTLY. The YAML config is a plain map, a key for a
// source subfinder does not have is simply never read, a credential in a shape
// its parser rejects yields zero usable keys, and a revoked key is just an HTTP
// error inside a goroutine. In every case the dashboard still shows the key
// sitting there looking configured. Three separate instances of this were only
// found by reading upstream source by hand.
//
// Rather than synthesise a probe per vendor — which means writing and then
// maintaining auth quirks for fifteen APIs, and which this codebase has already
// learned is unreliable without a known-bad control — this records what
// subfinder itself observed on real runs. Results, errors and whether the
// source was skipped are the actual contract: a source that returns nothing on
// every domain is not working, whatever its key looks like.

import (
	"encoding/json"
	"sync"
	"time"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/logger"
	"github.com/projectdiscovery/subfinder/v2/pkg/subscraping"
)

// SourceStatsSettingKey holds the stats blob in the settings table. A settings
// row rather than its own table: the payload is one small JSON object, it is
// advisory, and losing it costs nothing but a stale panel.
const SourceStatsSettingKey = "subfinder_source_stats"

// sourceStatsMu serialises the read-modify-write of that single row. Several
// scans enumerate at once, and without this the last writer would drop the
// other runs' sources from the blob.
var sourceStatsMu sync.Mutex

// SourceStat is one source's last observed run.
type SourceStat struct {
	Results  int    `json:"results"`
	Errors   int    `json:"errors"`
	Requests int    `json:"requests"`
	Skipped  bool   `json:"skipped"`
	Domain   string `json:"domain"`
	At       string `json:"at"` // RFC3339, UTC
	// Runs and ResultsTotal accumulate across every recorded run, so the panel
	// can tell "quiet on this domain" from "has never returned anything".
	Runs         int `json:"runs"`
	ResultsTotal int `json:"results_total"`
	// WorkedAt is when a run last got something, or ended without an error.
	WorkedAt string `json:"worked_at,omitempty"`
}

// Worked is when the source last worked, "" when no run says so.
func (s SourceStat) Worked() string {
	if s.Results > 0 || s.Errors == 0 && !s.Skipped && s.Requests > 0 {
		return s.At
	}
	return s.WorkedAt
}

// recordSourceStats merges one enumeration's per-source statistics into the
// stored blob. Failures are logged and swallowed: this is observability, and it
// must never be able to fail a scan.
func recordSourceStats(domain string, stats map[string]subscraping.Statistics) {
	if len(stats) == 0 {
		return
	}
	sourceStatsMu.Lock()
	defer sourceStatsMu.Unlock()

	all := loadSourceStatsLocked()
	now := time.Now().UTC().Format(time.RFC3339)
	for name, s := range stats {
		prev := all[name]
		one := SourceStat{
			Results:      s.Results,
			Errors:       s.Errors,
			Requests:     s.Requests,
			Skipped:      s.Skipped,
			Domain:       domain,
			At:           now,
			Runs:         prev.Runs + 1,
			ResultsTotal: prev.ResultsTotal + s.Results,
			WorkedAt:     prev.Worked(),
		}
		one.WorkedAt = one.Worked()
		all[name] = one
	}
	blob, err := json.Marshal(all)
	if err != nil {
		logger.GetLogger().Infof("[SOURCE-STATS] marshal failed: %v", err)
		return
	}
	if err := db.SetSetting(SourceStatsSettingKey, string(blob)); err != nil {
		logger.GetLogger().Infof("[SOURCE-STATS] save failed: %v", err)
	}
}

// loadSourceStatsLocked reads the blob. A missing or corrupt row yields an empty
// map rather than an error — a panel with no history is the correct rendering of
// "nothing recorded yet", and refusing to serve one would be worse.
func loadSourceStatsLocked() map[string]SourceStat {
	out := make(map[string]SourceStat)
	raw, err := db.GetSetting(SourceStatsSettingKey)
	if err != nil || raw == "" {
		return out
	}
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		logger.GetLogger().Infof("[SOURCE-STATS] stored blob is not valid JSON, starting over: %v", err)
		return make(map[string]SourceStat)
	}
	return out
}

// LoadSourceStats returns the recorded per-source history for the settings API.
func LoadSourceStats() map[string]SourceStat {
	sourceStatsMu.Lock()
	defer sourceStatsMu.Unlock()
	return loadSourceStatsLocked()
}
