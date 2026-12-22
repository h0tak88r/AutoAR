package db

// Per-program payout, speed and rules data pulled from the platforms
// (HackerOne GraphQL team stats, YesWeHack program detail, Bugcrowd reward
// summaries), plus per-asset bounty terms (H1 eligible_for_bounty /
// max_severity, YWH asset value tier). Both stores are additive: nothing else
// depends on them, and a missing row just means "not published / not fetched".

import (
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"time"
)

// BountyTable is the per-severity payout for the program's top asset tier.
type BountyTable struct {
	Low      float64 `json:"low,omitempty"`
	Medium   float64 `json:"medium,omitempty"`
	High     float64 `json:"high,omitempty"`
	Critical float64 `json:"critical,omitempty"`
}

// ProgramMetrics holds what a platform publishes about a program beyond its
// scope. Pointers distinguish "not published" from zero. Times are in hours.
type ProgramMetrics struct {
	Platform string `json:"platform"`
	Handle   string `json:"handle"`
	Source   string `json:"source"` // h1-graphql | ywh-program | bc-listing
	Currency string `json:"currency,omitempty"`

	BountyMin     float64      `json:"bounty_min,omitempty"`
	BountyMax     float64      `json:"bounty_max,omitempty"`
	BountyTable   *BountyTable `json:"bounty_table,omitempty"`
	AvgBountyLow  float64      `json:"avg_bounty_low,omitempty"`
	AvgBountyHigh float64      `json:"avg_bounty_high,omitempty"`
	TopBountyLow  float64      `json:"top_bounty_low,omitempty"`
	TopBountyHigh float64      `json:"top_bounty_high,omitempty"`

	ResponseEfficiency *float64 `json:"response_efficiency,omitempty"` // percent
	FirstResponseHours *float64 `json:"first_response_hours,omitempty"`
	TriageHours        *float64 `json:"triage_hours,omitempty"`
	BountyHours        *float64 `json:"bounty_hours,omitempty"`
	ResolutionHours    *float64 `json:"resolution_hours,omitempty"`

	ResolvedReports *int `json:"resolved_reports,omitempty"`
	TotalReports    *int `json:"total_reports,omitempty"`
	Reports24h      *int `json:"reports_24h,omitempty"`
	Reports7d       *int `json:"reports_7d,omitempty"`
	ReportsMonth    *int `json:"reports_month,omitempty"`

	UserAgent     string   `json:"user_agent,omitempty"`
	VPNRequired   *bool    `json:"vpn_required,omitempty"`
	AccountAccess string   `json:"account_access,omitempty"`
	Qualifying    []string `json:"qualifying,omitempty"`
	NonQualifying []string `json:"non_qualifying,omitempty"`

	FetchedAt int64 `json:"fetched_at"`
}

// ProgramAssetTerm is one in-scope asset's bounty terms. Eligible is 1 (pays),
// 0 (no bounty) or -1 (platform does not say per asset).
type ProgramAssetTerm struct {
	Asset       string  `json:"asset"`
	AssetType   string  `json:"asset_type"`
	Eligible    int     `json:"eligible"`
	MaxSeverity string  `json:"max_severity,omitempty"` // none|low|medium|high|critical
	MaxBounty   float64 `json:"max_bounty,omitempty"`
}

var (
	programMetricsMu      sync.Mutex
	programMetricsReadyOn DB
)

func programMetricsDB() (triageConn, error) {
	if err := Init(); err != nil {
		return nil, err
	}
	var c triageConn
	switch d := dbInstance.(type) {
	case *PostgresDB:
		c = pgTriage{p: d}
	case *SQLiteDB:
		c = sqliteTriage{s: d}
	default:
		return nil, fmt.Errorf("program metrics: unsupported backend %T", dbInstance)
	}
	programMetricsMu.Lock()
	defer programMetricsMu.Unlock()
	if programMetricsReadyOn == dbInstance {
		return c, nil
	}
	for _, q := range []string{
		`CREATE TABLE IF NOT EXISTS program_metrics (
			platform TEXT NOT NULL,
			handle TEXT NOT NULL,
			data TEXT NOT NULL DEFAULT '{}',
			updated_at BIGINT NOT NULL DEFAULT 0,
			PRIMARY KEY (platform, handle)
		)`,
		`CREATE TABLE IF NOT EXISTS program_asset_terms (
			platform TEXT NOT NULL,
			handle TEXT NOT NULL,
			asset_key TEXT NOT NULL,
			eligible INTEGER NOT NULL DEFAULT -1,
			max_severity TEXT NOT NULL DEFAULT '',
			max_bounty DOUBLE PRECISION NOT NULL DEFAULT 0,
			updated_at BIGINT NOT NULL DEFAULT 0,
			PRIMARY KEY (platform, handle, asset_key)
		)`,
	} {
		if err := c.exec(q); err != nil {
			return nil, fmt.Errorf("program metrics schema: %w", err)
		}
	}
	programMetricsReadyOn = dbInstance
	return c, nil
}

func metricsKey(platform, handle string) (string, string) {
	return strings.ToLower(strings.TrimSpace(platform)), strings.ToLower(strings.TrimSpace(handle))
}

// SaveProgramMetrics upserts one program's metrics.
func SaveProgramMetrics(m ProgramMetrics) error {
	platform, handle := metricsKey(m.Platform, m.Handle)
	if platform == "" || handle == "" {
		return fmt.Errorf("program metrics: platform and handle required")
	}
	c, err := programMetricsDB()
	if err != nil {
		return err
	}
	m.Platform, m.Handle = platform, handle
	if m.FetchedAt == 0 {
		m.FetchedAt = time.Now().Unix()
	}
	data, err := json.Marshal(m)
	if err != nil {
		return err
	}
	return c.exec(`INSERT INTO program_metrics (platform, handle, data, updated_at) VALUES (?, ?, ?, ?)
		ON CONFLICT (platform, handle) DO UPDATE SET data = excluded.data, updated_at = excluded.updated_at`,
		platform, handle, string(data), m.FetchedAt)
}

// ListProgramMetrics returns every stored row keyed "platform|handle".
func ListProgramMetrics() (map[string]ProgramMetrics, error) {
	c, err := programMetricsDB()
	if err != nil {
		return nil, err
	}
	out := map[string]ProgramMetrics{}
	err = c.query(`SELECT platform, handle, data FROM program_metrics`, func(r rowScanner) error {
		var p, h, data string
		if err := r.Scan(&p, &h, &data); err != nil {
			return err
		}
		var m ProgramMetrics
		if json.Unmarshal([]byte(data), &m) == nil {
			out[p+"|"+h] = m
		}
		return nil
	})
	return out, err
}

// GetProgramMetrics returns one program's metrics.
func GetProgramMetrics(platform, handle string) (ProgramMetrics, bool, error) {
	c, err := programMetricsDB()
	if err != nil {
		return ProgramMetrics{}, false, err
	}
	p, h := metricsKey(platform, handle)
	var data string
	found := false
	err = c.query(`SELECT data FROM program_metrics WHERE platform = ? AND handle = ?`, func(r rowScanner) error {
		found = true
		return r.Scan(&data)
	}, p, h)
	if err != nil || !found {
		return ProgramMetrics{}, false, err
	}
	var m ProgramMetrics
	if err := json.Unmarshal([]byte(data), &m); err != nil {
		return ProgramMetrics{}, false, err
	}
	return m, true, nil
}

// ProgramMetricsAge returns "platform|handle" -> fetched_at (unix seconds).
func ProgramMetricsAge() (map[string]int64, error) {
	c, err := programMetricsDB()
	if err != nil {
		return nil, err
	}
	out := map[string]int64{}
	err = c.query(`SELECT platform, handle, updated_at FROM program_metrics`, func(r rowScanner) error {
		var p, h string
		var at int64
		if err := r.Scan(&p, &h, &at); err != nil {
			return err
		}
		out[p+"|"+h] = at
		return nil
	})
	return out, err
}

// ReplaceProgramAssetTerms swaps one program's per-asset terms atomically.
func ReplaceProgramAssetTerms(platform, handle string, terms []ProgramAssetTerm) error {
	platform, handle = metricsKey(platform, handle)
	if platform == "" || handle == "" {
		return fmt.Errorf("program asset terms: platform and handle required")
	}
	if _, err := programMetricsDB(); err != nil {
		return err
	}
	now := time.Now().Unix()
	return withProgramAssetsTx(func(c triageConn) error {
		if err := c.exec(`DELETE FROM program_asset_terms WHERE platform = ? AND handle = ?`, platform, handle); err != nil {
			return err
		}
		seen := map[string]bool{}
		for _, t := range terms {
			key := ProgramScopeAssetKey(ProgramScopeAsset{Asset: t.Asset, AssetType: t.AssetType, InScope: true})
			if key == "" || seen[key] {
				continue
			}
			seen[key] = true
			eligible := t.Eligible
			if eligible != 0 && eligible != 1 {
				eligible = -1
			}
			if err := c.exec(`INSERT INTO program_asset_terms (platform, handle, asset_key, eligible, max_severity, max_bounty, updated_at)
				VALUES (?, ?, ?, ?, ?, ?, ?)`, platform, handle, key, eligible,
				strings.ToLower(strings.TrimSpace(t.MaxSeverity)), t.MaxBounty, now); err != nil {
				return err
			}
		}
		return nil
	})
}

// severityRank orders max_severity values; unknown is -1.
func severityRank(s string) int {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical":
		return 4
	case "high":
		return 3
	case "medium":
		return 2
	case "low":
		return 1
	case "none":
		return 0
	}
	return -1
}

var severityNames = []string{"none", "low", "medium", "high", "critical"}
