package api

// Continuous re-scan + periodic digest — an extension of the Monitor page.
//
// Two scheduled jobs share one tick loop, one settings-backed config and one
// settings-backed state blob. Both are OFF by default; nothing runs until the
// operator turns them on (Settings, Scans & Timeouts), and the env
// kill switch RESCAN_DIGEST=off force-disables both regardless of the DB.
//
//   continuous re-scan  — re-run a subdomain monitor target's full scan on a
//     fixed interval and/or when the subdomain monitor reports a NEW asset
//     (new_subdomain / became_live) since the last re-scan. It reuses the
//     dashboard's own scan path (launchScanByType → the scan slot pool), so
//     re-scans queue behind the global concurrency cap like any other scan,
//     and a per-feature cap (rescan_max_concurrent) bounds how many it keeps
//     in flight so a burst of new assets never floods the queue.
//
//   periodic digest     — on a fixed interval (e.g. weekly / "Monday digest"),
//     summarise what changed since the last digest — new findings (by
//     severity), monitor status changes, and newly-covered hunt cells — and
//     post it to the existing monitoring Discord channel.
//
// Scope: the re-scan target is always a monitor target the operator added by
// hand (db.ListSubdomainMonitorTargets) — never a host derived from untrusted
// scan output — so it inherits the operator's scope decision, the same as the
// monitor itself.

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/logger"
	"github.com/h0tak88r/AutoAR/internal/utils"
)

const (
	rescanDigestConfigKey = "rescan_digest_config"
	rescanDigestStateKey  = "rescan_digest_state"
	rescanDigestTick      = 5 * time.Minute
	rescanActor           = "rescan"

	// monitor_changes change_type values that count as a "new asset" for the
	// re-scan trigger. Kept as literals (the stable DB values documented on
	// db.MonitorChange) so this file need not depend on the subdomainmonitor
	// package just for two constants.
	changeTypeNewSubdomain = "new_subdomain"
	changeTypeBecameLive   = "became_live"
)

// rescanScanTypes are the only scan types the continuous re-scan may launch:
// full workflows on a domain/host, nothing intrusive or corpus-wide.
var rescanScanTypes = map[string]bool{"domain_run": true, "subdomain_run": true, "recon": true}

// Seams for tests: the scan launcher, the Discord sink and the clock. Tests
// swap these so nothing reaches the network.
var (
	rescanLaunchFn   = launchScanByType
	rescanDigestSend = func(msg string) error { return utils.DiscordText("reports_digests", msg) }
	rescanDigestNow  = func() time.Time { return time.Now().UTC() }
)

// ── config ───────────────────────────────────────────────────────────────────

type rescanDigestConfig struct {
	// Continuous re-scan.
	RescanEnabled       bool   `json:"rescan_enabled"`
	RescanIntervalHours int    `json:"rescan_interval_hours"` // 0 = no interval trigger
	RescanOnNewAssets   bool   `json:"rescan_on_new_assets"`  // re-scan when the monitor finds a new asset
	RescanMaxConcurrent int    `json:"rescan_max_concurrent"` // cap on in-flight re-scans (1..10)
	RescanScanType      string `json:"rescan_scan_type"`      // domain_run | subdomain_run | recon

	// Periodic digest.
	DigestEnabled       bool `json:"digest_enabled"`
	DigestIntervalHours int  `json:"digest_interval_hours"` // >= 1 (e.g. 168 for weekly)
}

func defaultRescanDigestConfig() rescanDigestConfig {
	return rescanDigestConfig{
		RescanEnabled:       false,
		RescanIntervalHours: 168,
		RescanOnNewAssets:   true,
		RescanMaxConcurrent: 2,
		RescanScanType:      "domain_run",
		DigestEnabled:       false,
		DigestIntervalHours: 168,
	}
}

// normalize clamps a config to sane bounds. It never flips the enabled flags —
// those are the operator's, and OFF stays OFF.
func (c rescanDigestConfig) normalize() rescanDigestConfig {
	if c.RescanIntervalHours < 0 {
		c.RescanIntervalHours = 0
	}
	if c.RescanIntervalHours > 24*365 {
		c.RescanIntervalHours = 24 * 365
	}
	if c.RescanMaxConcurrent < 1 {
		c.RescanMaxConcurrent = 1
	}
	if c.RescanMaxConcurrent > 10 {
		c.RescanMaxConcurrent = 10
	}
	if !rescanScanTypes[c.RescanScanType] {
		c.RescanScanType = "domain_run"
	}
	if c.DigestIntervalHours < 1 {
		c.DigestIntervalHours = 168
	}
	if c.DigestIntervalHours > 24*365 {
		c.DigestIntervalHours = 24 * 365
	}
	return c
}

// rescanDigestEnvOff reports whether the RESCAN_DIGEST=off kill switch is set.
func rescanDigestEnvOff() bool {
	return strings.EqualFold(strings.TrimSpace(os.Getenv("RESCAN_DIGEST")), "off")
}

func loadRescanDigestConfig() rescanDigestConfig {
	cfg := savedRescanDigestConfig()
	if rescanDigestEnvOff() {
		cfg.RescanEnabled = false
		cfg.DigestEnabled = false
	}
	return cfg
}

// savedRescanDigestConfig is the config without the kill switch, which holds the
// two jobs off but does not change what is saved.
func savedRescanDigestConfig() rescanDigestConfig {
	cfg := defaultRescanDigestConfig()
	if raw, _ := db.GetSetting(rescanDigestConfigKey); strings.TrimSpace(raw) != "" {
		_ = json.Unmarshal([]byte(raw), &cfg)
	}
	return cfg.normalize()
}

// rescanDigestChange is the saved config with the fields of a change, as JSON. A value
// that normalize would replace is refused.
func rescanDigestChange(change string) (string, error) {
	cfg := savedRescanDigestConfig()
	if err := jsonChange(change, &cfg); err != nil {
		return "", err
	}
	for _, n := range []struct {
		name            string
		value, from, to int
	}{{"rescan_interval_hours", cfg.RescanIntervalHours, 0, 24 * 365}, {"rescan_max_concurrent", cfg.RescanMaxConcurrent, 1, 10},
		{"digest_interval_hours", cfg.DigestIntervalHours, 1, 24 * 365}} {
		if n.value < n.from || n.value > n.to {
			return "", fmt.Errorf("%s is a whole number from %d to %d", n.name, n.from, n.to)
		}
	}
	if !rescanScanTypes[cfg.RescanScanType] {
		return "", errors.New("rescan_scan_type is domain_run, subdomain_run or recon")
	}
	return configText(cfg), nil
}

// ── state ──────────────────────────────────────────────────────────────────

type rescanTargetState struct {
	LastRescanUnix     int64  `json:"last_rescan_unix"`
	LastScanID         string `json:"last_scan_id,omitempty"`
	LastChangeSeenUnix int64  `json:"last_change_seen_unix"` // new-asset trigger watermark
}

type rescanDigestState struct {
	LastDigestUnix int64                        `json:"last_digest_unix"`
	Targets        map[string]rescanTargetState `json:"targets"`
}

func loadRescanDigestState() rescanDigestState {
	var st rescanDigestState
	if raw, _ := db.GetSetting(rescanDigestStateKey); strings.TrimSpace(raw) != "" {
		_ = json.Unmarshal([]byte(raw), &st)
	}
	if st.Targets == nil {
		st.Targets = map[string]rescanTargetState{}
	}
	return st
}

func saveRescanDigestState(st rescanDigestState) error {
	b, _ := json.Marshal(st)
	return db.SetSetting(rescanDigestStateKey, string(b))
}

// ── re-scan decision (pure) ──────────────────────────────────────────────────

// rescanDue decides whether a target is due for a re-scan now and why. It is
// the whole interval/trigger policy, kept pure so it is unit-tested without a
// DB: the interval trigger fires once RescanIntervalHours have elapsed since
// the last re-scan (a never-scanned target is due immediately when the
// interval trigger is on); the new-asset trigger fires whenever the monitor
// reported a new asset since the last re-scan. Either is enough.
func rescanDue(cfg rescanDigestConfig, st rescanTargetState, hasNewAsset bool, now time.Time) (bool, string) {
	if !cfg.RescanEnabled {
		return false, ""
	}
	if cfg.RescanOnNewAssets && hasNewAsset {
		return true, "new asset detected by the monitor"
	}
	if cfg.RescanIntervalHours > 0 {
		interval := time.Duration(cfg.RescanIntervalHours) * time.Hour
		if st.LastRescanUnix <= 0 {
			return true, "first re-scan"
		}
		if !now.Before(time.Unix(st.LastRescanUnix, 0).Add(interval)) {
			return true, fmt.Sprintf("interval elapsed (%dh)", cfg.RescanIntervalHours)
		}
	}
	return false, ""
}

// ── digest decision + assembly (pure) ─────────────────────────────────────────

// digestDue reports whether a periodic digest is due. A zero watermark is not
// due: the first enabled tick baselines the watermark silently (see
// runPeriodicDigest) instead of dumping the whole backlog.
func digestDue(cfg rescanDigestConfig, lastDigestUnix int64, now time.Time) bool {
	if !cfg.DigestEnabled || lastDigestUnix <= 0 {
		return false
	}
	interval := time.Duration(cfg.DigestIntervalHours) * time.Hour
	return !now.Before(time.Unix(lastDigestUnix, 0).Add(interval))
}

// digestDelta is the digest window's selected changes.
type digestDelta struct {
	NewFindings     int
	SeverityCounts  map[string]int // critical/high/medium/low/info among new findings
	TopFindings     []string       // a few titles, newest first
	StatusChanges   int
	ChangeCounts    map[string]int // monitor change_type -> count
	NewlyCovered    int
	CoverageByClass map[string]int
}

func (d digestDelta) empty() bool {
	return d.NewFindings == 0 && d.StatusChanges == 0 && d.NewlyCovered == 0
}

// assembleDigest selects the deltas in the half-open window [since, now): new
// findings (by FirstSeen), monitor status changes (by DetectedAt) and newly
// first-covered hunt cells (by FirstAt). The window is half-open so an item at
// exactly `now` lands in the next digest, never both. Pure: it is handed the
// already-fetched rows so tests feed fixtures and never touch the DB.
func assembleDigest(since, now int64, findings []*db.Finding, changes []db.MonitorChange, coverage []*db.HuntCoverage) digestDelta {
	d := digestDelta{SeverityCounts: map[string]int{}, ChangeCounts: map[string]int{}, CoverageByClass: map[string]int{}}
	inWindow := func(t int64) bool { return t >= since && t < now }

	for _, f := range findings {
		if f == nil || !inWindow(f.FirstSeen) {
			continue
		}
		d.NewFindings++
		sev := strings.ToLower(strings.TrimSpace(f.Severity))
		if sev == "" {
			sev = "info"
		}
		d.SeverityCounts[sev]++
		if len(d.TopFindings) < 10 {
			d.TopFindings = append(d.TopFindings, f.Title)
		}
	}
	for _, ch := range changes {
		if !inWindow(ch.DetectedAt.Unix()) {
			continue
		}
		d.StatusChanges++
		ct := strings.TrimSpace(ch.ChangeType)
		if ct == "" {
			ct = "change"
		}
		d.ChangeCounts[ct]++
	}
	for _, cv := range coverage {
		if cv == nil || !inWindow(cv.FirstAt) {
			continue
		}
		d.NewlyCovered++
		cl := strings.TrimSpace(cv.Class)
		if cl == "" {
			cl = "other"
		}
		d.CoverageByClass[cl]++
	}
	return d
}

// formatDigest renders a digest message for the monitoring Discord channel.
// Untrusted text (finding titles) is escaped and capped.
func formatDigest(d digestDelta, since, now time.Time) string {
	var b strings.Builder
	fmt.Fprintf(&b, " **AutoAR digest** — %s → %s\n",
		since.Format("2006-01-02 15:04"), now.Format("2006-01-02 15:04"))

	fmt.Fprintf(&b, "**New findings:** %d", d.NewFindings)
	if d.NewFindings > 0 {
		var parts []string
		for _, sev := range []string{"critical", "high", "medium", "low", "info"} {
			if n := d.SeverityCounts[sev]; n > 0 {
				parts = append(parts, fmt.Sprintf("%d %s", n, sev))
			}
		}
		if len(parts) > 0 {
			fmt.Fprintf(&b, " (%s)", strings.Join(parts, ", "))
		}
	}
	b.WriteByte('\n')
	for i, title := range d.TopFindings {
		if i >= 5 {
			fmt.Fprintf(&b, "  …and %d more\n", d.NewFindings-5)
			break
		}
		fmt.Fprintf(&b, "  • %s\n", utils.DiscordEscapeTrunc(title, 120))
	}

	fmt.Fprintf(&b, "**Monitor status changes:** %d", d.StatusChanges)
	if len(d.ChangeCounts) > 0 {
		fmt.Fprintf(&b, " (%s)", joinCounts(d.ChangeCounts))
	}
	b.WriteByte('\n')

	fmt.Fprintf(&b, "**Newly covered cells:** %d", d.NewlyCovered)
	if len(d.CoverageByClass) > 0 {
		fmt.Fprintf(&b, " (%s)", joinCounts(d.CoverageByClass))
	}
	b.WriteByte('\n')

	if d.empty() {
		b.WriteString("_No changes this period._\n")
	}
	return b.String()
}

// joinCounts renders a "k n, k n" summary in a stable (key-sorted) order.
func joinCounts(m map[string]int) string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%d %s", m[k], utils.DiscordEscapeTrunc(k, 40)))
	}
	return strings.Join(parts, ", ")
}

// ── scheduler ────────────────────────────────────────────────────────────────

// StartRescanDigest runs the shared tick loop. It is cheap and a no-op while
// both jobs are disabled (the default), so it is always started.
func StartRescanDigest() {
	utils.SafeGo("rescan-digest:loop", func() {
		time.Sleep(90 * time.Second) // let boot settle
		for {
			utils.GuardedRun("rescan-digest:tick", rescanDigestTickOnce)
			time.Sleep(rescanDigestTick)
		}
	})
}

func rescanDigestTickOnce() {
	cfg := loadRescanDigestConfig()
	if !cfg.RescanEnabled && !cfg.DigestEnabled {
		return // nothing to do; don't even read state
	}
	now := rescanDigestNow()
	st := loadRescanDigestState()
	changed := false
	if cfg.RescanEnabled {
		if runContinuousRescan(cfg, &st, now) {
			changed = true
		}
	}
	if cfg.DigestEnabled {
		if runPeriodicDigest(cfg, &st, now) {
			changed = true
		}
	}
	if changed {
		if err := saveRescanDigestState(st); err != nil {
			logger.GetLogger().Infof("[RESCAN-DIGEST] could not save state: %v", err)
		}
	}
}

// rescanStillRunning reports whether a launched re-scan is still queued,
// running or paused (not in a terminal state).
func rescanStillRunning(scanID string) bool {
	if strings.TrimSpace(scanID) == "" {
		return false
	}
	rec, err := db.GetScan(scanID)
	if err != nil || rec == nil {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(rec.Status)) {
	case "running", "queued", "paused", "pending":
		return true
	}
	return false
}

// rescanNewAssets returns the newest new-asset change time for a domain and
// whether any landed in (sinceUnix, now]. Only new_subdomain / became_live
// count as a new asset to re-scan for.
func rescanNewAssets(domain string, sinceUnix, nowUnix int64) (newestUnix int64, has bool) {
	changes, err := db.ListMonitorChanges(domain, 200)
	if err != nil {
		return sinceUnix, false
	}
	newest := sinceUnix
	for _, ch := range changes {
		if ch.TargetType != "subdomain" {
			continue
		}
		if ch.ChangeType != changeTypeNewSubdomain && ch.ChangeType != changeTypeBecameLive {
			continue
		}
		ts := ch.DetectedAt.Unix()
		if ts > newest {
			newest = ts
		}
		if ts > sinceUnix && ts <= nowUnix {
			has = true
		}
	}
	return newest, has
}

// runContinuousRescan launches due re-scans for running subdomain monitor
// targets, under the per-feature concurrency cap. Returns whether state
// changed. Targets are processed in a stable order so the cap is spent
// deterministically.
func runContinuousRescan(cfg rescanDigestConfig, st *rescanDigestState, now time.Time) bool {
	targets, err := db.ListSubdomainMonitorTargets()
	if err != nil {
		logger.GetLogger().Infof("[RESCAN-DIGEST] could not list monitor targets: %v", err)
		return false
	}
	if st.Targets == nil {
		st.Targets = map[string]rescanTargetState{}
	}
	sort.Slice(targets, func(i, j int) bool {
		return strings.ToLower(targets[i].Domain) < strings.ToLower(targets[j].Domain)
	})

	// Count re-scans already in flight across all targets (global cap guard).
	inFlight := 0
	for _, ts := range st.Targets {
		if rescanStillRunning(ts.LastScanID) {
			inFlight++
		}
	}

	nowUnix := now.Unix()
	changed := false
	for _, t := range targets {
		if !t.IsRunning {
			continue
		}
		domain := strings.ToLower(strings.TrimSpace(t.Domain))
		if domain == "" {
			continue
		}
		ts := st.Targets[domain]
		// Never start a second re-scan of a target while its last one still runs.
		if rescanStillRunning(ts.LastScanID) {
			continue
		}
		newest, hasNew := rescanNewAssets(domain, ts.LastChangeSeenUnix, nowUnix)
		hasNewAsset := cfg.RescanOnNewAssets && hasNew
		due, reason := rescanDue(cfg, ts, hasNewAsset, now)
		if !due {
			// Observed, nothing to do: advance the change watermark so stale
			// changes don't keep registering as "new" forever.
			if newest > ts.LastChangeSeenUnix {
				ts.LastChangeSeenUnix = newest
				st.Targets[domain] = ts
				changed = true
			}
			continue
		}
		if inFlight >= cfg.RescanMaxConcurrent {
			// Cap reached: leave the trigger unconsumed so it retries next tick.
			continue
		}
		name := cleanScanText("Re-scan · "+domain, scanNameMax, false)
		scanID, _, lerr := rescanLaunchFn(rescanActor, cfg.RescanScanType, domain, "", name, nil)
		if lerr != nil {
			logger.GetLogger().Infof("[RESCAN-DIGEST] re-scan of %s failed to launch: %v", domain, lerr)
			continue
		}
		ts.LastRescanUnix = nowUnix
		ts.LastScanID = scanID
		if newest > ts.LastChangeSeenUnix {
			ts.LastChangeSeenUnix = newest // consume the new-asset trigger
		}
		st.Targets[domain] = ts
		inFlight++
		changed = true
		logger.GetLogger().Infof("[RESCAN-DIGEST] re-scan %s launched for %s (%s): %s",
			cfg.RescanScanType, domain, reason, scanID)
	}
	return changed
}

// runPeriodicDigest baselines the watermark on first enable (no send) and,
// once the interval has elapsed, assembles and posts the digest. Returns
// whether state changed.
func runPeriodicDigest(cfg rescanDigestConfig, st *rescanDigestState, now time.Time) bool {
	if st.LastDigestUnix <= 0 {
		st.LastDigestUnix = now.Unix() // baseline silently
		return true
	}
	if !digestDue(cfg, st.LastDigestUnix, now) {
		return false
	}
	since := time.Unix(st.LastDigestUnix, 0)
	d := collectDigestDelta(since.Unix(), now.Unix())
	msg := formatDigest(d, since, now)
	if err := rescanDigestSend(msg); err != nil {
		// Delivery failed — keep the watermark so the window is retried next tick
		// instead of being silently lost.
		logger.GetLogger().Infof("[RESCAN-DIGEST] digest delivery failed (will retry): %v", err)
		return false
	}
	st.LastDigestUnix = now.Unix()
	logger.GetLogger().Infof("[RESCAN-DIGEST] digest sent: %d new findings, %d status changes, %d newly covered",
		d.NewFindings, d.StatusChanges, d.NewlyCovered)
	return true
}

// collectDigestDelta fetches the rows for the window and assembles the delta.
func collectDigestDelta(sinceUnix, nowUnix int64) digestDelta {
	findings, _, err := db.ListFindings(db.FindingFilter{Limit: 500})
	if err != nil {
		logger.GetLogger().Infof("[RESCAN-DIGEST] could not list findings: %v", err)
	}
	changes, err := db.ListMonitorChanges("", 500)
	if err != nil {
		logger.GetLogger().Infof("[RESCAN-DIGEST] could not list monitor changes: %v", err)
	}
	coverage, _, err := db.ListHuntCoverage(db.HuntCoverageFilter{Limit: 500})
	if err != nil {
		logger.GetLogger().Infof("[RESCAN-DIGEST] could not list coverage: %v", err)
	}
	return assembleDigest(sinceUnix, nowUnix, findings, changes, coverage)
}

// rescanDigestStatus is the read-only status payload shared by the MCP tool and
// the REST endpoint: the config, recent re-scan state per target and when the
// next digest is due.
func rescanDigestStatus() map[string]any {
	cfg := loadRescanDigestConfig()
	st := loadRescanDigestState()
	var nextDigest int64
	if cfg.DigestEnabled && st.LastDigestUnix > 0 {
		nextDigest = time.Unix(st.LastDigestUnix, 0).Add(time.Duration(cfg.DigestIntervalHours) * time.Hour).Unix()
	}
	return map[string]any{
		"config":           cfg,
		"env_off":          rescanDigestEnvOff(),
		"targets":          st.Targets,
		"last_digest_unix": st.LastDigestUnix,
		"next_digest_unix": nextDigest,
	}
}

// ── REST API ─────────────────────────────────────────────────────────────────

// GET /api/rescan-digest — config + current state (readable).
func apiRescanDigestStatus(c *gin.Context) {
	c.JSON(http.StatusOK, rescanDigestStatus())
}

// POST /api/rescan-digest/config — partial update (admin): the fields that are
// left out keep their stored value.
func apiRescanDigestConfig(c *gin.Context) {
	body, err := io.ReadAll(http.MaxBytesReader(c.Writer, c.Request.Body, 1<<16))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid config"})
		return
	}
	text, err := rescanDigestChange(string(body))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if err := db.SetSetting(rescanDigestConfigKey, text); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	saved := loadRescanDigestConfig()
	audit(c, "rescan_digest.config", "", fmt.Sprintf("rescan=%v interval=%dh on_new=%v max=%d type=%s digest=%v digest_interval=%dh",
		saved.RescanEnabled, saved.RescanIntervalHours, saved.RescanOnNewAssets, saved.RescanMaxConcurrent,
		saved.RescanScanType, saved.DigestEnabled, saved.DigestIntervalHours))
	c.JSON(http.StatusOK, saved)
}
