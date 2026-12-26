package api

import (
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/h0tak88r/AutoAR/internal/db"
)

// TestRescanDigestOffByDefault: a fresh install re-scans and digests nothing,
// and the RESCAN_DIGEST=off kill switch force-disables both even when the DB
// config turned them on.
func TestRescanDigestOffByDefault(t *testing.T) {
	withTestDB(t)
	cfg := loadRescanDigestConfig()
	if cfg.RescanEnabled || cfg.DigestEnabled {
		t.Fatalf("both jobs must be OFF by default, got %+v", cfg)
	}
	// Defaults are still sane for when they are turned on.
	if cfg.RescanScanType != "domain_run" || cfg.RescanMaxConcurrent != 2 || cfg.DigestIntervalHours != 168 {
		t.Fatalf("unexpected defaults: %+v", cfg)
	}

	// Turn both on in the DB, then prove the env kill switch overrides.
	on := cfg
	on.RescanEnabled, on.DigestEnabled = true, true
	if err := db.SetSetting(rescanDigestConfigKey, configText(on)); err != nil {
		t.Fatal(err)
	}
	if got := loadRescanDigestConfig(); !got.RescanEnabled || !got.DigestEnabled {
		t.Fatalf("config did not persist: %+v", got)
	}
	t.Setenv("RESCAN_DIGEST", "off")
	if got := loadRescanDigestConfig(); got.RescanEnabled || got.DigestEnabled {
		t.Fatalf("RESCAN_DIGEST=off must force both off, got %+v", got)
	}
}

// TestRescanDigestConfigNormalize clamps out-of-range values without touching
// the operator's enabled flags.
func TestRescanDigestConfigNormalize(t *testing.T) {
	c := rescanDigestConfig{
		RescanEnabled: true, RescanIntervalHours: -5, RescanMaxConcurrent: 99,
		RescanScanType: "exec_rce_everything", DigestEnabled: true, DigestIntervalHours: 0,
	}.normalize()
	if c.RescanIntervalHours != 0 {
		t.Errorf("negative interval not clamped to 0: %d", c.RescanIntervalHours)
	}
	if c.RescanMaxConcurrent != 10 {
		t.Errorf("concurrency not clamped to 10: %d", c.RescanMaxConcurrent)
	}
	if c.RescanScanType != "domain_run" {
		t.Errorf("unknown scan type not reset to domain_run: %q", c.RescanScanType)
	}
	if c.DigestIntervalHours != 168 {
		t.Errorf("zero digest interval not reset to 168: %d", c.DigestIntervalHours)
	}
	if !c.RescanEnabled || !c.DigestEnabled {
		t.Errorf("normalize must not flip the enabled flags: %+v", c)
	}
}

// TestRescanDue covers the interval/trigger decision in isolation.
func TestRescanDue(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	hour := int64(3600)

	// Disabled: never due, whatever the triggers say.
	off := rescanDigestConfig{RescanEnabled: false, RescanIntervalHours: 1, RescanOnNewAssets: true}
	if due, _ := rescanDue(off, rescanTargetState{}, true, now); due {
		t.Fatal("a disabled re-scan must never be due")
	}

	// New-asset trigger on, a new asset present → due even inside the interval.
	na := rescanDigestConfig{RescanEnabled: true, RescanIntervalHours: 0, RescanOnNewAssets: true}
	if due, why := rescanDue(na, rescanTargetState{LastRescanUnix: now.Unix()}, true, now); !due || !strings.Contains(why, "new asset") {
		t.Fatalf("new asset should trigger: due=%v why=%q", due, why)
	}
	// New-asset trigger on but no new asset, no interval → not due.
	if due, _ := rescanDue(na, rescanTargetState{LastRescanUnix: now.Unix()}, false, now); due {
		t.Fatal("no asset + no interval must not be due")
	}

	// Interval trigger: a never-scanned target is due immediately.
	iv := rescanDigestConfig{RescanEnabled: true, RescanIntervalHours: 24, RescanOnNewAssets: false}
	if due, why := rescanDue(iv, rescanTargetState{}, false, now); !due || !strings.Contains(why, "first") {
		t.Fatalf("never-scanned target should be due: due=%v why=%q", due, why)
	}
	// Interval not yet elapsed → not due.
	recent := rescanTargetState{LastRescanUnix: now.Unix() - 10*hour}
	if due, _ := rescanDue(iv, recent, false, now); due {
		t.Fatal("re-scan fired before its 24h interval elapsed")
	}
	// Interval elapsed → due.
	oldState := rescanTargetState{LastRescanUnix: now.Unix() - 25*hour}
	if due, why := rescanDue(iv, oldState, false, now); !due || !strings.Contains(why, "interval") {
		t.Fatalf("elapsed interval should be due: due=%v why=%q", due, why)
	}
}

// TestDigestDue: due only after the interval, and a zero watermark (never
// baselined) is never due.
func TestDigestDue(t *testing.T) {
	now := time.Unix(2_000_000, 0)
	cfg := rescanDigestConfig{DigestEnabled: true, DigestIntervalHours: 168}
	if digestDue(cfg, 0, now) {
		t.Fatal("a zero watermark must baseline silently, not fire a digest")
	}
	weekAgo := now.Add(-169 * time.Hour).Unix()
	if !digestDue(cfg, weekAgo, now) {
		t.Fatal("a digest is due after the interval elapsed")
	}
	yesterday := now.Add(-24 * time.Hour).Unix()
	if digestDue(cfg, yesterday, now) {
		t.Fatal("a digest must not fire before the interval elapsed")
	}
	off := rescanDigestConfig{DigestEnabled: false, DigestIntervalHours: 168}
	if digestDue(off, weekAgo, now) {
		t.Fatal("a disabled digest is never due")
	}
}

// TestAssembleDigest proves the window selects exactly the right deltas: items
// at or after `since` and strictly before `now`, counted by severity / change
// type / coverage class.
func TestAssembleDigest(t *testing.T) {
	since, now := int64(1000), int64(2000)
	findings := []*db.Finding{
		{Title: "new high", Severity: "High", FirstSeen: 1500},         // in
		{Title: "boundary now", Severity: "low", FirstSeen: 2000},      // out (== now, next window)
		{Title: "old", Severity: "critical", FirstSeen: 500},           // out (before window)
		{Title: "boundary since", Severity: "medium", FirstSeen: 1000}, // in (== since)
		{Title: "no sev", FirstSeen: 1800},                             // in, counts as info
	}
	changes := []db.MonitorChange{
		{ChangeType: "new_subdomain", DetectedAt: time.Unix(1200, 0)}, // in
		{ChangeType: "became_live", DetectedAt: time.Unix(1700, 0)},   // in
		{ChangeType: "became_dead", DetectedAt: time.Unix(300, 0)},    // out
	}
	coverage := []*db.HuntCoverage{
		{Class: "idor", FirstAt: 1100}, // in
		{Class: "idor", FirstAt: 1600}, // in
		{Class: "xss", FirstAt: 1900},  // in
		{Class: "sqli", FirstAt: 2100}, // out (after now)
	}
	d := assembleDigest(since, now, findings, changes, coverage)

	if d.NewFindings != 3 {
		t.Fatalf("new findings = %d, want 3", d.NewFindings)
	}
	if d.SeverityCounts["high"] != 1 || d.SeverityCounts["medium"] != 1 || d.SeverityCounts["info"] != 1 {
		t.Fatalf("severity counts wrong: %v", d.SeverityCounts)
	}
	if d.SeverityCounts["critical"] != 0 || d.SeverityCounts["low"] != 0 {
		t.Fatalf("out-of-window findings leaked into counts: %v", d.SeverityCounts)
	}
	if d.StatusChanges != 2 || d.ChangeCounts["new_subdomain"] != 1 || d.ChangeCounts["became_live"] != 1 {
		t.Fatalf("status changes wrong: %d %v", d.StatusChanges, d.ChangeCounts)
	}
	if d.NewlyCovered != 3 || d.CoverageByClass["idor"] != 2 || d.CoverageByClass["xss"] != 1 {
		t.Fatalf("coverage deltas wrong: %d %v", d.NewlyCovered, d.CoverageByClass)
	}
	if d.empty() {
		t.Fatal("delta with changes must not be empty")
	}

	// An all-quiet window is empty, and the message says so.
	quiet := assembleDigest(5000, 6000, findings, changes, coverage)
	if !quiet.empty() {
		t.Fatalf("empty window should be empty: %+v", quiet)
	}
	msg := formatDigest(quiet, time.Unix(5000, 0), time.Unix(6000, 0))
	if !strings.Contains(msg, "No changes this period") {
		t.Fatalf("quiet digest should say so: %q", msg)
	}
	// The populated digest names the counts and a title.
	full := formatDigest(d, time.Unix(since, 0), time.Unix(now, 0))
	if !strings.Contains(full, "New findings:** 3") || !strings.Contains(full, "new high") {
		t.Fatalf("digest message missing expected content: %q", full)
	}
}

// TestRunContinuousRescan drives the scheduler against a throwaway DB with a
// fake launcher (no network): interval launches, new-asset launches, the
// concurrency cap holds, and a target whose re-scan is still running is not
// re-launched.
func TestRunContinuousRescan(t *testing.T) {
	withTestDB(t)
	var mu sync.Mutex
	var launched []string
	nextStatus := map[string]string{}
	oldLaunch := rescanLaunchFn
	t.Cleanup(func() { rescanLaunchFn = oldLaunch })
	rescanLaunchFn = func(actor, typ, target, template, name string, args map[string]any) (string, string, error) {
		if actor != rescanActor {
			t.Errorf("actor = %q, want %q", actor, rescanActor)
		}
		mu.Lock()
		id := fmt.Sprintf("rescan-%d", len(launched)+1)
		launched = append(launched, typ+"|"+target)
		mu.Unlock()
		// A launched re-scan looks "running" until a test marks it done.
		rec := &db.ScanRecord{ScanID: id, ScanType: typ, Target: target, Status: "running",
			StartedAt: time.Now(), LastUpdate: time.Now()}
		if err := db.CreateScan(rec); err != nil {
			return "", "", err
		}
		nextStatus[id] = "running"
		return id, "started", nil
	}

	// Two running targets + one paused (paused must never be re-scanned).
	for _, dom := range []string{"a.example.com", "b.example.com"} {
		if err := db.AddSubdomainMonitorTarget(dom, 3600, 100, true, false); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.AddSubdomainMonitorTarget("paused.example.com", 3600, 100, true, false); err != nil {
		t.Fatal(err)
	}
	targets, _ := db.ListSubdomainMonitorTargets()
	for _, tg := range targets {
		running := tg.Domain != "paused.example.com"
		if err := db.SetSubdomainMonitorRunningStatus(tg.ID, running); err != nil {
			t.Fatal(err)
		}
	}

	now := time.Unix(10_000_000, 0)
	// Interval trigger, cap = 1: only one of the two due targets launches now.
	cfg := rescanDigestConfig{RescanEnabled: true, RescanIntervalHours: 24, RescanOnNewAssets: false,
		RescanMaxConcurrent: 1, RescanScanType: "domain_run"}
	st := rescanDigestState{Targets: map[string]rescanTargetState{}}
	if !runContinuousRescan(cfg, &st, now) {
		t.Fatal("expected a launch")
	}
	mu.Lock()
	n := len(launched)
	mu.Unlock()
	if n != 1 {
		t.Fatalf("concurrency cap=1 should launch exactly one, launched %d: %v", n, launched)
	}
	// paused.example.com must never appear.
	for _, l := range launched {
		if strings.Contains(l, "paused.example.com") {
			t.Fatalf("a paused target was re-scanned: %v", launched)
		}
	}

	// Next tick while that re-scan is still running: still capped at 1, and the
	// same target is not launched twice.
	runContinuousRescan(cfg, &st, now.Add(time.Minute))
	mu.Lock()
	n = len(launched)
	mu.Unlock()
	if n != 1 {
		t.Fatalf("cap held while one runs; launched %d: %v", n, launched)
	}

	// Raise the cap and finish the first re-scan: the second due target launches.
	for id := range nextStatus {
		_ = db.UpdateScanStatus(id, "completed")
	}
	cfg.RescanMaxConcurrent = 5
	runContinuousRescan(cfg, &st, now.Add(2*time.Minute))
	mu.Lock()
	n = len(launched)
	mu.Unlock()
	if n != 2 {
		t.Fatalf("second target should launch once a slot frees; launched %d: %v", n, launched)
	}
}

// TestRunContinuousRescanNewAsset: with the interval trigger off, a re-scan
// fires only once the monitor records a new asset, and then not again until the
// next new asset.
func TestRunContinuousRescanNewAsset(t *testing.T) {
	withTestDB(t)
	var mu sync.Mutex
	var launched int
	oldLaunch := rescanLaunchFn
	t.Cleanup(func() { rescanLaunchFn = oldLaunch })
	rescanLaunchFn = func(actor, typ, target, template, name string, args map[string]any) (string, string, error) {
		mu.Lock()
		launched++
		id := fmt.Sprintf("na-%d", launched)
		mu.Unlock()
		rec := &db.ScanRecord{ScanID: id, ScanType: typ, Target: target, Status: "completed",
			StartedAt: time.Now(), LastUpdate: time.Now()}
		_ = db.CreateScan(rec)
		return id, "started", nil
	}

	if err := db.AddSubdomainMonitorTarget("shop.example.com", 3600, 100, true, false); err != nil {
		t.Fatal(err)
	}
	targets, _ := db.ListSubdomainMonitorTargets()
	for _, tg := range targets {
		_ = db.SetSubdomainMonitorRunningStatus(tg.ID, true)
	}

	cfg := rescanDigestConfig{RescanEnabled: true, RescanIntervalHours: 0, RescanOnNewAssets: true,
		RescanMaxConcurrent: 5, RescanScanType: "domain_run"}
	st := rescanDigestState{Targets: map[string]rescanTargetState{}}
	// InsertMonitorChange stamps detected_at with the DB's own wall clock, so the
	// scheduler clock must track real time for the window comparison to hold.
	now := time.Now().UTC()

	// No monitor changes yet → nothing to re-scan for.
	runContinuousRescan(cfg, &st, now)
	if launched != 0 {
		t.Fatalf("no new asset should mean no re-scan, launched %d", launched)
	}

	// A new subdomain appears (detected_at = ~now, set by the DB).
	if err := db.InsertMonitorChange(&db.MonitorChange{TargetType: "subdomain", Domain: "shop.example.com",
		ChangeType: "new_subdomain"}); err != nil {
		t.Fatal(err)
	}
	runContinuousRescan(cfg, &st, now.Add(2*time.Minute))
	if launched != 1 {
		t.Fatalf("a new asset should trigger exactly one re-scan, launched %d", launched)
	}

	// No further changes → the trigger is consumed, no re-scan.
	runContinuousRescan(cfg, &st, now.Add(3*time.Minute))
	if launched != 1 {
		t.Fatalf("the consumed trigger must not re-fire, launched %d", launched)
	}
}

// TestRunPeriodicDigest: the first enabled tick baselines silently (no send),
// then a tick past the interval sends exactly one digest through the fake sink,
// built from the real DB rows — and no live network is touched.
func TestRunPeriodicDigest(t *testing.T) {
	withTestDB(t)
	var mu sync.Mutex
	var sent []string
	oldSend := rescanDigestSend
	t.Cleanup(func() { rescanDigestSend = oldSend })
	rescanDigestSend = func(msg string) error { mu.Lock(); sent = append(sent, msg); mu.Unlock(); return nil }

	cfg := rescanDigestConfig{DigestEnabled: true, DigestIntervalHours: 168}
	st := rescanDigestState{Targets: map[string]rescanTargetState{}}
	t0 := time.Unix(30_000_000, 0)

	// First tick: baseline the watermark, send nothing.
	if !runPeriodicDigest(cfg, &st, t0) {
		t.Fatal("first tick should baseline (state changed)")
	}
	if st.LastDigestUnix != t0.Unix() {
		t.Fatalf("watermark not baselined: %d", st.LastDigestUnix)
	}
	mu.Lock()
	if len(sent) != 0 {
		mu.Unlock()
		t.Fatalf("baseline must not send: %v", sent)
	}
	mu.Unlock()

	// Record something to report in the window after the baseline.
	if err := db.CreateFinding(&db.Finding{Title: "post-baseline bug", Host: "x.example.com",
		Severity: "high", Status: "discovered", FirstSeen: t0.Add(time.Hour).Unix(), FKey: "rd-1"}); err != nil {
		t.Fatal(err)
	}

	// Not yet due.
	if runPeriodicDigest(cfg, &st, t0.Add(24*time.Hour)) {
		t.Fatal("digest fired before the interval")
	}
	mu.Lock()
	early := len(sent)
	mu.Unlock()
	if early != 0 {
		t.Fatalf("no digest should be sent before the interval: %v", sent)
	}

	// Past the interval: one digest sent, naming the new finding; watermark advances.
	due := t0.Add(169 * time.Hour)
	if !runPeriodicDigest(cfg, &st, due) {
		t.Fatal("digest should fire once due")
	}
	mu.Lock()
	defer mu.Unlock()
	if len(sent) != 1 {
		t.Fatalf("exactly one digest expected, got %d", len(sent))
	}
	if !strings.Contains(sent[0], "post-baseline bug") || !strings.Contains(sent[0], "New findings:** 1") {
		t.Fatalf("digest missing the new finding: %q", sent[0])
	}
	if st.LastDigestUnix != due.Unix() {
		t.Fatalf("watermark did not advance after send: %d", st.LastDigestUnix)
	}
}

// TestRunPeriodicDigestRetriesOnSendFailure: a failed Discord delivery keeps
// the watermark so the window is retried, not lost.
func TestRunPeriodicDigestRetriesOnSendFailure(t *testing.T) {
	withTestDB(t)
	oldSend := rescanDigestSend
	t.Cleanup(func() { rescanDigestSend = oldSend })
	rescanDigestSend = func(string) error { return fmt.Errorf("discord down") }

	cfg := rescanDigestConfig{DigestEnabled: true, DigestIntervalHours: 168}
	t0 := time.Unix(40_000_000, 0)
	st := rescanDigestState{LastDigestUnix: t0.Unix(), Targets: map[string]rescanTargetState{}}
	due := t0.Add(169 * time.Hour)
	if runPeriodicDigest(cfg, &st, due) {
		t.Fatal("a failed send must report no state change")
	}
	if st.LastDigestUnix != t0.Unix() {
		t.Fatalf("watermark must be kept on failure for a retry, got %d", st.LastDigestUnix)
	}
}
