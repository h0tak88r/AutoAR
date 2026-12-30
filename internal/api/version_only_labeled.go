package api

// Version-only labeled pass — the one place a program's "accepts-version-only"
// label reaches into the pipeline.
//
// A version/banner-only template (compare_versions, Server/X-Powered-By/
// generator reads) is suppressed fleet-wide since v4.75.0: a version match is a
// false positive and OOS on most programs. But some programs pay for exactly
// that evidence on a serious CVE — FT paid High for a same-day PHP 8.4.26 RCE
// on version + reachability, no landed exploit. Those programs carry the
// accepts-version-only label; when such a template is watched, it runs as a
// TARGETED pass against ONLY those programs' scope hosts (High/Critical only,
// sandboxed, alert-only — nothing is ever auto-submitted). The global sweep
// stays suppressed for everyone else.

import (
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/logger"
	"github.com/h0tak88r/AutoAR/internal/utils"
)

// versionOnlyLabeledHostCap bounds the per-tick host set so a program with a
// huge corpus can't turn one CVE into a fleet-sized sweep.
const versionOnlyLabeledHostCap = 5000

// versionOnlyLabeledEnabled gates the labeled pass. It shares the race-pass
// switch — both are tiny, scoped, alert-only passes — and honors an explicit
// VERSION_ONLY_LABELED_PASS=off kill-switch without needing a redeploy.
func versionOnlyLabeledEnabled() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("VERSION_ONLY_LABELED_PASS"))) {
	case "off", "false", "0", "no":
		return false
	}
	return racePassEnabled()
}

// versionOnlyBlockedForLabeled reports whether t is a template the labeled pass
// should run: statically safe, version/banner-only (hence fleet-suppressed) and
// High/Critical. Callers have already confirmed it passed nucleiWatchRunnable.
func versionOnlyBlockedForLabeled(t pdcpTemplate) bool {
	if strings.TrimSpace(t.Raw) == "" {
		return false
	}
	if nucleiTemplateUnsafeReason(t.Raw) != "" {
		return false // unsafe is a hard no — a label never overrides sandbox safety
	}
	if templateVersionOnlyReason(t.Raw) == "" {
		return false // not version-only → the normal sweep already handles it
	}
	switch strings.ToLower(strings.TrimSpace(t.Severity)) {
	case "high", "critical":
		return true
	}
	return false
}

// stripToHost reduces a scope asset to a bare host ("" when it is a wildcard or
// otherwise not a concrete scannable host).
func stripToHost(a string) string {
	a = strings.ToLower(strings.TrimSpace(a))
	a = strings.TrimPrefix(strings.TrimPrefix(a, "https://"), "http://")
	if i := strings.IndexAny(a, "/?#@:"); i >= 0 {
		a = a[:i]
	}
	a = strings.TrimSuffix(a, ".")
	if a == "" || strings.ContainsAny(a, "* ") || !strings.Contains(a, ".") {
		return ""
	}
	return a
}

// versionOnlyLabeledScope unions the scannable hosts of every program labeled
// accepts-version-only: each program's concrete in-scope hosts plus the
// discovered corpus subdomains under its scope roots (a wildcard can't be
// scanned directly). Returns the deduped, capped host list and the programs
// (for the alert). Empty host list → no labeled programs or nothing discovered.
func versionOnlyLabeledScope() (hosts []string, programs []db.ProgramIntel) {
	labeled, err := db.ProgramsWithLabel(db.LabelAcceptsVersionOnly)
	if err != nil || len(labeled) == 0 {
		return nil, nil
	}
	seen := map[string]bool{}
	add := func(h string) bool {
		if h == "" || seen[h] || len(hosts) >= versionOnlyLabeledHostCap {
			return len(hosts) < versionOnlyLabeledHostCap
		}
		seen[h] = true
		hosts = append(hosts, h)
		return true
	}
	for _, pi := range labeled {
		_, assets := programScopeAssets(pi.Platform, pi.Program) // web assets only: app-store URLs are not hosts
		if len(assets) == 0 {
			continue
		}
		// Concrete host assets scan directly.
		for _, a := range assets {
			_ = add(stripToHost(a))
		}
		// Wildcard / root assets expand to the discovered corpus subdomains.
		for _, root := range programScopeRoots(assets) {
			subs, err := db.ListSubdomains(root)
			if err != nil {
				continue
			}
			for _, s := range subs {
				if !add(stripToHost(s)) {
					break
				}
			}
		}
		if len(hosts) >= versionOnlyLabeledHostCap {
			break
		}
	}
	return hosts, labeled
}

// versionOnlyLabeledPass runs the given version-only templates against the
// labeled programs' hosts as targeted passes. Called from the watcher for the
// templates it would otherwise drop. No-op when disabled, when there are no
// labeled programs, or when none of their hosts are known yet.
func versionOnlyLabeledPass(templates []pdcpTemplate) {
	if !versionOnlyLabeledEnabled() || len(templates) == 0 {
		return
	}
	hosts, programs := versionOnlyLabeledScope()
	if len(hosts) == 0 {
		names := make([]string, 0, len(templates))
		for _, t := range templates {
			names = append(names, t.ID)
		}
		logger.GetLogger().Infof("[VERSION-ONLY-LABELED] %d version-only template(s) (%s) but no accepts-version-only program has known hosts — skipped",
			len(templates), strings.Join(names, ", "))
		return
	}
	progNames := make([]string, 0, len(programs))
	for _, p := range programs {
		progNames = append(progNames, firstNonEmptyStr(p.ProgramName, p.Program))
	}
	ran := racePassRan()
	for _, t := range templates {
		// A batch that waits behind a sweep comes back on every tick.
		rev := "labeled:" + nucleiTemplateRevKey(t.ID, t.Raw)
		if _, done := ran[rev]; done {
			continue
		}
		racePassMarkRan(rev)
		cve := racePassCVE(t)
		scanID := fmt.Sprintf("vo-labeled-%s-%s", time.Now().Format("20060102150405"), generateScanID(nil)[:8])
		name := firstNonEmptyStr(strings.TrimSpace(cve), nucleiTemplateTitle(t.Raw), t.ID)
		spec := targetedPassSpec{
			ScanID:      scanID,
			CVE:         cve,
			Raw:         t.Raw,
			FileName:    strings.ToLower(firstNonEmptyStr(cve, "template")) + ".yaml",
			Hosts:       hosts,
			Threads:     25,
			Timeout:     pocdayPassTimeout,
			Actor:       "system",
			Name:        "version-only · " + name,
			Description: "accepts-version-only labeled pass across " + strings.Join(progNames, ", "),
		}
		utils.SendDiscordText("cves_runs", fmt.Sprintf(
			"[LABELED] **accepts-version-only pass** — version-only **%s** is fleet-suppressed, but %d labeled program(s) pay for it: running `%s` against %d scope host(s) of %s (scan `%s`)…",
			firstNonEmptyStr(cve, t.ID), len(programs), t.ID, len(hosts), strings.Join(progNames, ", "), scanID))
		logger.GetLogger().Infof("[VERSION-ONLY-LABELED] %s: targeted pass over %d host(s) of %d labeled program(s)", t.ID, len(hosts), len(programs))
		utils.SafeGo("version-only-labeled:"+scanID, func() { runTargetedPassFn(spec) })
	}
}
