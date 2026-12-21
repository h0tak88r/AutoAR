package api

// bulk_scan: run the docker exposure scan across every in-scope, non-paused
// target of a whole platform at once. It is a thin orchestrator over the normal
// run_scan path — it resolves the platform's targets from the synced scope
// inventory, gates each through scope_check (triageScopeFor), and enqueues one
// docker scan per distinct in-scope root domain via mcpLaunchScan. Because every
// scan rides the ordinary launch path, they all share the scan-slot pool / queue
// (AUTOAR_MAX_CONCURRENT_SCANS); bulk_scan never starts a scan itself, spins up
// no goroutines of its own, and launches nothing in parallel beyond what the
// queue already allows. A per-call batch cap (bulkScanMaxTargets) bounds how many
// scans one call may enqueue so a single call can never flood the queue, however
// many targets a platform has.

import (
	"fmt"
	"sort"
	"strings"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/utils"
)

// bulkScanMaxTargets caps how many docker scans ONE bulk_scan call enqueues.
// It is a second, call-level guard distinct from the scan-slot pool: the pool
// limits how many of the enqueued scans run at once, this limits how many the
// batch adds to the queue in the first place. A var so tests can shrink it.
var bulkScanMaxTargets = 100

// bulkScanPlatforms is the accepted platform list, for the tool schema and the
// unknown-platform error.
var bulkScanPlatforms = []string{
	"cantina", "hackerone (h1)", "bugcrowd (bc)", "yeswehack (ywh)",
	"intigriti (it)", "bizone", "immunefi", "sa",
}

// bulkScanPlatformCode maps a platform name or code the caller typed to the
// scope-inventory platform code bulk_scan groups targets by. "" for an unknown
// one.
func bulkScanPlatformCode(s string) string {
	switch strings.ToLower(strings.ReplaceAll(strings.TrimSpace(s), " ", "")) {
	case "hackerone", "h1":
		return "h1"
	case "bugcrowd", "bc":
		return "bc"
	case "intigriti", "it":
		return "it"
	case "yeswehack", "ywh":
		return "ywh"
	case "cantina", "ct":
		return "cantina"
	case "bizone", "bi.zone":
		return "bizone"
	case "immunefi":
		return "immunefi"
	case "bugbounty.sa", "sa":
		return "sa"
	}
	return ""
}

// bulkScanScopeHost reduces a web scope asset to a host that scope_check can
// resolve. A wildcard (*.example.com) is not covered at its own apex, so a
// probe label is prepended; otherwise the asset's own host is used.
func bulkScanScopeHost(asset string) string {
	h := utils.HostOf(asset)
	if h == "" {
		return ""
	}
	if rest := strings.TrimPrefix(h, "*."); rest != h {
		h = "scopecheck." + rest
	}
	return h
}

// mcpBulkScan enqueues a docker scan for every in-scope, non-paused root domain
// of a platform (optionally one program). role picks the scan initiator exactly
// as run_scan does, so a member's batch is attributed to the member token.
func mcpBulkScan(role string, args map[string]any) map[string]any {
	getStr := func(k string) string { s, _ := args[k].(string); return strings.TrimSpace(s) }

	code := bulkScanPlatformCode(getStr("platform"))
	if code == "" {
		return mcpErr(fmt.Errorf("bulk_scan: unknown platform %q — use one of: %s",
			getStr("platform"), strings.Join(bulkScanPlatforms, ", ")))
	}
	handle := strings.ToLower(firstNonEmptyStr(getStr("program"), getStr("handle")))

	// Candidate targets: the platform's in-scope, present, web assets from the
	// synced scope inventory (one program when a handle is given, else all).
	var assets []db.ProgramScopeAsset
	if handle != "" {
		inv, err := db.ListProgramInScopeAssets(code, handle)
		if err != nil {
			return mcpErr(err)
		}
		for _, a := range inv {
			if db.NormalizeProgramAssetType(a.AssetType) == db.ProgramAssetWeb {
				assets = append(assets, a)
			}
		}
	} else {
		page, err := db.ListProgramScopeInventory(db.ProgramScopeAssetFilter{
			Platform: code, Scope: "in", Type: db.ProgramAssetWeb, Present: "current", Limit: 500,
		})
		if err != nil {
			return mcpErr(err)
		}
		assets = page.Assets
	}

	// Per-call batch cap; limit may only lower it, never raise it.
	batchCap := bulkScanMaxTargets
	if n, ok := args["limit"].(float64); ok && int(n) > 0 && int(n) < batchCap {
		batchCap = int(n)
	}
	noVerify, _ := args["no_verify"].(bool)

	// One scan per distinct in-scope root domain, each confirmed through
	// scope_check so out-of-scope/excluded and paused/closed programs are skipped.
	var skippedPaused, skippedOut, skippedUnknown int
	seen := map[string]bool{}
	var targets []string
	for _, a := range assets {
		sh := bulkScanScopeHost(a.Asset)
		if sh == "" {
			continue
		}
		tgt := utils.RootDomain(sh)
		if tgt == "" || seen[tgt] {
			continue
		}
		switch triageScopeFor(sh).Status {
		case "in":
			seen[tgt] = true
			targets = append(targets, tgt)
		case "paused":
			skippedPaused++
		case "out":
			skippedOut++
		default:
			skippedUnknown++
		}
	}
	sort.Strings(targets)

	notEnqueuedCapped := 0
	if len(targets) > batchCap {
		notEnqueuedCapped = len(targets) - batchCap
		targets = targets[:batchCap]
	}

	// Enqueue through the ordinary run_scan path — the queue serializes them.
	var scanIDs []string
	var failed []string
	for _, tgt := range targets {
		dargs := map[string]any{}
		if noVerify {
			dargs["no_verify"] = true
		}
		id, _, err := mcpLaunchScan(role, "docker", tgt, "", "bulk docker — "+tgt, dargs)
		if err != nil {
			failed = append(failed, tgt+": "+err.Error())
			continue
		}
		scanIDs = append(scanIDs, id)
	}

	if notEnqueuedCapped > 0 {
		_ = db.CreateNotification(db.Notification{
			Kind:  "bulk_scan",
			Title: fmt.Sprintf("Bulk docker scan capped for %s", code),
			Body: fmt.Sprintf("Enqueued %d docker scan(s) (batch cap %d); %d more in-scope target(s) were not enqueued — narrow with program, or run bulk_scan again.",
				len(scanIDs), batchCap, notEnqueuedCapped),
			Link: "/scans",
		})
	}

	res := map[string]any{
		"platform":             code,
		"scan_type":            "docker",
		"enqueued":             len(scanIDs),
		"scan_ids":             scanIDs,
		"concurrency_limit":    scanSlots.Limit(),
		"skipped_paused":       skippedPaused,
		"skipped_out_of_scope": skippedOut,
		"skipped_unknown":      skippedUnknown,
	}
	if handle != "" {
		res["program"] = handle
	}
	if notEnqueuedCapped > 0 {
		res["not_enqueued_capped"] = notEnqueuedCapped
		res["batch_cap"] = batchCap
	}
	if len(failed) > 0 {
		res["failed"] = failed
	}

	switch {
	case len(scanIDs) == 0 && len(failed) == 0:
		res["note"] = "no in-scope, non-paused web targets found for platform " + code +
			" — check that its scope is synced, or pass a program handle"
	case notEnqueuedCapped > 0:
		res["note"] = fmt.Sprintf("enqueued %d docker scan(s); they share the scan queue (concurrency %d). %d more target(s) hit the per-call cap (%d) — run bulk_scan again or pass program to narrow it",
			len(scanIDs), scanSlots.Limit(), notEnqueuedCapped, batchCap)
	default:
		res["note"] = fmt.Sprintf("enqueued %d docker scan(s); they share the scan queue (concurrency %d), so no more than that run at once",
			len(scanIDs), scanSlots.Limit())
	}
	return mcpText(mcpJSON(res))
}
