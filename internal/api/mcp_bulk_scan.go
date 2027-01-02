package api

// bulk_scan: the docker exposure scan over every program of a platform, or of all, as one
// scan (docker_sweep.go). It used to start one scan per domain, at most 100 a call, and
// each call started the same ones again.

import (
	"fmt"
	"strings"

	"github.com/h0tak88r/AutoAR/internal/utils"
)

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

// mcpBulkScan starts the docker scan over every in-scope domain of every program, of one
// platform or of one program: one scan. role picks the scan initiator as run_scan does.
func mcpBulkScan(role string, args map[string]any) map[string]any {
	sweep := map[string]any{"corpus": true}
	for _, k := range []string{"platform", "program", "no_verify"} {
		if v, ok := args[k]; ok {
			sweep[k] = v
		}
	}
	if argStr(sweep, "program") == "" {
		if h := argStr(args, "handle"); h != "" {
			sweep["program"] = h
		}
	}
	id, msg, err := mcpLaunchScan(role, "docker", "", "", "", sweep)
	if err != nil {
		return mcpErr(fmt.Errorf("bulk_scan: %w", err))
	}
	return mcpText(mcpJSON(map[string]any{
		"scan_id": id, "scan_type": "docker", "message": msg,
		"note": "One scan that goes through every in-scope domain of the programs that are not paused; do not call this again for the rest. " +
			"Its log says how many domains it has, scan_detail how many are done. It pauses, resumes and goes on after a restart.",
	}))
}
