package bbcatalog

// bugbounty.sa catalog refresh, on its own.
//
// Sync() rebuilds every source and takes the better part of an hour on a full
// account set; it also has to run in a child process because bbscope
// log.Fatal()s. The bugbounty.sa source needs neither: it is one Notion
// request with no bbscope anywhere near it, so it can be refreshed on demand,
// in-process, from a button or an MCP call — without waiting for, or risking,
// a full sync.
//
// It writes through the same guarded replaceSource the full sync uses, so the
// shrink guard (never replace a source with nothing, or with under half its
// programs) protects it identically.

import (
	"context"
	"fmt"

	"github.com/h0tak88r/AutoAR/internal/bbsa"
	"github.com/h0tak88r/AutoAR/internal/logger"
)

// BBSAResult is what one bugbounty.sa refresh did.
type BBSAResult struct {
	// Programs and Domains are what landed in the catalog.
	Programs int `json:"programs"`
	Domains  int `json:"domains"`
	// MobileAssets and Unsupported are scope entries that are real but cannot
	// be catalog keys — app-store apps, and wildcards inside a label. Reported
	// so the count never looks like silent data loss.
	MobileAssets int `json:"mobile_assets"`
	Unsupported  int `json:"unsupported"`
	// SkippedRows is Notion rows that are not bugbounty.sa programs (another
	// platform, or no name).
	SkippedRows int      `json:"skipped_rows"`
	Errors      []string `json:"errors,omitempty"`
}

// RefreshBBSA re-reads the Notion database and replaces the bugbounty.sa
// catalog source with what it says.
func RefreshBBSA(ctx context.Context) (BBSAResult, error) {
	var out BBSAResult
	if !bbsa.Configured() {
		return out, bbsa.ErrNotConfigured
	}
	progs, skipped, err := bbsa.FetchPrograms(ctx)
	if err != nil {
		return out, err
	}
	out.SkippedRows = skipped
	if len(progs) == 0 {
		return out, fmt.Errorf("the Notion database returned no %s programs (%d row(s) are on another platform or unnamed)", bbsa.PlatformName, skipped)
	}
	for _, p := range progs {
		out.MobileAssets += len(p.MobileAssets)
		out.Unsupported += len(p.Unrepresentable)
	}

	res := SyncResult{Sources: map[string]int{}}
	replaceSource(bbsa.CatalogSource, bbsa.CatalogPrograms(progs), &res)
	out.Programs = res.Programs
	out.Domains = res.Domains
	out.Errors = res.Errors
	logger.GetLogger().Infof("[CATALOG] %s refresh: %d programs, %d domains, %d mobile asset(s), %d unsupported entry(ies), %d row(s) skipped, %d error(s)",
		bbsa.PlatformName, out.Programs, out.Domains, out.MobileAssets, out.Unsupported, out.SkippedRows, len(out.Errors))
	return out, nil
}
