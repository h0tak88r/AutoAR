package bbcatalog

// bugbounty.sa catalog refresh, on its own.
//
// A sync of every source takes the better part of an hour. The bugbounty.sa
// source is one Notion request, so it can be refreshed on demand, in-process,
// from a button or an MCP call — without waiting for a full sync.
//
// It writes through the same guarded replaceSource the full sync uses, so the
// shrink guard (never replace a source with nothing, or with under half its
// programs) protects it identically.

import (
	"context"
	"fmt"
	"strings"

	"github.com/h0tak88r/AutoAR/internal/bbsa"
	"github.com/h0tak88r/AutoAR/internal/db"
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
	storeBBSA(progs, &res)
	out.Programs = res.Programs
	out.Domains = res.Domains
	out.Errors = res.Errors
	logger.GetLogger().Infof("[CATALOG] %s refresh: %d programs, %d domains, %d mobile asset(s), %d unsupported entry(ies), %d row(s) skipped, %d error(s)",
		bbsa.PlatformName, out.Programs, out.Domains, out.MobileAssets, out.Unsupported, out.SkippedRows, len(out.Errors))
	return out, nil
}

// storeBBSA replaces the bugbounty.sa programs, in the catalog and in the
// inventory, where a program that left the database has its assets marked removed.
func storeBBSA(progs []bbsa.Program, res *SyncResult) {
	list := bbsa.CatalogPrograms(progs)
	if !replaceSource(bbsa.CatalogSource, list, res) {
		return
	}
	gone, err := db.ProgramScopeReads(bbsa.CatalogSource)
	if err != nil {
		res.fail("%s: %v", bbsa.CatalogSource, err)
		return
	}
	store := func(handle string, assets []db.ProgramScopeAsset) {
		if err := db.ReplaceProgramScopeFor(bbsa.CatalogSource, handle, assets); err != nil {
			res.fail("%s %s: %v", bbsa.CatalogSource, handle, err)
		}
	}
	for i, p := range progs {
		delete(gone, strings.ToLower(p.Handle))
		var assets []db.ProgramScopeAsset
		add := func(asset, typ string) {
			assets = append(assets, db.ProgramScopeAsset{ProgramName: list[i].Program.Company, ProgramURL: p.URL,
				Asset: asset, AssetType: typ, InScope: true})
		}
		for _, h := range p.Hosts {
			add(h, "url")
		}
		for _, m := range p.MobileAssets {
			add(m, bbsa.MobileAssetType(m))
		}
		for _, u := range p.Unrepresentable {
			add(u, "other")
		}
		store(p.Handle, assets)
	}
	for handle := range gone {
		store(handle, nil)
	}
}
