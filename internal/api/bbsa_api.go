package api

// bugbounty.sa program refresh, over HTTP and over MCP.
//
// The platform has no API, so "refresh the programs" means "re-read the
// operator's Notion database". That is one request, so it runs in-process and
// returns the result synchronously rather than going through the background
// catalog sync.

import (
	"context"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/h0tak88r/AutoAR/internal/bbcatalog"
	"github.com/h0tak88r/AutoAR/internal/bbsa"
	"github.com/h0tak88r/AutoAR/internal/db"
)

// bbsaRefreshTimeout bounds a refresh: a Notion read plus the catalog write.
const bbsaRefreshTimeout = 2 * time.Minute

// refreshBBSAPrograms re-reads Notion, replaces the catalog source, and drops
// the caches that would otherwise keep serving the old program list.
func refreshBBSAPrograms(ctx context.Context) (bbcatalog.BBSAResult, error) {
	res, err := bbcatalog.RefreshBBSA(ctx)
	if err != nil {
		return res, err
	}
	// A finding's host → program lookup is memoized for 30 minutes, and the
	// Programs page serves a 2-hour payload; without these the programs just
	// imported stay invisible for that long.
	invalidateHostProgramCache()
	refreshProgramsCacheAsync()
	return res, nil
}

// bbsaRefreshPayload is the shared response shape, so the dashboard and an
// agent read the same numbers.
func bbsaRefreshPayload(res bbcatalog.BBSAResult) map[string]any {
	out := map[string]any{
		"platform":      bbsa.Platform,
		"platform_name": bbsa.PlatformName,
		"source":        bbsa.CatalogSource,
		"programs":      res.Programs,
		"scope_hosts":   res.Domains,
		"mobile_assets": res.MobileAssets,
		"skipped_rows":  res.SkippedRows,
	}
	if res.Unsupported > 0 {
		out["unsupported_scope_entries"] = res.Unsupported
		out["unsupported_note"] = "scope entries with a wildcard inside a label (e.g. \"*-sa-dev-*.example.com\"). The catalog has no pattern form and widening them would claim scope the program never published, so they are kept on the program but match no host."
	}
	if len(res.Errors) > 0 {
		out["errors"] = res.Errors
	}
	return out
}

// POST /api/programs/sa/refresh — re-import from Notion now.
func apiRefreshBBSAPrograms(c *gin.Context) {
	ctx, cancel := context.WithTimeout(c.Request.Context(), bbsaRefreshTimeout)
	defer cancel()
	res, err := refreshBBSAPrograms(ctx)
	if err != nil {
		status := http.StatusBadGateway
		if err == bbsa.ErrNotConfigured {
			status = http.StatusBadRequest
		}
		c.JSON(status, gin.H{"error": err.Error()})
		return
	}
	audit(c, "programs.sa.refresh", bbsa.PlatformName, "")
	c.JSON(http.StatusOK, bbsaRefreshPayload(res))
}

// GET /api/programs/sa — the imported programs as the catalog holds them, so
// the dashboard can show what the last refresh produced without re-reading
// Notion.
func apiListBBSAPrograms(c *gin.Context) {
	rows, err := db.CatalogProgramsOfSource(bbsa.CatalogSource)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"platform":      bbsa.Platform,
		"platform_name": bbsa.PlatformName,
		"configured":    bbsa.Configured(),
		"programs":      rows,
	})
}
