package api

import (
	"fmt"
	"log"
	"net/http"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/h0tak88r/AutoAR/internal/db"
)

// apiListProgramAssets serves the normalized cross-account asset inventory.
// Registration is admin-only because rows include private-program account
// visibility and out-of-scope assets.
func apiListProgramAssets(c *gin.Context) {
	filter := db.ProgramScopeAssetFilter{
		Platform: strings.ToLower(strings.TrimSpace(c.Query("platform"))),
		Scope:    strings.ToLower(strings.TrimSpace(c.DefaultQuery("scope", "all"))),
		Type:     strings.ToLower(strings.TrimSpace(c.Query("type"))),
		Query:    strings.TrimSpace(c.Query("q")),
		Account:  strings.TrimSpace(c.Query("account")),
		Present:  strings.ToLower(strings.TrimSpace(c.DefaultQuery("present", "current"))),
		Limit:    100,
	}
	switch filter.Scope {
	case "all", "in", "out":
	default:
		programAssetQueryError(c, "scope must be all, in, or out")
		return
	}
	switch filter.Present {
	case "current", "removed", "all":
	default:
		programAssetQueryError(c, "present must be current, removed, or all")
		return
	}
	if filter.Type != "" && !db.IsProgramAssetClass(filter.Type) {
		programAssetQueryError(c, "unknown normalized asset type")
		return
	}
	if raw := strings.TrimSpace(c.Query("limit")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 {
			programAssetQueryError(c, "limit must be a positive integer")
			return
		}
		filter.Limit = n
	}
	if filter.Limit > 500 {
		filter.Limit = 500
	}
	if raw := strings.TrimSpace(c.Query("offset")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 0 {
			programAssetQueryError(c, "offset must be a non-negative integer")
			return
		}
		filter.Offset = n
	}
	page, err := db.ListProgramScopeInventory(filter)
	if err != nil {
		log.Printf("[ERROR] list program assets: %v", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to list program assets"})
		return
	}
	c.JSON(http.StatusOK, page)
}

func programAssetQueryError(c *gin.Context, message string) {
	c.JSON(http.StatusBadRequest, gin.H{"error": fmt.Sprintf("invalid program asset query: %s", message)})
}
