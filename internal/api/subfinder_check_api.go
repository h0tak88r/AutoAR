package api

import (
	"context"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/h0tak88r/AutoAR/internal/scanner/subdomains"
)

// subfinderCheckAll is a seam for tests.
var subfinderCheckAll = subdomains.CheckAll

// apiCheckSubfinderKeys answers POST /api/settings/subfinder-keys/check: it
// checks the stored keys of the named sources (or of the sources the named env
// vars feed; every configured source when both are empty) right now, stores the
// verdicts for the provider-health panel and returns them. Keys come back
// masked to their last four characters.
func apiCheckSubfinderKeys(c *gin.Context) {
	var body struct {
		Sources []string `json:"sources"`
		Envs    []string `json:"envs"`
	}
	_ = c.ShouldBindJSON(&body)
	only := map[string]bool{}
	for _, s := range body.Sources {
		only[s] = true
	}
	if len(body.Envs) > 0 {
		pm := subdomains.ProviderMap()
		for _, e := range body.Envs {
			switch {
			case pm[e] != "":
				only[pm[e]] = true
			case e == "SHODAN_API_KEYS" || e == "SHODAN_API_KEY":
				only["shodan"] = true
			case e == "INTELX_HOST":
				only["intelx"] = true
			}
		}
		if len(only) == 0 {
			c.JSON(http.StatusBadRequest, gin.H{"error": "none of those fields feeds a subfinder source"})
			return
		}
	}
	// Also when the page is closed meanwhile: the verdicts are for the next visit too.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(c.Request.Context()), 90*time.Second)
	defer cancel()
	checks, err := subfinderCheckAll(ctx, only)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	subdomains.SaveSourceChecks(checks)
	c.JSON(http.StatusOK, gin.H{"checks": checks, "domain": subdomains.ProbeDomain})
}
