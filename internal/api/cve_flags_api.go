package api

// False-positive flags on the CVE Radar page. Flagging a CVE (false positive
// or not valid, with an optional reason) stops the radar alerting it and
// PoC-day scanning it, takes it off the approval list, and hides it from the
// radar table unless the Flagged filter asks for it. Unflagging restores all
// of it: a run that was waiting for approval waits again. Members flag and
// unflag too (see memberAdminOnlyPrefixes).

import (
	"errors"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/logger"
)

// cveFlagOf returns a CVE's flag, nil when it has none (or the read failed).
func cveFlagOf(cve string) *db.CVEFlag {
	f, err := db.GetCVEFlag(cve)
	if err != nil {
		logger.GetLogger().Infof("[CVE-FLAG] %s: flag read failed: %v", cve, err)
		return nil
	}
	return f
}

// cveFlagNote says why a flagged CVE is not scanned.
func cveFlagNote(f *db.CVEFlag) string {
	if f == nil {
		return ""
	}
	note := "flagged as " + db.CVEFlagLabel(f.Kind)
	if f.FlaggedBy != "" {
		note += " by " + f.FlaggedBy
	}
	if f.Reason != "" {
		note += ": " + f.Reason
	}
	return note + " (unflag it to scan it)"
}

// flaggedCVESet is every flagged CVE; nil (nothing filtered) when the read
// fails, so a flag-table hiccup never stops the radar.
func flaggedCVESet() map[string]bool {
	set, err := db.FlaggedCVEIDs()
	if err != nil {
		logger.GetLogger().Infof("[CVE-FLAG] flagged set unavailable: %v", err)
		return nil
	}
	return set
}

// POST /api/cves/:id/flag {"kind": "false_positive" | "invalid", "reason": "..."}
func apiFlagCVE(c *gin.Context) {
	id := strings.ToUpper(strings.TrimSpace(c.Param("id")))
	var body struct {
		Kind   string `json:"kind"`
		Reason string `json:"reason"`
	}
	if c.Request.ContentLength != 0 {
		if err := c.ShouldBindJSON(&body); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "send {kind, reason}"})
			return
		}
	}
	kind := db.NormalizeCVEFlagKind(body.Kind)
	if kind == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "kind must be false_positive or invalid"})
		return
	}
	f, err := db.FlagCVE(id, kind, body.Reason, firstNonEmptyStr(currentUsername(c), "dashboard"))
	if err != nil {
		if errors.Is(err, db.ErrCVENotFound) {
			c.JSON(http.StatusNotFound, gin.H{"error": id + " is not tracked by the radar"})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	audit(c, "cve.flag", id, strings.TrimSpace(db.CVEFlagLabel(f.Kind)+" "+f.Reason))
	c.JSON(http.StatusOK, gin.H{"cve_id": id, "flag": f})
}

// DELETE /api/cves/:id/flag — the CVE is scanned and alerted again.
func apiUnflagCVE(c *gin.Context) {
	id := strings.ToUpper(strings.TrimSpace(c.Param("id")))
	had, err := db.UnflagCVE(id)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if had {
		audit(c, "cve.unflag", id, "")
	}
	c.JSON(http.StatusOK, gin.H{"cve_id": id, "unflagged": had})
}
