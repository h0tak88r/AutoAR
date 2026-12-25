package api

// Removing CVEs from the CVE Radar page. A removed CVE is final: the radar
// does not track or alert it again, PoC-day does not scan it, and it leaves the
// approval list and the table. The Removed filter lists it, and Restore brings
// all of it back: a run that was waiting for approval waits again. A CVE that
// somebody called a false positive (cve_detail.go) is off the radar the same
// way. Members remove and restore too (see memberAdminOnlyPrefixes).

import (
	"fmt"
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
	if f.Kind == db.CVEFlagRemoved {
		note = "removed"
	}
	if f.FlaggedBy != "" {
		note += " by " + f.FlaggedBy
	}
	if f.Reason != "" {
		note += ": " + f.Reason
	}
	return note + " (restore it to scan it)"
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

// cveRemoveMax bounds one request; a page of the table holds 100.
const cveRemoveMax = 500

// cveIDList cleans a list of CVE ids; a bad one refuses the whole list.
func cveIDList(ids []string) ([]string, error) {
	out := make([]string, 0, len(ids))
	seen := map[string]bool{}
	for _, id := range ids {
		id = strings.ToUpper(strings.TrimSpace(id))
		if m := cveIDRE.FindString(id); m == "" || m != id {
			return nil, fmt.Errorf("%q is not a CVE id", clipText(id, 40))
		}
		if !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	if len(out) == 0 || len(out) > cveRemoveMax {
		return nil, fmt.Errorf("send 1 to %d CVE ids", cveRemoveMax)
	}
	return out, nil
}

// POST /api/cves/remove {"cves": ["CVE-..."], "reason": "..."}
func apiRemoveCVEs(c *gin.Context) {
	var body struct {
		CVEs   []string `json:"cves"`
		Reason string   `json:"reason"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "send {cves, reason}"})
		return
	}
	ids, err := cveIDList(body.CVEs)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	n, err := db.RemoveCVEs(ids, body.Reason, firstNonEmptyStr(currentUsername(c), "dashboard"))
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error(), "removed": n})
		return
	}
	audit(c, "cve.remove", cveListName(ids), clipText(strings.TrimSpace(strings.Join(ids, " ")+" "+body.Reason), 1000))
	c.JSON(http.StatusOK, gin.H{"removed": n})
}

// POST /api/cves/restore {"cves": ["CVE-..."]}
func apiRestoreCVEs(c *gin.Context) {
	var body struct {
		CVEs []string `json:"cves"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "send {cves}"})
		return
	}
	ids, err := cveIDList(body.CVEs)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	n, err := restoreCVEs(ids)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error(), "restored": n})
		return
	}
	audit(c, "cve.restore", cveListName(ids), clipText(strings.Join(ids, " "), 1000))
	c.JSON(http.StatusOK, gin.H{"restored": n})
}

func restoreCVEs(ids []string) (int, error) {
	n := 0
	for _, id := range ids {
		had, err := db.UnflagCVE(id)
		if err != nil {
			return n, err
		}
		if had {
			n++
		}
	}
	return n, nil
}

func cveListName(ids []string) string {
	if len(ids) == 1 {
		return ids[0]
	}
	return fmt.Sprintf("%d CVEs", len(ids))
}
