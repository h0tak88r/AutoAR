package api

import (
	"net/http"
	"slices"

	"github.com/gin-gonic/gin"

	"github.com/h0tak88r/AutoAR/internal/db"
)

// Scan visibility (owner directive, v5.59.0): every signed-in user reads every
// scan, system-initiated ones included, except an admin's private scans, which
// do not exist for a non-admin (404, like a missing scan). Changing a scan —
// stop, pause, resume, rescan, edit, delete — stays with the member who
// started it; an admin controls every scan.

// scanVisible reports whether the requesting user may read one scan record.
// Admin: always. Otherwise any scan that is not private (fails closed).
func scanVisible(c *gin.Context, rec *db.ScanRecord) bool {
	if requestIsAdmin(c) {
		return true
	}
	return rec != nil && !db.IsScanPrivate(rec.ScanID)
}

// scanControllable reports whether the requesting user may change one scan:
// an admin any scan, a member only a non-private scan they started.
func scanControllable(c *gin.Context, rec *db.ScanRecord) bool {
	if requestIsAdmin(c) {
		return true
	}
	return rec != nil && !db.IsScanPrivate(rec.ScanID)
}

// memberDropPrivateScans removes private scans from ids for a non-admin: a
// member's bulk delete or clear-all never reaches the admin's private scans.
// On a lookup error it answers 500 and returns ok=false (fail closed).
func memberDropPrivateScans(c *gin.Context, ids []string) ([]string, bool) {
	if requestIsAdmin(c) {
		return ids, true
	}
	priv, err := db.PrivateScanIDs()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "could not check private scans"})
		return nil, false
	}
	return slices.DeleteFunc(ids, func(id string) bool { return priv[id] }), true
}

// scanGate wraps scan handlers with the visibility rule. It accepts both
// /api/scans/:id and the legacy /scan/:scan_id routes. A read (GET/HEAD) needs
// a visible scan; any other method needs a scan the caller controls. A
// private or missing scan is 404; another user's scan is 403 for a change.
func scanGate(h gin.HandlerFunc) gin.HandlerFunc {
	return func(c *gin.Context) {
		id := c.Param("id")
		if id == "" {
			id = c.Param("scan_id")
		}
		if id == "" || requestIsAdmin(c) {
			h(c)
			return
		}
		read := c.Request != nil && (c.Request.Method == http.MethodGet || c.Request.Method == http.MethodHead)
		rec, err := db.GetScan(id)
		if err != nil && !read && pendingScanOwnedBy(c, id) {
			// The dashboard names a scan right after launching it, which can
			// beat the runner writing the row; the launcher may do that.
			h(c)
			return
		}
		if err != nil || !scanVisible(c, rec) {
			c.AbortWithStatusJSON(http.StatusNotFound, gin.H{"error": "scan not found"})
			return
		}
		if !read && !scanControllable(c, rec) {
			c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": "only the user who started this scan (or an admin) can change it"})
			return
		}
		h(c)
	}
}

// pendingScanOwnedBy reports whether a scan the caller just launched (its DB
// row not written yet) was started by the caller and is not private.
func pendingScanOwnedBy(c *gin.Context, id string) bool {
	u := currentUsername(c)
	by, ok := peekScanInitiator(id)
	return ok && u != "" && by == u && !db.IsScanPrivate(id)
}

// filterScansForViewer drops the rows a non-admin may not see (private scans)
// and returns the kept slice. Admins get every row, private scans marked. On a
// lookup error a non-admin gets nothing (fail closed).
func filterScansForViewer(c *gin.Context, scans []*db.ScanRecord) []*db.ScanRecord {
	priv, err := db.PrivateScanIDs()
	if requestIsAdmin(c) {
		for _, s := range scans {
			if s != nil && priv[s.ScanID] {
				s.Private = true
			}
		}
		return scans
	}
	kept := make([]*db.ScanRecord, 0, len(scans))
	if err != nil {
		return kept // fail closed
	}
	for _, s := range scans {
		if s != nil && !priv[s.ScanID] {
			kept = append(kept, s)
		}
	}
	return kept
}

// scanRefHider returns a func that blanks a scan id a non-admin must not see
// (a private scan's) in place. Rows such as CVE Radar and PoC-day runs name
// the system scan that tested them; for a member the reference to a private
// scan goes, the row stays. Admins keep every id; on a lookup error a
// non-admin loses every id (fail closed).
func scanRefHider(c *gin.Context) func(*string) {
	if requestIsAdmin(c) {
		return func(*string) {}
	}
	priv, err := db.PrivateScanIDs()
	return func(id *string) {
		if id != nil && *id != "" && (err != nil || priv[*id]) {
			*id = ""
		}
	}
}
