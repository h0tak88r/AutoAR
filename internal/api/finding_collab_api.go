package api

import (
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"

	"github.com/h0tak88r/AutoAR/internal/db"
)

// Collab findings: after a finding is reported, where it stands on the
// platform (submitted … paid), the bounty, and who it is shared with at what
// split. Admins and members both use it; a member never sees or edits a
// finding from a private scan.

// attachCollabs fills Collab and Comments on each finding, in one batch query each, without
// the amount: no list, page or agent shows what a finding paid.
// Best-effort: a failure leaves them empty.
func attachCollabs(fs ...*db.Finding) {
	ids := make([]int64, 0, len(fs))
	for _, f := range fs {
		if f != nil {
			ids = append(ids, f.ID)
		}
	}
	m, err := db.FindingCollabs(ids)
	n, _ := db.FindingCommentCounts(ids)
	for _, f := range fs {
		if f == nil {
			continue
		}
		if err == nil {
			f.Collab = m[f.ID]
		}
		if f.Collab != nil {
			f.Collab.Bounty, f.Collab.Currency = 0, ""
		}
		f.Comments = n[f.ID]
	}
}

// findingHiddenFrom reports whether the caller may not see f: a member and a
// finding from a private scan.
func findingHiddenFrom(c *gin.Context, f *db.Finding) bool {
	return !requestIsAdmin(c) && f != nil && f.ScanID != "" && db.IsScanPrivate(f.ScanID)
}

// POST /api/findings/:id/collab {platform_status?, bounty?, currency?,
// collaborators?: [{name, split}]} — the fields sent change, the rest stay.
func apiSetFindingCollab(c *gin.Context) {
	f, ok := findingFromParam(c)
	if !ok {
		return
	}
	if findingHiddenFrom(c, f) {
		c.JSON(http.StatusNotFound, gin.H{"error": "finding not found"})
		return
	}
	var p db.FindingCollabPatch
	if err := c.ShouldBindJSON(&p); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid JSON: " + err.Error()})
		return
	}
	fc, err := db.SetFindingCollab(f.ID, p, nonEmptyStr(currentUsername(c), "operator"))
	if err != nil {
		code := http.StatusBadRequest
		if errors.Is(err, db.ErrFindingNotFound) {
			code = http.StatusNotFound
		}
		c.JSON(code, gin.H{"error": err.Error()})
		return
	}
	names := make([]string, 0, len(fc.Collaborators))
	for _, p := range fc.Collaborators {
		names = append(names, fmt.Sprintf("%s %.0f%%", p.Name, p.Split))
	}
	audit(c, "findings.collab", fmt.Sprintf("%d", f.ID), fmt.Sprintf("status=%s with=%s", fc.PlatformStatus, strings.Join(names, ", ")))
	fc.Bounty, fc.Currency = 0, "" // as attachCollabs
	c.JSON(http.StatusOK, gin.H{"collab": fc})
}

// GET /api/findings/collabs — the findings shared with someone, newest change
// first, each with its collab row, and how many each person shares.
func apiListCollabFindings(c *gin.Context) {
	ids, err := db.CollabFindingIDs(!requestIsAdmin(c), 1000)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	out := make([]*db.Finding, 0, len(ids))
	for _, id := range ids {
		f, err := db.GetFinding(id)
		if err != nil || f == nil || findingHiddenFrom(c, f) {
			continue
		}
		f.Evidence, f.ReportMD = "", "" // the list does not need them
		if f.AI != nil {
			f.AI.ReportMD = ""
		}
		out = append(out, f)
	}
	attachCollabs(out...)
	attachProgramURLs(out...)
	hideFromMembers(requestIsAdmin(c), out...)
	rows := make([]*db.FindingCollab, 0, len(out))
	for _, f := range out {
		rows = append(rows, f.Collab)
	}
	c.JSON(http.StatusOK, gin.H{"findings": out, "people": db.CollabPeople(rows), "total": len(out), "statuses": db.PlatformStatuses})
}

// mcpCollabPatch reads update_finding's collab arguments: platform_status,
// bounty, currency, collaborators. ok is false when none was passed.
func mcpCollabPatch(args map[string]any) (p db.FindingCollabPatch, ok bool, err error) {
	if v, has := args["platform_status"].(string); has {
		p.PlatformStatus, ok = &v, true
	}
	if v, has := args["bounty"].(float64); has {
		p.Bounty, ok = &v, true
	}
	if v, has := args["currency"].(string); has {
		p.Currency, ok = &v, true
	}
	if raw, has := args["collaborators"]; has {
		list, isList := raw.([]any)
		if !isList && raw != nil {
			return p, false, errors.New("collaborators: a list of {name, split}")
		}
		people := make([]db.Collaborator, 0, len(list))
		for _, it := range list {
			m, isObj := it.(map[string]any)
			if !isObj {
				return p, false, errors.New("collaborators: each item is {name, split}")
			}
			name, _ := m["name"].(string)
			split, _ := m["split"].(float64)
			people = append(people, db.Collaborator{Name: name, Split: split})
		}
		p.Collaborators, ok = &people, true
	}
	return p, ok, nil
}
