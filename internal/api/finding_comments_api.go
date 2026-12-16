package api

// Per-finding comment thread. The single notes field holds one value; comments
// accumulate (author + time + text) so a finding keeps a record of retests,
// program replies and escalation attempts. Admins and members read, add and
// delete them (a private scan's findings stay the admin's).

import (
	"fmt"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"

	"github.com/h0tak88r/AutoAR/internal/db"
)

// attachCommentCounts fills CommentCount on each finding for the list badge, in
// one batch query. Best-effort: a failure leaves the counts at 0.
func attachCommentCounts(fs ...*db.Finding) {
	ids := make([]int64, 0, len(fs))
	for _, f := range fs {
		if f != nil {
			ids = append(ids, f.ID)
		}
	}
	m, err := db.CountFindingComments(ids)
	if err != nil {
		return
	}
	for _, f := range fs {
		if f != nil {
			f.CommentCount = m[f.ID]
		}
	}
}

// GET /api/findings/:id/comments — the finding's thread, oldest first.
func apiListFindingComments(c *gin.Context) {
	f, ok := findingFromParam(c)
	if !ok {
		return
	}
	list, err := db.ListFindingComments(f.ID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if list == nil {
		list = []*db.FindingComment{}
	}
	c.JSON(http.StatusOK, gin.H{"comments": list})
}

// POST /api/findings/:id/comments {body} — append a comment. The
// author is the signed-in username, or "" when auth is disabled.
func apiAddFindingComment(c *gin.Context) {
	f, ok := findingFromParam(c)
	if !ok {
		return
	}
	var in struct {
		Body string `json:"body"`
	}
	if err := c.ShouldBindJSON(&in); err != nil || strings.TrimSpace(in.Body) == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "a comment body is required"})
		return
	}
	cm, err := db.AddFindingComment(f.ID, currentUsername(c), in.Body)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	audit(c, "finding.comment", f.Title, fmt.Sprintf("#%d", f.ID))
	c.JSON(http.StatusOK, gin.H{"comment": cm})
}

// DELETE /api/findings/:id/comments/:cid — remove one comment.
func apiDeleteFindingComment(c *gin.Context) {
	f, ok := findingFromParam(c)
	if !ok {
		return
	}
	cid, err := parseID64(c.Param("cid"))
	if err != nil || cid <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid comment id"})
		return
	}
	if err := db.DeleteFindingComment(f.ID, cid); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	audit(c, "finding.comment_delete", f.Title, fmt.Sprintf("#%d/%d", f.ID, cid))
	c.JSON(http.StatusOK, gin.H{"ok": true})
}
