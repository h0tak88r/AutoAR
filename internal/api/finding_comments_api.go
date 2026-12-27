package api

// Per-finding comment thread. The single notes field holds one value; comments
// accumulate (author + time + text) so a finding keeps a record of retests,
// program replies and escalation attempts. Admins and members read, add and
// delete them (a private scan's findings stay the admin's).

import (
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"

	"github.com/h0tak88r/AutoAR/internal/db"
)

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

// mcpFinding is a finding as the MCP tools show it: with its comments and its files.
type mcpFinding struct {
	findingWithReport
	Comments []*db.FindingComment `json:"comments,omitempty"`
	Files    []mcpFindingFile     `json:"files,omitempty"` // finding_files reads them
}

type mcpFindingFile struct {
	ID   int64  `json:"id"`
	Name string `json:"name"`
	Type string `json:"type"`
	Size int64  `json:"size"`
}

func mcpFindingJSON(role string, f *db.Finding) (string, error) {
	comments, err := db.ListFindingComments(f.ID)
	if err != nil {
		return "", err
	}
	if role != mcpRoleAdmin && len(comments) > 0 {
		hide := memberMask()
		for _, cm := range comments {
			cm.Body = hide(cm.Body)
		}
	}
	list, err := db.ListFindingFiles(f.ID)
	if err != nil {
		return "", err
	}
	var files []mcpFindingFile
	for _, one := range list {
		files = append(files, mcpFindingFile{one.ID, one.Name, one.Type, one.Size})
	}
	return mcpJSON(mcpFinding{withReport(f, role == mcpRoleAdmin), comments, files}), nil
}

// mcpNoSuchComment is the error of a call that wants a comment deleted which the finding does not have.
func mcpNoSuchComment(id int64, args map[string]any) error {
	gone := int64(argInt(args, "delete_comment", 0))
	if gone == 0 {
		return nil
	}
	list, err := db.ListFindingComments(id)
	if err != nil {
		return err
	}
	if !slices.ContainsFunc(list, func(cm *db.FindingComment) bool { return cm.ID == gone }) {
		return fmt.Errorf("finding %d has no comment %d; nothing was changed", id, gone)
	}
	return nil
}

// mcpEditComments does what update_finding asks for in the thread of a finding.
func mcpEditComments(role string, id int64, args map[string]any) error {
	call := mcpPageCall{ID: strconv.FormatInt(id, 10)}
	if gone := int64(argInt(args, "delete_comment", 0)); gone != 0 {
		call.Params = gin.Params{{Key: "cid", Value: strconv.FormatInt(gone, 10)}}
		if _, err := mcpPage(role, apiDeleteFindingComment, call); err != nil {
			return err
		}
	}
	if body := mcpStrArg(args["comment"]); strings.TrimSpace(body) != "" {
		call.Body = map[string]any{"body": body}
		if _, err := mcpPage(role, apiAddFindingComment, call); err != nil {
			return err
		}
	}
	return nil
}
