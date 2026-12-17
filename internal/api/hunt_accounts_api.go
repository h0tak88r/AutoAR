package api

// REST side of the per-host test accounts (internal/db/hunt_accounts.go):
// the Programs drawer lists, adds, reveals and deletes the same rows the MCP
// tool `test_accounts` writes. Admin-only, like the platform credentials: a
// row holds a password. Lists never carry the password; reveal is by id and
// audited; the audit log never holds the value.

import (
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"

	"github.com/h0tak88r/AutoAR/internal/db"
)

// GET /api/test-accounts?program=&target=&role=&limit=&offset= — rows with
// the password left out (has_password only).
func apiListHuntAccounts(c *gin.Context) {
	limit, _ := strconv.Atoi(c.Query("limit"))
	offset, _ := strconv.Atoi(c.Query("offset"))
	rows, total, err := db.ListTargetTestAccounts(db.TestAccountFilter{
		Program: c.Query("program"), Target: c.Query("target"), Role: c.Query("role"), Limit: limit, Offset: offset,
	})
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	out := make([]testAccountRow, 0, len(rows))
	for _, a := range rows {
		out = append(out, redactTestAccount(a))
	}
	c.JSON(http.StatusOK, gin.H{"rows": out, "total": total})
}

// POST /api/test-accounts {host, login, secret, role, login_url, note,
// program, platform} — store an account, or update the one with the same login
// on the same host.
func apiSaveHuntAccount(c *gin.Context) {
	var body struct {
		Host     string `json:"host"`
		Login    string `json:"login"`
		Secret   string `json:"secret"`
		Role     string `json:"role"`
		LoginURL string `json:"login_url"`
		Note     string `json:"note"`
		Program  string `json:"program"`
		Platform string `json:"platform"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid JSON body"})
		return
	}
	in := db.TargetTestAccount{
		Host: body.Host, Login: body.Login, Secret: body.Secret, Role: body.Role, LoginURL: body.LoginURL,
		Note: body.Note, Program: body.Program, Platform: body.Platform, Source: "ui",
		Agent: c.GetString("auth_sub"),
	}
	if strings.TrimSpace(in.Program) == "" {
		host := db.HostOf(in.Host)
		if host == "" {
			host = db.HostOf(in.LoginURL)
		}
		if host != "" {
			if hp := resolveHostProgramCached(host); hp.Program != "" {
				in.Program, in.Platform = hp.Program, hp.Platform
			}
		}
	}
	id, created, err := db.SaveTargetTestAccount(in)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	a, err := db.GetTargetTestAccount(id)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	action := "test_account.update"
	if created {
		action = "test_account.add"
	}
	audit(c, action, testAccountAuditTarget(a), "via UI") // never the password
	c.JSON(http.StatusOK, gin.H{"id": id, "created": created, "row": redactTestAccount(a)})
}

func huntAccountID(c *gin.Context) (*db.TargetTestAccount, bool) {
	id, err := strconv.ParseInt(c.Param("id"), 10, 64)
	if err != nil || id <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid id"})
		return nil, false
	}
	a, err := db.GetTargetTestAccount(id)
	if errors.Is(err, db.ErrTestAccountNotFound) {
		c.JSON(http.StatusNotFound, gin.H{"error": "test account not found"})
		return nil, false
	}
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return nil, false
	}
	return a, true
}

// GET /api/test-accounts/:id/reveal — login and password of one row; audited.
func apiRevealHuntAccount(c *gin.Context) {
	a, ok := huntAccountID(c)
	if !ok {
		return
	}
	audit(c, "test_account.reveal", testAccountAuditTarget(a), "fields: login,secret")
	c.JSON(http.StatusOK, gin.H{"id": a.ID, "host": a.Host, "role": a.Role, "login": a.Login, "secret": a.Secret, "login_url": a.LoginURL})
}

// DELETE /api/test-accounts/:id — audited.
func apiDeleteHuntAccount(c *gin.Context) {
	a, ok := huntAccountID(c)
	if !ok {
		return
	}
	if err := db.DeleteTargetTestAccount(a.ID); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	audit(c, "test_account.delete", testAccountAuditTarget(a), "via UI")
	c.JSON(http.StatusOK, gin.H{"deleted": a.ID})
}
