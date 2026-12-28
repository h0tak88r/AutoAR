package api

import (
	"net/http"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/h0tak88r/AutoAR/internal/brain"
	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/huntengine"
)

func reloadClaudePlanPool() { brain.ReloadClaudePlanPool() }

func apiListClaudePlans(c *gin.Context) {
	admin := c.GetString("auth_role") == roleAdmin
	user := strings.TrimSpace(c.GetString("auth_sub"))
	var plans []db.ClaudePlan
	var err error
	if admin {
		plans, err = db.ListClaudePlans()
	} else {
		plans, err = db.ListClaudePlansOf(user)
	}
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	type row struct {
		ID         int64   `json:"id"`
		Label      string  `json:"label"`
		Owner      string  `json:"owner"`
		Enabled    bool    `json:"enabled"`
		HasToken   bool    `json:"has_token"`
		LastUsedAt *string `json:"last_used_at,omitempty"`
		CreatedAt  string  `json:"created_at"`
	}
	out := make([]row, 0, len(plans))
	for _, p := range plans {
		r := row{ID: p.ID, Label: p.Label, Owner: p.Owner, Enabled: p.Enabled, HasToken: p.Token != "", CreatedAt: p.CreatedAt.Format("2006-01-02T15:04:05Z")}
		if p.LastUsedAt != nil {
			s := p.LastUsedAt.Format("2006-01-02T15:04:05Z")
			r.LastUsedAt = &s
		}
		out = append(out, r)
	}
	c.JSON(http.StatusOK, gin.H{"plans": out})
}

func apiAddClaudePlan(c *gin.Context) {
	user := strings.TrimSpace(c.GetString("auth_sub"))
	var body struct {
		Label string `json:"label"`
		Token string `json:"token"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "label and token are required"})
		return
	}
	body.Label = strings.TrimSpace(body.Label)
	body.Token = strings.TrimSpace(body.Token)
	if body.Label == "" || body.Token == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "label and token are required"})
		return
	}
	keys, err := huntengine.Keys()
	if err != nil {
		c.JSON(http.StatusConflict, gin.H{"error": "Claude plan tokens are stored encrypted, and that needs " + huntengine.SecretEnv + " with at least 32 characters in AutoAR's environment."})
		return
	}
	sealed, err := keys.Seal("claude_plan:"+user+":"+body.Label, body.Token)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	id, err := db.InsertClaudePlan(db.ClaudePlan{Label: body.Label, Token: sealed, Owner: user, Enabled: true})
	if err != nil {
		if strings.Contains(err.Error(), "duplicate key") || strings.Contains(err.Error(), "unique") {
			c.JSON(http.StatusConflict, gin.H{"error": "you already have a plan called " + body.Label})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	reloadClaudePlanPool()
	auditActor("user:"+user, "claude_plan.add", body.Label, "")
	c.JSON(http.StatusOK, gin.H{"id": id, "label": body.Label})
}

func apiToggleClaudePlan(c *gin.Context) {
	id, _ := strconv.ParseInt(c.Param("id"), 10, 64)
	admin := c.GetString("auth_role") == roleAdmin
	user := strings.TrimSpace(c.GetString("auth_sub"))
	plan, err := db.GetClaudePlan(id)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "not found"})
		return
	}
	if !admin && plan.Owner != user {
		c.JSON(http.StatusForbidden, gin.H{"error": "not yours"})
		return
	}
	var body struct {
		Enabled bool `json:"enabled"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "enabled is required"})
		return
	}
	if err := db.SetClaudePlanEnabled(id, body.Enabled); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	reloadClaudePlanPool()
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

func apiDeleteClaudePlan(c *gin.Context) {
	id, _ := strconv.ParseInt(c.Param("id"), 10, 64)
	admin := c.GetString("auth_role") == roleAdmin
	user := strings.TrimSpace(c.GetString("auth_sub"))
	plan, err := db.GetClaudePlan(id)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "not found"})
		return
	}
	if !admin && plan.Owner != user {
		c.JSON(http.StatusForbidden, gin.H{"error": "not yours"})
		return
	}
	if err := db.DeleteClaudePlan(id); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	auditActor("user:"+user, "claude_plan.delete", plan.Label, "")
	reloadClaudePlanPool()
	c.JSON(http.StatusOK, gin.H{"ok": true})
}
