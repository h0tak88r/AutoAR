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

func reloadAnthropicPool() { brain.ReloadAnthropicPool() }

func apiListAnthropicKeys(c *gin.Context) {
	admin := c.GetString("auth_role") == roleAdmin
	user := strings.TrimSpace(c.GetString("auth_sub"))
	var keys []db.AnthropicKey
	var err error
	if admin {
		keys, err = db.ListAnthropicKeys()
	} else {
		keys, err = db.ListAnthropicKeysOf(user)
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
		HasKey     bool    `json:"has_key"`
		LastUsedAt *string `json:"last_used_at,omitempty"`
		CreatedAt  string  `json:"created_at"`
	}
	out := make([]row, 0, len(keys))
	for _, k := range keys {
		r := row{ID: k.ID, Label: k.Label, Owner: k.Owner, Enabled: k.Enabled, HasKey: k.Key != "", CreatedAt: k.CreatedAt.Format("2006-01-02T15:04:05Z")}
		if k.LastUsedAt != nil {
			s := k.LastUsedAt.Format("2006-01-02T15:04:05Z")
			r.LastUsedAt = &s
		}
		out = append(out, r)
	}
	c.JSON(http.StatusOK, gin.H{"keys": out})
}

func apiAddAnthropicKey(c *gin.Context) {
	user := strings.TrimSpace(c.GetString("auth_sub"))
	var body struct {
		Label string `json:"label"`
		Key   string `json:"key"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "label and key are required"})
		return
	}
	body.Label = strings.TrimSpace(body.Label)
	body.Key = strings.TrimSpace(body.Key)
	if body.Label == "" || body.Key == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "label and key are required"})
		return
	}
	keys, err := huntengine.Keys()
	if err != nil {
		c.JSON(http.StatusConflict, gin.H{"error": "Anthropic keys are stored encrypted, and that needs " + huntengine.SecretEnv + " with at least 32 characters in AutoAR's environment."})
		return
	}
	sealed, err := keys.Seal("anthropic_key:"+user+":"+body.Label, body.Key)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	id, err := db.InsertAnthropicKey(db.AnthropicKey{Label: body.Label, Key: sealed, Owner: user, Enabled: true})
	if err != nil {
		if strings.Contains(err.Error(), "duplicate key") || strings.Contains(err.Error(), "unique") {
			c.JSON(http.StatusConflict, gin.H{"error": "you already have a key called " + body.Label})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	reloadAnthropicPool()
	auditActor("user:"+user, "anthropic_key.add", body.Label, "")
	c.JSON(http.StatusOK, gin.H{"id": id, "label": body.Label})
}

func apiToggleAnthropicKey(c *gin.Context) {
	id, _ := strconv.ParseInt(c.Param("id"), 10, 64)
	admin := c.GetString("auth_role") == roleAdmin
	user := strings.TrimSpace(c.GetString("auth_sub"))
	k, err := db.GetAnthropicKey(id)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "not found"})
		return
	}
	if !admin && k.Owner != user {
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
	if err := db.SetAnthropicKeyEnabled(id, body.Enabled); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	reloadAnthropicPool()
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

func apiDeleteAnthropicKey(c *gin.Context) {
	id, _ := strconv.ParseInt(c.Param("id"), 10, 64)
	admin := c.GetString("auth_role") == roleAdmin
	user := strings.TrimSpace(c.GetString("auth_sub"))
	k, err := db.GetAnthropicKey(id)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "not found"})
		return
	}
	if !admin && k.Owner != user {
		c.JSON(http.StatusForbidden, gin.H{"error": "not yours"})
		return
	}
	if err := db.DeleteAnthropicKey(id); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	auditActor("user:"+user, "anthropic_key.delete", k.Label, "")
	reloadAnthropicPool()
	c.JSON(http.StatusOK, gin.H{"ok": true})
}
