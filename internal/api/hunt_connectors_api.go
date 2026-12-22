package api

// Settings ▸ Hunt Connectors: the MCP servers an admin gives the hunts. They are
// saved as settings; hunt_engine_setup.go hands them to the engine.

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/huntengine"
)

const (
	connectorSettingPrefix = "hunt_conn_"
	huntBadEndpoint        = "the endpoint must be an http:// or https:// address, or stdio: and a command"
)

type ConnectorConfig struct {
	ID        string            `json:"id"`
	Label     string            `json:"label"`
	Kind      string            `json:"kind"`
	Endpoint  string            `json:"endpoint,omitempty"`
	AuthToken string            `json:"auth_token,omitempty"`
	Extra     map[string]string `json:"extra,omitempty"`
	Enabled   bool              `json:"enabled"`
	// Sensitive: it reaches phone numbers, mailboxes, account creation or payments.
	// The engine gets it only with AUTOAR_HUNT_ALLOW_SENSITIVE=1, and a person
	// approves every call.
	Sensitive   bool   `json:"sensitive,omitempty"`
	Description string `json:"description,omitempty"`
}

// hideSecrets leaves the page what it needs to know: that a token is saved, and
// the names of the other headers.
func (cc *ConnectorConfig) hideSecrets() {
	if cc.AuthToken != "" {
		cc.AuthToken = "[hidden]"
	}
	for k := range cc.Extra {
		cc.Extra[k] = "[hidden]"
	}
}

// huntFillSavedConnector completes a connector that is saved or tested again without
// a token: the saved secrets stay, but never go to another address. It returns the
// saved connector.
func huntFillSavedConnector(cc *ConnectorConfig) (ConnectorConfig, error) {
	var old ConnectorConfig
	saved, err := db.GetSetting(connectorSettingPrefix + cc.ID)
	if err != nil {
		return old, err
	}
	if json.Unmarshal([]byte(saved), &old) != nil || old.Endpoint != cc.Endpoint {
		return old, nil
	}
	if cc.AuthToken == "" {
		cc.AuthToken = old.AuthToken
	}
	if cc.Extra == nil {
		cc.Extra = old.Extra
	}
	return old, nil
}

func apiHuntListConnectors(c *gin.Context) {
	all, err := db.GetAllSettings()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	var out []ConnectorConfig
	for k, v := range all {
		if !strings.HasPrefix(k, connectorSettingPrefix) {
			continue
		}
		var cc ConnectorConfig
		if json.Unmarshal([]byte(v), &cc) == nil {
			cc.hideSecrets()
			out = append(out, cc)
		}
	}
	c.JSON(http.StatusOK, gin.H{"connectors": out, "sensitive_allowed": huntSensitiveAllowed()})
}

func apiHuntSaveConnector(c *gin.Context) {
	var cc ConnectorConfig
	if err := c.ShouldBindJSON(&cc); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid body"})
		return
	}
	cc.ID = strings.TrimSpace(cc.ID)
	if cc.ID == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "id is required"})
		return
	}
	if cc.Kind == "mcp_server" {
		if _, ok := huntConnectorMCP(cc); !ok {
			c.JSON(http.StatusBadRequest, gin.H{"error": huntBadEndpoint})
			return
		}
	}
	if _, err := huntFillSavedConnector(&cc); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	raw, _ := json.Marshal(cc)
	if err := db.SetSetting(connectorSettingPrefix+cc.ID, string(raw)); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	audit(c, "hunt.connector.save", cc.ID, cc.Kind)
	cc.hideSecrets()
	c.JSON(http.StatusOK, gin.H{"status": "saved", "connector": cc})
}

// apiHuntTestConnector asks the hunt engine to connect to an MCP server as a hunt
// does, so the engine's address rules apply. The body is a connector as the form has
// it, or only the id of a saved one.
func apiHuntTestConnector(c *gin.Context) {
	var cc ConnectorConfig
	if err := c.ShouldBindJSON(&cc); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid body"})
		return
	}
	cc.ID, cc.Kind = strings.TrimSpace(cc.ID), "mcp_server"
	var err error
	if cc.Endpoint = strings.TrimSpace(cc.Endpoint); cc.Endpoint != "" {
		_, err = huntFillSavedConnector(&cc)
	} else {
		cc, err = huntFillSavedConnector(&ConnectorConfig{ID: cc.ID})
	}
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if cc.ID == "" {
		cc.ID = "test"
	}
	w, ok := huntConnectorMCP(cc)
	if !ok {
		c.JSON(http.StatusBadRequest, gin.H{"error": huntBadEndpoint})
		return
	}
	cl, err := huntengine.NewClient()
	if err != nil {
		c.JSON(http.StatusConflict, gin.H{"error": "Hunt is not set up, so there is nothing to test the connector with."})
		return
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), 15*time.Second)
	defer cancel()
	var result struct {
		OK    bool   `json:"ok"`
		Tools int    `json:"tools"`
		Error string `json:"error,omitempty"`
	}
	if err := cl.JSON(ctx, http.MethodPost, "/api/mcp/test", map[string]any{"name": w.name, "transport": w.transport, "url": w.url,
		"command": w.command, "args": json.RawMessage(w.argsJSON()), "env": w.env()}, &result); err != nil {
		c.JSON(http.StatusBadGateway, gin.H{"error": "Hunt did not answer, so the connector was not tested."})
		return
	}
	audit(c, "hunt.connector.test", cc.ID, "")
	c.JSON(http.StatusOK, result)
}

func apiHuntDeleteConnector(c *gin.Context) {
	id := strings.TrimSpace(c.Param("id"))
	if id == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "id required"})
		return
	}
	if err := db.SetSetting(connectorSettingPrefix+id, ""); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	audit(c, "hunt.connector.delete", id, "")
	c.JSON(http.StatusOK, gin.H{"status": "deleted"})
}
