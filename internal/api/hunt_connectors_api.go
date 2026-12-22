package api

// Settings ▸ Hunt Connectors: the MCP servers an admin gives the hunts. They are
// saved as settings, encrypted; hunt_engine_setup.go hands them to the engine.

import (
	"context"
	"encoding/json"
	"fmt"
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
	huntNoConnectorKey     = "The connector was not saved: AutoAR has no key to encrypt it with. Set AUTOAR_HUNT_SECRET, at least 32 characters, in AutoAR's .env, start AutoAR again and save the connector then."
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

// storeConnector encrypts a connector: its token, and the address, which can hold one too.
// Without AUTOAR_HUNT_SECRET there is no key, and nothing is stored.
func storeConnector(cc ConnectorConfig) error {
	keys, err := huntengine.Keys()
	if err != nil {
		return err
	}
	raw, err := json.Marshal(cc)
	if err != nil {
		return err
	}
	name := connectorSettingPrefix + cc.ID
	sealed, err := keys.Seal(name, string(raw))
	if err != nil {
		return err
	}
	return db.SetSetting(name, sealed)
}

// sealPlainConnectors encrypts the connectors an older AutoAR saved as plain text. One that
// cannot be written stays as it is, and so does one that is saved or deleted meanwhile.
func sealPlainConnectors() error {
	keys, err := huntengine.Keys()
	if err != nil {
		return nil // no key yet
	}
	all, err := db.GetAllSettings()
	if err != nil {
		return err
	}
	var failed error
	for name, plain := range all {
		if !strings.HasPrefix(name, connectorSettingPrefix) || plain == "" || huntengine.IsSealed(plain) {
			continue
		}
		sealed, err := keys.Seal(name, plain)
		if err == nil {
			err = db.ReplaceSetting(name, plain, sealed)
		}
		if err != nil {
			failed = fmt.Errorf("%s is still plain text: %w", name, err)
		}
	}
	return failed
}

// readConnector is a connector from the setting name. One saved by an older AutoAR is
// plain text.
func readConnector(name, saved string) (cc ConnectorConfig, err error) {
	defer func() { cc.ID = strings.TrimPrefix(name, connectorSettingPrefix) }()
	if huntengine.IsSealed(saved) {
		keys, err := huntengine.Keys()
		if err != nil {
			return cc, err
		}
		if saved, err = keys.Open(name, saved); err != nil {
			return cc, err
		}
	}
	err = json.Unmarshal([]byte(saved), &cc)
	return cc, err
}

// huntFillSavedConnector completes a connector that is saved or tested again without
// a token: the saved secrets stay, but never go to another address. It returns the
// saved connector.
func huntFillSavedConnector(cc *ConnectorConfig) (ConnectorConfig, error) {
	name := connectorSettingPrefix + cc.ID
	saved, err := db.GetSetting(name)
	if err != nil {
		return ConnectorConfig{}, err
	}
	old, err := readConnector(name, saved)
	if err != nil || old.Endpoint != cc.Endpoint {
		return old, nil // nothing to keep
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
		if !strings.HasPrefix(k, connectorSettingPrefix) || v == "" {
			continue
		}
		cc, err := readConnector(k, v)
		if err != nil {
			cc = ConnectorConfig{ID: cc.ID, Kind: "mcp_server", Description: "Edit it and enter its address and token again: " + err.Error()}
		}
		cc.hideSecrets()
		out = append(out, cc)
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
	if _, err := huntengine.Keys(); err != nil {
		c.JSON(http.StatusConflict, gin.H{"error": huntNoConnectorKey})
		return
	}
	if _, err := huntFillSavedConnector(&cc); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if err := storeConnector(cc); err != nil {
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
