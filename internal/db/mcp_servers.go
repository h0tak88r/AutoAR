package db

// MCP servers: the external MCP servers an operator configures for AutoAR's
// agent to use (imported from their OpenCode / Claude config, or added by hand).
// command / env / headers are stored as JSON text. Secret values in env and
// headers are kept verbatim — including {file:...} / {env:...} references — and
// resolved only at connect time by the mcpclient package, so this table never
// holds a resolved raw secret. The table is managed through admin-only routes.

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
)

// MCPServer is one configured external MCP server.
type MCPServer struct {
	ID        string            `json:"id"`
	Name      string            `json:"name"`
	Transport string            `json:"transport"` // local | remote
	Command   []string          `json:"command,omitempty"`
	Env       map[string]string `json:"env,omitempty"`
	URL       string            `json:"url,omitempty"`
	Headers   map[string]string `json:"headers,omitempty"`
	Enabled   bool              `json:"enabled"`
	CreatedAt int64             `json:"created_at"`
	UpdatedAt int64             `json:"updated_at"`
}

const (
	mcpTransportLocal  = "local"
	mcpTransportRemote = "remote"
)

var mcpServersSchema = []string{
	`CREATE TABLE IF NOT EXISTS mcp_servers (
		id TEXT PRIMARY KEY,
		name TEXT NOT NULL DEFAULT '',
		transport TEXT NOT NULL DEFAULT 'local',
		command TEXT NOT NULL DEFAULT '',
		env TEXT NOT NULL DEFAULT '',
		url TEXT NOT NULL DEFAULT '',
		headers TEXT NOT NULL DEFAULT '',
		enabled BIGINT NOT NULL DEFAULT 0,
		created_at BIGINT NOT NULL DEFAULT 0,
		updated_at BIGINT NOT NULL DEFAULT 0
	)`,
	`CREATE UNIQUE INDEX IF NOT EXISTS idx_mcp_servers_name ON mcp_servers(name)`,
}

var (
	mcpServersMu      sync.Mutex
	mcpServersReadyOn DB
)

func mcpServersDB() (triageConn, error) {
	if err := Init(); err != nil {
		return nil, err
	}
	var c triageConn
	switch d := dbInstance.(type) {
	case *PostgresDB:
		c = pgTriage{p: d}
	case *SQLiteDB:
		c = sqliteTriage{s: d}
	default:
		return nil, fmt.Errorf("mcp servers: unsupported backend %T", dbInstance)
	}
	mcpServersMu.Lock()
	defer mcpServersMu.Unlock()
	if mcpServersReadyOn == dbInstance {
		return c, nil
	}
	for _, q := range mcpServersSchema {
		if err := c.exec(q); err != nil {
			return nil, fmt.Errorf("mcp servers schema: %w", err)
		}
	}
	mcpServersReadyOn = dbInstance
	return c, nil
}

const mcpServerCols = `id, name, transport, command, env, url, headers, enabled, created_at, updated_at`

func scanMCPServer(r rowScanner, s *MCPServer) error {
	var command, env, headers string
	var enabled int64
	if err := r.Scan(&s.ID, &s.Name, &s.Transport, &command, &env, &s.URL, &headers, &enabled, &s.CreatedAt, &s.UpdatedAt); err != nil {
		return err
	}
	s.Enabled = enabled != 0
	_ = json.Unmarshal([]byte(emptyToNull(command)), &s.Command)
	_ = json.Unmarshal([]byte(emptyToNull(env)), &s.Env)
	_ = json.Unmarshal([]byte(emptyToNull(headers)), &s.Headers)
	return nil
}

// emptyToNull turns a blank column into a JSON null so Unmarshal leaves the
// destination nil instead of erroring.
func emptyToNull(s string) string {
	if strings.TrimSpace(s) == "" {
		return "null"
	}
	return s
}

func marshalJSON(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return ""
	}
	return string(b)
}

// UpsertMCPServer inserts a server or updates the existing one with the same
// name (names are unique). Returns the stored row.
func UpsertMCPServer(s MCPServer) (*MCPServer, error) {
	s.Name = truncateRunes(strings.TrimSpace(s.Name), 200)
	if s.Name == "" {
		return nil, errors.New("mcp server: name is required")
	}
	s.Transport = strings.ToLower(strings.TrimSpace(s.Transport))
	if s.Transport == "" {
		if s.URL != "" {
			s.Transport = mcpTransportRemote
		} else {
			s.Transport = mcpTransportLocal
		}
	}
	if s.Transport != mcpTransportLocal && s.Transport != mcpTransportRemote {
		return nil, errors.New("mcp server: transport must be local or remote")
	}
	if s.Transport == mcpTransportRemote && strings.TrimSpace(s.URL) == "" {
		return nil, errors.New("mcp server: a remote server needs a url")
	}
	if s.Transport == mcpTransportLocal && len(s.Command) == 0 {
		return nil, errors.New("mcp server: a local server needs a command")
	}
	c, err := mcpServersDB()
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC().Unix()

	// Is there already a row with this name?
	var existingID string
	var existingCreated, existingEnabled int64
	_ = c.query(`SELECT id, created_at, enabled FROM mcp_servers WHERE name = ?`, func(r rowScanner) error {
		return r.Scan(&existingID, &existingCreated, &existingEnabled)
	}, s.Name)

	command, env, headers := marshalJSON(s.Command), marshalJSON(s.Env), marshalJSON(s.Headers)
	if existingID != "" {
		// Preserve the stored enabled state on update: config edits and
		// re-imports (which always carry Enabled=false) must not silently
		// disable a server the operator turned on. Enable/disable goes
		// through SetMCPServerEnabled only.
		s.ID, s.CreatedAt, s.UpdatedAt, s.Enabled = existingID, existingCreated, now, existingEnabled != 0
		err = c.exec(`UPDATE mcp_servers SET transport=?, command=?, env=?, url=?, headers=?, updated_at=? WHERE id=?`,
			s.Transport, command, env, s.URL, headers, now, existingID)
		if err != nil {
			return nil, err
		}
		return &s, nil
	}
	if s.ID = strings.TrimSpace(s.ID); s.ID == "" {
		s.ID = randID("mcp_")
	}
	s.CreatedAt, s.UpdatedAt = now, now
	err = c.exec(`INSERT INTO mcp_servers (`+mcpServerCols+`) VALUES (?,?,?,?,?,?,?,?,?,?)`,
		s.ID, s.Name, s.Transport, command, env, s.URL, headers, b2i(s.Enabled), s.CreatedAt, s.UpdatedAt)
	if err != nil {
		return nil, err
	}
	return &s, nil
}

// ListMCPServers returns configured servers ordered by name. enabledOnly limits
// to the ones the operator has turned on.
func ListMCPServers(enabledOnly bool) ([]*MCPServer, error) {
	c, err := mcpServersDB()
	if err != nil {
		return nil, err
	}
	q := `SELECT ` + mcpServerCols + ` FROM mcp_servers`
	if enabledOnly {
		q += ` WHERE enabled = 1`
	}
	q += ` ORDER BY name ASC`
	var out []*MCPServer
	err = c.query(q, func(r rowScanner) error {
		var s MCPServer
		if err := scanMCPServer(r, &s); err != nil {
			return err
		}
		out = append(out, &s)
		return nil
	})
	return out, err
}

// GetMCPServer returns one server by id.
func GetMCPServer(id string) (*MCPServer, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return nil, errors.New("mcp server: id is required")
	}
	c, err := mcpServersDB()
	if err != nil {
		return nil, err
	}
	var out *MCPServer
	err = c.query(`SELECT `+mcpServerCols+` FROM mcp_servers WHERE id = ?`, func(r rowScanner) error {
		var s MCPServer
		if err := scanMCPServer(r, &s); err != nil {
			return err
		}
		out = &s
		return nil
	}, id)
	if err != nil {
		return nil, err
	}
	if out == nil {
		return nil, errors.New("mcp server: not found")
	}
	return out, nil
}

// SetMCPServerEnabled turns one server on or off.
func SetMCPServerEnabled(id string, enabled bool) error {
	id = strings.TrimSpace(id)
	if id == "" {
		return errors.New("mcp server: id is required")
	}
	c, err := mcpServersDB()
	if err != nil {
		return err
	}
	return c.exec(`UPDATE mcp_servers SET enabled = ?, updated_at = ? WHERE id = ?`, b2i(enabled), time.Now().UTC().Unix(), id)
}

// DeleteMCPServer removes one server.
func DeleteMCPServer(id string) error {
	id = strings.TrimSpace(id)
	if id == "" {
		return errors.New("mcp server: id is required")
	}
	c, err := mcpServersDB()
	if err != nil {
		return err
	}
	return c.exec(`DELETE FROM mcp_servers WHERE id = ?`, id)
}
