package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// Tool is one row of the built-in tool catalog. key + handler live in code; this
// row carries only the page-editable surface: description, parameter schema
// (structure read-only, per-param description/default editable), agent binding,
// and the on/off switch. See schema.sql §H and agent/toolcatalog.go.
type Tool struct {
	Key         string          `json:"key"`
	System      bool            `json:"system"`
	Description string          `json:"description"`
	Schema      json.RawMessage `json:"schema"`
	Agents      []string        `json:"agents"`
	Enabled     bool            `json:"enabled"`
	Kind        string          `json:"kind"`     // builtin | command | script | http
	Exec        json.RawMessage `json:"exec"`     // custom tool execution spec (kind!=builtin)
	Deferred    bool            `json:"deferred"` // deferred schema (via SearchExtraTools/ExecuteExtraTool)
	Calls       int             `json:"calls"`    // runtime ledger aggregate; not stored in tools
}

const toolCols = `key, system, description, schema, agents, enabled, kind, exec, deferred`

// SeedTool inserts a built-in tool's code-defined defaults ONCE. ON CONFLICT DO
// NOTHING: an existing row (possibly edited in the UI) is never overwritten on
// startup — that's what keeps page edits from being wiped every restart. Use
// UpsertToolForce for an explicit "reset to code default". A text of an
// earlier version (earlierTexts) is no edit: it is replaced.
func (d *DB) SeedTool(key, desc string, schema, agents json.RawMessage) error {
	if len(schema) == 0 {
		schema = json.RawMessage("{}")
	}
	if len(agents) == 0 {
		agents = json.RawMessage("[]")
	}
	_, err := d.Exec(`
INSERT INTO tools(key, system, description, schema, agents, enabled)
VALUES ($1, true, $2, $3, $4, true)
ON CONFLICT (key) DO UPDATE SET
	description=CASE WHEN `+hashOf("tools.description")+`=ANY($5) THEN EXCLUDED.description ELSE tools.description END,
	schema=CASE WHEN `+hashOf("tools.schema::text")+`=ANY($5) THEN EXCLUDED.schema ELSE tools.schema END
WHERE tools.system AND (`+hashOf("tools.description")+`=ANY($5) OR `+hashOf("tools.schema::text")+`=ANY($5))`, key, desc, schema, agents, earlierTexts)
	return err
}

// AddAgentToToolBinding adds an agent key to the given tools' `agents` arrays if
// not already present (idempotent). Used to give the built-in Auto agent its
// default toolset on existing DBs.
func (d *DB) AddAgentToToolBinding(agentKey string, keys []string) error {
	for _, k := range keys {
		if _, err := d.Exec(`UPDATE tools SET agents = agents || to_jsonb($1::text) WHERE key=$2 AND NOT (agents ? $1)`, agentKey, k); err != nil {
			return err
		}
	}
	return nil
}

// RemoveAgentFromToolBindings strips an agent key from every tool's `agents`
// JSONB array — called when a custom agent is deleted so no tool keeps a dangling
// binding. Uses jsonb `-` (remove array element) guarded by `?` (membership).
func (d *DB) RemoveAgentFromToolBindings(agentKey string) error {
	_, err := d.Exec(`UPDATE tools SET agents = agents - $1 WHERE agents ? $1`, agentKey)
	return err
}

// RemoveAgentFromTool strips one agent key from a SINGLE tool's `agents` array —
// used by one-time migrations that change a tool's default binding on existing DBs
// (SeedTool is first-insert-only, so a changed default never reaches a seeded row).
func (d *DB) RemoveAgentFromTool(agentKey, toolKey string) error {
	_, err := d.Exec(`UPDATE tools SET agents = agents - $1 WHERE key=$2 AND agents ? $1`, agentKey, toolKey)
	return err
}

// UpsertToolForce overwrites a tool row with the given code-default values (used by
// the per-tool "reset" action). It resets description/schema/agents and re-enables
// the tool, but keeps system=true.
func (d *DB) UpsertToolForce(key, desc string, schema, agents json.RawMessage) error {
	if len(schema) == 0 {
		schema = json.RawMessage("{}")
	}
	if len(agents) == 0 {
		agents = json.RawMessage("[]")
	}
	_, err := d.Exec(`
INSERT INTO tools(key, system, description, schema, agents, enabled)
VALUES ($1, true, $2, $3, $4, true)
ON CONFLICT (key) DO UPDATE
  SET description = EXCLUDED.description,
      schema      = EXCLUDED.schema,
      agents      = EXCLUDED.agents,
      enabled     = true`, key, desc, schema, agents)
	return err
}

// RefreshToolDefaults updates a system tool's model-facing description + schema to the
// code defaults, PRESERVING the user's agent binding + enabled flag. Used by one-time
// migrations to propagate a code schema change (SeedTool is first-insert-only, so a new
// parameter added in code otherwise never reaches an already-seeded row). No-op for
// custom tools or unknown keys.
func (d *DB) RefreshToolDefaults(key, desc string, schema json.RawMessage) error {
	if len(schema) == 0 {
		schema = json.RawMessage("{}")
	}
	_, err := d.Exec(`UPDATE tools SET description=$2, schema=$3, updated_at=now() WHERE key=$1 AND system`, key, desc, schema)
	return err
}

func scanTool(rows interface{ Scan(...any) error }) (*Tool, error) {
	var t Tool
	var agents []byte
	if err := rows.Scan(&t.Key, &t.System, &t.Description, &t.Schema, &agents, &t.Enabled, &t.Kind, &t.Exec, &t.Deferred); err != nil {
		return nil, err
	}
	if !t.System { // a custom tool's exec is sealed at rest
		plain, err := openSecret(colToolExec, string(t.Exec))
		if err != nil {
			return nil, err
		}
		t.Exec = json.RawMessage(plain)
	}
	if len(agents) > 0 {
		_ = json.Unmarshal(agents, &t.Agents)
	}
	if t.Agents == nil {
		t.Agents = []string{}
	}
	return &t, nil
}

// ListTools returns the whole tool catalog, ordered by key.
func (d *DB) ListTools() ([]*Tool, error) {
	return queryList(d, func(rows *sql.Rows) (*Tool, error) {
		t, err := scanTool(rows)
		if err != nil {
			return t, err
		}
		return t, nil
	}, `SELECT `+toolCols+` FROM tools ORDER BY key`)
}

// GetTool fetches one tool row (nil if absent).
func (d *DB) GetTool(key string) (*Tool, error) {
	row := d.QueryRow(`SELECT `+toolCols+` FROM tools WHERE key=$1`, key)
	t, err := scanTool(row)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	return t, err
}

// ErrInvalidToolSchema lets handlers distinguish invalid input (400) from a
// database failure (500).
var ErrInvalidToolSchema = errors.New("invalid tool schema")

// ValidateToolSchemaRequired checks the top-level required list on all editable
// write paths. One bad tool can invalidate the entire model request. RawMessage
// avoids converting unrelated numbers to float64. JSON null decodes into a nil
// map or slice without error; it is neither an object nor an empty array.
func ValidateToolSchemaRequired(raw json.RawMessage) error {
	if len(raw) == 0 {
		return nil
	}
	var m map[string]json.RawMessage
	if json.Unmarshal(raw, &m) != nil || m == nil {
		return fmt.Errorf("%w: schema is not a JSON object", ErrInvalidToolSchema)
	}
	req, ok := m["required"]
	if !ok {
		return nil
	}
	_, err := toolRequiredNames(req)
	return err
}

// toolRequiredNames returns the usable names in input order, even on error.
// Writes reject a bad list; startup repair can keep its valid entries. Both
// paths use TrimSpace, including for tabs, line breaks and Unicode spaces.
func toolRequiredNames(req json.RawMessage) ([]string, error) {
	var list []json.RawMessage
	if json.Unmarshal(req, &list) != nil || list == nil {
		return nil, fmt.Errorf("%w: schema \"required\" must be an array of property names", ErrInvalidToolSchema)
	}
	var names []string
	for _, v := range list {
		var name string
		if json.Unmarshal(v, &name) == nil && strings.TrimSpace(name) != "" {
			names = append(names, name)
		}
	}
	if len(names) != len(list) {
		return names, fmt.Errorf("%w: schema \"required\" must contain only non-empty property names", ErrInvalidToolSchema)
	}
	return names, nil
}

// HealToolSchemaRequired repairs only the top-level required field. Read just
// that field, close the cursor before writing, and leave concurrent edits alone.
func (d *DB) HealToolSchemaRequired() error {
	type candidate struct {
		key      string
		required json.RawMessage
	}
	rows, err := queryList(d, func(r *sql.Rows) (candidate, error) {
		var c candidate
		err := r.Scan(&c.key, &c.required)
		return c, err
	}, `SELECT key, schema->'required' FROM tools WHERE jsonb_typeof(schema)='object' AND schema ? 'required'`)
	if err != nil {
		return err
	}
	for _, c := range rows {
		names, err := toolRequiredNames(c.required)
		if err == nil {
			continue // including an explicit []
		}
		patch := map[string][]string{}
		if len(names) > 0 {
			patch["required"] = names
		}
		raw, _ := json.Marshal(patch)
		if _, err := d.Exec(`UPDATE tools SET schema=(schema - 'required') || $3::jsonb, updated_at=now()
			WHERE key=$1 AND schema->'required'=$2::jsonb`, c.key, c.required, raw); err != nil {
			return err
		}
	}
	return nil
}

// CreateCustomTool inserts a user-defined tool (system=false) with an execution
// spec. Fails if the key already exists.
func (d *DB) CreateCustomTool(t *Tool) error {
	if err := ValidateToolSchemaRequired(t.Schema); err != nil {
		return err
	}
	schema := t.Schema
	if len(schema) == 0 {
		schema = json.RawMessage("{}")
	}
	exec, err := sealToolExec(t.Exec)
	if err != nil {
		return err
	}
	agents, _ := json.Marshal(t.Agents)
	if len(agents) == 0 {
		agents = json.RawMessage("[]")
	}
	_, err = d.Exec(`
INSERT INTO tools(key, system, description, schema, agents, enabled, kind, exec, deferred)
VALUES ($1, false, $2, $3, $4, $5, $6, $7, $8)`,
		t.Key, t.Description, schema, agents, t.Enabled, t.Kind, exec, t.Deferred)
	return err
}

// UpdateCustomTool updates a custom tool's editable fields (kind/exec/deferred +
// desc/schema/agents/enabled). Only touches system=false rows.
func (d *DB) UpdateCustomTool(t *Tool) error {
	agents, _ := json.Marshal(t.Agents)
	if err := ValidateToolSchemaRequired(t.Schema); err != nil {
		return d.restrictLegacyTool(t.Key, t.Schema, agents, t.Enabled, &t.Kind, err)
	}
	schema := t.Schema
	if len(schema) == 0 {
		schema = json.RawMessage("{}")
	}
	exec, err := sealToolExec(t.Exec)
	if err != nil {
		return err
	}
	_, err = d.Exec(`
UPDATE tools SET description=$2, schema=$3, agents=$4, enabled=$5, kind=$6, exec=$7, deferred=$8
WHERE key=$1 AND system=false`,
		t.Key, t.Description, schema, agents, t.Enabled, t.Kind, exec, t.Deferred)
	return err
}

// sealToolExec encrypts a custom tool's exec spec for storage; empty means {}.
func sealToolExec(exec json.RawMessage) (string, error) {
	if len(exec) == 0 {
		exec = json.RawMessage("{}")
	}
	return sealSecret(colToolExec, string(exec))
}

// DeleteCustomTool removes a custom tool (system=false only; built-ins protected).
func (d *DB) DeleteCustomTool(key string) error {
	_, err := d.Exec(`DELETE FROM tools WHERE key=$1 AND system=false`, key)
	return err
}

// ListCustomTools returns only the user-defined (system=false) tools.
func (d *DB) ListCustomTools() ([]*Tool, error) {
	return queryList(d, func(rows *sql.Rows) (*Tool, error) {
		t, err := scanTool(rows)
		if err != nil {
			return t, err
		}
		return t, nil
	}, `SELECT `+toolCols+` FROM tools WHERE system=false ORDER BY key`)
}

// restrictLegacyTool allows only disabling or removing bindings from a tool
// whose stored schema is already malformed. Never rewrite its schema, exec or
// other settings. Compare JSONB values in the UPDATE itself so a concurrent
// correction wins even if this save waits for its row lock. A non-nil kind
// restricts custom edits to non-system tools of that kind.
func (d *DB) restrictLegacyTool(key string, schema, agents json.RawMessage, enabled bool, kind *string, invalid error) error {
	if !json.Valid(schema) {
		return invalid // syntactically invalid JSON cannot match a JSONB value
	}
	if len(agents) == 0 || string(agents) == "null" {
		agents = json.RawMessage("[]")
	}
	var updated string
	err := d.QueryRow(`
UPDATE tools SET agents=$3, enabled=$4
WHERE key=$1 AND schema=$2::jsonb
  AND ($5::text IS NULL OR (NOT system AND kind=$5))
  AND jsonb_typeof($3::jsonb)='array' AND ($3='[]'::jsonb OR agents @> $3)
  AND (NOT $4 OR (enabled AND NOT ($3 @> agents)))
RETURNING key`, key, schema, agents, enabled, kind).Scan(&updated)
	if errors.Is(err, sql.ErrNoRows) {
		return invalid
	}
	return err
}

// UpdateTool saves the page-editable fields. key is never changed (it is welded to
// the Go handler). system tools: the caller must keep the schema structure — only
// per-param description/default and the agent binding are meant to move.
func (d *DB) UpdateTool(key, desc string, schema, agents json.RawMessage, enabled bool) error {
	if err := ValidateToolSchemaRequired(schema); err != nil {
		return d.restrictLegacyTool(key, schema, agents, enabled, nil, err)
	}
	if len(schema) == 0 {
		schema = json.RawMessage("{}")
	}
	if len(agents) == 0 {
		agents = json.RawMessage("[]")
	}
	_, err := d.Exec(`
UPDATE tools SET description=$2, schema=$3, agents=$4, enabled=$5 WHERE key=$1`,
		key, desc, schema, agents, enabled)
	return err
}
