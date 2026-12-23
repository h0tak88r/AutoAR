package db

import (
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"slices"
	"strings"
)

// The texts of the agents are in the database, where an admin can change them. SeedTool
// and SetUpAutoAR bring those of an earlier version up to date and leave an admin's.
// v7.0.0 also had tool bindings and skills of its own, which SetUpAutoAR takes back.

// earlierTexts are the tool descriptions, tool schemas and prompts of earlier versions
// that read otherwise now: the first 16 digits of the SHA-256 of each, a schema as
// Postgres prints it. scripts/record-original.sh adds to them.
var earlierTexts = strings.Fields(earlierTextsFile)

//go:embed earlier-texts.txt
var earlierTextsFile string

// hashOf is that number for a text in SQL.
func hashOf(text string) string {
	return "left(encode(sha256(convert_to(" + text + ",'UTF8')),'hex'),16)"
}

// v700Unbound are the tools v7.0.0 took from an agent, v700Bound those it gave one.
var (
	v700Unbound = map[string][]string{
		"worker": {"ghidra_status", "ghidra_analyze", "ghidra_job", "ghidra_functions", "ghidra_decompile", "ghidra_strings",
			"ghidra_attack_surface", "ingest_bbot", "get_worker_trace", "search_all_worker_traces", "mcp_status"},
		"planner": {"add_company_scope", "list_companies"},
	}
	v700Bound = map[string][]string{
		"worker":              {"bind_finding_traffic"},
		FindingRetestAgentKey: {"list_task_credentials", "save_task_credential"},
	}
)

// PromptTyped reports whether a person wrote the prompt that an agent uses now.
func (d *DB) PromptTyped(key string) (typed bool) {
	err := d.QueryRow(`SELECT p.updated_by IS DISTINCT FROM 'system' FROM agents a JOIN agent_prompts p ON p.id=a.current_prompt_id WHERE a.key=$1`, key).Scan(&typed)
	return err == nil && typed
}

// SetUpAutoAR prepares the agents for AutoAR: their prompts are up to date, and once per
// database the browser is switched on and what v7.0.0 left is removed. prompts are the
// built-in prompts by agent key.
func (d *DB) SetUpAutoAR(prompts map[string]string) error {
	for key, text := range prompts {
		a, err := d.GetAgentByKey(key)
		if err != nil {
			return err
		}
		if a == nil {
			continue
		}
		have, err := d.CurrentPrompt(a.ID)
		if err != nil {
			return err
		}
		sum := sha256.Sum256([]byte(have))
		if slices.Contains(earlierTexts, hex.EncodeToString(sum[:8])) {
			if _, err := d.ResetPromptToDefault(a.ID, text); err != nil {
				return err
			}
		}
	}
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	did := func(q string, args ...any) bool {
		if err != nil {
			return false
		}
		res, e := tx.Exec(q, args...)
		if err = e; err != nil {
			return false
		}
		n, _ := res.RowsAffected()
		return n > 0
	}
	// The browser, as an owner switches it on: the tool server "browser" enabled, and
	// visible to the agents that test. v7.0.0 enabled it too and showed it by a skill.
	if did(`INSERT INTO settings(key,value) VALUES('autoar_browser_v2','true') ON CONFLICT DO NOTHING`) {
		did(`UPDATE mcp_servers SET enabled=true WHERE name='browser' AND transport='stdio'
AND NOT EXISTS (SELECT 1 FROM settings WHERE key='autoar_browser_v1')`)
		did(`INSERT INTO agent_visibility(agent_id,resource_kind,resource_id)
SELECT a.id,'mcp',m.id FROM agents a, mcp_servers m WHERE a.key=ANY($1) AND m.name='browser' AND m.transport='stdio'
AND NOT EXISTS (SELECT 1 FROM agent_skill_visibility v WHERE v.agent_id=a.id AND v.skill_name='browser' AND NOT v.enabled)
ON CONFLICT DO NOTHING`, []string{"worker", "pentest", FindingRetestAgentKey})
	}
	if did(`DELETE FROM settings WHERE key='autoar_unused_tools_v1'`) {
		for agent, tools := range v700Unbound {
			did(`UPDATE tools SET agents=agents||to_jsonb($1::text) WHERE key=ANY($2) AND NOT agents ? $1`, agent, tools)
		}
		for agent, tools := range v700Bound {
			did(`UPDATE tools SET agents=agents-$1::text WHERE key=ANY($2)`, agent, tools)
		}
		did(`DELETE FROM tools WHERE system AND key IN ('record_leaked_secret','report_nothing_left')`)
		did(`UPDATE agents SET interactive_shell=true WHERE key IN ('planner','worker')`)
		did(`DELETE FROM agents WHERE builtin AND key='dreamer'`)
		did(`DELETE FROM agent_skill_visibility WHERE skill_name IN ('browser','bounty-checks')`)
		did(`DELETE FROM settings WHERE key IN ('autoar_browser_v1','autoar_reporter_prompt','task_credential_retester_v1')`)
	}
	if err != nil {
		return err
	}
	return tx.Commit()
}
