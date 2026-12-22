package db

import (
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"strings"
)

// v7.0.0 of AutoAR kept texts, tool bindings and skills of its own for the agents in
// the database. SeedTool and SetUpAutoAR put ARTEX's back where a row still is as
// v7.0.0 left it. What an admin changed stays.

// v700Texts are the tool descriptions, tool schemas and prompts of v7.0.0 that read
// otherwise now: the first 16 digits of the SHA-256 of each, a schema as Postgres prints it.
var v700Texts = strings.Fields(`
dd02cbd493a897c8 d89517958e2f4ecd ecb4d214807444da 76d3d622c3bb8b46 2b0f4e2b7c889d45
d23ad88114d1f99a 9507720ded61e4b3 454384fde024aed5 d5ed771d618c1554 a85aaa2e4e1163f9
70df8ddcc585dadb f92f1da80bc750ac d478d2c4605a1a0e 4cc2b3e221e846c0 c480c227e150d6f9
ddb89358dba95c8d 43c3aa8018768da9 78c520d0704041eb 32a23807ddc09139
`)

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

// SetUpAutoAR prepares the agents for AutoAR: the browser is on, and nothing of v7.0.0
// is left. prompts are the built-in prompts by agent key. It works once per database.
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
		if slices.Contains(v700Texts, hex.EncodeToString(sum[:8])) {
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
