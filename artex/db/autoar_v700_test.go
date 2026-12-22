package db

import (
	"encoding/json"
	"testing"
)

// Texts of an earlier version are replaced, those of an admin stay. A database of v7.0.0
// gets ARTEX's bindings back once, and the browser is switched on once.
func TestSetUpAutoAR(t *testing.T) {
	d := openTargetDB(t)
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := d.Exec(q, args...); err != nil {
			t.Fatal(err)
		}
	}
	is := func(what, q string, args ...any) {
		t.Helper()
		var ok bool
		if err := d.QueryRow(`SELECT `+q, args...).Scan(&ok); err != nil || !ok {
			t.Errorf("%s: %v %v", what, ok, err)
		}
	}
	reset := func() {
		exec(`DELETE FROM settings WHERE key LIKE 'autoar\_%'`)
		exec(`DELETE FROM tools WHERE key LIKE 'v700\_%' OR key='record_leaked_secret'`)
		exec(`DELETE FROM agent_visibility WHERE resource_kind='mcp'`)
		exec(`DELETE FROM agent_skill_visibility WHERE skill_name='browser'`)
		exec(`UPDATE mcp_servers SET enabled=false WHERE name='browser'`)
	}
	reset()
	t.Cleanup(reset)
	defer func(old []string) { earlierTexts = old }(earlierTexts)
	earlierTexts = append(earlierTexts, "cba06b5736faf67e") // SHA-256 of "old"

	// The tools table: a text of an earlier version is replaced, an edit is not.
	seed := func(key, text string) {
		t.Helper()
		if err := d.SeedTool(key, text, json.RawMessage(`{"a":1}`), json.RawMessage(`["worker"]`)); err != nil {
			t.Fatal(err)
		}
	}
	seed("v700_same", "old")
	seed("v700_edited", "an admin's words")
	seed("v700_same", "new")
	seed("v700_edited", "new")
	is("a text of an earlier version", `(SELECT description='new' FROM tools WHERE key='v700_same')`)
	is("an edit", `(SELECT description='an admin''s words' FROM tools WHERE key='v700_edited')`)

	// As v7.0.0 left it. An admin has hidden the browser from the pentest agent since.
	seed("record_leaked_secret", "ours")
	exec(`INSERT INTO settings(key,value) VALUES('autoar_unused_tools_v1','true'),('autoar_browser_v1','true')`)
	exec(`UPDATE mcp_servers SET enabled=true WHERE name='browser'`)
	exec(`INSERT INTO agents(key,name,role) VALUES('dreamer','Dreamer','planner')`)
	exec(`INSERT INTO agent_skill_visibility(agent_id,skill_name,enabled) SELECT id,'browser',key<>'pentest' FROM agents WHERE key IN ('worker','pentest')`)
	exec(`UPDATE agents SET interactive_shell=false WHERE key IN ('planner','worker')`)
	seed("ghidra_job", "x")
	seed("bind_finding_traffic", "x")
	exec(`UPDATE tools SET agents='[]' WHERE key='ghidra_job'`)
	exec(`UPDATE tools SET agents='["reporter","worker"]' WHERE key='bind_finding_traffic'`)
	for key, text := range map[string]string{"goals": "old", "planner": "an admin's words"} {
		a, err := d.GetAgentByKey(key)
		if err != nil || a == nil {
			t.Fatal(key, err)
		}
		if _, err := d.SavePrompt(a.ID, text, "", ""); err != nil {
			t.Fatal(err)
		}
	}
	setUp := func() {
		t.Helper()
		if err := d.SetUpAutoAR(map[string]string{"goals": "ARTEX's", "planner": "ARTEX's"}); err != nil {
			t.Fatal(err)
		}
	}
	setUp()
	const prompt = `(SELECT p.template_text=$2 FROM agents a JOIN agent_prompts p ON p.id=a.current_prompt_id WHERE a.key=$1)`
	is("a prompt of an earlier version", prompt, "goals", "ARTEX's")
	is("an edited prompt", prompt, "planner", "an admin's words")
	is("the interactive shell", `(SELECT bool_and(interactive_shell) FROM agents WHERE key IN ('planner','worker'))`)
	is("a tool taken away", `(SELECT agents ? 'worker' FROM tools WHERE key='ghidra_job')`)
	is("a tool given", `(SELECT agents='["reporter"]' FROM tools WHERE key='bind_finding_traffic')`)
	is("tools, agents and skills of v7.0.0", `NOT EXISTS (SELECT 1 FROM tools WHERE key='record_leaked_secret') AND NOT EXISTS (SELECT 1 FROM agents WHERE key='dreamer')
AND NOT EXISTS (SELECT 1 FROM agent_skill_visibility WHERE skill_name='browser')`)
	const seen = `EXISTS (SELECT 1 FROM agent_visibility v JOIN agents a ON a.id=v.agent_id JOIN mcp_servers m ON m.id=v.resource_id
WHERE a.key=$1 AND v.resource_kind='mcp' AND m.name='browser' AND m.enabled AND v.enabled)`
	is("the browser of a worker", seen, "worker")
	is("the browser an admin hid", `NOT `+seen, "pentest")

	// What an admin changes from now on stays.
	exec(`UPDATE agents SET interactive_shell=false WHERE key='worker'`)
	exec(`UPDATE mcp_servers SET enabled=false WHERE name='browser'`)
	setUp()
	is("the shell an admin switched off", `(SELECT NOT interactive_shell FROM agents WHERE key='worker')`)
	is("the browser an admin switched off", `(SELECT NOT enabled FROM mcp_servers WHERE name='browser')`)
	exec(`UPDATE agents SET interactive_shell=true WHERE key='worker'`)

	// An empty database: only the browser is switched on.
	reset()
	setUp()
	is("the browser of a new database", seen, "worker")
	is("the browser of a new database", seen, "pentest")
}
