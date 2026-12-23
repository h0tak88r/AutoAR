package server

import (
	"context"
	"encoding/json"
	"net/url"
	"os"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

// An installation that comes from v7.1.1 has the tool texts and the worker's prompt of that ARTEX. Nobody edited
// them, so they follow the new version. testdata/v711-texts.json holds them as an untouched database of v7.1.1 has
// them; an earlier text of the original belongs into db/earlier-texts.txt. What the admin typed stays.
func TestTextsAfterAnUpdateFromV711(t *testing.T) {
	skipWithoutDSN(t)
	dsn, _, err := db.DSN()
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(dsn)
	if err != nil {
		t.Skip(err)
	}
	u.Path += "_from_711" // of its own: other tests change these tables
	t.Setenv("ARTEX_PG_DSN", u.String())
	start := func() map[string]string {
		t.Helper()
		m, err := NewManager(t.TempDir(), "")
		if err != nil {
			t.Fatal(err)
		}
		defer m.Close()
		ctx, cancel := context.WithCancel(context.Background())
		s := New(ctx, m, "", m.dir, m.dir)
		defer stopTestServer(t, s, cancel)
		if err := m.pg.SetUpAutoAR(agent.BuiltinPromptSeeds()); err != nil {
			t.Fatal(err)
		}
		texts := map[string]string{}
		rows, err := m.pg.Query(`SELECT 'description of '||key, description FROM tools UNION ALL SELECT 'parameters of '||key, schema::text FROM tools
UNION ALL SELECT 'prompt of '||a.key, p.template_text FROM agents a JOIN agent_prompts p ON p.id=a.current_prompt_id`)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		for rows.Next() {
			var name, text string
			if err := rows.Scan(&name, &text); err != nil {
				t.Fatal(err)
			}
			texts[name] = text
		}
		return texts
	}
	fresh := start()

	raw, err := os.ReadFile("testdata/v711-texts.json")
	if err != nil {
		t.Fatal(err)
	}
	var old struct {
		Tools map[string]struct {
			Description string          `json:"description"`
			Schema      json.RawMessage `json:"schema"`
		} `json:"tools"`
		Worker string `json:"worker"`
	}
	if err := json.Unmarshal(raw, &old); err != nil {
		t.Fatal(err)
	}
	pg, err := db.Open(u.String())
	if err != nil {
		t.Fatal(err)
	}
	for key, text := range old.Tools {
		if _, err := pg.Exec(`UPDATE tools SET description=$2, schema=$3 WHERE key=$1`, key, text.Description, text.Schema); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := pg.Exec(`UPDATE agent_prompts SET template_text=$1 WHERE id=(SELECT current_prompt_id FROM agents WHERE key='worker')`, old.Worker); err != nil {
		t.Fatal(err)
	}
	// A prompt that the admin typed stays, although the new ARTEX has another one for this agent.
	const typed = "Plan the next step. Always write to me in short sentences."
	planner, err := pg.GetAgentByKey("planner")
	if err != nil || planner == nil {
		t.Fatal(err)
	}
	if _, err := pg.SavePrompt(planner.ID, typed, "mine", "ui"); err != nil {
		t.Fatal(err)
	}
	if _, err := pg.Exec(`DELETE FROM settings WHERE key IN ($1,$2)`, plannerPromptReseedFlag, workerPromptReseedFlag); err != nil { // the refreshes v7.1.1 did not have
		t.Fatal(err)
	}
	pg.Close()
	fresh["prompt of planner"] = typed

	updated := start()
	for name, text := range fresh {
		if updated[name] != text {
			t.Errorf("after the update from v7.1.1 the %s is not what it was to be: %.100q", name, updated[name])
		}
	}
}
