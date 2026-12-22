package server

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"testing"

	"github.com/Autumn-27/artex/agent"
)

// The facts-only record_fact texts seeded by v0.7.0 and v0.7.1 asked for the
// command in evidence. The agent package's list of known defaults must hold
// their released bytes (checked by size and sha256 here, apart from that
// list), and a database that stores one of them with the v0.7 evidence item
// text is refreshed once to the current texts, even when it already ran the
// facts-only refresh.
func TestRecordFactV07DefaultsRefreshed(t *testing.T) {
	released := map[string]struct {
		sum  string
		size int
	}{
		"v0.7.0": {"dc16f3e014625f6336944028bf2caeb5b6f1feab80a70cb43a8f2c87397b9469", 2909},
		"v0.7.1": {"ef8bfd930e5b5d3bb425a87ef914045465b313d4f1d96f39e20fd44ba9e5d839", 3181},
	}
	legacyTool, _, legacyItems := agent.RecordFactLegacyDescriptions()
	found := map[string]string{}
	for _, d := range legacyTool {
		sum := sha256.Sum256([]byte(d))
		for rel, want := range released {
			if len(d) == want.size && hex.EncodeToString(sum[:]) == want.sum {
				found[rel] = d
			}
		}
	}
	for rel := range released {
		if found[rel] == "" {
			t.Fatalf("the known record_fact defaults miss the description released in %s", rel)
		}
	}
	oldEvidence := legacyItems["evidence"]
	if sum := sha256.Sum256([]byte(oldEvidence)); len(oldEvidence) != 101 || hex.EncodeToString(sum[:]) != "848fdbd2c770726c8346b8c65c717eeda720a72bfb5707aa792bec1014633eb7" {
		t.Fatalf("the known evidence item text is not the v0.7 text: %q", oldEvidence)
	}

	skipWithoutDSN(t)
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	s := &Server{m: m}
	const flag = "tool_schema_refresh_record_fact_evidence_lines"
	seed := recordFactSeed(t)
	seedSchema, _ := json.Marshal(seed.Schema)
	seedAgents, _ := json.Marshal(seed.Agents)
	defer func() {
		_ = m.pg.UpsertToolForce("record_fact", seed.Desc, seedSchema, seedAgents)
		_, _ = m.pg.Exec(`DELETE FROM settings WHERE key=$1 OR key='tool_schema_refresh_record_fact_facts_only'`, flag)
	}()
	evidenceOf := func(schema map[string]any) map[string]any {
		return schema["properties"].(map[string]any)["facts"].(map[string]any)["items"].(map[string]any)["properties"].(map[string]any)["evidence"].(map[string]any)
	}
	for rel, desc := range found {
		var stored map[string]any
		_ = json.Unmarshal(seedSchema, &stored)
		evidenceOf(stored)["description"] = oldEvidence
		raw, _ := json.Marshal(stored)
		if err := m.pg.UpsertToolForce("record_fact", desc, raw, seedAgents); err != nil {
			t.Fatal(err)
		}
		if _, err := m.pg.Exec(`DELETE FROM settings WHERE key=$1`, flag); err != nil {
			t.Fatal(err)
		}
		if err := m.pg.SetSetting("tool_schema_refresh_record_fact_facts_only", "true"); err != nil {
			t.Fatal(err)
		}
		s.seedFactInputSchema()
		s.seedFactSourceSchema()
		s.refreshRecordFactContract()
		row, err := m.pg.GetTool("record_fact")
		if err != nil || row == nil {
			t.Fatalf("%s: row: %v", rel, err)
		}
		if row.Description != seed.Desc {
			t.Errorf("%s description not replaced by the current one: %.80q", rel, row.Description)
		}
		var after map[string]any
		if err := json.Unmarshal(row.Schema, &after); err != nil {
			t.Fatal(err)
		}
		if got, want := evidenceOf(after)["description"], evidenceOf(seed.Schema)["description"]; got != want {
			t.Errorf("%s evidence item description = %v, want %v", rel, got, want)
		}
		if v, _, _ := m.pg.GetSetting(flag); v != "true" {
			t.Errorf("%s: flag = %q after the refresh, want true", rel, v)
		}
	}
}
