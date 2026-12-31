package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
)

// The agents are ARTEX's own: the owner compares them with an ARTEX beside this one.
// These tests fail when one differs from what scripts/record-original.sh wrote down
// from ARTEX's code. After a new ARTEX was merged, run it again.

// What the agents read is ARTEX's word for word: every text in the package agent
// (prompts, tools and their answers) and the skills.
func TestAgentTextsAreTheOriginals(t *testing.T) {
	// Files ARTEX does not have. The agents read a few texts from them: networkGuardBlock, the
	// answer to a finding that was sent without its fields, what the overview left out, the
	// findings of the hunt in one line each, what to do with an account whose sign-in is saved,
	// that a repeated finding joined the first one, the skill a check starts with, the rules of the
	// mode Bug hunt and of a hunt without accounts, and why a host cannot be tested.
	ours := []string{"agent/autoar_bug_hunt.go", "agent/autoar_creds.go", "agent/autoar_finding_fields.go", "agent/autoar_gate_routes.go", "agent/autoar_input_faults.go", "agent/autoar_known.go", "agent/autoar_no_accounts.go", "agent/autoar_planner.go", "agent/autoar_projection.go", "agent/autoar_same_finding.go", "agent/autoar_start_skill.go", "agent/autoar_summary.go", "agent/autoar_unreachable.go", "agent/netguard.go", "agent/wireguard.go"}

	var have []string
	note := func(name, text string) {
		if !slices.Contains(ours, name) {
			have = append(have, fmt.Sprintf("%s %x", name, sha256.Sum256([]byte(text))))
		}
	}
	files, err := filepath.Glob("../agent/*.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(token.NewFileSet(), name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		var texts []string
		ast.Inspect(f, func(n ast.Node) bool {
			if l, ok := n.(*ast.BasicLit); ok && l.Kind == token.STRING && l.Value != `""` {
				texts = append(texts, l.Value)
			}
			_, imports := n.(*ast.ImportSpec)
			return !imports
		})
		slices.Sort(texts)
		note("agent/"+filepath.Base(name), strings.Join(texts, "\n"))
	}
	if err := filepath.WalkDir("../skills", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		raw, err := os.ReadFile(p)
		note(strings.TrimPrefix(filepath.ToSlash(p), "../"), string(raw))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	compareWithOriginal(t, "testdata/original-texts.txt", have)
}

// A new database has ARTEX's agents with their prompts and limits, its tools with their
// words, parameters and bindings, its skills and its triggers.
func TestAgentTablesAreTheOriginals(t *testing.T) {
	// What AutoAR adds: the browser, switched on as an owner does it.
	ours := []string{"sees pentest browser", "sees retester browser", "sees worker browser"}

	skipWithoutDSN(t)
	// Other tests change these tables, and a database that was used before keeps the
	// texts of the ARTEX it was made with.
	isolateTimeoutTestDB(t)
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.Close() })
	ctx, cancel := context.WithCancel(context.Background())
	s := New(ctx, m, "", m.dir, m.dir)
	t.Cleanup(func() { stopTestServer(t, s, cancel) })
	if d, ok := any(m.pg).(interface {
		SetUpAutoAR(map[string]string) error
	}); ok {
		if err := d.SetUpAutoAR(agent.BuiltinPromptSeeds()); err != nil {
			t.Fatal(err)
		}
	}
	var have []string
	for _, q := range []string{
		`SELECT 'agent '||key, to_jsonb(a)-'id'-'created_at'-'updated_at'-'current_prompt_id'||jsonb_build_object('prompt',(SELECT template_text FROM agent_prompts p WHERE p.id=a.current_prompt_id)) FROM agents a`,
		`SELECT 'variable '||a.key||' '||var_name, to_jsonb(v)-'id'-'agent_id'-'created_at'-'updated_at' FROM agent_prompt_vars v JOIN agents a ON a.id=v.agent_id`,
		`SELECT 'tool '||key, to_jsonb(t)-'id'-'created_at'-'updated_at'||jsonb_build_object('schema',schema::text) FROM tools t`,
		`SELECT 'trigger '||agent_key||' '||tool_names, to_jsonb(t)-'id'-'created_at'-'updated_at'-'finding_enabled_at'-'goal_enabled_at'-'task_timeout_enabled_at'-'tool_call_enabled_at'-'task_create_enabled_at' FROM agent_triggers t`,
		`SELECT 'skill '||a.key||' '||skill_name, jsonb_build_object('enabled',v.enabled) FROM agent_skill_visibility v JOIN agents a ON a.id=v.agent_id`,
		`SELECT 'sees '||a.key||' '||m.name, '{}'::jsonb FROM agent_visibility v JOIN agents a ON a.id=v.agent_id JOIN mcp_servers m ON m.id=v.resource_id`,
	} {
		rows, err := m.pg.Query(q)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		for rows.Next() {
			var name string
			var raw []byte
			var row map[string]any
			if err := rows.Scan(&name, &raw); err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal(raw, &row); err != nil {
				t.Fatal(err)
			}
			for _, k := range []string{"prompt", "description", "schema"} { // long ones, as in db/earlier-texts.txt
				if text, ok := row[k].(string); ok {
					sum := sha256.Sum256([]byte(text))
					row[k] = hex.EncodeToString(sum[:8])
				}
			}
			line, _ := json.Marshal(row)
			if !slices.Contains(ours, name) {
				have = append(have, name+" "+string(line))
			}
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
	}
	compareWithOriginal(t, "testdata/original-tables.txt", have)
}

// compareWithOriginal compares lines with a recorded file, or records it.
func compareWithOriginal(t *testing.T, file string, have []string) {
	t.Helper()
	slices.Sort(have)
	if os.Getenv("RECORD_ORIGINAL") != "" {
		if err := os.WriteFile(file, []byte(strings.Join(have, "\n")+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	raw, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	want := strings.Split(strings.TrimSpace(string(raw)), "\n")
	for _, l := range have {
		if !slices.Contains(want, l) {
			t.Errorf("not in ARTEX: %s", l)
		}
	}
	for _, l := range want {
		if !slices.Contains(have, l) {
			t.Errorf("only in ARTEX: %s", l)
		}
	}
}
