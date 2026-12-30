package agent

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/skill"
	actool "github.com/Autumn-27/norma/tool"
	"github.com/Autumn-27/norma/transcript"
)

// A check has the fitting skill in its instructions, before its intent, which wins. It is noted
// once, also when the check goes on after a pause.
func TestCheckStartsWithTheFittingSkill(t *testing.T) {
	d, s, task := impactFixture(t)
	addIntent := func(summary string) *db.Node {
		t.Helper()
		id, err := s.AddNode(db.KindIntent, map[string]any{"summary": summary}, 0, "running", "planner", nil)
		if err != nil {
			t.Fatal(err)
		}
		n, err := s.GetNode(id)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	loaded, offered := 0, true
	SetToolAugment(func(_ context.Context, key string) ([]actool.CoreTool, DeferredInfo, func()) {
		var tools []actool.CoreTool
		if offered {
			tools = append(tools, skill.NewRegistry(skill.Skill{Name: "paper-boats"}).Tool())
		}
		return tools, DeferredInfo{FittingSkill: func(text string) *StartSkill {
			if !strings.Contains(text, "paper boat") {
				return nil
			}
			return &StartSkill{Name: "paper-boats", Dir: "/skills/paper-boats", Instructions: "\nFold it twice.\n", Loaded: func() { loaded++ }}
		}}, func() {}
	})
	t.Cleanup(func() { SetToolAugment(nil) })

	store, workDir := transcript.NewStore(t.TempDir()), t.TempDir()
	run := func(n *db.Node) (string, []db.Activity) {
		t.Helper()
		var system string
		var notes []db.Activity
		w := NewWorker(&progressProbeProvider{response: func(_ int, req llm.CompletionRequest) (llm.Message, string, error) {
			system = strings.Join(req.System, "\n\n")
			return progressText("done"), "end_turn", nil
		}}, "fixture", workDir, store, 0, 2)
		w.SetNonStreaming(func() bool { return true })
		if _, _, err := w.Execute(t.Context(), "work#1", task, d.Assets(), s, n, passHooks{}, func(a db.Activity) {
			if a.Kind == "system" {
				notes = append(notes, a)
			}
		}, nil, nil); err != nil {
			t.Fatal(err)
		}
		return system, notes
	}

	fits := addIntent("Sink the paper boat of the second account")
	system, notes := run(fits)
	at := func(part string) int { return strings.Index(system, part) }
	if i, j := at("<skill name=\"paper-boats\">\nFold it twice.\n</skill>"), at("Sink the paper boat"); i < 0 || j < i {
		t.Errorf("the skill stands at %d, the intent at %d", i, j)
	}
	if at("where the two differ, the intent wins") < 0 || at("Its other files are in /skills/paper-boats") < 0 {
		t.Error("the block does not say what wins or where the files are")
	}
	if len(notes) != 1 || notes[0].Summary != "Started with the skill paper-boats, which fits this check." || *notes[0].NodeID != fits.ID || notes[0].Worker != "work#1" || loaded != 1 {
		t.Errorf("notes %+v, loaded %d times", notes, loaded)
	}
	if system, notes = run(fits); at("Fold it twice.") < 0 || len(notes) != 0 || loaded != 1 {
		t.Errorf("a check that goes on: skill at %d, %d notes, loaded %d times", at("Fold it twice."), len(notes), loaded)
	}

	if system, notes = run(addIntent("Read the invoices of the second account")); at("The skill for this check") >= 0 || len(notes) != 0 || loaded != 1 {
		t.Error("a check that no skill fits has one")
	}
	offered = false // the tool Skill was taken from the agent
	if system, _ = run(addIntent("Paint the paper boat")); at("The skill for this check") >= 0 || loaded != 1 {
		t.Error("an agent without the tool Skill has a skill")
	}
}

// The skill is not a reason to keep a different prompt for everybody else.
func TestNoFittingSkillChangesNothing(t *testing.T) {
	raw, _ := json.Marshal(map[string]string{"summary": "x"})
	tools := []actool.CoreTool{skill.NewRegistry().Tool()}
	n := &db.Node{ID: 1, Payload: raw}
	for _, def := range []DeferredInfo{{}, {FittingSkill: func(string) *StartSkill { return nil }}} {
		if got := def.startSkill(n, tools, false, nil, "w"); got != "" {
			t.Errorf("%q", got)
		}
	}
	def := DeferredInfo{FittingSkill: func(string) *StartSkill { return &StartSkill{Name: "a", Instructions: "b"} }}
	if got := def.startSkill(n, slices.Clip(tools), false, nil, "w"); !strings.Contains(got, "\nb\n</skill>") {
		t.Errorf("without a log: %q", got)
	}
}
