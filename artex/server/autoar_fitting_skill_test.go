package server

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/norma/skill"
)

func fitSkill(t *testing.T, dir, name, header, body string) skill.Skill {
	t.Helper()
	at := filepath.Join(dir, name)
	if err := os.MkdirAll(at, 0o755); err != nil {
		t.Fatal(err)
	}
	md := "---\nname: " + name + "\ndescription: test\n" + header + "---\n" + body
	if err := os.WriteFile(filepath.Join(at, "SKILL.md"), []byte(md), 0o644); err != nil {
		t.Fatal(err)
	}
	reg, err := loadSkillsConfined(dir)
	if err != nil {
		t.Fatal(err)
	}
	s, ok := reg.Get(name)
	if !ok {
		t.Fatalf("the loader does not know %s", name)
	}
	return s
}

func TestWordsASkillFits(t *testing.T) {
	for name, tc := range map[string]struct {
		header string
		want   int
	}{
		"list":     {"fits: [SQL  injection, sqli, 'time-based', 2fa, 401]\n", 5},
		"lines":    {"fits:\n  - one\n  - two words\n", 2},
		"commas":   {"fits: one, two words, , *\n", 2},
		"none":     {"", 0},
		"empty":    {"fits:\n", 0},
		"a table":  {"fits: {a: b}\n", 0},
		"too many": {"fits: [" + strings.Repeat("a, ", maxFitWords) + "b]\n", maxFitWords},
		"too long": {"fits: [" + strings.Repeat("a", maxFitWordLen+1) + ", b]\n", 1},
	} {
		if got := len(fitWords(fitSkill(t, t.TempDir(), "s", tc.header, "x"))); got != tc.want {
			t.Errorf("%s: %d words, want %d", name, got, tc.want)
		}
	}
	if fitWords(skill.Skill{Name: "no folder"}) != nil || fitWords(skill.Skill{Name: "gone", Dir: t.TempDir()}) != nil {
		t.Error("a skill without a file has words")
	}
}

func TestSkillThatClearlyFits(t *testing.T) {
	dir := t.TempDir()
	skills := []skill.Skill{
		fitSkill(t, dir, "boats", "fits: [paper boat*, harbour, sails, knot]\n", "x"),
		fitSkill(t, dir, "trains", "fits: [steam train*, station, rails, signal box]\n", "x"),
	}
	words := map[string][]*regexp.Regexp{}
	for _, s := range skills {
		words[s.Name] = fitWords(s)
	}
	for text, want := range map[string]string{
		"Fold a Paper\n  Boat and leave the HARBOUR":              "boats",
		"paper boats, a paper boat, paper-boat and harbour":       "boats",
		"the station, station by station: stations at a station.": "trains", // one word four times
		"the station and the other station":                       "",       // one word only
		"a harbour with a station":                                "",       // one each
		"harbour, sails, station, rails":                          "",       // as much of both
		"harbour, sails, knot, station, rails":                    "boats",  // clearly more of one
		"knots, seaharbour, sails_2, harbours":                    "",       // parts of other words
		"harbour harbour harbour harbour harbour, station, rails": "boats",
		"":                       "",
		"nothing of that at all": "",
	} {
		s, ok := bestFit(text, skills, words)
		if got := s.Name; ok != (want != "") || ok && got != want {
			t.Errorf("%q: %q %v, want %q", text, got, ok, want)
		}
	}
}

// Through the skills an admin shows to the agent, to the note that it was loaded.
func TestFittingSkillOfAnAgent(t *testing.T) {
	g := newGateServer(t)
	pg, dir := g.m.pg, t.TempDir()
	fitSkill(t, dir, "boats", "fits: [paper boat*, harbour]\n", "Read ${SKILL_DIR}/more.md first.")
	fitSkill(t, dir, "hidden", "fits: [paper boat*, harbour, sails]\n", "x")
	fitSkill(t, dir, "served", "fits: [paper boat*, harbour, sails, knot]\nmcps: [fold]\n", "x")
	fitSkill(t, dir, "huge", "fits: [paper boat*, harbour, sails, knot, rope]\n", strings.Repeat("x", maxStartSkillLen+1))
	wireAgentAugment(pg, dir, nil, ExecPrivilege{}, nil)
	t.Cleanup(func() { agent.SetToolAugment(nil); agent.SetToolResolve(nil) })
	worker, err := pg.GetAgentByKey("worker")
	if err != nil {
		t.Fatal(err)
	}
	before, _ := pg.AgentSkillNames(worker.ID)
	t.Cleanup(func() { _ = pg.SetAgentSkillVisibility(worker.ID, before) })
	const task = 987654321
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM skill_usage WHERE task_id=$1`, task) })
	fitting := func(shown ...string) func(string) *agent.StartSkill {
		t.Helper()
		if err := pg.SetAgentSkillVisibility(worker.ID, shown); err != nil {
			t.Fatal(err)
		}
		_, def, cleanup := agent.ToolAugment()(agent.WithRunInfo(t.Context(), agent.RunInfo{TaskID: task, IntentID: 7}), "worker")
		t.Cleanup(cleanup)
		return def.FittingSkill
	}
	if fitting() != nil || fitting("huge") != nil {
		t.Error("an agent without a skill that says what it fits has a choice")
	}
	s := fitting("boats", "served", "huge")("a paper boat in the harbour with sails")
	if s == nil || s.Name != "boats" || filepath.Base(s.Dir) != "boats" || s.Instructions != "Read "+s.Dir+"/more.md first." {
		t.Fatalf("%+v", s)
	}
	s.Loaded()
	var name, key string
	var intent, n int
	if err := pg.QueryRow(`SELECT max(skill), max(agent_key), max(intent_id), count(*) FROM skill_usage WHERE task_id=$1 AND found`, task).Scan(&name, &key, &intent, &n); err != nil {
		t.Fatal(err)
	}
	if name != "boats" || key != "worker" || intent != 7 || n != 1 {
		t.Errorf("noted %d times: %s of %s in %d", n, name, key, intent)
	}
}
