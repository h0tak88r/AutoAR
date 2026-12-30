package server

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"regexp"
	"strings"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/skill"
	"gopkg.in/yaml.v3"
)

// A skill says in the field `fits` of its header which words a check has that it is made for:
//
//	fits: [sql injection, sqli, "time-based", "injectable parameter*"]
//
// A check whose text clearly fits one skill starts with it. No skill of ARTEX has the field,
// so nothing changes until somebody adds it.
const (
	maxFitWords      = 120
	maxFitWordLen    = 80
	maxStartSkillLen = 40 << 10 // a longer one is left to the agent to load
)

// fittingSkill gives a run the choice among the skills its agent is offered, or nil when none
// of them says what it fits.
func fittingSkill(pg *db.DB, reg *skill.Registry, agentKey string, ri agent.RunInfo) func(text string) *agent.StartSkill {
	if reg == nil {
		return nil
	}
	words := map[string][]*regexp.Regexp{}
	var skills []skill.Skill
	for _, s := range reg.List() {
		if len(s.Instructions) > maxStartSkillLen || len(s.MCPs) > 0 {
			continue // the tool Skill connects the servers and names their tools
		}
		if w := fitWords(s); len(w) > 0 {
			words[s.Name] = w
			skills = append(skills, s)
		}
	}
	if len(skills) == 0 {
		return nil
	}
	return func(text string) *agent.StartSkill {
		s, ok := bestFit(text, skills, words)
		if !ok {
			return nil
		}
		return &agent.StartSkill{
			Name: s.Name, Dir: s.Dir,
			Instructions: strings.ReplaceAll(s.Instructions, "${SKILL_DIR}", s.Dir),
			Loaded: func() {
				call, err := json.Marshal(map[string]string{"name": s.Name})
				if err == nil && pg != nil {
					(&meteredSkill{pg: pg, reg: reg, agentKey: agentKey, ri: ri}).record(call)
				}
			},
		}
	}
}

// bestFit is the skill that clearly fits a text: the text has two of its words, or one of them
// four times, and no other skill comes near. A check names other classes in passing, so
// anything less is no fit, and the check starts without a skill, as before.
func bestFit(text string, skills []skill.Skill, words map[string][]*regexp.Regexp) (skill.Skill, bool) {
	text = strings.ToLower(text)
	var best skill.Skill
	first, second, fits := 0, 0, false
	for _, s := range skills {
		points, different, most := 0, 0, 0
		for _, w := range words[s.Name] {
			if n := countWord(text, w); n > 0 {
				points += min(n, 3)
				different++
				most = max(most, n)
			}
		}
		if points > first {
			best, first, second, fits = s, points, first, different >= 2 || most >= 4
		} else {
			second = max(second, points)
		}
	}
	return best, fits && 2*first >= 3*second
}

// countWord counts the places where w stands as words of their own.
func countWord(text string, w *regexp.Regexp) int {
	n := 0
	for _, at := range w.FindAllStringIndex(text, -1) {
		if (at[0] == 0 || !wordByte(text[at[0]-1])) && (at[1] == len(text) || !wordByte(text[at[1]])) {
			n++
		}
	}
	return n
}

func wordByte(c byte) bool {
	return c == '_' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z'
}

// fitWords reads the field `fits` of a skill: a list, or words with commas between them. A `*`
// stands for the rest of a word.
func fitWords(s skill.Skill) []*regexp.Regexp {
	if s.Dir == "" {
		return nil
	}
	at, err := resolveWithinRoot(s.Dir, "SKILL.md", false)
	if err != nil || !at.exists {
		return nil
	}
	md, err := os.ReadFile(at.realPath)
	if err != nil {
		return nil
	}
	head, ok := strings.CutPrefix(string(md), "---")
	if ok {
		head, _, ok = strings.Cut(head, "\n---")
	}
	if !ok || len(head) > maxSkillYAMLBytes {
		return nil
	}
	var fm struct {
		Fits any `yaml:"fits"`
	}
	if err := yaml.Unmarshal([]byte(head), &fm); err != nil {
		return nil // warnBrokenSkills says so
	}
	var list []string
	switch v := fm.Fits.(type) {
	case string:
		list = strings.Split(v, ",")
	case []any:
		for _, w := range v {
			list = append(list, fmt.Sprint(w))
		}
	}
	var out []*regexp.Regexp
	for _, w := range list {
		w = strings.Join(strings.Fields(strings.ToLower(w)), " ")
		if strings.Trim(w, "* ") == "" || len(w) > maxFitWordLen {
			continue
		}
		if len(out) == maxFitWords {
			slog.Warn("[skill] only the first words of the field fits are used", "skill", s.Name, "words", maxFitWords)
			break
		}
		w = strings.NewReplacer(`\*`, `[a-z0-9_-]*`, " ", `\s+`).Replace(regexp.QuoteMeta(w))
		out = append(out, regexp.MustCompile(w))
	}
	return out
}
