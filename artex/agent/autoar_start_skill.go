package agent

import (
	"fmt"
	"strings"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

// StartSkill is the skill a check starts with.
type StartSkill struct {
	Name         string
	Dir          string // where its other files are
	Instructions string
	Loaded       func() // called once it is part of the instructions of a new check
}

// startSkill is the skill that clearly fits the intent, as a part of the worker's
// instructions, or "". Workers are told to load a skill before they hunt a class of weakness,
// and did so 3 times in 822 checks. It stands in the system prompt with the intent, so a
// summary of a long run does not lose it. again says that the check goes on after a pause.
func (d DeferredInfo) startSkill(intent *db.Node, tools []actool.CoreTool, again bool, emit func(db.Activity), worker string) string {
	if d.FittingSkill == nil || !hasResolvedTool(tools, "Skill") {
		return ""
	}
	s := d.FittingSkill(nodeSummary(intent))
	if s == nil {
		return ""
	}
	if !again {
		if s.Loaded != nil {
			s.Loaded()
		}
		if emit != nil {
			emit(db.Activity{NodeID: &intent.ID, Worker: worker, Kind: "system", Summary: fmt.Sprintf("Started with the skill %s, which fits this check.", s.Name)})
		}
	}
	return fmt.Sprintf("\n\n**The skill for this check: %s.** It is loaded already: do not load it again. It shows how to test. "+
		"What to test, where and how far is said by the intent below, and where the two differ, the intent wins. "+
		"Its other files are in %s\n<skill name=%q>\n%s\n</skill>", s.Name, s.Dir, s.Name, strings.TrimSpace(s.Instructions))
}
