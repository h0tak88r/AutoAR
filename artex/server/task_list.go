package server

import (
	"hash/maphash"
	"net/http"
	"strconv"
	"strings"
)

// goalExcerptRunes is how much of a goal GET /api/tasks?goal=excerpt carries per
// task: more than a table cell shows, and small next to goals of thousands of
// characters.
const goalExcerptRunes = 300

// goalHashSeed makes goal_hash comparable within one run of the server. After a
// restart clients see a change and load again. A digest that lasts longer, such as
// SHA-256, took more time for the list than the excerpts save.
var goalHashSeed = maphash.MakeSeed()

// excerptGoal cuts the DTO's goal to goalExcerptRunes. A cut goal ends in "…"
// and sets goal_truncated, so no reader can take it for the whole text, and
// goal_hash, which also changes when only the missing text does;
// GET /api/tasks/{id} has the full goal.
func excerptGoal(dto *TaskDTO) {
	n := 0
	for i := range dto.Goal {
		if n == goalExcerptRunes {
			dto.GoalHash = strconv.FormatUint(maphash.String(goalHashSeed, dto.Goal), 16)
			dto.Goal = dto.Goal[:i] + "…"
			dto.GoalTruncated = true
			return
		}
		n++
	}
}

// foldGoal lowers s for the search. Browsers and Go lower two letters differently:
// a capital sigma at the end of a word (final sigma in the browser) and a capital
// dotted I (i with a combining dot in the browser). Either form finds the other.
func foldGoal(s string) string {
	s = strings.ReplaceAll(strings.ToLower(s), "ς", "σ")
	return strings.ReplaceAll(s, "i\u0307", "i")
}

// searchTaskGoals handles GET /api/tasks/search?q=: the ids of the tasks whose
// full goal contains q, ignoring case. It serves clients that list tasks with
// goal excerpts; they match the other fields themselves.
func (s *Server) searchTaskGoals(w http.ResponseWriter, r *http.Request) {
	ids := []string{}
	hides := s.secretMasker(r, "") // AutoAR: a reader finds what a reader is shown
	if q := foldGoal(strings.TrimSpace(r.URL.Query().Get("q"))); q != "" {
		for _, t := range s.m.List() {
			if strings.Contains(foldGoal(hides.Replace(t.goalSnapshot())), q) {
				ids = append(ids, t.ID)
			}
		}
	}
	writeJSON(w, 200, map[string]any{"ids": ids})
}
