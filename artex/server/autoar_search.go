package server

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// searchDB is the database for a search of r. A member finds only what the answer shows:
// what matches in a password or a key would spell it out letter by letter. before are the
// masks that the answer goes through besides the one of masked.
func (s *Server) searchDB(r *http.Request, before ...*textMasker) *db.DB {
	return s.m.PG().ForMember(hiddenBy(append(before, s.secretMasker(r, maskedTask(r)))...))
}

// maskedTask is the task that masked hides the short passwords of, too.
func maskedTask(r *http.Request) string {
	if strings.HasPrefix(r.URL.Path, "/api/tasks/") {
		return r.PathValue("id")
	}
	return r.URL.Query().Get("task")
}

// hiddenBy returns what is hidden in an answer that goes through masks.
func hiddenBy(masks ...*textMasker) *db.Hidden {
	masks = slices.DeleteFunc(masks, func(m *textMasker) bool { return m == nil })
	if len(masks) == 0 {
		return nil
	}
	var h db.Hidden
	for _, m := range masks {
		if m.replacer == nil { // the passwords and keys could not be read
			return &db.Hidden{Shown: func(string, string) string { return db.HiddenMark }}
		}
		if h.Texts = append(h.Texts, m.hides...); m.typed != nil {
			h.Texts = append(h.Texts, m.typed.hides...)
		}
	}
	slices.Sort(h.Texts)
	h.Texts = slices.Compact(h.Texts)
	const was = "\x02hidden\x02" // stands for a secretMask that the text had before, and is as long
	h.Shown = func(field, text string) string {
		if slices.Contains(plainFields, field) {
			return text
		}
		text = strings.ReplaceAll(text, secretMask, was)
		for _, m := range masks {
			text = m.value(text, field).(string)
		}
		return strings.ReplaceAll(strings.ReplaceAll(text, secretMask, db.HiddenMark), was, secretMask)
	}
	return &h
}

// byText are the lists that stand in the order of a text, with the field that has it. Between
// which others an entry stands tells how the text goes on that is hidden in it.
var byText = map[string][]string{
	"GET /api/companies":                       {"name"},
	"GET /api/task-categories":                 {"categories.name"},
	"GET /api/workspace/list":                  {"entries.name"},
	"GET /api/skills/missing":                  {"missing.skill"},
	"GET /api/skill-gaps":                      {"gaps.skill"},
	"GET /api/exploration/findings/stats":      {"vulnclasses."},
	"GET /api/exploration/findings/asset-tree": {"nodes.label"},
	"GET /api/tasks/{id}/path-scope":           {"path_scope.path"},
	"GET /api/tasks/{id}/coverage":             {"entries.surface", "entries.vector", "gaps.surface", "gaps.vector"},
}

// hiddenLast puts the entries of such a list that have something hidden in this field behind
// the others, in the order of what is shown of them.
func hiddenLast(answer any, list string) {
	name, field, inside := strings.Cut(list, ".")
	if doc, _ := answer.(map[string]any); inside {
		answer = doc[name]
	} else {
		field = name
	}
	shown := func(entry any) string { // empty for those that stay
		text := entry
		if e, ok := entry.(map[string]any); ok {
			text = e[field]
		}
		if s, _ := text.(string); !strings.Contains(s, secretMask) {
			return ""
		}
		b, _ := json.Marshal(entry)
		return string(b)
	}
	entries, _ := answer.([]any)
	slices.SortStableFunc(entries, func(a, b any) int { return strings.Compare(shown(a), shown(b)) })
}
