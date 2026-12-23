package server

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// People know a task of the engine as a hunt. The titles of the chats a hunt starts, the notes
// in its chat and the answers to a new hunt say so; what an agent reads still says "task".
func TestPeopleReadHuntNotTask(t *testing.T) {
	run := mergeTriggeredRuns([]triggeredRun{{taskID: 7, message: "a"}, {taskID: 7, message: "b"}})
	if run.title != "Merged triggers · hunt#7 · 2 items" || !strings.Contains(run.message, "task #7") {
		t.Errorf("title %q, message %q", run.title, run.message)
	}
	for _, goal := range []string{"short", strings.Repeat("no target ", 12)} {
		if err := goalGateCheck(goal); err == nil || strings.Contains(err.Error(), "task") {
			t.Errorf("goal %q: %v", goal, err)
		}
	}
	for file, texts := range map[string]string{
		"scheduler.go":           `StartTriggeredRun\(tr\.AgentKey, fmt\.Sprintf\("([^"]+)"`,
		"autoar_reports.go":      `StartTriggeredRun\(tr\.AgentKey, fmt\.Sprintf\("([^"]+)"`,
		"task_llm.go":            `"(user manually[^"]+)"`,
		"intent_intervention.go": `writeErr\(w, http\.StatusConflict, "([^"]+)"`,
	} {
		source, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		found := regexp.MustCompile(texts).FindAllSubmatch(source, -1)
		if len(found) == 0 {
			t.Errorf("%s: no texts found", file)
		}
		for _, text := range found {
			if strings.Contains(strings.ToLower(string(text[1])), "task") {
				t.Errorf("%s: %s", file, text[1])
			}
		}
	}
}
