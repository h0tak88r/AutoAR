package agent

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func TestPlannerFocusKeepsOpenGoalsAndCheckpointBeyondWindows(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("large graph", "finish old checkpoint", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	s := d.Exploration(task.ExplorationID)
	goal, err := s.AddGoal(map[string]any{"text": "still unfinished"}, "human")
	if err != nil {
		t.Fatal(err)
	}
	cp, err := s.AddNode("fact", map[string]any{"summary": "old checkpoint", "outcome": "incomplete", "checkpoint": "resume only the missing field", "evidence": strings.Repeat("large raw evidence", 1000)}, 0, "confirmed", "fixture", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.AddDigest(map[string]any{"body": "Older checkpoint is folded into this digest"}, []int64{cp}); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 120; i++ {
		id, err := s.AddGoal(map[string]any{"text": fmt.Sprintf("met history %d", i)}, "fixture")
		if err != nil {
			t.Fatal(err)
		}
		if err = s.SetNodeState(id, "met"); err != nil {
			t.Fatal(err)
		}
	}
	_, err = d.Exec(`INSERT INTO exploration_nodes(exploration_id,kind,payload,state) SELECT $1,'fact',jsonb_build_object('summary','historical evidence '||g::text),'confirmed' FROM generate_series(1,1100) g`, s.ID())
	if err != nil {
		t.Fatal(err)
	}
	tools := NewToolSet(s, "planner")
	out := tools.graphOverviewData()
	goals := out["goals"].([]map[string]any)
	if len(goals) != 100 || goals[0]["id"] != goal || out["open_goals_total"] != 1 || out["goals_total"] != 121 {
		t.Fatalf("open goal missing: %v %v", goals[0], out["open_goals_total"])
	}
	focus := out["planning_continuations"].(map[string]any)
	candidates := focus["candidates"].([]map[string]any)
	if len(candidates) != 1 || candidates[0]["id"] != cp || candidates[0]["checkpoint"] != "resume only the missing field" {
		t.Fatal("old checkpoint was lost", focus)
	}
	raw, _ := json.Marshal(focus)
	if strings.Contains(string(raw), "large raw evidence") {
		t.Fatal("raw evidence leaked into compact focus")
	}
	decorated := DecorateTool(tools.listGoals(), "legacy description", obj(map[string]any{}))
	if decorated.InputSchema()["properties"].(map[string]any)["state"] == nil {
		t.Fatal("old catalog schema removed goal pagination")
	}
	result, err := decorated.Call(t.Context(), json.RawMessage(`{"state":"open","page":1,"limit":10}`), nil)
	if err != nil || result.IsError {
		t.Fatal(result, err)
	}
	var page struct {
		Goals []struct{ ID int64 }
		Total int
	}
	if err = json.Unmarshal([]byte(result.Flatten()), &page); err != nil || page.Total != 1 || len(page.Goals) != 1 || page.Goals[0].ID != goal {
		t.Fatal(result.Flatten(), err)
	}
}

func TestPlannerFocusContinuationPagingAndSupersession(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("focus pagination", "unfinished", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	s := d.Exploration(task.ExplorationID)
	for i := 0; i < 24; i++ {
		_, err = s.AddNode("fact", map[string]any{"summary": fmt.Sprintf("checkpoint %d", i), "outcome": "incomplete", "checkpoint": "needle " + strings.Repeat("remaining ", 200)}, 0, "confirmed", "fixture", nil)
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, state := range []string{"dismissed", "origin"} {
		if _, err = s.AddNode("fact", map[string]any{"summary": "superseded", "outcome": "incomplete", "checkpoint": "needle old"}, 0, state, "fixture", nil); err != nil {
			t.Fatal(err)
		}
	}
	if _, err = s.AddNode("fact", map[string]any{"summary": "completed", "outcome": "verified", "checkpoint": "needle obsolete"}, 0, "confirmed", "fixture", nil); err != nil {
		t.Fatal(err)
	}
	tools := NewToolSet(s, "planner")
	seen := map[int64]bool{}
	cursor := int64(0)
	for {
		raw, _ := json.Marshal(map[string]any{"before": cursor, "limit": 10, "q": "needle"})
		result, err := tools.listPlanningContinuations().Call(t.Context(), raw, nil)
		if err != nil || result.IsError {
			t.Fatal(result, err)
		}
		var page struct {
			Candidates []struct {
				ID         int64
				Checkpoint string
				Truncated  bool
			}
			Total  int
			More   bool  `json:"has_more"`
			Before int64 `json:"next_before"`
		}
		if err = json.Unmarshal([]byte(result.Flatten()), &page); err != nil {
			t.Fatal(err)
		}
		if page.Total != 24 {
			t.Fatal("superseded/completed candidates leaked", page.Total)
		}
		for _, x := range page.Candidates {
			if seen[x.ID] || len([]rune(x.Checkpoint)) > 801 || !x.Truncated {
				t.Fatal("pagination or cap failure", x.ID)
			}
			seen[x.ID] = true
		}
		if !page.More {
			break
		}
		if page.Before <= 0 || (cursor > 0 && page.Before >= cursor) {
			t.Fatal("invalid cursor")
		}
		cursor = page.Before
	}
	if len(seen) != 24 {
		t.Fatal("lost continuation", len(seen))
	}
}
