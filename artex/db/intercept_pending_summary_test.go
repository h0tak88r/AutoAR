package db

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestTaskInterceptPendingSummary(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })
	task := "pending-summary-" + t.Name()
	t.Cleanup(func() { _, _ = d.Exec("DELETE FROM intercept_pending WHERE task_id IN ($1,$2)", task, task+"-other") })
	for _, fixture := range []struct {
		task, agent, status string
		count               int
	}{
		{task, "mainagent", "pending", 3},
		{task, "planner", "pending", 1},
		{task, "work#2 · #123", "pending", 120},
		{task, "mainagent", "allowed", 1000},
		{task, "planner", "denied", 2},
		{task, "planner", "timeout", 2},
		{task + "-other", "planner", "pending", 9},
	} {
		_, err := d.Exec(`INSERT INTO intercept_pending(task_id,agent_name,tool_name,tool_input,status,reason)
SELECT $1,$2,'Bash',jsonb_build_object('command',repeat('private-payload',300)),$3,'private reason'
FROM generate_series(1,$4::int)`, fixture.task, fixture.agent, fixture.status, fixture.count)
		if err != nil {
			t.Fatal(err)
		}
	}
	got, err := d.TaskInterceptPendingSummary(context.Background(), task)
	if err != nil || got.Total != 124 || len(got.Agents) != 3 {
		t.Fatalf("summary = %+v, err = %v", got, err)
	}
	want := map[string]int64{"mainagent": 3, "planner": 1, "work#2 · #123": 120}
	for _, agent := range got.Agents {
		if want[agent.AgentName] != agent.Count {
			t.Fatalf("wrong agent count: %+v", agent)
		}
	}
	raw, err := json.Marshal(got)
	if err != nil || len(raw) > 300 || strings.Contains(string(raw), "private") {
		t.Fatalf("summary includes details: bytes=%d err=%v", len(raw), err)
	}
	if _, err := d.Exec("UPDATE intercept_pending SET status='allowed' WHERE task_id=$1 AND status='pending'", task); err != nil {
		t.Fatal(err)
	}
	got, err = d.TaskInterceptPendingSummary(context.Background(), task)
	if err != nil || got.Total != 0 || got.Agents == nil || len(got.Agents) != 0 {
		t.Fatalf("settled summary = %+v, err = %v", got, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := d.TaskInterceptPendingSummary(ctx, task); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled query: %v", err)
	}
	var index string
	if err := d.QueryRow("SELECT indexdef FROM pg_indexes WHERE schemaname=current_schema() AND indexname='idx_intercept_pending_task_agent'").Scan(&index); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(index, "(task_id, agent_name)") || !strings.Contains(index, "WHERE (status = 'pending'") {
		t.Fatalf("missing covering partial index: %s", index)
	}
}
