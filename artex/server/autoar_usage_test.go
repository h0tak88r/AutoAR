package server

import (
	"context"
	"strconv"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/llmrec"
)

// The model calls of a chat count under its agent, and under the task that
// triggered it when it was one.
func TestChatUsageNamesAgentAndTask(t *testing.T) {
	g := newGateServer(t)
	task := taskRef(t, g.newTask(t, db.TaskCreateOptions{})).TaskID
	g.s.cfgMu.Lock()
	g.s.chatAgent = agent.NewChatAgent(llmrec.Wrap(newScopeProbeProvider(), g.m.pg, "test-model", "", "", "", func() bool { return false }),
		"test-model", g.m.dir, nil, 10000)
	g.s.cfgMu.Unlock()
	for _, tc := range []struct {
		tasks []int64
		want  string
	}{
		{nil, ""},
		{[]int64{task}, strconv.FormatInt(task, 10)},
		{[]int64{task, task + 1}, ""}, // whose it is cannot be told
	} {
		conv, err := g.m.pg.CreateConversation("reporter", "usage", nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = g.m.pg.DeleteConversation(conv.ID) })
		// The server context of this fixture is cancelled; the turn gets its own.
		ctx, cancel := context.WithCancelCause(agent.WithSourceTasks(context.Background(), tc.tasks))
		g.s.runConversationTurn(ctx, cancel, conv, "hello", g.s.convBusyKey(conv.ID))
		var worker, taskID string
		if err := g.m.pg.QueryRow(`SELECT COALESCE(worker,''),COALESCE(task_id,'') FROM llm_usage WHERE session_id=$1 ORDER BY id LIMIT 1`,
			g.s.convBusyKey(conv.ID)).Scan(&worker, &taskID); err != nil {
			t.Fatal(err)
		}
		if worker != "reporter" || taskID != tc.want {
			t.Errorf("source tasks %v: calls listed under %q, task %q, want reporter, %q", tc.tasks, worker, taskID, tc.want)
		}
	}
}
