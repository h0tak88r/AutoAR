package server

import (
	"context"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Autumn-27/artex/agent"
)

// Resolving a task's agents reads the database, and every worker loop ticks
// about once a second for as long as the task exists. A task that may not claim
// work must therefore not resolve them.
func TestIdleWorkerLoopDoesNotResolveAgents(t *testing.T) {
	clearBudgetEnv(t)
	for _, tc := range []struct {
		name, status string
		paused, want bool
	}{
		{name: "running", want: true},
		{name: "paused", paused: true},
		{name: "done", status: "done"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				task := &Task{ID: "1", Status: tc.status}
				e := NewEngine(&Manager{tasks: map[string]*Task{task.ID: task}})
				if tc.paused {
					e.paused.Store(task.ID, true)
				}
				resolved := 0
				e.SetAuthoritativeAgentResolver(func(*Task) (*agent.Planner, *agent.Worker) {
					resolved++
					return nil, nil
				})
				ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
				defer cancel()
				e.workerLoop(ctx, task, "worker-1")
				if (resolved > 0) != tc.want {
					t.Errorf("agents resolved %d times in one minute, want resolved=%v", resolved, tc.want)
				}
			})
		})
	}
}

// A task can end while its agents are read, after the loop has checked its status.
func TestWorkerLoopDoesNotClaimForTaskEndedMeanwhile(t *testing.T) {
	clearBudgetEnv(t)
	synctest.Test(t, func(t *testing.T) {
		task := &Task{ID: "1"}
		e := NewEngine(&Manager{tasks: map[string]*Task{task.ID: task}})
		e.draining = true // the loop returns when it gets as far as claiming
		e.SetAuthoritativeAgentResolver(func(*Task) (*agent.Planner, *agent.Worker) {
			task.Status = "done"
			return nil, &agent.Worker{}
		})
		ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
		defer cancel()
		e.workerLoop(ctx, task, "worker-1")
		if ctx.Err() == nil {
			t.Error("the worker went on to claim work of a task that had ended")
		}
	})
}
