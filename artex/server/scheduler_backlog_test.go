package server

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// fakeSchedStore is an in-memory stand-in for the scheduler's tables: zero
// enabled triggers, a finding watermark, and the findings above it. It records
// scheduler_state writes so a test can assert what step() consumed.
type fakeSchedStore struct {
	mu       sync.Mutex
	state    map[string]string
	findings []int64 // finding node ids, ascending
	triggers [][]driver.Value
	tasks    []fakeSchedTask
	execs    []string
}

type fakeSchedTask struct {
	id        int64
	createdAt time.Time
}

func (f *fakeSchedStore) Connect(context.Context) (driver.Conn, error) {
	return &fakeSchedConn{store: f}, nil
}

func (f *fakeSchedStore) Driver() driver.Driver { return fakeSchedDriver{} }

type fakeSchedDriver struct{}

func (fakeSchedDriver) Open(string) (driver.Conn, error) {
	return nil, errors.New("fakeSchedDriver must be opened through Connector")
}

type fakeSchedConn struct {
	store *fakeSchedStore
}

func (c *fakeSchedConn) Prepare(string) (driver.Stmt, error) {
	return nil, errors.New("not supported")
}
func (c *fakeSchedConn) Close() error              { return nil }
func (c *fakeSchedConn) Begin() (driver.Tx, error) { return nil, errors.New("not supported") }

func (c *fakeSchedConn) QueryContext(_ context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	c.store.mu.Lock()
	defer c.store.mu.Unlock()

	switch {
	case strings.Contains(query, "FROM agent_triggers"):
		// Column count must match db.triggerCols so Scan accepts the rows.
		return &fakeSchedRows{cols: make([]string, 22), data: c.store.triggers}, nil
	case strings.Contains(query, "FROM scheduler_state"):
		key, _ := args[0].Value.(string)
		rows := &fakeSchedRows{cols: []string{"value"}}
		if v, ok := c.store.state[key]; ok {
			rows.data = [][]driver.Value{{v}}
		}
		return rows, nil
	case strings.Contains(query, "n.kind='finding'"):
		var since int64
		if len(args) > 0 {
			since, _ = args[0].Value.(int64)
		}
		rows := &fakeSchedRows{cols: []string{"id", "task_id", "description", "goal", "payload", "created_at"}}
		for _, id := range c.store.findings {
			if id > since {
				rows.data = append(rows.data, []driver.Value{
					id, int64(7), "task", "goal",
					[]byte(`{"Summary":"s","Vulnclass":"xss","Severity":"high"}`),
					time.Unix(id, 0).UTC(),
				})
			}
		}
		return rows, nil
	case strings.Contains(query, "FROM tasks") && strings.Contains(query, "id > $1"):
		var since int64
		if len(args) > 0 {
			since, _ = args[0].Value.(int64)
		}
		rows := &fakeSchedRows{cols: []string{"id", "description", "goal", "created_at"}}
		for _, task := range c.store.tasks {
			if task.id > since {
				rows.data = append(rows.data, []driver.Value{task.id, "task", "goal", task.createdAt})
			}
		}
		return rows, nil
	default:
		// Met goals, timed-out tasks, tool calls, task creates: none.
		return &fakeSchedRows{cols: []string{"id", "description", "goal"}}, nil
	}
}

func (c *fakeSchedConn) ExecContext(_ context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	c.store.mu.Lock()
	defer c.store.mu.Unlock()

	c.store.execs = append(c.store.execs, query)
	if strings.Contains(query, "INSERT INTO scheduler_state") {
		key, _ := args[0].Value.(string)
		value, _ := args[1].Value.(string)
		c.store.state[key] = value
		return driver.RowsAffected(1), nil
	}
	return nil, fmt.Errorf("unexpected exec: %s", query)
}

type fakeSchedRows struct {
	cols []string
	data [][]driver.Value
	idx  int
}

func (r *fakeSchedRows) Columns() []string { return r.cols }
func (r *fakeSchedRows) Close() error      { return nil }
func (r *fakeSchedRows) Next(dest []driver.Value) error {
	if r.idx >= len(r.data) {
		return io.EOF
	}
	copy(dest, r.data[r.idx])
	r.idx++
	return nil
}

// Triggers are opt-in, so a typical install runs with zero enabled triggers
// while findings accumulate. step() must still consume those events: if the
// watermark only advances while some trigger is enabled, the first trigger
// created later fires for the entire historical backlog instead of just new
// findings. The scheduler here has no Server, so any attempt to fire a run
// would panic; consuming silently is the only correct outcome.
func TestSchedulerStepConsumesFindingsWithNoTriggersEnabled(t *testing.T) {
	t.Parallel()
	store := &fakeSchedStore{
		state:    map[string]string{schedKeyLastFinding: "40"},
		findings: []int64{41, 42},
	}
	sqlDB := sql.OpenDB(store)
	t.Cleanup(func() { _ = sqlDB.Close() })
	sc := &Scheduler{pg: &db.DB{DB: sqlDB}}

	sc.step()

	if got := store.state[schedKeyLastFinding]; got != "42" {
		t.Fatalf("finding watermark = %q, want 42: findings seen while no trigger is enabled must be consumed, not replayed when a trigger is created later", got)
	}
	for _, q := range store.execs {
		if !strings.Contains(q, "INSERT INTO scheduler_state") {
			t.Fatalf("step with no enabled triggers wrote outside scheduler_state: %s", q)
		}
	}

	// A second tick has nothing new to consume and must not move the watermark.
	execs := len(store.execs)
	sc.step()
	if got := store.state[schedKeyLastFinding]; got != "42" {
		t.Fatalf("after second step: finding watermark = %q, want 42", got)
	}
	if len(store.execs) != execs {
		t.Fatalf("second step wrote state again (%d execs, want %d): consumed findings must stay consumed", len(store.execs), execs)
	}
}

// A task created before an on_task_create trigger was activated, but after the
// previous scheduler cycle, must not fire that trigger on the next cycle. The
// scheduler here has no Server, so any attempt to fire a run would panic. The
// watermark must still advance so the task is consumed, not reconsidered.
func TestSchedulerTaskCreateExcludesPreActivationTask(t *testing.T) {
	t.Parallel()
	activatedAt := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	store := &fakeSchedStore{
		state: map[string]string{schedKeyLastTaskCreate: "40"},
		triggers: [][]driver.Value{{
			int64(1), "agent", true, int64(0),
			false, false, false, false, true,
			"", "", "", "", "", "created",
			"", nil,
			nil, nil, nil, nil, activatedAt,
		}},
		tasks: []fakeSchedTask{{id: 41, createdAt: activatedAt.Add(-time.Second)}},
	}
	sqlDB := sql.OpenDB(store)
	t.Cleanup(func() { _ = sqlDB.Close() })
	sc := &Scheduler{pg: &db.DB{DB: sqlDB}}

	sc.step()

	if got := store.state[schedKeyLastTaskCreate]; got != "41" {
		t.Fatalf("task-create watermark = %q, want 41: a pre-activation task must be consumed without firing", got)
	}
}

// The activation bound is per trigger and per condition: an event at or after
// activation fires, an earlier event does not, and a trigger with no recorded
// activation (enabled before activation stamps existed) keeps firing.
func TestActivatedTriggersBound(t *testing.T) {
	t.Parallel()
	activatedAt := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	stamped := &db.AgentTrigger{ID: 1, TaskCreateEnabledAt: &activatedAt}
	legacy := &db.AgentTrigger{ID: 2}
	at := func(tr *db.AgentTrigger) *time.Time { return tr.TaskCreateEnabledAt }

	cases := []struct {
		name string
		e    db.TaskEvent
		want []int64
	}{
		{"before activation", db.TaskEvent{OccurredAt: activatedAt.Add(-time.Second)}, []int64{2}},
		{"at activation", db.TaskEvent{OccurredAt: activatedAt}, []int64{1, 2}},
		{"after activation", db.TaskEvent{OccurredAt: activatedAt.Add(time.Second)}, []int64{1, 2}},
		{"no event time", db.TaskEvent{}, []int64{1, 2}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := activatedTriggers([]*db.AgentTrigger{stamped, legacy}, tc.e, at)
			if len(got) != len(tc.want) {
				t.Fatalf("activatedTriggers = %v, want ids %v", got, tc.want)
			}
			for i, tr := range got {
				if tr.ID != tc.want[i] {
					t.Fatalf("activatedTriggers[%d] id = %d, want %d", i, tr.ID, tc.want[i])
				}
			}
		})
	}
}
