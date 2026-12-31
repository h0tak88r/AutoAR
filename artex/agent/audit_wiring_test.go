package agent

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sourceintel"
	actool "github.com/Autumn-27/norma/tool"
)

// memoryNodes answers the node queries of an exploration from a list, and every
// other query with no rows, so these tests run without PostgreSQL.
type memoryNodes struct {
	mu    sync.Mutex
	nodes [][]driver.Value // newest first
}

func (m *memoryNodes) add(kind, state string, payload map[string]any) int64 {
	raw, _ := json.Marshal(payload)
	m.mu.Lock()
	defer m.mu.Unlock()
	id := int64(len(m.nodes) + 1)
	m.nodes = slices.Insert(m.nodes, 0, majorNodeRow(id, kind, string(raw), state))
	return id
}

func (m *memoryNodes) Connect(context.Context) (driver.Conn, error) { return memoryConn{m}, nil }
func (m *memoryNodes) Driver() driver.Driver                        { return majorFakeDriver{} }

type memoryConn struct{ m *memoryNodes }

func (memoryConn) Prepare(string) (driver.Stmt, error) { return nil, errors.New("not supported") }
func (memoryConn) Close() error                        { return nil }
func (c memoryConn) Begin() (driver.Tx, error)         { return c, nil }
func (memoryConn) Commit() error                       { return nil }
func (memoryConn) Rollback() error                     { return nil }

func (memoryConn) ExecContext(context.Context, string, []driver.NamedValue) (driver.Result, error) {
	return driver.RowsAffected(1), nil
}

func (c memoryConn) QueryContext(_ context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	q := strings.Join(strings.Fields(query), " ")
	if strings.Contains(q, "INSERT INTO exploration_nodes") {
		var payload map[string]any
		if err := json.Unmarshal([]byte(fmt.Sprint(args[2].Value)), &payload); err != nil {
			return nil, err
		}
		id := c.m.add(fmt.Sprint(args[1].Value), "confirmed", payload)
		return &majorFakeRows{cols: []string{"id"}, rows: [][]driver.Value{{id}}}, nil
	}
	if !strings.HasPrefix(q, "SELECT id, kind, payload, priority, state,") {
		return &majorFakeRows{cols: []string{"none"}}, nil
	}
	c.m.mu.Lock()
	defer c.m.mu.Unlock()
	rows := &majorFakeRows{cols: make([]string, 10)}
	for _, n := range c.m.nodes {
		var p struct {
			Subtype string `json:"subtype"`
		}
		_ = json.Unmarshal(n[2].([]byte), &p)
		switch {
		case strings.Contains(q, "kind=$2") && args[1].Value != n[1]:
		case strings.Contains(q, "payload->>'subtype'=$2") && args[1].Value != p.Subtype:
		default:
			rows.rows = append(rows.rows, n)
		}
	}
	return rows, nil
}

func memoryStore(t *testing.T) (*memoryNodes, *db.ExplorationStore) {
	t.Helper()
	m := &memoryNodes{}
	raw := sql.OpenDB(m)
	t.Cleanup(func() { _ = raw.Close() })
	return m, (&db.DB{DB: raw}).Exploration(1)
}

// The sweep and the exposure are in the overview of the planner, and the
// exposure only once there is source.
func TestAuditLeadsReachTheOverview(t *testing.T) {
	const task = 900008
	exposureTask(t, task)
	m, s := memoryStore(t)
	m.add(db.KindFinding, "confirmed", map[string]any{"vulnclass": "sqli", "name": "SQL injection", "summary": "SQL injection on https://" + chainHost + "/a/b?x=1"})
	tsx := NewToolSet(s, "planner")
	tsx.SetTaskID(task)
	out := tsx.graphOverviewDataFor(t.Context(), true)
	chains, _ := out["unlocked_chains"].([]UnlockedChain)
	if chainOf(chains, sweepID) == nil {
		t.Errorf("chains = %v, want the sweep", chainIDs(chains))
	}
	if got, ok := out["source_exposure"]; ok {
		t.Errorf("source_exposure without source: %v", got)
	}
	sourceExposures.noteSurface(task, &sourceintel.Surface{Files: []sourceintel.SourceFile{exposureFile("a.py", "a\n")}}, func(string) bool { return true })
	if got, _ := tsx.graphOverviewDataFor(t.Context(), true)["source_exposure"].(map[string]any); got["lines_total"] != 1 {
		t.Errorf("source_exposure = %v", got)
	}
}

func TestIngestedSourceIsMeasured(t *testing.T) {
	const task = 900009
	exposureTask(t, task)
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "repo"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "repo", "app.py"), []byte("@app.post('/run')\ndef run():\n    pass\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	tsx := NewToolSet(nil, "worker-1")
	tsx.SetTaskID(task)
	res, err := tsx.runIngestSourceSurfaceWithBackend(t.Context(), json.RawMessage(`{"target_host":"target.example.test","source_dir":"repo"}`),
		&actool.ToolContext{WorkingDir: dir}, newFakeSourceIngestBackend("target.example.test"))
	if err != nil || res.IsError {
		t.Fatalf("%v %s", err, res.Flatten())
	}
	if got := sourceExposures.overview(task); got["lines_total"] != 3 || got["not_inspected_total"] != 1 {
		t.Errorf("source_exposure = %v", got)
	}
}

// record_fact stores the label, and the next worker gets the rule in its brief,
// not a second time among the facts.
func TestProjectInvariantWiring(t *testing.T) {
	t.Parallel()
	m, s := memoryStore(t)
	tsx := NewToolSet(s, "worker-1")
	if _, err := tsx.recordOneFact(factItem{Summary: "x", ProjectInvariant: "rule"}, 0); err == nil || len(m.nodes) != 0 {
		t.Fatalf("an unknown kind was stored: %v, %d facts", err, len(m.nodes))
	}
	if _, err := tsx.recordOneFact(factItem{Summary: "the export of https://" + pathHost + " answers 200"}, 0); err != nil {
		t.Fatal(err)
	}
	const rule = "every order route of https://" + pathHost + " checks the owner"
	id, err := tsx.recordOneFact(factItem{Summary: rule, ProjectInvariant: "shared_defense"}, 0)
	if err != nil {
		t.Fatal(err)
	}
	brief := tsx.taskBriefData(t.Context())
	if want := []projectInvariant{{ID: id, Kind: "shared_defense", Rule: rule}}; !slices.Equal(brief.ProjectInvariants, want) {
		t.Fatalf("invariants = %+v, want %+v", brief.ProjectInvariants, want)
	}
	proj := tsx.buildWorkerIntentProjection(t.Context(), makeTestNode(t, 50, db.KindIntent, "running", map[string]any{"summary": "test https://" + pathHost + "/orders"}))
	for name, list := range map[string][]map[string]any{"last_facts": brief.LastFacts, "target_facts": proj.TargetFacts} {
		raw, _ := json.Marshal(list)
		if strings.Contains(string(raw), "checks the owner") || !strings.Contains(string(raw), "answers 200") {
			t.Errorf("%s = %s, want the other fact and not the rule again", name, raw)
		}
	}
}
