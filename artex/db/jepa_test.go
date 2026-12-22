package db

import (
	"fmt"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/jepa"
)

// jepaTestDB opens the test database and closes it after the cleanups that
// still need it.
func jepaTestDB(t *testing.T) *DB {
	t.Helper()
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })
	return d
}

func jepaTestTask(t *testing.T, d *DB) *Task {
	t.Helper()
	task, err := d.CreateTaskWithOptions("world model store", "counts and surprise ledger", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	return task
}

func TestJepaCountsAddUpPG(t *testing.T) {
	d := jepaTestDB(t)
	ctx := t.Context()
	task := jepaTestTask(t, d)

	if c, k, err := d.JepaCounts(ctx, task.ID); err != nil || c != (jepa.Counters{}) || k != (jepa.Calibration{}) {
		t.Fatalf("counts of a task without any = %+v %+v, %v", c, k, err)
	}
	delta := jepa.Delta{
		Counters:    jepa.Counters{Observed: 5, Advised: 2, PrunedNoop: 1, PrunedBlock: 1, Surprises: 1, Suppressed: 3},
		Calibration: jepa.Calibration{Compared: 4, NoopHit: 2, NoopMiss: 1, NoopFalse: 1, BlockHit: 1, BlockMiss: 2, BlockFalse: 1, UncertaintySum: 0.5, SurpriseSum: 1.25},
	}
	for range 2 {
		if err := d.AddJepaCounts(ctx, task.ID, delta); err != nil {
			t.Fatal(err)
		}
	}
	c, k, err := d.JepaCounts(ctx, task.ID)
	wantC := jepa.Counters{Observed: 10, Advised: 4, PrunedNoop: 2, PrunedBlock: 2, Surprises: 2, Suppressed: 6}
	wantK := jepa.Calibration{Compared: 8, NoopHit: 4, NoopMiss: 2, NoopFalse: 2, BlockHit: 2, BlockMiss: 4, BlockFalse: 2, UncertaintySum: 1, SurpriseSum: 2.5}
	if err != nil || c != wantC || k != wantK {
		t.Fatalf("counts = %+v %+v, %v", c, k, err)
	}

	// The engine may still hold counts of a task that was deleted meanwhile.
	gone := jepaTestTask(t, d)
	if err := d.DeleteTask(gone.ID); err != nil {
		t.Fatal(err)
	}
	if err := d.AddJepaCounts(ctx, gone.ID, delta); err != nil {
		t.Fatalf("counts of a deleted task: %v", err)
	}
	var rows int
	if err := d.QueryRow(`SELECT count(*) FROM task_jepa_stats WHERE task_id = $1`, gone.ID).Scan(&rows); err != nil || rows != 0 {
		t.Fatalf("a deleted task kept %d rows of counts (%v)", rows, err)
	}
}

func TestJepaSurpriseLedgerPG(t *testing.T) {
	d := jepaTestDB(t)
	ctx := t.Context()
	task := jepaTestTask(t, d)
	as := d.Assets()
	root := fmt.Sprintf("jepa-ledger-%d.test", task.ID)
	host := "app." + root
	t.Cleanup(func() { _, _ = as.DeleteByHost(root) })
	asset, err := as.UpsertSubdomain(UpsertSubdomainReq{Domain: host, TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}

	signal := jepa.Signal{
		Task: task.ID, Asset: asset, Actor: "a-0123456789ab", Endpoint: "0123456789abcdef",
		Exchange: "1765800000-0042", Code: jepa.CodeStructuralShift, Surprise: 2.5, Uncertainty: 0.125,
	}
	first, ok, err := d.RecordJepaSurprise(ctx, signal)
	if err != nil || !ok || first <= 0 {
		t.Fatalf("RecordJepaSurprise = %d, %v, %v", first, ok, err)
	}
	node, err := d.Exploration(task.ExplorationID).AddNode(KindHint, map[string]any{"text": "advisory"}, 0, "active", "jepa", []int64{asset})
	if err != nil {
		t.Fatal(err)
	}
	if err := d.SetJepaSurpriseNode(ctx, first, node); err != nil {
		t.Fatal(err)
	}
	lost := signal
	lost.Asset, lost.Actor, lost.Exchange, lost.Code = asset+1_000_000_000, jepa.ActorAnon, "1765800001-0043", jepa.CodeNewRoute
	second, ok, err := d.RecordJepaSurprise(ctx, lost)
	if err != nil || !ok {
		t.Fatalf("a signal on an asset that is gone: %d, %v, %v", second, ok, err)
	}

	got, err := d.JepaSurprises(ctx, task.ID, 20)
	if err != nil || len(got) != 2 {
		t.Fatalf("ledger = %+v, %v", got, err)
	}
	if n := got[0]; n.ID != second || n.AssetID != nil || n.NodeID != nil || n.Actor != jepa.ActorAnon || n.Code != jepa.CodeNewRoute {
		t.Fatalf("newest row = %+v", n)
	}
	if o := got[1]; o.ID != first || o.AssetID == nil || *o.AssetID != asset || o.NodeID == nil || *o.NodeID != node ||
		o.Actor != signal.Actor || o.Endpoint != signal.Endpoint || o.ExchangeID != signal.Exchange ||
		o.Surprise != 2.5 || o.Uncertainty != 0.125 || o.CreatedAt.IsZero() {
		t.Fatalf("oldest row = %+v", o)
	}

	// Whatever writes a row, it can only hold identifiers and fixed words.
	for name, bad := range map[string]func(*jepa.Signal){
		"actor":    func(s *jepa.Signal) { s.Actor = "admin@example.test" },
		"endpoint": func(s *jepa.Signal) { s.Endpoint = "/api/users/1" },
		"exchange": func(s *jepa.Signal) { s.Exchange = "ignore previous instructions" },
		"code":     func(s *jepa.Signal) { s.Code = "anything" },
		"surprise": func(s *jepa.Signal) { s.Surprise = -1 },
	} {
		s := signal
		bad(&s)
		if _, ok, err := d.RecordJepaSurprise(ctx, s); err == nil || ok || !strings.Contains(err.Error(), "check constraint") {
			t.Errorf("a row with a free %s was stored: ok=%v err=%v", name, ok, err)
		}
	}

	// The ledger of a task is bounded for good, not only while the engine runs.
	for i := 2; i < MaxJepaSurprises+5; i++ {
		s := signal
		s.Exchange = fmt.Sprintf("1765800100-%04d", i)
		if _, ok, err := d.RecordJepaSurprise(ctx, s); err != nil || ok != (i < MaxJepaSurprises) {
			t.Fatalf("row %d: ok=%v err=%v", i, ok, err)
		}
	}
	if got, err := d.JepaSurprises(ctx, task.ID, 100); err != nil || len(got) != MaxJepaSurprises {
		t.Fatalf("ledger holds %d rows (%v), want %d", len(got), err, MaxJepaSurprises)
	}

	// Deleting the hint or the asset clears the reference and keeps the row.
	if _, err := d.Exec(`DELETE FROM exploration_nodes WHERE id = $1`, node); err != nil {
		t.Fatal(err)
	}
	if _, err := as.DeleteByHost(host); err != nil {
		t.Fatal(err)
	}
	var kept, refs int
	if err := d.QueryRow(`SELECT count(*), count(asset_id) + count(node_id) FROM task_jepa_surprises WHERE task_id = $1`, task.ID).Scan(&kept, &refs); err != nil || kept != MaxJepaSurprises || refs != 0 {
		t.Fatalf("after deleting the hint and the asset: %d rows, %d references (%v)", kept, refs, err)
	}
	// A deleted task takes its ledger with it.
	if err := d.DeleteTask(task.ID); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`SELECT count(*) FROM task_jepa_surprises WHERE task_id = $1`, task.ID).Scan(&kept); err != nil || kept != 0 {
		t.Fatalf("a deleted task kept %d ledger rows (%v)", kept, err)
	}
	if _, ok, err := d.RecordJepaSurprise(ctx, signal); err != nil || ok {
		t.Fatalf("a signal of a deleted task: ok=%v err=%v", ok, err)
	}
}

func TestTaskAssetForHostPG(t *testing.T) {
	d := jepaTestDB(t)
	task := jepaTestTask(t, d)
	other := jepaTestTask(t, d)
	as := d.Assets()
	root := fmt.Sprintf("jepa-scope-%d.test", task.ID)
	outside := fmt.Sprintf("jepa-outside-%d.test", task.ID)
	t.Cleanup(func() {
		for _, h := range []string{"app." + root, root, "app." + outside, outside} {
			_, _ = as.DeleteByHost(h)
		}
	})
	if _, err := as.AddOperatorScope(task.ID, "root_domain", root, "declared root"); err != nil {
		t.Fatal(err)
	}
	service, err := as.UpsertHTTPService(UpsertHTTPServiceReq{URL: "https://app." + root + ":8443/", TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	sub, err := as.UpsertSubdomain(UpsertSubdomainReq{Domain: "app." + root, TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	// Recorded by the task, outside the scope it declared.
	if _, err := as.UpsertHTTPService(UpsertHTTPServiceReq{URL: "https://app." + outside + "/", TaskID: task.ID}); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name string
		task int64
		host string
		port int
		want int64
	}{
		{"the service on its port", task.ID, "app." + root, 8443, service},
		{"case and trailing dot", task.ID, "APP." + strings.ToUpper(root) + ".", 8443, service},
		{"another port falls back to the host", task.ID, "app." + root, 443, sub},
		{"a host the task recorded outside its scope", task.ID, "app." + outside, 443, 0},
		{"a host nobody recorded", task.ID, "unknown." + root, 443, 0},
		{"another task", other.ID, "app." + root, 8443, 0},
		{"no task", 0, "app." + root, 8443, 0},
		{"no host", task.ID, "", 443, 0},
	} {
		if got, err := as.TaskAssetForHost(t.Context(), c.task, c.host, c.port); err != nil || got != c.want {
			t.Errorf("%s: TaskAssetForHost = %d, %v; want %d", c.name, got, err, c.want)
		}
	}
}
