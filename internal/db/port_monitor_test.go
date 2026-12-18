package db

import (
	"errors"
	"strconv"
	"testing"
	"time"
)

func TestPortMonitorTargetCRUD(t *testing.T) {
	findingsTestDB(t)
	tgt, created, err := AddPortMonitorTarget(PortMonitorTarget{Target: "example.com", Kind: "domain", IncludeSubdomains: true,
		TopPorts: "100", IntervalSeconds: 43200, IsRunning: true, CreatedBy: "alice"})
	if err != nil || !created || tgt.ID == 0 {
		t.Fatalf("add: %+v created=%v err=%v", tgt, created, err)
	}
	if !tgt.IsRunning || !tgt.IncludeSubdomains || tgt.Runs != 0 || tgt.NextRunAt == 0 || tgt.CreatedBy != "alice" {
		t.Fatalf("new target = %+v", tgt)
	}

	// Adding it again changes its settings instead of duplicating it.
	again, created, err := AddPortMonitorTarget(PortMonitorTarget{Target: "example.com", Kind: "domain", IncludeSubdomains: false,
		TopPorts: "1000", IntervalSeconds: 86400, IsRunning: true})
	if err != nil || created || again.ID != tgt.ID || again.IntervalSeconds != 86400 || again.TopPorts != "1000" || again.IncludeSubdomains {
		t.Fatalf("re-add = %+v created=%v err=%v", again, created, err)
	}
	if list, _ := ListPortMonitorTargets(); len(list) != 1 {
		t.Fatalf("list = %d targets", len(list))
	}

	// Due: running and next_run_at passed; a paused target never is.
	now := time.Now().UTC().Unix() + 5
	if due, _ := DuePortMonitorTargets(now); len(due) != 1 {
		t.Fatalf("due = %d, want 1", len(due))
	}
	if err := SetPortMonitorRunning(tgt.ID, false); err != nil {
		t.Fatal(err)
	}
	if due, _ := DuePortMonitorTargets(now); len(due) != 0 {
		t.Fatalf("a paused target is due")
	}
	if got, _ := GetPortMonitorTarget(tgt.ID); got.IsRunning {
		t.Fatal("pause not saved")
	}

	if err := RecordPortMonitorFailure(tgt.ID, "naabu scan failed", now, now+1800); err != nil {
		t.Fatal(err)
	}
	if got, _ := GetPortMonitorTarget(tgt.ID); got.LastError != "naabu scan failed" || got.NextRunAt != now+1800 || got.Runs != 0 {
		t.Fatalf("failure = %+v", got)
	}

	if err := DeletePortMonitorTarget(tgt.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := GetPortMonitorTarget(tgt.ID); !errors.Is(err, ErrPortMonitorNotFound) {
		t.Fatalf("get after delete: %v", err)
	}
	if err := SetPortMonitorRunning(tgt.ID, true); !errors.Is(err, ErrPortMonitorNotFound) {
		t.Fatalf("resume unknown: %v", err)
	}
}

func TestSavePortMonitorRun(t *testing.T) {
	findingsTestDB(t)
	tgt, _, err := AddPortMonitorTarget(PortMonitorTarget{Target: "example.com", Kind: "domain", TopPorts: "100", IntervalSeconds: 43200, IsRunning: true})
	if err != nil {
		t.Fatal(err)
	}
	p := func(host string, port int) PortMonitorPort {
		return PortMonitorPort{Host: host, Port: port, Protocol: "tcp"}
	}
	t0 := int64(1_700_000_000)

	// Baseline: three open, none new.
	if err := SavePortMonitorRun(tgt.ID, PortMonitorRun{At: t0, NextRunAt: t0 + 43200, HostsTotal: 2, HostsScanned: 2, Baseline: true,
		Opened: []PortMonitorPort{p("a.example.com", 22), p("a.example.com", 443), p("b.example.com", 3306)}}); err != nil {
		t.Fatal(err)
	}
	got, _ := GetPortMonitorTarget(tgt.ID)
	if got.Runs != 1 || got.OpenPorts != 3 || got.HostsWithPorts != 2 || got.LastRunAt != t0 || got.LastOpened != 0 {
		t.Fatalf("after baseline = %+v", got)
	}

	// Next run: 8080 opens (new), 22 closes, 3306's host is silent (missed).
	t1 := t0 + 43200
	if err := SavePortMonitorRun(tgt.ID, PortMonitorRun{At: t1, NextRunAt: t1 + 43200, HostsTotal: 600, HostsScanned: 500, HostCapHit: true,
		Opened: []PortMonitorPort{p("a.example.com", 8080)},
		Seen:   []PortMonitorPort{p("a.example.com", 443)},
		Missed: []PortMonitorPort{p("b.example.com", 3306)},
		Closed: []PortMonitorPort{p("a.example.com", 22)}}); err != nil {
		t.Fatal(err)
	}
	got, _ = GetPortMonitorTarget(tgt.ID)
	if got.Runs != 2 || got.OpenPorts != 3 || got.LastOpened != 1 || got.LastClosed != 1 || !got.HostCapHit || got.HostsTotal != 600 {
		t.Fatalf("after run 2 = %+v", got)
	}
	view, _ := PortMonitorPortsForView(tgt.ID, got.LastRunAt)
	byKey := map[string]PortMonitorPort{}
	for _, v := range view {
		byKey[v.Host+":"+strconv.Itoa(v.Port)] = v
	}
	if !byKey["a.example.com:8080"].IsNew || byKey["a.example.com:443"].IsNew {
		t.Errorf("new flags: %+v", view)
	}
	if byKey["a.example.com:22"].ClosedAt != t1 {
		t.Errorf("closed port not listed for the latest run: %+v", byKey["a.example.com:22"])
	}
	if byKey["a.example.com:443"].LastSeen != t1 || byKey["a.example.com:443"].FirstSeen != t0 {
		t.Errorf("seen port times: %+v", byKey["a.example.com:443"])
	}
	if m := byKey["b.example.com:3306"]; m.Misses != 1 || m.ClosedAt != 0 || m.LastSeen != t0 {
		t.Errorf("missed port: %+v", m)
	}
	open, _ := PortMonitorOpenPorts(tgt.ID)
	if len(open) != 3 {
		t.Fatalf("open ports = %d, want 3", len(open))
	}

	// A closed port that answers again reopens as new, with fresh times.
	t2 := t1 + 43200
	if err := SavePortMonitorRun(tgt.ID, PortMonitorRun{At: t2, NextRunAt: t2 + 43200,
		Opened: []PortMonitorPort{p("a.example.com", 22)}, Seen: []PortMonitorPort{p("a.example.com", 443), p("a.example.com", 8080), p("b.example.com", 3306)}}); err != nil {
		t.Fatal(err)
	}
	view, _ = PortMonitorPortsForView(tgt.ID, t2)
	for _, v := range view {
		switch {
		case v.Port == 22 && (!v.IsNew || v.ClosedAt != 0 || v.FirstSeen != t2):
			t.Errorf("reopened 22 = %+v", v)
		case v.Port == 8080 && v.IsNew:
			t.Errorf("8080 still new a run later")
		case v.Port == 3306 && v.Misses != 0:
			t.Errorf("3306 misses not reset: %+v", v)
		}
	}

	// Closed rows are pruned after 30 days.
	if err := SavePortMonitorRun(tgt.ID, PortMonitorRun{At: t2 + 60, NextRunAt: t2 + 43200, Closed: []PortMonitorPort{p("a.example.com", 22)}}); err != nil {
		t.Fatal(err)
	}
	if all, _ := portMonitorPorts(tgt.ID, `1=1`); len(all) != 4 {
		t.Fatalf("rows = %d, want 4 before the prune", len(all))
	}
	late := t2 + int64(31*24*3600)
	if err := SavePortMonitorRun(tgt.ID, PortMonitorRun{At: late, NextRunAt: late + 43200, Seen: []PortMonitorPort{p("a.example.com", 443)}}); err != nil {
		t.Fatal(err)
	}
	if all, _ := portMonitorPorts(tgt.ID, `1=1`); len(all) != 3 {
		t.Fatalf("rows = %d, want the old closed row pruned", len(all))
	}

	// Deleting the target removes its ports.
	if err := DeletePortMonitorTarget(tgt.ID); err != nil {
		t.Fatal(err)
	}
	if all, _ := portMonitorPorts(tgt.ID, `1=1`); len(all) != 0 {
		t.Fatalf("ports left after delete: %d", len(all))
	}
	// Saving a run for a removed target does nothing.
	if err := SavePortMonitorRun(tgt.ID, PortMonitorRun{At: late, Opened: []PortMonitorPort{p("a.example.com", 1)}}); !errors.Is(err, ErrPortMonitorNotFound) {
		t.Fatalf("save for deleted target: %v", err)
	}
}
