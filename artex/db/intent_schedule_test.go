package db

import (
	"testing"
	"time"
)

func TestIntentScheduleValidation(t *testing.T) {
	t.Parallel()
	for _, raw := range []any{"tomorrow", "2026-11-14T11:12:00", "", nil, 123} {
		if _, err := normalizeIntentSchedule(map[string]any{"not_before": raw}); err == nil {
			t.Fatalf("accepted %v", raw)
		}
	}
	p := map[string]any{"not_before": "2026-11-14T11:12:00.5+08:00", "not_before_unix": 0}
	n, err := normalizeIntentSchedule(p)
	if err != nil {
		t.Fatal(err)
	}
	due, _ := time.Parse(time.RFC3339Nano, "2026-11-14T03:12:00.5Z")
	if n["not_before_unix"] != due.Unix()+1 || n["not_before"] != "2026-11-14T03:12:00.5Z" {
		t.Fatal(n)
	}
	if p["not_before_unix"] != 0 {
		t.Fatal("mutated caller")
	}
}

func TestIntentScheduleYearBoundaries(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		input, want string
		second      int64
	}{
		{"9999-12-31T23:59:59-01:00", "9999-12-31T23:59:59-01:00", 253402304399},
		{"0000-01-01T00:00:00+01:00", "0000-01-01T00:00:00+01:00", -62167222800},
		{"9999-12-31T22:59:59.5-01:00", "9999-12-31T23:59:59.5Z", 253402300800},
		{"0000-01-01T01:00:00+01:00", "0000-01-01T00:00:00Z", -62167219200},
	} {
		got, err := normalizeIntentSchedule(map[string]any{"not_before": tc.input})
		if err != nil || got["not_before"] != tc.want || got["not_before_unix"] != tc.second {
			t.Errorf("normalize %s = %v, %v; want %s and %d", tc.input, got, err, tc.want, tc.second)
		}
	}
}

func TestDelayedIntentCannotBeClaimedOrStarveReadyWork(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	exp, err := d.CreateExploration("schedule regression", "")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM explorations WHERE id=$1`, exp)
	s := d.Exploration(exp)
	var delayed int64
	for range 25 {
		delayed, err = s.AddIntent(map[string]any{"summary": "future observation", "not_before": time.Now().Add(time.Hour).Format(time.RFC3339)}, 10, nil, "planner")
		if err != nil {
			t.Fatal(err)
		}
	}
	ready, err := s.AddIntent(map[string]any{"summary": "ready now"}, 1, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	fr, err := s.ReadyFrontier(1)
	if err != nil || len(fr) != 1 || fr[0].ID != ready {
		t.Fatalf("ready frontier %v %v", fr, err)
	}
	if ok, err := s.ClaimIntent(delayed, "worker"); err != nil || ok {
		t.Fatalf("claimed early: %v %v", ok, err)
	}
	if n, err := s.CountOpenIntents(); err != nil || n != 26 {
		t.Fatalf("pending lost: %d %v", n, err)
	}
	if active, err := s.HasActiveIntent(); err != nil || !active {
		t.Fatal("delayed work must keep task active", err)
	}
	if n, err := s.CountReadyIntents(); err != nil || n != 1 {
		t.Fatalf("ready count: %d %v", n, err)
	}
	// Simulate time becoming due without sleeping or involving a model.
	_, err = d.Exec(`UPDATE exploration_nodes SET payload=jsonb_set(payload,'{not_before_unix}',to_jsonb(extract(epoch FROM now())-1)) WHERE id=$1`, delayed)
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := s.ClaimIntent(delayed, "worker"); err != nil || !ok {
		t.Fatalf("not claimed when due: %v %v", ok, err)
	}
	if ok, _ := s.ClaimIntent(delayed, "other"); ok {
		t.Fatal("double claimed")
	}
	// Imported malformed schedules fail closed without breaking the whole queue.
	_, err = d.Exec(`UPDATE exploration_nodes SET payload=payload || '{"not_before":"bad","not_before_unix":"bad"}'::jsonb WHERE id=$1`, ready)
	if err != nil {
		t.Fatal(err)
	}
	if fr, err = s.ReadyFrontier(20); err != nil || len(fr) != 0 {
		t.Fatalf("malformed schedule %v %v", fr, err)
	}
}

// Only an intent that can still run keeps a task with no open goal open.
func TestHasActiveIntentByState(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	exp, err := d.CreateExploration("active intent states", "")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM explorations WHERE id=$1`, exp)
	s := d.Exploration(exp)
	id, err := s.AddIntent(map[string]any{"summary": "probe"}, 1, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	for state, want := range map[string]bool{
		"open": true, "running": true, "paused": true,
		"done": false, "blocked": false, "exhausted": false, "stopped": false, StateIntentDeleted: false,
	} {
		if _, err := d.Exec(`UPDATE exploration_nodes SET state=$1 WHERE id=$2`, state, id); err != nil {
			t.Fatal(err)
		}
		if got, err := s.HasActiveIntent(); err != nil || got != want {
			t.Errorf("state %s: active=%v err=%v, want %v", state, got, err, want)
		}
	}
}
