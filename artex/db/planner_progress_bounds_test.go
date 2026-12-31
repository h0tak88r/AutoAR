package db

import (
	"context"
	"encoding/json"
	"io/fs"
	"os"
	"strings"
	"testing"
	"time"
)

// These need PostgreSQL (ARTEX_PG_DSN); they skip without it.

func planningFixture(t *testing.T) (*DB, *ExplorationStore, int64) {
	t.Helper()
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTask("planning breaker fixture", "compare fixtures", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	s := d.Exploration(task.ExplorationID)
	if _, err := s.AddGoal(map[string]any{"text": "compare fixtures"}, "fixture"); err != nil {
		t.Fatal(err)
	}
	return d, s, task.ID
}

// tripBreaker records MaxPlanningFailures failed rounds on the current input.
func tripBreaker(t *testing.T, s *ExplorationStore) {
	t.Helper()
	ctx := context.Background()
	for range MaxPlanningFailures {
		snap, err := s.PlanningSnapshot(ctx)
		if err != nil {
			t.Fatal(err)
		}
		next := time.Now().Add(30 * time.Second)
		if err := s.SavePlanningProgress(ctx, snap, "stalled", "fixture empty round", &next); err != nil {
			t.Fatal(err)
		}
	}
	p, err := s.PlanningProgress(ctx)
	if err != nil || p.State != "needs_attention" {
		t.Fatalf("breaker not tripped: %+v %v", p, err)
	}
}

func planningAllowedLater(t *testing.T, s *ExplorationStore) bool {
	t.Helper()
	ok, err := s.PlanningAllowed(context.Background(), time.Now().Add(24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	return ok
}

// The retry schedule itself; no PostgreSQL needed.
func TestPlanningRetryDelaySchedule(t *testing.T) {
	t.Parallel()
	for failures, want := range map[int]time.Duration{1: 30 * time.Second, 2: 5 * time.Minute, 3: 30 * time.Minute} {
		if got, ok := PlanningRetryDelay(failures); !ok || got != want {
			t.Errorf("failures=%d: delay=%v ok=%v, want %v", failures, got, ok, want)
		}
	}
	for _, failures := range []int{0, MaxPlanningFailures + 1, MaxPlanningFailures + 2} {
		if got, ok := PlanningRetryDelay(failures); ok {
			t.Errorf("failures=%d: delay=%v, want no further retry", failures, got)
		}
	}
}

// The static-wait backoff schedule itself; no PostgreSQL needed.
func TestPlanningWaitDelaySchedule(t *testing.T) {
	t.Parallel()
	for count, want := range map[int]time.Duration{1: 10 * time.Minute, 2: 30 * time.Minute, 3: 60 * time.Minute} {
		if got, ok := PlanningWaitDelay(count); !ok || got != want {
			t.Errorf("count=%d: delay=%v ok=%v, want %v", count, got, ok, want)
		}
	}
	for _, count := range []int{0, MaxPlanningFailures + 1, MaxPlanningFailures + 2} {
		if got, ok := PlanningWaitDelay(count); ok {
			t.Errorf("count=%d: delay=%v, want no further static wait", count, got)
		}
	}
}

// Repeated static-blocker waits (e.g. a paused or blocked intent with no future
// not_before scheduled work) on unchanged input back off (10m, 30m, 60m) and
// then move to needs_attention instead of spinning every 10 minutes forever.
// A scheduled future intent (open with not_before > now) keeps waiting without
// tripping the static-wait breaker.
func TestPlanningStaticWaitBackoffThenNeedsAttention(t *testing.T) {
	_, s, _ := planningFixture(t)
	ctx := context.Background()
	pausedID, err := s.AddIntent(map[string]any{"summary": "paused operator prerequisite"}, 0, nil, "fixture")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetIntentState(pausedID, "paused"); err != nil {
		t.Fatal(err)
	}
	snap, err := s.PlanningSnapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	allowedAt := func(at time.Time) bool {
		t.Helper()
		ok, err := s.PlanningAllowed(ctx, at)
		if err != nil {
			t.Fatal(err)
		}
		return ok
	}
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	// A pre-existing waiting row with failures=0 (e.g. from a scheduled wait or
	// pre-upgrade row) must still receive its first 10-minute deadline rather than
	// stranding next_check_at as NULL.
	preDeadline := now.Add(5 * time.Minute)
	if err := s.SavePlanningProgress(ctx, snap, "waiting", "pre-existing waiting row", &preDeadline); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveStaticPlanningWait(ctx, snap, "first static wait after zero-failure wait", now); err != nil {
		t.Fatal(err)
	}
	if p, err := s.PlanningProgress(ctx); err != nil || p.State != "waiting" || p.Failures != 1 || p.NextCheck == nil || !p.NextCheck.Equal(now.Add(10*time.Minute)) {
		t.Fatalf("after zero-failure waiting row: %+v %v, want waiting with failures=1 and +10m deadline", p, err)
	}
	// Prior provider/storage retries on the same input must not consume the
	// static-wait backoff budget when a valid static wait follows.
	for range MaxPlanningFailures {
		if err := s.RecordPlanningRetry(ctx, snap, "transient provider outage", now); err != nil {
			t.Fatal(err)
		}
	}
	for i, wait := range []time.Duration{10 * time.Minute, 30 * time.Minute, 60 * time.Minute} {
		_, hasScheduled, err := s.ValidatePlanningWaitKind(ctx, []int64{pausedID}, "waiting on paused intent", now)
		if err != nil || hasScheduled {
			t.Fatalf("static wait %d validation: hasScheduled=%v err=%v", i+1, hasScheduled, err)
		}
		if err := s.SaveStaticPlanningWait(ctx, snap, "waiting on paused intent", now); err != nil {
			t.Fatal(err)
		}
		p, err := s.PlanningProgress(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if p.State != "waiting" || p.Failures != i+1 || p.NextCheck == nil || !p.NextCheck.Equal(now.Add(wait)) {
			t.Fatalf("static wait %d: %+v, want waiting with next_check=%v (+%v)", i+1, p, now.Add(wait), wait)
		}
		if allowedAt(now.Add(wait - time.Second)) {
			t.Fatalf("static wait %d: planning allowed before %v wait ended", i+1, wait)
		}
		if !allowedAt(now.Add(wait)) {
			t.Fatalf("static wait %d: planning still held at next_check", i+1)
		}
		now = now.Add(wait)
	}
	if err := s.SaveStaticPlanningWait(ctx, snap, "waiting on paused intent", now); err != nil {
		t.Fatal(err)
	}
	if p, err := s.PlanningProgress(ctx); err != nil || p.State != "needs_attention" || p.Failures != MaxPlanningFailures+1 || p.NextCheck != nil {
		t.Fatalf("after static wait budget spent: %+v %v, want needs_attention without next_check", p, err)
	}
	if planningAllowedLater(t, s) {
		t.Fatal("statically blocked task kept consuming planner rounds")
	}

	// Repeating the identical static wait write while the blocker fingerprint
	// stays unchanged must stay idempotent and keep needs_attention intact.
	if err := s.SaveStaticPlanningWait(ctx, snap, "waiting on paused intent", now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if p, err := s.PlanningProgress(ctx); err != nil || p.State != "needs_attention" || p.Reason != "waiting on paused intent" || p.Failures != MaxPlanningFailures+1 || p.NextCheck != nil {
		t.Fatalf("repeated static wait after needs_attention: %+v %v, want needs_attention intact without next_check", p, err)
	}
	if planningAllowedLater(t, s) {
		t.Fatal("repeated static wait write reopened planning from needs_attention")
	}

	// A genuine graph change resets static waits back to the 10-minute backoff.
	if _, err := s.AddNode("fact", map[string]any{"summary": "worker observed new blocker update"}, 0, "confirmed", "worker-1", nil); err != nil {
		t.Fatal(err)
	}
	changedSnap, err := s.PlanningSnapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if changedSnap.Fingerprint == snap.Fingerprint {
		t.Fatal("fixture: worker fact did not change planning fingerprint")
	}
	resetAt := now.Add(2 * time.Minute)
	if err := s.SaveStaticPlanningWait(ctx, changedSnap, "reopened on changed input", resetAt); err != nil {
		t.Fatal(err)
	}
	if p, err := s.PlanningProgress(ctx); err != nil || p.State != "waiting" || p.Failures != 1 || p.NextCheck == nil || !p.NextCheck.Equal(resetAt.Add(10*time.Minute)) {
		t.Fatalf("after genuine fingerprint change from needs_attention: %+v %v, want waiting with failures=1 and +10m deadline", p, err)
	}

	// New operator input reopens planning; a future scheduled intent stays in waiting.
	futureID, err := s.AddIntent(map[string]any{"summary": "scheduled retry", "not_before": now.Add(2 * time.Hour).Format(time.RFC3339)}, 0, nil, "human")
	if err != nil {
		t.Fatal(err)
	}
	snap2, err := s.PlanningSnapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for range MaxPlanningFailures + 2 {
		next, hasScheduled, err := s.ValidatePlanningWaitKind(ctx, []int64{futureID}, "waiting for scheduled retry", now)
		if err != nil || !hasScheduled {
			t.Fatalf("scheduled wait validation: hasScheduled=%v err=%v", hasScheduled, err)
		}
		if err := s.SavePlanningProgress(ctx, snap2, "waiting", "waiting for scheduled retry", &next); err != nil {
			t.Fatal(err)
		}
		p, err := s.PlanningProgress(ctx)
		if err != nil || p.State != "waiting" || p.NextCheck == nil {
			t.Fatalf("scheduled wait unexpectedly tripped: %+v %v", p, err)
		}
	}
}

// A retrying save (provider, storage or timeout error) counts like an empty
// round and never resets the counter. Each failure on unchanged input waits
// longer, 30 s, 5 min, then 30 min, and the failure after the 30 min wait
// stops at needs_attention instead of retrying forever. The stored next_check
// is compared with the injected failure time.
func TestPlanningRetryBackoffThenNeedsAttention(t *testing.T) {
	_, s, _ := planningFixture(t)
	ctx := context.Background()
	snap, err := s.PlanningSnapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	allowedAt := func(at time.Time) bool {
		t.Helper()
		ok, err := s.PlanningAllowed(ctx, at)
		if err != nil {
			t.Fatal(err)
		}
		return ok
	}
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	for i, wait := range []time.Duration{30 * time.Second, 5 * time.Minute, 30 * time.Minute} {
		if err := s.RecordPlanningRetry(ctx, snap, "synthetic provider outage", now); err != nil {
			t.Fatal(err)
		}
		p, err := s.PlanningProgress(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if p.State != "retrying" || p.Failures != i+1 || p.NextCheck == nil || !p.NextCheck.Equal(now.Add(wait)) {
			t.Fatalf("failure %d: %+v, want retrying with next_check=%v (+%v)", i+1, p, now.Add(wait), wait)
		}
		if allowedAt(now.Add(wait - time.Second)) {
			t.Fatalf("failure %d: planning allowed before the %v wait ended", i+1, wait)
		}
		if !allowedAt(now.Add(wait)) {
			t.Fatalf("failure %d: planning still held at next_check", i+1)
		}
		now = now.Add(wait) // the next attempt runs at the deadline
	}
	if err := s.RecordPlanningRetry(ctx, snap, "synthetic provider outage", now); err != nil {
		t.Fatal(err)
	}
	if p, err := s.PlanningProgress(ctx); err != nil || p.State != "needs_attention" || p.Failures != MaxPlanningFailures+1 || p.NextCheck != nil {
		t.Fatalf("failure after the 30 min wait: %+v %v, want needs_attention without a next check", p, err)
	}
	if planningAllowedLater(t, s) {
		t.Fatal("a persistent error keeps consuming provider calls")
	}
	if err := s.SavePlanningProgress(ctx, snap, "retrying", "x", nil); err == nil {
		t.Fatal("SavePlanningProgress recorded a retrying round without its backoff")
	}
	// Real progress still resets the counter.
	if err := s.SavePlanningProgress(ctx, snap, "active", "work dispatched", nil); err != nil {
		t.Fatal(err)
	}
	if p, err := s.PlanningProgress(ctx); err != nil || p.Failures != 0 || p.State != "active" {
		t.Fatalf("after progress: %+v %v", p, err)
	}
}

// Nodes the planner writes do not re-arm the breaker; worker and human nodes,
// a planner intent that a worker moved, task scope set by a human, and assets
// linked to the task do.
func TestPlanningFingerprintPlannerWritesVersusNewInput(t *testing.T) {
	d, s, taskID := planningFixture(t)
	tripBreaker(t, s)

	// Planner writes: a fact, a hint, a scheduled intent, agent task scope.
	if _, err := s.AddNode("fact", map[string]any{"summary": "planner note"}, 0, "confirmed", "planner", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddNode("hint", map[string]any{"text": "planner hint"}, 0, "active", "planner", nil); err != nil {
		t.Fatal(err)
	}
	intent, err := s.AddIntent(map[string]any{"summary": "scheduled planner step", "not_before": time.Now().Add(time.Hour).Format(time.RFC3339)}, 0, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`INSERT INTO task_scope(task_id, kind, value, source, reason) VALUES($1,'keyword','planner-widened','agent','fixture')`, taskID); err != nil {
		t.Fatal(err)
	}
	if planningAllowedLater(t, s) {
		t.Fatal("planner-written nodes or agent scope re-armed the breaker")
	}

	reopen := []struct {
		name string
		do   func() error
	}{
		{"worker fact", func() error {
			_, err := s.AddNode("fact", map[string]any{"summary": "worker observed fixture C"}, 0, "confirmed", "worker-1", nil)
			return err
		}},
		{"human hint", func() error {
			_, err := s.AddNode("hint", map[string]any{"text": "operator hint"}, 0, "active", "human", nil)
			return err
		}},
		{"planner intent moved by a human", func() error { return s.SetIntentState(intent, "paused") }},
		{"manual task scope", func() error {
			_, err := d.Exec(`INSERT INTO task_scope(task_id, kind, value, source, reason) VALUES($1,'keyword','operator-added','manual','fixture')`, taskID)
			return err
		}},
		{"manual task scope removed", func() error {
			_, err := d.Exec(`DELETE FROM task_scope WHERE task_id=$1 AND source='manual' AND value='operator-added'`, taskID)
			return err
		}},
		{"asset linked to the task", func() error {
			_, err := d.Exec(`INSERT INTO assets(type, domain, root_domain, task_ids) VALUES('subdomain', $1, 'fixture.test', ARRAY[$2::bigint])`,
				"a"+strings.ReplaceAll(time.Now().Format("150405.000000000"), ".", "")+".fixture.test", taskID)
			return err
		}},
	}
	for _, step := range reopen {
		if err := step.do(); err != nil {
			t.Fatalf("%s: %v", step.name, err)
		}
		if !planningAllowedLater(t, s) {
			t.Fatalf("%s did not reopen planning", step.name)
		}
		tripBreaker(t, s) // re-arm on the new input for the next step
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM assets WHERE root_domain='fixture.test' AND $1::bigint = ANY(task_ids)`, taskID)
	})
}

// Saving the same credential twice seals its password again with a new
// ciphertext; the fingerprint must not change, or the save re-arms the breaker.
func TestPlanningFingerprintIgnoresCredentialResave(t *testing.T) {
	d, s, taskID := planningFixture(t)
	in := TaskCredentialInput{Domain: "fixture.invalid", Username: "fixture-user", Password: "fixture-only-not-a-real-secret", Source: "user"}
	sealed := func() string {
		t.Helper()
		var v string
		if err := d.QueryRow(`SELECT password FROM task_credentials WHERE task_id=$1`, taskID).Scan(&v); err != nil {
			t.Fatal(err)
		}
		return v
	}
	if _, err := d.UpsertTaskCredential(taskID, in); err != nil {
		t.Fatal(err)
	}
	first, firstSealed := snapshotFingerprint(t, s), sealed()
	if _, err := d.UpsertTaskCredential(taskID, in); err != nil {
		t.Fatal(err)
	}
	if sealed() == firstSealed {
		t.Fatal("fixture: the second save kept the same ciphertext")
	}
	if second := snapshotFingerprint(t, s); second != first {
		t.Fatalf("fingerprint changed on an identical credential save: %s -> %s", first, second)
	}
	in.Password, in.SecretKind = testNTHash, SecretNTHash
	if _, err := d.UpsertTaskCredential(taskID, in); err != nil {
		t.Fatal(err)
	}
	if third := snapshotFingerprint(t, s); third == first {
		t.Fatal("a hash that is added to the account is no new input")
	}
}

func snapshotFingerprint(t *testing.T, s *ExplorationStore) string {
	t.Helper()
	snap, err := s.PlanningSnapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return snap.Fingerprint
}

// planner_progress is created by a numbered migration, not schema.sql, and the
// migration replaces a state constraint written by the earlier boot-time DDL.
func TestPlannerProgressMigration(t *testing.T) {
	schema, err := os.ReadFile("schema.sql")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(schema), "planner_progress") {
		t.Fatal("schema.sql still carries planner_progress DDL; it belongs in a numbered migration")
	}
	d, s, _ := planningFixture(t)
	ctx := context.Background()
	migration, err := fs.ReadFile(migrationsFS(), "0021_planner_progress.sql")
	if err != nil {
		t.Fatal(err)
	}
	// A database that ran the earlier boot-time DDL has the constraint
	// without 'retrying'.
	if _, err := d.Exec(`DELETE FROM planner_progress WHERE exploration_id=$1`, s.ID()); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`ALTER TABLE planner_progress DROP CONSTRAINT planner_progress_state_check;
ALTER TABLE planner_progress ADD CONSTRAINT planner_progress_state_check CHECK(state IN ('active','waiting','stalled','needs_attention')) NOT VALID`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(string(migration)) }) // never leave the old constraint behind
	snap, err := s.PlanningSnapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.RecordPlanningRetry(ctx, snap, "x", time.Now()); err == nil {
		t.Fatal("old constraint accepted retrying; fixture did not take effect")
	}
	if _, err := d.Exec(string(migration)); err != nil {
		t.Fatal(err)
	}
	if err := s.RecordPlanningRetry(ctx, snap, "x", time.Now()); err != nil {
		t.Fatalf("after the migration: %v", err)
	}
}

func TestPlanningWaitCandidatesAndCodes(t *testing.T) {
	_, s, _ := planningFixture(t)
	ctx := context.Background()
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	pausedID, err := s.AddIntent(map[string]any{"summary": "paused prerequisite"}, 0, nil, "fixture")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetIntentState(pausedID, "paused"); err != nil {
		t.Fatal(err)
	}
	futureID, err := s.AddIntent(map[string]any{"summary": "scheduled prerequisite", "not_before": now.Add(time.Hour).Format(time.RFC3339)}, 0, nil, "fixture")
	if err != nil {
		t.Fatal(err)
	}
	doneID, err := s.AddIntent(map[string]any{"summary": "already finished"}, 0, nil, "fixture")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetIntentState(doneID, "done"); err != nil {
		t.Fatal(err)
	}
	factID, err := s.AddNode(KindFact, map[string]any{"summary": "blocked fact", "outcome": "blocked", "evidence": "fixture log", "revisit_condition": "fixture repaired"}, 0, "confirmed", "fixture", nil)
	if err != nil {
		t.Fatal(err)
	}
	candidates, more, err := s.PlanningWaitCandidates(ctx, now, 5)
	if err != nil {
		t.Fatal(err)
	}
	if more {
		t.Fatal("unexpected has_more for 3 candidates")
	}
	got := map[int64]PlanningWaitCandidate{}
	for _, c := range candidates {
		got[c.NodeID] = c
	}
	if c, ok := got[pausedID]; !ok || c.ReasonCode != "PAUSED" {
		t.Fatalf("paused candidate = %+v", got[pausedID])
	}
	if c, ok := got[futureID]; !ok || c.ReasonCode != "SCHEDULED" || c.NextCheckAt == nil {
		t.Fatalf("scheduled candidate = %+v", got[futureID])
	}
	if c, ok := got[factID]; !ok || c.ReasonCode != "BLOCKED_FACT" {
		t.Fatalf("blocked fact candidate = %+v", got[factID])
	}
	if _, ok := got[doneID]; ok {
		t.Fatal("finished intent appeared as wait candidate")
	}
	if _, _, err := s.ValidatePlanningWaitKind(ctx, []int64{doneID}, "waiting on done", now); err == nil || !strings.Contains(err.Error(), "WAIT_INVALID") || !strings.Contains(err.Error(), "ALREADY_FINISHED") {
		t.Fatalf("done wait error = %v", err)
	}
	if _, _, err := s.ValidatePlanningWaitKind(ctx, []int64{999999999}, "waiting on missing", now); err == nil || !strings.Contains(err.Error(), "WAIT_INVALID") || !strings.Contains(err.Error(), "NOT_FOUND") {
		t.Fatalf("missing wait error = %v", err)
	}
	limited, hasMore, err := s.PlanningWaitCandidates(ctx, now, 1)
	if err != nil || len(limited) != 1 || !hasMore {
		t.Fatalf("limited candidates = %+v more=%v err=%v", limited, hasMore, err)
	}
}

func TestPlanningWaitCandidatesSkipInvalidNewerNodes(t *testing.T) {
	_, s, _ := planningFixture(t)
	ctx := context.Background()
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	pausedID, err := s.AddIntent(map[string]any{"summary": "older paused prerequisite"}, 0, nil, "fixture")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetIntentState(pausedID, "paused"); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 120; i++ {
		if _, err := s.AddNode(KindFact, map[string]any{"summary": "incomplete blocked fact", "outcome": "blocked"}, 0, "confirmed", "fixture", nil); err != nil {
			t.Fatal(err)
		}
	}
	candidates, more, err := s.PlanningWaitCandidates(ctx, now, 5)
	if err != nil || more {
		t.Fatalf("candidates more=%v err=%v", more, err)
	}
	found := false
	for _, c := range candidates {
		if c.NodeID == pausedID && c.ReasonCode == "PAUSED" {
			found = true
		}
	}
	if !found {
		t.Fatalf("older paused candidate hidden by newer invalid rows: %+v", candidates)
	}
}

func TestPlanningWaitCandidatesBoundAndValidate(t *testing.T) {
	_, s, _ := planningFixture(t)
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	var newest int64
	for i := 0; i < 6; i++ {
		id, err := s.AddNode(KindIntent, map[string]any{"summary": "fixture"}, 0, "paused", "fixture", nil)
		if err != nil {
			t.Fatal(err)
		}
		newest = id
	}
	// These pass the structural checks but must fail the definitive Go check.
	if _, err := s.db.Exec(`INSERT INTO exploration_nodes(exploration_id,kind,state,payload)
SELECT $1,'fact','confirmed','{"outcome":"blocked","evidence":"fixture","revisit_condition":"later","source":"target_response"}'::jsonb
FROM generate_series(1,105)`, s.expID); err != nil {
		t.Fatal(err)
	}
	got, more, err := s.PlanningWaitCandidates(t.Context(), now, 100)
	if err != nil || len(got) != 5 || !more || got[0].NodeID != newest {
		t.Fatalf("bounded candidates = %+v, more=%v err=%v", got, more, err)
	}
	// The SQL prefilter must keep legacy field spellings accepted by encoding/json.
	legacy, err := s.AddNode(KindFact, map[string]any{"Outcome": "blocked", "Evidence": "fixture", "Revisit_Condition": "later"}, 0, "confirmed", "fixture", nil)
	if err != nil {
		t.Fatal(err)
	}
	got, more, err = s.PlanningWaitCandidates(t.Context(), now, 1)
	if err != nil || len(got) != 1 || got[0].NodeID != legacy || !more {
		t.Fatalf("legacy candidate = %+v, more=%v err=%v", got, more, err)
	}
}

func TestPlanningWaitLegacyMetadata(t *testing.T) {
	d, s, _ := planningFixture(t)
	ctx := t.Context()
	now := time.Now()
	// The long s (U+017F) folds to ASCII s in encoding/json.
	var fact int64
	if err := d.QueryRow(`INSERT INTO exploration_nodes(exploration_id,kind,state,payload)
VALUES ($1,'fact','confirmed','{"outcome":"blocked","evidence":"fixture","revi\u017fit_condition":"later"}') RETURNING id`, s.expID).Scan(&fact); err != nil {
		t.Fatal(err)
	}
	// A write must derive the timestamp itself even if a caller supplies an alias.
	scheduled, err := s.AddIntent(map[string]any{"Not_Before": "2100-01-01T00:00:00Z", "Not_Before_Unix": 0}, 0, nil, "fixture")
	if err != nil {
		t.Fatal(err)
	}
	if _, future, err := s.ValidatePlanningWaitKind(ctx, []int64{fact, scheduled}, "fixture", now); err != nil || !future {
		t.Fatalf("legacy wait validation: scheduled=%v err=%v", future, err)
	}
	if claimed, err := s.ClaimIntent(scheduled, "fixture"); err != nil || claimed {
		t.Fatalf("claimed a future intent: %v, %v", claimed, err)
	}
	got, more, err := s.PlanningWaitCandidates(ctx, now, 5)
	if err != nil || more || len(got) != 2 || got[0].NodeID != scheduled || got[1].NodeID != fact {
		t.Errorf("legacy candidates=%v more=%v err=%v", got, more, err)
	}
	// Older writers kept the input spelling alongside the canonical UTC value.
	if _, err := d.Exec(`UPDATE exploration_nodes SET payload=payload ||
'{"Not_Before":"2100-01-01T01:00:00+01:00","Not_Before_Unix":4102444800}'::jsonb WHERE id=$1`, scheduled); err != nil {
		t.Fatal(err)
	}
	if _, future, err := s.ValidatePlanningWaitKind(ctx, []int64{scheduled}, "fixture", now); err != nil || !future {
		t.Errorf("equivalent aliases: scheduled=%v err=%v", future, err)
	}
	got, more, err = s.PlanningWaitCandidates(ctx, now, 5)
	if err != nil || more || len(got) != 2 || got[0].NodeID != scheduled || !got[0].HasScheduled {
		t.Errorf("candidates with equivalent aliases=%v more=%v err=%v", got, more, err)
	}
	// An existing noncanonical row has no schedule in the queue. It cannot
	// simultaneously justify a future wait.
	if _, err := d.Exec(`UPDATE exploration_nodes SET payload='{"Not_Before":"2100-01-01T00:00:00Z","Not_Before_Unix":4102444800}' WHERE id=$1`, scheduled); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.ValidatePlanningWaitKind(ctx, []int64{scheduled}, "fixture", now); err == nil || !strings.Contains(err.Error(), "INVALID_SCHEDULE") {
		t.Fatalf("noncanonical schedule accepted: %v", err)
	}
	got, more, err = s.PlanningWaitCandidates(ctx, now, 5)
	if err != nil || more || len(got) != 1 || got[0].NodeID != fact {
		t.Fatalf("unexpected prerequisites: %v, %v", got, err)
	}
}

func TestPlanningWaitArchiveScheduleKeys(t *testing.T) {
	t.Parallel()
	const duplicate = `{"not_before":"2100-01-01T00:00:00.1Z","Not_Before":"2100-01-01T01:00:00.100+01:00","not_before_unix":1}`
	const conflict = `{"not_before":"2100-01-01T00:00:00.1Z","Not_Before":"2100-01-01T00:00:00.2Z","not_before_unix":4102444801}`
	for _, raw := range []string{duplicate, conflict, `{"Not_Before":"bad"}`, `{"not_before":"2100-01-01T00:00:00Z","Not_Before_Unix":4102444800}`} {
		_, _, code, err := validatePlanningWaitNode(1, KindIntent, "open", "", []byte(raw), time.Now())
		if err == nil || code != "INVALID_SCHEDULE" {
			t.Errorf("accepted invalid stored schedule %s: %s %v", raw, code, err)
		}
	}
	for _, tc := range []struct{ payload, want string }{
		{`{"Not_Before":"2100-01-01T00:00:00Z","Not_Before_Unix":1}`, `{"not_before":"2100-01-01T00:00:00Z","not_before_unix":4102444800}`},
		{`{"Not_Before":"9999-12-31T23:59:59-01:00","not_before_unix":1}`, `{"not_before":"9999-12-31T23:59:59-01:00","not_before_unix":253402304399}`},
		{`{"Not_Before":"9999-12-31T23:59:59.5-01:00","not_before":"9999-12-31T22:59:59.5-02:00"}`, `{"not_before":"9999-12-31T23:59:59.5-01:00","not_before_unix":253402304400}`},
		{`{"Not_Before":"0000-01-01T00:00:00+01:00"}`, `{"not_before":"0000-01-01T00:00:00+01:00","not_before_unix":-62167222800}`},
		{duplicate, `{"not_before":"2100-01-01T00:00:00.1Z","not_before_unix":4102444801}`},
		{conflict, ""},
		{`{"Not_Before":"bad"}`, ""},
	} {
		rows := `[{"kind":"intent","state":"open","payload":` + tc.payload + `}]`
		tables, err := remapArchiveAssetReferences(map[string]json.RawMessage{"exploration_nodes": json.RawMessage(rows)}, nil)
		if tc.want == "" {
			if err == nil {
				t.Errorf("restored invalid open schedule %s", tc.payload)
			}
			continue
		}
		want := `[{"kind":"intent","payload":` + tc.want + `,"state":"open"}]`
		if got := string(tables["exploration_nodes"]); err != nil || got != want {
			t.Errorf("restored %s = %s, %v", tc.payload, got, err)
		}
	}
	for _, alias := range []string{"2100-01-01T00:00:00Z", "2000-01-01T00:00:00Z"} {
		if _, err := normalizeIntentSchedule(map[string]any{"not_before": "2100-01-01T00:00:00Z", "Not_Before": alias}); err == nil {
			t.Errorf("live write accepted duplicate keys with %s", alias)
		}
	}
}

func TestPlanningWaitArchiveRejectsOversizedDateWithoutEcho(t *testing.T) {
	t.Parallel()
	rows := `[{"kind":"intent","state":"open","payload":{"Not_Before":"` + strings.Repeat("x", 4117) + `"}}]`
	_, err := remapArchiveAssetReferences(map[string]json.RawMessage{"exploration_nodes": json.RawMessage(rows)}, nil)
	if err == nil || err.Error() != "restore intent: not_before must be an RFC3339 timestamp with timezone" {
		t.Fatalf("unexpected restore error: %.120v", err)
	}
}

func TestPlanningWaitArchiveReopen(t *testing.T) {
	d, s, taskID := planningFixture(t)
	cases := []struct {
		state, payload string
		valid          bool
	}{
		{"paused", `{"Not_Before":"2100-01-01T00:00:00Z"}`, true},
		{"paused", `{"Not_Before":"9999-12-31T23:59:59-01:00","not_before_unix":1}`, true},
		{"blocked", `{"not_before":"2100-01-01T00:00:00Z","Not_Before":"2100-01-01T00:00:00Z","not_before_unix":1}`, true},
		{"blocked", `{"Not_Before":"bad","not_before_unix":1}`, false},
		{"paused", `{"not_before":"2000-01-01T00:00:00Z","Not_Before":"2100-01-01T00:00:00Z","not_before_unix":1}`, false},
	}
	ids := make([]int64, len(cases))
	for i, tc := range cases {
		if err := d.QueryRow(`INSERT INTO exploration_nodes(exploration_id,kind,state,payload)
VALUES ($1,'intent',$2,$3) RETURNING id`, s.expID, tc.state, tc.payload).Scan(&ids[i]); err != nil {
			t.Fatal(err)
		}
	}
	id, snapshot, records := archiveTargetTask(t, d, taskID)
	if _, err := d.QueueTaskArchiveRestore(id); err != nil {
		t.Fatal(err)
	}
	if _, err := d.ClaimTaskArchiveJob(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := d.RestoreTaskArchiveWithLLMRecords(id, snapshot, 0, records); err != nil {
		t.Fatal(err)
	}
	for i, nodeID := range ids {
		if ok, err := s.CompareAndSetIntentState(nodeID, cases[i].state, "open"); err != nil || !ok {
			t.Fatalf("state changed on restore for %s: %v", cases[i].payload, err)
		}
		_, scheduled, err := s.ValidatePlanningWaitKind(t.Context(), []int64{nodeID}, "fixture", time.Now())
		if scheduled != cases[i].valid || (err == nil) != cases[i].valid {
			t.Errorf("reopened %s: scheduled=%v err=%v", cases[i].payload, scheduled, err)
		}
		if claimed, err := s.ClaimIntent(nodeID, "fixture"); err != nil || claimed {
			t.Errorf("claimed before due or invalid schedule %s: claimed=%v err=%v", cases[i].payload, claimed, err)
		}
	}
}

func TestPlanningWaitCandidatesScanBudget(t *testing.T) {
	d, s, _ := planningFixture(t)
	if _, err := d.Exec(`INSERT INTO exploration_nodes(exploration_id,kind,state,payload)
SELECT $1,'fact','confirmed','{"outcome":"blocked","evidence":"fixture","revisit_condition":"later","provenance":"unverified"}'::jsonb
FROM generate_series(1,513)`, s.expID); err != nil {
		t.Fatal(err)
	}
	if got, more, err := s.PlanningWaitCandidates(t.Context(), time.Now(), 5); err == nil || !strings.Contains(err.Error(), "scan limit") || more || len(got) != 0 {
		t.Fatalf("incomplete lookup should report a read error: candidates=%v more=%v err=%v", got, more, err)
	}
	if _, err := d.Exec(`DELETE FROM exploration_nodes WHERE id=(SELECT max(id) FROM exploration_nodes WHERE exploration_id=$1 AND kind='fact')`, s.expID); err != nil {
		t.Fatal(err)
	}
	if got, more, err := s.PlanningWaitCandidates(t.Context(), time.Now(), 5); err != nil || more || len(got) != 0 {
		t.Fatalf("complete lookup at scan limit: candidates=%v more=%v err=%v", got, more, err)
	}
}
