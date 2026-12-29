package db

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestCoverageEpochsNext(t *testing.T) {
	t.Parallel()
	at := func(inputs string, bounds ...int64) coverageEpochs {
		return coverageEpochs{Bounds: bounds, Inputs: inputs}
	}
	for _, c := range []struct {
		name           string
		from           coverageEpochs
		inputs         string
		newest         int64
		open, lateOpen int
		want           coverageEpochs
	}{
		{"no cell yet", coverageEpochs{}, "a", 0, 0, 0, coverageEpochs{}},
		{"first look", coverageEpochs{}, "a", 7, 0, 7, at("a", 7)},
		{"still open", at("a", 7), "a", 9, 1, 2, at("a", 7)},
		{"covered, nothing new", at("a", 7), "a", 9, 0, 0, at("a", 7)},
		{"covered, new cells", at("a", 7), "a", 9, 0, 2, at("a", 7, 9)},
		{"last epoch", at("a", 1, 2, 3, 4), "a", 9, 0, 2, at("a", 1, 2, 3, 4)},
		{"the operator changed the task", at("a", 1, 2, 3, 4), "b", 9, 3, 2, at("b", 9)},
	} {
		if got := c.from.next(c.inputs, c.newest, c.open, c.lateOpen); !slices.Equal(got.Bounds, c.want.Bounds) || got.Inputs != c.want.Inputs {
			t.Errorf("%s: %+v, want %+v", c.name, got, c.want)
		}
	}
	if (coverageEpochs{}).late(1) || at("a", 7).late(7) || !at("a", 3, 7).late(8) {
		t.Error("a cell is late above the last bound only, and never without an epoch")
	}
}

// Late cells stay open cells, come last and gate nothing.
func TestFrontierSummaryLateCells(t *testing.T) {
	t.Parallel()
	cell := func(surface string, late, device bool, state string) FrontierCell {
		return FrontierCell{Surface: surface, RiskArea: "injection", State: state, Late: late, RequiresDevice: device}
	}
	r := BuildFrontierSummary(TaskModeCoverage, "", []string{"injection"}, []FrontierCell{
		cell("a-late", true, false, FrontierStateUntested), cell("b", false, false, FrontierStateUntested),
		cell("c-late-device", true, true, FrontierStateRunning), cell("d-late-done", true, false, FrontierStateVerifiedClean),
		cell("e-device", false, true, FrontierStateUntested),
	}, 10)
	if r.OpenCount != 4 || r.LateOpenCount != 2 || r.LateStaticOpenCount != 1 || r.BlockingOpenCountForDevice(false) != 1 || r.BlockingOpenCountForDevice(true) != 2 {
		t.Errorf("%+v", r)
	}
	if r.TopUncovered[0].Surface != "b" || r.TopUncovered[1].Surface != "a-late" {
		t.Errorf("order: %+v", r.TopUncovered)
	}
}

func TestSaysMissingAuth(t *testing.T) {
	t.Parallel()
	for _, s := range []string{
		"No credentials were provided", "needs a second user account", "Requires authentication", "login required", "without a valid session",
		"every request got 401", "HTTP 401 on all routes", "admin account not available", "we are not logged in", "missing access token",
	} {
		if !saysMissingAuth(s) {
			t.Errorf("%q says that an account is missing", s)
		}
	}
	for _, s := range []string{
		"", "no login needed", "no authentication is required", "does not require a login", "doesn't need credentials", "timeout after 4010 ms",
		"the login form was tested", "session cookie is random", "rate limited", "needs more payloads", "port 4401 is closed",
	} {
		if saysMissingAuth(s) {
			t.Errorf("%q does not say that an account is missing", s)
		}
	}
}

func TestBuildCoverageResidual(t *testing.T) {
	t.Parallel()
	cells := []FrontierCell{
		{Surface: "https://a.test/x", RiskArea: "injection", Vector: "http:get", State: FrontierStateUntested},
		{Surface: "https://a.test/x", RiskArea: "injection", Vector: "http:post", State: FrontierStateUntested},
		{Surface: "https://a.test/x", RiskArea: "idor_bola", State: FrontierStateUntested},
	}
	rep := BuildFrontierSummary(TaskModeCoverage, "", nil, cells, 10)
	follow := func(outcome, vector, reason, actor string) CoverageEntry {
		return CoverageEntry{Surface: "https://a.test/x", RiskArea: "injection", Vector: vector, Outcome: outcome, Reason: reason, Actor: actor}
	}
	why := func(entries []CoverageEntry, account bool) string {
		r := buildCoverageResidual(rep, entries, account, true)
		out := ""
		for _, c := range r.Cells {
			out += fmt.Sprintf("%s %s=%s ", c.RiskArea, c.Vector, c.Disposition)
		}
		if r.Counts[DispositionBlockedMissingAuth]+r.Counts[DispositionUntestedAtFinish] != len(cells) {
			t.Errorf("counts %v", r.Counts)
		}
		return out
	}
	const none = "injection http:get=untested_at_finish injection http:post=untested_at_finish "
	for _, c := range []struct {
		name    string
		entries []CoverageEntry
		account bool
		want    string
	}{
		{"no account", nil, false, "idor_bola =blocked_missing_auth " + none},
		{"an account of the operator", nil, true, "idor_bola =untested_at_finish " + none},
		{"an account that a worker used", []CoverageEntry{follow(OutcomeNoIssueFound, "http:put", "", "alice")}, false, "idor_bola =untested_at_finish " + none},
		{"anonymous is no account", []CoverageEntry{follow(OutcomeNoIssueFound, "http:put", "", "Anon")}, false, "idor_bola =blocked_missing_auth " + none},
		{"a worker said so of one method", []CoverageEntry{follow(OutcomeNeedsFollowUp, "http:post", "login required", "")}, true,
			"injection http:post=blocked_missing_auth injection http:get=untested_at_finish idor_bola =untested_at_finish "},
		{"only a follow-up counts", []CoverageEntry{follow(OutcomeNoIssueFound, "http:post", "login required", "")}, true, "idor_bola =untested_at_finish " + none},
	} {
		if got := why(c.entries, c.account); !sameWords(got, c.want) {
			t.Errorf("%s:\n got %s\nwant %s", c.name, got, c.want)
		}
	}

	// Actor-scoped blockers must not spill over to another actor on the same cell,
	// while generic risk classes remain actor-independent.
	actorCells := []FrontierCell{
		{Surface: "https://a.test/x", RiskArea: "idor_bola", Vector: "http:get", Actor: "alice", State: FrontierStateUntested},
		{Surface: "https://a.test/x", RiskArea: "idor_bola", Vector: "http:get", Actor: "bob", State: FrontierStateUntested},
		{Surface: "https://a.test/x", RiskArea: "injection", Vector: "http:get", Actor: "", State: FrontierStateUntested},
	}
	actorRep := BuildFrontierSummary(TaskModeCoverage, "", nil, actorCells, 10)
	res := buildCoverageResidual(actorRep, []CoverageEntry{
		{Surface: "https://a.test/x", RiskArea: "idor_bola", Vector: "http:get", Actor: "alice", Outcome: OutcomeNeedsFollowUp, Reason: "missing session"},
		{Surface: "https://a.test/x", RiskArea: "injection", Vector: "http:get", Actor: "alice", Outcome: OutcomeNeedsFollowUp, Reason: "login required"},
	}, true, true)
	got := map[string]string{}
	for _, c := range res.Cells {
		got[c.RiskArea+":"+c.Actor] = c.Disposition
	}
	if got["idor_bola:alice"] != DispositionBlockedMissingAuth || got["idor_bola:bob"] != DispositionUntestedAtFinish || got["injection:"] != DispositionBlockedMissingAuth {
		t.Errorf("actor-scoped blocker mismatch: %+v", got)
	}
	// A later non-auth entry supersedes an earlier missing-auth entry for the same key.
	res2 := buildCoverageResidual(actorRep, []CoverageEntry{
		{Surface: "https://a.test/x", RiskArea: "idor_bola", Vector: "http:get", Actor: "alice", Outcome: OutcomeNeedsFollowUp, Reason: "missing session"},
		{Surface: "https://a.test/x", RiskArea: "idor_bola", Vector: "http:get", Actor: "alice", Outcome: OutcomeNeedsFollowUp, Reason: "rate limited"},
		{Surface: "https://a.test/x", RiskArea: "injection", Vector: "http:get", Actor: "alice", Outcome: OutcomeNeedsFollowUp, Reason: "login required"},
		{Surface: "https://a.test/x", RiskArea: "injection", Vector: "http:get", Actor: "bob", Outcome: OutcomeNeedsFollowUp, Reason: "rate limited"},
	}, true, true)
	for _, c := range res2.Cells {
		if c.Disposition != DispositionUntestedAtFinish {
			t.Errorf("expected newer non-auth entry to clear blocker for %+v, got %s", c.FrontierCell, c.Disposition)
		}
	}
}

func sameWords(a, b string) bool {
	return slices.Equal(slices.Sorted(strings.FieldsSeq(a)), slices.Sorted(strings.FieldsSeq(b)))
}

// Routes found on the way do not move the bar for ever, the operator can, and a
// revived run starts again.
func TestCoverageEpochsPG(t *testing.T) {
	f := newMethodFixture(t, "epochs.test", "GET")
	look := func(when string, epoch, blocking, late int) *CoverageFrontierReport {
		t.Helper()
		f.refresh()
		r, err := f.as.CoverageFrontierSummary(f.task, MaxFrontierCellsPerTask)
		if err != nil {
			t.Fatal(err)
		}
		if r.Epoch != epoch || r.BlockingOpenCountForDevice(false) != blocking || r.LateOpenCount != late {
			t.Fatalf("%s: epoch %d, %d blocking, %d late; want %d, %d, %d", when, r.Epoch, r.BlockingOpenCountForDevice(false), r.LateOpenCount, epoch, blocking, late)
		}
		return r
	}
	closeEpoch := func() {
		t.Helper()
		epochs, err := readCoverageEpochs(f.d, f.task)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.d.Exec(`UPDATE coverage_frontier SET state='verified_clean' WHERE task_id=$1 AND id<=$2`, f.task, epochs.last()); err != nil {
			t.Fatal(err)
		}
	}
	f.refresh()
	first, err := f.as.CoverageFrontierSummary(f.task, MaxFrontierCellsPerTask)
	if err != nil || first.Epoch != 1 || first.LateOpenCount != 0 || first.OpenCount == 0 {
		t.Fatalf("%+v %v", first, err)
	}
	blocking := first.OpenCount
	for i, method := range []string{"POST", "PUT", "PATCH", "DELETE"} {
		f.addMethods(method)
		look("a new method", i+1, blocking, 1)
		closeEpoch()
		if blocking = 1; i+1 < MaxCoverageEpochs {
			look("the next epoch", i+2, blocking, 0)
		}
	}
	look("after the last epoch", MaxCoverageEpochs, 0, 1)
	residual, err := f.as.CoverageResidual(f.task)
	if err != nil || residual.Finished || residual.Late != 1 || len(residual.Cells) != 1 || residual.Cells[0].Vector != "http:delete" || residual.Cells[0].Disposition != DispositionUntestedAtFinish {
		t.Fatalf("%+v %v", residual, err)
	}
	// Another reader sees the same bar without a refresh, another task has its own.
	other := newMethodFixture(t, "epochs-other.test", "GET")
	other.refresh()
	if r, err := other.as.CoverageFrontierSummary(other.task, 5); err != nil || r.Epoch != 1 {
		t.Fatalf("%+v %v", r, err)
	}

	if _, err := f.as.AddOperatorScope(f.task, "subdomain", "more.epochs.test", "added later"); err != nil {
		t.Fatal(err)
	}
	f.refresh()
	r, err := f.as.CoverageFrontierSummary(f.task, MaxFrontierCellsPerTask)
	if err != nil || r.Epoch != 1 || r.LateOpenCount != 0 || r.BlockingOpenCountForDevice(false) != r.StaticOpenCount || r.StaticOpenCount == 0 {
		t.Fatalf("after a scope of the operator: %+v %v", r, err)
	}

	f.addMethods("OPTIONS")
	look("late again", 1, r.StaticOpenCount, 1)
	// Updating an existing user credential preserves its row ID and must still
	// reset persisted coverage epochs atomically; agent credentials must not.
	c1, err := f.d.UpsertTaskCredential(f.task, TaskCredentialInput{Domain: "epochs.test", Username: "alice", Password: "wrong-password", Source: "user"})
	if err != nil {
		t.Fatal(err)
	}
	f.refresh()
	rCred, err := f.as.CoverageFrontierSummary(f.task, MaxFrontierCellsPerTask)
	if err != nil || rCred.Epoch != 1 || rCred.LateOpenCount != 0 {
		t.Fatalf("after adding user credential: %+v %v", rCred, err)
	}
	f.addMethods("HEAD")
	look("late before password fix", 1, rCred.StaticOpenCount, 1)
	if _, err := f.d.UpsertTaskCredential(f.task, TaskCredentialInput{Domain: "epochs.test", Username: "agent-user", Password: "pw", Source: "agent"}); err != nil {
		t.Fatal(err)
	}
	look("agent credential keeps late cells", 1, rCred.StaticOpenCount, 1)
	c2, err := f.d.UpsertTaskCredential(f.task, TaskCredentialInput{Domain: "epochs.test", Username: "alice", Password: "fixed-password", Source: "user"})
	if err != nil {
		t.Fatal(err)
	}
	if c2.ID != c1.ID {
		t.Fatalf("expected upsert to preserve credential ID: got %d want %d", c2.ID, c1.ID)
	}
	look("updated user credential resets epochs", 1, rCred.StaticOpenCount+1, 0)

	// The operator declares an account without a password and a worker records the
	// one it set. That is no input of the operator, though the row was theirs.
	declared := TaskCredentialInput{Domain: "epochs.test", Username: "bob", Source: "user"}
	bob, err := f.d.UpsertTaskCredential(f.task, declared)
	if err != nil {
		t.Fatal(err)
	}
	look("an account to register", 1, rCred.StaticOpenCount+1, 0)
	f.addMethods("CONNECT")
	look("late before the password", 1, rCred.StaticOpenCount+1, 1)
	declared.Password, declared.Source = "set-by-the-worker", "agent"
	if c, err := f.d.UpsertTaskCredential(f.task, declared); err != nil || c.ID != bob.ID {
		t.Fatalf("%+v %v", c, err)
	}
	look("a password from a worker", 1, rCred.StaticOpenCount+1, 1)

	f.addMethods("TRACE")
	look("late before revive", 1, rCred.StaticOpenCount+1, 2)
	if err := f.d.ResetCoverageEpochs(f.task); err != nil {
		t.Fatal(err)
	}
	look("a revived run", 1, rCred.StaticOpenCount+3, 0)

	if err := f.d.DeleteTask(f.task); err != nil {
		t.Fatal(err)
	}
	var left int
	if err := f.d.QueryRow(`SELECT COUNT(*) FROM settings WHERE key=$1`, coverageEpochKey(f.task)).Scan(&left); err != nil || left != 0 {
		t.Fatalf("%d settings left, %v", left, err)
	}
}

// A reset waits for a refresh that has read the epochs and not yet written them
// back: without the lock the refresh would put the old ones over it.
func TestCredentialWritesWaitForTheEpochLockPG(t *testing.T) {
	f := newMethodFixture(t, "epoch-lock.test", "GET")
	in := TaskCredentialInput{Domain: "epoch-lock.test", Username: "alice", Password: "first", Source: "user"}
	alice, err := f.d.UpsertTaskCredential(f.task, in)
	if err != nil {
		t.Fatal(err)
	}
	in.Password = "second"
	for _, c := range []struct {
		name  string
		write func() error
	}{
		{"update", func() error { _, err := f.d.UpsertTaskCredential(f.task, in); return err }},
		{"delete", func() error { return f.d.DeleteTaskCredential(f.task, alice.ID) }},
	} {
		f.refresh()
		tx, err := f.d.Begin()
		if err != nil {
			t.Fatal(err)
		}
		if err := lockTaskForEpochs(tx, f.task); err != nil {
			t.Fatal(err)
		}
		epochs, err := readCoverageEpochs(tx, f.task)
		if err != nil || len(epochs.Bounds) != 1 {
			t.Fatalf("%s: %+v %v", c.name, epochs, err)
		}
		done := make(chan error, 1)
		go func() { done <- c.write() }()
		select {
		case err := <-done:
			t.Errorf("%s did not wait (%v)", c.name, err)
			done <- err
		case <-time.After(300 * time.Millisecond):
		}
		// The refresh writes back what it read.
		if _, err := tx.Exec(`UPDATE settings SET value=value WHERE key=$1`, coverageEpochKey(f.task)); err != nil {
			t.Fatal(err)
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
		if err := <-done; err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if epochs, err := readCoverageEpochs(f.d, f.task); err != nil || len(epochs.Bounds) != 0 {
			t.Errorf("%s: the epochs outlived the reset: %+v %v", c.name, epochs, err)
		}
	}
}

// A cell that gains a method stays in its epoch: a newer one in its place would
// leave the bar untested.
func TestCellKeepsItsEpochWhenItGainsAMethodPG(t *testing.T) {
	f := newMethodFixture(t, "epoch-method.test")
	var old int64
	if err := f.d.QueryRow(`INSERT INTO coverage_frontier(task_id, surface, risk_area, stagnation_count) VALUES ($1,$2,'injection',2) RETURNING id`, f.task, f.url).Scan(&old); err != nil {
		t.Fatal(err)
	}
	f.refresh()
	f.addMethods("GET", "POST")
	f.refresh()
	f.expect("with methods", "injection http:get untested", "injection http:post untested", "route_discovery  untested")
	var kept, asset int64
	var stalls int
	if err := f.d.QueryRow(`SELECT id, stagnation_count, COALESCE(asset_id,0) FROM coverage_frontier WHERE task_id=$1 AND surface=$2 AND risk_area='injection' ORDER BY id LIMIT 1`, f.task, f.url).Scan(&kept, &stalls, &asset); err != nil {
		t.Fatal(err)
	}
	if kept != old || stalls != 2 || asset == 0 {
		t.Fatalf("cell %d with %d stalls and asset %d, want cell %d", kept, stalls, asset, old)
	}
	epochs, err := readCoverageEpochs(f.d, f.task)
	if err != nil || len(epochs.Bounds) != 1 || epochs.late(kept) {
		t.Fatalf("%+v %v", epochs, err)
	}
}

// RecordCoverage overwrites coverage_ledger without actor in its upsert key, so
// CoverageResidual must load per-actor latest entries from coverage_ledger_history
// so Alice's authentication blocker survives when Bob later records his own.
func TestCoverageResidualPreservesPerActorBlockersPG(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = d.Close() })
	as := d.Assets()
	task, err := d.CreateTaskWithOptions("residual per-actor blockers", "test per-actor residual", TaskCreateOptions{
		TaskMode:            TaskModeCoverage,
		CoverageRiskClasses: []string{"idor_bola"},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	for _, user := range []string{"alice", "bob", "carol"} {
		if _, err := d.UpsertTaskCredential(task.ID, TaskCredentialInput{
			Domain: "actors.test", Username: user, Password: "pw-" + user, Source: "user",
		}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := as.AddOperatorScope(task.ID, "subdomain", "api.actors.test", "test"); err != nil {
		t.Fatal(err)
	}
	const surface = "https://api.actors.test/items"
	if _, err := as.UpsertEndpoint(UpsertEndpointReq{URL: surface, Method: "GET", TaskID: task.ID}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := as.RefreshFrontierFromTaskAssets(task.ID); err != nil {
		t.Fatal(err)
	}

	// Both Alice and Bob record missing-session blockers on the same cell.
	// Bob's RecordCoverage overwrites Alice's row in coverage_ledger.
	for _, actor := range []string{"alice", "bob"} {
		if err := as.RecordCoverage(task.ID, CoverageEntry{
			Surface: surface, RiskArea: "idor_bola", Vector: "http:get", Actor: actor,
			Outcome: OutcomeNeedsFollowUp, Reason: "missing session for " + actor,
		}); err != nil {
			t.Fatalf("RecordCoverage(%s): %v", actor, err)
		}
	}

	dispositions := func() map[string]string {
		t.Helper()
		res, err := as.CoverageResidual(task.ID)
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]string{}
		for _, c := range res.Cells {
			if c.Surface == surface && c.Vector == "http:get" {
				out[c.Actor] = c.Disposition
			}
		}
		return out
	}

	got := dispositions()
	if got["alice"] != DispositionBlockedMissingAuth || got["bob"] != DispositionBlockedMissingAuth || got["carol"] != DispositionUntestedAtFinish {
		t.Fatalf("after alice+bob blockers: got %+v, want alice=blocked bob=blocked carol=untested", got)
	}

	// A newer non-auth entry for Alice clears only Alice's blocker, leaving Bob blocked.
	if err := as.RecordCoverage(task.ID, CoverageEntry{
		Surface: surface, RiskArea: "idor_bola", Vector: "http:get", Actor: "alice",
		Outcome: OutcomeNeedsFollowUp, Reason: "rate limited",
	}); err != nil {
		t.Fatal(err)
	}
	got = dispositions()
	if got["alice"] != DispositionUntestedAtFinish || got["bob"] != DispositionBlockedMissingAuth || got["carol"] != DispositionUntestedAtFinish {
		t.Fatalf("after alice non-auth update: got %+v, want alice=untested bob=blocked carol=untested", got)
	}
}
