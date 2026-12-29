package db

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestIntentReward(t *testing.T) {
	t.Parallel()
	all := IntentEvidence{ProvedFinding: true, Finding: true, Capability: true, AuthGapOrRoute: true, VerifiedFact: true, Negative: true}
	for _, tc := range []struct {
		name   string
		state  string
		ev     IntentEvidence
		reward float64
		reason string
	}{
		{"the best counts", "exhausted", all, 1, "finding_proved"},
		{"capability", "done", IntentEvidence{Finding: true, Capability: true, AuthGapOrRoute: true, VerifiedFact: true, Negative: true}, 0.5, "capability"},
		{"finding", "blocked", IntentEvidence{Finding: true, VerifiedFact: true, Negative: true}, 0.5, "finding"},
		{"route", "done", IntentEvidence{AuthGapOrRoute: true, Negative: true}, 0.25, "route_or_auth_gap"},
		{"verified fact", "exhausted", IntentEvidence{VerifiedFact: true, Negative: true}, 0.25, "route_or_auth_gap"},
		{"clean", "done", IntentEvidence{Negative: true}, -0.15, "clean_negative"},
		{"nothing", "done", IntentEvidence{}, 0, "no_result"},
		{"exhausted", "exhausted", IntentEvidence{}, -0.35, "dead_end"},
		{"exhausted with a negative fact", "exhausted", IntentEvidence{Negative: true}, -0.35, "dead_end"},
		{"blocked with a negative fact", "blocked", IntentEvidence{Negative: true}, -0.35, "dead_end"},
		{"broken off", "blocked", IntentEvidence{}, 0, ""},
	} {
		if reward, reason := IntentReward(tc.state, tc.ev); reward != tc.reward || reason != tc.reason {
			t.Errorf("%s: %v %q, want %v %q", tc.name, reward, reason, tc.reward, tc.reason)
		}
	}
}

func TestWithoutIntentRecord(t *testing.T) {
	t.Parallel()
	for _, tc := range [][2]string{
		{`{"summary":"x"}`, `{"summary":"x"}`},
		{`{"summary":"a<b> & \"puct\"","n":1.50}`, `{"summary":"a<b> & \"puct\"","n":1.50}`},
		{`{"puct":{"reward":1},"summary":"a<b>","n":1.50,"deep":{"puct":1}}`, `{"deep":{"puct":1},"n":1.50,"summary":"a<b>"}`},
		{`{"summary":"the \"puct\" key"}`, `{"summary":"the \"puct\" key"}`},
		{`["puct"]`, `["puct"]`},
	} {
		in, want := tc[0], tc[1]
		if got := string(withoutIntentRecord([]byte(in))); got != want {
			t.Errorf("%s: %s, want %s", in, got, want)
		}
	}
	if got := withoutIntentRecord(nil); got != nil {
		t.Errorf("no payload: %q", got)
	}
}

// puctTask is a task whose intents are run by hand.
type puctTask struct {
	t    *testing.T
	d    *DB
	task *Task
	s    *ExplorationStore
	host string
}

func newPuctTask(t *testing.T) *puctTask {
	t.Helper()
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })
	task, err := d.CreateTaskWithOptions("puct", "rank intents", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupErr(t, "task", d.DeleteTask(task.ID)) })
	return &puctTask{t: t, d: d, task: task, s: d.Exploration(task.ExplorationID), host: fmt.Sprintf("puct-%d.test", task.ID)}
}

func (p *puctTask) exec(query string, args ...any) {
	p.t.Helper()
	if _, err := p.d.Exec(query, args...); err != nil {
		p.t.Fatal(err)
	}
}

// run claims a new intent.
func (p *puctTask) run() (int64, string) {
	p.t.Helper()
	id := addReadyIntent(p.t, p.s, 5, map[string]any{"summary": "probe"})
	return id, claimIntentToken(p.t, p.s, id, "work#1")
}

func (p *puctTask) other() int64 {
	p.t.Helper()
	id, _ := p.run()
	return id
}

func (p *puctTask) record(id int64, token, state string) IntentRecord {
	p.t.Helper()
	rec, err := p.s.RecordIntentOutcome(context.Background(), id, token, state, PuctPath{p.host, "/x", "|sqli|"})
	if err != nil {
		p.t.Fatal(err)
	}
	return rec
}

// withoutTable runs do while a table cannot be read.
func withoutTable(t *testing.T, d *DB, table string, do func()) {
	t.Helper()
	if _, err := d.Exec(`ALTER TABLE ` + table + ` RENAME TO puct_out_of_reach`); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if _, err := d.Exec(`ALTER TABLE puct_out_of_reach RENAME TO ` + table); err != nil {
			t.Error(err)
		}
	}()
	do()
}

func (p *puctTask) node(from int64, kind, state string, payload map[string]any) int64 {
	p.t.Helper()
	id, err := p.s.AddNodeWithLinks(kind, payload, 0, state, "worker", nil, NodeLink{From: from, Rel: RelYields})
	if err != nil {
		p.t.Fatal(err)
	}
	return id
}

func (p *puctTask) finding(from int64, status string) (node, id int64) {
	p.t.Helper()
	node = p.node(from, KindFinding, "confirmed", map[string]any{"summary": "a flaw", "status": status})
	if err := p.d.QueryRow(`INSERT INTO findings(task_id,node_id,vulnclass) VALUES($1,$2,'idor') RETURNING id`, p.task.ID, node).Scan(&id); err != nil {
		p.t.Fatal(err)
	}
	p.t.Cleanup(func() { cleanupExec(p.t, p.d, `DELETE FROM findings WHERE id=$1`, id) })
	return node, id
}

func (p *puctTask) bind(finding int64, role string) {
	p.t.Helper()
	snapshot := fmt.Sprintf("puct-%d-%s", finding, role)
	p.exec(`INSERT INTO traffic_evidence_snapshots
		(id,source_traffic_id,captured_at,url,method,status,req_head,resp_head,req_hash,resp_hash,req_len,resp_len)
		VALUES ($1,$1,0,'https://a.test/x','GET',200,'','','','',0,0)`, snapshot)
	p.exec(`INSERT INTO finding_traffic_bindings(finding_id,snapshot_id,role,position) VALUES ($1,$2,$3,0)`, finding, snapshot, role)
}

func (p *puctTask) asset(kind, path string, node *int64, source string) {
	p.t.Helper()
	var id int64
	var err error
	if kind == "endpoint" {
		id, err = p.d.Assets().UpsertEndpoint(UpsertEndpointReq{URL: "https://" + p.host + path, Method: "GET", TaskID: p.task.ID})
	} else {
		id, err = p.d.Assets().UpsertSubdomain(UpsertSubdomainReq{Domain: path + "." + p.host, TaskID: p.task.ID})
	}
	if err != nil {
		p.t.Fatal(err)
	}
	if err := p.d.Assets().SetTaskAssetSource(p.task.ID, id, source, "found", node); err != nil {
		p.t.Fatal(err)
	}
}

// What the graph holds from an intent decides its reward.
func TestRecordIntentOutcomeEvidence(t *testing.T) {
	p := newPuctTask(t)
	ledger := func(id int64, risk, outcome string) {
		p.exec(`INSERT INTO coverage_ledger_history(task_id,surface,risk_area,outcome,intent_id) VALUES($1,'https://a.test/x',$2,$3,$4)`, p.task.ID, risk, outcome, id)
	}
	fact := func(outcome string) map[string]any { return map[string]any{"summary": "seen", "outcome": outcome} }
	capability := map[string]any{"summary": "a session", "subtype": FactSubtypeCapability, "verified": true}
	old := func(node int64) {
		p.exec(`UPDATE exploration_nodes SET created_at=now()-INTERVAL '1 hour' WHERE id=$1`, node)
	}

	for _, tc := range []struct {
		name   string
		leave  func(id int64)
		reward float64
		reason string
	}{
		{"nothing", func(int64) {}, 0, "no_result"},
		{"another intent's own", func(int64) { p.node(p.other(), KindFact, "confirmed", fact("verified")) }, 0, "no_result"},
		{"negative fact", func(id int64) { p.node(id, KindFact, "confirmed", fact("negative")) }, -0.15, "clean_negative"},
		{"dismissed negative fact", func(id int64) { p.node(id, KindFact, "dismissed", fact("negative")) }, 0, "no_result"},
		{"verified fact", func(id int64) { p.node(id, KindFact, "confirmed", fact("verified")) }, 0.25, "route_or_auth_gap"},
		{"capability", func(id int64) { p.node(id, KindFact, "confirmed", capability) }, 0.5, "capability"},
		{"older capability", func(id int64) { old(p.node(id, KindFact, "confirmed", capability)) }, 0.25, "route_or_auth_gap"},
		{"lost capability", func(id int64) {
			p.node(id, KindFact, "confirmed", map[string]any{"subtype": FactSubtypeCapability, "verified": true, "status": "lost"})
		}, 0, "no_result"},
		{"unproved capability", func(id int64) {
			p.node(id, KindFact, "confirmed", map[string]any{"subtype": FactSubtypeCapability, "verified": false})
		}, 0, "no_result"},
		{"dismissed capability", func(id int64) { p.node(id, KindFact, "dismissed", capability) }, 0, "no_result"},
		{"verified fact about a lost capability", func(id int64) {
			p.node(id, KindFact, "confirmed", map[string]any{"subtype": FactSubtypeCapability, "verified": true, "status": "lost", "outcome": "verified"})
		}, 0.25, "route_or_auth_gap"},
		{"verified fact about an unproved capability", func(id int64) {
			p.node(id, KindFact, "confirmed", map[string]any{"subtype": FactSubtypeCapability, "outcome": "verified"})
		}, 0.25, "route_or_auth_gap"},
		{"fact it was made from", func(id int64) {
			if err := p.s.Link(id, RelDerivedFrom, p.node(p.other(), KindFact, "confirmed", fact("verified"))); err != nil {
				t.Fatal(err)
			}
		}, 0, "no_result"},
		{"finding", func(id int64) { p.finding(id, "") }, 0.5, "finding"},
		{"dismissed finding", func(id int64) { p.finding(id, "false_positive") }, 0, "no_result"},
		{"refuted finding", func(id int64) {
			_, f := p.finding(id, "")
			p.bind(f, "proof")
			p.exec(`UPDATE findings SET verification_status='false_positive' WHERE id=$1`, f)
		}, 0, "no_result"},
		{"verified finding", func(id int64) {
			_, f := p.finding(id, "")
			p.exec(`UPDATE findings SET verification_status='verified' WHERE id=$1`, f)
		}, 1, "finding_proved"},
		{"bound proof", func(id int64) { _, f := p.finding(id, ""); p.bind(f, "proof") }, 1, "finding_proved"},
		{"bound verification", func(id int64) { _, f := p.finding(id, ""); p.bind(f, "verification") }, 1, "finding_proved"},
		{"bound baseline", func(id int64) { _, f := p.finding(id, ""); p.bind(f, "baseline") }, 0.5, "finding"},
		{"doubted proof", func(id int64) {
			_, f := p.finding(id, "")
			p.bind(f, "proof")
			p.exec(`UPDATE findings SET counterevidence=$2 WHERE id=$1`, f, "tried twice\n"+FindingImpactRemark+"no pair")
		}, 0.5, "finding"},
		{"new endpoint", func(id int64) { p.asset("endpoint", "/new", &id, "agent") }, 0.25, "route_or_auth_gap"},
		{"new name", func(id int64) { p.asset("subdomain", "dev", &id, "agent") }, 0, "no_result"},
		{"endpoint of the operator", func(id int64) { p.asset("endpoint", "/manual", &id, "manual") }, 0, "no_result"},
		{"known endpoint", func(id int64) {
			p.asset("endpoint", "/known", &id, "agent")
			p.exec(`UPDATE task_asset_links SET created_at=now()-INTERVAL '1 hour' WHERE source_node_id=$1`, id)
		}, 0, "no_result"},
		{"endpoint of another intent", func(int64) {
			other := p.other()
			p.asset("endpoint", "/other", &other, "agent")
		}, 0, "no_result"},
		{"access control gap", func(id int64) { ledger(id, "idor_bola", OutcomeReported) }, 0.25, "route_or_auth_gap"},
		{"clean access control", func(id int64) { ledger(id, "idor_bola", "clean") }, 0, "no_result"},
		{"another risk area", func(id int64) { ledger(id, "route_discovery", OutcomeReported) }, 0, "no_result"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			id, token := p.run()
			tc.leave(id)
			rec := p.record(id, token, "done")
			if rec.Reward != tc.reward || rec.Reason != tc.reason {
				t.Fatalf("%v %q, want %v %q", rec.Reward, rec.Reason, tc.reward, tc.reason)
			}
		})
	}
}

// Only the worker that holds the claim records, and no reader of the intent sees it.
func TestRecordIntentOutcomeIsFencedAndHidden(t *testing.T) {
	p := newPuctTask(t)
	ctx := context.Background()
	stored := func(id int64) (raw string) {
		t.Helper()
		if err := p.d.QueryRow(`SELECT COALESCE((payload->'puct')::text,'') FROM exploration_nodes WHERE id=$1`, id).Scan(&raw); err != nil {
			t.Fatal(err)
		}
		return raw
	}
	id, token := p.run()
	for _, bad := range []struct {
		s            *ExplorationStore
		token, state string
	}{
		{p.s, "stale", "done"},
		{p.d.Exploration(p.task.ExplorationID + 1), token, "done"},
		{p.s, token, "blocked"}, // broken off
	} {
		rec, err := bad.s.RecordIntentOutcome(ctx, id, bad.token, bad.state, PuctPath{})
		if err != nil || rec != (IntentRecord{}) || stored(id) != "" {
			t.Fatalf("%+v: %+v %v, stored %s", bad, rec, err, stored(id))
		}
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := p.s.RecordIntentOutcome(canceled, id, token, "done", PuctPath{}); err == nil {
		t.Fatal("no error for a query that did not run")
	}
	// What the intent gained cannot be read: that is no dead end.
	withoutTable(t, p.d, "finding_traffic_bindings", func() {
		if rec, err := p.s.RecordIntentOutcome(ctx, id, token, "exhausted", PuctPath{}); err == nil || rec != (IntentRecord{}) || stored(id) != "" {
			t.Fatalf("recorded without evidence: %+v %v, stored %s", rec, err, stored(id))
		}
	})

	// Paused, with the claim still on the row.
	p.exec(`UPDATE exploration_nodes SET state='paused' WHERE id=$1`, id)
	if rec := p.record(id, token, "done"); rec != (IntentRecord{}) || stored(id) != "" {
		t.Fatalf("a paused intent was recorded: %+v", rec)
	}
	p.exec(`UPDATE exploration_nodes SET state='running' WHERE id=$1`, id)

	version := func() (v int64) {
		if err := p.d.QueryRow(`SELECT content_version FROM exploration_nodes WHERE id=$1`, id).Scan(&v); err != nil {
			t.Fatal(err)
		}
		return v
	}
	before := version()
	want := IntentRecord{PuctPath{p.host, "/x", "|sqli|"}, -0.35, "dead_end"}
	if rec := p.record(id, token, "exhausted"); rec != want {
		t.Fatalf("record %+v", rec)
	}
	var got IntentRecord
	if err := json.Unmarshal([]byte(stored(id)), &got); err != nil || got != want {
		t.Fatalf("stored %s: %v", stored(id), err)
	}
	if version() != before {
		t.Fatal("the record counts as a change of the intent")
	}
	if err := p.s.SettleIntentClaim(id, token, "exhausted"); err != nil {
		t.Fatal(err)
	}
	if rec := p.record(id, token, "done"); rec != (IntentRecord{}) || !strings.Contains(stored(id), "dead_end") {
		t.Fatalf("a settled intent was recorded again: %+v", rec)
	}
	n, err := p.s.GetNode(id)
	if err != nil || string(n.Payload) != `{"summary":"probe"}` {
		t.Fatalf("a reader sees %s (%v)", n.Payload, err)
	}
	// A fact may hold a key of this name: it is data of the task.
	fact := p.node(id, KindFact, "confirmed", map[string]any{"puct": "text"})
	if n, err := p.s.GetNode(fact); err != nil || !strings.Contains(string(n.Payload), "text") {
		t.Fatalf("payload of a fact %s (%v)", n.Payload, err)
	}
}

func TestPuctOutcomes(t *testing.T) {
	p := newPuctTask(t)
	another, err := p.d.CreateExploration("another task", "")
	if err != nil {
		t.Fatal(err)
	}
	defer p.exec(`DELETE FROM explorations WHERE id=$1`, another)
	p.exec(`INSERT INTO exploration_nodes(exploration_id,kind,state,origin,payload) VALUES($1,'intent','done','planner','{"puct":{"reward":1}}')`, another)
	settle := func(state string, leave func(id int64)) int64 {
		t.Helper()
		id, token := p.run()
		if leave != nil {
			leave(id)
		}
		p.record(id, token, state)
		if err := p.s.SettleIntentClaim(id, token, state); err != nil {
			t.Fatal(err)
		}
		return id
	}
	rewards := func() (out []float64) {
		t.Helper()
		outcomes, total, err := p.s.PuctOutcomes(context.Background())
		if err != nil || total != len(outcomes) {
			t.Fatalf("%d outcomes of %d, %v", len(outcomes), total, err)
		}
		for _, o := range outcomes {
			if o.PuctPath != (PuctPath{p.host, "/x", "|sqli|"}) {
				t.Fatalf("path %+v", o.PuctPath)
			}
			out = append(out, o.Reward)
		}
		return out
	}
	if got := rewards(); len(got) != 0 {
		t.Fatalf("a new task has outcomes %v", got)
	}
	dead := settle("exhausted", nil)
	settle("done", nil)
	var node, finding int64
	settle("done", func(id int64) { node, finding = p.finding(id, "") })
	var proved int64
	settle("done", func(id int64) { var f int64; proved, f = p.finding(id, ""); p.bind(f, "proof") })
	settle("blocked", func(id int64) { p.node(id, KindFact, "confirmed", map[string]any{"outcome": "verified"}) })
	if err := p.s.SetIntentState(addReadyIntent(t, p.s, 1, map[string]any{"summary": "of an older version"}), "done"); err != nil {
		t.Fatal(err)
	}
	running, token := p.run()
	p.record(running, token, "done")
	if got := rewards(); !slices.Equal(got, []float64{0.25, 1, 0.5, 0, -0.35}) {
		t.Fatalf("outcomes, newest first: %v", got)
	}

	// Verified after the intent ended.
	p.exec(`UPDATE findings SET verification_status='verified' WHERE id=$1`, finding)
	if got := rewards(); !slices.Equal(got, []float64{0.25, 1, 1, 0, -0.35}) {
		t.Fatalf("verified later: %v", got)
	}
	// Dismissed by the operator: what stays verified on paper is worth nothing.
	p.exec(`UPDATE exploration_nodes SET payload=payload||'{"status":"false_positive"}' WHERE id IN ($1,$2)`, node, proved)
	if got := rewards(); !slices.Equal(got, []float64{0.25, 0, 0, 0, -0.35}) {
		t.Fatalf("dismissed later: %v", got)
	}
	// Refuted by its verification.
	p.exec(`UPDATE exploration_nodes SET payload=payload||'{"status":""}' WHERE id=$1`, node)
	p.exec(`UPDATE findings SET verification_status='false_positive' WHERE id=$1`, finding)
	if got := rewards(); !slices.Equal(got, []float64{0.25, 0, 0, 0, -0.35}) {
		t.Fatalf("refuted later: %v", got)
	}

	// Records of a hostile or foreign import do not stop the others.
	p.exec(`UPDATE exploration_nodes SET payload=jsonb_set(payload,'{puct}','["x",{"reward":"much"}]') WHERE id=$1`, dead)
	outcomes, _, err := p.s.PuctOutcomes(context.Background())
	if err != nil || len(outcomes) != 5 || outcomes[4] != (PuctOutcome{}) {
		t.Fatalf("malformed record: %+v %v", outcomes, err)
	}

	// The oldest go first when there are too many, and one without a date is the oldest.
	p.exec(`UPDATE exploration_nodes SET completed_at=NULL WHERE id=$1`, dead)
	p.exec(`INSERT INTO exploration_nodes(exploration_id,kind,state,origin,payload,completed_at)
		SELECT $1,'intent','done','planner','{"puct":{"reward":-0.15}}',now()+INTERVAL '1 hour' FROM generate_series(1,999)`, p.task.ExplorationID)
	outcomes, total, err := p.s.PuctOutcomes(context.Background())
	if err != nil || total != 1004 || len(outcomes) != 1000 || outcomes[998].Reward != -0.15 || outcomes[999].Reward != 0.25 {
		t.Fatalf("%d outcomes of %d, %v", len(outcomes), total, err)
	}
}

func TestRunningIntents(t *testing.T) {
	_, s, _ := openClaimInstances(t)
	addReadyIntent(t, s, 9, map[string]any{"summary": "waits"})
	first, second := addReadyIntent(t, s, 1, map[string]any{"summary": "a"}), addReadyIntent(t, s, 5, map[string]any{"summary": "b"})
	claimIntentToken(t, s, second, "work#1")
	claimIntentToken(t, s, first, "work#2")
	got, err := s.RunningIntents(context.Background())
	if err != nil || len(got) != 2 || got[0].ID != first || got[1].ID != second {
		t.Fatalf("running %+v %v", got, err)
	}
}

func TestClaimRankedIntent(t *testing.T) {
	d, a, b := openClaimInstances(t)
	otherExp, err := d.CreateExploration("another task", "")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM explorations WHERE id=$1`, otherExp)
	foreign := addReadyIntent(t, d.Exploration(otherExp), 9, map[string]any{"summary": "of another task"})
	low := addReadyIntent(t, a, 1, map[string]any{"summary": "low"})
	mid := addReadyIntent(t, a, 5, map[string]any{"summary": "mid"})
	top := addReadyIntent(t, a, 9, map[string]any{"summary": "top"})
	later := addReadyIntent(t, a, 9, map[string]any{"summary": "later"})
	setIntentUnix(t, d, later, `extract(epoch FROM now())+3600`)
	taken := addReadyIntent(t, a, 9, map[string]any{"summary": "taken"})
	claimIntentToken(t, a, taken, "work#9")
	locked := addReadyIntent(t, a, 9, map[string]any{"summary": "locked"})
	tx, err := d.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`SELECT 1 FROM exploration_nodes WHERE id=$1 FOR UPDATE`, locked); err != nil {
		t.Fatal(err)
	}

	ids := []int64{foreign, later, taken, locked, low, mid}
	for _, want := range []int64{low, mid, 0} {
		n, token, err := b.ClaimRankedIntent("work#1", ids)
		if err != nil {
			t.Fatal(err)
		}
		if want == 0 {
			if n != nil || token != "" {
				t.Fatalf("claimed %+v, which was not asked for or not ready", n)
			}
			break
		}
		if n == nil || n.ID != want || n.State != "running" || n.Owner != "work#1" || token == "" {
			t.Fatalf("claimed %+v, want #%d", n, want)
		}
		if row := readClaimRow(t, d, want); row.token.String != token || !row.heartbeatAge.Valid || row.heartbeatAge.Float64 > 60 {
			t.Fatalf("claim %+v, token %q", row, token)
		}
	}
	if row := readClaimRow(t, d, top); row.state != "open" {
		t.Fatalf("an intent outside of the list is %s", row.state)
	}
	if n, _, err := a.ClaimRankedIntent("work#1", nil); n != nil || err != nil {
		t.Fatalf("empty list: %+v %v", n, err)
	}
}

// The summary asks for the best cells of the task: its outcomes and the signals of the
// server order them, and without either it stays as it was.
func TestCoverageFrontierSummaryIsRanked(t *testing.T) {
	f := newMethodFixture(t, "puct-frontier.test", "GET")
	f.refresh()
	report := func(topN int) *CoverageFrontierReport {
		t.Helper()
		rep, err := f.as.CoverageFrontierSummary(f.task, topN)
		if err != nil {
			t.Fatal(err)
		}
		for i := range rep.TopUncovered {
			rep.TopUncovered[i].Rank = 0
		}
		return rep
	}
	first := func(rep *CoverageFrontierReport) string { return rep.TopUncovered[0].Surface }
	plain := report(10)
	if len(plain.TopUncovered) < 2 {
		t.Fatalf("%d cells", len(plain.TopUncovered))
	}
	last := plain.TopUncovered[len(plain.TopUncovered)-1]
	host, route := PuctSurface(last.Surface)
	var asked int64
	signals := []PuctSignal{{Host: host, Route: route, Kind: "k", Weight: 1.5}}
	f.d.SetPuctSignals(func(task int64) []PuctSignal { asked = task; return signals })
	ranked := report(10)
	if asked != f.task || reflect.DeepEqual(ranked, plain) {
		t.Fatalf("signals of task %d do not change %+v", asked, plain.TopUncovered)
	}
	if h, r := PuctSurface(first(ranked)); h != host || r != route {
		t.Fatalf("first cell %q, want the one of %q", first(ranked), last.Surface)
	}

	same := func(what string, topN int) {
		t.Helper()
		got, err := f.as.CoverageFrontierSummary(f.task, topN)
		if err != nil {
			t.Fatal(err)
		}
		a, _ := json.Marshal(plain)
		b, _ := json.Marshal(got)
		if string(a) != string(b) {
			t.Fatalf("%s:\n%s\n%s", what, b, a)
		}
	}
	same("the whole frontier", MaxFrontierCellsPerTask)
	t.Setenv(PuctSchedulerEnv, "off")
	same("switched off", 10)
	t.Setenv(PuctSchedulerEnv, "on")
	// Without the outcomes the signals alone rank nothing.
	cells := []FrontierCell{{Surface: "https://" + host + "/other", State: FrontierStateUntested}, {Surface: last.Surface, State: FrontierStateUntested}}
	withoutTable(t, f.d, "findings", func() { f.as.rankFrontier(f.task, cells, 10) })
	if cells[0].Rank != 0 || cells[1].Rank != 0 {
		t.Fatalf("ranked without the outcomes: %+v", cells)
	}
	if f.as.rankFrontier(f.task, cells, 10); cells[0].Rank != 2 || cells[1].Rank != 1 {
		t.Fatalf("not ranked with them: %+v", cells)
	}
	signals = nil
	same("nothing is known", 10)
	f.d.SetPuctSignals(nil)
	same("no source of signals", 10)

	// Outcomes of the intents of the task count as well.
	task, err := f.d.GetTask(f.task)
	if err != nil {
		t.Fatal(err)
	}
	s := f.d.Exploration(task.ExplorationID)
	h0, r0 := PuctSurface(first(plain))
	for range 3 {
		id := addReadyIntent(t, s, 5, map[string]any{"summary": "probe"})
		token := claimIntentToken(t, s, id, "work#1")
		if _, err := s.RecordIntentOutcome(context.Background(), id, token, "exhausted", PuctPath{Host: h0, Route: r0}); err != nil {
			t.Fatal(err)
		}
		if err := s.SettleIntentClaim(id, token, "exhausted"); err != nil {
			t.Fatal(err)
		}
	}
	if h, r := PuctSurface(first(report(10))); h == h0 && r == r0 {
		t.Fatalf("three dead ends on %q leave it first", first(plain))
	}
}

// The summary does not wait for outcomes that cannot be read: it keeps the plain order.
func TestRankFrontierHasATimeLimit(t *testing.T) {
	p := newPuctTask(t)
	p.d.SetPuctSignals(func(int64) []PuctSignal { return []PuctSignal{{Host: "b.test", Kind: "k", Weight: 1}} })
	tx, err := p.d.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback() //nolint:errcheck // the lock is all it holds
	if _, err := tx.Exec(`LOCK TABLE findings IN ACCESS EXCLUSIVE MODE`); err != nil {
		t.Fatal(err)
	}
	cells := []FrontierCell{{Surface: "https://a.test/x", State: FrontierStateUntested}, {Surface: "https://b.test/x", State: FrontierStateUntested}}
	done := make(chan struct{})
	go func() {
		defer close(done)
		p.d.Assets().rankFrontier(p.task.ID, cells, 10)
	}()
	select {
	case <-done:
	case <-time.After(20 * time.Second):
		tx.Rollback() //nolint:errcheck // lets the reader go
		<-done
		t.Fatal("the summary waits for the outcomes without a limit")
	}
	if cells[0].Rank != 0 || cells[1].Rank != 0 {
		t.Fatalf("ranked without the outcomes: %+v", cells)
	}
}
