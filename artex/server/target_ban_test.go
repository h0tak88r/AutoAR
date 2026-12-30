package server

import (
	"bufio"
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"iter"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/norma/llm"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/guard"
	"github.com/Autumn-27/artex/llmrec"
	"github.com/Autumn-27/artex/traffic"
)

// banDB answers the few statements the ban code runs, so that its tests need no
// PostgreSQL. A statement it does not know returns no row.
type banDB struct {
	mu        sync.Mutex
	intents   []*db.Node
	later     map[int64]bool // scheduled intents
	failClaim map[int64]bool // intents whose ClaimIntentToken fails
	scope     []db.TaskScope
	scopeErr  error
	assets    map[int64]string // id -> url
	paused    bool
	pauseErr  error
	summaries []string // activity
	attempts  int      // ClaimNextReadyIntent calls
	waits     int      // NextIntentDue calls
	since     float64  // the longest look a NextIntentDue call allowed for, in seconds
	onAttempt func()   // runs inside the next ClaimNextReadyIntent call
}

func (d *banDB) Connect(context.Context) (driver.Conn, error) { return &banConn{d}, nil }
func (d *banDB) Driver() driver.Driver                        { return nil }

type banConn struct{ d *banDB }

func (*banConn) Prepare(string) (driver.Stmt, error) { return nil, errors.New("not supported") }
func (*banConn) Close() error                        { return nil }
func (*banConn) Begin() (driver.Tx, error)           { return nil, errors.New("not supported") }

func (c *banConn) ExecContext(_ context.Context, q string, args []driver.NamedValue) (driver.Result, error) {
	c.d.mu.Lock()
	defer c.d.mu.Unlock()
	if strings.Contains(q, "UPDATE exploration_nodes SET state='running'") {
		for _, in := range c.d.intents {
			if in.ID == args[1].Value.(int64) && in.State == "open" {
				if c.d.failClaim[in.ID] {
					return driver.RowsAffected(0), nil
				}
				in.State = "running"
				return driver.RowsAffected(1), nil
			}
		}
	}
	return driver.RowsAffected(0), nil
}

func (c *banConn) QueryContext(_ context.Context, q string, args []driver.NamedValue) (driver.Rows, error) {
	c.d.mu.Lock()
	defer c.d.mu.Unlock()
	var out [][]driver.Value
	switch {
	case strings.Contains(q, "SKIP LOCKED"): // ClaimNextReadyIntent
		c.d.attempts++
		if c.d.onAttempt != nil {
			c.d.onAttempt()
			c.d.onAttempt = nil
		}
		for _, in := range c.d.intents {
			if in.State == "open" && !c.d.later[in.ID] && !c.d.failClaim[in.ID] {
				in.State = "running"
				out = append(out, []driver.Value{in.ID, "intent", []byte(in.Payload), int64(in.Priority), in.State, "", args[1].Value, "", "", time.Time{}})
				break
			}
		}
	case strings.Contains(q, "SELECT COALESCE(min("): // NextIntentDue: nothing is scheduled
		c.d.waits++
		c.d.since = max(c.d.since, args[1].Value.(float64))
		out = [][]driver.Value{{args[2].Value}}
	case strings.Contains(q, "kind='intent' AND state='open'") && strings.Contains(q, "LIMIT $2"):
		limit := args[1].Value.(int64)
		for _, in := range c.d.intents {
			if in.State != "open" || strings.Contains(q, "not_before") && c.d.later[in.ID] || int64(len(out)) >= limit {
				continue
			}
			out = append(out, []driver.Value{in.ID, "intent", []byte(in.Payload), int64(in.Priority), in.State, "", "", "", "", time.Time{}})
		}
	case strings.Contains(q, "kind='intent' AND state='open'") && strings.Contains(q, "LIMIT $4"):
		afterPriority := int(args[1].Value.(int64))
		afterID := args[2].Value.(int64)
		limit := args[3].Value.(int64)
		for _, in := range c.d.intents {
			if in.State != "open" || strings.Contains(q, "not_before") && c.d.later[in.ID] || int64(len(out)) >= limit {
				continue
			}
			if in.Priority > afterPriority || (in.Priority == afterPriority && in.ID <= afterID) {
				continue
			}
			out = append(out, []driver.Value{in.ID, "intent", []byte(in.Payload), int64(in.Priority), in.State, "", "", "", "", time.Time{}})
		}
	case strings.Contains(q, "FROM task_scope ts"):
		if c.d.scopeErr != nil {
			return nil, c.d.scopeErr
		}
		for _, r := range c.d.scope {
			out = append(out, []driver.Value{int64(1), r.Kind, int64(0), "", r.Domain, r.Net, "", int64(r.Port), r.Source, "", false, true})
		}
	case strings.Contains(q, "FROM assets WHERE id IN"):
		for _, a := range args {
			row := make([]driver.Value, 32)
			for i := range row {
				row[i] = ""
			}
			row[0], row[2], row[8], row[23], row[24] = a.Value, nil, nil, nil, nil
			for _, i := range []int{3, 10, 11, 13, 26, 27, 29} {
				row[i] = []byte("[]")
			}
			row[19], row[30] = c.d.assets[a.Value.(int64)], []byte("{}")
			out = append(out, row)
		}
	case strings.Contains(q, "SET paused=true"):
		if c.d.pauseErr != nil {
			return nil, c.d.pauseErr
		}
		c.d.paused = true
		out = [][]driver.Value{{""}}
	case strings.Contains(q, "paused=false") && strings.Contains(q, "RETURNING queued_at, queue_mode"):
		c.d.paused = false
		out = [][]driver.Value{{nil, "", nil, nil, nil}}
	case strings.Contains(q, "INSERT INTO activity("):
		c.d.summaries = append(c.d.summaries, fmt.Sprint(args[7].Value))
		out = [][]driver.Value{{int64(len(c.d.summaries))}}
	case strings.Contains(q, "FROM tasks WHERE exploration_id=$1") && strings.HasPrefix(q, "SELECT status,paused"):
		out = [][]driver.Value{{"running", c.d.paused, false, false, nil}}
	case strings.HasPrefix(q, "SELECT EXISTS(SELECT 1 FROM exploration_nodes") && strings.Contains(q, "kind='goal'"):
		out = [][]driver.Value{{true}}
	case strings.Contains(q, "count(*) FILTER(WHERE kind='goal'"): // PlanningSnapshot
		out = [][]driver.Value{{int64(1), int64(1), int64(0), int64(0), "f"}}
	}
	return &banRows{out}, nil
}

type banRows struct{ data [][]driver.Value }

func (r *banRows) Columns() []string {
	if len(r.data) == 0 {
		return []string{"none"}
	}
	return make([]string, len(r.data[0]))
}
func (*banRows) Close() error { return nil }
func (r *banRows) Next(dest []driver.Value) error {
	if len(r.data) == 0 {
		return io.EOF
	}
	copy(dest, r.data[0])
	r.data = r.data[1:]
	return nil
}

type banFixture struct {
	t    *testing.T
	d    *banDB
	s    *Server
	e    *Engine
	l    *stagnationLink
	task *Task
}

func newBanFixture(t *testing.T, goal string) *banFixture {
	t.Helper()
	d := &banDB{later: map[int64]bool{}, failClaim: map[int64]bool{}, assets: map[int64]string{}}
	raw := sql.OpenDB(d)
	pg := &db.DB{DB: raw}
	task := newTestTaskHandle("7", "running")
	task.Goal, task.Store, task.notify, task.TargetGuard = goal, pg.Exploration(1), make(chan struct{}, 1), guard.New()
	m := &Manager{pg: pg, assets: pg.Assets(), tasks: map[string]*Task{"7": task}, dir: t.TempDir()}
	e := NewEngine(m)
	e.localCleanup = func(string, ExecPrivilege) error { return nil }
	// The link without its audit loop: the tests call scanBans themselves.
	m.stagnation = &stagnationLink{m: m, tracker: traffic.NewStagnationTracker(1000), health: traffic.NewTargetHealthTracker(),
		wake: make(chan struct{}, 1), sem: make(chan struct{}, 4), done: make(chan struct{}), auditStop: make(chan struct{})}
	go m.stagnation.run()
	s := &Server{ctx: context.Background(), m: m, engine: e, chatBusy: map[string]bool{}, chatCancel: map[string]context.CancelCauseFunc{}}
	m.stagnation.setUnreachableHandler(s.pauseTaskForTargetHealth)
	t.Cleanup(func() { m.stagnation.stop(); raw.Close() })
	return &banFixture{t: t, d: d, s: s, e: e, l: m.stagnation, task: task}
}

// intent adds an open intent. Lists are ordered as the database orders them.
func (f *banFixture) intent(id int64, priority int, summary string, assets ...int64) *db.Node {
	p, _ := json.Marshal(map[string]any{"summary": summary, "asset_ids": assets})
	in := &db.Node{ID: id, Kind: "intent", State: "open", Priority: priority, Payload: p}
	f.d.mu.Lock()
	defer f.d.mu.Unlock()
	f.d.intents = append(f.d.intents, in)
	slices.SortStableFunc(f.d.intents, func(a, b *db.Node) int {
		if a.Priority != b.Priority {
			return b.Priority - a.Priority
		}
		if a.ID < b.ID {
			return -1
		}
		if a.ID > b.ID {
			return 1
		}
		return 0
	})
	return in
}

func (f *banFixture) get(url string, status int, header http.Header) {
	f.l.observed(traffic.Observed{ID: "1700000000-0001", TaskID: "7", Method: "GET", URL: url, Template: observedPath(traffic.Observed{URL: url}),
		Host: strings.Split(url, "/")[2], Status: status, RespHeader: header, RespBody: []byte("page")})
}

// ban makes base refuse the client for this many seconds.
func (f *banFixture) ban(base string, seconds int) {
	f.t.Helper()
	retry := http.Header{"Retry-After": {fmt.Sprint(seconds)}}
	f.get(base+"/", 200, nil)
	f.get(base+"/login", 200, nil)
	f.get(base+"/", 429, retry)
	f.get(base+"/login", 429, retry)
	f.l.wait()
	u := strings.Split(base, "/")[2]
	bans, _ := f.l.health.Bans("7")
	if !slices.ContainsFunc(bans, func(b traffic.TargetBan) bool { return strings.HasPrefix(b.Host, u) }) {
		f.t.Fatalf("%s is not banned: %+v", base, bans)
	}
}

func (f *banFixture) claim() int64 {
	in, _, _ := f.e.claimNext(f.task, "work#1")
	if in == nil {
		return 0
	}
	return in.ID
}

const (
	banApp = "https://app.example.test"
	banAPI = "https://api.example.test"
)

func TestBannedHostGetsNoNewIntent(t *testing.T) {
	t.Parallel()
	f := newBanFixture(t, "Test "+banApp+" and "+banAPI)
	f.d.assets[5], f.d.assets[6] = banApp+"/shop", "app.example.test"
	f.intent(1, 9, "Check the login at "+banApp+"/login")
	f.intent(2, 8, "Check the shop", 5)
	f.intent(3, 8, "Check app.example.test, the second time")
	f.intent(4, 8, "Check the host", 6)
	f.intent(5, 8, "Check app.example.test, an ASP.NET site")
	f.intent(10, 7, "Compare "+banApp+" with "+banAPI)
	f.intent(11, 6, "Check the tokens on api.example.test")
	f.intent(12, 5, "Read the notes of the task")
	f.intent(13, 4, "Check notapp.example.test")
	f.get(banAPI+"/", 200, nil)
	f.ban(banApp, 2400)
	for _, want := range []int64{10, 11, 12, 13, 0} {
		if got := f.claim(); got != want {
			t.Fatalf("claimed %d, want %d", got, want)
		}
	}
	// The end of the ban gives the held ones back, in their order.
	f.get(banApp+"/", 200, nil)
	f.l.wait()
	for _, want := range []int64{1, 2, 3, 4, 5, 0} {
		if got := f.claim(); got != want {
			t.Fatalf("claimed %d after the ban, want %d", got, want)
		}
	}
}

// A name without a port is free as long as one of its ports answers.
func TestBanOfOnePort(t *testing.T) {
	t.Parallel()
	f := newBanFixture(t, "Test the shop")
	f.get("http://app.example.test:8080/", 200, nil)
	f.ban(banApp, 2400)
	f.intent(1, 9, "Check "+banApp)
	f.intent(2, 8, "Check app.example.test")
	f.intent(3, 7, "Check http://app.example.test:8080")
	for _, want := range []int64{2, 3, 0} {
		if got := f.claim(); got != want {
			t.Fatalf("claimed %d, want %d", got, want)
		}
	}
}

// More held intents than one page of the frontier do not hide the others.
func TestHeldIntentsDoNotHideTheOthers(t *testing.T) {
	t.Parallel()
	f := newBanFixture(t, "Test "+banApp+" and "+banAPI)
	for i := range int64(banFrontier + 5) {
		f.intent(i+1, 9, "Check "+banApp)
	}
	f.intent(999, 1, "Check "+banAPI)
	f.ban(banApp, 2400)
	if got := f.claim(); got != 999 {
		t.Fatalf("claimed %d, want 999", got)
	}
}

// Planning hold and ban pause inspect past the first page of held intents.
func TestBanChecksCompleteFrontier(t *testing.T) {
	t.Parallel()
	f := newBanFixture(t, "Test "+banApp)
	for i := range int64(banFrontier + 5) {
		f.intent(i+1, 9, "Check "+banApp)
	}
	other := f.intent(999, 1, "Check "+banAPI)
	f.ban(banApp, 24*3600)
	f.task.drainTriggers()

	if f.e.banHoldsPlanning(f.task) {
		t.Fatal("banHoldsPlanning hid an unheld intent beyond the first frontier page")
	}
	if _, _, due := f.e.banPauseDue(f.task); due {
		t.Fatal("banPauseDue paused despite an unheld intent beyond the first frontier page")
	}
	// A scheduled unheld intent beyond page 1 still prevents auto-pause while
	// allowing planning to hold (since no ready intent can run right now).
	f.d.later[other.ID] = true
	if !f.e.banHoldsPlanning(f.task) {
		t.Fatal("banHoldsPlanning should hold when the only unheld intent is scheduled for later")
	}
	if _, _, due := f.e.banPauseDue(f.task); due {
		t.Fatal("banPauseDue paused despite a scheduled unheld intent beyond page 1")
	}
	// Once that intent is no longer open, both hold and pause become due.
	other.State = "done"
	if !f.e.banHoldsPlanning(f.task) {
		t.Fatal("banHoldsPlanning did not hold once all open intents were held")
	}
	if _, _, due := f.e.banPauseDue(f.task); !due {
		t.Fatal("banPauseDue was not due once all open intents were held")
	}
}

// A BanCheckDue queued before a task pause must not dial once the task is paused,
// and must keep the ban due so resuming sends the check.
func TestCheckTargetBanSkipsPausedTaskAndKeepsBanDue(t *testing.T) {
	t.Parallel()
	f := newBanFixture(t, "Test "+banApp)
	asked := 0
	f.s.targetBanCheck = func(context.Context, traffic.TargetHealthEvent) traffic.BanCheck {
		asked++
		return traffic.BanCheck{Status: 200}
	}
	f.ban(banApp, 24*3600)
	f.task.drainTriggers()
	f.l.health.RecheckBans("7")
	due := f.l.health.DueBanChecks("7")
	if len(due) != 1 {
		t.Fatalf("due = %+v", due)
	}
	// Pause the task before the queued BanCheckDue executes.
	f.e.paused.Store("7", true)
	f.s.checkTargetBan(due[0])
	if asked != 0 {
		t.Fatalf("check sent %d requests for a paused task", asked)
	}
	if bans, _ := f.l.health.Bans("7"); len(bans) != 1 {
		t.Fatalf("ban was lifted without checking: %+v", bans)
	}
	// Resuming the task finds the ban check still due and runs it.
	f.e.paused.Delete("7")
	f.l.scanBans()
	f.l.wait()
	if asked != 1 {
		t.Fatalf("asked = %d after resume, want 1", asked)
	}
	if bans, _ := f.l.health.Bans("7"); len(bans) != 0 {
		t.Fatalf("ban was not lifted after 200 check: %+v", bans)
	}
}

// GET requests carrying a request body are excluded from plain-read ban evidence.
func TestObservedGETWithBodyDoesNotTriggerBan(t *testing.T) {
	t.Parallel()
	f := newBanFixture(t, "Test "+banApp)
	routes := []string{"/", "/login", "/shop/items", "/shop/cart", "/help"}
	for _, route := range routes {
		f.get(banApp+route, 200, nil)
	}
	for i := range 20 {
		route := routes[i%len(routes)]
		f.l.observed(traffic.Observed{
			ID: fmt.Sprintf("1700000000-%04d", i), TaskID: "7", Method: "GET",
			URL: banApp + route, Template: route, Host: "app.example.test",
			Status: 403, ReqBody: []byte(`{"payload":"' OR 1=1--"}`),
			RespBody: []byte("blocked"),
		})
	}
	f.l.wait()
	if bans, _ := f.l.health.Bans("7"); len(bans) != 0 {
		t.Fatalf("GET with request body triggered a ban: %+v", bans)
	}
}

// Reconciling deferred LLM cost after a run finishes updates the same hosts' spend.
func TestHostBudgetReconcilesDeferredCost(t *testing.T) {
	t.Parallel()
	f := newBanFixture(t, "Test "+banApp+" and "+banAPI)
	pricingErr := errors.New("db unavailable")
	f.e.priceListFn = func() ([]*db.LLMProfile, error) {
		if pricingErr != nil {
			return nil, pricingErr
		}
		return []*db.LLMProfile{{
			Name:            "fixture",
			PriceInputPerM:  10,
			PriceOutputPerM: 20,
		}}, nil
	}
	ledger := agent.NewBudgetLedger(agent.NewBudgetWithCost(0, 0, 10_000_000), agent.NewBudget(0, 0))
	ctx, meter := f.e.budgetIntent(t.Context(), "7", ledger)
	ctx, chargeHosts := f.e.meterHosts(ctx, "7", 42, meter)

	p := llmrec.Wrap(&banUsageProvider{tokens: 100_000}, nil, "model", "fixture", "", "", func() bool { return false })
	if _, _, _, err := p.Complete(ctx, llm.CompletionRequest{}); err != nil {
		t.Fatal(err)
	}
	// 3 requests to banApp, 1 request to banAPI -> 75%/25% split.
	for range 3 {
		f.l.observed(traffic.Observed{ID: "1", TaskID: "7", IntentID: 42, Method: "GET", URL: banApp + "/a", Host: "app.example.test", Template: "/a", Status: 200})
	}
	f.l.observed(traffic.Observed{ID: "2", TaskID: "7", IntentID: 42, Method: "GET", URL: banAPI + "/b", Host: "api.example.test", Template: "/b", Status: 200})
	f.l.wait()
	meter.Finish()
	chargeHosts(agent.WriteCounts{})

	// Pricing recovers and reconciles the queued cost (100k input tokens @ $10/M = $1.00 = 1_000_000 micros).
	pricingErr = nil
	if err := f.e.reconcilePendingCost("7", ledger); err != nil {
		t.Fatalf("reconcilePendingCost: %v", err)
	}
	// Run 4 more priced runs so Pressure exposes the per-host totals.
	for i := int64(43); i <= 46; i++ {
		c2, m2 := f.e.budgetIntent(t.Context(), "7", ledger)
		c2, ch2 := f.e.meterHosts(c2, "7", i, m2)
		if _, _, _, err := p.Complete(c2, llm.CompletionRequest{}); err != nil {
			t.Fatal(err)
		}
		f.l.observed(traffic.Observed{ID: "3", TaskID: "7", IntentID: i, Method: "GET", URL: banAPI + "/b", Host: "api.example.test", Template: "/b", Status: 200})
		f.l.wait()
		m2.Finish()
		ch2(agent.WriteCounts{})
	}
	gotCost := map[string]int64{}
	for _, pr := range f.e.hostBudget("7").Pressure(nil) {
		gotCost[pr.Host] = pr.Spent.CostMicros
	}
	if gotCost["app.example.test:443"] != 750_000 {
		t.Fatalf("app reconciled cost = %d, want 750000 (all=%v)", gotCost["app.example.test:443"], gotCost)
	}
	if gotCost["api.example.test:443"] != 4_250_000 {
		t.Fatalf("api reconciled cost = %d, want 4250000 (all=%v)", gotCost["api.example.test:443"], gotCost)
	}
}

func TestBanInPlay(t *testing.T) {
	t.Parallel()
	root := db.TaskScope{Kind: "root_domain", Domain: "example.test", Source: "user"}
	for _, tc := range []struct {
		name    string
		goal    string
		scope   []db.TaskScope
		answers []string
		ban     []string
		all     bool
	}{
		{"the only target", "Test " + banApp, nil, nil, []string{banApp}, true},
		{"a bare name", "Test app.example.test with app.php", nil, nil, []string{banApp}, true},
		{"another port of the same name answers", "Test app.example.test", nil, []string{"http://app.example.test:8080"}, []string{banApp}, false},
		{"another port was named", "Test app.example.test:8080", nil, nil, []string{banApp}, false},
		{"a second target that was not contacted", "Test " + banApp + " and api.example.test", nil, nil, []string{banApp}, false},
		{"both targets", "Test " + banApp + " and api.example.test", nil, nil, []string{banApp, banAPI}, true},
		{"a third party answers", "Test " + banApp, nil, []string{"https://mirror.test"}, []string{banApp}, true},
		{"no target is known", "Find the flag", nil, []string{"https://mirror.test"}, []string{banApp}, false},
		{"no target is known, all banned", "Find the flag", nil, nil, []string{banApp}, true},
		{"a host of the scope answers", "Test the shop", []db.TaskScope{root}, []string{banAPI}, []string{banApp}, false},
		{"only a host outside of the scope answers", "Test the shop", []db.TaskScope{root}, []string{"https://notexample.test"}, []string{banApp}, true},
		{"an exact host of the scope was not contacted", "Test the shop",
			[]db.TaskScope{{Kind: "exact_host", Domain: "app.example.test", Source: "user"}, {Kind: "exact_host", Domain: "api.example.test", Source: "user"}},
			nil, []string{banApp}, false},
		{"a name below an exact host answers", "Test the shop", []db.TaskScope{{Kind: "exact_host", Domain: "app.example.test", Source: "user"}},
			[]string{"https://dev.app.example.test"}, []string{banApp}, true},
		{"found by the task inside of the scope", "Test the shop",
			[]db.TaskScope{{Kind: "subdomain", Domain: "api.example.test", Source: "auto"}, root}, nil, []string{banApp}, false},
		{"found by the task outside of the scope", "Test the shop",
			[]db.TaskScope{{Kind: "subdomain", Domain: "cdn.other.test", Source: "auto"}, root}, nil, []string{banApp}, true},
		{"an address", "Test the shop", []db.TaskScope{{Kind: "ip", Net: "10.0.0.5/32", Source: "user"}}, nil, []string{"http://10.0.0.5"}, true},
		{"a second address", "Test the shop",
			[]db.TaskScope{{Kind: "ip", Net: "10.0.0.5/32", Source: "user"}, {Kind: "ip", Net: "10.0.0.6/32", Source: "user"}}, nil, []string{"http://10.0.0.5"}, false},
		{"a network", "Test 10.0.0.0/24", []db.TaskScope{{Kind: "cidr", Net: "10.0.0.0/24", Source: "user"}}, nil, []string{"http://10.0.0.5"}, true},
		{"an address of the network answers", "Test the shop", []db.TaskScope{{Kind: "cidr", Net: "10.0.0.0/24", Source: "user"}},
			[]string{"http://10.0.0.9"}, []string{"http://10.0.0.5"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newBanFixture(t, tc.goal)
			f.d.scope = tc.scope
			for _, h := range tc.answers {
				f.get(h+"/", 200, nil)
			}
			if f.e.banHold(f.task) != nil {
				t.Fatal("a hold without a ban")
			}
			for _, h := range tc.ban {
				f.ban(h, 2400)
			}
			if got := f.e.banHold(f.task).all; got != tc.all {
				t.Fatalf("every host in play banned = %v, want %v", got, tc.all)
			}
			// An intent that names no host runs as long as one host is left.
			f.intent(1, 1, "Go on")
			if got := f.claim(); (got == 0) != tc.all {
				t.Fatalf("claimed %d", got)
			}
		})
	}
	f := newBanFixture(t, "Test "+banApp)
	f.d.scopeErr = errors.New("fixture: no database")
	f.ban(banApp, 2400)
	if f.e.banHold(f.task).all {
		t.Fatal("every host counts as banned although the scope is not known")
	}
	if h := (&Engine{}).banHold(newTestTaskHandle("7", "running")); h != nil {
		t.Fatal("a hold without a manager")
	}
}

func TestBareHosts(t *testing.T) {
	t.Parallel()
	got := bareHosts("Test App.Example.test, shop.example.test:8080 and api.example.test. Not http://url.example.test/a.b/index.php, me@mail.example.test, login.php, v1.2, e.g. node.js or 10.0.0.5; xn--caf-dma.xn--p1ai")
	want := []string{"app.example.test", "shop.example.test", "api.example.test", "xn--caf-dma.xn--p1ai"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("hosts = %q, want %q", got, want)
	}
}

// The planner reads the notice of the ban and every new result, and nothing else is
// spent while all hosts are banned.
func TestBanHoldsPlanning(t *testing.T) {
	t.Parallel()
	f := newBanFixture(t, "Test "+banApp+" and "+banAPI)
	f.intent(1, 5, "Check "+banApp)
	f.ban(banApp, 2400)
	f.task.drainTriggers()
	if f.e.banHoldsPlanning(f.task) {
		t.Fatal("held with a host left")
	}
	f.ban(banAPI, 2400)
	if f.e.banHoldsPlanning(f.task) {
		t.Fatal("held before the planner read about the ban")
	}
	got := f.task.drainTriggers()
	if len(got) != 1 || !strings.Contains(fmt.Sprint(got), "api.example.test:443 banned this client (HTTP 429)") {
		t.Fatalf("triggers = %+v", got)
	}
	if !f.e.banHoldsPlanning(f.task) {
		t.Fatal("a round with nothing to do is not held")
	}
	in := f.intent(2, 1, "Check https://other.example.test")
	if f.e.banHoldsPlanning(f.task) {
		t.Fatal("held with an intent that can run")
	}
	in.State = "done"
	f.task.NotifyHint("operator", []string{"go on"})
	if f.e.banHoldsPlanning(f.task) {
		t.Fatal("held against a word of the operator")
	}
	f.task.drainTriggers()
	f.get(banAPI+"/", 200, nil)
	f.l.wait()
	if got := fmt.Sprint(f.task.drainTriggers()); !strings.Contains(got, "api.example.test:443 answers this client again") {
		t.Fatalf("triggers at the end of the ban = %v", got)
	}
}

func TestPlannerLoopRunsNoRoundInABan(t *testing.T) {
	f := newBanFixture(t, "Test "+banApp)
	f.intent(1, 5, "Check "+banApp)
	f.ban(banApp, 2400)
	f.task.drainTriggers()
	f.e.debounce = time.Millisecond
	planned := make(chan string, 100)
	p := &planningLoopProvider{response: func(_ int, r llm.CompletionRequest) (llm.Message, string, error) {
		planned <- fmt.Sprint(r.Messages)
		return llm.Message{}, "", errors.New("fixture: no model")
	}}
	planner := agent.NewPlanner(p, "fixture", t.TempDir(), nil, 100000, 2)
	planner.SetNonStreaming(func() bool { return true })
	worker, _ := fixtureWorker(t)
	f.e.resolve = func(*Task) (*agent.Planner, *agent.Worker) { return planner, worker }
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { defer close(done); f.e.plannerLoop(ctx, f.task) }()
	t.Cleanup(func() { cancel(); <-done })
	f.task.Notify()
	select {
	case <-planned:
		t.Fatal("a round ran while every host was banned")
	case <-time.After(300 * time.Millisecond):
	}
	// The end of the ban on one host wakes the planner by itself, and the round
	// shows the ban of the other.
	f.ban(banAPI, 2400)
	f.task.drainTriggers()
	f.get(banApp+"/", 200, nil)
	select {
	case msg := <-planned:
		if !strings.Contains(msg, "host_cooldowns") || !strings.Contains(msg, "api.example.test:443") {
			t.Fatalf("the round does not show the ban: %s", msg)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("no round after the end of the ban")
	}
}

func TestBanPausesTheTask(t *testing.T) {
	t.Parallel()
	const day = 24 * 3600
	for _, tc := range []struct {
		name     string
		seconds  int
		deadline time.Duration // 0: none
		prepare  func(f *banFixture)
		pause    bool
	}{
		{"past the deadline", 2400, 30 * time.Minute, nil, true},
		{"too close to the deadline", 2400, 43 * time.Minute, nil, true},
		{"time is left", 2400, 47 * time.Minute, nil, false},
		{"no deadline, a day", day, 0, nil, true},
		{"no deadline, three hours", 3 * 3600, 0, nil, false},
		{"another host is left", day, 0, func(f *banFixture) { f.task.Goal += " and " + banAPI }, false},
		{"an intent can run", day, 0, func(f *banFixture) { f.intent(2, 1, "Check "+banAPI) }, false},
		{"a scheduled intent will run", day, 0, func(f *banFixture) { f.intent(2, 1, "Check "+banAPI); f.d.later[2] = true }, false},
		{"a run is under way", day, 0, func(f *banFixture) { f.e.BeginLLMCall("7") }, false},
		{"the planner has news to read", day, 0, func(f *banFixture) { f.task.NotifyHint("x", []string{"y"}) }, false},
		{"resumed in this ban", day, 0, func(f *banFixture) { f.l.health.RecheckBans("7") }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newBanFixture(t, "Test "+banApp)
			f.intent(1, 5, "Check "+banApp)
			if tc.deadline > 0 {
				f.e.deadline.Store("7", time.Now().Add(tc.deadline).Unix())
			}
			f.ban(banApp, tc.seconds)
			f.task.drainTriggers()
			if tc.prepare != nil {
				tc.prepare(f)
			}
			for range banPauseEvery {
				f.l.scanBans()
			}
			f.l.wait()
			if got := f.task.lifecycleSnapshot().Paused; got != tc.pause || f.e.IsPaused("7") != tc.pause || f.d.paused != tc.pause {
				t.Fatalf("paused = %v, want %v", got, tc.pause)
			}
			if !tc.pause {
				if len(f.d.summaries) != 0 {
					t.Fatalf("activity = %q", f.d.summaries)
				}
				return
			}
			if len(f.d.summaries) != 1 {
				t.Fatalf("activity = %q", f.d.summaries)
			}
			for _, part := range []string{"Paused: every target host in play banned this client", "app.example.test:443 (HTTP 429, until 20", "Resume the hunt"} {
				if !strings.Contains(f.d.summaries[0], part) {
					t.Errorf("reason %q does not have %q", f.d.summaries[0], part)
				}
			}
		})
	}
}

// A pause that was decided and is out of date when it is applied does nothing.
func TestStaleBanPause(t *testing.T) {
	t.Parallel()
	for name, change := range map[string]func(f *banFixture){
		"the host answers again":    func(f *banFixture) { f.get(banApp+"/", 200, nil); f.l.wait(); f.task.drainTriggers() },
		"the operator paused it":    func(f *banFixture) { f.e.paused.Store("7", true) },
		"it is finished":            func(f *banFixture) { f.task.updateLifecycle(func(s *taskLifecycleState) { s.Status = "done" }) },
		"the task was resumed":      func(f *banFixture) { f.l.health.RecheckBans("7") },
		"it is being deleted":       func(f *banFixture) { f.e.deleting.Store("7", true) },
		"it waits for its slot":     func(f *banFixture) { f.task.updateLifecycle(func(s *taskLifecycleState) { s.Queued = true }) },
		"it is settling at its end": func(f *banFixture) { f.e.settling.Store("7", true) },
	} {
		t.Run(name, func(t *testing.T) {
			f := newBanFixture(t, "Test "+banApp)
			f.ban(banApp, 24*3600)
			f.task.drainTriggers()
			ev, _, due := f.e.banPauseDue(f.task)
			if !due || ev.Ban != traffic.BanPauseDue || ev.TaskID != "7" {
				t.Fatalf("pause not due: %+v", ev)
			}
			change(f)
			f.s.pauseTaskForTargetHealth(ev)
			if f.d.paused || len(f.d.summaries) != 0 {
				t.Fatal("a stale pause was applied")
			}
		})
	}
	f := newBanFixture(t, "Test "+banApp)
	f.ban(banApp, 24*3600)
	f.task.drainTriggers()
	ev, _, _ := f.e.banPauseDue(f.task)
	f.d.pauseErr = errors.New("fixture: no database")
	f.s.pauseTaskForTargetHealth(ev)
	if len(f.d.summaries) != 0 || f.e.IsPaused("7") {
		t.Fatal("a pause that failed was reported")
	}
	ev.TaskID = "8"
	f.s.pauseTaskForTargetHealth(ev)
}

// A BanPauseDue queued before an operator resume must not pause the task even
// if it runs before the next scanBans tick.
func TestQueuedBanPauseIgnoredAfterResume(t *testing.T) {
	t.Parallel()
	t.Run("via ResumePlanning before scanBans", func(t *testing.T) {
		f := newBanFixture(t, "Test "+banApp)
		f.ban(banApp, 24*3600)
		f.task.drainTriggers()
		ev, _, due := f.e.banPauseDue(f.task)
		if !due {
			t.Fatal("pause not due")
		}
		f.e.ResumePlanning(f.task)
		f.s.pauseTaskForTargetHealth(ev)
		if f.d.paused || f.e.IsPaused("7") || len(f.d.summaries) != 0 {
			t.Fatal("queued ban pause paused a task resumed via ResumePlanning")
		}
	})
	t.Run("via admitPausedTask before ResumePlanning", func(t *testing.T) {
		f := newBanFixture(t, "Test "+banApp)
		f.ban(banApp, 24*3600)
		f.task.drainTriggers()
		ev, _, due := f.e.banPauseDue(f.task)
		if !due {
			t.Fatal("pause not due")
		}
		// Pause the task, then resume via admitPausedTask (without running
		// ResumePlanning yet) to simulate a queued BanPauseDue racing right
		// after admission releases concMu.
		f.d.paused = true
		f.task.updateLifecycle(func(s *taskLifecycleState) { s.Paused = true; s.FirstRunAt = time.Now().Unix() })
		f.e.paused.Store("7", true)
		f.e.started.Store("7", true)
		if queued, err := f.s.admitPausedTask(f.task); err != nil || queued {
			t.Fatalf("admitPausedTask: queued=%v err=%v", queued, err)
		}
		f.s.pauseTaskForTargetHealth(ev)
		if f.d.paused || f.e.IsPaused("7") || len(f.d.summaries) != 0 {
			t.Fatal("queued ban pause paused a task resumed via admitPausedTask before ResumePlanning")
		}
	})
	t.Run("via planResets generation alone", func(t *testing.T) {
		f := newBanFixture(t, "Test "+banApp)
		f.ban(banApp, 24*3600)
		f.task.drainTriggers()
		ev, _, due := f.e.banPauseDue(f.task)
		if !due {
			t.Fatal("pause not due")
		}
		f.task.planResets.Add(1)
		f.s.pauseTaskForTargetHealth(ev)
		if f.d.paused || f.e.IsPaused("7") || len(f.d.summaries) != 0 {
			t.Fatal("queued ban pause ignored stale planResets generation")
		}
	})
}

// The operator resumes the task during a ban: the host is asked at once, the task is
// not paused again, and it goes on when the host answers.
func TestResumeAsksTheHostAtOnce(t *testing.T) {
	t.Parallel()
	f := newBanFixture(t, "Test "+banApp)
	f.intent(1, 5, "Check "+banApp)
	var asked []traffic.TargetHealthEvent
	answer := traffic.BanCheck{Status: 429, Header: http.Header{"Retry-After": {"86400"}}}
	f.s.targetBanCheck = func(ctx context.Context, ev traffic.TargetHealthEvent) traffic.BanCheck {
		if _, ok := ctx.Deadline(); !ok {
			t.Error("the check has no time limit")
		}
		asked = append(asked, ev)
		return answer
	}
	f.e.ResumePlanning(f.task) // a resume before the ban asks for nothing
	f.ban(banApp, 24*3600)
	f.task.drainTriggers()
	scan := func() {
		for range banPauseEvery {
			f.l.scanBans()
			f.l.wait()
		}
	}
	scan()
	if !f.task.lifecycleSnapshot().Paused {
		t.Fatal("not paused")
	}
	resume := func() {
		f.task.updateLifecycle(func(s *taskLifecycleState) { s.Paused = false })
		f.e.paused.Delete("7")
		f.e.ResumePlanning(f.task)
	}
	f.e.ResumePlanning(f.task) // before the pause is lifted: nothing is sent yet
	scan()
	if len(asked) != 0 {
		t.Fatal("a paused task sent a request")
	}
	resume()
	scan()
	if len(asked) != 1 || asked[0].Host != "app.example.test:443" || asked[0].Scheme != "https" || f.task.lifecycleSnapshot().Paused {
		t.Fatalf("asked %+v, paused %v", asked, f.task.lifecycleSnapshot().Paused)
	}
	if got := f.claim(); got != 0 {
		t.Fatalf("claimed %d while the host refuses", got)
	}
	answer = traffic.BanCheck{Status: 200}
	f.task.drainTriggers()
	resume()
	scan()
	if len(asked) != 2 || f.e.banHold(f.task) != nil || f.claim() != 1 {
		t.Fatalf("asked %d times", len(asked))
	}
	if got := fmt.Sprint(f.task.drainTriggers()); !strings.Contains(got, "answers this client again") {
		t.Fatalf("triggers = %v", got)
	}
}

func TestBanWarnsTheRunsOnce(t *testing.T) {
	t.Parallel()
	f := newBanFixture(t, "Test "+banApp)
	f.e.registerWorkForTask("7", 41, func(error) {})
	f.ban(banApp, 2400)
	msg, ok := f.e.drainWarn(41)
	for _, part := range []string{"[Target health] app.example.test:443 banned this client (HTTP 429)", "with Retry-After", "do not look for a way around the ban", "until 20"} {
		if !ok || !strings.Contains(msg, part) {
			t.Fatalf("warning %q does not have %q", msg, part)
		}
	}
	f.get(banApp+"/a", 429, http.Header{"Retry-After": {"2400"}})
	f.l.wait()
	if msg, ok := f.e.drainWarn(41); ok {
		t.Fatalf("a second warning: %q", msg)
	}
	if got := banText(traffic.TargetHealthEvent{Host: "h:1", Ban: traffic.BanStarted, LastStatusCode: 403}); !strings.Contains(got, "the same refusal on pages that opened before") {
		t.Fatalf("text = %q", got)
	}
}

func banCheckTarget(t *testing.T, h http.HandlerFunc, useTLS bool) (string, string) {
	srv := httptest.NewUnstartedServer(h)
	scheme := "http"
	if useTLS {
		srv.StartTLS()
		scheme = "https"
	} else {
		srv.Start()
	}
	t.Cleanup(srv.Close)
	return srv.Listener.Addr().String(), scheme
}

func dialPlain(ctx context.Context, h string, p int) (net.Conn, error) {
	return (&net.Dialer{}).DialContext(ctx, "tcp", net.JoinHostPort(h, fmt.Sprint(p)))
}

func TestBanCheckSendsOneLightRequest(t *testing.T) {
	t.Parallel()
	for _, useTLS := range []bool{false, true} {
		var got []string
		addr, scheme := banCheckTarget(t, func(w http.ResponseWriter, r *http.Request) {
			got = append(got, fmt.Sprint(r.Method, " ", r.URL, " ", r.Host, " ", r.Header))
			w.Header().Set("Retry-After", "900")
			w.WriteHeader(429)
			_, _ = w.Write([]byte("slow " + strings.Repeat("x", 2*banCheckMaxRead)))
		}, useTLS)
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		c := banCheckWithDial(ctx, addr, scheme, dialPlain)
		if c.Status != 429 || c.Header.Get("Retry-After") != "900" || !strings.HasPrefix(string(c.Body), "slow x") || len(c.Body) > banCheckMaxRead || c.NotSent {
			t.Fatalf("tls=%v: %d %v, %d bytes", useTLS, c.Status, c.Header, len(c.Body))
		}
		if want := []string{fmt.Sprintf("GET / %s map[Accept:[*/*] Connection:[close] User-Agent:[artex-health-check]]", addr)}; !reflect.DeepEqual(got, want) {
			t.Fatalf("tls=%v: requests %q, want %q", useTLS, got, want)
		}
	}
}

func TestBanCheckHostAndFailures(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ target, scheme, host string }{
		{"app.example.test:80", "http", "app.example.test"},
		{"app.example.test:443", "http", "app.example.test:443"},
		{"app.example.test:8080", "http", "app.example.test:8080"},
		{"[2001:db8::1]:80", "http", "[2001:db8::1]"},
	} {
		client, target := net.Pipe()
		seen := make(chan string, 1)
		go func() {
			r, err := http.ReadRequest(bufio.NewReader(target))
			if err == nil {
				seen <- r.Host
			}
			target.Close() // no answer
		}()
		c := banCheckWithDial(t.Context(), tc.target, tc.scheme, func(context.Context, string, int) (net.Conn, error) { return client, nil })
		if got := <-seen; got != tc.host || c.Status != 0 || c.NotSent {
			t.Errorf("%s: Host %q, want %q; check %+v", tc.target, got, tc.host, c)
		}
	}
	for err, notSent := range map[error]bool{
		errors.New("refused"):                            false,
		errTargetProbeBlocked:                            true,
		fmt.Errorf("%w: rule", errTargetProbeBlocked):    true,
		fmt.Errorf("dial: %w", context.DeadlineExceeded): false,
	} {
		c := banCheckWithDial(t.Context(), "a:80", "http", func(context.Context, string, int) (net.Conn, error) { return nil, err })
		if !reflect.DeepEqual(c, traffic.BanCheck{NotSent: notSent}) {
			t.Errorf("%v: %+v", err, c)
		}
	}
	// Without a task, a policy or a database nothing is sent.
	if c := (&Server{}).sendBanCheck(t.Context(), traffic.TargetHealthEvent{TaskID: "7", Host: "a:80"}); !c.NotSent {
		t.Fatalf("check = %+v", c)
	}
}

func TestHostBudgetOfRuns(t *testing.T) {
	t.Parallel()
	f := newBanFixture(t, "Test "+banApp+" and "+banAPI)
	id := int64(100)
	run := func(base string, tokens int, wrote agent.WriteCounts) {
		id++
		ctx, done := f.e.meterHosts(t.Context(), "7", id, nil)
		p := llmrec.Wrap(&banUsageProvider{tokens}, nil, "fixture", "", "", "", func() bool { return false })
		if _, _, _, err := p.Complete(ctx, llm.CompletionRequest{}); err != nil {
			t.Fatal(err)
		}
		f.l.observed(traffic.Observed{ID: "1700000000-0001", TaskID: "7", IntentID: id, Method: "GET", URL: base + "/x", Host: strings.Split(base, "/")[2],
			Template: "/x", Status: 404})
		f.l.wait()
		done(wrote)
	}
	for range 5 {
		run(banApp, 1000, agent.WriteCounts{})
	}
	for range 3 {
		run(banAPI, 100, agent.WriteCounts{Findings: 1})
		run("https://mirror.test", 90000, agent.WriteCounts{})
	}
	f.intent(1, 5, "Check "+banApp)
	f.intent(2, 5, "Compare "+banApp+" and "+banAPI)
	f.intent(3, 5, "Check app.example.test")
	f.intent(4, 5, "Think")
	f.intent(5, 6, "Check "+banApp+"/first")
	f.intent(6, 4, "Check "+banAPI)
	f.intent(7, 5, "Check http://app.example.test:8080")
	order := func() (ids []int64) {
		ready, _ := f.task.Store.ReadyFrontier(20)
		for _, in := range f.e.orderByHostBudget(f.task, ready) {
			ids = append(ids, in.ID)
		}
		return ids
	}
	if got := order(); !reflect.DeepEqual(got, []int64{5, 1, 2, 3, 4, 7, 6}) {
		t.Fatalf("order before a planner round = %v", got)
	}
	ctx := f.e.withHostSignals(t.Context(), f.task)
	if ctx == t.Context() {
		t.Fatal("no signals")
	}
	pressure := f.e.hostBudget("7").Pressure(nil)
	if len(pressure) != 3 {
		t.Fatalf("pressure = %+v", pressure)
	}
	f.e.withHostSignals(t.Context(), f.task) // the hosts in play again
	if got := f.e.hostBudget("7").HighHosts(); !reflect.DeepEqual(got, []string{"app.example.test:443"}) {
		t.Fatalf("high = %v", got)
	}
	if got := order(); !reflect.DeepEqual(got, []int64{5, 2, 4, 7, 1, 3, 6}) {
		t.Fatalf("order = %v", got)
	}
	if got := f.claim(); got != 5 {
		t.Fatalf("claimed %d first", got)
	}
	if got := f.claim(); got != 2 {
		t.Fatalf("claimed %d second", got)
	}
	f.e.StopTask("7")
	if _, ok := f.e.hostBudgets.Load("7"); ok {
		t.Fatal("the meter outlives the task")
	}
}

// Equal-priority intents on a high-pressure host defer to equal-priority intents
// on other hosts across page boundaries while keeping higher priorities first.
func TestHostBudgetTieBreakAcrossPages(t *testing.T) {
	t.Parallel()
	setupPressure := func(f *banFixture) {
		id := int64(5000)
		run := func(base string, tokens int, wrote agent.WriteCounts) {
			id++
			ctx, done := f.e.meterHosts(t.Context(), "7", id, nil)
			p := llmrec.Wrap(&banUsageProvider{tokens}, nil, "model", "fixture", "", "", func() bool { return false })
			if _, _, _, err := p.Complete(ctx, llm.CompletionRequest{}); err != nil {
				t.Fatal(err)
			}
			f.l.observed(traffic.Observed{ID: "1700000000-0001", TaskID: "7", IntentID: id, Method: "GET", URL: base + "/x", Host: strings.Split(base, "/")[2], Template: "/x", Status: 200})
			f.l.wait()
			done(wrote)
		}
		for range 5 {
			run(banApp, 1000, agent.WriteCounts{})
		}
		for range 3 {
			run(banAPI, 100, agent.WriteCounts{Findings: 1})
		}
		f.e.withHostSignals(t.Context(), f.task)
		if got := f.e.hostBudget("7").HighHosts(); !reflect.DeepEqual(got, []string{"app.example.test:443"}) {
			t.Fatalf("high hosts = %v", got)
		}
	}

	t.Run("no ban across 20-intent page boundary", func(t *testing.T) {
		f := newBanFixture(t, "Test "+banApp+" and "+banAPI)
		setupPressure(f)
		for i := int64(1); i <= 25; i++ {
			f.intent(i, 5, "Check "+banApp)
		}
		f.intent(26, 5, "Check "+banAPI)
		f.intent(27, 4, "Check "+banAPI)
		if got := f.claim(); got != 26 {
			t.Fatalf("first claim = %d, want 26 (equal-priority low-pressure on page 2)", got)
		}
		if got := f.claim(); got != 1 {
			t.Fatalf("second claim = %d, want 1 (higher priority 5 on high-pressure host beats priority 4)", got)
		}
	})

	t.Run("with ban across 200-intent page boundary", func(t *testing.T) {
		const banWaf = "https://waf.example.test"
		f := newBanFixture(t, "Test "+banWaf+", "+banApp+" and "+banAPI)
		setupPressure(f)
		f.ban(banWaf, 2400)
		for i := int64(1); i <= int64(banFrontier+5); i++ {
			f.intent(i, 9, "Check "+banWaf)
		}
		for i := int64(300); i < int64(300+banFrontier+5); i++ {
			f.intent(i, 5, "Check "+banApp)
		}
		f.intent(999, 5, "Check "+banAPI)
		if got := f.claim(); got != 999 {
			t.Fatalf("claim = %d, want 999", got)
		}
	})

	t.Run("overflow equal-priority intents stay ahead of lower priority", func(t *testing.T) {
		f := newBanFixture(t, "Test "+banApp+" and "+banAPI)
		setupPressure(f)
		for i := int64(1); i <= int64(banFrontier+5); i++ {
			f.intent(i, 5, "Check "+banApp)
			if i <= int64(banFrontier) {
				f.d.failClaim[i] = true
			}
		}
		f.intent(999, 4, "Check "+banAPI)
		if got := f.claim(); got != int64(banFrontier+1) {
			t.Fatalf("claim = %d, want %d (priority-5 overflow before priority-4)", got, banFrontier+1)
		}
		// If every priority-5 intent fails to claim, lower priority is not starved.
		for i := int64(banFrontier + 2); i <= int64(banFrontier+5); i++ {
			f.d.failClaim[i] = true
		}
		if got := f.claim(); got != 999 {
			t.Fatalf("claim after all prio-5 failed = %d, want 999", got)
		}
	})
}

type banUsageProvider struct{ tokens int }

func (p *banUsageProvider) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return nil
}

func (p *banUsageProvider) Complete(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return planningText("ok"), "end_turn", llm.Usage{InputTokens: p.tokens}, nil
}

// The steps of a ban race with requests, the operator and the engine.
func TestBanConcurrentUse(t *testing.T) {
	t.Parallel()
	f := newBanFixture(t, "Test "+banApp)
	f.intent(1, 5, "Check "+banApp)
	f.s.targetBanCheck = func(context.Context, traffic.TargetHealthEvent) traffic.BanCheck {
		return traffic.BanCheck{Status: 200}
	}
	var wg sync.WaitGroup
	for _, step := range []func(){
		func() {
			f.get(banApp+"/", 200, nil)
			f.get(banApp+"/login", 200, nil)
			f.get(banApp+"/", 429, http.Header{"Retry-After": {"86400"}})
			f.get(banApp+"/login", 429, http.Header{"Retry-After": {"86400"}})
		},
		func() { f.l.scanBans() },
		func() { f.e.banHoldsPlanning(f.task); f.e.banPauseDue(f.task) },
		func() { f.l.health.RecheckBans("7") },
		func() { f.e.withHostSignals(context.Background(), f.task) },
	} {
		wg.Go(func() {
			for range 20 {
				step()
			}
		})
	}
	wg.Wait()
	f.l.wait()
}

// The link looks at the bans by itself.
func TestAuditLoopChecksBans(t *testing.T) {
	t.Parallel()
	f := newBanFixture(t, "Test "+banApp)
	asked := make(chan struct{}, 10)
	f.s.targetBanCheck = func(context.Context, traffic.TargetHealthEvent) traffic.BanCheck {
		asked <- struct{}{}
		return traffic.BanCheck{Status: 200}
	}
	l := newStagnationLink(f.s.m, traffic.NewStagnationTracker(1000))
	t.Cleanup(l.stop)
	l.setUnreachableHandler(f.s.pauseTaskForTargetHealth)
	f.s.m.stagnation, f.l = l, l
	f.ban(banApp, 24*3600)
	l.health.RecheckBans("7")
	select {
	case <-asked:
	case <-time.After(10 * time.Second):
		t.Fatal("no check")
	}
}
