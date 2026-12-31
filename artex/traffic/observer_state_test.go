package traffic

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"math/rand"
	"net/http"
	"net/url"
	"reflect"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/oob"
	"github.com/Autumn-27/artex/traffic/rewrite"
)

// parseLog notes the rows of each body query of the planner states. Before the query
// it calls block, when that is set.
type parseLog struct {
	mu    sync.Mutex
	rows  map[int64]int
	calls int
	block func(ctx context.Context, ids []int64)
}

func watchParses(tr *Traffic) *parseLog {
	p := &parseLog{rows: map[int64]int{}}
	tr.leads.beforeParse = func(ctx context.Context, ids []int64) {
		p.mu.Lock()
		p.calls++
		for _, id := range ids {
			p.rows[id]++
		}
		block := p.block
		p.mu.Unlock()
		if block != nil {
			block(ctx, ids)
		}
	}
	return p
}

func (p *parseLog) setBlock(f func(ctx context.Context, ids []int64)) {
	p.mu.Lock()
	p.block = f
	p.mu.Unlock()
}

// take returns how many rows were parsed since the last call, and the most often that
// one of them was.
func (p *parseLog) take() (rows, most int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, n := range p.rows {
		rows, most = rows+1, max(most, n)
	}
	p.rows, p.calls = map[int64]int{}, 0
	return rows, most
}

func domains(hosts ...string) []SignalTarget {
	var out []SignalTarget
	for _, h := range hosts {
		out = append(out, SignalTarget{Host: h})
	}
	return out
}

func readLeads(t testing.TB, tr *Traffic, taskID int64, targets []SignalTarget) []PassiveSignal {
	t.Helper()
	got, unfinished, err := tr.TaskLeads(context.Background(), taskID, targets, signalMaxLimit)
	if err != nil || unfinished != 0 {
		t.Fatalf("TaskLeads: %d unfinished, %v", unfinished, err)
	}
	return got
}

// fullScan is what a scan of the database finds for the same targets.
func fullScan(t testing.TB, tr *Traffic, taskID int64, targets []SignalTarget) []PassiveSignal {
	t.Helper()
	tr.sigCacheMu.Lock()
	clear(tr.sigCache)
	tr.sigCacheMu.Unlock()
	var out []PassiveSignal
	for _, tgt := range targets {
		rep, err := tr.SignalsForTaskWithUnowned(context.Background(), SignalOptions{Host: tgt.Host, IncludeSubdomains: tgt.IncludeSubdomains, Limit: signalMaxLimit}, []int64{taskID})
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, rep.Signals...)
	}
	return out
}

func isPlannerOnly(sig PassiveSignal) bool {
	return sig.Kind == "OBJECT_CROSS_ACCOUNT" || sig.Kind == "AI_SURFACE" || sig.Context == "two_speeds"
}

func sameAsFullScan(t testing.TB, tr *Traffic, taskID int64, targets []SignalTarget, when string) {
	t.Helper()
	got := slices.DeleteFunc(slices.Clone(readLeads(t, tr, taskID, targets)), isPlannerOnly)
	want := fullScan(t, tr, taskID, targets)
	if len(got) == 0 && len(want) == 0 {
		return
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("%s:\nstate %+v\nscan  %+v", when, got, want)
	}
}

type leadRow struct {
	id, task, host, method, path string
	port                         string // with its colon
	ts                           int64
	status                       int
	reqHead, reqBody             string
	respHead, respBody           string
	ms                           int64
}

// insertRow records exchanges directly, with timestamps and ids of their own.
func insertRow(t testing.TB, tr *Traffic, rows ...leadRow) {
	t.Helper()
	tr.wmu.Lock()
	defer tr.wmu.Unlock()
	tx, err := tr.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback() //nolint:errcheck // no-op once committed
	for _, r := range rows {
		if r.method == "" {
			r.method = "GET"
		}
		if r.status == 0 {
			r.status = 200
		}
		if r.respHead == "" {
			r.respHead = "Content-Type: application/json\n"
		}
		path, _, _ := strings.Cut(r.path, "?")
		if _, err := tx.Exec(`INSERT OR REPLACE INTO exchanges(id,ts,host,method,url_template,url,status,task_id,duration_ms) VALUES(?,?,?,?,?,?,?,?,?)`,
			r.id, r.ts, r.host, r.method, path, "https://"+r.host+r.port+r.path, r.status, r.task, r.ms); err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(`INSERT OR REPLACE INTO exchange_bodies(id,req_head,req_body,resp_head,resp_body) VALUES(?,?,?,?,?)`,
			r.id, r.method+" "+r.path+" HTTP/1.1\nHost: "+r.host+"\n"+r.reqHead, []byte(r.reqBody), fmt.Sprintf("HTTP %d\n%s", r.status, r.respHead), []byte(r.respBody)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
}

// secretRow answers with an access key, which is one lead for its host and path.
func secretRow(n int, task, host, path string) leadRow {
	return leadRow{id: "s-" + strconv.Itoa(n), task: task, host: host, path: path, ts: 1000 + int64(n), respBody: `{"k":"AKIAIOSFODNN7EXAMPLE"}`}
}

func TestTaskLeadsEqualAFullScan(t *testing.T) {
	t.Parallel()
	for seed := range int64(6) {
		t.Run(strconv.FormatInt(seed, 10), func(t *testing.T) {
			t.Parallel()
			tr, _ := openTraffic(t)
			store, err := oob.NewStore("http://callback.example.test")
			if err != nil {
				t.Fatal(err)
			}
			tr.SetOOBStore(store)
			r := rand.New(rand.NewSource(seed))
			pick := func(xs ...string) string { return xs[r.Intn(len(xs))] }
			hosts := []string{"app.test", "a.app.test", "b.app.test", "other.test"}
			targets := domains("app.test", "other.test")
			n, ids := 0, []string{}
			add := func() {
				n++
				x := leadRow{id: "x-" + strconv.Itoa(n), task: pick("7", "7", "7", "", "8"), host: pick(hosts...), ts: 5000 + int64(n/3), path: pick("/", "/%zz", "/admin", "/api/orders/7", "/login", "/f?q=zebra12", "/robots.txt")}
				if x.path != "/%zz" {
					x.port = pick("", "", ":443", ":8443")
				}
				if r.Intn(8) == 0 {
					x.ts = 4000 + int64(r.Intn(1500)) // recorded late
				}
				if r.Intn(8) == 0 && len(ids) > 0 {
					x.id = ids[r.Intn(len(ids))] // the id comes again
				}
				ids = append(ids, x.id)
				x.status = []int{200, 200, 200, 401, 403, 302, 404, 500}[r.Intn(8)]
				x.reqHead = pick("", "Cookie: session=abc\n", "Cookie: session=def\n", "Authorization: Bearer opaque-token-1\n", "Origin: https://evil.test\n")
				x.respHead = pick("Content-Type: text/html\nServer: nginx\n", "Content-Type: application/json\n", "Content-Type: text/event-stream\n", "Content-Type: text/html\nSet-Cookie: session=abc\nX-Powered-By: PHP\n",
					"Content-Type: text/html\nAccess-Control-Allow-Origin: https://evil.test\nAccess-Control-Allow-Credentials: true\n")
				x.respBody = pick("", "<a href=/admin>a</a><a href=/login>b</a>", "zebra12", "AKIAIOSFODNN7EXAMPLE", "Traceback (most recent call last):", "Disallow: /admin", `{"role":"admin"}`)
				if x.path == "/login" {
					x.method, x.reqBody = "POST", `{"username":"`+pick("alice", "bob")+`","password":"x"}`
					x.reqHead += "Content-Type: application/json\n"
				}
				insertRow(t, tr, x)
			}
			for step := range 40 {
				what := "insert"
				switch op := r.Intn(14); {
				case op == 0:
					what = "delete a host"
					if _, err := tr.DeleteHostsExact([]string{pick(hosts...)}); err != nil {
						t.Fatal(err)
					}
				case op == 1:
					what = "delete old ones"
					if _, err := tr.DeleteOlderThan(4900 + int64(r.Intn(n+1)/6)); err != nil {
						t.Fatal(err)
					}
				case op <= 3:
					what = "change the targets"
					targets = nil
					for _, h := range hosts {
						if r.Intn(2) == 0 {
							targets = append(targets, SignalTarget{Host: h, IncludeSubdomains: r.Intn(2) == 0})
						}
					}
					targets = append(targets, SignalTarget{Host: "app.test:443"}, SignalTarget{Host: "app.test:8443"})
				case op == 4 && len(ids) > 0:
					what = "callback"
					p, err := store.Allocate("7", 1, "x")
					if err != nil {
						t.Fatal(err)
					}
					store.IndexOutgoing("7", ids[0], "GET", "https://app.test/x", "app.test", "/x", nil, []byte(p.Token))
					store.RecordCallback(p.Token, "GET", "/", "192.0.2.1")
				case op >= 12 && len(ids) > 0:
					what = "messages"
					for range 20 {
						if _, err := tr.DB().Exec(`INSERT INTO stream_messages(exchange_id,seq,ts,direction,kind,size,payload)
SELECT ?1,COALESCE(MAX(seq),0)+1,1,?2,1,0,?3 FROM stream_messages WHERE exchange_id=?1`, ids[r.Intn(len(ids))], pick("s2c", "s2c", "c2s"),
							pick("hello", "AKIAIOSFODNN7EXAMPLE", "Traceback (most recent call last):", `{"jsonrpc":"2.0","method":"a"}`, `{"jsonrpc":"2.0","method":"b","error":{}}`)); err != nil {
							t.Fatal(err)
						}
					}
				default:
					for range 1 + r.Intn(12) {
						add()
					}
				}
				sameAsFullScan(t, tr, 7, targets, fmt.Sprintf("step %d, %s", step, what))
			}
		})
	}
}

func TestTaskLeadsParseEachExchangeOnce(t *testing.T) {
	t.Parallel()
	tr, _ := openTraffic(t)
	parses := watchParses(tr)
	var rows []leadRow
	for i := range 100 {
		rows = append(rows, secretRow(i, "7", "h"+strconv.Itoa(i%3)+".test", "/p"+strconv.Itoa(i)))
	}
	insertRow(t, tr, rows...)
	insertRow(t, tr, secretRow(900, "8", "h0.test", "/of-another-task"))
	insertRow(t, tr, secretRow(901, "7", "undeclared.test", "/x"))
	targets := domains("h0.test", "h1.test", "h2.test")
	first := readLeads(t, tr, 7, targets)
	if rows, most := parses.take(); rows != 100 || most != 1 || len(first) != 100 {
		t.Fatalf("first read: %d rows, one of them %d times, %d leads", rows, most, len(first))
	}
	if again := readLeads(t, tr, 7, targets); !reflect.DeepEqual(again, first) {
		t.Fatal("a second read differs")
	}
	if rows, _ := parses.take(); rows != 0 {
		t.Fatalf("a read without new traffic parsed %d rows", rows)
	}
	for i := range 5 {
		insertRow(t, tr, secretRow(200+i, "", "h1.test", "/late"+strconv.Itoa(i)))
	}
	if got := readLeads(t, tr, 7, targets); len(got) != 105 {
		t.Fatalf("%d leads after five more", len(got))
	}
	if rows, most := parses.take(); rows != 5 || most != 1 {
		t.Fatalf("five new exchanges: %d rows parsed", rows)
	}
	// New targets keep the rows of the old ones.
	if got := readLeads(t, tr, 7, append(targets, SignalTarget{Host: "undeclared.test"})); len(got) != 106 {
		t.Fatalf("%d leads with one more target", len(got))
	}
	if rows, _ := parses.take(); rows != 1 {
		t.Fatalf("one more target: %d rows parsed", rows)
	}
	// An exchange that comes again under its id replaces the old one.
	// The second time it takes the place of the exchange recorded last.
	old := "/p3"
	for _, path := range []string{"/replaced", "/replaced-again"} {
		insertRow(t, tr, secretRow(3, "7", "h0.test", path))
		got := readLeads(t, tr, 7, targets)
		if rows, _ := parses.take(); rows != 1 || len(got) != 105 ||
			slices.ContainsFunc(got, func(s PassiveSignal) bool { return s.Template == old }) ||
			!slices.ContainsFunc(got, func(s PassiveSignal) bool { return s.Template == path }) {
			t.Fatalf("repeated id: %d rows parsed, %d leads", rows, len(got))
		}
		old = path
	}
}

func TestTaskLeadsWindow(t *testing.T) {
	t.Parallel()
	tr, _ := openTraffic(t)
	parses := watchParses(tr)
	var rows []leadRow
	for i := range signalScanLimit + 40 {
		r := leadRow{id: "x-" + strconv.Itoa(i), task: "7", host: "app.test", path: "/p", ts: int64(1000 + i), respBody: "{}"}
		if i < 45 {
			r.respBody, r.path = "AKIAIOSFODNN7EXAMPLE", "/old"+strconv.Itoa(i)
		}
		rows = append(rows, r)
	}
	insertRow(t, tr, rows...)
	targets := domains("app.test")
	if got := readLeads(t, tr, 7, targets); len(got) != 5 {
		t.Fatalf("%d leads in the newest %d exchanges, want 5", len(got), signalScanLimit)
	}
	if n, _ := parses.take(); n != signalScanLimit {
		t.Fatalf("%d rows parsed", n)
	}
	for i := range 3 {
		insertRow(t, tr, leadRow{id: "y-" + strconv.Itoa(i), task: "7", host: "app.test", path: "/p", ts: 9000, respBody: "{}"})
	}
	insertRow(t, tr, leadRow{id: "older", task: "7", host: "app.test", path: "/older", ts: 10, respBody: "AKIAIOSFODNN7EXAMPLE"})
	sameAsFullScan(t, tr, 7, targets, "three more")
	if got := readLeads(t, tr, 7, targets); len(got) != 2 {
		t.Fatalf("%d leads after three more exchanges, want 2", len(got))
	}
	if rows, _ := parses.take(); rows != 3 {
		t.Fatalf("%d rows parsed, want the three in the window", rows)
	}
	if n := len(tr.leads.states[7].hosts[leadWindowKey{host: "app.test", port: "443"}].refs); n != signalScanLimit {
		t.Fatalf("the window holds %d exchanges", n)
	}
}

// Exchanges on another port must not crowd out a port-qualified target's window,
// either on the initial index pass or on incremental updates.
func TestTaskLeadsPortFilterBeforeWindowLimit(t *testing.T) {
	t.Parallel()
	tr, _ := openTraffic(t)
	var rows []leadRow
	rows = append(rows, leadRow{id: "p443-old", task: "7", host: "app.test", port: ":443", path: "/secret443", ts: 100, respBody: `{"k":"AKIAIOSFODNN7EXAMPLE"}`})
	for i := range signalScanLimit + 5 {
		rows = append(rows, leadRow{id: "p8443-" + strconv.Itoa(i), task: "7", host: "app.test", port: ":8443", path: "/noise", ts: 1000 + int64(i), respBody: "{}"})
	}
	insertRow(t, tr, rows...)

	targets := []SignalTarget{{Host: "app.test:443"}}
	got := readLeads(t, tr, 7, targets)
	if !slices.ContainsFunc(got, func(s PassiveSignal) bool { return s.Kind == "secret_leak" && s.Template == "/secret443" }) {
		t.Fatalf("port 443 lead lost after initial index: %+v", got)
	}
	sameAsFullScan(t, tr, 7, targets, "port 443 alone")

	// Also when both ports are targeted together, and after incremental traffic on 8443.
	both := []SignalTarget{{Host: "app.test:443"}, {Host: "app.test:8443"}}
	sameAsFullScan(t, tr, 7, both, "both ports initial")
	var more []leadRow
	for i := range 50 {
		more = append(more, leadRow{id: "p8443-more-" + strconv.Itoa(i), task: "7", host: "app.test", port: ":8443", path: "/noise", ts: 5000 + int64(i), respBody: "{}"})
	}
	insertRow(t, tr, more...)
	got = readLeads(t, tr, 7, both)
	if !slices.ContainsFunc(got, func(s PassiveSignal) bool { return s.Kind == "secret_leak" && s.Template == "/secret443" }) {
		t.Fatalf("port 443 lead lost after incremental 8443 traffic: %+v", got)
	}
	sameAsFullScan(t, tr, 7, both, "both ports incremental")
}

func TestTaskLeadsIndexPlans(t *testing.T) {
	t.Parallel()
	tr, _ := openTraffic(t)
	if plan := queryPlan(t, tr, leadIndexAll, "7", 100); !strings.Contains(plan, "idx_ex_task_ts (task_id=?)") {
		t.Errorf("the first pass does not go by the task index:\n%s", plan)
	}
	if plan := queryPlan(t, tr, leadIndexNew, 50, 100); !strings.Contains(plan, "rowid>? AND rowid<?") {
		t.Errorf("a later pass does not start at the cursor:\n%s", plan)
	}
}

func TestTaskLeadsSubdomainsOfATarget(t *testing.T) {
	t.Parallel()
	tr, _ := openTraffic(t)
	for i, h := range []string{"app.test", "a.app.test", "deep.b.app.test", "notapp.test", "app.test.evil.test"} {
		insertRow(t, tr, secretRow(i, "7", h, "/x"))
	}
	got := readLeads(t, tr, 7, []SignalTarget{{Host: "app.test", IncludeSubdomains: true}})
	var hosts []string
	for _, s := range got {
		hosts = append(hosts, s.Host)
	}
	if !slices.Equal(hosts, []string{"a.app.test", "app.test", "deep.b.app.test"}) {
		t.Fatalf("leads on %v", hosts)
	}
	if got := readLeads(t, tr, 7, domains("app.test")); len(got) != 1 {
		t.Fatalf("the host alone: %+v", got)
	}
}

// The leads of one host of a domain do not crowd out those of another.
func TestTaskLeadsOfManySubdomains(t *testing.T) {
	t.Parallel()
	tr, _ := openTraffic(t)
	var rows []leadRow
	for i := range 2 * (signalMaxLimit + 20) { // each lead twice, so that they come first
		rows = append(rows, secretRow(i, "7", "old.app.test", "/p"+strconv.Itoa(i/2)))
	}
	insertRow(t, tr, append(rows, secretRow(5000, "7", "new.app.test", "/found"))...)
	targets := []SignalTarget{{Host: "app.test", IncludeSubdomains: true}}
	for _, limit := range []int{signalMaxLimit, 10} {
		got, _, err := tr.TaskLeads(context.Background(), 7, targets, limit)
		if err != nil || len(got) != limit+1 || !slices.ContainsFunc(got, func(s PassiveSignal) bool { return s.Host == "new.app.test" }) {
			t.Fatalf("limit %d: %d leads, %v", limit, len(got), err)
		}
	}
}

// A round that runs out of time answers with what the last complete one found, and the
// goroutine goes on for the next.
func TestTaskLeadsOutOfTime(t *testing.T) {
	t.Parallel()
	tr, _ := openTraffic(t)
	parses := watchParses(tr)
	insertRow(t, tr, secretRow(1, "7", "one.test", "/a"))
	targets := domains("one.test", "two.test", "nothing-new.test")
	if got := readLeads(t, tr, 7, targets); len(got) != 1 {
		t.Fatalf("leads %+v", got)
	}
	held, release := make(chan struct{}, 8), make(chan struct{})
	parses.setBlock(func(ctx context.Context, _ []int64) {
		held <- struct{}{}
		select {
		case <-release:
		case <-ctx.Done():
		}
	})
	insertRow(t, tr, secretRow(2, "7", "one.test", "/b"))
	insertRow(t, tr, secretRow(3, "7", "two.test", "/c"))
	ctx, cancel := context.WithCancel(context.Background())
	go func() { <-held; cancel() }()
	got, unfinished, err := tr.TaskLeads(ctx, 7, targets, 100)
	if err != nil || unfinished != 2 || len(got) != 1 || got[0].Template != "/a" {
		t.Fatalf("out of time: %d unfinished, %v, %+v", unfinished, err, got)
	}
	parses.setBlock(nil)
	close(release)
	if got := readLeads(t, tr, 7, targets); len(got) != 3 {
		t.Fatalf("the next round: %+v", got)
	}
}

// Of several hosts the ones with little to read are ready first.
func TestTaskLeadsOutOfTimeOnABusyHost(t *testing.T) {
	t.Parallel()
	tr, _ := openTraffic(t)
	parses := watchParses(tr)
	var rows []leadRow
	for i := range 3 * leadParseGroup {
		rows = append(rows, secretRow(i, "7", "busy.test", "/p"+strconv.Itoa(i)))
	}
	insertRow(t, tr, append(rows, secretRow(500, "7", "quiet.test", "/a"))...)
	ctx, cancel := context.WithCancel(context.Background())
	calls := 0
	parses.setBlock(func(c context.Context, _ []int64) {
		if calls++; calls == 3 {
			cancel()
			<-c.Done()
		}
	})
	got, unfinished, err := tr.TaskLeads(ctx, 7, domains("busy.test", "quiet.test"), 100)
	if err != nil || unfinished != 1 || len(got) != leadParseGroup+1 || got[len(got)-1].Host != "quiet.test" {
		t.Fatalf("%d unfinished, %v, %d leads", unfinished, err, len(got))
	}
	// The newest exchanges come first.
	if !slices.ContainsFunc(got, func(s PassiveSignal) bool { return s.Template == "/p95" }) {
		t.Fatalf("leads %+v", got)
	}
}

// What a cut short first read knows is what was parsed: nothing is concluded from the
// exchanges that are missing.
func TestTaskLeadsOutOfTimeAtFirst(t *testing.T) {
	t.Parallel()
	tr, _ := openTraffic(t)
	parses := watchParses(tr)
	n := 0
	add := func(x leadRow) {
		n++
		x.id, x.task, x.host, x.ts = "x-"+strconv.Itoa(n), "7", "app.test", int64(1000+n)
		insertRow(t, tr, x)
	}
	add(leadRow{path: "/admin", status: 403})
	add(leadRow{path: "/api/me", reqHead: "Authorization: Bearer opaque-token-1\n"})
	for range 2 * leadParseGroup {
		add(leadRow{path: "/static"})
	}
	add(leadRow{path: "/key", respBody: "AKIAIOSFODNN7EXAMPLE"})
	add(leadRow{path: "/admin", status: 403})
	add(leadRow{path: "/api/me", reqHead: "Authorization: Bearer opaque-token-1\n"})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	release := make(chan struct{})
	calls := 0
	parses.setBlock(func(c context.Context, _ []int64) {
		if calls++; calls == 2 {
			cancel()
			select {
			case <-release:
			case <-c.Done():
			}
		}
	})
	got, unfinished, err := tr.TaskLeads(ctx, 7, domains("app.test"), 100)
	if err != nil || unfinished != 1 || len(got) != 1 || got[0].Template != "/key" {
		t.Fatalf("partial: %d unfinished, %v, %+v", unfinished, err, got)
	}
	close(release)
	got = readLeads(t, tr, 7, domains("app.test"))
	if !slices.ContainsFunc(got, func(s PassiveSignal) bool { return s.Kind == "access_gap" }) {
		t.Fatalf("complete: %+v", got)
	}
}

// The state reads the database, so it has what no observer is told of.
func TestTaskLeadsSeeUnownedAndRewrittenExchanges(t *testing.T) {
	t.Parallel()
	tr, _ := openTraffic(t)
	if got := readLeads(t, tr, 7, domains("app.test")); len(got) != 0 {
		t.Fatalf("leads %+v", got)
	}
	if err := tr.RecordExternal(ExternalExchange{Method: "GET", URL: "https://app.test/imported", Status: 200, ResponseHeaders: map[string]string{"Content-Type": "text/plain"}, ResponseBody: "AKIAIOSFODNN7EXAMPLE"}); err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse("https://app.test/rewritten")
	tr.recordViews(requestView{method: "GET", url: u, proto: "HTTP/1.1", header: http.Header{}},
		responseView{status: 200, header: http.Header{"Content-Type": {"text/plain"}}, body: []byte("AKIAIOSFODNN7EXAMPLE")}, []rewrite.TraceLine{{}}, "7", 5)
	var paths []string
	for _, s := range readLeads(t, tr, 7, domains("app.test")) {
		paths = append(paths, s.Template)
	}
	slices.Sort(paths)
	if !slices.Equal(paths, []string{"/imported", "/rewritten"}) {
		t.Fatalf("leads on %v", paths)
	}
}

func TestTaskLeadsOfDeletedTrafficAreGone(t *testing.T) {
	t.Parallel()
	tr, _ := openTraffic(t)
	insertRow(t, tr, secretRow(1, "7", "one.test", "/a"))
	insertRow(t, tr, secretRow(2, "7", "two.test", "/b"))
	targets := domains("one.test", "two.test")
	if got := readLeads(t, tr, 7, targets); len(got) != 2 {
		t.Fatalf("leads %+v", got)
	}
	parses := watchParses(tr)
	if _, err := tr.DeleteHostsExact([]string{"one.test"}); err != nil {
		t.Fatal(err)
	}
	// Not even a read without any time left shows them.
	ctx, cancel := context.WithCancel(context.Background())
	parses.setBlock(func(c context.Context, _ []int64) { cancel(); <-c.Done() })
	got, unfinished, err := tr.TaskLeads(ctx, 7, targets, 100)
	if err != nil || len(got) != 0 || unfinished != 1 {
		t.Fatalf("after the deletion, out of time: %d unfinished, %v, %+v", unfinished, err, got)
	}
}

// While the goroutine is busy with one exchange, a read without time left knows that
// its windows lack what came since, and shows nothing that was deleted.
func TestTaskLeadsBehindABusyCatchUp(t *testing.T) {
	t.Parallel()
	tr, _ := openTraffic(t)
	insertRow(t, tr, secretRow(1, "7", "one.test", "/a"), secretRow(2, "7", "two.test", "/b"))
	targets := domains("one.test", "two.test")
	readLeads(t, tr, 7, targets)
	parses := watchParses(tr)
	held, release := make(chan struct{}), make(chan struct{})
	parses.setBlock(func(c context.Context, _ []int64) {
		held <- struct{}{}
		select {
		case <-release:
		case <-c.Done():
		}
	})
	late, cancel := context.WithCancel(context.Background())
	cancel()
	read := func(want, wantUnfinished int, when string) {
		t.Helper()
		got, unfinished, err := tr.TaskLeads(late, 7, targets, 100)
		if err != nil || len(got) != want || unfinished != wantUnfinished {
			t.Fatalf("%s: %d unfinished, %v, %+v", when, unfinished, err, got)
		}
	}
	insertRow(t, tr, secretRow(3, "7", "two.test", "/c"))
	tr.leads.wakeDelay = 0
	tr.leads.wake("7")
	<-held
	insertRow(t, tr, secretRow(4, "7", "one.test", "/d"))
	read(2, 2, "one more exchange")
	if _, _, err := tr.DeleteAll(); err != nil {
		t.Fatal(err)
	}
	read(0, 2, "all deleted")
	parses.setBlock(nil)
	close(release)
	if got := readLeads(t, tr, 7, targets); len(got) != 0 {
		t.Fatalf("leads %+v", got)
	}
}

// holdParses stops the goroutine before each body query until the channel release is
// closed.
func holdParses(parses *parseLog) (held, release chan struct{}) {
	held, release = make(chan struct{}, 8), make(chan struct{})
	parses.setBlock(func(ctx context.Context, _ []int64) {
		select {
		case held <- struct{}{}:
		case <-release: // nobody counts them any more
		case <-ctx.Done(): // held is full and nobody reads it any more
			return
		}
		select {
		case <-release:
		case <-ctx.Done():
		}
	})
	return held, release
}

// An exchange that comes while a read is served waits out the pause: the read got its
// answer and hurries nothing.
func TestTaskLeadsPauseAfterARead(t *testing.T) {
	tr, _ := openTraffic(t)
	tr.leads.wakeDelay = time.Hour
	parses := watchParses(tr)
	held, release := holdParses(parses)
	insertRow(t, tr, secretRow(1, "7", "app.test", "/a"))
	var got []PassiveSignal
	unfinished, done := 0, make(chan struct{})
	go func() {
		defer close(done)
		got, unfinished, _ = tr.TaskLeads(context.Background(), 7, domains("app.test"), 100)
	}()
	<-held
	insertRow(t, tr, secretRow(2, "7", "app.test", "/b"))
	tr.leads.wake("7")
	close(release)
	<-done
	if len(got) != 1 || unfinished != 0 {
		t.Fatalf("%d unfinished, %+v", unfinished, got)
	}
	select {
	case <-held:
		t.Fatal("the new exchange was parsed without a pause")
	case <-time.After(300 * time.Millisecond):
	}
	// The next read does not wait for the end of the pause.
	if got := readLeads(t, tr, 7, domains("app.test")); len(got) != 2 {
		t.Fatalf("leads %+v", got)
	}
}

// The pause after a long run holds for the next exchange too, when the goroutine has
// ended in between.
func TestTaskLeadsPauseAfterALongRun(t *testing.T) {
	tr, _ := openTraffic(t)
	tr.leads.wakeDelay = 0
	parses := watchParses(tr)
	parses.setBlock(func(context.Context, []int64) { time.Sleep(200 * time.Millisecond) })
	insertRow(t, tr, secretRow(1, "7", "app.test", "/a"))
	readLeads(t, tr, 7, domains("app.test"))
	tr.leads.wg.Wait()
	parses.take()
	insertRow(t, tr, secretRow(2, "7", "app.test", "/b"))
	tr.leads.wake("7")
	time.Sleep(500 * time.Millisecond)
	if rows, _ := parses.take(); rows != 0 {
		t.Fatal("the new exchange was parsed without a pause")
	}
	if got := readLeads(t, tr, 7, domains("app.test")); len(got) != 2 {
		t.Fatalf("leads %+v", got)
	}
}

// Two reads of a task can ask for different targets. The one whose windows are gone
// when its turn comes is not told that there is nothing.
func TestTaskLeadsTargetsChangeDuringARead(t *testing.T) {
	t.Parallel()
	tr, _ := openTraffic(t)
	held, release := holdParses(watchParses(tr))
	insertRow(t, tr, secretRow(1, "7", "one.test", "/a"), secretRow(2, "7", "two.test", "/b"))
	unfinished, done := 0, make(chan struct{})
	go func() {
		defer close(done)
		_, unfinished, _ = tr.TaskLeads(context.Background(), 7, domains("one.test"), 100)
	}()
	<-held
	late, cancel := context.WithCancel(context.Background())
	cancel()
	if _, n, err := tr.TaskLeads(late, 7, domains("two.test"), 100); n != 1 || err != nil {
		t.Fatalf("a read without time: %d unfinished, %v", n, err)
	}
	close(release)
	<-done
	if unfinished != 1 {
		t.Fatal("a target without its windows was reported as read")
	}
	if got := readLeads(t, tr, 7, domains("one.test")); len(got) != 1 {
		t.Fatalf("the next read: %+v", got)
	}
}

// An exchange can be recorded again under its id after the windows were built and
// before its body is read.
func TestTaskLeadsReplacedBeforeItIsParsed(t *testing.T) {
	t.Parallel()
	tr, _ := openTraffic(t)
	held, release := holdParses(watchParses(tr))
	insertRow(t, tr, secretRow(1, "7", "app.test", "/a"), secretRow(2, "7", "app.test", "/b"))
	var got []PassiveSignal
	unfinished, done := 0, make(chan struct{})
	go func() {
		defer close(done)
		got, unfinished, _ = tr.TaskLeads(context.Background(), 7, domains("app.test"), 100)
	}()
	<-held
	insertRow(t, tr, secretRow(1, "7", "app.test", "/again"))
	close(release)
	<-done
	if len(got) != 2 || unfinished != 0 || !slices.ContainsFunc(got, func(s PassiveSignal) bool { return s.Template == "/again" }) {
		t.Fatalf("%d unfinished, %+v", unfinished, got)
	}
}

// After a deletion SQLite gives the rowid of the last exchange to the next one.
func TestTaskLeadsRowIDOfAnotherExchange(t *testing.T) {
	t.Parallel()
	t.Run("of a declared host", func(t *testing.T) { testRowIDReused(t, "app.test") })
	t.Run("of another host", func(t *testing.T) { testRowIDReused(t, "two.test") })
}

func testRowIDReused(t *testing.T, host string) {
	tr, _ := openTraffic(t)
	held, release := holdParses(watchParses(tr))
	insertRow(t, tr, secretRow(1, "7", "app.test", "/a"))
	var got []PassiveSignal
	unfinished, done := 0, make(chan struct{})
	go func() {
		defer close(done)
		got, unfinished, _ = tr.TaskLeads(context.Background(), 7, domains("app.test"), 100)
	}()
	<-held
	if _, err := tr.DeleteHostsExact([]string{"app.test"}); err != nil {
		t.Fatal(err)
	}
	insertRow(t, tr, secretRow(0, "8", host, "/of-another-task"))
	close(release)
	<-done
	if len(got) != 0 || unfinished != 0 {
		t.Fatalf("%d unfinished, %+v", unfinished, got)
	}
}

func TestTaskLeadsBounds(t *testing.T) {
	t.Parallel()
	tr, _ := openTraffic(t)
	var rows []leadRow
	for i := range 300 {
		rows = append(rows, secretRow(i, "7", "app.test", "/p"+strconv.Itoa(i)), secretRow(1000+i, "8", "app.test", "/p"+strconv.Itoa(i)))
	}
	insertRow(t, tr, rows...)
	targets := domains("app.test")
	readLeads(t, tr, 7, targets)
	full := tr.leads.states[7].size
	if full < 300*leadRowBytes || tr.leads.states[7].bytes != full {
		t.Fatalf("size %d", full)
	}
	readLeads(t, tr, 8, targets)

	// The state read least recently goes when all of them are too large.
	tr.leads.allBytes = full + full/2
	readLeads(t, tr, 7, targets)
	if tr.leads.states[8] != nil || tr.leads.states[7] == nil {
		t.Fatalf("states left: %v", len(tr.leads.states))
	}
	tr.leads.allBytes = leadAllBytes
	tr.leads.maxStates = 3
	for id := int64(20); id < 26; id++ {
		readLeads(t, tr, id, targets)
	}
	if len(tr.leads.states) != 3 || tr.leads.states[25] == nil || tr.leads.states[23] == nil {
		t.Fatalf("%d states", len(tr.leads.states))
	}

	// One that is too large alone loses its oldest exchanges, and stays that way.
	tr.leads.taskBytes = full / 2
	parses := watchParses(tr)
	got := readLeads(t, tr, 7, targets)
	st := tr.leads.states[7]
	refs := st.hosts[leadWindowKey{host: "app.test", port: "443"}].refs
	if st.size > full/2 || len(refs) < 100 || len(refs) > 160 || refs[0].ts != 1299 || !st.warned {
		t.Fatalf("size %d of %d, %d rows from %d", st.size, full, len(refs), refs[0].ts)
	}
	if len(got) != min(len(refs), signalMaxLimit) {
		t.Fatalf("%d leads of %d rows", len(got), len(refs))
	}
	parses.take()
	insertRow(t, tr, secretRow(400, "7", "app.test", "/new"))
	readLeads(t, tr, 7, targets)
	if rows, _ := parses.take(); rows != 1 {
		t.Fatalf("%d rows parsed again after the cut", rows)
	}
}

// What was dropped for space is gone from the leads of every host, and a new pass over
// the whole task does not parse it again.
func TestTaskLeadsForgetWhatWasDropped(t *testing.T) {
	t.Parallel()
	tr, _ := openTraffic(t)
	var rows []leadRow
	for i := range 50 {
		rows = append(rows, secretRow(i, "7", "old.test", "/p"+strconv.Itoa(i)), secretRow(100+i, "7", "new.test", "/p"+strconv.Itoa(i)))
	}
	insertRow(t, tr, rows...)
	targets := domains("old.test", "new.test")
	if got := readLeads(t, tr, 7, targets); len(got) != 100 {
		t.Fatalf("%d leads, want 100", len(got))
	}
	st := tr.leads.states[7]
	tr.leads.taskBytes = st.size
	insertRow(t, tr, secretRow(200, "7", "new.test", "/new"))
	got := readLeads(t, tr, 7, targets)
	kept := len(st.hosts[leadWindowKey{host: "old.test", port: "443"}].refs)
	if kept < 30 || kept >= 50 || len(got) != kept+51 {
		t.Fatalf("%d leads, %d exchanges of the old host", len(got), kept)
	}

	tr.leads.taskBytes = leadTaskBytes
	parses := watchParses(tr)
	insertRow(t, tr, secretRow(200, "7", "new.test", "/newer")) // the same id: all windows are built again
	got = readLeads(t, tr, 7, targets)
	if rows, _ := parses.take(); rows != 1 || len(got) != kept+51 {
		t.Fatalf("%d rows parsed after a replaced one, %d leads", rows, len(got))
	}
}

// checkSize compares the size of a state with that of its windows, references,
// and parsed rows, each of which and each shared text counts once.
func checkSize(t *testing.T, st *leadState) {
	t.Helper()
	st.mu.Lock()
	want := 0
	texts := map[any]bool{}
	for key, w := range st.hosts {
		if len(w.refs) == 0 {
			st.mu.Unlock()
			t.Fatalf("empty window left in st.hosts for %+v", key)
		}
		want += windowMetaSize(key) + len(w.refs)*leadRefBytes
		for _, r := range w.refs {
			if r.row == nil {
				continue
			}
			want += r.row.ownSize()
			r.row.texts(func(text any, size int) {
				if !texts[text] {
					texts[text] = true
					want += size
				}
			})
		}
	}
	size, sharedLen := st.size, len(st.shared)
	st.mu.Unlock()

	st.store.mu.Lock()
	storeBytes := st.bytes
	st.store.mu.Unlock()
	if size != want || storeBytes != want || sharedLen != len(texts) {
		t.Fatalf("size %d (%d for the store) with %d texts, counted %d with %d", size, storeBytes, sharedLen, want, len(texts))
	}
}

// Unparsed references and window metadata count toward task and store budgets
// before parsing begins, and empty windows are removed when dropOldest evicts
// all of their references.
func TestTaskLeadsIndexMetadataBudgetAndEmptyWindowCleanup(t *testing.T) {
	t.Parallel()
	tr, _ := openTraffic(t)
	// Seed an older task so store-wide eviction can be observed during cold indexing.
	insertRow(t, tr, secretRow(1, "6", "other.test", "/old-task"))
	readLeads(t, tr, 6, domains("other.test"))

	// Seed 40 subdomains (ts 100..499) for task 7.
	var rows []leadRow
	for sub := range 40 {
		host := fmt.Sprintf("s%02d.app.test", sub)
		for j := range 10 {
			rows = append(rows, secretRow(sub*10+j, "7", host, "/p"+strconv.Itoa(j)))
		}
	}
	insertRow(t, tr, rows...)

	// Enforce a tight task budget before any row of task 7 is parsed.
	parses := watchParses(tr)
	held, release := holdParses(parses)
	// Budget allows roughly half the 40 windows + 400 unparsed refs.
	fullMeta := 40 * (windowMetaSize(leadWindowKey{host: "s00.app.test", port: "443"}) + 10*leadRefBytes)
	tr.leads.taskBytes = fullMeta / 2
	tr.leads.allBytes = tr.leads.taskBytes + 1

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _, _ = tr.TaskLeads(ctx, 7, []SignalTarget{{Host: "app.test", IncludeSubdomains: true}}, 100)
	}()
	<-held

	// Before the first parse completes, cold-index accounting must already have
	// bounded task 7, pruned empty older windows, and evicted task 6 under allBytes.
	tr.leads.mu.Lock()
	st7 := tr.leads.states[7]
	evicted6 := tr.leads.states[6] == nil
	tr.leads.mu.Unlock()
	if !evicted6 {
		t.Fatal("older task state was not evicted during cold-index budget enforcement")
	}
	st7.mu.Lock()
	coldSize, coldHosts := st7.size, len(st7.hosts)
	st7.mu.Unlock()
	if coldSize == 0 || coldSize > tr.leads.taskBytes {
		t.Fatalf("cold-index size = %d, want in (0, %d]", coldSize, tr.leads.taskBytes)
	}
	if coldHosts >= 40 {
		t.Fatalf("cold-index left %d windows, want older empty windows pruned", coldHosts)
	}
	checkSize(t, st7)

	cancel()
	close(release)
	<-done

	// Now verify post-parse empty window cleanup and cache invalidation when
	// dropOldest evicts an entire older subdomain window while a newer one stays.
	tr2, _ := openTraffic(t)
	var rows2 []leadRow
	for i := range 10 {
		rows2 = append(rows2, secretRow(i, "7", "a.app.test", "/a"+strconv.Itoa(i)))
	}
	for i := range 90 {
		rows2 = append(rows2, secretRow(100+i, "7", "b.app.test", "/b"+strconv.Itoa(i)))
	}
	insertRow(t, tr2, rows2...)
	target := []SignalTarget{{Host: "app.test", IncludeSubdomains: true}}
	first := readLeads(t, tr2, 7, target)
	if !slices.ContainsFunc(first, func(s PassiveSignal) bool { return s.Host == "a.app.test" }) {
		t.Fatalf("expected leads from a.app.test before eviction: %+v", first)
	}
	st := tr2.leads.states[7]
	tr2.leads.taskBytes = st.size / 2
	after := readLeads(t, tr2, 7, target)
	st.mu.Lock()
	_, exists := st.hosts[leadWindowKey{host: "a.app.test", port: "443"}]
	st.mu.Unlock()
	if exists {
		t.Fatal("empty window for a.app.test was not removed from st.hosts")
	}
	checkSize(t, st)
	if slices.ContainsFunc(after, func(s PassiveSignal) bool { return s.Host == "a.app.test" }) {
		t.Fatalf("stale cached leads returned for evicted window a.app.test: %+v", after)
	}
}

// The size is right however the rows come and go.
func TestTaskLeadsSizeReturnsToZero(t *testing.T) {
	t.Parallel()
	tr, _ := openTraffic(t)
	var rows []leadRow
	for i := range 60 {
		rows = append(rows, secretRow(i, "7", "h"+strconv.Itoa(i%2)+".test", "/p"+strconv.Itoa(i%4)))
	}
	insertRow(t, tr, rows...)
	readLeads(t, tr, 7, domains("h0.test", "h1.test"))
	st := tr.leads.states[7]
	checkSize(t, st)
	readLeads(t, tr, 7, domains("gone.test"))
	if st.size != 0 || len(st.shared) != 0 {
		t.Fatalf("no rows are left, the size is %d with %d texts", st.size, len(st.shared))
	}
}

func leadGoroutines() int {
	buf := make([]byte, 1<<20)
	return strings.Count(string(buf[:runtime.Stack(buf, true)]), "(*leadState).run(")
}

func TestTaskLeadsCloseDuringCatchUp(t *testing.T) {
	tr, _ := openTraffic(t)
	parses := watchParses(tr)
	insertRow(t, tr, secretRow(1, "7", "app.test", "/a"))
	held := make(chan struct{})
	var ended atomic.Bool
	parses.setBlock(func(ctx context.Context, _ []int64) {
		close(held)
		<-ctx.Done()
		for range 10000 { // Close has to wait for this
			runtime.Gosched()
		}
		ended.Store(true)
	})
	ctx, cancel := context.WithCancel(context.Background())
	go func() { <-held; cancel() }()
	if _, unfinished, err := tr.TaskLeads(ctx, 7, domains("app.test"), 100); err != nil || unfinished != 1 {
		t.Fatalf("%d unfinished, %v", unfinished, err)
	}
	tr.leads.close()
	if n := leadGoroutines(); n != 0 || !ended.Load() {
		t.Fatalf("%d goroutines after close, ended: %v", n, ended.Load())
	}
	if err := tr.Close(); err != nil {
		t.Fatal(err)
	}
	if _, _, err := tr.TaskLeads(context.Background(), 7, domains("app.test"), 100); err == nil {
		t.Fatal("a closed store answers")
	}
	tr.leads.wake("7")
}

func TestTaskLeadsLeaveNoGoroutine(t *testing.T) {
	tr, _ := openTraffic(t)
	insertRow(t, tr, secretRow(1, "7", "app.test", "/a"))
	readLeads(t, tr, 7, domains("app.test"))
	tr.leads.wg.Wait()
	if n := leadGoroutines(); n != 0 {
		t.Fatalf("%d goroutines after a read", n)
	}
}

// A new exchange has the states it belongs to parse it before the next round asks.
func TestCaptureWakesThePlannerStates(t *testing.T) {
	t.Parallel()
	tr, _ := openTraffic(t)
	parses := watchParses(tr)
	tr.leads.wakeDelay = 0
	record := func(task, path string) {
		u, _ := url.Parse("https://app.test" + path)
		tr.recordViews(requestView{method: "GET", url: u, proto: "HTTP/1.1", header: http.Header{}},
			responseView{status: 200, header: http.Header{"Content-Type": {"text/plain"}}, body: []byte("AKIAIOSFODNN7EXAMPLE")}, nil, task, 5)
	}
	record("7", "/before")
	tr.leads.wg.Wait()
	if rows, _ := parses.take(); rows != 0 || len(tr.leads.states) != 0 {
		t.Fatal("work for a task that no planner has read")
	}
	readLeads(t, tr, 7, domains("app.test"))
	readLeads(t, tr, 9, domains("app.test"))
	tr.leads.wg.Wait()
	parses.take()

	record("7", "/owned")
	tr.leads.wg.Wait()
	if rows, most := parses.take(); rows != 1 || most != 1 {
		t.Fatalf("an exchange of task 7: %d rows, %d times", rows, most)
	}
	record("", "/unowned") // of both tasks
	tr.leads.wg.Wait()
	if rows, most := parses.take(); rows != 1 || most != 2 {
		t.Fatalf("an exchange without a task: %d rows, %d times", rows, most)
	}
	asked := tr.leads.states[7].asked
	record("8", "/other")
	tr.leads.wg.Wait()
	if tr.leads.states[7].asked != asked {
		t.Fatal("an exchange of another task woke a state")
	}
	tr.leads.mu.Lock()
	tr.leads.states[7].readAt = time.Now().Add(-2 * leadIdle)
	tr.leads.mu.Unlock()
	record("7", "/idle")
	tr.leads.wg.Wait()
	if rows, _ := parses.take(); rows != 0 {
		t.Fatal("a state that nobody reads any more was woken")
	}
}

// A blob that comes back is read in the next round.
func TestTaskLeadsReadAMissingBlobLater(t *testing.T) {
	t.Parallel()
	tr, _ := openTraffic(t)
	b := tr.spill([]byte("AKIAIOSFODNN7EXAMPLE "+strings.Repeat("x", maxInlineBody)), "text/plain")
	if b.hash == "" {
		t.Fatal("the body was not spilled")
	}
	insertRow(t, tr, leadRow{id: "x-1", task: "7", host: "app.test", path: "/a", ts: 1000})
	set := func(hash string) {
		if _, err := tr.db.Exec(`UPDATE exchange_bodies SET resp_body=?, resp_blob=? WHERE id='x-1'`, []byte("preview"), hash); err != nil {
			t.Fatal(err)
		}
	}
	set(strings.Repeat("0", 64))
	if got := readLeads(t, tr, 7, domains("app.test")); len(got) != 0 {
		t.Fatalf("leads of a preview: %+v", got)
	}
	set(b.hash)
	if got := readLeads(t, tr, 7, domains("app.test")); len(got) != 1 {
		t.Fatalf("leads with the blob: %+v", got)
	}
	checkSize(t, tr.leads.states[7])
}

// Whatever a state keeps of the traffic, it is no credential and no body.
func TestTaskLeadsKeepNoSecret(t *testing.T) {
	t.Parallel()
	tr, _ := openTraffic(t)
	tok := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256"}`)) + "." + base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"subject-31337"}`)) + ".sigsigsig-3141"
	insertRow(t, tr, leadRow{id: "x-1", task: "7", host: "app.test", path: "/login", method: "POST", ts: 1, reqHead: "Content-Type: application/json\nCookie: session=cookie-secret-1\n",
		reqBody: `{"username":"alice","password":"hunter2-secret"}`, respHead: "Content-Type: application/json\nSet-Cookie: session=cookie-secret-2\n", respBody: `{"access_token":"issued-token-secret-3","order_id":"ord_555777"}`})
	insertRow(t, tr, leadRow{id: "x-2", task: "7", host: "app.test", path: "/orders/ord_555777?AKIAIOSFODNN7EXAMPLE=0b2c4d6e-1111-4222-8333-444455556666", ts: 2, reqHead: "Authorization: Bearer " + tok + "\nX-API-Key: api-key-secret-4\n",
		respBody: `{"note":"body-secret-5","eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ4In0.c2lnbmF0dXJl":{"order_id":"ord_999111"}}`})
	insertRow(t, tr, leadRow{id: "x-3", task: "7", host: "app.test", path: "/page", ts: 3, respHead: "Content-Type: text/html\n", respBody: "<p>page-secret-6</p><a href=/orders/ord_555777>o</a>"})
	insertRow(t, tr, leadRow{id: "x-4", task: "7", host: "app.test", path: "/v1/chat/completions", method: "POST", ts: 4, reqHead: "Content-Type: application/json\n",
		reqBody: `{"model":"gpt-secret-7","messages":[{"role":"user","content":"prompt-secret-8"}],"tools":[{"type":"function","function":{"name":"tool_secret_9"}}]}`, respBody: `{"choices":[{"message":{"content":"answer-secret-10"}}]}`})
	insertRow(t, tr, leadRow{id: "x-5", task: "7", host: "app.test", path: "/events", ts: 5, respHead: "Content-Type: text/event-stream\n"})
	if _, err := tr.DB().Exec(`INSERT INTO stream_messages(exchange_id,seq,ts,direction,kind,size,payload) VALUES('x-5',1,1,'s2c',1,0,?)`,
		`{"jsonrpc":"2.0","method":"events.pay","params":{"token":"`+tok+`","key":"message-secret-11"}}`); err != nil {
		t.Fatal(err)
	}
	readLeads(t, tr, 7, domains("app.test"))
	st := tr.leads.states[7]
	var dump strings.Builder
	seen := map[uintptr]bool{}
	var walk func(v reflect.Value)
	walk = func(v reflect.Value) {
		switch v.Kind() {
		case reflect.Pointer:
			if v.IsNil() || seen[v.Pointer()] || v.Type() == reflect.TypeFor[*leadStore]() {
				return
			}
			seen[v.Pointer()] = true
			walk(v.Elem())
		case reflect.Interface:
			if !v.IsNil() {
				walk(v.Elem())
			}
		case reflect.Struct:
			for i := range v.NumField() {
				walk(v.Field(i))
			}
		case reflect.Slice, reflect.Array:
			for i := range v.Len() {
				walk(v.Index(i))
			}
		case reflect.Map:
			for _, k := range v.MapKeys() {
				walk(k)
				walk(v.MapIndex(k))
			}
		case reflect.String:
			dump.WriteString(v.String() + "\n")
		}
	}
	walk(reflect.ValueOf(st))
	text := dump.String()
	if !strings.Contains(text, "/page") || !strings.Contains(text, "alice") || !strings.Contains(text, "order_id") || !strings.Contains(text, "events.pay") {
		t.Fatalf("the dump does not reach the rows:\n%s", text)
	}
	for _, secret := range []string{"secret", "31337", "3141", "999111", "eyJ", "AKIA"} {
		if strings.Contains(text, secret) {
			t.Errorf("%q is in the state:\n%s", secret, text)
		}
	}
}

// A short text of a row is no window on the head or the URL that it was cut from: the
// size of a state would not count them, and a credential would stay with them.
func TestTaskLeadsHoldNoHeadAndNoURL(t *testing.T) {
	const n, pad = 32, 256 << 10
	heap := func() int64 {
		runtime.GC()
		runtime.GC()
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		return int64(m.HeapAlloc)
	}
	long := strings.Repeat("a", pad)
	for _, tc := range []struct{ name, ctype, url string }{
		{"JSON", "application/json", "https://app.test/p"},
		{"event stream", "text/event-stream", "https://app.test/p"},
		{"WebSocket", "websocket", "wss://app.test/p"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tr, _ := openTraffic(t)
			for i := range n {
				insertRow(t, tr, leadRow{id: "x-" + strconv.Itoa(i), task: "7", host: "app.test", path: "/p", ts: int64(1 + i),
					reqHead: "X-Pad: " + long + "\n", respHead: "X-Pad: " + long + "\nContent-Type: " + tc.ctype + "\n"})
			}
			if _, err := tr.DB().Exec(`UPDATE exchanges SET url_template='', url=?`, tc.url+"?access_token="+long); err != nil {
				t.Fatal(err)
			}
			readLeads(t, tr, 7, domains("none.test"))
			before := heap()
			readLeads(t, tr, 7, domains("app.test"))
			if grown := heap() - before; grown > n*pad/4 {
				t.Fatalf("%d rows hold %d bytes, %d are counted", n, grown, tr.leads.states[7].size)
			}
		})
	}
}

func TestTaskLeadsConcurrently(t *testing.T) {
	t.Parallel()
	tr, _ := openTraffic(t)
	tr.leads.wakeDelay = time.Millisecond
	targets := domains("h0.test", "h1.test", "h2.test")
	stop := make(chan struct{})
	var wg, readers sync.WaitGroup
	wg.Go(func() {
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			u, _ := url.Parse(fmt.Sprintf("https://h%d.test/p%d", i%3, i%50))
			tr.recordViews(requestView{method: "GET", url: u, proto: "HTTP/1.1", header: http.Header{}},
				responseView{status: 200, header: http.Header{"Content-Type": {"text/plain"}}, body: []byte("AKIAIOSFODNN7EXAMPLE")}, nil, "7", 5)
		}
	})
	wg.Go(func() {
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			if _, err := tr.DeleteHostsExact([]string{fmt.Sprintf("h%d.test", i%3)}); err != nil {
				t.Error(err)
				return
			}
			runtime.Gosched()
		}
	})
	for i := range 2 {
		readers.Go(func() {
			for range 60 {
				ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
				got, _, err := tr.TaskLeads(ctx, 7, targets[i:], 100)
				cancel()
				if err != nil {
					t.Error(err)
					return
				}
				for j := range got {
					got[j].Detail = "" // a reader owns its answer
				}
			}
		})
	}
	readers.Wait()
	close(stop)
	wg.Wait()
	sameAsFullScan(t, tr, 7, targets, "when it is quiet again")
}

// BenchmarkPlannerRead reads the leads of 20 hosts with 1000 exchanges each. scan is
// what the planner did before it had a state of its own: a scan per host.
func BenchmarkPlannerRead(b *testing.B) {
	tr, err := Open(b.TempDir(), "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	defer tr.Close()
	var targets []SignalTarget
	var rows []leadRow
	page := strings.Repeat(`<p>text of the page</p><a href="/item">item</a>`, 60)
	for h := range 20 {
		host := fmt.Sprintf("h%d.test", h)
		targets = append(targets, SignalTarget{Host: host})
		for i := range signalScanLimit {
			r := leadRow{id: fmt.Sprintf("x-%d-%d", h, i), task: "7", host: host, ts: int64(i), path: "/p" + strconv.Itoa(i%200), ms: 20,
				reqHead: "User-Agent: Mozilla/5.0\nCookie: session=abcdef0123456789\nAccept: */*\n", respHead: "Content-Type: text/html\nServer: nginx\nX-Powered-By: PHP\n", respBody: page}
			if i%5 == 0 {
				r.respHead, r.respBody = "Content-Type: application/json\n", `{"data":[{"order_id":`+strconv.Itoa(1000+i)+`,"name":"n"},{"order_id":`+strconv.Itoa(9000+i)+`,"name":"m"}]}`
			}
			rows = append(rows, r)
		}
	}
	insertRow(b, tr, rows...)
	n := 0
	add := func() {
		n++
		insertRow(b, tr, leadRow{id: "new-" + strconv.Itoa(n), task: "7", host: "h3.test", ts: int64(5000 + n), path: "/new", respBody: "{}"})
	}
	forget := func() {
		tr.leads.mu.Lock()
		clear(tr.leads.states)
		tr.leads.mu.Unlock()
	}
	b.Run("scan/cold", func(b *testing.B) {
		for b.Loop() {
			fullScan(b, tr, 7, targets)
		}
	})
	b.Run("scan/one new exchange", func(b *testing.B) {
		for b.Loop() {
			b.StopTimer()
			add()
			b.StartTimer()
			for _, tgt := range targets {
				if _, err := tr.SignalsForTaskWithUnowned(context.Background(), SignalOptions{Host: tgt.Host, Limit: 100}, []int64{7}); err != nil {
					b.Fatal(err)
				}
			}
		}
	})
	b.Run("scan/nothing new", func(b *testing.B) {
		for b.Loop() {
			for _, tgt := range targets {
				if _, err := tr.SignalsForTaskWithUnowned(context.Background(), SignalOptions{Host: tgt.Host, Limit: 100}, []int64{7}); err != nil {
					b.Fatal(err)
				}
			}
		}
	})
	b.Run("state/cold", func(b *testing.B) {
		for b.Loop() {
			forget()
			readLeads(b, tr, 7, targets)
		}
	})
	b.Run("state/one new exchange", func(b *testing.B) {
		readLeads(b, tr, 7, targets)
		for b.Loop() {
			b.StopTimer()
			add()
			b.StartTimer()
			readLeads(b, tr, 7, targets)
		}
	})
	b.Run("state/nothing new", func(b *testing.B) {
		readLeads(b, tr, 7, targets)
		for b.Loop() {
			readLeads(b, tr, 7, targets)
		}
	})
	b.Run("state/memory", func(b *testing.B) {
		forget()
		var before, after runtime.MemStats
		runtime.GC()
		runtime.GC()
		runtime.ReadMemStats(&before)
		readLeads(b, tr, 7, targets)
		runtime.GC()
		runtime.GC()
		runtime.ReadMemStats(&after)
		b.ReportMetric(float64(after.HeapAlloc)-float64(before.HeapAlloc), "heap-B")
		b.ReportMetric(float64(tr.leads.states[7].size), "estimate-B")
	})
}

func TestLeadStoreEvictionProtectsActiveCallers(t *testing.T) {
	t.Parallel()
	t.Run("mid_catchup_eviction_does_not_cancel_active_caller", func(t *testing.T) {
		t.Parallel()
		tr, err := Open(t.TempDir(), "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer tr.Close()
		tr.leads.maxStates = 1

		insertRow(t, tr,
			leadRow{id: "e1", task: "1", host: "a.test", ts: 1, path: "/a", respBody: `{"ok":1}`},
			leadRow{id: "e2", task: "2", host: "b.test", ts: 2, path: "/b", respBody: `{"ok":2}`},
		)

		entered := make(chan struct{})
		release := make(chan struct{})
		var blocked atomic.Bool
		tr.leads.beforeParse = func(ctx context.Context, _ []int64) {
			if blocked.CompareAndSwap(false, true) {
				close(entered)
				select {
				case <-release:
				case <-ctx.Done():
				}
			}
		}

		type res struct {
			unfinished int
			err        error
		}
		done1 := make(chan res, 1)
		go func() {
			_, unfinished, err := tr.TaskLeads(context.Background(), 1, []SignalTarget{{Host: "a.test"}}, 10)
			done1 <- res{unfinished, err}
		}()
		<-entered

		// Task 2 runs while Task 1 is mid-catchup with maxStates=1; it must not evict or cancel Task 1.
		if _, unfinished, err := tr.TaskLeads(context.Background(), 2, []SignalTarget{{Host: "b.test"}}, 10); err != nil || unfinished != 0 {
			close(release)
			t.Fatalf("task 2 TaskLeads: unfinished=%d err=%v", unfinished, err)
		}
		close(release)

		r1 := <-done1
		if r1.err != nil || r1.unfinished != 0 {
			t.Fatalf("task 1 TaskLeads disrupted by concurrent eviction: unfinished=%d err=%v", r1.unfinished, r1.err)
		}

		tr.leads.mu.Lock()
		nStates := len(tr.leads.states)
		tr.leads.mu.Unlock()
		if nStates > tr.leads.maxStates {
			t.Fatalf("states len = %d after callers finished, want <= %d", nStates, tr.leads.maxStates)
		}
	})

	t.Run("pre_start_eviction_cannot_run_untracked", func(t *testing.T) {
		t.Parallel()
		tr, err := Open(t.TempDir(), "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer tr.Close()
		tr.leads.maxStates = 1

		insertRow(t, tr,
			leadRow{id: "e1", task: "1", host: "a.test", ts: 1, path: "/a", respBody: `{"ok":1}`},
			leadRow{id: "e2", task: "2", host: "b.test", ts: 2, path: "/b", respBody: `{"ok":2}`},
		)

		// Case 1: acquire pins task 1 before catchUpWithin even starts.
		st1, rel1, err := tr.leads.acquire(1)
		if err != nil {
			t.Fatal(err)
		}
		if _, unfinished, err := tr.TaskLeads(context.Background(), 2, []SignalTarget{{Host: "b.test"}}, 10); err != nil || unfinished != 0 {
			rel1()
			t.Fatalf("task 2 TaskLeads: unfinished=%d err=%v", unfinished, err)
		}
		tr.leads.mu.Lock()
		tracked := tr.leads.states[1] == st1
		tr.leads.mu.Unlock()
		if !tracked {
			rel1()
			t.Fatal("pinned task 1 was evicted before catchUpWithin started")
		}
		st1.setTargets([]leadTarget{{host: "a.test"}})
		if _, err := st1.catchUpWithin(context.Background()); err != nil {
			rel1()
			t.Fatalf("pinned task 1 catchUpWithin failed: %v", err)
		}
		rel1()

		// Case 2: direct state() evicted before catchUpWithin must refuse to run untracked work.
		stale, err := tr.leads.state(3)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tr.leads.state(4); err != nil {
			t.Fatal(err)
		}
		stale.setTargets([]leadTarget{{host: "a.test"}})
		if _, err := stale.catchUpWithin(context.Background()); !errors.Is(err, errLeadsEvicted) {
			t.Fatalf("evicted state catchUpWithin err = %v, want errLeadsEvicted", err)
		}
		stale.mu.Lock()
		covered := stale.covered
		stale.mu.Unlock()
		if covered != 0 {
			t.Fatalf("evicted state ran untracked catchUp: covered=%d", covered)
		}
	})
}
