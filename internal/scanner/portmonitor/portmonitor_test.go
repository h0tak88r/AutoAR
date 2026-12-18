package portmonitor

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/h0tak88r/AutoAR/internal/db"
)

func TestNormalizeTarget(t *testing.T) {
	ok := []struct{ in, target, kind string }{
		{"example.com", "example.com", KindDomain},
		{"  Example.COM.  ", "example.com", KindDomain},
		{"https://example.com/login?x=1", "example.com", KindDomain},
		{"api.example.com", "api.example.com", KindHost},
		{"api.example.com:8443", "api.example.com", KindHost},
		{"shop.example.co.uk", "shop.example.co.uk", KindHost},
		{"example.co.uk", "example.co.uk", KindDomain},
		{"192.0.2.10", "192.0.2.10", KindIP},
		{"http://192.0.2.10:8080/", "192.0.2.10", KindIP},
		{"2001:db8::1", "2001:db8::1", KindIP},
		{"[2001:db8::1]", "2001:db8::1", KindIP},
	}
	for _, c := range ok {
		target, kind, err := NormalizeTarget(c.in)
		if err != nil || target != c.target || kind != c.kind {
			t.Errorf("NormalizeTarget(%q) = %q, %q, %v; want %q, %q", c.in, target, kind, err, c.target, c.kind)
		}
	}
	for _, bad := range []string{"", "   ", "192.0.2.0/24", "*.example.com", "not a host", "localhost", "<svg>.example.com"} {
		if target, kind, err := NormalizeTarget(bad); err == nil {
			t.Errorf("NormalizeTarget(%q) = %q, %q; want an error", bad, target, kind)
		}
	}
}

func TestSelectHostsCapsAndKeepsAStableOrder(t *testing.T) {
	known := []string{
		"b.example.com", "a.example.com", "x.y.example.com", "A.EXAMPLE.COM", // duplicate, other case
		"https://c.example.com/", "*.example.com", "example.com",
		"example.org", "notexample.com", "evil-example.com", // not under example.com
	}
	hosts, total := SelectHosts("example.com", true, known, 0)
	want := []string{"example.com", "a.example.com", "b.example.com", "c.example.com", "x.y.example.com"}
	if strings.Join(hosts, ",") != strings.Join(want, ",") || total != len(want) {
		t.Fatalf("hosts = %v (total %d), want %v", hosts, total, want)
	}

	// Without subdomains (or for an IP) it is the target alone.
	if hosts, total := SelectHosts("example.com", false, known, 0); len(hosts) != 1 || total != 1 {
		t.Fatalf("single host = %v total %d", hosts, total)
	}
	if hosts, _ := SelectHosts("192.0.2.10", true, known, 0); len(hosts) != 1 || hosts[0] != "192.0.2.10" {
		t.Fatalf("ip = %v", hosts)
	}

	// A host target takes only names under it.
	if hosts, _ := SelectHosts("y.example.com", true, known, 0); strings.Join(hosts, ",") != "y.example.com,x.y.example.com" {
		t.Fatalf("host target = %v", hosts)
	}

	// The cap: the target plus the first cap-1 names, same pick every time.
	var many []string
	for i := 0; i < 700; i++ {
		many = append(many, fmt.Sprintf("h%03d.example.com", 699-i))
	}
	hosts, total = SelectHosts("example.com", true, many, HostCap)
	if len(hosts) != HostCap || total != 701 {
		t.Fatalf("capped: %d hosts, total %d; want %d of 701", len(hosts), total, HostCap)
	}
	if hosts[0] != "example.com" || hosts[1] != "h000.example.com" || hosts[HostCap-1] != fmt.Sprintf("h%03d.example.com", HostCap-2) {
		t.Fatalf("capped order: first %v last %v", hosts[:2], hosts[HostCap-1])
	}
	again, _ := SelectHosts("example.com", true, many, HostCap)
	if strings.Join(again, ",") != strings.Join(hosts, ",") {
		t.Fatal("the capped pick must not change between runs")
	}
}

func pp(host string, port int) db.PortMonitorPort { return db.PortMonitorPort{Host: host, Port: port} }

func keys(ps []db.PortMonitorPort) string {
	var out []string
	for _, p := range ps {
		out = append(out, fmt.Sprintf("%s:%d", p.Host, p.Port))
	}
	return strings.Join(out, ",")
}

func set[T comparable](vs ...T) map[T]bool {
	m := map[T]bool{}
	for _, v := range vs {
		m[v] = true
	}
	return m
}

func TestDiffOpenedClosedAndSeen(t *testing.T) {
	prev := []db.PortMonitorPort{pp("a.example.com", 22), pp("a.example.com", 443), pp("b.example.com", 3306)}
	cur := []db.PortMonitorPort{pp("a.example.com", 443), pp("a.example.com", 8080), pp("b.example.com", 3306), pp("c.example.com", 6379)}
	d := Diff(prev, cur, set("a.example.com", "b.example.com", "c.example.com"), set(22, 443, 3306, 6379, 8080))
	if got := keys(d.Opened); got != "a.example.com:8080,c.example.com:6379" {
		t.Errorf("opened = %s", got)
	}
	if got := keys(d.Closed); got != "a.example.com:22" {
		t.Errorf("closed = %s", got)
	}
	if got := keys(d.Seen); got != "a.example.com:443,b.example.com:3306" {
		t.Errorf("seen = %s", got)
	}
	if len(d.Missed) != 0 {
		t.Errorf("missed = %s", keys(d.Missed))
	}

	// Rows already closed are history, not "open before".
	closed := pp("a.example.com", 21)
	closed.ClosedAt = 100
	d = Diff([]db.PortMonitorPort{closed}, []db.PortMonitorPort{pp("a.example.com", 21)}, set("a.example.com"), set(21))
	if keys(d.Opened) != "a.example.com:21" || len(d.Closed) != 0 {
		t.Errorf("reopened: opened=%s closed=%s", keys(d.Opened), keys(d.Closed))
	}
}

func TestDiffLeavesWhatWasNotProbedAlone(t *testing.T) {
	prev := []db.PortMonitorPort{pp("a.example.com", 22), pp("gone.example.com", 22), pp("a.example.com", 50000)}
	cur := []db.PortMonitorPort{pp("a.example.com", 443)}
	// gone.example.com fell out of the scan (cap or no longer live), and port
	// 50000 is outside the probed list: neither may be reported closed.
	d := Diff(prev, cur, set("a.example.com"), set(22, 443))
	if keys(d.Closed) != "a.example.com:22" {
		t.Errorf("closed = %s, want only a.example.com:22", keys(d.Closed))
	}
	if keys(d.Opened) != "a.example.com:443" {
		t.Errorf("opened = %s", keys(d.Opened))
	}
	// A host the scan did not ask about cannot add ports either.
	d = Diff(nil, []db.PortMonitorPort{pp("stray.example.com", 22)}, set("a.example.com"), set(22))
	if len(d.Opened) != 0 {
		t.Errorf("stray host opened %s", keys(d.Opened))
	}
}

func TestDiffWaitsForASilentHostBeforeClosing(t *testing.T) {
	prev := []db.PortMonitorPort{pp("a.example.com", 22), pp("a.example.com", 443)}
	scanned, probed := set("a.example.com"), set(22, 443)
	// First run where the host answers nothing: kept open, counted as missed.
	d := Diff(prev, nil, scanned, probed)
	if len(d.Closed) != 0 || keys(d.Missed) != "a.example.com:22,a.example.com:443" {
		t.Fatalf("first silent run: closed=%s missed=%s", keys(d.Closed), keys(d.Missed))
	}
	// Second silent run in a row: now they are closed.
	for i := range prev {
		prev[i].Misses = 1
	}
	d = Diff(prev, nil, scanned, probed)
	if keys(d.Closed) != "a.example.com:22,a.example.com:443" || len(d.Missed) != 0 {
		t.Fatalf("second silent run: closed=%s missed=%s", keys(d.Closed), keys(d.Missed))
	}
}

// ── runs against a real (SQLite) store ───────────────────────────────────────

func testDB(t *testing.T) {
	t.Helper()
	t.Setenv("DB_TYPE", "sqlite")
	t.Setenv("DB_HOST", filepath.Join(t.TempDir(), "portmonitor.db"))
	t.Setenv("AUTOAR_SILENT", "true")
	s := &db.SQLiteDB{}
	if err := s.Init(); err != nil {
		t.Fatalf("sqlite Init: %v", err)
	}
	if err := s.InitSchema(); err != nil {
		t.Fatalf("sqlite InitSchema: %v", err)
	}
	db.SetDB(s)
	t.Cleanup(func() {
		db.SetDB(nil)
		s.Close()
	})
}

type fakeEnv struct {
	mu       sync.Mutex
	open     []db.PortMonitorPort
	err      error
	hosts    [][]string
	webhooks []string
	clock    time.Time
}

func newFakeEnv(t *testing.T) *fakeEnv {
	t.Helper()
	testDB(t)
	// Ahead of the wall clock, so targets added during the test are already due.
	f := &fakeEnv{clock: time.Now().Add(time.Minute).Truncate(time.Second)}
	oldScan, oldLive, oldHook, oldNow, oldCorpus := scanFunc, liveHostsFunc, webhookFunc, nowFunc, corpusPortFunc
	scanFunc = func(_ context.Context, hosts []string, _ string) ([]db.PortMonitorPort, []int, error) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.hosts = append(f.hosts, append([]string(nil), hosts...))
		if f.err != nil {
			return nil, nil, f.err
		}
		return append([]db.PortMonitorPort(nil), f.open...), []int{21, 22, 80, 443, 3306, 6379, 8080}, nil
	}
	liveHostsFunc = func(string) []string { return []string{"a.example.com", "b.example.com"} }
	webhookFunc = func(msg string) error {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.webhooks = append(f.webhooks, msg)
		return nil
	}
	nowFunc = func() time.Time {
		f.mu.Lock()
		defer f.mu.Unlock()
		return f.clock
	}
	corpusPortFunc = func(string, int, string, int64) error { return nil }
	t.Cleanup(func() {
		scanFunc, liveHostsFunc, webhookFunc, nowFunc, corpusPortFunc = oldScan, oldLive, oldHook, oldNow, oldCorpus
	})
	return f
}

func (f *fakeEnv) set(ports ...db.PortMonitorPort) {
	f.mu.Lock()
	f.open = ports
	f.mu.Unlock()
}

func (f *fakeEnv) advance(d time.Duration) {
	f.mu.Lock()
	f.clock = f.clock.Add(d)
	f.mu.Unlock()
}

func addTarget(t *testing.T, target string) *db.PortMonitorTarget {
	t.Helper()
	tgt, kind, err := NormalizeTarget(target)
	if err != nil {
		t.Fatal(err)
	}
	out, created, err := db.AddPortMonitorTarget(db.PortMonitorTarget{
		Target: tgt, Kind: kind, IncludeSubdomains: kind != KindIP, TopPorts: "100",
		IntervalSeconds: DefaultIntervalSeconds, IsRunning: true,
	})
	if err != nil || !created {
		t.Fatalf("add %s: created=%v err=%v", target, created, err)
	}
	return out
}

func run(t *testing.T, id int64) *RunSummary {
	t.Helper()
	tgt, err := db.GetPortMonitorTarget(id)
	if err != nil {
		t.Fatal(err)
	}
	sum, err := runTarget(context.Background(), tgt, nil)
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	return sum
}

func changes(t *testing.T) []db.MonitorChange {
	t.Helper()
	list, err := db.ListMonitorChanges("", 500)
	if err != nil {
		t.Fatal(err)
	}
	return list
}

func notifications(t *testing.T) []db.Notification {
	t.Helper()
	list, _, err := db.ListNotifications(100)
	if err != nil {
		t.Fatal(err)
	}
	return list
}

func TestFirstRunIsASilentBaselineAndLaterRunsAlertOnce(t *testing.T) {
	f := newFakeEnv(t)
	tgt := addTarget(t, "example.com")

	// Run 1: the baseline. Everything is recorded, nothing alerts.
	f.set(pp("a.example.com", 22), pp("a.example.com", 443), pp("b.example.com", 3306))
	sum := run(t, tgt.ID)
	if !sum.Baseline || len(sum.Diff.Opened) != 3 {
		t.Fatalf("baseline run: %+v", sum)
	}
	if len(f.webhooks) != 0 || len(changes(t)) != 0 || len(notifications(t)) != 0 {
		t.Fatalf("baseline alerted: webhooks=%d changes=%d notifications=%d", len(f.webhooks), len(changes(t)), len(notifications(t)))
	}
	got, _ := db.GetPortMonitorTarget(tgt.ID)
	if got.Runs != 1 || got.OpenPorts != 3 || got.HostsWithPorts != 2 || got.LastOpened != 0 || got.HostsScanned != 3 {
		t.Fatalf("after baseline: %+v", got)
	}
	if got.NextRunAt != got.LastRunAt+DefaultIntervalSeconds {
		t.Fatalf("next run %d, want last run %d + 12h", got.NextRunAt, got.LastRunAt)
	}
	ports, _ := db.PortMonitorOpenPorts(tgt.ID)
	for _, p := range ports {
		if p.IsNew {
			t.Fatalf("a baseline port is marked new: %+v", p)
		}
	}
	if f.hosts[0][0] != "example.com" || len(f.hosts[0]) != 3 {
		t.Fatalf("scanned hosts = %v, want the domain plus its two live subdomains", f.hosts[0])
	}

	// Run 2: 6379 opens on b, 22 closes on a (a still answers on 443).
	f.advance(12 * time.Hour)
	f.set(pp("a.example.com", 443), pp("b.example.com", 3306), pp("b.example.com", 6379))
	sum = run(t, tgt.ID)
	if sum.Baseline || keys(sum.Diff.Opened) != "b.example.com:6379" || keys(sum.Diff.Closed) != "a.example.com:22" {
		t.Fatalf("second run: opened=%s closed=%s baseline=%v", keys(sum.Diff.Opened), keys(sum.Diff.Closed), sum.Baseline)
	}
	if len(f.webhooks) != 1 {
		t.Fatalf("webhooks = %d, want exactly one per run", len(f.webhooks))
	}
	for _, want := range []string{"example.com", "b.example.com:6379 (redis)", "a.example.com:22 (ssh)", "1 opened, 1 closed"} {
		if !strings.Contains(f.webhooks[0], want) {
			t.Errorf("webhook lacks %q:\n%s", want, f.webhooks[0])
		}
	}
	ch := changes(t)
	if len(ch) != 2 {
		t.Fatalf("monitor changes = %d, want 2", len(ch))
	}
	types := map[string]string{}
	for _, c := range ch {
		types[c.ChangeType] = c.Domain
		if c.TargetType != "ports" || c.TargetID != int(tgt.ID) || !c.Notified || !strings.Contains(c.Detail, `"port":`) {
			t.Errorf("change row = %+v", c)
		}
	}
	if types["port_opened"] != "b.example.com" || types["port_closed"] != "a.example.com" {
		t.Fatalf("change types = %v", types)
	}
	if n := notifications(t); len(n) != 1 || n[0].Kind != "port_monitor" || n[0].Link != "/monitor" || !strings.Contains(n[0].Title, "example.com") {
		t.Fatalf("notifications = %+v", n)
	}
	got, _ = db.GetPortMonitorTarget(tgt.ID)
	if got.LastOpened != 1 || got.LastClosed != 1 || got.OpenPorts != 3 {
		t.Fatalf("after run 2: %+v", got)
	}
	view, _ := db.PortMonitorPortsForView(tgt.ID, got.LastRunAt)
	var newPorts, closedNow []string
	for _, p := range view {
		if p.IsNew {
			newPorts = append(newPorts, fmt.Sprintf("%s:%d", p.Host, p.Port))
		}
		if p.ClosedAt == got.LastRunAt {
			closedNow = append(closedNow, fmt.Sprintf("%s:%d", p.Host, p.Port))
		}
	}
	if strings.Join(newPorts, ",") != "b.example.com:6379" || strings.Join(closedNow, ",") != "a.example.com:22" {
		t.Fatalf("view: new=%v closed=%v", newPorts, closedNow)
	}

	// Run 3: nothing changed. No alert, and the "new" highlight is cleared.
	f.advance(12 * time.Hour)
	sum = run(t, tgt.ID)
	if len(sum.Diff.Opened)+len(sum.Diff.Closed) != 0 || len(f.webhooks) != 1 || len(changes(t)) != 2 || len(notifications(t)) != 1 {
		t.Fatalf("quiet run alerted: %+v webhooks=%d", sum.Diff, len(f.webhooks))
	}
	open, _ := db.PortMonitorOpenPorts(tgt.ID)
	for _, p := range open {
		if p.IsNew {
			t.Fatalf("highlight kept after a quiet run: %+v", p)
		}
	}

	// Runs 4 and 5: b answers nothing. The first silent run keeps its ports;
	// the second closes them and alerts.
	f.advance(12 * time.Hour)
	f.set(pp("a.example.com", 443))
	sum = run(t, tgt.ID)
	if len(sum.Diff.Closed) != 0 || len(sum.Diff.Missed) != 2 || len(f.webhooks) != 1 {
		t.Fatalf("first silent run: closed=%s missed=%s", keys(sum.Diff.Closed), keys(sum.Diff.Missed))
	}
	f.advance(12 * time.Hour)
	sum = run(t, tgt.ID)
	if keys(sum.Diff.Closed) != "b.example.com:3306,b.example.com:6379" || len(f.webhooks) != 2 {
		t.Fatalf("second silent run: closed=%s webhooks=%d", keys(sum.Diff.Closed), len(f.webhooks))
	}
}

func TestFailedRunKeepsPortsAndRetries(t *testing.T) {
	f := newFakeEnv(t)
	tgt := addTarget(t, "example.com")
	f.set(pp("a.example.com", 22))
	run(t, tgt.ID)

	f.advance(12 * time.Hour)
	f.err = errors.New("naabu scan stopped: context deadline exceeded")
	before, _ := db.GetPortMonitorTarget(tgt.ID)
	if _, err := runTarget(context.Background(), before, nil); err == nil {
		t.Fatal("want the scan error back")
	}
	after, _ := db.GetPortMonitorTarget(tgt.ID)
	if after.Runs != 1 || after.OpenPorts != 1 || after.LastRunAt != before.LastRunAt {
		t.Fatalf("a failed run changed state: %+v", after)
	}
	if !strings.Contains(after.LastError, "deadline") || after.NextRunAt != f.clock.Add(retryAfterFailure).Unix() {
		t.Fatalf("failure not recorded: err=%q next=%d", after.LastError, after.NextRunAt)
	}
	if len(f.webhooks) != 0 || len(changes(t)) != 0 {
		t.Fatal("a failed run must not alert")
	}

	// A target whose first run fails still gets its baseline on the next one.
	f.err = errors.New("boom")
	tgt2 := addTarget(t, "192.0.2.10")
	if _, err := runTarget(context.Background(), tgt2, nil); err == nil {
		t.Fatal("want an error")
	}
	f.err = nil
	f.set(pp("192.0.2.10", 22))
	if sum := run(t, tgt2.ID); !sum.Baseline {
		t.Fatal("the first successful run must be the baseline")
	}
	if len(f.webhooks) != 0 {
		t.Fatal("baseline after a failure alerted")
	}
}

func TestRunRecordsTheHostCap(t *testing.T) {
	f := newFakeEnv(t)
	var many []string
	for i := 0; i < HostCap+100; i++ {
		many = append(many, fmt.Sprintf("h%04d.example.com", i))
	}
	liveHostsFunc = func(string) []string { return many }
	tgt := addTarget(t, "example.com")
	f.set(pp("example.com", 443))
	sum := run(t, tgt.ID)
	if sum.Hosts != HostCap || sum.Total != HostCap+101 || len(f.hosts[0]) != HostCap {
		t.Fatalf("hosts %d of %d (scanned %d), want %d of %d", sum.Hosts, sum.Total, len(f.hosts[0]), HostCap, HostCap+101)
	}
	got, _ := db.GetPortMonitorTarget(tgt.ID)
	if !got.HostCapHit || got.HostsTotal != HostCap+101 || got.HostsScanned != HostCap {
		t.Fatalf("cap not recorded: %+v", got)
	}
}

func TestKnownLiveHostsReusesStoredSubdomains(t *testing.T) {
	testDB(t)
	if err := db.BatchInsertSubdomains("example.com", []string{"www.example.com", "api.corp.example.com"}, true); err != nil {
		t.Fatal(err)
	}
	if err := db.BatchInsertSubdomains("example.com", []string{"dead.example.com"}, false); err != nil {
		t.Fatal(err)
	}
	hosts, _ := SelectHosts("example.com", true, knownLiveHosts("example.com"), HostCap)
	if strings.Join(hosts, ",") != "example.com,www.example.com,api.corp.example.com" {
		t.Fatalf("domain hosts = %v (live only, no enumeration)", hosts)
	}
	hosts, _ = SelectHosts("corp.example.com", true, knownLiveHosts("corp.example.com"), HostCap)
	if strings.Join(hosts, ",") != "corp.example.com,api.corp.example.com" {
		t.Fatalf("host target = %v", hosts)
	}
}

func TestSchedulerRunsQueuedThenDueTargetsOneAtATime(t *testing.T) {
	f := newFakeEnv(t)
	var mu sync.Mutex
	inFlight, maxInFlight := 0, 0
	var order []string
	scanFunc = func(_ context.Context, hosts []string, _ string) ([]db.PortMonitorPort, []int, error) {
		mu.Lock()
		inFlight++
		if inFlight > maxInFlight {
			maxInFlight = inFlight
		}
		order = append(order, hosts[0])
		mu.Unlock()
		time.Sleep(5 * time.Millisecond)
		mu.Lock()
		inFlight--
		mu.Unlock()
		return nil, []int{22}, nil
	}
	a := addTarget(t, "example.com")
	b := addTarget(t, "example.org")
	paused := addTarget(t, "example.net")
	if err := db.SetPortMonitorRunning(paused.ID, false); err != nil {
		t.Fatal(err)
	}
	// "Scan now" on a paused target runs it, ahead of the due ones.
	if !RequestRun(paused.ID) {
		t.Fatal("RequestRun refused")
	}
	if st := CurrentStatus(); len(st.Queued) != 1 || st.Queued[0] != paused.ID {
		t.Fatalf("queued = %v", st.Queued)
	}
	runPending()
	if strings.Join(order, ",") != "example.net,example.com,example.org" || maxInFlight != 1 {
		t.Fatalf("order = %v, max in flight = %d", order, maxInFlight)
	}
	// Everything ran once and is scheduled 12h out: nothing is due now.
	order = nil
	runPending()
	if len(order) != 0 {
		t.Fatalf("ran again: %v", order)
	}
	for _, id := range []int64{a.ID, b.ID} {
		got, _ := db.GetPortMonitorTarget(id)
		if got.Runs != 1 || got.NextRunAt != f.clock.Unix()+DefaultIntervalSeconds {
			t.Fatalf("target %d: %+v", id, got)
		}
	}
	// Paused targets are not picked up by the schedule.
	f.advance(13 * time.Hour)
	runPending()
	if strings.Join(order, ",") != "example.com,example.org" {
		t.Fatalf("due run order = %v (paused must be skipped)", order)
	}
	// A deleted target's queued request is dropped.
	RequestRun(b.ID)
	Forget(b.ID)
	if st := CurrentStatus(); len(st.Queued) != 0 {
		t.Fatalf("queue after Forget = %v", st.Queued)
	}
}

func TestRequestRunRefusesTheTargetInFlight(t *testing.T) {
	stateMu.Lock()
	current = &ScanState{TargetID: 7, Target: "example.com"}
	stateMu.Unlock()
	defer func() {
		stateMu.Lock()
		current, queue = nil, nil
		stateMu.Unlock()
	}()
	if RequestRun(7) {
		t.Fatal("a target being scanned must not be queued again")
	}
	if !RequestRun(8) || !RequestRun(8) {
		t.Fatal("another target must queue (once)")
	}
	if st := CurrentStatus(); len(st.Queued) != 1 || st.Scanning == nil || st.Scanning.TargetID != 7 {
		t.Fatalf("status = %+v", st)
	}
}

func TestWebhookMessageListsAtMostTwentyPortsPerSection(t *testing.T) {
	var d DiffResult
	for i := 0; i < 25; i++ {
		d.Opened = append(d.Opened, pp("a.example.com", 1000+i))
	}
	msg := webhookMessage("example.com", d, 3, 25)
	if strings.Count(msg, "\n- `") != maxAlertLines || !strings.Contains(msg, "+5 more") || !strings.Contains(msg, "open ports now: 25") {
		t.Fatalf("message:\n%s", msg)
	}
}

func TestScanDeadlineIsBounded(t *testing.T) {
	if d := scanDeadline(1, "100"); d < 5*time.Minute {
		t.Fatalf("small scan deadline %s", d)
	}
	// 500 hosts x 1000 ports at the polite rate need ~28 minutes of probes.
	need := time.Duration(HostCap*1000/scanRate) * time.Second
	if d := scanDeadline(HostCap, "1000"); d < 2*need || d > 3*time.Hour {
		t.Fatalf("large scan deadline %s, want room for %s of probes and at most 3h", d, need)
	}
	if d := scanDeadline(100000, "1000"); d != 3*time.Hour {
		t.Fatalf("huge scan deadline %s, want the 3h cap", d)
	}
}
