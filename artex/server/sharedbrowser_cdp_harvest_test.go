package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/traffic"
	"github.com/gorilla/websocket"
)

const harvestDeadline = 30 * time.Second

// harvestRig is a shared browser with a fake Chromium behind its pipe and one client
// on the CDP proxy, attached to the page session "own".
type harvestRig struct {
	b    *sharedBrowser
	peer *pipeCDPTransport
	ws   *websocket.Conn
	sent atomic.Int64 // commands the browser got
}

func newHarvestRig(t *testing.T, holder string, hooks *cdpHarvestHooks) *harvestRig {
	t.Helper()
	b := fakeRunningWithConfig(sharedBrowserConfig{Harvest: hooks})
	if refused := b.AgentGate(t.Context(), holder, holder, "browser_snapshot"); refused != "" {
		t.Fatal(refused)
	}
	reqR, reqW := io.Pipe()
	respR, respW := io.Pipe()
	rig := &harvestRig{b: b, peer: newPipeCDPTransport(respW, reqR)}
	b.conn = newPipeCDP(reqW, respR, nil)
	t.Cleanup(b.conn.Close)
	t.Cleanup(func() { _ = rig.peer.Close() })
	go func() {
		for {
			raw, err := rig.peer.ReadMessage()
			var command cdpMessage
			if err != nil || json.Unmarshal(raw, &command) != nil {
				return
			}
			rig.sent.Add(1)
			session := "own"
			if command.Method == "Target.attachToBrowserTarget" {
				session = "browser"
			}
			reply, _ := json.Marshal(cdpMessage{ID: command.ID, SessionID: command.SessionID, Result: json.RawMessage(`{"sessionId":"` + session + `"}`)})
			if rig.peer.WriteMessage(reply) != nil {
				return
			}
		}
	}()
	ep, _, err := b.IssueMCPEndpoint(holder)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(b.cdpProxy.Close)
	rig.ws = openProxyWS(t, ep, nil)
	_ = rig.ws.SetReadDeadline(time.Now().Add(harvestDeadline))
	if err := rig.ws.WriteJSON(map[string]any{"id": 1, "method": "Target.attachToTarget", "params": map[string]any{"targetId": "page"}}); err != nil {
		t.Fatal(err)
	}
	if frame := rig.read(t); !strings.Contains(frame, `"id":1`) {
		t.Fatalf("attach reply: %s", frame)
	}
	return rig
}

func (r *harvestRig) emit(t *testing.T, frame string) {
	t.Helper()
	if err := r.peer.WriteMessage([]byte(frame)); err != nil {
		t.Fatal(err)
	}
}

func (r *harvestRig) read(t *testing.T) string {
	t.Helper()
	_, raw, err := r.ws.ReadMessage()
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func requestEvent(session, typ, method, url, page string) string {
	return fmt.Sprintf(`{"method":"Network.requestWillBeSent","sessionId":%q,"params":{"requestId":"1","type":%q,"documentURL":%q,"request":{"url":%q,"method":%q,"headers":{"Cookie":"sid=1"}}}}`,
		session, typ, page, url, method)
}

func only(allowed string) func(host string) bool {
	return func(host string) bool { return host == allowed }
}

// harvestSink collects what the observer records.
type harvestSink chan string

func (s harvestSink) hooks(domain string) *cdpHarvestHooks {
	return &cdpHarvestHooks{
		Scope: func(int64) (func(string) bool, error) {
			return func(host string) bool { return host == domain || strings.HasSuffix(host, "."+domain) }, nil
		},
		Record: func(taskID int64, r traffic.BrowserRequest) {
			s <- fmt.Sprintf("t%d %s %s %s page=%s body=%d", taskID, r.Type, r.Method, r.URL, r.Page, len(r.PostData))
		},
	}
}

// until returns the records in front of the one that names marker.
func (s harvestSink) until(t *testing.T, marker string) []string {
	t.Helper()
	var out []string
	timeout := time.After(harvestDeadline)
	for {
		select {
		case rec := <-s:
			if strings.Contains(rec, marker) {
				return out
			}
			out = append(out, rec)
		case <-timeout:
			t.Fatalf("no record of %s, only %q", marker, out)
		}
	}
}

var harvestFrames = []string{
	requestEvent("own", "XHR", "GET", "https://api.app.test/v1/orders?id=1", "https://app.test/orders"),
	`{"method":"Network.webSocketCreated","sessionId":"own","params":{"requestId":"2","url":"wss://app.test/live"}}`,
	requestEvent("own", "Fetch", "GET", "https://app.test/r1", "https://sso.other.test/login"),
	// A redirect is a second event with the same id that carries the first answer.
	`{"method":"Network.requestWillBeSent","sessionId":"own","params":{"requestId":"1","type":"Fetch","request":{"url":"https://app.test/r2","method":"GET"},"redirectResponse":{"url":"https://app.test/r1","status":302}}}`,
	requestEvent("own", "Fetch", "GET", "https://outside.test/x", "https://app.test/"),
	requestEvent("own", "Fetch", "GET", "https://notapp.test/x", ""),
	requestEvent("other", "Fetch", "GET", "https://app.test/of-another-session", ""),
	requestEvent("", "Fetch", "GET", "https://app.test/of-no-session", ""),
	`{"method":"Page.screencastFrame","sessionId":"own","params":{"request":{"url":"https://app.test/cast"}}}`,
	`{"method":"Network.requestWillBeSentExtraInfo","sessionId":"own","params":{"request":{"url":"https://app.test/extra"}}}`,
	`{"method":"Network.responseReceived","sessionId":"own","params":{"request":{"url":"https://app.test/response"}}}`,
	`{"method":"Network.requestWillBeSent","sessionId":"own"}`,
	`{"method":"Network.requestWillBeSent","sessionId":"own","params":null}`,
	`{"method":"Network.requestWillBeSent","sessionId":"own","params":[1]}`,
	`{"method":"Network.requestWillBeSent","sessionId":"own","params":{"request":"x"}}`,
	`{"method":"Network.requestWillBeSent","sessionId":"own","params":{"request":{"url":"::"}}}`,
	`{"method":"Network.webSocketCreated","sessionId":"own","params":{"url":7}}`,
	`{"method":"Network.requestWillBeSent","sessionId":"own","params":{"type":"Fetch","request":{"url":"https://app.test/big","method":"POST","postData":"` + strings.Repeat("a", 5<<20) + `"}}}`,
	requestEvent("own", "Fetch", "GET", "https://app.test/last", ""),
}

func TestCDPHarvestReadsTheRequestsOfItsRun(t *testing.T) {
	sink := make(harvestSink, 64)
	rig := newHarvestRig(t, "t7/i3", sink.hooks("app.test"))
	commands := rig.sent.Load()
	for _, f := range harvestFrames {
		rig.emit(t, f)
	}
	for !strings.Contains(rig.read(t), "/last") {
	}
	want := []string{
		"t7 XHR GET https://api.app.test/v1/orders?id=1 page=https://app.test/orders body=0",
		"t7 WebSocket  wss://app.test/live page= body=0",
		"t7 Fetch GET https://app.test/r1 page= body=0",
		"t7 Fetch GET https://app.test/r2 page= body=0",
		"t7 Fetch POST https://app.test/big page= body=5242880",
	}
	if got := sink.until(t, "/last"); !slices.Equal(got, want) {
		t.Fatalf("got  %q\nwant %q", got, want)
	}
	h := rig.b.cdpProxy.harvest
	if h.dropped.Load() != 0 || rig.sent.Load() != commands {
		t.Errorf("%d dropped, %d commands sent to the browser", h.dropped.Load(), rig.sent.Load()-commands)
	}
}

// The client gets the same bytes in the same order with the observer and without.
func TestCDPHarvestLeavesTheFramesAlone(t *testing.T) {
	read := func(on string) (frames []string) {
		t.Setenv(cdpHarvestEnv, on)
		sink := make(harvestSink, 64)
		rig := newHarvestRig(t, "t7/i3", sink.hooks("app.test"))
		if (rig.b.cdpProxy.harvest != nil) != (on == "on") {
			t.Fatalf("%s: observer %v", on, rig.b.cdpProxy.harvest)
		}
		for _, f := range harvestFrames {
			rig.emit(t, f)
		}
		for {
			frames = append(frames, rig.read(t))
			if strings.Contains(frames[len(frames)-1], "/last") {
				return frames
			}
		}
	}
	with, without := read("on"), read("off")
	if len(without) != len(harvestFrames)-3 { // two sessions of others and the screencast
		t.Errorf("%d frames", len(without))
	}
	if !slices.Equal(with, without) {
		t.Fatalf("%d frames with the observer, %d without, or other bytes", len(with), len(without))
	}
}

// A consumer that hangs holds up no frame: what the queue does not take is dropped.
func TestCDPHarvestStuckConsumerDelaysNoFrame(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	recorded := 0
	rig := newHarvestRig(t, "t7/i3", &cdpHarvestHooks{
		Scope: func(int64) (func(string) bool, error) {
			close(entered)
			<-release
			return only("app.test"), nil
		},
		Record: func(int64, traffic.BrowserRequest) { recorded++ },
	})
	h := rig.b.cdpProxy.harvest
	rig.emit(t, requestEvent("own", "Fetch", "GET", "https://app.test/first", ""))
	rig.read(t)
	<-entered
	const extra = 50
	for i := range cdpHarvestQueue + extra {
		want := fmt.Sprintf("https://app.test/n%d", i)
		rig.emit(t, requestEvent("own", "Fetch", "GET", want, ""))
		if got := rig.read(t); !strings.Contains(got, want+`"`) {
			t.Fatalf("frame %d: %s", i, got)
		}
	}
	if d := h.dropped.Load(); d != extra {
		t.Errorf("%d events dropped, want %d", d, extra)
	}
	rig.b.cdpProxy.Close() // must not wait for the consumer either
	close(release)
	<-h.done
	if recorded == 0 {
		t.Error("the event in work was lost")
	}
}

func TestCDPHarvestBoundsTheBytesInItsQueue(t *testing.T) {
	h := &cdpHarvest{queue: make(chan cdpHarvestEvent, cdpHarvestQueue)}
	const method = "Network.requestWillBeSent"
	half := json.RawMessage(strings.Repeat("a", cdpHarvestQueueBytes/2))
	h.offer(1, method, half)
	h.offer(1, method, half)
	h.offer(1, method, json.RawMessage("a"))
	if len(h.queue) != 2 || h.dropped.Load() != 1 || h.queuedBytes.Load() != cdpHarvestQueueBytes {
		t.Fatalf("%d queued, %d dropped, %d bytes", len(h.queue), h.dropped.Load(), h.queuedBytes.Load())
	}
	// Handled events make room again.
	h.now, h.done = time.Now, make(chan struct{})
	ctx, cancel := context.WithCancel(t.Context())
	read := make(chan struct{})
	h.hooks = cdpHarvestHooks{
		Scope:  func(int64) (func(string) bool, error) { return only("a.test"), nil },
		Record: func(int64, traffic.BrowserRequest) { close(read) },
	}
	last := json.RawMessage(`{"request":{"url":"https://a.test/"}}`)
	h.queue <- cdpHarvestEvent{1, method, last}
	h.queuedBytes.Add(int64(len(last)))
	go h.run(ctx)
	<-read
	cancel()
	<-h.done
	if n := h.queuedBytes.Load(); n != 0 {
		t.Fatalf("%d bytes left", n)
	}
}

func TestCDPHarvestScopeSnapshot(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	var scope func(string) bool
	var scopeErr error
	var asked []int64
	var got []string
	h := &cdpHarvest{now: func() time.Time { return now }, hooks: cdpHarvestHooks{
		Scope: func(id int64) (func(string) bool, error) {
			asked = append(asked, id)
			return scope, scopeErr
		},
		Record: func(id int64, r traffic.BrowserRequest) { got = append(got, fmt.Sprintf("t%d %s", id, r.URL)) },
	}}
	send := func(task int64, url string) {
		var ev cdpMessage
		if err := json.Unmarshal([]byte(requestEvent("own", "Fetch", "GET", url, "")), &ev); err != nil {
			t.Fatal(err)
		}
		h.handle(cdpHarvestEvent{task, ev.Method, ev.Params})
	}
	check := func(step string, reads int, want ...string) {
		t.Helper()
		if len(asked) != reads || !slices.Equal(got, want) {
			t.Fatalf("%s: scope read %d times, want %d; recorded %q, want %q", step, len(asked), reads, got, want)
		}
		got = nil
	}
	send(1, "https://a.test/1")
	check("no scope", 1)
	scope = only("a.test")
	now = now.Add(cdpHarvestScopeTTL - time.Nanosecond)
	send(1, "https://a.test/2")
	check("within the snapshot", 1)
	now = now.Add(time.Nanosecond)
	send(1, "https://a.test/3")
	send(1, "https://a.test:8443/4")
	send(1, "https://sub.a.test/5")
	check("scope read again", 2, "t1 https://a.test/3", "t1 https://a.test:8443/4")
	scope = nil
	send(2, "https://a.test/7")
	check("another task has its own scope", 3)
	scope, scopeErr = only("a.test"), errors.New("store away")
	now = now.Add(cdpHarvestScopeTTL)
	send(2, "https://a.test/8")
	check("the scope cannot be read", 4)
	if n := h.scopeErrors.Load(); n != 1 {
		t.Errorf("%d errors counted", n)
	}
	scopeErr = nil
	now = now.Add(cdpHarvestScopeTTL)
	send(2, "https://a.test/9")
	check("it can be read again", 5, "t2 https://a.test/9")
	scopeErr = errors.New("store away")
	now = now.Add(cdpHarvestScopeTTL)
	send(2, "https://a.test/10")
	check("the scope of before is not used in its place", 6)
}

func TestCDPHarvestTask(t *testing.T) {
	holder := func(ri agent.RunInfo) string {
		key, _ := browserRunHolder(ri, "worker")
		return key
	}
	for h, want := range map[string]int64{
		holder(agent.RunInfo{TaskID: 12, IntentID: 3}): 12,
		holder(agent.RunInfo{TaskID: 12}):              12,
		holder(agent.RunInfo{SessionID: "t5"}):         0,
		holder(agent.RunInfo{}):                        0,
		"":                                             0, "t": 0, "t/": 0, "t7": 0, "t-7/i1": 0, "t7x/i1": 0, "7/i1": 0, "t99999999999999999999/i1": 0,
	} {
		if got := cdpHarvestTask(h); got != want {
			t.Errorf("%q = %d, want %d", h, got, want)
		}
	}
}

func TestCDPHarvestIgnoresRunsWithoutATask(t *testing.T) {
	sink := make(harvestSink, 64)
	rig := newHarvestRig(t, "chat/t7", sink.hooks("app.test"))
	for _, f := range harvestFrames {
		rig.emit(t, f)
	}
	for !strings.Contains(rig.read(t), "/last") {
	}
	h := rig.b.cdpProxy.harvest
	rig.b.cdpProxy.Close()
	<-h.done
	if len(sink) != 0 || len(h.queue) != 0 {
		t.Fatalf("%d recorded, %d queued", len(sink), len(h.queue))
	}
}

// Once the operator or another run has the browser, its requests are not those of
// this run.
func TestCDPHarvestEndsWithTheControlOfTheRun(t *testing.T) {
	for name, take := range map[string]func(b *sharedBrowser){
		"operator": func(b *sharedBrowser) { _ = b.SetOperator("mona", true) },
		"another run": func(b *sharedBrowser) {
			b.AgentDone("t7/i3")
			if refused := b.AgentGate(context.Background(), "t8/i1", "x", "browser_snapshot"); refused != "" {
				t.Error(refused)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			sink := make(harvestSink, 64)
			rig := newHarvestRig(t, "t7/i3", sink.hooks("app.test"))
			take(rig.b)
			rig.emit(t, requestEvent("own", "Fetch", "GET", "https://app.test/typed-by-hand", ""))
			requireProxyClosed(t, rig.ws)
			h := rig.b.cdpProxy.harvest
			rig.b.cdpProxy.Close()
			<-h.done
			if len(sink) != 0 || len(h.queue) != 0 {
				t.Fatalf("%d recorded, %d queued", len(sink), len(h.queue))
			}
		})
	}
}

func TestCDPHarvestWorkerEndsWithTheProxy(t *testing.T) {
	sink := make(harvestSink, 1)
	wait := func(h *cdpHarvest) {
		t.Helper()
		select {
		case <-h.done:
		case <-time.After(harvestDeadline):
			t.Fatal("the worker goes on")
		}
	}
	b := fakeRunningWithConfig(sharedBrowserConfig{Harvest: sink.hooks("app.test")})
	if _, _, err := b.IssueMCPEndpoint("t1/i1"); err != nil {
		t.Fatal(err)
	}
	h := b.cdpProxy.harvest
	b.cdpProxy.Close()
	b.cdpProxy.Close()
	wait(h)
	h.offer(1, "Network.requestWillBeSent", json.RawMessage(`{}`)) // late event of a socket that is closing

	ctx, cancel := context.WithCancel(t.Context())
	h = newCDPHarvest(ctx, sink.hooks("app.test"), time.Now)
	cancel() // the server stops
	wait(h)
}

func TestCDPHarvestSwitch(t *testing.T) {
	hooks := make(harvestSink, 1).hooks("app.test")
	for value, on := range map[string]bool{"": true, "on": true, "1": true, "true": true, "0": false, "false": false, "off": false, "no": false, " OFF ": false} {
		t.Setenv(cdpHarvestEnv, value)
		b := fakeRunningWithConfig(sharedBrowserConfig{Harvest: hooks})
		if _, _, err := b.IssueMCPEndpoint("t1/i1"); err != nil {
			t.Fatal(err)
		}
		if got := b.cdpProxy.harvest != nil; got != on {
			t.Errorf("%q: observer %v, want %v", value, got, on)
		}
		b.cdpProxy.harvest.offer(1, "Network.requestWillBeSent", nil) // harmless when off
		b.cdpProxy.Close()
	}
	t.Setenv(cdpHarvestEnv, "")
	if h := newCDPHarvest(t.Context(), nil, time.Now); h != nil {
		t.Error("an observer without anyone to tell")
	}
}

// From the event to the traffic tools, with the scope of a real task.
func TestCDPHarvestFeedsTheTrafficSurfacePG(t *testing.T) {
	s, _, _ := trafficEvidenceServer(t)
	const root, exact, auto = "harvest.test", "exact-harvest.example", "auto-harvest.example"
	tid, _ := newCausalLeadTestTask(t, s, root)
	if _, err := s.m.assets.AddOperatorScope(tid, "exact_host", exact, "test"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.m.assets.AddOperatorScope(tid, "exact_host", "b\u00fccher-harvest.example", "test"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.m.pg.Exec(`INSERT INTO task_scope(task_id, kind, domain, source, approved_by_operator) VALUES($1, 'root_domain', $2, 'auto', false)`, tid, auto); err != nil {
		t.Fatal(err)
	}
	hooks := s.cdpHarvestHooks()
	recorded := make(chan string, 64)
	inner := hooks.Record
	hooks.Record = func(id int64, r traffic.BrowserRequest) {
		inner(id, r)
		recorded <- r.URL
	}
	rig := newHarvestRig(t, fmt.Sprintf("t%d/i1", tid), hooks)
	for _, u := range []string{
		"https://api." + root + "/v1/blocked?access_token=s3cr3t-value", "https://" + exact + "/only", "https://sub." + exact + "/x",
		"https://xn--bcher-harvest-wob.example/idn", "https://" + auto + "/x", "https://" + root + "/last",
	} {
		rig.emit(t, requestEvent("own", "Fetch", "GET", u, "https://user:pw-in-url@"+root+"/start?code=s3cr3t-value#s3cr3t-value"))
	}
	for u := ""; !strings.HasSuffix(u, "/last"); {
		select {
		case u = <-recorded:
		case <-time.After(harvestDeadline):
			t.Fatal("the last request is not recorded")
		}
	}
	total := func(host string) (n int) {
		sum, err := s.m.traffic.SurfaceForTasks(t.Context(), host, 0, []int64{tid})
		if err != nil {
			t.Fatal(err)
		}
		if raw, _ := json.Marshal(sum); strings.Contains(string(raw), "s3cr3t") || strings.Contains(string(raw), "pw-in-url") {
			t.Errorf("secret in %s", raw)
		}
		return sum.BrowserOnlyTotal
	}
	for host, want := range map[string]int{root: 1, "api." + root: 1, exact: 1, "sub." + exact: 0, auto: 0} {
		if got := total(host); got != want {
			t.Errorf("%s: %d routes, want %d", host, got, want)
		}
	}
	// It is a low lead, so the planner is not told.
	if got := leadsOfKind(s.taskPassiveTrafficSignals(tid), "browser_only_routes"); len(got) != 0 {
		t.Errorf("planner: %+v", got)
	}
	// With capture off nothing is kept.
	s.m.mu.Lock()
	s.m.trafficOn = false
	s.m.mu.Unlock()
	inner(tid, traffic.BrowserRequest{Type: "Fetch", URL: "https://" + root + "/capture-off", At: time.Now()})
	if got := total(root); got != 1 {
		t.Errorf("capture off: %d routes", got)
	}
}

func TestCDPHarvestScopePG(t *testing.T) {
	s, _, _ := trafficEvidenceServer(t)
	const root = "harvest-scope.test"
	tid, _ := newCausalLeadTestTask(t, s, root)
	for kind, values := range map[string][]string{
		"exact_host": {"exact-harvest.example", "b\u00fccher-harvest.example"},
		"ip":         {"10.20.0.0/24", "192.0.2.7", "2001:db8::/64"},
	} {
		for _, v := range values {
			if _, err := s.m.assets.AddOperatorScope(tid, kind, v, "test"); err != nil {
				t.Fatal(err)
			}
		}
	}
	for _, row := range [][4]string{ // not approved, whoever wrote them
		{"root_domain", "domain", "auto-harvest.example", "auto"}, {"ip", "net", "198.51.100.0/24", "auto"},
		{"root_domain", "domain", "agent-harvest.example", "agent"}, {"ip", "net", "203.0.113.7", "agent"},
	} {
		if _, err := s.m.pg.Exec(`INSERT INTO task_scope(task_id, kind, `+row[1]+`, source, approved_by_operator) VALUES($1, $2, $3, $4, false)`, tid, row[0], row[2], row[3]); err != nil {
			t.Fatal(err)
		}
	}
	in, err := s.cdpHarvestScope(tid)
	if err != nil {
		t.Fatal(err)
	}
	for host, want := range map[string]bool{
		root: true, "a." + root: true, "A." + strings.ToUpper(root) + ".": true, "x" + root: false,
		"exact-harvest.example": true, "EXACT-harvest.example.": true, "a.exact-harvest.example": false, "xn--bcher-harvest-wob.example": true,
		"10.20.0.5": true, "10.20.1.5": false, "192.0.2.7": true, "192.0.2.8": false, "2001:db8::5": true, "2001:db8:1::5": false,
		"auto-harvest.example": false, "198.51.100.5": false, "agent-harvest.example": false, "203.0.113.7": false, "": false,
	} {
		if got := in(host); got != want {
			t.Errorf("%q: %v, want %v", host, got, want)
		}
	}
}

// What the hook adds to the path of an event. "unwanted" is every event that names no
// request.
func BenchmarkCDPHarvestOffer(b *testing.B) {
	for _, bc := range []struct{ name, method string }{
		{"unwanted", "Network.dataReceived"}, {"wanted", "Network.requestWillBeSent"},
	} {
		b.Run(bc.name, func(b *testing.B) {
			h := &cdpHarvest{queue: make(chan cdpHarvestEvent, cdpHarvestQueue)}
			params := json.RawMessage(`{"type":"Fetch","request":{"url":"https://app.test/a","method":"GET"}}`)
			b.ReportAllocs()
			for b.Loop() {
				h.offer(1, bc.method, params)
				if len(h.queue) > 0 { // or the full queue is measured
					h.queuedBytes.Add(-int64(len((<-h.queue).params)))
				}
			}
			if h.dropped.Load() != 0 {
				b.Fatal("events were dropped")
			}
		})
	}
}
