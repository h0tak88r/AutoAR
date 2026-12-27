package server

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sandbox"
	"github.com/Autumn-27/artex/scopeguard"
)

// These tests start the real Playwright MCP and its Chromium behind the real scope
// guard. They need what the hunt engine's image has: root, nft, playwright-mcp.

// realBrowsers is an engine in AutoAR mode whose hunts may open one site.
type realBrowsers struct {
	*gateServer
	t    *testing.T
	priv ExecPrivilege
	url  string // as AutoAR's proxy passes people on: X-Test-User is who

	mu    sync.Mutex
	typed string           // what the site's text field holds
	paths []string         // what the site was asked for
	page  http.HandlerFunc // instead of the site's own pages
}

const (
	realSite    = "http://203.0.113.10" // in scope; its connections go to the test's own site
	outsideHost = "203.0.113.99"
)

func newRealBrowsers(t *testing.T) *realBrowsers {
	for _, name := range []string{"nft", "playwright-mcp"} {
		if _, err := exec.LookPath(name); err != nil {
			t.Skip("needs the hunt engine's image: " + err.Error())
		}
	}
	own := newOwnedRuns(t)
	own.start()
	tmp, err := os.MkdirTemp("/tmp", "") // Chromium's socket needs a short path
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(tmp) })
	if err := os.Chmod(tmp, 0o777|os.ModeSticky); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TMPDIR", tmp)
	r := &realBrowsers{gateServer: newGateServer(t), t: t, priv: own.priv}
	r.s.autoar = testAutoARMode("")

	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		body, _ := io.ReadAll(req.Body)
		r.mu.Lock()
		defer r.mu.Unlock()
		if r.page != nil {
			r.page(w, req)
			return
		}
		if req.URL.Path == "/typed" {
			r.typed = string(body)
			return
		}
		r.paths = append(r.paths, req.URL.Path)
		fmt.Fprintf(w, `<title>Page %s</title><body style="margin:0"><form method=post action=/sent>
<input name=i style="position:absolute;left:0;top:0;width:600px;height:100px" oninput="fetch('/typed',{method:'POST',body:this.value})"></form>
<a href="/linked" style="position:absolute;left:0;top:200px;width:600px;height:100px">further</a>`, req.URL.Path)
		if req.URL.Path == "/check" {
			io.WriteString(w, `<div class="g-recaptcha" style="position:absolute;left:0;top:400px;width:300px;height:80px"></div>`)
		}
		if req.URL.Path == "/drop" {
			io.WriteString(w, `<div id=zone style="position:absolute;left:0;top:400px;width:300px;height:80px" ondragover="event.preventDefault()"
ondrop="event.preventDefault();event.dataTransfer.files[0].text().then(x=>document.title='Got '+x)">drop</div>`)
		}
	}))
	t.Cleanup(site.Close)

	guard, err := scopeguard.Start(scopeguard.Config{UID: own.priv.UID, GID: own.priv.GID, ProxyAddr: netip.MustParseAddrPort("127.0.0.1:8788")})
	if err != nil {
		t.Skipf("no scope guard here: %v", err)
	}
	guard.SetHooks(scopeguard.Hooks{
		Policy: func(o scopeguard.Owner) (*sandbox.EgressPolicy, error) {
			return sandbox.NewEgressPolicy(o.ID(), nil, []string{"203.0.113.10/32"}, nil)
		},
		Recorder: func() scopeguard.Recorder { return nil },
		Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", site.Listener.Addr().String())
		},
		Pace:      func(context.Context, string) error { return nil },
		Hunt:      func(o scopeguard.Owner) int64 { return o.TaskID },
		Part:      func(*http.Request) {},
		AuditPath: func(scopeguard.Owner) string { return "" },
		Refused:   func(scopeguard.Owner, scopeguard.Refusal) {},
	})
	before := scopeGuardFor.Swap(guard)
	t.Cleanup(func() { scopeGuardFor.Store(before) })

	h := r.s.Handler()
	front := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if user := req.Header.Get("X-Test-User"); user != "" {
			signAs(req, user, roleMember, time.Now())
		}
		h.ServeHTTP(w, req)
	}))
	t.Cleanup(front.Close)
	r.url = front.URL
	return r
}

// run is a worker of a new hunt with its browser. end ends the run.
func (r *realBrowsers) run(name string) (b *runBrowser, end func()) {
	r.t.Helper()
	task := r.newTask(r.t, db.TaskCreateOptions{Name: name})
	id, _ := strconv.ParseInt(task.ID, 10, 64)
	return r.worker(name, id)
}

// worker is another run of the same work when the hunt has had one.
func (r *realBrowsers) worker(name string, task int64) (b *runBrowser, end func()) {
	r.t.Helper()
	ri := agent.RunInfo{TaskID: task, IntentID: task * 10}
	ctx, cancel := context.WithCancel(agent.WithRunInfo(context.Background(), ri))
	holder, label := browserRunHolder(ri, "worker")
	row := &db.MCPServer{Name: browserMCPName, Transport: "stdio", Command: "playwright-mcp", Args: encodeJSON([]string{"--headless", "--browser", "chromium"})}
	b = newRunBrowser(ctx, row, r.priv, holder, label)
	r.t.Cleanup(func() {
		if r.t.Failed() {
			r.t.Logf("%s: %+v", name, b.view.Status())
		}
		cancel()
		_ = b.Close()
	})
	return b, cancel
}

// use calls a tool of the browser as the agent does.
func (r *realBrowsers) use(b *runBrowser, tool, args string) string {
	r.t.Helper()
	res, err := b.call(context.Background(), "mcp__browser__browser_"+tool, json.RawMessage(args), nil)
	if err != nil {
		r.t.Fatalf("%s: %v", tool, err)
	}
	return res.Flatten()
}

// saved is what the browsers of b's hunt have written for its agents.
func (r *realBrowsers) saved(b *runBrowser) string {
	r.t.Helper()
	run := b.owner
	run.Browser = false
	dir, err := makeBrowserFiles(b.priv, run)
	if err != nil {
		r.t.Fatal(err)
	}
	var all strings.Builder
	files, _ := filepath.Glob(filepath.Join(dir, "*"))
	for _, f := range files {
		raw, _ := os.ReadFile(f)
		all.Write(raw)
	}
	return all.String()
}

func (r *realBrowsers) request(user, method, path, body string) *http.Request {
	r.t.Helper()
	req, err := http.NewRequest(method, r.url+path, strings.NewReader(body))
	if err != nil {
		r.t.Fatal(err)
	}
	if user != "" {
		req.Header.Set("X-Test-User", user)
	}
	return req
}

func (r *realBrowsers) ask(user, method, path, body string) (int, string) {
	r.t.Helper()
	res, err := http.DefaultClient.Do(r.request(user, method, path, body))
	if err != nil {
		r.t.Fatal(err)
	}
	defer res.Body.Close()
	out, _ := io.ReadAll(res.Body)
	return res.StatusCode, string(out)
}

// must is ask for what has to work.
func (r *realBrowsers) must(user, method, path, body string) string {
	r.t.Helper()
	code, out := r.ask(user, method, path, body)
	if code >= 300 {
		r.t.Fatalf("%s %s as %s: %d %s", method, path, user, code, out)
	}
	return out
}

func (r *realBrowsers) status(user, id string) (st SharedBrowserStatus) {
	r.t.Helper()
	if err := json.Unmarshal([]byte(r.must(user, "GET", "/api/browser/status?id="+id, "")), &st); err != nil {
		r.t.Fatal(err)
	}
	return st
}

// watcher reads a stream until it ends.
type watcher struct {
	mu     sync.Mutex
	frames int
	last   SharedBrowserStatus
	ended  chan struct{}
	cancel context.CancelFunc
}

func (r *realBrowsers) watch(user, id string) *watcher {
	r.t.Helper()
	// The server was made with a context that is over, so that nothing works in the background.
	// A live view ends with it.
	r.s.ctx = r.t.Context()
	ctx, cancel := context.WithCancel(context.Background())
	res, err := http.DefaultClient.Do(r.request(user, "GET", "/api/browser/stream?id="+id, "").WithContext(ctx))
	if err != nil || res.StatusCode != 200 {
		r.t.Fatalf("stream: %v %v", res, err)
	}
	w := &watcher{ended: make(chan struct{}), cancel: cancel}
	r.t.Cleanup(cancel)
	go func() {
		defer close(w.ended)
		defer res.Body.Close()
		sc := bufio.NewScanner(res.Body)
		sc.Buffer(nil, 32<<20)
		for sc.Scan() {
			raw, ok := strings.CutPrefix(sc.Text(), "data: ")
			if !ok {
				continue
			}
			var ev struct {
				Type, Data string
				Status     SharedBrowserStatus
			}
			_ = json.Unmarshal([]byte(raw), &ev)
			w.mu.Lock()
			if ev.Type == "frame" && len(ev.Data) > 100 {
				w.frames++
			} else if ev.Type == "status" {
				w.last = ev.Status
			}
			w.mu.Unlock()
		}
	}()
	return w
}

func (w *watcher) seen() (int, SharedBrowserStatus) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.frames, w.last
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(15 * time.Second); !ok(); time.Sleep(50 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("not within 15 s: %s", what)
		}
	}
}

// typeText is what the page sends for keys.
func typeText(text string) string {
	var ev []map[string]any
	for _, c := range text {
		k := map[string]any{"kind": "key", "key": string(c), "text": string(c), "keyCode": int(strings.ToUpper(string(c))[0])}
		down, up := map[string]any{"type": "keyDown"}, map[string]any{"type": "keyUp"}
		for n, v := range k {
			down[n], up[n] = v, v
		}
		ev = append(ev, down, up)
	}
	b, _ := json.Marshal(map[string]any{"events": ev})
	return string(b)
}

const (
	clickField = `{"events":[{"kind":"mouse","type":"mousePressed","x":0.05,"y":0.05,"button":"left"},{"kind":"mouse","type":"mouseReleased","x":0.05,"y":0.05,"button":"left"}]}`
	pressEnter = `{"events":[{"kind":"key","type":"keyDown","key":"Enter","text":"\r","keyCode":13},{"kind":"key","type":"keyUp","key":"Enter","keyCode":13}]}`
)

func TestRealBrowsersWatchTakeOverAndHandBack(t *testing.T) {
	r := newRealBrowsers(t)
	var logs lockedBuffer
	log.SetOutput(io.MultiWriter(os.Stderr, &logs))
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	a, endA := r.run("Hunt A")
	b, _ := r.run("Hunt B")

	list := func() (items []RunBrowserInfo) {
		var got struct{ Items []RunBrowserInfo }
		if err := json.Unmarshal([]byte(r.must("mona", "GET", "/api/browser/list", "")), &got); err != nil {
			t.Fatal(err)
		}
		return got.Items
	}
	if n := list(); len(n) != 0 {
		t.Errorf("no browser is open, the list has %+v", n)
	}
	if out := r.use(a, "navigate", `{"url":"`+realSite+`/a"}`); !strings.Contains(out, "Page /a") {
		t.Fatalf("the agent opens a page: %s", out)
	}
	r.use(b, "navigate", `{"url":"`+realSite+`/b"}`)
	eventually(t, "both browsers in the list", func() bool {
		l := list()
		return len(l) == 2 && l[0].ID == a.id && l[0].Name == "Hunt A" && l[0].Title == "Page /a" && l[0].URL == realSite+"/a" &&
			strings.Contains(l[0].Agent, "worker") && l[1].ID == b.id && l[1].Name == "Hunt B" && l[1].URL == realSite+"/b"
	})

	// Two people watch the first; the second streams nothing.
	mona, ali := r.watch("mona", a.id), r.watch("ali", a.id)
	for name, w := range map[string]*watcher{"mona": mona, "ali": ali} {
		eventually(t, name+" sees the page", func() bool {
			n, st := w.seen()
			return n > 0 && st.Running && st.Agent != "" && !st.Operator && len(st.Tabs) == 1 && st.Tabs[0].URL == realSite+"/a"
		})
	}
	if b.view.castSess != "" {
		t.Error("the browser nobody watches sends its picture")
	}

	// They see a human check too. The agent's calls go through as before.
	r.use(a, "navigate", `{"url":"`+realSite+`/check"}`)
	eventually(t, "mona sees the human check", func() bool { _, st := mona.seen(); return st.Captcha != nil && st.Captcha.Kind == "reCAPTCHA" })
	if out := r.use(a, "navigate", `{"url":"`+realSite+`/a"}`); !strings.Contains(out, "Page /a") {
		t.Errorf("the agent on a page with a human check: %s", out)
	}
	eventually(t, "the human check is gone", func() bool { _, st := mona.seen(); return st.Captcha == nil })

	// A call of the agent is under way when mona takes over.
	call := make(chan string, 1)
	began := time.Now()
	go func() { call <- r.use(a, "wait_for", `{"time":5}`) }()
	time.Sleep(time.Second)
	r.must("mona", "POST", "/api/browser/control?id="+a.id, `{"action":"take"}`)
	if out := <-call; out != operatorHasBrowser || time.Since(began) > 4*time.Second {
		t.Errorf("the call that was under way: %q after %s", out, time.Since(began))
	}
	if out := r.use(a, "navigate", `{"url":"`+realSite+`/agent"}`); out != operatorHasBrowser {
		t.Errorf("the agent while mona has it: %q", out)
	}
	eventually(t, "ali sees who has it", func() bool { _, st := ali.seen(); return st.Operator && st.OperatorName == "mona" })
	for _, c := range [][2]string{{"control", `{"action":"take"}`}, {"control", `{"action":"release"}`}, {"control", `{"action":"goto","target":"` + realSite + `/ali"}`}, {"input", clickField}} {
		if code, out := r.ask("ali", "POST", "/api/browser/"+c[0]+"?id="+a.id, c[1]); code != 409 || !strings.Contains(out, "mona has control") {
			t.Errorf("ali, %s: %d %s", c[1], code, out)
		}
	}
	if code, _ := r.ask("ali", "POST", "/api/browser/input?id="+a.id, `{"events":[{"kind":"mouse","type":"mouseMoved","x":0.5,"y":0.5}]}`); code != 204 {
		t.Errorf("ali's pointer over the picture: %d", code)
	}

	// The keyboard, the address bar and the tabs are mona's.
	r.must("mona", "POST", "/api/browser/input?id="+a.id, clickField)
	r.must("mona", "POST", "/api/browser/input?id="+a.id, typeText("my secret 7"))
	eventually(t, "the site has what mona typed", func() bool { r.mu.Lock(); defer r.mu.Unlock(); return r.typed == "my secret 7" })
	time.Sleep(time.Until(began.Add(7 * time.Second))) // Playwright's end of the call would save the page as it is now
	r.must("mona", "POST", "/api/browser/input?id="+a.id, pressEnter)
	eventually(t, "mona's form is sent", func() bool { return r.status("mona", a.id).Tabs[0].URL == realSite+"/sent" })
	if out := r.use(b, "navigate", `{"url":"`+realSite+`/b2"}`); !strings.Contains(out, "Page /b2") {
		t.Errorf("the other hunt's agent: %s", out)
	}

	mate, endMate := r.worker("Hunt A, another worker", a.owner.TaskID)
	r.use(mate, "navigate", `{"url":"`+realSite+`/mate"}`)
	code, out := r.ask("mona", "POST", "/api/browser/control?id="+a.id, `{"action":"goto","target":"http://`+outsideHost+`/x"}`)
	if code != 409 || !strings.Contains(out, outsideHost+" was not opened") {
		t.Errorf("a host outside the scope: %d %s", code, out)
	}
	time.Sleep(time.Second) // for the icon that Chromium asks for by itself
	if out := r.use(mate, "snapshot", `{}`); !strings.Contains(out, "/mate") || strings.Contains(out, outsideHost) {
		t.Errorf("another agent of the hunt reads what mona typed: %s", out)
	}
	endMate()
	for _, u := range []string{"file:///etc/passwd", "chrome://version", "data:text/html,x", "javascript:alert(1)"} {
		if code, out := r.ask("mona", "POST", "/api/browser/control?id="+a.id, `{"action":"goto","target":"`+u+`"}`); code != 409 || !strings.Contains(out, "only http and https") {
			t.Errorf("%s: %d %s", u, code, out)
		}
	}
	r.must("mona", "POST", "/api/browser/control?id="+a.id, `{"action":"goto","target":"203.0.113.10/refused"}`) // https, which the site does not speak
	r.must("mona", "POST", "/api/browser/control?id="+a.id, `{"action":"new_tab","target":"`+realSite+`/second"}`)
	eventually(t, "the new tab is in view", func() bool {
		st := r.status("mona", a.id)
		return len(st.Tabs) == 2 && st.Tabs[1].ID == st.Viewed && st.Tabs[1].Title == "Page /second"
	})
	r.must("mona", "POST", "/api/browser/input?id="+a.id, clickField)
	r.must("mona", "POST", "/api/browser/input?id="+a.id, typeText("tab two"))
	eventually(t, "typing in the new tab", func() bool { r.mu.Lock(); defer r.mu.Unlock(); return r.typed == "tab two" })
	first := r.status("mona", a.id).Tabs[0].ID
	n, _ := mona.seen()
	r.must("mona", "POST", "/api/browser/control?id="+a.id, `{"action":"select_tab","target":"`+first+`"}`)
	eventually(t, "a picture of the first tab", func() bool { m, st := mona.seen(); return m > n && st.Viewed == first })
	r.must("mona", "POST", "/api/browser/control?id="+a.id, `{"action":"goto","target":"`+realSite+`/signed-in"}`)

	// Hand back: the agent goes on in the same browser and hears nothing of what mona was refused.
	r.must("mona", "POST", "/api/browser/control?id="+a.id, `{"action":"release"}`)
	snapshot := r.use(a, "snapshot", `{}`)
	if !strings.Contains(snapshot, "/signed-in") || !strings.Contains(snapshot, "/second") || strings.Contains(snapshot, outsideHost) {
		t.Errorf("the agent after the hand-back: %s", snapshot)
	}
	// Playwright has kept nothing of what she typed, only which pages she opened.
	if out := r.saved(a); !strings.Contains(out, "textbox") || strings.Contains(out, "secret") || strings.Contains(out, outsideHost) {
		t.Errorf("the files for the agent: %s", out)
	}
	if out := r.use(a, "network_requests", `{"all":true,"static":true}`); !strings.Contains(out, "/sent") || strings.Contains(out, "/typed") {
		t.Errorf("the requests that the agent sees: %s", out)
	}
	for i := range 30 {
		if out := r.use(a, "network_request", fmt.Sprintf(`{"index":%d,"part":"request-body"}`, i+1)); strings.Contains(out, "secret") {
			t.Errorf("the agent reads what mona typed: %s", out)
		}
	}
	if out := r.use(a, "navigate", `{"url":"http://`+outsideHost+`/y"}`); !strings.Contains(out, outsideHost+" is out of scope") {
		t.Errorf("the agent's own refusal: %s", out)
	}

	// Nobody without a session gets anything.
	for _, c := range [][3]string{{"GET", "list", ""}, {"GET", "status", ""}, {"GET", "stream", ""}, {"POST", "control", `{"action":"take"}`}, {"POST", "input", clickField}} {
		if code, out := r.ask("", c[0], "/api/browser/"+c[1]+"?id="+a.id, c[2]); code != 401 {
			t.Errorf("a stranger, %s: %d %s", c[1], code, out)
		}
	}

	// The run ends while two people watch.
	dir := a.proc.dir
	endA()
	for name, w := range map[string]*watcher{"mona": mona, "ali": ali} {
		select {
		case <-w.ended:
		case <-time.After(15 * time.Second):
			t.Errorf("%s's stream goes on after the run", name)
		}
	}
	if code, out := r.ask("mona", "GET", "/api/browser/status?id="+a.id, ""); code != 404 || !strings.Contains(out, "this browser has ended") {
		t.Errorf("the ended browser: %d %s", code, out)
	}
	if l := list(); len(l) != 1 || l[0].ID != b.id {
		t.Errorf("the list after the end: %+v", l)
	}
	eventually(t, "nothing of the browser is left", func() bool { _, err := os.Stat(dir); return os.IsNotExist(err) && len(browserPlaces()) == 1 })
	if s := logs.String(); strings.Contains(s, "secret") || strings.Contains(s, "tab two") {
		t.Errorf("the log has what mona typed: %s", s)
	}
}

// The browser works where the shell of its run works. It takes a file from there, for
// example a session to sign in with, and what the run asks it to save is there for the
// run's file tools.
func TestRealBrowserWorksInTheFolderOfItsRun(t *testing.T) {
	r := newRealBrowsers(t)
	b, _ := r.run("Hunt A")
	dir := runWorkDir(agent.RunInfoFrom(b.ctx))
	if !strings.HasSuffix(dir, fmt.Sprintf("/tasks/%d/i%d", b.owner.TaskID, b.owner.TaskID*10)) {
		t.Fatalf("the run works in %q", dir)
	}
	mine := filepath.Join(dir, "session.txt")
	if err := os.WriteFile(mine, []byte("the session"), 0o660); err != nil {
		t.Fatal(err)
	}
	r.use(b, "navigate", `{"url":"`+realSite+`/drop"}`)
	if out := r.use(b, "drop", `{"target":"#zone","paths":["`+mine+`"]}`); strings.Contains(out, "Error") {
		t.Errorf("a file of the run: %s", out)
	}
	eventually(t, "the page has the file", func() bool {
		return strings.Contains(r.use(b, "evaluate", `{"function":"() => document.title"}`), "Got the session")
	})
	out := r.use(b, "take_screenshot", `{"filename":"shot.png"}`)
	st, err := os.Stat(filepath.Join(dir, "shot.png"))
	if err != nil {
		t.Fatalf("the picture is not in the folder of the run: %v\n%s", err, out)
	}
	run := b.owner
	run.Browser = false
	group, _ := run.UID()
	if sys := st.Sys().(*syscall.Stat_t); sys.Gid != group || st.Mode().Perm()&0o040 == 0 {
		t.Errorf("the run (%d) cannot read the picture: %v, group %d", group, st.Mode(), sys.Gid)
	}
	// Another hunt's files stay shut.
	c, _ := r.run("Hunt B")
	r.use(c, "navigate", `{"url":"`+realSite+`/drop"}`)
	if out := r.use(c, "drop", `{"target":"#zone","paths":["`+mine+`"]}`); !strings.Contains(out, "Error") {
		t.Errorf("a file of another hunt: %s", out)
	}
	if out := r.use(c, "evaluate", `{"function":"() => document.title"}`); strings.Contains(out, "Got") {
		t.Errorf("the page has a file of another hunt: %s", out)
	}
}

// The debug connection is the engine's alone, and Playwright's browser is the one it
// would have started itself.
func TestRealBrowserHasNoDoorForOthers(t *testing.T) {
	r := newRealBrowsers(t)
	a, _ := r.run("Hunt A")
	r.use(a, "navigate", `{"url":"`+realSite+`/a"}`)
	eventually(t, "the live view", a.view.Running)

	chromium, err := findChromium()
	if err != nil {
		t.Fatal(err)
	}
	var found int
	procs, _ := os.ReadDir("/proc")
	for _, p := range procs {
		cmd, _ := os.ReadFile("/proc/" + p.Name() + "/cmdline")
		switch args := strings.Split(string(cmd), "\x00"); {
		case args[0] == filepath.Join(a.proc.dir, browserShim):
			t.Errorf("the engine's program is still there in place of Chromium: %q", args)
		case args[0] == chromium && !strings.Contains(string(cmd), "--type="):
			found++
			if !slices.Contains(args, "--remote-debugging-pipe") || strings.Contains(string(cmd), "--remote-debugging-port") {
				t.Errorf("Chromium was started as %q", args)
			}
		}
	}
	if found != 1 {
		t.Errorf("%d Chromium processes", found)
	}
	for _, f := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		table, _ := os.ReadFile(f)
		for line := range strings.Lines(string(table)) {
			if v := strings.Fields(line); len(v) > 7 && v[3] == "0A" && v[7] == strconv.Itoa(int(a.priv.UID)) {
				t.Errorf("the browser listens: %s", line)
			}
		}
	}
	own := &ownedRuns{t: t, priv: r.priv}
	for _, o := range []scopeguard.Owner{{TaskID: a.owner.TaskID}, {TaskID: a.owner.TaskID + 1}, {TaskID: a.owner.TaskID + 1, Browser: true}} {
		if out, err := own.sh(own.of(o, 20900, 0), "ls "+a.proc.dir+" "+a.proc.dir+"/"+browserSocket); err == nil {
			t.Errorf("%+v can look into the browser's folder: %s", o, out)
		}
	}
}

// Closing the browser is no end of the run: the next call opens another, and who
// watches goes on watching.
func TestRealBrowserOpenedAgainIsInViewAgain(t *testing.T) {
	r := newRealBrowsers(t)
	a, _ := r.run("Hunt A")
	r.use(a, "navigate", `{"url":"`+realSite+`/a"}`)
	eventually(t, "the live view", a.view.Running)
	w := r.watch("mona", a.id)
	eventually(t, "a picture", func() bool { n, _ := w.seen(); return n > 0 })
	r.use(a, "close", `{}`)
	eventually(t, "the end of the first browser", func() bool { _, st := w.seen(); return !st.Running })
	n, _ := w.seen()
	r.use(a, "navigate", `{"url":"`+realSite+`/again"}`)
	eventually(t, "a picture of the second", func() bool {
		m, st := w.seen()
		return m > n && st.Running && len(st.Tabs) == 1 && st.Tabs[0].URL == realSite+"/again"
	})

	// A person closes the last tab. The agent opens the next one.
	closeTab := func() {
		r.must("mona", "POST", "/api/browser/control?id="+a.id, `{"action":"close_tab"}`)
		eventually(t, "no tab", func() bool { _, st := w.seen(); return st.Running && len(st.Tabs) == 0 })
	}
	closeTab()
	r.must("mona", "POST", "/api/browser/control?id="+a.id, `{"action":"new_tab","target":"`+realSite+`/mona"}`)
	eventually(t, "mona's tab", func() bool { _, st := w.seen(); return len(st.Tabs) == 1 && st.Tabs[0].Title == "Page /mona" })
	closeTab()
	r.must("mona", "POST", "/api/browser/control?id="+a.id, `{"action":"release"}`)
	if out := r.use(a, "navigate", `{"url":"`+realSite+`/after"}`); !strings.Contains(out, "Page /after") {
		t.Errorf("the agent after its last tab was closed: %s", out)
	}

	w.cancel()
	eventually(t, "no picture is made when nobody watches", func() bool {
		a.view.castMu.Lock()
		defer a.view.castMu.Unlock()
		a.view.mu.Lock()
		defer a.view.mu.Unlock()
		return a.view.castSess == "" && len(a.view.subs) == 0
	})
}

// An agent that asks a person to sign in finds the page as the person left it.
func TestRealBrowserWaitsForTheAnswer(t *testing.T) {
	r := newRealBrowsers(t)
	a, end := r.run("Hunt A")
	r.use(a, "navigate", `{"url":"`+realSite+`/sign-in"}`)
	eventually(t, "the live view", a.view.Running)
	if !runBrowserAsks(a.holder) {
		t.Fatal("the question is not about the open page")
	}
	w := r.watch("mona", a.id)
	end()
	eventually(t, "the run is over", func() bool { return len(waitingBrowsers()) == 1 })
	r.must("mona", "POST", "/api/browser/input?id="+a.id, clickField)
	r.must("mona", "POST", "/api/browser/input?id="+a.id, typeText("7 7"))
	eventually(t, "what mona typed", func() bool { r.mu.Lock(); defer r.mu.Unlock(); return r.typed == "7 7" })
	r.must("mona", "POST", "/api/browser/control?id="+a.id, `{"action":"release"}`)
	if out := r.use(a, "snapshot", `{}`); !strings.Contains(out, "this run is over") {
		t.Errorf("the run that is over: %s", out)
	}

	again, end := r.worker("Hunt A", a.owner.TaskID)
	if out := r.use(again, "snapshot", `{}`); !strings.Contains(out, "/sign-in") || !strings.Contains(out, "7 7") {
		t.Errorf("the page after the answer: %s", out)
	}
	_ = a.Close()
	eventually(t, "mona sees the agent at work", func() bool { _, st := w.seen(); return st.Running && st.Agent == again.label && !st.Operator })
	end()
	select {
	case <-w.ended:
	case <-time.After(15 * time.Second):
		t.Error("the browser goes on after the second run")
	}
	eventually(t, "nothing is open", func() bool { return len(browserPlaces()) == 0 && runBrowserByID(a.id) == nil })
}
