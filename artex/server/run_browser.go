package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/scopeguard"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/mcp"
	actool "github.com/Autumn-27/norma/tool"
)

// The browser of one agent run, for hunts and behind the scope guard: Playwright MCP with a
// browser that belongs to the run alone. It starts with the first call, so a run
// that opens no page costs no process, and ends with the run, after a call that
// does not come back, or when it is not used for a while.

const (
	// envMaxBrowsers limits the browsers of all runs together.
	envMaxBrowsers     = "ARTEX_MAX_BROWSERS"
	defaultMaxBrowsers = 6
	// browserMaxResult is what one call may cost the agent's context, in bytes.
	browserMaxResult = 16000
	// browserMaxView is the part of it for the page as it looks after an action.
	browserMaxView = 6000
	// browserTagBase is added to a counter for the supplementary group that marks
	// the processes of one browser. No account has a group that high.
	browserTagBase = 1 << 30
	// browserDirPrefix names the private directories of the browsers under the
	// temp directory.
	browserDirPrefix = "artex-browser-"
)

var (
	browserCallLimit  = 60 * time.Second
	browserStartLimit = 45 * time.Second
	browserWaitLimit  = 60 * time.Second // for a free place
	browserIdleLimit  = 5 * time.Minute
)

// runBrowserTools are the tools of Playwright MCP an agent gets. Not among them:
// browser_run_code_unsafe and browser_route, which can send or change requests
// outside the page and so make up the headers the scope guard relies on
// (scopeguard/parts.go), and what reads or writes files.
var runBrowserTools = nameSetOf(
	"browser_navigate", "browser_navigate_back", "browser_snapshot", "browser_find", "browser_click", "browser_type",
	"browser_fill_form", "browser_select_option", "browser_press_key", "browser_evaluate", "browser_console_messages",
	"browser_network_requests", "browser_network_request", "browser_handle_dialog", "browser_tabs", "browser_wait_for",
	"browser_cookie_set",
)

// runBrowserDropped are parameters an agent has no use for: files it cannot
// read, and words for a person who approves each click.
var runBrowserDropped = []string{"filename", "element", "boxes", "modifiers", "doubleClick", "button"}

// browserShowsPage are the tools whose answer ends with the page as it is now.
// Playwright MCP itself writes that to a file, which the agent cannot read.
var browserShowsPage = nameSetOf(
	"browser_navigate", "browser_navigate_back", "browser_click", "browser_type", "browser_press_key",
	"browser_select_option", "browser_handle_dialog", "browser_wait_for",
)

func nameSetOf(names ...string) map[string]bool {
	m := make(map[string]bool, len(names))
	for _, n := range names {
		m[n] = true
	}
	return m
}

// usesRunBrowser reports whether m is the browser server and each run gets its own.
func usesRunBrowser(m *db.MCPServer) bool {
	return isSharedBrowserMCP(m) && !sandboxBlocksStdioMCP(m) && (agent.NetworkGuarded() || agent.HuntingRulesOn())
}

// browserPlaces holds one token per running browser.
var browserPlaces = sync.OnceValue(func() chan struct{} {
	n, err := strconv.Atoi(strings.TrimSpace(os.Getenv(envMaxBrowsers)))
	if err != nil || n < 1 {
		n = defaultMaxBrowsers
	}
	return make(chan struct{}, n)
})

var browserCount atomic.Uint32

type runBrowser struct {
	m      *db.MCPServer
	priv   ExecPrivilege
	owner  scopeguard.Owner
	ctx    context.Context // ends with the run
	cancel context.CancelFunc

	mu     sync.Mutex // one call at a time
	proc   *browserProc
	lost   string          // why the browser before this one ended
	noted  time.Time       // refusals up to here were reported
	told   map[string]bool // hosts reported as refused in the background
	closed bool
}

type browserProc struct {
	cl    mcpClient
	tools map[string]actool.CoreTool
	dir   string
	tag   uint32
	idle  *time.Timer
}

// newRunBrowser prepares the browser of the run in ctx without starting it.
func newRunBrowser(ctx context.Context, m *db.MCPServer, priv ExecPrivilege) *runBrowser {
	b := &runBrowser{m: m, owner: guardOwner(agent.RunInfoFrom(ctx)), noted: time.Now(), told: map[string]bool{}}
	b.owner.Browser = true
	b.priv = priv.forOwner(b.owner)
	b.ctx, b.cancel = context.WithCancel(ctx)
	context.AfterFunc(b.ctx, func() { _ = b.Close() })
	return b
}

// browserToolList is what Playwright MCP offers, asked for once per command line.
var browserToolList struct {
	sync.Mutex
	key   string
	tools []actool.CoreTool
}

// Tools lists the tools. Only the first run after the engine's start has to
// start the server for it.
func (b *runBrowser) Tools(ctx context.Context) ([]actool.CoreTool, error) {
	key := b.m.Command + " " + string(b.m.Args)
	l := &browserToolList
	l.Lock()
	defer l.Unlock()
	if l.key != key {
		b.mu.Lock()
		p, err := b.running(ctx)
		b.mu.Unlock()
		if err != nil {
			return nil, err
		}
		l.key, l.tools = key, nil
		for _, name := range slices.Sorted(maps.Keys(p.tools)) {
			t := p.tools[name]
			l.tools = append(l.tools, agent.DecorateTool(t, t.Description(), slimBrowserSchema(t.InputSchema())))
		}
		b.mu.Lock()
		b.stop()
		b.mu.Unlock()
	}
	out := make([]actool.CoreTool, len(l.tools))
	for i, t := range l.tools {
		out[i] = &runBrowserTool{CoreTool: t, b: b}
	}
	return out, nil
}

// slimBrowserSchema is a copy of schema without the parameters in runBrowserDropped.
func slimBrowserSchema(schema map[string]any) map[string]any {
	raw, _ := json.Marshal(schema)
	var out map[string]any
	if json.Unmarshal(raw, &out) != nil {
		return schema
	}
	delete(out, "$schema")
	var slim func(v any)
	slim = func(v any) {
		o, ok := v.(map[string]any)
		if !ok {
			return
		}
		if props, ok := o["properties"].(map[string]any); ok {
			for _, k := range runBrowserDropped {
				delete(props, k)
			}
			for _, p := range props {
				slim(p)
			}
		}
		slim(o["items"])
	}
	slim(out)
	return out
}

// browserConsoleFile is Playwright MCP's note on a file the agent cannot read.
var browserConsoleFile = regexp.MustCompile(`(?m)(^### Events\n)?^- New console entries: .*\n?`)

type runBrowserTool struct {
	actool.CoreTool
	b *runBrowser
}

func (t *runBrowserTool) Call(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	return t.b.call(ctx, t.Name(), in, tc)
}

func (b *runBrowser) call(ctx context.Context, name string, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	defer context.AfterFunc(b.ctx, cancel)()
	fresh := ""
	if b.proc == nil && b.lost != "" {
		fresh = "[Browser] This is a new, empty browser: the one before it " + b.lost + ". Sign in again.\n"
	}
	p, err := b.running(ctx)
	if err != nil {
		return actool.Errorf("The browser could not be used: " + err.Error()), nil
	}
	p.idle.Stop()
	callCtx, done := context.WithTimeout(ctx, browserCallLimit)
	res, err := p.tools[name].Call(callCtx, in, tc)
	prefix := mcp.ToolName(b.m.Name, "")
	if snapshot := p.tools[prefix+"browser_snapshot"]; snapshot != nil && err == nil && !res.IsError && browserShowsPage[strings.TrimPrefix(name, prefix)] {
		// It has nothing to show while a dialog is open; the answer says so already.
		if page, err := snapshot.Call(callCtx, json.RawMessage("{}"), tc); err == nil && !page.IsError {
			res.Content = actool.Text(joinView(resultText(res), resultText(page))).Content
		}
	}
	late := callCtx.Err() != nil && ctx.Err() == nil
	done()
	if gone := !late && ctx.Err() == nil && (err != nil || res.IsError) && !p.answers(ctx); gone {
		b.lost = "ended unexpectedly"
		b.stop()
		res, err = actool.Errorf("The browser ended unexpectedly, for example because the page used too much memory. The next call starts a new, empty one."), nil
	} else if late {
		b.lost = "did not answer and was closed"
		b.stop()
		res = actool.Errorf(fmt.Sprintf("The page did not answer within %.0f seconds, so its browser was closed. The next call starts a new, empty one. Do not open or run the same thing again.", browserCallLimit.Seconds()))
	} else {
		p.idle.Reset(browserIdleLimit)
	}
	res.Content = b.fit(fresh, res.Content)
	return res, err
}

func resultText(r actool.Result) string {
	var text strings.Builder
	for _, c := range r.Content {
		text.WriteString(c.Text)
	}
	return text.String()
}

// joinView puts the page as it is now behind an action's own result.
func joinView(result, view string) string {
	for _, section := range []string{"### Open tabs", "### Page"} {
		if i := strings.Index(result, section); i >= 0 {
			result = result[:i] // the view has the same section, only newer
		}
	}
	if result = strings.TrimSpace(result); result != "" {
		result += "\n"
	}
	if len(view) > browserMaxView {
		view = strings.ToValidUTF8(view[:browserMaxView], "") + "\n[The page goes on. Find an element with browser_find, or read a part with browser_snapshot and a target.]"
	}
	return result + view
}

// fit shortens a long answer and adds what the scope guard refused meanwhile.
func (b *runBrowser) fit(before string, in []llm.ContentBlock) []llm.ContentBlock {
	out := before + browserConsoleFile.ReplaceAllString(resultText(actool.Result{Content: in}), "")
	if len(out) > browserMaxResult {
		out = strings.ToValidUTF8(out[:browserMaxResult], "") + fmt.Sprintf("\n[%d more bytes are left out. Read one part with browser_find, with browser_snapshot and a target or depth, or with browser_evaluate.]", len(out)-browserMaxResult)
	}
	if g := scopeGuardFor.Load(); g != nil {
		since := b.noted
		b.noted = time.Now()
		out += browserRefusals(g.Refusals(b.owner, since), b.told)
	}
	return actool.Text(out).Content
}

// browserOwnHosts are hosts Chromium asks for itself, for its form filling and
// updates. They are refused like others, and are no news of the page.
var browserOwnHosts = nameSetOf(
	"content-autofill.googleapis.com", "redirector.gvt1.com", "update.googleapis.com", "clients2.google.com",
	"clients2.googleusercontent.com", "optimizationguide-pa.googleapis.com", "accounts.google.com", "connectivitycheck.gstatic.com",
)

// browserRefusals is the note on refused hosts. One that a page asked by itself
// is named once per run: most sites call the same trackers on every page.
func browserRefusals(rs []scopeguard.Refusal, told map[string]bool) string {
	var opened []scopeguard.Refusal
	var asked []string
	for _, r := range rs {
		if !r.Background {
			opened = append(opened, r)
		}
	}
	for _, r := range rs {
		if r.Background && !r.Unchecked && !browserOwnHosts[r.Host] && !told[r.Host] && len(told) < 200 {
			told[r.Host] = true
			asked = append(asked, r.Host)
		}
	}
	note := refusalNote(opened)
	if len(asked) > 0 {
		if n := len(asked); n > 15 {
			asked = append(asked[:15], fmt.Sprintf("and %d more", n-15))
		}
		note += "\n[Scope guard] The page itself asked hosts out of scope for more than scripts, styles, fonts and images. Refused, nothing was sent: " + strings.Join(asked, ", ") + "."
	}
	return note
}

// running returns the browser, started when there is none. The caller holds b.mu.
func (b *runBrowser) running(ctx context.Context) (*browserProc, error) {
	if b.closed || b.ctx.Err() != nil {
		return nil, errors.New("this run is over")
	}
	if b.proc != nil {
		return b.proc, nil
	}
	places := browserPlaces()
	wait := time.NewTimer(browserWaitLimit)
	defer wait.Stop()
	select {
	case places <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-wait.C:
		return nil, fmt.Errorf("all %d browsers are in use by other workers. Go on without one and try again later", cap(places))
	}
	p, err := b.start(ctx)
	if err != nil {
		<-places
		log.Printf("[browser] start for %s: %v", b.owner.ID(), err)
		return nil, err
	}
	p.idle = time.AfterFunc(browserIdleLimit, func() {
		b.mu.Lock()
		defer b.mu.Unlock()
		if b.proc == p {
			b.lost = fmt.Sprintf("was closed after %.0f minutes without a call", browserIdleLimit.Minutes())
			b.stop()
		}
	})
	b.proc = p
	return p, nil
}

// browserInit runs before the scripts of every page. A dialog would hold up the
// page until somebody answers it; the line in the console is also the proof
// that a payload ran.
const browserInit = `(() => {
  const say = console.log.bind(console);
  window.alert = m => say('[alert] ' + JSON.stringify(String(m)) + ' ran in origin ' + self.origin + ' at ' + location.href);
  window.print = () => say('[print] at ' + location.href);
})();
`

func (b *runBrowser) start(ctx context.Context) (_ *browserProc, err error) {
	p := &browserProc{tag: browserTagBase + browserCount.Add(1)}
	defer func() {
		if err != nil {
			p.end()
		}
	}()
	// Root owns the directory and only this run's browsers are in its group: the
	// shell commands of the agents run as the same user and could otherwise plant
	// a program or a profile that then runs with a browser's network.
	if p.dir, err = os.MkdirTemp("", browserDirPrefix); err != nil {
		return nil, err
	}
	home := filepath.Join(p.dir, "home")
	for _, d := range []string{p.dir, home} {
		if err = os.MkdirAll(d, 0o770); err != nil {
			return nil, err
		}
	}
	env, args := jsonStrMap(b.m.Env), jsonStrSlice(b.m.Args)
	script, config := filepath.Join(p.dir, "init.js"), filepath.Join(p.dir, "config.json")
	launch := []string{"--js-flags=--max-old-space-size=512", "--renderer-process-limit=4"}
	if ca := env["NODE_EXTRA_CA_CERTS"]; ca != "" {
		// The recording proxy's certificates count as valid. With mere tolerance
		// for bad ones a page gets no service worker and strict sites do not open.
		if pin, err := certSPKIHash(ca); err == nil {
			launch = append(launch, "--ignore-certificate-errors-spki-list="+pin)
		}
	}
	conf, _ := json.Marshal(map[string]any{
		"browser": map[string]any{
			"isolated":       true,
			"launchOptions":  map[string]any{"args": launch},
			"contextOptions": map[string]any{"ignoreHTTPSErrors": true, "acceptDownloads": false},
			"initScript":     []string{script},
		},
		"capabilities": []string{"core", "storage"},
		"webmcp":       false, // tools a page offers are the target's words
		"outputDir":    filepath.Join(home, "out"),
		"codegen":      "none",
		"snapshot":     map[string]any{"mode": "none"},
		"timeouts":     map[string]any{"navigation": 30000},
	})
	if err = errors.Join(os.WriteFile(script, []byte(browserInit), 0o640), os.WriteFile(config, conf, 0o640)); err != nil {
		return nil, err
	}
	if err = shareBrowserDir(b.priv, p.dir); err != nil {
		return nil, err
	}
	if g := scopeGuardFor.Load(); g != nil && !hasBrowserFlag(args, "--proxy-server") {
		args = append(args, "--proxy-server", "http://"+g.ProxyAddr().String())
	}
	args = append([]string{"-C", home, "HOME=" + home, "TMPDIR=" + home, "XDG_CACHE_HOME=" + home, "XDG_CONFIG_HOME=" + home, b.m.Command}, args...)
	priv := b.priv
	priv.Tag = p.tag
	command, args, err := execDropCommand(priv, "env", append(args, "--config", config))
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, browserStartLimit)
	defer cancel()
	cl, err := mcp.NewStdioClient(ctx, b.m.Name, command, withExecKeep(b.priv, env), args...)
	if err != nil {
		return nil, fmt.Errorf("start the browser server: %w", err)
	}
	p.cl = cl
	ts, err := cl.Tools(ctx)
	if err != nil {
		return nil, fmt.Errorf("list the browser's tools: %w", err)
	}
	p.tools = map[string]actool.CoreTool{}
	prefix := mcp.ToolName(b.m.Name, "")
	for _, t := range ts {
		if runBrowserTools[strings.TrimPrefix(t.Name(), prefix)] {
			p.tools[t.Name()] = t
		}
	}
	if len(p.tools) == 0 {
		return nil, errors.New("the browser server offers no tool this engine knows")
	}
	return p, nil
}

// answers reports whether the browser server is still there.
func (p *browserProc) answers(ctx context.Context) bool {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	_, err := p.cl.Tools(ctx)
	return err == nil
}

func hasBrowserFlag(args []string, flag string) bool {
	for _, a := range args {
		if a == flag || strings.HasPrefix(a, flag+"=") {
			return true
		}
	}
	return false
}

// end stops every process of the browser and removes its files.
func (p *browserProc) end() {
	if p.idle != nil {
		p.idle.Stop()
	}
	if p.cl != nil {
		_ = p.cl.Close()
	}
	killTagged(p.tag)
	if p.dir != "" {
		if err := os.RemoveAll(p.dir); err != nil {
			log.Printf("[browser] remove %s: %v", p.dir, err)
		}
	}
}

// stop ends the browser, if there is one. The caller holds b.mu.
func (b *runBrowser) stop() {
	if b.proc != nil {
		b.proc.end()
		b.proc = nil
		<-browserPlaces()
	}
}

// Close ends the browser with its run.
func (b *runBrowser) Close() error {
	b.cancel() // a call that still runs returns
	b.mu.Lock()
	defer b.mu.Unlock()
	b.closed = true
	b.stop()
	return nil
}

var _ io.Closer = (*runBrowser)(nil)

// removeLeftBrowserDirs removes what the browsers of an engine that crashed left.
func removeLeftBrowserDirs() {
	dirs, _ := filepath.Glob(filepath.Join(os.TempDir(), browserDirPrefix+"*"))
	for _, d := range dirs {
		_ = os.RemoveAll(d)
	}
}
