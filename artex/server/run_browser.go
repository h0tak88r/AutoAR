package server

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/scopeguard"
	"github.com/Autumn-27/norma/mcp"
	actool "github.com/Autumn-27/norma/tool"
)

// The browser of one agent run behind the scope guard: Playwright MCP as the original
// starts it for a run, with a user of its own that the guard knows. It starts with the
// first call, so a run that opens no page costs no process, and ends with the run, after
// a call that does not come back, or when it is not used for a while.

const (
	// envMaxBrowsers limits the browsers of all runs together.
	envMaxBrowsers     = "ARTEX_MAX_BROWSERS"
	defaultMaxBrowsers = 6
	// browserMaxFiles is what the snapshots, screenshots and downloads of a run may
	// take on disk; the oldest go first.
	browserMaxFiles = 200 << 20
	// browserTagBase is added to a counter for the supplementary group that marks
	// the processes of one browser. No account has a group that high.
	browserTagBase = 1 << 30
	// browserDirPrefix names the private directories of the browsers under the
	// temp directory.
	browserDirPrefix = "artex-browser-"
)

var (
	browserCallLimit  = 3 * time.Minute // Playwright itself gives up on a page after one
	browserStartLimit = 45 * time.Second
	browserWaitLimit  = 60 * time.Second // for a free place
	browserIdleLimit  = 15 * time.Minute
	browserAskLimit   = personWait // as long as the question the browser is open for
)

// runBrowserWithheld is the only tool of Playwright MCP a run does not get. It runs
// code beside the page, which can make up the headers the scope guard goes by
// (scopeguard/parts.go). The engine runs its own two programs with it (autoar_signin.go).
const runBrowserWithheld = "browser_run_code_unsafe"

func nameSetOf(names ...string) map[string]bool {
	m := make(map[string]bool, len(names))
	for _, n := range names {
		m[n] = true
	}
	return m
}

// usesRunBrowser reports whether m is the browser server and each run gets its own.
func usesRunBrowser(m *db.MCPServer) bool {
	return isSharedBrowserMCP(m) && !sandboxBlocksStdioMCP(m) && agent.NetworkGuarded()
}

// runsOwnBrowsers reports whether the server named "browser" is that one. An admin may
// have entered another under the name.
func (s *Server) runsOwnBrowsers() bool {
	list, err := s.m.PG().ListMCP()
	return err == nil && slices.ContainsFunc(list, func(m *db.MCPServer) bool { return m.Name == browserMCPName && usesRunBrowser(m) })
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

var errBrowserTaken = errors.New("a person has taken over the browser")

type runBrowser struct {
	m      *db.MCPServer
	priv   ExecPrivilege
	owner  scopeguard.Owner
	ctx    context.Context // ends with the run
	cancel context.CancelFunc

	// For the page Browser (run_browser_view.go).
	id, holder, label string
	created           time.Time
	view              *sharedBrowser
	endView           context.CancelFunc
	asked             bool                 // its agent has asked a person something
	waits             time.Time            // since when it waits for the answer, its run being over
	typed             map[string]time.Time // hosts that people typed in other browsers of the hunt

	mu     sync.Mutex // one call at a time
	proc   *browserProc
	lost   string          // why the browser before this one ended
	as     *usedAs         // the saved sign-in that a new one starts with (autoar_signin.go)
	noted  time.Time       // refusals up to here were reported
	told   map[string]bool // hosts reported as refused in the background
	closed bool
}

type browserProc struct {
	cl     mcpClient
	tools  map[string]actool.CoreTool
	code   actool.CoreTool // runBrowserWithheld, for the engine's own programs
	saving atomic.Bool     // one of them runs for the person who has the browser
	dir    string
	tag    uint32
	idle   *time.Timer
	unlink func() // lets go of the pipes that the live view uses
}

// newRunBrowser prepares the browser of the run in ctx without starting it. holder and
// label name the run (browserRunHolder).
func newRunBrowser(ctx context.Context, m *db.MCPServer, priv ExecPrivilege, holder, label string) *runBrowser {
	now := time.Now()
	label = strings.Replace(label, "task ", "hunt ", 1) // the word of the pages, which alone show it
	b := &runBrowser{m: m, owner: guardOwner(agent.RunInfoFrom(ctx)), id: rand.Text(), holder: holder, label: label, created: now,
		noted: now, told: map[string]bool{}, typed: map[string]time.Time{}}
	b.owner.Browser = true
	b.priv = priv.forOwner(b.owner)
	b.ctx, b.cancel = context.WithCancel(ctx)
	if !b.goOn() {
		var viewCtx context.Context
		viewCtx, b.endView = context.WithCancel(context.WithoutCancel(ctx))
		b.view = newSharedBrowser(viewCtx, sharedBrowserConfig{OfRun: true})
	}
	b.register()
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
			l.tools = append(l.tools, p.tools[name])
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
	// The page is a person's from the moment they take over.
	callCtx, take := context.WithCancelCause(ctx)
	defer b.view.onTakeOver(func() { take(errBrowserTaken) })()
	if refusal := b.view.AgentGate(ctx, b.holder, b.label, name); refusal != "" {
		return actool.Errorf(refusal), nil
	}
	fresh := ""
	if b.proc == nil && b.as != nil {
		fresh = "[Browser] This is a new browser that holds the saved sign-in of " + b.as.login + ". Check it with saved_sign_in action=use before you test as this account.\n"
	} else if b.proc == nil && b.lost != "" {
		fresh = "[Browser] This is a new, empty browser: the one before it " + b.lost + ". Sign in again.\n"
	}
	p, err := b.running(ctx)
	if err != nil {
		return actool.Errorf("The browser could not be used: " + err.Error()), nil
	}
	p.idle.Stop()
	callCtx, done := context.WithTimeout(callCtx, browserCallLimit)
	res, err := p.tools[name].Call(callCtx, in, tc)
	taken := context.Cause(callCtx) == errBrowserTaken
	late := !taken && callCtx.Err() != nil && ctx.Err() == nil
	done()
	if taken {
		if err != nil || res.IsError {
			res, err = actool.Errorf(operatorHasBrowser), nil
		}
		p.idle.Reset(browserIdleLimit)
	} else if gone := !late && ctx.Err() == nil && (err != nil || res.IsError) && !p.answers(ctx); gone {
		b.lost = "ended unexpectedly"
		b.stop()
		res, err = actool.Errorf("The browser ended unexpectedly, for example because the page used too much memory. The next call starts a new, empty one."), nil
	} else if late {
		b.lost = "did not answer and was closed"
		b.stop()
		res = actool.Errorf(fmt.Sprintf("The page did not answer within %.0f seconds, so its browser was closed. The next call starts a new, empty one.", browserCallLimit.Seconds()))
	} else {
		p.idle.Reset(browserIdleLimit)
	}
	if g := scopeGuardFor.Load(); g != nil {
		since := b.noted
		if used := b.view.lastUse(); used.After(since) {
			since = used // what a person opened is not the agent's
		}
		b.noted = time.Now()
		words := refusalNote
		if f := huntWords.Load(); f != nil && b.owner.TaskID > 0 {
			words = func(rs []scopeguard.Refusal) string { return (*f)(b.owner, rs) }
		}
		if note := browserRefusals(b.notTyped(g.Refusals(b.owner, since)), b.told, words); note != "" {
			res.Content = append(res.Content[:len(res.Content):len(res.Content)], actool.Text(note).Content...)
		}
	}
	if fresh != "" {
		res.Content = append(actool.Text(fresh).Content, res.Content...)
	}
	return res, err
}

// browserOwnHosts are hosts Chromium asks for itself, for its form filling and
// updates. They are refused like others, and are no news of the page.
var browserOwnHosts = nameSetOf(
	"content-autofill.googleapis.com", "redirector.gvt1.com", "update.googleapis.com", "clients2.google.com",
	"clients2.googleusercontent.com", "optimizationguide-pa.googleapis.com", "accounts.google.com", "connectivitycheck.gstatic.com",
)

// browserRefusals is the note on refused hosts. One that a page asked by itself
// is named once per run: most sites call the same trackers on every page. words is the
// note on what the agent opened.
func browserRefusals(rs []scopeguard.Refusal, told map[string]bool, words func([]scopeguard.Refusal) string) string {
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
	note := words(opened)
	if len(asked) > 0 {
		if n := len(asked); n > 15 {
			asked = append(asked[:15], fmt.Sprintf("and %d more", n-15))
		}
		note += "\n[Scope guard] The page itself asked hosts out of scope for more than scripts, styles, fonts and images. Refused, nothing was sent: " + strings.Join(asked, ", ") + ". When your check cannot go on without one of them, ask for it once with network_access, if you have that tool."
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
	if len(places) == cap(places) {
		for _, old := range waitingBrowsers() {
			if !old.view.held() {
				old.drop()
				break
			}
		}
	}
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
	b.proc = p
	b.endWhenIdle(p)
	return p, nil
}

// endWhenIdle ends p when neither the agent nor a person has used it for a while. A
// question gives the person the whole time.
func (b *runBrowser) endWhenIdle(p *browserProc) {
	p.idle = time.AfterFunc(browserIdleLimit, func() {
		b.mu.Lock()
		defer b.mu.Unlock()
		if b.proc != p {
			return
		}
		left := browserIdleLimit - time.Since(b.view.lastUse())
		if !b.waits.IsZero() && b.owner.ConversationID == 0 { // a chat asks nothing
			left = max(left, browserAskLimit-time.Since(b.waits))
		}
		if left > 0 {
			p.idle.Reset(left)
			return
		}
		b.lost = fmt.Sprintf("was closed after %.0f minutes without a call", browserIdleLimit.Minutes())
		b.stop()
		if b.closed {
			b.end()
		}
	})
}

func (b *runBrowser) start(ctx context.Context) (_ *browserProc, err error) {
	p := &browserProc{tag: browserTagBase + browserCount.Add(1)}
	defer func() {
		if err != nil {
			p.end()
		}
	}()
	// Root owns the directory and only this run's browsers are in its group: in a
	// place the agents' shell commands can write to, they could plant a program or a
	// profile that then runs with a browser's network.
	if p.dir, err = os.MkdirTemp("", browserDirPrefix); err != nil {
		return nil, err
	}
	home := filepath.Join(p.dir, "home")
	for _, d := range []string{p.dir, home} {
		if err = os.MkdirAll(d, 0o770); err != nil {
			return nil, err
		}
	}
	// It works in the run's own directory, like its shell: the run gives it files from
	// there and reads there what it asked to save. What the browser saves by itself
	// goes to another place that the run can read: an answer names the file.
	work, files := home, filepath.Join(home, "files")
	if b.priv.FileGID != 0 {
		run := b.owner
		run.Browser = false
		if files, err = makeBrowserFiles(b.priv, run); err != nil {
			return nil, err
		}
		if d := runWorkDir(agent.RunInfoFrom(b.ctx)); d != "" {
			work = d
		}
	}
	env, args := jsonStrMap(b.m.Env), jsonStrSlice(b.m.Args)
	config := filepath.Join(p.dir, "config.json")
	launch := []string{"--js-flags=--max-old-space-size=512", "--renderer-process-limit=4"}
	if ca := env["NODE_EXTRA_CA_CERTS"]; ca != "" {
		// The recording proxy's certificates count as valid. With mere tolerance
		// for bad ones a page gets no service worker and strict sites do not open.
		if pin, err := certSPKIHash(ca); err == nil {
			launch = append(launch, "--ignore-certificate-errors-spki-list="+pin)
		}
	}
	options := map[string]any{"args": launch}
	if browserFlag(args, "--browser") == "chromium" && browserFlag(args, "--executable-path") == "" {
		exe, unlink, err := linkBrowser(p.dir, b.view.held, p.saving.Load, b.show)
		if err != nil {
			log.Printf("[browser] the browsers of the runs cannot be watched: %v", err)
		} else {
			options["executablePath"], p.unlink = exe, unlink
		}
	}
	inContext := map[string]any{"ignoreHTTPSErrors": true}
	if b.as != nil {
		inContext["storageState"] = b.as.state
	}
	conf, _ := json.Marshal(map[string]any{
		"browser": map[string]any{
			"isolated":       true,
			"launchOptions":  options,
			"contextOptions": inContext,
		},
		"outputDir":     files,
		"outputMaxSize": browserMaxFiles,
		"filePaths":     "absolute",
	})
	if err = os.WriteFile(config, conf, 0o640); err != nil {
		return nil, err
	}
	if err = shareBrowserDir(b.priv, p.dir); err != nil {
		return nil, err
	}
	if g := scopeGuardFor.Load(); g != nil && browserFlag(args, "--proxy-server") == "" {
		args = append(args, "--proxy-server", "http://"+g.ProxyAddr().String())
	}
	args = append([]string{"-C", work, "HOME=" + home, "TMPDIR=" + home, "XDG_CACHE_HOME=" + home, "XDG_CONFIG_HOME=" + home, b.m.Command}, args...)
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
	for _, t := range ts {
		if t.Name() == mcp.ToolName(b.m.Name, runBrowserWithheld) {
			p.code = t
		} else {
			p.tools[t.Name()] = t
		}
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

// browserFlag is the value of flag in the browser server's arguments.
func browserFlag(args []string, flag string) string {
	for i, a := range args {
		if a == flag && i+1 < len(args) {
			return args[i+1]
		}
		if v, ok := strings.CutPrefix(a, flag+"="); ok {
			return v
		}
	}
	return ""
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
	if p.unlink != nil {
		p.unlink()
	}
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

// Close ends the browser with its run. When the agent has asked a person something
// about it, it stays open until the agent is back with the answer or nobody uses it.
func (b *runBrowser) Close() error {
	b.cancel() // a call that still runs returns
	b.mu.Lock()
	defer b.mu.Unlock()
	b.closed = true
	if b.proc == nil || !b.wait() {
		b.end()
	}
	return nil
}

// drop ends a browser that waits.
func (b *runBrowser) drop() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.end()
}

// end ends the browser and its live view. The caller holds b.mu.
func (b *runBrowser) end() {
	b.stop()
	b.unregister()
	b.endView()
}

var _ io.Closer = (*runBrowser)(nil)

// removeLeftBrowserDirs removes what the browsers of an engine that crashed left.
func removeLeftBrowserDirs() {
	dirs, _ := filepath.Glob(filepath.Join(os.TempDir(), browserDirPrefix+"*"))
	for _, d := range dirs {
		_ = os.RemoveAll(d)
	}
}
