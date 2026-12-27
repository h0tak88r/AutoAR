//go:build unix

package server

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// How the live view reaches the browser of a run without a port that others could use.
// Playwright speaks to its Chromium through two pipes. The browser it is told to start
// is a link to this program (runBrowserShim). It hands those pipes to the engine over a
// socket in the browser's private directory, takes new ones in their place and becomes
// Chromium. From then on the engine passes on what the two say to each other, and has a
// protocol session of its own beside Playwright's.

const (
	browserShim   = "artex-chromium" // the link Playwright starts
	browserReal   = "chromium"       // a link to the real one
	browserSocket = "pipes"

	// tapMaxMessage is the longest message that is kept to look at it. A longer one
	// goes from pipe to pipe in parts.
	tapMaxMessage = 8 << 20
)

// runBrowserShim runs as the browser's user, in the process that is Chromium a moment
// later. Without the engine at the other end Chromium keeps Playwright's own pipes.
func runBrowserShim(argv []string) {
	dir := filepath.Dir(argv[0])
	chromium, err := os.Readlink(filepath.Join(dir, browserReal))
	if err != nil {
		shimFail(err)
	}
	if err := handPipesOver(filepath.Join(dir, browserSocket)); err != nil {
		fmt.Fprintf(os.Stderr, "artex: nobody can watch this browser: %v\n", err)
	}
	argv[0] = chromium
	shimExec(chromium, argv)
}

// handPipesOver puts the pipes at 3 and 4, where Chromium expects them, into the
// engine's hands.
func handPipesOver(socket string) error {
	c, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: socket, Net: "unix"})
	if err != nil {
		return err
	}
	defer c.Close()
	in, toChromium, err := os.Pipe()
	if err != nil {
		return err
	}
	fromChromium, out, err := os.Pipe()
	if err != nil {
		return err
	}
	rights := syscall.UnixRights(3, 4, int(toChromium.Fd()), int(fromChromium.Fd()))
	if _, _, err := c.WriteMsgUnix([]byte{0}, rights, nil); err != nil {
		return err
	}
	// No answer means that the engine has let go of them.
	if _, err := io.ReadFull(c, make([]byte, 1)); err != nil {
		return err
	}
	if err := unix.Dup2(int(in.Fd()), 3); err != nil {
		return err
	}
	return unix.Dup2(int(out.Fd()), 4)
}

// linkBrowser prepares dir for a Playwright that starts exe, and calls open for each
// Chromium: there is another when an agent has closed its browser. One counts at a time,
// or a process beside it could put itself in its place. held reports whether a person
// has it, saving that the engine reads its sign-in for that person. stop ends all of it.
func linkBrowser(dir string, held, saving func() bool, open func(cdpTransport)) (exe string, stop func(), err error) {
	chromium, err := findChromium()
	if err != nil {
		return "", nil, err
	}
	self, err := os.Executable()
	if err != nil {
		return "", nil, err
	}
	exe = filepath.Join(dir, browserShim)
	if err := errors.Join(os.Symlink(self, exe), os.Symlink(chromium, filepath.Join(dir, browserReal))); err != nil {
		return "", nil, err
	}
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: filepath.Join(dir, browserSocket), Net: "unix"})
	if err != nil {
		return "", nil, err
	}
	if err := os.Chmod(l.Addr().String(), 0o660); err != nil {
		_ = l.Close()
		return "", nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		var before *browserTap
		for {
			c, err := l.AcceptUnix()
			if err != nil {
				return
			}
			t, err := takePipes(c, before)
			_ = c.Close()
			if err != nil {
				log.Printf("[browser] a run's browser cannot be watched: %v", err)
				continue
			}
			before, t.held, t.saving = t, held, saving
			context.AfterFunc(ctx, t.end)
			go t.run()
			open(t)
		}
	}()
	return exe, func() { cancel(); _ = l.Close() }, nil
}

func takePipes(c *net.UnixConn, before *browserTap) (*browserTap, error) {
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if before != nil {
		select {
		case <-before.ended:
		case <-time.After(3 * time.Second):
			return nil, errors.New("there is another one")
		}
	}
	oob := make([]byte, syscall.CmsgSpace(4*4))
	_, n, _, _, err := c.ReadMsgUnix(make([]byte, 1), oob)
	if err != nil {
		return nil, err
	}
	var fds []int
	if msgs, err := syscall.ParseSocketControlMessage(oob[:n]); err == nil && len(msgs) == 1 {
		fds, _ = syscall.ParseUnixRights(&msgs[0])
	}
	letGo := func() {
		for _, fd := range fds {
			_ = syscall.Close(fd)
		}
	}
	if len(fds) != 4 {
		letGo()
		return nil, fmt.Errorf("%d pipes instead of 4", len(fds))
	}
	// Nothing touches them before the shim knows that they are taken: it would go on
	// with its own ones.
	if _, err := c.Write([]byte{0}); err != nil {
		letGo()
		return nil, err
	}
	var f [4]*os.File
	for i, fd := range fds {
		_ = syscall.SetNonblock(fd, true) // for Close to end a read
		f[i] = os.NewFile(uintptr(fd), "browser pipe")
	}
	return &browserTap{fromPlaywright: f[0], toPlaywright: f[1], toChromium: f[2], fromChromium: f[3],
		ours: map[string]bool{}, view: make(chan []byte, 64), left: make(chan struct{}), ended: make(chan struct{})}, nil
}

// browserTap is the engine's place between Playwright and one Chromium. It is a
// cdpTransport for the live view.
type browserTap struct {
	fromPlaywright, toPlaywright *os.File
	fromChromium, toChromium     *os.File

	playwrightMu, chromiumMu sync.Mutex // one message at a time to each

	ours   map[string]bool // protocol sessions of the live view; only read and written by forward
	pauses bool            // Playwright lets each request go on by itself; like ours
	view   chan []byte     // the live view's messages

	left, ended         chan struct{} // the live view has gone; the browser has
	leftOnce, endedOnce sync.Once
	held                func() bool // a person has the browser
	saving              func() bool // for whom the engine reads the sign-in now
}

func (t *browserTap) run() {
	go func() {
		defer t.end()
		passMessages(t.fromPlaywright, t.toChromium, &t.chromiumMu, t.allow)
	}()
	defer t.end()
	passMessages(t.fromChromium, t.toPlaywright, &t.playwrightMu, t.forward)
}

// end lets go of the pipes: when one side has gone the other has to see it.
func (t *browserTap) end() {
	t.endedOnce.Do(func() {
		close(t.ended)
		for _, f := range []*os.File{t.fromPlaywright, t.toPlaywright, t.fromChromium, t.toChromium} {
			_ = f.Close()
		}
	})
}

// passMessages copies messages, each ended by a zero byte, and leaves out those that
// goesOn takes.
func passMessages(from io.Reader, to io.Writer, turn *sync.Mutex, goesOn func([]byte) bool) {
	r := bufio.NewReaderSize(from, 64<<10)
	var msg []byte
	for {
		part, err := r.ReadSlice(0)
		msg = append(msg, part...)
		if err == bufio.ErrBufferFull && len(msg) < tapMaxMessage {
			continue
		}
		if err != nil && err != bufio.ErrBufferFull {
			return
		}
		if err == nil && !goesOn(msg[:len(msg)-1]) {
			msg = msg[:0]
			continue
		}
		turn.Lock()
		_, failed := to.Write(msg)
		for err == bufio.ErrBufferFull && failed == nil {
			if part, err = r.ReadSlice(0); err == nil || err == bufio.ErrBufferFull {
				_, failed = to.Write(part)
			}
		}
		turn.Unlock()
		if err != nil || failed != nil {
			return
		}
		if msg = msg[:0]; cap(msg) > 1<<20 {
			msg = nil
		}
	}
}

// allow refuses what Playwright would do on a page or read from it while a person has the
// browser: it belongs to a call that was under way, and what it reads is saved for the
// agent. What only keeps its state goes on, or the tabs the person opens would wait for it.
func (t *browserTap) allow(raw []byte) bool {
	if !t.held() {
		return true
	}
	var m cdpMessage
	if json.Unmarshal(raw, &m) != nil || !usesPage(m.Method) || t.saving() && readsSignIn(m.Method) {
		return true
	}
	t.tell(map[string]any{"id": m.ID, "sessionId": m.SessionID,
		"error": map[string]any{"code": -32000, "message": "a person has taken over the browser"}})
	return false
}

// tell sends Playwright a message of the tap's own.
func (t *browserTap) tell(m any) {
	raw, _ := json.Marshal(m)
	t.playwrightMu.Lock()
	defer t.playwrightMu.Unlock()
	_, _ = t.toPlaywright.Write(append(raw, 0))
}

func usesPage(method string) bool {
	switch method {
	case "Page.navigate", "Page.reload", "Page.navigateToHistoryEntry", "Page.close", "Page.handleJavaScriptDialog",
		"Target.createTarget", "Target.closeTarget", "DOM.setFileInputFiles",
		"Runtime.callFunctionOn", "Page.captureScreenshot": // not Runtime.evaluate: Playwright would not try again
		return true
	}
	return strings.HasPrefix(method, "Input.")
}

// readsSignIn names what Playwright needs to read what a browser holds: for the storage of a
// site it opens an empty page of its own.
func readsSignIn(method string) bool {
	switch method {
	case "Runtime.callFunctionOn", "Target.createTarget", "Page.navigate", "Target.closeTarget", "Page.close":
		return true
	}
	return false
}

// forward reports whether a message of Chromium is Playwright's, and gives the live view
// its own. An answer to the live view can name a session it has just opened.
func (t *browserTap) forward(raw []byte) bool {
	var m cdpMessage
	if json.Unmarshal(raw, &m) != nil {
		return true
	}
	if m.ID < tapIDs && !t.ours[m.SessionID] {
		return !t.keepsBack(m)
	}
	if m.ID >= tapIDs {
		var r struct {
			SessionID string `json:"sessionId"`
		}
		if json.Unmarshal(m.Result, &r) == nil && r.SessionID != "" {
			t.ours[r.SessionID] = true
		}
	}
	select {
	case t.view <- bytes.Clone(raw):
	case <-t.left:
	case <-t.ended:
	}
	return false
}

// keepsBack takes what the pages send and say while a person has the browser. It can be
// what the person types, and Playwright keeps all of it for the agent; the original cuts
// Playwright off for that time. Which pages are opened it still hears, without the body.
func (t *browserTap) keepsBack(m cdpMessage) bool {
	switch m.Method {
	case "Runtime.consoleAPICalled", "Runtime.exceptionThrown", "Log.entryAdded":
		return t.held()
	case "Network.requestWillBeSent":
	case "Fetch.requestPaused":
		t.pauses = true
	default:
		return false
	}
	if !t.held() {
		return false
	}
	var p, request map[string]json.RawMessage
	if json.Unmarshal(m.Params, &p) != nil || json.Unmarshal(p["request"], &request) != nil ||
		string(p["type"]) != `"Document"` && !t.pauses {
		return true
	}
	delete(request, "postData")
	delete(request, "postDataEntries")
	p["request"], _ = json.Marshal(request)
	m.Params, _ = json.Marshal(p)
	t.tell(m)
	return true
}

func (t *browserTap) ReadMessage() ([]byte, error) {
	select {
	case raw := <-t.view:
		return raw, nil
	case <-t.left:
	case <-t.ended:
	}
	return nil, io.EOF
}

func (t *browserTap) WriteMessage(b []byte) error {
	t.chromiumMu.Lock()
	defer t.chromiumMu.Unlock()
	_, err := t.toChromium.Write(append(bytes.Clone(b), 0))
	return err
}

// Close ends the live view only. The browser is the run's.
func (t *browserTap) Close() error {
	t.leftOnce.Do(func() { close(t.left) })
	return nil
}
