//go:build unix

package server

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// tapFixture is what a run's browser has to start a Chromium.
type tapFixture struct {
	views chan cdpTransport
	held  atomic.Bool
	saves atomic.Bool
	stop  func()
	exe   string
}

func newTapFixture(t *testing.T) *tapFixture {
	t.Helper()
	dir, err := os.MkdirTemp("", "tap-") // the path of a socket is short
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	script := filepath.Join(t.TempDir(), "chrome")
	if err := os.WriteFile(script, []byte("#!/bin/sh\necho \"$0 $*\" >&2\nexec cat <&3 >&4\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ARTEX_BROWSER_EXECUTABLE", script)
	f := &tapFixture{views: make(chan cdpTransport, 1)}
	f.exe, f.stop, err = linkBrowser(dir, f.held.Load, f.saves.Load, func(c cdpTransport) { f.views <- c })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(f.stop)
	return f
}

// playwright has started a Chromium that says back what it hears.
type playwright struct {
	*pipeCDPTransport
	chromium *exec.Cmd
	stderr   bytes.Buffer
}

func (f *tapFixture) start(t *testing.T) *playwright {
	t.Helper()
	in, toChild, err1 := os.Pipe()
	fromChild, out, err2 := os.Pipe()
	if err1 != nil || err2 != nil {
		t.Fatal(err1, err2)
	}
	p := &playwright{pipeCDPTransport: newPipeCDPTransport(toChild, fromChild), chromium: exec.Command(f.exe, "--remote-debugging-pipe")}
	p.chromium.ExtraFiles, p.chromium.Stderr = []*os.File{in, out}, &p.stderr
	if err := p.chromium.Start(); err != nil {
		t.Fatal(err)
	}
	in.Close()
	out.Close()
	t.Cleanup(func() { p.Close(); p.end() })
	return p
}

func (p *playwright) end() { p.chromium.Process.Kill(); p.chromium.Wait() }

// says sends msg and expects want at the end that is given.
func says(t *testing.T, from cdpTransport, msg string, at cdpTransport, want string) {
	t.Helper()
	got := make(chan string, 1)
	go func() {
		b, err := at.ReadMessage()
		if err != nil {
			b = []byte(err.Error())
		}
		got <- string(b)
	}()
	if err := from.WriteMessage([]byte(msg)); err != nil {
		t.Fatal(err)
	}
	select {
	case g := <-got:
		if g != want {
			t.Fatalf("got %.300s, want %.300s", g, want)
		}
	case <-time.After(10 * time.Second):
		t.Fatalf("%.300s did not come", want)
	}
}

func TestBrowserTapKeepsTheTwoApart(t *testing.T) {
	f := newTapFixture(t)
	p := f.start(t)
	view := <-f.views

	for _, m := range []string{
		`{"id":1,"method":"Input.dispatchMouseEvent","sessionId":"P"}`,
		`{"method":"Target.attachedToTarget","params":{"sessionId":"V","targetInfo":{"type":"browser"}}}`,
		`{"id":-9999,"method":"Browser.close"}`,
		`not JSON`,
		`{"id":2,"result":{"data":"` + strings.Repeat("x", tapMaxMessage+tapMaxMessage/2) + `"}}`,
	} {
		says(t, p, m, p, m)
	}
	// What answers the view is the view's, and so is the session such an answer names.
	for _, m := range []string{
		`{"id":1073741825,"result":{"sessionId":"V"}}`,
		`{"method":"Target.targetCreated","params":{},"sessionId":"V"}`,
		`{"id":1073741826,"result":{"sessionId":"V2"},"sessionId":"V"}`,
		`{"method":"Page.screencastFrame","params":{"data":"x"},"sessionId":"V2"}`,
	} {
		says(t, view, m, view, m)
	}
	says(t, p, `{"method":"Page.loadEventFired","sessionId":"P"}`, p, `{"method":"Page.loadEventFired","sessionId":"P"}`)

	// While a person has the browser Playwright does nothing on its pages and reads none.
	f.held.Store(true)
	says(t, p, `{"id":7,"method":"Input.insertText","params":{"text":"x"},"sessionId":"P"}`, p,
		`{"error":{"code":-32000,"message":"a person has taken over the browser"},"id":7,"sessionId":"P"}`)
	says(t, p, `{"id":7,"method":"Runtime.callFunctionOn","sessionId":"P"}`, p,
		`{"error":{"code":-32000,"message":"a person has taken over the browser"},"id":7,"sessionId":"P"}`)
	for _, m := range []string{"Runtime.runIfWaitingForDebugger", "Runtime.evaluate"} { // it would not try again
		says(t, p, `{"id":8,"method":"`+m+`","sessionId":"P"}`, p, `{"id":8,"method":"`+m+`","sessionId":"P"}`)
	}
	// Only to read the sign-in for that person, and even then it presses nothing.
	f.saves.Store(true)
	says(t, p, `{"id":7,"method":"Input.insertText","params":{"text":"x"},"sessionId":"P"}`, p,
		`{"error":{"code":-32000,"message":"a person has taken over the browser"},"id":7,"sessionId":"P"}`)
	for _, m := range []string{"Runtime.callFunctionOn", "Target.createTarget"} {
		says(t, p, `{"id":8,"method":"`+m+`","sessionId":"P"}`, p, `{"id":8,"method":"`+m+`","sessionId":"P"}`)
	}
	f.saves.Store(false)
	says(t, view, `{"id":1073741827,"method":"Input.insertText","sessionId":"V2"}`, view, `{"id":1073741827,"method":"Input.insertText","sessionId":"V2"}`)
	f.held.Store(false)
	says(t, p, `{"id":9,"method":"Input.insertText","sessionId":"P"}`, p, `{"id":9,"method":"Input.insertText","sessionId":"P"}`)

	// What the pages send and say meanwhile it does not hear, only which ones are opened.
	const (
		said   = `{"method":"Log.entryAdded","sessionId":"P","params":{"entry":{"url":"secret"}}}`
		sent   = `{"method":"Network.requestWillBeSent","sessionId":"P","params":{"request":{"postData":"secret","postDataEntries":[{"bytes":"c2VjcmV0"}],"url":"/find"},"type":"Fetch"}}`
		opened = `{"method":"Network.requestWillBeSent","sessionId":"P","params":{"request":{"postData":"secret","url":"/login"},"type":"Document"}}`
		paused = `{"method":"Fetch.requestPaused","sessionId":"P","params":{"request":{"postData":"secret","url":"/find"}}}`
	)
	bare := func(m string) string {
		return strings.NewReplacer(`"postData":"secret",`, "", `"postDataEntries":[{"bytes":"c2VjcmV0"}],`, "").Replace(m)
	}
	for _, m := range []string{said, sent, opened} {
		says(t, p, m, p, m)
	}
	f.held.Store(true)
	for _, m := range []string{said, sent} {
		if err := p.WriteMessage([]byte(m)); err != nil {
			t.Fatal(err)
		}
	}
	says(t, p, opened, p, bare(opened))
	// A Playwright that lets the requests go on one by one has to hear of each.
	says(t, p, paused, p, bare(paused))
	says(t, p, sent, p, bare(sent))
	f.held.Store(false)
	says(t, p, sent, p, sent)

	// A view that has gone does not hold up the browser.
	view.Close()
	for range 200 {
		if err := p.WriteMessage([]byte(`{"method":"Page.screencastFrame","sessionId":"V2"}`)); err != nil {
			t.Fatal(err)
		}
	}
	says(t, p, `{"id":10,"method":"Page.navigate"}`, p, `{"id":10,"method":"Page.navigate"}`)
}

func TestBrowserTapEndsWithEitherSide(t *testing.T) {
	f := newTapFixture(t)
	p := f.start(t)
	view := <-f.views
	p.end()
	if _, err := p.ReadMessage(); err == nil {
		t.Error("Playwright does not see that its browser has ended")
	}
	if _, err := view.ReadMessage(); err == nil {
		t.Error("the view does not see that the browser has ended")
	}

	// Playwright starts another one. Nobody else takes its place.
	p = f.start(t)
	view = <-f.views
	other := f.start(t)
	says(t, other, `{"id":1}`, other, `{"id":1}`)
	if len(f.views) > 0 {
		t.Error("there are two browsers to watch")
	}
	says(t, view, `{"id":1073741825}`, view, `{"id":1073741825}`)
	p.Close()
	if _, err := view.ReadMessage(); err == nil {
		t.Error("the view does not see that Playwright has ended")
	}
	if err := p.chromium.Wait(); err != nil {
		t.Errorf("the browser did not end with Playwright: %v", err)
	}

	p = f.start(t)
	view = <-f.views
	f.stop()
	if _, err := view.ReadMessage(); err == nil {
		t.Error("the view goes on after the run")
	}
	if err := p.chromium.Wait(); err != nil {
		t.Errorf("the browser did not end with the run: %v", err)
	}
}

// Without the engine a browser works as if there was no live view.
func TestBrowserWithoutTheEngine(t *testing.T) {
	f := newTapFixture(t)
	f.stop()
	p := f.start(t)
	says(t, p, `{"id":1,"method":"Page.navigate"}`, p, `{"id":1,"method":"Page.navigate"}`)
	p.end()
	want := os.Getenv("ARTEX_BROWSER_EXECUTABLE") + " --remote-debugging-pipe"
	if out := p.stderr.String(); !strings.Contains(out, "nobody can watch this browser") || !strings.Contains(out, want) {
		t.Errorf("stderr %q", out)
	}
}
