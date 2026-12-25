package server

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/internal/testnet"
	"github.com/Autumn-27/artex/traffic"
)

// The engine gives its agents what the recording proxy saw: a sweep of an intent
// shows in task_brief, and an intent that starts or ends gets a new run.
func TestEngineReconWiring(t *testing.T) {
	t.Setenv(traffic.NotFoundStormEnv, "60")
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	tr, err := traffic.Open(filepath.Join(t.TempDir(), "traffic"), addr)
	if err != nil {
		t.Fatal(err)
	}
	stopped := make(chan error, 1)
	go func() { stopped <- tr.Start() }()
	t.Cleanup(func() {
		tr.Close()
		if err := <-stopped; !errors.Is(err, http.ErrServerClosed) {
			t.Errorf("recording proxy: %v", err)
		}
	})
	testnet.WaitListening(t, addr)
	target := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(target.Close)

	m := &Manager{traffic: tr}
	f := newStagnationFixture(t, m, "7")
	n := 0
	// sweep sends 50 requests in one Bash call of intent 41 and returns what is
	// added to its result.
	sweep := func() string {
		t.Helper()
		call := bashLoopHooks(tr).Begin("7", 41, func() {})
		proxy, err := url.Parse(call.ProxyURL("http://" + addr))
		if err != nil {
			t.Fatal(err)
		}
		c := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxy)}}
		defer c.CloseIdleConnections()
		for range 50 {
			n++
			resp, err := c.Get(fmt.Sprintf("%s/w%c%c", target.URL, 'g'+n/20, 'g'+n%20))
			if err != nil {
				t.Fatal(err)
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
		}
		return call.Finish()
	}
	f.start(41)
	if text := sweep(); text != "" {
		t.Fatalf("50 answers are told: %q", text)
	}
	f.start(41)
	if text := sweep(); text != "" {
		t.Fatalf("an intent that starts keeps its old run: %q", text)
	}
	if text := sweep(); !strings.Contains(text, "[ARTEX not-found storm] 60 answers") {
		t.Fatalf("100 answers of one intent add %q", text)
	}
	f.start(41)
	if text := sweep(); text != "" {
		t.Fatalf("a new run is told after 50 answers: %q", text)
	}
	f.e.detachWork(41)
	if text := sweep(); text != "" {
		t.Fatalf("an intent that ended keeps its run: %q", text)
	}

	ts := agent.NewToolSet(nil, "work#1")
	ts.SetTaskID(7)
	ctx := f.e.withTaskSandbox(t.Context(), "7")
	for _, tool := range ts.WorkerTools() {
		if tool.Name() != "task_brief" {
			continue
		}
		res, err := tool.Call(ctx, []byte(`{}`), nil)
		if err != nil || !strings.Contains(res.Flatten(), `"prefix":"/","not_found":250,"routes":0`) {
			t.Fatalf("task_brief answers %s, %v", res.Flatten(), err)
		}
		return
	}
	t.Fatal("no task_brief among the worker tools")
}
