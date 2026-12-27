package server

import (
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
)

// Behind AutoAR a command that went through the recording proxy is told the numbers of its
// requests, in the numbers traffic_get reads.
func TestAutoARCommandIsToldItsRequests(t *testing.T) {
	addr := recordingProxyTestAddr(t)
	g := newGateServerWithProxy(t, addr)
	t.Cleanup(g.m.Enrich().Close)
	g.s.autoar = testAutoARMode("")
	g.s.autoar.start(g.s)
	t.Cleanup(func() { intercept.SetIdentify(nil); intercept.SetCallbackHost(nil); agent.FitCalls(false) })
	if _, err := g.m.SetTrafficEnabled(true); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, "recording proxy", func() bool {
		conn, err := net.DialTimeout("tcp", addr, 100*time.Millisecond)
		if err == nil {
			_ = conn.Close()
		}
		return err == nil
	})
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(403)
		_, _ = w.Write([]byte("not yours: " + r.URL.Path))
	}))
	t.Cleanup(target.Close)

	task, tr := g.newTask(t, db.TaskCreateOptions{}), g.m.Traffic()
	call := bashLoopHooks(tr).Begin(task.ID, 41, func() {})
	proxy, err := url.Parse(call.ProxyURL("http://" + addr))
	if err != nil {
		t.Fatal(err)
	}
	c := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxy), DisableKeepAlives: true}, Timeout: 10 * time.Second}
	resp, err := c.Get(target.URL + "/orders/7")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	_, line, _ := strings.Cut(call.Finish(), "\n")
	id, rest, _ := strings.Cut(line, " ")
	if rest != "GET /orders/7 403" {
		t.Fatalf("the command is told %q", line)
	}
	if _, answer, err := tr.Get(id); err != nil || !strings.Contains(answer, "not yours: /orders/7") {
		t.Errorf("%s is %q, %v", id, answer, err)
	}
}
