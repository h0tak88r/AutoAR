package traffic

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

// Tasks "7" and "8" send the same traffic, only "8" is relaxed. The stop of a
// repeating Bash call and the not-found storm spare "8" and nothing else; both
// tasks are recorded, and a rate limit still slows both down.
func TestRelaxedTaskIsNotStopped(t *testing.T) {
	t.Setenv(BashPreemptRepeatEnv, "3")
	t.Setenv(NotFoundStormEnv, "20")
	for task, want := range map[string]bool{"7": true, "8": false} {
		tr, _ := openTraffic(t)
		tr.SetRelaxedTasks(func(id string) bool { return id == "8" })
		send := func(token, path string, status int) {
			u, _ := url.Parse("http://app.test" + path)
			tr.recordViewsWithCall(requestView{method: "GET", url: u, proto: "HTTP/1.1", header: http.Header{}},
				responseView{status: status, header: http.Header{"Content-Type": {"application/json"}}, body: []byte(`{"ok":true}`)}, nil, task, token, 20)
		}
		stopped := map[string]bool{}
		loop := tr.BashLoopGuard().BeginBashCallForIntent(task, 1, func() { stopped["loop"] = true })
		for range 5 {
			send(loop.Token(), "/api/loop", 200)
		}
		loop.Finish()
		sweep := tr.BashLoopGuard().BeginBashCallForIntent(task, 2, func() { stopped["sweep"] = true })
		for n := range 100 {
			send(sweep.Token(), word("/", n), 404)
		}
		notes := sweep.Finish()
		if stopped["loop"] != want || stopped["sweep"] != want || strings.Contains(notes, "not-found storm") != want {
			t.Errorf("task %s: stopped %v, notes %q; want %v", task, stopped, notes, want)
		}
		if got := tr.ReconCoverage(task); len(got) != 1 || got[0].NotFound < 50 {
			t.Errorf("task %s: coverage = %+v", task, got)
		}
		var rows int
		if err := tr.DB().QueryRow(`SELECT count(*) FROM exchanges`).Scan(&rows); err != nil || rows != 105 {
			t.Errorf("task %s: %d exchanges recorded (%v), want 105", task, rows, err)
		}
	}
}

func TestNoBanSampleKeepsTheOutage(t *testing.T) {
	r := newBanRig(t)
	send := func(route string, status int) (TargetHealthEvent, bool) {
		r.now = r.now.Add(time.Second)
		return r.tr.Observe(TargetHealthSample{TaskID: banTask, Host: banHost, Method: "GET", Template: route, Path: route, StatusCode: status,
			Header: http.Header{"Retry-After": {"600"}}, Body: []byte("page"), Scheme: "https", ExchangeID: "x1", At: r.now, NoBan: true})
	}
	for _, status := range []int{200, 429, 429} {
		for _, route := range banRoutes {
			if ev, ok := send(route, status); ok {
				t.Fatalf("%s %d raised %+v", route, status, ev)
			}
		}
	}
	if len(r.bans()) != 0 {
		t.Fatalf("bans = %+v", r.bans())
	}
	down := false
	for n := range 60 {
		ev, ok := send(banRoutes[n%len(banRoutes)], 503)
		down = down || (ok && ev.Ban == "")
	}
	if !down {
		t.Fatal("a target that is down is not reported")
	}
}
