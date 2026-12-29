package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"testing"
	"time"

	actool "github.com/Autumn-27/norma/tool"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/enrich"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/sandbox"
	"github.com/Autumn-27/artex/scopeguard"
	"github.com/Autumn-27/artex/traffic"
)

// What the engine itself sends to a target does not come through the scope guard: the
// request of an HTTP tool, WebFetch, the probe of a new asset, the first look at a hunt's
// address. It keeps to the program's excluded addresses and to the delete rule all the
// same, also with the target gate off.
func TestOwnRequestsKeepToTheRules(t *testing.T) {
	g := newGateServer(t)
	off := false
	task := g.newTask(t, db.TaskCreateOptions{TargetGate: &off})
	id, err := strconv.ParseInt(task.ID, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	tr, err := traffic.Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tr.Close() })
	g.m.mu.Lock()
	g.m.traffic, g.m.trafficOn = tr, false // the delete rule reads its records, the requests go out directly
	g.m.mu.Unlock()

	var mu sync.Mutex
	var seen []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, r.Method+" "+r.URL.RequestURI())
		mu.Unlock()
		switch r.URL.Path {
		case "/moved":
			http.Redirect(w, r, "/legal/terms", http.StatusFound)
		case "/trap":
			http.Redirect(w, r, "/api/items/9/delete", http.StatusFound)
		}
	}))
	defer srv.Close()
	if _, err := tr.RecordWireExchange(traffic.WireExchange{TaskID: task.ID, Method: "GET", URL: srv.URL + "/api/items/9",
		RequestHead:  []byte("GET /api/items/9 HTTP/1.1\r\n\r\n"),
		ResponseHead: []byte("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n"),
		ResponseBody: []byte(`{"id":9,"owner":{"email":"victim@example.com"}}`)}); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.RecordWireExchange(traffic.WireExchange{TaskID: task.ID, Method: "POST", URL: srv.URL + "/api/items",
		RequestHead:  []byte("POST /api/items HTTP/1.1\r\nContent-Type: application/json\r\n\r\n"),
		RequestBody:  []byte(`{"name":"probe"}`),
		ResponseHead: []byte("HTTP/1.1 201 Created\r\nContent-Type: application/json\r\n\r\n"),
		ResponseBody: []byte(`{"id":41,"name":"probe"}`)}); err != nil {
		t.Fatal(err)
	}
	arrived := func() []string {
		mu.Lock()
		defer mu.Unlock()
		out := seen
		seen = nil
		return out
	}
	if code, out := g.do(t, "POST", "/api/tasks/"+task.ID+"/intercept-rules",
		`{"enabled":true,"action":"block","kind":"fuzzy_url","pattern":"`+srv.Listener.Addr().String()+`/legal"}`); code >= 300 {
		t.Fatalf("rule: %d %v", code, out)
	}
	agent.SetNetworkGuard(&agent.NetworkGuard{
		Policy: func(context.Context) *sandbox.EgressPolicy {
			p, err := g.s.scopePolicy(scopeguard.Owner{TaskID: id}, nil)
			if err != nil {
				t.Error(err)
				return nil
			}
			p.CIDRs = append(p.CIDRs, netip.MustParsePrefix("127.0.0.1/32"))
			return p
		},
		Refused: func(context.Context, time.Time, string) string { return "" },
	})
	t.Cleanup(func() { agent.SetNetworkGuard(nil) })
	for _, c := range [][3]string{{"maya", "user", "account tenantA1b2c3d4e5f6"}, {"maya", "agent", "account tenantC1b2c3d4e5f6"}, {"found", "agent", "account tenantC1b2c3d4e5f6"}} {
		if _, err := g.m.pg.UpsertTaskCredential(id, db.TaskCredentialInput{Domain: "app.example", Username: c[0], Password: "x", Source: c[1], Note: c[2]}); err != nil {
			t.Fatal(err)
		}
	}
	g.s.watchDeletes()
	t.Cleanup(func() { intercept.SetRequestCheck(nil) })

	ctx := agent.WithRunInfo(gatedCtx(task, 0), agent.RunInfo{TaskID: id})
	tool := func(method, path string) {
		callTool(t, g.s.buildCustomTool(&db.Tool{Key: "own_tool", Kind: "http",
			Exec: execJSON(t, map[string]any{"method": method, "url": srv.URL + path})}), ctx, `{}`, nil)
	}
	fetch := func(_, path string) {
		in, _ := json.Marshal(map[string]string{"url": srv.URL + path, "prompt": "x"})
		if _, err := agent.NewWebFetchTool(ctx, "", "").Call(ctx, in, &actool.ToolContext{}); err != nil {
			t.Fatal(err)
		}
	}
	probes := enrich.New(g.m.assets, nil, 1)
	defer probes.Close()
	probes.SetSandboxPolicy(agent.SandboxEgressPolicy)
	asset := int64(0)
	probe := func(_, path string) {
		asset += 2
		probes.ProbeSite(ctx, asset, srv.URL+path)
		probes.ProbeSite(ctx, asset+1, srv.URL+"/last") // the queue is worked off in order
		for range 200 {
			mu.Lock()
			done := slices.Contains(seen, "GET /last")
			if done {
				seen = slices.DeleteFunc(seen, func(s string) bool { return s == "GET /last" })
			}
			mu.Unlock()
			if done {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Error("the probe after it did not arrive")
	}
	look := func(_, path string) { _, _, _ = g.s.FingerprintTarget(ctx, task, srv.URL+path) }

	for _, c := range []struct {
		name         string
		send         func(method, path string)
		method, path string
		want         []string
	}{
		{"an HTTP tool", tool, "GET", "/a", []string{"GET /a"}},
		{"an HTTP tool to an excluded address", tool, "GET", "/legal/terms", nil},
		{"an HTTP tool led to an excluded address", tool, "GET", "/moved", []string{"GET /moved"}},
		{"an HTTP tool that deletes a stranger's", tool, "DELETE", "/api/items/9", nil},
		{"an HTTP tool that deletes what no answer gave to anybody", tool, "DELETE", "/api/items/8", []string{"DELETE /api/items/8"}},
		{"an HTTP tool that deletes what the hunt made", tool, "DELETE", "/api/items/41", []string{"DELETE /api/items/41"}},
		{"an HTTP tool that deletes it at a test account's workspace", tool, "DELETE", "/api/orgs/tenantA1b2c3d4e5f6/items/41", []string{"DELETE /api/orgs/tenantA1b2c3d4e5f6/items/41"}},
		{"an HTTP tool with a GET that deletes", tool, "GET", "/api/items/9/delete", nil},
		{"an HTTP tool led to an address that deletes a stranger's", tool, "GET", "/trap", []string{"GET /trap"}},
		{"WebFetch of an excluded address", fetch, "GET", "/legal/terms", nil},
		{"WebFetch led to an excluded address", fetch, "GET", "/moved", []string{"GET /moved"}},
		{"WebFetch led to an address that deletes a stranger's", fetch, "GET", "/trap", []string{"GET /trap"}},
		{"the probe of an asset", probe, "GET", "/b", []string{"GET /b"}},
		{"the probe of an excluded address", probe, "GET", "/legal/terms", nil},
		{"the probe of an address that deletes", probe, "GET", "/admin/delete?username=victim", nil},
		{"the first look at an excluded address", look, "GET", "/legal/terms", nil},
		{"the first look at an address that deletes", look, "GET", "/admin/delete?username=victim", nil},
		{"the first look led to an address that deletes", look, "GET", "/trap", []string{"GET /trap"}},
		{"the first look", look, "GET", "/c", []string{"GET /c"}},
	} {
		c.send(c.method, c.path)
		if got := arrived(); !slices.Equal(got, c.want) {
			t.Errorf("%s: the target saw %q, want %q", c.name, got, c.want)
		}
	}
}
