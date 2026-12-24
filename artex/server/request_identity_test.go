package server

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
)

// What the program demands of every request comes with the hunt, is checked, and is
// put on the requests of that hunt and of the chat that retests one of its findings.
func TestHuntIdentity(t *testing.T) {
	g := newGateServer(t)
	make := func(field string) (int, string) {
		t.Helper()
		code, out := g.do(t, "POST", "/api/tasks", `{"description":"identity","goal":"`+gateTestGoal+`"`+field+`}`)
		id, _ := out["id"].(string)
		if id != "" {
			g.cleanupTask(t, id)
		}
		return code, id
	}
	for _, bad := range []string{`{"headers":[{"name":"Cookie","value":"a=b"}]}`, `{"headers":[{"name":"X-A","value":"a\nb"}]}`, `{"per_second":-1}`} {
		if code, id := make(`,"identity":` + bad); code != 400 || id != "" {
			t.Errorf("%s = %d, hunt %q", bad, code, id)
		}
	}
	code, id := make(`,"identity":{"headers":[{"name":"X-Bug-Bounty","value":"hunter-7"}],"user_agent":"acme/1","per_second":2}`)
	_, plain := make("")
	if code != 201 || id == "" || plain == "" {
		t.Fatalf("create: %d %q %q", code, id, plain)
	}
	n, _ := strconv.ParseInt(id, 10, 64)

	var finding, retest, chat int64
	pg := g.m.pg
	for _, q := range []struct {
		to   *int64
		sql  string
		args []any
	}{
		{&finding, `INSERT INTO findings(task_id, name) VALUES ($1,'x') RETURNING id`, []any{n}},
		{&retest, `INSERT INTO conversations(agent_key, title) VALUES ('auxiliary', 'retest') RETURNING id`, nil},
		{&chat, `INSERT INTO conversations(agent_key, title) VALUES ('auxiliary', 'chat') RETURNING id`, nil},
	} {
		if err := pg.QueryRow(q.sql, q.args...).Scan(q.to); err != nil {
			t.Fatal(q.sql, err)
		}
	}
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM conversations WHERE id IN ($1,$2)`, retest, chat) })
	linkRetest(t, pg, finding, retest)

	send := func(task string, conversation int64) http.Header {
		t.Helper()
		h := http.Header{"User-Agent": {"curl/8"}}
		if err := g.s.identify(context.Background(), task, conversation, h); err != nil {
			t.Fatal(err)
		}
		return h
	}
	start := time.Now()
	for name, h := range map[string]http.Header{"hunt": send(id, 0), "retest": send("", retest)} {
		if h.Get("X-Bug-Bounty") != "hunter-7" || h.Get("User-Agent") != "curl/8 acme/1" {
			t.Errorf("%s: %v", name, h)
		}
	}
	for name, h := range map[string]http.Header{"another hunt": send(plain, 0), "chat": send("", chat), "nobody": send("", 0)} {
		if len(h) != 1 || h.Get("User-Agent") != "curl/8" {
			t.Errorf("%s: %v", name, h)
		}
	}
	if d := time.Since(start); d > 500*time.Millisecond {
		t.Errorf("two requests may go out at once, took %v", d)
	}
	send(id, 0) // the third in this second
	if d := time.Since(start); d < 900*time.Millisecond {
		t.Errorf("a third request went out after %v, the program allows two a second", d)
	}

	// Without what the program demands nothing goes out.
	if err := g.s.identify(context.Background(), "999999999", 0, http.Header{}); err == nil || !strings.Contains(err.Error(), "not sent") {
		t.Errorf("an unknown hunt: %v", err)
	}
}

func linkRetest(t *testing.T, pg *db.DB, finding, conversation int64) {
	t.Helper()
	if _, err := pg.Exec(`INSERT INTO finding_retests(finding_id, conversation_id, snapshot) VALUES ($1,$2,'{}')`, finding, conversation); err != nil {
		t.Fatal(err)
	}
}

// The engine's own requests to a target carry it too: the fingerprint, also after a
// redirect, and the checks whether a target still answers or still bans this client.
func TestOwnRequestsCarryTheIdentity(t *testing.T) {
	var seen []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r.Method+" "+r.URL.Path+" "+r.Header.Get("X-Bug-Bounty"))
		if r.URL.Path == "/old" {
			http.Redirect(w, r, "/new", http.StatusFound)
		}
	}))
	defer srv.Close()
	intercept.SetIdentify(func(_ context.Context, task string, _ int64, h http.Header) error {
		h.Set("X-Bug-Bounty", "hunt "+task)
		return nil
	})
	t.Cleanup(func() { intercept.SetIdentify(nil) })
	ctx := intercept.WithTargetScope(t.Context(), intercept.TargetScope{TaskID: "7"})

	req, err := http.NewRequestWithContext(ctx, "GET", srv.URL+"/old", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := (&http.Client{Transport: &fingerprintProxyTransport{&http.Transport{}}}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	dial := func(ctx context.Context, host string, port int) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(port)))
	}
	if !probeTargetLivenessWithDial(ctx, srv.Listener.Addr().String(), "http", dial, nil) {
		t.Error("the target answers, but counts as gone")
	}
	if c := banCheckWithDial(ctx, srv.Listener.Addr().String(), "http", dial); c.Status != 200 {
		t.Errorf("the check of a ban got %+v", c)
	}
	if want := []string{"GET /old hunt 7", "GET /new hunt 7", "HEAD / hunt 7", "GET / hunt 7"}; !slices.Equal(seen, want) {
		t.Errorf("the target saw %q, want %q", seen, want)
	}
}
