package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/sandbox"
	"github.com/Autumn-27/artex/wire"
	actool "github.com/Autumn-27/norma/tool"
)

// sentCall notes the input a tool gets instead of sending anything.
type sentCall struct {
	actool.CoreTool
	in *string
}

func (t sentCall) Call(_ context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
	*t.in = string(in)
	return actool.Text("sent"), nil
}

// RawHTTP and RaceHTTP dial past the recording proxy. With the scope guard on, every
// request of a call is asked for before the first one goes out, those hidden in a body
// included, and carries what the guard put on it.
func TestGuardedWireAsksForEveryRequest(t *testing.T) {
	var asked []string
	refuse := ""
	SetNetworkGuard(&NetworkGuard{Send: func(_ context.Context, method, url string, h http.Header, body []byte, total int) error {
		if refuse != "" && method == refuse {
			return errors.New("REFUSED by the hunt engine")
		}
		asked = append(asked, fmt.Sprintf("%s %s %s %q of %d", method, url, h.Get("X-Case"), body, total))
		h.Set("X-Program", "hunter-7")
		return nil
	}})
	t.Cleanup(func() { SetNetworkGuard(nil) })
	call := func(tool, in string) (sent, answer string) {
		t.Helper()
		asked = nil
		ts := NewToolSet(nil, "worker")
		real := ts.rawHTTPTool()
		if tool == "RaceHTTP" {
			real = ts.raceHTTPTool()
		}
		res, err := guardedWire{sentCall{real, &sent}}.Call(t.Context(), json.RawMessage(in), &actool.ToolContext{})
		if err != nil {
			t.Fatal(err)
		}
		return sent, res.Flatten()
	}
	want := func(name string, list ...string) {
		t.Helper()
		if !slices.Equal(asked, list) {
			t.Errorf("%s asked for\n  %s\nwant\n  %s", name, strings.Join(asked, "\n  "), strings.Join(list, "\n  "))
		}
	}
	input := func(sent string) (in rawHTTPInput) {
		t.Helper()
		if err := json.Unmarshal([]byte(sent), &in); err != nil {
			t.Fatalf("%q: %v", sent, err)
		}
		return in
	}
	added := wire.Header{Name: "X-Program", Value: "hunter-7"}

	sent, _ := call("RawHTTP", `{"method":"POST","url":"https://app.example/a?b=1","headers":[{"name":"x-case","value":"Keep"}],"body":"hi <b>"}`)
	want("one request", `POST https://app.example/a?b=1 Keep "hi <b>" of 1`)
	if in := input(sent); in.Body != "hi <b>" || !slices.Contains(in.Headers, wire.Header{Name: "x-case", Value: "Keep"}) || !slices.Contains(in.Headers, added) {
		t.Errorf("sent %+v", in)
	}

	sent, _ = call("RawHTTP", `{"requests":[{"url":"https://app.example/1"},{"url":"https://app.example/2","headers":[{"name":"x-program","value":"made up"}]}]}`)
	want("a list", `GET https://app.example/1  "" of 2`, `GET https://app.example/2  "" of 2`)
	if in := input(sent); !slices.Contains(in.Requests[0].Headers, added) || !slices.Equal(in.Requests[1].Headers, []wire.Header{added}) {
		t.Errorf("sent %+v", in.Requests)
	}

	// A request smuggled in the body of another one. All other bytes stay as they were.
	const head, rest = "POST /a HTTP/1.1\r\n", "Host: app.example\r\nTransfer-Encoding : chunked\r\nContent-Length: 4\r\n\r\n0\r\n\r\nDELETE /api/orders/5 HTTP/1.1\r\nHost: admin.internal\r\n\r\n"
	raw, _ := json.Marshal(map[string]string{"url": "https://app.example/", "raw_wire": head + rest})
	sent, _ = call("RawHTTP", string(raw))
	if len(asked) != 2 || !strings.HasPrefix(asked[0], "POST https://app.example/a ") || !strings.HasPrefix(asked[1], "DELETE https://app.example/api/orders/5 ") {
		t.Errorf("a smuggled request: %q", asked)
	}
	if in := input(sent); in.RawWire != head+"X-Program: hunter-7\r\n"+rest {
		t.Errorf("raw bytes changed: %q", in.RawWire)
	}
	refuse = "DELETE"
	if sent, answer := call("RawHTTP", string(raw)); sent != "" || !strings.Contains(answer, "REFUSED by the hunt engine") {
		t.Errorf("a refused call was sent: %q, %q", sent, answer)
	}
	refuse = ""

	sent, _ = call("RaceHTTP", `{"single":{"method":"POST","url":"https://app.example/redeem"},"count":3,"rounds":2,"between_rounds":{"url":"https://app.example/reset"},"mode":"last_byte_h1"}`)
	want("a race", append(slices.Repeat([]string{`POST https://app.example/redeem  "" of 7`}, 6), `GET https://app.example/reset  "" of 7`)...)
	race := raceHTTPInput{}
	if err := json.Unmarshal([]byte(sent), &race); err != nil || race.Count != 3 || race.Rounds != 2 || race.Mode != "last_byte_h1" ||
		!slices.Contains(race.Single.Headers, added) || !slices.Contains(race.BetweenRounds.Headers, added) {
		t.Errorf("sent %q (%v)", sent, err)
	}

	if sent, answer := call("RaceHTTP", fmt.Sprintf(`{"single":{"url":"https://app.example/"},"count":%d}`, wire.MaxRaceTotalRequests+1)); sent != "" || len(asked) != 0 || !strings.Contains(answer, "one call may send") {
		t.Errorf("too many at once: %q, %q", asked, answer)
	}

	sent, _ = call("RawHTTP", `{"desync_probe":{"carrier":{"method":"POST","url":"https://app.example/c"},"smuggled":{"method":"GET","url":"https://app.example/s"},"follower":{"url":"https://app.example/f"},"variants":["CL.TE"]}}`)
	if n := len(asked); n != 1+1+2 {
		t.Errorf("a probe with one variant asked %d times: %q", n, asked)
	}
	if p := input(sent).DesyncProbe; p == nil || p.Carrier == nil || !slices.Contains(p.Carrier.Headers, added) || !slices.Equal(p.Variants, []string{"CL.TE"}) {
		t.Errorf("sent %q", sent)
	}

	// Without a count the tool sends two.
	call("RaceHTTP", `{"single":{"url":"https://app.example/"}}`)
	want("a race without a count", `GET https://app.example/  "" of 2`, `GET https://app.example/  "" of 2`)

	// A model that fills in every field leaves empty modes in the call. The tool ignores
	// them and sends the request, so it is asked for like any other.
	refuse = "DELETE"
	for _, empty := range []string{
		`"desync_probe":{}`, `"desync_probe":{"carrier":{},"smuggled":{"method":"GET"},"follower":{},"variants":[]}`,
		`"requests":[{}]`, `"waf_differential":{}`, `"waf_differential":{"benign_baseline":{"timeout_ms":5000}}`,
	} {
		if sent, answer := call("RawHTTP", `{"method":"DELETE","url":"https://app.example/api/orders/5",`+empty+`}`); sent != "" || !strings.Contains(answer, "REFUSED by the hunt engine") {
			t.Errorf("with %s a refused request was sent: %q, %q", empty, sent, answer)
		}
		if sent, _ := call("RawHTTP", `{"url":"https://app.example/a",`+empty+`}`); !slices.Contains(input(sent).Headers, added) {
			t.Errorf("with %s a harmless request was not sent: %q", empty, sent)
		}
		want(empty, `GET https://app.example/a  "" of 1`)
	}
	refuse = ""

	// The host of a smuggled request is the one the tool writes over it.
	for _, smuggled := range []string{`{"url":"https://app.example/s","headers":[{"name":"host","value":"app.example"}]}`,
		`{"raw_wire":"GET /s HTTP/1.1\r\nHost: app.example\r\n\r\n"}`} {
		var hosts []string
		SetNetworkGuard(&NetworkGuard{Send: func(_ context.Context, _, url string, h http.Header, _ []byte, _ int) error {
			hosts = append(hosts, url+" "+h.Get("Host"))
			return nil
		}})
		sent, _ := call("RawHTTP", `{"desync_probe":{"carrier":{"method":"POST","url":"https://app.example/c"},"smuggled":`+smuggled+`,"follower":{"url":"https://app.example/f"},"smuggled_host":" admin.example ","variants":["cl_te"]}}`)
		if want := []string{"https://app.example/c app.example", "https://app.example/s admin.example", "https://app.example/f app.example", "https://app.example/f app.example"}; !slices.Equal(hosts, want) {
			t.Errorf("a probe with a host of its own asked for %q, want %q", hosts, want)
		}
		if p := input(sent).DesyncProbe; p == nil || p.SmuggledHost != " admin.example " {
			t.Errorf("sent %q", sent)
		}
	}

	SetNetworkGuard(nil)
	const as = `{ "url":"https://app.example/" , "unknown":1 }`
	if sent, _ := call("RawHTTP", as); sent != as {
		t.Errorf("without the guard the call was changed: %q", sent)
	}
}

// Every request of a WAF probe is asked for as it arrives at the target, with the real
// tool: the two it starts from and each variant made of them.
func TestGuardedWireAsksForEveryVariant(t *testing.T) {
	var asked, arrived []string
	line := func(method, uri string, body []byte) string { return fmt.Sprintf("%s %s %q", method, uri, body) }
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		arrived = append(arrived, line(r.Method, r.URL.RequestURI(), body))
		if r.Header.Get("X-Program") != "hunter-7" {
			t.Errorf("%s %s came without what the program demands", r.Method, r.URL)
		}
		if r.URL.Query().Get("id") != "1" || strings.Contains(string(body), "union") {
			w.WriteHeader(http.StatusForbidden)
		}
	}))
	defer srv.Close()
	refuse := ""
	SetNetworkGuard(&NetworkGuard{
		Policy: func(context.Context) *sandbox.EgressPolicy {
			p, err := sandbox.NewEgressPolicy("7", nil, []string{"127.0.0.1/32"}, nil)
			if err != nil {
				t.Error(err)
			}
			return p
		},
		Send: func(_ context.Context, method, url string, h http.Header, body []byte, total int) error {
			if refuse != "" && strings.Contains(url, refuse) {
				return errors.New("REFUSED by the hunt engine")
			}
			asked = append(asked, line(method, strings.TrimPrefix(url, srv.URL), body))
			h.Set("X-Program", "hunter-7")
			return nil
		},
	})
	t.Cleanup(func() { SetNetworkGuard(nil) })
	ctx := wireTestContext("7", nil, &fakeWireRecorder{})
	tools := withWireTools(ctx, NewToolSet(nil, "worker"), nil)
	call := func(variants string) string {
		t.Helper()
		asked, arrived = nil, nil
		in := `{"waf_differential":{"benign_baseline":{"method":"POST","url":"` + srv.URL + `/a?id=1","headers":[{"name":"Content-Type","value":"application/x-www-form-urlencoded"}],"body":"q=shoes"},
			"blocked_probe":{"method":"DELETE","url":"` + srv.URL + `/a?id=5","headers":[{"name":"Content-Type","value":"application/x-www-form-urlencoded"}],"body":"q=union"},"variants":[` + variants + `]}}`
		res, err := tools[0].Call(ctx, json.RawMessage(in), &actool.ToolContext{})
		if err != nil {
			t.Fatal(err)
		}
		return res.Flatten()
	}

	answer := call("")
	if len(arrived) < 10 || !slices.Equal(asked, arrived) {
		t.Errorf("asked for\n  %s\nthe target got\n  %s\n%s", strings.Join(asked, "\n  "), strings.Join(arrived, "\n  "), answer)
	}
	// A variant can name another object than the two requests do.
	refuse = "id=1&id=5"
	if answer := call(`"hpp_query_benign_first"`); len(arrived) != 0 || !strings.Contains(answer, "REFUSED by the hunt engine") {
		t.Errorf("a refused variant: the target got %q, %s", arrived, answer)
	}
	if answer := call(`"charset_utf16be"`); len(arrived) != 3 {
		t.Errorf("one variant: the target got %q, %s", arrived, answer)
	}
}

// What the guard adds arrives at the target, with the real tool.
func TestGuardedWireSendsWhatTheGuardAdds(t *testing.T) {
	var got http.Header
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { got = r.Header }))
	defer srv.Close()
	SetNetworkGuard(&NetworkGuard{
		Policy: func(context.Context) *sandbox.EgressPolicy {
			p, err := sandbox.NewEgressPolicy("7", nil, []string{"127.0.0.1/32"}, nil)
			if err != nil {
				t.Error(err)
			}
			return p
		},
		Send: func(_ context.Context, _, _ string, h http.Header, _ []byte, _ int) error {
			h.Set("X-Program", "hunter-7")
			return nil
		},
	})
	t.Cleanup(func() { SetNetworkGuard(nil) })
	ctx := wireTestContext("7", nil, &fakeWireRecorder{})
	tools := withWireTools(ctx, NewToolSet(nil, "worker"), nil)
	res, err := tools[0].Call(ctx, json.RawMessage(`{"url":"`+srv.URL+`/a"}`), &actool.ToolContext{})
	if err != nil || res.IsError {
		t.Fatalf("%v %s", err, res.Flatten())
	}
	if got.Get("X-Program") != "hunter-7" {
		t.Errorf("the target saw %v", got)
	}
}

// AuthMatrix and the probe tools dial past the recording proxy too. The guard is asked for
// every request they send, with the headers of the account it is sent as.
func TestGuardIsAskedByAuthMatrixAndTheProbes(t *testing.T) {
	m := newMatrixRun(t)
	order := m.record("GET", "/api/orders/1001", "", session(aliceSession))
	cancel := m.record("DELETE", "/api/orders/1001", "", session(aliceSession))
	bob := m.record("GET", "/api/me", "", session(bobSession))
	m.shop.reset()
	m.tr.exchanges = nil

	var asked []string
	policy, err := sandbox.NewEgressPolicy("7", nil, []string{"127.0.0.1/32"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	SetNetworkGuard(&NetworkGuard{Policy: func(context.Context) *sandbox.EgressPolicy { return policy }, Send: func(_ context.Context, method, url string, h http.Header, _ []byte, _ int) error {
		asked = append(asked, method+" "+strings.TrimPrefix(url, m.shop.URL)+" "+h.Get("Cookie"))
		if method == http.MethodDelete {
			return errors.New("REFUSED by the hunt engine")
		}
		h.Set("X-Program", "hunter-7")
		return nil
	}})
	t.Cleanup(func() { SetNetworkGuard(nil) })
	call := func(tool actool.CoreTool, in string) string {
		t.Helper()
		asked = nil
		m.shop.reset()
		res, err := tool.Call(m.ctx, json.RawMessage(in), &actool.ToolContext{})
		if err != nil {
			t.Fatal(err)
		}
		return res.Flatten()
	}
	ts := NewToolSet(nil, "worker")

	out := call(ts.authMatrixTool(), fmt.Sprintf(`{"endpoints":[%q],"identities":[{"label":"bob","exchange_id":%q}]}`, order, bob))
	want := []string{"GET /api/orders/1001 sid=" + aliceSession, "GET /api/orders/1001 ", "GET /api/orders/1001 sid=" + bobSession}
	if !slices.Equal(asked, want) || len(m.shop.seen()) != len(want) {
		t.Errorf("asked %q, sent %q\n%s", asked, m.shop.seen(), out)
	}
	if len(m.tr.exchanges) != len(want) {
		t.Fatalf("recorded %d exchanges, want %d", len(m.tr.exchanges), len(want))
	}
	for _, e := range m.tr.exchanges {
		if !strings.Contains(string(e.RequestHead), "X-Program: hunter-7") {
			t.Errorf("sent without what the program demands: %q", e.RequestHead)
		}
	}

	out = call(ts.authMatrixTool(), fmt.Sprintf(`{"endpoints":[%q],"allow_mutations":true}`, cancel))
	if len(asked) == 0 || len(m.shop.seen()) != 0 || !strings.Contains(out, "refused_by_guard") {
		t.Errorf("a refused deletion: asked %q, sent %q\n%s", asked, m.shop.seen(), out)
	}

	for _, tool := range []struct {
		tool actool.CoreTool
		in   string
	}{
		{ts.verifySQLiTool(), `"param":"q"`},
		{ts.verifyTimingTool(), `"param":"q","payload":"{delay}","delay_s":1`},
		{ts.batchProbeTool(), `"param":"q","probes":[{"value":"1"},{"value":"2"}]`},
		{ts.paramMineTool(), `"candidates":["debug=true"]`},
	} {
		out = call(tool.tool, fmt.Sprintf(`{"request":{"url":%q},%s}`, m.shop.URL+"/search?q=5", tool.in))
		if n := len(m.shop.seen()); n == 0 || n != len(asked) {
			t.Errorf("%s asked %d times and sent %d requests\n%s", tool.tool.Name(), len(asked), n, out)
		}
	}
	out = call(ts.probeBodyContractTool(), fmt.Sprintf(`{"request":{"url":%q,"method":"POST","headers":[{"name":"Content-Type","value":"application/json"}],"body":"{\"q\":\"5\"}"},"candidates":["role"],"allow_mutations":true}`, m.shop.URL+"/search"))
	if n := len(m.shop.seen()); n == 0 || n != len(asked) {
		t.Errorf("probe_body_contract asked %d times and sent %d requests\n%s", len(asked), n, out)
	}
	out = call(ts.probeBodyContractTool(), fmt.Sprintf(`{"request":{"url":%q,"method":"DELETE","body":"{\"q\":\"5\"}"},"allow_mutations":true}`, m.shop.URL+"/search"))
	if n := len(m.shop.seen()); n != 0 {
		t.Errorf("probe_body_contract sent %d deletions\n%s", n, out)
	}
}

// A refusal of the guard reaches the agent of AuthMatrix and the probe tools with its
// reason, once for each, as it does with RawHTTP.
func TestAuthMatrixAndTheProbesSayWhyTheGuardRefused(t *testing.T) {
	m := newMatrixRun(t)
	order := m.record("GET", "/api/orders/1001", "", session(aliceSession))
	policy, err := sandbox.NewEgressPolicy("7", nil, []string{"127.0.0.1/32"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	const why = "not sent: read the object with its owner's session first"
	letThrough, asked := 0, 0
	SetNetworkGuard(&NetworkGuard{Policy: func(context.Context) *sandbox.EgressPolicy { return policy }, Send: func(context.Context, string, string, http.Header, []byte, int) error {
		if asked++; asked > letThrough {
			return errors.New(why)
		}
		return nil
	}})
	t.Cleanup(func() { SetNetworkGuard(nil) })
	inputs := map[string]string{
		authMatrixTool:   fmt.Sprintf(`{"endpoints":[%q]}`, order),
		verifySQLiTool:   fmt.Sprintf(`{"request":{"url":%q},"param":"q"}`, m.shop.URL+"/search?q=5"),
		verifyTimingTool: fmt.Sprintf(`{"request":{"url":%q},"param":"q","payload":"{delay}","delay_s":1}`, m.shop.URL+"/search?q=5"),
		batchProbeTool:   fmt.Sprintf(`{"request":{"url":%q},"param":"q","probes":[{"value":"1"},{"value":"2"}]}`, m.shop.URL+"/search?q=5"),
		paramMineTool:    fmt.Sprintf(`{"request":{"url":%q},"candidates":["debug=true"]}`, m.shop.URL+"/search?q=5"),
		probeBodyContractTool: fmt.Sprintf(`{"request":{"url":%q,"method":"POST","headers":[{"name":"Content-Type","value":"application/json"}],"body":"{\"q\":\"5\"}"},"candidates":["role"],"allow_mutations":true}`,
			m.shop.URL+"/search"),
	}
	for _, letThrough = range []int{0, 2} { // from the first request on, and in the middle of a call
		for _, tool := range withWireTools(m.ctx, NewToolSet(nil, "worker"), nil) {
			in, ok := inputs[tool.Name()]
			if !ok {
				continue
			}
			asked = 0
			res, err := tool.Call(m.ctx, json.RawMessage(in), &actool.ToolContext{})
			if err != nil {
				t.Fatal(err)
			}
			refused := asked > letThrough
			if n := strings.Count(res.Flatten(), why); refused != (n == 1) {
				t.Errorf("%s, %d requests let through of %d: the reason is there %d times\n%s", tool.Name(), letThrough, asked, n, res.Flatten())
			}
		}
	}
}

// RawHTTP signs in again for a session that ended and repeats the request. The guard is asked
// for each of these requests, and one it refuses is not sent.
func TestGuardIsAskedForARenewedSession(t *testing.T) {
	r := newRefreshRun(t)
	cookie := r.login("alice")
	policy, err := sandbox.NewEgressPolicy("7", nil, []string{"127.0.0.1/32"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	var asked []string
	SetNetworkGuard(&NetworkGuard{Policy: func(context.Context) *sandbox.EgressPolicy { return policy }, Send: func(_ context.Context, method, url string, _ http.Header, _ []byte, _ int) error {
		request := method + " " + strings.TrimPrefix(url, r.app.URL)
		again := slices.Contains(asked, request)
		asked = append(asked, request)
		if request == "GET /last" && again {
			return errors.New("REFUSED by the hunt engine")
		}
		return nil
	}})
	t.Cleanup(func() { SetNetworkGuard(nil) })
	tool := guardedWire{NewToolSet(nil, "worker").rawHTTPTool()}
	get := func(path string) refreshAnswer {
		t.Helper()
		in, _ := json.Marshal(map[string]any{"url": r.app.URL + path, "headers": []wire.Header{cookie}})
		res, err := tool.Call(r.ctx, in, &actool.ToolContext{})
		out := refreshAnswer{text: res.Flatten()}
		if err != nil || json.Unmarshal([]byte(out.text), &out) != nil {
			t.Fatalf("GET %s: %v %s", path, err, out.text)
		}
		return out
	}

	r.app.expire()
	get("/orders")
	if got := get("/profile"); got.Status != 200 || got.Refresh == nil || got.Refresh.Result != "refreshed" {
		t.Fatalf("the session was not renewed: %s", got.text)
	}
	if want := []string{"GET /orders", "GET /profile", "GET /account", "POST /login", "GET /profile"}; !slices.Equal(asked, want) {
		t.Errorf("asked for %q, want %q", asked, want)
	}
	if n := len(r.app.take()); n != len(asked) {
		t.Errorf("the target got %d requests, the guard was asked for %d", n, len(asked))
	}

	r.app.expire()
	get("/orders")
	got := get("/last")
	if got.Status != 401 || got.Refresh == nil || got.Refresh.Next != refreshNextNotSent {
		t.Errorf("a refused repetition: %s", got.text)
	}
	if n := len(slices.DeleteFunc(r.app.take(), func(s string) bool { return !strings.HasPrefix(s, "GET /last") })); n != 1 {
		t.Errorf("the target got GET /last %d times, want once", n)
	}
}

// A path with two slashes is a path, not the name of a server.
func TestWireRequestWithTwoSlashes(t *testing.T) {
	for target, want := range map[string]string{
		"//orders/5?a=1":               "https://app.example.com//orders/5?a=1",
		"/%2e/orders/5":                "https://app.example.com/%2e/orders/5",
		"/orders/..;/orders/5":         "https://app.example.com/orders/..;/orders/5",
		"https://other.example.com/x/": "https://app.example.com/x/",
	} {
		r := wireRequest{target: target, header: http.Header{}}
		if got := r.url("https://app.example.com/start"); got != want {
			t.Errorf("%s: %s, want %s", target, got, want)
		}
	}
}
