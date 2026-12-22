package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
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

	SetNetworkGuard(nil)
	const as = `{ "url":"https://app.example/" , "unknown":1 }`
	if sent, _ := call("RawHTTP", as); sent != as {
		t.Errorf("without the guard the call was changed: %q", sent)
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
