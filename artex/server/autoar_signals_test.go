package server

import (
	"fmt"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/traffic"
)

type signalHunt struct {
	t     *testing.T
	s     *Server
	id    int64
	store *db.ExplorationStore
	host  string
}

func newSignalHunt(t *testing.T, root string) *signalHunt {
	t.Helper()
	s, _, _ := trafficEvidenceServer(t)
	s.autoar = testAutoARMode("")
	id, exp := newCausalLeadTestTask(t, s, root)
	return &signalHunt{t: t, s: s, id: id, store: s.m.pg.Exploration(exp), host: "app." + root}
}

// send records one exchange of the hunt, as its proxy does, and returns its id.
func (h *signalHunt) send(method, path string, status int, body string, headers ...string) string {
	h.t.Helper()
	head := fmt.Sprintf("%s %s HTTP/1.1\r\nHost: %s\r\nCookie: sid=signal-session\r\nContent-Type: application/json\r\n", method, path, h.host)
	sent := ""
	for _, line := range headers {
		if text, ok := strings.CutPrefix(line, "body:"); ok {
			sent = text
			continue
		}
		head += line + "\r\n"
	}
	id, err := h.s.m.traffic.RecordWireExchange(traffic.WireExchange{
		TaskID: strconv.FormatInt(h.id, 10), Method: method, URL: "https://" + h.host + path, Status: status,
		RequestHead: []byte(head + "\r\n"), RequestBody: []byte(sent),
		ResponseHead: fmt.Appendf(nil, "HTTP/1.1 %d X\r\nContent-Type: application/json\r\n\r\n", status), ResponseBody: []byte(body), DurationMS: 10,
	})
	if err != nil {
		h.t.Fatal(err)
	}
	return id
}

func (h *signalHunt) leads() []agent.PassiveSignalSummary {
	h.t.Helper()
	var out []agent.PassiveSignalSummary
	for _, sig := range h.s.taskPassiveTrafficSignals(h.id) {
		if sig.Kind == signalDirty || sig.Kind == signalTiming {
			out = append(out, sig)
		}
	}
	return out
}

// Every story is one read, a refused request, and the same read with another answer. ARTEX
// makes a lead of each.
func TestOnlyUnexplainedChangesAreLeads(t *testing.T) {
	const (
		one = "3f2b8c1e-7a4d-4e5f-9b60-1c2d3e4f5a6b"
		two = "a81d0f92-55c3-4b7e-8d21-0e9f8a7b6c5d"
	)
	for _, tc := range []struct {
		name          string
		method        string
		status        int
		before, after string
		beforeStatus  int
		afterStatus   int
		beforeHeader  string
		sent          string
		lead          bool
	}{
		{name: "a write that was refused for its content changed the role", method: "POST", status: 422, before: `{"role":"user"}`, after: `{"role":"admin"}`, lead: true},
		{name: "a write that broke on the server", method: "PATCH", status: 500, before: `{"seats":1}`, after: `{"seats":2}`, lead: true},
		{name: "a read that failed", method: "GET", status: 400, before: `{"role":"user"}`, after: `{"role":"admin"}`},
		{name: "a write without a session", method: "POST", status: 401, before: `{"role":"user"}`, after: `{"role":"admin"}`},
		{name: "a write that is not allowed", method: "POST", status: 403, before: `{"role":"user"}`, after: `{"role":"admin"}`},
		{name: "a write to nothing", method: "DELETE", status: 404, before: `{"seats":1}`, after: `{"seats":2}`},
		{name: "a wrong method", method: "PUT", status: 405, before: `{"seats":1}`, after: `{"seats":2}`},
		{name: "a missing condition", method: "POST", status: 412, before: `{"seats":1}`, after: `{"seats":2}`},
		{name: "a wrong type", method: "POST", status: 415, before: `{"seats":1}`, after: `{"seats":2}`},
		{name: "an error with a new id", method: "POST", status: 422, before: `{"errors":[{"uid":"` + one + `","code":"premium"}]}`, after: `{"errors":[{"uid":"` + two + `","code":"premium"}]}`},
		{name: "a new time", method: "POST", status: 422, before: `{"role":"user","at":"2026-12-26T21:58:56.930258Z","exp":1798320000}`, after: `{"role":"user","at":"2026-12-26T22:04:11.120001Z","exp":1798323600}`},
		{name: "a list in another order", method: "POST", status: 422, before: `{"fields":["name","mail","phone"]}`, after: `{"fields":["phone","name","mail"]}`},
		{name: "a list with one more entry", method: "POST", status: 422, before: `{"fields":["name","mail"]}`, after: `{"fields":["name","mail","iban"]}`, lead: true},
		{name: "a page with a new nonce", method: "POST", status: 422, before: `<script nonce="Zk39xQ1mPa77Lw2cVb5T">go()</script>`, after: `<script nonce="b8Rt20fHq61XnYe4Ks9D">go()</script>`},
		{name: "an id that the refused write asked for", method: "POST", status: 422, before: `{"owner":"` + one + `"}`, after: `{"owner":"` + two + `"}`, sent: `{"owner":"` + two + `"}`, lead: true},
		{name: "a read without its version header", method: "POST", status: 422, before: `{"error":"premium feature"}`, after: `{"error":"missing api-version header"}`, beforeStatus: 400, afterStatus: 400, beforeHeader: "Api-Version: 3"},
		{name: "a token that is over", method: "POST", status: 422, before: `{"role":"user"}`, after: `{"error":"token expired"}`, afterStatus: 401},
		{name: "a server in trouble", method: "POST", status: 422, before: `{"role":"user"}`, after: `{"error":"try later"}`, afterStatus: 503},
		{name: "an object that is gone after a refused delete", method: "DELETE", status: 409, before: `{"name":"draft"}`, after: `{"error":"gone"}`, afterStatus: 404, lead: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newSignalHunt(t, "signals.test")
			var header []string
			if tc.beforeHeader != "" {
				header = append(header, tc.beforeHeader)
			}
			h.send("GET", "/api/profile", max(tc.beforeStatus, 200), tc.before, header...)
			h.send(tc.method, "/api/orders", tc.status, `{"error":"refused"}`, "body:"+tc.sent)
			h.send("GET", "/api/profile", max(tc.afterStatus, 200), tc.after)
			leads := h.leads()
			if (len(leads) == 1) != tc.lead || len(leads) > 1 {
				t.Fatalf("leads = %+v, want one: %v", leads, tc.lead)
			}
			h.s.autoar = nil
			if own := h.leads(); len(own) != 1 {
				t.Fatalf("ARTEX finds %d leads in this story, want 1", len(own))
			}
		})
	}
}

func (h *signalHunt) change(n int) (before, sent, after string) {
	h.t.Helper()
	before = h.send("GET", "/api/profile", 200, fmt.Sprintf(`{"seats":%d}`, n))
	sent = h.send("POST", fmt.Sprintf("/api/orders%d", n), 422, `{"error":"refused"}`)
	return before, sent, h.send("GET", "/api/profile", 200, fmt.Sprintf(`{"seats":%d}`, n+1))
}

func (h *signalHunt) checked(state, summary, outcome string) {
	h.t.Helper()
	id, err := h.store.AddNode(db.KindIntent, map[string]any{"summary": summary}, 6, "running", "planner", nil)
	if err != nil {
		h.t.Fatal(err)
	}
	fact, err := h.store.AddNode(db.KindFact, map[string]any{"summary": "the answers are the same for every request", "outcome": outcome}, 0, "confirmed", "work#1", nil)
	if err != nil {
		h.t.Fatal(err)
	}
	if err := h.store.Link(id, db.RelYields, fact); err != nil {
		h.t.Fatal(err)
	}
	if err := h.store.SetIntentState(id, state); err != nil {
		h.t.Fatal(err)
	}
}

func TestOneLeadForARouteUntilACheckAnsweredIt(t *testing.T) {
	h := newSignalHunt(t, "one-lead.test")
	h.change(1)
	first := h.leads()
	_, _, after := h.change(5)
	leads := h.leads()
	if len(first) != 1 || len(leads) != 1 || leads[0].SampleID != after || leads[0].Key != first[0].Key {
		t.Fatalf("two changes on one route: %+v, before that %+v; want the newest under one key", leads, first)
	}
	route := "GET https://" + h.host + "/api/profile"
	h.checked("exhausted", "verify the DIRTY_STATE_MUTATION on "+route, "negative")
	h.checked("done", "verify the DIRTY_STATE_MUTATION on "+route, "incomplete")
	h.checked("done", "verify the DIRTY_STATE_MUTATION on "+route, "blocked")
	h.checked("done", "test the access to "+route, "negative")
	h.checked("done", "verify the DIRTY_STATE_MUTATION on "+route+"s", "negative")
	h.checked("done", "verify the TIMING_ANOMALY on "+route, "negative")
	if leads = h.leads(); len(leads) != 1 {
		t.Fatalf("closed by a check that did not answer it: %+v", leads)
	}
	h.checked("done", "On "+h.host+": verify the DIRTY_STATE_MUTATION causal lead on GET /api/profile (after a refused POST)", "negative")
	if leads = h.leads(); len(leads) != 0 {
		t.Fatalf("a finished check answered it: %+v", leads)
	}
}

func TestLeadIsClosedByTheIDOfItsExchange(t *testing.T) {
	h := newSignalHunt(t, "lead-id.test")
	_, sent, _ := h.change(1)
	h.checked("done", "read exchange "+sent+" again, a causal lead", "verified")
	if leads := h.leads(); len(leads) != 0 {
		t.Fatalf("leads = %+v", leads)
	}
}

func TestNewRefusedRequestIsANewQuestion(t *testing.T) {
	sig := traffic.PassiveSignal{
		Kind: signalDirty, Host: "app.example.com:443", Template: "/api/users/{id}", SampleID: "1798320100-0003",
		Key:    "DIRTY_STATE_MUTATION|1|app.example.com|GET|/api/users/{id}|1798320000-0001|1798320050-0002|1798320100-0003",
		Detail: "POST /api/seats (422) -> GET /api/users/{id}; changed_fields=status",
	}
	about := func(text string, ended int64) []db.AnsweredSignal {
		return []db.AnsweredSignal{{Text: "the causal lead on https://app.example.com" + text, Ended: ended}}
	}
	for name, tc := range map[string]struct {
		checks []db.AnsweredSignal
		want   bool
	}{
		"seen before the check ended":    {about("/api/users/42/ is noise", 1798320200), true},
		"came later, the same request":   {about("/api/users/{id} after post /api/seats is noise", 1798310000), true},
		"came later, another request":    {about("/api/users/{id} after post /api/orders is noise", 1798310000), false},
		"about a route below this one":   {about("/api/users/42/keys is noise", 1798320200), false},
		"about the same route elsewhere": {[]db.AnsweredSignal{{Text: "the causal lead on https://eu.example.com/api/users/42", Ended: 1798320200}}, false},
	} {
		if got := signalAnswered(sig, tc.checks); got != tc.want {
			t.Errorf("%s: answered = %v", name, got)
		}
	}
}

func TestOneSlowAnswerIsNoSignal(t *testing.T) {
	s := &Server{}
	slow := func(took, usual, count int) bool {
		return s.soundSignal(t.Context(), 1, traffic.PassiveSignal{Kind: signalTiming, Count: count,
			Detail: fmt.Sprintf("duration_ms=%d exceeded median_ms=%d + 6*MAD_ms=5 (effective_mad_ms=25)", took, usual)})
	}
	if slow(1700, 250, 1) {
		t.Error("one slow answer is a lead")
	}
	if !slow(1700, 250, 2) || !slow(700, 90, 1) { // the second was reported because it was not the first
		t.Error("a repeated slow answer is no lead")
	}
}

func TestMadeUpWords(t *testing.T) {
	for word, want := range map[string]bool{
		"3f2b8c1e-7a4d-4e5f-9b60-1c2d3e4f5a6b": true,
		"9f86d081884c7d659a2feaa0c55ad015":     true,
		"20261226T215856Z":                     true,
		"order-confirmation-12345":             false,
		"checkout_session_2026":                false,
		"AccessDeniedException":                false,
	} {
		if got := madeUp(word); got != want {
			t.Errorf("%s: %v", word, got)
		}
	}
}
