package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/scopeguard"
	actool "github.com/Autumn-27/norma/tool"
)

type hostTest struct {
	*gateServer
	t     *testing.T
	asks  *scopeAsks
	never []netip.Prefix
}

// newHostTest is an engine whose scope guard asks for hosts, without the network of one.
func newHostTest(t *testing.T) *hostTest {
	t.Helper()
	h := &hostTest{gateServer: newGateServer(t), t: t, asks: &scopeAsks{}, never: []netip.Prefix{netip.MustParsePrefix("203.0.113.9/32")}}
	h.m.interceptor.SetResolver(&countingResolver{answers: map[string][]string{"pay.example.org": {"203.0.113.7"}, "id.example.net": {"203.0.113.8"}, "api-1.example.info": {"203.0.113.10"}}})
	h.m.interceptor.SetNetworkGuarded(func() bool { return true })
	h.s.wireTargetDecisions()
	agent.SetNetworkGuard(&agent.NetworkGuard{Ask: h.ask})
	t.Cleanup(func() { agent.SetNetworkGuard(nil) })
	return h
}

func (h *hostTest) ask(ctx context.Context, hunt int64, host, reason string) (string, string, error) {
	return h.s.askHost(ctx, h.asks, h.never, hunt, host, reason)
}

// hunt starts one in Turbo mode on shop.example.com, whose program excludes no.example.com
// and lists the pattern api-*.example.info.
func (h *hostTest) hunt() int64 {
	h.t.Helper()
	_, made := h.do(h.t, "POST", "/api/tasks", `{"description":"hosts","goal":"`+gateTestGoal+`","target_gate":true,"turbo":true,"scope":[{"kind":"subdomain","value":"shop.example.com","reason":"program"}]}`)
	id, _ := made["id"].(string)
	h.cleanupTask(h.t, id)
	for _, r := range []string{`{"enabled":true,"action":"block","kind":"exact_domain","pattern":"no.example.com"}`, `{"enabled":true,"action":"allow","kind":"domain_suffix","pattern":"example.info","note":"covers api-*.example.info, *.web-*.example.info (AutoAR)"}`} {
		if code, out := h.do(h.t, "POST", "/api/tasks/"+id+"/intercept-rules", r); code >= 300 {
			h.t.Fatalf("rule %s: %d %v", r, code, out)
		}
	}
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		h.t.Fatal(err)
	}
	return n
}

// call is network_access as a worker of the hunt has it.
func (h *hostTest) call(hunt int64, host, reason string) (status, next string) {
	h.t.Helper()
	ts := agent.NewToolSet(nil, "worker")
	ts.SetTaskID(hunt)
	var tool actool.CoreTool
	for _, c := range ts.WorkerTools() {
		if c.Name() == "network_access" {
			tool = c
		}
	}
	in, _ := json.Marshal(map[string]string{"host": host, "reason": reason})
	res, err := tool.Call(h.t.Context(), in, nil)
	var out struct {
		Status string `json:"status"`
		Next   string `json:"next_action"`
	}
	if err != nil || res.IsError || json.Unmarshal([]byte(res.Flatten()), &out) != nil {
		h.t.Fatalf("network_access %s: %v %s", host, err, res.Flatten())
	}
	return out.Status, out.Next
}

// open are the cards of the hunt that wait for a click.
func (h *hostTest) open(hunt int64) (out []db.InterceptPending) {
	h.t.Helper()
	pending, err := h.m.pg.ListPendingIntercepts()
	if err != nil {
		h.t.Fatal(err)
	}
	for _, p := range pending {
		if p.TaskID != nil && *p.TaskID == strconv.FormatInt(hunt, 10) {
			out = append(out, p)
		}
	}
	return out
}

// reaches is what the scope guard lets the hunt connect to.
func (h *hostTest) reaches(hunt int64, host string, port int) bool {
	h.t.Helper()
	p, err := h.s.scopePolicy(scopeguard.Owner{TaskID: hunt}, h.never)
	if err != nil {
		h.t.Fatal(err)
	}
	return p.CheckName(h.t.Context(), host, port) == nil
}

func (h *hostTest) decide(id int64, decision string) {
	h.t.Helper()
	if code, out := h.do(h.t, "POST", fmt.Sprintf("/api/intercept/pending/%d/decide", id), `{"decision":"`+decision+`"}`); code != 200 {
		h.t.Fatalf("%s: %d %v", decision, code, out)
	}
}

// network_access works behind the scope guard: one card for a host, which a person's click
// opens for this hunt, for every program it runs and on both ports of the web. Turbo does not.
func TestHostIsOpenedWithOneClick(t *testing.T) {
	h := newHostTest(t)
	hunt, other := h.hunt(), h.hunt()
	if status, _ := h.call(hunt, "shop.example.com", "the target"); status != hostInScope {
		t.Errorf("a host in scope: %s", status)
	}
	for _, host := range []string{"no.example.com", "10.0.0.5", "127.0.0.1", "169.254.169.254", "203.0.113.9", "admin.internal"} {
		if status, next := h.call(hunt, host, "I want it"); status != hostDenied || !strings.Contains(next, "stays closed") {
			t.Errorf("%s: %s %s", host, status, next)
		}
	}
	if n := len(h.open(hunt)); n != 0 {
		t.Fatalf("%d cards for hosts nobody can open", n)
	}

	const reason = "the sign-up form of the shop\nsends its data there"
	for range 2 { // asked again, there is still one card
		if status, next := h.call(hunt, "pay.example.org", reason); status != hostPending || !strings.Contains(next, "one click") {
			t.Fatalf("asked: %s %s", status, next)
		}
	}
	cards := h.open(hunt)
	if len(cards) != 1 {
		t.Fatalf("%d cards, want 1", len(cards))
	}
	for _, want := range []string{"Title: Open pay.example.org for hunt " + strconv.FormatInt(hunt, 10), "Reason: the sign-up form of the shop sends its data there\n", "does not list this host", "every port"} {
		if !strings.Contains(cards[0].Reason, want) {
			t.Errorf("the card lacks %q: %s", want, cards[0].Reason)
		}
	}
	for _, port := range []int{80, 443} {
		if h.reaches(hunt, "pay.example.org", port) {
			t.Errorf("port %d is open before anybody clicked, in Turbo mode", port)
		}
	}

	task, _ := h.m.Task(strconv.FormatInt(hunt, 10))
	task.drainTriggers()
	h.decide(cards[0].ID, "allowed")
	for _, port := range []int{80, 443} {
		if !h.reaches(hunt, "pay.example.org", port) {
			t.Errorf("port %d is closed after the click", port)
		}
		if h.reaches(other, "pay.example.org", port) {
			t.Errorf("port %d is open for another hunt", port)
		}
	}
	if heard := task.drainTriggers(); len(heard) != 1 || !strings.Contains(heard[0].Detail, "pay.example.org") || !strings.Contains(heard[0].Detail, "allowed") {
		t.Errorf("the planner heard %+v", heard)
	}
	if status, _ := h.call(hunt, "pay.example.org", reason); status != hostInScope || len(h.open(hunt)) != 0 {
		t.Errorf("asked for an open host: %s", status)
	}
	if h.reaches(hunt, "sub.pay.example.org", 443) || h.reaches(hunt, "example.org", 443) {
		t.Error("the click opened more than the host")
	}

	// A no is a no for this hunt.
	h.call(hunt, "id.example.net", "it signs people in")
	h.decide(h.open(hunt)[0].ID, "denied")
	if status, next := h.call(hunt, "id.example.net", "another reason"); status != hostDenied || !strings.Contains(next, "refused") || len(h.open(hunt)) != 0 {
		t.Errorf("after a no: %s %s", status, next)
	}
	if status, _ := h.call(other, "id.example.net", "it signs people in"); status != hostPending {
		t.Errorf("another hunt: %s", status)
	}
}

// A sweep over a list of names does not fill the page of a person.
func TestFewHostsWaitForAClick(t *testing.T) {
	h := newHostTest(t)
	hunt := h.hunt()
	for i := range maxHostAsks {
		if status, _ := h.call(hunt, fmt.Sprintf("n%d.example.org", i), "a list"); status != hostPending {
			t.Fatalf("host %d: %s", i, status)
		}
	}
	if status, next := h.call(hunt, "last.example.org", "a list"); status != hostNotAsked || !strings.Contains(next, "5 hosts") {
		t.Errorf("one more: %s %s", status, next)
	}
	// Neither does what the guard asks by itself for a pattern of the program.
	h.s.askForHost(h.asks, scopeguard.Owner{TaskID: hunt}, scopeguard.Refusal{Host: "api-1.example.info", Port: 443})
	if n := len(h.open(hunt)); n != maxHostAsks {
		t.Errorf("%d cards, want %d", n, maxHostAsks)
	}
	h.decide(h.open(hunt)[0].ID, "denied")
	if status, _ := h.call(hunt, "last.example.org", "a list"); status != hostPending {
		t.Errorf("after one was decided: %s", status)
	}
}

// What a command reads about a refused host says which can be asked for.
func TestRefusalSaysWhatCanBeAskedFor(t *testing.T) {
	h := newHostTest(t)
	hunt := h.hunt()
	o := scopeguard.Owner{TaskID: hunt}
	rs := []scopeguard.Refusal{{Host: "pay.example.org", Port: 443, Reason: "not listed"}, {Host: "pay.example.org", Port: 80, Reason: "not listed"},
		{Host: "no.example.com", Port: 443, Reason: "excluded"}, {Host: "10.0.0.5", Port: 80, Reason: "private"},
		{Host: "api-1.example.info", Port: 443, Reason: "not listed"}, {Host: "late.example.org", Reason: "this hunt is paused", Unchecked: true}}
	h.s.askForHost(h.asks, o, rs[4])
	if cards := h.open(hunt); len(cards) != 1 || !strings.Contains(cards[0].Reason, "A pattern of the program's scope covers this host.") {
		t.Fatalf("cards: %+v", cards)
	}
	parts := func() (final, asked, may string) {
		note := h.s.refusals(t.Context(), h.asks, h.never, o, rs)
		note, may, _ = strings.Cut(note, "does not list:\n")
		final, asked, _ = strings.Cut(note, "Nothing was sent to ")
		return final, asked, may
	}
	final, asked, may := parts()
	if !strings.Contains(final, "no.example.com") || !strings.Contains(final, "10.0.0.5") || !strings.Contains(final, "This is final") || strings.Contains(final, "pay.") || strings.Contains(final, "api-1.") {
		t.Errorf("closed for good: %s", final)
	}
	if !strings.HasPrefix(asked, "api-1.example.info.") {
		t.Errorf("asked: %s", asked)
	}
	if strings.Count(may, "pay.example.org") != 1 || !strings.Contains(may, "network_access") || strings.Contains(may, "no.example.com") || strings.Contains(may, "late.") {
		t.Errorf("can be asked for: %s", may)
	}
	h.decide(h.open(hunt)[0].ID, "denied")
	if final, asked, _ := parts(); !strings.Contains(final, "api-1.example.info") || asked != "" {
		t.Errorf("after a no: final %s, asked %s", final, asked)
	}
}

// The rule of a pattern covers more than the program lists, and a person has to read which.
func TestOnlyWhatAPatternNamesIsListed(t *testing.T) {
	h := newHostTest(t)
	hunt := i64s(h.hunt())
	for host, want := range map[string]bool{
		"www.example.com": false, "example.org": false,
		"api-1.example.info": true, "API-1.example.info.": true, "www.example.info": false, "example.info": false, "api-1.x.example.info": false, "x.api-1.example.info": false,
		"a.web-2.example.info": true, "a.b.web-2.example.info": true, "web-2.example.info": false,
	} {
		if got, err := h.s.listsHost(hunt, host); err != nil || got != want {
			t.Errorf("%s: listed %v %v", host, got, err)
		}
	}
}
