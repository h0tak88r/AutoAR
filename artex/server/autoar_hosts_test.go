package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/sandbox"
	"github.com/Autumn-27/artex/scopeguard"
	"github.com/Autumn-27/artex/traffic"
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

// A hunt whose approvals are off asks for a host in the same way: no call waits for it, and
// what a person was asked before they went off stays open.
func TestHostsAreAskedForWithApprovalsOff(t *testing.T) {
	h := newHostTest(t)
	hunt := h.hunt()
	task, _ := h.m.Task(i64s(hunt))
	gate := func(on string) {
		t.Helper()
		if code, out := h.do(t, "PATCH", "/api/tasks/"+task.ID, `{"target_gate":`+on+`}`); code != 200 {
			t.Fatalf("the gate: %d %v", code, out)
		}
	}
	h.call(hunt, "id.example.net", "it signs people in")
	before := h.open(hunt)
	gate("false")
	if now := h.open(hunt); len(before) != 1 || len(now) != 1 || now[0].ID != before[0].ID {
		t.Fatalf("what waited: %+v, then %+v", before, now)
	}
	if status, next := h.call(hunt, "pay.example.org", "the order list comes from there"); status != hostPending || !strings.Contains(next, "one click") {
		t.Fatalf("asked: %s %s", status, next)
	}
	for _, host := range []string{"no.example.com", "10.0.0.5", "203.0.113.9"} {
		if status, _ := h.call(hunt, host, "I want it"); status != hostDenied {
			t.Errorf("%s: %s", host, status)
		}
	}
	h.s.askForHost(h.asks, scopeguard.Owner{TaskID: hunt}, scopeguard.Refusal{Host: "api-1.example.info", Port: 443})
	if n := len(h.open(hunt)); n != 3 {
		t.Errorf("%d cards, want 3", n)
	}
	// The page has a button for each.
	_, out := h.do(t, "GET", "/api/tasks/"+task.ID+"/blockers", "")
	var offered []string
	items, _ := out["items"].([]any)
	for _, item := range items {
		b := item.(map[string]any)
		offered = append(offered, fmt.Sprint(b["kind"], " ", b["host"]))
	}
	if slices.Sort(offered); !slices.Equal(offered, []string{"host api-1.example.info", "host id.example.net", "host pay.example.org"}) {
		t.Errorf("the page offers %q", offered)
	}
	task.drainTriggers()
	for _, p := range h.open(hunt) {
		h.decide(p.ID, map[bool]string{true: "allowed", false: "denied"}[strings.Contains(p.Reason, "Open pay.example.org")])
	}
	if !h.reaches(hunt, "pay.example.org", 443) || h.reaches(hunt, "id.example.net", 443) || task.targetGate.Load() {
		t.Error("the clicks opened something else")
	}
	if heard := task.drainTriggers(); len(heard) != 3 {
		t.Errorf("the planner heard %+v", heard)
	}
	if status, _ := h.call(hunt, "id.example.net", "once more"); status != hostDenied {
		t.Errorf("after a no: %s", status)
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

// Reading a page waits for nobody: WebFetch goes where a command of the hunt may go, and any
// other host is refused at once, without a card.
func TestWebFetchAsksNobody(t *testing.T) {
	t.Setenv(envScopeAllowHosts, "tools.example.com")
	h := newHostTest(t)
	h.m.interceptor.SetGuardLets(h.s.guardLets(h.never))
	h.m.interceptor.SetResolver(&countingResolver{answers: map[string][]string{"shop.example.com": {"203.0.113.5"}, "tools.example.com": {"203.0.113.6"},
		"www.tools.example.com": {"203.0.113.6"}, "old.tools.example.com": {"198.51.100.9"}, "pay.example.org": {"203.0.113.7"}}})
	hunt := h.hunt()
	if code, out := h.do(t, "POST", "/api/tasks/"+i64s(hunt)+"/intercept-rules", `{"enabled":true,"action":"block","kind":"fuzzy_ip","pattern":"198.51.100."}`); code >= 300 {
		t.Fatalf("rule: %d %v", code, out)
	}
	task, _ := h.m.Task(strconv.FormatInt(hunt, 10))
	fetch := func(url string) (bool, string) {
		t.Helper()
		in, _ := json.Marshal(map[string]string{"url": url, "prompt": "x"})
		start := time.Now()
		block, msg, _ := task.Guard.Hooks().PreToolUse(gatedCtx(task, time.Minute), "WebFetch", in)
		if took := time.Since(start); took > 20*time.Second {
			t.Errorf("%s waited %s", url, took)
		}
		return block, msg
	}
	for _, url := range []string{"https://shop.example.com/a", "https://tools.example.com/q?x=1", "https://www.tools.example.com:8443/"} {
		if block, msg := fetch(url); block {
			t.Errorf("%s: %s", url, msg)
		}
	}
	for _, url := range []string{"https://pay.example.org/", "https://pay.example.org/again", "http://127.0.0.1:8080/", "http://10.0.0.5/", "http://203.0.113.9/", "https://pypi.org.example.net/"} {
		if block, msg := fetch(url); !block || !strings.Contains(msg, intercept.TargetClosed) || !strings.Contains(msg, "network_access") {
			t.Errorf("%s: %v %s", url, block, msg)
		}
	}
	for _, url := range []string{"https://no.example.com/", "https://old.tools.example.com/"} { // by its name, and by its address
		if block, msg := fetch(url); !block || !strings.Contains(msg, intercept.TargetRuleBlocked) {
			t.Errorf("%s, which a rule excludes: %v %s", url, block, msg)
		}
	}
	if n := len(h.open(hunt)); n != 0 {
		t.Fatalf("%d cards", n)
	}
	// What a person opened after all is open for WebFetch too, on every port.
	h.call(hunt, "pay.example.org", "the sign-up form needs it")
	h.decide(h.open(hunt)[0].ID, "allowed")
	for _, url := range []string{"https://pay.example.org/", "http://pay.example.org:8080/"} {
		if block, msg := fetch(url); block {
			t.Errorf("%s after the click: %s", url, msg)
		}
	}
	wrapped := `{"tool_name":"WebFetch","params":{"url":"https://pages.example.net/","prompt":"x"}}`
	if block, msg, _ := task.Guard.Hooks().PreToolUse(gatedCtx(task, time.Minute), "ExecuteExtraTool", []byte(wrapped)); !block || !strings.Contains(msg, intercept.TargetClosed) {
		t.Errorf("inside another call: %v %s", block, msg)
	}
	if n := len(h.open(hunt)); n != 0 {
		t.Errorf("%d cards at the end", n)
	}
	// The records say what was closed, once, and what a person had opened.
	var closed, approved int
	if err := h.m.pg.QueryRow(`SELECT count(*) FILTER (WHERE status='denied' AND reason LIKE 'TARGET_CLOSED: pay.example.org:443 %'), count(*) FILTER (WHERE status='allowed' AND reason LIKE 'Target pay.example.org:443 is covered by pin %')
		FROM intercept_pending WHERE task_id=$1 AND tool_name='WebFetch'`, i64s(hunt)).Scan(&closed, &approved); err != nil || closed != 1 || approved != 1 {
		t.Errorf("records: %d closed, %d approved, %v", closed, approved, err)
	}
}

// The engine's own look at a target that stopped answering opens no card either, for a host of
// every hunt and for one the hunt may not reach.
func TestHealthProbeAsksNobody(t *testing.T) {
	t.Setenv(envScopeAllowHosts, "tools.example.com")
	h := newHostTest(t)
	h.m.interceptor.SetGuardLets(h.s.guardLets(h.never))
	at := []string{"203.0.113.20"}
	h.m.interceptor.SetResolver(&countingResolver{answers: map[string][]string{"tools.example.com": at, "shop.example.com": at, "pay.example.org": at}})
	hunt := h.hunt()
	agent.SetNetworkGuard(&agent.NetworkGuard{Ask: h.ask, Policy: func(ctx context.Context) *sandbox.EgressPolicy {
		p, err := h.s.scopePolicy(scopeguard.Owner{TaskID: hunt}, h.never)
		if err != nil {
			t.Error(err)
		}
		return p
	}})
	ctx := sandbox.WithResolver(t.Context(), func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("203.0.113.20")}, nil
	})
	for host, blocked := range map[string]bool{"tools.example.com": false, "shop.example.com": false, "pay.example.org": true} {
		dial, _, ok := h.s.targetProbeDial(ctx, traffic.TargetHealthEvent{TaskID: strconv.FormatInt(hunt, 10), Host: host + ":443", Scheme: "https"})
		if !ok {
			t.Fatalf("%s: no probe", host)
		}
		short, cancel := context.WithTimeout(ctx, 300*time.Millisecond) // nobody answers at this address
		conn, err := dial(short, host, 443)
		cancel()
		if conn != nil {
			conn.Close()
		}
		if errors.Is(err, errTargetProbeBlocked) != blocked || err != nil && strings.Contains(err.Error(), "TARGET_") {
			t.Errorf("%s: %v", host, err)
		}
	}
	if n := len(h.open(hunt)); n != 0 {
		t.Errorf("%d cards", n)
	}
}
