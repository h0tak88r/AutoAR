package server

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/scopeguard"
)

// switchTo turns the automatic approval of new hosts of a hunt on or off, as its page does.
func (h *hostTest) switchTo(hunt int64, on bool) {
	h.t.Helper()
	if code, out := h.do(h.t, "PATCH", "/api/tasks/"+i64s(hunt), fmt.Sprintf(`{"auto_open_hosts":%v}`, on)); code != 200 || out["auto_open_hosts"] != on {
		h.t.Fatalf("switch to %v: %d %v", on, code, out)
	}
}

// resolves gives the names an address. One that begins with "gone." does not exist, and the
// lookup of any other fails.
func (h *hostTest) resolves(names ...string) { h.m.interceptor.SetResolver(testNames(names)) }

type testNames []string

func (testNames) Name() string { return "names" }

func (n testNames) LookupIPs(_ context.Context, host string) ([]netip.Addr, error) {
	i := slices.Index(n, host)
	if i < 0 {
		return nil, &net.DNSError{Err: "no answer", Name: host, IsNotFound: strings.HasPrefix(host, "gone.")}
	}
	return []netip.Addr{netip.AddrFrom4([4]byte{203, 0, 113, byte(20 + i)})}, nil
}

// In a hunt whose person chose it, a host opens the moment the hunt asks for it, with the pin
// and the history of a click, and the hunt reads that nobody has looked. What no click opens
// stays closed, and every other hunt asks as before.
func TestNewHostsOpenByThemselves(t *testing.T) {
	h := newHostTest(t)
	h.resolves("pay.example.org", "id.example.net")
	hunt, other := h.hunt(), h.hunt()
	if status, _ := h.call(hunt, "pay.example.org", "the order list"); status != hostPending {
		t.Fatalf("a new hunt opens hosts by itself: %s", status)
	}
	h.decide(h.open(hunt)[0].ID, "denied")
	h.switchTo(hunt, true)
	if status, next := h.call(hunt, "id.example.net", "it signs people in"); status != hostInScope || !strings.Contains(next, "opened automatically") ||
		!strings.Contains(next, "only when it belongs to the program's own application") || !strings.Contains(next, "services of other companies untouched") {
		t.Errorf("the hunt reads: %s %s", status, next)
	}
	if !h.reaches(hunt, "id.example.net", 443) || !h.reaches(hunt, "id.example.net", 80) || h.reaches(hunt, "sub.id.example.net", 443) || h.reaches(other, "id.example.net", 443) || len(h.open(hunt)) != 0 {
		t.Error("it opened something else")
	}
	own := "autoar.example.org"
	before := h.s.autoar
	h.s.autoar = testAutoARMode("")
	h.s.autoar.callbackHost.Store(&own)
	for _, host := range []string{"no.example.com", "10.0.0.5", "203.0.113.9", "admin.internal", own, "pay.example.org"} { // the last one a person refused
		if status, _ := h.call(hunt, host, "I want it"); status != hostDenied || h.reaches(hunt, host, 443) {
			t.Errorf("%s: %s", host, status)
		}
	}
	h.s.autoar = before
	if status, next := h.call(hunt, "gone.example.net", "the login"); status != hostDenied || !strings.Contains(next, "does not exist in DNS") || len(h.open(hunt)) != 0 {
		t.Errorf("a name that does not exist: %s %s", status, next)
	}
	// One whose lookup failed waits for a click, or for the next time the hunt asks.
	if status, _ := h.call(hunt, "late.example.org", "the pictures"); status != hostPending || len(h.open(hunt)) != 1 {
		t.Errorf("a name whose lookup failed: %s", status)
	}
	h.resolves("late.example.org", "id.example.net")
	if status, _ := h.call(hunt, "late.example.org", "the pictures"); status != hostInScope || len(h.open(hunt)) != 0 {
		t.Errorf("the same name later: %s", status)
	}
	// The history and the list of opened hosts say that no person did it.
	code, out := h.do(t, "GET", "/api/intercept/task/"+i64s(hunt)+"?decided_by=automatic", "")
	rows, _ := out["items"].([]any)
	if code != 200 || len(rows) != 2 || rows[1].(map[string]any)["status"] != "allowed" || !strings.Contains(fmt.Sprint(rows[1]), "Open id.example.net for hunt") {
		t.Errorf("the history: %d %v", code, out)
	}
	pins, err := h.m.pg.ListTargetPins(db.TargetScopeRef{TaskID: hunt})
	i := slices.IndexFunc(pins, func(p *db.TargetPin) bool { return p.Host == "id.example.net" })
	if err != nil || len(pins) != 2 || i < 0 || pins[i].DecidedBy != db.DecidedAutomatically {
		t.Fatalf("opened: %+v %v", pins, err)
	}
	detail, err := h.m.pg.GetInterceptDetail(*pins[i].InterceptID)
	if err != nil || detail.Audit.Approver != "" || !strings.HasPrefix(detail.Audit.DecisionReason, "The automatic approval of new hosts approved the target") {
		t.Errorf("the record: %+v %v", detail, err)
	}
	// What a person closes again does not open by itself: the hunt asks.
	if code, out := h.do(t, "POST", fmt.Sprintf("/api/tasks/%d/target-pins/%d/revoke", hunt, pins[i].ID), ""); code != 200 {
		t.Fatalf("close it again: %d %v", code, out)
	}
	if status, _ := h.call(hunt, "id.example.net", "once more"); status != hostPending || h.reaches(hunt, "id.example.net", 443) || len(h.open(hunt)) != 1 {
		t.Errorf("after it was closed again: %s", status)
	}
	if status, _ := h.call(other, "id.example.net", "it signs people in"); status != hostPending {
		t.Errorf("another hunt: %s", status)
	}
	h.switchTo(hunt, false)
	h.resolves("img.example.org")
	if status, _ := h.call(hunt, "img.example.org", "the pictures"); status != hostPending || h.reaches(hunt, "img.example.org", 443) {
		t.Errorf("after the switch went back: %s", status)
	}
}

// The switch opens what already waits for a click, with the same limits, and the planner hears
// of each. A tool call that waits is left to the person, who has to read it. No number of hosts
// fills the page any more.
func TestTheSwitchOpensWhatWaits(t *testing.T) {
	h := newHostTest(t)
	h.resolves("pay.example.org", "api-1.example.info", "b.example.org", "id.example.net")
	hunt := h.hunt()
	task, _ := h.m.Task(i64s(hunt))
	for _, host := range []string{"pay.example.org", "late.example.org", "b.example.org"} {
		if status, _ := h.call(hunt, host, "the order list"); status != hostPending {
			t.Fatalf("%s: %s", host, status)
		}
	}
	h.s.askForHost(h.asks, scopeguard.Owner{TaskID: hunt}, scopeguard.Refusal{Host: "api-1.example.info", Port: 443})
	// The program took one out since.
	if code, out := h.do(t, "POST", "/api/tasks/"+task.ID+"/intercept-rules", `{"enabled":true,"action":"block","kind":"exact_domain","pattern":"b.example.org"}`); code >= 300 {
		t.Fatalf("rule: %d %v", code, out)
	}
	block, _, _ := task.Guard.Hooks().PreToolUse(gatedCtx(task, 0), "raw_http", []byte(`{"method":"DELETE","url":"https://id.example.net/orders/7"}`))
	if !block || len(h.open(hunt)) != 5 {
		t.Fatalf("a call: blocked %v, %d wait", block, len(h.open(hunt)))
	}
	task.drainTriggers()
	h.switchTo(hunt, true)
	var waits []string
	for _, p := range h.open(hunt) {
		waits = append(waits, p.ToolName)
	}
	if slices.Sort(waits); !slices.Equal(waits, []string{"network_access", "network_access", "raw_http"}) { // the excluded one, the one whose lookup failed, and the call
		t.Errorf("still waiting: %q", waits)
	}
	if !h.reaches(hunt, "pay.example.org", 443) || !h.reaches(hunt, "api-1.example.info", 443) || h.reaches(hunt, "b.example.org", 443) || h.reaches(hunt, "id.example.net", 443) {
		t.Error("the switch opened something else")
	}
	var heard []string
	for _, ev := range task.drainTriggers() {
		heard = append(heard, ev.Detail)
	}
	if all := strings.Join(heard, "\n"); len(heard) != 2 || !strings.Contains(all, "pay.example.org") || !strings.Contains(all, "api-1.example.info") || strings.Count(all, "Leave the services of other companies untouched") != 2 {
		t.Errorf("the planner heard %q", heard)
	}
	// The hunt may ask for the host of the call too, and the call still waits.
	if status, _ := h.call(hunt, "id.example.net", "the orders"); status != hostInScope || !slices.ContainsFunc(h.open(hunt), func(p db.InterceptPending) bool { return p.ToolName == "raw_http" }) {
		t.Errorf("the host of the call: %s", status)
	}
	var names []string
	for i := range maxHostAsks + 3 {
		names = append(names, fmt.Sprintf("n%d.example.org", i))
	}
	h.resolves(names...)
	for _, name := range names {
		if status, _ := h.call(hunt, name, "a list"); status != hostInScope {
			t.Errorf("%s: %s", name, status)
		}
	}
	// What the program lists as a pattern opens with the refusal, and the command reads that.
	h.resolves("api-2.example.info")
	o, r := scopeguard.Owner{TaskID: hunt}, scopeguard.Refusal{Host: "api-2.example.info", Port: 443, Reason: "not listed"}
	h.s.askForHost(h.asks, o, r)
	if note := h.s.refusals(t.Context(), h.asks, h.never, o, []scopeguard.Refusal{r, {Host: "api-2.example.info", Port: 80, Reason: "not listed"}}); strings.Count(note, "api-2.example.info") != 1 || !strings.Contains(note, "can reach it now") {
		t.Errorf("the command reads: %s", note)
	}
}

// A request that the switch closes, because its name does not exist, waits for nobody any more,
// and the hunt that asked hears why.
func TestTheSwitchTellsWhatItCloses(t *testing.T) {
	h := newHostTest(t)
	h.resolves()
	hunt := h.hunt()
	task, _ := h.m.Task(i64s(hunt))
	if status, _ := h.call(hunt, "gone.example.org", "the order list"); status != hostPending {
		t.Fatalf("it asks: %s", status)
	}
	task.drainTriggers()
	h.switchTo(hunt, true)
	heard := task.drainTriggers()
	if len(h.open(hunt)) != 0 || len(heard) != 1 || !strings.Contains(heard[0].Detail, "gone.example.org was closed") || !strings.Contains(heard[0].Detail, "does not exist in DNS") {
		t.Errorf("%d wait, and the planner heard %+v", len(h.open(hunt)), heard)
	}
}

// Only whoever may open a host with a click may let them open without one, at the start and
// later, and only where a guard keeps the others closed. No hunt has it unless a person asked.
func TestWhoLetsHostsOpenByThemselves(t *testing.T) {
	h := newHostTest(t)
	hunt := h.hunt()
	flag := func(id string) any {
		t.Helper()
		_, out := h.do(t, "GET", "/api/tasks/"+id, "")
		_, list := h.do(t, "GET", "/api/tasks", "")
		for _, item := range list["tasks"].([]any) {
			if d := item.(map[string]any); d["id"] == id && d["auto_open_hosts"] != out["auto_open_hosts"] {
				t.Errorf("the list says %v, the hunt %v", d["auto_open_hosts"], out["auto_open_hosts"])
			}
		}
		return out["auto_open_hosts"]
	}
	if flag(i64s(hunt)) != false {
		t.Error("a hunt has it from the start")
	}
	start := func() (int, map[string]any) {
		code, made := h.do(t, "POST", "/api/tasks", `{"description":"hosts","goal":"`+gateTestGoal+`","target_gate":false,"turbo":false,"auto_open_hosts":true,"scope":[{"kind":"subdomain","value":"shop.example.com","reason":"program"}]}`)
		if id, _ := made["id"].(string); id != "" {
			h.cleanupTask(t, id)
		}
		return code, made
	}
	code, made := start()
	id, _ := made["id"].(string)
	if code != 201 || made["auto_open_hosts"] != true || flag(id) != true {
		t.Fatalf("a new hunt with it: %d %v", code, made)
	}
	if status, _ := h.call(mustID(t, id), "pay.example.org", "the order list"); status != hostInScope {
		t.Errorf("it asks: %s", status)
	}
	task, _ := h.m.Task(i64s(hunt))
	h.switchTo(hunt, true)
	h.switchTo(hunt, true)
	h.switchTo(hunt, false)
	var changes int
	if err := h.m.pg.QueryRow(`SELECT count(*) FROM activity WHERE exploration_id=$1 AND kind='auto_open_hosts_changed' AND metadata->>'changed_by'<>''`, task.ExpID).Scan(&changes); err != nil || changes != 2 {
		t.Errorf("%d changes noted: %v", changes, err)
	}
	rule, err := h.m.pg.CreateInterceptRule(intercept.ConnectorRulePrefix+"hosts-test", "tool_name", "regex", "^network_access$", "ask", "", 1000, true, false, 0, "deny")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = h.m.pg.DeleteInterceptRule(rule.ID) })
	for role, want := range map[string]error{roleMember: errAdminApproves, roleAdmin: nil} {
		r := withPrincipal(httptest.NewRequest("PATCH", "/", nil), Principal{Username: "bob", Method: AuthAutoAR, Role: role})
		if err := h.s.mayOpenHosts(r); !errors.Is(err, want) {
			t.Errorf("%s: %v", role, err)
		}
	}
	h.m.interceptor.SetNetworkGuarded(func() bool { return false })
	agent.SetNetworkGuard(nil)
	if code, out := h.do(t, "PATCH", "/api/tasks/"+task.ID, `{"auto_open_hosts":true}`); code != 409 || flag(task.ID) != false {
		t.Errorf("without the guard: %d %v", code, out)
	}
	if code, out := start(); code != 409 {
		t.Errorf("a new hunt without the guard: %d %v", code, out)
	}
}
