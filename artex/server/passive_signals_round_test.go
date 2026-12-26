package server

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/traffic"
)

func recordUnowned(t *testing.T, s *Server, e traffic.ExternalExchange) {
	t.Helper()
	if err := s.m.traffic.RecordExternal(e); err != nil {
		t.Fatal(err)
	}
}

func leadsOfKind(leads []agent.PassiveSignalSummary, kind string) []agent.PassiveSignalSummary {
	var out []agent.PassiveSignalSummary
	for _, l := range leads {
		if l.Kind == kind {
			out = append(out, l)
		}
	}
	return out
}

// Every declared host is read, however many a task has: its signals, what the causal
// analyzer found on it, and its proxy stack.
func TestTaskPassiveTrafficSignalsCoverEveryDeclaredHostPG(t *testing.T) {
	s, _, _ := trafficEvidenceServer(t)
	const hosts = 20
	name := func(i int) string { return fmt.Sprintf("many-hosts-%02d.test", i) }
	tid, _ := newCausalLeadTestTask(t, s, name(0))
	for i := range hosts {
		if i > 0 {
			if _, err := s.m.assets.AddOperatorScope(tid, "root_domain", name(i), "test"); err != nil {
				t.Fatal(err)
			}
		}
		recordUnowned(t, s, traffic.ExternalExchange{Method: "GET", URL: "https://" + name(i) + "/config.txt", Status: 200,
			ResponseHeaders: map[string]string{"Content-Type": "text/plain"}, ResponseBody: "key=AKIAIOSFODNN7EXAMPLE"})
	}
	// The causal analyzer reports on whichever host is last in the list of the server.
	targets := s.declaredScopeTargetsForSignals(tid)
	if len(targets) != hosts {
		t.Errorf("%d declared targets, want %d", len(targets), hosts)
	}
	last := targets[len(targets)-1].Host
	observe := func(id, method, path string, status int, contentType, body string) {
		s.m.traffic.CausalAnalyzer().Observe(traffic.Observed{
			ID: id, TaskID: strconv.FormatInt(tid, 10), Method: method, URL: "https://" + last + path, Host: last, Template: path, Status: status, DurationMS: 10,
			ReqHeader: http.Header{"Cookie": {"sid=many"}}, RespHeader: http.Header{"Content-Type": {contentType}}, RespBody: []byte(body),
		})
	}
	observe("before", "GET", "/profile", 200, "application/json", `{"role":"user"}`)
	observe("mutator", "POST", "/login", 403, "application/json", `{"error":"denied"}`)
	observe("after", "GET", "/profile", 200, "application/json", `{"role":"admin"}`)
	observe("topology", "GET", "/", 200, "text/html", "<html>\nHost: internal.router\n</html>")

	leads := s.taskPassiveTrafficSignals(tid)
	seen := map[string]bool{}
	for _, l := range leads {
		if l.Kind == "secret_leak" || strings.Contains(l.Kind, "secret") {
			seen[l.Host] = true
		}
	}
	if len(seen) != hosts {
		t.Errorf("leads on %d hosts, want %d", len(seen), hosts)
	}
	if got := leadsOfKind(leads, "DIRTY_STATE_MUTATION"); len(got) != 1 || !strings.HasPrefix(got[0].Host, last) {
		t.Errorf("causal lead of the last host: %+v", got)
	}
	if stacks := s.taskProxyStacks(tid); len(stacks) != 1 {
		t.Errorf("proxy stacks of the last host: %+v", stacks)
	}
}

// The planner asks for the signals and then for the stacks of one round. Both need the
// wire calls of the task, which are read once for the two.
func TestPlannerRoundReadsWireCallsOncePG(t *testing.T) {
	s, _, _ := trafficEvidenceServer(t)
	const root = "one-round.test"
	tid, expID := newCausalLeadTestTask(t, s, root)
	host := "app." + root
	observe := func(id, method, path string, status int, contentType, body string) {
		s.m.traffic.CausalAnalyzer().Observe(traffic.Observed{
			ID: id, TaskID: strconv.FormatInt(tid, 10), Method: method, URL: "https://" + host + path, Host: host, Template: path, Status: status, DurationMS: 10,
			ReqHeader: http.Header{"Cookie": {"sid=round"}}, RespHeader: http.Header{"Content-Type": {contentType}}, RespBody: []byte(body),
		})
	}
	observe("before", "GET", "/profile", 200, "application/json", `{"role":"user"}`)
	observe("mutator", "POST", "/login", 403, "application/json", `{"error":"denied"}`)
	observe("after", "GET", "/profile", 200, "application/json", `{"role":"admin"}`)
	observe("topology", "GET", "/", 200, "text/html", "<html>\nHost: internal.router\n</html>")

	signals, stacks := s.plannerTraffic()
	if got := leadsOfKind(signals(tid), "DIRTY_STATE_MUTATION"); len(got) != 1 || got[0].Consumed {
		t.Fatalf("dirty lead before any wire call: %+v", got)
	}
	// A call that ends between the two reads is not in the history the round has read:
	// the stacks do not show it, the next round does.
	seq := 0
	appendCausalWireActivity(t, s, expID, &seq, "RawHTTP", `{"url":"https://`+host+`/","raw_wire":"GET / HTTP/1.1\r\nHost: internal.router\r\n\r\n"}`, `{"exchange_ids":["ex-wire"]}`, false)
	tested := func() []string {
		t.Helper()
		got := stacks(tid)
		if len(got) != 1 || got[0].VhostCoverageUnknown {
			t.Fatalf("stacks %+v", got)
		}
		return got[0].TestedVhosts
	}
	if got := tested(); len(got) != 0 {
		t.Fatalf("the stacks read the wire calls a second time in one round: %v", got)
	}
	// The round is over. Stacks without signals before them read for themselves.
	if got := tested(); len(got) != 1 {
		t.Fatalf("tested vhosts in a round of its own: %v", got)
	}
	signals(tid)
	if got := tested(); len(got) != 1 {
		t.Fatalf("tested vhosts in the next round: %v", got)
	}
	// A round of another task is not taken for this one.
	other, _ := newCausalLeadTestTask(t, s, "other-round.test")
	signals(other)
	if got := tested(); len(got) != 1 {
		t.Fatalf("tested vhosts after a round of another task: %v", got)
	}
}

// recordLogin records an accepted login that hands token to user.
func recordLogin(t *testing.T, s *Server, host, user, token string) {
	t.Helper()
	recordUnowned(t, s, traffic.ExternalExchange{Method: "POST", URL: "https://" + host + "/api/login", Status: 200,
		RequestHeaders: map[string]string{"Content-Type": "application/json"}, RequestBody: `{"username":"` + user + `","password":"pw-` + user + `-Zq81"}`,
		ResponseHeaders: map[string]string{"Content-Type": "application/json"}, ResponseBody: `{"access":"` + token + `"}`})
}

func jsonAs(token, method, url string, status int, answer string) traffic.ExternalExchange {
	e := traffic.ExternalExchange{Method: method, URL: url, Status: status, RequestHeaders: map[string]string{},
		ResponseHeaders: map[string]string{"Content-Type": "application/json"}, ResponseBody: answer}
	if token != "" {
		e.RequestHeaders["Authorization"] = "Bearer " + token
	}
	return e
}

const (
	aliceToken = "tok-alice-0123456789abcdef"
	bobToken   = "tok-bob-0123456789abcdef01"
)

func TestPlannerSeesObjectReadByAnotherAccountPG(t *testing.T) {
	s, _, _ := trafficEvidenceServer(t)
	const root = "object-flow.test"
	tid, _ := newCausalLeadTestTask(t, s, root)
	host := "shop." + root
	base := "https://" + host
	recordLogin(t, s, host, "alice", aliceToken)
	recordLogin(t, s, host, "bob", bobToken)
	recordUnowned(t, s, jsonAs(aliceToken, "GET", base+"/api/orders", 200, `{"orders":[{"order_id":88421,"total":12},{"order_id":88422,"total":3}]}`))
	if got := leadsOfKind(s.taskPassiveTrafficSignals(tid), "OBJECT_CROSS_ACCOUNT"); len(got) != 0 {
		t.Fatalf("a lead before anybody else asked: %+v", got)
	}
	recordUnowned(t, s, jsonAs(bobToken, "GET", base+"/api/orders/88421", 200, `{"total":12}`))
	recordUnowned(t, s, jsonAs(bobToken, "GET", base+"/api/orders/88422", 200, `{"total":3}`))
	got := leadsOfKind(s.taskPassiveTrafficSignals(tid), "OBJECT_CROSS_ACCOUNT")
	if len(got) != 1 {
		t.Fatalf("leads %+v, want one for the route", got)
	}
	lead := got[0]
	if lead.Severity != "medium" || lead.Method != "GET" || lead.Template != "/api/orders/{id}" || lead.Host != host || lead.Context != "path" || lead.Count != 2 {
		t.Errorf("lead %+v", lead)
	}
	if len(lead.Detail) > 160 || !strings.HasPrefix(lead.Detail, "order_id of GET /api/orders: given to one account only, another account got 2xx with it") ||
		!strings.HasSuffix(lead.Detail, "diff_identity, traffic_object_flow") {
		t.Errorf("detail (%d characters): %s", len(lead.Detail), lead.Detail)
	}
	text := agent.RenderPassiveSignals(got)
	if !strings.Contains(text, "traffic_object_flow") {
		t.Errorf("the planner text cuts the advice:\n%s", text)
	}
	for _, secret := range []string{"88421", "88422", aliceToken, bobToken, "alice", "bob"} {
		if strings.Contains(fmt.Sprintf("%+v", lead)+text, secret) {
			t.Errorf("%q is in the lead", secret)
		}
	}
}

func TestPlannerSeesAISurfacePG(t *testing.T) {
	s, _, _ := trafficEvidenceServer(t)
	const root = "ai-surface.test"
	tid, _ := newCausalLeadTestTask(t, s, root)
	base := "https://chat." + root
	recordUnowned(t, s, traffic.ExternalExchange{Method: "POST", URL: base + "/v1/chat/completions", Status: 200,
		RequestHeaders:  map[string]string{"Content-Type": "application/json"},
		RequestBody:     `{"model":"gpt-4o-zebra","messages":[{"role":"user","content":"hi"}],"tools":[{"type":"function","function":{"name":"wire_money_now"}}]}`,
		ResponseHeaders: map[string]string{"Content-Type": "text/event-stream"},
		ResponseBody:    "data: {\"choices\":[{\"delta\":{\"content\":\"x\"}}]}\n\n"})
	got := leadsOfKind(s.taskPassiveTrafficSignals(tid), "AI_SURFACE")
	if len(got) != 1 || got[0].Severity != "medium" || got[0].Context != "agent_tools,llm_chat" || got[0].Template != "/v1/chat/completions" ||
		!strings.HasSuffix(got[0].Detail, "; use traffic_ai_surface") {
		t.Fatalf("AI leads %+v", got)
	}
	if text := fmt.Sprintf("%+v", got); strings.Contains(text, "zebra") || strings.Contains(text, "wire_money") {
		t.Errorf("a name of the target is in the lead: %s", text)
	}
}

func TestPlannerSeesTwoSpeedsPG(t *testing.T) {
	s, _, _ := trafficEvidenceServer(t)
	const root = "two-speeds.test"
	tid, _ := newCausalLeadTestTask(t, s, root)
	base := "https://app." + root
	for i := range 16 {
		recordUnowned(t, s, jsonAs("", "GET", base+"/api/search?q="+strconv.Itoa(i), 200, `{"ok":true}`))
	}
	if _, err := s.m.traffic.DB().Exec(`UPDATE exchanges SET duration_ms = CASE WHEN rowid % 2 = 0 THEN 1020 + rowid % 5 ELSE 20 + rowid % 7 END`); err != nil {
		t.Fatal(err)
	}
	got := leadsOfKind(s.taskPassiveTrafficSignals(tid), "TIMING_ANOMALY")
	if len(got) != 1 || got[0].Severity != "medium" || got[0].Context != "two_speeds" || got[0].Template != "/api/search" ||
		!strings.Contains(got[0].Detail, "a cache or a second backend can explain it") || len(got[0].Detail) > 160 {
		t.Fatalf("timing leads %+v", got)
	}
}

func TestPlannerSeesStreamLeadPG(t *testing.T) {
	s, _, _ := trafficEvidenceServer(t)
	tid, _ := newCausalLeadTestTask(t, s, "evidence.local")
	seedStreamFlow(t, s, tid, "live", "websocket", "HTTP/1.1 101 Switching Protocols\n", "", `s2c {"key":"AKIAIOSFODNN7EXAMPLE"}`)
	got := leadsOfKind(s.taskPassiveTrafficSignals(tid), "secret_leak")
	if len(got) != 1 || got[0].Severity != "high" || got[0].Host != "evidence.local" || got[0].Template != "/live" || !strings.HasPrefix(got[0].Detail, "message #1: ") {
		t.Fatalf("stream leads %+v", got)
	}
	if text := agent.RenderPassiveSignals(got); !strings.Contains(text, "message #1: ") || strings.Contains(text, "AKIAIOSFODNN7EXAMPLE") {
		t.Errorf("planner text:\n%s", text)
	}
}
