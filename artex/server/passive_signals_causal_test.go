package server

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/traffic"
)

func newCausalLeadTestTask(t *testing.T, s *Server, root string) (int64, int64) {
	t.Helper()
	s.m.mu.Lock()
	s.m.trafficOn = true
	s.m.mu.Unlock()
	task, err := s.m.CreateTask("causal lead escalation", "probe causal leads", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	tid, _ := strconv.ParseInt(task.ID, 10, 64)
	t.Cleanup(func() { _ = s.m.pg.DeleteTask(tid) })
	if _, err := s.m.assets.AddOperatorScope(tid, "root_domain", root, "test"); err != nil {
		t.Fatal(err)
	}
	return tid, task.ExpID
}

func appendCausalWireActivity(t *testing.T, s *Server, expID int64, seq *int, tool, input, result string, isError bool) {
	t.Helper()
	*seq++
	useID := fmt.Sprintf("causal-wire-%d", *seq)
	if _, err := s.m.pg.Exploration(expID).AppendActivity(db.Activity{
		Kind: "tool_use", Tool: tool, ToolUseID: useID, Detail: input,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.m.pg.Exploration(expID).AppendActivity(db.Activity{
		Kind: "tool_result", Tool: tool, ToolUseID: useID, IsError: isError, Detail: result,
	}); err != nil {
		t.Fatal(err)
	}
}

func TestApplyDirtyCoverageStatusUnknownAndCovered(t *testing.T) {
	t.Parallel()
	sig := agent.PassiveSignalSummary{
		Host: "app.example.test:443", Severity: "high", Kind: "DIRTY_STATE_MUTATION",
		Method: "GET", Template: "/profile",
		Detail: "POST /login (403) -> GET /profile; mutator_exchange_id=mut-2 after_exchange_id=after-3",
	}
	partial := sig
	applyDirtyCoverageStatus(&partial, nil, false)
	if !partial.CoverageUnknown || partial.Consumed {
		t.Fatalf("incomplete history without covering call = %+v, want CoverageUnknown", partial)
	}
	complete := sig
	applyDirtyCoverageStatus(&complete, nil, true)
	if complete.CoverageUnknown || complete.Consumed {
		t.Fatalf("complete history without covering call = %+v, want untested", complete)
	}
	covering := sig
	coverCall := []agent.WireCallCoverage{{
		Tool:   "RaceHTTP",
		Routes: []agent.WireRouteCoverage{{Method: "POST", Host: "app.example.test:443", Path: "/login"}},
	}}
	applyDirtyCoverageStatus(&covering, coverCall, false)
	if !covering.Consumed || covering.CoverageUnknown {
		t.Fatalf("incomplete history with covering call = %+v, want consumed", covering)
	}
	otherAsset := sig
	otherCall := []agent.WireCallCoverage{{
		Tool:   "RaceHTTP",
		Routes: []agent.WireRouteCoverage{{Method: "POST", Host: "other.example.test:443", Path: "/login"}},
	}}
	applyDirtyCoverageStatus(&otherAsset, otherCall, true)
	if otherAsset.Consumed || otherAsset.CoverageUnknown {
		t.Fatalf("other-asset RaceHTTP call consumed lead: %+v", otherAsset)
	}
}

func TestTaskPassiveCausalDirtyLeadConsumedByRaceHTTPPG(t *testing.T) {
	s, _, _ := trafficEvidenceServer(t)
	const root = "causal-dirty.test"
	tid, expID := newCausalLeadTestTask(t, s, root)
	host := "app." + root
	analyzer := s.m.traffic.CausalAnalyzer()
	observe := func(id, method, path string, status int, body string) {
		analyzer.Observe(traffic.Observed{
			ID: id, TaskID: strconv.FormatInt(tid, 10), Method: method,
			URL: "https://" + host + path, Host: host, Template: path, Status: status, DurationMS: 10,
			ReqHeader:  http.Header{"Cookie": {"sid=causal-lead-session"}},
			RespHeader: http.Header{"Content-Type": {"application/json"}},
			RespBody:   []byte(body),
		})
	}
	observe("before-1", "GET", "/profile", 200, `{"role":"user"}`)
	observe("mut-2", "POST", "/login", 403, `{"error":"denied"}`)
	observe("after-3", "GET", "/profile", 200, `{"role":"admin"}`)

	findDirty := func() *agent.PassiveSignalSummary {
		t.Helper()
		for _, sig := range s.taskPassiveTrafficSignals(tid) {
			if sig.Kind == "DIRTY_STATE_MUTATION" && sig.Host == host+":443" {
				cp := sig
				return &cp
			}
		}
		return nil
	}
	dirty := findDirty()
	if dirty == nil {
		t.Fatal("DIRTY_STATE_MUTATION signal missing")
	}
	if dirty.Severity != "high" || dirty.Consumed {
		t.Fatalf("dirty signal before wire call = %+v, want unconsumed high", *dirty)
	}
	before := agent.RenderPassiveSignals(s.taskPassiveTrafficSignals(tid))
	if !strings.Contains(before, "status=UNCONSUMED_CAUSAL_LEAD") || !strings.Contains(before, "mutator_exchange_id=mut-2") || !strings.Contains(before, "after_exchange_id=after-3") {
		t.Fatalf("unconsumed dirty lead not rendered:\n%s", before)
	}

	seq := 0
	coverBoth := `{"requests":[{"method":"POST","url":"https://` + host + `/login"},{"method":"GET","url":"https://` + host + `/profile"}],"rounds":2,"between_rounds":{"method":"POST","url":"https://` + host + `/login"}}`
	invalidBetween := `{"requests":[{"method":"POST","url":"https://` + host + `/login"},{"method":"GET","url":"https://` + host + `/profile"}],"between_rounds":{"method":"POST","url":"https://` + host + `/login"}}`
	// A rejected/unsent RaceHTTP call provides no execution evidence.
	appendCausalWireActivity(t, s, expID, &seq, "RaceHTTP", invalidBetween, "RaceHTTP between_rounds requires rounds >= 2", true)
	if dirty = findDirty(); dirty == nil || dirty.Consumed {
		t.Fatalf("rejected RaceHTTP call consumed lead: %+v", dirty)
	}
	// Repeating only the read route does not exercise the mutator window.
	readOnly := `{"requests":[{"method":"GET","url":"https://` + host + `/profile"},{"method":"GET","url":"https://` + host + `/profile"}],"rounds":2}`
	appendCausalWireActivity(t, s, expID, &seq, "RaceHTTP", readOnly, `{"exchange_ids":["ex-read"]}`, false)
	if dirty = findDirty(); dirty == nil || dirty.Consumed {
		t.Fatalf("read-only RaceHTTP call consumed DIRTY lead: %+v", dirty)
	}
	// Executed burst covering the mutator route consumes the lead.
	appendCausalWireActivity(t, s, expID, &seq, "RaceHTTP", coverBoth, `{"exchange_ids":["ex-1","ex-2"]}`, false)
	dirty = findDirty()
	if dirty == nil || !dirty.Consumed {
		t.Fatalf("dirty signal after covering RaceHTTP call = %+v, want consumed", dirty)
	}
	after := agent.RenderPassiveSignals(s.taskPassiveTrafficSignals(tid))
	if strings.Contains(after, "UNCONSUMED_CAUSAL_LEAD") || strings.Contains(after, "before generic reconnaissance") {
		t.Fatalf("consumed dirty lead still escalated:\n%s", after)
	}
}

func TestTaskProxyStacksMarksVhostsConsumedByWirePG(t *testing.T) {
	s, _, _ := trafficEvidenceServer(t)
	const root = "causal-vhost.test"
	tid, expID := newCausalLeadTestTask(t, s, root)
	host := "app." + root
	s.m.traffic.CausalAnalyzer().Observe(traffic.Observed{
		ID: "topo-1", TaskID: strconv.FormatInt(tid, 10), Method: "GET",
		URL: "https://" + host + "/", Host: host, Template: "/", Status: 200, DurationMS: 10,
		ReqHeader:  http.Header{"Cookie": {"sid=vhost-session"}},
		RespHeader: http.Header{"Content-Type": {"text/html"}},
		RespBody:   []byte("<html>\nHost: internal.router\nHost: alt.internal\nHost: raw.internal\n</html>"),
	})
	stacks := s.taskProxyStacks(tid)
	if len(stacks) != 1 || len(stacks[0].CandidateVhosts) < 3 || len(stacks[0].TestedVhosts) != 0 {
		t.Fatalf("initial stacks = %+v", stacks)
	}
	rendered := agent.RenderProxyStacks(stacks)
	if !strings.Contains(rendered, "status=UNTESTED_CANDIDATE_VHOST") || !strings.Contains(rendered, "internal.router") || !strings.Contains(rendered, "smuggled_host") {
		t.Fatalf("untested candidate vhosts not rendered:\n%s", rendered)
	}

	seq := 0
	appendWire := func(tool, input string) {
		t.Helper()
		appendCausalWireActivity(t, s, expID, &seq, tool, input, `{"exchange_ids":["ex-wire"]}`, false)
	}
	// An unsent/rejected call must not consume a candidate vhost.
	appendCausalWireActivity(t, s, expID, &seq, "RawHTTP", `{"desync_probe":{"carrier":{"method":"POST","url":"https://`+host+`/login"},"smuggled":{"method":"GET","url":"/admin"},"follower":{"method":"GET","url":"/dashboard"},"smuggled_host":"internal.router","variants":["cl_te"]}}`, "Blocked by hook", true)
	if got := s.taskProxyStacks(tid); len(got) != 1 || len(got[0].TestedVhosts) != 0 {
		t.Fatalf("rejected wire call consumed vhost: %+v", got)
	}
	appendWire("RawHTTP", `{"desync_probe":{"carrier":{"method":"POST","url":"https://`+host+`/login"},"smuggled":{"method":"GET","url":"/admin"},"follower":{"method":"GET","url":"/dashboard"},"smuggled_host":"internal.router","variants":["cl_te"]}}`)
	if got := s.taskProxyStacks(tid); len(got) != 1 || len(got[0].TestedVhosts) != 1 || got[0].TestedVhosts[0] != "internal.router" {
		t.Fatalf("after smuggled_host stacks = %+v", got)
	}
	partial := agent.RenderProxyStacks(s.taskProxyStacks(tid))
	if strings.Contains(partial, "untested_candidate_vhosts=internal.router") || strings.Contains(partial, "untested_candidate_vhosts=internal.router,") || !strings.Contains(partial, "untested_candidate_vhosts=alt.internal,raw.internal") {
		t.Fatalf("tested vhost still untested after smuggled_host:\n%s", partial)
	}

	appendWire("RawHTTP", `{"url":"https://`+host+`/","raw_wire":"GET / HTTP/1.1\r\nHost: alt.internal\r\n\r\n"}`)
	appendWire("RawHTTP", `{"url":"https://`+host+`/","raw_wire":"GET /admin HTTP/1.1\r\nHost: raw.internal\r\n\r\n"}`)
	stacks = s.taskProxyStacks(tid)
	if len(stacks) != 1 || len(stacks[0].TestedVhosts) != 3 {
		t.Fatalf("after all wire calls stacks = %+v", stacks)
	}
	done := agent.RenderProxyStacks(stacks)
	if strings.Contains(done, "UNTESTED_CANDIDATE_VHOST") || strings.Contains(done, "untested_candidate_vhosts") || strings.Contains(done, "smuggled_host") {
		t.Fatalf("consumed vhosts still escalated:\n%s", done)
	}
}
