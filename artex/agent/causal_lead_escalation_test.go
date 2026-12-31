package agent

import (
	"strings"
	"testing"

	"github.com/Autumn-27/artex/traffic"
)

func TestParseWireCallCoverageRoutesAndVhosts(t *testing.T) {
	t.Parallel()
	t.Run("RawHTTP direct request Host pinned", func(t *testing.T) {
		cov := ParseWireCallCoverage("RawHTTP", `{"method":"GET","url":"http://app.example.test:8080/profile","headers":[{"name":"Host","value":"internal.router"}]}`)
		if !cov.CoversRoute("app.example.test:8080", "GET", "/profile") {
			t.Fatalf("route not covered: %+v", cov)
		}
		if !cov.TestsVhost("internal.router") {
			t.Fatalf("vhost not covered: %+v", cov)
		}
		if cov.CoversRoute("app.example.test:8080", "POST", "/profile") {
			t.Fatalf("method mismatch reported covered: %+v", cov)
		}
	})

	t.Run("RawHTTP desync_probe smuggled_host and relative smuggled URL", func(t *testing.T) {
		input := `{"desync_probe":{"carrier":{"method":"POST","url":"https://app.example.test/login"},"smuggled":{"method":"GET","url":"/admin_panel"},"follower":{"method":"GET","url":"/dashboard"},"smuggled_host":"internal.router:8001","variants":["cl_te"]}}`
		cov := ParseWireCallCoverage("RawHTTP", input)
		if !cov.TestsVhost("internal.router:8001") || !cov.TestsVhostOnAsset("internal.router:8001", "app.example.test:443") {
			t.Fatalf("smuggled_host not covered on carrier asset: %+v", cov)
		}
		if cov.TestsVhost("other.internal") {
			t.Fatalf("unrelated vhost covered: %+v", cov)
		}
		if !cov.CoversRoute("internal.router:8001", "GET", "/admin_panel") {
			t.Fatalf("relative smuggled route not covered under smuggled_host: %+v", cov)
		}
		if cov.CoversRoute("app.example.test:443", "GET", "/admin_panel") {
			t.Fatalf("smuggled route counted under decoy URL Host despite smuggled_host: %+v", cov)
		}
		if !cov.CoversRoute("app.example.test:443", "POST", "/login") {
			t.Fatalf("carrier route not covered: %+v", cov)
		}
		if !cov.CoversRoute("app.example.test:443", "GET", "/dashboard") {
			t.Fatalf("follower route not covered: %+v", cov)
		}
	})

	t.Run("RaceHTTP rounds between_rounds and template placeholder", func(t *testing.T) {
		input := `{"requests":[{"method":"GET","url":"https://app.example.test:443/items/42"},{"method":"POST","url":"https://app.example.test:443/items/42/reset"}],"rounds":3,"between_rounds":{"method":"GET","url":"https://app.example.test:443/items/42"}}`
		cov := ParseWireCallCoverage("RaceHTTP", input)
		if !cov.CoversRoute("app.example.test:443", "GET", "/items/{id}") {
			t.Fatalf("placeholder route not covered: %+v", cov)
		}
		if cov.CoversRoute("app.example.test:443", "GET", "/items/{id}/edit") {
			t.Fatalf("longer template reported covered: %+v", cov)
		}
		if !cov.CoversRoute("app.example.test:443", "POST", "/items/42/reset") {
			t.Fatalf("second request not covered: %+v", cov)
		}
	})

	t.Run("RawHTTP raw_wire Host line and summary prefix fallback", func(t *testing.T) {
		cov := ParseWireCallCoverage("RawHTTP", `{"url":"http://app.example.test/","raw_wire":"GET /admin HTTP/1.1\r\nHost: raw.internal\r\n\r\n"}`)
		if !cov.TestsVhost("raw.internal") || !cov.CoversRoute("app.example.test:80", "GET", "/admin") {
			t.Fatalf("raw_wire coverage = %+v", cov)
		}
		if !cov.TestsVhostOnAsset("raw.internal", "app.example.test:80") || cov.TestsVhostOnAsset("raw.internal", "other.example.test:80") {
			t.Fatalf("vhost observations lost pinned asset: %+v", cov.VhostObservations)
		}
		summaryCov := ParseWireCallCoverage("RaceHTTP", `RaceHTTP {"requests":[{"method":"GET","url":"http://app.example.test/summary"}]}`)
		if !summaryCov.CoversRoute("app.example.test:80", "GET", "/summary") {
			t.Fatalf("summary-prefixed input not parsed: %+v", summaryCov)
		}
	})

	t.Run("raw_wire ignores structured headers replaced on the wire", func(t *testing.T) {
		cov := ParseWireCallCoverage("RawHTTP", `{"url":"https://app.example.test/","headers":[{"name":"Host","value":"structured.internal"}],"raw_wire":"GET / HTTP/1.1\r\nHost: wire.internal\r\n\r\n"}`)
		if cov.TestsVhost("structured.internal") {
			t.Fatalf("structured Host counted although raw_wire replaces it: %+v", cov)
		}
		if !cov.TestsVhostOnAsset("wire.internal", "app.example.test:443") {
			t.Fatalf("raw Host not recorded: %+v", cov)
		}
	})

	t.Run("smuggled_host overrides decoy Host headers and raw_wire Host on smuggled only", func(t *testing.T) {
		input := `{"desync_probe":{"carrier":{"method":"POST","url":"https://app.example.test/login"},"smuggled":{"method":"GET","url":"/admin","headers":[{"name":"Host","value":"decoy.structured"}],"raw_wire":"GET /admin HTTP/1.1\r\nHost: decoy.raw\r\n\r\n"},"follower":{"method":"GET","url":"/dashboard"},"smuggled_host":"internal.router","variants":["cl_te"]}}`
		cov := ParseWireCallCoverage("RawHTTP", input)
		if cov.TestsVhost("decoy.structured") || cov.TestsVhost("decoy.raw") {
			t.Fatalf("decoy Host counted despite smuggled_host override: %+v", cov)
		}
		if !cov.TestsVhostOnAsset("internal.router", "app.example.test:443") || !cov.CoversRoute("internal.router", "GET", "/admin") {
			t.Fatalf("smuggled_host override not recorded: %+v", cov)
		}
		if cov.CoversRoute("app.example.test:443", "GET", "/admin") {
			t.Fatalf("smuggled route counted under decoy URL Host: %+v", cov)
		}
		partial := ParseExecutedWireCallCoverage("RawHTTP", input, `{"baseline":{"exchange_id":"b"},"variants":[{"carrier_exchange_id":"c","smuggled_exchange_id":"s"}]}`, true)
		if partial.TestsVhost("decoy.structured") || partial.TestsVhost("decoy.raw") {
			t.Fatalf("partial desync counted decoy Host despite smuggled_host override: %+v", partial)
		}
		if !partial.TestsVhostOnAsset("internal.router", "app.example.test:443") || !partial.CoversRoute("internal.router", "GET", "/admin") {
			t.Fatalf("partial desync lost smuggled_host override: %+v", partial)
		}
	})

	t.Run("executed coverage requires result evidence and keeps partial execution", func(t *testing.T) {
		input := `{"requests":[{"method":"GET","url":"https://app.example.test/items/42"},{"method":"POST","url":"https://app.example.test/items/42/reset"}]}`
		if cov := ParseExecutedWireCallCoverage("RaceHTTP", input, `{"attempts":[{"index":0,"exchange_id":"e1"},{"index":1,"exchange_id":""}]}`, true); !cov.CoversRoute("app.example.test:443", "GET", "/items/42") || cov.CoversRoute("app.example.test:443", "POST", "/items/42/reset") {
			t.Fatalf("partial RaceHTTP coverage = %+v", cov)
		}
		if cov := ParseExecutedWireCallCoverage("RaceHTTP", input, `RaceHTTP between_rounds requires rounds >= 2`, true); len(cov.Routes) != 0 || len(cov.Vhosts) != 0 {
			t.Fatalf("rejected RaceHTTP call counted as coverage: %+v", cov)
		}
		if cov := ParseExecutedWireCallCoverage("RaceHTTP", input, `{}`, false); !cov.CoversRoute("app.example.test:443", "GET", "/items/42") || !cov.CoversRoute("app.example.test:443", "POST", "/items/42/reset") {
			t.Fatalf("successful RaceHTTP call coverage = %+v", cov)
		}
		desyncInput := `{"desync_probe":{"carrier":{"method":"POST","url":"https://app.example.test/login"},"smuggled":{"method":"GET","url":"/admin"},"follower":{"method":"GET","url":"/dashboard"},"smuggled_host":"internal.router","variants":["cl_te"]}}`
		partial := ParseExecutedWireCallCoverage("RawHTTP", desyncInput, `{"baseline":{"exchange_id":"b"},"variants":[{"carrier_exchange_id":"c","smuggled_exchange_id":"s"}]}`, true)
		if !partial.TestsVhostOnAsset("internal.router", "app.example.test:443") || !partial.CoversRoute("internal.router", "GET", "/admin") {
			t.Fatalf("partial desync coverage lost smuggled_host override: %+v", partial)
		}
		if partial.CoversRoute("app.example.test:443", "GET", "/admin") {
			t.Fatalf("partial desync smuggled route counted under decoy URL Host: %+v", partial)
		}
		baselineOnly := ParseExecutedWireCallCoverage("RawHTTP", desyncInput, `{"baseline":{"exchange_id":"b"},"variants":[{"carrier_exchange_id":"c"}]}`, true)
		if baselineOnly.TestsVhost("internal.router") {
			t.Fatalf("baseline-only desync result counted smuggled_host: %+v", baselineOnly)
		}
	})
}

func TestRenderPassiveSignalsUnconsumedDirtyCausalLead(t *testing.T) {
	t.Parallel()
	env := newDataEnvelope()
	signals := []PassiveSignalSummary{
		{
			Host: "app.example.test:443", Severity: "high", Kind: "error_disclosure",
			Method: "GET", Template: "/server-status", Context: "body",
			Detail: "generic reconnaissance lead", Count: 5, SampleID: "ex-generic",
		},
		{
			Host: "app.example.test:443", Severity: "high", Kind: "DIRTY_STATE_MUTATION",
			Method: "GET", Template: "/profile", Context: "read_changed_after_failed_mutation",
			Detail: "POST /login (200) -> GET /profile; changed_fields=skeleton(+32); before_exchange_id=before-1 mutator_exchange_id=mut-2 after_exchange_id=after-3",
			Count:  1, SampleID: "after-3",
		},
	}
	got := renderPassiveSignals(signals, env)
	for _, want := range []string{
		"status=UNCONSUMED_CAUSAL_LEAD", "RaceHTTP", "rounds", "between_rounds",
		"asymmetric", "session", "before generic reconnaissance",
		"mutator_exchange_id=mut-2", "after_exchange_id=after-3",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("unconsumed DIRTY lead rendering missing %q:\n%s", want, got)
		}
	}
	if dirtyPos, genericPos := strings.Index(got, "DIRTY_STATE_MUTATION"), strings.Index(got, "error_disclosure"); dirtyPos < 0 || genericPos < 0 || dirtyPos > genericPos {
		t.Fatalf("unconsumed causal lead not prioritized before generic lead:\n%s", got)
	}
	if n := strings.Count(got, dataMarkerStem); n != 2 {
		t.Fatalf("marker stem appears %d times, want 2:\n%s", n, got)
	}
	open := strings.Index(got, "[["+dataMarkerStem+" nonce="+env.nonce+" field="+passiveSignalsField+"]]")
	close := strings.Index(got, "[[END_"+dataMarkerStem+" nonce="+env.nonce+"]]")
	if open < 0 || close < open {
		t.Fatalf("missing passive signal data envelope:\n%s", got)
	}
	inside, outside := got[open:close], got[:open]+got[close:]
	for _, value := range []string{"app.example.test:443", "/profile", "mutator_exchange_id=mut-2", "after_exchange_id=after-3"} {
		if !strings.Contains(inside, value) {
			t.Errorf("traffic-derived value %q missing inside envelope", value)
		}
		if strings.Contains(outside, value) {
			t.Errorf("traffic-derived value %q leaked outside envelope", value)
		}
	}

	signals[1].Consumed = true
	consumed := renderPassiveSignals(signals, env)
	if strings.Contains(consumed, "UNCONSUMED_CAUSAL_LEAD") || strings.Contains(consumed, "before generic reconnaissance") {
		t.Fatalf("consumed DIRTY lead still marked unconsumed:\n%s", consumed)
	}
	if !strings.Contains(consumed, "DIRTY_STATE_MUTATION") || !strings.Contains(consumed, "mutator_exchange_id=mut-2") {
		t.Fatalf("consumed DIRTY lead vanished or lost its evidence IDs:\n%s", consumed)
	}

	signals[1].Consumed = false
	signals[1].CoverageUnknown = true
	unknown := renderPassiveSignals(signals, env)
	if strings.Contains(unknown, "UNCONSUMED_CAUSAL_LEAD") || strings.Contains(unknown, "before generic reconnaissance") {
		t.Fatalf("unknown coverage reactivated DIRTY lead as unconsumed:\n%s", unknown)
	}
	if !strings.Contains(unknown, "DIRTY_STATE_MUTATION") || !strings.Contains(unknown, "mutator_exchange_id=mut-2") {
		t.Fatalf("unknown-coverage DIRTY lead vanished or lost its evidence IDs:\n%s", unknown)
	}
}

func TestPlannerPassiveSignalsResurfacesDirtyWhenCoverageBecomesKnown(t *testing.T) {
	t.Parallel()
	env := newDataEnvelope()
	sig := PassiveSignalSummary{
		Host: "app.example.test:443", Severity: "high", Kind: "DIRTY_STATE_MUTATION",
		Method: "GET", Template: "/profile", Context: "read_changed_after_failed_mutation",
		Detail: "POST /login (403) -> GET /profile; mutator_exchange_id=mut-2 after_exchange_id=after-3",
		Count:  1, SampleID: "after-3", CoverageUnknown: true,
	}
	p := &Planner{}
	p.SetPassiveSignals(func(int64) []PassiveSignalSummary { return []PassiveSignalSummary{sig} })
	first, shown := p.passiveSignalsBlock(7, env)
	if first == "" || strings.Contains(first, "UNCONSUMED_CAUSAL_LEAD") || len(shown) != 1 {
		t.Fatalf("unknown-coverage first block = %q, shown=%d", first, len(shown))
	}
	p.markPassiveSignalsSeen(7, shown)

	sig.CoverageUnknown = false
	second, shown := p.passiveSignalsBlock(7, env)
	if !strings.Contains(second, "status=UNCONSUMED_CAUSAL_LEAD") || !strings.Contains(second, "mutator_exchange_id=mut-2") || len(shown) != 1 {
		t.Fatalf("known unconsumed lead did not resurface:\n%s", second)
	}
	p.markPassiveSignalsSeen(7, shown)
	if again, _ := p.passiveSignalsBlock(7, env); again != "" {
		t.Fatalf("unchanged unconsumed lead repeated:\n%s", again)
	}
	sig.Consumed = true
	if after, _ := p.passiveSignalsBlock(7, env); after != "" {
		t.Fatalf("consumed lead resurfaced:\n%s", after)
	}
}

func TestPlannerPassiveSignalsPrioritizesUnconsumedDirtyWithinCap(t *testing.T) {
	t.Parallel()
	env := newDataEnvelope()
	signals := make([]PassiveSignalSummary, 0, plannerMaxPassiveSignals+1)
	for i := 0; i < plannerMaxPassiveSignals; i++ {
		signals = append(signals, PassiveSignalSummary{
			Host: "app.example.test:443", Severity: "high", Kind: "error_disclosure",
			Method: "GET", Template: "/generic", Detail: "generic", Count: 5, SampleID: "generic-" + string(rune('a'+i)),
		})
	}
	signals = append(signals, PassiveSignalSummary{
		Host: "app.example.test:443", Severity: "high", Kind: "DIRTY_STATE_MUTATION",
		Method: "GET", Template: "/profile", Detail: "POST /login (200) -> GET /profile; before_exchange_id=b mutator_exchange_id=m after_exchange_id=a",
		Count: 1, SampleID: "dirty-a",
	})
	p := &Planner{}
	p.SetPassiveSignals(func(int64) []PassiveSignalSummary { return signals })
	block, shown := p.passiveSignalsBlock(7, env)
	if !strings.Contains(block, "status=UNCONSUMED_CAUSAL_LEAD") || !strings.Contains(block, "exchange=dirty-a") {
		t.Fatalf("unconsumed DIRTY lead dropped by the passive-signal cap:\n%s", block)
	}
	if len(shown) != plannerMaxPassiveSignals || shown[0].Kind != "DIRTY_STATE_MUTATION" {
		t.Fatalf("shown leads = %d, first kind = %q", len(shown), shown[0].Kind)
	}
}

func TestCausalLeadEscalationPromptTerms(t *testing.T) {
	t.Parallel()
	planner := BuiltinPromptSeeds()["planner"]
	for _, want := range []string{
		"status=UNCONSUMED_CAUSAL_LEAD", "status=UNTESTED_CANDIDATE_VHOST",
		"smuggled_host", "Host:", "before generic reconnaissance", "out-of-scope IP",
	} {
		if !strings.Contains(planner, want) {
			t.Errorf("planner prompt missing causal-lead escalation term %q", want)
		}
	}
}

func TestPlannerProxyStacksSignatureTracksTestedState(t *testing.T) {
	t.Parallel()
	env := newDataEnvelope()
	stack := traffic.ProxyStack{Asset: "app.example.test:443", CandidateVhosts: []string{"internal.router"}}
	p := &Planner{}
	p.SetProxyStacks(func(int64) []traffic.ProxyStack { return []traffic.ProxyStack{stack} })
	block, shown := p.proxyStacksBlock(7, env)
	if block == "" || !strings.Contains(block, "UNTESTED_CANDIDATE_VHOST") {
		t.Fatalf("first topology block = %q", block)
	}
	p.markProxyStacksSeen(7, shown)
	if again, _ := p.proxyStacksBlock(7, env); again != "" {
		t.Fatalf("unchanged tested state was not suppressed: %q", again)
	}
	stack.TestedVhosts = []string{"internal.router"}
	updated, _ := p.proxyStacksBlock(7, env)
	if updated == "" || strings.Contains(updated, "UNTESTED_CANDIDATE_VHOST") || strings.Contains(updated, "untested_candidate_vhosts") {
		t.Fatalf("tested-state change not surfaced without escalation: %q", updated)
	}
}

func TestRenderProxyStacksUntestedCandidateVhosts(t *testing.T) {
	t.Parallel()
	env := newDataEnvelope()
	stack := traffic.ProxyStack{
		Asset:           "app.example.test:443",
		CandidateVhosts: []string{"internal.router", "alt.internal"},
	}
	got := renderProxyStacksWithEnv([]traffic.ProxyStack{stack}, env)
	for _, want := range []string{
		"status=UNTESTED_CANDIDATE_VHOST", "untested_candidate_vhosts=internal.router,alt.internal",
		"RawHTTP", "desync_probe", "smuggled_host", "Host:", "out-of-scope IP",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("untested candidate vhost rendering missing %q:\n%s", want, got)
		}
	}
	if n := strings.Count(got, dataMarkerStem); n != 2 {
		t.Fatalf("marker stem appears %d times, want 2:\n%s", n, got)
	}
	open := strings.Index(got, "[["+dataMarkerStem+" nonce="+env.nonce+" field=passive_topology]]")
	close := strings.Index(got, "[[END_"+dataMarkerStem+" nonce="+env.nonce+"]]")
	if open < 0 || close < open {
		t.Fatalf("missing topology data envelope:\n%s", got)
	}
	inside, outside := got[open:close], got[:open]+got[close:]
	if !strings.Contains(inside, "internal.router") || strings.Contains(outside, "internal.router") {
		t.Fatalf("candidate vhost not encapsulated in data envelope:\n%s", got)
	}

	stack.TestedVhosts = []string{"internal.router"}
	partial := renderProxyStacksWithEnv([]traffic.ProxyStack{stack}, env)
	if !strings.Contains(partial, "untested_candidate_vhosts=alt.internal") || strings.Contains(partial, "untested_candidate_vhosts=internal.router") {
		t.Fatalf("tested vhost still marked untested:\n%s", partial)
	}
	stack.TestedVhosts = append(stack.TestedVhosts, "alt.internal")
	done := renderProxyStacksWithEnv([]traffic.ProxyStack{stack}, env)
	if strings.Contains(done, "UNTESTED_CANDIDATE_VHOST") || strings.Contains(done, "untested_candidate_vhosts") || strings.Contains(done, "smuggled_host") {
		t.Fatalf("consumed candidate vhosts still escalated:\n%s", done)
	}
	if !strings.Contains(done, "candidate_vhosts=internal.router,alt.internal") {
		t.Fatalf("topology lost candidate hosts:\n%s", done)
	}
	unknown := stack
	unknown.TestedVhosts = nil
	unknown.VhostCoverageUnknown = true
	unknownOut := renderProxyStacksWithEnv([]traffic.ProxyStack{unknown}, env)
	if strings.Contains(unknownOut, "UNTESTED_CANDIDATE_VHOST") || strings.Contains(unknownOut, "untested_candidate_vhosts") || strings.Contains(unknownOut, "smuggled_host") {
		t.Fatalf("unknown coverage reactivated untested escalation:\n%s", unknownOut)
	}
	if !strings.Contains(unknownOut, "vhost_coverage=unknown") {
		t.Fatalf("unknown coverage state not rendered:\n%s", unknownOut)
	}
}
