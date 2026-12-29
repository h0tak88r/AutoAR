package agent

import (
	"strings"
	"testing"
)

func TestWirePromptsRequireRaceHTTPWithExample(t *testing.T) {
	t.Parallel()
	seeds := BuiltinPromptSeeds()
	planner := seeds["planner"]
	for _, want := range []string{
		"RaceHTTP", `name "RaceHTTP" explicitly in the intent summary`,
		"Bash/Python threads", "asymmetric fan-out", "1–3 mutating requests", "10–20 concurrent reads",
		"re-establish or verify a valid session between bursts",
		"last_byte_h1", "different Cookie/Authorization headers", "h2_single_packet", "traffic capture off",
		"witness request on the same socket",
	} {
		if !strings.Contains(planner, want) {
			t.Errorf("planner prompt missing %q", want)
		}
	}
	worker := seeds["worker"]
	for _, want := range []string{
		"RaceHTTP", "never emulate the race with Bash/Python threads or sequential curl",
		"asymmetric fan-out", "1–3 mutating requests", "10–20 concurrent reads",
		"re-establish or verify a valid session between bursts",
		"witness request on the same socket", "last_byte_h1", "different Cookie/Authorization headers",
		"h2_single_packet requires one scheme://host:port", `"requests":[{"method":"GET"`, `"method":"POST"`, `"name":"Cookie"`,
	} {
		if !strings.Contains(worker, want) {
			t.Errorf("worker prompt missing %q", want)
		}
	}
	for _, bad := range []string{"All requests must share one scheme://host:port", "same Cookie/Authorization headers"} {
		if strings.Contains(worker, bad) || strings.Contains(planner, bad) {
			t.Errorf("prompt still carries the over-restrictive rule %q", bad)
		}
	}
}

func TestCausalSignalsAndWireBridgePrompts(t *testing.T) {
	t.Parallel()
	seeds := BuiltinPromptSeeds()
	planner := seeds["planner"]
	for _, want := range []string{
		"passive_traffic_signals",
		"DIRTY_STATE_MUTATION",
		"TIMING_ANOMALY",
		"passive_topology",
		"ProxyStack",
		"candidate_vhosts",
		"rounds",
		"between_rounds",
		"desync_probe",
		"carrier",
		"smuggled",
		"follower",
		"variants",
		"carrier.url",
	} {
		if !strings.Contains(planner, want) {
			t.Errorf("planner prompt missing causal/wire bridge term %q", want)
		}
	}

	worker := seeds["worker"]
	for _, want := range []string{
		"rounds",
		"between_rounds",
		"buckets",
		"exchange_ids",
		"desync_probe",
		"carrier",
		"smuggled",
		"follower",
		"cl_te",
		"te_cl",
		"te_obf_vtab",
		"te_obf_tab",
		"te_obf_space_colon",
		"dual_cl",
		"carrier.url",
		"baseline",
	} {
		if !strings.Contains(worker, want) {
			t.Errorf("worker prompt missing wire capability term %q", want)
		}
	}

	trafficBlk := workerTrafficBlock(true)
	for _, want := range []string{"traffic_signals", "DIRTY_STATE_MUTATION", "TIMING_ANOMALY", "PROXY_STACK"} {
		if !strings.Contains(trafficBlk, want) {
			t.Errorf("workerTrafficBlock(true) missing %q", want)
		}
	}
	if strings.Count(trafficBlk, wireToolsRule) != 1 || !strings.Contains(wireToolsRule, "RaceHTTP") || !strings.Contains(wireToolsRule, "desync_probe") {
		t.Errorf("workerTrafficBlock(true) misses the rule of the wire tools")
	}
	if workerTrafficBlock(false) != "" {
		t.Errorf("workerTrafficBlock(false) should be empty")
	}
}
