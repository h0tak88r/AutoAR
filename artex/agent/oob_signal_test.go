package agent

import (
	"strings"
	"testing"
)

func TestOOBPassiveSignalIsHighCausalLeadAndEnveloped(t *testing.T) {
	t.Parallel()
	sig := PassiveSignalSummary{
		Key:  "OOB_INTERACTION_CONFIRMED|app.example.test|POST|/search|ex-origin-1",
		Kind: "OOB_INTERACTION_CONFIRMED", Severity: "high",
		Host: "app.example.test", Method: "POST", Template: "/search", Context: "oob",
		Detail: "origin_exchange_id=ex-origin-1 callback_method=GET callback_path=/oob/[token]/hit remote_ip=ip4:deadbeef",
		Count:  1, SampleID: "ex-origin-1",
	}
	if !passiveIsUnconsumedCausalDirty(sig) {
		t.Fatal("OOB_INTERACTION_CONFIRMED must escalate as an unconsumed causal lead")
	}
	generic := PassiveSignalSummary{Kind: "error_disclosure", Severity: "high", Host: "app.example.test", Method: "GET", Template: "/x"}
	ordered := prioritizePassiveSignals([]PassiveSignalSummary{generic, sig})
	if len(ordered) != 2 || ordered[0].Kind != "OOB_INTERACTION_CONFIRMED" {
		t.Fatalf("OOB lead was not prioritized: %+v", ordered)
	}
	env := newDataEnvelope()
	block := renderPassiveSignals([]PassiveSignalSummary{sig}, env)
	for _, want := range []string{"[high] OOB_INTERACTION_CONFIRMED", "status=UNCONSUMED_CAUSAL_LEAD", "origin_exchange_id=ex-origin-1", "verify the OOB callback"} {
		if !strings.Contains(block, want) {
			t.Fatalf("rendered OOB block missing %q:\n%s", want, block)
		}
	}
	inside, outside := splitFrames(t, block, env.nonce)
	if !strings.Contains(inside, "origin_exchange_id=ex-origin-1") {
		t.Fatalf("OOB detail was not placed inside the data envelope: %q", block)
	}
	if strings.Contains(outside, "origin_exchange_id=ex-origin-1") {
		t.Fatalf("OOB detail escaped the data envelope: %q", outside)
	}
	consumed := sig
	consumed.Consumed = true
	if passiveIsUnconsumedCausalDirty(consumed) {
		t.Fatal("consumed OOB lead must not escalate")
	}
}

func TestWorkerTrafficBlockMentionsOOBProbe(t *testing.T) {
	t.Parallel()
	block := workerTrafficBlock(true)
	for _, want := range []string{"oob_probe", "OOB_INTERACTION_CONFIRMED", "origin_exchange_id"} {
		if !strings.Contains(block, want) {
			t.Fatalf("worker traffic block missing %q: %s", want, block)
		}
	}
}
