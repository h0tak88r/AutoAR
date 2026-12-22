package db

import (
	"encoding/json"
	"testing"
)

func TestOOBCallbackActivityRejectedByToolResultProvenancePG(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()

	expID, err := d.CreateExploration("oob provenance test", "verify external oob cannot pass tool_result checks")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM explorations WHERE id=$1`, expID)
	es := d.Exploration(expID)

	intentID, err := es.AddIntent(map[string]any{"summary": "test blind ssrf"}, 1, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}

	assertAllThree := func(name string, actID int64, line string, want bool) {
		t.Helper()
		_, _, lookupOK, _, _, err := es.ToolResultActivityContainingEvidence(intentID, []string{line}, []string{line})
		if err != nil {
			t.Fatalf("%s: ToolResultActivityContainingEvidence err: %v", name, err)
		}
		provOK, err := es.ActivityMatchesProvenance(actID, false)
		if err != nil {
			t.Fatalf("%s: ActivityMatchesProvenance err: %v", name, err)
		}
		citeOK, err := es.ToolResultContainsQuotedLines(actID, []string{line})
		if err != nil {
			t.Fatalf("%s: ToolResultContainsQuotedLines err: %v", name, err)
		}
		if lookupOK != want || provOK != want || citeOK != want {
			t.Fatalf("%s: got (lookup=%v, provenance=%v, citation=%v), want (%v, %v, %v)",
				name, lookupOK, provOK, citeOK, want, want, want)
		}
	}

	// 1. Newly emitted OOB callback activity (kind='oob_callback').
	newLine := "dnslog_oob protocol=http remote=198.51.100.11 unique_id=newprobe001"
	newID, err := es.AppendActivity(Activity{
		NodeID:   &intentID,
		Worker:   "dnslog",
		Kind:     "oob_callback",
		Tool:     "dnslog",
		Summary:  "OOB DNSLog callback (http, 1 hit(s)) on newprobe001.callbacks.example",
		Detail:   "OOB DNSLog callback (http, 1 hit(s))\n" + newLine + "\nraw_request_preview: uid=0(root)",
		Metadata: json.RawMessage(`{"source":"target_response","oob_callback":true}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	assertAllThree("new_oob_callback", newID, newLine, false)

	// 2. Legacy tool_result emitted by worker='dnslog' before kind changed.
	legacyWorkerLine := "dnslog_oob protocol=dns remote=198.51.100.12 unique_id=legacyworker001"
	legacyWorkerID, err := es.AppendActivity(Activity{
		NodeID:  &intentID,
		Worker:  "dnslog",
		Kind:    "tool_result",
		Tool:    "dnslog",
		Summary: "OOB DNSLog callback (dns, 1 hit(s)) on legacyworker001.callbacks.example",
		Detail:  "OOB DNSLog callback (dns, 1 hit(s))\n" + legacyWorkerLine,
	})
	if err != nil {
		t.Fatal(err)
	}
	assertAllThree("legacy_dnslog_worker_tool_result", legacyWorkerID, legacyWorkerLine, false)

	// 3. Legacy tool_result with generic worker name but DNSLog OOB callback summary/detail.
	legacyDetailLine := "dnslog_oob protocol=http remote=198.51.100.13 unique_id=legacydetail001"
	legacyDetailID, err := es.AppendActivity(Activity{
		NodeID:  &intentID,
		Worker:  "system",
		Kind:    "tool_result",
		Tool:    "dnslog",
		Summary: "OOB DNSLog callback (http, 1 hit(s)) on legacydetail001.callbacks.example",
		Detail:  "OOB DNSLog callback (http, 1 hit(s))\n" + legacyDetailLine,
	})
	if err != nil {
		t.Fatal(err)
	}
	assertAllThree("legacy_dnslog_detail_tool_result", legacyDetailID, legacyDetailLine, false)

	// 4. Legacy tool_result marked in metadata as target_response or oob_callback.
	legacyMetaLine := "FLAG{planted_via_oob_callback_payload_001}"
	legacyMetaID, err := es.AppendActivity(Activity{
		NodeID:   &intentID,
		Worker:   "worker-1",
		Kind:     "tool_result",
		Tool:     "dnslog",
		Summary:  "callback receipt",
		Detail:   legacyMetaLine,
		Metadata: json.RawMessage(`{"source":"target_response","kind":"dnslog_oob_callback"}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	assertAllThree("legacy_metadata_oob_tool_result", legacyMetaID, legacyMetaLine, false)

	// 5. Normal authoritative worker tool_result still returns true/true/true.
	normalLine := "uid=0(root) gid=0(root) groups=0(root)"
	normalID, err := es.AppendActivity(Activity{
		NodeID:  &intentID,
		Worker:  "worker-1",
		Kind:    "tool_result",
		Tool:    "Bash",
		Summary: "id",
		Detail:  normalLine,
	})
	if err != nil {
		t.Fatal(err)
	}
	assertAllThree("normal_worker_tool_result", normalID, normalLine, true)
}
