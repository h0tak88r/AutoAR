package agent

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestCompactNodeSaysWhatIsProven(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		kind, payload string
		want          map[string]any
	}{
		"hypothesis": {db.KindFact, `{"subtype":"hypothesis","status":"open","hypothesis":"the export route takes any id"}`,
			map[string]any{"subtype": "hypothesis", "state": "open", "summary": "the export route takes any id"}},
		"closed hypothesis": {db.KindFact, `{"subtype":"hypothesis","status":"closed","hypothesis":"h","close_reason":"negative_sweep"}`,
			map[string]any{"subtype": "hypothesis", "state": "closed", "summary": "h", "close_reason": "negative_sweep"}},
		"required capability": {db.KindFact, `{"subtype":"capability","status":"required","holder":"admin","verb":"act_as_admin","object":"/admin","confidence":"inferred"}`,
			map[string]any{"subtype": "capability", "state": "required", "summary": "admin act_as_admin /admin", "verified": false, "confidence": "inferred"}},
		"inferred held capability": {db.KindFact, `{"subtype":"capability","status":"held","verified":true,"holder":"attacker","verb":"read_file","object":"/etc/passwd","confidence":"inferred"}`,
			map[string]any{"subtype": "capability", "state": "held", "summary": "attacker read_file /etc/passwd", "verified": true, "confidence": "inferred"}},
		"inferred fact": {db.KindFact, `{"summary":"s","confidence":"inferred"}`,
			map[string]any{"state": "confirmed", "summary": "s", "confidence": "inferred"}},
		"plain fact": {db.KindFact, `{"summary":"s","status":"x"}`,
			map[string]any{"state": "confirmed", "summary": "s"}},
		"rejected finding": {db.KindFinding, `{"summary":"s","status":"false_positive"}`,
			map[string]any{"state": "confirmed", "summary": "s", "status": "false_positive"}},
		"finding": {db.KindFinding, `{"summary":"s"}`,
			map[string]any{"state": "confirmed", "summary": "s"}},
	} {
		c.want["id"] = int64(7)
		got := compactNode(&db.Node{ID: 7, Kind: c.kind, State: "confirmed", Payload: json.RawMessage(c.payload)})
		if fmt.Sprint(got) != fmt.Sprint(c.want) {
			t.Errorf("%s: %v, want %v", name, got, c.want)
		}
	}
}

// Claims with a recorded exchange come first, whichever worker is the newest,
// and one that a later exchange backs is not shown as unproven.
func TestUnprovenClaimsComeLast(t *testing.T) {
	t.Parallel()
	project := func(debriefs ...*Debrief) (out []string) {
		t.Helper()
		var intents []*db.Node
		for i := range debriefs {
			intents = append(intents, makeProjectionIntentNode(t, int64(10+i), "done", "Probe api.alpha.test", nil, false))
		}
		claims, _ := projectPriorHostDebriefs(intents, 99, []string{"api.alpha.test"}, nil, nil,
			NewToolSet(nil, "worker").extractIntentHostsFromNode, func(id int64) *Debrief { return debriefs[id-10] })
		for _, c := range claims {
			if (c.Unproven != "") != (len(c.ExchangeIDs) == 0) {
				t.Errorf("claim %+v", c)
			}
			out = append(out, c.Claim)
		}
		return out
	}
	said := func(names ...string) *Debrief {
		d := &Debrief{}
		for _, n := range names {
			d.FalsifiedClaims = append(d.FalsifiedClaims, DebriefClaim{Claim: n})
		}
		return d
	}
	seen := func(names ...string) *Debrief {
		d := said(names...)
		for i := range d.FalsifiedClaims {
			d.FalsifiedClaims[i].ExchangeIDs = []string{"1700000000-0001"}
		}
		return d
	}
	if got := project(said("a", "b", "c", "d", "e", "f", "g"), seen("p", "B"), said("a", "h")); !slices.Equal(got, []string{"p", "B", "a", "c", "d", "e"}) {
		t.Errorf("claims %v", got)
	}
	if got := project(said("a"), seen("p", "q", "r", "s", "t", "u", "v")); !slices.Equal(got, []string{"p", "q", "r", "s", "t", "u"}) {
		t.Errorf("claims %v", got)
	}
}

func TestProofRejected(t *testing.T) {
	t.Parallel()
	rejected := map[int64]bool{1: true, 2: true}
	for name, c := range map[string]struct {
		cap  capabilityPayload
		want bool
	}{
		"only proof":         {capabilityPayload{Status: "held", ProvingIDs: []int64{1}}, true},
		"both proofs":        {capabilityPayload{Status: "held", ProvingIDs: []int64{1, 2}}, true},
		"another proof":      {capabilityPayload{Status: "held", ProvingIDs: []int64{1, 3}}, false},
		"traffic of its own": {capabilityPayload{Status: "held", ProvingIDs: []int64{1}, TrafficRefs: []string{"x"}}, false},
		"no proof given":     {capabilityPayload{Status: "held"}, false},
		"required":           {capabilityPayload{Status: "required", ProvingIDs: []int64{1}}, false},
	} {
		if got := c.cap.proofRejected(rejected); got != c.want {
			t.Errorf("%s: %v", name, got)
		}
	}
}

// Triage rejects the finding a capability rests on: the power is gone from every
// view that plans with it, can be proven again, and comes back with the finding.
func TestCapabilityFollowsItsFinding(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("proof state", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = d.DeleteFindingsByTask(task.ID)
		_ = d.DeleteTask(task.ID)
	}()
	s := d.Exploration(task.ExplorationID)
	worker, planner := NewToolSet(s, "worker-1"), NewToolSet(s, "planner")
	worker.SetTaskID(task.ID)
	report := func(url string) db.RecordedFinding {
		t.Helper()
		res := callGuardTool(t, worker.addFinding(), fmt.Sprintf(`{"vulnclass":"path traversal","name":"file read through %s","severity":"high","summary":"GET %s returns passwd",
			"counterevidence":"compared with a missing file","grants":[{"verb":"read_file","object":"%s"}]}`, url, url, url))
		var out db.RecordedFinding
		if _, raw, ok := strings.Cut(res.Flatten(), "\n"); !ok || json.Unmarshal([]byte(raw), &out) != nil || out.FindingID == 0 {
			t.Fatal(res.Flatten())
		}
		return out
	}
	triage := func(id int64, status string) {
		t.Helper()
		if _, err := d.SetFindingStatus(id, status); err != nil {
			t.Fatal(err)
		}
	}
	callGuardTool(t, planner.recordCapability(), `{"status":"required","holder":"admin","verb":"act_as_admin","object":"https://a.test/admin","evidence":"the goal","confidence":"observed"}`)
	first := report("https://a.test/download")
	intent, err := s.AddIntent(map[string]any{"summary": "Probe https://a.test/admin"}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	held := func(want int, when string) { // paths start at the verified entry of the first report
		t.Helper()
		first, _ := s.GetNode(first.NodeID)
		wantPath := findingPayloadStatus(first) != db.FindingFalsePositive
		capsHeld, _, _ := planner.capabilityOverview()
		node, _ := s.GetNode(intent)
		projected := worker.buildWorkerIntentProjection(t.Context(), node).HeldCapabilities
		window, _ := s.ListByKind(db.KindFact, 100)
		older := 0
		for _, n := range planner.withOlderCapabilities(window[:1]) {
			if c, ok := isCapabilityNode(n); ok && c.Status == "held" {
				older++
			}
		}
		paths := strings.Count(string(mustJSON(planner.graphOverviewData()["unlocked_chains"])), `"capability_path`)
		if len(capsHeld) != want || len(projected) != want || older != want || (paths > 0) != wantPath {
			t.Errorf("%s: %d held in the overview, %d for a worker, %d behind the window, %d paths, want %d and a path: %v", when, len(capsHeld), len(projected), older, paths, want, wantPath)
		}
	}
	held(1, "after the report")
	triage(first.FindingID, db.FindingDuplicate)
	held(1, "as a duplicate")
	triage(first.FindingID, db.FindingFalsePositive)
	held(0, "as a false positive")

	for _, tc := range []struct{ parent, want string }{{fmt.Sprint(first.NodeID), "marked false_positive"}, {"", ""}} {
		_, err := planner.addOneIntent(intentItem{Summary: "Read the signing key through /download" + tc.parent, ParentIDs: rawIDs(tc.parent)})
		if tc.want == "" && err != nil || tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) {
			t.Errorf("parent %q: %v", tc.parent, err)
		}
	}
	// The same power proven another way is a new entry, not "already held".
	fact := callGuardTool(t, worker.recordFact(), `{"summary":"https://a.test/export reads any file","confidence":"observed","source":"tool_output","grants":[{"verb":"read_file","object":"https://a.test/download"}]}`)
	if fact.IsError || strings.Contains(fact.Flatten(), "already_held") {
		t.Fatal(fact.Flatten())
	}
	held(1, "proven again")
	triage(first.FindingID, db.FindingConfirmed)
	held(2, "with the finding taken back")

	// The planner can record it again too.
	second := report("https://b.test/download")
	held(3, "after the second report")
	triage(second.FindingID, db.FindingFalsePositive)
	held(2, "without the second finding")
	res := callGuardTool(t, planner.recordCapability(), `{"status":"held","holder":"attacker","verb":"read_file","object":"https://b.test/download","evidence":"seen","confidence":"observed"}`)
	if res.IsError {
		t.Fatal(res.Flatten())
	}
	held(3, "recorded by the planner")
}

func rawIDs(id string) []json.RawMessage {
	if id == "" {
		return nil
	}
	return []json.RawMessage{json.RawMessage(id)}
}

func TestDuplicateCapabilityRetainsAdditionalProofs(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("dedup capability proofs", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = d.DeleteFindingsByTask(task.ID)
		_ = d.DeleteTask(task.ID)
	}()
	s := d.Exploration(task.ExplorationID)
	worker, planner := NewToolSet(s, "worker-1"), NewToolSet(s, "planner")
	worker.SetTaskID(task.ID)

	report := func(name, url, grantObj string) db.RecordedFinding {
		t.Helper()
		grantsJSON := ""
		if grantObj != "" {
			grantsJSON = fmt.Sprintf(`,"grants":[{"verb":"read_file","object":"%s"}]`, grantObj)
		}
		res := callGuardTool(t, worker.addFinding(), fmt.Sprintf(`{"vulnclass":"path traversal","name":"%s","severity":"high","summary":"GET %s returns passwd","force_register":true,"counterevidence":"compared with a missing file"%s}`, name, url, grantsJSON))
		var out db.RecordedFinding
		if _, raw, ok := strings.Cut(res.Flatten(), "\n"); !ok || json.Unmarshal([]byte(raw), &out) != nil || out.FindingID == 0 {
			t.Fatal(res.Flatten())
		}
		return out
	}
	triage := func(id int64, status string) {
		t.Helper()
		if _, err := d.SetFindingStatus(id, status); err != nil {
			t.Fatal(err)
		}
	}
	heldCountFor := func(obj string) int {
		t.Helper()
		held, _, _ := planner.capabilityOverview()
		n := 0
		for _, m := range held {
			if m["object"] == obj {
				n++
			}
		}
		return n
	}

	// 1. grantCapabilities duplicate path: two distinct findings prove the same capability.
	f1 := report("first read_file", "https://a.test/download", "https://a.test/download")
	f2 := report("second read_file", "https://a.test/export", "https://a.test/download")
	if f1.NodeID == f2.NodeID {
		t.Fatal("expected two distinct findings")
	}
	if got := heldCountFor("https://a.test/download"); got != 1 {
		t.Fatalf("expected 1 deduplicated held capability, got %d", got)
	}
	triage(f1.FindingID, db.FindingFalsePositive)
	if heldCountFor("https://a.test/download") != 1 {
		t.Fatal("capability disappeared after rejecting only the first of two proving findings")
	}
	triage(f2.FindingID, db.FindingFalsePositive)
	if heldCountFor("https://a.test/download") != 0 {
		t.Fatal("capability remained visible after both proving findings were rejected")
	}

	// 2. record_capability duplicate path: planner attaches an additional proving_id.
	f3 := report("third read_file", "https://b.test/download", "https://b.test/download")
	f4 := report("fourth finding", "https://b.test/other", "")
	res := callGuardTool(t, planner.recordCapability(), fmt.Sprintf(`{"status":"held","holder":"attacker","verb":"read_file","object":"https://b.test/download","evidence":"also proven by f4","confidence":"observed","proving_ids":[%d]}`, f4.NodeID))
	var capDup struct {
		ID          int64 `json:"id"`
		AlreadyHeld bool  `json:"already_held"`
	}
	if res.IsError || json.Unmarshal([]byte(res.Flatten()), &capDup) != nil || !capDup.AlreadyHeld || capDup.ID == 0 {
		t.Fatalf("expected already_held deduplication, got %s", res.Flatten())
	}
	// Passing the capability's own ID must not be recorded as a self-proof.
	selfRes := callGuardTool(t, planner.recordCapability(), fmt.Sprintf(`{"status":"held","holder":"attacker","verb":"read_file","object":"https://b.test/download","evidence":"repeat","confidence":"observed","proving_ids":[%d]}`, capDup.ID))
	if selfRes.IsError {
		t.Fatal(selfRes.Flatten())
	}
	triage(f3.FindingID, db.FindingFalsePositive)
	if heldCountFor("https://b.test/download") != 1 {
		t.Fatal("capability disappeared even though merged proving_id f4 is still valid")
	}
	triage(f4.FindingID, db.FindingFalsePositive)
	if heldCountFor("https://b.test/download") != 0 {
		t.Fatal("capability remained visible after all merged proving_ids were rejected")
	}

	// 3. record_capability duplicate path: planner attaches an independent traffic_ref.
	f5 := report("fifth read_file", "https://c.test/download", "https://c.test/download")
	res = callGuardTool(t, planner.recordCapability(), `{"status":"held","holder":"attacker","verb":"read_file","object":"https://c.test/download","evidence":"direct traffic proof","confidence":"observed","traffic_refs":["tx-9001"]}`)
	if res.IsError || !strings.Contains(res.Flatten(), `"already_held":true`) {
		t.Fatalf("expected already_held deduplication for traffic_ref merge, got %s", res.Flatten())
	}
	triage(f5.FindingID, db.FindingFalsePositive)
	if heldCountFor("https://c.test/download") != 1 {
		t.Fatal("capability disappeared even though merged traffic_ref still backs it")
	}

	// 4. Cross-object shared-proof dedup must not copy traffic_refs from a different object.
	f6 := report("sixth read_file", "https://d.test/download", "https://d.test/download")
	res = callGuardTool(t, planner.recordCapability(), fmt.Sprintf(`{"status":"held","holder":"attacker","verb":"read_file","object":"https://d.test/other","evidence":"other object traffic","confidence":"observed","proving_ids":[%d],"traffic_refs":["tx-other-1"]}`, f6.NodeID))
	if res.IsError || !strings.Contains(res.Flatten(), `"already_held":true`) {
		t.Fatalf("expected shared-proof deduplication, got %s", res.Flatten())
	}
	triage(f6.FindingID, db.FindingFalsePositive)
	if heldCountFor("https://d.test/download") != 0 {
		t.Fatal("capability kept alive by traffic_refs merged from a different object")
	}
}

func TestWithOlderCapabilitiesEmptyFilteredWindow(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("older cap empty window", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = d.DeleteFindingsByTask(task.ID)
		_ = d.DeleteTask(task.ID)
	}()
	s := d.Exploration(task.ExplorationID)
	worker, planner := NewToolSet(s, "worker-1"), NewToolSet(s, "planner")
	worker.SetTaskID(task.ID)

	report := func(name, url string) db.RecordedFinding {
		t.Helper()
		res := callGuardTool(t, worker.addFinding(), fmt.Sprintf(`{"vulnclass":"path traversal","name":"%s","severity":"high","summary":"GET %s returns passwd",
			"counterevidence":"compared with a missing file","grants":[{"verb":"read_file","object":"%s"}]}`, name, url, url))
		var out db.RecordedFinding
		if _, raw, ok := strings.Cut(res.Flatten(), "\n"); !ok || json.Unmarshal([]byte(raw), &out) != nil || out.FindingID == 0 {
			t.Fatal(res.Flatten())
		}
		return out
	}

	_ = report("older valid", "https://older.test/download")
	newer := report("newer rejected", "https://newer.test/download")
	if _, err := d.SetFindingStatus(newer.FindingID, db.FindingFalsePositive); err != nil {
		t.Fatal(err)
	}

	window, err := s.ListByKind(db.KindFact, 1)
	if err != nil || len(window) != 1 {
		t.Fatalf("expected 1 newest fact, got len=%d err=%v", len(window), err)
	}
	filtered := planner.provenOnly(window)
	if len(filtered) != 0 {
		t.Fatalf("expected filtered recent window to be empty, got %d nodes", len(filtered))
	}
	got := planner.withOlderCapabilities(filtered)
	foundOlder := false
	for _, n := range got {
		if c, ok := isCapabilityNode(n); ok && c.Object == "https://older.test/download" {
			foundOlder = true
		}
		if c, ok := isCapabilityNode(n); ok && c.Object == "https://newer.test/download" {
			t.Fatal("rejected newer capability should not be returned")
		}
	}
	if !foundOlder {
		t.Fatalf("expected older valid capability to be loaded when filtered window is empty, got %d nodes", len(got))
	}
}

func TestRejectedParentLeavesClosedHypothesisClosed(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("closed hypothesis parent check", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = d.DeleteFindingsByTask(task.ID)
		_ = d.DeleteTask(task.ID)
	}()
	s := d.Exploration(task.ExplorationID)
	worker, planner := NewToolSet(s, "worker-1"), NewToolSet(s, "planner")
	worker.SetTaskID(task.ID)

	hypRes := callGuardTool(t, planner.upsertHypothesis(), `{"hypothesis":"auth bypass on /admin","status":"closed","close_reason":"negative_sweep_identical_responses"}`)
	if hypRes.IsError {
		t.Fatal(hypRes.Flatten())
	}
	var hypOut struct {
		ID int64 `json:"id"`
	}
	if err := json.Unmarshal([]byte(hypRes.Flatten()), &hypOut); err != nil || hypOut.ID == 0 {
		t.Fatal(hypRes.Flatten())
	}

	findRes := callGuardTool(t, worker.addFinding(), `{"vulnclass":"auth bypass","name":"bad finding","severity":"high","summary":"GET https://a.test/admin returned 200","counterevidence":"checked with anon"}`)
	var fOut db.RecordedFinding
	if _, raw, ok := strings.Cut(findRes.Flatten(), "\n"); !ok || json.Unmarshal([]byte(raw), &fOut) != nil || fOut.FindingID == 0 {
		t.Fatal(findRes.Flatten())
	}
	if _, err := d.SetFindingStatus(fOut.FindingID, db.FindingFalsePositive); err != nil {
		t.Fatal(err)
	}

	_, err = planner.addOneIntent(intentItem{
		Summary:      "Re-test auth bypass on /admin",
		HypothesisID: json.RawMessage(fmt.Sprint(hypOut.ID)),
		NewEvidence:  "saw different header",
		ReopenReason: "new route variant",
		ParentIDs:    rawIDs(fmt.Sprint(fOut.NodeID)),
	})
	if err == nil || !strings.Contains(err.Error(), "false_positive") {
		t.Fatalf("expected false_positive parent error, got %v", err)
	}

	n, err := s.GetNode(hypOut.ID)
	if err != nil {
		t.Fatal(err)
	}
	p, ok := isHypothesisNode(n)
	if !ok || p.Status != "closed" || p.NewEvidence != "" || p.ReopenReason != "" {
		t.Fatalf("closed hypothesis was mutated despite rejected parent: %+v", p)
	}

	// Valid parent_ids succeeds and reopens the hypothesis.
	if _, err := planner.addOneIntent(intentItem{
		Summary:      "Re-test auth bypass on /admin",
		HypothesisID: json.RawMessage(fmt.Sprint(hypOut.ID)),
		NewEvidence:  "saw different header",
		ReopenReason: "new route variant",
	}); err != nil {
		t.Fatalf("expected valid reopen to succeed, got %v", err)
	}
	n, err = s.GetNode(hypOut.ID)
	if err != nil {
		t.Fatal(err)
	}
	p, ok = isHypothesisNode(n)
	if !ok || p.Status != "open" || p.NewEvidence != "saw different header" {
		t.Fatalf("expected hypothesis reopened after valid intent, got %+v", p)
	}
}

func TestCapabilityBackedByRejectedSourceFindingHidden(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	source, err := d.CreateTask("source proof task", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	current, err := d.CreateTaskWithOptions("current proof task", "fixture", db.TaskCreateOptions{
		SourceTaskIDs: []int64{source.ID},
	})
	if err != nil {
		_ = d.DeleteTask(source.ID)
		t.Fatal(err)
	}
	defer func() {
		_, _ = d.DeleteFindingsByTask(current.ID)
		_, _ = d.DeleteFindingsByTask(source.ID)
		_ = d.DeleteTask(current.ID)
		_ = d.DeleteTask(source.ID)
	}()

	srcWorker := NewToolSet(d.Exploration(source.ExplorationID), "worker-src")
	srcWorker.SetTaskID(source.ID)
	res := callGuardTool(t, srcWorker.addFinding(), `{"vulnclass":"path traversal","name":"source file read","severity":"high","summary":"GET https://src.test/read returns passwd","counterevidence":"checked missing file","grants":[{"verb":"read_file","object":"https://src.test/read"}]}`)
	var srcFinding db.RecordedFinding
	if _, raw, ok := strings.Cut(res.Flatten(), "\n"); !ok || json.Unmarshal([]byte(raw), &srcFinding) != nil || srcFinding.FindingID == 0 {
		t.Fatal(res.Flatten())
	}

	curStore := d.Exploration(current.ExplorationID)
	planner := NewToolSet(curStore, "planner")
	planner.SetTaskID(current.ID)
	// Capability backed only by the source task's finding (distinct non-wildcard holder).
	capOnlySrc := callGuardTool(t, planner.recordCapability(), fmt.Sprintf(`{"status":"held","holder":"member_a","verb":"read_file","object":"https://src.test/read","evidence":"from source task","confidence":"observed","proving_ids":[%d]}`, srcFinding.NodeID))
	if capOnlySrc.IsError {
		t.Fatal(capOnlySrc.Flatten())
	}
	// Capability backed by the source task's finding plus independent traffic (distinct non-wildcard holder).
	capWithTraffic := callGuardTool(t, planner.recordCapability(), fmt.Sprintf(`{"status":"held","holder":"member_b","verb":"read_file","object":"https://src.test/read-traffic","evidence":"from source task + traffic","confidence":"observed","proving_ids":[%d],"traffic_refs":["tx-src-1"]}`, srcFinding.NodeID))
	if capWithTraffic.IsError {
		t.Fatal(capWithTraffic.Flatten())
	}

	hasRelatedCapability := func() bool {
		t.Helper()
		for _, rel := range planner.relatedTaskOverviews() {
			facts, _ := rel["recent_facts"].([]map[string]any)
			for _, f := range facts {
				if f["subtype"] == db.FactSubtypeCapability {
					return true
				}
			}
		}
		return false
	}

	held, _, _ := planner.capabilityOverview()
	if len(held) != 2 {
		t.Fatalf("expected 2 held capabilities before rejection, got %d", len(held))
	}
	if !hasRelatedCapability() {
		t.Fatal("expected source task held capability in related_tasks recent_facts before rejection")
	}

	if _, err := d.SetFindingStatus(srcFinding.FindingID, db.FindingFalsePositive); err != nil {
		t.Fatal(err)
	}

	held, _, _ = planner.capabilityOverview()
	if len(held) != 1 || held[0]["object"] != "https://src.test/read-traffic" {
		t.Fatalf("expected only capability with independent traffic to remain after source finding rejection, got %+v", held)
	}
	if hasRelatedCapability() {
		t.Fatal("expected rejected source task held capability to be hidden from related_tasks recent_facts")
	}
}
