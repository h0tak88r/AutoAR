package agent

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// authSelect with a's for the authenticated items: whatever stands in front of them,
// they keep their share, and the others never get more than theirs.
func TestAuthSelect(t *testing.T) {
	t.Parallel()
	a, x := func(n int) string { return strings.Repeat("a", n) }, func(n int) string { return strings.Repeat("x", n) }
	for name, tc := range map[string]struct{ items, want string }{
		"a flood in front":            {x(100) + a(30), x(6) + a(14)},
		"a flood behind":              {a(30) + x(100), a(14) + x(6)},
		"a free share stays free":     {x(100) + a(3), x(6) + a(3)},
		"nothing authenticated":       {x(100), x(6)},
		"nothing else":                {a(30), a(20)},
		"few others leave their part": {x(2) + a(30), x(2) + a(18)},
		"all fit":                     {"axaxa", "axaxa"},
		"empty":                       {"", ""},
	} {
		items := strings.Split(tc.items, "")
		for i := range items {
			items[i] += fmt.Sprintf("%03d", i)
		}
		got := authSelect(items, func(s string) bool { return s[0] == 'a' }, 20, 6)
		if tc.items == "" {
			got = nil
		}
		letters := ""
		for _, s := range got {
			letters += s[:1]
		}
		if letters != tc.want {
			t.Errorf("%s: got %q, want %q", name, letters, tc.want)
		}
		if !slices.IsSortedFunc(got, func(a, b string) int { return strings.Compare(a[1:], b[1:]) }) {
			t.Errorf("%s: order changed: %v", name, got)
		}
	}
}

func TestAuthenticatedFact(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		payload map[string]any
		origin  string
		want    bool
	}{
		"recorded":                    {map[string]any{"provenance": factProvenanceRecorded, "source": factSourceToolOutput, "confidence": "observed"}, "", true},
		"told by the operator":        {map[string]any{"provenance": factProvenanceOperator, "source": factSourceOperatorInput}, "", true},
		"unverified":                  {map[string]any{"provenance": factProvenanceUnverified, "source": factSourceToolOutput, "outcome": "verified"}, "", false},
		"no provenance":               {map[string]any{"source": factSourceToolOutput, "outcome": "verified"}, "", false},
		"a word of its own":           {map[string]any{"provenance": "recorded"}, "", false},
		"relays the target":           {map[string]any{"provenance": factProvenanceRecorded, "source": " Target_Response"}, "", false},
		"inferred":                    {map[string]any{"provenance": factProvenanceRecorded, "confidence": " Inferred"}, "", false},
		"a callback anyone can cause": {map[string]any{"provenance": factProvenanceRecorded}, "dnslog", false},
		"a callback by its payload":   {map[string]any{"provenance": factProvenanceRecorded, "origin": "dnslog"}, "worker-1", false},
		"written by the platform":     {map[string]any{"subtype": "target_fingerprint", "source": factSourceToolOutput, "confidence": "observed"}, "system", true},
		"an automatic checkpoint":     {map[string]any{"provenance": factProvenanceUnverified, "confidence": "inferred", "outcome": "incomplete"}, "system", false},
		"calls itself the platform":   {map[string]any{"origin": "system", "state": "origin"}, "worker-1", false},
	} {
		n := makeTestNode(t, 1, db.KindFact, "confirmed", tc.payload)
		n.Origin = tc.origin
		if got := authenticatedFact(n); got != tc.want {
			t.Errorf("%s: got %v, want %v", name, got, tc.want)
		}
	}
	if authenticatedFact(nil) || authenticatedFact(&db.Node{Origin: "system", Payload: []byte("null")}) || authenticatedFact(&db.Node{Origin: "system", Payload: []byte("{")}) {
		t.Error("nothing is authenticated")
	}
	if !authenticatedFact(makeTestNode(t, 1, db.KindFact, "origin", map[string]any{"summary": "Task origin: test the shop"})) {
		t.Error("the text of the task is not authenticated")
	}
}

// recordedFact is a fact whose evidence the server tied to recorded activity.
func recordedFact(summary string) map[string]any {
	return map[string]any{"summary": summary, "provenance": factProvenanceRecorded, "source": factSourceToolOutput, "confidence": "observed", "outcome": "verified"}
}

// recentFactIDs returns the ids of recent_facts and how many unverified ones the
// overview says it left out.
func recentFactIDs(ov map[string]any) (ids []int64, left any) {
	rows, _ := ov["recent_facts"].([]map[string]any)
	for _, m := range rows {
		ids = append(ids, m["id"].(int64))
	}
	return ids, ov["recent_facts_unverified_left_out"]
}

// A target decides how many facts its pages cause. However many it causes, those tied
// to recorded work keep their places in what the planner reads.
func TestAFloodOfFactsPushesNoRecordedOneOut(t *testing.T) {
	for name, flood := range map[string]map[string]any{
		"target_response": {"provenance": factProvenanceRecorded, "source": factSourceTargetResponse, "confidence": "observed", "outcome": "verified"},
		"inferred":        {"provenance": factProvenanceRecorded, "source": factSourceToolOutput, "confidence": "inferred", "outcome": "verified"},
		"unverified":      {"provenance": factProvenanceUnverified, "source": factSourceToolOutput, "confidence": "observed", "outcome": "verified"},
	} {
		t.Run(name, func(t *testing.T) {
			s := guardTaskStore(t)
			var want []int64
			for i := range 16 {
				want = append(want, addGuardNode(t, s, db.KindFact, recordedFact(fmt.Sprintf("recorded %d", i)), "confirmed"))
			}
			for i := range 100 {
				flood["summary"] = fmt.Sprintf("the page says %d", i)
				want = append(want, addGuardNode(t, s, db.KindFact, flood, "confirmed"))
			}
			want = append(want[2:16], want[110:]...) // the newest 14 and the newest 6
			slices.Reverse(want)
			got, left := recentFactIDs(NewToolSet(s, "planner").graphOverviewDataFor(t.Context(), true))
			if !slices.Equal(got, want) || left != 94 {
				t.Errorf("got %v and %v left out, want %v and 94", got, left, want)
			}
		})
	}
}

// The platform lists every constant answer it saw in gate_constants. A target causes them
// at will, so they neither take the places of facts nor count as left out.
func TestGateConstantsTakeNoPlaceOfAFact(t *testing.T) {
	s := guardTaskStore(t)
	root, err := s.OriginFactID()
	if err != nil {
		t.Fatal(err)
	}
	want := []int64{root}
	for i := range recentUnverifiedFactsCap {
		want = append(want, addGuardNode(t, s, db.KindFact, map[string]any{"summary": fmt.Sprintf("seen %d", i), "provenance": factProvenanceUnverified}, "confirmed"))
	}
	slices.Reverse(want)
	for i := range 30 {
		if _, err := RecordGateConstantFact(s, 0, GateConstantRecord{Host: "app.example.test", Path: fmt.Sprintf("/page%d", i), Status: 403, BodyHash: "x", SampleCount: 5}); err != nil {
			t.Fatal(err)
		}
	}
	ov := NewToolSet(s, "planner").graphOverviewDataFor(t.Context(), true)
	gates, _ := ov["gate_constants"].([]map[string]any)
	if got, left := recentFactIDs(ov); !slices.Equal(got, want) || left != nil || len(gates) != 30 {
		t.Errorf("got %v and %v left out, want %v; %d gate constants", got, left, want, len(gates))
	}
}

// The same behind the window of 1000 facts that the overview reads: recorded facts are
// still shown and still open their chain.
func TestRecordedFactsOutliveTheFactWindow(t *testing.T) {
	s := guardTaskStore(t)
	planner := NewToolSet(s, "planner")
	surface := addGuardNode(t, s, db.KindFact, recordedFact("https://ai.example.test/mcp exposes tools/list and a chatbot"), "confirmed")
	told := addGuardNode(t, s, db.KindFact, map[string]any{"summary": "the staging host is out of bounds", "provenance": factProvenanceOperator, "source": factSourceOperatorInput}, "confirmed")
	for _, p := range []map[string]any{
		{"summary": "planted", "provenance": factProvenanceRecorded, "source": factSourceTargetResponse},
		{"summary": "guessed", "provenance": factProvenanceRecorded, "confidence": "inferred"},
		{"summary": "a ledger entry", "provenance": factProvenanceRecorded, "subtype": db.FactSubtypeHypothesis, "hypothesis": "x", "status": "open"},
	} {
		addGuardNode(t, s, db.KindFact, p, "confirmed")
	}
	addOrdinaryFacts(t, s, 1001)

	ov := planner.graphOverviewDataFor(t.Context(), true)
	ids, _ := recentFactIDs(ov)
	if len(ids) != 8 || ids[6] != told || ids[7] != surface {
		t.Errorf("recent_facts = %v, want 6 new ones, then %d and %d", ids, told, surface)
	}
	chains, _ := ov["unlocked_chains"].([]UnlockedChain)
	if !slices.ContainsFunc(chains, func(c UnlockedChain) bool { return slices.Contains(c.EvidenceNodeIDs, surface) }) {
		t.Errorf("no chain rests on fact %d: %+v", surface, chains)
	}
}

// Behind that window a finished intent still closes its chain, and it does so with
// everything it recorded, whatever backs it.
func TestAFinishedChainStaysClosedBehindTheFactWindow(t *testing.T) {
	s := guardTaskStore(t)
	planner := NewToolSet(s, "planner")
	offered := func() string {
		chains, _ := planner.graphOverviewDataFor(t.Context(), true)["unlocked_chains"].([]UnlockedChain)
		return fmt.Sprint(chainIDs(chains))
	}
	const surface, sqli = "ai_surface_oob_chain@ai.example.test", "sqli_to_auth_or_exec@app.example.test"
	addGuardNode(t, s, db.KindFact, recordedFact("https://ai.example.test/mcp exposes tools/list and a chatbot"), "confirmed")
	addGuardNode(t, s, db.KindFinding, map[string]any{"vulnclass": "sqli", "summary": "SQL injection on https://app.example.test/search"}, "confirmed")
	if got := offered(); !strings.Contains(got, surface) || !strings.Contains(got, sqli) {
		t.Fatalf("test assumption broken: %s", got)
	}
	followed := func(chain string, facts ...map[string]any) {
		in, err := s.AddIntent(map[string]any{"summary": "follow [" + chain + "]"}, 5, nil, "planner")
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range facts {
			if err := s.Link(in, db.RelYields, addGuardNode(t, s, db.KindFact, p, "confirmed")); err != nil {
				t.Fatal(err)
			}
		}
		if err := s.SetIntentState(in, "done"); err != nil {
			t.Fatal(err)
		}
	}
	negative := recordedFact("no way further with this account")
	negative["outcome"] = "negative"
	followed(surface, map[string]any{"summary": "no callback came", "outcome": "negative", "provenance": factProvenanceUnverified})
	followed(sqli, negative, map[string]any{"summary": "the second table was not read", "outcome": "incomplete", "provenance": factProvenanceUnverified})
	near := offered()
	if strings.Contains(near, surface) || !strings.Contains(near, sqli) {
		t.Fatalf("test assumption broken: %s", near)
	}
	addOrdinaryFacts(t, s, 1001)
	if behind := offered(); behind != near {
		t.Errorf("1001 facts later the chains are %s, want %s", behind, near)
	}
}

// Facts that nothing recorded backs open at most three chains, and only in places that
// the others and the sweeps leave. Stagnation still reads the chains without a place.
func TestUnverifiedFactsOpenFewChains(t *testing.T) {
	t.Parallel()
	surface := func(id int64, provenance string) *db.Node {
		return makeTestNode(t, id, db.KindFact, "confirmed", map[string]any{"provenance": provenance, "outcome": "positive",
			"summary": fmt.Sprintf("https://h%03d.example.test/mcp exposes tools/list and a chatbot", id)})
	}
	for _, tc := range []struct{ backed, sweeps, unbacked, wantSweeps, wantUnbacked int }{
		{1, 0, 30, 0, 3},
		{9, 0, 30, 0, 1},
		{12, 0, 30, 0, 0},
		{0, 0, 2, 0, 2},
		{8, 2, 3, 2, 0},
		{6, 2, 5, 2, 2},
		{12, 2, 5, 0, 0},
	} {
		var facts []*db.Node
		for i := range tc.unbacked {
			facts = append(facts, surface(int64(500-i), factProvenanceUnverified))
		}
		for i := range tc.backed {
			facts = append(facts, surface(int64(100-i), factProvenanceRecorded))
		}
		shown, all := selectUnlockedChains(facts, nil, nil, nil, chainHistory{}, func(room int) (out []UnlockedChain) {
			for i := range min(room, tc.sweeps) {
				out = append(out, UnlockedChain{ID: fmt.Sprintf("sweep %d", i), Priority: 1})
			}
			return out
		})
		backed, sweeps, unbacked := 0, 0, 0
		for _, c := range shown {
			switch {
			case c.EvidenceNodeIDs == nil:
				sweeps++
			case c.EvidenceNodeIDs[0] > 100:
				unbacked++
			default:
				backed++
			}
		}
		if wantBacked := min(tc.backed, maxUnlockedChains); backed != wantBacked || sweeps != tc.wantSweeps || unbacked != tc.wantUnbacked {
			t.Errorf("%+v: %d backed chains, %d sweeps, %d others", tc, backed, sweeps, unbacked)
		}
		if !slices.IsSortedFunc(shown, func(a, b UnlockedChain) int { return b.Priority - a.Priority }) {
			t.Errorf("%+v: the priorities are not in order", tc)
		}
		if want := tc.wantSweeps + min(maxUnlockedChains, tc.backed+tc.unbacked); len(all) != want {
			t.Errorf("%+v: stagnation reads %d chains, want %d", tc, len(all), want)
		}
	}
	// A dead end is no opening: one that nothing backs still closes its chain.
	finding := makeTestNode(t, 1, db.KindFinding, "confirmed", map[string]any{"summary": "SQLi on https://app.example.test/search", "vulnclass": "sqli"})
	if open, _ := selectUnlockedChains(nil, []*db.Node{finding}, nil, nil, chainHistory{}, noSweeps); len(open) == 0 {
		t.Fatal("no chain from the finding")
	}
	if opensUnverified(makeTestNode(t, 2, db.KindFact, "confirmed", map[string]any{"summary": "no way further", "outcome": "negative", "provenance": factProvenanceUnverified})) {
		t.Error("a dead end is taken out of the facts that close chains")
	}
	if opensUnverified(makeTestNode(t, 2, db.KindFact, "confirmed", map[string]any{"subtype": db.FactSubtypeCapability, "status": "held", "verb": "read_file", "object": "app.example.test"})) {
		t.Error("a ledger entry, which has no provenance, is taken for an unverified fact")
	}
}

func noSweeps(int) []UnlockedChain { return nil }

// A host whose chain got no place is not given up: a target could open three others to
// have the planner close it.
func TestStagnationKnowsTheChainsWithoutAPlace(t *testing.T) {
	s := guardTaskStore(t)
	chat := func(host string) int64 {
		return addGuardNode(t, s, db.KindFact, map[string]any{"summary": "https://" + host + "/mcp exposes tools/list and a chatbot", "provenance": factProvenanceUnverified}, "confirmed")
	}
	const host = "d.example.test"
	first := chat(host)
	for i := range hostZeroGainMinRuns {
		tag := distinctHostIntentTag(i)
		if _, err := s.AddNode(db.KindIntent, map[string]any{"summary": fmt.Sprintf("Inspect route %s on https://%s/ep/%s", tag, host, tag)}, 1, "done", "planner", nil); err != nil {
			t.Fatal(err)
		}
	}
	overview := func() map[string]any { return NewToolSet(s, "planner").graphOverviewDataFor(t.Context(), true) }
	if ov := overview(); overviewHasVerifyOrClose(ov, host) || ov["stagnation_warning"] == nil {
		t.Fatalf("test assumption broken: %v", ov["stagnation_warning"])
	}
	for _, h := range []string{"a", "b", "c"} {
		chat(h + ".example.test")
	}
	ov := overview()
	for _, c := range ov["unlocked_chains"].([]UnlockedChain) {
		if slices.Contains(c.EvidenceNodeIDs, first) {
			t.Fatalf("test assumption broken: the chain of %s is shown", host)
		}
	}
	if overviewHasVerifyOrClose(ov, host) || ov["stagnation_warning"] == nil {
		t.Errorf("the planner is told to close %s: %v", host, ov["stagnation_warning"])
	}
}

// A chain that only an unverified fact opens stands where its priority puts it.
func TestUnverifiedChainsKeepTheirPriority(t *testing.T) {
	t.Parallel()
	fact := func(id int64, provenance, summary string) *db.Node {
		return makeTestNode(t, id, db.KindFact, "confirmed", map[string]any{"provenance": provenance, "outcome": "positive", "summary": summary})
	}
	accounts := []map[string]any{{"domain": "app.example.test", "username": "a"}, {"domain": "app.example.test", "username": "b"}}
	shown, _ := selectUnlockedChains([]*db.Node{
		fact(2, factProvenanceUnverified, "https://app.example.test/api/orders/7 answers with an order_id"),
		fact(1, factProvenanceRecorded, "https://ai.example.test/mcp exposes tools/list and a chatbot"),
	}, nil, nil, accounts, chainHistory{}, noSweeps)
	var got []string
	for _, c := range shown {
		got = append(got, c.RuleID)
	}
	if want := []string{"multi_account_bola_matrix", "ai_surface_oob_chain"}; !slices.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

// Hints of agents, among them the outage warnings that a target can cause, leave those
// of the operator in place, also when these came through the chat of another task.
func TestAgentHintsPushNoOperatorHintOut(t *testing.T) {
	s := guardTaskStore(t)
	hint := func(origin string) int64 {
		id, err := s.AddNode(db.KindHint, map[string]any{"text": "look at the export"}, 0, "active", origin, nil)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	own := []int64{hint(operatorHintOrigin), hint("orchestrator")}
	for range 60 {
		hint("worker-1")
	}
	hints, _ := NewToolSet(s, "planner").graphOverviewDataFor(t.Context(), true)["hints"].([]map[string]any)
	if n := len(hints); n != 17 || hints[n-1]["id"] != own[0] || hints[n-2]["id"] != own[1] {
		t.Errorf("%d hints, want 15 of agents and then %v: %v", len(hints), own, hints)
	}
}

// Of the facts on one endpoint the planner view keeps the newest. An unverified one
// does not fold the recorded one behind it away, the other way round it does. The digest
// of the folded ones quotes the newest recorded one.
func TestCompactionKeepsTheRecordedFactOfAnEndpoint(t *testing.T) {
	t.Parallel()
	const rec, unv, relayed = factProvenanceRecorded, factProvenanceUnverified, "recorded, but the words of the target"
	row := func(id int, provenance string) map[string]any {
		m := map[string]any{"id": id, "summary": fmt.Sprintf("GET https://app.example.test/login answers %d", id), "provenance": provenance, "outcome": "positive"}
		if provenance == relayed {
			m["provenance"], m["source"] = rec, factSourceTargetResponse
		}
		return m
	}
	for name, tc := range map[string]struct {
		rows        []map[string]any
		want, quote string
	}{
		"unverified in front": {[]map[string]any{row(9, unv), row(8, unv), row(7, rec), row(6, rec), row(5, rec)}, "[9 7]", "answers 6"},
		"relayed in front":    {[]map[string]any{row(9, relayed), row(8, rec), row(7, rec)}, "[9 8]", "answers 7"},
		"recorded in front":   {[]map[string]any{row(9, rec), row(8, unv), row(7, rec)}, "[9]", "answers 7"},
		"all recorded":        {[]map[string]any{row(9, rec), row(8, rec), row(7, rec)}, "[9]", "answers 8"},
		"all unverified":      {[]map[string]any{row(9, unv), row(8, unv), row(7, unv)}, "[9]", "answers 8"},
	} {
		out := compactPlannerOverviewHistory(map[string]any{"facts": 30, "recent_facts": tc.rows})
		var ids []any
		for _, m := range out["recent_facts"].([]map[string]any) {
			ids = append(ids, m["id"])
		}
		if fmt.Sprint(ids) != tc.want {
			t.Errorf("%s: kept %v, want %s", name, ids, tc.want)
		}
		if d, _ := out["endpoint_state_digests"].([]EndpointStateDigest); len(d) != 1 || !strings.HasSuffix(d[0].LatestSummary, tc.quote) {
			t.Errorf("%s: the digest is %+v, want one that quotes %q", name, d, tc.quote)
		}
	}
}
