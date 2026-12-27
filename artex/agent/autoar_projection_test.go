package agent

import (
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/traffic"
)

// wideHunt is a hunt that knows much: 150 facts and 40 findings on 9 hosts. It returns the
// check that is about to start, and the facts it needs by name.
func wideHunt(t *testing.T) (*db.ExplorationStore, int64, *db.Node, map[string]int64) {
	t.Helper()
	d, ts, task := impactFixture(t)
	ensureTestSecrets(t, d)
	if _, err := ts.UpsertTaskCredential(task, db.TaskCredentialInput{Domain: "example.com", Username: "buyer-two", Password: "fixture-only-not-a-real-secret", Source: "user"}); err != nil {
		t.Fatal(err)
	}
	fact := func(summary string) int64 {
		return addGuardNode(t, ts, db.KindFact, map[string]any{"summary": summary, "confidence": "observed", "source": factSourceToolOutput, "provenance": factProvenanceRecorded}, "confirmed")
	}
	ids := map[string]int64{}
	// The oldest facts are the ones the check needs.
	ids["named"] = fact("The export job of https://files.example.com/jobs runs as root")
	ids["route"] = fact("GET https://api.example.com/v2/orders/77/refunds lists the refunds of the order, " + strings.Repeat("with a long account of every field, ", 8) + "END OF THE ROUTE FACT")
	ids["account"] = fact("https://login.example.com signs hunter+b2@example.com in without a second factor")
	ids["user name"] = fact("buyer-two of https://login.example.com has the role owner")
	ids["number"] = fact("https://pay.example.com calls the shop of the second account 5550123")
	ids["other route"] = fact("GET https://api.example.com/v2/invoices answers 403")
	for i := range 20 {
		ids[fmt.Sprint("own ", i)] = fact(fmt.Sprintf("GET https://api.example.com/static/%s.js answers 200", strings.Repeat("x", i+1)))
	}
	for i := range 120 {
		ids[fmt.Sprint("foreign ", i)] = fact(fmt.Sprintf("GET https://www%d.example.com/page answers 200", i%5))
	}
	for i := range 40 {
		host := "api"
		if i%2 == 0 {
			host = fmt.Sprint("www", i%5)
		}
		addGuardNode(t, ts, db.KindFinding, map[string]any{"name": fmt.Sprintf("Order number %d of another shop can be read", i), "severity": "medium", "vulnclass": "idor",
			"summary": fmt.Sprintf("https://%s.example.com/v2/orders/%d answers with the order of another shop", host, i)}, "confirmed")
	}
	id := addGuardNode(t, ts, db.KindIntent, map[string]any{"summary": fmt.Sprintf("On https://api.example.com/v2/orders/1042/refunds (after fact #%d) refund an order of the shop 5550123 "+
		"as hunter+b2@example.com and as buyer-two", ids["named"])}, "running")
	intent, err := ts.GetNode(id)
	if err != nil {
		t.Fatal(err)
	}
	return ts, task, intent, ids
}

// Workers searched the results of earlier checks by hand, because they were told so little of
// what the hunt knew. With a large window they get more, their own subject first.
func TestWorkerWithRoomIsToldWhatTheHuntKnows(t *testing.T) {
	ts, task, intent, ids := wideHunt(t)
	tools := NewToolSet(ts, "worker")
	tools.SetTaskID(task)

	small := tools.buildWorkerIntentProjection(t.Context(), intent)
	if len(small.TargetFacts) != workerProjectionMaxFacts || len(small.TargetFindings) != workerProjectionMaxFindings || small.AllFindings != nil {
		t.Errorf("without room: %d facts, %d findings, %d lines", len(small.TargetFacts), len(small.TargetFindings), len(small.AllFindings))
	}
	if raw, _ := json.Marshal(small); strings.Contains(string(raw), "all_findings") {
		t.Error("without room the projection has a new field")
	}

	proj := tools.buildWorkerIntentProjection(traffic.WithRoom(t.Context()), intent)
	var got []int64
	for _, f := range proj.TargetFacts {
		got = append(got, f["id"].(int64))
	}
	if len(got) != roomyFacts || proj.OmittedFacts != 146-roomyFacts {
		t.Fatalf("%d facts, %d left out", len(got), proj.OmittedFacts)
	}
	// The one the check names, those on its route, on its host, about its accounts, then the newest.
	if got[0] != ids["named"] || got[1] != ids["route"] {
		t.Errorf("first are #%d and #%d, want #%d and #%d", got[0], got[1], ids["named"], ids["route"])
	}
	at := func(name string) int { return slices.Index(got, ids[name]) }
	for _, name := range []string{"other route", "own 0", "own 19"} {
		if i := at(name); i < 2 || i > 22 {
			t.Errorf("%q is number %d of the list", name, i+1)
		}
	}
	for _, name := range []string{"account", "user name", "number"} {
		if i := at(name); i < 23 || i > 25 {
			t.Errorf("%q is number %d of the list", name, i+1)
		}
	}
	if at("foreign 119") != 26 {
		t.Errorf("the newest fact of another host is number %d of the list", at("foreign 119")+1)
	}
	if s, _ := proj.TargetFacts[1]["summary"].(string); !strings.HasSuffix(s, "END OF THE ROUTE FACT") || proj.TargetFacts[1]["summary_truncated"] != nil {
		t.Errorf("a fact about the route is cut: %v", proj.TargetFacts[1])
	}

	if len(proj.AllFindings) != 40 || proj.OmittedFindings != 0 {
		t.Fatalf("%d findings, %d left out", len(proj.AllFindings), proj.OmittedFindings)
	}
	if want := regexp.MustCompile(`^#\d+ medium: Order number 39 of another shop can be read \(api\.example\.com\)$`); !want.MatchString(proj.AllFindings[0]) {
		t.Errorf("a line is %q", proj.AllFindings[0])
	}
}

// However much a hunt knows, a worker starts with a message of a fixed size.
func TestWorkerWithRoomGetsABoundedOverview(t *testing.T) {
	_, ts, task := impactFixture(t)
	for i := range 60 {
		addGuardNode(t, ts, db.KindFact, map[string]any{"summary": fmt.Sprintf("https://api.example.com/%d ", i) + strings.Repeat("é", 3000), "outcome": "verified", "confidence": "observed",
			"observation_scope": map[string]any{"host": "api.example.com", "path": "/" + strings.Repeat("p", 200), "method": "GET"}}, "confirmed")
	}
	for i := range 200 {
		addGuardNode(t, ts, db.KindFinding, map[string]any{"name": strings.Repeat("a long title ", 40), "severity": "low", "status": "confirmed", "summary": fmt.Sprintf("https://api.example.com/%d", i)}, "confirmed")
	}
	intent, err := ts.GetNode(addGuardNode(t, ts, db.KindIntent, map[string]any{"summary": "Test https://api.example.com/1"}, "running"))
	if err != nil {
		t.Fatal(err)
	}
	tools := NewToolSet(ts, "worker")
	tools.SetTaskID(task)
	proj := tools.buildWorkerIntentProjection(traffic.WithRoom(t.Context()), intent)
	facts, _ := json.Marshal(proj.TargetFacts)
	findings, _ := json.Marshal(proj.AllFindings)
	if len(facts) > roomyFactsSize+roomyFacts || len(facts) < roomyFactsSize/2 || len(findings) > roomyFindingsSize+4*200 || len(proj.AllFindings) < 50 {
		t.Errorf("%d bytes of facts, %d bytes for %d findings", len(facts), len(findings), len(proj.AllFindings))
	}
	if proj.OmittedFacts != 60-len(proj.TargetFacts) || proj.OmittedFindings != 200-len(proj.AllFindings) {
		t.Errorf("left out: %d facts, %d findings", proj.OmittedFacts, proj.OmittedFindings)
	}
	if !strings.HasPrefix(proj.AllFindings[0], "#") || !strings.Contains(proj.AllFindings[0], " low, confirmed: a long title") || strings.Contains(proj.AllFindings[0], "\n") {
		t.Errorf("a line is %q", proj.AllFindings[0])
	}
}

// The window of the model decides, that of a second model too.
func TestWorkerRoomGoesByTheWindow(t *testing.T) {
	ts, task, intent, _ := wideHunt(t)
	for _, c := range []struct {
		window, second int
		facts          int
	}{{128_000, 0, 12}, {255_000, 0, 12}, {256_000, 0, 40}, {400_000, 0, 40}, {400_000, 128_000, 12}, {400_000, 300_000, 40}} {
		ctx := t.Context()
		if c.second > 0 {
			ctx = WithSecondModel(ctx, func() (SecondModel, bool) { return SecondModel{Window: c.second}, true })
		}
		p := &turnsProvider{}
		w := NewWorker(p, "m", t.TempDir(), nil, c.window, 3)
		if _, _, err := w.Execute(ctx, "worker-1", task, nil, ts, intent, nil, func(db.Activity) {}, nil, nil); err != nil {
			t.Fatal(err)
		}
		if len(p.reqs) == 0 {
			t.Fatal("the worker asked nothing")
		}
		_, text, _ := strings.Cut(conversation(p.reqs[0].Messages), `"target_facts":`)
		var facts []json.RawMessage
		if err := json.NewDecoder(strings.NewReader(text)).Decode(&facts); err != nil {
			t.Fatalf("no facts in the message: %v", err)
		}
		if len(facts) != c.facts || strings.Contains(text, "all_findings") != (c.facts == roomyFacts) {
			t.Errorf("window %s: %d facts, want %d", strconv.Itoa(c.window), len(facts), c.facts)
		}
	}
}
