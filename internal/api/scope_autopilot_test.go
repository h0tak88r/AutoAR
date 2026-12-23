package api

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/h0tak88r/AutoAR/internal/brain"
	"github.com/h0tak88r/AutoAR/internal/db"
)

func TestScopeAssetKind(t *testing.T) {
	for _, c := range []struct{ asset, typ, kind, target string }{
		{"*.acme.com", "WILDCARD", "wildcard", "acme.com"},
		{"*.*.acme.com", "", "wildcard", "acme.com"},
		{"api.acme.com", "URL", "host", "api.acme.com"},
		{"https://app.acme.com", "website", "host", "app.acme.com"},
		{"https://app.acme.com/portal/login", "url", "url", "https://app.acme.com/portal/login"},
		{"https://*.dev.acme.com", "", "wildcard", "dev.acme.com"},
		{"10.0.0.0/24", "CIDR", "", ""},
		{"203.0.113.7", "IP_ADDRESS", "ip", "203.0.113.7"},
		{"https://github.com/acme/api", "SOURCE_CODE", "github_repo", "acme/api"},
		{"github.com/acme", "", "github_org", "acme"},
		{"com.acme.app", "GOOGLE_PLAY_APP_ID", "", ""},
		{"api.*.acme.com", "", "", ""},
		{"Acme desktop client", "DOWNLOADABLE_EXECUTABLES", "", ""},
	} {
		kind, target, why := scopeAssetKind(c.asset, c.typ)
		if kind != c.kind || target != c.target {
			t.Errorf("%q (%s): got %q %q (%s), want %q %q", c.asset, c.typ, kind, target, why, c.kind, c.target)
		}
		if kind == "" && why == "" {
			t.Errorf("%q: skipped without a reason", c.asset)
		}
	}
}

func TestAutopilotValidatePlan(t *testing.T) {
	opts := autopilotOptions("host", "api.acme.com")
	got := autopilotValidatePlan([]autopilotStep{
		{Type: "nuclei", Why: "corpus sweep is not allowed per asset"},
		{Type: "subdomain-run", Why: "dashboard spelling"},
		{Type: "nuclei_target", Mode: "everything"},
		{Type: "subdomain_run", Why: "duplicate"},
		{Type: "ffuf"},
		{Type: "js_endpoints"},
		{Type: "backup"},
	}, opts)
	var names []string
	for _, s := range got {
		names = append(names, s.Type+":"+s.Mode)
	}
	if strings.Join(names, ",") != "subdomain_run:,nuclei_target:cves,js_endpoints:" {
		t.Fatalf("validated plan: %v", names)
	}
	if o := autopilotOptions("url", "https://app.acme.com/x"); o["subdomain_run"] != "app.acme.com" || o["nuclei_target"] != "https://app.acme.com/x" {
		t.Fatalf("url options: %v", o)
	}
}

// holdAutopilotPlanner keeps planner events in apQueue until t ends. The worker that
// takes them out would go on after the test, in the next one's database.
func holdAutopilotPlanner(t *testing.T) {
	t.Helper()
	set := func(on bool) {
		apQueueMu.Lock()
		defer apQueueMu.Unlock()
		apWorkerOn, apQueue = on, nil
	}
	set(true) // "a worker is on it"
	t.Cleanup(func() { set(false) })
}

func TestScopeAutopilotObserveDiffs(t *testing.T) {
	withTestDB(t)
	apDigestMu.Lock()
	apDigests, apDigestsReady = nil, false
	apDigestMu.Unlock()
	var got [][]string
	holdAutopilotPlanner(t)
	drain := func() {
		apQueueMu.Lock()
		defer apQueueMu.Unlock()
		for _, ev := range apQueue {
			var as []string
			for _, a := range ev.Assets {
				as = append(as, a.Asset)
			}
			got = append(got, as)
		}
		apQueue = nil
	}
	p := ProgramSummary{Platform: "h1", Handle: "acme", Name: "Acme", OffersBounties: true,
		Assets: []string{"*.acme.com", "api.acme.com"}, AssetTypes: []string{"WILDCARD", "URL"}, LatestTarget: "api.acme.com"}
	scopeAutopilotObserve(p, false, true) // baseline, no plan
	drain()
	if len(got) != 0 {
		t.Fatalf("a baseline must not plan: %v", got)
	}
	p.Assets = append(p.Assets, "pay.acme.com")
	p.AssetTypes = append(p.AssetTypes, "URL")
	scopeAutopilotObserve(p, true, true)
	drain()
	if len(got) != 1 || strings.Join(got[0], ",") != "pay.acme.com" {
		t.Fatalf("only the added asset is new: %v", got)
	}
	// A brand-new program: all assets are new.
	got = nil
	n := ProgramSummary{Platform: "bc", Handle: "newco", Assets: []string{"*.newco.io", "app.newco.io"}}
	scopeAutopilotObserve(n, true, false)
	drain()
	if len(got) != 1 || len(got[0]) != 2 {
		t.Fatalf("new program: %v", got)
	}
	// Platforms outside the config and a switched-off autopilot do nothing.
	got = nil
	scopeAutopilotObserve(ProgramSummary{Platform: "it", Handle: "x", Assets: []string{"a.x.com"}}, true, false)
	_ = saveAutopilotConfig(autopilotConfig{Enabled: false})
	scopeAutopilotObserve(ProgramSummary{Platform: "h1", Handle: "y", Assets: []string{"a.y.com"}}, true, false)
	drain()
	if len(got) != 0 {
		t.Fatalf("gated events planned: %v", got)
	}
}

func TestScopeAutopilotPlanLaunchReview(t *testing.T) {
	withTestDB(t)
	t.Setenv(brain.ProviderEnv, "deepseek")
	t.Setenv("DEEPSEEK_API_KEY", "test-key")
	var mu sync.Mutex
	var sent []string
	var launched []string
	oC, oL, oS, oN := autopilotComplete, autopilotLaunchFn, autopilotSend, autopilotNow
	t.Cleanup(func() { autopilotComplete, autopilotLaunchFn, autopilotSend, autopilotNow = oC, oL, oS, oN })
	now := time.Now().UTC()
	autopilotNow = func() time.Time { return now }
	autopilotComplete = func(_ context.Context, system, user string, _ brain.Options) (string, error) {
		if strings.Contains(system, "You plan security scans") {
			if !strings.Contains(user, "Allowed types:") {
				t.Fatalf("plan prompt lacks the whitelist: %s", user)
			}
			if strings.Contains(user, "Kind: host") && (!strings.Contains(user, "- subdomain_run:") || strings.Contains(user, "- domain_run:")) {
				t.Fatalf("host whitelist wrong: %s", user)
			}
			if strings.Contains(user, "Kind: wildcard") && (strings.Contains(user, "- subdomain_run:") || !strings.Contains(user, "- domain_run:")) {
				t.Fatalf("wildcard whitelist wrong: %s", user)
			}
			// The model tries an unlisted type and a duplicate; both are dropped.
			return `{"scans":[{"type":"subdomain_run","why":"new host"},{"type":"nuclei","why":"sweep everything"},{"type":"nuclei_target","mode":"panels","why":"panels"},{"type":"subdomain_run"}]}`, nil
		}
		return `{"headline":"Grafana 9.1 on pay.acme.com","priority":"high","insights":["Grafana login exposed"],"next_steps":["check CVE-2021-43798"]}`, nil
	}
	autopilotLaunchFn = func(actor, typ, target, template, name string, args map[string]any) (string, string, error) {
		if actor != "scope-autopilot" {
			t.Fatalf("actor %s", actor)
		}
		id := fmt.Sprintf("scan-ap-%d", len(launched)+1)
		mu.Lock()
		launched = append(launched, typ+"|"+target+"|"+fmt.Sprint(args["mode"]))
		mu.Unlock()
		rec := &db.ScanRecord{ScanID: id, ScanType: typ, Target: target, Status: "running", StartedAt: now, LastUpdate: now}
		if err := db.CreateScan(rec); err != nil {
			return "", "", err
		}
		return id, "started", nil
	}
	autopilotSend = func(m string) error { mu.Lock(); sent = append(sent, m); mu.Unlock(); return nil }

	p := ProgramSummary{Platform: "h1", Handle: "acme", Name: "Acme <b>", OffersBounties: true}
	scopeAutopilotPlanEvent(autopilotEvent{P: p, Assets: []db.ScopeAsset{{Asset: "pay.acme.com", Type: "URL"}, {Asset: "com.acme.app", Type: "GOOGLE_PLAY_APP_ID"}}})
	runs, _ := db.ListAutopilotRuns(10)
	if len(runs) != 3 {
		t.Fatalf("runs: %d", len(runs))
	}
	if len(sent) != 1 || !strings.Contains(sent[0], "subdomain_run `pay.acme.com`") || !strings.Contains(sent[0], "nuclei_target:panels") || !strings.Contains(sent[0], "skipped: mobile app") || strings.Contains(sent[0], "<b>") {
		t.Fatalf("plan message: %v", sent)
	}
	// Tick 1: launch (both planned scans, under the 2-at-a-time cap).
	scopeAutopilotTick()
	if strings.Join(launched, ",") != "subdomain_run|pay.acme.com|<nil>,nuclei_target|pay.acme.com|panels" {
		t.Fatalf("launched: %v", launched)
	}
	// Scans finish; a finding lands on one of them.
	for _, id := range []string{"scan-ap-1", "scan-ap-2"} {
		_ = db.UpdateScanStatus(id, "completed")
	}
	if err := db.CreateFinding(&db.Finding{Title: "Grafana panel", Host: "pay.acme.com", Severity: "medium", Status: "discovered", ScanID: "scan-ap-1", FKey: "fk-ap"}); err != nil {
		t.Fatal(err)
	}
	scopeAutopilotTick() // finish detected; review waits for the import delay
	if len(sent) != 1 {
		t.Fatalf("reviewed too early: %v", sent)
	}
	now = now.Add(autopilotReviewDelay + time.Minute)
	scopeAutopilotTick()
	if len(sent) != 2 || !strings.Contains(sent[1], "Scope autopilot insights") || !strings.Contains(sent[1], "Grafana 9.1") || !strings.Contains(sent[1], "Findings: 1 (1 medium)") {
		t.Fatalf("insight message: %v", sent)
	}
	runs, _ = db.ListAutopilotRuns(10, "reviewed")
	if len(runs) != 2 || runs[0].Findings != 1 || !strings.Contains(runs[0].Insight, "Grafana login exposed") {
		t.Fatalf("reviewed runs: %+v", runs)
	}
	// Launch failures are recorded, not retried forever.
	autopilotLaunchFn = func(string, string, string, string, string, map[string]any) (string, string, error) {
		return "", "", errors.New("invalid target")
	}
	scopeAutopilotPlanEvent(autopilotEvent{P: p, Assets: []db.ScopeAsset{{Asset: "*.acme.com", Type: "WILDCARD"}}})
	scopeAutopilotTick()
	if failed, _ := db.ListAutopilotRuns(10, "failed"); len(failed) == 0 || !strings.Contains(failed[0].Error, "invalid target") {
		t.Fatalf("failed launch: %+v", failed)
	}
}
