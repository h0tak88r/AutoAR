package hunt

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/h0tak88r/AutoAR/internal/aiagent"
	"github.com/h0tak88r/AutoAR/internal/brain"
	"github.com/h0tak88r/AutoAR/internal/db"
)

func TestAgentPlannerPlan(t *testing.T) {
	newTestDB(t)
	run, err := db.CreateRun(db.HuntRun{Target: "app.example.com", Program: "acme", Instructions: "hunt idor + auth"})
	if err != nil {
		t.Fatal(err)
	}

	var gotSystem, gotUser string
	var gotJSON bool
	p := &AgentPlanner{planFn: func(ctx context.Context, system, user string, opt brain.Options) (string, error) {
		gotSystem, gotUser, gotJSON = system, user, opt.JSON
		return `{"goals":[{"title":"Find IDOR","class":"idor"},{"title":"Break auth","class":"auth-bypass"}],
		"intents":[
		  {"title":"swap invoice ids on /api/invoices/{id}","host":"api.example.com","class":"idor","goal":"idor"},
		  {"title":"force-browse /admin","host":"app.example.com","class":"auth-bypass","goal":"auth-bypass"}
		]}`, nil
	}}
	n, err := p.Plan(context.Background(), run.ID)
	if err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Fatalf("queued = %d, want 2", n)
	}
	if !gotJSON {
		t.Error("planner should request JSON mode")
	}
	if gotSystem == "" || gotUser == "" {
		t.Error("planner should pass a system prompt and a state summary")
	}
	if !strings.Contains(gotUser, "app.example.com") {
		t.Error("state summary should name the target")
	}

	goals, _ := db.ListNodes(db.HuntNodeFilter{RunID: run.ID, Kind: db.NodeGoal})
	if len(goals) != 2 {
		t.Fatalf("goals = %d, want 2", len(goals))
	}
	intents, _ := db.ListNodes(db.HuntNodeFilter{RunID: run.ID, Kind: db.NodeIntent})
	if len(intents) != 2 {
		t.Fatalf("intents = %d, want 2", len(intents))
	}
	for _, in := range intents {
		if in.Status != db.NodeQueued {
			t.Errorf("intent %s status = %q, want queued", in.ID, in.Status)
		}
	}
	_, edges, _ := db.RunGraph(run.ID)
	spawns := 0
	for _, e := range edges {
		if e.Kind == db.EdgeSpawns {
			spawns++
		}
	}
	if spawns != 2 {
		t.Errorf("spawns edges = %d, want 2 (each intent linked to a goal)", spawns)
	}

	// Second call: one duplicate intent title + one new → only the new one is queued,
	// and the existing idor goal is not recreated.
	p.planFn = func(ctx context.Context, system, user string, opt brain.Options) (string, error) {
		return `{"goals":[{"title":"Find IDOR","class":"idor"}],"intents":[
		  {"title":"swap invoice ids on /api/invoices/{id}","host":"api.example.com","class":"idor","goal":"idor"},
		  {"title":"idor on /api/orders/{id}","host":"api.example.com","class":"idor","goal":"idor"}
		]}`, nil
	}
	n2, err := p.Plan(context.Background(), run.ID)
	if err != nil {
		t.Fatal(err)
	}
	if n2 != 1 {
		t.Errorf("second plan queued = %d, want 1 (duplicate skipped)", n2)
	}
	goals2, _ := db.ListNodes(db.HuntNodeFilter{RunID: run.ID, Kind: db.NodeGoal})
	if len(goals2) != 2 {
		t.Errorf("goals after dedup = %d, want 2 (idor goal not recreated)", len(goals2))
	}
}

func TestAgentPlannerCapsIntents(t *testing.T) {
	newTestDB(t)
	run, _ := db.CreateRun(db.HuntRun{Target: "app.example.com"})
	p := &AgentPlanner{MaxIntents: 3, planFn: func(ctx context.Context, system, user string, opt brain.Options) (string, error) {
		return `{"goals":[{"title":"g","class":"idor"}],"intents":[
		  {"title":"a","class":"idor"},{"title":"b","class":"idor"},{"title":"c","class":"idor"},
		  {"title":"d","class":"idor"},{"title":"e","class":"idor"}]}`, nil
	}}
	n, err := p.Plan(context.Background(), run.ID)
	if err != nil {
		t.Fatal(err)
	}
	if n != 3 {
		t.Errorf("queued = %d, want 3 (MaxIntents cap)", n)
	}
}

func TestAgentWorkerExecute(t *testing.T) {
	newTestDB(t)
	run, _ := db.CreateRun(db.HuntRun{Target: "app.example.com"})
	intent, _ := db.AddNode(db.HuntNode{RunID: run.ID, Kind: db.NodeIntent, Title: "swap ids", Host: "api.example.com", Class: "idor"})

	// The agent loop returns its final answer wrapped as {"final":"<json string>"}.
	final := `{"final":"{\"facts\":[{\"title\":\"endpoint reflects id\",\"body\":\"GET returns another user\",\"negative\":false},{\"title\":\"rate limit fine\",\"negative\":true}],\"findings\":[{\"title\":\"IDOR on invoices\",\"host\":\"api.example.com\",\"class\":\"idor\",\"severity\":\"high\",\"body\":\"curl returned victim invoice\"}],\"tool_calls\":5}"}`
	var gotSystem string
	var gotCaller aiagent.Caller
	w := &AgentWorker{runFn: func(ctx context.Context, sessionID, system, userMsg string, maxIter int, feature string, caller aiagent.Caller) (string, []aiagent.LogEntry, error) {
		gotSystem, gotCaller = system, caller
		return final, nil, nil
	}}
	calls, err := w.Execute(context.Background(), run.ID, intent)
	if err != nil {
		t.Fatal(err)
	}
	if calls != 5 {
		t.Errorf("tool calls = %d, want 5", calls)
	}
	if !strings.Contains(gotSystem, "scope_check") {
		t.Error("worker system prompt should embed the tool menu")
	}
	if gotCaller.User != "validator" || !gotCaller.Shell {
		t.Error("worker should run as the sandboxed-shell caller (member + shell)")
	}

	facts, _ := db.ListNodes(db.HuntNodeFilter{RunID: run.ID, Kind: db.NodeFact})
	if len(facts) != 2 {
		t.Fatalf("facts = %d, want 2", len(facts))
	}
	ruled := false
	for _, f := range facts {
		if strings.HasPrefix(f.Title, "ruled out:") {
			ruled = true
		}
	}
	if !ruled {
		t.Error("negative fact should be prefixed 'ruled out:'")
	}
	findings, _ := db.ListNodes(db.HuntNodeFilter{RunID: run.ID, Kind: db.NodeFinding})
	if len(findings) != 1 {
		t.Fatalf("findings = %d, want 1", len(findings))
	}
	if findings[0].Status != db.NodeQueued {
		t.Errorf("finding status = %q, want queued (awaiting validation)", findings[0].Status)
	}
	_, edges, _ := db.RunGraph(run.ID)
	if len(edges) != 3 {
		t.Errorf("yields edges = %d, want 3 (intent→2 facts, intent→1 finding)", len(edges))
	}
}

func TestAgentWorkerUnstructuredOutput(t *testing.T) {
	newTestDB(t)
	run, _ := db.CreateRun(db.HuntRun{Target: "x.example.com"})
	intent, _ := db.AddNode(db.HuntNode{RunID: run.ID, Kind: db.NodeIntent, Title: "poke"})
	w := &AgentWorker{runFn: func(ctx context.Context, sessionID, system, userMsg string, maxIter int, feature string, caller aiagent.Caller) (string, []aiagent.LogEntry, error) {
		return "I could not complete the check.", nil, nil
	}}
	calls, err := w.Execute(context.Background(), run.ID, intent)
	if err != nil {
		t.Fatal(err)
	}
	if calls != 1 {
		t.Errorf("calls = %d, want 1", calls)
	}
	facts, _ := db.ListNodes(db.HuntNodeFilter{RunID: run.ID, Kind: db.NodeFact})
	if len(facts) != 1 {
		t.Errorf("unstructured output should be kept as 1 fact, got %d", len(facts))
	}
}

// TestAgentWorkerPausesOnChallenge: the real worker signals operator-needed when
// it hits a human-verification wall — both when the agent explicitly reports it
// (blocked_by_challenge) and when it dumps an unstructured challenge page it
// could not get past. It records no findings/facts from a check that was walled.
func TestAgentWorkerPausesOnChallenge(t *testing.T) {
	cases := []struct {
		name, raw, wantKind string
	}{
		{
			"explicit blocked_by_challenge",
			`{"final":"{\"blocked_by_challenge\":\"Cloudflare Turnstile cf-turnstile widget on /login\",\"tool_calls\":2}"}`,
			"turnstile",
		},
		{
			"unstructured challenge page",
			"<html><head><title>Just a moment...</title></head><body>Verify you are human. Please complete the security check to access the site.</body></html>",
			"cloudflare",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			newTestDB(t)
			run, _ := db.CreateRun(db.HuntRun{Target: "app.example.com"})
			intent, _ := db.AddNode(db.HuntNode{RunID: run.ID, Kind: db.NodeIntent, Title: "login flow"})
			w := &AgentWorker{runFn: func(ctx context.Context, sessionID, system, userMsg string, maxIter int, feature string, caller aiagent.Caller) (string, []aiagent.LogEntry, error) {
				return c.raw, nil, nil
			}}
			_, err := w.Execute(context.Background(), run.ID, intent)
			var opErr *OperatorNeededError
			if !errors.As(err, &opErr) {
				t.Fatalf("expected an OperatorNeededError, got %v", err)
			}
			if opErr.Challenge.Kind != c.wantKind {
				t.Errorf("kind = %q, want %q", opErr.Challenge.Kind, c.wantKind)
			}
			// A walled check records nothing — no findings, no facts.
			if f, _ := db.ListNodes(db.HuntNodeFilter{RunID: run.ID, Kind: db.NodeFinding}); len(f) != 0 {
				t.Errorf("a challenged check must not record findings, got %d", len(f))
			}
			if f, _ := db.ListNodes(db.HuntNodeFilter{RunID: run.ID, Kind: db.NodeFact}); len(f) != 0 {
				t.Errorf("a challenged check must not record facts, got %d", len(f))
			}
		})
	}
}

// A finding ABOUT a CAPTCHA (a legitimate vuln report whose evidence mentions
// reCAPTCHA) must NOT be mistaken for the tool hitting a challenge: the worker
// records the finding and does not pause.
func TestAgentWorkerCaptchaFindingDoesNotPause(t *testing.T) {
	newTestDB(t)
	run, _ := db.CreateRun(db.HuntRun{Target: "app.example.com"})
	intent, _ := db.AddNode(db.HuntNode{RunID: run.ID, Kind: db.NodeIntent, Title: "signup captcha"})
	final := `{"final":"{\"findings\":[{\"title\":\"CAPTCHA token reuse on signup\",\"host\":\"app.example.com\",\"class\":\"auth-bypass\",\"severity\":\"medium\",\"body\":\"the g-recaptcha response token can be replayed across sessions\"}],\"tool_calls\":3}"}`
	w := &AgentWorker{runFn: func(ctx context.Context, sessionID, system, userMsg string, maxIter int, feature string, caller aiagent.Caller) (string, []aiagent.LogEntry, error) {
		return final, nil, nil
	}}
	calls, err := w.Execute(context.Background(), run.ID, intent)
	if err != nil {
		t.Fatalf("a captcha finding must not pause the run: %v", err)
	}
	if calls != 3 {
		t.Errorf("tool calls = %d, want 3", calls)
	}
	findings, _ := db.ListNodes(db.HuntNodeFilter{RunID: run.ID, Kind: db.NodeFinding})
	if len(findings) != 1 {
		t.Fatalf("the captcha-bypass finding should be recorded, got %d", len(findings))
	}
}

func TestAgentValidatorVerify(t *testing.T) {
	newTestDB(t)
	run, _ := db.CreateRun(db.HuntRun{Target: "app.example.com"})

	cases := []struct {
		tag        string // unique → one coverage cell per case
		verdict    string
		reportable bool
		want       string
		confirmed  bool   // a real finding is created + linked
		coverage   string // the coverage result the tested cell lands on
	}{
		{"tp", "true_positive", true, db.NodeVerified, true, db.CoverageFinding},
		{"fp", "false_positive", false, db.NodeRejected, false, db.CoverageClean},
		{"likely-rep", "likely", true, db.NodeVerified, true, db.CoverageFinding},
		{"likely-norep", "likely", false, db.NodeDone, false, db.CoveragePartial},
		{"review", "needs_manual_review", false, db.NodeDone, false, db.CoveragePartial},
	}
	for _, c := range cases {
		host := "h-" + c.tag + ".example.com" // one coverage cell per case
		f, _ := db.AddNode(db.HuntNode{RunID: run.ID, Kind: db.NodeFinding, Title: "cand " + c.verdict, Host: host, Class: "idor", Severity: "medium", Body: "candidate evidence"})
		var gotAdmin bool
		v := &AgentValidator{validateFn: func(ctx context.Context, sessionID, brief string) (aiagent.Validation, []aiagent.LogEntry, error) {
			gotAdmin = brain.IsAdmin(ctx)
			if !strings.Contains(brief, host) {
				t.Errorf("%s: brief should name the host", c.verdict)
			}
			return aiagent.Validation{Verdict: c.verdict, Reportable: c.reportable, Confidence: 80, Severity: "high", Summary: "checked it"}, nil, nil
		}}
		if err := v.Verify(context.Background(), run.ID, f); err != nil {
			t.Fatal(err)
		}
		if !gotAdmin {
			t.Errorf("%s: validator should run on an admin context (Opus)", c.verdict)
		}
		got, _ := db.GetNode(f.ID)
		if got.Status != c.want {
			t.Errorf("%s/reportable=%v: status = %q, want %q", c.verdict, c.reportable, got.Status, c.want)
		}
		if got.Severity != "high" {
			t.Errorf("%s: severity = %q, want high (from verdict)", c.verdict, got.Severity)
		}
		if !strings.Contains(got.Body, "[validator]") {
			t.Errorf("%s: body should carry the validator note", c.verdict)
		}

		// A confirmed candidate is persisted to the real findings store and the
		// node references it by finding_id; a non-confirm creates no finding.
		if c.confirmed {
			if got.FindingID == 0 {
				t.Fatalf("%s: expected the node to be linked to a real finding", c.verdict)
			}
			fin, err := db.GetFinding(got.FindingID)
			if err != nil || fin == nil {
				t.Fatalf("%s: linked finding #%d not found: %v", c.verdict, got.FindingID, err)
			}
			if fin.Host != host || fin.Severity != "high" || fin.Status != "validated" {
				t.Errorf("%s: finding = {host:%q sev:%q status:%q}, want {%q high validated}", c.verdict, fin.Host, fin.Severity, fin.Status, host)
			}
		} else if got.FindingID != 0 {
			t.Errorf("%s: no finding should be created (finding_id = %d)", c.verdict, got.FindingID)
		}

		// The tested cell is recorded in the coverage store with the mapped result.
		cov, _, err := db.ListHuntCoverage(db.HuntCoverageFilter{Host: host, Class: "idor"})
		if err != nil {
			t.Fatal(err)
		}
		if len(cov) != 1 {
			t.Fatalf("%s: coverage cells for %s/idor = %d, want 1", c.verdict, host, len(cov))
		}
		if cov[0].Result != c.coverage {
			t.Errorf("%s: coverage result = %q, want %q", c.verdict, cov[0].Result, c.coverage)
		}
	}

	// Re-verifying an already-linked node must not create a second finding.
	linked, _ := db.AddNode(db.HuntNode{RunID: run.ID, Kind: db.NodeFinding, Title: "already linked", Host: "dup.example.com", Class: "idor", Severity: "high", Body: "ev", FindingID: 4242})
	v := &AgentValidator{validateFn: func(ctx context.Context, sessionID, brief string) (aiagent.Validation, []aiagent.LogEntry, error) {
		return aiagent.Validation{Verdict: "true_positive", Reportable: true, Confidence: 90, Severity: "high", Summary: "ok"}, nil, nil
	}}
	if err := v.Verify(context.Background(), run.ID, linked); err != nil {
		t.Fatal(err)
	}
	got, _ := db.GetNode(linked.ID)
	if got.FindingID != 4242 {
		t.Errorf("already-linked node: finding_id = %d, want 4242 unchanged (no duplicate)", got.FindingID)
	}
}

// createLinkedFinding must be idempotent: the finding and the node's finding_id
// live in two stores written non-atomically, so a pass can create the finding
// then fail to persist the link, after which the engine re-selects the still-
// queued node and re-validates it. The second create must reuse the first row,
// never insert a duplicate (hunt findings carry a deterministic fkey so the
// unique index backs this).
func TestCreateLinkedFindingIdempotent(t *testing.T) {
	newTestDB(t)
	run, _ := db.CreateRun(db.HuntRun{Target: "app.example.com"})
	node, _ := db.AddNode(db.HuntNode{RunID: run.ID, Kind: db.NodeFinding, Title: "IDOR", Host: "h.example.com", Class: "idor", Severity: "medium", Body: "ev"})
	vd := aiagent.Validation{Verdict: "true_positive", Confidence: 90, Summary: "ok"}

	id1, err := createLinkedFinding(run, node, "high", vd)
	if err != nil || id1 == 0 {
		t.Fatalf("first create: id=%d err=%v", id1, err)
	}
	id2, err := createLinkedFinding(run, node, "high", vd)
	if err != nil {
		t.Fatal(err)
	}
	if id2 != id1 {
		t.Errorf("re-entry created a new finding: id = %d, want %d (reuse, no duplicate)", id2, id1)
	}
	all, _, err := db.ListFindings(db.FindingFilter{FKey: "hunt:" + run.ID + ":" + node.ID})
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 1 {
		t.Errorf("findings for candidate = %d, want 1 (no duplicate)", len(all))
	}
}

// Two different candidates on the same host+class must each get their own
// coverage cell (keyed on host+area+class), so a later false-positive "clean"
// never overwrites an earlier confirmed "finding" — the two results stand apart.
func TestVerifyCoveragePerCandidate(t *testing.T) {
	newTestDB(t)
	run, _ := db.CreateRun(db.HuntRun{Target: "app.example.com"})
	host := "shop.example.com"
	verify := func(title, verdict string, reportable bool) {
		n, _ := db.AddNode(db.HuntNode{RunID: run.ID, Kind: db.NodeFinding, Title: title, Host: host, Class: "idor", Severity: "medium", Body: "ev"})
		v := &AgentValidator{validateFn: func(ctx context.Context, sessionID, brief string) (aiagent.Validation, []aiagent.LogEntry, error) {
			return aiagent.Validation{Verdict: verdict, Reportable: reportable, Confidence: 80, Severity: "high", Summary: "x"}, nil, nil
		}}
		if err := v.Verify(context.Background(), run.ID, n); err != nil {
			t.Fatal(err)
		}
	}
	verify("IDOR on /invoices", "true_positive", true) // a confirmed finding
	verify("IDOR on /orders", "false_positive", false) // later, same host+class, clean

	cells, _, err := db.ListHuntCoverage(db.HuntCoverageFilter{Host: host, Class: "idor"})
	if err != nil {
		t.Fatal(err)
	}
	if len(cells) != 2 {
		t.Fatalf("coverage cells = %d, want 2 (one per candidate, not collapsed)", len(cells))
	}
	var keptFinding bool
	for _, c := range cells {
		if c.Area == "IDOR on /invoices" && c.Result == db.CoverageFinding {
			keptFinding = true
		}
	}
	if !keptFinding {
		t.Errorf("confirmed candidate's cell should stay %q, not be demoted; cells = %+v", db.CoverageFinding, cells)
	}
}
