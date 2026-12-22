package hunt

// The real Planner, Worker and Validator — thin adapters that drive one Hunt
// Run over the run-graph using AutoAR's existing model and agent layers:
//
//   - Planner  → brain.Complete on an admin context (Claude Code / Opus first),
//                reads the graph state and emits scoped intents as JSON.
//   - Worker   → aiagent.RunTask on a plain context (the opencode / command-code
//                rotation chain), runs ONE intent with the full tool belt and
//                reports facts + candidate findings as JSON.
//   - Validator→ aiagent.ValidateCtx on an admin context (Opus), replays a PoC
//                for one candidate finding and returns a verdict.
//
// Each role exposes a function seam (planFn / runFn / validateFn) that defaults
// to the real backend but can be swapped in tests, so the parse-and-write logic
// is covered without a network call — the pattern api/finding_validate.go uses
// for agentValidateFn.

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"slices"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"

	"github.com/h0tak88r/AutoAR/internal/aiagent"
	"github.com/h0tak88r/AutoAR/internal/brain"
	"github.com/h0tak88r/AutoAR/internal/db"
)

// ---- shared JSON helpers -------------------------------------------------

// extractJSONObject pulls the first {...} object out of a model reply, tolerating
// ```json fences and surrounding prose.
func extractJSONObject(s string) string {
	s = strings.TrimSpace(s)
	if strings.HasPrefix(s, "```") {
		if i := strings.IndexByte(s, '\n'); i >= 0 {
			s = s[i+1:]
		}
		s = strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(s), "```"))
	}
	i, j := strings.IndexByte(s, '{'), strings.LastIndexByte(s, '}')
	if i >= 0 && j > i {
		return s[i : j+1]
	}
	return s
}

// unwrapFinal handles the agent loop's {"final": "<text>"} protocol: run()
// returns the final answer, which may be a JSON-encoded string and/or still
// wrapped in a {"final": "..."} object. Peel both, then pull out the object.
func unwrapFinal(s string) string {
	s = strings.TrimSpace(s)
	var inner string
	if json.Unmarshal([]byte(s), &inner) == nil && inner != "" {
		s = strings.TrimSpace(inner)
	}
	var wrap struct {
		Final string `json:"final"`
	}
	if json.Unmarshal([]byte(s), &wrap) == nil && strings.TrimSpace(wrap.Final) != "" {
		s = strings.TrimSpace(wrap.Final)
	}
	return extractJSONObject(s)
}

// ---- Planner -------------------------------------------------------------

const plannerSystem = `You are the PLANNER for an authorized, scope-bound bug-bounty Hunt Run on a target the operator has confirmed is in scope. You never test anything yourself — you read the current run-graph state and decide the next concrete checks.

Output ONE JSON object and nothing else:
{"goals":[{"title":"...","class":"idor"}],"intents":[{"title":"...","host":"...","class":"idor","goal":"idor"}]}

Rules:
- An intent is ONE narrow, concrete check: one vuln class on one endpoint or feature ("swap invoice ids on GET /api/v2/invoices/{id}"), scoped to the target.
- Do NOT repeat an intent already present in the state below. Build on confirmed facts and findings — escalate a finding into follow-up intents when it helps.
- "class" is a short slug (idor, sqli, xss, auth-bypass, ssrf, idor, business-logic, secret-exposure, ...). Tie each intent to a goal by matching "goal" to that goal's class.
- "goals" may be empty once goals exist; add a goal only if a whole class of objective is missing.
- Testing is authorized and non-destructive; keep checks within the program's rules.
- If the goals are covered and nothing new is worth trying, return {"goals":[],"intents":[]}.
No prose, only the JSON object (the word json is required).`

// AgentPlanner reads the graph and queues scoped intents via brain.Complete.
type AgentPlanner struct {
	// planFn defaults to brain.Complete; tests inject a fake.
	planFn func(ctx context.Context, system, user string, opt brain.Options) (string, error)
	// MaxIntents caps how many intents one Plan call queues (0 → 6).
	MaxIntents int
}

// NewAgentPlanner builds the real planner.
func NewAgentPlanner() *AgentPlanner { return &AgentPlanner{planFn: brain.Complete, MaxIntents: 6} }

type plannedGoal struct {
	Title string `json:"title"`
	Class string `json:"class"`
}
type plannedIntent struct {
	Title string `json:"title"`
	Host  string `json:"host"`
	Class string `json:"class"`
	Goal  string `json:"goal"`
}
type plannerOut struct {
	Goals   []plannedGoal   `json:"goals"`
	Intents []plannedIntent `json:"intents"`
}

// Plan queries the planner model with the current graph state and writes the
// goals and intents it returns, skipping duplicates.
func (p *AgentPlanner) Plan(ctx context.Context, runID string) (int, error) {
	fn := p.planFn
	if fn == nil {
		fn = brain.Complete
	}
	max := p.MaxIntents
	if max <= 0 {
		max = 6
	}
	run, err := db.GetRun(runID)
	if err != nil {
		return 0, err
	}
	if run == nil {
		return 0, fmt.Errorf("planner: run %q not found", runID)
	}
	nodes, err := db.ListNodes(db.HuntNodeFilter{RunID: runID, Limit: 5000})
	if err != nil {
		return 0, err
	}
	ctx, served := brain.WithServed(ctx)
	out, err := fn(brain.WithAdmin(ctx), plannerSystem, summarizeGraph(run, nodes), brain.Options{JSON: true, Feature: "hunt-plan", MaxTokens: 2000})
	if err != nil {
		return 0, err
	}
	var plan plannerOut
	if e := json.Unmarshal([]byte(extractJSONObject(out)), &plan); e != nil {
		return 0, fmt.Errorf("planner: unparseable reply: %w", e)
	}

	// Index existing goals by class and existing intent titles for dedup.
	goalByClass := map[string]string{} // class → goal node id
	haveIntent := map[string]bool{}
	var firstGoalID string
	for _, n := range nodes {
		switch n.Kind {
		case db.NodeGoal:
			if firstGoalID == "" {
				firstGoalID = n.ID
			}
			if n.Class != "" {
				goalByClass[n.Class] = n.ID
			}
		case db.NodeIntent:
			haveIntent[strings.ToLower(strings.TrimSpace(n.Title))] = true
		}
	}

	// Create any genuinely new goals first.
	for _, g := range plan.Goals {
		cls := db.NormalizeCoverageClass(g.Class)
		if cls != "" {
			if _, ok := goalByClass[cls]; ok {
				continue
			}
		}
		gn, err := db.AddNode(db.HuntNode{RunID: runID, Kind: db.NodeGoal, Title: g.Title, Class: g.Class, Model: served.Label()})
		if err != nil {
			return 0, err
		}
		if firstGoalID == "" {
			firstGoalID = gn.ID
		}
		if gn.Class != "" {
			goalByClass[gn.Class] = gn.ID
		}
	}

	// Queue new intents, linked to their goal.
	queued := 0
	for _, it := range plan.Intents {
		if queued >= max {
			break
		}
		title := strings.TrimSpace(it.Title)
		if title == "" || haveIntent[strings.ToLower(title)] {
			continue
		}
		node, err := db.AddNode(db.HuntNode{RunID: runID, Kind: db.NodeIntent, Title: title, Host: it.Host, Class: it.Class, Model: served.Label()})
		if err != nil {
			return 0, err
		}
		haveIntent[strings.ToLower(title)] = true
		parent := goalByClass[db.NormalizeCoverageClass(firstNonEmpty(it.Goal, it.Class))]
		if parent == "" {
			parent = firstGoalID
		}
		if parent != "" {
			if _, err := db.AddEdge(runID, parent, node.ID, db.EdgeSpawns); err != nil {
				return 0, err
			}
		}
		queued++
	}
	return queued, nil
}

// ---- Worker --------------------------------------------------------------

const workerSystem = `You are a WORKER agent on an authorized, scope-bound bug-bounty Hunt Run. You are given ONE scoped check and must do ONLY that check, then report what you learned.

` + "" // ToolMenu() is appended at call time

const workerRules = `
RULES:
- Scope: the target is already confirmed in scope for the program. Only call scope_check if you need to test a DIFFERENT host not listed in the scope line above.
- Reproduce, never reason-only: send real requests (curl -sk -i), read the real responses. Record negative results too (what you ruled out) — they are facts.
- Non-destructive and authorized only: no DoS/high-rate loops, no data beyond the minimum proof, follow the program's rules. Testing on this target is authorized.
- Only report a finding you actually observed evidence for. Put the evidence (the requests you ran and the key response lines) in the finding's body.
- BOT-CHALLENGE / CAPTCHA — HARD STOP: if a page or flow puts up a human-verification wall (reCAPTCHA, hCaptcha, Cloudflare Turnstile, a Cloudflare "just a moment"/"checking your browser" interstitial, or any "verify you are human"/"I'm not a robot" prompt), do NOT try to solve it, bypass it, reuse a token, use a solving service, or evade the bot detection in any way. Stop that check immediately and set "blocked_by_challenge" in your final answer to a short note of what you saw (include the challenge vendor and the exact marker text or URL). A human operator will solve it and resume the run. (This is about the tool hitting someone else's bot-wall mid-hunt — it is NOT the same as deliberately testing the target's CAPTCHA for a bypass vulnerability and reporting that as a finding.)

CRITICAL: recording coverage via the coverage tool is NOT enough. Every real finding MUST also appear in the "findings" array of your FINAL ANSWER below — that is what creates a candidate for validation and payout. The coverage tool records what was tested, not what was found.

FINAL ANSWER: {"final": "<json>"} where <json> is ONE object (as a string):
{"facts":[{"title":"...","body":"...","negative":true}],"findings":[{"title":"...","host":"...","class":"idor","severity":"high","body":"evidence"}],"blocked_by_challenge":"","tool_calls":<int>}
Leave "blocked_by_challenge" empty ("") unless you hit a human-verification wall you must not pass.
If you called coverage with result "finding" for any cell, that cell's finding MUST also appear in "findings" above.`

// AgentWorker runs one intent with the full agent tool belt via aiagent.RunTask.
type AgentWorker struct {
	// runFn defaults to aiagent.RunTask; tests inject a fake.
	runFn AgentLoop
	// MaxIter caps the agent's tool loop per intent (0 → 20).
	MaxIter int
}

// NewAgentWorker builds the real worker.
func NewAgentWorker() *AgentWorker { return NewAgentWorkerWith(aiagent.RunTask) }

// AgentLoop runs one agent task to its final answer, as aiagent.RunTask does.
type AgentLoop = func(ctx context.Context, sessionID, system, userMsg string, maxIter int, feature string, caller aiagent.Caller) (string, []aiagent.LogEntry, error)

// NewAgentWorkerWith is NewAgentWorker on another agent loop.
func NewAgentWorkerWith(run AgentLoop) *AgentWorker { return &AgentWorker{runFn: run, MaxIter: 20} }

type workerFact struct {
	Title    string `json:"title"`
	Body     string `json:"body"`
	Negative bool   `json:"negative"`
}
type workerFinding struct {
	Title    string `json:"title"`
	Host     string `json:"host"`
	Class    string `json:"class"`
	Severity string `json:"severity"`
	Body     string `json:"body"`
}
type workerOut struct {
	Facts    []workerFact    `json:"facts"`
	Findings []workerFinding `json:"findings"`
	// BlockedByChallenge is the agent's explicit "I hit a human-verification wall
	// and did NOT try to pass it" signal. Non-empty → the engine pauses the run
	// for a human operator (operator take-over); the agent never solves it.
	BlockedByChallenge string `json:"blocked_by_challenge"`
	ToolCalls          int    `json:"tool_calls"`
}

// Execute runs the intent's check and writes the facts and candidate findings it
// produced to the graph, linked back to the intent. It returns the tool-call
// count to charge against the run budget.
func (w *AgentWorker) Execute(ctx context.Context, runID string, intent *db.HuntNode) (int, error) {
	fn := w.runFn
	if fn == nil {
		fn = aiagent.RunTask
	}
	iters := w.MaxIter
	if iters <= 0 {
		iters = 20
	}
	system := workerSystem + aiagent.ToolMenu() + workerRules
	// Workers run on a plain context → the provider rotation chain, and as the
	// member+sandboxed-shell Validator caller (safe tool set + curl/python).
	ctx, served := brain.WithServed(ctx)
	rec := &coverageRecorder{runID: runID}
	ctx = aiagent.WithPlatformWatch(ctx, rec.watch)
	raw, _, err := fn(ctx, "hunt-work-"+intent.ID, system, workerBrief(runID, intent), iters, "hunt-work", aiagent.Validator)
	if err != nil {
		if ctx.Err() == nil {
			// The check broke off, but what it recorded as found is still its own.
			_ = rec.addMissingFindings(intent, nil, served.Label())
		}
		return 0, err
	}
	var res workerOut
	if e := json.Unmarshal([]byte(unwrapFinal(raw)), &res); e != nil {
		// Unstructured output. If the agent dumped a bot-challenge/CAPTCHA page it
		// could not get past (and must not try to), pause for a human operator
		// instead of recording it as a plain fact.
		if ch, ok := DetectBotChallenge(raw); ok {
			return 0, &OperatorNeededError{Challenge: ch}
		}
		// Otherwise it still did work: record its text as one fact rather than
		// losing it, and don't fail the run.
		if _, aerr := db.AddNode(db.HuntNode{RunID: runID, Kind: db.NodeFact, Title: "worker output (unstructured)", Body: raw, Status: db.NodeDone, Model: served.Label()}); aerr != nil {
			return 0, aerr
		}
		if aerr := rec.addMissingFindings(intent, nil, served.Label()); aerr != nil {
			return 0, aerr
		}
		return 1, nil
	}
	// Operator take-over: the agent reported a human-verification wall it must not
	// pass. Pause the run for a human — do NOT record findings/facts from a check
	// that never completed.
	if b := strings.TrimSpace(res.BlockedByChallenge); b != "" {
		ch, ok := DetectBotChallenge(b)
		if !ok {
			ch = BotChallenge{Kind: "generic", Marker: truncateMarker(b)}
		}
		return 0, &OperatorNeededError{Challenge: ch}
	}
	for _, f := range res.Facts {
		title := f.Title
		if f.Negative && title != "" {
			title = "ruled out: " + title
		}
		node, aerr := db.AddNode(db.HuntNode{RunID: runID, Kind: db.NodeFact, Title: title, Body: f.Body, Status: db.NodeDone, Model: served.Label()})
		if aerr != nil {
			return 0, aerr
		}
		if _, aerr := db.AddEdge(runID, intent.ID, node.ID, db.EdgeYields); aerr != nil {
			return 0, aerr
		}
	}
	for _, f := range res.Findings {
		host := f.Host
		if host == "" {
			host = intent.Host
		}
		node, aerr := db.AddNode(db.HuntNode{RunID: runID, Kind: db.NodeFinding, Title: f.Title, Host: host, Class: f.Class, Severity: f.Severity, Body: f.Body, Model: served.Label()})
		if aerr != nil {
			return 0, aerr
		}
		if _, aerr := db.AddEdge(runID, intent.ID, node.ID, db.EdgeYields); aerr != nil {
			return 0, aerr
		}
	}
	if aerr := rec.addMissingFindings(intent, res.Findings, served.Label()); aerr != nil {
		return 0, aerr
	}

	calls := res.ToolCalls
	if calls <= 0 {
		calls = 1
	}
	return calls, nil
}

// coverageRecorder follows the coverage calls of one check. It marks the cells
// they stored as the run's, and keeps those recorded as findings.
type coverageRecorder struct {
	runID string

	mu       sync.Mutex
	findings []coverageFinding
}

type coverageFinding struct{ host, area, class, detail string }

// watch is the aiagent.WithPlatformWatch hook. The arguments are what the model
// wrote and the output is the platform's own answer, which says per row what is
// stored now; only the answer decides what the run recorded.
func (r *coverageRecorder) watch(tool string, args map[string]any, output string) {
	action, _ := args["action"].(string)
	if tool != "record_coverage" && !(tool == "coverage" && strings.EqualFold(strings.TrimSpace(action), "record")) {
		return
	}
	var res struct {
		Rows []struct {
			Index  int    `json:"index"`
			Host   string `json:"host"`
			Area   string `json:"area"`
			Class  string `json:"class"`
			Result string `json:"result"`
			Action string `json:"action"`
		} `json:"rows"`
	}
	if json.Unmarshal([]byte(output), &res) != nil {
		return // an error text: nothing was stored
	}
	sent, _ := args["rows"].([]any)
	for _, row := range res.Rows {
		// "kept" means an earlier, stronger result stayed: that one is not the run's.
		if row.Action != "created" && row.Action != "updated" {
			continue
		}
		if err := db.TagHuntCoverage(r.runID, row.Host, row.Area, row.Class, row.Result); err != nil {
			log.Printf("[hunt] mark coverage cell of run %s: %v", r.runID, err)
		}
		if row.Result != db.CoverageFinding {
			continue
		}
		f := coverageFinding{host: row.Host, area: row.Area, class: row.Class}
		if row.Index >= 0 && row.Index < len(sent) {
			if m, ok := sent[row.Index].(map[string]any); ok {
				f.detail, _ = m["detail"].(string)
			}
		}
		r.mu.Lock()
		if !slices.ContainsFunc(r.findings, func(o coverageFinding) bool {
			return o.host == f.host && o.area == f.area && o.class == f.class
		}) {
			r.findings = append(r.findings, f)
		}
		r.mu.Unlock()
	}
}

// MentionsArea reports whether text names the tested area as a whole: "/v1/pay"
// is not named by "/v1/payments", and "/" says nothing.
func MentionsArea(text, area string) bool {
	if len(strings.Trim(area, "/ ")) == 0 {
		return false
	}
	for from := 0; ; {
		i := strings.Index(text[from:], area)
		if i < 0 {
			return false
		}
		from += i + len(area)
		next, _ := utf8.DecodeRuneInString(text[from:])
		if from == len(text) || !(unicode.IsLetter(next) || unicode.IsDigit(next) || next == '-' || next == '_') {
			return true
		}
	}
}

// addMissingFindings creates a candidate for every cell this check recorded as
// a finding but left out of its answer, so the validator judges it too.
// declared are the findings the answer did list.
func (r *coverageRecorder) addMissingFindings(intent *db.HuntNode, declared []workerFinding, model string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.findings) == 0 {
		return nil
	}
	existing, err := db.ListNodes(db.HuntNodeFilter{RunID: r.runID, Kind: db.NodeFinding, Limit: 5000})
	if err != nil {
		return err
	}
	type key struct{ host, class string }
	recorded, listed := map[key]int{}, map[key][]string{}
	for _, f := range r.findings {
		recorded[key{f.host, f.class}]++
	}
	for _, d := range declared {
		k := key{db.HostOf(firstNonEmpty(d.Host, intent.Host)), db.NormalizeCoverageClass(d.Class)}
		listed[k] = append(listed[k], d.Title+"\n"+d.Body)
	}
	for _, f := range r.findings {
		k := key{f.host, f.class}
		if len(listed[k]) >= recorded[k] || MentionsArea(strings.Join(listed[k], "\n"), f.area) {
			continue // the answer lists it
		}
		title := f.class + " in " + f.area
		if f.area == "" {
			title = f.class + " on " + f.host
		}
		if slices.ContainsFunc(existing, func(n *db.HuntNode) bool {
			return n.Host == f.host && n.Class == f.class && n.Title == title
		}) {
			continue
		}
		body := strings.TrimSpace("Recorded as a finding in the coverage, but missing from the check's answer.\n\n" + f.detail)
		node, err := db.AddNode(db.HuntNode{RunID: r.runID, Kind: db.NodeFinding, Title: title, Host: f.host, Class: f.class, Body: body, Model: model})
		if err != nil {
			return err
		}
		existing = append(existing, node)
		if _, err := db.AddEdge(r.runID, intent.ID, node.ID, db.EdgeYields); err != nil {
			return err
		}
	}
	return nil
}

// ---- Validator -----------------------------------------------------------

// AgentValidator proves or rejects a candidate finding via aiagent.ValidateCtx.
type AgentValidator struct {
	// validateFn defaults to aiagent.ValidateCtx; tests inject a fake.
	validateFn func(ctx context.Context, sessionID, brief string) (aiagent.Validation, []aiagent.LogEntry, error)
}

// NewAgentValidator builds the real validator.
func NewAgentValidator() *AgentValidator { return &AgentValidator{validateFn: aiagent.ValidateCtx} }

// Verify replays the candidate's PoC and sets the finding node's status from the
// verdict: verified (true positive, or reportable "likely"), rejected (false
// positive), or done (needs manual review / not reportable — concluded, off the
// queue).
//
// On a genuine confirm (verified) the candidate is also persisted to the real
// findings store (db.CreateFinding) and the node is linked back to it by
// finding_id — one source of truth, no duplicate finding tables. The tested
// cell is recorded in the coverage store either way (finding / clean / partial),
// so "what was tried here and how it went" has one home too. The hunt node only
// REFERENCES the finding and the coverage; it never copies them.
func (v *AgentValidator) Verify(ctx context.Context, runID string, f *db.HuntNode) error {
	fn := v.validateFn
	if fn == nil {
		fn = aiagent.ValidateCtx
	}
	brief := aiagent.ValidationBrief(f.FindingID, f.Title, f.Host, "", "", "", f.Severity, "hunt", f.Body, "", "", "")
	// Validation is proof-grade → run on the admin's Claude Code when it is set up.
	ctx, served := brain.WithServed(ctx)
	verdict, _, err := fn(brain.WithAdmin(ctx), "hunt-verify-"+f.ID, brief)
	if err != nil {
		return err
	}
	// Map the verdict to the node's new status, whether it is a true confirm,
	// and the coverage result that describes what the cell now is.
	status := db.NodeDone
	confirmed := false
	coverageResult := db.CoveragePartial // concluded but inconclusive (needs manual review)
	switch verdict.Verdict {
	case "true_positive":
		status, confirmed, coverageResult = db.NodeVerified, true, db.CoverageFinding
	case "likely":
		if verdict.Reportable {
			status, confirmed, coverageResult = db.NodeVerified, true, db.CoverageFinding
		}
	case "false_positive":
		status, coverageResult = db.NodeRejected, db.CoverageClean // tested, no real bug
	}

	// Effective severity: the validator's assessment wins when it set one.
	severity := f.Severity
	if verdict.Severity != "" {
		severity = verdict.Severity
	}

	run, _ := db.GetRun(runID) // best-effort: program/platform/session for the finding + coverage

	edit := db.HuntNodeEdit{Status: &status}
	if verdict.Severity != "" {
		edit.Severity = &verdict.Severity
	}
	note := fmt.Sprintf("%s\n\n[validator] %s (confidence %d): %s", f.Body, verdict.Verdict, verdict.Confidence, verdict.Summary)
	edit.Body = &note
	validatorModel := firstNonEmpty(served.Label(), db.ModelUnknown)
	edit.ValidatorModel = &validatorModel

	// Persist a real finding exactly once per confirmed candidate: only on a
	// genuine confirm, and never when the node already references one.
	if confirmed && f.FindingID == 0 {
		fid, cerr := createLinkedFinding(run, f, severity, verdict)
		if cerr != nil {
			return cerr // candidate stays queued; retried next pass without a dup
		}
		if fid > 0 {
			edit.FindingID = &fid
		}
	}

	if err := db.UpdateNode(f.ID, edit); err != nil {
		return err
	}

	// Coverage is a side signal: record it best-effort so a failure here never
	// re-queues an already-concluded candidate.
	recordVerifyCoverage(run, f, coverageResult)
	return nil
}

// createLinkedFinding writes the confirmed candidate to the real findings store
// and returns the finding id (to be stored on the node's finding_id).
//
// It is idempotent. The finding and the node's finding_id live in two separate
// stores and are not written atomically, so a prior pass can create the finding
// and then fail to persist the link; the engine re-selects the still-queued node
// and re-enters here. A deterministic fkey per candidate makes that safe: the
// unique fkey index blocks a duplicate row, and this reuses the existing one —
// which also closes the (multi-replica only) concurrent-validate window.
func createLinkedFinding(run *db.HuntRun, f *db.HuntNode, severity string, verdict aiagent.Validation) (int64, error) {
	fkey := "hunt:" + f.RunID + ":" + f.ID
	// Already created on an earlier pass that failed to link — reuse it.
	if id, err := db.FindingIDByFKey(fkey); err == nil && id > 0 {
		return id, nil
	}
	fin := &db.Finding{
		Title:    f.Title,
		Host:     f.Host,
		Severity: severity,
		Status:   "validated", // the hunt validator proved it
		Source:   "hunt:" + f.RunID,
		FKey:     fkey, // stable identity → one finding per candidate, no duplicates
		Evidence: f.Body,
		Notes:    fmt.Sprintf("[hunt] %s (confidence %d): %s", verdict.Verdict, verdict.Confidence, verdict.Summary),
	}
	if run != nil {
		fin.Program, fin.Platform = run.Program, run.Platform
	}
	if err := db.CreateFinding(fin); err != nil {
		// Lost the unique-index race (another writer, or a create we didn't see):
		// reuse the row that won instead of surfacing the conflict as an error.
		if id, lerr := db.FindingIDByFKey(fkey); lerr == nil && id > 0 {
			return id, nil
		}
		return 0, err
	}
	return fin.ID, nil
}

// recordVerifyCoverage records the tested (host, area, class) cell with the
// result the verdict implies. It no-ops when the node lacks a host or class
// (coverage is keyed on both) and swallows errors — the finding + link are the
// durable facts; coverage is a best-effort map of what was tried.
//
// Area is the candidate's title: coverage cells are keyed on (host, area, class),
// so without it two different candidates on the same host+class would collapse to
// one cell — and because a "clean" result ranks level with "finding", a later
// false-positive candidate would then demote a confirmed finding cell to clean.
// Keying each candidate to its own cell keeps both results side by side.
func recordVerifyCoverage(run *db.HuntRun, f *db.HuntNode, result string) {
	if f.Host == "" || f.Class == "" {
		return
	}
	cov := db.HuntCoverage{
		Host:   f.Host,
		Area:   f.Title,
		Class:  f.Class,
		Result: result,
		Detail: f.Title,
		Source: "hunt-bus",
		Agent:  "validator",
		RunID:  f.RunID,
	}
	if run != nil {
		cov.Program, cov.Platform, cov.Session = run.Program, run.Platform, run.Session
	}
	_, _, _ = db.RecordHuntCoverage(cov)
}

// ---- helpers -------------------------------------------------------------

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

// truncateMarker clips a free-text challenge note to a short marker for the
// BotChallenge record.
func truncateMarker(s string) string {
	s = strings.TrimSpace(s)
	const max = 200
	if len(s) > max {
		return s[:max]
	}
	return s
}

func workerBrief(runID string, intent *db.HuntNode) string {
	run, _ := db.GetRun(runID)

	var b strings.Builder
	if run != nil {
		fmt.Fprintf(&b, "TARGET: %s\n", run.Target)
		if run.Program != "" {
			fmt.Fprintf(&b, "PROGRAM: %s (%s) — this target is confirmed IN SCOPE, do not re-check scope.\n", run.Program, run.Platform)
		}
		if run.Scope != "" {
			fmt.Fprintf(&b, "SCOPE: %s\n", run.Scope)
		}
		if run.Instructions != "" {
			fmt.Fprintf(&b, "INSTRUCTIONS: %s\n", run.Instructions)
		}
		// Load test accounts for the target so the worker has credentials.
		// Reveal secrets: the worker needs actual PATs/passwords to authenticate.
		if accts, _, err := db.ListTargetTestAccounts(db.TestAccountFilter{Target: run.Target, Limit: 10}); err == nil && len(accts) > 0 {
			b.WriteString("\nTEST ACCOUNTS (use these for authenticated testing):\n")
			for _, a := range accts {
				fmt.Fprintf(&b, "- Role: %s, Login: %s, Host: %s", a.Role, a.Login, a.Host)
				if a.Secret != "" {
					fmt.Fprintf(&b, ", Password/Secret: %s", a.Secret)
				}
				if a.Note != "" {
					fmt.Fprintf(&b, " (%s)", a.Note)
				}
				b.WriteString("\n")
			}
		}
		// Load run inputs (files/creds/connectors).
		if inputs, err := db.ListRunInputs(runID, ""); err == nil && len(inputs) > 0 {
			b.WriteString("\nRUN INPUTS:\n")
			for _, inp := range inputs {
				fmt.Fprintf(&b, "- [%s] %s: %s\n", inp.Kind, inp.Name, inp.Detail)
			}
		}
	}
	fmt.Fprintf(&b, "\nRun the following check. Do ONLY this check.\n\nCheck: %s\n", intent.Title)
	if intent.Host != "" {
		fmt.Fprintf(&b, "Host: %s\n", intent.Host)
	}
	if intent.Class != "" {
		fmt.Fprintf(&b, "Vuln class: %s\n", intent.Class)
	}
	if intent.Body != "" {
		fmt.Fprintf(&b, "Notes: %s\n", intent.Body)
	}
	b.WriteString("\nDo it now, then finish with the FINAL JSON object (facts + findings + tool_calls).")
	return b.String()
}

// summarizeGraph renders a compact state of the run for the planner: the run's
// instructions and scope, its goals, counts by kind, recent facts, open
// findings, and the intents already queued/attempted (so the planner does not
// repeat them).
func summarizeGraph(run *db.HuntRun, nodes []*db.HuntNode) string {
	var b strings.Builder
	fmt.Fprintf(&b, "TARGET: %s\n", run.Target)
	if run.Program != "" {
		fmt.Fprintf(&b, "PROGRAM: %s (%s)\n", run.Program, run.Platform)
	}
	if run.Instructions != "" {
		fmt.Fprintf(&b, "INSTRUCTIONS: %s\n", run.Instructions)
	}
	if run.Scope != "" {
		fmt.Fprintf(&b, "SCOPE: %s\n", run.Scope)
	}
	counts := map[string]int{}
	var goals, facts, findings, intents []*db.HuntNode
	for _, n := range nodes {
		counts[n.Kind]++
		switch n.Kind {
		case db.NodeGoal:
			goals = append(goals, n)
		case db.NodeFact:
			facts = append(facts, n)
		case db.NodeFinding:
			findings = append(findings, n)
		case db.NodeIntent:
			intents = append(intents, n)
		}
	}
	fmt.Fprintf(&b, "\nGRAPH: %d goals, %d intents, %d facts, %d findings\n", counts[db.NodeGoal], counts[db.NodeIntent], counts[db.NodeFact], counts[db.NodeFinding])

	b.WriteString("\nGOALS:\n")
	if len(goals) == 0 {
		b.WriteString("  (none yet — propose goals from the instructions, one per vuln class worth hunting)\n")
	}
	for _, g := range goals {
		fmt.Fprintf(&b, "  - [%s] %s\n", g.Class, g.Title)
	}

	b.WriteString("\nINTENTS ALREADY QUEUED/ATTEMPTED (do not repeat):\n")
	for _, n := range lastN(intents, 40) {
		fmt.Fprintf(&b, "  - (%s) %s\n", n.Status, n.Title)
	}

	if len(findings) > 0 {
		b.WriteString("\nFINDINGS SO FAR:\n")
		for _, n := range findings {
			fmt.Fprintf(&b, "  - (%s, %s) %s\n", n.Status, n.Severity, n.Title)
		}
	}

	b.WriteString("\nRECENT FACTS:\n")
	for _, n := range lastN(facts, 20) {
		fmt.Fprintf(&b, "  - %s\n", n.Title)
	}

	b.WriteString("\nDecide the next intents now and reply with the JSON object.")
	return b.String()
}

func lastN(ns []*db.HuntNode, n int) []*db.HuntNode {
	if len(ns) <= n {
		return ns
	}
	return ns[len(ns)-n:]
}
