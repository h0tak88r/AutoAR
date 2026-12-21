package hunt

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/h0tak88r/AutoAR/internal/db"
)

func TestDetectBotChallenge(t *testing.T) {
	pos := []struct {
		name, content, wantKind string
	}{
		{"recaptcha widget", `<div class="g-recaptcha" data-sitekey="x"></div>`, "recaptcha"},
		{"recaptcha script", `<script src="https://www.google.com/recaptcha/api.js"></script>`, "recaptcha"},
		{"hcaptcha", `<div class="h-captcha" data-sitekey="y"></div>`, "hcaptcha"},
		{"turnstile", `<div class="cf-turnstile"></div>`, "turnstile"},
		{"cloudflare interstitial", `<title>Just a moment...</title> checking if the site connection is secure`, "cloudflare"},
		{"generic text", `Please verify you are human before continuing.`, "generic"},
		{"im not a robot", `Click the box: I'm not a robot`, "generic"},
		{"challenge url", `redirected to /cdn-cgi/challenge-platform/h/g/orchestrate`, "cloudflare"},
	}
	for _, c := range pos {
		got, ok := DetectBotChallenge(c.content)
		if !ok {
			t.Errorf("%s: expected a challenge to be detected", c.name)
			continue
		}
		if got.Kind != c.wantKind {
			t.Errorf("%s: kind = %q, want %q", c.name, got.Kind, c.wantKind)
		}
		if got.Marker == "" {
			t.Errorf("%s: marker should not be empty", c.name)
		}
	}

	neg := []string{
		"",
		"   ",
		"HTTP/1.1 200 OK\nContent-Type: application/json\n{\"id\":42,\"name\":\"alice\"}",
		"<html><body><h1>Welcome back</h1><form action=/login></form></body></html>",
		"the response returned another user's invoice (idor confirmed)",
	}
	for _, s := range neg {
		if ch, ok := DetectBotChallenge(s); ok {
			t.Errorf("benign content should not be flagged (%q matched %q/%q)", s, ch.Kind, ch.Marker)
		}
	}
}

func TestOperatorNeededErrorWrapsSentinel(t *testing.T) {
	e := &OperatorNeededError{Challenge: BotChallenge{Kind: "recaptcha", Marker: "g-recaptcha"}}
	if !errors.Is(e, ErrOperatorNeeded) {
		t.Error("OperatorNeededError must unwrap to ErrOperatorNeeded")
	}
	if !strings.Contains(e.Error(), "recaptcha") {
		t.Errorf("error text should name the challenge: %q", e.Error())
	}
}

func TestOperatorNeededMessage(t *testing.T) {
	msg := OperatorNeededMessage("app.example.com", BotChallenge{Kind: "turnstile", Marker: "cf-turnstile"})
	for _, want := range []string{"app.example.com", "turnstile", "did not attempt to solve", "resume"} {
		if !strings.Contains(msg, want) {
			t.Errorf("operator message missing %q: %s", want, msg)
		}
	}
}

// challengeWorker always reports a bot-challenge it must not solve — standing in
// for the agent walking into a CAPTCHA mid-hunt.
type challengeWorker struct{ ch BotChallenge }

func (c challengeWorker) Execute(ctx context.Context, runID string, intent *db.HuntNode) (int, error) {
	return 0, &OperatorNeededError{Challenge: c.ch}
}

// TestEngineOperatorTakeover is the core feature test: a challenge marker in the
// flow pauses the run into operator_needed and emits the operator-needed signal;
// resuming the run (a fresh engine over the same run) continues it to completion.
func TestEngineOperatorTakeover(t *testing.T) {
	newTestDB(t)
	run, err := db.CreateRun(db.HuntRun{Target: "app.example.com", Program: "acme"})
	if err != nil {
		t.Fatal(err)
	}

	// --- the run hits a challenge and pauses for the operator ---
	var gotRunID, gotMsg string
	var signals int
	eng := &Engine{
		Planner:   &fakePlanner{intents: 2},
		Worker:    challengeWorker{ch: BotChallenge{Kind: "recaptcha", Marker: "g-recaptcha"}},
		Validator: fakeValidator{},
		OnOperatorNeeded: func(runID, message string) {
			signals++
			gotRunID, gotMsg = runID, message
		},
	}
	status, err := eng.Run(context.Background(), run.ID)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if status != db.RunOperatorNeeded {
		t.Fatalf("status = %q, want operator_needed", status)
	}
	// The operator-needed signal fired exactly once, for this run, with a message.
	if signals != 1 || gotRunID != run.ID {
		t.Errorf("signal fired %d time(s) for %q, want 1 for %q", signals, gotRunID, run.ID)
	}
	if !strings.Contains(gotMsg, "recaptcha") || !strings.Contains(gotMsg, "did not attempt to solve") {
		t.Errorf("operator message not surfaced correctly: %q", gotMsg)
	}
	// The stored run is operator_needed (the UI run state).
	got, _ := db.GetRun(run.ID)
	if got.Status != db.RunOperatorNeeded {
		t.Errorf("stored status = %q, want operator_needed", got.Status)
	}
	// A fact records why it paused.
	facts, _ := db.ListNodes(db.HuntNodeFilter{RunID: run.ID, Kind: db.NodeFact})
	foundFact := false
	for _, f := range facts {
		if strings.HasPrefix(f.Title, "operator needed:") {
			foundFact = true
		}
	}
	if !foundFact {
		t.Error("an 'operator needed' fact should be recorded on the graph")
	}
	// The blocked intent is back on the frontier so resume re-runs it.
	queued, _ := db.ListNodes(db.HuntNodeFilter{RunID: run.ID, Kind: db.NodeIntent, Status: db.NodeQueued})
	if len(queued) == 0 {
		t.Error("the challenged intent should be re-queued for resume")
	}

	// --- the operator solved the challenge by hand and resumes the run ---
	resume := &Engine{Planner: &fakePlanner{}, Worker: fakeWorker{}, Validator: fakeValidator{}}
	status, err = resume.Run(context.Background(), run.ID)
	if err != nil {
		t.Fatalf("resume Run: %v", err)
	}
	if status != db.RunDone {
		t.Fatalf("resumed status = %q, want done", status)
	}
	// Resume did real work: at least one finding was produced and verified.
	findings, _ := db.ListNodes(db.HuntNodeFilter{RunID: run.ID, Kind: db.NodeFinding})
	if len(findings) == 0 {
		t.Fatal("resume should have produced findings")
	}
	verified := 0
	for _, f := range findings {
		if f.Status == db.NodeVerified {
			verified++
		}
	}
	if verified == 0 {
		t.Error("resume should have verified at least one finding")
	}
}

// TestNoAutoSolvePath enforces the HARD RULE: the feature only DETECTS a
// bot-challenge and pauses for a human. There must be no CAPTCHA-solving
// service, OCR, token-reuse trick, or bot-detection evasion anywhere in the
// package, and no function that solves or bypasses a challenge.
func TestNoAutoSolvePath(t *testing.T) {
	// Integrating any of these would mean the tool defeats the challenge itself.
	forbidden := []string{
		"2captcha", "anticaptcha", "anti-captcha", "capsolver", "capmonster",
		"deathbycaptcha", "death-by-captcha", "nopecha", "rucaptcha", "bestcaptcha",
		"captcha.guru", "tesseract", "gosseract", // OCR
	}
	// Source-level function shapes that would indicate a solver/bypass path.
	forbiddenFuncs := []string{
		"func solvecaptcha", "func solvechallenge", "func bypasscaptcha",
		"func bypasschallenge", "func autosolve", "func defeatchallenge",
	}

	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	scanned := 0
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		b, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		scanned++
		lc := strings.ToLower(string(b))
		// Strip spaces so "func solveCaptcha" and "func  solve_captcha" both catch.
		noSpace := strings.NewReplacer(" ", "", "\t", "", "_", "").Replace(lc)
		for _, bad := range forbidden {
			if strings.Contains(lc, bad) {
				t.Errorf("%s references a CAPTCHA-solving/OCR dependency %q — the feature must be detect-and-pause only", name, bad)
			}
		}
		for _, bad := range forbiddenFuncs {
			if strings.Contains(noSpace, strings.ReplaceAll(bad, " ", "")) {
				t.Errorf("%s declares %q — no auto-solve/bypass path is allowed", name, bad)
			}
		}
	}
	if scanned == 0 {
		t.Fatal("scanned no package source files")
	}
}
