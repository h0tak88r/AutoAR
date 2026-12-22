package agent

import (
	"strings"
	"testing"
)

func TestHuntingRulesInEveryHuntPrompt(t *testing.T) {
	SetPromptOverride(func(string) (string, bool) { return "edited prompt", true })
	t.Cleanup(func() { SetPromptOverride(nil); SetHuntingRules(false) })
	prompts := func() map[string]string {
		out := map[string]string{
			"goals":     goalsSystem("/data"),
			"planner":   plannerSystem("goal", "/data", "/data/tasks/1"),
			"worker":    workerSystem("", "", "/data", "/data/tasks/1/run"),
			"mainagent": mainAgentSystem("goal", "/data", ""),
		}
		for _, key := range []string{"retester", "auto", "pentest"} {
			out[key] = chatSystem(key, "/data", "/data/sessions/1")
		}
		return out
	}
	for name, text := range prompts() {
		if strings.Contains(text, "Hunting rules") {
			t.Errorf("%s has the hunting rules although they are off", name)
		}
	}
	SetHuntingRules(true)
	for name, text := range prompts() {
		if strings.Count(text, huntingRules) != 1 {
			t.Errorf("%s does not hold the hunting rules exactly once", name)
		}
	}
	for name, text := range prompts() {
		if got := strings.Contains(text, workerRecordRules); got != (name == "worker") {
			t.Errorf("%s: asked to record coverage = %v", name, got)
		}
	}
	for name, own := range map[string]string{"goals": goalsHuntRules, "planner": plannerHuntRules, "worker": workerHuntRules, "retester": retesterHuntRules} {
		for prompt, text := range prompts() {
			want := 0
			if prompt == name {
				want = 1
			}
			if strings.Count(text, own) != want {
				t.Errorf("%s holds the block of %s %d times", prompt, name, strings.Count(text, own))
			}
		}
	}
	// Every call of every agent carries this text.
	if n := len(huntingRules); n > 3500 {
		t.Errorf("the hunting rules have %d bytes", n)
	}
	if n := len(workerHuntRules); n > 2600 {
		t.Errorf("the worker's block has %d bytes", n)
	}
	if n := len(retesterHuntRules); n > 1300 {
		t.Errorf("the retester's block has %d bytes", n)
	}
	for _, want := range []string{"in scope", "ask the operator", "program's policy wins", "denial of service", "brute force",
		"mass account", "social engineering", "password spraying", "persistence", "lateral movement", "CAPTCHA", "never count ids", "5 to 10 requests", "minimum needed", "live request", `"could"`, "two of the operator's own accounts",
		"rate limiting", "DNS-only SSRF", "enumeration", "missing headers", "cookie flags", "open redirects", "self-XSS", "logout CSRF",
		"GraphQL introspection", "banners", "bug bounty platform"} {
		if !strings.Contains(huntingRules, want) {
			t.Errorf("the hunting rules do not mention %q", want)
		}
	}
}
