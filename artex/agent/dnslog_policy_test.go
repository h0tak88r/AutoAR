package agent

import (
	"context"
	"strings"
	"testing"
)

func TestDNSLogPolicyAllRolesAndCacheSplit(t *testing.T) {
	oldAugment, oldResolve, oldPrompt := ToolAugment(), ToolResolve(), PromptOverride()
	t.Cleanup(func() { SetToolAugment(oldAugment); SetToolResolve(oldResolve); SetPromptOverride(oldPrompt) })
	SetToolAugment(nil)
	SetToolResolve(nil)
	SetPromptOverride(func(string) (string, bool) { return "OPERATOR CUSTOM PROMPT", true })
	for _, role := range []string{"worker", "planner", "mainagent", "auto", "pentest", "assistant", "custom-agent"} {
		t.Run(role, func(t *testing.T) {
			_, def, cleanup := AugmentTools(context.Background(), role, nil)
			defer cleanup()
			body := chatSystem(role, "/data", "/work")
			switch role {
			case "worker":
				body = workerSystem("", "", "/data", "/work")
			case "planner":
				body = plannerSystem("goal", "/data", "/work")
			case "mainagent":
				body = mainAgentSystem("goal", "/data", "/work")
			}
			sys, boundary := deferredSystem(body, def)
			if boundary != len(sys) {
				t.Fatal("changed full-prompt cache boundary")
			}
			joined := strings.Join(sys, "\n\n")
			for _, want := range []string{"OPERATOR CUSTOM PROMPT", "operator-configured global platform", "Never choose a public callback service", "-no-interactsh", "interactsh_disable=true"} {
				if !strings.Contains(joined, want) {
					t.Errorf("missing %q", want)
				}
			}
			if strings.Count(joined, "**DNSLog / OAST policy**") != 1 {
				t.Fatal("missing/duplicated DNSLog policy")
			}
			if role == "worker" {
				static, tail := workerSystemParts("", "", "/data", "/work")
				split, b := assembleWorkerSystem(static, tail, def, true)
				if b != 1 || strings.Join(split, "\n\n") != joined {
					t.Fatal("cache split dropped/reordered policy")
				}
			}
		})
	}
}

// When AutoAR runs the engine the same place holds its own short text, once.
func TestCallbackGuidance(t *testing.T) {
	SetHuntingRules(true)
	t.Cleanup(func() { SetHuntingRules(false) })
	for _, role := range []string{"worker", "planner", "pentest", "assistant"} {
		_, def, cleanup := AugmentTools(context.Background(), role, nil)
		cleanup()
		sys, _ := deferredSystem("prompt", def)
		joined := strings.Join(sys, "\n\n")
		if strings.Contains(joined, "DNSLog / OAST policy") || strings.Count(joined, callbackGuidance) != 1 {
			t.Errorf("%s: %s", role, joined)
		}
	}
	for _, want := range []string{"One address per place", "DNS lookup alone is not worth", "nothing beyond it", "often out of scope: the bug is the input", "Never use a public callback service", "-no-interactsh", "interactsh_disable=true"} {
		if !strings.Contains(callbackGuidance, want) {
			t.Errorf("missing %q", want)
		}
	}
	if len(callbackGuidance) > 1200 {
		t.Errorf("every call of every agent carries this text: %d bytes", len(callbackGuidance))
	}
}
