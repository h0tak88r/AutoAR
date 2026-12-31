package agent

import (
	"context"
	"strings"
	"testing"

	actool "github.com/Autumn-27/norma/tool"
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
			if !strings.Contains(joined, "disabled or unavailable") || strings.Contains(joined, "Use the dnslog tool") {
				t.Fatal("prompt advertised the absent external tool")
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

func TestDNSLogGuidanceFollowsResolvedTools(t *testing.T) {
	oldAugment, oldResolve := ToolAugment(), ToolResolve()
	t.Cleanup(func() { SetToolAugment(oldAugment); SetToolResolve(oldResolve) })
	SetToolAugment(nil)
	SetToolResolve(nil)
	base := []actool.CoreTool{actool.Build(actool.Spec{Name: "dnslog", Description: "inert"})}
	_, def, cleanup := AugmentTools(context.Background(), "worker", base)
	cleanup()
	if def.DNSLogGuidance != dnslogGuidance {
		t.Fatal("available tool lost the original policy")
	}

	SetToolResolve(func(context.Context, string, []actool.CoreTool) []actool.CoreTool { return nil })
	_, def, cleanup = AugmentTools(context.Background(), "worker", base)
	cleanup()
	if def.DNSLogGuidance != dnslogUnavailableGuidance {
		t.Fatal("prompt advertised a tool removed by catalog resolution")
	}
}
