package agent

import (
	"context"
	actool "github.com/Autumn-27/norma/tool"
	"strings"
	"testing"
)

func TestSSRFVerificationPolicyAllRolesAndCacheSplit(t *testing.T) {
	oldAugment, oldResolve, oldPrompt := ToolAugment(), ToolResolve(), PromptOverride()
	t.Cleanup(func() { SetToolAugment(oldAugment); SetToolResolve(oldResolve); SetPromptOverride(oldPrompt) })
	const guidance = "\n\n**SSRF verification policy**: Use the exact URL https://src.example/verify?program=demo"
	SetToolAugment(func(context.Context, string) ([]actool.CoreTool, DeferredInfo, func()) {
		return nil, DeferredInfo{SSRFVerificationGuidance: guidance, GlobalNames: []string{"mcp__fixture__tool"}}, nil
	})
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
			for _, want := range []string{"OPERATOR CUSTOM PROMPT", guidance, "Never choose a public callback service"} {
				if !strings.Contains(joined, want) {
					t.Errorf("missing %q", want)
				}
			}
			if strings.Count(joined, "**SSRF verification policy**") != 1 {
				t.Fatal("missing/duplicated SSRF policy")
			}
			if strings.Count(joined, "**DNSLog / OAST policy**") != 1 {
				t.Fatal("SSRF guidance displaced or duplicated the DNSLog policy")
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
