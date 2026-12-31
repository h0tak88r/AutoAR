package agent

import (
	"context"
	"strings"
	"testing"
)

func TestAppendCVEResearchGuidance_ContentAndIdempotency(t *testing.T) {
	t.Parallel()
	got := AppendCVEResearchGuidance("BASE PROMPT")
	if !strings.HasPrefix(got, "BASE PROMPT\n\n") {
		t.Fatalf("expected paragraph separator after base prompt, got %q", got)
	}
	for _, want := range []string{
		cveResearchGuidanceHeader,
		"cve_lookup",
		"CISA Vulnrichment",
		"https://services.nvd.nist.gov/rest/json/cves/2.0",
		"keywordSearch=",
		"cves/1.0",
		"network_access",
		"services.nvd.nist.gov",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("guidance missing %q:\n%s", want, got)
		}
	}

	// Idempotent when called repeatedly.
	if twice := AppendCVEResearchGuidance(got); twice != got {
		t.Fatalf("AppendCVEResearchGuidance is not idempotent:\nonce:  %q\ntwice: %q", got, twice)
	}
	if n := strings.Count(got, cveResearchGuidanceHeader); n != 1 {
		t.Fatalf("guidance header appeared %d times, want 1", n)
	}

	// Trailing newlines on the base prompt normalize to a single blank-line separator.
	if withNL := AppendCVEResearchGuidance("BASE PROMPT\n\n"); withNL != got {
		t.Fatalf("trailing newlines not normalized: got %q, want %q", withNL, got)
	}

	// Empty or whitespace-only prompts return the guidance without leading blank lines.
	for _, blank := range []string{"", "   ", "\n\n"} {
		if out := AppendCVEResearchGuidance(blank); out != cveResearchGuidanceBody {
			t.Errorf("AppendCVEResearchGuidance(%q) = %q, want bare guidance body", blank, out)
		}
	}

	// A prompt that already embeds the guidance block in the middle is left untouched.
	legacy := "HEADER\n\n" + cveResearchGuidanceBody + "\n\nFOOTER"
	if out := AppendCVEResearchGuidance(legacy); out != legacy {
		t.Fatalf("existing guidance block was altered or duplicated: %q", out)
	}
}

func TestCVEResearchGuidance_WorkerAndPentestSurviveOverrideAndCacheSplit(t *testing.T) {
	oldAugment, oldResolve, oldPrompt := ToolAugment(), ToolResolve(), PromptOverride()
	t.Cleanup(func() {
		SetToolAugment(oldAugment)
		SetToolResolve(oldResolve)
		SetPromptOverride(oldPrompt)
	})
	SetToolAugment(nil)
	SetToolResolve(nil)

	cases := []struct {
		name     string
		override func(string) (string, bool)
		wantBody string
	}{
		{
			name:     "default",
			override: nil,
		},
		{
			name:     "operator_override",
			override: func(string) (string, bool) { return "OPERATOR CUSTOM PROMPT", true },
			wantBody: "OPERATOR CUSTOM PROMPT",
		},
		{
			name:     "broken_template_fallback",
			override: func(string) (string, bool) { return "{{.UnknownTemplateVar}}", true },
		},
		{
			name: "legacy_prompt_with_embedded_guidance",
			override: func(string) (string, bool) {
				return "LEGACY PROMPT\n\n" + cveResearchGuidanceBody, true
			},
			wantBody: "LEGACY PROMPT",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			SetPromptOverride(tc.override)

			for _, role := range []string{"worker", "pentest"} {
				t.Run(role, func(t *testing.T) {
					_, def, cleanup := AugmentTools(context.Background(), role, nil)
					defer cleanup()

					var body string
					if role == "worker" {
						body = workerSystem("", "", "/data", "/work")
					} else {
						body = chatSystem("pentest", "/data", "/work")
					}

					sys, boundary := deferredSystem(body, def)
					if boundary != len(sys) {
						t.Fatalf("unexpected cache boundary %d (len=%d)", boundary, len(sys))
					}
					joined := strings.Join(sys, "\n\n")
					if tc.wantBody != "" && !strings.HasPrefix(joined, tc.wantBody) {
						t.Errorf("override body not preserved at prefix: %q", joined)
					}
					for _, want := range []string{
						cveResearchGuidanceHeader,
						"https://services.nvd.nist.gov/rest/json/cves/2.0",
						"keywordSearch=",
						"cve_lookup",
						"network_access",
					} {
						if !strings.Contains(joined, want) {
							t.Errorf("system prompt missing %q", want)
						}
					}
					if n := strings.Count(joined, cveResearchGuidanceHeader); n != 1 {
						t.Errorf("CVE guidance appeared %d times, want 1", n)
					}

					if role == "worker" {
						static1, tail1 := workerSystemParts("", "", "/data", "/work/i1")
						static2, tail2 := workerSystemParts("", "", "/data", "/work/i2")
						split1, b1 := assembleWorkerSystem(static1, tail1, def, true)
						unsplit1, _ := assembleWorkerSystem(static1, tail1, def, false)
						split2, b2 := assembleWorkerSystem(static2, tail2, def, true)
						if b1 != 1 || b2 != 1 {
							t.Fatalf("worker split boundaries = (%d, %d), want (1, 1)", b1, b2)
						}
						if split1[0] != split2[0] {
							t.Fatal("worker static cache prefix diverged across sibling intents")
						}
						if !strings.Contains(split1[0], cveResearchGuidanceBody) {
							t.Fatal("CVE research guidance must live in the shared static worker prefix")
						}
						if strings.Join(split1, "\n\n") != strings.Join(unsplit1, "\n\n") {
							t.Fatal("worker split prompt diverged from unsplit prompt")
						}
					}
				})
			}
		})
	}
}

func TestCVEResearchGuidance_ExcludedFromNonResearchRolesAndSeeds(t *testing.T) {
	oldPrompt := PromptOverride()
	t.Cleanup(func() { SetPromptOverride(oldPrompt) })
	SetPromptOverride(func(string) (string, bool) { return "BARE BODY", true })

	nonResearch := map[string]string{
		"planner":   plannerSystem("goal", "/data", "/work"),
		"mainagent": mainAgentSystem("goal", "/data", "/work"),
		"goals":     renderSystem("goals", goalsDefaultTmpl, GoalsVars{DataDir: "/data"}),
		"auto":      chatSystem("auto", "/data", "/work"),
		"reporter":  chatSystem("reporter", "/data", "/work"),
		"retester":  chatSystem("retester", "/data", "/work"),
		"assistant": chatSystem("assistant", "/data", "/work"),
		"custom":    chatSystem("custom-agent", "/data", "/work"),
	}
	for role, sys := range nonResearch {
		if strings.Contains(sys, cveResearchGuidanceHeader) || strings.Contains(sys, "services.nvd.nist.gov") {
			t.Errorf("role %s unexpectedly received CVE research guidance:\n%s", role, sys)
		}
	}

	// Code-owned guidance must stay out of editable prompt seeds so user edits
	// cannot drop it and DB rows do not need reseed churn.
	seeds := BuiltinPromptSeeds()
	seeds["reporter"] = ReporterDefaultPrompt
	seeds["retester"] = RetesterDefaultPrompt
	for name, tmpl := range seeds {
		if strings.Contains(tmpl, cveResearchGuidanceHeader) {
			t.Errorf("editable seed %s should not embed code-owned CVE research guidance", name)
		}
	}
}

func TestCVELookupDescriptionReferencesNVDv2Only(t *testing.T) {
	t.Parallel()
	checkDesc := func(label, desc string) {
		t.Helper()
		for _, want := range []string{
			"one exact CVE ID",
			"NVD REST API 2.0",
			"https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch=",
		} {
			if !strings.Contains(desc, want) {
				t.Errorf("%s description missing %q: %q", label, want, desc)
			}
		}
		if strings.Contains(desc, "cves/1.0") {
			t.Errorf("%s description must never reference retired cves/1.0: %q", label, desc)
		}
	}

	tool := cveLookupTool(nil)
	checkDesc("cveLookupTool", tool.Description())

	foundSeed := false
	for _, seed := range BuiltinToolSeeds() {
		if seed.Key == "cve_lookup" {
			foundSeed = true
			checkDesc("BuiltinToolSeeds[cve_lookup]", seed.Desc)
		}
	}
	if !foundSeed {
		t.Fatal("cve_lookup missing from BuiltinToolSeeds")
	}

	// Existing DB rows still carrying the unmodified legacy description upgrade
	// automatically, while custom operator descriptions are preserved.
	upgraded := DecorateTool(tool, legacyCVELookupDescription, nil)
	checkDesc("DecorateTool(legacy)", upgraded.Description())

	custom := DecorateTool(tool, "Operator custom cve_lookup description", nil)
	if custom.Description() != "Operator custom cve_lookup description" {
		t.Errorf("DecorateTool clobbered operator override: %q", custom.Description())
	}
}
