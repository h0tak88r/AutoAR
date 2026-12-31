package server

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestGoalGateCheck(t *testing.T) {
	t.Parallel()
	good := map[string]string{
		"url target":         "Audit " + strings.Repeat("x ", 60) + " at https://example.com/app every module for injection issues and record one finding per issue with evidence.",
		"bare domain":        strings.Repeat("probe ", 25) + "the api at target.example.org for unauthenticated data exposure, one record proof, then stop.",
		"ipv4":               strings.Repeat("recon ", 25) + "10.0.0.5 and map every listening service before any test.",
		"localhost port":     strings.Repeat("verify ", 25) + "localhost:3000 health endpoints respond identically before and after config reload.",
		"path":               strings.Repeat("review ", 25) + "the module at /app/data/core for hardcoded secrets and report each hit.",
		"targetless opt-out": "[targetless] " + strings.Repeat("summarize ", 20) + "the attached material into a prioritized hypothesis list.",
	}
	good["targetless short but marked"] = "[targetless] analyze nothing"

	bad := map[string]string{
		"no target long": strings.Repeat("do a thorough security review of everything and report anything interesting that comes up during the exploration phase of this audit, thanks. ", 2),
		"too short":      "audit the site",
		"short and bare": "find bugs",
	}
	for name, g := range good {
		if name == "targetless short+:url" {
			continue
		}
		if err := goalGateCheck(g); err != nil {
			t.Errorf("%s: unexpected error: %v", name, err)
		}
	}
	for name, g := range bad {
		if err := goalGateCheck(g); err == nil {
			t.Errorf("%s: expected error, got none", name)
		}
	}
}

// The length floor is stated in characters ("min 80 chars"), so it must be
// measured in characters: a goal written in a non-Latin script reaches 80 bytes
// well before 80 characters and would otherwise clear the floor early.
func TestGoalGateCheckCountsCharactersNotBytes(t *testing.T) {
	t.Parallel()
	goal := "检查 https://example.com 的接口安全性并给出报告" + strings.Repeat("测", 16)
	if runes := utf8.RuneCountInString(goal); runes >= goalMinLen {
		t.Fatalf("test goal must be shorter than %d characters, got %d", goalMinLen, runes)
	}
	if err := goalGateCheck(goal); err == nil {
		t.Errorf("expected the length floor to reject a %d-character goal (floor is %d characters), got no error",
			utf8.RuneCountInString(goal), goalMinLen)
	}
}
