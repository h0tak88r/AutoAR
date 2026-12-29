package agent

import (
	"strings"
	"testing"
)

// The chats that act for the operator ask before they use something nobody
// named. The agents that test a target do not get the rule, and it is not in an
// editable prompt body, where an edited prompt would miss it.
func TestDelegatedModeRule(t *testing.T) {
	t.Parallel()
	for key, prompt := range map[string]string{
		"mainagent": mainAgentSystem("goal", "/data", "/work"),
		"auto":      chatSystem("auto", "/data", "/work"),
		"pentest":   chatSystem("pentest", "/data", "/work"),
		"reporter":  chatSystem("reporter", "/data", "/work"),
		"custom":    chatSystem("custom-agent", "/data", "/work"),
	} {
		want := 0
		if key == "mainagent" || key == "auto" {
			want = 1
		}
		if got := strings.Count(prompt, delegatedModeRule); got != want {
			t.Errorf("%s carries the rule %d times, want %d", key, got, want)
		}
	}
	for key, body := range BuiltinPromptSeeds() {
		if strings.Contains(body, strings.TrimSpace(delegatedModeRule)) {
			t.Errorf("editable prompt %s carries the rule", key)
		}
	}
}
