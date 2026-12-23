package intercept

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// People know a task of the engine as a hunt: what they read before they approve a target,
// and in the log of the approvals, says so. An agent still reads "task".
func TestApprovalsSayHunt(t *testing.T) {
	scope := TargetScope{TaskID: "13"}
	for _, request := range []TargetRequest{
		{Host: "pay.acme.test", Port: 80, Kind: TargetDomain},
		{Host: "pay.acme.test", Port: 80, Kind: TargetDomain, ResolvedIPs: []string{"203.0.113.7"}},
	} {
		if got := targetReason(scope, request, nil, false); !strings.Contains(got, "not approved for hunt 13") || strings.Contains(got, "task") {
			t.Errorf("reason = %q", got)
		}
	}
	if got := (TargetScope{ConversationID: 4}).readName(); got != "conversation 4" {
		t.Errorf("a chat is called %q", got)
	}
	if got := scope.scopeName(); got != "task 13" {
		t.Errorf("an agent reads %q", got)
	}
	source, err := os.ReadFile("target_gate.go")
	if err != nil {
		t.Fatal(err)
	}
	if line := regexp.MustCompile(`c\.log\("allowed".*scopeName\(\)`).Find(source); line != nil {
		t.Errorf("the log says task: %s", line)
	}
}
