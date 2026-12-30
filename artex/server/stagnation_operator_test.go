package server

import "testing"

func TestStagnationAllowsOperatorQuestionAndKeepsWarning(t *testing.T) {
	e := NewEngine(nil)
	e.registerWorkForTask("t", 42, func(error) {})
	defer e.detachWork(42)
	const warning = "Endpoint GET /sample repeated 25 times"
	e.WarnTask("t", warning)
	if msg, ok := e.drainWarnForTool(42, "ask_operator", nil); ok {
		t.Fatalf("question consumed warning: %q", msg)
	}
	if msg, ok := e.drainWarnForTool(42, "WebFetch", nil); !ok || msg != warning {
		t.Fatalf("next request got (%q, %t), want queued warning", msg, ok)
	}

	e.WarnTask("t", "[Target health] unavailable")
	if _, ok := e.drainWarnForTool(42, "oob_check", nil); ok {
		t.Fatal("target-health warning intercepted a status read")
	}
	if _, ok := e.drainWarnForTool(42, "ask_operator", nil); !ok {
		t.Fatal("target-health behavior changed")
	}
}
