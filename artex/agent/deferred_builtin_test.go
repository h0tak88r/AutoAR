package agent

import (
	"context"
	"slices"
	"strings"
	"testing"

	actool "github.com/Autumn-27/norma/tool"
)

// deferTestTools is a bound worker list: tools that stay, two built-in tools
// that can be deferred (not in alphabetical order), and two custom tools of the
// operator, one of them with the name of a built-in tool.
func deferTestTools() []actool.CoreTool {
	return append(ragCatalog(25),
		ragTool("RawHTTP", "Send a request"), ragTool("traffic_signals", "Leads"),
		ragTool("ingest_scan_output", "Ingest a scanner file"), ragTool("cve_lookup", "Look up a CVE"),
		OperatorTool(ragTool("ghidra_status", "The operator's own tool")), OperatorTool(ragTool("ghidra_acme", "The operator's own tool")),
		ragTool("mcp__srv__open", "Open"), ragTool("mcp__srv__gated", "Gated"))
}

// augmentForDefer runs AugmentTools with an MCP server of which one tool is
// open and one waits for its skill, as the server wires it.
func augmentForDefer(t *testing.T, agentKey string, base []actool.CoreTool) ([]string, DeferredInfo) {
	t.Helper()
	oldResolve, oldAugment, oldPolicy := ToolResolve(), ToolAugment(), FindingTrafficBindingEnabled()
	t.Cleanup(func() {
		SetToolResolve(oldResolve)
		SetToolAugment(oldAugment)
		SetFindingTrafficBindingEnabled(oldPolicy)
	})
	SetFindingTrafficBindingEnabled(nil)
	// Spare capacity: an append in place would write into the arrays of the hook.
	deferred := append(make([]string, 0, 8), "mcp__srv__gated", "mcp__srv__open")
	global := append(make([]string, 0, 8), "mcp__srv__open")
	SetToolAugment(func(context.Context, string) ([]actool.CoreTool, DeferredInfo, func()) {
		return nil, DeferredInfo{Deferred: deferred, GlobalNames: global, Unlock: actool.NewUnlockSet("mcp__srv__open")}, nil
	})
	// The operator disabled cve_lookup.
	SetToolResolve(func(_ context.Context, _ string, in []actool.CoreTool) []actool.CoreTool {
		return slices.DeleteFunc(slices.Clone(in), func(t actool.CoreTool) bool { return t.Name() == "cve_lookup" })
	})
	out, def, cleanup := AugmentTools(WithToolQuery(t.Context(), ragQuery), agentKey, base)
	cleanup()
	if deferred[:3][2] != "" || global[:2][1] != "" {
		t.Error("the slices of the augment hook were written to")
	}
	return ragNames(out), def
}

func TestDeferredBuiltinTools(t *testing.T) {
	base := append(deferTestTools(), ragTool("diff_identity", "Compare two identities"))
	bound := slices.DeleteFunc(ragNames(base), func(n string) bool { return n == "cve_lookup" })
	mcpOnly := []string{"mcp__srv__gated", "mcp__srv__open"}

	for _, tc := range []struct {
		env, agentKey string
		on            bool
	}{
		{"", "worker", false}, {"off", "worker", false}, {"0", "worker", false}, {"ctf", "worker", false},
		{"1", "worker", true}, {"true", "worker", true}, {" ON ", "worker", true}, {"yes", "worker", true},
		{"on", "planner", false}, {"on", "mainagent", false}, {"on", "auto", false},
	} {
		t.Run(tc.agentKey+" "+tc.env, func(t *testing.T) {
			t.Setenv("ARTEX_DEFERRED_BUILTIN_TOOLS", tc.env)
			t.Setenv(toolRAGEnv, "")
			names, def := augmentForDefer(t, tc.agentKey, base)
			// A deferred tool stays in the list: the harness needs it to run the call.
			if !slices.Equal(names, bound) {
				t.Fatalf("tools = %v, want %v", names, bound)
			}
			deferred, global := mcpOnly, []string{"mcp__srv__open"}
			if tc.on {
				deferred = []string{"diff_identity", "ingest_scan_output", "mcp__srv__gated", "mcp__srv__open"}
				global = []string{"diff_identity", "ingest_scan_output", "mcp__srv__open"}
			}
			if !slices.Equal(def.Deferred, deferred) || !slices.Equal(def.GlobalNames, global) || !slices.Equal(def.Unlock.List(), global) {
				t.Fatalf("deferred %v, listed %v, unlocked %v; want %v, and %v listed and unlocked",
					def.Deferred, def.GlobalNames, def.Unlock.List(), deferred, global)
			}
			static, dynamic := workerSystemParts("", "", "/data", "/data/run")
			for _, split := range []bool{true, false} {
				system, _ := assembleWorkerSystem(static, dynamic, def, split)
				if got := strings.Count(strings.Join(system, "\n\n"), "**Specialised built-in tools**"); got != map[bool]int{true: 1}[tc.on] {
					t.Errorf("split=%v: the note is there %d times", split, got)
				}
				if split && system[0] != static {
					t.Error("the shared static segment changed")
				}
			}
		})
	}
}

// An agent without an augment hook has no unlock set; Norma then unlocks every
// deferred tool by itself.
func TestDeferredBuiltinToolsWithoutAugment(t *testing.T) {
	t.Setenv("ARTEX_DEFERRED_BUILTIN_TOOLS", "on")
	oldResolve, oldAugment := ToolResolve(), ToolAugment()
	t.Cleanup(func() { SetToolResolve(oldResolve); SetToolAugment(oldAugment) })
	SetToolResolve(nil)
	SetToolAugment(nil)
	_, def, cleanup := AugmentTools(t.Context(), "worker", []actool.CoreTool{ragTool("knowledge_lookup", "x"), ragTool("Bash", "x")})
	cleanup()
	if def.Unlock != nil || !slices.Equal(def.Deferred, []string{"knowledge_lookup"}) || !slices.Equal(def.GlobalNames, def.Deferred) {
		t.Fatalf("deferred %v, listed %v, unlock set %v", def.Deferred, def.GlobalNames, def.Unlock)
	}
	// Nothing to defer: Norma must not add its two access tools, nor the prompt a note.
	_, def, cleanup = AugmentTools(t.Context(), "worker", []actool.CoreTool{ragTool("Bash", "x")})
	cleanup()
	if system, _ := deferredSystem("SYS", def); len(def.Deferred) != 0 || strings.Contains(strings.Join(system, ""), "Specialised built-in tools") {
		t.Fatalf("deferred %v with nothing to defer, system prompt %q", def.Deferred, system)
	}
}

// The projection picks tools by the words of the intent, which would make the
// list of the workers differ again.
func TestDeferredBuiltinToolsReplaceToolRAGForTheWorker(t *testing.T) {
	t.Setenv(toolRAGEnv, "on")
	t.Setenv(toolRAGTopKEnv, "1")
	for _, tc := range []struct {
		env, agentKey string
		base          []actool.CoreTool
		projected     bool
	}{
		{"", "worker", deferTestTools(), true},
		{"on", "worker", deferTestTools(), false},
		{"on", "worker", ragCatalog(25), false}, // nothing to defer
		{"on", "planner", deferTestTools(), true},
	} {
		t.Setenv("ARTEX_DEFERRED_BUILTIN_TOOLS", tc.env)
		names, _ := augmentForDefer(t, tc.agentKey, tc.base)
		if projected := !slices.Contains(names, "filler_07"); projected != tc.projected {
			t.Errorf("%s with %q, %d tools: projected = %v, want %v", tc.agentKey, tc.env, len(tc.base), projected, tc.projected)
		}
	}
}
