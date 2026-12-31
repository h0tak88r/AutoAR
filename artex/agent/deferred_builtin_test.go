package agent

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/traffic"
	"github.com/Autumn-27/norma/llm"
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
		{"", "worker", true}, {"ctf", "worker", true},
		{"off", "worker", false}, {" OFF ", "worker", false}, {"0", "worker", false}, {"false", "worker", false}, {"no", "worker", false},
		{"1", "worker", true}, {"true", "worker", true}, {" ON ", "worker", true}, {"yes", "worker", true},
		{"", "planner", false}, {"on", "planner", false}, {"on", "mainagent", false}, {"on", "auto", false},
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
// deferred tool by itself. Default (unset env) enables deferred built-in tools.
func TestDeferredBuiltinToolsWithoutAugment(t *testing.T) {
	t.Setenv("ARTEX_DEFERRED_BUILTIN_TOOLS", "")
	t.Setenv(toolRAGEnv, "")
	oldResolve, oldAugment := ToolResolve(), ToolAugment()
	t.Cleanup(func() { SetToolResolve(oldResolve); SetToolAugment(oldAugment) })
	SetToolResolve(nil)
	SetToolAugment(nil)
	_, def, cleanup := AugmentTools(t.Context(), "worker", []actool.CoreTool{ragTool("knowledge_lookup", "x"), ragTool("Bash", "x")})
	cleanup()
	if def.Unlock != nil || !slices.Equal(def.Deferred, []string{"knowledge_lookup"}) || !slices.Equal(def.GlobalNames, def.Deferred) {
		t.Fatalf("deferred %v, listed %v, unlock set %v", def.Deferred, def.GlobalNames, def.Unlock)
	}
	// Explicit opt-out disables deferred built-in tools.
	t.Setenv("ARTEX_DEFERRED_BUILTIN_TOOLS", "off")
	_, defOff, cleanup := AugmentTools(t.Context(), "worker", []actool.CoreTool{ragTool("knowledge_lookup", "x"), ragTool("Bash", "x")})
	cleanup()
	if len(defOff.Deferred) != 0 || len(defOff.GlobalNames) != 0 {
		t.Fatalf("off: deferred %v, listed %v, want empty", defOff.Deferred, defOff.GlobalNames)
	}
	// Nothing to defer: Norma must not add its two access tools, nor the prompt a note.
	t.Setenv("ARTEX_DEFERRED_BUILTIN_TOOLS", "")
	_, def, cleanup = AugmentTools(t.Context(), "worker", []actool.CoreTool{ragTool("Bash", "x")})
	cleanup()
	if system, _ := deferredSystem("SYS", def); len(def.Deferred) != 0 || strings.Contains(strings.Join(system, ""), "Specialised built-in tools") {
		t.Fatalf("deferred %v with nothing to defer, system prompt %q", def.Deferred, system)
	}
}

// Explicit ARTEX_TOOL_RAG=on still projects worker tools when
// ARTEX_DEFERRED_BUILTIN_TOOLS is unset or off; forcing deferred built-in tools
// on replaces tool RAG for workers so the tool list stays identical across intents.
func TestDeferredBuiltinToolsReplaceToolRAGForTheWorker(t *testing.T) {
	t.Setenv(toolRAGEnv, "on")
	t.Setenv(toolRAGTopKEnv, "1")
	for _, tc := range []struct {
		env, agentKey string
		base          []actool.CoreTool
		projected     bool
	}{
		{"", "worker", deferTestTools(), true},
		{"off", "worker", deferTestTools(), true},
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

type stubDeferredWireRecorder struct{}

func (stubDeferredWireRecorder) RecordWireExchange(traffic.WireExchange) (string, error) {
	return "ex-1", nil
}

func (stubDeferredWireRecorder) SessionCredentialsForURL(string, string) ([]traffic.HARHeader, error) {
	return nil, nil
}

func (stubDeferredWireRecorder) ResolveSessionCredentials(string, []string) (map[string][]traffic.HARHeader, func(), error) {
	return nil, func() {}, nil
}

func (stubDeferredWireRecorder) PinSessionSecrets(...string) func()               { return func() {} }
func (stubDeferredWireRecorder) PinSessionCredentials([]traffic.HARHeader) func() { return func() {} }
func (stubDeferredWireRecorder) SessionSummaries() []traffic.SessionSummary       { return nil }
func (stubDeferredWireRecorder) RedactSessionHead(raw []byte) []byte              { return raw }
func (stubDeferredWireRecorder) RedactSessionBytes(raw []byte) []byte             { return raw }
func (stubDeferredWireRecorder) RedactSessionURL(rawURL string) string            { return rawURL }

// Target-bearing specialised verifiers (verify_graphql, verify_jwt_oidc,
// AuthMatrix, verify_sqli, verify_timing, batch_probe, probe_body_contract, param_mine)
// are withheld when ARTEX_DEFERRED_BUILTIN_TOOLS=on, stay visible when off, and an
// operator custom tool sharing a built-in name is never deferred by this flag.
func TestDeferredBuiltinTargetBearingVerifiersAndOperatorSpoof(t *testing.T) {
	oldResolve, oldAugment := ToolResolve(), ToolAugment()
	t.Cleanup(func() { SetToolResolve(oldResolve); SetToolAugment(oldAugment) })
	SetToolResolve(nil)
	SetToolAugment(nil)

	verifiers := []string{
		"AuthMatrix", "batch_probe", "param_mine", "probe_body_contract",
		"verify_graphql", "verify_jwt_oidc", "verify_sqli", "verify_timing",
	}
	base := []actool.CoreTool{
		ragTool("Bash", "run shell"),
		ragTool("RawHTTP", "raw wire"),
		ragTool("RaceHTTP", "race wire"),
		ragTool("verify_graphql", "gql"),
		ragTool("verify_jwt_oidc", "jwt"),
		ragTool("AuthMatrix", "access"),
		ragTool("verify_sqli", "sqli"),
		ragTool("verify_timing", "timing"),
		ragTool("batch_probe", "batch"),
		ragTool("probe_body_contract", "contract"),
		ragTool("param_mine", "hidden parameters"),
		OperatorTool(ragTool("verify_custom", "operator custom")),
		OperatorTool(ragTool("ghidra_acme", "operator ghidra")),
	}

	t.Setenv(toolRAGEnv, "")
	t.Setenv(deferredBuiltinEnv, "off")
	_, defOff, cleanupOff := AugmentTools(t.Context(), "worker", base)
	cleanupOff()
	if len(defOff.Deferred) != 0 || len(defOff.GlobalNames) != 0 {
		t.Fatalf("off: deferred=%v global=%v, want empty", defOff.Deferred, defOff.GlobalNames)
	}

	// Default (unset/empty) defers the same target-bearing verifiers as explicit "on".
	t.Setenv(deferredBuiltinEnv, "")
	_, defDefault, cleanupDefault := AugmentTools(t.Context(), "worker", base)
	cleanupDefault()
	if !slices.Equal(defDefault.Deferred, verifiers) || !slices.Equal(defDefault.GlobalNames, verifiers) {
		t.Fatalf("default: deferred=%v global=%v, want %v", defDefault.Deferred, defDefault.GlobalNames, verifiers)
	}

	t.Setenv(deferredBuiltinEnv, "on")
	_, defOn, cleanupOn := AugmentTools(t.Context(), "worker", base)
	cleanupOn()
	if !slices.Equal(defOn.Deferred, verifiers) || !slices.Equal(defOn.GlobalNames, verifiers) {
		t.Fatalf("on: deferred=%v global=%v, want %v", defOn.Deferred, defOn.GlobalNames, verifiers)
	}
	if !strings.Contains(defOn.BuiltinNote, "GraphQL/JWT-OIDC") {
		t.Errorf("deferredBuiltinNote = %q, want mention of GraphQL/JWT-OIDC verifiers", defOn.BuiltinNote)
	}
	if !strings.Contains(defOn.BuiltinNote, "hidden-parameter") {
		t.Errorf("deferredBuiltinNote = %q, want mention of hidden parameters", defOn.BuiltinNote)
	}
	if !strings.Contains(defOn.BuiltinNote, "an export of a directory, a cloud or a cluster") {
		t.Errorf("deferredBuiltinNote = %q, want mention of the exports", defOn.BuiltinNote)
	}

	// An operator custom tool with a built-in verifier's exact name must NEVER be
	// moved into the deferred list by ARTEX_DEFERRED_BUILTIN_TOOLS.
	spoofBase := []actool.CoreTool{
		ragTool("Bash", "run shell"),
		OperatorTool(ragTool("verify_graphql", "operator custom verifier")),
		OperatorTool(ragTool("verify_jwt_oidc", "operator custom jwt")),
	}
	_, defSpoof, cleanupSpoof := AugmentTools(t.Context(), "worker", spoofBase)
	cleanupSpoof()
	if len(defSpoof.Deferred) != 0 {
		t.Fatalf("operator custom tools sharing verifier names were deferred: %v", defSpoof.Deferred)
	}
}

// Deterministic regression test verifying exact serialized worker tool schema
// byte reduction under ARTEX_DEFERRED_BUILTIN_TOOLS=on, coverage of all Wave C
// tools and specialised protocol verifiers, and preservation of core daily-driver
// tools in the immediate schema list.
func TestDeferredBuiltinSchemaByteReduction(t *testing.T) {
	oldPolicy := FindingTrafficBindingEnabled()
	t.Cleanup(func() { SetFindingTrafficBindingEnabled(oldPolicy) })
	SetFindingTrafficBindingEnabled(func() bool { return true })

	ctx := WithWireRecorder(t.Context(), stubDeferredWireRecorder{})
	tsx := NewToolSet(nil, "worker")
	tsx.SetCoverageEnabled(true)
	workDir := t.TempDir()

	waveCTools := []string{
		"code_symbols", "code_callgraph", "code_taint_slice", "code_auth_matrix", "git_diff_surface",
		"ingest_openapi_surface", "ingest_binary_surface",
		"traffic_state_twin",
		"verify_graphql", "verify_jwt_oidc",
	}
	coreDailyDrivers := []string{
		"Bash", "RawHTTP", "RaceHTTP", "WebFetch", "Read", "Write", "Edit", "LS", "Grep",
		// AutoAR: without browser_sessions, which is not offered (withWireTools).
		"record_fact", "report_finding", "insert_assets", "record_coverage",
		"traffic_signals", "traffic_search", "traffic_get",
	}

	// Absolute ceiling on the always-visible worker tool schema JSON sent on
	// every turn (with default deferred built-in tools enabled, including
	// browser_sessions and decorated finding-workflow tool descriptions).
	// Specialized tools belong in intercept.DeferrableBuiltin rather than
	// growing Turn-1 context unseen. Current baseline: 37 tools / 64,824 bytes.
	const (
		maxVisibleWorkerTools       = 39
		maxVisibleWorkerSchemaBytes = 66 * 1024
	)

	for _, tc := range []struct {
		name         string
		ghidraURL    string
		minSavedByte int
	}{
		{"without_ghidra", "", 30 * 1024},
		{"with_ghidra", "http://127.0.0.1:9", 40 * 1024},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("ARTEX_GHIDRA_URL", tc.ghidraURL)
			base := append(tsx.DropUnconfiguredGhidraTools(tsx.DropCoverageTools(tsx.WorkerTools())), traffic.SeedToolMetas()...)
			base = withWireTools(ctx, tsx, base)
			base = withProtocolVerifiers(ctx, tsx, base)
			base = append(base, workerDefaultTools(workDir)...)
			base = withWebFetch(ctx, base, "", "")
			base, _ = findingWorkflowTools("worker", base)

			var offSchemas, onSchemas []llm.ToolSchema
			var deferredNames []string
			reg := actool.NewRegistry()
			for _, tool := range base {
				ts := llm.ToolSchema{Name: tool.Name(), Description: tool.Description(), InputSchema: tool.InputSchema()}
				offSchemas = append(offSchemas, ts)
				reg.Add(tool)
				if intercept.DeferrableBuiltin(tool.Name()) {
					deferredNames = append(deferredNames, tool.Name())
				} else {
					onSchemas = append(onSchemas, ts)
				}
			}
			unlock := actool.NewUnlockSet(deferredNames...)
			for _, extra := range []actool.CoreTool{
				actool.NewSearchExtraTools(reg, deferredNames),
				actool.NewExecuteExtraTool(reg, unlock),
			} {
				onSchemas = append(onSchemas, llm.ToolSchema{Name: extra.Name(), Description: extra.Description(), InputSchema: extra.InputSchema()})
			}

			for _, name := range waveCTools {
				if !slices.Contains(deferredNames, name) {
					t.Errorf("Wave C tool %s was not deferred", name)
				}
			}
			onNames := make([]string, len(onSchemas))
			for i, s := range onSchemas {
				onNames[i] = s.Name
			}
			for _, name := range coreDailyDrivers {
				if !slices.Contains(onNames, name) {
					t.Errorf("core daily-driver tool %s was unexpectedly deferred", name)
				}
			}

			offRaw, err := json.Marshal(offSchemas)
			if err != nil {
				t.Fatal(err)
			}
			onRaw, err := json.Marshal(onSchemas)
			if err != nil {
				t.Fatal(err)
			}
			saved := len(offRaw) - len(onRaw)
			promptAdd := len(actool.RenderDeferredToolsBlock(deferredNames)) + len(deferredBuiltinNote)
			t.Logf("%s: off=%d tools (%d B / %.2f KB), on=%d tools (%d B / %.2f KB), saved=%d B (%.2f KB), prompt_add=%d B, net_saved=%d B (%.2f KB)",
				tc.name, len(offSchemas), len(offRaw), float64(len(offRaw))/1024,
				len(onSchemas), len(onRaw), float64(len(onRaw))/1024,
				saved, float64(saved)/1024, promptAdd, saved-promptAdd, float64(saved-promptAdd)/1024)
			if saved < tc.minSavedByte {
				t.Errorf("%s: saved %d bytes, want at least %d bytes", tc.name, saved, tc.minSavedByte)
			}
			if len(onSchemas) > maxVisibleWorkerTools {
				t.Errorf("%s: always-visible worker tools = %d, exceeds ceiling %d (register specialized tools in intercept.DeferrableBuiltin)",
					tc.name, len(onSchemas), maxVisibleWorkerTools)
			}
			if len(onRaw) > maxVisibleWorkerSchemaBytes {
				t.Errorf("%s: always-visible worker schema = %d bytes, exceeds ceiling %d bytes (register specialized tools in intercept.DeferrableBuiltin or trim descriptions)",
					tc.name, len(onRaw), maxVisibleWorkerSchemaBytes)
			}
		})
	}
}
