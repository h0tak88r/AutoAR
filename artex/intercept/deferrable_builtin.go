package intercept

import "strings"

// deferrableNoTargetBuiltins are, with the ghidra_* tools in noTargetTools, the
// specialised local/read-only built-in tools of the worker whose schemas
// ARTEX_DEFERRED_BUILTIN_TOOLS withholds (agent/deferred_builtin.go). Every
// entry here must also be in noTargetTools.
var deferrableNoTargetBuiltins = strSet(
	"ingest_bbot", "ingest_scan_output", "ingest_android_surface", "ingest_source_surface",
	"code_symbols", "code_callgraph", "code_taint_slice", "code_auth_matrix", "git_diff_surface",
	"traffic_object_flow", "traffic_blind_diff", "traffic_ai_surface", "traffic_state_twin", "diff_identity",
	"ingest_binary_surface",
	"cve_lookup", "knowledge_lookup",
	"ingest_cloud_surface", "cloud_attack_paths",
	"ingest_openapi_surface",
	"ingest_ad_surface", "ad_attack_paths",
	"register_pivot", "list_pivots", "remove_pivot",
)

// deferrableTargetBuiltins are the specialised network/protocol verifier and
// probe built-in tools of the worker whose schemas ARTEX_DEFERRED_BUILTIN_TOOLS
// also withholds. None of them belongs in noTargetTools: when invoked through
// ExecuteExtraTool they keep full target extraction, target-gate/scope/URL-deny
// enforcement, intercept rule matching, and fallback-judge review on the wrapper.
var deferrableTargetBuiltins = strSet(
	"AuthMatrix",
	"verify_graphql", "verify_jwt_oidc",
	"verify_sqli", "verify_timing", "batch_probe", "probe_body_contract", "param_mine",
)

// DeferrableNoTargetBuiltin reports whether name is a specialised built-in tool
// that takes no network target (so it is in noTargetTools). The guard uses this
// (not DeferrableBuiltin) when deciding whether an ExecuteExtraTool call may
// defer fallback-judge review to the inner tool's own enabled-tools setting:
// target-bearing tools keep the wrapper's fallback judge, and an operator
// custom tool named ghidra_something is excluded because noTargetTools holds
// only ARTEX's exact ghidra_* names.
func DeferrableNoTargetBuiltin(name string) bool {
	return noTargetTools[name] && (deferrableNoTargetBuiltins[name] || strings.HasPrefix(name, "ghidra_"))
}

// DeferrableBuiltin reports whether name is a built-in tool that the worker can
// be given as a deferred one. The checks that go by the name of a tool
// (schema deferral, stagnation/target-health warnings, anti-poll, and tool-call
// triggers) use it to treat such a call through ExecuteExtraTool like a direct
// one. Target-bearing entries are matched by exact name only and must never be
// listed in noTargetTools.
func DeferrableBuiltin(name string) bool {
	return DeferrableNoTargetBuiltin(name) || (!noTargetTools[name] && deferrableTargetBuiltins[name])
}
