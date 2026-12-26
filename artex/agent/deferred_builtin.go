package agent

import (
	"os"
	"slices"
	"strings"

	"github.com/Autumn-27/artex/intercept"
	actool "github.com/Autumn-27/norma/tool"
)

// deferredBuiltinEnv: "1"/"true"/"on"/"yes" enables; anything else (incl. unset) = off.
const deferredBuiltinEnv = "ARTEX_DEFERRED_BUILTIN_TOOLS"

// Norma's own text beside the names tells the model to prefer its core tools.
const deferredBuiltinNote = "\n\n**Specialised built-in tools**: the built-in tools named in <available-deferred-tools> belong to your normal toolset. When the work fits one (a scanner output file, an APK or a source tree, a native binary, recorded traffic to compare, a CVE or CWE id), use it instead of doing the same by hand: load what you need once with SearchExtraTools (query \"select:NAME_A,NAME_B\"), then call it with ExecuteExtraTool."

// deferBuiltinTools withholds the schemas of the specialised built-in tools from
// the worker's tool list. It runs on the bound list, so a disabled tool is never
// advertised, and it only adds names to def: the tools stay in the list, where
// the harness finds them. It reports whether the option is on for this agent; the
// tool projection must not run then, because it picks tools by the intent.
func deferBuiltinTools(agentKey string, tools []actool.CoreTool, def *DeferredInfo) bool {
	if agentKey != "worker" {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(os.Getenv(deferredBuiltinEnv))) {
	case "1", "true", "on", "yes":
	default:
		return false
	}
	var names []string
	for _, t := range tools {
		// Only its own deferred flag defers a custom tool.
		if _, custom := t.(*operatorTool); !custom && intercept.DeferrableBuiltin(t.Name()) {
			names = append(names, t.Name())
		}
	}
	if len(names) == 0 {
		return true
	}
	// New slices: the old ones belong to the augment hook.
	def.Deferred = slices.Concat(def.Deferred, names)
	def.GlobalNames = slices.Concat(def.GlobalNames, names)
	slices.Sort(def.Deferred)
	slices.Sort(def.GlobalNames)
	if def.Unlock != nil { // without a set, Norma unlocks every deferred tool
		def.Unlock.Add(names...)
	}
	def.BuiltinNote = deferredBuiltinNote
	return true
}
