package server

import "log"

// autoarUnusedTools are bound by default and never help in a hunt AutoAR runs,
// but every model call of the agent carries their descriptions: this image has no
// Ghidra and no bbot, hosts and companies come from the program's scope, and a
// worker follows its own check, not the logs of others.
var autoarUnusedTools = map[string][]string{
	"worker": {"ghidra_status", "ghidra_analyze", "ghidra_job", "ghidra_functions", "ghidra_decompile", "ghidra_strings",
		"ghidra_attack_surface", "ingest_bbot", "get_worker_trace", "search_all_worker_traces", "mcp_status"},
	"planner": {"add_company_scope", "list_companies"},
}

// trimTools unbinds them once, and switches off the interactive shell (remote
// shells and consoles, which a web bounty has no use for). What an admin binds
// again on the engine's pages afterwards stays.
func (a *autoarMode) trimTools(s *Server) {
	const flag = "autoar_unused_tools_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	for agentKey, tools := range autoarUnusedTools {
		for _, tool := range tools {
			if err := s.m.pg.RemoveAgentFromTool(agentKey, tool); err != nil {
				log.Printf("[autoar] unbind %s from %s: %v", tool, agentKey, err)
				return
			}
		}
	}
	if _, err := s.m.pg.Exec(`UPDATE agents SET interactive_shell=false WHERE key IN ('planner','worker')`); err != nil {
		log.Printf("[autoar] switch off the interactive shell: %v", err)
		return
	}
	_ = s.m.pg.SetSetting(flag, "true")
}
