package intercept

import "strings"

// ConnectorRulePrefix starts the name of the rule AutoAR keeps for an MCP server its
// owner calls sensitive: mail, phone numbers, accounts, payments.
const ConnectorRulePrefix = "AutoAR: approve every call to "

// IsMCPTool reports whether name is a tool of an MCP server. An agent can call one
// through ExecuteExtraTool or, although it is not told so, by its own name.
func IsMCPTool(name string) bool { return strings.HasPrefix(name, "mcp__") }

// MatchConnector asks a person about a call to a sensitive MCP server. As with
// MatchPersistence, the agent, the list of checked tools and Turbo do not matter,
// and no allow rule can skip it.
func (i *Interceptor) MatchConnector(toolName string, input []byte) (Decision, bool) {
	if !IsMCPTool(toolName) {
		return Decision{}, false
	}
	i.mu.RLock()
	loaded := i.cached != nil
	i.mu.RUnlock()
	if !loaded && i.db == nil {
		return Decision{}, false // as MatchBuiltin
	}
	rules, err := i.rules()
	if err != nil {
		return storeUnreadableDecision(), true
	}
	ms := matchState{toolName: toolName, input: input}
	for _, r := range rules {
		// One whose pattern does not compile matches everything and denies.
		if !strings.HasPrefix(r.Name, ConnectorRulePrefix) || r.Action == "allow" || !ruleMatchesState(r, &ms) {
			continue
		}
		d := persistenceDecision(r)
		d.HumanOnly = true
		return d, true
	}
	return Decision{}, false
}
