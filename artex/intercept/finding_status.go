package intercept

// Finding-status changes are operator-visible triage decisions. They are not
// persistence tools, but they use the same non-bypassable built-in approval
// path: a saved enabled-tools list, Turbo, and a target-only guard must not skip
// the operator's decision.
const FindingStatusTool = "set_finding_status"

func IsFindingStatusTool(name string) bool { return name == FindingStatusTool }

// MatchFindingStatusApproval decides a finding-status call from the built-in
// approval rule. User allow rules cannot bypass it; a matching deny still wins.
func (i *Interceptor) MatchFindingStatusApproval(toolName string, input []byte) (Decision, bool) {
	if !IsFindingStatusTool(toolName) {
		return Decision{}, false
	}
	return i.matchBuiltinHumanApproval(toolName, input)
}
