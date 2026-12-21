package api

// identity_diff MCP tool: compare two captured HTTP exchanges for broken
// object-/function-level authorization (IDOR / BOLA / BFLA). The heavy lifting
// is in internal/identitydiff, which guarantees the output never contains auth
// tokens, cookies, passwords or actual response field values — only names,
// key-paths, classifications, counts, booleans and short non-reversible
// fingerprints. That privacy guarantee is exactly why this tool is safe for the
// member MCP role.

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/identitydiff"
)

// mcpIdentityDiff builds the two exchanges from the call arguments (inline
// request/response text, or a stored finding's captured traffic) and runs the
// engine. role gates finding lookups so a member never reaches a private scan's
// traffic.
func mcpIdentityDiff(role string, args map[string]any) map[string]any {
	a, err := mcpExchangeArg(role, args, "a")
	if err != nil {
		return mcpErr(err)
	}
	b, err := mcpExchangeArg(role, args, "b")
	if err != nil {
		return mcpErr(err)
	}
	if strings.TrimSpace(a.Request) == "" || strings.TrimSpace(b.Request) == "" {
		return mcpErr(fmt.Errorf("both exchanges need a request: pass request_a/request_b (and response_a/response_b), or finding_a/finding_b that carry captured traffic"))
	}
	showIDs, _ := args["show_object_ids"].(bool)
	rep := identitydiff.Compare(a, b, identitydiff.Options{ShowObjectIDs: showIDs})
	return mcpText(mcpJSON(rep))
}

// mcpExchangeArg assembles one exchange ("a" or "b"). An inline request_X /
// response_X wins; otherwise finding_X loads the finding's captured traffic.
func mcpExchangeArg(role string, args map[string]any, side string) (identitydiff.Exchange, error) {
	ex := identitydiff.Exchange{
		Label:    strings.TrimSpace(mcpStrArg(args["label_"+side])),
		Request:  mcpStrArg(args["request_"+side]),
		Response: mcpStrArg(args["response_"+side]),
	}
	if strings.TrimSpace(ex.Request) != "" {
		return ex, nil
	}
	fid, ok := args["finding_"+side].(float64)
	if !ok || fid <= 0 {
		return ex, nil // nothing provided; caller validates emptiness
	}
	id := int64(fid)
	// A member must not read a private scan's finding through this tool.
	if role != mcpRoleAdmin && db.FindingIsPrivate(id) {
		return ex, fmt.Errorf("finding %d not found", id)
	}
	f, err := db.GetFinding(id)
	if err != nil || f == nil {
		return ex, fmt.Errorf("finding %d not found", id)
	}
	req, resp := findingTraffic(f.Evidence)
	if strings.TrimSpace(req) == "" {
		return ex, fmt.Errorf("finding %d has no captured request to diff (add request/response via create_finding/update_finding first)", id)
	}
	if ex.Label == "" {
		ex.Label = fmt.Sprintf("finding #%d", id)
	}
	ex.Request, ex.Response = req, resp
	return ex, nil
}

// findingTraffic pulls the raw request/response out of a finding's evidence,
// which create_finding/update_finding store as a JSON object with request /
// response keys (see mcpTrafficEvidence).
func findingTraffic(evidence string) (req, resp string) {
	evidence = strings.TrimSpace(evidence)
	if !strings.HasPrefix(evidence, "{") {
		return "", ""
	}
	var m map[string]any
	if json.Unmarshal([]byte(evidence), &m) != nil {
		return "", ""
	}
	s := func(k string) string { v, _ := m[k].(string); return v }
	return s("request"), s("response")
}
