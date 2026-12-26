package server

import (
	"context"
	"encoding/json"
	"net/http"

	"github.com/Autumn-27/artex/agent"
	actool "github.com/Autumn-27/norma/tool"
)

// scanTool is the tool autoar_scan, which goes with autoar_records: AutoAR asks the public
// sources that the scope guard closes for a hunt unless an admin opened them, and sends nothing
// to the target. Whether the hunt gets the search is decided in AutoAR
// (internal/api/hunt_passive_scan.go).
func (s *Server) scanTool(run agent.RunInfo, created int64) actool.CoreTool {
	return wrTool("autoar_scan", "Let AutoAR search for more names or known URLs of a domain of this task. subfinder, crt.sh and the web archives usually answer nothing to your own commands, because they are outside the scope unless the operator opened them for every hunt. "+
		"AutoAR asks them for you and sends nothing to the target. "+
		"type=subdomains finds names below `domain`, type=urls finds addresses that the archives have seen. `domain` is a whole domain that is in scope with a wildcard: acme.com for *.acme.com. "+
		"The first call starts the search, which can take ten minutes and more; go on with other work and call again with the same arguments for its state and result. "+
		"There is one search per domain and type in 24 hours, for all tasks together, and five per task. A recent result comes at once. "+
		"You get what is in scope, 100 rows a call, more with next_offset as `offset`; out_of_scope is how many were left out, and those stay closed. A name found here may no longer exist: look it up first. New hosts also appear among the assets by themselves."+mcpUntrustedNote,
		objSchema(map[string]any{
			"type":   map[string]any{"type": "string", "enum": []string{"subdomains", "urls"}},
			"domain": strParam("e.g. acme.com"),
			"text":   strParam("Only rows with all of these words, e.g. api or /admin."),
			"offset": map[string]any{"type": "integer", "description": "The next_offset of the call before. Default 0."},
		}, "type", "domain"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var req struct {
				Type   string `json:"type"`
				Domain string `json:"domain"`
				Text   string `json:"text"`
				Offset int64  `json:"offset"`
			}
			if err := json.Unmarshal(in, &req); err != nil {
				return actool.Errorf("autoar_scan: offset is a number, the rest is text"), nil
			}
			if req.Type != "subdomains" && req.Type != "urls" || req.Domain == "" {
				return actool.Errorf("autoar_scan: give a type, subdomains or urls, and a domain"), nil
			}
			var out json.RawMessage
			if err := s.autoar.callAutoAR(ctx, platformWait, http.MethodPost, recordsPath, map[string]any{"task": run.TaskID, "created": created,
				"action": "scan", "kind": req.Type, "host": req.Domain, "text": req.Text, "offset": req.Offset}, &out); err != nil {
				return actool.Errorf("autoar_scan: " + err.Error()), nil
			}
			return actool.Text(string(out)), nil
		})
}
