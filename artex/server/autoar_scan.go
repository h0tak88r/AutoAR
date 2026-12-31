package server

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

// scanTool is the tool autoar_scan, which goes with autoar_records: AutoAR asks the public
// sources that the scope guard closes for a hunt unless an admin opened them, and sends nothing
// to the target. Whether the hunt gets the search is decided in AutoAR
// (internal/api/hunt_passive_scan.go).
func (s *Server) scanTool(run agent.RunInfo, created int64) actool.CoreTool {
	return wrTool("autoar_scan", "Let AutoAR search for more names or known URLs of a domain or a host of this task. "+
		"Use it instead of asking web.archive.org, Common Crawl or crt.sh yourself, above all when one of them is slow or down: AutoAR asks all of them at once, with URLScan, OTX and subfinder, and one that does not answer holds up none of the others. "+
		"They usually answer nothing to your own commands anyway, because they are outside the scope unless the operator opened them for every hunt. AutoAR sends nothing to the target. "+
		"type=urls finds addresses that the archives have seen, for every domain and host in the scope of this task, also one that the operator opened for it later: a whole domain with all below it, a single host alone. "+
		"type=subdomains finds names below a whole domain: acme.com when *.acme.com is in scope, or when the operator opened acme.com as a root domain. A refusal names the domains that this task can ask for. "+
		"The first call starts the search, which can take ten minutes and more; go on with other work and call again with the same arguments for its state and result. "+
		"There is one search per domain and type in 24 hours, for all tasks together: a recent result comes at once and does not count. One task can start 20. "+
		"You get what is in scope, 100 rows a call, more with next_offset as `offset`; out_of_scope is how many were left out, and those stay closed. A name found here may no longer exist: look it up first. New hosts also appear among the assets by themselves."+mcpUntrustedNote,
		objSchema(map[string]any{
			"type":   map[string]any{"type": "string", "enum": []string{"subdomains", "urls"}},
			"domain": strParam("e.g. acme.com, or for urls also one host: app.acme.com"),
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
			scope, err := s.scopeForScan(run.TaskID)
			if err != nil {
				return actool.Errorf("autoar_scan: the scope cannot be read right now"), nil
			}
			var out json.RawMessage
			if err := s.autoar.callAutoAR(ctx, platformWait, http.MethodPost, recordsPath, map[string]any{"task": run.TaskID, "created": created,
				"action": "scan", "kind": req.Type, "host": req.Domain, "text": req.Text, "offset": req.Offset, "scope": scope}, &out); err != nil {
				return actool.Errorf("autoar_scan: " + err.Error()), nil
			}
			return actool.Text(string(s.withoutBlocked(ctx, run.TaskID, out))), nil
		})
}

// scopeForScan is what a person approved as the scope of a hunt, for AutoAR: the rows it gave
// the hunt itself, those that a person added, and the hosts that a person opened. Never a row
// of an agent or of Turbo.
func (s *Server) scopeForScan(hunt int64) ([]taskScopeReq, error) {
	rows, err := s.m.Assets().ListTaskScope(hunt)
	if err != nil {
		return nil, err
	}
	_, rules, err := readTaskScope(context.Background(), s.m.PG(), s.m.dir, strconv.FormatInt(hunt, 10), false)
	if err != nil {
		return nil, err
	}
	pins, err := s.m.PG().ListTargetPins(db.TargetScopeRef{TaskID: hunt})
	if err != nil {
		return nil, err
	}
	alone, hosts := listedAlone(rules.allow), []string{"root_domain", "domain", "subdomain", "exact_host", "ip", "cidr"}
	out := []taskScopeReq{}
	for _, r := range rows {
		if !r.ApprovedByOperator || r.Expanded || r.Source != "manual" || !slices.Contains(hosts, r.Kind) {
			continue
		}
		kind, value := r.Kind, strings.TrimPrefix(cmp.Or(r.Domain, r.Net, r.Value), "*.")
		if alone(value) {
			kind = "exact_host"
		}
		out = append(out, taskScopeReq{Kind: kind, Value: value, Reason: preview(r.Reason, 300)})
	}
	for _, p := range pins {
		if p.Status == "active" && p.DecidedBy != db.DecidedByTurbo {
			out = append(out, taskScopeReq{Kind: "exact_host", Value: strings.TrimSuffix(strings.ToLower(p.Host), ".")})
		}
	}
	return out, nil
}

// withoutBlocked leaves the hosts out of an answer that a rule of the hunt closes. AutoAR knows
// what the program excludes, and not what a person added here.
func (s *Server) withoutBlocked(ctx context.Context, hunt int64, answer json.RawMessage) json.RawMessage {
	var out map[string]any
	t, ok := s.m.Task(strconv.FormatInt(hunt, 10))
	if !ok || json.Unmarshal(answer, &out) != nil {
		return answer
	}
	h, err := s.hostsNow(ctx, t)
	if err != nil {
		return answer
	}
	left := 0
	for _, list := range []string{"names", "urls"} {
		rows, ok := out[list].([]any)
		if !ok {
			continue
		}
		open := slices.DeleteFunc(slices.Clone(rows), func(row any) bool {
			host, _ := row.(string)
			if u, err := url.Parse(host); err == nil && u.Host != "" {
				host = u.Hostname()
			}
			return h.excluded(host)
		})
		left += len(rows) - len(open)
		out[list] = open
	}
	if left == 0 {
		return answer
	}
	n, _ := out["out_of_scope"].(float64)
	out["out_of_scope"] = int(n) + left
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false) // & stays as it is in a URL
	if enc.Encode(out) != nil {
		return answer
	}
	return bytes.TrimSpace(b.Bytes())
}
