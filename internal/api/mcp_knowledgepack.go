package api

// MCP tool over the offensive knowledge pack (internal/knowledgepack): the
// ATT&CK + WSTG + CWE reference the hunt agent consults to decide what to test
// for a vuln class, which real identifiers to cite in a report, and which false
// positives to rule out before writing one.
//
// Read-only and member-safe: it exposes nothing but the bundled, factual
// dataset, so it is on the member allowlist (see mcp_member.go) alongside the
// other reference tools (security_lab, keyhack).

import (
	"fmt"
	"strings"

	"github.com/h0tak88r/AutoAR/internal/knowledgepack"
)

func init() {
	mcpTools = append(mcpTools, knowledgePackMCPTools...)
}

var knowledgePackMCPTools = []mcpTool{
	{Name: "knowledge_pack",
		Description: "Offensive knowledge pack: for each common web vuln class (idor/bola, ssrf, sqli, xss, auth-bypass, ssti, xxe, race, business-logic, cache, smuggling, oauth, saml) it returns the real OWASP WSTG test ids, MITRE CWE ids, MITRE ATT&CK technique ids, a short test checklist and the usual false positives. All identifiers are real and published — no CVEs, nothing fabricated. Query by exactly one of: class (slug or alias, e.g. idor, bola, ssrf) | cwe (CWE-89 or 89) | technique (ATT&CK id, e.g. T1190). No argument returns the class index. An unknown class/cwe/technique returns no entry.",
		InputSchema: obj(map[string]any{
			"class":     strProp("vuln class slug or alias: idor, bola, ssrf, sqli, xss, auth-bypass, ssti, xxe, race, business-logic, cache, smuggling, oauth, saml"),
			"cwe":       strProp("MITRE CWE id to look up, e.g. CWE-89 or 89 — returns every class that references it"),
			"technique": strProp("MITRE ATT&CK technique id to look up, e.g. T1190 or T1552.005 — returns every class that references it"),
			"limit":     intProp("max entries to return (default 20)"),
		})},
}

// callKnowledgePackTool handles the knowledge_pack tool. The bool reports
// whether name was it.
func callKnowledgePackTool(name string, getStr func(string) string, getInt func(string, int) int) (map[string]any, bool) {
	if name != "knowledge_pack" {
		return nil, false
	}
	return mcpKnowledgePack(getStr, getInt), true
}

func mcpKnowledgePack(getStr func(string) string, getInt func(string, int) int) map[string]any {
	class := strings.TrimSpace(getStr("class"))
	cwe := strings.TrimSpace(getStr("cwe"))
	technique := strings.TrimSpace(getStr("technique"))
	limit := getInt("limit", 20)
	if limit <= 0 {
		limit = 20
	}

	switch {
	case class != "":
		e, ok := knowledgepack.ByClass(class)
		if !ok {
			return mcpText(fmt.Sprintf("no knowledge-pack entry for class %q. Known classes: %s",
				class, strings.Join(knowledgepack.Classes(), ", ")))
		}
		return mcpText(fmt.Sprintf("knowledge pack — %s (%s)\n%s", e.Class, e.Name, mcpJSON(e)))

	case cwe != "":
		hits := knowledgepack.ByCWE(cwe)
		if len(hits) == 0 {
			return mcpText(fmt.Sprintf("no knowledge-pack entry references %q", cwe))
		}
		return mcpKnowledgePackHits(fmt.Sprintf("CWE %q", cwe), hits, limit)

	case technique != "":
		hits := knowledgepack.ByTechnique(technique)
		if len(hits) == 0 {
			return mcpText(fmt.Sprintf("no knowledge-pack entry references ATT&CK %q", technique))
		}
		return mcpKnowledgePackHits(fmt.Sprintf("ATT&CK %q", technique), hits, limit)

	default:
		// No filter: hand back the index so the next call can narrow by class.
		var idx []map[string]any
		for _, e := range knowledgepack.All() {
			idx = append(idx, map[string]any{
				"class": e.Class, "name": e.Name,
				"wstg": e.WSTG, "cwe": e.CWE, "attack": e.ATTACK,
			})
		}
		return mcpText(fmt.Sprintf("%d vuln classes in the knowledge pack. Query one with class=<slug>, or by cwe=/technique=.\n%s",
			len(idx), mcpJSON(idx)))
	}
}

func mcpKnowledgePackHits(what string, hits []knowledgepack.Entry, limit int) map[string]any {
	total := len(hits)
	if total > limit {
		hits = hits[:limit]
	}
	return mcpText(fmt.Sprintf("%d knowledge-pack class(es) reference %s, showing %d.\n%s",
		total, what, len(hits), mcpJSON(hits)))
}
