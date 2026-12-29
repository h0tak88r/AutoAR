package agent

import "strings"

const (
	cveResearchGuidanceHeader = "**CVE research policy**:"
	cveResearchGuidanceBody   = cveResearchGuidanceHeader + " When you already have an exact CVE ID (e.g. CVE-2025-1234), prefer the built-in cve_lookup tool (CISA Vulnrichment) when available. When querying NVD directly (e.g. searching by product/version keyword), use NVD REST API 2.0 (https://services.nvd.nist.gov/rest/json/cves/2.0 with keywordSearch=..., e.g. ?keywordSearch=Apache+2.4.49) — never the retired cves/1.0 endpoint or v1 keyword parameter (which return HTTP 403/404). Under sandbox egress policy, do not loop on proxy 403 denials to services.nvd.nist.gov — check or request access via network_access (when available) or pivot to direct target verification."
)

// AppendCVEResearchGuidance appends the code-owned CVE research policy to
// prompt if it is not already present. It is idempotent so repeated calls or
// prompts that already include the block never duplicate it.
func AppendCVEResearchGuidance(prompt string) string {
	if strings.Contains(prompt, cveResearchGuidanceBody) {
		return prompt
	}
	if strings.TrimSpace(prompt) == "" {
		return cveResearchGuidanceBody
	}
	return strings.TrimRight(prompt, "\r\n") + "\n\n" + cveResearchGuidanceBody
}

// roleNeedsCVEResearchGuidance reports which agent roles actively perform
// shell/HTTP CVE research and therefore receive the code-owned CVE research
// policy in their rendered system prompt:
//   - "worker": executes task intents with Bash/WebFetch/cve_lookup.
//   - "pentest": standalone solo pentest agent with Bash/WebFetch.
//
// Planner orchestrates work (and sees the NVD 2.0 note on its bound cve_lookup
// tool description); reporter is read-only; mainagent, auto, goals, retester,
// and generic custom assistants do not perform open-ended CVE research.
func roleNeedsCVEResearchGuidance(agentKey string) bool {
	switch agentKey {
	case "worker", "pentest":
		return true
	default:
		return false
	}
}
