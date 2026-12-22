package agent

import (
	"fmt"
	"regexp"
	"strings"
	"unicode"

	"github.com/Autumn-27/artex/db"
)

const (
	negationScopeLocalOnly = "local_only"

	negationReasonUnscopedUniversal   = "unscoped_universal_negation"
	negationReasonUniversalQuantifier = "universal_quantifier_on_local_check"

	negationScopeNote = "Local observation only: narrow check does not rule out other endpoints, parameters, or variants of this class."

	debriefLocalOnlyTag = "[local-only; does not rule out other endpoints/variants]"
)

// NegationAuditResult describes whether a claim over-generalizes a narrow or
// single-probe negative observation into a universal negation across a risk
// class or target.
type NegationAuditResult struct {
	Overbroad bool   `json:"overbroad"`
	RiskClass string `json:"risk_class,omitempty"`
	Reason    string `json:"reason,omitempty"`
	ScopeNote string `json:"scope_note,omitempty"`
}

type negationRiskPattern struct {
	class string
	re    *regexp.Regexp
}

// negationRiskClassPhrase matches canonical security vulnerability classes.
const negationRiskClassPhrase = `(?:` +
	`sql\s+injection|sqli|nosql\s+injection|nosqli|` +
	`server[- ]side\s+template\s+injection|template\s+injection|ssti|` +
	`server[- ]side\s+request\s+forgery|ssrf|` +
	`cross[- ]site\s+scripting|xss|` +
	`cross[- ]site\s+request\s+forgery|csrf|xsrf|` +
	`insecure\s+direct\s+object\s+references?|broken\s+object\s+level\s+authori[sz]ation|broken\s+access\s+control|idor|bola|bfla|` +
	`race\s+conditions?|toctou|time[- ]of[- ]check|concurrency\s+(?:bug|vuln(?:erability)?|flaw|issue|race)|` +
	`os\s+command\s+injection|command\s+injection|cmdi|` +
	`remote\s+code\s+execution|code\s+execution|rce|` +
	`auth(?:entication|orization|n|z)?\s+bypass|login\s+bypass|jwt\s+bypass|session\s+bypass|` +
	`path\s+traversal|directory\s+traversal|local\s+file\s+inclusion|lfi|arbitrary\s+file\s+read|` +
	`xml\s+external\s+entity|xxe|` +
	`insecure\s+deseriali[sz]ation|deseriali[sz]ation|` +
	`open\s+redirect(?:ion)?|` +
	`privilege\s+escalation|privesc|esc[1-9]\d*(?:\s*/\s*\d+)*|adcs\s+(?:abuse|escalation|attack)|` +
	`code\s+injection|ldap\s+injection|xpath\s+injection|header\s+injection|crlf\s+injection|injection` +
	`)`

var (
	// Ordered most-specific first so specific classes match before generic "injection".
	negationRiskClassPatterns = []negationRiskPattern{
		{class: "sqli", re: regexp.MustCompile(`(?i)\b(?:sql\s+injection|sqli|nosql\s+injection|nosqli)\b`)},
		{class: "ssti", re: regexp.MustCompile(`(?i)\b(?:server[- ]side\s+template\s+injection|template\s+injection|ssti)\b`)},
		{class: "ssrf", re: regexp.MustCompile(`(?i)\b(?:server[- ]side\s+request\s+forgery|ssrf)\b`)},
		{class: "xss", re: regexp.MustCompile(`(?i)\b(?:cross[- ]site\s+scripting|xss)\b`)},
		{class: "csrf", re: regexp.MustCompile(`(?i)\b(?:cross[- ]site\s+request\s+forgery|csrf|xsrf)\b`)},
		{class: "idor", re: regexp.MustCompile(`(?i)\b(?:insecure\s+direct\s+object\s+references?|broken\s+object\s+level\s+authori[sz]ation|broken\s+access\s+control|idor|bola|bfla)\b`)},
		{class: "race_condition", re: regexp.MustCompile(`(?i)\b(?:race\s+conditions?|toctou|time[- ]of[- ]check|concurrency\s+(?:bug|vuln(?:erability)?|flaw|issue|race))\b`)},
		{class: "command_injection", re: regexp.MustCompile(`(?i)\b(?:os\s+command\s+injection|command\s+injection|cmdi)\b`)},
		{class: "rce", re: regexp.MustCompile(`(?i)\b(?:remote\s+code\s+execution|code\s+execution|rce)\b`)},
		{class: "auth_bypass", re: regexp.MustCompile(`(?i)\b(?:auth(?:entication|orization|n|z)?\s+bypass|login\s+bypass|jwt\s+bypass|session\s+bypass)\b`)},
		{class: "path_traversal", re: regexp.MustCompile(`(?i)\b(?:path\s+traversal|directory\s+traversal|local\s+file\s+inclusion|lfi|arbitrary\s+file\s+read)\b`)},
		{class: "xxe", re: regexp.MustCompile(`(?i)\b(?:xml\s+external\s+entity|xxe)\b`)},
		{class: "deserialization", re: regexp.MustCompile(`(?i)\b(?:insecure\s+deseriali[sz]ation|deseriali[sz]ation)\b`)},
		{class: "open_redirect", re: regexp.MustCompile(`(?i)\bopen\s+redirect(?:ion)?\b`)},
		{class: "privilege_escalation", re: regexp.MustCompile(`(?i)\b(?:privilege\s+escalation|privesc|esc[1-9]\d*(?:\s*/\s*\d+)*|adcs\s+(?:abuse|escalation|attack))\b`)},
		{class: "injection", re: regexp.MustCompile(`(?i)\b(?:code\s+injection|ldap\s+injection|xpath\s+injection|header\s+injection|crlf\s+injection|injection)\b`)},
	}

	// Bare "no <risk_class>" claims (captures the trailing token if any so defense
	// or observation nouns such as "no CSRF token" or "no SQLi error" are skipped).
	negationBareNoClassRe = regexp.MustCompile(`(?i)\b(?:no|zero|without\s+any|absence\s+of|lack\s+of)\s+(?:possible\s+|viable\s+|exploitable\s+|known\s+|remaining\s+|further\s+)?` + negationRiskClassPhrase + `\b(?:\s+([a-z][a-z0-9_-]*))?`)

	// Broad negation patterns over security classes or target/CVE exploitability.
	negationNotVulnerableClassRe = regexp.MustCompile(`(?i)\b(?:not\s+(?:be\s+)?vulnerable\s+to|invulnerable\s+to|immune\s+(?:to|from|against)|safe\s+(?:from|against)|secure\s+against|protected\s+against|hardened\s+against)\s+(?:any\s+|known\s+|possible\s+|all\s+)?(?:[a-z0-9_-]+\s+){0,2}` + negationRiskClassPhrase + `\b`)
	negationPolarityInvertRe     = regexp.MustCompile(`(?i)(?:^|\s)(?:not|isn'?t|aren'?t|wasn'?t|weren'?t|never|hardly|barely|no\s+longer|not\s+(?:yet|fully|adequately|properly|completely|effectively|sufficiently))$`)
	negationClassDismissedRe     = regexp.MustCompile(`(?i)\b` + negationRiskClassPhrase + `\b(?:\s+(?:vuln(?:erabilit(?:y|ies))?|attacks?|vectors?|flaws?|bugs?|issues?))?\s+(?:(?:is|are|was|were)\s+(?:not\s+possible|not\s+present|not\s+vulnerable|not\s+exploitable|unexploitable|non[- ]?exploitable|infeasible|impossible|ruled\s+out|eliminated|absent|non[- ]?existent|mitigated|patched)|(?:does|do)\s+not\s+exist)\b`)
	negationNotObservedClassRe   = regexp.MustCompile(`(?i)\b` + negationRiskClassPhrase + `\b(?:\s+(?:vuln(?:erabilit(?:y|ies))?|attacks?|vectors?|flaws?|bugs?|issues?))?\s+(?:was|were|is|are)\s+not\s+(?:detected|found|observed|identified|reproduced|confirmed)\b`)
	negationRuledOutClassRe      = regexp.MustCompile(`(?i)\b(?:ruled\s+out|eliminated|disproved|falsified)\s+(?:all\s+|any\s+)?(?:[a-z0-9_-]+\s+){0,2}` + negationRiskClassPhrase + `\b`)
	negationAbsoluteUnexploitRe  = regexp.MustCompile(`(?i)\b(?:wholly|completely|totally|entirely|absolutely|categorically|provably|definitively|fundamentally)\s+(?:unexploitable|non[- ]?exploitable|not\s+exploitable|infeasible|impossible(?:\s+to\s+exploit)?|immune|invulnerable|safe|secure|protected|patched|mitigated|ruled\s+out)\b`)
	negationAllTechniquesRe      = regexp.MustCompile(`(?i)\b(?:all|every)\s+[\w/+.-]+(?:\s+[\w/+.-]+){0,3}\s+(?:techniques?|vectors?|attacks?|methods?|payloads?|paths?|variants?|chains?|bypasses?|exploits?)\s+(?:(?:are|were|is|proved|appear|seem)\s+)?(?:infeasible|impossible|unexploitable|non[- ]?exploitable|not\s+exploitable|ruled\s+out|eliminated|do\s+not\s+work|don'?t\s+work|non[- ]?viable|not\s+viable|fail(?:ed)?\s+(?:everywhere|completely|entirely))\b`)
	negationCVEOrTargetDismissRe = regexp.MustCompile(`(?i)\b(?:cve-\d{4}-\d{4,}|target|app(?:lication)?|site|host|server|service|system)\s+(?:is|are|appears?|seems?)\s+(?:wholly\s+|completely\s+|totally\s+|entirely\s+)?(?:unexploitable|non[- ]?exploitable|not\s+exploitable|not\s+vulnerable|invulnerable|immune|infeasible|impossible\s+to\s+exploit)\b`)
	negationNoVulnsRe            = regexp.MustCompile(`(?i)\b(?:no|zero)\s+(?:vulnerabilit(?:y|ies)|exploitable\s+(?:issues?|bugs?|flaws?|paths?|vectors?)|security\s+(?:issues?|flaws?|bugs?|vulnerabilit(?:y|ies)))\b`)

	// Universal quantifiers indicating target-wide or exhaustive over-generalization.
	negationUniversalQuantifierRe = regexp.MustCompile(`(?i)(?:` +
		`\b(?:anywhere|everywhere|nowhere|target[- ]wide|site[- ]wide|app[- ]wide|system[- ]wide|globally)\b|` +
		`\b(?:entire|whole)\s+(?:app(?:lication)?|site|target|system|host|server|service|platform|api|codebase|surface)\b|` +
		`\b(?:on|across|in)\s+(?:this|the)\s+(?:entire\s+)?(?:target|app(?:lication)?|site|host|server|system|service|platform|codebase)\b|` +
		`\b(?:all|every)\s+(?:[\w/+.-]+\s+){0,2}(?:endpoints?|routes?|paths?|parameters?|params?|inputs?|vectors?|techniques?|methods?|payloads?|surfaces?|pages?|apis?|forms?|esc[1-9]\d*(?:\s*/\s*\d+)*)\b|` +
		`\b(?:wholly|completely|totally|entirely|absolutely|categorically|provably|definitively|fundamentally)\s+(?:unexploitable|non[- ]?exploitable|not\s+exploitable|infeasible|impossible|immune|invulnerable|safe|secure|protected|patched|mitigated|ruled\s+out)\b|` +
		`\b(?:none|zero)\s+(?:exist|exists|found|present|possible|viable|exploitable|work|worked)\b|` +
		`\b(?:does|do)\s+not\s+exist\b|` +
		`\b` + negationRiskClassPhrase + `\s+exists?\b` +
		`)`)

	// Concrete tested locus matchers (endpoint path, parameter, or specific technique/variant).
	negationPathLocusRe      = regexp.MustCompile(`(?:https?://[^\s/]+/[a-zA-Z0-9._~:/?#@!$&'()*+,;=%-]+|(?:^|[\s"'` + "`" + `(])/[a-zA-Z0-9._~-]+(?:/[a-zA-Z0-9._~{}:-]*)*)`)
	negationParamLocusRe     = regexp.MustCompile(`(?i)(?:[?&][a-z_][a-z0-9_.-]*=|\b(?:param(?:eter)?|field|header|cookie|query)\s+[a-z_][a-z0-9_.-]*\b|\b[a-z_][a-z0-9_.-]*=(?:[^\s&;]|$))`)
	negationTechniqueLocusRe = regexp.MustCompile(`(?i)\b(?:error[- ]based|time[- ]based|boolean[- ]based|union[- ]based|blind|stacked\s+quer(?:y|ies)|single[- ]quote|double[- ]quote|dns[- ]rebinding|reflected|stored|dom[- ]based|second[- ]order|out[- ]of[- ]band|oob|sleep\s*\(|waitfor|with\s+\d+\s+concurrent|using\s+\S+\s+payload)\b`)
)

// negationNonVulnerabilityNouns lists words that, when immediately following
// "no <risk_class>", indicate a missing security control or local observation
// artifact (e.g. "no CSRF token", "no XSS filter", "no SQLi error") rather than
// a universal claim that the vulnerability class does not exist.
var negationNonVulnerabilityNouns = map[string]bool{
	"token":        true,
	"tokens":       true,
	"header":       true,
	"headers":      true,
	"cookie":       true,
	"cookies":      true,
	"protection":   true,
	"defense":      true,
	"defence":      true,
	"check":        true,
	"checks":       true,
	"filter":       true,
	"filters":      true,
	"mitigation":   true,
	"mitigations":  true,
	"validation":   true,
	"sanitization": true,
	"encoding":     true,
	"guard":        true,
	"policy":       true,
	"auditor":      true,
	"waf":          true,
	"error":        true,
	"errors":       true,
	"reflection":   true,
	"alert":        true,
	"indicator":    true,
	"indicators":   true,
	"evidence":     true,
	"payload":      true,
	"payloads":     true,
	"string":       true,
	"marker":       true,
	"diff":         true,
	"delta":        true,
	"behavior":     true,
	"behaviour":    true,
	"output":       true,
	"response":     true,
}

func normalizeNegationAuditText(text string) string {
	var b strings.Builder
	b.Grow(len(text))
	for i := 0; i < len(text); i++ {
		c := text[i]
		if c == '*' || c == '`' || c == '~' {
			continue
		}
		b.WriteByte(c)
	}
	return strings.Join(strings.Fields(b.String()), " ")
}

func detectNegationRiskClass(norm string) string {
	for _, p := range negationRiskClassPatterns {
		if p.re.MatchString(norm) {
			return p.class
		}
	}
	return ""
}

func findBareNoClassClauses(norm string) []string {
	matches := negationBareNoClassRe.FindAllStringSubmatch(norm, -1)
	var out []string
	for _, m := range matches {
		nextWord := ""
		if len(m) > 1 {
			nextWord = strings.ToLower(strings.TrimSpace(m[1]))
		}
		if nextWord != "" && negationNonVulnerabilityNouns[nextWord] {
			continue
		}
		out = append(out, m[0])
	}
	return out
}

func findNotVulnerableClassClauses(norm string) []string {
	indices := negationNotVulnerableClassRe.FindAllStringIndex(norm, -1)
	var out []string
	for _, idx := range indices {
		clause := norm[idx[0]:idx[1]]
		lowClause := strings.ToLower(clause)
		if !strings.HasPrefix(lowClause, "not ") {
			prefix := strings.TrimRight(norm[:idx[0]], " \t")
			if negationPolarityInvertRe.MatchString(prefix) {
				continue
			}
		}
		out = append(out, clause)
	}
	return out
}

// extractClauseAt returns the semicolon- or sentence-bounded clause containing
// the byte span [start, end) so risk-class extraction stays scoped to the
// negative statement instead of unrelated earlier findings in the summary.
func extractClauseAt(norm string, start, end int) string {
	left := 0
	for i := start - 1; i >= 0; i-- {
		if norm[i] == ';' || norm[i] == '\n' {
			left = i + 1
			break
		}
		if norm[i] == '.' && i+1 < len(norm) && norm[i+1] == ' ' {
			left = i + 1
			break
		}
	}
	right := len(norm)
	for i := end; i < len(norm); i++ {
		if norm[i] == ';' || norm[i] == '\n' {
			right = i
			break
		}
		if norm[i] == '.' && (i+1 == len(norm) || norm[i+1] == ' ') {
			right = i
			break
		}
	}
	return strings.TrimSpace(norm[left:right])
}

func detectNegationRiskClassFromClauses(clauses []string) string {
	for _, clause := range clauses {
		if rc := detectNegationRiskClass(clause); rc != "" {
			return rc
		}
	}
	return ""
}

func hasConcreteTestedLocus(norm string) bool {
	if negationPathLocusRe.MatchString(norm) {
		return true
	}
	if negationParamLocusRe.MatchString(norm) {
		return true
	}
	return negationTechniqueLocusRe.MatchString(norm)
}

// AuditNegationClaim inspects a blackboard fact or debrief falsified claim for
// premature universal negations (such as "no SQLi anywhere", "not vulnerable to
// race condition", "CVE-2023-5002 is wholly unexploitable", or "all ESC1/2/3/8
// techniques are infeasible").
//
// Properly scoped local observations (naming a concrete endpoint path, parameter,
// or technique/variant without universal quantifiers or bare "no <class>" claims),
// positive findings, and neutral observations return Overbroad=false.
func AuditNegationClaim(text string) NegationAuditResult {
	norm := normalizeNegationAuditText(text)
	if norm == "" {
		return NegationAuditResult{}
	}

	bareNoClauses := findBareNoClassClauses(norm)
	bareNoClass := len(bareNoClauses) > 0
	notVulnClauses := findNotVulnerableClassClauses(norm)
	classDismissedClauses := negationClassDismissedRe.FindAllString(norm, -1)
	notObservedClauses := negationNotObservedClassRe.FindAllString(norm, -1)
	ruledOutClauses := negationRuledOutClassRe.FindAllString(norm, -1)
	allTechClauses := negationAllTechniquesRe.FindAllString(norm, -1)
	absUnexploitSpans := negationAbsoluteUnexploitRe.FindAllStringIndex(norm, -1)
	cveDismissSpans := negationCVEOrTargetDismissRe.FindAllStringIndex(norm, -1)
	noVulnsSpans := negationNoVulnsRe.FindAllStringIndex(norm, -1)

	hasBroadNegation := bareNoClass ||
		len(notVulnClauses) > 0 ||
		len(classDismissedClauses) > 0 ||
		len(notObservedClauses) > 0 ||
		len(ruledOutClauses) > 0 ||
		len(allTechClauses) > 0 ||
		len(absUnexploitSpans) > 0 ||
		len(cveDismissSpans) > 0 ||
		len(noVulnsSpans) > 0

	if !hasBroadNegation {
		return NegationAuditResult{}
	}

	var negClauses []string
	negClauses = append(negClauses, bareNoClauses...)
	negClauses = append(negClauses, notVulnClauses...)
	negClauses = append(negClauses, classDismissedClauses...)
	negClauses = append(negClauses, notObservedClauses...)
	negClauses = append(negClauses, ruledOutClauses...)
	negClauses = append(negClauses, allTechClauses...)
	riskClass := detectNegationRiskClassFromClauses(negClauses)
	if riskClass == "" {
		var spanClauses []string
		for _, sp := range absUnexploitSpans {
			spanClauses = append(spanClauses, extractClauseAt(norm, sp[0], sp[1]))
		}
		for _, sp := range cveDismissSpans {
			spanClauses = append(spanClauses, extractClauseAt(norm, sp[0], sp[1]))
		}
		for _, sp := range noVulnsSpans {
			spanClauses = append(spanClauses, extractClauseAt(norm, sp[0], sp[1]))
		}
		riskClass = detectNegationRiskClassFromClauses(spanClauses)
	}
	hasUniversal := negationUniversalQuantifierRe.MatchString(norm)
	hasLocus := hasConcreteTestedLocus(norm)

	if hasUniversal {
		return NegationAuditResult{
			Overbroad: true,
			RiskClass: riskClass,
			Reason:    negationReasonUniversalQuantifier,
			ScopeNote: negationScopeNote,
		}
	}

	if bareNoClass {
		reason := negationReasonUnscopedUniversal
		if hasLocus {
			reason = negationReasonUniversalQuantifier
		}
		return NegationAuditResult{
			Overbroad: true,
			RiskClass: riskClass,
			Reason:    reason,
			ScopeNote: negationScopeNote,
		}
	}

	if !hasLocus {
		return NegationAuditResult{
			Overbroad: true,
			RiskClass: riskClass,
			Reason:    negationReasonUnscopedUniversal,
			ScopeNote: negationScopeNote,
		}
	}

	return NegationAuditResult{}
}

type factNegationAudit struct {
	Result            NegationAuditResult
	OpenCellsForClass int
	Warning           string
}

func isSafeNegationRiskClass(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	for _, r := range s {
		if !unicode.IsLower(r) && !unicode.IsDigit(r) && r != '_' {
			return false
		}
	}
	return true
}

func negationRiskClassFrontierAliases(rc string) []string {
	switch rc {
	case "sqli":
		return []string{"sqli", "sql_injection", "injection"}
	case "xss":
		return []string{"xss", "injection"}
	case "ssti":
		return []string{"ssti", "injection"}
	case "command_injection":
		return []string{"command_injection", "rce", "injection"}
	case "rce":
		return []string{"rce", "command_injection", "injection"}
	case "xxe":
		return []string{"xxe", "injection"}
	case "deserialization":
		return []string{"deserialization", "rce", "injection"}
	case "path_traversal":
		return []string{"path_traversal", "lfi", "injection"}
	case "injection":
		return []string{"injection", "sqli", "xss", "ssti", "command_injection", "xxe"}
	case "ssrf":
		return []string{"ssrf"}
	case "idor":
		return []string{"idor", "idor_bola", "bola", "authn_authz"}
	case "auth_bypass":
		return []string{"auth_bypass", "authn_bypass", "authn_authz", "session_mgmt"}
	case "csrf":
		return []string{"csrf", "csrf_cors"}
	case "race_condition":
		return []string{"race_condition", "business_logic"}
	case "privilege_escalation":
		return []string{"privilege_escalation", "authn_authz"}
	case "open_redirect":
		return []string{"open_redirect", "misconfig"}
	case "misconfig":
		return []string{"misconfig", "insecure_config"}
	default:
		return []string{rc}
	}
}

func negationClassMatchesFrontierRiskArea(riskClass, frontierRiskArea string) bool {
	rc := strings.ToLower(strings.TrimSpace(riskClass))
	if rc == "" {
		return false
	}
	candidates := db.CanonicalCoverageRiskAreas(frontierRiskArea)
	if raw := strings.ToLower(strings.TrimSpace(frontierRiskArea)); raw != "" {
		candidates = append(candidates, raw)
	}
	if len(candidates) == 0 {
		return false
	}
	allowed := negationRiskClassFrontierAliases(rc)
	for _, cand := range candidates {
		if cand == rc {
			return true
		}
		for _, a := range allowed {
			if cand == a {
				return true
			}
		}
	}
	return false
}

func countOpenFrontierCellsForClass(rep *db.CoverageFrontierReport, riskClass string) int {
	if rep == nil || strings.TrimSpace(riskClass) == "" {
		return 0
	}
	count := 0
	for _, c := range rep.TopUncovered {
		if c.State != db.FrontierStateUntested && c.State != db.FrontierStateRunning {
			continue
		}
		if negationClassMatchesFrontierRiskArea(riskClass, c.RiskArea) {
			count++
		}
	}
	return count
}

func (t *ToolSet) openFrontierCellsForRiskClass(riskClass string) int {
	if t == nil || t.coverageDisabled || strings.TrimSpace(riskClass) == "" {
		return 0
	}
	rep, err := t.loadWorkerCoverageFrontier(db.MaxFrontierCellsPerTask)
	if err != nil || rep == nil {
		return 0
	}
	return countOpenFrontierCellsForClass(rep, riskClass)
}

func formatNegationScopeWarning(res NegationAuditResult, openCells int) string {
	if !res.Overbroad {
		return ""
	}
	msg := "Recorded with negation_scope=local_only: a single failed probe only falsifies the specific endpoint, parameter, or variant tested, not the whole class."
	if res.RiskClass != "" && openCells > 0 {
		msg += fmt.Sprintf(" Coverage frontier still has %d open cell(s) for %s.", openCells, res.RiskClass)
	} else if res.RiskClass != "" {
		msg += fmt.Sprintf(" Other endpoints, parameters, or %s variants remain untested.", res.RiskClass)
	}
	return msg
}

func (t *ToolSet) auditFactNegation(summary string) factNegationAudit {
	res := AuditNegationClaim(summary)
	if !res.Overbroad {
		return factNegationAudit{}
	}
	openCells := t.openFrontierCellsForRiskClass(res.RiskClass)
	return factNegationAudit{
		Result:            res,
		OpenCellsForClass: openCells,
		Warning:           formatNegationScopeWarning(res, openCells),
	}
}

func applyFactNegationAudit(payload map[string]any, audit factNegationAudit) {
	if payload == nil || !audit.Result.Overbroad {
		return
	}
	payload["negation_scope"] = negationScopeLocalOnly
	if audit.Result.RiskClass != "" {
		payload["negation_risk_class"] = audit.Result.RiskClass
	}
	if audit.OpenCellsForClass > 0 {
		payload["open_cells_for_class"] = audit.OpenCellsForClass
	}
}
