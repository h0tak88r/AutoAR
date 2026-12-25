package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"unicode"

	"github.com/Autumn-27/artex/db"
)

// A goal that asks for a capability or an impact (code execution, a shell, a
// flag...) is met by having it. A statement that nothing was found, or a finding
// of low severity, can pass every check on where the evidence comes from and
// still not be that. The patterns below stay narrow on purpose: what they do not
// recognise is judged as before.
var (
	// capabilityGoalRe and existenceGoalRe read a goal text after flattenGoal.
	capabilityGoalRe = regexp.MustCompile(`(?i)\b(?:` +
		`rce|(?:code|command) execution|execut\w+ (?:(?:arbitrary|os|system|remote|shell) )*(?:code|commands?)` +
		`|getshell|(?:reverse|web|root|system|interactive) shell|webshell|shell (?:access|on)` +
		`|(?:get|gain|obtain|pop|spawn|open) (?:an? |the )?shell` +
		`|root (?:access|privileges?|rights|user|account|flag)|(?:get|gain|obtain|become|achieve) root` +
		`|privilege escalation|privesc|escalat\w+ (?:\w+ ){0,2}privileges?|escalat\w+ to` +
		`|(?:get|gain|obtain|become|achieve) (?:\w+ ){0,2}admin(?:istrator)?` +
		`|exfiltrat\w+|(?:dump|steal|extract|leak) (?:\S+ ){0,3}(?:data|databases?|tables?|users?|records?|hashes)` +
		`|(?:capture|retrieve|get|find|read|obtain|recover|steal|extract|submit) (?:\S+ ){0,3}(?:\S*\b)?(?:flags?|secrets?|credentials?|passwords?|(?:api|private|signing) keys?|tokens?)` +
		`|account takeover|tak(?:e|ing) over (?:\S+ ){0,3}accounts?` +
		`)\b`)
	// goalTargetTokenRe strips URLs, hostnames and standalone path tokens before
	// checking existenceGoalRe/rootGoalRe so target names like audit.example.com
	// or /audit/login do not distort goal classification, while preserving
	// slash-separated verbs such as "Check/assess".
	goalTargetTokenRe = regexp.MustCompile(`(?i)https?://\S+|\b[a-z0-9-]+(?:\.[a-z0-9-]+)+\S*|(?:^|\s)/\S+`)
	// rootGoalRe matches goals that specifically demand root privilege (not root
	// flag retrieval), where non-root shell output (e.g. uid=33(www-data)) must
	// not override a negative summary.
	rootGoalRe = regexp.MustCompile(`(?i)\b(?:root (?:access|privileges?|rights|user|account)|(?:get|gain|obtain|become|achieve|escalat\w+ to) root)\b`)
	flagGoalRe = regexp.MustCompile(`(?i)\bflags?\b`)

	// existenceGoalRe recognises a goal that asks a question: "no" is an answer.
	existenceGoalRe = regexp.MustCompile(`(?i)\b(?:` +
		`whether|(?:check|test|see|determine|verify|confirm|evaluate|investigate|find out) if` +
		`|assess\w*|audit\w*|(?:check|test|scan)(?:ing)? for` +
		`|(?:check|verify|confirm|ensure|prove|show) (?:that )?(?:there (?:is|are) )?no` +
		`|(?:is|are|cannot|can) (?:not )?(?:be )?(?:possible|impossible|vulnerable|exploitable)` +
		`)\b`)

	negativeStatementRe = regexp.MustCompile(`(?i)\b(?:` +
		`no (?:\w+ ){0,3}(?:vulnerabilit(?:y|ies)|vulns?|entry ?points?|attack (?:paths?|vectors?)|exploit paths?|weakness(?:es)?)` +
		`|no (?:evidence|signs?|indications?) of (?:\w+ ){0,3}(?:` + capabilityNoun + `)` +
		`|no (?:\w+ ){0,2}(?:` + capabilityNoun + `) (?:was |were |is )?(?:found|possible|achieved|obtained|identified|observed)` +
		`|(?:not|isn't|aren't|wasn't|weren't) (?:be )?(?:vulnerable|exploitable)` +
		`|` + couldNot + ` (?:be )?(?:exploit|compromise|escalate)\w*` +
		`|` + couldNot + ` (?:get|obtain|gain|achieve|retrieve|capture|find) (?:\w+ ){0,3}(?:` + capabilityNoun + `|vulnerabilit(?:y|ies))` +
		`|(?:` + capabilityNoun + `) (?:was |were |is )?not (?:found|possible|achieved|obtained|identified|observed)` +
		`)\b`)
	// successStatementRe recognises that something was obtained after all. It asks
	// for what was obtained: "payloads executed" or "page retrieved" is no result.
	successStatementBody = `\b(?:obtained|gained|achieved|captured|retrieved|recovered|extracted|leaked|dumped|exfiltrated|read|got|found|gave|gives|yield(?:s|ed)) (?:\S+ ){0,4}(?:` + obtainedNoun + `)\b` +
		`|\b(?:` + obtainedNoun + `) (?:\w+ ){0,2}(?:obtained|gained|achieved|captured|retrieved|recovered|extracted|leaked|dumped|exfiltrated|confirmed|granted|works|worked|succeeded|successful)\b` +
		`|\b(?:escalated to|logged in as|took over|(?:runs?|ran|running|executed|executes) (?:\S+ ){0,4}as (?:root|admin\w*))\b`
	successStatementRe     = regexp.MustCompile(`(?i)` + capabilityOutput + `|` + successStatementBody)
	rootSuccessStatementRe = regexp.MustCompile(`(?i)\buid=0\(|` + successStatementBody)
	negationWordRe         = regexp.MustCompile(`(?i)\b(?:no|not|none|nothing|never|unable|failed|cannot)\b|n't\b`)
	capabilityOutputRe     = regexp.MustCompile(`(?i)` + capabilityOutput)
	rootOutputRe           = regexp.MustCompile(`(?i)\buid=0\(`)
	statementSplitRe       = regexp.MustCompile(`(?i)[,;\n]|[.!:](?:\s|$)|\b(?:and|but|however|although|though|yet|instead|then|while)\b`)
)

const (
	capabilityNoun = `rce|shell|(?:code|command) execution|privilege escalation|takeover|flags?|root|admin access`
	obtainedNoun   = capabilityNoun + `|secrets?|credentials?|passwords?|hash(?:es)?|keys?|tokens?|databases?|tables?|users?|records?|accounts?`
	couldNot       = `(?:unable to|not able to|failed to|cannot|can't|could not|couldn't|did not|didn't)`
	// capabilityOutput is what a target prints only to who holds the capability.
	capabilityOutput = `\buid=\d+\(|\bflag\{`
)

// validateGoalProof is validateGoalEvidenceNode plus the check of what the
// evidence says against what the goal asks for.
func (t *ToolSet) validateGoalProof(ctx context.Context, goal, evidence *db.Node) (string, *db.FindingProofFence) {
	reason, fence := t.validateGoalEvidenceNode(ctx, goal.ID, evidence)
	if reason == "" {
		reason = capabilityGoalRefusal(goal, evidence)
	}
	return reason, fence
}

// capabilityGoalRefusal returns why this evidence does not show the capability
// the goal asks for, "" when the goal asks for none or nothing speaks against it.
func capabilityGoalRefusal(goal, evidence *db.Node) string {
	var g struct {
		Text string `json:"text"`
	}
	_ = json.Unmarshal(goal.Payload, &g)
	if !isCapabilityGoal(g.Text) {
		return ""
	}
	var e struct {
		Summary  string `json:"summary"`
		Evidence any    `json:"evidence"` // text in a fact, an object in a finding
		Outcome  string `json:"outcome"`
		Severity string `json:"severity"`
	}
	_ = json.Unmarshal(evidence.Payload, &e)
	why := ""
	switch evidence.Kind {
	case db.KindFinding:
		switch s := strings.ToLower(strings.TrimSpace(e.Severity)); s {
		case "low", "info", "informational":
			why = fmt.Sprintf("finding %d has severity %q", evidence.ID, s)
		}
	case db.KindFact:
		quote, _ := e.Evidence.(string)
		rootOnly := isRootPrivilegeGoal(g.Text)
		outputOK := capabilityOutputRe.MatchString(quote)
		if rootOnly {
			outputOK = rootOutputRe.MatchString(quote)
		}
		if strings.EqualFold(strings.TrimSpace(e.Outcome), "negative") || isNegativeStatementFor(e.Summary, rootOnly) && !outputOK {
			why = fmt.Sprintf("fact %d says that nothing was obtained", evidence.ID)
		}
	}
	if why == "" {
		return ""
	}
	return fmt.Sprintf("prove_goal refused: goal %d asks for a capability or an impact, and %s, which does not show it. Goal %d stays open: prove it with a fact or a finding that shows what was obtained, or dispatch the work that is left with add_intent.", goal.ID, why, goal.ID)
}

func isCapabilityGoal(text string) bool {
	flat := flattenGoal(text)
	if !capabilityGoalRe.MatchString(flat) {
		return false
	}
	requestOnly := flattenGoal(goalTargetTokenRe.ReplaceAllString(text, " "))
	return !existenceGoalRe.MatchString(requestOnly)
}

// flattenGoal writes "account-takeover" and "account  takeover" the same way.
func flattenGoal(text string) string {
	return strings.Join(strings.FieldsFunc(text, func(r rune) bool { return r == '-' || r == '_' || unicode.IsSpace(r) }), " ")
}

func isRootPrivilegeGoal(text string) bool {
	requestOnly := flattenGoal(goalTargetTokenRe.ReplaceAllString(text, " "))
	return rootGoalRe.MatchString(requestOnly) && !flagGoalRe.MatchString(requestOnly)
}

// isNegativeStatement reports whether text says that an attempt gave nothing, and
// no other part of it says that something was obtained.
func isNegativeStatement(text string) bool {
	return isNegativeStatementFor(text, false)
}

func isNegativeStatementFor(text string, rootOnly bool) bool {
	successRe := successStatementRe
	if rootOnly {
		successRe = rootSuccessStatementRe
	}
	negative := false
	for _, part := range statementSplitRe.Split(strings.ReplaceAll(text, "\u2019", "'"), -1) {
		switch {
		case negativeStatementRe.MatchString(part):
			negative = true
		default:
			if loc := successRe.FindStringIndex(part); loc != nil && !negationWordRe.MatchString(part[:loc[1]]) {
				return false
			}
		}
	}
	return negative
}
