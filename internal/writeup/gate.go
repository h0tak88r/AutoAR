package writeup

// The readiness gate: what must be there before a finding is called ready to submit. It
// never asks for redaction or for removed test objects.

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// Point is one thing the gate looks at.
type Point struct {
	Key  string `json:"key"`
	Name string `json:"name"`
	OK   bool   `json:"ok"`
	Fix  string `json:"fix,omitempty"` // what to do when it is not
	// By says who can: "report" (the text), "operator" (a request to send, an account to add).
	By string `json:"by,omitempty"`
}

// Dedup says whether the platform's and AutoAR's own reports were looked through.
type Dedup struct {
	Done   bool     `json:"done"`
	Looked []string `json:"looked,omitempty"` // where
	Failed []string `json:"failed,omitempty"` // where it did not work
	Same   *Similar `json:"same,omitempty"`   // the report of the same root cause
	// Near are the closest ones, the most similar first.
	Near []Similar `json:"near,omitempty"`
}

var (
	titleImpact = regexp.MustCompile(`(?i)\b(?:allows?|lets?|enables?|gives?|exposes?|discloses?|leaks?|returns?|reveals?|executes?|deletes?|overwrites?|bypasses?|reaches|grants?|creates?|changes?|modif(?:y|ies)|takes? over|(?:is|are) (?:readable|writable|accessible|usable|editable|deletable|executed|exposed|visible|accepted|open) (?:by|to|for|with|without|in|as)|can (?:be |read|write|change|delete|create|modify|take|access|send|trigger)|runs?)\b`)
	titleBare   = regexp.MustCompile(`(?i)^(?:(?:possible|potential) )?(?:idor|bola|bfla|xss|sqli|ssrf|csrf|rce|missing auth(?:entication|ori[sz]ation)?|broken access control|[\w -]{0,30}(?:vulnerability|issue|bug|problem))(?: (?:found|on|in)(?: (?:the )?(?:api|app|application|website|user input))?)?$`)
	redacted    = regexp.MustCompile(`(?i)\[(?:redacted|hidden|removed|masked)[^\]\n]*\]|\(hidden[^)\n]*\)|<(?:[A-Z]+_)*(?:TOKEN|PAT|PASSWORD|COOKIE|JWT|SESSION|API_KEY)>`)
	notProvided = regexp.MustCompile(`(?i)\[not provided\]|_Not written yet\._`)
	// passwordLine is a password with its value: "Password: `x`".
	passwordLine = regexp.MustCompile("(?i)\\bpass(?:word|phrase)?\\b[^\\n:=|]{0,20}[:=|][ \\t*|]*[`\"']?[^\\s`\"'*|]{4,}")
	policyWords  = regexp.MustCompile(`[^\p{L}\p{N}]+`)
)

// TitleProblem says what is wrong with a title, "" when nothing is.
func TitleProblem(title string) string {
	title = oneLine(title)
	switch {
	case title == "" || title == "Untitled finding":
		return "The report has no title."
	case len([]rune(title)) > 220:
		return "The title is longer than 220 characters."
	case titleBare.MatchString(title) || len([]rune(title)) < 30:
		return "The title is too general: name the bug class, the exact endpoint or feature, who can do it and what they get."
	case !titleImpact.MatchString(title):
		return "The title does not say what an attacker can do."
	}
	return ""
}

// Check runs the gate on a report. m has the requests that stand in it, captured all that
// there are.
func Check(report string, d Draft, m Material, dup Dedup, policy string, captured []Exchange) []Point {
	var out []Point
	add := func(key, name, by, fix string) {
		p := Point{Key: key, Name: name, OK: fix == ""}
		if fix != "" {
			p.Fix, p.By = fix, by
		}
		out = append(out, p)
	}

	add("title", "Title with the impact", "report", TitleProblem(d.Title))

	fix := ""
	count := map[string]int{}
	signed := false
	for _, e := range m.Exchanges {
		if e.Skip {
			continue
		}
		if e.ReqHead != "" && (e.RespHead != "" || e.RespBody != "") {
			count[e.Kind]++
		}
		signed = signed || e.Kind == KindExploit && e.SignedIn()
	}
	there := func(kind string) bool {
		return slices.ContainsFunc(captured, func(e Exchange) bool { return e.Kind == kind && e.ReqHead != "" && e.RespHead+e.RespBody != "" })
	}
	who := "operator"
	switch {
	case count[KindExploit] == 0 && there(KindExploit):
		fix, who = "The text does not have the full request and response that show the bug.", "report"
	case signed && count[KindControl] == 0 && there(KindControl):
		fix, who = "The text does not have the full request and response of a control.", "report"
	case count[KindExploit] == 0:
		fix = "No captured request and response shows the bug itself. Send the request again and add it as evidence."
	case signed && count[KindControl] == 0:
		fix = "There is no control request. Send the same request without a session, or with an account that must not be allowed, and add it as evidence."
	}
	add("requests", "Raw requests: proof and control", who, fix)

	fix = ""
	var by = "operator"
	prose := ""
	eachProse(report, func(s string) string { prose += s; return s })
	named := passwordLine.MatchString(prose) || slices.ContainsFunc(m.Accounts, func(a Account) bool { return a.Login != "" && strings.Contains(prose, a.Login) })
	switch written := withoutResponses(report); { // what an application answered can say [hidden] itself
	case redacted.MatchString(written):
		fix, by = "The text has a redacted or placeholder value ("+clip(redacted.FindString(written), 60)+"). Use the exact one.", "report"
	case signed && len(m.Accounts) > 0 && !named:
		fix, by = "The text does not say which test accounts were used, with their sign-in.", "report"
	case signed && !named:
		fix = "The requests are signed in, and no test account is saved for this host. Add it on the page Test accounts."
	default:
		for _, a := range m.Accounts {
			if a.Password == "" && !slices.ContainsFunc(sessions(m.Exchanges), func(s session) bool { return m.owner(s) == a.ID }) {
				fix = "The test account " + a.Login + " has no password and no token. Add one on the page Test accounts."
			}
		}
	}
	add("accounts", "Test accounts and preconditions", by, fix)

	fix = ""
	_, err40 := ParseCVSS(d.CVSS40)
	_, err31 := ParseCVSS(d.CVSS31)
	switch {
	case !slices.Contains([]string{"info", "low", "medium", "high", "critical"}, strings.ToLower(d.Severity)):
		fix = "The severity is not set."
	case err40 != nil:
		fix = "The CVSS 4.0 vector is missing or wrong: " + err40.Error() + "."
	case err31 != nil:
		fix = "The CVSS 3.1 vector is missing or wrong: " + err31.Error() + "."
	case strings.TrimSpace(d.SeverityReason) == "":
		fix = "The severity has no reason."
	case d.PolicyQuote != "" && !Quoted(policy, d.PolicyQuote):
		fix = "The quote is not in the program's policy."
	}
	add("severity", "Severity with both CVSS versions", "report", fix)

	fix = ""
	switch {
	case dup.Same != nil:
		fix = "Same root cause as " + dup.Same.Name() + "."
	case !dup.Done:
		fix = "The other reports could not be looked through: " + strings.Join(dup.Failed, ", ") + "."
	}
	add("duplicates", "Duplicate check", "operator", fix)

	fix = ""
	if refs := InternalRefs(report); len(refs) > 0 {
		fix = "The text still names " + strings.Join(refs, "; ") + "."
	}
	add("internal", "Nothing internal in the text", "report", fix)

	fix = ""
	if notProvided.MatchString(prose) {
		fix = "A part of the report is not written yet."
	}
	add("complete", "Every part written", "report", fix)
	return out
}

// Quoted tells whether a policy really says that, white space and punctuation aside.
func Quoted(policy, quote string) bool {
	flat := func(s string) string {
		return " " + strings.Join(strings.Fields(policyWords.ReplaceAllString(strings.ToLower(s), " ")), " ") + " "
	}
	q := flat(quote)
	return len(q) > 6 && strings.Contains(flat(policy), q)
}

// Missing are the points that are not there, as one text.
func Missing(points []Point) string {
	var out []string
	for _, p := range points {
		if !p.OK {
			out = append(out, fmt.Sprintf("%s: %s", p.Name, p.Fix))
		}
	}
	return strings.Join(out, "\n")
}
