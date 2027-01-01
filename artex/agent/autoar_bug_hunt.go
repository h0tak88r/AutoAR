package agent

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/cvss"
	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

// A hunt in the mode Bug hunt is after what a bounty program pays for. A weakness that can only
// end in a low is not tested there, not looked for on the next host or route, and not recorded as
// a finding, and neither is one more route of a flaw that is recorded. In the mode Pentest, which is
// ARTEX's own way, every weakness counts.

const bugHuntRules = `

[Mode of this hunt: Bug hunt. The operator wants bugs with a real impact, medium or worse, and no time spent on lows. This goes before every instruction to test everything, to repeat a flaw on other routes or to record each weakness. It opens nothing: scope and constraints stay as they are.
- Before you plan or start a check, name the worst result that it can have. When that is a low, leave it out: missing security headers or cookie flags, versions and banners, verbose errors and stack traces, an internal address or host name in an answer, another virtual host through the Host header alone, an answer that only tells whether an account, an address or a tenant exists, a cross-site leak (XS-Leak), a timing difference or another oracle that only tells such a state, as whether somebody is signed in or has finished the setup, an HTTP 500 for odd input, TLS, e-mail and DNS settings, self-XSS, an open redirect alone, CORS without private data that can be read, a missing rate limit without a takeover.
- Such a weakness is worth a check only as a step to something worse. Name that step and the medium or worse result in the check, and test exactly that step. When it fails, the lead is closed.
- What you notice in passing is one fact with its evidence. Do not prove it a second time, and do not look for it on other hosts, routes, methods or parameters.
- Waiting and running checks that can only end in a low: stop the running ones that you may stop, and end your own at once with one line that says why.
- A coverage cell is done when the ways to a medium or worse result were tested. It asks for no lows: "misconfig" there means open admin pages, default passwords, public files or storage with private data, readable secrets, debug functions that do something.
- A goal that asks for a finding of some class asks for one that is medium or worse. When there is none, say so; a low does not meet it.
- A flaw in a part that all routes share, seen on one more route, is no new finding: it belongs to the first one, so plan no check that only repeats it there. A bug of the route itself, such as a missing access check or an injection, is still worth looking for on the routes next to it.
- report_finding takes no low in this hunt, and none of the weaknesses above under a higher severity. Rate what you showed, never higher so that it is taken.]`

// bugHunt reports whether the hunt of ts is in the mode Bug hunt. When that is not known it
// is not: nothing gets lost then.
func bugHunt(ts *db.ExplorationStore) bool {
	if ts == nil {
		return false
	}
	on, err := ts.BugHunt()
	if err != nil {
		slog.Warn("[mode] the mode of the hunt was not read", "exploration", ts.ID(), "err", err)
	}
	return on
}

// bugHuntBlock is what the agents of such a hunt read next to its constraints.
func bugHuntBlock(ts *db.ExplorationStore) string {
	if !bugHunt(ts) {
		return ""
	}
	return bugHuntRules
}

const (
	notTaken    = "This hunt is in the mode Bug hunt, so "
	lowNotTaken = notTaken + "a low is not recorded as a finding: nothing was registered. " + keepAsFact +
		"When you can name a step from it to a medium or worse result, test that step, and report what it shows. Do not send this again with a higher severity."
	pettyNotTaken = notTaken + "%q is not recorded as a finding by itself, whatever severity it has: nothing was registered. It only tells something small, or it is a missing precaution. " + keepAsFact +
		"When you used it for something worse and proved that, report the worse result under its own name, with a cvss_vector in which C, I or A is H. Do not raise the vector so that it is taken."
	unclearNotTaken = notTaken + "a low is not recorded as a finding, and here the severity (%s) and the cvss_vector (%.1f, %s) do not agree on whether it is one: nothing was registered. " +
		"Look at what your evidence shows and correct the one that is wrong. If it is medium or worse, report it once more with both. If it is a low, do not report it again. " + keepAsFact
	keepAsFact = "Keep it as one fact with its evidence if you have not yet, and go on with other work. Do not look for it anywhere else. "
)

// lowNotReported answers a report of a low in the mode Bug hunt.
func (t *ToolSet) lowNotReported(class, name, severity string, vector json.RawMessage) (answer actool.Result, low bool) {
	why := whyLow(class, name, severity, vector)
	if why == "" || !bugHunt(t.ts) {
		return actool.Result{}, false
	}
	return actool.Errorf(why), true
}

// whyLow says why a report is a low, "" when it is none. One that is always a low (petty) needs a
// high impact in its vector. For the others the severity and the vector both have to say medium or
// worse: a report was recorded as low because its vector said a little more.
func whyLow(class, name, severity string, vector json.RawMessage) string {
	var v *cvss.Vector
	if canonical, _ := decodeCVSSVectorInput(vector); canonical != "" {
		if parsed, err := cvss.Parse(canonical); err == nil {
			v = &parsed
		}
	}
	lowSeverity, lowVector := isLow(severity), v != nil && isLow(v.Rating())
	switch {
	case petty(class, name) && (v == nil || v.C != "H" && v.I != "H" && v.A != "H"):
		return fmt.Sprintf(pettyNotTaken, strings.TrimSpace(name))
	case lowSeverity && (v == nil || lowVector):
		return lowNotTaken
	case lowSeverity || lowVector:
		return fmt.Sprintf(unclearNotTaken, severity, v.Score(), strings.ToLower(v.Rating()))
	}
	return ""
}

// Flaws that are a low by themselves. They are looked for in the class and the name of a report,
// as single words with one blank between them.
var (
	pettyRe = regexp.MustCompile(`\b(?:` + strings.Join([]string{
		`xs ?leaks?`, `cross site (?:information )?leaks?`, `(?:timing|state|existence) oracle`, `timing (?:side channel|difference|leak)`,
		`(?:user|username|account|e ?mail|tenant|organi[sz]ation|company) (?:name )?(?:enumeration|existence)`,
		`(?:missing|no|absent) (?:http )?(?:security|hardening) (?:response )?headers?`, `security headers? (?:missing|not set|absent)`,
		`(?:missing|no|absent) ` + pettyHeaders, pettyHeaders + ` (?:header )?(?:missing|not set|absent)`,
		`(?:missing|no|without) (?:secure|http ?only|same ?site|cookie)(?: and (?:secure|http ?only|same ?site))? (?:flags?|attributes?)`,
		`(?:version|banner) (?:disclosure|exposure|leak)`, `(?:server|version|service|software) banner`, `banner grabbing`,
		`verbose errors?(?: messages?)?`, `stack traces?`,
		`(?:missing|weak|no) (?:spf|dkim|dmarc)`, `(?:weak|outdated|insecure) (?:tls|ssl)`,
	}, "|") + `)\b`)
	// Words for a flaw that is more than that, and only shows itself that way.
	notPettyRe = regexp.MustCompile(`\b(?:sqli|nosqli|inject\w*|xxe|ssrf|ssti|rce|lfi|idor|bola|bfla|deseriali[sz]\w*|padding|smuggling|desync|takeover|hijack\w*|clickjacking|csrf|xsrf|bypass\w*|missing auth\w*|credentials?|secrets?|(?:api|private) keys?|xss|cross site scripting)\b`)
	selfXSSRe  = regexp.MustCompile(`\bself (?:only |inflicted )?(?:xss|cross site scripting)\b`)
)

const pettyHeaders = `(?:csp|content security policy|hsts|strict transport security|x frame options|x content type options|x filter|referrer policy|permissions policy)`

// petty tells whether a flaw is one of those that are always a low by themselves.
func petty(class, name string) bool {
	text := strings.ReplaceAll(normalizeFingerprintToken(class)+"  "+normalizeFingerprintToken(name), "_", " ")
	text = strings.ReplaceAll(text, "x xss protection", "x filter") // the header, not the flaw
	return selfXSSRe.MatchString(text) || pettyRe.MatchString(text) && !notPettyRe.MatchString(text)
}

// variantRe finds the finding that a report names as the one it is a variant of.
var variantRe = regexp.MustCompile(`(?i)\bvariants? of (?:the )?(?:root )?(?:finding(?:_id)?[ =:]*#?|#)(\d+)\b`)

func namedVariant(in db.RecordFindingInput) int64 {
	m := variantRe.FindStringSubmatch(in.Name + "\n" + in.Summary)
	if m == nil {
		return 0
	}
	id, _ := strconv.ParseInt(m[1], 10, 64)
	return id
}

// variantOf is the open finding of this hunt that a report says it is a variant of, in the mode
// Bug hunt. sameFlawAs compares names, and such a name has more words than the first one, so each
// route became a finding.
func (t *ToolSet) variantOf(in db.RecordFindingInput) (findingFingerprintMatch, bool) {
	none := findingFingerprintMatch{}
	id := namedVariant(in)
	if id <= 0 || !bugHunt(t.ts) {
		return none, false
	}
	nodes, err := t.ts.ListByKind(db.KindFinding, 500)
	if err == nil {
		err = t.ts.PopulateFindingTrafficIDs(nodes) // the ids of the findings, which the nodes do not have
	}
	if err != nil {
		slog.Warn("[dedup] the finding that a report is a variant of was not read", "err", err)
		return none, false
	}
	at := slices.IndexFunc(nodes, func(n *db.Node) bool { return n.ID == id })
	if at < 0 { // the agents mostly name the node, and sometimes the finding
		at = slices.IndexFunc(nodes, func(n *db.Node) bool { return n.FindingID == id })
	}
	if at < 0 || nodes[at].FindingID <= 0 {
		return none, false
	}
	n := nodes[at]
	meta, err := t.ts.FindingDedupMetadata([]int64{n.FindingID})
	m, known := meta[n.FindingID]
	if err != nil || !known {
		slog.Warn("[dedup] the state of the finding that a report is a variant of was not read", "finding_id", n.FindingID, "err", err)
		return none, false
	}
	var was struct {
		VulnClass string `json:"vulnclass"`
		Name      string `json:"name"`
		Severity  string `json:"severity"`
		Summary   string `json:"summary"`
		Evidence  struct {
			PoC string `json:"poc"`
		} `json:"evidence"`
	}
	if json.Unmarshal(n.Payload, &was) != nil || isDismissedFindingStatus(m.Status) || isDismissedFindingStatus(findingPayloadStatus(n)) || m.Status == db.FindingFixed || m.Status == db.FindingResolved ||
		!variantJoins(in, db.RecordFindingInput{VulnClass: was.VulnClass, Name: was.Name, Severity: was.Severity, Summary: was.Summary, Evidence: was.Evidence.PoC}) {
		return none, false
	}
	return findingFingerprintMatch{FindingID: n.FindingID, NodeID: n.ID, Fingerprint: variant}, true
}

// variantJoins tells whether a variant goes to the finding it is one of. As in sameFlawAs a worse
// impact, another host, and a bug that each route has for itself stay findings of their own.
func variantJoins(in, was db.RecordFindingInput) bool {
	a, hostsA := flawOf(in.Name)
	b, hostsB := flawOf(was.Name)
	if len(hostsA) == 0 || len(hostsB) == 0 {
		hostsA, hostsB = namedHosts(in.Summary+"\n"+in.Evidence), namedHosts(was.Summary+"\n"+was.Evidence)
	}
	return severityOrder(db.NormalizeSeverity(in.Severity)) <= severityOrder(db.NormalizeSeverity(was.Severity)) && !otherHost(hostsA, hostsB) &&
		!routeBug(in.VulnClass, strings.Join(a, " ")) && !routeBug(was.VulnClass, strings.Join(b, " "))
}

func isLow(severity string) bool {
	return slices.Contains([]string{"low", "info", "informational", "informative", "none"}, db.NormalizeSeverity(severity))
}

// worthSweeping leaves the lows out of the findings whose flaw is looked for on the routes next
// to them. A hunt that was switched to Bug hunt has some.
func (t *ToolSet) worthSweeping(findings []*db.Node) []*db.Node {
	if !slices.ContainsFunc(findings, isLowFinding) || !bugHunt(t.ts) {
		return findings
	}
	return slices.DeleteFunc(slices.Clone(findings), isLowFinding)
}

func isLowFinding(n *db.Node) bool {
	var p struct {
		Severity string `json:"severity"`
	}
	return n != nil && json.Unmarshal(n.Payload, &p) == nil && isLow(p.Severity)
}
