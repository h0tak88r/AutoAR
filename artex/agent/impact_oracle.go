package agent

import (
	"bytes"
	"context"
	"log/slog"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/traffic"
)

// The impact oracle reads the exchanges a report cites and compares them with
// what the claimed vulnerability class needs, in Go, before the finding is
// recorded. It refuses a report only when every cited proof contradicts the
// claim. A claim the proofs neither show nor contradict is recorded with that
// remark as counterevidence. Reports without references, and classes it does not
// know, are left alone.

// FindingExchangeReader is implemented by a FindingRecorder that can read the
// exchanges a report cites. An exchange of another task must be refused.
type FindingExchangeReader interface {
	FindingExchange(ctx context.Context, taskID int64, trafficID string) (traffic.AccessExchange, error)
}

// FindingCallbackReader is implemented by a FindingRecorder that knows which
// out-of-band callbacks a request of the task caused.
type FindingCallbackReader interface {
	FindingCallbacks(ctx context.Context, taskID int64, x traffic.AccessExchange) (int, error)
}

type citedExchange struct {
	role string
	traffic.AccessExchange
	callbacks int        // that this request caused, as far as that is known
	race      *raceBatch // the RaceHTTP call it belongs to, nil when that is not known
}

type impactVerdict struct {
	refuse string // the cited exchanges contradict the claim
	doubt  string // they do not show it
	shown  bool   // they prove it, so that no model has to look
}

var (
	impactRedirectRe  = regexp.MustCompile(` open redirect(?:ion)? | unvalidated (?:url )?redirect | url redirection to untrusted | cwe 601 `)
	impactXSSRe       = regexp.MustCompile(` xss | cross site scripting | cwe 79 `)
	impactStoredXSSRe = regexp.MustCompile(` (?:stored|persistent) `)
	impactAccessRe    = regexp.MustCompile(` idor | bola | bfla | insecure direct object | broken (?:object|function) level | cwe 639 `)
	impactSQLiRe      = regexp.MustCompile(` sql injection | sqli | cwe 0*89 `)
	impactSSTIRe      = regexp.MustCompile(` ssti | template injection | cwe 0*1336 `)
	impactRCERe       = regexp.MustCompile(` rce | cmdi | remote (?:code|command) execution | command injection | os command | code injection | cwe 0*(?:77|78|94) `)
	impactLFIRe       = regexp.MustCompile(` lfi | local file inclusion | (?:path|directory) traversal | arbitrary file read | cwe 0*(?:22|73|98) `)
	impactSSRFRe      = regexp.MustCompile(` ssrf | server side request forgery | cwe 0*918 `)
	impactXXERe       = regexp.MustCompile(` xxe | xml external entit(?:y|ies) | cwe 0*611 `)
	impactJWTRe       = regexp.MustCompile(` jwt | json web token | algorithm confusion | alg none | cwe 0*347 `)
	impactRaceRe      = regexp.MustCompile(` race condition | toctou | limit overrun | double spend | cwe 0*(?:362|367) `)

	// Classes that share their words with one above and show in another way.
	impactNotSQLiRe = regexp.MustCompile(` no sql | mongo\w* `)
	impactNotSSTIRe = regexp.MustCompile(` client side | csti | angular\w* | vue\w* `)
	impactNotRCERe  = regexp.MustCompile(` html | css | javascript | client side | prompt | csv | formula `)
	impactNotLFIRe  = regexp.MustCompile(` (?:writ\w+|upload\w*|overwrit\w+|delet\w+|remov\w+|creat\w+|mov(?:e|es|ing)|extraction|zip slip) `)
	impactNotJWTRe  = regexp.MustCompile(` (?:secret|leak\w*|expos\w*|disclos\w*|expir\w*|storage|stored|lifetime|revo\w+|logout|hard ?coded|url|jku|x5u|jwks|pbes2|dos|denial of service|resource|timing|verbose|error|stack trace) `)

	// Effects that the answer to the request does not have to show.
	impactQuietRe    = regexp.MustCompile(` (?:blind|time|delay\w*|sleep|boolean|second order|stored|out of band|oob|oast|stacked|async\w*|deferred) `)
	impactQuietRCERe = regexp.MustCompile(` (?:upload\w*|web ?shell|deseriali[sz]ation|unseriali[sz]e) `)
	impactMailRe     = regexp.MustCompile(` e?mail\w* `)
	// A page with a script of its own may write the payload into itself.
	impactScriptRe   = regexp.MustCompile(`(?i)<script|<[^>]*\son\w+\s*=|<[^>]*javascript:`)
	impactCallRe     = regexp.MustCompile(`\w+\([^()]*\)|\bon\w+\s*=`)
	impactQuietXSSRe = regexp.MustCompile(` (?:stored|persistent|dom|blind|second order|mutation|mxss|self|client side|postmessage) `)

	impactClientRedirectRe = regexp.MustCompile(`(?i)\blocation\b|http-equiv\s*=\s*["']?refresh|window\.open|\.navigate\b|<script`)
	// Sites of a test, which no application allows as a place to go back to. A name
	// below another site can be that of a customer.
	impactTestHostRe = regexp.MustCompile(`^(?:[\w-]+\.)*(?:evil|attacker|malicious|hacker)\.(?:[a-z]+|example\.(?:com|net|org))$`)
	// Headers that a browser sends with every link. Any other one can say who asks
	// and from where, and be what allows the place.
	impactLinkHeadRe = regexp.MustCompile(`(?i)^\s*(?:host|user-agent|accept(?:-[a-z]+)?|connection|upgrade-insecure-requests|cache-control|pragma|sec-fetch-(?:mode|dest|user)|sec-ch-ua[a-z-]*)\s*$`)
	// A word of a path, unlike the signature or the account that a link can hold there.
	impactPathWordRe  = regexp.MustCompile(`^(?:[A-Za-z]?[a-z._-]{0,14}|v\d+)$`)
	impactLoginPathRe = regexp.MustCompile(`(?i)(?:^|/)(?:log[-_]?[io]n|sign[-_]?in|sso)(?:\.[a-z0-9]+)?(?:/|$)`)
)

const (
	impactPrefix  = "Impact check: "
	impactAdvice  = " Cite the exchange that shows it (roles baseline, proof, verification), or, if the proof is not in the recorded traffic, report without traffic_refs and put it in evidence."
	impactHowPair = " An access control finding needs two exchanges on the same route: what the owner or the entitled account gets, and what the other account, or no account, gets."
)

// checkFindingImpact runs the oracle on the references of a report.
func (t *ToolSet) checkFindingImpact(ctx context.Context, in db.RecordFindingInput, refs []db.TrafficRef) impactVerdict {
	reader, ok := t.findingRecorder.(FindingExchangeReader)
	class, judge := impactClassOf(in)
	if !ok || judge == nil || len(refs) == 0 || len(refs) > maxImpactRefs {
		return impactVerdict{}
	}
	callbacks, _ := t.findingRecorder.(FindingCallbackReader)
	cited, size := make([]citedExchange, 0, len(refs)), 0
	for _, ref := range refs {
		x, err := reader.FindingExchange(ctx, t.taskID, ref.TrafficID)
		if err != nil || !impactReadable(x) {
			// An exchange that cannot be read in full contradicts nothing.
			return impactVerdict{}
		}
		if size += (ImpactExchange{AccessExchange: x}).size(); size > maxImpactBytes {
			return impactVerdict{}
		}
		c := citedExchange{role: ref.Role, AccessExchange: x}
		if callbacks != nil && impactCallbackClasses[class] {
			c.callbacks, _ = callbacks.FindingCallbacks(ctx, t.taskID, x)
		}
		if class == impactClassRace {
			c.race = raceBatches.find(strconv.FormatInt(t.taskID, 10), x.ID)
		}
		cited = append(cited, c)
	}
	v := judge(cited)
	if v.refuse != "" || v.doubt != "" {
		slog.Info("[impact] cited traffic does not carry the claim", "candidate", in.Name, "class", in.VulnClass, "refused", v.refuse != "")
	}
	return v
}

// Names of the judged classes.
const (
	impactClassSQLi = "sqli"
	impactClassSSTI = "ssti"
	impactClassRCE  = "rce"
	impactClassLFI  = "lfi"
	impactClassSSRF = "ssrf"
	impactClassXXE  = "xxe"
	impactClassRace = "race"
)

// impactCallbackClasses are those that a callback shows.
var impactCallbackClasses = map[string]bool{impactClassSQLi: true, impactClassSSTI: true, impactClassRCE: true, impactClassLFI: true, impactClassSSRF: true, impactClassXXE: true}

// impactJudge returns the check of the claimed class. A name that claims two
// classes, a chain for example, is not checked.
func impactJudge(in db.RecordFindingInput) func([]citedExchange) impactVerdict {
	_, judge := impactClassOf(in)
	return judge
}

// impactClassOf returns the claimed class and its check, nothing for a class
// without a check or for a claim of several.
func impactClassOf(in db.RecordFindingInput) (class string, judge func([]citedExchange) impactVerdict) {
	words := func(s string) string { return " " + strings.ReplaceAll(normalizeFingerprintToken(s), "_", " ") + " " }
	claim := words(in.VulnClass + " " + in.Name)
	quiet := impactQuietRe.MatchString(claim)
	type cites = []citedExchange
	type check struct {
		class   string
		byName  bool // also when only the name says the class
		re, not *regexp.Regexp
		judge   func(cites) impactVerdict
	}
	var found []check
	for _, c := range []check{
		{"open_redirect", true, impactRedirectRe, nil, judgeRedirect},
		{"xss", true, impactXSSRe, nil, func(x cites) impactVerdict {
			return judgeXSS(x, impactStoredXSSRe.MatchString(claim), impactQuietXSSRe.MatchString(claim))
		}},
		{"access_control", true, impactAccessRe, nil, judgeAccess},
		{impactClassSQLi, false, impactSQLiRe, impactNotSQLiRe, func(x cites) impactVerdict { return judgeSQLi(x, quiet) }},
		{impactClassSSTI, false, impactSSTIRe, impactNotSSTIRe, func(x cites) impactVerdict { return judgeSSTI(x, quiet || impactMailRe.MatchString(claim)) }},
		{impactClassRCE, false, impactRCERe, impactNotRCERe, func(x cites) impactVerdict {
			return judgeRCE(x, quiet || impactQuietRCERe.MatchString(claim))
		}},
		{impactClassLFI, false, impactLFIRe, impactNotLFIRe, func(x cites) impactVerdict { return judgeLFI(x, quiet) }},
		{impactClassSSRF, false, impactSSRFRe, nil, func(x cites) impactVerdict { return judgeSSRF(x, "server-side request forgery") }},
		{impactClassXXE, false, impactXXERe, nil, func(x cites) impactVerdict { return judgeSSRF(x, "an XML external entity") }},
		{"jwt", false, impactJWTRe, impactNotJWTRe, judgeJWT},
		{impactClassRace, false, impactRaceRe, nil, judgeRace},
	} {
		if c.re.MatchString(claim) && (c.not == nil || !c.not.MatchString(claim)) {
			found = append(found, c)
		}
	}
	if len(found) != 1 {
		return "", nil
	}
	c := found[0]
	if c.byName {
		return c.class, c.judge
	}
	if in.VulnClass != "" && !c.re.MatchString(words(in.VulnClass)) {
		return "", nil // a finding of another class, whose name mentions this one
	}
	return c.class, func(cited cites) impactVerdict {
		v := c.judge(cited)
		if v.refuse != "" {
			// An exchange that is neither a proof nor a baseline can show the effect.
			_, isProof := impactProofMask(cited)
			for i, x := range cited {
				if !isProof[i] && x.role != "baseline" {
					return impactVerdict{doubt: v.refuse}
				}
			}
		}
		return v
	}
}

// impactProofMask returns the exchanges cited to show the vulnerability along
// with a mask indexing into cited. A normal control exchange never proves the
// claim, and supporting exchanges stand in only when no explicit proof exists.
func impactProofMask(cited []citedExchange) ([]citedExchange, []bool) {
	hasExplicit := false
	for _, x := range cited {
		if x.role == "proof" || x.role == "verification" {
			hasExplicit = true
			break
		}
	}
	var proofs []citedExchange
	mask := make([]bool, len(cited))
	for i, x := range cited {
		if hasExplicit {
			if x.role == "proof" || x.role == "verification" {
				proofs = append(proofs, x)
				mask[i] = true
			}
		} else if x.role != "baseline" {
			proofs = append(proofs, x)
			mask[i] = true
		}
	}
	return proofs, mask
}

// impactProofs are the exchanges cited to show the vulnerability. A normal
// control exchange never does, and supporting ones only stand in for proofs
// that were not marked.
func impactProofs(cited []citedExchange) []citedExchange {
	proofs, _ := impactProofMask(cited)
	return proofs
}

func (x citedExchange) header(name string) string {
	for _, h := range x.Answer.Headers {
		if strings.EqualFold(strings.TrimSpace(h.Name), name) {
			return strings.TrimSpace(h.Value)
		}
	}
	return ""
}

func (x citedExchange) redirects() bool {
	return x.Answer.Status >= 300 && x.Answer.Status < 400 && x.Answer.Status != 304
}

func (x citedExchange) empty() bool { return len(bytes.TrimSpace(x.Answer.Body)) == 0 }

// leavesSite reports whether a browser that follows target from page ends on
// another host. What cannot be parsed counts as leaving: it is not judged here.
func leavesSite(page, target string) bool {
	base, err := url.Parse(page)
	if err != nil {
		return true
	}
	// Browsers read a backslash as a slash and drop tabs and line breaks.
	target = strings.NewReplacer("\\", "/", "\t", "", "\r", "", "\n", "").Replace(strings.TrimSpace(target))
	if strings.HasPrefix(target, "//") {
		target = "//" + strings.TrimLeft(target, "/")
	}
	u, err := base.Parse(target)
	if err != nil {
		return true
	}
	// javascript:, data:, https:host and the like have no host and leave too.
	return !strings.EqualFold(strings.TrimSuffix(u.Hostname(), "."), strings.TrimSuffix(base.Hostname(), "."))
}

// redirectHost returns the host that an answer redirects to.
func (x citedExchange) redirectHost() string {
	u, err := url.Parse(x.header("Location"))
	if err != nil || !x.redirects() {
		return ""
	}
	return strings.ToLower(u.Hostname())
}

// opensRedirect reports a redirect to a site of a test, for a request that says
// nothing but this address. Any other host can be one that the application allows,
// or one that it always redirects to, and a signature, a client or an account in
// the request can be what allows this one.
func (x citedExchange) opensRedirect() bool {
	host := x.redirectHost()
	page, err := url.Parse(x.URL)
	if err != nil || !impactTestHostRe.MatchString(host) ||
		slices.ContainsFunc(x.Headers, func(h traffic.HARHeader) bool { return !impactLinkHeadRe.MatchString(h.Name) }) {
		return false
	}
	to, _ := db.RootDomain(host)
	if from, _ := db.RootDomain(page.Hostname()); from == to {
		return false
	}
	values, _ := traffic.RequestValues(x.AccessExchange)
	named := false
	for _, v := range values {
		if v.InHead() {
			continue
		}
		u, err := url.Parse(strings.ReplaceAll(v.Value, "\\", "/"))
		if err == nil && strings.EqualFold(u.Hostname(), host) {
			named = true
		} else if v.Place != traffic.ProbeInPath || !impactPathWordRe.MatchString(v.Value) {
			return false
		}
	}
	return named
}

func judgeRedirect(cited []citedExchange) impactVerdict {
	open, left := false, false
	proofs := impactProofs(cited)
	for _, x := range proofs {
		location := x.header("Location")
		switch {
		case x.redirects() && location != "" && leavesSite(x.URL, location):
			if x.opensRedirect() && !slices.ContainsFunc(cited, func(y citedExchange) bool {
				return y.role == "baseline" && y.redirectHost() == x.redirectHost()
			}) {
				return impactVerdict{shown: true}
			}
			left = true
		case x.header("Refresh") != "":
			left = true
		case x.redirects() && location != "": // a browser does not render its body
		case impactClientRedirectRe.Match(x.Answer.Body):
			left = true // a redirect made by the page is not visible here
		case x.Answer.Status < 300 && !x.empty():
			open = true
		}
	}
	switch {
	case left:
		return impactVerdict{}
	case len(proofs) == 0:
		return impactVerdict{doubt: "an open redirect is claimed, and only a baseline exchange is cited."}
	case open:
		return impactVerdict{doubt: "no cited exchange redirects to another host, neither with a Location header nor in the page."}
	}
	return impactVerdict{refuse: "an open redirect is claimed, but no cited exchange answers with a redirect to another host: " + impactStatuses(proofs) + "."}
}

// What a browser makes of an answer.
const (
	shownAsPage  = "page"  // it runs the scripts of it
	shownAsText  = "text"  // it never does
	shownAsOther = "other" // a script, a document or a download
)

// shownAs reads the media type. Without a usable one a browser looks at the
// content, and with two it can take either.
func (x citedExchange) shownAs() string {
	var types []string
	for _, h := range x.Answer.Headers {
		if strings.EqualFold(strings.TrimSpace(h.Name), "Content-Type") {
			mediaType, _, _ := strings.Cut(h.Value, ";")
			types = append(types, strings.ToLower(strings.TrimSpace(mediaType)))
		}
	}
	if len(types) != 1 {
		return shownAsPage
	}
	switch t := types[0]; {
	case !strings.Contains(t, "/"), t == "*/*", strings.HasSuffix(t, "/unknown"),
		t == "text/html", t == "text/xml", t == "application/xml", strings.HasSuffix(t, "+xml"):
		return shownAsPage
	case t == "application/json", t == "text/json", strings.HasSuffix(t, "+json"),
		t == "text/plain", t == "text/csv", t == "text/css", strings.HasPrefix(t, "image/"):
		return shownAsText
	}
	return shownAsOther
}

const maxImpactCalls = 16 // of a value, that are looked for

// markupEcho says how a page repeats the markup that its own request sends:
// traffic.EchoText or traffic.EchoActive when all of it comes back encoded, ""
// in every other case.
func (x citedExchange) markupEcho() string {
	values, complete := traffic.RequestValues(x.AccessExchange)
	if !complete {
		return ""
	}
	echo := ""
	for _, v := range values {
		if !strings.Contains(v.Value, "<") {
			if !v.InHead() && (strings.ContainsAny(v.Value, "\"'`") || strings.Contains(strings.ToLower(v.Value), "javascript:")) {
				return "" // a payload that needs no tag
			}
			continue
		}
		// A filter can take the payload apart and leave what runs beside the echo.
		rest := traffic.RedactProbeSecret(string(x.Answer.Body), v.Value, "\n")
		calls := impactCallRe.FindAllString(v.Value, maxImpactCalls)
		left := len(calls) == maxImpactCalls || slices.ContainsFunc(calls, func(call string) bool { return strings.Contains(rest, call) })
		switch e := traffic.MarkupEcho(x.Answer, v.Value); {
		case left, e != traffic.EchoText && e != traffic.EchoActive:
			return ""
		case echo != traffic.EchoActive:
			echo = e
		}
	}
	return echo
}

func (x citedExchange) sendsMarkup() bool {
	values, _ := traffic.RequestValues(x.AccessExchange)
	return slices.ContainsFunc(values, func(v traffic.RequestValue) bool { return strings.Contains(v.Value, "<") })
}

// judgeXSS checks a claim of cross-site scripting. quiet is a claim whose
// payload runs elsewhere than in the answer to the request that carries it.
func judgeXSS(cited []citedExchange, stored, quiet bool) impactVerdict {
	proofs, isProof := impactProofMask(cited)
	otherPage, otherProofPage := false, false
	for i, x := range cited {
		if !isProof[i] && !x.empty() && x.shownAs() != shownAsText { // a script can write the payload too
			otherPage = true
			otherProofPage = otherProofPage || x.role != "baseline"
		}
	}
	followed, scripted := false, false
	kinds, echoes := map[string]int{}, map[string]int{}
	for _, x := range proofs {
		switch {
		case x.empty():
		case x.redirects() && x.header("Location") != "":
			followed = true
		default:
			kind := x.shownAs()
			kinds[kind]++
			// The payload of another request, or one that is kept, can run on
			// another page, whatever the name of the finding says.
			quiet = quiet || x.Method != "GET" || kind == shownAsText && !x.sendsMarkup()
			if kind == shownAsPage {
				echoes[x.markupEcho()]++
				scripted = scripted || impactScriptRe.Match(x.Answer.Body)
			}
		}
	}
	switch {
	case kinds[shownAsPage] > 0:
		switch {
		case echoes[""] > 0:
			return impactVerdict{}
		case echoes[traffic.EchoActive] > 0 || quiet || otherProofPage || scripted || kinds[shownAsOther] > 0:
			return impactVerdict{doubt: "every cited page encodes the markup that its request sends. Cite the page where the payload comes back as markup, or the one where it runs."}
		}
		return impactVerdict{refuse: "cross-site scripting is claimed, but every cited page encodes the markup of its request and shows it as plain text: " + impactStatuses(proofs) + "."}
	case kinds[shownAsText] > 0 && kinds[shownAsOther] == 0 && !quiet && !otherPage:
		return impactVerdict{refuse: "cross-site scripting is claimed, but every cited answer has a media type, such as JSON or plain text, that a browser does not run as a page: " + impactStatuses(proofs) + ". If a page of the site writes this answer into itself, cite that page too."}
	case len(kinds) > 0:
		return impactVerdict{doubt: "no answer cited as proof has the media type of a page that runs scripts. Cite the page that renders the payload."}
	}
	switch {
	case len(proofs) == 0:
		return impactVerdict{doubt: "cross-site scripting is claimed, and only a baseline exchange is cited."}
	case followed:
		return impactVerdict{doubt: "the only cited page with a body is a redirect, which a browser follows without rendering it."}
	case stored:
		return impactVerdict{doubt: "stored cross-site scripting is claimed, and every cited answer has an empty body; the page that renders the payload is not cited."}
	}
	return impactVerdict{refuse: "cross-site scripting is claimed, but every cited answer has an empty body, so no page could run the payload: " + impactStatuses(proofs) + "."}
}

func judgeAccess(cited []citedExchange) impactVerdict {
	proofs, isProof := impactProofMask(cited)
	if len(proofs) == 0 {
		return impactVerdict{doubt: "missing access control is claimed, and only a baseline exchange is cited." + impactHowPair}
	}
	denied := make([]bool, len(cited))
	refused := true
	for i, x := range cited {
		if isProof[i] {
			denied[i] = x.deniedAgainst(cited)
			refused = refused && denied[i]
		}
	}
	if refused {
		return impactVerdict{refuse: "missing access control is claimed, but the target refused every request cited as proof: " + impactStatuses(proofs) + "."}
	}
	reason, much := "", costly(cited)
	for i, a := range cited {
		for j, b := range cited[:i] {
			if !((isProof[i] && !denied[i]) || (isProof[j] && !denied[j])) || !differentialPair(a, b) {
				continue
			}
			if much {
				return impactVerdict{}
			}
			owner, other := a, b
			if isProof[i] {
				owner, other = b, a
			}
			if reason = accessPair(owner, other, cited, isProof); reason == "" {
				return impactVerdict{}
			}
		}
	}
	if reason != "" {
		return impactVerdict{doubt: reason}
	}
	return impactVerdict{doubt: "the cited exchanges hold no pair to compare." + impactHowPair}
}

// accessPair compares the answers that two accounts get for one request, and says
// why they do not show a gap. Two objects, a request that changes something and an
// answer that is not a 2xx are not compared. Nor does it call a gap proven: whether
// the second account may read the data is not visible here.
func accessPair(owner, other citedExchange, cited []citedExchange, isProof []bool) (doubt string) {
	same := func(x citedExchange) bool {
		return x.Method == owner.Method && x.URL == owner.URL && bytes.Equal(x.Body, owner.Body) && x.succeeded()
	}
	if owner.Method != "GET" || !same(owner) || !same(other) {
		return ""
	}
	_, object := traffic.AccessRoute(owner.URL)
	compare := func(a, b citedExchange) traffic.AccessDelta {
		return traffic.CompareAccess(a.Method, object, a.Answer, a.Answer, b.Answer)
	}
	d := compare(owner, other)
	if d.Outcome == "denied" {
		return other.ID + " refuses the access in its text, although its status is a " + strconv.Itoa(other.Answer.Status) + "." + impactHowPair
	}
	if d.SamePercent == 0 && (d.Reason == "other_content" || d.Reason == "same_fields_other_values") {
		return owner.ID + " and " + other.ID + " are the same request from two accounts, and their answers have nothing in common: the second account may have got its own or public data. Cite the answer that holds the data of the other account."
	}
	for i, x := range cited {
		if credentials, _ := traffic.SplitAccessHeaders(x.Headers); !isProof[i] && len(credentials) == 0 && same(x) && compare(other, x).Outcome == "same" {
			return other.ID + " is what " + x.ID + " gets without an account, so the data may be public. Cite an answer that a request without an account does not get."
		}
	}
	return ""
}

// deniedAgainst reports an answer that denies access without disclosing a
// non-denied counterpart's content on the same route: 401, 403, or a redirect
// to a login page.
func (x citedExchange) deniedAgainst(cited []citedExchange) bool {
	if x.redirects() {
		u, err := url.Parse(x.header("Location"))
		return err == nil && impactLoginPathRe.MatchString(u.Path) && !impactLoginPathRe.MatchString(x.path())
	}
	if x.Answer.Status != 401 && x.Answer.Status != 403 {
		return false
	}
	if x.empty() {
		return true
	}
	for _, other := range cited {
		if other.Answer.Status < 200 || other.Answer.Status >= 300 || other.empty() {
			continue
		}
		if differentialPair(x, other) && disclosesSameContent(other, x) {
			return false
		}
	}
	return true
}

func disclosesSameContent(owner, got citedExchange) bool {
	ownerBody := bytes.TrimSpace(owner.Answer.Body)
	gotBody := bytes.TrimSpace(got.Answer.Body)
	if len(ownerBody) == 0 || len(gotBody) == 0 {
		return false
	}
	if bytes.Equal(ownerBody, gotBody) {
		return true
	}
	if len(ownerBody) >= 16 && bytes.Contains(gotBody, ownerBody) {
		return true
	}
	probe := got.Answer
	probe.Status = 200
	return traffic.CompareAccess(owner.Method, true, owner.Answer, owner.Answer, probe).Outcome == "same"
}

func (x citedExchange) path() string {
	u, err := url.Parse(x.URL)
	if err != nil {
		return ""
	}
	return u.Path
}

// differentialPair reports two exchanges on one route that differ in the
// account that asks or in the object asked for.
func differentialPair(a, b citedExchange) bool {
	routeA, _ := traffic.AccessRoute(a.URL)
	routeB, _ := traffic.AccessRoute(b.URL)
	if traffic.AccessOrigin(a.URL) != traffic.AccessOrigin(b.URL) || routeA != routeB {
		return false
	}
	if a.URL != b.URL || !bytes.Equal(a.Body, b.Body) {
		return true
	}
	credentialsA, _ := traffic.SplitAccessHeaders(a.Headers)
	credentialsB, _ := traffic.SplitAccessHeaders(b.Headers)
	return !traffic.SameAccessAccount(credentialsA, credentialsB)
}

func impactStatuses(cited []citedExchange) string {
	out := make([]string, 0, len(cited))
	for _, x := range cited {
		s := x.ID + " is a " + strconv.Itoa(x.Answer.Status)
		if x.empty() {
			s += " with an empty body"
		}
		out = append(out, s)
	}
	return strings.Join(out, ", ")
}
