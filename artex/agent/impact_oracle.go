package agent

import (
	"bytes"
	"context"
	"log/slog"
	"net/url"
	"regexp"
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

type citedExchange struct {
	role string
	traffic.AccessExchange
}

type impactVerdict struct {
	refuse string // the cited exchanges contradict the claim
	doubt  string // they do not show it
}

var (
	impactRedirectRe  = regexp.MustCompile(` open redirect(?:ion)? | unvalidated (?:url )?redirect | url redirection to untrusted | cwe 601 `)
	impactXSSRe       = regexp.MustCompile(` xss | cross site scripting | cwe 79 `)
	impactStoredXSSRe = regexp.MustCompile(` (?:stored|persistent) `)
	impactAccessRe    = regexp.MustCompile(` idor | bola | bfla | insecure direct object | broken (?:object|function) level | cwe 639 `)

	impactClientRedirectRe = regexp.MustCompile(`(?i)\blocation\b|http-equiv\s*=\s*["']?refresh|window\.open|\.navigate\b|<script`)
	impactLoginPathRe      = regexp.MustCompile(`(?i)(?:^|/)(?:log[-_]?[io]n|sign[-_]?in|sso)(?:\.[a-z0-9]+)?(?:/|$)`)
)

const (
	impactPrefix  = "Impact check: "
	impactAdvice  = " Cite the exchange that shows it (roles baseline, proof, verification), or, if the proof is not in the recorded traffic, report without traffic_refs and put it in evidence."
	impactHowPair = " An access control finding needs two exchanges on the same route: what the owner or the entitled account gets, and what the other account, or no account, gets."
)

// checkFindingImpact runs the oracle on the references of a report.
func (t *ToolSet) checkFindingImpact(ctx context.Context, in db.RecordFindingInput, refs []db.TrafficRef) impactVerdict {
	reader, ok := t.findingRecorder.(FindingExchangeReader)
	judge := impactJudge(in)
	if !ok || judge == nil || len(refs) == 0 {
		return impactVerdict{}
	}
	cited := make([]citedExchange, 0, len(refs))
	for _, ref := range refs {
		x, err := reader.FindingExchange(ctx, t.taskID, ref.TrafficID)
		if err != nil || !x.Answer.Whole || x.Answer.Status == 0 {
			// An exchange that cannot be read in full contradicts nothing.
			return impactVerdict{}
		}
		cited = append(cited, citedExchange{ref.Role, x})
	}
	v := judge(cited)
	if v != (impactVerdict{}) {
		slog.Info("[impact] cited traffic does not carry the claim", "candidate", in.Name, "class", in.VulnClass, "refused", v.refuse != "")
	}
	return v
}

// impactJudge returns the check of the claimed class. A name that claims two
// classes, a chain for example, is not checked.
func impactJudge(in db.RecordFindingInput) func([]citedExchange) impactVerdict {
	claim := " " + strings.ReplaceAll(normalizeFingerprintToken(in.VulnClass+" "+in.Name), "_", " ") + " "
	storedXSS := impactStoredXSSRe.MatchString(claim)
	var found []func([]citedExchange) impactVerdict
	for _, c := range []struct {
		re    *regexp.Regexp
		judge func([]citedExchange) impactVerdict
	}{
		{impactRedirectRe, judgeRedirect},
		{impactXSSRe, func(cited []citedExchange) impactVerdict { return judgeXSS(cited, storedXSS) }},
		{impactAccessRe, judgeAccess},
	} {
		if c.re.MatchString(claim) {
			found = append(found, c.judge)
		}
	}
	if len(found) != 1 {
		return nil
	}
	return found[0]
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

func judgeRedirect(cited []citedExchange) impactVerdict {
	open := false
	proofs := impactProofs(cited)
	for _, x := range proofs {
		location := x.header("Location")
		switch {
		case x.redirects() && location != "" && leavesSite(x.URL, location), x.header("Refresh") != "":
			return impactVerdict{}
		case x.redirects() && location != "": // a browser does not render its body
		case impactClientRedirectRe.Match(x.Answer.Body):
			return impactVerdict{} // a redirect made by the page is not visible here
		case x.Answer.Status < 300 && !x.empty():
			open = true
		}
	}
	switch {
	case len(proofs) == 0:
		return impactVerdict{doubt: "an open redirect is claimed, and only a baseline exchange is cited."}
	case open:
		return impactVerdict{doubt: "no cited exchange redirects to another host, neither with a Location header nor in the page."}
	}
	return impactVerdict{refuse: "an open redirect is claimed, but no cited exchange answers with a redirect to another host: " + impactStatuses(proofs) + "."}
}

func judgeXSS(cited []citedExchange, stored bool) impactVerdict {
	rendered, followed := false, false
	proofs := impactProofs(cited)
	for _, x := range proofs {
		switch {
		case x.empty():
		case x.redirects() && x.header("Location") != "":
			followed = true
		default:
			rendered = true
		}
	}
	switch {
	case rendered:
		return impactVerdict{}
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
	for i, a := range cited {
		for j, b := range cited[:i] {
			if ((isProof[i] && !denied[i]) || (isProof[j] && !denied[j])) && differentialPair(a, b) {
				return impactVerdict{}
			}
		}
	}
	return impactVerdict{doubt: "the cited exchanges hold no pair to compare." + impactHowPair}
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
