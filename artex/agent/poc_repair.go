package agent

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/egress"
	"github.com/Autumn-27/artex/traffic"
)

// A confirmation often fails for a reason that has nothing to do with the claim:
// the session ended, a form token changed, a filter answered. When the impact
// oracle refuses or doubts a report, or the evidence check of its saved report
// fails, the exchange cited as proof is compared in Go with a normal answer of the
// same route, and the worker gets one cause and what differs, instead of the bare
// refusal. The number of such answers is bounded for each claim and each run of an
// intent. Nothing here sends a request, calls a model, stops a run or changes what
// the oracle decides.

// PocRepairStepsEnv is the number of repair contexts for one claim, 0 = off.
const (
	PocRepairStepsEnv = "ARTEX_POC_REPAIR_STEPS"

	maxPocRepairSteps = 4
	// pocRepairClaims times the steps of one claim is the limit of a whole intent.
	pocRepairClaims = 3
)

const (
	causeAuthStale  = "AUTH_STALE"
	causeCSRFDrift  = "CSRF_DRIFT"
	causeWAFBlock   = "WAF_BLOCK"
	causeSchema     = "SCHEMA_REJECT"
	causeSanitized  = "SANITIZED_REFLECTION"
	causeSemantic   = "SEMANTIC_MISS"
	repairMask      = "[redacted]"
	repairSecretMin = 4   // a shorter value is masked in its own field only
	repairSecrets   = 256 // more of them: no context, rather than one left in it

	repairContextMax = 4 << 10 // bytes of the whole context
	repairHeadMax    = 900
	repairBodyMax    = 800
	repairLinesMax   = 600
	repairFactsMax   = 500
	repairReadMax    = 16 << 10 // of the changed lines, before they are masked
	repairFieldsMax  = 64       // values of a request that are compared
	repairNamesMax   = 8
)

var pocRepairNext = map[string]string{
	causeAuthStale: "The target did not accept the session of this request, so the answer says nothing about the claim. Take a fresh session of the same account (list_task_credentials) and send the same request again.",
	causeCSRFDrift: "The target refused the anti-forgery token, not the claim. Load the form again in the same session, use its new token and send the same request again.",
	causeWAFBlock:  "A filter answered, not the application. Record which layer answered (RawHTTP waf_differential shows it) and what that means for the claim.",
	causeSchema:    "The endpoint refused the form of the request before the claim was tested. Start from a request that the endpoint accepts and correct the refused fields.",
	causeSanitized: "The value came back changed: char_transforms says what became of each character (kept = it stands somewhere as sent). Decide whether the claim still holds in the context where the value lands; if it does not, record the negative result.",
	causeSemantic:  "The target gave its normal answer, so the claimed behaviour is not there. Stop here: do not repeat this check. Record the negative result with what was tested and finish what is left of your intent; the planner decides on other directions.",
}

var (
	pocRepairLimited = &pocRepair{Next: "The host is limiting or challenging this client, so this answer says nothing about the claim. Wait as long as the target asks before the next request to it."}
	pocRepairOver    = &pocRepair{Next: "No further repair context for this claim: the target gave its normal answer to an earlier proof of it. Record the negative result with what was tested and finish what is left of your intent."}
	pocRepairSpent   = &pocRepair{Next: "No further repair context for this claim: its steps are used up. If the claim could not be tested, record a fact with outcome blocked or incomplete and what stood in the way; use negative only when the target answered and the behaviour was absent."}
)

// pocRepair is the context a worker gets. The texts of the target stand in
// failed_request and response_diff only.
type pocRepair struct {
	FailedRequest  string          `json:"failed_request,omitempty"`
	ResponseDiff   string          `json:"response_diff,omitempty"`
	Cause          string          `json:"cause,omitempty"`
	CharTransforms []charTransform `json:"char_transforms,omitempty"`
	Next           string          `json:"next"`
	Step           string          `json:"step,omitempty"`
}

// refusal is the context as the end of a refused report, "" without one.
func (p *pocRepair) refusal() string {
	if p == nil {
		return ""
	}
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(p) // plain strings
	return "\nrepair: " + strings.TrimSpace(b.String())
}

func (p *pocRepair) size() int {
	raw, _ := json.Marshal(p)
	return len(raw)
}

// PocRepairs counts the repair contexts of one run of an intent, over the reruns
// after a model error. The evidence check runs in another conversation, so it is
// locked.
type PocRepairs struct {
	limit int

	mu     sync.Mutex
	used   int
	claims map[string]*repairClaim
}

type repairClaim struct {
	steps int
	over  bool
	told  map[string]*pocRepair // by failed exchange: the same one gets the same text
}

type pocRepairsKey struct{}

func pocRepairSteps() int {
	n, err := strconv.Atoi(strings.TrimSpace(os.Getenv(PocRepairStepsEnv)))
	if err != nil || n < 0 {
		return maxPocRepairSteps
	}
	return min(n, maxPocRepairSteps)
}

// WithPocRepairs turns the repair contexts on for a run and returns their counter,
// nil when they are switched off. A run without the counter gets none.
func WithPocRepairs(ctx context.Context) (context.Context, *PocRepairs) {
	limit := pocRepairSteps()
	if limit == 0 {
		return ctx, nil
	}
	r := &PocRepairs{limit: limit, claims: map[string]*repairClaim{}}
	return context.WithValue(ctx, pocRepairsKey{}, r), r
}

// known returns what is said about a failed exchange without looking at it: the
// text it got before, or that the claim gets no more. nil = it has to be compared.
func (r *PocRepairs) known(claim, exchange string) *pocRepair {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.knownLocked(claim, exchange)
}

func (r *PocRepairs) knownLocked(claim, exchange string) *pocRepair {
	c := r.claims[claim]
	switch {
	case c != nil && c.told[exchange] != nil:
		return c.told[exchange]
	case c != nil && c.over:
		return pocRepairOver
	case r.used >= pocRepairClaims*r.limit || c != nil && c.steps >= r.limit:
		return pocRepairSpent
	}
	return nil
}

// take uses one step for p. fresh is false when another call was first.
func (r *PocRepairs) take(claim, exchange string, p *pocRepair) (out *pocRepair, fresh bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if known := r.knownLocked(claim, exchange); known != nil {
		return known, false
	}
	c := r.claims[claim]
	if c == nil {
		c = &repairClaim{told: map[string]*pocRepair{}}
		r.claims[claim] = c
	}
	c.steps++
	r.used++
	c.over = p.Cause == causeSemantic
	p.Step = fmt.Sprintf("%d/%d", c.steps, r.limit)
	c.told[exchange] = p
	return p, true
}

// RepairReader reads the exchanges of a task for a repair context.
type RepairReader interface {
	FindingExchangeReader
	RepairBaseline(ctx context.Context, taskID int64, failed traffic.AccessExchange) (traffic.AccessExchange, bool, error)
}

// pocRepair explains a report that the oracle refused or doubted, nil when there
// is nothing to say.
func (t *ToolSet) pocRepair(ctx context.Context, in db.RecordFindingInput, refs []db.TrafficRef, verdict impactVerdict) *pocRepair {
	repairs, _ := ctx.Value(pocRepairsKey{}).(*PocRepairs)
	reader, ok := t.findingRecorder.(RepairReader)
	if repairs == nil || !ok || verdict.refuse == "" && verdict.doubt == "" {
		return nil
	}
	p, _ := repairs.explain(ctx, reader, t.taskID, in, refs)
	return p
}

// ExplainReport returns the text for the worker whose finding failed the evidence
// check of its report, "" when there is nothing new to say. It holds no text of the
// target. refuted says that the check read the proof itself and refused it. After any
// other failure, such as a quote that the reporter copied wrong, the impact oracle has to
// doubt the proof first.
func (r *PocRepairs) ExplainReport(ctx context.Context, store interface {
	FindingRecorder
	RepairReader
}, finding *db.DBFinding, nodeID int64, bound *db.FindingTraffic, refuted bool) string {
	if finding.TaskID == nil {
		return ""
	}
	refs := make([]db.TrafficRef, 0, len(bound.Bindings))
	for _, b := range bound.Bindings {
		refs = append(refs, db.TrafficRef{TrafficID: b.Snapshot.SourceTrafficID, Role: b.Role})
	}
	in := db.RecordFindingInput{VulnClass: finding.VulnClass, Name: finding.Name}
	if !refuted {
		verdict := (&ToolSet{taskID: *finding.TaskID, findingRecorder: store}).checkFindingImpact(ctx, in, refs)
		if verdict.refuse == "" && verdict.doubt == "" {
			return ""
		}
	}
	p, fresh := r.explain(ctx, store, *finding.TaskID, in, refs)
	if !fresh {
		return ""
	}
	text := fmt.Sprintf("Automatic evidence check, not the planner: the exchange bound to your finding (node %d) does not show the claim; the finding stays registered. Cause: %s.", nodeID, p.Cause)
	if len(p.CharTransforms) > 0 {
		rows := make([]string, len(p.CharTransforms))
		for i, row := range p.CharTransforms {
			rows[i] = row.Char + " " + row.Result
		}
		text += " Characters of the sent value in the answer: " + strings.Join(rows, "; ") + "."
	}
	return text + " " + p.Next + " Repair step " + p.Step + "."
}

// explain compares the exchange cited as proof with a normal one. fresh says that
// the text is new and used a step.
func (r *PocRepairs) explain(ctx context.Context, reader RepairReader, taskID int64, in db.RecordFindingInput, refs []db.TrafficRef) (p *pocRepair, fresh bool) {
	proof, baseline := repairRefs(refs)
	if proof == "" {
		return nil, false
	}
	failed, err := reader.FindingExchange(ctx, taskID, proof)
	if err != nil || !failed.Answer.Whole {
		return nil, false
	}
	kind := repairKindOf(in)
	route, _ := traffic.AccessRoute(failed.URL)
	claim := strings.Join([]string{string(kind), normalizeFingerprintToken(in.VulnClass), traffic.AccessOrigin(failed.URL), route}, "\x00")
	if p := r.known(claim, failed.ID); p != nil {
		return p, false
	}
	header := make(http.Header)
	for _, h := range failed.Answer.Headers {
		header.Add(h.Name, h.Value)
	}
	if egress.RateLimited(failed.Answer.Status, header, failed.Answer.Body) {
		return pocRepairLimited, false
	}
	c := repairCase{kind: kind, failed: failed}
	if x, err := reader.FindingExchange(ctx, taskID, baseline); err == nil && c.comparable(x) {
		c.base = &x
	} else if x, ok, err := reader.RepairBaseline(ctx, taskID, failed); err != nil {
		slog.Warn("[repair] cannot look for a baseline", "task", taskID, "err", err)
	} else if ok && !slices.ContainsFunc(refs, func(ref db.TrafficRef) bool { return ref.TrafficID == x.ID && ref.Role != "baseline" }) {
		c.base = &x // no other proof of the claim
	}
	if p = c.context(); p == nil {
		return nil, false
	}
	return r.take(claim, failed.ID, p)
}

// repairRefs returns the exchange a report rests on and the one cited to compare
// it with. Several proofs are usually attempts in their order: the last one counts.
func repairRefs(refs []db.TrafficRef) (proof, baseline string) {
	other := ""
	for _, ref := range refs {
		switch ref.Role {
		case "proof", "verification":
			proof = ref.TrafficID
		case "baseline":
			baseline = ref.TrafficID
		default:
			other = ref.TrafficID
		}
	}
	return cmp.Or(proof, other), baseline
}

// repairKind is the claimed class as far as the comparison depends on it. Any
// other class is its own name.
type repairKind string

const (
	repairRedirect repairKind = "redirect"
	repairXSS      repairKind = "xss"
	repairAccess   repairKind = "access"
	repairCSRF     repairKind = "csrf"
	repairAnswer   repairKind = "answer" // the effect stands in the answer to the request itself
	repairLater    repairKind = "later"  // it shows in another page, in time or elsewhere
)

var (
	repairCSRFRe   = regexp.MustCompile(` csrf | xsrf | cross site request forgery | cwe 352 `)
	repairAnswerRe = regexp.MustCompile(` ssti | template injection | cwe 1336 | lfi | (?:path|directory) traversal | file (?:inclusion|read) | cwe (?:22|98) `)
	repairLaterRe  = regexp.MustCompile(` (?:stored|persistent|blind|dom|second order|time|timing) `)
)

func repairKindOf(in db.RecordFindingInput) repairKind {
	claim := " " + strings.ReplaceAll(normalizeFingerprintToken(in.VulnClass+" "+in.Name), "_", " ") + " "
	switch {
	case repairCSRFRe.MatchString(claim):
		return repairCSRF
	case impactAccessRe.MatchString(claim):
		return repairAccess
	case repairLaterRe.MatchString(claim):
		return repairLater
	case impactRedirectRe.MatchString(claim):
		return repairRedirect
	case impactXSSRe.MatchString(claim):
		return repairXSS
	case repairAnswerRe.MatchString(claim):
		return repairAnswer
	}
	return repairKind(normalizeFingerprintToken(in.VulnClass))
}

// repairCase is a failed exchange and the normal one it is compared with, nil when
// there is none.
type repairCase struct {
	kind   repairKind
	failed traffic.AccessExchange
	base   *traffic.AccessExchange

	refused []string // fields that the answer names, for SCHEMA_REJECT
	rows    []charTransform
}

// comparable reports whether a cited baseline shows the normal answer of the route.
func (c *repairCase) comparable(x traffic.AccessExchange) bool {
	was, _ := traffic.AccessRoute(x.URL)
	route, _ := traffic.AccessRoute(c.failed.URL)
	return x.ID != c.failed.ID && x.Method == c.failed.Method && was == route &&
		traffic.AccessOrigin(x.URL) == traffic.AccessOrigin(c.failed.URL) &&
		x.Answer.Whole && x.Answer.Status >= 200 && x.Answer.Status < 400 && !traffic.LoginRedirect(x.URL, x.Answer)
}

// cause names why the proof failed, "" when the exchanges do not tell. The first
// match wins: a refused session or token explains what a filter or a validation
// would only repeat.
func (c *repairCase) cause() string {
	a := c.failed.Answer
	sent := traffic.SentValues(c.failed)
	changed := c.changed(sent)
	account, _ := traffic.SplitAccessHeaders(c.failed.Headers)
	sameAccount := false
	if c.base != nil {
		normal, _ := traffic.SplitAccessHeaders(c.base.Headers)
		sameAccount = traffic.SameAccessAccount(account, normal)
	}
	reads := c.failed.Method == http.MethodGet || c.failed.Method == http.MethodHead
	// A login that fails says nothing about a session, and the refusal of an anonymous
	// request to a protected object is what the claim denies.
	if !traffic.LoginRoute(c.failed.URL) && !slices.ContainsFunc(sent, traffic.SentValue.Password) && (c.kind != repairAccess || len(account) > 0) {
		asks := traffic.AsksForLogin(a)
		if c.base != nil {
			asks = asks && !traffic.AsksForLogin(c.base.Answer)
		} else {
			asks = asks && a.Status == http.StatusForbidden
		}
		// A form can also lead to the login page because it worked.
		sentAway := traffic.LoginRedirect(c.failed.URL, a) && (reads || c.base != nil)
		// To send the account that reads its own object away from another one can be the
		// answer to the claim, a login form in its place cannot.
		foreign := c.kind == repairAccess && sameAccount && len(changed) > 0
		if !foreign && (a.Status == http.StatusUnauthorized || sentAway) || asks {
			return causeAuthStale
		}
	}
	if c.tokenRefused(sent, reads) {
		if c.kind == repairCSRF {
			return "" // the protection the claim denies
		}
		return causeCSRFDrift
	}
	if a.Status == http.StatusForbidden && sameAccount && len(account) > 0 && len(changed) == 0 && !c.leftOut(sent) {
		return causeAuthStale // the request this account was allowed to send before
	}
	// A 403 alone is no filter: it needs a payload, and the same account was
	// answered without it, or the page says so.
	var normal traffic.AccessAnswer
	if c.base != nil {
		normal = c.base.Answer
	}
	answer := a
	if !sameAccount {
		normal.Status, answer.Status = 0, 0
	}
	if slices.ContainsFunc(changed, func(v traffic.SentValue) bool { return traffic.LooksLikePayload(v.Value) }) && traffic.ProbeBlocked(normal, answer) {
		return causeWAFBlock
	}
	if c.schemaRefused(sent) {
		return causeSchema
	}
	if c.kind == repairAccess {
		return "" // who may read an object is not told by its characters
	}
	seen := map[reflection]bool{}
	for _, v := range changed {
		if v.In == traffic.SentInFile {
			seen[reflectUnknown] = true
			continue
		}
		rows, state := c.reflected(v)
		if c.rows == nil {
			c.rows = rows
		}
		seen[state] = true
	}
	switch {
	case seen[reflectRaw]:
	case c.rows != nil:
		return causeSanitized
	}
	if c.missing(changed, seen) {
		return causeSemantic
	}
	return ""
}

// changed returns the values that tell the failed request from the normal one. What
// differs anyway counts only when it looks like a payload: every value without a normal
// request, a header, and a field with the name of a credential.
func (c *repairCase) changed(sent []traffic.SentValue) []traffic.SentValue {
	normal := map[traffic.SentValue]bool{}
	if c.base != nil {
		for _, v := range traffic.SentValues(*c.base) {
			normal[v] = true
		}
	}
	var out []traffic.SentValue
	for _, v := range sent {
		differs := c.base == nil || v.In == traffic.ProbeInHeader || v.Secret && v.In != traffic.ProbeInPath
		if normal[v] || v.Secret && v.In == traffic.ProbeInHeader || differs && !traffic.LooksLikePayload(v.Value) {
			continue
		}
		if out = append(out, v); len(out) == repairFieldsMax {
			break
		}
	}
	return out
}

// leftOut reports whether the failed request lacks a value that the normal one has.
func (c *repairCase) leftOut(sent []traffic.SentValue) bool {
	has := make(map[traffic.SentValue]bool, len(sent))
	for _, v := range sent {
		has[v] = true
	}
	return slices.ContainsFunc(traffic.SentValues(*c.base), func(v traffic.SentValue) bool {
		return !v.Secret && v.In != traffic.ProbeInHeader && !has[v]
	})
}

// tokenRefused reports whether the target refused the anti-forgery token of the
// request: it says so, or the request has none and the normal one has. Another token is
// no sign of a wrong one: many applications write it in a new form into every page.
func (c *repairCase) tokenRefused(sent []traffic.SentValue, reads bool) bool {
	switch c.failed.Answer.Status {
	case 419: // "page expired" of a web framework, no other use
		return true
	case http.StatusBadRequest, http.StatusForbidden, http.StatusUnprocessableEntity:
	default:
		return false
	}
	if traffic.RefusesToken(c.failed.Answer) && (c.base == nil || !traffic.RefusesToken(c.base.Answer)) {
		return true
	}
	has := func(values []traffic.SentValue) bool {
		return slices.ContainsFunc(values, func(v traffic.SentValue) bool { return v.AntiForgery() && v.In != traffic.ProbeInCookie })
	}
	return c.base != nil && !reads && has(traffic.SentValues(*c.base)) && !has(sent)
}

// schemaRefused reports whether the endpoint refused the form of the request, and
// keeps the fields that the answer names.
func (c *repairCase) schemaRefused(sent []traffic.SentValue) bool {
	text := traffic.ProbeBaseline{}.NewText(traffic.NewProbePage(c.failed.Answer, "", ""), 8<<10)
	if c.base != nil {
		sent = append(slices.Clone(sent), traffic.SentValues(*c.base)...)
	}
	var names []string
	for _, v := range sent {
		if v.In == traffic.ProbeInPath || v.In == traffic.ProbeInHeader || v.In == traffic.ProbeInCookie || len(v.Name) < 2 || slices.Contains(names, v.Name) {
			continue
		}
		if names = append(names, v.Name); len(names) == repairFieldsMax {
			break
		}
	}
	names = slices.DeleteFunc(names, func(name string) bool { return !traffic.ProbeNames(text, name) })
	c.refused = names[:min(len(names), repairNamesMax)]
	switch c.failed.Answer.Status {
	case http.StatusBadRequest, http.StatusUnsupportedMediaType, http.StatusUnprocessableEntity:
		return true
	}
	// Some endpoints refuse a field with another status. A page says "not found"
	// or "error" for many reasons, so only a JSON answer counts that names a field and
	// refuses it in the same entry: the object itself can have the field, and an "error"
	// that is null. What an access claim is about are objects, whose texts say anything.
	if c.kind == repairAccess || !json.Valid(c.failed.Answer.Body) {
		return false
	}
	for entry := range strings.SplitSeq(text, " /") {
		_, says, _ := strings.Cut(entry, "=")
		if (traffic.ProbeRefuses(says) || traffic.ProbeUnknownField(says)) &&
			slices.ContainsFunc(names, func(name string) bool { return traffic.ProbeNames(entry, name) }) {
			return true
		}
	}
	return false
}

// reflected compares one value with the answer. A redirect claim also looks at the
// target of the redirect.
func (c *repairCase) reflected(v traffic.SentValue) ([]charTransform, reflection) {
	text := func(a traffic.AccessAnswer) string {
		out := string(a.Body)
		if c.kind == repairRedirect {
			out = repairHeader(a, "Location") + "\n" + out
		}
		return out
	}
	if c.base == nil {
		return reflectedChars(v.Value, text(c.failed.Answer), nil)
	}
	normal := text(c.base.Answer)
	return reflectedChars(v.Value, text(c.failed.Answer), &normal)
}

// missing reports whether the target gave its normal answer to a request whose effect
// would have to stand in this answer. It ends the claim, so whatever can show elsewhere,
// in a script of the page or where a form stores it, is not judged, and neither is any
// other answer.
func (c *repairCase) missing(changed []traffic.SentValue, seen map[reflection]bool) bool {
	a := c.failed.Answer
	if c.base == nil || len(changed) == 0 || traffic.RefusesRequest(c.base.Answer) {
		return false
	}
	if c.kind != repairRedirect && (c.failed.Method != http.MethodGet || a.Status >= 300 || len(bytes.TrimSpace(a.Body)) == 0) {
		return false
	}
	sent, was := "", ""
	switch c.kind {
	case repairRedirect, repairXSS:
		if !seen[reflectNone] || len(seen) > 1 || bytes.Contains(bytes.ToLower(a.Body), []byte("<script")) ||
			c.kind == repairRedirect && !c.leads() {
			return false
		}
	case repairAnswer:
		if len(changed) > 1 {
			return false
		}
		sent = changed[0].Value
		for _, v := range traffic.SentValues(*c.base) {
			if v.In == changed[0].In && v.Name == changed[0].Name {
				was = v.Value
			}
		}
	default:
		return false
	}
	return traffic.NormalAnswer(a, c.base.Answer, sent, was)
}

// leads reports whether the normal request was sent where one of its values said, and
// whether the failed one differs from it in this value alone, credentials included. Without
// that the target may follow the value later, after a login or a last step, or it never came
// to the redirect: a lost session or a refused form often leads to the same page. A value of
// the failed request that says the same place explains its redirect as well.
func (c *repairCase) leads() bool {
	location := repairHeader(c.base.Answer, "Location")
	if plain, err := url.PathUnescape(location); err == nil {
		location = plain
	}
	says := func(v traffic.SentValue) bool { return len(v.Value) > 1 && strings.HasSuffix(location, v.Value) }
	sent, normal := traffic.SentValues(c.failed), traffic.SentValues(*c.base)
	at := slices.IndexFunc(normal, says)
	if at < 0 || slices.ContainsFunc(sent, says) {
		return false
	}
	others := func(values []traffic.SentValue) map[traffic.SentValue]bool {
		out := map[traffic.SentValue]bool{}
		for _, v := range values {
			if (v.In != traffic.ProbeInHeader || v.Secret) && (v.In != normal[at].In || v.Name != normal[at].Name) {
				out[v] = true
			}
		}
		return out
	}
	return maps.Equal(others(sent), others(normal))
}

// context builds what the worker gets, nil when no cause is found or the answer
// holds more secrets than are masked one by one.
func (c *repairCase) context() *pocRepair {
	cause := c.cause()
	if cause == "" {
		return nil
	}
	secrets := slices.DeleteFunc(traffic.SentValues(c.failed), func(v traffic.SentValue) bool { return !v.Secret })
	secrets = append(secrets, traffic.AnswerSecrets(c.failed.Answer)...)
	if c.base != nil {
		secrets = append(secrets, slices.DeleteFunc(traffic.SentValues(*c.base), func(v traffic.SentValue) bool { return !v.Secret })...)
		secrets = append(secrets, traffic.AnswerSecrets(c.base.Answer)...)
	}
	values := map[string]bool{}
	for _, s := range secrets {
		// newLines shows a text line by line and may leave some of them out.
		for _, v := range append(strings.Split(s.Value, "\n"), s.Value) {
			if v = strings.TrimSpace(v); len(v) >= repairSecretMin {
				values[v] = true
				values[strings.ReplaceAll(v, "/", `\/`)] = true // as some JSON encoders write it
			}
		}
	}
	if len(values) > repairSecrets {
		return nil
	}
	hide := make([]string, 0, len(values))
	for v := range values {
		hide = append(hide, v)
	}
	// The longest first: one secret can be a part of another.
	slices.SortFunc(hide, func(a, b string) int { return cmp.Or(cmp.Compare(len(b), len(a)), cmp.Compare(a, b)) })
	known := func(text string) string {
		for _, v := range hide {
			text = traffic.RedactProbeSecret(text, v, repairMask)
		}
		return text
	}
	mask := func(text string) string { return traffic.MaskNamed(redactCheckpointText(known(text)), repairMask) }
	// Masked before it is clipped, and made safe to frame at last: that changes
	// characters which belong to the request. It makes a text longer, never much
	// shorter, so the first clip only saves work.
	show := func(text string) string { return neutraliseData(repairPlain(clipRepair(text, repairContextMax))) }

	head, body := traffic.RequestText(c.failed, repairMask, func(name, value string) string {
		// The text rules know more credential names than the capture.
		if probe := name + "=xxxx"; traffic.MaskNamed(redactCheckpointText(probe), repairMask) != probe {
			return repairMask
		}
		return mask(value)
	})
	// The text rules read "Cookie: ..." as a credential and would take the name of
	// the header too, so they saw the values alone.
	head, body = show(known(head)), show(known(body))
	facts, lines := show(mask(c.facts(mask))), show(mask(c.newLines()))
	p := &pocRepair{Cause: cause, Next: pocRepairNext[cause], CharTransforms: c.rows}
	// Quotes and angle brackets take up to six bytes in JSON.
	for part := 1; ; part *= 2 {
		p.FailedRequest = clipRepair(head, repairHeadMax/part)
		if body != "" {
			p.FailedRequest += "\n\n" + clipRepair(body, repairBodyMax/part)
		}
		p.ResponseDiff = clipRepair(facts, repairFactsMax/part)
		if lines != "" {
			p.ResponseDiff += "\nnew in the answer:\n" + clipRepair(lines, repairLinesMax/part)
		}
		// The step is added later.
		if p.size()+32 <= repairContextMax || part == 16 {
			return p
		}
	}
}

// repairPlain drops what cannot stand in a stored text.
func repairPlain(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) && r != '\n' && r != '\t' {
			return ' '
		}
		return r
	}, strings.ToValidUTF8(s, "."))
}

func clipRepair(s string, limit int) string {
	if len(s) <= limit {
		return s
	}
	return strings.ToValidUTF8(s[:limit], "") + "..."
}

func repairHeader(a traffic.AccessAnswer, name string) string {
	for _, h := range a.Headers {
		if strings.EqualFold(h.Name, name) {
			return h.Value
		}
	}
	return ""
}

var repairTitleRe = regexp.MustCompile(`(?i)<title[^>]*>([^<]{1,1000})</title>`)

// facts says how the answer differs from the normal one, in one line. mask is
// applied to every text before it is clipped.
func (c *repairCase) facts(mask func(string) string) string {
	describe := func(x traffic.AccessExchange) []string {
		title := ""
		if m := repairTitleRe.FindSubmatch(x.Answer.Body); m != nil {
			title = clipRepair(mask(strings.Join(strings.Fields(string(m[1])), " ")), 120)
		}
		media, _, _ := strings.Cut(repairHeader(x.Answer, "Content-Type"), ";")
		return []string{strconv.Itoa(x.Answer.Status), clipRepair(mask(media), 60), strconv.Itoa(len(x.Answer.Body)),
			clipRepair(mask(traffic.AccessRedirect(x.URL, x.Answer)), 120), title}
	}
	now := describe(c.failed)
	was := now
	if c.base != nil {
		was = describe(*c.base)
	}
	var out []string
	for i, name := range []string{"status", "content type", "length", "redirect to", "title"} {
		switch {
		case was[i] != now[i]:
			out = append(out, name+" "+cmp.Or(was[i], "none")+" -> "+cmp.Or(now[i], "none"))
		case now[i] != "":
			out = append(out, name+" "+now[i])
		}
	}
	if len(c.refused) > 0 {
		out = append(out, "fields named by the answer: "+strings.Join(c.refused, ", "))
	}
	if c.base == nil {
		out = append(out, "no normal answer of this route to compare with")
	} else {
		out = append(out, "compared with exchange "+c.base.ID)
	}
	return strings.Join(out, "; ")
}

// newLines returns the lines of the answer that the normal one does not have. A
// JSON answer is compared field by field.
func (c *repairCase) newLines() string {
	a := c.failed.Answer
	if !utf8.Valid(a.Body) {
		return ""
	}
	var normal traffic.AccessAnswer
	if c.base != nil {
		normal = c.base.Answer
	}
	var b strings.Builder
	if json.Valid(a.Body) {
		page := traffic.NewProbePage(normal, "", "")
		b.WriteString(traffic.NewProbeBaseline(page, page).NewText(traffic.NewProbePage(a, "", ""), repairReadMax+1))
	} else {
		was := map[string]bool{}
		for line := range strings.Lines(string(normal.Body)) {
			was[strings.TrimSpace(line)] = true
		}
		for line := range strings.Lines(string(a.Body)) {
			if line = strings.TrimSpace(line); line == "" || was[line] {
				continue
			}
			if b.WriteString(line + "\n"); b.Len() > repairReadMax {
				break
			}
		}
	}
	text := strings.TrimSpace(b.String())
	if len(text) > repairReadMax {
		// A secret that is cut here would not be recognized: drop the last word.
		text = text[:repairReadMax]
		text = text[:strings.LastIndexAny(text, " \t\n\"'<>")+1]
	}
	return text
}
