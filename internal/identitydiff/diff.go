// Package identitydiff is an identity-diff engine for IDOR / BOLA / BFLA
// hunting. Given two captured HTTP exchanges, it decides whether they carry the
// same or different auth identity, whether they hit the same endpoint, which
// object-reference parameters differ, and how the two JSON responses line up —
// then emits a conservative IDOR verdict (none | possible | likely).
//
// Privacy is a hard contract, not a setting: the report never contains auth
// tokens, cookies, passwords, or actual response field values. It carries only
// names, key-paths, classifications, counts, booleans, and short non-reversible
// fingerprints. The one exception is object-reference ids *under test* (e.g. the
// invoice id being swapped), and those are emitted only when the caller opts in
// with ShowObjectIDs and never for a parameter whose name looks like a secret.
// This is what makes the engine safe to expose to the member MCP role.
package identitydiff

import (
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"
)

// Exchange is one captured request/response pair, in AutoAR's stored traffic
// shape (raw request and response text). Label is an optional caller tag such
// as "account A (attacker)".
type Exchange struct {
	Label    string `json:"label,omitempty"`
	Request  string `json:"request"`
	Response string `json:"response"`
}

// Options tune the comparison.
type Options struct {
	// ShowObjectIDs lets id-like, non-secret object-reference values (the ids
	// under test, e.g. the swapped invoice id) appear in the object-id deltas.
	// Default false: names/paths only. Free-text fields and token/secret-looking
	// params never show a value regardless of this flag.
	ShowObjectIDs bool
}

// Report is the full structured verdict.
type Report struct {
	LabelA    string          `json:"label_a,omitempty"`
	LabelB    string          `json:"label_b,omitempty"`
	Identity  IdentityDiff    `json:"identity"`
	Endpoint  EndpointDiff    `json:"endpoint"`
	ObjectIDs []ObjectIDDelta `json:"object_id_deltas"`
	Response  ResponseDiff    `json:"response"`
	Signal    string          `json:"idor_signal"` // none | possible | likely
	Rationale string          `json:"rationale"`
	Notes     []string        `json:"notes,omitempty"`
}

// EndpointDiff compares method + URL path template (object ids and query values
// ignored).
type EndpointDiff struct {
	MethodA          string `json:"method_a"`
	MethodB          string `json:"method_b"`
	SameMethod       bool   `json:"same_method"`
	PathTemplateA    string `json:"path_template_a"`
	PathTemplateB    string `json:"path_template_b"`
	SamePathTemplate bool   `json:"same_path_template"`
	Same             bool   `json:"same_endpoint"`
}

// ObjectIDDelta is one identifier parameter that differs between the requests.
// Value fields are populated only for id-like, non-sensitive params and only
// when ShowObjectIDs is set — never for a free-text field (which could be PII)
// and never for a token/secret.
type ObjectIDDelta struct {
	Location  string `json:"location"` // path | query | body
	Name      string `json:"name"`
	IDLike    bool   `json:"id_like"`
	Sensitive bool   `json:"sensitive"` // name looks like a token/secret → value always withheld
	Class     string `json:"class"`     // different | only_a | only_b
	ValueA    string `json:"value_a,omitempty"`
	ValueB    string `json:"value_b,omitempty"`
}

// ResponseDiff summarises the two responses.
type ResponseDiff struct {
	StatusA int `json:"status_a"`
	StatusB int `json:"status_b"`
	LengthA int `json:"length_a"`
	LengthB int `json:"length_b"`

	JSON bool      `json:"json"` // both bodies parsed as JSON
	Body *JSONDiff `json:"body,omitempty"`

	// For non-JSON bodies: a coarse structural read only.
	LengthRatio    float64 `json:"length_ratio,omitempty"` // min/max of the two lengths
	StructuralNote string  `json:"structural_note,omitempty"`
}

// Signal verdicts.
const (
	SignalNone     = "none"
	SignalPossible = "possible"
	SignalLikely   = "likely"
)

// minPopulated is how many populated leaves make a response body "substantial".
const minPopulated = 3

// likelySimilarity is the leaf-overlap fraction above which a cross-identity
// response is treated as carrying the owner's data.
const likelySimilarity = 0.5

// Compare runs the full identity-diff over two exchanges.
func Compare(a, b Exchange, opt Options) Report {
	reqA, reqB := ParseRequest(a.Request), ParseRequest(b.Request)
	resA, resB := ParseResponse(a.Response), ParseResponse(b.Response)

	rep := Report{LabelA: a.Label, LabelB: b.Label}
	rep.Identity = compareIdentity(reqA, reqB)
	rep.Endpoint = compareEndpoint(reqA, reqB)
	rep.ObjectIDs = objectIDDeltas(reqA, reqB, opt)
	rep.Response = compareResponses(resA, resB, &rep)
	rep.Signal, rep.Rationale = idorSignal(rep.Identity, rep.Endpoint, rep.Response, resA)

	if reqA.Method == "" || reqA.Path == "" {
		rep.Notes = append(rep.Notes, "exchange A request could not be fully parsed")
	}
	if reqB.Method == "" || reqB.Path == "" {
		rep.Notes = append(rep.Notes, "exchange B request could not be fully parsed")
	}
	return rep
}

// ─── endpoint ────────────────────────────────────────────────────────────────

var (
	reAllDigits = regexp.MustCompile(`^\d+$`)
	reUUID      = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	reLongHex   = regexp.MustCompile(`(?i)^[0-9a-f]{8,}$`)
	reHasDigit  = regexp.MustCompile(`\d`)
)

// looksLikeID reports whether a single token is an object-reference id:
// all-digit, UUID, long hex (incl. Mongo ObjectId), or a mixed alphanumeric
// handle of some length (base64 / hashids / ULID / KSUID / Snowflake).
func looksLikeID(seg string) bool {
	switch {
	case seg == "":
		return false
	case reAllDigits.MatchString(seg):
		return true
	case reUUID.MatchString(seg):
		return true
	case reLongHex.MatchString(seg):
		return true
	case len(seg) >= 10 && reHasDigit.MatchString(seg) && isTokenish(seg):
		return true
	}
	return false
}

func isTokenish(s string) bool {
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9',
			r == '-', r == '_':
		default:
			return false
		}
	}
	return true
}

// pathTemplate replaces id-looking path segments with {id}.
func pathTemplate(path string) string {
	segs := strings.Split(path, "/")
	for i, s := range segs {
		if looksLikeID(s) {
			segs[i] = "{id}"
		}
	}
	return strings.Join(segs, "/")
}

func compareEndpoint(a, b *Request) EndpointDiff {
	d := EndpointDiff{
		MethodA: a.Method, MethodB: b.Method,
		PathTemplateA: pathTemplate(a.Path), PathTemplateB: pathTemplate(b.Path),
	}
	d.SameMethod = strings.EqualFold(a.Method, b.Method)
	d.SamePathTemplate = d.PathTemplateA == d.PathTemplateB
	d.Same = d.SameMethod && d.SamePathTemplate
	return d
}

// ─── object-id deltas ────────────────────────────────────────────────────────

var sensitiveParamHints = []string{
	"token", "auth", "secret", "password", "passwd", "pwd", "sig", "signature",
	"jwt", "session", "sess", "sid", "bearer", "apikey", "api_key", "access",
	"refresh", "csrf", "key", "otp", "code", "hash",
}

func sensitiveName(name string) bool {
	n := strings.ToLower(name)
	for _, h := range sensitiveParamHints {
		if strings.Contains(n, h) {
			return true
		}
	}
	return false
}

// objectIDDeltas reports which path/query/body identifier parameters differ.
func objectIDDeltas(a, b *Request, opt Options) []ObjectIDDelta {
	var out []ObjectIDDelta
	out = append(out, pathDeltas(a, b, opt)...)
	out = append(out, mapDeltas("query", a.Query, b.Query, opt)...)
	out = append(out, bodyDeltas(a, b, opt)...)
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Location != out[j].Location {
			return out[i].Location < out[j].Location
		}
		return out[i].Name < out[j].Name
	})
	return out
}

// pathDeltas compares the two paths segment by segment when their templates
// match, flagging each differing {id} position.
func pathDeltas(a, b *Request, opt Options) []ObjectIDDelta {
	if pathTemplate(a.Path) != pathTemplate(b.Path) {
		return nil
	}
	sa, sb := strings.Split(a.Path, "/"), strings.Split(b.Path, "/")
	var out []ObjectIDDelta
	for i := range sa {
		if i >= len(sb) || sa[i] == sb[i] {
			continue
		}
		name := segmentName(sa, i)
		d := ObjectIDDelta{Location: "path", Name: name, Class: "different",
			IDLike: looksLikeID(sa[i]) || looksLikeID(sb[i]), Sensitive: sensitiveName(name)}
		if opt.ShowObjectIDs && d.IDLike && !d.Sensitive {
			d.ValueA, d.ValueB = clipVal(sa[i]), clipVal(sb[i])
		}
		out = append(out, d)
	}
	return out
}

// segmentName names a path position by the segment before it, so the invoice id
// in /api/invoices/123 is reported as "invoices/{id}".
func segmentName(segs []string, i int) string {
	if i > 0 && segs[i-1] != "" {
		return segs[i-1] + "/{id}"
	}
	return fmt.Sprintf("path[%d]", i)
}

// mapDeltas compares two url.Values sets (query strings or parsed form bodies).
func mapDeltas(loc string, a, b url.Values, opt Options) []ObjectIDDelta {
	var out []ObjectIDDelta
	seen := map[string]bool{}
	keys := make([]string, 0, len(a)+len(b))
	for k := range a {
		keys = append(keys, k)
	}
	for k := range b {
		if !containsKey(a, k) {
			keys = append(keys, k)
		}
	}
	for _, k := range keys {
		if seen[k] {
			continue
		}
		seen[k] = true
		av, bok := strings.Join(a[k], ","), containsKey(b, k)
		bv := strings.Join(b[k], ",")
		_, aok := a[k]
		switch {
		case aok && bok && av != bv:
			out = append(out, idDelta(loc, k, "different", av, bv, opt))
		case aok && !bok:
			out = append(out, idDelta(loc, k, "only_a", av, "", opt))
		case !aok && bok:
			out = append(out, idDelta(loc, k, "only_b", "", bv, opt))
		}
	}
	return out
}

func idDelta(loc, name, class, av, bv string, opt Options) ObjectIDDelta {
	d := ObjectIDDelta{Location: loc, Name: name, Class: class,
		IDLike: looksLikeID(av) || looksLikeID(bv), Sensitive: sensitiveName(name)}
	if opt.ShowObjectIDs && d.IDLike && !d.Sensitive {
		d.ValueA, d.ValueB = clipVal(av), clipVal(bv)
	}
	return d
}

// bodyDeltas compares request bodies when both are JSON (flattened leaves) or
// both are form-encoded.
func bodyDeltas(a, b *Request, opt Options) []ObjectIDDelta {
	fa, aok := flatten(a.Body)
	fb, bok := flatten(b.Body)
	if aok && bok {
		return jsonBodyDeltas(fa, fb, opt)
	}
	if ca := a.Headers.get("Content-Type"); strings.Contains(ca, "x-www-form-urlencoded") || isFormish(a.Body) {
		if va, err := url.ParseQuery(a.Body); err == nil {
			if vb, err := url.ParseQuery(b.Body); err == nil {
				return mapDeltas("body", va, vb, opt)
			}
		}
	}
	return nil
}

func jsonBodyDeltas(a, b map[string]leaf, opt Options) []ObjectIDDelta {
	var out []ObjectIDDelta
	for path, la := range a {
		lb, ok := b[path]
		if ok && la.value == lb.value {
			continue
		}
		class := "different"
		if !ok {
			class = "only_a"
		}
		out = append(out, bodyIDDelta(path, class, la, lb, ok, opt))
	}
	for path, lb := range b {
		if _, ok := a[path]; !ok {
			out = append(out, bodyIDDelta(path, "only_b", leaf{}, lb, true, opt))
		}
	}
	return out
}

func bodyIDDelta(path, class string, la, lb leaf, haveB bool, opt Options) ObjectIDDelta {
	d := ObjectIDDelta{Location: "body", Name: path, Class: class,
		IDLike: bodyKeyIsID(path), Sensitive: sensitiveName(path)}
	if opt.ShowObjectIDs && d.IDLike && !d.Sensitive {
		d.ValueA = clipVal(rawLeaf(la))
		if haveB {
			d.ValueB = clipVal(rawLeaf(lb))
		}
	}
	return d
}

// bodyKeyIsID reports whether a flattened JSON key-path names an identifier
// (id, uid, *_id, uuid, ref, ...).
func bodyKeyIsID(path string) bool {
	last := path
	if i := strings.LastIndexAny(path, ".]"); i >= 0 {
		last = path[i+1:]
	}
	last = strings.ToLower(last)
	switch last {
	case "id", "uid", "uuid", "guid", "ref", "reference":
		return true
	}
	return strings.HasSuffix(last, "_id") || strings.HasSuffix(last, "id") && len(last) <= 8
}

// rawLeaf recovers the human value from a leaf's canonical form (drops the
// "s:" string marker). Used only behind the ShowObjectIDs opt-in.
func rawLeaf(l leaf) string {
	return strings.TrimPrefix(l.value, "s:")
}

func clipVal(s string) string {
	const max = 64
	if len(s) > max {
		return s[:max] + "…"
	}
	return s
}

func containsKey(v url.Values, k string) bool { _, ok := v[k]; return ok }

func isFormish(body string) bool {
	body = strings.TrimSpace(body)
	return body != "" && strings.Contains(body, "=") && !strings.HasPrefix(body, "{") && !strings.HasPrefix(body, "[")
}

// ─── responses + verdict ─────────────────────────────────────────────────────

func compareResponses(a, b *Response, rep *Report) ResponseDiff {
	d := ResponseDiff{StatusA: a.Status, StatusB: b.Status, LengthA: len(a.Body), LengthB: len(b.Body)}
	fa, aok := flatten(a.Body)
	fb, bok := flatten(b.Body)
	if aok && bok {
		d.JSON = true
		jd := diffJSON(fa, fb)
		d.Body = &jd
		return d
	}
	// Non-JSON: structural read only — never a field diff.
	d.LengthRatio = lengthRatio(d.LengthA, d.LengthB)
	switch {
	case !aok && !bok:
		d.StructuralNote = "neither response body is JSON — compared by status and length only"
	default:
		d.StructuralNote = "one response body is not JSON — compared by status and length only"
	}
	rep.Notes = append(rep.Notes, d.StructuralNote)
	return d
}

func lengthRatio(a, b int) float64 {
	if a == 0 && b == 0 {
		return 1
	}
	lo, hi := a, b
	if lo > hi {
		lo, hi = hi, lo
	}
	if hi == 0 {
		return 0
	}
	return round2(float64(lo) / float64(hi))
}

// idorSignal is the conservative heuristic. "likely" requires the same
// endpoint, a different request identity, and a substantially populated
// cross-identity response that overlaps the owner's own response (A received
// B's data). Anything an authorization check would have stopped — same identity,
// a 401/403, or a sparse/empty body — is "none".
func idorSignal(id IdentityDiff, ep EndpointDiff, resp ResponseDiff, resA *Response) (string, string) {
	switch {
	case !ep.Same:
		return SignalNone, "different endpoints (" + ep.PathTemplateA + " vs " + ep.PathTemplateB + ") — not an object-level authorization comparison"
	case id.BothAnon:
		return SignalNone, "neither request carried an auth identity — no identity to compare"
	case id.SameIdentity:
		return SignalNone, "both requests carry the same auth identity (fp " + id.A.Fingerprint + ") — cross-user access is not demonstrated"
	}

	// From here: same endpoint, different identities.
	if resA.Status == 401 || resA.Status == 403 {
		return SignalNone, fmt.Sprintf("cross-identity request returned HTTP %d — object-level authorization appears enforced", resA.Status)
	}
	if resA.Status >= 400 {
		return SignalNone, fmt.Sprintf("cross-identity request returned HTTP %d — no data served", resA.Status)
	}

	if resp.JSON && resp.Body != nil {
		if resp.Body.PopulatedA < minPopulated {
			return SignalNone, fmt.Sprintf("cross-identity response carried only %d populated field(s) — too sparse to be the owner's object", resp.Body.PopulatedA)
		}
		if resp.Body.Similarity >= likelySimilarity {
			return SignalLikely, fmt.Sprintf(
				"different identity (A fp %s vs B fp %s), same endpoint %s, and A's response shares %.0f%% of its fields (%d matching, %d populated) with B's own object — identity A appears to have received identity B's data",
				idFp(id.A), idFp(id.B), ep.PathTemplateA, resp.Body.Similarity*100, resp.Body.SameValue, resp.Body.PopulatedA)
		}
		return SignalPossible, fmt.Sprintf(
			"different identity, same endpoint %s, and A received a populated response (%d fields), but it overlaps B's object only %.0f%% — confirm whether A read B's data or merely A's own",
			ep.PathTemplateA, resp.Body.PopulatedA, resp.Body.Similarity*100)
	}

	// Non-JSON: no field evidence, so never "likely".
	if resp.StatusA >= 200 && resp.StatusA < 300 && resp.LengthA > 0 && resp.LengthRatio >= likelySimilarity {
		return SignalPossible, fmt.Sprintf(
			"different identity, same endpoint %s, HTTP %d with a non-JSON body of comparable size to B's (ratio %.2f) — field-level confirmation needs a manual body comparison",
			ep.PathTemplateA, resp.StatusA, resp.LengthRatio)
	}
	return SignalNone, "cross-identity response is not a populated success body — no object-level authorization bug evident"
}

func idFp(s IdentitySummary) string {
	if s.Fingerprint == "" {
		return "anon"
	}
	return s.Fingerprint
}

// MarshalReport renders a Report as indented JSON. A convenience for callers
// that want the stable on-the-wire shape.
func MarshalReport(r Report) string {
	b, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return fmt.Sprintf("%+v", r)
	}
	return string(b)
}
