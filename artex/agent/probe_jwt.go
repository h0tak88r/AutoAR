package agent

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/sourceintel"
	"github.com/Autumn-27/artex/traffic"
	actool "github.com/Autumn-27/norma/tool"
)

const (
	verifyJWTTool = "verify_jwt_oidc"

	jwtMaxRequests  = 24
	jwtMaxToken     = 32 << 10
	jwtLongLifetime = 24 * time.Hour
	jwtClockLeeway  = 5 * time.Minute // a server may accept a token for so long after its end

	jwtNotAToken = "not-a-token"
)

const verifyJWTNote = "Only verdict confirmed is evidence: the target gave its normal answer, twice, to a token whose signature is wrong, missing or made with another key, and another answer without the token. The claims were never changed, so this shows a missing check and no access to another account. " +
	"To report it, cite an exchange_id of the accepted variant as proof and the first exchange_id of negative_control as baseline; signature.baseline holds the normal answers. A control that was refused with status 200 instead of 401, 403 or a login redirect needs an explanation in the finding. " +
	"not_decisive: the answer does not depend on this token, use a request whose answer does. inconclusive: see reason. not_detected covers the listed variants only. " +
	"Everything else is a lead. metadata is what the provider announces: a missing announcement does not prove that PKCE is not enforced. " +
	"redirect_uri_not_validated was seen before any login: confirm it with a session of your own. state is checked by the client, so nothing here decides about it. "

type verifyJWTInput struct {
	probeRequest
	Token                   string   `json:"token"`
	Checks                  []string `json:"checks"`
	Issuer                  string   `json:"issuer"`
	AuthorizationExchangeID string   `json:"authorization_exchange_id"`
}

type jwtOutput struct {
	Verdict              string         `json:"verdict,omitempty"` // of signature
	Reason               string         `json:"reason,omitempty"`
	Token                *jwtShown      `json:"token,omitempty"`
	TokenProblem         string         `json:"token_problem,omitempty"`
	Signature            *jwtSignature  `json:"signature,omitempty"`
	Metadata             *oidcMetadata  `json:"metadata,omitempty"`
	AuthorizationRequest *oidcAuthorize `json:"authorization_request,omitempty"`
	NotChecked           []string       `json:"not_checked,omitempty"`
	RequestsSent         int            `json:"requests_sent"`
	Stopped              string         `json:"stopped,omitempty"`
}

// jwtShown is what the result says about the token. Of a claim that can name a
// person only the name is shown.
type jwtShown struct {
	Algorithm       string   `json:"alg"`
	Type            string   `json:"typ,omitempty"`
	KeyID           string   `json:"kid,omitempty"`
	KeyIDLooksLike  string   `json:"kid_looks_like,omitempty"`
	KeyHeaders      []string `json:"key_headers,omitempty"`
	Issuer          string   `json:"iss,omitempty"`
	Audience        []string `json:"aud,omitempty"`
	AuthorizedParty string   `json:"azp,omitempty"`
	Scope           []string `json:"scope,omitempty"`
	Expires         string   `json:"exp,omitempty"`
	Issued          string   `json:"iat,omitempty"`
	NotBefore       string   `json:"nbf,omitempty"`
	LifetimeS       int64    `json:"lifetime_s,omitempty"`
	OtherClaims     []string `json:"other_claims,omitempty"`
	Observations    []string `json:"observations,omitempty"`
}

type jwtSignature struct {
	Baseline        []authMatrixAnswer `json:"baseline"`
	NegativeControl *jwtVariant        `json:"negative_control,omitempty"`
	Variants        []*jwtVariant      `json:"variants,omitempty"`
}

// jwtVariant is one changed token and what the target made of it.
type jwtVariant struct {
	Variant string             `json:"variant"`
	Result  string             `json:"result"` // accepted, refused, inconclusive or skipped
	Reason  string             `json:"reason,omitempty"`
	Answers []authMatrixAnswer `json:"answers,omitempty"`
}

func (t *ToolSet) verifyJWTTool() actool.CoreTool {
	schema := probeSchema(map[string]any{
		"token": map[string]any{"type": "string", "description": "name of the header or cookie that holds the JWT, when the request carries several"},
		"checks": map[string]any{"type": "array", "items": map[string]any{"type": "string", "enum": []any{"signature", "metadata", "authorization_request"}},
			"description": "default: signature and metadata, and authorization_request when its exchange is given"},
		"issuer":                    map[string]any{"type": "string", "description": "issuer URL of the identity provider; default: the iss claim, else the origin of the request"},
		"authorization_exchange_id": map[string]any{"type": "string", "description": "recorded GET to the authorization endpoint, with client_id and redirect_uri in its query"},
	})
	props := schema["properties"].(map[string]any)
	delete(props, "param")
	delete(props, "in")
	schema["required"] = []any{}
	return probeTool(verifyJWTTool,
		"Decide whether a server verifies the JWT it accepts, in code. Repeats a recorded request with the token as it is, without it, and with a wrong, missing or foreign signature; the claims are never changed. "+
			"Also reads the OpenID or OAuth metadata and key set of the issuer (PKCE, implicit and password grant, weak or leaked keys) and, given a recorded authorization request, whether its redirect_uri is validated. "+
			fmt.Sprintf("At most %d requests, no redirect followed, all recorded; addresses out of scope are not contacted. The token is never shown.", jwtMaxRequests),
		schema, verifyJWTNote,
		func(ctx context.Context, in verifyJWTInput) (any, error) {
			return runVerifyJWT(ctx, in, jwtMaxRequests)
		})
}

// jwtCheck is one run of the tool.
type jwtCheck struct {
	*prober
	budget    int
	token     *jwtToken
	secrets   []string // the tokens that were sent, and their parts
	base      traffic.AccessAnswer
	refused   []traffic.AccessAnswer // without the token, and with a value that is none
	unsettled []*jwtVariant          // sent since the last good baseline
	settled   bool                   // a later baseline was good
	out       *jwtOutput
}

func runVerifyJWT(ctx context.Context, in verifyJWTInput, budget int) (any, error) {
	for _, name := range in.Checks {
		if !slices.Contains([]string{"signature", "metadata", "authorization_request"}, name) {
			return nil, errors.New("checks can hold signature, metadata and authorization_request")
		}
	}
	wants := func(name string) bool { return len(in.Checks) == 0 || slices.Contains(in.Checks, name) }
	if slices.Contains(in.Checks, "authorization_request") && in.AuthorizationExchangeID == "" {
		return nil, errors.New("authorization_request needs authorization_exchange_id")
	}
	p, err := newProber(ctx, verifyJWTTool, in.probeRequest)
	if err != nil {
		return nil, err
	}
	c := &jwtCheck{prober: p, budget: budget, out: &jwtOutput{}}
	raw, places, err := jwtFind(p.x.Headers, in.Token)
	if err == nil {
		c.token, err = jwtParse(raw)
	}
	switch {
	case err == nil:
		c.hide(raw)
		c.x.Answer = c.withoutToken(c.x.Answer, raw)
		c.out.Token = c.describe(time.Now())
	case wants("signature") && len(places) > 0: // the target chose these names
		env := newDataEnvelope()
		return nil, fmt.Errorf("%w; metadata can be checked without a token: set checks.%s\n\n%s", err, env.intro(), env.wrap("names", strings.Join(places, "\n")))
	case wants("signature"):
		return nil, fmt.Errorf("%w; metadata can be checked without a token: set checks", err)
	default:
		c.out.TokenProblem = err.Error()
		if len(places) > 0 {
			c.out.TokenProblem += ": " + strings.Join(places, ", ")
		}
	}
	// Everything that the call names is read before the first request is sent.
	var issuer *oidcIssuer
	if wants("metadata") {
		if issuer, err = c.issuer(in.Issuer); err != nil {
			return nil, err
		}
	}
	var authorize *oidcAuthorizeRequest
	if wants("authorization_request") && in.AuthorizationExchangeID != "" {
		if authorize, err = oidcReadAuthorize(ctx, in.AuthorizationExchangeID); err != nil {
			return nil, err
		}
	}
	decisive := wants("signature") && c.checkSignature()
	var published []byte
	if issuer != nil {
		published = c.checkMetadata(issuer)
	}
	if decisive {
		c.checkPublishedKey(published, issuer != nil)
		c.decide()
	}
	if authorize != nil {
		c.checkAuthorize(authorize)
	}
	c.out.RequestsSent, c.out.Stopped = c.sender.sent, c.sender.stopped
	return c.out, nil
}

// ---- the token ----

// jwtToken is a decoded token. The bytes of its payload are sent as they are in
// every variant.
type jwtToken struct {
	raw, payload   string
	header, claims map[string]json.RawMessage
	signature      []byte
	alg, kid       string
}

var jweRe = regexp.MustCompile(`\beyJ[\w-]*(?:\.[\w-]*){4}`)

// jwtFind returns the token of a request: the one in the header or cookie of that
// name, or the only one that it carries. With several it returns their names.
func jwtFind(headers []traffic.HARHeader, name string) (token string, places []string, err error) {
	var tokens []string
	encrypted := false
	look := func(place, value string) {
		if name != "" && !strings.EqualFold(strings.TrimSpace(name), place) {
			return
		}
		found := traffic.RequestJWTs(traffic.AccessExchange{Headers: []traffic.HARHeader{{Name: place, Value: value}}})
		encrypted = encrypted || len(found) == 0 && jweRe.MatchString(value)
		for _, token := range found {
			if !slices.Contains(tokens, token) {
				tokens = append(tokens, token)
				places = append(places, jwtPlain(place, 60))
			}
		}
	}
	for _, h := range headers {
		if !strings.EqualFold(h.Name, "Cookie") {
			look(h.Name, h.Value)
			continue
		}
		for _, pair := range strings.Split(h.Value, ";") {
			cookie, value, _ := strings.Cut(strings.TrimSpace(pair), "=")
			look(cookie, value)
		}
	}
	switch {
	case len(tokens) == 1:
		return tokens[0], nil, nil
	case len(tokens) > 1:
		return "", places[:min(len(places), 8)], errors.New("the request carries several tokens: set token to the header or cookie of one")
	case encrypted:
		return "", nil, errors.New("the token is encrypted (JWE): it has no signature that a client can change")
	}
	return "", nil, errors.New("no JWT in this header or cookie of the request")
}

func jwtParse(raw string) (*jwtToken, error) {
	if len(raw) > jwtMaxToken {
		return nil, fmt.Errorf("the token is longer than %d bytes", jwtMaxToken)
	}
	t := &jwtToken{raw: raw}
	parts := strings.Split(raw, ".")
	t.payload = parts[1]
	object := func(part string) (out map[string]json.RawMessage) {
		b, err := base64.RawURLEncoding.DecodeString(part)
		if err != nil || json.Unmarshal(b, &out) != nil {
			return nil
		}
		return out
	}
	var err error
	t.header, t.claims = object(parts[0]), object(parts[1])
	t.signature, err = base64.RawURLEncoding.DecodeString(parts[2])
	if t.header == nil || t.claims == nil || err != nil {
		return nil, errors.New("the token cannot be decoded: its header and claims have to be JSON objects")
	}
	t.alg, t.kid = jwtText(t.header["alg"]), jwtText(t.header["kid"])
	return t, nil
}

// jwtText returns a JSON string, "" for anything else.
func jwtText(raw json.RawMessage) string {
	var s string
	_ = json.Unmarshal(raw, &s)
	return s
}

func (t *jwtToken) symmetric() bool { return strings.HasPrefix(strings.ToUpper(t.alg), "HS") }

// keyType is the kty of the keys that verify the token, "" for an algorithm
// without a public key.
func (t *jwtToken) keyType() string {
	switch {
	case strings.HasPrefix(t.alg, "RS"), strings.HasPrefix(t.alg, "PS"):
		return "RSA"
	case strings.HasPrefix(t.alg, "ES"):
		return "EC"
	case t.alg == "EdDSA", t.alg == "Ed25519":
		return "OKP"
	}
	return ""
}

// unsigned returns the header with another algorithm and the claims as they are.
func (t *jwtToken) unsigned(alg string) string {
	header := maps.Clone(t.header)
	header["alg"], _ = json.Marshal(alg)
	b, _ := json.Marshal(header)
	return base64.RawURLEncoding.EncodeToString(b) + "." + t.payload
}

func (t *jwtToken) hs256(key []byte) string {
	mac := hmac.New(sha256.New, key)
	input := t.unsigned("HS256")
	mac.Write([]byte(input))
	return input + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

// signed is what the signature covers, with the dot after it.
func (t *jwtToken) signed() string { return t.raw[:strings.LastIndexByte(t.raw, '.')+1] }

// tampered changes a byte in the middle of the signature: the last character can
// hold spare bits that no server reads.
func (t *jwtToken) tampered() string {
	signature := slices.Clone(t.signature)
	signature[len(signature)/2] ^= 1
	return t.signed() + base64.RawURLEncoding.EncodeToString(signature)
}

// time reads a NumericDate, the zero time when there is none that can be used.
func (t *jwtToken) time(claim string) time.Time {
	seconds, err := strconv.ParseFloat(string(t.claims[claim]), 64)
	if err != nil || !(seconds > 0 && seconds < 253402300800) { // the year 10000
		return time.Time{}
	}
	return time.Unix(int64(seconds), 0).UTC()
}

func (t *jwtToken) expiredAt(now time.Time) bool {
	exp := t.time("exp")
	return !exp.IsZero() && exp.Before(now)
}

var (
	jwtMailRe    = regexp.MustCompile(`[^\s"'<>/:,;]+(?:@|%40)[^\s"'<>/:,;]+`)
	jwtKidPathRe = regexp.MustCompile(`[/\\]|\.\.`)
	jwtKidCodeRe = regexp.MustCompile("['\"`;|$()\\s]")
)

func (c *jwtCheck) describe(now time.Time) *jwtShown {
	t := c.token
	out := &jwtShown{
		Algorithm: c.show(t.alg, 32), Type: c.show(jwtText(t.header["typ"]), 32), KeyID: c.show(t.kid, 64),
		Issuer: c.show(jwtText(t.claims["iss"]), 200), Audience: c.list(jwtTexts(t.claims["aud"]), 5, 100),
		AuthorizedParty: c.show(jwtText(t.claims["azp"]), 100),
	}
	for _, scope := range append(jwtTexts(t.claims["scope"]), jwtTexts(t.claims["scp"])...) {
		out.Scope = append(out.Scope, strings.Fields(scope)...)
	}
	out.Scope = c.list(out.Scope, 20, 60)
	switch {
	case strings.Contains(t.kid, "://"):
		out.KeyIDLooksLike = "url"
	case jwtKidCodeRe.MatchString(t.kid):
		out.KeyIDLooksLike = "query"
	case jwtKidPathRe.MatchString(t.kid):
		out.KeyIDLooksLike = "path"
	}
	observe := func(seen bool, what string) {
		if seen {
			out.Observations = append(out.Observations, what)
		}
	}
	for _, name := range []string{"jku", "x5u", "jwk", "x5c"} {
		if _, has := t.header[name]; has {
			out.KeyHeaders = append(out.KeyHeaders, name)
		}
	}
	expires, issued, notBefore := t.time("exp"), t.time("iat"), t.time("nbf")
	stamp := func(at time.Time) string {
		if at.IsZero() {
			return ""
		}
		return at.Format(time.RFC3339)
	}
	out.Expires, out.Issued, out.NotBefore = stamp(expires), stamp(issued), stamp(notBefore)
	start := issued
	if start.IsZero() {
		start = notBefore
	}
	if !expires.IsZero() && !start.IsZero() {
		out.LifetimeS = int64(expires.Sub(start).Seconds())
	}
	for _, name := range slices.Sorted(maps.Keys(t.claims)) {
		if !slices.Contains([]string{"iss", "aud", "azp", "scope", "scp", "exp", "iat", "nbf"}, name) {
			out.OtherClaims = append(out.OtherClaims, name)
		}
	}
	out.OtherClaims = c.list(out.OtherClaims, 40, 40)
	observe(t.expiredAt(now), "expired")
	observe(t.claims["exp"] == nil, "no_exp")
	observe(t.claims["exp"] != nil && expires.IsZero(), "exp_is_not_a_time")
	observe(out.LifetimeS > int64(jwtLongLifetime.Seconds()), "lifetime_above_24_hours")
	observe(t.symmetric(), "symmetric_algorithm")
	observe(len(t.signature) == 0, "no_signature")
	observe(len(out.KeyHeaders) > 0, "key_location_in_header")
	return out
}

// jwtTexts returns a JSON string, or the strings of a list.
func jwtTexts(raw json.RawMessage) (out []string) {
	if s := jwtText(raw); s != "" {
		return []string{s}
	}
	_ = json.Unmarshal(raw, &out) // an element of another type is read as ""
	return slices.DeleteFunc(out, func(s string) bool { return s == "" })
}

// ---- text of the token and of the target ----

// hide keeps a token out of every text that is shown from now on, its claims and
// its signature on their own as well.
func (c *jwtCheck) hide(token string) {
	c.secrets = append(c.secrets, token)
	for _, part := range strings.Split(token, ".")[1:] {
		if len(part) >= 8 && !slices.Contains(c.secrets, part) {
			c.secrets = append(c.secrets, part)
		}
	}
	// A whole token goes before its parts.
	slices.SortStableFunc(c.secrets, func(a, b string) int { return len(b) - len(a) })
}

// show returns a text for the result: without a token, a secret or a mail address,
// in printable ASCII, and marked when it was cut.
func (c *jwtCheck) show(s string, most int) string {
	for _, secret := range c.secrets {
		if len(s) >= len(secret) {
			s = traffic.RedactProbeSecret(s, secret, redactedProbeValue)
		}
	}
	return jwtPlain(jwtMailRe.ReplaceAllString(sourceintel.RedactSecrets(s), "<mail>"), most)
}

func jwtPlain(s string, most int) string {
	s = strings.Map(func(r rune) rune {
		if r < ' ' || r > '~' {
			return '?'
		}
		return r
	}, s)
	if len(s) > most {
		return s[:most] + "..."
	}
	return s
}

// list shows the first values and says how many more there are.
func (c *jwtCheck) list(values []string, most, length int) []string {
	var out []string
	for _, v := range values[:min(len(values), most)] {
		out = append(out, c.show(v, length))
	}
	if more := len(values) - most; more > 0 {
		out = append(out, fmt.Sprintf("(%d more)", more))
	}
	return out
}

// ---- signature ----

// room reports whether n more requests may be sent.
func (c *jwtCheck) room(n int) bool {
	return c.sender.stopped == "" && c.sender.sent+n <= c.budget
}

// withToken is the request with another token wherever it carries this one, and
// without the header or cookie that holds it for "".
func (c *jwtCheck) withToken(token string) traffic.AccessExchange {
	swap := func(s string) string { return strings.ReplaceAll(s, c.token.raw, token) }
	x := c.x
	x.URL, x.Body, x.Headers = swap(x.URL), []byte(swap(string(x.Body))), nil
	for _, h := range c.x.Headers {
		if token == "" && strings.Contains(h.Value, c.token.raw) {
			if !strings.EqualFold(h.Name, "Cookie") {
				continue
			}
			pairs := slices.DeleteFunc(strings.Split(h.Value, ";"), func(pair string) bool { return strings.Contains(pair, c.token.raw) })
			if h.Value = strings.TrimSpace(strings.Join(pairs, ";")); h.Value == "" {
				continue
			}
		}
		h.Value = swap(h.Value)
		x.Headers = append(x.Headers, h)
	}
	return x
}

// withoutToken takes the token that was sent out of an answer that repeats it.
func (c *jwtCheck) withoutToken(a traffic.AccessAnswer, token string) traffic.AccessAnswer {
	a.Body = []byte(traffic.RedactProbeSecret(string(a.Body), token, redactedProbeValue))
	a.Headers = slices.Clone(a.Headers)
	for i := range a.Headers {
		a.Headers[i].Value = traffic.RedactProbeSecret(a.Headers[i].Value, token, redactedProbeValue)
	}
	return a
}

func (c *jwtCheck) send(token string) (traffic.AccessAnswer, authMatrixAnswer) {
	if token != "" && token != jwtNotAToken {
		c.hide(token)
	}
	answer, step, err := c.deliver("", "", c.withToken(token))
	switch {
	case err != nil:
		step.Error = "not_sent"
	case step.Error == "" && !answer.Whole:
		step.Error = "incomplete_answer"
	}
	return c.withoutToken(answer, token), step.authMatrixAnswer
}

func jwtAlike(a, b traffic.AccessAnswer) bool {
	alike, known := traffic.AlikePages(traffic.NewProbePage(a, "", ""), traffic.NewProbePage(b, "", ""))
	return alike && known
}

// allowed reports whether an answer is the one that the token gets. Who the
// token names does not matter: every variant names the same account. A POST is
// read by its content too, since a refusal can come with status 200.
func (c *jwtCheck) allowed(got traffic.AccessAnswer) bool {
	return jwtAlike(c.base, got) || traffic.CompareAccess(c.x.Method, false, c.x.Answer, c.base, got).Outcome == "same"
}

// classify reads the answer to a changed token.
func (c *jwtCheck) classify(got traffic.AccessAnswer, shown authMatrixAnswer) (result, reason string) {
	if shown.Error != "" {
		return "inconclusive", shown.Error
	}
	like := slices.ContainsFunc(c.refused, func(a traffic.AccessAnswer) bool { return jwtAlike(a, got) })
	if !like && c.allowed(got) {
		return "accepted", ""
	}
	d := traffic.CompareAccess(c.x.Method, false, c.x.Answer, c.base, got)
	switch {
	case d.Outcome == "denied":
		return "refused", d.Reason
	case like:
		return "refused", "same_as_negative_control"
	case got.Status >= 400 && got.Status < 500:
		return "refused", d.Reason
	}
	return "inconclusive", d.Reason
}

// checkSignature sends the controls and the variants that need no key. It reports
// whether the answer depends on the token.
func (c *jwtCheck) checkSignature() bool {
	s := &jwtSignature{Baseline: []authMatrixAnswer{}}
	c.out.Signature = s
	stop := func(verdict, reason string) bool {
		c.out.Verdict, c.out.Reason = verdict, reason
		return false
	}
	if !c.room(3) {
		c.out.NotChecked = append(c.out.NotChecked, "signature")
		return stop("inconclusive", "no request was left for the controls")
	}
	base, shown := c.send(c.token.raw)
	s.Baseline = append(s.Baseline, shown)
	if shown.Error != "" {
		return stop("inconclusive", "the recorded request got no usable answer: "+shown.Error)
	}
	if problem := traffic.AccessBaselineProblem(base); problem != "" {
		return stop("inconclusive", "the recorded request is not allowed any more ("+strings.TrimPrefix(problem, "owner_")+"): record a fresh one")
	}
	c.base = base

	negative, shown := c.send("")
	s.NegativeControl = &jwtVariant{Variant: "no_token", Result: "refused", Reason: "other_answer", Answers: []authMatrixAnswer{shown}}
	switch {
	case shown.Error != "" || negative.Status >= 500:
		s.NegativeControl.Result, s.NegativeControl.Reason = "inconclusive", shown.Error
		return stop("inconclusive", "the request without the token got no usable answer")
	case c.allowed(negative) && traffic.DeniesAccess(base.Body):
		s.NegativeControl.Result, s.NegativeControl.Reason = "accepted", "same_answer"
		return stop("inconclusive", "the recorded request is refused already: record a fresh one")
	case c.allowed(negative):
		s.NegativeControl.Result, s.NegativeControl.Reason = "accepted", "same_answer"
		return stop("not_decisive", "the answer is the same without the token: the page is public, or another credential of the request decides")
	}
	if d := traffic.CompareAccess(c.x.Method, false, c.x.Answer, base, negative); d.Outcome == "denied" {
		s.NegativeControl.Reason = d.Reason
	}
	// A page that repeats its request, or an application that treats a bad token
	// as a guest behind a gateway that only wants a header, answers any value alike.
	other, shown := c.send(jwtNotAToken)
	s.NegativeControl.Answers = append(s.NegativeControl.Answers, shown)
	if shown.Error != "" {
		return stop("inconclusive", "the control with a value that is no token got no usable answer")
	}
	if c.allowed(other) {
		return stop("not_decisive", "a value that is no token gets the same answer")
	}
	c.refused = []traffic.AccessAnswer{negative}
	if other.Status < 500 {
		c.refused = append(c.refused, other)
	}

	if t := c.token; len(t.signature) > 0 {
		c.try("tampered_signature", t.tampered())
		c.try("empty_signature", t.signed())
	} else {
		c.skip("tampered_signature", "the recorded token has no signature")
		c.skip("empty_signature", "the recorded token has no signature")
	}
	none := c.token.unsigned("none") + "."
	if none == c.token.raw {
		c.skip("unsigned", "the recorded token is the same")
	}
	if none == c.token.raw || c.try("unsigned", none) == "refused" {
		c.try("unsigned_other_case", c.token.unsigned("None")+".")
	}
	if c.token.keyType() == "" {
		c.skip("mismatched_alg", "the token names no algorithm with a public key")
	} else {
		key := make([]byte, 32)
		_, _ = rand.Read(key)
		c.try("mismatched_alg_random_key", c.token.hs256(key))
	}
	c.settle()
	return true
}

func (c *jwtCheck) skip(name, reason string) {
	c.out.Signature.Variants = append(c.out.Signature.Variants, &jwtVariant{Variant: name, Result: "skipped", Reason: reason})
}

// try sends one variant, and again when it was accepted. One request is kept for
// the baseline that follows.
func (c *jwtCheck) try(name, token string) string {
	if !c.room(3) {
		c.out.NotChecked = append(c.out.NotChecked, "signature: "+name)
		return ""
	}
	v := &jwtVariant{Variant: name}
	c.out.Signature.Variants = append(c.out.Signature.Variants, v)
	c.unsettled = append(c.unsettled, v)
	for i := range 2 {
		answer, shown := c.send(token)
		v.Answers = append(v.Answers, shown)
		if v.Result, v.Reason = c.classify(answer, shown); v.Result != "accepted" {
			if i == 1 {
				v.Result, v.Reason = "inconclusive", "accepted_only_once"
			}
			break
		}
	}
	return v.Result
}

// settle repeats the recorded request. When it does not get its answer any more,
// nobody knows since when: what was sent after the last good one decides nothing.
func (c *jwtCheck) settle() {
	good := false
	if c.room(1) {
		answer, shown := c.send(c.token.raw)
		c.out.Signature.Baseline = append(c.out.Signature.Baseline, shown)
		good = shown.Error == "" && c.allowed(answer)
	}
	for _, v := range c.unsettled {
		if !good {
			v.Result, v.Reason = "inconclusive", "no_good_baseline_afterwards"
		}
	}
	c.unsettled, c.settled = nil, c.settled || good
}

// checkPublishedKey signs with the public key as if it were a shared secret, which
// a server accepts that takes the algorithm from the token.
func (c *jwtCheck) checkPublishedKey(key []byte, looked bool) {
	const name = "mismatched_alg_published_key"
	switch {
	case c.token.keyType() == "":
		return
	case !looked:
		c.skip(name, "it needs the metadata check")
	case key == nil:
		c.skip(name, "the public key of the token was not found")
	case slices.ContainsFunc(c.out.Signature.Variants, func(v *jwtVariant) bool {
		return v.Variant == "mismatched_alg_random_key" && v.Result == "accepted"
	}):
		c.skip(name, "any key is accepted")
	default:
		if c.try(name, c.token.hs256(key)) != "" {
			c.settle()
		}
	}
}

// decide draws the verdict from the settled variants.
func (c *jwtCheck) decide() {
	names := map[string][]string{}
	for _, v := range c.out.Signature.Variants {
		names[v.Result] = append(names[v.Result], v.Variant)
	}
	if c.settled && c.token.expiredAt(time.Now().Add(-jwtClockLeeway)) {
		c.out.Token.Observations = append(c.out.Token.Observations, "expired_token_accepted")
	}
	switch {
	case len(names["accepted"]) > 0:
		c.out.Verdict, c.out.Reason = "confirmed", "accepted twice like the recorded token: "+strings.Join(names["accepted"], ", ")
	case len(names["inconclusive"]) > 0 || len(names["refused"]) == 0:
		c.out.Verdict, c.out.Reason = "inconclusive", "undecided: "+strings.Join(names["inconclusive"], ", ")
	default:
		c.out.Verdict, c.out.Reason = "not_detected", "refused: "+strings.Join(names["refused"], ", ")
	}
}
