package agent

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/traffic"
	"github.com/Autumn-27/artex/wire"
)

// The part of verify_jwt_oidc that reads what an identity provider announces and
// how its authorization endpoint treats redirect_uri. Nothing here sends a
// credential.

const (
	oidcMaxDocument = 256 << 10
	oidcMaxURL      = 8 << 10
	oidcMinRSABits  = 2048
	oidcShortState  = 8 // characters
	oidcSegment     = "redirect-check"
	// A name under .invalid never resolves (RFC 6761).
	oidcOtherHost     = "redirect-check.invalid"
	oidcOtherRedirect = "https://" + oidcOtherHost + "/callback"
	oidcOtherScheme   = "web+artex"
	oidcLoopbackHost  = "localhost:8080"
)

// oidcRow is one property in fixed words, with the values it was read from.
type oidcRow struct {
	Check string   `json:"check"`
	State string   `json:"state"` // ok, weak, info or unknown
	Seen  []string `json:"seen,omitempty"`
}

type oidcFetch struct {
	Document string `json:"document"`
	URL      string `json:"url"`
	Result   string `json:"result"` // read, not_a_document, not_in_scope or an error
	authMatrixAnswer
}

type oidcMetadata struct {
	Issuer     string         `json:"issuer"`
	IssuerFrom string         `json:"issuer_from"` // input, iss or origin
	Documents  []oidcFetch    `json:"documents"`
	Posture    []oidcRow      `json:"posture,omitempty"`
	Keys       int            `json:"keys,omitempty"`
	KeyKinds   map[string]int `json:"key_kinds,omitempty"`
}

type oidcDocument struct {
	Issuer             string   `json:"issuer"`
	Authorization      string   `json:"authorization_endpoint"`
	Token              string   `json:"token_endpoint"`
	Userinfo           string   `json:"userinfo_endpoint"`
	Registration       string   `json:"registration_endpoint"`
	Introspection      string   `json:"introspection_endpoint"`
	Revocation         string   `json:"revocation_endpoint"`
	JWKS               string   `json:"jwks_uri"`
	ResponseTypes      []string `json:"response_types_supported"`
	ResponseModes      []string `json:"response_modes_supported"`
	Grants             []string `json:"grant_types_supported"`
	PKCE               []string `json:"code_challenge_methods_supported"`
	TokenAuth          []string `json:"token_endpoint_auth_methods_supported"`
	IDTokenAlgs        []string `json:"id_token_signing_alg_values_supported"`
	RequestAlgs        []string `json:"request_object_signing_alg_values_supported"`
	RequestURI         *bool    `json:"request_uri_parameter_supported"`
	RequestURIRegister bool     `json:"require_request_uri_registration"`
}

type oidcIssuer struct {
	*url.URL
	from string
}

// issuer decides where the metadata is looked for.
func (c *jwtCheck) issuer(given string) (*oidcIssuer, error) {
	parse := func(raw string) *url.URL {
		u, err := url.Parse(strings.TrimSpace(raw))
		if err != nil || u.Scheme != "http" && u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
			return nil
		}
		return u
	}
	if given != "" {
		if u := parse(given); u != nil {
			return &oidcIssuer{u, "input"}, nil
		}
		return nil, errors.New("issuer has to be an http or https URL without a query, a fragment or a password")
	}
	if c.token != nil {
		if u := parse(jwtText(c.token.claims["iss"])); u != nil {
			return &oidcIssuer{u, "iss"}, nil
		}
	}
	u, err := url.Parse(c.x.URL)
	if err != nil {
		return nil, errors.New("the URL of the request cannot be read")
	}
	return &oidcIssuer{&url.URL{Scheme: u.Scheme, Host: u.Host}, "origin"}, nil
}

// get sends a GET without a credential. The target chooses some of these URLs, so
// each one is checked like a request of the model, and has to be a read.
func (c *jwtCheck) get(rawURL string, headers []traffic.HARHeader) (traffic.AccessAnswer, authMatrixAnswer) {
	refused := func(why string) (traffic.AccessAnswer, authMatrixAnswer) {
		return traffic.AccessAnswer{}, authMatrixAnswer{Error: why}
	}
	u, err := url.Parse(rawURL)
	if err != nil || len(rawURL) > oidcMaxURL || u.Scheme != "http" && u.Scheme != "https" || u.Hostname() == "" || u.User != nil {
		return refused("unusable_url")
	}
	x := traffic.AccessExchange{Method: http.MethodGet, URL: rawURL, Headers: headers}
	if _, err := probeSafetyCheck(x, false); err != nil {
		return refused("not_a_read_request")
	}
	if !c.room(1) {
		return refused("not_sent")
	}
	req := c.request(x)
	if validateWireRequests(c.sender.ctx, c.sender.tool, []wire.RawHTTPRequest{req}) != nil {
		return refused("not_in_scope")
	}
	answer, shown := c.sender.deliver(req, false)
	if shown.Error == "" && !answer.Whole {
		shown.Error = "incomplete_answer"
	}
	return answer, shown
}

// document reads one JSON document. usable says whether out holds what is needed.
func (c *jwtCheck) document(name, rawURL string, out any, usable func() bool) bool {
	answer, shown := c.get(rawURL, []traffic.HARHeader{{Name: "Accept", Value: "application/json"}})
	row := oidcFetch{Document: name, URL: c.show(rawURL, 200), Result: shown.Error, authMatrixAnswer: shown}
	row.Error = ""
	if shown.Error == "" {
		row.Result = "not_a_document"
		if answer.Status == http.StatusOK && len(answer.Body) <= oidcMaxDocument {
			// A member of an unexpected type leaves the others readable. The decoder
			// itself refuses a nesting that is too deep.
			err := json.Unmarshal(answer.Body, out)
			var wrongType *json.UnmarshalTypeError
			if (err == nil || errors.As(err, &wrongType)) && usable() {
				row.Result = "read"
			}
		}
	}
	if shown.Error == "not_sent" {
		c.out.NotChecked = append(c.out.NotChecked, "metadata: "+name)
	}
	c.out.Metadata.Documents = append(c.out.Metadata.Documents, row)
	return row.Result == "read"
}

// checkMetadata reads the metadata and the key set. It returns the public key of
// the token in PEM form, nil when it is not there.
func (c *jwtCheck) checkMetadata(issuer *oidcIssuer) []byte {
	out := &oidcMetadata{Issuer: c.show(issuer.String(), 200), IssuerFrom: issuer.from, Documents: []oidcFetch{}}
	c.out.Metadata = out
	origin, path := issuer.Scheme+"://"+issuer.Host, strings.TrimSuffix(issuer.EscapedPath(), "/")
	var doc oidcDocument
	usable := func() bool { return doc.Issuer != "" }
	if !c.document("openid-configuration", origin+path+"/.well-known/openid-configuration", &doc, usable) {
		doc = oidcDocument{}
		// RFC 8414 puts the name before the path of the issuer.
		if !c.document("oauth-authorization-server", origin+"/.well-known/oauth-authorization-server"+path, &doc, usable) {
			return nil
		}
	}
	c.posture(issuer, doc)
	if doc.JWKS == "" {
		return nil
	}
	var set struct {
		Keys []oidcKey `json:"keys"`
	}
	if !c.document("jwks", doc.JWKS, &set, func() bool { return set.Keys != nil }) {
		return nil
	}
	return c.keySet(set.Keys)
}

func (c *jwtCheck) row(check, state string, seen ...string) {
	c.out.Metadata.Posture = append(c.out.Metadata.Posture, oidcRow{check, state, c.list(seen, 8, 60)})
}

func (c *jwtCheck) posture(issuer *oidcIssuer, doc oidcDocument) {
	same := func(a, b string) string {
		switch {
		case a == b:
			return "ok"
		case strings.TrimSuffix(a, "/") == strings.TrimSuffix(b, "/"), issuer.from == "origin":
			return "info"
		}
		return "weak"
	}
	c.row("issuer_matches_address", same(doc.Issuer, issuer.String()), doc.Issuer)
	iss := ""
	if c.token != nil {
		iss = jwtText(c.token.claims["iss"])
	}
	if iss == "" {
		c.row("issuer_matches_token", "unknown")
	} else {
		c.row("issuer_matches_token", same(doc.Issuer, iss), doc.Issuer, iss)
	}

	var plain, hosts []string
	for _, e := range []struct{ name, url string }{
		{"authorization_endpoint", doc.Authorization}, {"token_endpoint", doc.Token}, {"userinfo_endpoint", doc.Userinfo},
		{"registration_endpoint", doc.Registration}, {"introspection_endpoint", doc.Introspection}, {"revocation_endpoint", doc.Revocation}, {"jwks_uri", doc.JWKS},
	} {
		if e.url == "" {
			continue
		}
		u, err := url.Parse(e.url)
		if err != nil || u.Scheme != "https" {
			plain = append(plain, e.name)
		}
		if err == nil && u.Host != "" {
			hosts = append(hosts, u.Host)
		}
	}
	slices.Sort(hosts)
	c.row("endpoints_use_https", oidcState(plain == nil, "weak"), plain...)
	c.row("endpoint_hosts", "info", slices.Compact(hosts)...)

	announced := func(check string, values []string, bad string, state string) {
		if len(values) == 0 {
			c.row(check, "unknown")
			return
		}
		c.row(check, oidcState(!slices.Contains(values, bad), state), values...)
	}
	var fronts []string // what the authorization endpoint hands out itself
	for _, t := range doc.ResponseTypes {
		fronts = append(fronts, strings.Fields(t)...)
	}
	implicit := slices.Contains(fronts, "token") || slices.Contains(doc.Grants, "implicit")
	if len(fronts)+len(doc.Grants) == 0 {
		c.row("implicit_grant", "unknown")
	} else {
		c.row("implicit_grant", oidcState(!implicit, "weak"), append(slices.Clone(doc.ResponseTypes), doc.Grants...)...)
	}
	announced("password_grant", doc.Grants, "password", "weak")
	switch {
	case len(doc.PKCE) == 0:
		c.row("pkce", "unknown", "none announced")
	default:
		c.row("pkce", oidcState(slices.Contains(doc.PKCE, "S256"), "weak"), doc.PKCE...)
	}
	announced("public_clients", doc.TokenAuth, "none", "info")
	announced("unsigned_id_token", doc.IDTokenAlgs, "none", "weak")
	announced("unsigned_request_object", doc.RequestAlgs, "none", "info")
	switch {
	case doc.RequestURI == nil:
		c.row("request_uri", "unknown")
	case *doc.RequestURI && !doc.RequestURIRegister:
		c.row("request_uri", "info", "supported, no registration required")
	case *doc.RequestURI:
		c.row("request_uri", "ok", "supported, registration required")
	default:
		c.row("request_uri", "ok", "not supported")
	}
	if len(doc.ResponseModes) == 0 {
		c.row("response_modes", "unknown")
	} else {
		c.row("response_modes", "info", doc.ResponseModes...)
	}
}

func oidcState(ok bool, otherwise string) string {
	if ok {
		return "ok"
	}
	return otherwise
}

// ---- key set ----

type oidcKey struct {
	Type  string          `json:"kty"`
	ID    string          `json:"kid"`
	Curve string          `json:"crv"`
	N     string          `json:"n"`
	E     string          `json:"e"`
	X     string          `json:"x"`
	Y     string          `json:"y"`
	D     json.RawMessage `json:"d"`
	P     json.RawMessage `json:"p"`
	Q     json.RawMessage `json:"q"`
	K     json.RawMessage `json:"k"`
}

func oidcBytes(s string) []byte {
	b, _ := base64.RawURLEncoding.DecodeString(strings.TrimRight(s, "="))
	return b
}

// keySet describes the published keys and returns the one of the token.
func (c *jwtCheck) keySet(keys []oidcKey) []byte {
	out := c.out.Metadata
	out.Keys, out.KeyKinds = len(keys), map[string]int{}
	var short, secret []string
	var mine []oidcKey
	known := false
	for _, k := range keys {
		kind := k.Type
		if !slices.Contains([]string{"RSA", "EC", "OKP", "oct"}, kind) {
			kind = "other"
		}
		out.KeyKinds[kind]++
		if bits := new(big.Int).SetBytes(oidcBytes(k.N)).BitLen(); kind == "RSA" && bits < oidcMinRSABits {
			short = append(short, strconv.Itoa(bits)+" bits")
		}
		for _, member := range []struct {
			name  string
			value json.RawMessage
		}{{"d", k.D}, {"p", k.P}, {"q", k.Q}, {"k", k.K}} {
			if len(member.value) > 0 && string(member.value) != "null" {
				secret = append(secret, "member "+member.name+" of a key of type "+kind)
			}
		}
		if c.token == nil {
			continue
		}
		known = known || c.token.kid != "" && k.ID == c.token.kid
		if k.Type == c.token.keyType() && k.ID == c.token.kid {
			mine = append(mine, k)
		}
	}
	if out.KeyKinds["RSA"] > 0 {
		c.row("rsa_key_size", oidcState(short == nil, "weak"), short...)
	}
	slices.Sort(secret)
	c.row("secret_key_published", oidcState(secret == nil, "weak"), slices.Compact(secret)...)
	if c.token == nil {
		return nil
	}
	switch {
	case c.token.kid == "":
		c.row("key_of_token", "unknown", "the token has no kid")
	case known:
		c.row("key_of_token", "ok", "published")
	default:
		c.row("key_of_token", "info", "the kid of the token is not published")
	}
	if c.token.kid == "" && len(mine) == 0 {
		// Without a kid the key is only known when there is one of its type.
		for _, k := range keys {
			if k.Type == c.token.keyType() {
				mine = append(mine, k)
			}
		}
	}
	if len(mine) != 1 {
		return nil
	}
	return mine[0].pem()
}

// pem returns the public key as a server would keep it in a file, nil when it
// cannot be used.
func (k oidcKey) pem() []byte {
	var public any
	switch k.Type {
	case "RSA":
		n, e := oidcBytes(k.N), new(big.Int).SetBytes(oidcBytes(k.E))
		if len(n) == 0 || e.BitLen() == 0 || e.BitLen() > 31 {
			return nil
		}
		public = &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(e.Int64())}
	case "EC":
		curve := map[string]elliptic.Curve{"P-256": elliptic.P256(), "P-384": elliptic.P384(), "P-521": elliptic.P521()}[k.Curve]
		if curve == nil {
			return nil
		}
		key, err := ecdsa.ParseUncompressedPublicKey(curve, slices.Concat([]byte{4}, oidcBytes(k.X), oidcBytes(k.Y)))
		if err != nil {
			return nil
		}
		public = key
	case "OKP":
		x := oidcBytes(k.X)
		if k.Curve != "Ed25519" || len(x) != ed25519.PublicKeySize {
			return nil
		}
		public = ed25519.PublicKey(x)
	}
	der, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		return nil
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
}

// ---- authorization request ----

type oidcAuthorize struct {
	RedirectURI        string       `json:"redirect_uri"`                  // redirect_uri_not_validated, validated or inconclusive
	AuthorizationCache string       `json:"authorization_cache,omitempty"` // ok or cacheable when control returns 200
	Recorded           []oidcRow    `json:"recorded"`
	Control            *oidcProbe   `json:"control,omitempty"`
	Probes             []*oidcProbe `json:"probes,omitempty"`
}

type oidcProbe struct {
	Probe  string `json:"probe"`
	Result string `json:"result"`
	Reason string `json:"reason,omitempty"`
	authMatrixAnswer
	Location string `json:"location,omitempty"` // without its query

	answer traffic.AccessAnswer
	target *url.URL // of the redirect
}

type oidcAuthorizeRequest struct {
	url        *url.URL
	registered *url.URL
	headers    []traffic.HARHeader
}

// oidcReadAuthorize reads the recorded authorization request, without the
// credentials that it carried.
func oidcReadAuthorize(ctx context.Context, id string) (*oidcAuthorizeRequest, error) {
	store := WireRecorderFrom(ctx).(accessExchangeReader) // newProber has checked both
	taskID, _ := strconv.ParseInt(wireTaskID(ctx), 10, 64)
	x, err := store.AccessExchange(ctx, taskID, id)
	if err != nil {
		return nil, errors.New("authorization_exchange_id cannot be read: it has to be the id of a complete exchange of this task")
	}
	u, err := url.Parse(x.URL)
	if err != nil || x.Method != http.MethodGet {
		return nil, errors.New("authorization_exchange_id has to be a GET request")
	}
	query := u.Query()
	registered, err := url.Parse(query.Get("redirect_uri"))
	if err != nil || registered.Scheme == "" || registered.Opaque != "" || query.Get("client_id") == "" {
		return nil, errors.New("the authorization request needs client_id and an absolute redirect_uri in its query")
	}
	u = oidcWithQuery(u, map[string]string{"id_token_hint": ""}) // a token of the user
	_, carried := traffic.SplitAccessHeaders(x.Headers)
	return &oidcAuthorizeRequest{url: u, registered: registered, headers: carried}, nil
}

// oidcWithQuery replaces parameters, or removes those with an empty value. The
// others stay as they are, byte for byte.
func oidcWithQuery(u *url.URL, set map[string]string) *url.URL {
	var pairs []string
	for _, pair := range strings.Split(u.RawQuery, "&") {
		key, _, _ := strings.Cut(pair, "=")
		name, err := url.QueryUnescape(key)
		if value, changed := set[name]; err == nil && changed {
			if value == "" {
				continue
			}
			pair = key + "=" + url.QueryEscape(value)
		}
		pairs = append(pairs, pair)
	}
	out := *u
	out.RawQuery = strings.Join(pairs, "&")
	return &out
}

func (r *oidcAuthorizeRequest) recorded(c *jwtCheck) []oidcRow {
	q := r.url.Query()
	var rows []oidcRow
	row := func(check, state string, seen ...string) {
		rows = append(rows, oidcRow{check, state, c.list(seen, 8, 60)})
	}
	length := func(name string) string {
		switch n := len(q.Get(name)); {
		case n == 0:
			return "absent"
		case n < oidcShortState:
			return "short: " + strconv.Itoa(n) + " characters"
		default:
			return strconv.Itoa(n) + " characters"
		}
	}
	types := strings.Fields(q.Get("response_type"))
	switch {
	case slices.Contains(types, "token"):
		row("response_type", "weak", q.Get("response_type"))
	case slices.Contains(types, "code"):
		row("response_type", "ok", q.Get("response_type"))
	default:
		row("response_type", "info", q.Get("response_type"))
	}
	row("state", "info", length("state"))
	switch {
	case q.Get("nonce") != "":
		row("nonce", "ok", length("nonce"))
	case slices.Contains(types, "id_token"):
		row("nonce", "weak", "absent, and the answer holds an ID token")
	case slices.Contains(strings.Fields(q.Get("scope")), "openid"):
		row("nonce", "info", "absent, and an ID token is asked for with a code")
	default:
		row("nonce", "info", "no ID token is asked for")
	}
	switch method := q.Get("code_challenge_method"); {
	case q.Get("code_challenge") == "":
		row("code_challenge", "weak", "absent")
	case method == "":
		row("code_challenge", "weak", "no method, which means plain")
	default:
		row("code_challenge", oidcState(method == "S256", "weak"), method)
	}
	host := r.registered.Hostname()
	switch {
	case r.registered.Scheme == "https":
		row("redirect_uri", "ok", "https", host)
	case r.registered.Scheme != "http" || slices.Contains([]string{"127.0.0.1", "::1", "localhost"}, host):
		row("redirect_uri", "info", r.registered.Scheme, host) // a native application (RFC 8252)
	default:
		row("redirect_uri", "weak", "http", host)
	}
	return rows
}

// checkAuthorize sends the recorded authorization request without a session, then
// with another redirect_uri and without PKCE.
func (c *jwtCheck) checkAuthorize(r *oidcAuthorizeRequest) {
	out := &oidcAuthorize{RedirectURI: "inconclusive", Recorded: r.recorded(c)}
	c.out.AuthorizationRequest = out
	send := func(name string, u *url.URL) *oidcProbe {
		p := &oidcProbe{Probe: name}
		p.answer, p.authMatrixAnswer = c.get(u.String(), r.headers)
		for _, h := range p.answer.Headers {
			if p.Status >= 300 && p.Status < 400 && strings.EqualFold(h.Name, "Location") {
				p.target, _ = u.Parse(h.Value)
				p.Location = c.show(traffic.AccessRedirect(u.String(), p.answer), 120)
			}
		}
		return p
	}
	type change struct {
		name  string
		set   map[string]string
		judge func(control, got *oidcProbe) (result, reason string)
	}
	longer := r.registered.JoinPath(oidcSegment)
	other, _ := url.Parse(oidcOtherRedirect)
	otherScheme := *r.registered
	if strings.EqualFold(otherScheme.Scheme, oidcOtherScheme) {
		otherScheme.Scheme = "http"
	} else {
		otherScheme.Scheme = oidcOtherScheme
	}
	redirect := func(to *url.URL) func(_, _ *oidcProbe) (string, string) {
		return func(control, got *oidcProbe) (string, string) { return r.judgeRedirect(control, got, to) }
	}
	changes := []change{
		{"redirect_uri_other_host", map[string]string{"redirect_uri": other.String()}, redirect(other)},
		{"redirect_uri_longer_path", map[string]string{"redirect_uri": longer.String()}, redirect(longer)},
		{"redirect_uri_other_scheme", map[string]string{"redirect_uri": otherScheme.String()}, redirect(&otherScheme)},
	}
	if host := strings.ToLower(r.registered.Hostname()); host != "" && !slices.Contains([]string{"localhost", "127.0.0.1", "::1"}, host) {
		loopback := &url.URL{Scheme: "http", Host: oidcLoopbackHost, Path: r.registered.Path, RawPath: r.registered.RawPath}
		changes = append(changes, change{"redirect_uri_localhost", map[string]string{"redirect_uri": loopback.String()}, func(control, got *oidcProbe) (string, string) {
			return r.judgeLoopback(control, got, loopback)
		}})
	}
	if r.url.Query().Get("code_challenge") != "" {
		changes = append(changes, change{"no_code_challenge", map[string]string{"code_challenge": "", "code_challenge_method": ""}, r.judgePKCE})
	}
	out.Control = send("unchanged", r.url)
	control := out.Control
	switch {
	case control.Error != "":
		control.Result = "inconclusive"
	case control.Status >= 400 || oidcShowsError(control, false) || oidcErrorOf(control) != "" && !oidcAt(control.target, r.registered):
		control.Result = "refused"
	default:
		control.Result = "accepted"
	}
	if control.Result != "accepted" {
		if control.Reason = control.Error; control.Reason == "" {
			control.Reason = "the recorded request itself is refused: record a fresh one"
		}
		for _, ch := range changes {
			c.out.NotChecked = append(c.out.NotChecked, "authorization_request: "+ch.name)
		}
		return
	}
	if control.Status == http.StatusOK {
		if oidcHasNoStore(control.answer.Headers) {
			out.AuthorizationCache = "ok"
		} else {
			out.AuthorizationCache = "cacheable"
		}
	}
	for _, ch := range changes {
		if !c.room(1) {
			c.out.NotChecked = append(c.out.NotChecked, "authorization_request: "+ch.name)
			continue
		}
		p := send(ch.name, oidcWithQuery(r.url, ch.set))
		if p.Result, p.Reason = "inconclusive", p.Error; p.Error == "" {
			p.Result, p.Reason = ch.judge(control, p)
		}
		out.Probes = append(out.Probes, p)
	}
	validated := 0
	for _, p := range out.Probes {
		switch p.Probe {
		case "redirect_uri_other_host", "redirect_uri_longer_path", "redirect_uri_other_scheme":
		default:
			continue
		}
		switch p.Result {
		case "redirect_uri_not_validated":
			out.RedirectURI = p.Result
			return
		case "validated":
			validated++
		}
	}
	if validated == 3 {
		out.RedirectURI = "validated"
	}
}

// oidcHasNoStore reports whether any Cache-Control response header carries a
// no-store directive outside quoted directive values (RFC 9111).
func oidcHasNoStore(headers []traffic.HARHeader) bool {
	for _, h := range headers {
		if !strings.EqualFold(h.Name, "Cache-Control") {
			continue
		}
		v := h.Value
		for i := 0; i < len(v); {
			for i < len(v) && (v[i] == ' ' || v[i] == '\t' || v[i] == ',') {
				i++
			}
			if i >= len(v) {
				break
			}
			start := i
			inQuote, escaped := false, false
			for i < len(v) {
				ch := v[i]
				if inQuote {
					if escaped {
						escaped = false
					} else if ch == '\\' {
						escaped = true
					} else if ch == '"' {
						inQuote = false
					}
					i++
					continue
				}
				if ch == '"' {
					inQuote = true
					i++
					continue
				}
				if ch == ',' {
					break
				}
				i++
			}
			token := strings.TrimSpace(v[start:i])
			dir, _, _ := strings.Cut(token, "=")
			if strings.EqualFold(strings.TrimSpace(dir), "no-store") {
				return true
			}
		}
	}
	return false
}

var oidcErrorRe = regexp.MustCompile(`(?i)invalid[ _-]?(?:request|redirect|client|callback)|redirect[ _-]?ur[il][^<>\n]{0,60}(?:mismatch|not (?:registered|allowed|valid|match|whitelisted)|does(?: not|n't) match|invalid|must match)|mismatch[^<>\n]{0,30}redirect`)

// oidcHiddenRe finds what a page does not show.
var oidcHiddenRe = regexp.MustCompile(`(?is)<script\b.*?</script|<style\b.*?</style|<!--.*?-->`)

// oidcShowsError reads the page without the name that was sent, which holds the
// word invalid itself. The scripts of a login page can hold the text of every
// error: with scripts false they do not count.
func oidcShowsError(p *oidcProbe, scripts bool) bool {
	body := strings.ReplaceAll(string(p.answer.Body), oidcOtherHost, "")
	if !scripts {
		body = oidcHiddenRe.ReplaceAllString(body, " ")
	}
	return oidcErrorRe.MatchString(body)
}

// oidcErrorOf returns the error that a redirect carries.
func oidcErrorOf(p *oidcProbe) string {
	if p.target == nil {
		return ""
	}
	if e := p.target.Query().Get("error"); e != "" {
		return e
	}
	fragment, _ := url.ParseQuery(p.target.Fragment) // for a token in the front channel
	return fragment.Get("error")
}

// oidcAt reports whether a redirect goes to an address, whatever its query is.
func oidcAt(target, address *url.URL) bool {
	return target != nil && strings.EqualFold(target.Scheme, address.Scheme) && strings.EqualFold(target.Host, address.Host) &&
		strings.TrimSuffix(target.Path, "/") == strings.TrimSuffix(address.Path, "/")
}

const oidcLoginFirst = "it is answered like the unchanged request, a login may come before the check: a recorded request with prompt=none can be answered without one"

func (r *oidcAuthorizeRequest) judgeRedirect(control, got *oidcProbe, sent *url.URL) (string, string) {
	switch {
	case oidcAt(got.target, sent):
		return "redirect_uri_not_validated", "Location points to the changed address"
	case oidcAt(got.target, r.registered):
		return "validated", "Location points to the registered address"
	}
	return oidcRefusal(control, got, "validated")
}

// judgeLoopback distinguishes an accepted localhost callback (which may be a
// separately registered development redirect_uri) from missing validation.
func (r *oidcAuthorizeRequest) judgeLoopback(control, got *oidcProbe, sent *url.URL) (string, string) {
	switch {
	case oidcAt(got.target, sent):
		return "loopback_accepted", "Location points to the loopback address (possible registered dev callback)"
	case oidcAt(got.target, r.registered):
		return "refused", "Location points to the registered address"
	}
	return oidcRefusal(control, got, "refused")
}

func (r *oidcAuthorizeRequest) judgePKCE(control, got *oidcProbe) (string, string) {
	if oidcAt(got.target, r.registered) {
		switch e := oidcErrorOf(got); {
		case got.target.Query().Get("code") != "":
			return "not_enforced", "a code was issued without code_challenge"
		case e != "" && e != oidcErrorOf(control):
			return "enforced", "the redirect carries an error that the unchanged request does not get"
		}
	}
	return oidcRefusal(control, got, "enforced")
}

// oidcRefusal reads an answer that does not redirect to an address of the client.
func oidcRefusal(control, got *oidcProbe, refused string) (string, string) {
	switch {
	case got.Status >= 400 && got.Status < 500:
		return refused, "status_" + strconv.Itoa(got.Status)
	case got.Status < 400 && (oidcShowsError(got, false) || oidcShowsError(got, true) && !oidcShowsError(control, true) || oidcErrorOf(got) != "" && oidcErrorOf(control) == ""):
		return refused, "an error is shown that the unchanged request does not get"
	case got.Status == control.Status && got.Location == control.Location:
		return "inconclusive", oidcLoginFirst
	}
	return "inconclusive", fmt.Sprintf("status_%d, unlike the unchanged request", got.Status)
}
