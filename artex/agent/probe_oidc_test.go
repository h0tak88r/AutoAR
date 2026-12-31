package agent

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/traffic"
	"github.com/Autumn-27/artex/wire"
)

func (o jwtOutput) posture() string {
	var out []string
	for _, r := range o.Metadata.Posture {
		out = append(out, r.Check+"="+r.State)
	}
	return strings.Join(out, " ")
}

func (o jwtOutput) seen(check string) string {
	for _, r := range o.Metadata.Posture {
		if r.Check == check {
			return strings.Join(r.Seen, "|")
		}
	}
	return "no such row"
}

func (o jwtOutput) fetched() string {
	var out []string
	for _, d := range o.Metadata.Documents {
		out = append(out, d.Document+"="+d.Result)
	}
	return strings.Join(out, " ")
}

func (s *jwtShop) metadata(in map[string]any) (jwtOutput, string) {
	s.t.Helper()
	in["checks"] = []string{"metadata"}
	return s.call(s.ctx, in)
}

func TestOIDCPosture(t *testing.T) {
	s := newJWTShop(t, "RS256")
	s.publish(map[string]any{
		"token_endpoint": "https://login.idp.test/token", "userinfo_endpoint": "https://login.idp.test/me", "authorization_endpoint": "https://idp.test/authorize",
		"response_types_supported": []string{"code", "code id_token"}, "grant_types_supported": []string{"authorization_code", "refresh_token"},
		"code_challenge_methods_supported": []string{"plain", "S256"}, "token_endpoint_auth_methods_supported": []string{"client_secret_basic"},
		"id_token_signing_alg_values_supported": []string{"RS256"}, "request_object_signing_alg_values_supported": []string{"RS256"},
		"request_uri_parameter_supported": false, "response_modes_supported": []string{"query", "form_post"},
	})
	token := jwtBearer(s.issue(nil, nil))
	out, text := s.metadata(s.me(token))
	if got, want := out.posture(), "issuer_matches_address=ok issuer_matches_token=ok endpoints_use_https=weak endpoint_hosts=info implicit_grant=ok password_grant=ok pkce=ok public_clients=ok unsigned_id_token=ok unsigned_request_object=ok request_uri=ok response_modes=info rsa_key_size=ok secret_key_published=ok key_of_token=ok"; got != want {
		t.Errorf("posture:\n%s\nwant\n%s", got, want)
	}
	if out.seen("endpoints_use_https") != "jwks_uri" || out.seen("endpoint_hosts") != strings.TrimPrefix(s.srv.URL, "http://")+"|idp.test|login.idp.test" || out.seen("pkce") != "plain|S256" ||
		out.Metadata.IssuerFrom != "iss" || out.Metadata.Issuer != s.srv.URL || out.Metadata.Keys != 1 || out.Metadata.KeyKinds["RSA"] != 1 || out.RequestsSent != 2 || out.Verdict != "" || out.Signature != nil {
		t.Error(text)
	}
	// Nothing of the session goes to the provider.
	for _, h := range s.plain {
		if h.Get("Authorization") != "" || h.Get("Cookie") != "" {
			t.Errorf("a credential was sent: %v", h)
		}
	}

	for _, tc := range []struct {
		check, want, seen string
		doc               map[string]any
	}{
		{"implicit_grant", "weak", "code|token id_token", map[string]any{"response_types_supported": []string{"code", "token id_token"}}},
		{"implicit_grant", "weak", "code|implicit", map[string]any{"response_types_supported": []string{"code"}, "grant_types_supported": []string{"implicit"}}},
		{"implicit_grant", "ok", "id_token", map[string]any{"response_types_supported": []string{"id_token"}}},
		{"implicit_grant", "unknown", "", nil},
		{"password_grant", "weak", "password", map[string]any{"grant_types_supported": []string{"password"}}},
		{"password_grant", "unknown", "", nil},
		{"pkce", "weak", "plain", map[string]any{"code_challenge_methods_supported": []string{"plain"}}},
		{"pkce", "unknown", "none announced", nil},
		{"public_clients", "info", "none", map[string]any{"token_endpoint_auth_methods_supported": []string{"none"}}},
		{"unsigned_id_token", "weak", "RS256|none", map[string]any{"id_token_signing_alg_values_supported": []string{"RS256", "none"}}},
		{"unsigned_request_object", "info", "none", map[string]any{"request_object_signing_alg_values_supported": []string{"none"}}},
		{"request_uri", "info", "supported, no registration required", map[string]any{"request_uri_parameter_supported": true}},
		{"request_uri", "ok", "supported, registration required", map[string]any{"request_uri_parameter_supported": true, "require_request_uri_registration": true}},
		{"request_uri", "unknown", "", nil},
		{"response_modes", "unknown", "", nil},
		{"issuer_matches_address", "weak", "https://other.test", map[string]any{"issuer": "https://other.test"}},
		{"issuer_matches_address", "info", s.srv.URL + "/", map[string]any{"issuer": "{origin}/"}},
		{"issuer_matches_token", "weak", "https://other.test|" + s.srv.URL, map[string]any{"issuer": "https://other.test"}},
		{"password_grant", "ok", "a|b", map[string]any{"grant_types_supported": []string{"a", "b"}, "response_modes_supported": 7}}, // one member of another type
	} {
		s.publish(tc.doc)
		out, text := s.metadata(s.me(token))
		if !strings.Contains(" "+out.posture()+" ", " "+tc.check+"="+tc.want+" ") || out.seen(tc.check) != tc.seen {
			t.Errorf("%s: want %s with %q: %s", tc.check, tc.want, tc.seen, text)
		}
	}
}

func TestOIDCWhereTheMetadataIs(t *testing.T) {
	s := newJWTShop(t, "RS256")
	in := s.me(jwtBearer(s.issue(nil, map[string]any{"iss": "shop"})))
	const oauth = `{"issuer":"{origin}/realms/a"}`
	s.documents["/.well-known/oauth-authorization-server/realms/a"] = oauth
	in["issuer"] = s.srv.URL + "/realms/a/"
	out, text := s.metadata(in)
	if out.fetched() != "openid-configuration=not_a_document oauth-authorization-server=read" || out.Metadata.IssuerFrom != "input" ||
		!slices.Equal(s.hits, []string{"GET /realms/a/.well-known/openid-configuration", "GET /.well-known/oauth-authorization-server/realms/a"}) {
		t.Errorf("%v: %s", s.hits, text)
	}
	// The second document does not inherit what the first one had.
	s.documents["/realms/a/.well-known/openid-configuration"] = `{"grant_types_supported":["password"]}`
	if out, text = s.metadata(in); !strings.Contains(out.posture(), "password_grant=unknown") {
		t.Error(text)
	}
	// Without an issuer URL in the token the origin of the request is looked at.
	delete(in, "issuer")
	s.documents["/.well-known/openid-configuration"] = `{"issuer":"https://idp.test"}`
	out, text = s.metadata(in)
	if out.Metadata.IssuerFrom != "origin" || out.Metadata.Issuer != s.srv.URL || !strings.HasPrefix(out.posture(), "issuer_matches_address=info issuer_matches_token=info") {
		t.Error(text)
	}
	// Neither a redirect, a page, a large document nor a deep one is read.
	for name, doc := range map[string]string{
		"redirect": "302|/keys", "error": `500|{"issuer":"x"}`, "page": "<html>", "list": `[{"issuer":"x"}]`, "empty": "", "no issuer": `{"jwks_uri":"{origin}/keys"}`,
		"large": `{"issuer":"x","pad":"` + strings.Repeat("a", oidcMaxDocument) + `"}`,
		"deep":  `{"issuer":"x","pad":` + strings.Repeat("[", 20_000) + strings.Repeat("]", 20_000) + `}`,
	} {
		s.hits = nil
		s.documents["/.well-known/openid-configuration"] = doc
		if out, text = s.metadata(in); out.fetched() != "openid-configuration=not_a_document oauth-authorization-server=not_a_document" || len(s.hits) != 2 {
			t.Errorf("%s: %v %s", name, s.hits, text)
		}
	}
}

func TestOIDCStaysInScope(t *testing.T) {
	s := newJWTShop(t, "RS256")
	in := s.me(jwtBearer(s.issue(nil, map[string]any{"iss": "http://192.0.2.10/realm"})))
	out, text := s.metadata(in)
	if out.fetched() != "openid-configuration=not_in_scope oauth-authorization-server=not_in_scope" || out.RequestsSent != 0 || out.Stopped != "" || len(s.hits) != 0 {
		t.Error(text)
	}
	// The signature is decided all the same.
	s.anySignature = true
	delete(in, "checks")
	if out, text = s.call(s.ctx, in); out.Verdict != "confirmed" || out.Stopped != "" {
		t.Error(text)
	}
	s.anySignature = false
	in = s.me(jwtBearer(s.issue(nil, map[string]any{"jti": "x"})))
	for uri, want := range map[string]string{
		"http://192.0.2.10/keys": "not_in_scope", "file:///etc/hosts": "unusable_url", "{origin}/logout": "not_a_read_request", "{origin}/items/delete": "not_a_read_request",
		"http://user:pass@127.0.0.1/keys": "unusable_url", "::": "unusable_url", "http://127.0.0.1/" + strings.Repeat("a", oidcMaxURL): "unusable_url",
	} {
		s.hits = nil
		s.publish(map[string]any{"jwks_uri": uri})
		out, text = s.metadata(in)
		if out.fetched() != "openid-configuration=read jwks="+want || out.Stopped != "" || len(s.hits) != 1 || strings.Contains(text, "user:pass") {
			t.Errorf("%.60s: %v %s", uri, s.hits, text)
		}
	}
}

func TestOIDCKeySet(t *testing.T) {
	s := newJWTShop(t, "RS256")
	s.publish(nil)
	good := s.documents["/keys"]
	key := func(set map[string]any) map[string]any {
		var doc struct{ Keys []map[string]any }
		_ = json.Unmarshal([]byte(good), &doc)
		for k, v := range set {
			doc.Keys[0][k] = v
		}
		return doc.Keys[0]
	}
	small := b64(append([]byte{0x80}, make([]byte, 127)...))
	for _, tc := range []struct {
		name  string
		keys  []any
		row   string
		seen  string
		found bool // the key of the token could be used
	}{
		{"the key", []any{key(nil)}, "key_of_token=ok", "published", true},
		{"another key", []any{key(map[string]any{"kid": "old"})}, "key_of_token=info", "the kid of the token is not published", false},
		{"same kid twice", []any{key(nil), key(nil)}, "key_of_token=ok", "published", false},
		{"small RSA key", []any{key(map[string]any{"kid": "old", "n": small}), key(nil)}, "rsa_key_size=weak", "1024 bits", true},
		{"private members", []any{key(map[string]any{"d": "PRIVATE-VALUE", "p": "PRIVATE-VALUE", "q": nil})}, "secret_key_published=weak", "member d of a key of type RSA|member p of a key of type RSA", true},
		{"shared key", []any{key(nil), map[string]any{"kty": "oct", "k": "PRIVATE-VALUE"}}, "secret_key_published=weak", "member k of a key of type oct", true},
		{"unusable numbers", []any{key(map[string]any{"e": strings.Repeat("A_", 40)})}, "key_of_token=ok", "published", false},
		{"no modulus", []any{key(map[string]any{"n": "%"})}, "rsa_key_size=weak", "0 bits", false},
		{"no keys", []any{}, "key_of_token=info", "the kid of the token is not published", false},
		{"no objects", []any{1, "x", nil}, "key_of_token=info", "the kid of the token is not published", false},
	} {
		b, _ := json.Marshal(map[string]any{"keys": tc.keys})
		s.documents["/keys"] = string(b)
		out, text := s.call(s.ctx, s.me(jwtBearer(s.issue(nil, nil))))
		check, _, _ := strings.Cut(tc.row, "=")
		if !strings.Contains(out.posture(), tc.row) || out.seen(check) != tc.seen || (out.variant("mismatched_alg_published_key").Result == "refused") != tc.found || strings.Contains(text, "PRIVATE-VALUE") {
			t.Errorf("%s: %s", tc.name, text)
		}
	}
	// Without a kid the only key of the type is taken.
	s.documents["/keys"] = good
	out, text := s.call(s.ctx, s.me(jwtBearer(s.issue(map[string]any{"kid": nil}, nil))))
	if !strings.Contains(out.posture(), "key_of_token=unknown") || out.variant("mismatched_alg_published_key").Result != "refused" {
		t.Error(text)
	}
	s.documents["/keys"] = `{"error":"no keys"}`
	if out, text = s.metadata(s.me(jwtBearer(s.issue(nil, nil)))); out.fetched() != "openid-configuration=read jwks=not_a_document" {
		t.Error(text)
	}
}

func TestOIDCUnusableCurves(t *testing.T) {
	for _, k := range []oidcKey{
		{Type: "EC", Curve: "secp256k1", X: "AA", Y: "AA"}, {Type: "EC", Curve: "P-256", X: b64(make([]byte, 32)), Y: b64(make([]byte, 32))}, {Type: "EC", Curve: "P-256"},
		{Type: "OKP", Curve: "Ed25519", X: "AAAA"}, {Type: "OKP", Curve: "X25519", X: b64(make([]byte, 32))}, {Type: "RSA"}, {},
	} {
		if got := k.pem(); got != nil {
			t.Errorf("%+v: %s", k, got)
		}
	}
}

// A provider can put anything into its document, a token that it saw included.
func TestOIDCHostileDocument(t *testing.T) {
	s := newJWTShop(t, "RS256")
	token := s.issue(nil, nil)
	parts := strings.Split(token, ".")
	long := make([]string, 500)
	for i := range long {
		long[i] = fmt.Sprintf("\"\\\x01\u00e9%d%s", i, strings.Repeat("<", 10))
	}
	s.publish(map[string]any{
		"response_types_supported": []string{token, "x" + parts[1] + "y", parts[2], url.QueryEscape("Bearer " + token), "mail " + jwtTestMail, strings.Repeat("z", 1000)},
		"response_modes_supported": long, "grant_types_supported": long, "code_challenge_methods_supported": long, "token_endpoint_auth_methods_supported": long,
		"id_token_signing_alg_values_supported": long[:100], "request_object_signing_alg_values_supported": long[:100],
	})
	out, text := s.call(s.ctx, s.me(jwtBearer(token)))
	if out.fetched() != "openid-configuration=read jwks=read" || !strings.Contains(out.seen("response_modes"), "|(492 more)") {
		t.Errorf("%.3000s", text)
	}
	if got := out.seen("implicit_grant"); !strings.HasPrefix(got, "<redacted>|x<redacted>y|<redacted>|Bearer+<redacted>|mail <mail>|"+strings.Repeat("z", 60)+"...|") {
		t.Errorf("implicit_grant shows %s", got)
	}
}

func TestOIDCWithoutToken(t *testing.T) {
	s := newJWTShop(t, "RS256")
	s.publish(nil)
	out, text := s.metadata(s.me())
	if out.Token != nil || out.TokenProblem != "no JWT in this header or cookie of the request" || out.Metadata.IssuerFrom != "origin" || !strings.Contains(out.posture(), "issuer_matches_token=unknown") || strings.Contains(out.posture(), "key_of_token") {
		t.Error(text)
	}
	if _, text = s.call(s.ctx, s.me()); !strings.Contains(text, "metadata can be checked without a token") {
		t.Error(text)
	}
	sign := func(sub string) string { return testJWT("HS256", `{"sub":"`+sub+`"}`, "c2lnbmF0dXJl") }
	if out, text = s.metadata(s.me(jwtBearer(sign("a")), wire.Header{Name: "Cookie", Value: "other=" + sign("b")})); out.Token != nil || !strings.HasSuffix(out.TokenProblem, "set token to the header or cookie of one: Authorization, other") {
		t.Error(text)
	}
}

const oidcTestCallback = "https://app.test/cb"

// oidcEndpoint is an authorization endpoint. ok says which addresses it accepts.
func oidcEndpoint(ok func(string) bool, pkce bool, then func(w http.ResponseWriter, r *http.Request)) func(http.ResponseWriter, *http.Request) {
	return func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if !ok(q.Get("redirect_uri")) {
			http.Error(w, "The redirect_uri does not match a registered address", http.StatusBadRequest)
			return
		}
		if pkce && q.Get("code_challenge") == "" {
			http.Redirect(w, r, q.Get("redirect_uri")+"?error=invalid_request&state="+q.Get("state"), http.StatusFound)
			return
		}
		then(w, r)
	}
}

func TestOIDCAuthorizationRequest(t *testing.T) {
	exact := func(u string) bool { return u == oidcTestCallback }
	prefix := func(u string) bool { return strings.HasPrefix(u, oidcTestCallback) }
	any := func(string) bool { return true }
	login := func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/login?return_to="+url.QueryEscape(r.URL.String()), http.StatusFound)
	}
	back := func(query string) func(http.ResponseWriter, *http.Request) {
		return func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Location", r.URL.Query().Get("redirect_uri")+query) // no page that repeats it
			w.WriteHeader(http.StatusFound)
		}
	}
	page := func(body func(uri string) string) func(http.ResponseWriter, *http.Request) {
		return func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, body(r.URL.Query().Get("redirect_uri"))) }
	}
	for _, tc := range []struct {
		name     string
		endpoint func(http.ResponseWriter, *http.Request)
		verdict  string
		probes   string // other host, longer path, other scheme, localhost, no PKCE
	}{
		{"exact, then a login", oidcEndpoint(exact, false, login), "validated", "validated validated validated refused inconclusive"},
		{"exact, PKCE enforced", oidcEndpoint(exact, true, back("?error=login_required")), "validated", "validated validated validated refused enforced"},
		{"PKCE error in the fragment, else a login", oidcEndpoint(exact, false, func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Query().Get("code_challenge") == "" {
				back("#error=invalid_request")(w, r)
				return
			}
			login(w, r)
		}), "validated", "validated validated validated refused enforced"},
		{"prefix", oidcEndpoint(prefix, false, back("?error=login_required")), "redirect_uri_not_validated", "validated redirect_uri_not_validated validated refused inconclusive"},
		{"not validated", oidcEndpoint(any, false, back("#error=login_required")), "redirect_uri_not_validated", "redirect_uri_not_validated redirect_uri_not_validated redirect_uri_not_validated loopback_accepted inconclusive"},
		{"scheme ignored", oidcEndpoint(func(u string) bool {
			parsed, err := url.Parse(u)
			return err == nil && parsed.Host == "app.test" && parsed.Path == "/cb"
		}, false, back("?error=login_required")), "redirect_uri_not_validated", "validated validated redirect_uri_not_validated refused inconclusive"},
		{"localhost dev port registered", oidcEndpoint(func(u string) bool {
			return u == oidcTestCallback || u == "http://localhost:8080/cb"
		}, false, back("?error=login_required")), "validated", "validated validated validated loopback_accepted inconclusive"},
		{"only the host, then a login", oidcEndpoint(func(u string) bool { return strings.HasPrefix(u, "https://app.test/") }, false, login), "inconclusive", "validated inconclusive validated refused inconclusive"},
		{"login first", oidcEndpoint(any, false, login), "inconclusive", "inconclusive inconclusive inconclusive inconclusive inconclusive"},
		{"login page with status 200", page(func(string) string { return "<form>Sign in</form>" }), "inconclusive", "inconclusive inconclusive inconclusive inconclusive inconclusive"},
		{"error page with status 200", page(func(u string) string {
			if exact(u) {
				return "<form>Sign in</form>"
			}
			return "<h1>Invalid redirect</h1>"
		}), "validated", "validated validated validated refused inconclusive"},
		{"login page with every error text in its script", page(func(string) string {
			return "<script>const texts = {a: 'Invalid redirect'}</script><style>/* invalid client */</style><!-- invalid_request --><form>Sign in</form>"
		}), "inconclusive", "inconclusive inconclusive inconclusive inconclusive inconclusive"},
		{"error in the state of a script", page(func(u string) string {
			if exact(u) {
				return "<script>state = {}</script>"
			}
			return `<script>state = {"error":"invalid_redirect"}</script>`
		}), "validated", "validated validated validated refused inconclusive"},
		{"always the registered address", func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, oidcTestCallback+"?error=login_required", http.StatusFound)
		}, "validated", "validated validated validated refused inconclusive"},
		{"error by a redirect of its own", func(w http.ResponseWriter, r *http.Request) {
			if !exact(r.URL.Query().Get("redirect_uri")) {
				http.Redirect(w, r, "/oops?error=bad_client", http.StatusFound)
				return
			}
			login(w, r)
		}, "validated", "validated validated validated refused inconclusive"},
		{"code without PKCE", oidcEndpoint(exact, false, back("?code=CODE-SECRET-1")), "validated", "validated validated validated refused not_enforced"},
		{"fails on a changed address", func(w http.ResponseWriter, r *http.Request) {
			if !exact(r.URL.Query().Get("redirect_uri")) {
				w.WriteHeader(500)
				return
			}
			login(w, r)
		}, "inconclusive", "inconclusive inconclusive inconclusive inconclusive inconclusive"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newJWTShop(t, "RS256")
			s.authorize = tc.endpoint
			token := s.issue(nil, nil)
			id := s.record("GET", s.srv.URL+"/authorize?response_type=code&client_id=app%2B1&scope=openid&state=abcdefgh1234&id_token_hint="+token+"&nonce=n-0S6_WzA2Mj&code_challenge=E9Melhoa&code_challenge_method=S256&redirect_uri="+url.QueryEscape(oidcTestCallback),
				"", session(aliceSession), jwtBearer(token), wire.Header{Name: "Accept-Language", Value: "de"})
			s.hits, s.plain = nil, nil
			in := s.me()
			in["checks"], in["authorization_exchange_id"] = []string{"authorization_request"}, id
			before := len(s.tr.exchanges)
			out, text := s.call(s.ctx, in)
			a := out.AuthorizationRequest
			if a == nil {
				t.Fatal(text)
			}
			var got []string
			for _, p := range a.Probes {
				got = append(got, p.Result)
				if p.ExchangeID == "" || p.Reason == "" {
					t.Errorf("probe without evidence: %+v", p)
				}
			}
			if a.RedirectURI != tc.verdict || strings.Join(got, " ") != tc.probes || a.Control.Result != "accepted" || len(s.hits) != 6 || out.RequestsSent != 6 {
				t.Errorf("%s: %s after %v\n%s", a.RedirectURI, got, s.hits, text)
			}
			if strings.Contains(text, "CODE-SECRET") || strings.Contains(text, "return_to") {
				t.Errorf("the query of a redirect is shown: %s", text)
			}
			var queries []url.Values
			for _, e := range s.tr.exchanges[before:] {
				u, _ := url.Parse(e.URL)
				queries = append(queries, u.Query())
				if !strings.Contains(e.URL, "client_id=app%2B1&scope=openid") || u.Query().Has("id_token_hint") {
					t.Errorf("sent %s", e.URL)
				}
			}
			for _, h := range s.plain {
				if h.Get("Cookie") != "" || h.Get("Authorization") != "" || h.Get("Accept-Language") != "de" {
					t.Errorf("headers = %v", h)
				}
			}
			if queries[0].Get("redirect_uri") != oidcTestCallback || queries[1].Get("redirect_uri") != oidcOtherRedirect || queries[2].Get("redirect_uri") != oidcTestCallback+"/"+oidcSegment ||
				queries[3].Get("redirect_uri") != oidcOtherScheme+"://app.test/cb" || queries[4].Get("redirect_uri") != "http://"+oidcLoopbackHost+"/cb" ||
				queries[5].Has("code_challenge") || queries[5].Has("code_challenge_method") || queries[5].Get("redirect_uri") != oidcTestCallback || !queries[1].Has("code_challenge") {
				t.Errorf("queries = %v", queries)
			}
		})
	}
}

func TestOIDCAuthorizationControlDecides(t *testing.T) {
	for name, endpoint := range map[string]func(http.ResponseWriter, *http.Request){
		"refused":     func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(400) },
		"error page":  func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "Error: invalid_client") },
		"error route": func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/oops?error=x", http.StatusFound) },
	} {
		s := newJWTShop(t, "RS256")
		s.authorize = endpoint
		id := s.record("GET", s.srv.URL+"/authorize?client_id=a&response_type=code&redirect_uri="+url.QueryEscape(oidcTestCallback), "")
		s.hits = nil
		in := s.me()
		in["checks"], in["authorization_exchange_id"] = []string{"authorization_request"}, id
		out, text := s.call(s.ctx, in)
		if a := out.AuthorizationRequest; a.RedirectURI != "inconclusive" || a.Control.Result != "refused" || len(a.Probes) != 0 || len(s.hits) != 1 || len(out.NotChecked) != 4 {
			t.Errorf("%s: %s", name, text)
		}
	}
}

func TestOIDCRecordedAuthorizationRequest(t *testing.T) {
	s := newJWTShop(t, "RS256")
	s.authorize = func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(400) }
	call := func(query string) (jwtOutput, string) {
		id := s.record("GET", s.srv.URL+"/authorize?"+query, "")
		in := s.me()
		in["checks"], in["authorization_exchange_id"] = []string{"authorization_request"}, id
		return s.call(s.ctx, in)
	}
	app := "client_id=a&redirect_uri=" + url.QueryEscape(oidcTestCallback)
	for _, tc := range []struct{ query, want string }{
		{app + "&response_type=code&state=abcdefgh&scope=openid+email&nonce=12345678&code_challenge=x&code_challenge_method=S256",
			"response_type=ok[code] state=info[8 characters] nonce=ok[8 characters] code_challenge=ok[S256] redirect_uri=ok[https app.test]"},
		{app + "&response_type=code+id_token&state=1234567",
			"response_type=ok[code id_token] state=info[short: 7 characters] nonce=weak[absent, and the answer holds an ID token] code_challenge=weak[absent] redirect_uri=ok[https app.test]"},
		{app + "&response_type=token&code_challenge=x",
			"response_type=weak[token] state=info[absent] nonce=info[no ID token is asked for] code_challenge=weak[no method, which means plain] redirect_uri=ok[https app.test]"},
		{"client_id=a&redirect_uri=http%3A%2F%2Fapp.test%2Fcb&scope=openid&response_type=code&code_challenge=x&code_challenge_method=plain",
			"response_type=ok[code] state=info[absent] nonce=info[absent, and an ID token is asked for with a code] code_challenge=weak[plain] redirect_uri=weak[http app.test]"},
		{"client_id=a&redirect_uri=http%3A%2F%2F127.0.0.1%3A7000%2Fcb&response_type=id_token",
			"response_type=info[id_token] state=info[absent] nonce=weak[absent, and the answer holds an ID token] code_challenge=weak[absent] redirect_uri=info[http 127.0.0.1]"},
		{"client_id=a&redirect_uri=com.app%3A%2Fcb", "response_type=info[] state=info[absent] nonce=info[no ID token is asked for] code_challenge=weak[absent] redirect_uri=info[com.app ]"},
	} {
		out, text := call(tc.query)
		if out.AuthorizationRequest == nil {
			t.Errorf("%s: %s", tc.query, text)
			continue
		}
		var got []string
		for _, r := range out.AuthorizationRequest.Recorded {
			got = append(got, r.Check+"="+r.State+"["+strings.Join(r.Seen, " ")+"]")
		}
		if strings.Join(got, " ") != tc.want {
			t.Errorf("%s:\n%s, want\n%s", tc.query, strings.Join(got, " "), tc.want)
		}
	}
	for _, query := range []string{"client_id=a", "redirect_uri=https%3A%2F%2Fapp.test", "client_id=a&redirect_uri=%2Fcb", "client_id=a&redirect_uri=mailto%3Ax", ""} {
		s.hits = nil
		if _, text := call(query); !strings.Contains(text, "needs client_id and an absolute redirect_uri") || len(s.hits) != 1 {
			t.Errorf("%s: %s", query, text)
		}
	}
	in := s.me()
	in["authorization_exchange_id"] = s.record("POST", s.srv.URL+"/authorize?"+app, "")
	in["checks"] = []string{"authorization_request"}
	if _, text := s.call(s.ctx, in); !strings.Contains(text, "has to be a GET request") {
		t.Error(text)
	}
}

// The provider may be on another host. It is asked when it is in scope only.
func TestOIDCAuthorizationEndpointOnAnotherHost(t *testing.T) {
	s, idp := newJWTShop(t, "RS256"), newJWTShop(t, "RS256")
	idp.authorize = func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/login", http.StatusFound) }
	const path = "/authorize?client_id=a&redirect_uri=https%3A%2F%2Fapp.test%2Fcb"
	id := s.record("GET", idp.srv.URL+path, "")
	idp.hits = nil
	in := s.me()
	in["checks"], in["authorization_exchange_id"] = []string{"authorization_request"}, id
	out, text := s.call(s.ctx, in)
	if out.AuthorizationRequest.Control.Result != "accepted" || len(idp.hits) != 5 || len(s.hits) != 0 {
		t.Errorf("in scope: %v %s", idp.hits, text)
	}
	away, err := s.tr.RecordWireExchange(traffic.WireExchange{TaskID: "7", Method: "GET", URL: "http://192.0.2.10" + path, Status: 302,
		RequestHead: []byte("GET " + path + " HTTP/1.1\r\nHost: 192.0.2.10\r\n\r\n"), ResponseHead: []byte("HTTP/1.1 302 Found\r\nLocation: /login\r\n\r\n")})
	if err != nil {
		t.Fatal(err)
	}
	in["authorization_exchange_id"] = away
	out, text = s.call(s.ctx, in)
	if a := out.AuthorizationRequest; a == nil || a.Control.Error != "not_in_scope" || a.Control.Reason != "not_in_scope" || a.RedirectURI != "inconclusive" || len(a.Recorded) != 5 || out.RequestsSent != 0 || out.Stopped != "" {
		t.Errorf("out of scope: %s", text)
	}
}

func TestOIDCAuthorizationCachePosture(t *testing.T) {
	for _, tc := range []struct {
		name         string
		cacheControl string
		status       int
		want         string
	}{
		{"200 without Cache-Control", "", http.StatusOK, "cacheable"},
		{"200 with private only", "private, max-age=60", http.StatusOK, "cacheable"},
		{"200 with quoted no-store inside extension", `example="a,no-store,b", max-age=60`, http.StatusOK, "cacheable"},
		{"200 with escaped quote before no-store", `ext="x\",no-store", no-store`, http.StatusOK, "ok"},
		{"200 with no-store", "private, no-cache, no-store, must-revalidate", http.StatusOK, "ok"},
		{"302 redirect omits authorization_cache", "", http.StatusFound, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newJWTShop(t, "RS256")
			s.authorize = func(w http.ResponseWriter, r *http.Request) {
				if tc.cacheControl != "" {
					w.Header().Set("Cache-Control", tc.cacheControl)
				}
				if tc.status == http.StatusFound {
					http.Redirect(w, r, "/login", http.StatusFound)
					return
				}
				fmt.Fprint(w, "<form>Approve</form>")
			}
			id := s.record("GET", s.srv.URL+"/authorize?client_id=a&response_type=code&redirect_uri="+url.QueryEscape(oidcTestCallback), "")
			in := s.me()
			in["checks"], in["authorization_exchange_id"] = []string{"authorization_request"}, id
			out, text := s.call(s.ctx, in)
			if out.AuthorizationRequest == nil || out.AuthorizationRequest.AuthorizationCache != tc.want {
				t.Fatalf("got %q, want %q\n%s", out.AuthorizationRequest.AuthorizationCache, tc.want, text)
			}
		})
	}
}
