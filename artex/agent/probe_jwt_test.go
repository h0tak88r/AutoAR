package agent

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/traffic"
	"github.com/Autumn-27/artex/wire"
	actool "github.com/Autumn-27/norma/tool"
)

const (
	jwtTestKid  = "main-key"
	jwtTestSub  = "user-4711-subject"
	jwtTestMail = "alice.miller@shop.test"
	jwtTestHMAC = "shared-test-key-of-the-mock-server"
)

type jwtTestKeys struct {
	rsa *rsa.PrivateKey
	ec  *ecdsa.PrivateKey
	ed  ed25519.PrivateKey
}

var jwtKeys = sync.OnceValue(func() (k jwtTestKeys) {
	k.rsa, _ = rsa.GenerateKey(rand.Reader, 2048)
	k.ec, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	_, k.ed, _ = ed25519.GenerateKey(rand.Reader)
	return k
})

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func jwtSign(alg, input string) []byte {
	sum := sha256.Sum256([]byte(input))
	switch alg {
	case "RS256":
		s, _ := rsa.SignPKCS1v15(rand.Reader, jwtKeys().rsa, crypto.SHA256, sum[:])
		return s
	case "ES256":
		r, s, _ := ecdsa.Sign(rand.Reader, jwtKeys().ec, sum[:])
		return append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...)
	case "EdDSA":
		return ed25519.Sign(jwtKeys().ed, []byte(input))
	case "HS256":
		return jwtMAC([]byte(jwtTestHMAC), input)
	}
	return nil
}

func jwtMAC(key []byte, input string) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(input))
	return m.Sum(nil)
}

func jwtVerifies(alg, input string, signature []byte) bool {
	sum := sha256.Sum256([]byte(input))
	switch alg {
	case "RS256":
		return rsa.VerifyPKCS1v15(&jwtKeys().rsa.PublicKey, crypto.SHA256, sum[:], signature) == nil
	case "ES256":
		return len(signature) == 64 && ecdsa.Verify(&jwtKeys().ec.PublicKey, sum[:], new(big.Int).SetBytes(signature[:32]), new(big.Int).SetBytes(signature[32:]))
	case "EdDSA":
		return ed25519.Verify(jwtKeys().ed.Public().(ed25519.PublicKey), []byte(input), signature)
	case "HS256":
		return hmac.Equal(jwtMAC([]byte(jwtTestHMAC), input), signature)
	}
	return false
}

func jwtPublic(alg string) crypto.PublicKey {
	switch alg {
	case "RS256":
		return &jwtKeys().rsa.PublicKey
	case "ES256":
		return &jwtKeys().ec.PublicKey
	}
	return jwtKeys().ed.Public()
}

// jwtShop is an API with an identity provider beside it. The switches break one
// check each.
type jwtShop struct {
	*matrixRun
	srv *httptest.Server
	alg string

	anySignature, emptySignature, headerAlg, ignoreExp, public bool

	onlyOnce, softErrors, loginPage, changing bool
	cutsControl                               bool // the connection, for a value that is no token

	none       []string // the spellings of none that it accepts
	echo       string   // plain, query or public
	guest      string   // what a bad token gets: the same page, or that of a guest (other)
	badStatus  int      // for a refused token, when it is not 401
	noneStatus int      // for a request without a token
	dieAfter   int      // answers to the token before the session ends
	limitAfter int

	documents map[string]string // path to JSON; {origin} is replaced
	authorize func(w http.ResponseWriter, r *http.Request)

	mu      sync.Mutex
	hits    []string // method and path
	tokens  []string // every token that arrived
	plain   []http.Header
	good    int
	refused bool
	n       int
}

func newJWTShop(t *testing.T, alg string) *jwtShop {
	t.Helper()
	s := &jwtShop{matrixRun: newMatrixRun(t), alg: alg, documents: map[string]string{}}
	s.srv = httptest.NewServer(http.HandlerFunc(s.serve))
	t.Cleanup(s.srv.Close)
	return s
}

var jwtTestTokenRe = regexp.MustCompile(`[\w-]+\.[\w-]+\.[\w-]*`)

func (s *jwtShop) serve(w http.ResponseWriter, r *http.Request) {
	token, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if c, err := r.Cookie("app_token"); err == nil && token == "" {
		token = c.Value
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.n++
	s.hits = append(s.hits, r.Method+" "+r.URL.Path)
	if doc, ok := s.documents[r.URL.Path]; ok {
		s.plain = append(s.plain, r.Header.Clone())
		if status, body, coded := strings.Cut(doc, "|"); coded && len(status) == 3 {
			w.Header().Set("Location", body)
			var code int
			fmt.Sscan(status, &code)
			w.WriteHeader(code)
			fmt.Fprint(w, body)
			return
		}
		fmt.Fprint(w, strings.ReplaceAll(doc, "{origin}", s.srv.URL))
		return
	}
	if r.URL.Path == "/authorize" {
		s.plain = append(s.plain, r.Header.Clone())
		s.authorize(w, r)
		return
	}
	if r.URL.Path != "/api/me" && r.URL.Path != "/api/note" {
		http.NotFound(w, r)
		return
	}
	if token != "" {
		s.tokens = append(s.tokens, token)
	}
	if s.cutsControl && token == jwtNotAToken {
		panic(http.ErrAbortHandler)
	}
	if s.limitAfter > 0 && s.n > s.limitAfter {
		http.Error(w, "slow down", http.StatusTooManyRequests)
		return
	}
	if s.echo == "public" {
		fmt.Fprintf(w, `{"service":"debug-page","authorization":%q}`, r.Header.Get("Authorization"))
		return
	}
	ok := s.accepts(token)
	if c, err := r.Cookie("sid"); err == nil && c.Value == aliceSession {
		ok = true
	}
	if ok && s.dieAfter > 0 {
		if s.good++; s.good > s.dieAfter {
			ok = false
		}
	}
	if s.public || ok {
		page := map[string]any{"account": "A-1001", "plan": "business", "city": "Bremen"}
		switch s.echo {
		case "plain":
			page["sent"] = r.Header.Get("Authorization")
		case "query":
			page["sent"] = url.QueryEscape(r.Header.Get("Authorization"))
		}
		if s.changing {
			page = map[string]any{"ticket": fmt.Sprintf("ticket %d", s.n), "word": contractWord()}
		}
		_ = json.NewEncoder(w).Encode(page)
		return
	}
	switch {
	case s.guest == "other" && token != "":
		fmt.Fprint(w, `{"account":"guest-0","plan":"none","city":"Bremen"}`)
	case s.guest == "same" && token != "":
		fmt.Fprint(w, `{"account":"A-1001","city":"Bremen","plan":"business"}`)
	case s.softErrors:
		fmt.Fprintf(w, `{"error":"E%d"}`, 1207)
	case s.loginPage:
		fmt.Fprint(w, `<form action="/login"><input name="u"><input type="password" name="p"></form>`)
	case s.badStatus > 0 && token != "":
		http.Error(w, "boom", s.badStatus)
	case s.noneStatus > 0 && token == "":
		http.Error(w, "boom", s.noneStatus)
	default:
		http.Error(w, `{"error":"denied"}`, http.StatusUnauthorized)
	}
}

func (s *jwtShop) accepts(token string) bool {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return false
	}
	var header struct{ Alg string }
	var claims struct {
		Exp *int64
		Sub string
	}
	signature, _ := base64.RawURLEncoding.DecodeString(parts[2])
	for i, into := range []any{&header, &claims} {
		if b, err := base64.RawURLEncoding.DecodeString(parts[i]); err != nil || json.Unmarshal(b, into) != nil {
			return false
		}
	}
	if claims.Sub != jwtTestSub || claims.Exp != nil && !s.ignoreExp && *claims.Exp < time.Now().Unix() {
		return false
	}
	input := parts[0] + "." + parts[1]
	switch {
	case s.anySignature && len(signature) > 0, slices.Contains(s.none, header.Alg) && parts[2] == "", s.emptySignature && parts[2] == "":
		if s.onlyOnce {
			if jwtVerifies(s.alg, input, signature) {
				return true
			}
			was := s.refused
			s.refused = true
			return !was
		}
		return true
	case s.headerAlg && header.Alg == "HS256":
		der, _ := x509.MarshalPKIXPublicKey(jwtPublic(s.alg))
		return hmac.Equal(jwtMAC(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), input), signature)
	}
	return header.Alg == s.alg && jwtVerifies(s.alg, input, signature)
}

// issue makes a token of the mock server.
func (s *jwtShop) issue(header, claims map[string]any) string {
	h := map[string]any{"alg": s.alg, "typ": "JWT", "kid": jwtTestKid}
	c := map[string]any{"iss": s.srv.URL, "sub": jwtTestSub, "email": jwtTestMail, "aud": []string{"shop-api"},
		"iat": time.Now().Add(-time.Minute).Unix(), "exp": time.Now().Add(time.Hour).Unix()}
	for into, from := range map[*map[string]any]map[string]any{&h: header, &c: claims} {
		for k, v := range from {
			if (*into)[k] = v; v == nil {
				delete(*into, k)
			}
		}
	}
	hb, _ := json.Marshal(h)
	cb, _ := json.Marshal(c)
	input := b64(hb) + "." + b64(cb)
	return input + "." + b64(jwtSign(s.alg, input))
}

func (s *jwtShop) publish(extra map[string]any) {
	jwk := func(alg string) map[string]any {
		switch k := jwtPublic(alg).(type) {
		case *rsa.PublicKey:
			return map[string]any{"kty": "RSA", "n": b64(k.N.Bytes()), "e": "AQAB"}
		case *ecdsa.PublicKey:
			point, _ := k.Bytes()
			return map[string]any{"kty": "EC", "crv": "P-256", "x": b64(point[1:33]), "y": b64(point[33:])}
		case ed25519.PublicKey:
			return map[string]any{"kty": "OKP", "crv": "Ed25519", "x": b64(k)}
		}
		return nil
	}
	key := jwk(s.alg)
	key["kid"] = jwtTestKid
	doc := map[string]any{"issuer": "{origin}", "jwks_uri": "{origin}/keys", "authorization_endpoint": "{origin}/authorize", "token_endpoint": "{origin}/token"}
	for k, v := range extra {
		doc[k] = v
	}
	db, _ := json.Marshal(doc)
	kb, _ := json.Marshal(map[string]any{"keys": []any{key}})
	s.documents["/.well-known/openid-configuration"], s.documents["/keys"] = string(db), string(kb)
}

func jwtBearer(token string) wire.Header {
	return wire.Header{Name: "Authorization", Value: "Bearer " + token}
}

// call runs the tool with a request for /api/me. No token, no part of one, no
// subject and no mail address may be in the result, and no claim may change.
func (s *jwtShop) call(ctx context.Context, in map[string]any) (jwtOutput, string) {
	s.t.Helper()
	raw, _ := json.Marshal(in)
	s.tokens = nil
	res, err := NewToolSet(nil, "worker").verifyJWTTool().Call(ctx, raw, &actool.ToolContext{})
	if err != nil {
		s.t.Fatal(err)
	}
	text := res.Flatten()
	s.mu.Lock()
	defer s.mu.Unlock()
	hidden := []string{jwtTestSub, jwtTestMail, jwtTestHMAC, aliceSession}
	payloads := map[string]bool{}
	for _, token := range s.tokens {
		if token == jwtNotAToken || token == "" {
			continue
		}
		parts := strings.Split(token, ".")
		payloads[parts[1]] = true
		hidden = append(hidden, parts[1])
		if len(parts[2]) >= 8 {
			hidden = append(hidden, parts[2], parts[2][:12], parts[2][len(parts[2])-12:])
		}
	}
	if len(payloads) > 1 {
		s.t.Errorf("the claims were changed: %d payloads arrived", len(payloads))
	}
	for _, secret := range hidden {
		if strings.Contains(text, secret) {
			s.t.Errorf("the result holds %q: %s", secret, text)
		}
	}
	if len(text) > 30_000 {
		s.t.Errorf("the result has %d bytes", len(text))
	}
	var out jwtOutput
	if res.IsError {
		return out, text
	}
	_, body, framed := strings.Cut(text, "field="+verifyJWTTool+"]]\n")
	body, _, closed := strings.Cut(body, "\n"+dataClosePrefix)
	if !framed || !closed || !strings.HasPrefix(text, verifyJWTNote) {
		s.t.Fatalf("no note or no data envelope: %s", text)
	}
	if err := json.Unmarshal([]byte(body), &out); err != nil {
		s.t.Fatalf("%v: %s", err, body)
	}
	return out, text
}

func (s *jwtShop) me(headers ...wire.Header) map[string]any {
	return map[string]any{"request": map[string]any{"url": s.srv.URL + "/api/me", "headers": headers}}
}

func (s *jwtShop) signature(headers ...wire.Header) (jwtOutput, string) {
	s.t.Helper()
	in := s.me(headers...)
	in["checks"] = []string{"signature"}
	return s.call(s.ctx, in)
}

func (o jwtOutput) results() string {
	var out []string
	if o.Signature != nil {
		for _, v := range o.Signature.Variants {
			out = append(out, v.Variant+"="+v.Result)
		}
	}
	return strings.Join(out, " ")
}

func (o jwtOutput) variant(name string) *jwtVariant {
	for _, v := range o.Signature.Variants {
		if v.Variant == name {
			return v
		}
	}
	return &jwtVariant{}
}

const jwtAllRefused = "tampered_signature=refused empty_signature=refused unsigned=refused unsigned_other_case=refused"

func TestVerifyJWTVerdicts(t *testing.T) {
	const random, published = " mismatched_alg_random_key=", " mismatched_alg_published_key="
	for _, tc := range []struct {
		name, alg string
		breaks    func(*jwtShop)
		verdict   string
		results   string
		sent      int // without the metadata
	}{
		{"verifies RS256", "RS256", func(*jwtShop) {}, "not_detected", jwtAllRefused + random + "refused" + published + "refused", 11},
		{"verifies ES256", "ES256", func(*jwtShop) {}, "not_detected", jwtAllRefused + random + "refused" + published + "refused", 11},
		{"verifies EdDSA", "EdDSA", func(*jwtShop) {}, "not_detected", jwtAllRefused + random + "refused" + published + "refused", 11},
		{"verifies HS256", "HS256", func(*jwtShop) {}, "not_detected", jwtAllRefused + " mismatched_alg=skipped", 8},
		{"ignores a wrong signature", "RS256", func(s *jwtShop) { s.anySignature = true }, "confirmed",
			"tampered_signature=accepted empty_signature=refused unsigned=refused unsigned_other_case=refused" + random + "accepted" + published + "skipped", 11},
		{"ignores it for HS256", "HS256", func(s *jwtShop) { s.anySignature = true }, "confirmed",
			"tampered_signature=accepted empty_signature=refused unsigned=refused unsigned_other_case=refused mismatched_alg=skipped", 9},
		{"accepts an empty signature", "ES256", func(s *jwtShop) { s.emptySignature = true }, "confirmed",
			"tampered_signature=refused empty_signature=accepted unsigned=accepted" + random + "refused" + published + "refused", 12},
		{"accepts none", "RS256", func(s *jwtShop) { s.none = []string{"none"} }, "confirmed",
			"tampered_signature=refused empty_signature=refused unsigned=accepted" + random + "refused" + published + "refused", 11},
		{"accepts None", "HS256", func(s *jwtShop) { s.none = []string{"None"} }, "confirmed",
			"tampered_signature=refused empty_signature=refused unsigned=refused unsigned_other_case=accepted mismatched_alg=skipped", 9},
		{"takes the algorithm from the token, RSA", "RS256", func(s *jwtShop) { s.headerAlg = true }, "confirmed", jwtAllRefused + random + "refused" + published + "accepted", 12},
		{"takes the algorithm from the token, EC", "ES256", func(s *jwtShop) { s.headerAlg = true }, "confirmed", jwtAllRefused + random + "refused" + published + "accepted", 12},
		{"takes the algorithm from the token, Ed25519", "EdDSA", func(s *jwtShop) { s.headerAlg = true }, "confirmed", jwtAllRefused + random + "refused" + published + "accepted", 12},
		{"accepted only once", "HS256", func(s *jwtShop) { s.anySignature, s.onlyOnce = true, true }, "inconclusive",
			"tampered_signature=inconclusive empty_signature=refused unsigned=refused unsigned_other_case=refused mismatched_alg=skipped", 9},
		{"errors with status 200", "HS256", func(s *jwtShop) { s.softErrors = true }, "not_detected", jwtAllRefused + " mismatched_alg=skipped", 8},
		{"errors with status 200, broken", "HS256", func(s *jwtShop) { s.softErrors, s.anySignature = true, true }, "confirmed",
			"tampered_signature=accepted empty_signature=refused unsigned=refused unsigned_other_case=refused mismatched_alg=skipped", 9},
		{"login page with status 200", "HS256", func(s *jwtShop) { s.loginPage = true }, "not_detected", jwtAllRefused + " mismatched_alg=skipped", 8},
		{"another status for a bad token", "HS256", func(s *jwtShop) { s.badStatus = 400 }, "not_detected", jwtAllRefused + " mismatched_alg=skipped", 8},
		{"fails on a bad token", "HS256", func(s *jwtShop) { s.badStatus = 500 }, "inconclusive",
			"tampered_signature=inconclusive empty_signature=inconclusive unsigned=inconclusive mismatched_alg=skipped", 7},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newJWTShop(t, tc.alg)
			s.publish(nil)
			tc.breaks(s)
			id := s.record("GET", s.srv.URL+"/api/me", "", jwtBearer(s.issue(nil, nil)))
			seen := len(s.hits)
			out, text := s.call(s.ctx, map[string]any{"exchange_id": id})
			if out.Verdict != tc.verdict || out.results() != tc.results || out.RequestsSent != tc.sent+2 || len(s.hits)-seen != tc.sent+2 {
				t.Errorf("%s with %d requests, target saw %d: %s\n%s", out.Verdict, out.RequestsSent, len(s.hits)-seen, out.results(), text)
			}
			// Every request is evidence of the task, and an accepted variant was seen twice.
			ids := map[string]bool{}
			for _, v := range append([]*jwtVariant{out.Signature.NegativeControl, {Answers: out.Signature.Baseline}}, out.Signature.Variants...) {
				if v.Result == "accepted" && len(v.Answers) != 2 {
					t.Errorf("%s was accepted with %d answers", v.Variant, len(v.Answers))
				}
				for _, a := range v.Answers {
					ids[a.ExchangeID] = true
				}
			}
			if len(ids) != tc.sent || ids[""] {
				t.Errorf("%d exchange ids for %d requests", len(ids), tc.sent)
			}
		})
	}
}

func TestVerifyJWTNeedsAnAnswerThatDependsOnTheToken(t *testing.T) {
	for _, tc := range []struct {
		name    string
		breaks  func(*jwtShop)
		headers []wire.Header
		verdict string
		reason  string
		sent    int
	}{
		{"public page", func(s *jwtShop) { s.public = true }, nil, "not_decisive", "same without the token", 2},
		{"another cookie decides", func(*jwtShop) {}, []wire.Header{session(aliceSession)}, "not_decisive", "another credential", 2},
		{"page repeats its request", func(s *jwtShop) { s.echo = "public" }, nil, "not_decisive", "a value that is no token", 3},
		{"fails without a token", func(s *jwtShop) { s.noneStatus, s.anySignature = 500, true }, nil, "inconclusive", "without the token got no usable answer", 2},
		{"no answer to a value that is no token", func(s *jwtShop) { s.cutsControl = true }, nil, "inconclusive", "a value that is no token got no usable answer", 3},
		{"changes by itself", func(s *jwtShop) { s.changing, s.anySignature = true, true }, nil, "inconclusive", "undecided", 8},
		{"a gateway wants a value, and a bad token is a guest", func(s *jwtShop) { s.guest = "same" }, nil, "not_decisive", "a value that is no token", 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newJWTShop(t, "HS256")
			tc.breaks(s)
			out, text := s.signature(append(tc.headers, jwtBearer(s.issue(nil, nil)))...)
			if out.Verdict != tc.verdict || !strings.Contains(out.Reason, tc.reason) || out.RequestsSent != tc.sent {
				t.Error(text)
			}
			if out.Verdict == "not_decisive" && (len(out.Signature.Variants) != 0 || out.Signature.NegativeControl.Result != "accepted" && tc.sent == 2) {
				t.Errorf("variants were sent: %s", text)
			}
		})
	}
}

// A refusal can come with status 200: for a POST as well, only the content of the
// answer says that the token was accepted.
func TestVerifyJWTReadsTheContent(t *testing.T) {
	for name, tc := range map[string]struct {
		breaks  func(*jwtShop)
		verdict string
		reason  string // of the variant with a changed signature
	}{
		"error in the body": {func(s *jwtShop) { s.softErrors = true }, "not_detected", "same_as_negative_control"},
		"page of a guest":   {func(s *jwtShop) { s.guest = "other" }, "not_detected", "same_as_negative_control"},
		"accepted":          {func(s *jwtShop) { s.softErrors, s.anySignature = true, true }, "confirmed", ""},
	} {
		for _, method := range []string{"GET", "POST"} {
			s := newJWTShop(t, "HS256")
			tc.breaks(s)
			out, text := s.call(s.ctx, map[string]any{"allow_mutations": true, "checks": []string{"signature"}, "request": map[string]any{
				"method": method, "url": s.srv.URL + "/api/note", "body": "{}", "headers": []wire.Header{jwtBearer(s.issue(nil, nil))}}})
			if out.Verdict != tc.verdict || out.variant("tampered_signature").Reason != tc.reason {
				t.Errorf("%s, %s: %s", name, method, text)
			}
		}
	}
}

// A server that repeats the token is compared without it, in every encoding.
func TestVerifyJWTEchoedToken(t *testing.T) {
	for _, echo := range []string{"plain", "query"} {
		for broken, want := range map[bool]string{true: "confirmed", false: "not_detected"} {
			s := newJWTShop(t, "HS256")
			s.echo, s.anySignature = echo, broken
			out, text := s.signature(jwtBearer(s.issue(nil, nil)))
			if out.Verdict != want || len(out.Signature.NegativeControl.Answers) != 2 {
				t.Errorf("echo %s, broken %v: %s", echo, broken, text)
			}
		}
	}
}

// An answer between the two controls is not the normal one.
func TestVerifyJWTAnswerLikeBothControls(t *testing.T) {
	page := func(changed int) traffic.AccessAnswer {
		words := make([]string, 100)
		for i := range words {
			if words[i] = fmt.Sprintf("word%d", i); i < changed {
				words[i] = fmt.Sprintf("other%d", i)
			}
		}
		return traffic.AccessAnswer{Status: 200, Whole: true, Body: []byte(strings.Join(words, " "))}
	}
	c := &jwtCheck{prober: &prober{x: traffic.AccessExchange{Method: "GET"}}, base: page(0), refused: []traffic.AccessAnswer{page(3)}}
	for changed, want := range map[int]string{0: "accepted", 2: "refused", 3: "refused"} {
		if got, reason := c.classify(page(changed), authMatrixAnswer{}); got != want {
			t.Errorf("%d words changed: %s (%s), want %s", changed, got, reason, want)
		}
	}
	// A status that neither control had.
	for status, want := range map[int]string{400: "refused", 422: "refused", 499: "refused", 500: "inconclusive"} {
		if got, reason := c.classify(traffic.AccessAnswer{Status: status, Whole: true, Body: []byte("cannot read this")}, authMatrixAnswer{}); got != want {
			t.Errorf("status %d: %s (%s), want %s", status, got, reason, want)
		}
	}
}

func TestVerifyJWTSessionThatEnds(t *testing.T) {
	// Refused from the start: an expired session is not a verdict.
	s := newJWTShop(t, "HS256")
	expired := s.issue(nil, map[string]any{"exp": time.Now().Add(-time.Hour).Unix(), "iat": time.Now().Add(-2 * time.Hour).Unix()})
	out, text := s.signature(jwtBearer(expired))
	if out.Verdict != "inconclusive" || !strings.Contains(out.Reason, "status_401") || !strings.Contains(out.Reason, "fresh") || out.RequestsSent != 1 ||
		!slices.Contains(out.Token.Observations, "expired") || slices.Contains(out.Token.Observations, "expired_token_accepted") {
		t.Error(text)
	}
	// A soft error of an ended session is the same without the token.
	s = newJWTShop(t, "HS256")
	s.documents["/api/me"] = `{"error":"session expired"}`
	if out, text = s.signature(jwtBearer(expired)); out.Verdict != "inconclusive" || !strings.Contains(out.Reason, "refused already") {
		t.Error(text)
	}
	// Dies on the way: what was refused, and what was accepted, decides nothing.
	for _, broken := range []bool{true, false} {
		s = newJWTShop(t, "RS256")
		s.anySignature, s.dieAfter = broken, 1
		if broken {
			s.dieAfter = 3
		}
		out, text = s.signature(jwtBearer(s.issue(nil, nil)))
		if out.Verdict != "inconclusive" || strings.Contains(out.results(), "refused") || strings.Contains(out.results(), "accepted") ||
			out.variant("tampered_signature").Reason != "no_good_baseline_afterwards" || len(out.Signature.Baseline) != 2 {
			t.Errorf("broken %v: %s", broken, text)
		}
	}
	// Dies before the last variant: what an earlier baseline settled stays.
	s = newJWTShop(t, "RS256")
	s.publish(nil)
	s.none, s.dieAfter = []string{"none"}, 4 // baseline, unsigned twice, baseline
	out, text = s.call(s.ctx, s.me(jwtBearer(s.issue(nil, nil))))
	if out.Verdict != "confirmed" || out.variant("mismatched_alg_published_key").Result != "inconclusive" || out.variant("tampered_signature").Result != "refused" || len(out.Signature.Baseline) != 3 {
		t.Error(text)
	}
}

func TestVerifyJWTExpiredTokenAccepted(t *testing.T) {
	at := func(d time.Duration) map[string]any { return map[string]any{"exp": time.Now().Add(d).Unix()} }
	for _, tc := range []struct {
		name            string
		claims          map[string]any
		expired, listed bool
	}{
		{"long ago", at(-time.Hour), true, true},
		{"within the leeway", at(-time.Minute), true, false},
		{"valid", at(time.Hour), false, false},
		{"no exp", map[string]any{"exp": nil}, false, false},
	} {
		s := newJWTShop(t, "HS256")
		s.ignoreExp = true
		out, text := s.signature(jwtBearer(s.issue(nil, tc.claims)))
		if out.Verdict != "not_detected" || slices.Contains(out.Token.Observations, "expired") != tc.expired || slices.Contains(out.Token.Observations, "expired_token_accepted") != tc.listed {
			t.Errorf("%s: %s", tc.name, text)
		}
	}
	s := newJWTShop(t, "HS256")
	s.ignoreExp, s.dieAfter = true, 1
	if out, text := s.signature(jwtBearer(s.issue(nil, at(-time.Hour)))); slices.Contains(out.Token.Observations, "expired_token_accepted") {
		t.Errorf("one baseline was enough: %s", text)
	}
}

func TestVerifyJWTDescribesTheToken(t *testing.T) {
	s := newJWTShop(t, "HS256")
	iat := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	many := map[string]any{"exp": iat.Add(48 * time.Hour).Unix(), "iat": iat.Unix(), "nbf": iat.Unix(), "aud": []any{"a1", 7, "a2", "a3", "a4", "a5", "a6"}, "azp": "client-1",
		"scope": "read write", "scp": []string{"admin"}, "name": "Alice Miller", "iss": "issuer-of-" + jwtTestMail}
	for i := range 50 {
		many[fmt.Sprintf("x%02d", i)] = "value-of-claim"
	}
	out, text := s.signature(jwtBearer(s.issue(map[string]any{"kid": "../../keys/1", "jku": "https://keys.test/secret-place", "x5c": []string{"cert-text"}}, many)))
	got := out.Token
	if got.Algorithm != "HS256" || got.Type != "JWT" || got.KeyID != "../../keys/1" || got.KeyIDLooksLike != "path" || !slices.Equal(got.KeyHeaders, []string{"jku", "x5c"}) ||
		got.Issuer != "<mail>" || !slices.Equal(got.Audience, []string{"a1", "a2", "a3", "a4", "a5", "(1 more)"}) || got.AuthorizedParty != "client-1" ||
		!slices.Equal(got.Scope, []string{"read", "write", "admin"}) || got.Expires != "2026-01-04T03:04:05Z" || got.Issued != "2026-01-02T03:04:05Z" || got.NotBefore != got.Issued || got.LifetimeS != 172800 {
		t.Errorf("token = %+v", got)
	}
	if len(got.OtherClaims) != 41 || got.OtherClaims[0] != "email" || got.OtherClaims[40] != "(13 more)" || !slices.Contains(got.OtherClaims, "sub") {
		t.Errorf("other claims = %v", got.OtherClaims)
	}
	if want := []string{"expired", "lifetime_above_24_hours", "symmetric_algorithm", "key_location_in_header"}; !slices.Equal(got.Observations, want) {
		t.Errorf("observations = %v, want %v", got.Observations, want)
	}
	for _, hidden := range []string{"Alice Miller", "value-of-claim", "secret-place", "cert-text"} {
		if strings.Contains(text, hidden) {
			t.Errorf("the result holds %q", hidden)
		}
	}
	for kid, want := range map[string]string{"main-key": "", "https://k.test/1": "url", "1' OR '1": "query", `c:\key`: "path", "a..b": "path", "x|y": "query"} {
		out, _ := s.signature(jwtBearer(s.issue(map[string]any{"kid": kid}, nil)))
		if out.Token.KeyIDLooksLike != want {
			t.Errorf("kid %q looks like %q, want %q", kid, out.Token.KeyIDLooksLike, want)
		}
	}
	for _, tc := range []struct {
		claims map[string]any
		want   []string
	}{
		{map[string]any{"exp": nil}, []string{"no_exp", "symmetric_algorithm"}},
		{map[string]any{"exp": "tomorrow"}, []string{"exp_is_not_a_time", "symmetric_algorithm"}},
		{map[string]any{"exp": 1e300}, []string{"exp_is_not_a_time", "symmetric_algorithm"}},
		{map[string]any{"iat": nil, "nbf": time.Now().Add(-48 * time.Hour).Unix()}, []string{"lifetime_above_24_hours", "symmetric_algorithm"}},
	} {
		token, err := jwtParse(s.issue(nil, tc.claims))
		if err != nil {
			t.Fatal(err)
		}
		if got := (&jwtCheck{token: token}).describe(time.Now()).Observations; !slices.Equal(got, tc.want) {
			t.Errorf("%v: %v, want %v", tc.claims, got, tc.want)
		}
	}
}

// A token that is unsigned from the start is only sent in another spelling.
func TestVerifyJWTRecordedWithoutSignature(t *testing.T) {
	s := newJWTShop(t, "none")
	s.none = []string{"none", "None"}
	out, text := s.signature(jwtBearer(s.issue(nil, nil)))
	if out.Verdict != "confirmed" || !slices.Contains(out.Token.Observations, "no_signature") ||
		out.results() != "tampered_signature=skipped empty_signature=skipped unsigned=skipped unsigned_other_case=accepted mismatched_alg=skipped" {
		t.Error(text)
	}
}

func TestVerifyJWTFindsTheToken(t *testing.T) {
	s := newJWTShop(t, "HS256")
	s.anySignature = true
	token, other := s.issue(nil, nil), s.issue(nil, map[string]any{"jti": "second"})
	cookie := func(v string) wire.Header { return wire.Header{Name: "Cookie", Value: v} }
	jwe := "eyJhbGciOiJkaXIifQ.abcd.abcd.abcd.abcd"
	broken := "eyJ" + strings.Repeat("A", 20) + ".AAAA.AAAA"
	for _, tc := range []struct {
		name, token string
		headers     []wire.Header
		want        string // the verdict, or a part of the error
	}{
		{"header", "", []wire.Header{jwtBearer(token)}, "confirmed"},
		{"cookie", "", []wire.Header{cookie("theme=dark; app_token=" + token + "; lang=en")}, "confirmed"},
		{"the only cookie", "app_token", []wire.Header{cookie("app_token=" + token)}, "confirmed"},
		{"several", "", []wire.Header{jwtBearer(token), cookie("other=" + other)}, " field=names]]\nAuthorization\nother\n[["},
		{"named header", "authorization", []wire.Header{jwtBearer(token), cookie("other=" + other)}, "confirmed"},
		{"one token in two places", "", []wire.Header{jwtBearer(token), cookie("app_token=" + token)}, "confirmed"},
		{"wrong name", "X-Token", []wire.Header{jwtBearer(token)}, "no JWT in this header or cookie"},
		{"none", "", nil, "no JWT in this header or cookie"},
		{"encrypted", "", []wire.Header{jwtBearer(jwe)}, "encrypted (JWE)"},
		{"no JSON", "", []wire.Header{jwtBearer(broken)}, "cannot be decoded"},
		{"claims are a list", "", []wire.Header{jwtBearer(b64([]byte(`{"alg":"HS256"}`)) + "." + b64([]byte(`[1,2,3]`)) + ".AAAA")}, "cannot be decoded"},
		{"claims are null", "", []wire.Header{jwtBearer(b64([]byte(`{"alg":"HS256"}`)) + "." + b64([]byte(`null`)) + ".AAAA")}, "cannot be decoded"},
		{"deep nesting", "", []wire.Header{jwtBearer(b64([]byte(`{"alg":"HS256"}`)) + "." + b64([]byte(`{"a":`+strings.Repeat("[", 20_000)+strings.Repeat("]", 20_000)+"}")) + ".AAAA")}, "longer than"},
		{"1 MiB header", "", []wire.Header{jwtBearer(b64([]byte(`{"alg":"`+strings.Repeat("A", 1<<20)+`"}`)) + "." + b64([]byte(`{"a":1}`)) + ".AAAA")}, "longer than"},
	} {
		s.hits = nil
		in := s.me(tc.headers...)
		in["checks"], in["token"] = []string{"signature"}, tc.token
		out, text := s.call(s.ctx, in)
		if out.Verdict != tc.want && !strings.Contains(text, tc.want) {
			t.Errorf("%s: %s", tc.name, text[:min(len(text), 2000)])
		}
		if out.Verdict == "" && len(s.hits) != 0 {
			t.Errorf("%s: %d requests for a call that is refused", tc.name, len(s.hits))
		}
	}
}

// The control takes away the token wherever it is, and nothing else.
func TestVerifyJWTRequestWithoutToken(t *testing.T) {
	token := testJWT("HS256", `{"sub":"x"}`, "c2lnbmF0dXJl")
	c := &jwtCheck{token: &jwtToken{raw: token}, prober: &prober{x: traffic.AccessExchange{
		Method: "POST", URL: "https://app.test/x?a=1&t=" + token, Body: []byte("k=" + token + "&z=2"),
		Headers: []traffic.HARHeader{{Name: "Accept", Value: "text/x"}, {Name: "Authorization", Value: "Bearer " + token}, {Name: "Cookie", Value: "a=1; t=" + token + "; b=2"}, {Name: "cookie", Value: "t=" + token}},
	}}}
	x := c.withToken("")
	if x.URL != "https://app.test/x?a=1&t=" || string(x.Body) != "k=&z=2" ||
		!slices.Equal(x.Headers, []traffic.HARHeader{{Name: "Accept", Value: "text/x"}, {Name: "Cookie", Value: "a=1; b=2"}}) {
		t.Errorf("without: %+v", x)
	}
	x = c.withToken("new")
	if x.URL != "https://app.test/x?a=1&t=new" || string(x.Body) != "k=new&z=2" || len(x.Headers) != 4 || x.Headers[1].Value != "Bearer new" || x.Headers[2].Value != "a=1; t=new; b=2" {
		t.Errorf("replaced: %+v", x)
	}
	if c.x.Headers[1].Value != "Bearer "+token {
		t.Error("the recorded request was changed")
	}
}

func TestVerifyJWTVariantsOfAToken(t *testing.T) {
	for _, signature := range []string{"AA", "AAAAAAAAAAAAAAAAAAAAAA", b64(make([]byte, 256))} {
		raw := b64([]byte(`{"typ":"JWT","kid":"k1","alg":"RS256","crit":["x"]}`)) + "." + b64([]byte(`{"sub" : "x"}`)) + "." + signature
		token, err := jwtParse(raw)
		if err != nil {
			t.Fatal(err)
		}
		bad, _ := jwtParse(token.tampered())
		changed := 0
		for i := range token.signature {
			if bad.signature[i] != token.signature[i] {
				changed++
			}
		}
		if changed != 1 || !strings.HasPrefix(bad.raw, token.signed()) || len(bad.signature) != len(token.signature) || token.signature[len(token.signature)/2] != 0 {
			t.Errorf("tampered = %s", bad.raw)
		}
		for _, alg := range []string{"none", "None"} {
			none, err := jwtParse(token.unsigned(alg) + ".")
			if err != nil || none.alg != alg || none.kid != "k1" || string(none.header["crit"]) != `["x"]` || none.payload != token.payload {
				t.Errorf("unsigned = %+v, %v", none, err)
			}
		}
	}
}

func TestVerifyJWTBadCalls(t *testing.T) {
	s := newJWTShop(t, "HS256")
	token := jwtBearer(s.issue(nil, nil))
	id := s.record("GET", s.srv.URL+"/api/me", "", token)
	s.hits = nil
	with := func(k string, v any) map[string]any {
		in := s.me(token)
		in[k] = v
		return in
	}
	for _, tc := range []struct {
		want string
		in   map[string]any
	}{
		{"checks can hold", with("checks", []string{"signature", "exploit"})},
		{"needs authorization_exchange_id", with("checks", []string{"authorization_request"})},
		{"authorization_exchange_id cannot", with("authorization_exchange_id", "1700000000-9999")},
		{"issuer has to be", with("issuer", "ftp://idp.test")},
		{"either exchange_id or request", with("exchange_id", id)},
		{"allow_mutations", with("request", map[string]any{"method": "POST", "url": s.srv.URL + "/api/me", "headers": []wire.Header{token}})},
		{"logout_route", with("request", map[string]any{"url": s.srv.URL + "/logout", "headers": []wire.Header{token}})},
	} {
		if _, text := s.call(s.ctx, tc.in); !strings.Contains(text, tc.want) || len(s.hits) != 0 {
			t.Errorf("want %q, got %s after %d requests", tc.want, text, len(s.hits))
		}
	}
	foreign := WithSandboxRunInfo(s.ctx, SandboxRunInfo{TaskID: "8", ScopeCIDRs: []string{"127.0.0.1/32"}})
	if _, text := s.call(foreign, map[string]any{"exchange_id": id}); !strings.Contains(text, "of this task") {
		t.Errorf("exchange of another task: %s", text)
	}
	if _, text := s.call(wireTestContext("7", nil, &fakeWireRecorder{}), s.me(token)); !strings.Contains(text, "traffic recording") {
		t.Errorf("without a traffic store: %s", text)
	}
	outside := WithSandboxRunInfo(s.ctx, SandboxRunInfo{TaskID: "7", ScopeCIDRs: []string{"192.0.2.0/24"}})
	if _, text := s.call(outside, s.me(token)); !strings.Contains(text, "egress denied") {
		t.Errorf("out of scope: %s", text)
	}
	if len(s.hits) != 0 {
		t.Errorf("target saw %v", s.hits)
	}
}

func TestVerifyJWTStops(t *testing.T) {
	s := newJWTShop(t, "RS256")
	s.publish(nil)
	s.limitAfter = 5
	out, text := s.call(s.ctx, s.me(jwtBearer(s.issue(nil, nil))))
	if out.Stopped != "rate_limit_or_bot_check" || out.Verdict != "inconclusive" || out.RequestsSent != 6 || len(s.hits) != 6 ||
		!slices.Equal(out.NotChecked, []string{"signature: mismatched_alg_random_key", "metadata: openid-configuration", "metadata: oauth-authorization-server"}) {
		t.Error(text)
	}
	s = newJWTShop(t, "RS256")
	in := s.me(jwtBearer(s.issue(nil, nil)))
	s.srv.Close()
	if out, text = s.call(s.ctx, in); out.Verdict != "inconclusive" || !strings.Contains(out.Reason, "transport_error") || strings.Contains(text, "dial") {
		t.Error(text)
	}
}

func TestVerifyJWTBudget(t *testing.T) {
	// The most expensive target: every variant that can be repeated is.
	s := newJWTShop(t, "RS256")
	s.publish(nil)
	s.emptySignature, s.anySignature, s.echo = true, true, "plain"
	s.authorize = func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/login", http.StatusFound) }
	auth := s.record("GET", s.srv.URL+"/authorize?client_id=c&response_type=code&code_challenge=abc&redirect_uri=https%3A%2F%2Fapp.test%2Fcb", "")
	in := s.me(jwtBearer(s.issue(nil, nil)))
	in["authorization_exchange_id"] = auth
	out, text := s.call(s.ctx, in)
	if out.Verdict != "confirmed" || len(out.NotChecked) != 0 || out.RequestsSent > jwtMaxRequests || out.RequestsSent != 12+2+6 {
		t.Errorf("%d requests: %s", out.RequestsSent, text)
	}
	raw, _ := json.Marshal(in)
	for budget, want := range map[int][]string{
		1:  {"signature", "metadata: jwks", "authorization_request: redirect_uri_other_host"},
		7:  {"signature: empty_signature", "signature: unsigned", "signature: mismatched_alg_random_key"},
		14: {"authorization_request: redirect_uri_other_host", "authorization_request: redirect_uri_longer_path", "authorization_request: redirect_uri_other_scheme", "authorization_request: redirect_uri_localhost", "authorization_request: no_code_challenge"},
		16: {"authorization_request: redirect_uri_longer_path", "authorization_request: redirect_uri_other_scheme", "authorization_request: redirect_uri_localhost", "authorization_request: no_code_challenge"},
	} {
		var call verifyJWTInput
		_ = json.Unmarshal(raw, &call)
		s.hits = nil
		got, err := runVerifyJWT(s.ctx, call, budget)
		if err != nil {
			t.Fatal(err)
		}
		out := got.(*jwtOutput)
		if len(s.hits) > budget || out.RequestsSent != len(s.hits) {
			t.Errorf("budget %d: %d requests", budget, len(s.hits))
		}
		for _, name := range want {
			if !slices.Contains(out.NotChecked, name) {
				t.Errorf("budget %d: %q is not in %q", budget, name, out.NotChecked)
			}
		}
		if budget == 7 && (out.Verdict != "confirmed" || len(out.Signature.Baseline) != 2) {
			t.Errorf("budget %d: %s, %d baselines", budget, out.Verdict, len(out.Signature.Baseline))
		}
	}
}

func TestVerifyJWTMutationTakesTheLease(t *testing.T) {
	t.Setenv(intercept.StatefulGuardEnv, "on")
	s := newJWTShop(t, "HS256")
	s.anySignature = true
	in := map[string]any{"allow_mutations": true, "checks": []string{"signature"}, "request": map[string]any{
		"method": "POST", "url": s.srv.URL + "/api/note", "body": "{}", "headers": []wire.Header{jwtBearer(s.issue(nil, nil))}}}
	g := intercept.NewStatefulTargetGuard()
	ctx := intercept.WithStatefulActor(intercept.WithStatefulGuard(s.ctx, g), "7", 99)
	if out, text := s.call(ctx, in); out.Stopped != "host_lease_or_baseline_missing" || len(s.hits) != 0 {
		t.Error(text)
	}
	g.RecordBaseline("7", "127.0.0.1")
	if out, text := s.call(ctx, in); out.Verdict != "confirmed" || out.Stopped != "" || len(s.hits) != out.RequestsSent {
		t.Error(text)
	}
}

// The pair that the note names is what the judge of a finding asks for.
func TestVerifyJWTEvidenceSatisfiesTheJudge(t *testing.T) {
	s := newJWTShop(t, "RS256")
	s.publish(nil)
	s.none, s.headerAlg = []string{"none"}, true
	out, text := s.call(s.ctx, s.me(jwtBearer(s.issue(nil, nil))))
	if out.Verdict != "confirmed" {
		t.Fatal(text)
	}
	cited := func(role, id string) citedExchange {
		x, err := s.tr.AccessExchange(t.Context(), 7, id)
		if err != nil {
			t.Fatal(err)
		}
		return citedExchange{role: role, AccessExchange: x}
	}
	control := cited("baseline", out.Signature.NegativeControl.Answers[0].ExchangeID)
	normal := out.Signature.Baseline[0].ExchangeID
	for _, name := range []string{"unsigned", "mismatched_alg_published_key"} {
		proof := cited("proof", out.variant(name).Answers[1].ExchangeID)
		for _, set := range [][]citedExchange{{proof, control}, {control, cited("baseline", normal), proof}} {
			if v := judgeJWT(set); v != (impactVerdict{}) {
				t.Errorf("%s, %d cited: %+v", name, len(set), v)
			}
		}
		if v := judgeJWT([]citedExchange{proof, cited("baseline", normal)}); v.doubt == "" {
			t.Errorf("%s: the normal answer alone was enough", name)
		}
	}
	if v := judgeJWT([]citedExchange{cited("proof", out.variant("tampered_signature").Answers[0].ExchangeID), control}); v.refuse == "" {
		t.Errorf("a refused variant was taken as proof: %+v", v)
	}
}

func TestVerifyJWTIsDeterministic(t *testing.T) {
	s := newJWTShop(t, "RS256")
	s.publish(map[string]any{"grant_types_supported": []string{"password", "implicit"}})
	in := s.me(jwtBearer(s.issue(nil, nil)))
	ids := regexp.MustCompile(`"exchange_id":"[^"]*"`)
	var bodies []string
	for range 2 {
		_, text := s.call(s.ctx, in)
		_, body, _ := strings.Cut(text, "field="+verifyJWTTool+"]]\n")
		body, _, _ = strings.Cut(body, "\n"+dataClosePrefix)
		bodies = append(bodies, ids.ReplaceAllString(body, ""))
	}
	if bodies[0] != bodies[1] {
		t.Errorf("two runs differ:\n%s\n%s", bodies[0], bodies[1])
	}
}

func TestVerifyJWTDescription(t *testing.T) {
	tool := NewToolSet(nil, "worker").verifyJWTTool()
	schema, _ := json.Marshal(tool.InputSchema())
	if d := tool.Description(); len(d) > 700 || strings.Contains(string(schema), `"param"`) || strings.Contains(string(schema), "null") {
		t.Errorf("%d characters, schema %s", len(tool.Description()), schema)
	}
	names := []string{}
	for _, c := range withProtocolVerifiers(WithWireRecorder(t.Context(), &fakeWireRecorder{}), NewToolSet(nil, "worker"), nil) {
		names = append(names, c.Name())
	}
	if !slices.Contains(names, verifyJWTTool) {
		t.Errorf("tools = %v", names)
	}
}
