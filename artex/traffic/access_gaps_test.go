package traffic

import (
	"context"
	"fmt"
	"strings"
	"testing"
)

func accessGaps(t *testing.T, tr *Traffic, host string) map[string]PassiveSignal {
	t.Helper()
	rep, err := tr.Signals(context.Background(), host, 100)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]PassiveSignal{}
	for _, s := range rep.Signals {
		if s.Kind == "access_gap" {
			got[s.Context+" "+s.Method+" "+s.Template] = s
		}
	}
	return got
}

func TestTrafficSignalsAccessGaps(t *testing.T) {
	t.Parallel()
	tr, _ := openTraffic(t)
	jsonCT := map[string]string{"Content-Type": "application/json"}
	alice := map[string]string{"Authorization": "Bearer alice-token"}
	bob := map[string]string{"Authorization": "Bearer bob-token"}
	carol := map[string]string{"Cookie": "consent=yes; sessionid=carol-cookie"}
	const host = "https://app.example.test"
	for _, e := range []ExternalExchange{
		// Refused without credentials; alice and bob never tried it (carol's
		// session cookie does not count as a recorded identity).
		{Method: "GET", URL: host + "/api/admin/users", Status: 403, ResponseHeaders: jsonCT, ResponseBody: `{"error":"forbidden"}`},
		// Object route answered to alice only.
		{Method: "GET", URL: host + "/api/orders/1001", Status: 200, RequestHeaders: alice, ResponseHeaders: jsonCT, ResponseBody: `{"id":1001}`},
		{Method: "GET", URL: host + "/api/orders/1002", Status: 200, RequestHeaders: alice, ResponseHeaders: jsonCT, ResponseBody: `{"id":1002}`},
		// Protected object route: refused without credentials, answered to alice, bob never tried.
		{Method: "GET", URL: host + "/api/payments/3", Status: 401, ResponseHeaders: jsonCT, ResponseBody: `{"error":"unauthorized"}`},
		{Method: "GET", URL: host + "/api/payments/3", Status: 200, RequestHeaders: alice, ResponseHeaders: jsonCT, ResponseBody: `{"id":3}`},
		// Public object route: answered without credentials too.
		{Method: "GET", URL: host + "/api/products/6", Status: 200, ResponseHeaders: jsonCT, ResponseBody: `{"id":6}`},
		{Method: "GET", URL: host + "/api/products/6", Status: 200, RequestHeaders: alice, ResponseHeaders: jsonCT, ResponseBody: `{"id":6}`},
		// Not an object route.
		{Method: "GET", URL: host + "/api/profile", Status: 200, RequestHeaders: alice, ResponseHeaders: jsonCT, ResponseBody: `{"name":"a"}`},
		// Object routes already requested by two identities.
		{Method: "GET", URL: host + "/api/items/5", Status: 200, RequestHeaders: alice, ResponseHeaders: jsonCT, ResponseBody: `{"id":5}`},
		{Method: "GET", URL: host + "/api/items/5", Status: 200, RequestHeaders: bob, ResponseHeaders: jsonCT, ResponseBody: `{"id":5}`},
		{Method: "GET", URL: host + "/api/invoices/7", Status: 200, RequestHeaders: alice, ResponseHeaders: jsonCT, ResponseBody: `{"id":7}`},
		{Method: "GET", URL: host + "/api/invoices/7", Status: 403, RequestHeaders: bob, ResponseHeaders: jsonCT, ResponseBody: `{"error":"forbidden"}`},
		// Refused to every recorded identity: nothing left to try.
		{Method: "GET", URL: host + "/api/secret", Status: 403, ResponseHeaders: jsonCT, ResponseBody: `{"error":"forbidden"}`},
		{Method: "GET", URL: host + "/api/secret", Status: 403, RequestHeaders: alice, ResponseHeaders: jsonCT, ResponseBody: `{"error":"forbidden"}`},
		{Method: "GET", URL: host + "/api/secret", Status: 403, RequestHeaders: bob, ResponseHeaders: jsonCT, ResponseBody: `{"error":"forbidden"}`},
		{Method: "GET", URL: host + "/api/secret", Status: 403, RequestHeaders: carol, ResponseHeaders: jsonCT, ResponseBody: `{"error":"forbidden"}`},
		// Static asset.
		{Method: "GET", URL: host + "/static/img/9", Status: 200, RequestHeaders: alice, ResponseHeaders: map[string]string{"Content-Type": "image/png"}, ResponseBody: "PNG"},
		// A cookie that is not a session cookie is not an identity.
		{Method: "GET", URL: host + "/api/public/4", Status: 200, RequestHeaders: map[string]string{"Cookie": "consent=yes"}, ResponseHeaders: jsonCT, ResponseBody: `{"id":4}`},
		// A session cookie alone may be a visitor who never logged in: no lead.
		{Method: "GET", URL: host + "/api/carts/8", Status: 200, RequestHeaders: carol, ResponseHeaders: jsonCT, ResponseBody: `{"id":8}`},
		// Another host with no credentialed identity: a refusal there leaves nothing recorded to try.
		{Method: "GET", URL: "https://solo.example.test/admin", Status: 403, ResponseHeaders: jsonCT, ResponseBody: `{"error":"forbidden"}`},
	} {
		if err := tr.RecordExternal(e); err != nil {
			t.Fatal(err)
		}
	}

	got := accessGaps(t, tr, "app.example.test")
	want := []string{
		"refused_only GET /api/admin/users",
		"single_identity GET /api/orders/{id}",
		"single_identity GET /api/payments/{id}",
	}
	if len(got) != len(want) {
		t.Fatalf("access gaps = %v, want exactly %v", got, want)
	}
	for _, k := range want {
		s, ok := got[k]
		if !ok {
			t.Fatalf("missing access gap %q in %v", k, got)
		}
		if s.Severity != "medium" || s.SampleID == "" {
			t.Fatalf("%s = %+v, want a medium lead with a sample exchange", k, s)
		}
		for _, secret := range []string{"alice-token", "bob-token", "carol-cookie"} {
			if strings.Contains(s.Detail, secret) {
				t.Fatalf("%s leaks a credential value: %q", k, s.Detail)
			}
		}
	}
	if s := got["refused_only GET /api/admin/users"]; !strings.Contains(s.Detail, "to anon;") || strings.Count(s.Detail, "id-") != 2 {
		t.Fatalf("refused route detail = %q, want it to name anon and the 2 identities that never tried", s.Detail)
	}
	if s := got["single_identity GET /api/orders/{id}"]; s.Count != 2 {
		t.Fatalf("orders route count = %d, want 2", s.Count)
	}
	if solo := accessGaps(t, tr, "solo.example.test"); len(solo) != 0 {
		t.Fatalf("host without a credentialed identity reported %v", solo)
	}
}

func TestTrafficSignalsAccessGapsAreBounded(t *testing.T) {
	t.Parallel()
	tr, _ := openTraffic(t)
	for i := 0; i < accessGapMaxPerKind+5; i++ {
		if err := tr.RecordExternal(ExternalExchange{
			Method: "GET", URL: fmt.Sprintf("https://app.example.test/api/kind-%c/1", 'a'+i), Status: 200,
			RequestHeaders:  map[string]string{"Authorization": "Bearer alice-token"},
			ResponseHeaders: map[string]string{"Content-Type": "application/json"}, ResponseBody: `{"id":1}`,
		}); err != nil {
			t.Fatal(err)
		}
	}
	if got := accessGaps(t, tr, "app.example.test"); len(got) != accessGapMaxPerKind {
		t.Fatalf("reported %d access gaps, want the cap of %d", len(got), accessGapMaxPerKind)
	}
}

const accessHTML = "text/html; charset=utf-8"

// accessHeaders builds a header map from name, value pairs.
func accessHeaders(kv ...string) map[string]string {
	m := map[string]string{}
	for i := 0; i+1 < len(kv); i += 2 {
		m[kv[i]] = kv[i+1]
	}
	return m
}

func recordAccessExchanges(t *testing.T, tr *Traffic, exchanges ...ExternalExchange) {
	t.Helper()
	for _, e := range exchanges {
		if err := tr.RecordExternal(e); err != nil {
			t.Fatal(err)
		}
	}
}

func assertNoAccessSecret(t *testing.T, got map[string]PassiveSignal, secrets ...string) {
	t.Helper()
	for k, s := range got {
		for _, secret := range secrets {
			if strings.Contains(s.Detail, secret) {
				t.Fatalf("%s leaks a credential value: %q", k, s.Detail)
			}
		}
	}
}

// A session cookie is an identity once a login the server accepted handed it
// out, and it stays that identity when its value changes on the way.
func TestTrafficSignalsAccessGapsFollowACookieSession(t *testing.T) {
	t.Parallel()
	tr, _ := openTraffic(t)
	const host = "https://shop.example.test"
	form := "application/x-www-form-urlencoded"
	recordAccessExchanges(t, tr,
		// Before any login the protected page sends the visitor to the form.
		ExternalExchange{Method: "GET", URL: host + "/admin", Status: 302, ResponseHeaders: accessHeaders("Location", "/login?next=/admin")},
		ExternalExchange{Method: "GET", URL: host + "/login", Status: 200, ResponseHeaders: accessHeaders("Content-Type", accessHTML, "Set-Cookie", "session=visitor-session-secret; Path=/"), ResponseBody: "<form></form>"},
		// An accepted login hands out a new session.
		ExternalExchange{Method: "POST", URL: host + "/login", Status: 302, RequestHeaders: accessHeaders("Content-Type", form, "Cookie", "session=visitor-session-secret"), RequestBody: "username=Alice&password=alice-password-secret", ResponseHeaders: accessHeaders("Location", "/dashboard", "Set-Cookie", "session=alice-session-one; Path=/")},
		// The cookie value changes on the way: it is still alice.
		ExternalExchange{Method: "GET", URL: host + "/orders/7", Status: 200, RequestHeaders: accessHeaders("Cookie", "session=alice-session-one"), ResponseHeaders: accessHeaders("Content-Type", accessHTML, "Set-Cookie", "session=alice-session-two; Path=/"), ResponseBody: "<p>order 7</p>"},
		ExternalExchange{Method: "GET", URL: host + "/orders/8", Status: 200, RequestHeaders: accessHeaders("Cookie", "session=alice-session-two"), ResponseHeaders: accessHeaders("Content-Type", accessHTML), ResponseBody: "<p>order 8</p>"},
	)
	got := accessGaps(t, tr, "shop.example.test")
	if len(got) != 2 {
		t.Fatalf("access gaps = %v, want the orders route and the admin page", got)
	}
	if s := got["single_identity GET /orders/{id}"]; s.Count != 2 || !strings.Contains(s.Detail, "to alice only") {
		t.Fatalf("orders route = %+v, want one lead naming alice over both requests", s)
	}
	if s := got["refused_only GET /admin"]; !strings.Contains(s.Detail, "to anon;") || !strings.HasSuffix(s.Detail, "never requested by alice") {
		t.Fatalf("admin page = %+v, want it refused to anon and never requested by alice", s)
	}
	assertNoAccessSecret(t, got, "session-secret", "session-one", "session-two", "password-secret")
}

// A login that keeps the session cookie turns that cookie into the account, and
// a second login over the same cookie turns it into the second account.
func TestTrafficSignalsAccessGapsFollowALoginOverTheSameCookie(t *testing.T) {
	t.Parallel()
	tr, _ := openTraffic(t)
	const host = "https://lab.example.test"
	cookie := accessHeaders("Cookie", "PHPSESSID=lab-session-secret")
	login := accessHeaders("Content-Type", "application/x-www-form-urlencoded", "Cookie", "PHPSESSID=lab-session-secret")
	page := accessHeaders("Content-Type", accessHTML)
	recordAccessExchanges(t, tr,
		ExternalExchange{Method: "GET", URL: host + "/index.php", Status: 302, RequestHeaders: cookie, ResponseHeaders: accessHeaders("Location", "login.php")},
		ExternalExchange{Method: "POST", URL: host + "/login.php", Status: 302, RequestHeaders: login, RequestBody: "username=admin&password=admin-password-secret&Login=Login", ResponseHeaders: accessHeaders("Location", "index.php")},
		ExternalExchange{Method: "GET", URL: host + "/notes/3", Status: 200, RequestHeaders: cookie, ResponseHeaders: page, ResponseBody: "<p>note 3</p>"},
		ExternalExchange{Method: "POST", URL: host + "/login.php", Status: 302, RequestHeaders: login, RequestBody: "username=bob&password=bob-password-secret&Login=Login", ResponseHeaders: accessHeaders("Location", "index.php")},
		ExternalExchange{Method: "GET", URL: host + "/files/9", Status: 200, RequestHeaders: cookie, ResponseHeaders: page, ResponseBody: "<p>file 9</p>"},
	)
	got := accessGaps(t, tr, "lab.example.test")
	if len(got) != 3 {
		t.Fatalf("access gaps = %v, want the notes route, the files route and the index page", got)
	}
	if s := got["single_identity GET /notes/{id}"]; !strings.Contains(s.Detail, "to admin only") {
		t.Fatalf("notes route = %+v, want a lead naming admin", s)
	}
	if s := got["single_identity GET /files/{id}"]; !strings.Contains(s.Detail, "to bob only") {
		t.Fatalf("files route = %+v, want a lead naming bob", s)
	}
	if s := got["refused_only GET /index.php"]; !strings.Contains(s.Detail, "to cookie-") || !strings.HasSuffix(s.Detail, "never requested by admin, bob") {
		t.Fatalf("index page = %+v, want it refused to the visitor session and never requested by admin, bob", s)
	}
	assertNoAccessSecret(t, got, "session-secret", "password-secret")
}

// A login the server refused, and a session after logout, are no identity.
func TestTrafficSignalsAccessGapsNeedAnAcceptedLogin(t *testing.T) {
	t.Parallel()
	tr, _ := openTraffic(t)
	const host = "https://shop.example.test"
	form := accessHeaders("Content-Type", "application/x-www-form-urlencoded")
	page := accessHeaders("Content-Type", accessHTML)
	recordAccessExchanges(t, tr,
		// The form shown again with a new cookie: a refused login.
		ExternalExchange{Method: "POST", URL: host + "/login", Status: 200, RequestHeaders: form, RequestBody: "username=alice&password=wrong", ResponseHeaders: accessHeaders("Content-Type", accessHTML, "Set-Cookie", "session=flash-session-one; Path=/"), ResponseBody: "<form>invalid</form>"},
		ExternalExchange{Method: "GET", URL: host + "/items/4", Status: 200, RequestHeaders: accessHeaders("Cookie", "session=flash-session-one"), ResponseHeaders: page, ResponseBody: "<p>item 4</p>"},
		// A redirect back to the form: a refused login too.
		ExternalExchange{Method: "POST", URL: host + "/login", Status: 302, RequestHeaders: form, RequestBody: "username=alice&password=wrong", ResponseHeaders: accessHeaders("Location", "/login?error=1", "Set-Cookie", "session=flash-session-two; Path=/")},
		ExternalExchange{Method: "GET", URL: host + "/notes/5", Status: 200, RequestHeaders: accessHeaders("Cookie", "session=flash-session-two"), ResponseHeaders: page, ResponseBody: "<p>note 5</p>"},
		// An accepted login, then a logout that hands out a fresh cookie.
		ExternalExchange{Method: "POST", URL: host + "/login", Status: 302, RequestHeaders: form, RequestBody: "username=alice&password=right", ResponseHeaders: accessHeaders("Location", "/home", "Set-Cookie", "session=alice-session-one; Path=/")},
		ExternalExchange{Method: "GET", URL: host + "/logout", Status: 302, RequestHeaders: accessHeaders("Cookie", "session=alice-session-one"), ResponseHeaders: accessHeaders("Location", "/login", "Set-Cookie", "session=after-logout-session; Path=/")},
		ExternalExchange{Method: "GET", URL: host + "/orders/3", Status: 200, RequestHeaders: accessHeaders("Cookie", "session=after-logout-session"), ResponseHeaders: page, ResponseBody: "<p>order 3</p>"},
	)
	if got := accessGaps(t, tr, "shop.example.test"); len(got) != 0 {
		t.Fatalf("sessions that are not logged in found a lead: %v", got)
	}
}

// A bearer token is the login that obtained it, across refreshed tokens.
func TestTrafficSignalsAccessGapsNameTheLoginBehindAToken(t *testing.T) {
	t.Parallel()
	tr, _ := openTraffic(t)
	const host = "https://api.example.test"
	jsonCT := accessHeaders("Content-Type", "application/json")
	bearer := func(payload map[string]any, sig string) (string, map[string]string) {
		tok := makeTestJWT(map[string]any{"alg": "HS256", "typ": "JWT"}, payload, sig)
		return tok, accessHeaders("Authorization", "Bearer "+tok)
	}
	_, earlyAuth := bearer(map[string]any{"sub": "42", "iat": 0}, "signature-zero")
	first, firstAuth := bearer(map[string]any{"sub": "42", "iat": 1}, "signature-one")
	_, refreshedAuth := bearer(map[string]any{"sub": "42", "iat": 2}, "signature-two")
	plain, plainAuth := bearer(map[string]any{"data": map[string]any{"id": 7}, "iat": 1}, "signature-three")
	again, againAuth := bearer(map[string]any{"data": map[string]any{"id": 7}, "iat": 2}, "signature-four")
	odd, oddAuth := bearer(map[string]any{"role": "user", "iat": 3}, "signature-five")
	login := func(name, token string) ExternalExchange {
		return ExternalExchange{Method: "POST", URL: host + "/api/login", Status: 200, RequestHeaders: jsonCT, RequestBody: `{"email":"` + name + `","password":"token-password-secret"}`, ResponseHeaders: jsonCT, ResponseBody: `{"token":"` + token + `"}`}
	}
	get := func(path string, auth map[string]string) ExternalExchange {
		return ExternalExchange{Method: "GET", URL: host + path, Status: 200, RequestHeaders: auth, ResponseHeaders: jsonCT, ResponseBody: `{"ok":true}`}
	}
	recordAccessExchanges(t, tr,
		// A token of the same subject, used before the login the capture holds.
		get("/api/orders/3", earlyAuth),
		// The token of the login answer, then a refreshed one with the same subject.
		login("alice@example.test", first), get("/api/orders/1", firstAuth), get("/api/orders/2", refreshedAuth),
		// Tokens without a subject: two logins under one name are one identity.
		login("bob@example.test", plain), get("/api/baskets/1", plainAuth),
		login("bob@example.test", again), get("/api/baskets/2", againAuth),
		// A login name that is not a plain name is never shown.
		login("<b>carol</b> said", odd), get("/api/docs/1", oddAuth),
	)
	got := accessGaps(t, tr, "api.example.test")
	if len(got) != 3 {
		t.Fatalf("access gaps = %v, want the orders, baskets and docs routes", got)
	}
	if s := got["single_identity GET /api/orders/{id}"]; s.Count != 3 || !strings.Contains(s.Detail, "to alice@example.test only") {
		t.Fatalf("orders route = %+v, want one lead naming alice@example.test over the three tokens", s)
	}
	if s := got["single_identity GET /api/baskets/{id}"]; s.Count != 2 || !strings.Contains(s.Detail, "to bob@example.test only") {
		t.Fatalf("baskets route = %+v, want one lead naming bob@example.test over both logins", s)
	}
	if s := got["single_identity GET /api/docs/{id}"]; !strings.Contains(s.Detail, "to id-") || strings.ContainsAny(s.Detail, "<>") {
		t.Fatalf("docs route = %+v, want a hash label in place of the login name", s)
	}
	assertNoAccessSecret(t, got, "password-secret", "signature-")
}

// A session cookie that is a JWT with a subject is a token: the login that set
// it names it, and a renewed cookie keeps the name.
func TestTrafficSignalsAccessGapsReadAJWTCookieAsAToken(t *testing.T) {
	t.Parallel()
	tr, _ := openTraffic(t)
	const host = "https://spa.example.test"
	jsonCT := accessHeaders("Content-Type", "application/json")
	cookie := func(iat int, sig string) string {
		return "access_token=" + makeTestJWT(map[string]any{"alg": "HS256"}, map[string]any{"sub": 7, "iat": iat}, sig)
	}
	recordAccessExchanges(t, tr,
		// The login answers in place and sets the token as a cookie.
		ExternalExchange{Method: "POST", URL: host + "/api/session", Status: 200, RequestHeaders: jsonCT, RequestBody: `{"user":{"email":"dana@example.test","password":"cookie-password-secret"}}`, ResponseHeaders: accessHeaders("Content-Type", "application/json", "Set-Cookie", cookie(1, "signature-one")+"; HttpOnly"), ResponseBody: `{"ok":true}`},
		ExternalExchange{Method: "GET", URL: host + "/api/files/1", Status: 200, RequestHeaders: accessHeaders("Cookie", cookie(1, "signature-one")), ResponseHeaders: jsonCT, ResponseBody: `{"id":1}`},
		// A renewed cookie that the capture never saw being set.
		ExternalExchange{Method: "GET", URL: host + "/api/files/2", Status: 200, RequestHeaders: accessHeaders("Cookie", cookie(2, "signature-two")), ResponseHeaders: jsonCT, ResponseBody: `{"id":2}`},
		// A refused login under another name whose answer only renews the
		// cookie it came with: the cookie is still dana.
		ExternalExchange{Method: "POST", URL: host + "/api/login", Status: 200, RequestHeaders: accessHeaders("Content-Type", "application/json", "Cookie", cookie(2, "signature-two")), RequestBody: `{"email":"erin@example.test","password":"wrong"}`, ResponseHeaders: accessHeaders("Content-Type", "application/json", "Set-Cookie", cookie(3, "signature-three")+"; HttpOnly"), ResponseBody: `{"ok":false}`},
		ExternalExchange{Method: "GET", URL: host + "/api/files/3", Status: 200, RequestHeaders: accessHeaders("Cookie", cookie(3, "signature-three")), ResponseHeaders: jsonCT, ResponseBody: `{"id":3}`},
	)
	got := accessGaps(t, tr, "spa.example.test")
	if s := got["single_identity GET /api/files/{id}"]; len(got) != 1 || s.Count != 3 || !strings.Contains(s.Detail, "to dana@example.test only") {
		t.Fatalf("access gaps = %v, want one lead naming dana@example.test over the three cookies", got)
	}
	assertNoAccessSecret(t, got, "password-secret", "signature-")
}

// A name and a password sent by a session that is an account already are a
// login only on a login form: an administrator who creates a user keeps the
// session, and the refusal of such a request is still filed.
func TestTrafficSignalsAccessGapsKeepTheSessionThatCreatesAUser(t *testing.T) {
	t.Parallel()
	tr, _ := openTraffic(t)
	const host = "https://desk.example.test"
	form := "application/x-www-form-urlencoded"
	page := accessHeaders("Content-Type", accessHTML)
	newUser := "user[email]=mallory%40example.test&user[password]=new-password-secret"
	recordAccessExchanges(t, tr,
		ExternalExchange{Method: "POST", URL: host + "/users/sign_in", Status: 302, RequestHeaders: accessHeaders("Content-Type", form), RequestBody: "user[email]=Root%40example.test&user[password]=root-password-secret", ResponseHeaders: accessHeaders("Location", "/", "Set-Cookie", "_desk_session=root-session-one; path=/")},
		// The answer sets the session cookie again: it is still the administrator.
		ExternalExchange{Method: "POST", URL: host + "/admin/users", Status: 302, RequestHeaders: accessHeaders("Content-Type", form, "Cookie", "_desk_session=root-session-one"), RequestBody: newUser, ResponseHeaders: accessHeaders("Location", "/admin/users/12", "Set-Cookie", "_desk_session=root-session-two; path=/")},
		ExternalExchange{Method: "GET", URL: host + "/admin/reports/4", Status: 200, RequestHeaders: accessHeaders("Cookie", "_desk_session=root-session-two"), ResponseHeaders: page, ResponseBody: "<p>report 4</p>"},
		// A second account is refused the same form.
		ExternalExchange{Method: "POST", URL: host + "/users/sign_in", Status: 302, RequestHeaders: accessHeaders("Content-Type", form), RequestBody: "user[email]=eve%40example.test&user[password]=eve-password-secret", ResponseHeaders: accessHeaders("Location", "/", "Set-Cookie", "_desk_session=eve-session-one; path=/")},
		ExternalExchange{Method: "GET", URL: host + "/tickets/2", Status: 200, RequestHeaders: accessHeaders("Cookie", "_desk_session=eve-session-one"), ResponseHeaders: page, ResponseBody: "<p>ticket 2</p>"},
		ExternalExchange{Method: "POST", URL: host + "/admin/teams", Status: 403, RequestHeaders: accessHeaders("Content-Type", form, "Cookie", "_desk_session=eve-session-one"), RequestBody: newUser, ResponseHeaders: page, ResponseBody: "<p>forbidden</p>"},
	)
	got := accessGaps(t, tr, "desk.example.test")
	if len(got) != 3 {
		t.Fatalf("access gaps = %v, want the reports route, the tickets route and the teams form", got)
	}
	if s := got["single_identity GET /admin/reports/{id}"]; !strings.Contains(s.Detail, "to root@example.test only") {
		t.Fatalf("reports route = %+v, want a lead naming root@example.test", s)
	}
	if s := got["single_identity GET /tickets/{id}"]; !strings.Contains(s.Detail, "to eve@example.test only") {
		t.Fatalf("tickets route = %+v, want a lead naming eve@example.test", s)
	}
	if s := got["refused_only POST /admin/teams"]; !strings.Contains(s.Detail, "to eve@example.test;") || !strings.HasSuffix(s.Detail, "never requested by root@example.test") {
		t.Fatalf("teams form = %+v, want it refused to eve@example.test and never requested by root@example.test", s)
	}
	assertNoAccessSecret(t, got, "password-secret", "session-one", "session-two", "mallory")
}

// A shared app-level X-API-Key combined with a per-user Bearer token must still
// resolve the user's issued login identity rather than breaking lookup.
func TestTrafficSignalsAccessGapsAPIKeyWithBearerToken(t *testing.T) {
	t.Parallel()
	tr, _ := openTraffic(t)
	const host = "https://gateway.example.test"
	jsonCT := accessHeaders("Content-Type", "application/json")
	aliceOpaque := "opaque-alice-session-token-0001"
	recordAccessExchanges(t, tr,
		ExternalExchange{
			Method: "POST", URL: host + "/api/login", Status: 200,
			RequestHeaders:  accessHeaders("Content-Type", "application/json", "X-API-Key", "shared-app-key-999"),
			RequestBody:     `{"email":"alice@example.test","password":"gateway-password-secret"}`,
			ResponseHeaders: jsonCT,
			ResponseBody:    `{"token":"` + aliceOpaque + `"}`,
		},
		ExternalExchange{
			Method: "GET", URL: host + "/api/orders/11", Status: 200,
			RequestHeaders:  accessHeaders("X-API-Key", "shared-app-key-999", "Authorization", "Bearer "+aliceOpaque),
			ResponseHeaders: jsonCT, ResponseBody: `{"id":11}`,
		},
		ExternalExchange{
			Method: "GET", URL: host + "/api/orders/12", Status: 200,
			RequestHeaders:  accessHeaders("Authorization", "Bearer "+aliceOpaque),
			ResponseHeaders: jsonCT, ResponseBody: `{"id":12}`,
		},
	)
	got := accessGaps(t, tr, "gateway.example.test")
	if s := got["single_identity GET /api/orders/{id}"]; len(got) != 1 || s.Count != 2 || !strings.Contains(s.Detail, "to alice@example.test only") {
		t.Fatalf("access gaps = %v, want single lead naming alice@example.test across both requests", got)
	}
	assertNoAccessSecret(t, got, "shared-app-key", aliceOpaque, "password-secret")
}

// HTTP Digest auth changes nc/cnonce/response on every request; it must map to
// one stable identity per username instead of minting phantom accounts.
func TestTrafficSignalsAccessGapsDigestAuthStability(t *testing.T) {
	t.Parallel()
	tr, _ := openTraffic(t)
	const host = "https://digest.example.test"
	jsonCT := accessHeaders("Content-Type", "application/json")
	digest1 := `Digest username="alice", realm="api", nonce="n1", uri="/api/orders/1", qop=auth, nc=00000001, cnonce="aaa", response="11111111"`
	digest2 := `Digest username="alice", realm="api", nonce="n2", uri="/api/orders/2", qop=auth, nc=00000002, cnonce="bbb", response="22222222"`
	digestBob := `Digest username="bob", realm="api", nonce="n3", uri="/api/items/1", qop=auth, nc=00000001, cnonce="ccc", response="33333333"`
	recordAccessExchanges(t, tr,
		ExternalExchange{Method: "GET", URL: host + "/api/orders/1", Status: 200, RequestHeaders: accessHeaders("Authorization", digest1), ResponseHeaders: jsonCT, ResponseBody: `{"id":1}`},
		ExternalExchange{Method: "GET", URL: host + "/api/orders/2", Status: 200, RequestHeaders: accessHeaders("Authorization", digest2), ResponseHeaders: jsonCT, ResponseBody: `{"id":2}`},
		ExternalExchange{Method: "GET", URL: host + "/api/items/1", Status: 200, RequestHeaders: accessHeaders("Authorization", digest1), ResponseHeaders: jsonCT, ResponseBody: `{"id":1}`},
		ExternalExchange{Method: "GET", URL: host + "/api/items/1", Status: 200, RequestHeaders: accessHeaders("Authorization", digestBob), ResponseHeaders: jsonCT, ResponseBody: `{"id":1}`},
	)
	got := accessGaps(t, tr, "digest.example.test")
	if len(got) != 1 {
		t.Fatalf("access gaps = %v, want only orders route (items already tested by alice and bob)", got)
	}
	if s := got["single_identity GET /api/orders/{id}"]; s.Count != 2 || !strings.Contains(s.Detail, "to id-") {
		t.Fatalf("orders route = %+v, want one stable digest identity across count=2", s)
	}
}

// Clearing a session cookie via Max-Age=0 or an expired Expires attribute must
// not bind the tombstone value (e.g. "deleted") to the previous user account.
func TestTrafficSignalsAccessGapsIgnoreClearedSetCookie(t *testing.T) {
	t.Parallel()
	tr, _ := openTraffic(t)
	const host = "https://clear.example.test"
	form := "application/x-www-form-urlencoded"
	page := accessHeaders("Content-Type", accessHTML)
	recordAccessExchanges(t, tr,
		ExternalExchange{
			Method: "POST", URL: host + "/login", Status: 302,
			RequestHeaders:  accessHeaders("Content-Type", form),
			RequestBody:     "username=alice&password=clear-password-secret",
			ResponseHeaders: accessHeaders("Location", "/home", "Set-Cookie", "session=alice-live-cookie; Path=/"),
		},
		// Non-logout endpoint clears the session via Max-Age=0 with value "deleted".
		ExternalExchange{
			Method: "POST", URL: host + "/session/end", Status: 200,
			RequestHeaders:  accessHeaders("Cookie", "session=alice-live-cookie"),
			ResponseHeaders: accessHeaders("Content-Type", accessHTML, "Set-Cookie", "session=deleted; Path=/; Max-Age=0"),
			ResponseBody:    "<p>ended</p>",
		},
		// Another non-logout endpoint clears a cookie via expired Expires timestamp.
		ExternalExchange{
			Method: "POST", URL: host + "/session/expire", Status: 200,
			RequestHeaders:  accessHeaders("Cookie", "session=alice-live-cookie"),
			ResponseHeaders: accessHeaders("Content-Type", accessHTML, "Set-Cookie", "session=expired-val; Path=/; Expires=Thu, 01 Jan 1970 00:00:00 GMT"),
			ResponseBody:    "<p>expired</p>",
		},
		// Subsequent requests carrying the cleared tombstone values must not be mapped to alice.
		ExternalExchange{
			Method: "GET", URL: host + "/orders/44", Status: 200,
			RequestHeaders: accessHeaders("Cookie", "session=deleted"), ResponseHeaders: page, ResponseBody: "<p>order 44</p>",
		},
		ExternalExchange{
			Method: "GET", URL: host + "/orders/45", Status: 200,
			RequestHeaders: accessHeaders("Cookie", "session=expired-val"), ResponseHeaders: page, ResponseBody: "<p>order 45</p>",
		},
	)
	if got := accessGaps(t, tr, "clear.example.test"); len(got) != 0 {
		t.Fatalf("cleared cookie tombstone values must not inherit alice's identity, got %v", got)
	}
}

// Explicitly expiring a session cookie (Max-Age=0 or past Expires) while
// repeating the original cookie value must actively invalidate the stored
// cookie->account association so subsequent requests carrying that expired
// cookie produce zero attributions.
func TestTrafficSignalsAccessGapsInvalidateExpiredRepeatedCookie(t *testing.T) {
	t.Parallel()
	form := "application/x-www-form-urlencoded"
	page := accessHeaders("Content-Type", accessHTML)

	for _, tc := range []struct {
		name      string
		host      string
		setCookie string
	}{
		{
			name:      "max_age_zero_repeats_original_value",
			host:      "expire-maxage.example.test",
			setCookie: "session=alice-live-cookie; Path=/; Max-Age=0",
		},
		{
			name:      "past_expires_repeats_original_value",
			host:      "expire-date.example.test",
			setCookie: "session=alice-live-cookie; Path=/; Expires=Thu, 01 Jan 1970 00:00:00 GMT",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tr, _ := openTraffic(t)
			base := "https://" + tc.host
			recordAccessExchanges(t, tr,
				ExternalExchange{
					Method: "POST", URL: base + "/login", Status: 302,
					RequestHeaders:  accessHeaders("Content-Type", form),
					RequestBody:     "username=alice&password=expire-password-secret",
					ResponseHeaders: accessHeaders("Location", "/home", "Set-Cookie", "session=alice-live-cookie; Path=/"),
				},
				ExternalExchange{
					Method: "POST", URL: base + "/session/end", Status: 200,
					RequestHeaders:  accessHeaders("Cookie", "session=alice-live-cookie"),
					ResponseHeaders: accessHeaders("Content-Type", accessHTML, "Set-Cookie", tc.setCookie),
					ResponseBody:    "<p>ended</p>",
				},
				ExternalExchange{
					Method: "GET", URL: base + "/orders/44", Status: 200,
					RequestHeaders:  accessHeaders("Cookie", "session=alice-live-cookie"),
					ResponseHeaders: page,
					ResponseBody:    "<p>order 44</p>",
				},
			)
			if got := accessGaps(t, tr, tc.host); len(got) != 0 {
				t.Fatalf("%s: expired repeated cookie still produced %d attribution(s), want 0: %v", tc.name, len(got), got)
			}
		})
	}
}
