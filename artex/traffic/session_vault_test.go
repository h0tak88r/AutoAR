package traffic

import (
	"encoding/json"
	"errors"
	"fmt"
	"mime"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestSessionVaultUpsertListDeleteClear(t *testing.T) {
	t.Parallel()
	fixedNow := time.Date(2026, 12, 29, 0, 25, 0, 123456789, time.UTC)
	v := NewSessionVault()
	v.clock = func() time.Time { return fixedNow }

	// Empty list is non-nil [] for JSON marshaling.
	if got := v.List(); got == nil || len(got) != 0 {
		t.Fatalf("empty List() = %#v, want empty non-nil slice", got)
	}

	sumB, err := v.Upsert(SessionUpsert{
		Label: " Account_B ",
		Jar:   "INCOGNITO",
		Sites: []string{"app.example.com", "*.api.example.com", "APP.EXAMPLE.COM."},
		Cookies: []SessionCookie{
			{
				Name:     "sid",
				Value:    "secret-bob-session-value",
				Domain:   ".example.com",
				Path:     "/",
				Secure:   true,
				HTTPOnly: true,
				HostOnly: false,
				Expires:  float64(fixedNow.Add(time.Hour).Unix()),
			},
		},
		Tokens: []SessionToken{
			{Host: "app.example.com", Name: "X-CSRF-Token", Value: "csrf-bob-12345678"},
			{Host: "app.example.com", Name: "Authorization", Value: "Bearer bob-jwt-token-secret-999"},
		},
	})
	if err != nil {
		t.Fatalf("Upsert account_b: %v", err)
	}
	if sumB.Label != "account_b" || sumB.Jar != "incognito" || sumB.CookieCount != 1 {
		t.Fatalf("unexpected summary: %+v", sumB)
	}
	if !slices.Equal(sumB.Sites, []string{"app.example.com", "*.api.example.com"}) {
		t.Fatalf("sites = %v", sumB.Sites)
	}
	if !slices.Equal(sumB.TokenHeaders, []string{"authorization", "x-csrf-token"}) {
		t.Fatalf("token_headers = %v", sumB.TokenHeaders)
	}
	if !sumB.UpdatedAt.Equal(time.Date(2026, 12, 29, 0, 25, 0, 0, time.UTC)) {
		t.Fatalf("updated_at = %v", sumB.UpdatedAt)
	}

	sumA, err := v.Upsert(SessionUpsert{
		Label: "account_a",
		Jar:   "normal",
		Sites: []string{"app.example.com"},
		Cookies: []SessionCookie{
			{Name: "sid", Value: "secret-alice-session-value", Domain: "app.example.com", HostOnly: true},
		},
	})
	if err != nil {
		t.Fatalf("Upsert account_a: %v", err)
	}
	if sumA.TokenHeaders == nil || len(sumA.TokenHeaders) != 0 {
		t.Fatalf("empty token_headers should be non-nil empty slice: %#v", sumA.TokenHeaders)
	}

	// List must be sorted by label and never expose secret values.
	list := v.List()
	if len(list) != 2 || list[0].Label != "account_a" || list[1].Label != "account_b" {
		t.Fatalf("List() = %+v", list)
	}
	rawJSON, err := json.Marshal(list)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"secret-alice-session-value", "secret-bob-session-value", "csrf-bob-12345678", "bob-jwt-token-secret-999"} {
		if strings.Contains(string(rawJSON), secret) {
			t.Fatalf("List() JSON leaked secret %q: %s", secret, rawJSON)
		}
	}

	// Delete single session.
	if !v.Delete("ACCOUNT_A") {
		t.Fatal("Delete(ACCOUNT_A) = false, want true")
	}
	if v.Delete("account_a") {
		t.Fatal("second Delete(account_a) = true, want false")
	}
	if len(v.List()) != 1 {
		t.Fatalf("List() after Delete = %d, want 1", len(v.List()))
	}

	// Clear remaining sessions.
	if n := v.Clear(); n != 1 {
		t.Fatalf("Clear() = %d, want 1", n)
	}
	if n := v.Clear(); n != 0 {
		t.Fatalf("second Clear() = %d, want 0", n)
	}
}

func TestSessionVaultValidationAndBounds(t *testing.T) {
	t.Parallel()
	valid := func() SessionUpsert {
		return SessionUpsert{
			Label: "acct_1",
			Jar:   "normal",
			Sites: []string{"app.example.com"},
			Cookies: []SessionCookie{
				{Name: "sid", Value: "val-12345678", Domain: "app.example.com", Path: "/", HostOnly: true},
			},
		}
	}

	cases := []struct {
		name   string
		mutate func(*SessionUpsert)
	}{
		{"empty label", func(u *SessionUpsert) { u.Label = "" }},
		{"label too long", func(u *SessionUpsert) { u.Label = strings.Repeat("a", 25) }},
		{"label bad chars", func(u *SessionUpsert) { u.Label = "acct.1" }},
		{"reserved anon", func(u *SessionUpsert) { u.Label = "Anon" }},
		{"reserved signed_out", func(u *SessionUpsert) { u.Label = "signed_out" }},
		{"reserved signed-out", func(u *SessionUpsert) { u.Label = "signed-out" }},
		{"invalid jar", func(u *SessionUpsert) { u.Jar = "private" }},
		{"empty sites", func(u *SessionUpsert) { u.Sites = nil }},
		{"too many sites", func(u *SessionUpsert) {
			u.Sites = make([]string, maxVaultSitesPerSession+1)
			for i := range u.Sites {
				u.Sites[i] = fmt.Sprintf("s%d.example.com", i)
			}
		}},
		{"wildcard without dot", func(u *SessionUpsert) { u.Sites = []string{"*.com"} }},
		{"bare wildcard", func(u *SessionUpsert) { u.Sites = []string{"*"} }},
		{"mid wildcard", func(u *SessionUpsert) { u.Sites = []string{"a.*.example.com"} }},
		{"wildcard IP", func(u *SessionUpsert) { u.Sites = []string{"*.127.0.0.1"} }},
		{"site with port", func(u *SessionUpsert) { u.Sites = []string{"app.example.com:8443"} }},
		{"site with path", func(u *SessionUpsert) { u.Sites = []string{"app.example.com/api"} }},
		{"site with userinfo", func(u *SessionUpsert) { u.Sites = []string{"user@app.example.com"} }},
		{"site with space", func(u *SessionUpsert) { u.Sites = []string{"app .example.com"} }},
		{"cookie empty name", func(u *SessionUpsert) { u.Cookies[0].Name = "" }},
		{"cookie space in name", func(u *SessionUpsert) { u.Cookies[0].Name = "s id" }},
		{"cookie semicolon in name", func(u *SessionUpsert) { u.Cookies[0].Name = "sid;bad" }},
		{"cookie equals in name", func(u *SessionUpsert) { u.Cookies[0].Name = "sid=1" }},
		{"cookie CRLF in value", func(u *SessionUpsert) { u.Cookies[0].Value = "abc\r\nX-Inject: 1" }},
		{"cookie NUL in value", func(u *SessionUpsert) { u.Cookies[0].Value = "abc\x00def" }},
		{"cookie negative expires", func(u *SessionUpsert) { u.Cookies[0].Expires = -5 }},
		{"cookie bad path", func(u *SessionUpsert) { u.Cookies[0].Path = "relative" }},
		{"cookie unrelated domain", func(u *SessionUpsert) {
			u.Cookies[0].Domain = "evil.example.org"
			u.Cookies[0].HostOnly = false
		}},
		{"cookie hostOnly parent domain", func(u *SessionUpsert) {
			u.Cookies[0].Domain = "example.com"
			u.Cookies[0].HostOnly = true
		}},
		{"cookie TLD suffix domain", func(u *SessionUpsert) {
			u.Cookies[0].Domain = ".com"
			u.Cookies[0].HostOnly = false
		}},
		{"cookie lookalike suffix", func(u *SessionUpsert) {
			u.Sites = []string{"evilapp.example.com"}
			u.Cookies[0].Domain = "app.example.com"
			u.Cookies[0].HostOnly = false
		}},
		{"too many cookies", func(u *SessionUpsert) {
			u.Cookies = make([]SessionCookie, maxVaultCookiesPerSession+1)
			for i := range u.Cookies {
				u.Cookies[i] = SessionCookie{Name: fmt.Sprintf("c%d", i), Value: "v", Domain: "app.example.com", HostOnly: true}
			}
		}},
		{"token host outside sites", func(u *SessionUpsert) {
			u.Tokens = []SessionToken{{Host: "other.example.com", Name: "Authorization", Value: "Bearer tok12345"}}
		}},
		{"token cookie header forbidden", func(u *SessionUpsert) {
			u.Tokens = []SessionToken{{Host: "app.example.com", Name: "Cookie", Value: "sid=12345678"}}
		}},
		{"token set-cookie header forbidden", func(u *SessionUpsert) {
			u.Tokens = []SessionToken{{Host: "app.example.com", Name: "Set-Cookie", Value: "sid=12345678"}}
		}},
		{"token host header forbidden", func(u *SessionUpsert) {
			u.Tokens = []SessionToken{{Host: "app.example.com", Name: "Host", Value: "evil.com"}}
		}},
		{"token content-length forbidden", func(u *SessionUpsert) {
			u.Tokens = []SessionToken{{Host: "app.example.com", Name: "Content-Length", Value: "0"}}
		}},
		{"token non-credential header forbidden", func(u *SessionUpsert) {
			u.Tokens = []SessionToken{{Host: "app.example.com", Name: "Accept", Value: "application/json"}}
		}},
		{"token CRLF in value", func(u *SessionUpsert) {
			u.Tokens = []SessionToken{{Host: "app.example.com", Name: "Authorization", Value: "Bearer abc\r\nX: 1"}}
		}},
		{"token empty value", func(u *SessionUpsert) {
			u.Tokens = []SessionToken{{Host: "app.example.com", Name: "Authorization", Value: "   "}}
		}},
		{"too many tokens", func(u *SessionUpsert) {
			u.Tokens = make([]SessionToken, maxVaultTokensPerSession+1)
			for i := range u.Tokens {
				u.Tokens[i] = SessionToken{Host: "app.example.com", Name: fmt.Sprintf("X-Auth-%d", i), Value: "secret-val-1234"}
			}
		}},
	}

	v := NewSessionVault()
	for _, tc := range cases {
		u := valid()
		tc.mutate(&u)
		if _, err := v.Upsert(u); err == nil {
			t.Errorf("%s: Upsert succeeded, want error", tc.name)
		}
	}

	// Max 16 distinct sessions, with in-place update allowed at cap.
	for i := range maxVaultSessions {
		u := valid()
		u.Label = fmt.Sprintf("acct_%02d", i)
		if _, err := v.Upsert(u); err != nil {
			t.Fatalf("Upsert #%d: %v", i, err)
		}
	}
	// Updating an existing label at capacity succeeds.
	upd := valid()
	upd.Label = "acct_00"
	if _, err := v.Upsert(upd); err != nil {
		t.Fatalf("updating existing session at max capacity failed: %v", err)
	}
	// Adding a 17th distinct label fails.
	extra := valid()
	extra.Label = "acct_overflow"
	if _, err := v.Upsert(extra); err == nil {
		t.Fatal("17th distinct session succeeded, want error")
	}
}

func TestSessionVaultCredentialsForURLRFC6265(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	v := NewSessionVault()
	v.clock = func() time.Time { return now }

	_, err := v.Upsert(SessionUpsert{
		Label: "alice",
		Jar:   "normal",
		Sites: []string{"app.example.com", "*.api.example.com"},
		Cookies: []SessionCookie{
			{Name: "root_dom", Value: "r1", Domain: ".example.com", Path: "/", Secure: false, HostOnly: false},
			{Name: "sec_only", Value: "s1", Domain: ".example.com", Path: "/", Secure: true, HostOnly: false},
			{Name: "expired", Value: "e1", Domain: ".example.com", Path: "/", Expires: float64(now.Add(-time.Second).Unix())},
			{Name: "future", Value: "f1", Domain: ".example.com", Path: "/", Expires: float64(now.Add(time.Hour).Unix())},
			{Name: "host_app", Value: "h1", Domain: "app.example.com", Path: "/", HostOnly: true},
			{Name: "api_path", Value: "p1", Domain: "app.example.com", Path: "/api", HostOnly: true},
			{Name: "api_orders", Value: "o1", Domain: "app.example.com", Path: "/api/orders/", HostOnly: true},
			{Name: "v1_sub", Value: "v1", Domain: "v1.api.example.com", Path: "/", HostOnly: true},
		},
		Tokens: []SessionToken{
			{Host: "app.example.com", Name: "X-CSRF-Token", Value: "csrf-alice-12345"},
			{Host: "app.example.com", Name: "Authorization", Value: "Bearer jwt-alice-12345"},
			{Host: "v1.api.example.com", Name: "Authorization", Value: "Bearer jwt-v1-12345"},
		},
	})
	if err != nil {
		t.Fatalf("Upsert: %v", err)
	}

	// Missing label.
	if _, err := v.CredentialsForURL("missing", "https://app.example.com/"); !errors.Is(err, ErrSessionNotFound) {
		t.Fatalf("missing label err = %v, want ErrSessionNotFound", err)
	}

	// Host outside sites (and lookalike evil suffix).
	for _, badURL := range []string{
		"https://other.example.com/api",
		"https://evilexample.com/api",
		"https://api.example.com/v1", // *.api.example.com does not match apex
		"ftp://app.example.com/file",
	} {
		if _, err := v.CredentialsForURL("alice", badURL); !errors.Is(err, ErrSessionScopeMismatch) {
			t.Errorf("URL %s: err = %v, want ErrSessionScopeMismatch", badURL, err)
		}
	}

	// HTTPS /api/orders/42: matches /api/orders/, /api, and / (longest Path first, then Name) + app tokens.
	hdrs, err := v.CredentialsForURL("alice", "https://app.example.com/api/orders/42")
	if err != nil {
		t.Fatalf("https /api/orders/42: %v", err)
	}
	want := []HARHeader{
		{Name: "Cookie", Value: "api_orders=o1; api_path=p1; future=f1; host_app=h1; root_dom=r1; sec_only=s1"},
		{Name: "Authorization", Value: "Bearer jwt-alice-12345"},
		{Name: "X-CSRF-Token", Value: "csrf-alice-12345"},
	}
	if !slices.Equal(hdrs, want) {
		t.Fatalf("https /api/orders/42 headers =\n%#v\nwant:\n%#v", hdrs, want)
	}

	// HTTP /apiv2: Secure cookie skipped, /api path does NOT match /apiv2 (RFC 6265 boundary!), /api/orders/ does NOT match.
	hdrs, err = v.CredentialsForURL("alice", "http://app.example.com/apiv2")
	if err != nil {
		t.Fatalf("http /apiv2: %v", err)
	}
	if hdrs[0].Value != "future=f1; host_app=h1; root_dom=r1" {
		t.Fatalf("http /apiv2 cookie = %q", hdrs[0].Value)
	}

	// Exact /api path matches /api cookie, not /api/orders/.
	hdrs, err = v.CredentialsForURL("alice", "http://app.example.com/api")
	if err != nil {
		t.Fatalf("http /api: %v", err)
	}
	if hdrs[0].Value != "api_path=p1; future=f1; host_app=h1; root_dom=r1" {
		t.Fatalf("http /api cookie = %q", hdrs[0].Value)
	}

	// Subdomain v1.api.example.com gets domain cookie (.example.com), v1 hostOnly cookie, and v1 token — NOT app hostOnly cookie or app tokens.
	hdrs, err = v.CredentialsForURL("alice", "https://v1.api.example.com/data")
	if err != nil {
		t.Fatalf("v1.api.example.com: %v", err)
	}
	wantSub := []HARHeader{
		{Name: "Cookie", Value: "future=f1; root_dom=r1; sec_only=s1; v1_sub=v1"},
		{Name: "Authorization", Value: "Bearer jwt-v1-12345"},
	}
	if !slices.Equal(hdrs, wantSub) {
		t.Fatalf("v1.api.example.com headers =\n%#v\nwant:\n%#v", hdrs, wantSub)
	}

	// Session with only Secure+path-restricted cookie returns ErrSessionEmpty when nothing matches.
	_, err = v.Upsert(SessionUpsert{
		Label: "strict",
		Jar:   "normal",
		Sites: []string{"app.example.com"},
		Cookies: []SessionCookie{
			{Name: "adm", Value: "secret-admin-999", Domain: "app.example.com", Path: "/admin", Secure: true, HostOnly: true},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.CredentialsForURL("strict", "http://app.example.com/admin"); !errors.Is(err, ErrSessionEmpty) {
		t.Fatalf("Secure cookie on http err = %v, want ErrSessionEmpty", err)
	}
	// RFC 6265 section 5.1.4 path matching MUST operate on EscapedPath(), not decoded Path.
	_, err = v.Upsert(SessionUpsert{
		Label: "escaped_paths",
		Jar:   "normal",
		Sites: []string{"app.example.com"},
		Cookies: []SessionCookie{
			{Name: "root", Value: "r1", Domain: "app.example.com", Path: "/", HostOnly: true},
			{Name: "adm", Value: "secret-admin-999", Domain: "app.example.com", Path: "/admin", HostOnly: true},
			{Name: "enc", Value: "secret-encoded-999", Domain: "app.example.com", Path: "/a%2Fb", HostOnly: true},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	// /admin must NOT match /admin%2Fa (decoded Path would have been /admin/a).
	hdrs, err = v.CredentialsForURL("escaped_paths", "https://app.example.com/admin%2Fa")
	if err != nil {
		t.Fatalf("https /admin%%2Fa: %v", err)
	}
	if len(hdrs) != 1 || hdrs[0].Value != "root=r1" {
		t.Fatalf("https /admin%%2Fa headers = %#v, want only root=r1", hdrs)
	}
	// /admin DOES match /admin/a.
	hdrs, err = v.CredentialsForURL("escaped_paths", "https://app.example.com/admin/a")
	if err != nil {
		t.Fatalf("https /admin/a: %v", err)
	}
	if len(hdrs) != 1 || hdrs[0].Value != "adm=secret-admin-999; root=r1" {
		t.Fatalf("https /admin/a headers = %#v, want adm + root", hdrs)
	}
	// /a%2Fb DOES match /a%2Fb/item, and does NOT match /a/b/item.
	hdrs, err = v.CredentialsForURL("escaped_paths", "https://app.example.com/a%2Fb/item")
	if err != nil {
		t.Fatalf("https /a%%2Fb/item: %v", err)
	}
	if len(hdrs) != 1 || hdrs[0].Value != "enc=secret-encoded-999; root=r1" {
		t.Fatalf("https /a%%2Fb/item headers = %#v, want enc + root", hdrs)
	}
	hdrs, err = v.CredentialsForURL("escaped_paths", "https://app.example.com/a/b/item")
	if err != nil {
		t.Fatalf("https /a/b/item: %v", err)
	}
	if len(hdrs) != 1 || hdrs[0].Value != "root=r1" {
		t.Fatalf("https /a/b/item headers = %#v, want only root=r1", hdrs)
	}
	// Empty URL path falls back to "/".
	hdrs, err = v.CredentialsForURL("escaped_paths", "https://app.example.com")
	if err != nil {
		t.Fatalf("https empty path: %v", err)
	}
	if len(hdrs) != 1 || hdrs[0].Value != "root=r1" {
		t.Fatalf("https empty path headers = %#v, want only root=r1", hdrs)
	}
}

func TestSessionVaultRedactionHeuristicVariantsAndPersistence(t *testing.T) {
	t.Parallel()
	v := NewSessionVault()
	rawSid := `s+id/val&"12345`
	rawJWT := "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhbGljZSJ9.sig987654321"
	mixedLong := "9f8e7d6c5b4a3210fedcba98"

	_, err := v.Upsert(SessionUpsert{
		Label: "alice",
		Jar:   "normal",
		Sites: []string{"app.example.com"},
		Cookies: []SessionCookie{
			{Name: "sid", Value: rawSid, Domain: "app.example.com", HostOnly: true, HTTPOnly: true},
			{Name: "custom_blob", Value: mixedLong, Domain: "app.example.com", HostOnly: true},
			{Name: "short", Value: "tiny", Domain: "app.example.com", HostOnly: true, HTTPOnly: false},
			{Name: "user_id", Value: "123456789012", Domain: "app.example.com", HostOnly: true, HTTPOnly: false},
			{Name: "email", Value: "alice@shop.test", Domain: "app.example.com", HostOnly: true, HTTPOnly: false},
			{Name: "theme", Value: "dark-mode-preference-enabled", Domain: "app.example.com", HostOnly: true},
		},
		Tokens: []SessionToken{
			{Host: "app.example.com", Name: "Authorization", Value: "Bearer " + rawJWT},
			{Host: "app.example.com", Name: "X-Custom-JWT", Value: rawJWT},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	// Delete and Clear: redaction set MUST survive deletion until process restart.
	if !v.Delete("alice") {
		t.Fatal("Delete(alice) failed")
	}

	jb, _ := json.Marshal(rawSid)
	jsonEsc := string(jb[1 : len(jb)-1])
	urlEsc := url.QueryEscape(rawSid)

	body := fmt.Sprintf(
		`{"id":123456789012,"email":"alice@shop.test","theme":"dark-mode-preference-enabled","short":"tiny","raw":%q,"json":"%s","url":"%s","auth":"Bearer %s","jwt":"%s","blob":"%s"}`,
		rawSid, jsonEsc, urlEsc, rawJWT, rawJWT, mixedLong,
	)
	gotBody := string(v.RedactBytes([]byte(body)))

	// Secrets must be gone.
	for _, secret := range []string{rawSid, jsonEsc, urlEsc, rawJWT, "Bearer " + rawJWT, mixedLong} {
		if strings.Contains(gotBody, secret) {
			t.Errorf("RedactBytes leaked %q in %s", secret, gotBody)
		}
	}
	// Longest-first: "Bearer <jwt>" becomes "[hidden]", not "Bearer [hidden]".
	if strings.Contains(gotBody, `"auth":"Bearer [hidden]"`) {
		t.Errorf("expected longest-first replacement of Bearer + token, got %s", gotBody)
	}
	// Non-secrets (IDs, emails, short values, non-mixed preferences) MUST stay visible for IDOR detection.
	for _, keep := range []string{"123456789012", "alice@shop.test", "dark-mode-preference-enabled", "tiny"} {
		if !strings.Contains(gotBody, keep) {
			t.Errorf("RedactBytes over-redacted non-secret %q: %s", keep, gotBody)
		}
	}

	// RedactHead scrubs credential headers, Set-Cookie, custom registered token headers,
	// and secrets reflected in request line or Location.
	rawHead := "GET /api/orders/1?echo=" + urlEsc + " HTTP/1.1\r\n" +
		"Host: app.example.com\r\n" +
		"Cookie: sid=" + rawSid + "; theme=dark\r\n" +
		"Authorization: Bearer " + rawJWT + "\r\n" +
		"Proxy-Authorization: Basic dXNlcjpwYXNz\r\n" +
		"X-Custom-JWT: " + rawJWT + "\r\n" +
		"X-Api-Key: secret-api-key-val\r\n" +
		"Location: /err?tok=" + rawJWT + "\r\n" +
		"Set-Cookie: sid=fresh-rotated-secret-999; HttpOnly\r\n" +
		"Content-Type: application/json\r\n\r\n"

	gotHead := string(v.RedactHead([]byte(rawHead)))
	for _, wantLine := range []string{
		"GET /api/orders/1?echo=%5Bhidden%5D HTTP/1.1\r\n",
		"Host: app.example.com\r\n",
		"Cookie: [hidden]\r\n",
		"Authorization: [hidden]\r\n",
		"Proxy-Authorization: [hidden]\r\n",
		"X-Custom-JWT: [hidden]\r\n",
		"X-Api-Key: [hidden]\r\n",
		"Location: /err?tok=%5Bhidden%5D\r\n",
		"Set-Cookie: [hidden]\r\n",
		"Content-Type: application/json\r\n",
	} {
		if !strings.Contains(gotHead, wantLine) {
			t.Errorf("RedactHead missing %q in:\n%s", wantLine, gotHead)
		}
	}
	for _, leak := range []string{rawSid, urlEsc, rawJWT, "dXNlcjpwYXNz", "secret-api-key-val", "fresh-rotated-secret-999"} {
		if strings.Contains(gotHead, leak) {
			t.Errorf("RedactHead leaked %q in:\n%s", leak, gotHead)
		}
	}
}

func TestSessionVaultKnownCredentialRedactionBypassesHeuristics(t *testing.T) {
	t.Parallel()
	v := NewSessionVault()
	_, err := v.Upsert(SessionUpsert{
		Label: "alice",
		Jar:   "normal",
		Sites: []string{"app.example.com"},
		Cookies: []SessionCookie{
			// Known credentials: credential-named cookies and HttpOnly cookies bypass
			// length (<8), pure-digit, and "@" exclusions.
			{Name: "sid", Value: "123456789012", Domain: "app.example.com", HostOnly: true, HTTPOnly: false},
			{Name: "token", Value: "alice@secret-token", Domain: "app.example.com", HostOnly: true, HTTPOnly: false},
			{Name: "opaque_num", Value: "554433221100", Domain: "app.example.com", HostOnly: true, HTTPOnly: true},
			{Name: "opaque_at", Value: "ops@internal-sess", Domain: "app.example.com", HostOnly: true, HTTPOnly: true},
			{Name: "sid_tiny", Value: "s765432", Domain: "app.example.com", HostOnly: true, HTTPOnly: false},
			{Name: "opaque_short", Value: "hq777", Domain: "app.example.com", HostOnly: true, HTTPOnly: true},
			// Generic non-credential, non-HttpOnly cookies retain the heuristic so
			// numeric IDs, emails, and short preferences remain visible for IDOR detection.
			{Name: "user_id", Value: "123456789", Domain: "app.example.com", HostOnly: true, HTTPOnly: false},
			{Name: "email", Value: "alice@example.com", Domain: "app.example.com", HostOnly: true, HTTPOnly: false},
			{Name: "theme", Value: "dark", Domain: "app.example.com", HostOnly: true, HTTPOnly: false},
		},
		Tokens: []SessionToken{
			{Host: "app.example.com", Name: "X-Auth-Key", Value: "987654321098"},
			{Host: "app.example.com", Name: "Authorization", Value: "Bearer 112233445566"},
			{Host: "app.example.com", Name: "Proxy-Authorization", Value: "Bearer b9988"},
			{Host: "app.example.com", Name: "X-Auth-Token", Value: "bob@header-secret"},
			{Host: "app.example.com", Name: "X-Api-Key", Value: "short77"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	body := strings.Join([]string{
		"sid=123456789012",
		"tok=alice@secret-token",
		"tok_url=" + url.QueryEscape("alice@secret-token"),
		"opaque_num=554433221100",
		"opaque_at=ops@internal-sess",
		"api_key=987654321098",
		"bearer=Bearer 112233445566",
		"bearer_bare=112233445566",
		"short_bearer=Bearer b9988",
		"short_bearer_bare=b9988",
		"hdr_at=bob@header-secret",
		"user_id=123456789",
		"email=alice@example.com",
		"theme=dark",
		"tiny_sid=s765432",
		"tiny_http_only=hq777",
		"tiny_hdr=short77",
	}, " ")
	got := string(v.RedactBytes([]byte(body)))

	for _, mustRedact := range []string{
		"123456789012",
		"alice@secret-token",
		url.QueryEscape("alice@secret-token"),
		"554433221100",
		"ops@internal-sess",
		"987654321098",
		"Bearer 112233445566",
		"112233445566",
		"Bearer b9988",
		"b9988",
		"bob@header-secret",
		"s765432",
		"hq777",
		"short77",
	} {
		if strings.Contains(got, mustRedact) {
			t.Errorf("RedactBytes leaked known credential %q in %s", mustRedact, got)
		}
	}
	for _, mustKeep := range []string{
		"user_id=123456789",
		"email=alice@example.com",
		"theme=dark",
	} {
		if !strings.Contains(got, mustKeep) {
			t.Errorf("RedactBytes over-redacted non-secret %q in %s", mustKeep, got)
		}
	}
}

func TestSessionVaultPathEscapeRedaction(t *testing.T) {
	t.Parallel()
	v := NewSessionVault()
	const (
		rawSecret     = "opaque+session/token999"
		escapedSecret = "encoded+tok%2Fval999"
	)
	if _, err := v.Upsert(SessionUpsert{
		Label: "alice",
		Jar:   "normal",
		Sites: []string{"app.example.com"},
		Cookies: []SessionCookie{
			{Name: "sid", Value: rawSecret, Domain: "app.example.com", HostOnly: true, HTTPOnly: true},
			{Name: "tok", Value: escapedSecret, Domain: "app.example.com", HostOnly: true, HTTPOnly: true},
		},
	}); err != nil {
		t.Fatal(err)
	}

	pathEsc := url.PathEscape(rawSecret)
	if pathEsc != "opaque+session%2Ftoken999" {
		t.Fatalf("unexpected url.PathEscape(%q) = %q", rawSecret, pathEsc)
	}
	pathUnesc, err := url.PathUnescape(escapedSecret)
	if err != nil || pathUnesc != "encoded+tok/val999" {
		t.Fatalf("unexpected url.PathUnescape(%q) = %q (err=%v)", escapedSecret, pathUnesc, err)
	}

	body := fmt.Sprintf(`{"path_esc":"%s","path_unesc":"%s","ok":true}`, pathEsc, pathUnesc)
	gotBody := string(v.RedactBytes([]byte(body)))
	if gotBody != `{"path_esc":"[hidden]","path_unesc":"[hidden]","ok":true}` {
		t.Fatalf("RedactBytes = %s, want both path-escaped and path-unescaped variants redacted", gotBody)
	}

	head := "HTTP/1.1 302 Found\r\nLocation: /u/" + pathEsc + "\r\nX-Debug: " + pathUnesc + "\r\n\r\n"
	gotHead := string(v.RedactHead([]byte(head)))
	if !strings.Contains(gotHead, "Location: /u/%5Bhidden%5D\r\n") || !strings.Contains(gotHead, "X-Debug: [hidden]\r\n") {
		t.Fatalf("RedactHead did not scrub path-escaped variants:\n%s", gotHead)
	}
}

func TestSessionVaultRedactHeadPreservesFramingWithShortCredentials(t *testing.T) {
	t.Parallel()
	v := NewSessionVault()
	const activeSecret = "active-secret-1234"
	if _, err := v.Upsert(SessionUpsert{
		Label: "short_creds",
		Jar:   "normal",
		Sites: []string{"127.0.0.1"},
		Cookies: []SessionCookie{
			{Name: "sid", Value: activeSecret, Domain: "127.0.0.1", HostOnly: true, HTTPOnly: true},
			{Name: "seen", Value: "1", Domain: "127.0.0.1", HostOnly: true, HTTPOnly: true},
			{Name: "flag", Value: "O", Domain: "127.0.0.1", HostOnly: true, HTTPOnly: true},
		},
	}); err != nil {
		t.Fatal(err)
	}

	reqHead := "GET /api/orders/42?note=ok&tok=" + activeSecret + "&seen=1 HTTP/1.1\r\n" +
		"Host: 127.0.0.1:18080\r\n" +
		"Content-Length: 123\r\n" +
		"Transfer-Encoding: chunked\r\n" +
		"Content-Encoding: gzip\r\n" +
		"Connection: keep-alive\r\n" +
		"Content-Type: application/json\r\n" +
		"Cookie: sid=" + activeSecret + "; seen=1\r\n" +
		"X-Custom-1: sid=" + activeSecret + "; seen=1\r\n\r\n"

	gotReq := string(v.RedactHead([]byte(reqHead)))
	for _, want := range []string{
		"GET /api/orders/42?note=ok&tok=%5Bhidden%5D&seen=%5Bhidden%5D HTTP/1.1\r\n",
		"Host: 127.0.0.1:18080\r\n",
		"Content-Length: 123\r\n",
		"Transfer-Encoding: chunked\r\n",
		"Content-Encoding: gzip\r\n",
		"Connection: keep-alive\r\n",
		"Content-Type: application/json\r\n",
		"Cookie: [hidden]\r\n",
		"X-Custom-1: sid=[hidden]; seen=[hidden]\r\n",
	} {
		if !strings.Contains(gotReq, want) {
			t.Errorf("RedactHead(req) missing %q in:\n%s", want, gotReq)
		}
	}
	if strings.Contains(gotReq, activeSecret) {
		t.Errorf("RedactHead(req) leaked %q:\n%s", activeSecret, gotReq)
	}

	respHead := "HTTP/1.1 200 OK\r\n" +
		"Content-Length: 15\r\n" +
		"Content-Type: application/json\r\n" +
		"Location: http://127.0.0.1:18080/next/42?tok=" + activeSecret + "&seen=1#f1\r\n" +
		"Set-Cookie: seen=1; HttpOnly\r\n" +
		"X-Echo: " + activeSecret + "\r\n\r\n"

	gotResp := string(v.RedactHead([]byte(respHead)))
	for _, want := range []string{
		"HTTP/1.1 200 OK\r\n",
		"Content-Length: 15\r\n",
		"Content-Type: application/json\r\n",
		"Location: http://127.0.0.1:18080/next/42?tok=%5Bhidden%5D&seen=%5Bhidden%5D#f%5Bhidden%5D\r\n",
		"Set-Cookie: [hidden]\r\n",
		"X-Echo: [hidden]\r\n",
	} {
		if !strings.Contains(gotResp, want) {
			t.Errorf("RedactHead(resp) missing %q in:\n%s", want, gotResp)
		}
	}
	if strings.Contains(gotResp, activeSecret) {
		t.Errorf("RedactHead(resp) leaked %q:\n%s", activeSecret, gotResp)
	}

	// Non-standard status reason phrase and malformed Content-Length still get redacted.
	customResp := "HTTP/1.1 500 secret " + activeSecret + "\r\nContent-Length: " + activeSecret + "\r\n\r\n"
	gotCustom := string(v.RedactHead([]byte(customResp)))
	if !strings.HasPrefix(gotCustom, "HTTP/1.1 500 secret [hidden]\r\n") {
		t.Errorf("non-standard status reason phrase = %q", gotCustom)
	}
	if !strings.Contains(gotCustom, "Content-Length: [hidden]\r\n") {
		t.Errorf("malformed Content-Length not redacted: %q", gotCustom)
	}

	// Even a 1-char "/" known credential must not corrupt URL path separators.
	vSlash := NewSessionVault()
	if _, err := vSlash.Upsert(SessionUpsert{
		Label: "slash",
		Jar:   "normal",
		Sites: []string{"127.0.0.1"},
		Cookies: []SessionCookie{
			{Name: "sep", Value: "/", Domain: "127.0.0.1", HostOnly: true, HTTPOnly: true},
		},
	}); err != nil {
		t.Fatal(err)
	}
	gotSlash := string(vSlash.RedactHead([]byte("GET /api/orders/42 HTTP/1.1\r\nHost: 127.0.0.1:8080\r\n\r\n")))
	if !strings.HasPrefix(gotSlash, "GET /api/orders/42 HTTP/1.1\r\n") {
		t.Errorf("1-char '/' credential mangled request line: %q", gotSlash)
	}
}

func TestSessionVaultRedactURLCrossDelimiterAndMultiSegment(t *testing.T) {
	t.Parallel()
	v := NewSessionVault()
	const (
		segSecret      = "opaque-session-1234"
		multiSegSecret = "alpha/beta-session987"
		eqQuerySecret  = "alpha=beta-session987"
		ampQuerySecret = "foo&bar-secret"
	)
	if _, err := v.Upsert(SessionUpsert{
		Label: "cross_delim",
		Jar:   "normal",
		Sites: []string{"127.0.0.1"},
		Cookies: []SessionCookie{
			{Name: "sid", Value: segSecret, Domain: "127.0.0.1", HostOnly: true, HTTPOnly: true},
			{Name: "multi", Value: multiSegSecret, Domain: "127.0.0.1", HostOnly: true, HTTPOnly: true},
			{Name: "qeq", Value: eqQuerySecret, Domain: "127.0.0.1", HostOnly: true, HTTPOnly: true},
			{Name: "qamp", Value: ampQuerySecret, Domain: "127.0.0.1", HostOnly: true, HTTPOnly: true},
			{Name: "seen", Value: "1", Domain: "127.0.0.1", HostOnly: true, HTTPOnly: true},
		},
	}); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name     string
		in       string
		wantHost string
		wantSub  string
		forbid   []string
	}{
		{
			name:    "single-segment and multi-segment path secrets both redacted",
			in:      "/" + segSecret + "/" + multiSegSecret,
			wantSub: "/%5Bhidden%5D/%5Bhidden%5D",
			forbid:  []string{segSecret, multiSegSecret, "alpha", "beta-session987"},
		},
		{
			name:     "percent-encoded multi-segment secret after changed segment",
			in:       "http://127.0.0.1:8080/" + segSecret + "/%61lpha%2Fbeta-session987",
			wantHost: "127.0.0.1:8080",
			wantSub:  "http://127.0.0.1:8080/%5Bhidden%5D/%5Bhidden%5D",
			forbid:   []string{segSecret, multiSegSecret, "beta-session987"},
		},
		{
			name:    "cross-equals query secret redacted",
			in:      "/next?" + eqQuerySecret,
			wantSub: "/next?%5Bhidden%5D",
			forbid:  []string{eqQuerySecret, "alpha=beta", "beta-session987"},
		},
		{
			name:    "cross-ampersand query secret redacted while preserving sibling param",
			in:      "/next?a=" + ampQuerySecret + "&c=ok",
			wantSub: "/next?a=%5Bhidden%5D&c=ok",
			forbid:  []string{ampQuerySecret, "bar-secret"},
		},
		{
			name:     "short HttpOnly 1-char cookie preserves valid host and port",
			in:       "http://127.0.0.1:8080/api/orders/42",
			wantHost: "127.0.0.1:8080",
			wantSub:  "http://127.0.0.1:8080/api/orders/42",
		},
		{
			name:     "short HttpOnly 1-char cookie does not corrupt %21 percent-escapes",
			in:       "http://127.0.0.1:8080/search/%21ok?q=hello%21world&seen=1",
			wantHost: "127.0.0.1:8080",
			wantSub:  "seen=%5Bhidden%5D",
			forbid:   []string{"seen=1"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := v.RedactURL(tc.in)
			u, err := url.Parse(got)
			if err != nil {
				t.Fatalf("RedactURL(%q) = %q is not a valid URL: %v", tc.in, got, err)
			}
			if tc.wantHost != "" && u.Host != tc.wantHost {
				t.Errorf("RedactURL(%q) host = %q, want %q (full=%q)", tc.in, u.Host, tc.wantHost, got)
			}
			if tc.wantSub != "" && !strings.Contains(got, tc.wantSub) {
				t.Errorf("RedactURL(%q) = %q, want substring %q", tc.in, got, tc.wantSub)
			}
			for _, bad := range tc.forbid {
				if strings.Contains(got, bad) {
					t.Errorf("RedactURL(%q) leaked %q in %q", tc.in, bad, got)
				}
			}
		})
	}

	// Verify RedactHead uses the exact same unified RedactURL for BOTH request line and Location.
	reqHead := "GET /" + segSecret + "/" + multiSegSecret + "?" + eqQuerySecret + " HTTP/1.1\r\n" +
		"Host: 127.0.0.1:8080\r\n\r\n"
	gotReq := string(v.RedactHead([]byte(reqHead)))
	if !strings.HasPrefix(gotReq, "GET /%5Bhidden%5D/%5Bhidden%5D?%5Bhidden%5D HTTP/1.1\r\n") {
		t.Errorf("RedactHead request line unexpected:\n%s", gotReq)
	}
	if !strings.Contains(gotReq, "Host: 127.0.0.1:8080\r\n") {
		t.Errorf("RedactHead Host mangled:\n%s", gotReq)
	}

	respHead := "HTTP/1.1 302 Found\r\n" +
		"Location: http://127.0.0.1:8080/" + segSecret + "/" + multiSegSecret + "?a=" + ampQuerySecret + "&c=ok\r\n\r\n"
	gotResp := string(v.RedactHead([]byte(respHead)))
	wantLoc := "Location: http://127.0.0.1:8080/%5Bhidden%5D/%5Bhidden%5D?a=%5Bhidden%5D&c=ok\r\n"
	if !strings.Contains(gotResp, wantLoc) {
		t.Errorf("RedactHead Location missing %q:\n%s", wantLoc, gotResp)
	}
	for _, bad := range []string{segSecret, multiSegSecret, eqQuerySecret, ampQuerySecret} {
		if strings.Contains(gotReq+gotResp, bad) {
			t.Errorf("RedactHead leaked %q:\nREQ:\n%s\nRESP:\n%s", bad, gotReq, gotResp)
		}
	}
}

func TestSessionVaultRedactHeadTightensPreservedHeaders(t *testing.T) {
	t.Parallel()
	v := NewSessionVault()
	const secret = "opaque-session-1234"
	if _, err := v.Upsert(SessionUpsert{
		Label: "strict_headers",
		Jar:   "normal",
		Sites: []string{"127.0.0.1"},
		Cookies: []SessionCookie{
			{Name: "sid", Value: secret, Domain: "127.0.0.1", HostOnly: true, HTTPOnly: true},
			{Name: "seen", Value: "1", Domain: "127.0.0.1", HostOnly: true, HTTPOnly: true},
		},
	}); err != nil {
		t.Fatal(err)
	}

	// Valid standard framing headers stay intact even when HttpOnly seen=1 is active.
	validHead := "HTTP/1.1 200 OK\r\n" +
		"Host: 127.0.0.1:8080\r\n" +
		"Content-Length: 15\r\n" +
		"Transfer-Encoding: gzip, chunked\r\n" +
		"Content-Encoding: br\r\n" +
		"Connection: keep-alive\r\n" +
		"Content-Type: application/json; charset=utf-8\r\n\r\n"
	gotValid := string(v.RedactHead([]byte(validHead)))
	for _, want := range []string{
		"Host: 127.0.0.1:8080\r\n",
		"Content-Length: 15\r\n",
		"Transfer-Encoding: gzip, chunked\r\n",
		"Content-Encoding: br\r\n",
		"Connection: keep-alive\r\n",
		"Content-Type: application/json; charset=utf-8\r\n",
	} {
		if !strings.Contains(gotValid, want) {
			t.Errorf("valid header was altered, missing %q in:\n%s", want, gotValid)
		}
	}

	// Standard ISO-8859-1 charset (contains '1') is also preserved when seen=1 is active.
	isoHead := "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=ISO-8859-1\r\n\r\n"
	if gotISO := string(v.RedactHead([]byte(isoHead))); !strings.Contains(gotISO, "Content-Type: text/html; charset=ISO-8859-1\r\n") {
		t.Errorf("ISO-8859-1 charset was altered:\n%s", gotISO)
	}

	// Parameterized, extension, or secret-carrying values in preserved header names MUST be redacted.
	leakyHead := "HTTP/1.1 200 OK\r\n" +
		"Content-Type: text/plain; echo=" + secret + "\r\n" +
		"Connection: " + secret + "\r\n" +
		"Transfer-Encoding: chunked; ext=" + secret + "\r\n" +
		"Content-Encoding: gzip; x=" + secret + "\r\n" +
		"Host: 127.0.0.1:8080; secret=" + secret + "\r\n" +
		"Content-Length: 15; echo=" + secret + "\r\n\r\n"
	gotLeaky := string(v.RedactHead([]byte(leakyHead)))
	if strings.Contains(gotLeaky, secret) {
		t.Fatalf("RedactHead leaked secret %q in header values:\n%s", secret, gotLeaky)
	}
	for _, want := range []string{
		"Content-Type: text/plain; echo=\"[hidden]\"\r\n",
		"Connection: [hidden]\r\n",
		"Transfer-Encoding: chunked; ext=[hidden]\r\n",
		"Content-Encoding: gzip; x=[hidden]\r\n",
		"Host: [hidden]27.0.0.[hidden]:8080; secret=[hidden]\r\n",
		"Content-Length: [hidden]5; echo=[hidden]\r\n",
	} {
		if !strings.Contains(gotLeaky, want) {
			t.Errorf("expected %q in redacted head:\n%s", want, gotLeaky)
		}
	}

	// Host matching a vault secret directly is also redacted, as are non-standard Content-Type charsets and malformed Content-Type.
	extraHead := "GET / HTTP/1.1\r\n" +
		"Host: " + secret + "\r\n" +
		"Connection: keep-alive, " + secret + "\r\n" +
		"Content-Type: text/plain; charset=" + secret + "\r\n" +
		"Content-Type: invalid;;; " + secret + "\r\n\r\n"
	gotExtra := string(v.RedactHead([]byte(extraHead)))
	if strings.Contains(gotExtra, secret) {
		t.Fatalf("RedactHead leaked secret %q in extra header values:\n%s", secret, gotExtra)
	}
	for _, want := range []string{
		"Host: [hidden]\r\n",
		"Connection: keep-alive, [hidden]\r\n",
		"Content-Type: text/plain; charset=\"[hidden]\"\r\n",
		"Content-Type: invalid;;; [hidden]\r\n",
	} {
		if !strings.Contains(gotExtra, want) {
			t.Errorf("expected %q in redacted extra head:\n%s", want, gotExtra)
		}
	}
}

func TestSessionVaultRedactURLMixedEncodedQueryFailClosed(t *testing.T) {
	t.Parallel()
	v := NewSessionVault()
	const (
		mixedSecret  = "alpha=beta&session987"
		mixedWithOne = "gamma=delta&session123"
	)
	if _, err := v.Upsert(SessionUpsert{
		Label: "mixed_query",
		Jar:   "normal",
		Sites: []string{"app.example.com"},
		Cookies: []SessionCookie{
			{Name: "sid", Value: mixedSecret, Domain: "app.example.com", HostOnly: true, HTTPOnly: true},
			{Name: "sid2", Value: mixedWithOne, Domain: "app.example.com", HostOnly: true, HTTPOnly: true},
			{Name: "seen", Value: "1", Domain: "app.example.com", HostOnly: true, HTTPOnly: true},
			{Name: "eq", Value: "=", Domain: "app.example.com", HostOnly: true, HTTPOnly: true},
			{Name: "amp", Value: "&", Domain: "app.example.com", HostOnly: true, HTTPOnly: true},
		},
	}); err != nil {
		t.Fatal(err)
	}

	for _, raw := range []string{
		"/next?alpha=beta%26session987",
		"/next?alpha%3Dbeta&session987",
		"/next?x=ok&alpha=beta%26session987&y=2",
		"/next?bad=%ZZ&alpha=beta%26session987",
		"/next?gamma=delta%26session123",
	} {
		got := v.RedactURL(raw)
		if got != "/next?%5Bhidden%5D" {
			t.Errorf("RedactURL(%q) = %q, want /next?%%5Bhidden%%5D", raw, got)
		}
		if _, err := url.Parse(got); err != nil {
			t.Errorf("RedactURL(%q) = %q is invalid URL: %v", raw, got, err)
		}
		for _, leak := range []string{"alpha", "beta", "session987", "gamma", "delta", "session123"} {
			if strings.Contains(got, leak) {
				t.Errorf("RedactURL(%q) leaked %q in %q", raw, leak, got)
			}
		}
	}

	// Verify RedactHead (Location and request line) also scrubs mixed-encoded query credentials.
	respHead := "HTTP/1.1 302 Found\r\nLocation: https://app.example.com/next?alpha=beta%26session987\r\n\r\n"
	gotResp := string(v.RedactHead([]byte(respHead)))
	if !strings.Contains(gotResp, "Location: https://app.example.com/next?%5Bhidden%5D\r\n") {
		t.Errorf("RedactHead(Location) did not fail-closed on mixed-encoded query:\n%s", gotResp)
	}
	if strings.Contains(gotResp, "session987") || strings.Contains(gotResp, "alpha=beta") {
		t.Errorf("RedactHead(Location) leaked mixed-encoded query credential:\n%s", gotResp)
	}

	// Normal query with 1-char delimiter credentials (=, &, 1) preserves valid query structure.
	gotNormal := v.RedactURL("/next?page=1&sort=asc")
	if gotNormal != "/next?page=%5Bhidden%5D&sort=asc" {
		t.Errorf("RedactURL(/next?page=1&sort=asc) = %q, want /next?page=%%5Bhidden%%5D&sort=asc", gotNormal)
	}
	if u, err := url.Parse(gotNormal); err != nil || u.Query().Get("sort") != "asc" {
		t.Errorf("normal query structure broken: %q (err=%v)", gotNormal, err)
	}
}

func TestSessionVaultRedactHeadR6ContentLengthHostAndContentType(t *testing.T) {
	t.Parallel()
	v := NewSessionVault()
	const (
		secret      = "opaque-session-1234"
		shortLabel  = "qx"
		sampleJWT   = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.sig1234567890"
		boundaryVal = "abc/def"
	)
	if _, err := v.Upsert(SessionUpsert{
		Label: "r6_headers",
		Jar:   "normal",
		Sites: []string{"app.example.com", "127.0.0.1"},
		Cookies: []SessionCookie{
			{Name: "sid", Value: secret, Domain: "app.example.com", HostOnly: true, HTTPOnly: true},
			{Name: "seen", Value: "1", Domain: "127.0.0.1", HostOnly: true, HTTPOnly: true},
			{Name: "sid_short", Value: shortLabel, Domain: "app.example.com", HostOnly: true, HTTPOnly: true},
		},
	}); err != nil {
		t.Fatal(err)
	}

	// Direct redactTokenSafe checks: long secret replaced with "hidden", 1-char secret untouched.
	if got, changed := v.redactTokenSafe("echo."+secret+".example", 4, "hidden"); !changed || got != "echo.hidden.example" {
		t.Errorf("redactTokenSafe(host) = (%q, %v), want (echo.hidden.example, true)", got, changed)
	}
	if got, changed := v.redactTokenSafe("127.0.0.1:8080", 4, "hidden"); changed || got != "127.0.0.1:8080" {
		t.Errorf("redactTokenSafe(ip) = (%q, %v), want (127.0.0.1:8080, false)", got, changed)
	}

	// #20: Repeated equal Content-Length values ("15, 15") preserved; unequal/malformed redacted.
	clHead := "HTTP/1.1 200 OK\r\n" +
		"Content-Length: 15, 15\r\n" +
		"Content-Length: 15, 16\r\n" +
		"Content-Length: 15, bad\r\n" +
		"Content-Length: " + secret + "\r\n\r\n"
	gotCL := string(v.RedactHead([]byte(clHead)))
	for _, want := range []string{
		"Content-Length: 15, 15\r\n",
		"Content-Length: [hidden]5, [hidden]6\r\n",
		"Content-Length: [hidden]5, bad\r\n",
		"Content-Length: [hidden]\r\n",
	} {
		if !strings.Contains(gotCL, want) {
			t.Errorf("Content-Length head missing %q:\n%s", want, gotCL)
		}
	}
	if strings.Contains(gotCL, secret) {
		t.Errorf("Content-Length head leaked %q:\n%s", secret, gotCL)
	}

	// #21: Host header preserves clean hosts & literal IPs while scrubbing embedded secrets/JWTs to DNS-safe "hidden".
	hostCases := []struct {
		in   string
		want string
	}{
		{"GET / HTTP/1.1\r\nHost: app.example.com\r\n\r\n", "Host: app.example.com\r\n"},
		{"GET / HTTP/1.1\r\nHost: app.example.com:443\r\n\r\n", "Host: app.example.com:443\r\n"},
		{"GET / HTTP/1.1\r\nHost: 127.0.0.1:8080\r\n\r\n", "Host: 127.0.0.1:8080\r\n"},
		{"GET / HTTP/1.1\r\nHost: qxapp.example.com\r\n\r\n", "Host: qxapp.example.com\r\n"},
		{"GET / HTTP/1.1\r\nHost: echo." + secret + ".example\r\n\r\n", "Host: echo.hidden.example\r\n"},
		{"GET / HTTP/1.1\r\nHost: echo." + secret + ".example:8443\r\n\r\n", "Host: echo.hidden.example:8443\r\n"},
		{"GET / HTTP/1.1\r\nHost: " + shortLabel + ".example.com\r\n\r\n", "Host: hidden.example.com\r\n"},
		{"GET / HTTP/1.1\r\nHost: echo." + sampleJWT + ".example\r\n\r\n", "Host: echo.hidden.example\r\n"},
		{"CONNECT echo." + secret + ".example:443 HTTP/1.1\r\n\r\n", "CONNECT echo.hidden.example:443 HTTP/1.1\r\n"},
	}
	for _, tc := range hostCases {
		got := string(v.RedactHead([]byte(tc.in)))
		if !strings.Contains(got, tc.want) {
			t.Errorf("RedactHead(%q) = %q, want %q", tc.in, got, tc.want)
		}
		if strings.Contains(got, secret) || strings.Contains(got, sampleJWT) {
			t.Errorf("RedactHead(%q) leaked credential in %q", tc.in, got)
		}
	}

	// #22 & #23: Content-Type uses mime.FormatMediaType and scrubs embedded credentials in custom media types.
	ctCases := []struct {
		in            string
		wantHeader    string
		wantMediaType string
		wantParams    map[string]string
	}{
		{
			in:            "application/json",
			wantHeader:    "application/json",
			wantMediaType: "application/json",
		},
		{
			in:            "text/plain",
			wantHeader:    "text/plain",
			wantMediaType: "text/plain",
		},
		{
			in:            "multipart/form-data",
			wantHeader:    "multipart/form-data",
			wantMediaType: "multipart/form-data",
		},
		{
			in:            `multipart/form-data; boundary="` + boundaryVal + `"`,
			wantHeader:    `multipart/form-data; boundary="abc/def"`,
			wantMediaType: "multipart/form-data",
			wantParams:    map[string]string{"boundary": boundaryVal},
		},
		{
			in:            "text/plain; echo=" + secret,
			wantHeader:    `text/plain; echo="[hidden]"`,
			wantMediaType: "text/plain",
			wantParams:    map[string]string{"echo": "[hidden]"},
		},
		{
			in:            "application/vnd." + secret + "+json",
			wantHeader:    "application/vnd.hidden+json",
			wantMediaType: "application/vnd.hidden+json",
		},
		{
			in:            "application/vnd." + secret + "+json; charset=utf-8",
			wantHeader:    "application/vnd.hidden+json; charset=utf-8",
			wantMediaType: "application/vnd.hidden+json",
			wantParams:    map[string]string{"charset": "utf-8"},
		},
		{
			in:            "application/vnd." + secret + "+json; echo=" + secret,
			wantHeader:    `application/vnd.hidden+json; echo="[hidden]"`,
			wantMediaType: "application/vnd.hidden+json",
			wantParams:    map[string]string{"echo": "[hidden]"},
		},
		{
			in:            "application/vnd." + secret + "+json; charset=utf-8; echo=" + secret,
			wantHeader:    `application/vnd.hidden+json; charset=utf-8; echo="[hidden]"`,
			wantMediaType: "application/vnd.hidden+json",
			wantParams:    map[string]string{"charset": "utf-8", "echo": "[hidden]"},
		},
	}
	for _, tc := range ctCases {
		head := "HTTP/1.1 200 OK\r\nContent-Type: " + tc.in + "\r\n\r\n"
		got := string(v.RedactHead([]byte(head)))
		if strings.Contains(got, secret) {
			t.Fatalf("Content-Type %q leaked secret in:\n%s", tc.in, got)
		}
		wantLine := "Content-Type: " + tc.wantHeader + "\r\n"
		if !strings.Contains(got, wantLine) {
			t.Errorf("Content-Type %q:\ngot:  %q\nwant: %q", tc.in, got, wantLine)
			continue
		}
		mt, params, err := mime.ParseMediaType(tc.wantHeader)
		if err != nil {
			t.Errorf("mime.ParseMediaType(%q) failed: %v", tc.wantHeader, err)
			continue
		}
		if mt != tc.wantMediaType {
			t.Errorf("parsed mediaType for %q = %q, want %q", tc.in, mt, tc.wantMediaType)
		}
		for k, wantV := range tc.wantParams {
			if params[k] != wantV {
				t.Errorf("parsed param[%q] for %q = %q, want %q", k, tc.in, params[k], wantV)
			}
		}
	}
}

func TestSessionVaultPinSecretsSurvivesDeleteAndLRUOverflow(t *testing.T) {
	t.Parallel()
	v := NewSessionVault()
	const (
		primaryCookie = "pinned-active-secret-1234"
		primaryOpaque = "776655443322"
	)
	if _, err := v.Upsert(SessionUpsert{
		Label: "primary",
		Jar:   "normal",
		Sites: []string{"app.example.com"},
		Cookies: []SessionCookie{
			{Name: "sid", Value: primaryCookie, Domain: "app.example.com", HostOnly: true, HTTPOnly: true},
			{Name: "opaque_num", Value: primaryOpaque, Domain: "app.example.com", HostOnly: true, HTTPOnly: true},
		},
	}); err != nil {
		t.Fatal(err)
	}

	// Pin via ResolveSessionCredentials (atomic snapshot + pin).
	credsByURL, release, err := v.ResolveSessionCredentials("primary", []string{"https://app.example.com/api/orders/1"})
	if err != nil {
		t.Fatalf("ResolveSessionCredentials: %v", err)
	}
	if len(credsByURL["https://app.example.com/api/orders/1"]) == 0 {
		t.Fatalf("expected resolved credentials, got %#v", credsByURL)
	}

	// Ref-count should be 2 (live session + in-flight pin).
	v.mu.RLock()
	refBefore := v.activeSecrets[primaryCookie]
	opaqueRefBefore := v.activeSecrets[primaryOpaque]
	v.mu.RUnlock()
	if refBefore != 2 || opaqueRefBefore != 2 {
		t.Fatalf("active ref-counts before delete = (%d, %d), want (2, 2)", refBefore, opaqueRefBefore)
	}

	// Delete the live session mid-flight and overflow historicalSecrets (>5,000 entries).
	if !v.Delete("primary") {
		t.Fatal("Delete(primary) = false")
	}
	for s := range 8 {
		cookies := make([]SessionCookie, maxVaultCookiesPerSession)
		for i := range maxVaultCookiesPerSession {
			cookies[i] = SessionCookie{
				Name:     fmt.Sprintf("sid_%03d", i),
				Value:    fmt.Sprintf("churn-%d-%03d&val", s, i),
				Domain:   "app.example.com",
				HostOnly: true,
				HTTPOnly: true,
			}
		}
		label := fmt.Sprintf("churn_%d", s)
		if _, err := v.Upsert(SessionUpsert{
			Label:   label,
			Jar:     "incognito",
			Sites:   []string{"app.example.com"},
			Cookies: cookies,
		}); err != nil {
			t.Fatalf("Upsert %s: %v", label, err)
		}
		if !v.Delete(label) {
			t.Fatalf("Delete %s = false", label)
		}
	}

	// Both primary secrets MUST still be pinned in activeSecrets (ref=1) and redacted.
	v.mu.RLock()
	refDuring := v.activeSecrets[primaryCookie]
	opaqueRefDuring := v.activeSecrets[primaryOpaque]
	histCount := len(v.historicalSecrets)
	v.mu.RUnlock()
	if histCount != maxVaultRedactionValues {
		t.Fatalf("historicalSecrets count = %d, want %d", histCount, maxVaultRedactionValues)
	}
	if refDuring != 1 || opaqueRefDuring != 1 {
		t.Fatalf("pinned ref-counts during overflow = (%d, %d), want (1, 1)", refDuring, opaqueRefDuring)
	}
	if got := string(v.RedactBytes([]byte(primaryCookie + " " + primaryOpaque))); got != "[hidden] [hidden]" {
		t.Fatalf("pinned secrets were evicted during historical LRU overflow: got %q", got)
	}

	// Release (and verify idempotent second call) moves secrets cleanly out of activeSecrets into historicalSecrets.
	release()
	release()
	v.mu.RLock()
	refAfter := v.activeSecrets[primaryCookie]
	_, inHist := v.historicalSecrets[primaryCookie]
	v.mu.RUnlock()
	if refAfter != 0 || !inHist {
		t.Fatalf("after release: activeRef=%d inHist=%v, want 0 and true", refAfter, inHist)
	}

	// ResolveSessionCredentials on scope mismatch must NOT leak activeSecrets ref-counts.
	if _, err := v.Upsert(SessionUpsert{
		Label: "scoped",
		Jar:   "normal",
		Sites: []string{"app.example.com"},
		Cookies: []SessionCookie{
			{Name: "sid", Value: "scoped-secret-9999", Domain: "app.example.com", HostOnly: true, HTTPOnly: true},
		},
	}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := v.ResolveSessionCredentials("scoped", []string{"https://other.example.com/"}); !errors.Is(err, ErrSessionScopeMismatch) {
		t.Fatalf("scope mismatch err = %v, want ErrSessionScopeMismatch", err)
	}
	v.mu.RLock()
	scopedRef := v.activeSecrets["scoped-secret-9999"]
	v.mu.RUnlock()
	if scopedRef != 1 {
		t.Fatalf("scope mismatch leaked ref-count: activeSecrets[scoped-secret-9999] = %d, want 1", scopedRef)
	}

	// PinSessionSecrets and PinCredentials also increment/release cleanly.
	relLabel := v.PinSessionSecrets("scoped")
	relCred := v.PinCredentials([]HARHeader{{Name: "X-Api-Key", Value: "direct-pin-key-77"}})
	v.mu.RLock()
	if v.activeSecrets["scoped-secret-9999"] != 2 || v.activeSecrets["direct-pin-key-77"] != 1 {
		v.mu.RUnlock()
		t.Fatalf("PinSessionSecrets / PinCredentials ref-counts mismatch")
	}
	v.mu.RUnlock()
	relLabel()
	relCred()
	v.mu.RLock()
	if v.activeSecrets["scoped-secret-9999"] != 1 || v.activeSecrets["direct-pin-key-77"] != 0 {
		v.mu.RUnlock()
		t.Fatalf("PinSessionSecrets / PinCredentials did not release cleanly")
	}
	v.mu.RUnlock()
}

func TestSessionVaultRedactionLRUCap(t *testing.T) {
	t.Parallel()
	v := NewSessionVault()
	// Insert more than maxVaultRedactionValues distinct historical secrets.
	const total = maxVaultRedactionValues + 150
	v.mu.Lock()
	for i := range total {
		val := fmt.Sprintf("tokval_%08d_secret", i)
		v.rememberHistoricalLocked(val)
	}
	v.replacerDirty = true
	nMap := len(v.historicalSecrets)
	nLRU := v.historicalLRU.Len()
	v.mu.Unlock()

	if nMap != maxVaultRedactionValues || nLRU != maxVaultRedactionValues {
		t.Fatalf("historical redaction size = map:%d lru:%d, want %d", nMap, nLRU, maxVaultRedactionValues)
	}
	// Oldest entry evicted, newest retained.
	oldest := fmt.Sprintf("tokval_%08d_secret", 0)
	newest := fmt.Sprintf("tokval_%08d_secret", total-1)
	if got := string(v.RedactBytes([]byte(oldest))); got != oldest {
		t.Errorf("oldest historical entry should be evicted, got %q", got)
	}
	if got := string(v.RedactBytes([]byte(newest))); got != vaultRedactedPlaceholder {
		t.Errorf("newest historical entry should be redacted, got %q", got)
	}
}

func TestSessionVaultActiveSecretsNeverEvicted(t *testing.T) {
	t.Parallel()
	v := NewSessionVault()

	// 1 live session with the active secret that must NEVER be evicted.
	_, err := v.Upsert(SessionUpsert{
		Label: "primary_active",
		Jar:   "normal",
		Sites: []string{"app.example.com"},
		Cookies: []SessionCookie{
			{Name: "sid", Value: "active-secret-1234", Domain: "app.example.com", HostOnly: true, HTTPOnly: true},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	// 8 other sessions each with 256 distinct secret cookies containing "&"
	// (3 variants each: raw, %26, \u0026 => 8 * 256 * 3 = 6,144 > 5,000 variants).
	for s := range 8 {
		cookies := make([]SessionCookie, maxVaultCookiesPerSession)
		for i := range maxVaultCookiesPerSession {
			cookies[i] = SessionCookie{
				Name:     fmt.Sprintf("sid_%03d", i),
				Value:    fmt.Sprintf("noisy-%d-%03d&secret-val", s, i),
				Domain:   "app.example.com",
				HostOnly: true,
				HTTPOnly: true,
			}
		}
		if _, err := v.Upsert(SessionUpsert{
			Label:   fmt.Sprintf("noisy_%d", s),
			Jar:     "incognito",
			Sites:   []string{"app.example.com"},
			Cookies: cookies,
		}); err != nil {
			t.Fatalf("Upsert noisy_%d: %v", s, err)
		}
	}

	v.mu.RLock()
	activeCount := len(v.activeSecrets)
	v.mu.RUnlock()
	if activeCount <= maxVaultRedactionValues {
		t.Fatalf("activeSecrets count = %d, want > %d", activeCount, maxVaultRedactionValues)
	}
	if got := string(v.RedactBytes([]byte("body active-secret-1234 tail"))); got != "body [hidden] tail" {
		t.Fatalf("active secret was evicted while 9 sessions were live: got %q", got)
	}

	// Deleting all 8 noisy sessions pushes >5,000 variants into historicalSecrets
	// (triggering historical LRU eviction), while primary_active's secret MUST
	// remain untouched in activeSecrets and still be redacted.
	for s := range 8 {
		if !v.Delete(fmt.Sprintf("noisy_%d", s)) {
			t.Fatalf("Delete noisy_%d = false", s)
		}
	}
	v.mu.RLock()
	histCount := len(v.historicalSecrets)
	activeRef := v.activeSecrets["active-secret-1234"]
	v.mu.RUnlock()
	if histCount != maxVaultRedactionValues {
		t.Fatalf("historicalSecrets count = %d, want capped at %d", histCount, maxVaultRedactionValues)
	}
	if activeRef != 1 {
		t.Fatalf("activeSecrets[active-secret-1234] = %d, want 1", activeRef)
	}
	if got := string(v.RedactBytes([]byte("body active-secret-1234 tail"))); got != "body [hidden] tail" {
		t.Fatalf("active secret was evicted after historical LRU overflow: got %q", got)
	}

	// After Clear(), active-secret-1234 moves into historicalSecrets as most-recent
	// and remains redacted for already-recorded exchanges.
	if n := v.Clear(); n != 1 {
		t.Fatalf("Clear() = %d, want 1", n)
	}
	if got := string(v.RedactBytes([]byte("body active-secret-1234 tail"))); got != "body [hidden] tail" {
		t.Fatalf("cleared active secret should remain redacted in historical LRU: got %q", got)
	}
}

func TestSessionVaultConcurrencyAndRAMOnly(t *testing.T) {
	t.Parallel()
	tr, err := Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tr.Close() })

	var wg sync.WaitGroup
	for g := range 8 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			label := fmt.Sprintf("worker_%d", id)
			for i := range 25 {
				val := fmt.Sprintf("sess-%d-%04d-secretval", id, i)
				_, err := tr.Sessions().Upsert(SessionUpsert{
					Label: label,
					Jar:   "normal",
					Sites: []string{"app.example.com"},
					Cookies: []SessionCookie{
						{Name: "sid", Value: val, Domain: "app.example.com", HostOnly: true, HTTPOnly: true},
					},
				})
				if err != nil {
					t.Errorf("Upsert %s: %v", label, err)
					return
				}
				_ = tr.SessionSummaries()
				_, _ = tr.SessionCredentialsForURL(label, "https://app.example.com/api")
				_ = tr.RedactSessionBytes([]byte("body " + val))
				_ = tr.RedactSessionHead([]byte("GET / HTTP/1.1\r\nCookie: sid=" + val + "\r\n\r\n"))
			}
			tr.Sessions().Delete(label)
		}(g)
	}
	wg.Wait()

	// Verify RAM-only invariant: zero rows in SQLite traffic tables.
	if n, err := tr.Count(); err != nil || n != 0 {
		t.Fatalf("SQLite exchange count = %d (err=%v), want 0", n, err)
	}
}

func TestSessionVaultRedactURLCredentialEmbeddingPlaceholder(t *testing.T) {
	v := NewSessionVault()
	secret := "alpha[hidden]beta987"
	mixedSecret := "gamma=delta&[hidden]999"
	_, err := v.Upsert(SessionUpsert{
		Label: "alice",
		Jar:   "normal",
		Sites: []string{"app.example.com"},
		Cookies: []SessionCookie{
			{Name: "sid", Value: secret, Domain: "app.example.com", Path: "/", HTTPOnly: true},
			{Name: "mix", Value: mixedSecret, Domain: "app.example.com", Path: "/", HTTPOnly: true},
			{Name: "seen", Value: "1", Domain: "app.example.com", Path: "/", HTTPOnly: true},
		},
	})
	if err != nil {
		t.Fatalf("Upsert: %v", err)
	}

	// Encoded placeholder inside credential value reflected in Location header & URL.
	rawLoc := "/next?x=alpha%5Bhidden%5Dbeta987&ok=2"
	gotURL := v.RedactURL("https://app.example.com" + rawLoc)
	if strings.Contains(gotURL, "alpha") || strings.Contains(gotURL, "beta987") {
		t.Fatalf("RedactURL leaked placeholder-embedding credential: %q", gotURL)
	}
	rawHead := "HTTP/1.1 302 Found\r\nLocation: " + rawLoc + "\r\n\r\n"
	gotHead := string(v.RedactHead([]byte(rawHead)))
	if strings.Contains(gotHead, "alpha") || strings.Contains(gotHead, "beta987") {
		t.Fatalf("RedactHead Location leaked placeholder-embedding credential: %q", gotHead)
	}

	// Mixed-encoded delimiters + embedded placeholder in credential value.
	mixedURL := v.RedactURL("https://app.example.com/next?gamma=delta%26%5Bhidden%5D999")
	if strings.Contains(mixedURL, "gamma") || strings.Contains(mixedURL, "delta") || strings.Contains(mixedURL, "999") {
		t.Fatalf("RedactURL leaked mixed-encoded placeholder credential: %q", mixedURL)
	}

	// Both credentials together in one query string (encoded + encoded, and encoded + literal).
	for _, rawQ := range []string{
		"x=alpha%5Bhidden%5Dbeta987&y=gamma=delta%26%5Bhidden%5D999",
		"x=alpha%5Bhidden%5Dbeta987&y=gamma=delta%26[hidden]999",
	} {
		bothURL := v.RedactURL("https://app.example.com/next?" + rawQ)
		if strings.Contains(bothURL, "alpha") || strings.Contains(bothURL, "beta987") || strings.Contains(bothURL, "gamma") || strings.Contains(bothURL, "999") {
			t.Fatalf("RedactURL(%q) leaked one of two placeholder credentials: %q", rawQ, bothURL)
		}
		locHead := string(v.RedactHead([]byte("HTTP/1.1 302 Found\r\nLocation: /next?" + rawQ + "\r\n\r\n")))
		if strings.Contains(locHead, "alpha") || strings.Contains(locHead, "beta987") || strings.Contains(locHead, "gamma") || strings.Contains(locHead, "999") {
			t.Fatalf("RedactHead Location(%q) leaked credential: %q", rawQ, locHead)
		}
	}
}
