package traffic

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
)

func TestRepeatableLogin(t *testing.T) {
	t.Parallel()
	form := []HARHeader{{Name: "Content-Type", Value: "application/x-www-form-urlencoded"}}
	in := NewAccessAnswer(302, []HARHeader{{Name: "Location", Value: "/account"}}, nil, true)
	for _, tc := range []struct {
		name, url, body string
		headers         []HARHeader
		answer          AccessAnswer
		want            bool
	}{
		{"form", "", "username=alice&password=hunter22", form, in, true},
		{"form with a page token", "", "username=alice&password=hunter22&csrf_token=0123456789abcdef", form, in, true},
		{"benign cookie with id", "", "username=alice&password=hunter22", append([]HARHeader{{Name: "Cookie", Value: "lang=en; id=42"}}, form...), in, true},
		{"no password", "", "username=alice", form, in, false},
		{"two passwords", "", "username=alice&password=hunter22&new_password=hunter23", form, in, false},
		{"payload", "", "username=alice'--+&password=hunter22", form, in, false},
		{"one-time code", "", "username=alice&password=hunter22&otp=123456", form, in, false},
		{"one-time header", "", "username=alice&password=hunter22", append([]HARHeader{{Name: "X-OTP", Value: "123456"}}, form...), in, false},
		{"mfa header", "", "username=alice&password=hunter22", append([]HARHeader{{Name: "X-MFA-Token", Value: "123456"}}, form...), in, false},
		{"payload header", "", "username=alice&password=hunter22", append([]HARHeader{{Name: "X-Forwarded-For", Value: "' or 1=1"}}, form...), in, false},
		{"one-time cookie", "", "username=alice&password=hunter22", append([]HARHeader{{Name: "Cookie", Value: "otp=123456"}}, form...), in, false},
		{"payload cookie", "", "username=alice&password=hunter22", append([]HARHeader{{Name: "Cookie", Value: "theme=dark' or 1=1"}}, form...), in, false},
		{"payload path", "http://shop.test/login/%27%20or%201=1", "username=alice&password=hunter22", form, in, false},
		{"code", "", "username=alice&password=hunter22&code=123456", form, in, false},
		{"captcha", "", "username=alice&password=hunter22&g-recaptcha-response=abc", form, in, false},
		{"registration", "", "action=register&username=alice&password=hunter22", form, in, false},
		{"other host", "", "username=alice&password=hunter22", append([]HARHeader{{Name: "Host", Value: "intranet.example"}}, form...), in, false},
		{"back to the login page", "", "username=alice&password=hunter22", form, NewAccessAnswer(302, []HARHeader{{Name: "Location", Value: "/login?failed"}}, nil, true), false},
		{"error in the redirect", "", "username=alice&password=hunter22", form, NewAccessAnswer(302, []HARHeader{{Name: "Location", Value: "/?error=1"}}, nil, true), false},
		{"form again", "", "username=alice&password=hunter22", form, NewAccessAnswer(200, nil, []byte(`<form action="/login"><input type="password" name="password"></form>`), true), false},
	} {
		rawURL := tc.url
		if rawURL == "" {
			rawURL = "http://shop.test/login"
		}
		x := AccessExchange{Method: http.MethodPost, URL: rawURL, Headers: tc.headers, Body: []byte(tc.body), Answer: tc.answer}
		if got := repeatableLogin(x); got != tc.want {
			t.Errorf("%s: repeatable = %v, want %v", tc.name, got, tc.want)
		}
	}
}

// The login goes out with the cookies and the token of the page just read, and without
// the ended session.
func TestSessionHistoryLoginRequest(t *testing.T) {
	t.Parallel()
	h := SessionHistory{
		Session: SessionCredential{Cookie: "sid", Value: "old-session-0001"},
		Login: &AccessExchange{Method: http.MethodPost, URL: "http://shop.test/login",
			Headers: []HARHeader{{Name: "Host", Value: "shop.test"}, {Name: "Cookie", Value: "sid=old-session-0001; XSRF-TOKEN=old%3Dtoken; theme=dark"},
				{Name: "X-XSRF-TOKEN", Value: "old=token"}, {Name: "Content-Type", Value: "application/x-www-form-urlencoded"}, {Name: "Content-Length", Value: "70"}},
			Body: []byte("username=alice&password=hunter22&csrf_token=old-page-token-01")},
	}
	page, needed := h.LoginPage()
	if !needed || page.Method != http.MethodGet || len(page.Body) != 0 || strings.Contains(fmt.Sprint(page.Headers), "old") {
		t.Fatalf("login page = %+v, %v", page, needed)
	}
	x := h.LoginRequest(NewAccessAnswer(200, []HARHeader{{Name: "Set-Cookie", Value: "XSRF-TOKEN=new%3Dtoken; Path=/"}},
		[]byte(`<input type="hidden" name="csrf_token" value="new-page-token-02">`), true))
	if got := string(x.Body); got != "username=alice&password=hunter22&csrf_token=new-page-token-02" {
		t.Errorf("body = %s", got)
	}
	if got := findHeaderValue(x.Headers, "Cookie"); got != "XSRF-TOKEN=new%3Dtoken; theme=dark" {
		t.Errorf("cookie = %s", got)
	}
	if got := findHeaderValue(x.Headers, "X-XSRF-TOKEN"); got != "new=token" {
		t.Errorf("anti-forgery header = %s", got)
	}
	if got := findHeaderValue(x.Headers, "Content-Length"); got != "" {
		t.Errorf("old framing kept: %s", got)
	}
}

func TestSessionSwapApply(t *testing.T) {
	t.Parallel()
	h := SessionHistory{Session: SessionCredential{Cookie: "sid", Value: "old-session-0001"}, issued: SentValue{In: ProbeInCookie, Name: "sid"},
		Login: &AccessExchange{Answer: NewAccessAnswer(302, []HARHeader{{Name: "Set-Cookie", Value: "sid=old-session-0001"}, {Name: "Set-Cookie", Value: "role=user"},
			{Name: "Set-Cookie", Value: "plan=basic"}, {Name: "Set-Cookie", Value: "XSRF-TOKEN=old%3Dtoken"}}, nil, true)}}
	swap, ok := h.AfterLogin(AccessAnswer{}, NewAccessAnswer(302, []HARHeader{{Name: "Set-Cookie", Value: "sid=new-session-0002"}, {Name: "Set-Cookie", Value: "role=user"},
		{Name: "Set-Cookie", Value: "plan=plus"}, {Name: "Set-Cookie", Value: "XSRF-TOKEN=new%3Dtoken"}, {Name: "Set-Cookie", Value: "extra=1"}}, nil, true))
	if !ok {
		t.Fatal("no session after the login")
	}
	// The worker changed the role: that is its test.
	got := swap.Apply([]HARHeader{{Name: "accept", Value: "*/*"}, {Name: "cookie", Value: "role=admin; plan=basic; sid=old-session-0001;XSRF-TOKEN=old%3Dtoken"},
		{Name: "X-Xsrf-Token", Value: "old=token"}, {Name: "Authorization", Value: "Bearer other-token-0001"}}, h.Session)
	want := []HARHeader{{Name: "accept", Value: "*/*"}, {Name: "cookie", Value: "role=admin; plan=plus; sid=new-session-0002;XSRF-TOKEN=new%3Dtoken"},
		{Name: "X-Xsrf-Token", Value: "new=token"}, {Name: "Authorization", Value: "Bearer other-token-0001"}}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("got  %v\nwant %v", got, want)
	}
}

// A browser session remembers what an update replaced, for its own sites only.
func TestSessionVaultSuccessor(t *testing.T) {
	t.Parallel()
	v := NewSessionVault()
	put := func(label, site, value string) {
		t.Helper()
		if _, err := v.Upsert(SessionUpsert{Label: label, Jar: "normal", Sites: []string{site},
			Cookies: []SessionCookie{{Name: "sid", Value: value, Domain: site, Path: "/", HostOnly: true}}}); err != nil {
			t.Fatal(err)
		}
	}
	old := SessionCredential{Cookie: "sid", Value: "old-session-0001"}
	put("alice", "shop.test", old.Value)
	if got := v.successor("shop.test", old); got != "" {
		t.Fatalf("the current value has the successor %q", got)
	}
	put("alice", "shop.test", "new-session-0002")
	for _, tc := range []struct {
		host string
		c    SessionCredential
		want string
	}{
		{"shop.test", old, "alice"},
		{"other.test", old, ""},
		{"shop.test", SessionCredential{Cookie: "other", Value: old.Value}, ""},
		{"shop.test", SessionCredential{Header: "authorization", Value: old.Value}, ""},
		{"shop.test", SessionCredential{Cookie: "sid", Value: "new-session-0002"}, ""},
	} {
		if got := v.successor(tc.host, tc.c); got != tc.want {
			t.Errorf("%s %+v: successor %q, want %q", tc.host, tc.c, got, tc.want)
		}
	}
	put("alice", "shop.test", old.Value) // the target took the old value back
	if got := v.successor("shop.test", old); got != "" {
		t.Errorf("the value in use again has the successor %q", got)
	}
}

func TestFromBrowserScopedCookies(t *testing.T) {
	t.Parallel()

	// requestCookies keeps the first (most-specific path) value per RFC 6265 ordering.
	if got := requestCookies([]HARHeader{{Name: "Cookie", Value: "sid=app-new-session; sid=root-session-01"}})["sid"]; got != "app-new-session" {
		t.Fatalf("requestCookies[sid] = %q, want app-new-session", got)
	}

	upsert := func(t *testing.T, v *SessionVault, appVal, rootVal string) {
		t.Helper()
		if _, err := v.Upsert(SessionUpsert{
			Label: "alice",
			Jar:   "normal",
			Sites: []string{"shop.test"},
			Cookies: []SessionCookie{
				{Name: "sid", Value: appVal, Domain: "shop.test", Path: "/app", HostOnly: true},
				{Name: "sid", Value: rootVal, Domain: "shop.test", Path: "/", HostOnly: true},
			},
		}); err != nil {
			t.Fatal(err)
		}
	}

	t.Run("longer path cookie updated", func(t *testing.T) {
		t.Parallel()
		v := NewSessionVault()
		upsert(t, v, "app-old-session", "root-session-01")
		upsert(t, v, "app-new-session", "root-session-01")

		creds, err := v.CredentialsForURL("alice", "http://shop.test/app/orders")
		if err != nil {
			t.Fatal(err)
		}
		old := SessionCredential{Cookie: "sid", Value: "app-old-session"}
		swap, ok := SessionHistory{Session: old}.FromBrowser(v, "alice", creds)
		if !ok {
			t.Fatalf("FromBrowser failed for scoped /app cookie with creds %+v", creds)
		}
		if got := swap.Session(old).Value; got != "app-new-session" {
			t.Fatalf("swap.Session(old) = %q, want app-new-session", got)
		}
		gotSingle := swap.Apply([]HARHeader{{Name: "Cookie", Value: "sid=app-old-session"}}, old)
		if findHeaderValue(gotSingle, "Cookie") != "sid=app-new-session" {
			t.Fatalf("Apply(single) = %q, want sid=app-new-session", findHeaderValue(gotSingle, "Cookie"))
		}
		gotBoth := swap.Apply([]HARHeader{{Name: "Cookie", Value: "sid=app-old-session; sid=root-session-01"}}, old)
		if findHeaderValue(gotBoth, "Cookie") != "sid=app-new-session; sid=root-session-01" {
			t.Fatalf("Apply(both) = %q, want sid=app-new-session; sid=root-session-01", findHeaderValue(gotBoth, "Cookie"))
		}
	})

	t.Run("root path cookie updated", func(t *testing.T) {
		t.Parallel()
		v := NewSessionVault()
		upsert(t, v, "app-session-01", "root-old-session")
		upsert(t, v, "app-session-01", "root-new-session")

		creds, err := v.CredentialsForURL("alice", "http://shop.test/app/orders")
		if err != nil {
			t.Fatal(err)
		}
		old := SessionCredential{Cookie: "sid", Value: "root-old-session"}
		swap, ok := SessionHistory{Session: old}.FromBrowser(v, "alice", creds)
		if !ok {
			t.Fatalf("FromBrowser failed for scoped / cookie with creds %+v", creds)
		}
		if got := swap.Session(old).Value; got != "root-new-session" {
			t.Fatalf("swap.Session(old) = %q, want root-new-session", got)
		}
		gotBoth := swap.Apply([]HARHeader{{Name: "Cookie", Value: "sid=app-session-01; sid=root-old-session"}}, old)
		if findHeaderValue(gotBoth, "Cookie") != "sid=app-session-01; sid=root-new-session" {
			t.Fatalf("Apply(both) = %q, want sid=app-session-01; sid=root-new-session", findHeaderValue(gotBoth, "Cookie"))
		}
	})

	t.Run("both scoped cookies updated", func(t *testing.T) {
		t.Parallel()
		v := NewSessionVault()
		upsert(t, v, "app-old-session", "root-old-session")
		upsert(t, v, "app-new-session", "root-new-session")

		creds, err := v.CredentialsForURL("alice", "http://shop.test/app/orders")
		if err != nil {
			t.Fatal(err)
		}
		old := SessionCredential{Cookie: "sid", Value: "app-old-session"}
		swap, ok := SessionHistory{Session: old}.FromBrowser(v, "alice", creds)
		if !ok {
			t.Fatalf("FromBrowser failed with both scoped cookies rotated: %+v", creds)
		}
		got := swap.Apply([]HARHeader{{Name: "Cookie", Value: "sid=app-old-session; sid=root-old-session"}}, old)
		if findHeaderValue(got, "Cookie") != "sid=app-new-session; sid=root-new-session" {
			t.Fatalf("Apply(both rotated) = %q, want sid=app-new-session; sid=root-new-session", findHeaderValue(got, "Cookie"))
		}
	})

	t.Run("ambiguous same old value on both paths rejected", func(t *testing.T) {
		t.Parallel()
		v := NewSessionVault()
		upsert(t, v, "shared-old-value", "shared-old-value")
		upsert(t, v, "app-new-session", "root-new-session")

		creds, err := v.CredentialsForURL("alice", "http://shop.test/app/orders")
		if err != nil {
			t.Fatal(err)
		}
		old := SessionCredential{Cookie: "sid", Value: "shared-old-value"}
		h := SessionHistory{Session: old}
		if _, ok := h.FromBrowser(v, "alice", creds); ok {
			t.Fatal("ambiguous scoped replacement should be rejected")
		}
	})

	t.Run("snapshot stays consistent across concurrent vault mutations", func(t *testing.T) {
		t.Parallel()
		v := NewSessionVault()
		upsert(t, v, "app-old-session", "root-session-01")
		upsert(t, v, "app-new-session", "root-session-01")

		creds, err := v.CredentialsForURL("alice", "http://shop.test/app/orders")
		if err != nil {
			t.Fatal(err)
		}
		old := SessionCredential{Cookie: "sid", Value: "app-old-session"}
		swap, ok := (SessionHistory{Session: old}).FromBrowser(v, "alice", creds)
		if !ok {
			t.Fatalf("FromBrowser failed: creds=%+v", creds)
		}
		// Mutate and delete the vault session AFTER FromBrowser returns.
		upsert(t, v, "app-mutated-999", "root-session-01")
		v.Delete("alice")

		if got := swap.Session(old).Value; got != "app-new-session" {
			t.Fatalf("swap.Session(old) after vault mutation = %q, want app-new-session", got)
		}
		got := swap.Apply([]HARHeader{{Name: "Cookie", Value: "sid=app-old-session; sid=root-session-01"}}, old)
		if findHeaderValue(got, "Cookie") != "sid=app-new-session; sid=root-session-01" {
			t.Fatalf("Apply after vault mutation = %q, want sid=app-new-session; sid=root-session-01", findHeaderValue(got, "Cookie"))
		}
	})
}
