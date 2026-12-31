package traffic

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"
)

func accessJWT(sub, sig string) string {
	enc := base64.RawURLEncoding.EncodeToString
	return enc([]byte(`{"alg":"HS256"}`)) + "." + enc([]byte(`{"sub":"`+sub+`"}`)) + "." + sig
}

func answer(status int, body string, headers ...HARHeader) AccessAnswer {
	return NewAccessAnswer(status, headers, []byte(body), true)
}

func TestCompareAccessClasses(t *testing.T) {
	const order = `{"id":1001,"owner":"alice","email":"alice@shop.test","total":"129.90","note":"leave at the door"}`
	const catalog = `{"items":[{"sku":"A-100","title":"Blue lamp"},{"sku":"A-200","title":"Red chair"}]}`
	const page = `<html><script>var build = "x99 y99 z99"</script><h1>Invoice INV-2041</h1><p>alice@shop.test paid 129.90 on 2026-04-02</p></html>`
	const dash = `<p>Welcome alice, invoices 12.50 and 99.10, ref 2041, alice@shop.test</p>`
	denied, same := &AccessDelta{Outcome: "denied"}, &AccessDelta{Outcome: "same"}
	for _, c := range []struct {
		name, method         string
		object               bool
		recorded, owner, got AccessAnswer
		anon                 *AccessDelta
		class, reason        string
	}{
		{"another account reads the object", "GET", true, answer(200, order), answer(200, order), answer(200, order), denied, "access_gap", "anonymous_is_denied"},
		{"order of the keys", "GET", true, answer(200, order), answer(200, order), answer(200, `{"note":"leave at the door","total":"129.90","email":"alice@shop.test","owner":"alice","id":1001}`), denied, "access_gap", "object_route"},
		{"anonymous reads private fields", "GET", true, answer(200, order), answer(200, order), answer(200, order), nil, "access_gap", "private_fields"},
		{"public list", "GET", false, answer(200, catalog), answer(200, catalog), answer(200, catalog), nil, "public_identical", "same_content"},
		{"public list for an account", "GET", false, answer(200, catalog), answer(200, catalog), answer(200, catalog), same, "public_identical", "anonymous_gets_it_too"},
		{"anonymous answer unknown", "GET", true, answer(200, order), answer(200, order), answer(200, order), &AccessDelta{Outcome: "unclear"}, "inconclusive", "anonymous_answer_unclear"},
		{"own data", "GET", false, answer(200, order), answer(200, order), answer(200, `{"id":1002,"owner":"bobby","email":"bob@shop.test","total":"10.00","note":"none given"}`), denied, "inconclusive", "same_fields_other_values"},
		{"error object", "GET", true, answer(200, order), answer(200, order), answer(200, `{"data":null,"warn":"nothing here"}`), denied, "inconclusive", "other_content"},
		{"forbidden", "GET", true, answer(200, order), answer(200, order), answer(403, `{}`), nil, "denied", "status_403"},
		{"hidden", "GET", true, answer(200, order), answer(200, order), answer(404, order), nil, "denied", "status_404"},
		{"login redirect", "GET", true, answer(200, order), answer(200, order), answer(302, "", HARHeader{"Location", "/signin?next=x"}), nil, "denied", "redirect_to_login"},
		{"server error", "GET", true, answer(200, order), answer(200, order), answer(500, order), nil, "inconclusive", "status_500"},
		{"bad request", "GET", true, answer(200, order), answer(200, order), answer(400, order), nil, "inconclusive", "status_400"},
		{"refused with 200", "GET", true, answer(200, order), answer(200, order), answer(200, `{"success":false,"message":"Access denied"}`), nil, "denied", "denial_in_body"},
		{"login page with 200", "GET", true, answer(200, page), answer(200, page), answer(200, `<form><input name=p type="password"></form>`), nil, "denied", "denial_in_body"},
		{"page", "GET", true, answer(200, page), answer(200, page), answer(200, strings.Replace(page, "x99 y99 z99", "x42 y42 z42", 1)), denied, "access_gap", "same_content"},
		{"own page", "GET", false, answer(200, dash), answer(200, dash), answer(200, `<p>Welcome bobby, invoices 12.51 and 7.10, ref 2077, bob@shop.test</p>`), denied, "inconclusive", "other_content"},
		{"few data words", "GET", false, answer(200, "<p>Hello alice</p>"), answer(200, "<p>Hello alice</p>"), answer(200, "<p>Hello bobby</p>"), denied, "inconclusive", "other_content"},
		{"HEAD", "HEAD", true, answer(200, ""), answer(200, ""), answer(200, ""), nil, "inconclusive", "method_without_content"},
		{"empty", "GET", true, answer(200, ""), answer(200, ""), answer(200, ""), nil, "inconclusive", "owner_body_empty"},
		{"short object", "GET", true, answer(200, `{"id":7,"name":"Bob"}`), answer(200, `{"id":7,"name":"Bob"}`), answer(200, `{"id":7,"name":"Bob"}`), denied, "access_gap", "same_content"},
		{"short counters", "GET", false, answer(200, `{"new":0,"all":0}`), answer(200, `{"new":0,"all":0}`), answer(200, `{"new":0,"all":0}`), denied, "inconclusive", "no_distinctive_value"},
		{"values that change by themselves", "GET", true, answer(200, `{"doc":"contract 77","nonce":"aaaa1111"}`), answer(200, `{"doc":"contract 77","nonce":"bbbb2222"}`), answer(200, `{"doc":"contract 77","nonce":"cccc3333"}`), denied, "access_gap", "same_content"},
		{"common words", "GET", false, answer(200, `{"status":"active","message":"done"}`), answer(200, `{"status":"active","message":"done"}`), answer(200, `{"status":"active","message":"done"}`), denied, "inconclusive", "no_distinctive_value"},
		{"file", "GET", true, answer(200, "%PDF\xff\x00 1"), answer(200, "%PDF\xff\x00 1"), answer(200, "%PDF\xff\x00 1"), denied, "access_gap", "same_content"},
		{"other file", "GET", true, answer(200, "%PDF\xff\x00 1"), answer(200, "%PDF\xff\x00 1"), answer(200, "%PDF\xff\x00 2"), denied, "inconclusive", "other_content"},
		{"cut answer", "GET", true, answer(200, order), answer(200, order), NewAccessAnswer(200, nil, []byte(order), false), denied, "inconclusive", "body_incomplete"},
	} {
		d := CompareAccess(c.method, c.object, c.recorded, c.owner, c.got)
		class, reasons := ClassifyAccess(d, c.anon, c.object)
		if class != c.class || !slices.Contains(reasons, c.reason) {
			t.Errorf("%s: %s %v, want %s with %s", c.name, class, reasons, c.class, c.reason)
		}
		for _, f := range d.ChangedFields {
			if strings.Contains(f, "alice") || strings.Contains(f, "bob") {
				t.Errorf("%s: a changed field holds a value: %q", c.name, f)
			}
		}
	}
}

func TestCompareMutation(t *testing.T) {
	toList := HARHeader{"Location", "/orders?done=1"}
	to := func(l string) AccessAnswer { return answer(302, "", HARHeader{"Location", l}) }
	for _, c := range []struct {
		name            string
		recorded, got   AccessAnswer
		outcome, reason string
	}{
		{"accepted", answer(200, `{"ok":true}`), answer(204, ""), "accepted", "mutation_accepted"},
		{"same redirect", answer(302, "", toList), to("https://a.test/orders?done=1"), "accepted", "same_redirect_as_owner"},
		{"redirect with an error", answer(302, "", toList), to("/orders?error=forbidden"), "denied", "redirect_with_error"},
		{"redirect to a new object", to("/orders/7"), to("/orders/8"), "unclear", "other_redirect"},
		{"redirect to another host", answer(302, "", toList), to("https://b.test/orders?done=1"), "unclear", "other_redirect"},
		{"redirect instead of a result", answer(200, `{"ok":true}`), to("/"), "denied", "status_302"},
		{"redirects without a target", answer(302, ""), answer(302, ""), "unclear", "other_redirect"},
		{"cut answer", answer(200, `{"ok":true}`), NewAccessAnswer(200, nil, []byte(`{"ok"`), false), "unclear", "body_incomplete"},
		{"login redirect", answer(302, "", toList), answer(302, "", HARHeader{"Location", "/login"}), "denied", "redirect_to_login"},
		{"login route itself", answer(302, "", HARHeader{"Location", "/login"}), answer(302, "", HARHeader{"Location", "/login"}), "denied", "redirect_to_login"},
		{"refused with 200", answer(200, `{"ok":true}`), answer(200, `{"error":"not authorized"}`), "denied", "denial_in_body"},
		{"forbidden", answer(200, `{"ok":true}`), answer(403, ""), "denied", "status_403"},
		{"invalid", answer(200, `{"ok":true}`), answer(422, ""), "unclear", "status_422"},
	} {
		if d := CompareMutation("https://a.test/orders/7", c.recorded, c.got); d.Outcome != c.outcome || d.Reason != c.reason {
			t.Errorf("%s: %+v", c.name, d)
		}
	}
	if class, _ := ClassifyAccess(AccessDelta{Outcome: "accepted"}, nil, false); class != "access_gap" {
		t.Errorf("an accepted mutation is %s", class)
	}
}

func TestAccessBaselineProblem(t *testing.T) {
	for want, a := range map[string]AccessAnswer{
		"":                       answer(200, "x"),
		"owner_status_401":       answer(401, "x"),
		"owner_body_incomplete":  NewAccessAnswer(200, nil, nil, false),
		"owner_got_a_login_page": answer(200, `<INPUT id=1 type='password'>`),
	} {
		if got := AccessBaselineProblem(a); got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
}

func TestNewAccessAnswerDecodes(t *testing.T) {
	var zipped bytes.Buffer
	w := gzip.NewWriter(&zipped)
	_, _ = w.Write([]byte("hello"))
	_ = w.Close()
	enc := HARHeader{"content-encoding", "gzip"}
	if a := NewAccessAnswer(200, []HARHeader{enc}, zipped.Bytes(), true); !a.Whole || string(a.Body) != "hello" {
		t.Errorf("gzip: %+v", a)
	}
	if a := NewAccessAnswer(200, []HARHeader{enc}, []byte("not gzip"), true); a.Whole {
		t.Error("a body that cannot be decoded counts as whole")
	}
	if a := NewAccessAnswer(200, []HARHeader{{"Transfer-Encoding", "chunked"}}, []byte("5\r\nhello\r\n0\r\n\r\n"), true); string(a.Body) != "hello" {
		t.Errorf("chunked: %q", a.Body)
	}
}

func TestSplitAccessHeaders(t *testing.T) {
	credentials, carried := SplitAccessHeaders([]HARHeader{
		{"Host", "a.test"}, {"Cookie", "sid=1"}, {"authorization", "Bearer x"}, {"X-Api-Key", "k"}, {"X-CSRF-Token", "c"}, {"Sec-CSRF-Token", "sc"},
		{"X-User-Id", "5"}, {"X-Custom", accessJWT("alice", "c2ln")}, {"User-Agent", "ua"}, {"Accept", "*/*"}, {"referer", "https://a.test/"}, {"Sec-Fetch-User", "?1"}, {"Sec-Fetch-Site", "same-origin"}, {"Sec-CH-UA", `"Chromium"`},
		{"Content-Length", "4"}, {"Transfer-Encoding", "chunked"}, {"If-None-Match", "x"}, {"Range", "bytes=0-1"},
		{"X-HTTP-Method-Override", "DELETE"}, {"X-Forwarded-Host", "b.test"}, {"Referer", "https://a.test/?t=1"}, {":authority", "a.test"}, {"X-Empty", " "},
	})
	names := func(hs []HARHeader) string {
		var out []string
		for _, h := range hs {
			out = append(out, h.Name)
		}
		return strings.Join(out, " ")
	}
	if got := names(credentials); got != "Cookie authorization X-Api-Key X-CSRF-Token Sec-CSRF-Token X-User-Id X-Custom" {
		t.Errorf("credentials = %s", got)
	}
	if got := names(carried); got != "User-Agent Accept referer Sec-Fetch-User Sec-Fetch-Site Sec-CH-UA" {
		t.Errorf("carried = %s", got)
	}
}

func TestSameAccessAccount(t *testing.T) {
	alice := []HARHeader{{"Authorization", "Bearer " + accessJWT("alice", "c2lnMQ")}}
	if !SameAccessAccount(alice, []HARHeader{{"Cookie", "a=1; jwt=" + accessJWT("alice", "c2lnMg")}}) {
		t.Error("a renewed token of one subject is another account")
	}
	if SameAccessAccount(alice, []HARHeader{{"Authorization", "Bearer " + accessJWT("bob", "c2lnMQ")}}) {
		t.Error("two subjects are one account")
	}
	if !SameAccessAccount([]HARHeader{{"Cookie", "s=1"}, {"X-Key", "2"}}, []HARHeader{{"x-key", "2"}, {"cookie", "s=1"}}) {
		t.Error("the same values are two accounts")
	}
	if !SameAccessAccount([]HARHeader{{"Cookie", "a=1; b=2"}}, []HARHeader{{"cookie", "b=2;a=1;"}}) {
		t.Error("the order of the cookies makes another account")
	}
	if SameAccessAccount([]HARHeader{{"Cookie", "a=1; b=2"}}, []HARHeader{{"Cookie", "a=1; b=3"}}) {
		t.Error("two cookie values are one account")
	}
	if SameAccessAccount(nil, alice) {
		t.Error("anonymous is an account")
	}
	pctAlice1 := strings.ReplaceAll(accessJWT("alice", "c2lnMQ"), ".", "%2E")
	pctAlice2 := strings.ReplaceAll(accessJWT("alice", "c2lnMg"), ".", "%2E")
	dblPctAlice2 := strings.ReplaceAll(accessJWT("alice", "c2lnMg"), ".", "%252E")
	pctBob := strings.ReplaceAll(accessJWT("bob", "c2lnMQ"), ".", "%2E")
	if !SameAccessAccount([]HARHeader{{"X-Custom", pctAlice1}}, []HARHeader{{"X-Custom", pctAlice2}}) {
		t.Error("percent-encoded JWTs of one subject in X-Custom are another account")
	}
	if !SameAccessAccount([]HARHeader{{"X-Custom", pctAlice1}}, []HARHeader{{"X-Custom", dblPctAlice2}}) {
		t.Error("double-percent-encoded JWT of one subject in X-Custom is another account")
	}
	if SameAccessAccount([]HARHeader{{"X-Custom", pctAlice1}}, []HARHeader{{"X-Custom", pctBob}}) {
		t.Error("percent-encoded JWTs of two subjects in X-Custom are one account")
	}
}

func TestAccessReplayRefusal(t *testing.T) {
	owner := []HARHeader{{"Cookie", "sid=0123456789abcdef; theme=dark"}}
	form := []HARHeader{{"Content-Type", "application/x-www-form-urlencoded"}}
	jsonType := []HARHeader{{"Content-Type", "application/json"}}
	for _, c := range []struct {
		name, method, url string
		headers           []HARHeader
		body, refusal     string
		mutates           bool
	}{
		{"read", "GET", "https://a.test/api/orders/7?keyword=lamp&author=x&start=0&sort=design", nil, "", "", false},
		{"action word in a search", "GET", "https://a.test/orders?q=delete&status=start", nil, "", "", false},
		{"own host", "GET", "https://a.test/x", []HARHeader{{"Host", "A.test:443"}}, "", "", false},
		{"other host", "GET", "https://a.test/x", []HARHeader{{"Host", "b.test"}}, "", "other_host_header", false},
		{"post", "POST", "https://a.test/api/orders", jsonType, `{"qty":1}`, "", true},
		{"patch", "PATCH", "https://a.test/api/orders/7", jsonType, `{"qty":1}`, "", true},
		{"get that deletes", "GET", "https://a.test/orders/7/delete", nil, "", "", true},
		{"camel case", "GET", "https://a.test/deleteOrder?id=7", nil, "", "", true},
		{"action parameter", "GET", "https://a.test/orders?action=remove&id=7", nil, "", "", true},
		{"method parameter", "GET", "https://a.test/orders?_method=DELETE", nil, "", "", true},
		{"bare parameter", "GET", "https://a.test/orders?delete=7", nil, "", "", true},
		{"method header", "GET", "https://a.test/orders/7", []HARHeader{{"x-http-method-override", "PUT"}}, "", "method_override", false},
		{"preflight", "OPTIONS", "https://a.test/orders/7", []HARHeader{{"Access-Control-Request-Method", "PUT"}}, "", "", false},
		{"logout", "POST", "https://a.test/user/logout", nil, "", "logout_route", false},
		{"logout action", "GET", "https://a.test/index?do=logout", nil, "", "logout_route", false},
		{"logout parameter", "GET", "https://a.test/?logout=1", nil, "", "logout_route", false},
		{"trace", "TRACE", "https://a.test/", nil, "", "unsupported_method", false},
		{"token in url", "GET", "https://a.test/x?access_token=zzz", nil, "", "credential_in_url", false},
		{"jwt in path", "GET", "https://a.test/x/" + accessJWT("a", "c2ln"), nil, "", "credential_in_url", false},
		{"cookie value in url", "GET", "https://a.test/x?q=0123456789abcdef", nil, "", "credential_in_url", false},
		{"userinfo", "GET", "https://u:p@a.test/x", nil, "", "credential_in_url", false},
		{"password in form", "POST", "https://a.test/x", form, "name=a&password=b", "credential_in_body", true},
		{"csrf in json", "POST", "https://a.test/x", jsonType, `{"a":{"csrfToken":"b"}}`, "credential_in_body", true},
		{"multipart", "POST", "https://a.test/x", nil, "--b\r\nContent-Disposition: form-data; name=\"csrf_token\"\r\n\r\nx\r\n--b--", "credential_in_body", true},
		{"cookie value in body", "POST", "https://a.test/x", nil, "<v>0123456789abcdef</v>", "credential_in_body", true},
	} {
		refusal, mutates := AccessReplayRefusal(AccessExchange{Method: c.method, URL: c.url, Headers: c.headers, Body: []byte(c.body)}, owner)
		if refusal != c.refusal || mutates != c.mutates {
			t.Errorf("%s: %q %v, want %q %v", c.name, refusal, mutates, c.refusal, c.mutates)
		}
	}
}

func TestParseAccessCookies(t *testing.T) {
	got := parseAccessCookies([]HARHeader{
		{Name: "Accept", Value: "application/json"},
		{Name: "Cookie", Value: " sid=alice-123 ; XSRF-TOKEN=abc+def== ; malformed ; =novalue ; trailing=1; "},
		{Name: "cookie", Value: "csrftoken=tok-99999999"},
	})
	want := []HARHeader{
		{Name: "sid", Value: "alice-123"},
		{Name: "XSRF-TOKEN", Value: "abc+def=="},
		{Name: "trailing", Value: "1"},
		{Name: "csrftoken", Value: "tok-99999999"},
	}
	if !slices.Equal(got, want) {
		t.Errorf("parseAccessCookies = %+v, want %+v", got, want)
	}
}

func TestAccessCookieSwaps(t *testing.T) {
	owner := []HARHeader{
		{Name: "Cookie", Value: "theme=dark; same=sameval12345; onlyowner=onlyowner1234; XSRF-TOKEN=tok%2Balice%3D1234; csrftoken=short12345678; bad=%ZZbadtoken12"},
	}
	target := []HARHeader{
		{Name: "Cookie", Value: "theme=light; same=sameval12345; XSRF-TOKEN=tok%2Bbob%3D9999; csrftoken=targetval9999; bad=%ZZtargetval9"},
	}
	swaps := AccessCookieSwaps(owner, target)
	if len(swaps) == 0 {
		t.Fatal("expected non-empty cookie swaps")
	}
	// Longest From first so substring replacement never partially collides.
	for i := 1; i < len(swaps); i++ {
		if len(swaps[i-1].From) < len(swaps[i].From) {
			t.Errorf("swaps not sorted longest-first at %d: %+v", i, swaps)
		}
	}
	byFrom := map[string]AccessCookieSwap{}
	for _, sw := range swaps {
		byFrom[sw.From] = sw
	}
	for from, wantTo := range map[string]string{
		"tok%252Balice%253D1234": "tok%252Bbob%253D9999",
		"tok%2Balice%3D1234":     "tok%2Bbob%3D9999",
		"tok+alice=1234":         "tok+bob=9999",
		"short12345678":          "targetval9999",
		"%ZZbadtoken12":          "%ZZtargetval9",
	} {
		if sw, ok := byFrom[from]; !ok || sw.To != wantTo {
			t.Errorf("swap[%q] = %+v (ok=%v), want To=%q", from, sw, ok, wantTo)
		}
	}
	for _, excluded := range []string{"dark", "sameval12345", "onlyowner1234"} {
		if _, ok := byFrom[excluded]; ok {
			t.Errorf("unexpected swap for %q", excluded)
		}
	}
}

func TestAnalyzeAndApplyAccessCookieCSRF(t *testing.T) {
	t.Run("header raw and decoded forms", func(t *testing.T) {
		owner := []HARHeader{
			{Name: "Cookie", Value: "sid=sess-alice-9f8e7d6c5b4a; XSRF-TOKEN=eyJpdiI6IkFCQyJ9%3D; csrftoken=django-alice-12345678"},
			{Name: "X-XSRF-TOKEN", Value: "eyJpdiI6IkFCQyJ9="},
			{Name: "X-CSRFToken", Value: "django-alice-12345678"},
		}
		x := AccessExchange{
			Method: "POST",
			URL:    "https://a.test/api/orders/1001/cancel",
			Headers: append(slices.Clone(owner),
				HARHeader{Name: "Content-Type", Value: "application/json"},
			),
			Body: []byte(`{"reason":"dup"}`),
		}
		csrf := AnalyzeAccessCookieCSRF(x, owner)
		if !csrf.HasCSRF() || len(csrf.Headers) != 2 || len(csrf.Bodies) != 0 {
			t.Fatalf("csrf = %+v", csrf)
		}
		carried := []HARHeader{{Name: "Content-Type", Value: "application/json"}}
		// Anon: no CSRF headers attached, body unchanged.
		extra, body, ok := ApplyAccessCookieCSRF(csrf, carried, nil, x.Body)
		if !ok || len(extra) != 0 || string(body) != string(x.Body) {
			t.Errorf("anon: extra=%+v body=%q ok=%v", extra, body, ok)
		}
		// Bob has cookies only (from a GET): both headers synthesized in matching encoding form.
		bob := []HARHeader{{Name: "Cookie", Value: "sid=sess-bob-1a2b3c4d5e6f; XSRF-TOKEN=eyJpdiI6IkRZRiJ9%3D; csrftoken=django-bob-87654321"}}
		extra, body, ok = ApplyAccessCookieCSRF(csrf, carried, bob, x.Body)
		wantExtra := []HARHeader{
			{Name: "X-XSRF-TOKEN", Value: "eyJpdiI6IkRZRiJ9="},
			{Name: "X-CSRFToken", Value: "django-bob-87654321"},
		}
		if !ok || !slices.Equal(extra, wantExtra) || string(body) != string(x.Body) {
			t.Errorf("bob: extra=%+v (want %+v) body=%q ok=%v", extra, wantExtra, body, ok)
		}
		// Target already includes x-xsrf-token (case-insensitive): only missing header synthesized.
		bobWithHdr := append(slices.Clone(bob), HARHeader{Name: "x-xsrf-token", Value: "eyJpdiI6IkRZRiJ9="})
		extra, _, ok = ApplyAccessCookieCSRF(csrf, carried, bobWithHdr, x.Body)
		if !ok || !slices.Equal(extra, []HARHeader{{Name: "X-CSRFToken", Value: "django-bob-87654321"}}) {
			t.Errorf("bob with existing header: extra=%+v ok=%v", extra, ok)
		}
		// Charlie lacks XSRF-TOKEN cookie: fails closed without leaking owner's token.
		charlie := []HARHeader{{Name: "Cookie", Value: "sid=sess-charlie-00000000; csrftoken=django-charlie-0000"}}
		extra, body, ok = ApplyAccessCookieCSRF(csrf, carried, charlie, x.Body)
		if ok || len(extra) != 0 || len(body) != 0 {
			t.Errorf("charlie missing cookie: extra=%+v body=%q ok=%v", extra, body, ok)
		}
		// Charlie has X-XSRF-TOKEN header already but lacks the backing XSRF-TOKEN cookie:
		// must fail closed rather than accepting the header without its cookie.
		charlieWithHdr := append(slices.Clone(charlie), HARHeader{Name: "X-XSRF-TOKEN", Value: "stale-token-1234"})
		extra, body, ok = ApplyAccessCookieCSRF(csrf, carried, charlieWithHdr, x.Body)
		if ok || len(extra) != 0 || len(body) != 0 {
			t.Errorf("charlie with header but missing cookie: extra=%+v body=%q ok=%v", extra, body, ok)
		}
	})

	t.Run("form body swap and anon stripping", func(t *testing.T) {
		owner := []HARHeader{{Name: "Cookie", Value: "sid=sess-alice-9f8e7d6c5b4a; csrftoken=tok+alice/1=="}}
		carried := []HARHeader{{Name: "Content-Type", Value: "application/x-www-form-urlencoded"}}
		x := AccessExchange{
			Method:  "POST",
			URL:     "https://a.test/api/orders/1001/cancel",
			Headers: slices.Concat(owner, carried),
			Body:    []byte("order_id=1001&_csrf=tok%2Balice%2F1%3D%3D&reason=dup"),
		}
		if refusal, mutates := AccessReplayRefusal(x, owner); refusal != "" || !mutates {
			t.Fatalf("AccessReplayRefusal = %q %v, want allowed mutation", refusal, mutates)
		}
		csrf := AnalyzeAccessCookieCSRF(x, owner)
		if len(csrf.Bodies) != 1 || csrf.Bodies[0].CookieName != "csrftoken" {
			t.Fatalf("csrf = %+v", csrf)
		}
		// Anon: owner CSRF value blanked.
		extra, body, ok := ApplyAccessCookieCSRF(csrf, carried, nil, x.Body)
		if !ok || len(extra) != 0 || string(body) != "order_id=1001&_csrf=&reason=dup" {
			t.Errorf("anon: extra=%+v body=%q ok=%v", extra, body, ok)
		}
		// Bob: swapped preserving URL encoding.
		bob := []HARHeader{{Name: "Cookie", Value: "sid=sess-bob-1a2b3c4d5e6f; csrftoken=tok+bob/99=="}}
		extra, body, ok = ApplyAccessCookieCSRF(csrf, carried, bob, x.Body)
		if !ok || len(extra) != 0 || string(body) != "order_id=1001&_csrf=tok%2Bbob%2F99%3D%3D&reason=dup" {
			t.Errorf("bob: extra=%+v body=%q ok=%v", extra, body, ok)
		}
		// Charlie without csrftoken cookie: refused via ok=false.
		charlie := []HARHeader{{Name: "Cookie", Value: "sid=sess-charlie-00000000"}}
		if _, _, ok := ApplyAccessCookieCSRF(csrf, carried, charlie, x.Body); ok {
			t.Error("expected ok=false when target lacks body CSRF cookie")
		}
	})

	t.Run("json body plus header swap", func(t *testing.T) {
		owner := []HARHeader{
			{Name: "Cookie", Value: "sid=sess-alice-9f8e7d6c5b4a; XSRF-TOKEN=alice-token%2B1%3D"},
			{Name: "X-XSRF-TOKEN", Value: "alice-token+1="},
		}
		carried := []HARHeader{{Name: "Content-Type", Value: "application/json"}}
		x := AccessExchange{
			Method:  "POST",
			URL:     "https://a.test/api/orders/1001/cancel",
			Headers: slices.Concat(owner, carried),
			Body:    []byte(`{"order_id":1001,"csrf_token":"alice-token+1="}`),
		}
		if refusal, mutates := AccessReplayRefusal(x, owner); refusal != "" || !mutates {
			t.Fatalf("AccessReplayRefusal = %q %v, want allowed mutation", refusal, mutates)
		}
		csrf := AnalyzeAccessCookieCSRF(x, owner)
		if len(csrf.Headers) != 1 || len(csrf.Bodies) != 1 {
			t.Fatalf("csrf = %+v", csrf)
		}
		extra, body, ok := ApplyAccessCookieCSRF(csrf, carried, nil, x.Body)
		if !ok || len(extra) != 0 || string(body) != `{"order_id":1001,"csrf_token":""}` {
			t.Errorf("anon: extra=%+v body=%q ok=%v", extra, body, ok)
		}
		bob := []HARHeader{{Name: "Cookie", Value: "sid=sess-bob-1a2b3c4d5e6f; XSRF-TOKEN=bob-token%2B99%3D"}}
		extra, body, ok = ApplyAccessCookieCSRF(csrf, carried, bob, x.Body)
		if !ok || !slices.Equal(extra, []HARHeader{{Name: "X-XSRF-TOKEN", Value: "bob-token+99="}}) ||
			string(body) != `{"order_id":1001,"csrf_token":"bob-token+99="}` {
			t.Errorf("bob: extra=%+v body=%q ok=%v", extra, body, ok)
		}
	})

	t.Run("form body URL-encodes target even when owner cookie has percent", func(t *testing.T) {
		carried := []HARHeader{{Name: "Content-Type", Value: "application/x-www-form-urlencoded"}}
		// Case 1: owner cookie has %20/%3D and form carries its decoded form; target cookie contains raw '&' and '='.
		owner := []HARHeader{{Name: "Cookie", Value: "sid=sess-alice-9f8e7d6c5b4a; XSRF-TOKEN=alice%20token%3D1"}}
		x := AccessExchange{
			Method:  "POST",
			URL:     "https://a.test/api/orders/1001/cancel",
			Headers: slices.Concat(owner, carried),
			Body:    []byte("order_id=1001&_csrf=alice%20token%3D1&extra=ok"),
		}
		if refusal, mutates := AccessReplayRefusal(x, owner); refusal != "" || !mutates {
			t.Fatalf("AccessReplayRefusal = %q %v, want allowed", refusal, mutates)
		}
		csrf := AnalyzeAccessCookieCSRF(x, owner)
		bob := []HARHeader{{Name: "Cookie", Value: "sid=sess-bob-1a2b3c4d5e6f; XSRF-TOKEN=bob&token=123"}}
		_, body, ok := ApplyAccessCookieCSRF(csrf, carried, bob, x.Body)
		if !ok || string(body) != "order_id=1001&_csrf=bob%26token%3D123&extra=ok" {
			t.Fatalf("bob form swap: body=%q ok=%v", body, ok)
		}
		vals, err := url.ParseQuery(string(body))
		if err != nil || len(vals) != 3 || vals.Get("_csrf") != "bob&token=123" || vals.Get("extra") != "ok" {
			t.Errorf("parsed form = %v (err=%v)", vals, err)
		}

		// Case 2: owner cookie has %2B and form carries raw cookie double-encoded; target cookie has both %20 and raw '&'.
		ownerRaw := []HARHeader{{Name: "Cookie", Value: "sid=sess-alice-9f8e7d6c5b4a; XSRF-TOKEN=alice%2Btoken1234"}}
		xRaw := AccessExchange{
			Method:  "POST",
			URL:     "https://a.test/api/orders/1001/cancel",
			Headers: slices.Concat(ownerRaw, carried),
			Body:    []byte("order_id=1001&_csrf=alice%252Btoken1234&extra=ok"),
		}
		if refusal, mutates := AccessReplayRefusal(xRaw, ownerRaw); refusal != "" || !mutates {
			t.Fatalf("AccessReplayRefusal raw = %q %v, want allowed", refusal, mutates)
		}
		csrfRaw := AnalyzeAccessCookieCSRF(xRaw, ownerRaw)
		bobRaw := []HARHeader{{Name: "Cookie", Value: "sid=sess-bob-1a2b3c4d5e6f; XSRF-TOKEN=bob%20&token123"}}
		_, body, ok = ApplyAccessCookieCSRF(csrfRaw, carried, bobRaw, xRaw.Body)
		if !ok || string(body) != "order_id=1001&_csrf=bob%2520%26token123&extra=ok" {
			t.Fatalf("bob raw form swap: body=%q ok=%v", body, ok)
		}
		vals, err = url.ParseQuery(string(body))
		if err != nil || len(vals) != 3 || vals.Get("_csrf") != "bob%20&token123" || vals.Get("extra") != "ok" {
			t.Errorf("parsed raw form = %v (err=%v)", vals, err)
		}
	})

	t.Run("json body escapes quotes, backslashes, and control chars", func(t *testing.T) {
		owner := []HARHeader{{Name: "Cookie", Value: "sid=sess-alice-9f8e7d6c5b4a; XSRF-TOKEN=alice%2Btoken123"}}
		carried := []HARHeader{{Name: "Content-Type", Value: "application/json"}}
		x := AccessExchange{
			Method:  "POST",
			URL:     "https://a.test/api/orders/1001/cancel",
			Headers: slices.Concat(owner, carried),
			Body:    []byte(`{"order_id":1001,"_csrf":"alice+token123"}`),
		}
		if refusal, _ := AccessReplayRefusal(x, owner); refusal != "" {
			t.Fatalf("AccessReplayRefusal = %q, want allowed", refusal)
		}
		csrf := AnalyzeAccessCookieCSRF(x, owner)

		bob := []HARHeader{{Name: "Cookie", Value: "sid=sess-bob-1a2b3c4d5e6f; XSRF-TOKEN=bob%22token%5C123"}}
		_, body, ok := ApplyAccessCookieCSRF(csrf, carried, bob, x.Body)
		if !ok || string(body) != `{"order_id":1001,"_csrf":"bob\"token\\123"}` {
			t.Fatalf("bob json escape: body=%q ok=%v", body, ok)
		}
		var parsed struct {
			OrderID int    `json:"order_id"`
			CSRF    string `json:"_csrf"`
		}
		if err := json.Unmarshal(body, &parsed); err != nil || parsed.OrderID != 1001 || parsed.CSRF != `bob"token\123` {
			t.Errorf("unmarshaled bob json = %+v (err=%v)", parsed, err)
		}

		eve := []HARHeader{{Name: "Cookie", Value: "sid=sess-eve-1a2b3c4d5e6f; XSRF-TOKEN=eve%0Atoken%2299"}}
		_, body, ok = ApplyAccessCookieCSRF(csrf, carried, eve, x.Body)
		if !ok || !json.Valid(body) {
			t.Fatalf("eve json escape: body=%q ok=%v valid=%v", body, ok, json.Valid(body))
		}
		if err := json.Unmarshal(body, &parsed); err != nil || parsed.CSRF != "eve\ntoken\"99" {
			t.Errorf("unmarshaled eve json = %+v (err=%v)", parsed, err)
		}
	})

	t.Run("multipart quoted-printable body swap and control", func(t *testing.T) {
		carried := []HARHeader{{Name: "Content-Type", Value: "multipart/form-data; boundary=b"}}
		readParts := func(t *testing.T, body []byte) map[string]string {
			t.Helper()
			mr := multipart.NewReader(bytes.NewReader(body), "b")
			out := map[string]string{}
			for {
				p, err := mr.NextPart()
				if err == io.EOF {
					return out
				}
				if err != nil {
					t.Fatalf("multipart NextPart: %v (body=%q)", err, body)
				}
				b, err := io.ReadAll(p)
				_ = p.Close()
				if err != nil {
					t.Fatalf("read part: %v", err)
				}
				out[p.FormName()] = string(b)
			}
		}

		// Case 1: raw (=3D) and decoded (=) spellings differ under quoted-printable.
		ownerDiff := []HARHeader{{Name: "Cookie", Value: "sid=sess-alice-9f8e7d6c5b4a; XSRF-TOKEN=alice-token=1234"}}
		bodyDiff := []byte("--b\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\nhello\r\n--b\r\nContent-Disposition: form-data; name=\"csrf_token\"\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\nalice-token=3D1234\r\n--b--")
		xDiff := AccessExchange{Method: "POST", URL: "https://a.test/x", Headers: slices.Concat(ownerDiff, carried), Body: bodyDiff}
		if refusal, _ := AccessReplayRefusal(xDiff, ownerDiff); refusal != "" {
			t.Fatalf("quoted-printable diff refusal = %q, want allowed", refusal)
		}
		csrfDiff := AnalyzeAccessCookieCSRF(xDiff, ownerDiff)
		if len(csrfDiff.Bodies) != 1 {
			t.Fatalf("csrfDiff = %+v", csrfDiff)
		}
		_, anonBody, ok := ApplyAccessCookieCSRF(csrfDiff, carried, nil, bodyDiff)
		if !ok || strings.Contains(string(anonBody), "alice-token") {
			t.Fatalf("anon quoted-printable: body=%q ok=%v", anonBody, ok)
		}
		if parts := readParts(t, anonBody); parts["title"] != "hello" || parts["csrf_token"] != "" {
			t.Errorf("anon parts = %v", parts)
		}
		bobDiff := []HARHeader{{Name: "Cookie", Value: "sid=sess-bob-1a2b3c4d5e6f; XSRF-TOKEN=bob-token=9999"}}
		_, bobBody, ok := ApplyAccessCookieCSRF(csrfDiff, carried, bobDiff, bodyDiff)
		if !ok || !strings.Contains(string(bobBody), "bob-token=3D9999") || strings.Contains(string(bobBody), "bob-token=9999") {
			t.Fatalf("bob quoted-printable raw body=%q ok=%v", bobBody, ok)
		}
		if parts := readParts(t, bobBody); parts["title"] != "hello" || parts["csrf_token"] != "bob-token=9999" {
			t.Errorf("bob parts = %v", parts)
		}

		// Case 2: control where raw and decoded spellings match under quoted-printable.
		ownerSame := []HARHeader{{Name: "Cookie", Value: "sid=sess-alice-9f8e7d6c5b4a; XSRF-TOKEN=alice-token-1234"}}
		bodySame := []byte("--b\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\nhello\r\n--b\r\nContent-Disposition: form-data; name=\"csrf_token\"\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\nalice-token-1234\r\n--b--")
		xSame := AccessExchange{Method: "POST", URL: "https://a.test/x", Headers: slices.Concat(ownerSame, carried), Body: bodySame}
		if refusal, _ := AccessReplayRefusal(xSame, ownerSame); refusal != "" {
			t.Fatalf("quoted-printable same refusal = %q, want allowed", refusal)
		}
		csrfSame := AnalyzeAccessCookieCSRF(xSame, ownerSame)
		bobSame := []HARHeader{{Name: "Cookie", Value: "sid=sess-bob-1a2b3c4d5e6f; XSRF-TOKEN=bob-token-9999"}}
		_, bobSameBody, ok := ApplyAccessCookieCSRF(csrfSame, carried, bobSame, bodySame)
		if !ok || !strings.Contains(string(bobSameBody), "bob-token-9999") {
			t.Fatalf("bob control same body=%q ok=%v", bobSameBody, ok)
		}
		if parts := readParts(t, bobSameBody); parts["title"] != "hello" || parts["csrf_token"] != "bob-token-9999" {
			t.Errorf("bob control same parts = %v", parts)
		}
		// Plain unreserved owner value cannot distinguish raw vs URL-encoded for bobDiff ('='); fails closed.
		if _, _, ok := ApplyAccessCookieCSRF(csrfSame, carried, bobDiff, bodySame); ok {
			t.Errorf("expected ok=false for ambiguous raw vs query-encoded target '='")
		}
		// When owner QP spelling matches raw==decoded without URL-encoding (contains '/'),
		// a target with '=' is unambiguous and still gets quoted-printable encoded.
		ownerSameSlash := []HARHeader{{Name: "Cookie", Value: "sid=sess-alice-9f8e7d6c5b4a; XSRF-TOKEN=alice-token/1234"}}
		bodySameSlash := []byte("--b\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\nhello\r\n--b\r\nContent-Disposition: form-data; name=\"csrf_token\"\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\nalice-token/1234\r\n--b--")
		xSameSlash := AccessExchange{Method: "POST", URL: "https://a.test/x", Headers: slices.Concat(ownerSameSlash, carried), Body: bodySameSlash}
		if refusal, _ := AccessReplayRefusal(xSameSlash, ownerSameSlash); refusal != "" {
			t.Fatalf("quoted-printable same slash refusal = %q, want allowed", refusal)
		}
		csrfSameSlash := AnalyzeAccessCookieCSRF(xSameSlash, ownerSameSlash)
		_, bobEqBody, ok := ApplyAccessCookieCSRF(csrfSameSlash, carried, bobDiff, bodySameSlash)
		if !ok || !strings.Contains(string(bobEqBody), "bob-token=3D9999") {
			t.Fatalf("bob control eq body=%q ok=%v", bobEqBody, ok)
		}
		if parts := readParts(t, bobEqBody); parts["title"] != "hello" || parts["csrf_token"] != "bob-token=9999" {
			t.Errorf("bob control eq parts = %v", parts)
		}

		// Case 3: without quoted-printable CTE, =3D does not match '=' and is refused.
		bodyRaw := []byte("--b\r\nContent-Disposition: form-data; name=\"csrf_token\"\r\n\r\nalice-token=3D1234\r\n--b--")
		xRaw := AccessExchange{Method: "POST", URL: "https://a.test/x", Headers: slices.Concat(ownerDiff, carried), Body: bodyRaw}
		if refusal, _ := AccessReplayRefusal(xRaw, ownerDiff); refusal != "credential_in_body" {
			t.Errorf("non-qp =3D refusal = %q, want credential_in_body", refusal)
		}

		// Case 4: quoted-printable preserves LF, CR, and CRLF bytes via Binary=true.
		ownerDec := []HARHeader{{Name: "Cookie", Value: "sid=sess-alice-9f8e7d6c5b4a; XSRF-TOKEN=alice-token%3D1234"}}
		xDec := AccessExchange{Method: "POST", URL: "https://a.test/x", Headers: slices.Concat(ownerDec, carried), Body: bodyDiff}
		if refusal, _ := AccessReplayRefusal(xDec, ownerDec); refusal != "" {
			t.Fatalf("quoted-printable decoded refusal = %q, want allowed", refusal)
		}
		csrfDec := AnalyzeAccessCookieCSRF(xDec, ownerDec)
		for _, tc := range []struct {
			name, cookieVal, wantRaw, wantDecoded string
		}{
			{"LF", "bob%0Atoken-1234", "bob=0Atoken-1234", "bob\ntoken-1234"},
			{"CR", "bob%0Dtoken-1234", "bob=0Dtoken-1234", "bob\rtoken-1234"},
			{"CRLF", "bob%0D%0Atoken-1234", "bob=0D=0Atoken-1234", "bob\r\ntoken-1234"},
		} {
			target := []HARHeader{{Name: "Cookie", Value: "sid=sess-bob-1a2b3c4d5e6f; XSRF-TOKEN=" + tc.cookieVal}}
			_, swapped, ok := ApplyAccessCookieCSRF(csrfDec, carried, target, bodyDiff)
			if !ok || !strings.Contains(string(swapped), tc.wantRaw) {
				t.Fatalf("qp %s: swapped=%q ok=%v, want substring %q", tc.name, swapped, ok, tc.wantRaw)
			}
			if parts := readParts(t, swapped); parts["title"] != "hello" || parts["csrf_token"] != tc.wantDecoded {
				t.Errorf("qp %s decoded csrf_token = %q, want %q", tc.name, parts["csrf_token"], tc.wantDecoded)
			}
		}
	})

	t.Run("quoted CSRF cookies unquoted for headers, json, and form", func(t *testing.T) {
		owner := []HARHeader{
			{Name: "Cookie", Value: `sid=sess-alice-9f8e7d6c5b4a; XSRF-TOKEN="alice-token-1234"`},
			{Name: "X-XSRF-TOKEN", Value: "alice-token-1234"},
		}
		bob := []HARHeader{{Name: "Cookie", Value: `sid=sess-bob-1a2b3c4d5e6f; XSRF-TOKEN="bob-token-1234"`}}
		emptyQuoted := []HARHeader{{Name: "Cookie", Value: `sid=sess-charlie-00000000; XSRF-TOKEN=""`}}

		// JSON body + header.
		jsonCarried := []HARHeader{{Name: "Content-Type", Value: "application/json"}}
		xJSON := AccessExchange{
			Method:  "POST",
			URL:     "https://a.test/api/orders/1001/cancel",
			Headers: slices.Concat(owner, jsonCarried),
			Body:    []byte(`{"order_id":1001,"_csrf":"alice-token-1234"}`),
		}
		if refusal, mutates := AccessReplayRefusal(xJSON, owner); refusal != "" || !mutates {
			t.Fatalf("quoted json refusal = %q %v, want allowed mutation", refusal, mutates)
		}
		csrfJSON := AnalyzeAccessCookieCSRF(xJSON, owner)
		if len(csrfJSON.Headers) != 1 || len(csrfJSON.Bodies) != 1 || csrfJSON.Bodies[0].OwnerValue != "alice-token-1234" {
			t.Fatalf("csrfJSON = %+v", csrfJSON)
		}
		extra, body, ok := ApplyAccessCookieCSRF(csrfJSON, jsonCarried, bob, xJSON.Body)
		if !ok || !slices.Equal(extra, []HARHeader{{Name: "X-XSRF-TOKEN", Value: "bob-token-1234"}}) ||
			string(body) != `{"order_id":1001,"_csrf":"bob-token-1234"}` {
			t.Errorf("quoted bob json: extra=%+v body=%q ok=%v", extra, body, ok)
		}
		if _, _, ok := ApplyAccessCookieCSRF(csrfJSON, jsonCarried, emptyQuoted, xJSON.Body); ok {
			t.Error("expected ok=false for empty quoted target CSRF cookie")
		}

		// Form body + header.
		formCarried := []HARHeader{{Name: "Content-Type", Value: "application/x-www-form-urlencoded"}}
		xForm := AccessExchange{
			Method:  "POST",
			URL:     "https://a.test/api/orders/1001/cancel",
			Headers: slices.Concat(owner, formCarried),
			Body:    []byte("order_id=1001&_csrf=alice-token-1234"),
		}
		if refusal, mutates := AccessReplayRefusal(xForm, owner); refusal != "" || !mutates {
			t.Fatalf("quoted form refusal = %q %v, want allowed mutation", refusal, mutates)
		}
		csrfForm := AnalyzeAccessCookieCSRF(xForm, owner)
		extra, body, ok = ApplyAccessCookieCSRF(csrfForm, formCarried, bob, xForm.Body)
		if !ok || !slices.Equal(extra, []HARHeader{{Name: "X-XSRF-TOKEN", Value: "bob-token-1234"}}) ||
			string(body) != "order_id=1001&_csrf=bob-token-1234" {
			t.Errorf("quoted bob form: extra=%+v body=%q ok=%v", extra, body, ok)
		}
	})

	t.Run("repeated CSRF spans deduplicated without quadratic slowdown", func(t *testing.T) {
		const count = 4000
		owner := []HARHeader{{Name: "Cookie", Value: "sid=sess-alice-9f8e7d6c5b4a; XSRF-TOKEN=csrf-alice-12345678"}}
		bob := []HARHeader{{Name: "Cookie", Value: "sid=sess-bob-1a2b3c4d5e6f; XSRF-TOKEN=csrf-bob-9988776655"}}
		carried := []HARHeader{{Name: "Content-Type", Value: "application/json"}}
		var sb strings.Builder
		sb.Grow(count*32 + 2)
		sb.WriteByte('[')
		for i := range count {
			if i > 0 {
				sb.WriteByte(',')
			}
			sb.WriteString(`{"_csrf":"csrf-alice-12345678"}`)
		}
		sb.WriteByte(']')
		x := AccessExchange{
			Method:  "POST",
			URL:     "https://a.test/api/bulk",
			Headers: slices.Concat(owner, carried),
			Body:    []byte(sb.String()),
		}
		start := time.Now()
		if refusal, mutates := AccessReplayRefusal(x, owner); refusal != "" || !mutates {
			t.Fatalf("repeated spans refusal = %q %v, want allowed mutation", refusal, mutates)
		}
		csrf := AnalyzeAccessCookieCSRF(x, owner)
		if len(csrf.Bodies) != 1 || len(csrf.bodySpans) != count {
			t.Fatalf("bodies=%d spans=%d, want 1 and %d", len(csrf.Bodies), len(csrf.bodySpans), count)
		}
		_, swapped, ok := ApplyAccessCookieCSRF(csrf, carried, bob, x.Body)
		if !ok {
			t.Fatal("ApplyAccessCookieCSRF failed on repeated spans")
		}
		if elapsed := time.Since(start); elapsed > 5*time.Second {
			t.Errorf("repeated CSRF spans took %v, expected linear runtime", elapsed)
		}
		var parsed []struct {
			CSRF string `json:"_csrf"`
		}
		if err := json.Unmarshal(swapped, &parsed); err != nil || len(parsed) != count {
			t.Fatalf("unmarshal swapped: len=%d err=%v", len(parsed), err)
		}
		if parsed[0].CSRF != "csrf-bob-9988776655" || parsed[count-1].CSRF != "csrf-bob-9988776655" ||
			strings.Contains(string(swapped), "csrf-alice-12345678") {
			t.Errorf("unexpected swapped tokens: first=%q last=%q", parsed[0].CSRF, parsed[count-1].CSRF)
		}
		_, anonBody, ok := ApplyAccessCookieCSRF(csrf, carried, nil, x.Body)
		if !ok || accessStrippedBodyStillHasCSRF(anonBody, csrf.bodySpans) {
			t.Fatalf("anon repeated spans: ok=%v stillHasCSRF=%v", ok, accessStrippedBodyStillHasCSRF(anonBody, csrf.bodySpans))
		}
		if !accessStrippedBodyStillHasCSRF(append(slices.Clone(anonBody), []byte("csrf-alice-12345678")...), csrf.bodySpans) {
			t.Error("expected accessStrippedBodyStillHasCSRF to detect appended remnant")
		}
	})

	t.Run("span-scoped multiple CSRF fields preserve surrounding structure", func(t *testing.T) {
		owner := []HARHeader{{Name: "Cookie", Value: "sid=sess-alice-9f8e7d6c5b4a; XSRF-TOKEN=alice-token-1234"}}
		carried := []HARHeader{{Name: "Content-Type", Value: "application/json"}}
		x := AccessExchange{
			Method:  "POST",
			URL:     "https://a.test/api/orders/1001/cancel",
			Headers: slices.Concat(owner, carried),
			Body:    []byte(`{"note": "ordinary text", "_csrf": "alice-token-1234", "meta": {"csrf_token": "alice-token-1234"}}`),
		}
		if refusal, _ := AccessReplayRefusal(x, owner); refusal != "" {
			t.Fatalf("AccessReplayRefusal = %q, want allowed", refusal)
		}
		csrf := AnalyzeAccessCookieCSRF(x, owner)
		_, anonBody, ok := ApplyAccessCookieCSRF(csrf, carried, nil, x.Body)
		if !ok || string(anonBody) != `{"note": "ordinary text", "_csrf": "", "meta": {"csrf_token": ""}}` {
			t.Errorf("anon multi-span: body=%q ok=%v", anonBody, ok)
		}
		bob := []HARHeader{{Name: "Cookie", Value: "sid=sess-bob-1a2b3c4d5e6f; XSRF-TOKEN=bob-token-999988"}}
		_, bobBody, ok := ApplyAccessCookieCSRF(csrf, carried, bob, x.Body)
		if !ok || string(bobBody) != `{"note": "ordinary text", "_csrf": "bob-token-999988", "meta": {"csrf_token": "bob-token-999988"}}` {
			t.Errorf("bob multi-span: body=%q ok=%v", bobBody, ok)
		}
	})

	t.Run("sec-csrf header stripped for anon and swapped for bob while sec-fetch stays carried", func(t *testing.T) {
		headers := []HARHeader{
			{Name: "Cookie", Value: "sid=sess-alice-9f8e7d6c5b4a; XSRF-TOKEN=alice-token-1234"},
			{Name: "Sec-CSRF-Token", Value: "alice-token-1234"},
			{Name: "Sec-Fetch-Site", Value: "same-origin"},
			{Name: "Sec-CH-UA", Value: `"Chromium";v="124"`},
			{Name: "Content-Type", Value: "application/json"},
		}
		owner, carried := SplitAccessHeaders(headers)
		if !hasAccessHeader(owner, "Sec-CSRF-Token") || hasAccessHeader(carried, "Sec-CSRF-Token") {
			t.Fatalf("Sec-CSRF-Token misclassified: owner=%+v carried=%+v", owner, carried)
		}
		if !hasAccessHeader(carried, "Sec-Fetch-Site") || !hasAccessHeader(carried, "Sec-CH-UA") {
			t.Fatalf("ordinary sec- headers dropped from carried: %+v", carried)
		}
		x := AccessExchange{
			Method:  "POST",
			URL:     "https://a.test/api/orders/1001/cancel",
			Headers: headers,
			Body:    []byte(`{"reason":"dup"}`),
		}
		csrf := AnalyzeAccessCookieCSRF(x, owner)
		if len(csrf.Headers) != 1 || csrf.Headers[0].HeaderName != "Sec-CSRF-Token" || csrf.Headers[0].CookieName != "XSRF-TOKEN" {
			t.Fatalf("csrf = %+v", csrf)
		}
		extra, _, ok := ApplyAccessCookieCSRF(csrf, carried, nil, x.Body)
		if !ok || len(extra) != 0 {
			t.Errorf("anon: extra=%+v ok=%v, want empty extra", extra, ok)
		}
		bob := []HARHeader{{Name: "Cookie", Value: "sid=sess-bob-1a2b3c4d5e6f; XSRF-TOKEN=bob-token-9999"}}
		extra, _, ok = ApplyAccessCookieCSRF(csrf, carried, bob, x.Body)
		if !ok || !slices.Equal(extra, []HARHeader{{Name: "Sec-CSRF-Token", Value: "bob-token-9999"}}) {
			t.Errorf("bob: extra=%+v ok=%v", extra, ok)
		}
	})

	t.Run("benign base64 multipart non-csrf part passes and swaps csrf", func(t *testing.T) {
		owner := []HARHeader{{Name: "Cookie", Value: "sid=sess/alice/123456; XSRF-TOKEN=alice-token-1234"}}
		carried := []HARHeader{{Name: "Content-Type", Value: "multipart/form-data; boundary=b"}}
		body := []byte("--b\r\nContent-Disposition: form-data; name=\"_csrf\"\r\n\r\nalice-token-1234\r\n--b\r\nContent-Disposition: form-data; name=\"note\"\r\nContent-Transfer-Encoding: base64\r\n\r\naGVsbG8=\r\n--b--")
		x := AccessExchange{Method: "POST", URL: "https://a.test/x", Headers: slices.Concat(owner, carried), Body: body}
		if refusal, _ := AccessReplayRefusal(x, owner); refusal != "" {
			t.Fatalf("benign base64 refusal = %q, want allowed", refusal)
		}
		csrf := AnalyzeAccessCookieCSRF(x, owner)
		if len(csrf.Bodies) != 1 {
			t.Fatalf("csrf = %+v", csrf)
		}
		_, anonBody, ok := ApplyAccessCookieCSRF(csrf, carried, nil, body)
		if !ok || strings.Contains(string(anonBody), "alice-token-1234") || !strings.Contains(string(anonBody), "aGVsbG8=") {
			t.Errorf("anon benign base64: body=%q ok=%v", anonBody, ok)
		}
		bob := []HARHeader{{Name: "Cookie", Value: "sid=sess/bob/999999; XSRF-TOKEN=bob-token-9999"}}
		_, bobBody, ok := ApplyAccessCookieCSRF(csrf, carried, bob, body)
		if !ok || !strings.Contains(string(bobBody), "bob-token-9999") || !strings.Contains(string(bobBody), "aGVsbG8=") {
			t.Errorf("bob benign base64: body=%q ok=%v", bobBody, ok)
		}
	})

	t.Run("percent-encoded JWT is never admitted as CSRF header while normal token passes", func(t *testing.T) {
		pctJWT := strings.ReplaceAll(accessJWT("alice", "c2ln"), ".", "%2E")
		dblPctJWT := strings.ReplaceAll(accessJWT("alice", "c2ln"), ".", "%252E")
		for _, tc := range []struct {
			name      string
			cookieVal string
			hdrVal    string
			wantHdrs  int
		}{
			{"percent-encoded JWT cookie and header", pctJWT, pctJWT, 0},
			{"percent-encoded JWT cookie and raw JWT header", pctJWT, accessJWT("alice", "c2ln"), 0},
			{"double-percent-encoded JWT cookie and header", dblPctJWT, dblPctJWT, 0},
			{"normal CSRF token passes", "alice-token-1234", "alice-token-1234", 1},
		} {
			owner := []HARHeader{
				{Name: "Cookie", Value: "sid=sess-alice-9f8e7d6c5b4a; XSRF-TOKEN=" + tc.cookieVal},
				{Name: "X-XSRF-TOKEN", Value: tc.hdrVal},
			}
			x := AccessExchange{
				Method:  "POST",
				URL:     "https://a.test/api/orders/1001/cancel",
				Headers: append(slices.Clone(owner), HARHeader{Name: "Content-Type", Value: "application/json"}),
				Body:    []byte(`{"reason":"dup"}`),
			}
			csrf := AnalyzeAccessCookieCSRF(x, owner)
			if len(csrf.Headers) != tc.wantHdrs {
				t.Errorf("%s: len(csrf.Headers)=%d (csrf=%+v), want %d", tc.name, len(csrf.Headers), csrf, tc.wantHdrs)
			}
		}
	})

	t.Run("preserve encoding ambiguity when owner raw and decoded values are equal", func(t *testing.T) {
		carried := []HARHeader{{Name: "Content-Type", Value: "application/json"}}
		for _, tc := range []struct {
			name        string
			ownerCookie string
			ownerEcho   string
			target      string
			wantOK      bool
			wantVal     string
		}{
			{"plain owner and plain target succeed", "alice-token1234", "alice-token1234", "bob-token5678", true, "bob-token5678"},
			{"encoded owner echoed decoded with encoded target succeeds", "alice%2Ftoken1234", "alice/token1234", "bob%2Ftoken5678", true, "bob/token5678"},
			{"encoded owner echoed raw with encoded target succeeds", "alice%2Ftoken1234", "alice%2Ftoken1234", "bob%2Ftoken5678", true, "bob%2Ftoken5678"},
			{"plain owner echoed raw with encoded target is ambiguous", "alice-token1234", "alice-token1234", "bob%2Ftoken5678", false, ""},
			{"decoded owner with plus target is ambiguous between path and query unescape", "alice%2Ftoken1234", "alice/token1234", "bob+token5678", false, ""},
		} {
			// Verify header swap contract.
			ownerHdr := []HARHeader{
				{Name: "Cookie", Value: "sid=sess-alice-9f8e7d6c5b4a; XSRF-TOKEN=" + tc.ownerCookie},
				{Name: "X-XSRF-TOKEN", Value: tc.ownerEcho},
			}
			xHdr := AccessExchange{
				Method:  "POST",
				URL:     "https://a.test/api/orders/1001/cancel",
				Headers: slices.Concat(ownerHdr, carried),
				Body:    []byte(`{"reason":"dup"}`),
			}
			csrfHdr := AnalyzeAccessCookieCSRF(xHdr, ownerHdr)
			if len(csrfHdr.Headers) != 1 {
				t.Fatalf("%s header analyze: csrf=%+v", tc.name, csrfHdr)
			}
			target := []HARHeader{{Name: "Cookie", Value: "sid=sess-bob-1a2b3c4d5e6f; XSRF-TOKEN=" + tc.target}}
			extra, _, ok := ApplyAccessCookieCSRF(csrfHdr, carried, target, xHdr.Body)
			if ok != tc.wantOK {
				t.Errorf("%s header apply: ok=%v extra=%+v, want ok=%v", tc.name, ok, extra, tc.wantOK)
			}
			if tc.wantOK && !slices.Equal(extra, []HARHeader{{Name: "X-XSRF-TOKEN", Value: tc.wantVal}}) {
				t.Errorf("%s header apply: extra=%+v, want %q", tc.name, extra, tc.wantVal)
			}

			// Verify JSON body swap contract.
			ownerBody := []HARHeader{{Name: "Cookie", Value: "sid=sess-alice-9f8e7d6c5b4a; XSRF-TOKEN=" + tc.ownerCookie}}
			xBody := AccessExchange{
				Method:  "POST",
				URL:     "https://a.test/api/orders/1001/cancel",
				Headers: slices.Concat(ownerBody, carried),
				Body:    []byte(`{"_csrf":"` + tc.ownerEcho + `"}`),
			}
			if refusal, _ := AccessReplayRefusal(xBody, ownerBody); refusal != "" {
				t.Fatalf("%s body refusal = %q, want allowed", tc.name, refusal)
			}
			csrfBody := AnalyzeAccessCookieCSRF(xBody, ownerBody)
			if len(csrfBody.Bodies) != 1 {
				t.Fatalf("%s body analyze: csrf=%+v", tc.name, csrfBody)
			}
			_, newBody, ok := ApplyAccessCookieCSRF(csrfBody, carried, target, xBody.Body)
			if ok != tc.wantOK {
				t.Errorf("%s body apply: ok=%v body=%q, want ok=%v", tc.name, ok, newBody, tc.wantOK)
			}
			if tc.wantOK && string(newBody) != `{"_csrf":"`+tc.wantVal+`"}` {
				t.Errorf("%s body apply: body=%q, want %q", tc.name, newBody, `{"_csrf":"`+tc.wantVal+`"}`)
			}
			if !tc.wantOK {
				if _, _, reason := ApplyAccessCookieCSRFWithReason(csrfHdr, carried, target, xHdr.Body); reason != "csrf_encoding_ambiguous" {
					t.Errorf("%s header reason = %q, want csrf_encoding_ambiguous", tc.name, reason)
				}
				if _, _, reason := ApplyAccessCookieCSRFWithReason(csrfBody, carried, target, xBody.Body); reason != "csrf_encoding_ambiguous" {
					t.Errorf("%s body reason = %q, want csrf_encoding_ambiguous", tc.name, reason)
				}
			}
		}
	})

	t.Run("multipart boundary collision fails closed while normal token succeeds", func(t *testing.T) {
		owner := []HARHeader{{Name: "Cookie", Value: "sid=sess-alice-9f8e7d6c5b4a; XSRF-TOKEN=alice-token/1234"}}
		carried := []HARHeader{{Name: "Content-Type", Value: "multipart/form-data; boundary=b"}}
		body := []byte("--b\r\nContent-Disposition: form-data; name=\"_csrf\"\r\n\r\nalice-token/1234\r\n--b\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\nhello\r\n--b--")
		x := AccessExchange{Method: "POST", URL: "https://a.test/x", Headers: slices.Concat(owner, carried), Body: body}
		if refusal, mutates := AccessReplayRefusal(x, owner); refusal != "" || !mutates {
			t.Fatalf("AccessReplayRefusal = %q %v, want allowed mutation", refusal, mutates)
		}
		csrf := AnalyzeAccessCookieCSRF(x, owner)
		if len(csrf.Bodies) != 1 || csrf.MultipartBoundary != "b" {
			t.Fatalf("csrf = %+v, want 1 body and MultipartBoundary=b", csrf)
		}

		for _, tc := range []struct {
			name      string
			cookieVal string
		}{
			{"closing delimiter --b--", "--b--"},
			{"intermediate delimiter --b", "--b"},
			{"delimiter with linear whitespace", `"--b  ` + "\t" + `"`},
		} {
			target := []HARHeader{{Name: "Cookie", Value: "sid=sess-bob-1a2b3c4d5e6f; XSRF-TOKEN=" + tc.cookieVal}}
			if _, _, ok := ApplyAccessCookieCSRF(csrf, carried, target, body); ok {
				t.Errorf("%s: ApplyAccessCookieCSRF ok=true, want false", tc.name)
			}
			if extra, outBody, reason := ApplyAccessCookieCSRFWithReason(csrf, carried, target, body); reason != "csrf_encoding_ambiguous" || len(extra) != 0 || len(outBody) != 0 {
				t.Errorf("%s: ApplyAccessCookieCSRFWithReason = (%+v, %q, %q), want reason=csrf_encoding_ambiguous", tc.name, extra, outBody, reason)
			}
		}

		// Absent CSRF cookie still reports missing_csrf_cookie.
		charlie := []HARHeader{{Name: "Cookie", Value: "sid=sess-charlie-00000000"}}
		if _, _, reason := ApplyAccessCookieCSRFWithReason(csrf, carried, charlie, body); reason != "missing_csrf_cookie" {
			t.Errorf("absent cookie reason = %q, want missing_csrf_cookie", reason)
		}

		// Normal token succeeds and preserves valid multipart structure.
		bob := []HARHeader{{Name: "Cookie", Value: "sid=sess-bob-1a2b3c4d5e6f; XSRF-TOKEN=bob-token/5678"}}
		_, swapped, ok := ApplyAccessCookieCSRF(csrf, carried, bob, body)
		if !ok {
			t.Fatal("normal bob token: expected ok=true")
		}
		mr := multipart.NewReader(bytes.NewReader(swapped), "b")
		gotParts := map[string]string{}
		for {
			p, err := mr.NextPart()
			if err == io.EOF {
				break
			}
			if err != nil {
				t.Fatalf("multipart NextPart: %v (body=%q)", err, swapped)
			}
			b, err := io.ReadAll(p)
			_ = p.Close()
			if err != nil {
				t.Fatalf("read part: %v", err)
			}
			gotParts[p.FormName()] = string(b)
		}
		if gotParts["_csrf"] != "bob-token/5678" || gotParts["title"] != "hello" {
			t.Errorf("bob multipart parts = %v, want _csrf=bob-token/5678 title=hello", gotParts)
		}

		// Quoted-printable multipart boundary collision (direct and soft-wrapped line) also fails closed.
		qpBody := []byte("--b\r\nContent-Disposition: form-data; name=\"_csrf\"\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\nalice-token/1234\r\n--b--")
		xQP := AccessExchange{Method: "POST", URL: "https://a.test/x", Headers: slices.Concat(owner, carried), Body: qpBody}
		csrfQP := AnalyzeAccessCookieCSRF(xQP, owner)
		if csrfQP.MultipartBoundary != "b" {
			t.Fatalf("csrfQP = %+v", csrfQP)
		}
		for _, val := range []string{"--b--", strings.Repeat("a", 75) + "--b"} {
			target := []HARHeader{{Name: "Cookie", Value: "sid=sess-bob-1a2b3c4d5e6f; XSRF-TOKEN=" + val}}
			if _, _, reason := ApplyAccessCookieCSRFWithReason(csrfQP, carried, target, qpBody); reason != "csrf_encoding_ambiguous" {
				t.Errorf("qp boundary collision %q: reason = %q, want csrf_encoding_ambiguous", val, reason)
			}
		}

		// Raw multipart CRLF in decoded target cookie fails closed with csrf_encoding_ambiguous.
		ownerEnc := []HARHeader{{Name: "Cookie", Value: "sid=sess-alice-9f8e7d6c5b4a; XSRF-TOKEN=alice-token%2F1234"}}
		xEnc := AccessExchange{Method: "POST", URL: "https://a.test/x", Headers: slices.Concat(ownerEnc, carried), Body: body}
		csrfEnc := AnalyzeAccessCookieCSRF(xEnc, ownerEnc)
		crlfTarget := []HARHeader{{Name: "Cookie", Value: "sid=sess-bob-1a2b3c4d5e6f; XSRF-TOKEN=bob%0D%0Atoken-1234"}}
		if _, _, reason := ApplyAccessCookieCSRFWithReason(csrfEnc, carried, crlfTarget, body); reason != "csrf_encoding_ambiguous" {
			t.Errorf("raw multipart CRLF reason = %q, want csrf_encoding_ambiguous", reason)
		}
	})

	t.Run("carried header carrying CSRF cookie is stripped for anon and swapped for target", func(t *testing.T) {
		owner := []HARHeader{{Name: "Cookie", Value: "sid=sess-alice-9f8e7d6c5b4a; XSRF-TOKEN=alice-token-1234"}}
		headers := []HARHeader{
			owner[0],
			{Name: "Content-Type", Value: "application/json"},
			{Name: "X-Nonce", Value: "alice-token-1234"},
		}
		body := []byte(`{"_csrf":"alice-token-1234"}`)
		x := AccessExchange{Method: "POST", URL: "https://a.test/x", Headers: headers, Body: body}
		if refusal, _ := AccessReplayRefusal(x, owner); refusal != "" {
			t.Fatalf("AccessReplayRefusal = %q, want empty", refusal)
		}
		csrf := AnalyzeAccessCookieCSRF(x, owner)
		if len(csrf.Headers) != 1 || csrf.Headers[0].HeaderName != "X-Nonce" {
			t.Fatalf("csrf.Headers = %+v, want X-Nonce", csrf.Headers)
		}
		_, origCarried := SplitAccessHeaders(headers)
		strippedCarried := csrf.StripCarried(origCarried)
		if hasAccessHeader(strippedCarried, "X-Nonce") {
			t.Fatalf("StripCarried kept X-Nonce: %+v", strippedCarried)
		}
		// Anon: X-Nonce omitted and body blanked.
		extraAnon, anonBody, reason := ApplyAccessCookieCSRFWithReason(csrf, strippedCarried, nil, body)
		if reason != "" || len(extraAnon) != 0 || string(anonBody) != `{"_csrf":""}` {
			t.Fatalf("anon = extra=%+v body=%q reason=%q", extraAnon, anonBody, reason)
		}
		// Bob: X-Nonce synthesized with Bob's cookie and body swapped.
		bob := []HARHeader{{Name: "Cookie", Value: "sid=sess-bob-1a2b3c4d5e6f; XSRF-TOKEN=bob-token-5678"}}
		extraBob, bobBody, reason := ApplyAccessCookieCSRFWithReason(csrf, strippedCarried, bob, body)
		if reason != "" || len(extraBob) != 1 || extraBob[0].Name != "X-Nonce" || extraBob[0].Value != "bob-token-5678" || string(bobBody) != `{"_csrf":"bob-token-5678"}` {
			t.Fatalf("bob = extra=%+v body=%q reason=%q", extraBob, bobBody, reason)
		}
		// Charlie without CSRF cookie: missing_csrf_cookie.
		charlie := []HARHeader{{Name: "Cookie", Value: "sid=sess-charlie-11223344"}}
		if _, _, reason := ApplyAccessCookieCSRFWithReason(csrf, strippedCarried, charlie, body); reason != "missing_csrf_cookie" {
			t.Fatalf("charlie reason = %q, want missing_csrf_cookie", reason)
		}
	})

	t.Run("invalid UTF-8 decoded target token fails closed before JSON encoding", func(t *testing.T) {
		owner := []HARHeader{{Name: "Cookie", Value: "sid=sess-alice-9f8e7d6c5b4a; XSRF-TOKEN=alice%2Ftoken1234"}}
		headers := []HARHeader{owner[0], {Name: "Content-Type", Value: "application/json"}}
		body := []byte(`{"_csrf":"alice/token1234"}`)
		x := AccessExchange{Method: "POST", URL: "https://a.test/x", Headers: headers, Body: body}
		csrf := AnalyzeAccessCookieCSRF(x, owner)
		badUTF8 := []HARHeader{{Name: "Cookie", Value: "sid=sess-bob-1a2b3c4d5e6f; XSRF-TOKEN=bob%FFtoken5678"}}
		if _, _, reason := ApplyAccessCookieCSRFWithReason(csrf, headers[1:], badUTF8, body); reason != "csrf_encoding_ambiguous" {
			t.Fatalf("invalid UTF-8 target reason = %q, want csrf_encoding_ambiguous", reason)
		}
	})

	t.Run("protocol metadata headers excluded from CSRF matching while custom headers still adapt", func(t *testing.T) {
		owner := []HARHeader{{
			Name: "Cookie",
			Value: strings.Join([]string{
				"sid=sess-alice-9f8e7d6c5b4a",
				"XSRF-TOKEN=alice-token-1234",
				"format=application/json",
				"accept_pref=application/json",
				"lang=en-US,en;q=0.9",
				"charset=utf-8-standard",
				"ua=CustomAgent/1.0",
				"orig=https://a.test",
				"ref=https://a.test/app",
				"cc=no-cache, no-store",
				"pr=no-cache-pragma",
				"dntpref=11111111",
				"uir=11111111",
				"sfs=same-origin",
				"chua=Chromium-124",
			}, "; "),
		}}
		headers := []HARHeader{
			owner[0],
			{Name: "Content-Type", Value: "application/json"},
			{Name: "Accept", Value: "application/json"},
			{Name: "Accept-Language", Value: "en-US,en;q=0.9"},
			{Name: "Accept-Charset", Value: "utf-8-standard"},
			{Name: "User-Agent", Value: "CustomAgent/1.0"},
			{Name: "Origin", Value: "https://a.test"},
			{Name: "Referer", Value: "https://a.test/app"},
			{Name: "Cache-Control", Value: "no-cache, no-store"},
			{Name: "Pragma", Value: "no-cache-pragma"},
			{Name: "DNT", Value: "11111111"},
			{Name: "Upgrade-Insecure-Requests", Value: "11111111"},
			{Name: "Sec-Fetch-Site", Value: "same-origin"},
			{Name: "Sec-CH-UA", Value: "Chromium-124"},
		}
		body := []byte(`{"quantity":3}`)
		x := AccessExchange{Method: "POST", URL: "https://a.test/api/orders", Headers: headers, Body: body}
		if refusal, _ := AccessReplayRefusal(x, owner); refusal != "" {
			t.Fatalf("AccessReplayRefusal = %q, want empty", refusal)
		}
		csrf := AnalyzeAccessCookieCSRF(x, owner)
		if csrf.HasCSRF() {
			t.Fatalf("protocol metadata headers wrongly matched as CSRF: %+v", csrf)
		}
		_, carried := SplitAccessHeaders(headers)
		stripped := csrf.StripCarried(carried)
		if !hasAccessHeader(stripped, "Content-Type") || !hasAccessHeader(stripped, "Sec-Fetch-Site") || !hasAccessHeader(stripped, "Sec-CH-UA") {
			t.Fatalf("StripCarried dropped metadata headers: %+v", stripped)
		}
		// Content-Type with parameters containing preference cookie substring also stays untouched.
		headersWithCharset := slices.Clone(headers)
		headersWithCharset[1] = HARHeader{Name: "Content-Type", Value: "application/json; charset=utf-8"}
		xWithCharset := AccessExchange{Method: "POST", URL: "https://a.test/api/orders", Headers: headersWithCharset, Body: body}
		if refusal, _ := AccessReplayRefusal(xWithCharset, owner); refusal != "" {
			t.Fatalf("Content-Type with charset refusal = %q, want empty", refusal)
		}
		// Target with different format or missing format must still succeed with Content-Type preserved.
		bobDiffFormat := []HARHeader{{Name: "Cookie", Value: "sid=sess-bob-1a2b3c4d5e6f; format=text/plain"}}
		charlieNoFormat := []HARHeader{{Name: "Cookie", Value: "sid=sess-charlie-00000000"}}
		for _, target := range [][]HARHeader{nil, bobDiffFormat, charlieNoFormat} {
			extra, outBody, reason := ApplyAccessCookieCSRFWithReason(csrf, stripped, target, body)
			if reason != "" || len(extra) != 0 || string(outBody) != string(body) {
				t.Errorf("target=%+v: extra=%+v body=%q reason=%q", target, extra, outBody, reason)
			}
		}

		// Custom CSRF headers (X-Nonce, X-XSRF-TOKEN, Sec-CSRF-Token) remain eligible alongside metadata headers.
		withCustom := append(slices.Clone(headers),
			HARHeader{Name: "X-Nonce", Value: "alice-token-1234"},
			HARHeader{Name: "X-XSRF-TOKEN", Value: "alice-token-1234"},
			HARHeader{Name: "Sec-CSRF-Token", Value: "alice-token-1234"},
		)
		xCustom := AccessExchange{Method: "POST", URL: "https://a.test/api/orders", Headers: withCustom, Body: body}
		if refusal, _ := AccessReplayRefusal(xCustom, owner); refusal != "" {
			t.Fatalf("withCustom refusal = %q, want empty", refusal)
		}
		csrfCustom := AnalyzeAccessCookieCSRF(xCustom, owner)
		if len(csrfCustom.Headers) != 3 {
			t.Fatalf("csrfCustom.Headers = %+v, want 3 custom CSRF headers only", csrfCustom.Headers)
		}
		_, carriedCustom := SplitAccessHeaders(withCustom)
		strippedCustom := csrfCustom.StripCarried(carriedCustom)
		if !hasAccessHeader(strippedCustom, "Content-Type") || hasAccessHeader(strippedCustom, "X-Nonce") {
			t.Fatalf("strippedCustom = %+v, want Content-Type preserved and X-Nonce stripped", strippedCustom)
		}
		bob := []HARHeader{{Name: "Cookie", Value: "sid=sess-bob-1a2b3c4d5e6f; XSRF-TOKEN=bob-token-9999"}}
		extraBob, _, reason := ApplyAccessCookieCSRFWithReason(csrfCustom, strippedCustom, bob, body)
		if reason != "" || len(extraBob) != 3 {
			t.Fatalf("bob custom headers: extra=%+v reason=%q", extraBob, reason)
		}
	})

	t.Run("protocol metadata headers refuse embedded owner CSRF cookie without becoming replaceable", func(t *testing.T) {
		owner := []HARHeader{{Name: "Cookie", Value: "sid=sess-alice-9f8e7d6c5b4a; XSRF-TOKEN=alice-token-1234"}}
		getWithReferer := AccessExchange{
			Method: "GET",
			URL:    "https://app.example/dashboard",
			Headers: []HARHeader{
				owner[0],
				{Name: "Referer", Value: "https://app.example/alice-token-1234/page"},
			},
		}
		if refusal, mutates := AccessReplayRefusal(getWithReferer, owner); refusal != "credential_in_body" || mutates {
			t.Fatalf("GET with CSRF cookie in Referer: refusal=%q mutates=%v, want credential_in_body false", refusal, mutates)
		}
		if csrf := AnalyzeAccessCookieCSRF(getWithReferer, owner); len(csrf.Headers) != 0 {
			t.Fatalf("Referer must not be treated as a replaceable CSRF header: %+v", csrf)
		}

		// Percent-encoded owner cookie value embedded decoded in Referer, and raw value embedded in
		// Origin, User-Agent, Content-Type, Sec-Fetch-*, and Sec-CH-*.
		encOwner := []HARHeader{{Name: "Cookie", Value: "sid=sess-alice-9f8e7d6c5b4a; __Host-XSRF-TOKEN=alice%2Ftoken1234"}}
		for _, tc := range []struct {
			name    string
			owner   []HARHeader
			headers []HARHeader
		}{
			{
				name:  "decoded __Host-XSRF-TOKEN in Referer",
				owner: encOwner,
				headers: []HARHeader{
					encOwner[0],
					{Name: "Referer", Value: "https://app.example/alice/token1234/page"},
				},
			},
			{
				name:  "raw XSRF-TOKEN in Origin",
				owner: owner,
				headers: []HARHeader{
					owner[0],
					{Name: "Origin", Value: "https://alice-token-1234.app.example"},
				},
			},
			{
				name:  "raw XSRF-TOKEN in User-Agent",
				owner: owner,
				headers: []HARHeader{
					owner[0],
					{Name: "User-Agent", Value: "App/1.0 (alice-token-1234)"},
				},
			},
			{
				name:  "bodyless GET with raw XSRF-TOKEN in Content-Type",
				owner: owner,
				headers: []HARHeader{
					owner[0],
					{Name: "Content-Type", Value: "text/plain; tok=alice-token-1234"},
				},
			},
			{
				name:  "bodyless GET with decoded __Host-XSRF-TOKEN in Content-Type",
				owner: encOwner,
				headers: []HARHeader{
					encOwner[0],
					{Name: "Content-Type", Value: "text/plain; tok=alice/token1234"},
				},
			},
			{
				name:  "bodyless GET with raw XSRF-TOKEN in Sec-Fetch-Site",
				owner: owner,
				headers: []HARHeader{
					owner[0],
					{Name: "Sec-Fetch-Site", Value: "alice-token-1234"},
				},
			},
			{
				name:  "bodyless GET with raw XSRF-TOKEN in Sec-CH-UA",
				owner: owner,
				headers: []HARHeader{
					owner[0],
					{Name: "Sec-CH-UA", Value: `"Chromium";v="alice-token-1234"`},
				},
			},
			{
				name:  "non-CSRF-named matched cookie also embedded in Referer",
				owner: []HARHeader{{Name: "Cookie", Value: "sid=sess-alice-9f8e7d6c5b4a; nonce=alice-nonce-1234"}},
				headers: []HARHeader{
					{Name: "Cookie", Value: "sid=sess-alice-9f8e7d6c5b4a; nonce=alice-nonce-1234"},
					{Name: "X-Nonce", Value: "alice-nonce-1234"},
					{Name: "Referer", Value: "https://app.example/alice-nonce-1234/page"},
				},
			},
			{
				name:  "non-CSRF-named matched cookie also embedded in Content-Type",
				owner: []HARHeader{{Name: "Cookie", Value: "sid=sess-alice-9f8e7d6c5b4a; nonce=alice-nonce-1234"}},
				headers: []HARHeader{
					{Name: "Cookie", Value: "sid=sess-alice-9f8e7d6c5b4a; nonce=alice-nonce-1234"},
					{Name: "X-Nonce", Value: "alice-nonce-1234"},
					{Name: "Content-Type", Value: "text/plain; tok=alice-nonce-1234"},
				},
			},
			{
				name:  "non-CSRF-named matched cookie also embedded in Sec-CH-UA",
				owner: []HARHeader{{Name: "Cookie", Value: "sid=sess-alice-9f8e7d6c5b4a; nonce=alice-nonce-1234"}},
				headers: []HARHeader{
					{Name: "Cookie", Value: "sid=sess-alice-9f8e7d6c5b4a; nonce=alice-nonce-1234"},
					{Name: "X-Nonce", Value: "alice-nonce-1234"},
					{Name: "Sec-CH-UA", Value: `"App";v="alice-nonce-1234"`},
				},
			},
		} {
			x := AccessExchange{Method: "GET", URL: "https://app.example/dashboard", Headers: tc.headers}
			if refusal, _ := AccessReplayRefusal(x, tc.owner); refusal != "credential_in_body" {
				t.Errorf("%s: refusal = %q, want credential_in_body", tc.name, refusal)
			}
			if csrf := AnalyzeAccessCookieCSRF(x, tc.owner); len(csrf.Headers) != 0 {
				// Non-CSRF-named matched cookie cases have X-Nonce matched before Content-Type/Referer/Sec-CH-UA check fails;
				// verify none of the protocol metadata headers themselves were added as replaceable CSRF headers.
				for _, h := range csrf.Headers {
					lower := strings.ToLower(h.HeaderName)
					if lower == "content-type" || lower == "referer" || lower == "origin" || lower == "user-agent" ||
						strings.HasPrefix(lower, "sec-fetch-") || strings.HasPrefix(lower, "sec-ch-") {
						t.Errorf("%s: metadata header %q must not be treated as replaceable CSRF header", tc.name, h.HeaderName)
					}
				}
			}
		}

		// Preference cookies matching Content-Type (format=application/json, enc=text/html) still pass
		// with Content-Type preserved.
		for _, tc := range []struct {
			name        string
			cookie      string
			contentType string
			method      string
			body        string
		}{
			{"format=application/json on POST", "sid=alice-session-1234; format=application/json", "application/json", "POST", `{"quantity":3}`},
			{"enc=text/html on GET", "sid=alice-session-1234; enc=text/html", "text/html", "GET", ""},
		} {
			prefOwner := []HARHeader{{Name: "Cookie", Value: tc.cookie}}
			prefHeaders := []HARHeader{
				prefOwner[0],
				{Name: "Content-Type", Value: tc.contentType},
			}
			prefExchange := AccessExchange{
				Method:  tc.method,
				URL:     "https://app.example/api/orders",
				Headers: prefHeaders,
				Body:    []byte(tc.body),
			}
			if refusal, _ := AccessReplayRefusal(prefExchange, prefOwner); refusal != "" {
				t.Fatalf("%s: refusal = %q, want empty", tc.name, refusal)
			}
			csrfPref := AnalyzeAccessCookieCSRF(prefExchange, prefOwner)
			if csrfPref.HasCSRF() {
				t.Fatalf("%s: Content-Type wrongly matched as CSRF: %+v", tc.name, csrfPref)
			}
			_, carriedPref := SplitAccessHeaders(prefHeaders)
			if !hasAccessHeader(csrfPref.StripCarried(carriedPref), "Content-Type") {
				t.Fatalf("%s: Content-Type not preserved: %+v", tc.name, carriedPref)
			}
		}
	})

	t.Run("ApplyAccessCookieCSRFForBlindRecord redacts body spans, custom headers, and adapted secret variants", func(t *testing.T) {
		owner := []HARHeader{{Name: "Cookie", Value: "sid=sess-alice-9f8e7d6c5b4a; XSRF-TOKEN=alice-token%3D1234"}}
		bobQP := []HARHeader{{Name: "Cookie", Value: "sid=sess-bob-1a2b3c4d5e6f; XSRF-TOKEN=bob-token%3D5678"}}
		qpHeaders := []HARHeader{
			owner[0],
			{Name: "Content-Type", Value: "multipart/form-data; boundary=b"},
		}
		qpBody := []byte("--b\r\nContent-Disposition: form-data; name=\"_csrf\"\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\nalice-token=3D=\r\n1234\r\n--b\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\nhello\r\n--b--")
		xQP := AccessExchange{Method: "POST", URL: "https://a.test/upload", Headers: qpHeaders, Body: qpBody}
		if refusal, _ := AccessReplayRefusal(xQP, owner); refusal != "" {
			t.Fatalf("qp refusal = %q, want empty", refusal)
		}
		csrfQP := AnalyzeAccessCookieCSRF(xQP, owner)
		if !csrfQP.HasBody() {
			t.Fatalf("expected csrfQP.HasBody(), got %+v", csrfQP)
		}
		_, carriedQP := SplitAccessHeaders(qpHeaders)
		blindQP, reason := ApplyAccessCookieCSRFForBlindRecord(csrfQP, csrfQP.StripCarried(carriedQP), bobQP, qpBody)
		if reason != "" {
			t.Fatalf("blindQP reason = %q, want empty", reason)
		}
		wantQP := "--b\r\nContent-Disposition: form-data; name=\"_csrf\"\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n[hidden]\r\n--b\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\nhello\r\n--b--"
		if string(blindQP.Body) != wantQP {
			t.Errorf("blindQP.Body = %q, want %q", blindQP.Body, wantQP)
		}
		if !slices.Contains(blindQP.AdaptedSecrets, "bob-token=3D5678") || !slices.Contains(blindQP.AdaptedSecrets, "bob-token=5678") {
			t.Errorf("blindQP.AdaptedSecrets missing QP/decoded variants: %+v", blindQP.AdaptedSecrets)
		}

		// Custom header percent-encoded spelling (X-Nonce: bob%20token%2B5678 from cookie bob token+5678).
		ownerNonce := []HARHeader{{Name: "Cookie", Value: "sid=sess-alice-9f8e7d6c5b4a; XSRF-TOKEN=alice token+1234"}}
		nonceHeaders := []HARHeader{
			ownerNonce[0],
			{Name: "X-Nonce", Value: "alice%20token%2B1234"},
		}
		xNonce := AccessExchange{Method: "GET", URL: "https://a.test/items", Headers: nonceHeaders}
		if refusal, _ := AccessReplayRefusal(xNonce, ownerNonce); refusal != "" {
			t.Fatalf("xNonce refusal = %q, want empty", refusal)
		}
		csrfNonce := AnalyzeAccessCookieCSRF(xNonce, ownerNonce)
		_, carriedNonce := SplitAccessHeaders(nonceHeaders)
		bobNonce := []HARHeader{{Name: "Cookie", Value: "sid=sess-bob-1a2b3c4d5e6f; XSRF-TOKEN=bob token+5678"}}
		extraLive, _, liveReason := ApplyAccessCookieCSRFWithReason(csrfNonce, csrfNonce.StripCarried(carriedNonce), bobNonce, nil)
		if liveReason != "" || len(extraLive) != 1 || extraLive[0].Name != "X-Nonce" || extraLive[0].Value != "bob%20token%2B5678" {
			t.Fatalf("live custom header = %+v reason=%q", extraLive, liveReason)
		}
		blindNonce, blindReason := ApplyAccessCookieCSRFForBlindRecord(csrfNonce, csrfNonce.StripCarried(carriedNonce), bobNonce, nil)
		if blindReason != "" {
			t.Fatalf("blindNonce reason = %q", blindReason)
		}
		if !slices.Equal(blindNonce.RedactedHeaders, []string{"X-Nonce"}) {
			t.Errorf("blindNonce.RedactedHeaders = %+v, want [X-Nonce]", blindNonce.RedactedHeaders)
		}
		if !slices.Contains(blindNonce.AdaptedSecrets, "bob%20token%2B5678") || !slices.Contains(blindNonce.AdaptedSecrets, "bob token+5678") {
			t.Errorf("blindNonce.AdaptedSecrets missing expected spellings: %+v", blindNonce.AdaptedSecrets)
		}
		for i := 1; i < len(blindNonce.AdaptedSecrets); i++ {
			if len(blindNonce.AdaptedSecrets[i-1]) < len(blindNonce.AdaptedSecrets[i]) {
				t.Errorf("AdaptedSecrets not sorted longest-first at %d: %+v", i, blindNonce.AdaptedSecrets)
			}
		}

		// RedactBlindAdaptedHead redacts X-Nonce and echoed spellings while preserving framing and ordinary headers.
		rawReqHead := []byte("GET /items HTTP/1.1\r\nHost: a.test\r\nX-Nonce: bob%20token%2B5678\r\nX-Normal: ok\r\n\r\n")
		redReqHead := string(RedactBlindAdaptedHead(rawReqHead, blindNonce.RedactedHeaders, blindNonce.AdaptedSecrets))
		if !strings.Contains(redReqHead, "X-Nonce: [hidden]\r\n") || !strings.Contains(redReqHead, "X-Normal: ok\r\n") || !strings.Contains(redReqHead, "Host: a.test\r\n") {
			t.Errorf("redReqHead = %q", redReqHead)
		}
		if strings.Contains(redReqHead, "bob%20token%2B5678") {
			t.Errorf("redReqHead leaked adapted nonce: %q", redReqHead)
		}
		rawRespHead := []byte("HTTP/1.1 200 OK\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: 42\r\nTransfer-Encoding: chunked\r\nX-Echo-Nonce: bob%20token%2B5678\r\nLocation: https://a.test/done?n=bob%20token%2B5678\r\nX-Status: ok\r\n\r\n")
		redRespHead := string(RedactBlindAdaptedHead(rawRespHead, nil, blindNonce.AdaptedSecrets))
		for _, want := range []string{
			"HTTP/1.1 200 OK\r\n",
			"Content-Type: application/json; charset=utf-8\r\n",
			"Content-Length: 42\r\n",
			"Transfer-Encoding: chunked\r\n",
			"X-Echo-Nonce: [hidden]\r\n",
			"Location: https://a.test/done?n=%5Bhidden%5D\r\n",
			"X-Status: ok\r\n",
		} {
			if !strings.Contains(redRespHead, want) {
				t.Errorf("redRespHead missing %q:\n%s", want, redRespHead)
			}
		}
		if strings.Contains(redRespHead, "bob%20token%2B5678") || strings.Contains(redRespHead, "bob token+5678") {
			t.Errorf("redRespHead leaked adapted nonce: %q", redRespHead)
		}

		// JSON-escaped decoded target cookie (quotes, backslashes, HTML chars, slashes).
		ownerJSON := []HARHeader{{Name: "Cookie", Value: "sid=sess-alice-9f8e7d6c5b4a; XSRF-TOKEN=alice%22token%5C123"}}
		jsonHeaders := []HARHeader{ownerJSON[0], {Name: "Content-Type", Value: "application/json"}}
		jsonBody := []byte(`{"_csrf":"alice\"token\\123","note":"ok"}`)
		csrfJSON := AnalyzeAccessCookieCSRF(AccessExchange{Method: "POST", URL: "https://a.test/x", Headers: jsonHeaders, Body: jsonBody}, ownerJSON)
		_, carriedJSON := SplitAccessHeaders(jsonHeaders)
		bobJSON := []HARHeader{{Name: "Cookie", Value: "sid=sess-bob-1a2b3c4d5e6f; XSRF-TOKEN=bob%22token%5C123"}}
		blindJSON, jsonReason := ApplyAccessCookieCSRFForBlindRecord(csrfJSON, csrfJSON.StripCarried(carriedJSON), bobJSON, jsonBody)
		if jsonReason != "" {
			t.Fatalf("blindJSON reason = %q", jsonReason)
		}
		if string(blindJSON.Body) != `{"_csrf":"[hidden]","note":"ok"}` {
			t.Errorf("blindJSON.Body = %q", blindJSON.Body)
		}
		echoed := `{"echo":"bob\"token\\123","raw":"bob"token\123","enc":"bob%22token%5C123","status":"ok"}`
		scrubbed := RedactBlindAdaptedText(echoed, blindJSON.AdaptedSecrets)
		if scrubbed != `{"echo":"[hidden]","raw":"[hidden]","enc":"[hidden]","status":"ok"}` {
			t.Errorf("scrubbed JSON = %q", scrubbed)
		}

		// HTML-escaped json.Marshal (\u003c, \u003e, \u0026) and slash-escaped (\/) decoded target cookies.
		bobHTML := []HARHeader{{Name: "Cookie", Value: "sid=sess-bob-1a2b3c4d5e6f; XSRF-TOKEN=bob%3Ctok%3E%26%2F123"}}
		blindHTML, htmlReason := ApplyAccessCookieCSRFForBlindRecord(csrfJSON, csrfJSON.StripCarried(carriedJSON), bobHTML, jsonBody)
		if htmlReason != "" {
			t.Fatalf("blindHTML reason = %q", htmlReason)
		}
		echoedHTML := `{"go_json":"bob\u003ctok\u003e\u0026/123","php_json":"bob<tok>&\/123","plain":"bob<tok>&/123","html":"bob&lt;tok&gt;&amp;/123","status":"ok"}`
		scrubbedHTML := RedactBlindAdaptedText(echoedHTML, blindHTML.AdaptedSecrets)
		if scrubbedHTML != `{"go_json":"[hidden]","php_json":"[hidden]","plain":"[hidden]","html":"[hidden]","status":"ok"}` {
			t.Errorf("scrubbedHTML = %q", scrubbedHTML)
		}

		// Combined named, decimal, hex, zero-padded, and mixed HTML quote entities for target cookie XSRF-TOKEN=bob%22%27token5678.
		bobQuotes := []HARHeader{{Name: "Cookie", Value: "sid=sess-bob-1a2b3c4d5e6f; XSRF-TOKEN=bob%22%27token5678"}}
		liveHeaders, liveBody, liveQuoteReason := ApplyAccessCookieCSRFWithReason(csrfJSON, csrfJSON.StripCarried(carriedJSON), bobQuotes, jsonBody)
		if liveQuoteReason != "" || len(liveHeaders) != 0 || string(liveBody) != `{"_csrf":"bob\"'token5678","note":"ok"}` {
			t.Fatalf("live quote swap: headers=%+v body=%q reason=%q", liveHeaders, liveBody, liveQuoteReason)
		}
		blindQuotes, quoteReason := ApplyAccessCookieCSRFForBlindRecord(csrfJSON, csrfJSON.StripCarried(carriedJSON), bobQuotes, jsonBody)
		if quoteReason != "" {
			t.Fatalf("blindQuotes reason = %q", quoteReason)
		}
		if string(blindQuotes.Body) != `{"_csrf":"[hidden]","note":"ok"}` {
			t.Errorf("blindQuotes.Body = %q", blindQuotes.Body)
		}
		const keepHTML = `<p>status &amp; &quot;ok&quot;</p>`
		quoteEchoes := []struct {
			name string
			echo string
		}{
			{"combined named", "bob&quot;&apos;token5678"},
			{"decimal", "bob&#34;&#39;token5678"},
			{"hex lower/upper", "bob&#x22;&#X27;token5678"},
			{"zero-padded numeric + hex", "bob&#0034;&#x00027;token5678"},
			{"mixed named + zero-padded hex", "bob&quot;&#x0027;token5678"},
		}
		for _, qe := range quoteEchoes {
			doc := keepHTML + `<input value="` + qe.echo + `">`
			want := keepHTML + `<input value="[hidden]">`
			if got := RedactBlindAdaptedText(doc, blindQuotes.AdaptedSecrets); got != want {
				t.Errorf("%s (full adapted): got %q, want %q", qe.name, got, want)
			}
			// Also prove span-aware HTML-entity decoding works directly from the raw decoded secret alone.
			if got := RedactBlindAdaptedText(doc, []string{`bob"'token5678`}); got != want {
				t.Errorf("%s (raw secret only): got %q, want %q", qe.name, got, want)
			}
			// Verify RedactBlindAdaptedHead scrubs HTML-entity echoes in response headers while keeping ordinary HTML intact.
			hdr := []byte("HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nX-Echo-Html: " + keepHTML + `<span title="` + qe.echo + `"></span>` + "\r\n\r\n")
			gotHdr := string(RedactBlindAdaptedHead(hdr, nil, blindQuotes.AdaptedSecrets))
			wantHdrLine := "X-Echo-Html: " + keepHTML + `<span title="[hidden]"></span>` + "\r\n"
			if !strings.Contains(gotHdr, wantHdrLine) {
				t.Errorf("%s (header): got %q, want substring %q", qe.name, gotHdr, wantHdrLine)
			}
		}
		// Combined document containing all 5 entity spellings at once plus ordinary HTML.
		allDoc := keepHTML +
			`<p>a=bob&quot;&apos;token5678</p>` +
			`<p>b=bob&#34;&#39;token5678</p>` +
			`<p>c=bob&#x22;&#X27;token5678</p>` +
			`<p>d=bob&#0034;&#x00027;token5678</p>` +
			`<p>e=bob&quot;&#x0027;token5678</p>` +
			keepHTML
		wantAllDoc := keepHTML + `<p>a=[hidden]</p><p>b=[hidden]</p><p>c=[hidden]</p><p>d=[hidden]</p><p>e=[hidden]</p>` + keepHTML
		if got := RedactBlindAdaptedText(allDoc, blindQuotes.AdaptedSecrets); got != wantAllDoc {
			t.Errorf("combined HTML doc:\n got  %q\n want %q", got, wantAllDoc)
		}
	})
}

func TestAccessReplayRefusalCookieCSRFSecurity(t *testing.T) {
	owner := []HARHeader{
		{Name: "Cookie", Value: "sid=sess-alice-9f8e7d6c5b4a; XSRF-TOKEN=csrf-alice-12345678; csrftoken=django-alice-9988; short=abc123; custom=customval123456"},
		{Name: "X-Api-Key", Value: "apikey-alice-00112233"},
	}
	slashSessOwner := []HARHeader{
		{Name: "Cookie", Value: "sid=sess/alice/123456; XSRF-TOKEN=alice-token-1234"},
	}
	pctJWT := strings.ReplaceAll(accessJWT("alice", "c2ln"), ".", "%2E")
	dblPctJWT := strings.ReplaceAll(accessJWT("alice", "c2ln"), ".", "%252E")
	qpJWT := strings.ReplaceAll(accessJWT("alice", "c2ln"), ".", "=2E")
	form := []HARHeader{{Name: "Content-Type", Value: "application/x-www-form-urlencoded"}}
	jsonType := []HARHeader{{Name: "Content-Type", Value: "application/json"}}
	multipartType := []HARHeader{{Name: "Content-Type", Value: "multipart/form-data; boundary=b"}}

	for _, c := range []struct {
		name    string
		url     string
		headers []HARHeader
		body    string
		owner   []HARHeader
		want    string
	}{
		{"allowed form _csrf matching cookie", "https://a.test/x", form, "a=1&_csrf=csrf-alice-12345678", owner, ""},
		{"allowed form laravel _token matching XSRF-TOKEN cookie", "https://a.test/x", form, "a=1&_token=csrf-alice-12345678", owner, ""},
		{"allowed json nested csrfToken matching cookie", "https://a.test/x", jsonType, `{"meta":{"csrfToken":"django-alice-9988"}}`, owner, ""},
		{"allowed json repeated key across distinct array elements", "https://a.test/x", jsonType, `{"items":[{"id":1},{"id":2}],"_csrf":"csrf-alice-12345678"}`, owner, ""},
		{"allowed __Host-XSRF-TOKEN csrf cookie", "https://a.test/x", jsonType, `{"_csrf":"csrf-alice-12345678"}`, []HARHeader{{Name: "Cookie", Value: "__Host-XSRF-TOKEN=csrf-alice-12345678"}}, ""},
		{"allowed __Secure-csrftoken csrf cookie", "https://a.test/x", jsonType, `{"_csrf":"csrf-alice-12345678"}`, []HARHeader{{Name: "Cookie", Value: "__Secure-csrftoken=csrf-alice-12345678"}}, ""},
		{"allowed multipart csrf_token matching cookie", "https://a.test/x", multipartType, "--b\r\nContent-Disposition: form-data; name=\"csrf_token\"\r\n\r\ncsrf-alice-12345678\r\n--b--", owner, ""},
		{"refused non-cookie csrf in form", "https://a.test/x", form, "a=1&_csrf=static-val-not-a-cookie", owner, "credential_in_body"},
		{"refused non-cookie csrf in json", "https://a.test/x", jsonType, `{"csrf_token":"static-val-not-a-cookie"}`, owner, "credential_in_body"},
		{"refused short csrf cookie", "https://a.test/x", form, "a=1&_csrf=abc123", owner, "credential_in_body"},
		{"refused generic _token with non-csrf cookie", "https://a.test/x", form, "a=1&_token=customval123456", owner, "credential_in_body"},
		{"refused csrf plus password in form", "https://a.test/x", form, "_csrf=csrf-alice-12345678&password=hunter2", owner, "credential_in_body"},
		{"refused csrf plus password in json", "https://a.test/x", jsonType, `{"csrf_token":"csrf-alice-12345678","password":"hunter2"}`, owner, "credential_in_body"},
		{"refused csrf plus api_key", "https://a.test/x", jsonType, `{"csrf_token":"csrf-alice-12345678","api_key":"k12345"}`, owner, "credential_in_body"},
		{"refused csrf plus jwt in json", "https://a.test/x", jsonType, `{"csrf_token":"csrf-alice-12345678","note":"` + accessJWT("alice", "c2ln") + `"}`, owner, "credential_in_body"},
		{"refused csrf plus session cookie leaked in note", "https://a.test/x", jsonType, `{"csrf_token":"csrf-alice-12345678","note":"sess-alice-9f8e7d6c5b4a"}`, owner, "credential_in_body"},
		{"refused csrf plus api key value leaked in note", "https://a.test/x", jsonType, `{"csrf_token":"csrf-alice-12345678","note":"apikey-alice-00112233"}`, owner, "credential_in_body"},
		{"refused session cookie echoed in _csrf", "https://a.test/x", jsonType, `{"_csrf":"sess-alice-9f8e7d6c5b4a"}`, owner, "credential_in_body"},
		{"refused session_token cookie echoed in _csrf", "https://a.test/x", jsonType, `{"_csrf":"alice-session-1234"}`, []HARHeader{{Name: "Cookie", Value: "session_token=alice-session-1234"}}, "credential_in_body"},
		{"refused __Host-session cookie echoed in _csrf", "https://a.test/x", jsonType, `{"_csrf":"alice-session-1234"}`, []HARHeader{{Name: "Cookie", Value: "__Host-session=alice-session-1234"}}, "credential_in_body"},
		{"refused __Secure-session_token cookie echoed in _csrf", "https://a.test/x", jsonType, `{"_csrf":"alice-session-1234"}`, []HARHeader{{Name: "Cookie", Value: "__Secure-session_token=alice-session-1234"}}, "credential_in_body"},
		{"refused __HOST-SID cookie echoed in _csrf", "https://a.test/x", jsonType, `{"_csrf":"alice-session-1234"}`, []HARHeader{{Name: "Cookie", Value: "__HOST-SID=alice-session-1234"}}, "credential_in_body"},
		{"refused __Secure-auth_token cookie echoed in _csrf", "https://a.test/x", jsonType, `{"_csrf":"alice-session-1234"}`, []HARHeader{{Name: "Cookie", Value: "__Secure-auth_token=alice-session-1234"}}, "credential_in_body"},
		{"refused refresh_token cookie echoed in _csrf", "https://a.test/x", jsonType, `{"_csrf":"alice-refresh-1234"}`, []HARHeader{{Name: "Cookie", Value: "refresh_token=alice-refresh-1234"}}, "credential_in_body"},
		{"refused id_token cookie echoed in _csrf", "https://a.test/x", jsonType, `{"_csrf":"alice-idtoken-1234"}`, []HARHeader{{Name: "Cookie", Value: "id_token=alice-idtoken-1234"}}, "credential_in_body"},
		{"refused remember_me cookie echoed in _csrf", "https://a.test/x", jsonType, `{"_csrf":"alice-remember-1234"}`, []HARHeader{{Name: "Cookie", Value: "remember_me=alice-remember-1234"}}, "credential_in_body"},
		{"refused sso_token cookie echoed in _csrf", "https://a.test/x", jsonType, `{"_csrf":"alice-ssotoken-1234"}`, []HARHeader{{Name: "Cookie", Value: "sso_token=alice-ssotoken-1234"}}, "credential_in_body"},
		{"refused login_token cookie echoed in _csrf", "https://a.test/x", jsonType, `{"_csrf":"alice-logintok-1234"}`, []HARHeader{{Name: "Cookie", Value: "login_token=alice-logintok-1234"}}, "credential_in_body"},
		{"refused apikey cookie echoed in _csrf", "https://a.test/x", jsonType, `{"_csrf":"alice-apikeyval-1234"}`, []HARHeader{{Name: "Cookie", Value: "apikey=alice-apikeyval-1234"}}, "credential_in_body"},
		{"refused secret_csrf cookie echoed in _csrf", "https://a.test/x", jsonType, `{"_csrf":"alice-secretval-1234"}`, []HARHeader{{Name: "Cookie", Value: "secret_csrf=alice-secretval-1234"}}, "credential_in_body"},
		{"refused bearer cookie echoed in _csrf", "https://a.test/x", jsonType, `{"_csrf":"alice-bearerval-1234"}`, []HARHeader{{Name: "Cookie", Value: "bearer_tok=alice-bearerval-1234"}}, "credential_in_body"},
		{"refused password cookie echoed in _csrf", "https://a.test/x", jsonType, `{"_csrf":"alice-passwdval-1234"}`, []HARHeader{{Name: "Cookie", Value: "passwd=alice-passwdval-1234"}}, "credential_in_body"},
		{"refused bare token cookie echoed in _csrf", "https://a.test/x", jsonType, `{"_csrf":"alice-baretoken-1234"}`, []HARHeader{{Name: "Cookie", Value: "__Host-token=alice-baretoken-1234"}}, "credential_in_body"},
		{"refused session cookie echoed in sid", "https://a.test/x", jsonType, `{"sid":"sess-alice-9f8e7d6c5b4a"}`, owner, "credential_in_body"},
		{"refused csrf cookie colliding with session cookie value", "https://a.test/x", jsonType, `{"_csrf":"same-secret-12345678"}`, []HARHeader{{Name: "Cookie", Value: "sid=same-secret-12345678; XSRF-TOKEN=same-secret-12345678"}}, "credential_in_body"},
		{"refused csrf cookie colliding with short session cookie value", "https://a.test/x", jsonType, `{"_csrf":"same1234"}`, []HARHeader{{Name: "Cookie", Value: "__Host-session=same1234; XSRF-TOKEN=same1234"}}, "credential_in_body"},
		{"refused csrf cookie in non-csrf json field", "https://a.test/x", jsonType, `{"note":"csrf-alice-12345678"}`, owner, "credential_in_body"},
		{"refused csrf cookie leaked outside validated json span", "https://a.test/x", jsonType, `{"_csrf":"csrf-alice-12345678","note":"keep-csrf-alice-12345678-suffix"}`, owner, "credential_in_body"},
		{"refused decoded csrf cookie leaked outside validated json span", "https://a.test/x", jsonType, `{"_csrf":"alice-token+1=","note":"keep-alice-token+1=-suffix"}`, []HARHeader{{Name: "Cookie", Value: "XSRF-TOKEN=alice-token%2B1%3D"}}, "credential_in_body"},
		{"refused short csrf cookie leaked outside validated json span", "https://a.test/x", jsonType, `{"_csrf":"tok12345","note":"keep-tok12345-suffix"}`, []HARHeader{{Name: "Cookie", Value: "XSRF-TOKEN=tok12345"}}, "credential_in_body"},
		{"refused csrf cookie leaked outside validated form span", "https://a.test/x", form, "_csrf=csrf-alice-12345678&note=keep-csrf-alice-12345678-suffix", owner, "credential_in_body"},
		{"refused csrf cookie leaked outside validated multipart span", "https://a.test/x", multipartType, "--b\r\nContent-Disposition: form-data; name=\"csrf_token\"\r\n\r\ncsrf-alice-12345678\r\n--b\r\nContent-Disposition: form-data; name=\"note\"\r\n\r\nkeep-csrf-alice-12345678-suffix\r\n--b--", owner, "credential_in_body"},
		{"refused qp csrf cookie leaked outside validated multipart span", "https://a.test/x", multipartType, "--b\r\nContent-Disposition: form-data; name=\"csrf_token\"\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\nalice-token=3D1234\r\n--b\r\nContent-Disposition: form-data; name=\"note\"\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\nkeep-alice-token=3D1234-suffix\r\n--b--", []HARHeader{{Name: "Cookie", Value: "XSRF-TOKEN=alice-token=1234"}}, "credential_in_body"},
		{"refused duplicate json object key hiding password", "https://a.test/x", jsonType, `{"meta":{"password":"secret"},"meta":{"_csrf":"csrf-alice-12345678"}}`, owner, "credential_in_body"},
		{"refused duplicate json _csrf key hiding static secret", "https://a.test/x", jsonType, `{"_csrf":"static-secret","_csrf":"csrf-alice-12345678"}`, owner, "credential_in_body"},
		{"refused duplicate json _csrf key identical values", "https://a.test/x", jsonType, `{"_csrf":"csrf-alice-12345678","_csrf":"csrf-alice-12345678"}`, owner, "credential_in_body"},
		{"refused duplicate json unicode-escaped _csrf key", "https://a.test/x", jsonType, `{"_csrf":"static-secret","\u005fcsrf":"csrf-alice-12345678"}`, owner, "credential_in_body"},
		{"refused duplicate json sibling key alongside csrf", "https://a.test/x", jsonType, `{"a":1,"a":2,"_csrf":"csrf-alice-12345678"}`, owner, "credential_in_body"},
		{"refused duplicate json key inside array element", "https://a.test/x", jsonType, `{"items":[{"k":1,"k":2}],"_csrf":"csrf-alice-12345678"}`, owner, "credential_in_body"},
		{"refused unicode-escaped csrf in json", "https://a.test/x", jsonType, `{"_csrf":"csrf-alice-\u00312345678"}`, owner, "credential_in_body"},
		{"refused partial hex-escaped csrf in form", "https://a.test/x", form, "_csrf=%63srf-alice-12345678", owner, "credential_in_body"},
		{"refused multiple _csrf values where one does not match", "https://a.test/x", form, "_csrf=csrf-alice-12345678&_csrf=other", owner, "credential_in_body"},
		{"refused csrf cookie in URL unconditionally", "https://a.test/x?_csrf=csrf-alice-12345678", nil, "", owner, "credential_in_url"},
		{"refused csrf cookie value in URL query unconditionally", "https://a.test/x?q=csrf-alice-12345678", nil, "", owner, "credential_in_url"},
		{"refused json-escaped session slash in non-csrf field", "https://a.test/x", jsonType, `{"_csrf":"csrf-alice-12345678","note":"sess\/alice\/123456"}`, []HARHeader{{Name: "Cookie", Value: "sid=sess/alice/123456; XSRF-TOKEN=csrf-alice-12345678"}}, "credential_in_body"},
		{"refused json unicode-escaped session in non-csrf field", "https://a.test/x", jsonType, `{"_csrf":"csrf-alice-12345678","note":"sess\u002falice\u002f123456"}`, []HARHeader{{Name: "Cookie", Value: "sid=sess/alice/123456; XSRF-TOKEN=csrf-alice-12345678"}}, "credential_in_body"},
		{"refused json-escaped session in array element", "https://a.test/x", jsonType, `{"_csrf":"csrf-alice-12345678","items":["ok","sess\/alice\/123456"]}`, []HARHeader{{Name: "Cookie", Value: "sid=sess/alice/123456; XSRF-TOKEN=csrf-alice-12345678"}}, "credential_in_body"},
		{"refused json-escaped session in object key", "https://a.test/x", jsonType, `{"_csrf":"csrf-alice-12345678","sess\/alice\/123456":"ok"}`, []HARHeader{{Name: "Cookie", Value: "sid=sess/alice/123456; XSRF-TOKEN=csrf-alice-12345678"}}, "credential_in_body"},
		{"refused json-escaped session without csrf field", "https://a.test/x", jsonType, `{"note":"sess\/alice\/123456"}`, []HARHeader{{Name: "Cookie", Value: "sid=sess/alice/123456; XSRF-TOKEN=csrf-alice-12345678"}}, "credential_in_body"},
		{"refused json-escaped short csrf cookie outside span", "https://a.test/x", jsonType, `{"_csrf":"tok/1234","note":"tok\/1234"}`, []HARHeader{{Name: "Cookie", Value: "XSRF-TOKEN=tok/1234"}}, "credential_in_body"},
		{"refused form-escaped session in non-csrf field", "https://a.test/x", form, "_csrf=csrf-alice-12345678&note=sess%2falice%2f123456", []HARHeader{{Name: "Cookie", Value: "sid=sess/alice/123456; XSRF-TOKEN=csrf-alice-12345678"}}, "credential_in_body"},
		{"refused form hex-escaped session in non-csrf field", "https://a.test/x", form, "_csrf=csrf-alice-12345678&note=%73ess/alice/123456", []HARHeader{{Name: "Cookie", Value: "sid=sess/alice/123456; XSRF-TOKEN=csrf-alice-12345678"}}, "credential_in_body"},
		{"refused multipart qp-escaped session in non-csrf part", "https://a.test/x", multipartType, "--b\r\nContent-Disposition: form-data; name=\"csrf_token\"\r\n\r\ncsrf-alice-12345678\r\n--b\r\nContent-Disposition: form-data; name=\"note\"\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\nsess=2Falice=2F123456\r\n--b--", []HARHeader{{Name: "Cookie", Value: "sid=sess/alice/123456; XSRF-TOKEN=csrf-alice-12345678"}}, "credential_in_body"},
		{"refused multipart qp soft-wrap session in non-csrf part", "https://a.test/x", multipartType, "--b\r\nContent-Disposition: form-data; name=\"csrf_token\"\r\n\r\ncsrf-alice-12345678\r\n--b\r\nContent-Disposition: form-data; name=\"note\"\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\nsess/alice/=\r\n123456\r\n--b--", []HARHeader{{Name: "Cookie", Value: "sid=sess/alice/123456; XSRF-TOKEN=csrf-alice-12345678"}}, "credential_in_body"},
		{"refused quoted short csrf cookie", "https://a.test/x", jsonType, `{"_csrf":"short12"}`, []HARHeader{{Name: "Cookie", Value: `XSRF-TOKEN="short12"`}}, "credential_in_body"},
		{"refused quoted session cookie leaked unquoted in form", "https://a.test/x", form, "_csrf=csrf-alice-12345678&note=sess-alice-123456", []HARHeader{{Name: "Cookie", Value: `sid="sess-alice-123456"; XSRF-TOKEN="csrf-alice-12345678"`}}, "credential_in_body"},
		{"allowed multipart benign base64 note with valid csrf", "https://a.test/x", multipartType, "--b\r\nContent-Disposition: form-data; name=\"_csrf\"\r\n\r\nalice-token-1234\r\n--b\r\nContent-Disposition: form-data; name=\"note\"\r\nContent-Transfer-Encoding: base64\r\n\r\naGVsbG8=\r\n--b--", slashSessOwner, ""},
		{"refused multipart base64 note smuggling session cookie", "https://a.test/x", multipartType, "--b\r\nContent-Disposition: form-data; name=\"_csrf\"\r\n\r\nalice-token-1234\r\n--b\r\nContent-Disposition: form-data; name=\"note\"\r\nContent-Transfer-Encoding: base64\r\n\r\nc2Vzcy9hbGljZS8xMjM0NTY=\r\n--b--", slashSessOwner, "credential_in_body"},
		{"refused multipart unpadded base64 note smuggling session cookie", "https://a.test/x", multipartType, "--b\r\nContent-Disposition: form-data; name=\"_csrf\"\r\n\r\nalice-token-1234\r\n--b\r\nContent-Disposition: form-data; name=\"note\"\r\nContent-Transfer-Encoding: base64\r\n\r\nc2Vzcy9hbGljZS8xMjM0NTY\r\n--b--", slashSessOwner, "credential_in_body"},
		{"refused multipart wrapped base64 note smuggling session cookie", "https://a.test/x", multipartType, "--b\r\nContent-Disposition: form-data; name=\"_csrf\"\r\n\r\nalice-token-1234\r\n--b\r\nContent-Disposition: form-data; name=\"note\"\r\nContent-Transfer-Encoding: base64\r\n\r\nc2Vzcy9h\r\nbGljZS8xMjM0NTY=\r\n--b--", slashSessOwner, "credential_in_body"},
		{"refused multipart invalid base64 note", "https://a.test/x", multipartType, "--b\r\nContent-Disposition: form-data; name=\"_csrf\"\r\n\r\nalice-token-1234\r\n--b\r\nContent-Disposition: form-data; name=\"note\"\r\nContent-Transfer-Encoding: base64\r\n\r\n!!!not-base64!!!\r\n--b--", slashSessOwner, "credential_in_body"},
		{"refused multipart base64 note before csrf smuggling short csrf cookie", "https://a.test/x", multipartType, "--b\r\nContent-Disposition: form-data; name=\"note\"\r\nContent-Transfer-Encoding: base64\r\n\r\ndG9rMTIzNDU=\r\n--b\r\nContent-Disposition: form-data; name=\"_csrf\"\r\n\r\ntok12345\r\n--b--", []HARHeader{{Name: "Cookie", Value: "XSRF-TOKEN=tok12345"}}, "credential_in_body"},
		{"refused multipart unknown CTE on note", "https://a.test/x", multipartType, "--b\r\nContent-Disposition: form-data; name=\"_csrf\"\r\n\r\nalice-token-1234\r\n--b\r\nContent-Disposition: form-data; name=\"note\"\r\nContent-Transfer-Encoding: x-custom\r\n\r\nhello\r\n--b--", slashSessOwner, "credential_in_body"},
		{"refused multipart duplicate CTE header on note", "https://a.test/x", multipartType, "--b\r\nContent-Disposition: form-data; name=\"_csrf\"\r\n\r\nalice-token-1234\r\n--b\r\nContent-Disposition: form-data; name=\"note\"\r\nContent-Transfer-Encoding: 7bit\r\nContent-Transfer-Encoding: base64\r\n\r\naGVsbG8=\r\n--b--", slashSessOwner, "credential_in_body"},
		{"refused multipart malformed quoted-printable note", "https://a.test/x", multipartType, "--b\r\nContent-Disposition: form-data; name=\"_csrf\"\r\n\r\nalice-token-1234\r\n--b\r\nContent-Disposition: form-data; name=\"note\"\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\nhello\x01world\r\n--b--", slashSessOwner, "credential_in_body"},
		{"refused multipart base64 on csrf part itself", "https://a.test/x", multipartType, "--b\r\nContent-Disposition: form-data; name=\"_csrf\"\r\nContent-Transfer-Encoding: base64\r\n\r\nYWxpY2UtdG9rZW4tMTIzNA==\r\n--b--", slashSessOwner, "credential_in_body"},
		{"refused percent-encoded JWT cookie and json _csrf", "https://a.test/x", jsonType, `{"_csrf":"` + pctJWT + `"}`, []HARHeader{{Name: "Cookie", Value: "XSRF-TOKEN=" + pctJWT}}, "credential_in_body"},
		{"refused double-percent-encoded JWT cookie and json _csrf", "https://a.test/x", jsonType, `{"_csrf":"` + dblPctJWT + `"}`, []HARHeader{{Name: "Cookie", Value: "XSRF-TOKEN=" + dblPctJWT}}, "credential_in_body"},
		{"refused quoted-printable =2E JWT in multipart _csrf", "https://a.test/x", multipartType, "--b\r\nContent-Disposition: form-data; name=\"_csrf\"\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n" + qpJWT + "\r\n--b--", []HARHeader{{Name: "Cookie", Value: "XSRF-TOKEN=" + accessJWT("alice", "c2ln")}}, "credential_in_body"},
		{"refused quoted-printable =2E JWT in multipart non-csrf note", "https://a.test/x", multipartType, "--b\r\nContent-Disposition: form-data; name=\"_csrf\"\r\n\r\nalice-token-1234\r\n--b\r\nContent-Disposition: form-data; name=\"note\"\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n" + qpJWT + "\r\n--b--", slashSessOwner, "credential_in_body"},
		{"allowed normal alice-token-1234 json _csrf", "https://a.test/x", jsonType, `{"_csrf":"alice-token-1234"}`, slashSessOwner, ""},
		{"allowed raw percent-encoded csrf cookie alone", "https://a.test/x", jsonType, `{"_csrf":"alice%2Ftoken1234"}`, []HARHeader{{Name: "Cookie", Value: "XSRF-TOKEN=alice%2Ftoken1234"}}, ""},
		{"refused path-decoded remnant of raw percent-encoded csrf cookie in note", "https://a.test/x", jsonType, `{"_csrf":"alice%2Ftoken1234","note":"alice/token1234"}`, []HARHeader{{Name: "Cookie", Value: "XSRF-TOKEN=alice%2Ftoken1234"}}, "credential_in_body"},
		{"refused query-decoded remnant of raw plus csrf cookie in note", "https://a.test/x", jsonType, `{"_csrf":"alice+token1234","note":"alice token1234"}`, []HARHeader{{Name: "Cookie", Value: "XSRF-TOKEN=alice+token1234"}}, "credential_in_body"},
		{"refused path-escaped remnant of raw space csrf cookie in note", "https://a.test/x", jsonType, `{"_csrf":"alice token1234","note":"alice%20token1234"}`, []HARHeader{{Name: "Cookie", Value: "XSRF-TOKEN=alice token1234"}}, "credential_in_body"},
		{"refused decoded percent-encoded session cookie in note", "https://a.test/x", jsonType, `{"_csrf":"csrf-alice-12345678","note":"sess/alice/123456"}`, []HARHeader{{Name: "Cookie", Value: "sid=sess%2Falice%2F123456; XSRF-TOKEN=csrf-alice-12345678"}}, "credential_in_body"},
		{"allowed percent-encoded session cookie when not leaked", "https://a.test/x", jsonType, `{"_csrf":"csrf-alice-12345678","note":"benign"}`, []HARHeader{{Name: "Cookie", Value: "sid=sess%2Falice%2F123456; XSRF-TOKEN=csrf-alice-12345678"}}, ""},
		{"refused decoded query-encoded session cookie in note", "https://a.test/x", jsonType, `{"_csrf":"csrf-alice-12345678","note":"sess alice 123456"}`, []HARHeader{{Name: "Cookie", Value: "sid=sess+alice+123456; XSRF-TOKEN=csrf-alice-12345678"}}, "credential_in_body"},
		{"refused decoded quoted percent-encoded session cookie in note", "https://a.test/x", jsonType, `{"_csrf":"csrf-alice-12345678","note":"sess/alice/123456"}`, []HARHeader{{Name: "Cookie", Value: `sid="sess%2Falice%2F123456"; XSRF-TOKEN=csrf-alice-12345678`}}, "credential_in_body"},
		{"refused decoded percent-encoded auth header in note", "https://a.test/x", jsonType, `{"_csrf":"csrf-alice-12345678","note":"sess/alice/123456"}`, []HARHeader{{Name: "Cookie", Value: "XSRF-TOKEN=csrf-alice-12345678"}, {Name: "Authorization", Value: "Bearer sess%2Falice%2F123456"}}, "credential_in_body"},
		{"refused short path-decoded csrf remnant in note", "https://a.test/x", jsonType, `{"_csrf":"ab%2Fcdef","note":"ab/cdef"}`, []HARHeader{{Name: "Cookie", Value: "XSRF-TOKEN=ab%2Fcdef"}}, "credential_in_body"},
		{"allowed short percent-encoded csrf alone", "https://a.test/x", jsonType, `{"_csrf":"ab%2Fcdef"}`, []HARHeader{{Name: "Cookie", Value: "XSRF-TOKEN=ab%2Fcdef"}}, ""},
		{"refused short query-decoded csrf remnant in note", "https://a.test/x", jsonType, `{"_csrf":"ab+cdefg","note":"ab cdefg"}`, []HARHeader{{Name: "Cookie", Value: "XSRF-TOKEN=ab+cdefg"}}, "credential_in_body"},
		{"allowed short query-encoded csrf alone", "https://a.test/x", jsonType, `{"_csrf":"ab+cdefg"}`, []HARHeader{{Name: "Cookie", Value: "XSRF-TOKEN=ab+cdefg"}}, ""},
		{"refused decorated carried header containing raw csrf cookie", "https://a.test/x", []HARHeader{{Name: "Content-Type", Value: "application/json"}, {Name: "X-Check", Value: "token=alice-token-1234"}}, `{"_csrf":"alice-token-1234"}`, slashSessOwner, "credential_in_body"},
		{"refused decorated carried header containing raw csrf cookie with empty body", "https://a.test/x", []HARHeader{{Name: "X-Check", Value: "token=alice-token-1234"}}, "", slashSessOwner, "credential_in_body"},
		{"refused decorated carried header containing decoded csrf cookie", "https://a.test/x", []HARHeader{{Name: "Content-Type", Value: "application/json"}, {Name: "X-Check", Value: "token=alice/token1234"}}, `{"_csrf":"alice/token1234"}`, []HARHeader{{Name: "Cookie", Value: "sid=sess-alice-9f8e7d6c5b4a; XSRF-TOKEN=alice%2Ftoken1234"}}, "credential_in_body"},
		{"refused decorated carried header containing encoded csrf cookie", "https://a.test/x", []HARHeader{{Name: "Content-Type", Value: "application/json"}, {Name: "X-Check", Value: "token=alice%2Ftoken1234"}}, `{"_csrf":"alice/token1234"}`, []HARHeader{{Name: "Cookie", Value: "sid=sess-alice-9f8e7d6c5b4a; XSRF-TOKEN=alice/token1234"}}, "credential_in_body"},
		{"refused decorated carried header containing quoted csrf cookie", "https://a.test/x", []HARHeader{{Name: "Content-Type", Value: "application/json"}, {Name: "X-Check", Value: "token=alice-token-1234"}}, `{"_csrf":"alice-token-1234"}`, []HARHeader{{Name: "Cookie", Value: `sid=sess-alice-9f8e7d6c5b4a; XSRF-TOKEN="alice-token-1234"`}}, "credential_in_body"},
		{"refused decorated credential header containing csrf cookie", "https://a.test/x", []HARHeader{{Name: "Content-Type", Value: "application/json"}, {Name: "X-CSRF-Context", Value: "token=alice-token-1234"}}, `{"_csrf":"alice-token-1234"}`, slashSessOwner, "credential_in_body"},
		{"allowed exact carried csrf header alongside body", "https://a.test/x", []HARHeader{{Name: "Content-Type", Value: "application/json"}, {Name: "X-Nonce", Value: "alice-token-1234"}}, `{"_csrf":"alice-token-1234"}`, slashSessOwner, ""},
		{"allowed preference cookie matching protocol metadata Content-Type", "https://a.test/x", []HARHeader{{Name: "Content-Type", Value: "application/json"}}, `{"quantity":3}`, []HARHeader{{Name: "Cookie", Value: "sid=sess-alice-9f8e7d6c5b4a; format=application/json"}}, ""},
		{"refused short 11-byte session cookie leaked in json note alongside csrf", "https://a.test/x", jsonType, `{"_csrf":"alice-token-1234","note":"r4Nd0m8xyZ1"}`, []HARHeader{{Name: "Cookie", Value: "sid=r4Nd0m8xyZ1; XSRF-TOKEN=alice-token-1234"}}, "credential_in_body"},
		{"refused short 4-byte session cookie leaked in json note alongside csrf", "https://a.test/x", jsonType, `{"_csrf":"alice-token-1234","note":"a1b2"}`, []HARHeader{{Name: "Cookie", Value: "sid=a1b2; XSRF-TOKEN=alice-token-1234"}}, "credential_in_body"},
		{"refused short quoted session cookie leaked in json note alongside csrf", "https://a.test/x", jsonType, `{"_csrf":"alice-token-1234","note":"r4Nd0m8xyZ1"}`, []HARHeader{{Name: "Cookie", Value: `sid="r4Nd0m8xyZ1"; XSRF-TOKEN=alice-token-1234`}}, "credential_in_body"},
		{"refused short percent-encoded session cookie leaked decoded in json note", "https://a.test/x", jsonType, `{"_csrf":"alice-token-1234","note":"r4Nd/8xy"}`, []HARHeader{{Name: "Cookie", Value: "sid=r4Nd%2F8xy; XSRF-TOKEN=alice-token-1234"}}, "credential_in_body"},
		{"refused short __Host-sid session cookie leaked in json note alongside csrf", "https://a.test/x", jsonType, `{"_csrf":"alice-token-1234","note":"r4Nd0m8xyZ1"}`, []HARHeader{{Name: "Cookie", Value: "__Host-sid=r4Nd0m8xyZ1; XSRF-TOKEN=alice-token-1234"}}, "credential_in_body"},
		{"refused short bearer token leaked in json note alongside csrf", "https://a.test/x", jsonType, `{"_csrf":"alice-token-1234","note":"r4Nd0m8xyZ1"}`, []HARHeader{{Name: "Cookie", Value: "XSRF-TOKEN=alice-token-1234"}, {Name: "Authorization", Value: "Bearer r4Nd0m8xyZ1"}}, "credential_in_body"},
		{"allowed authorization scheme word in note without leaking short bearer token", "https://a.test/x", jsonType, `{"_csrf":"alice-token-1234","note":"Bearer auth mode"}`, []HARHeader{{Name: "Cookie", Value: "XSRF-TOKEN=alice-token-1234"}, {Name: "Authorization", Value: "Bearer r4Nd0m8xyZ1"}}, ""},
		{"refused short x-api-key leaked in json note alongside csrf", "https://a.test/x", jsonType, `{"_csrf":"alice-token-1234","note":"k9x8y7z6"}`, []HARHeader{{Name: "Cookie", Value: "XSRF-TOKEN=alice-token-1234"}, {Name: "X-Api-Key", Value: "k9x8y7z6"}}, "credential_in_body"},
		{"allowed short preference theme cookie alongside short session cookie", "https://a.test/x", jsonType, `{"_csrf":"alice-token-1234","note":"dark mode"}`, []HARHeader{{Name: "Cookie", Value: "sid=r4Nd0m8xyZ1; theme=dark; XSRF-TOKEN=alice-token-1234"}}, ""},
		{"allowed short preference lang cookie alongside short session cookie", "https://a.test/x", jsonType, `{"_csrf":"alice-token-1234","note":"en-US"}`, []HARHeader{{Name: "Cookie", Value: "sid=r4Nd0m8xyZ1; lang=en-US; XSRF-TOKEN=alice-token-1234"}}, ""},
		{"refused lowercase percent-escaped session cookie in json note", "https://a.test/x", jsonType, `{"_csrf":"alice-token-1234","note":"sess%2falice%2f123456"}`, slashSessOwner, "credential_in_body"},
		{"refused uppercase percent-escaped session cookie in json note", "https://a.test/x", jsonType, `{"_csrf":"alice-token-1234","note":"sess%2Falice%2F123456"}`, slashSessOwner, "credential_in_body"},
		{"refused mixed-case percent-escaped session cookie in json note", "https://a.test/x", jsonType, `{"_csrf":"alice-token-1234","note":"sess%2falice%2F123456"}`, slashSessOwner, "credential_in_body"},
		{"allowed valid csrf-only json body alongside slash session cookie", "https://a.test/x", jsonType, `{"_csrf":"alice-token-1234","note":"plain-public-note"}`, slashSessOwner, ""},
		{"refused lowercase percent-escaped cookie value matching uppercase percent-encoded session cookie", "https://a.test/x", jsonType, `{"_csrf":"alice-token-1234","note":"sess%2falice%2f123456"}`, []HARHeader{{Name: "Cookie", Value: "sid=sess%2Falice%2F123456; XSRF-TOKEN=alice-token-1234"}}, "credential_in_body"},
		{"refused space-plus-slash session cookie leaked with %20 and lowercase %2f", "https://a.test/x", jsonType, `{"_csrf":"alice-token-1234","note":"sess%20alice%2f123456"}`, []HARHeader{{Name: "Cookie", Value: "sid=sess alice/123456; XSRF-TOKEN=alice-token-1234"}}, "credential_in_body"},
		{"refused short csrf cookie leaked in json note with lowercase %2f", "https://a.test/x", jsonType, `{"_csrf":"tok/1234","note":"tok%2f1234"}`, []HARHeader{{Name: "Cookie", Value: "XSRF-TOKEN=tok/1234"}}, "credential_in_body"},
		{"refused lowercase percent-escaped session cookie in URL query", "https://a.test/x?note=sess%2falice%2f123456", jsonType, `{"_csrf":"alice-token-1234"}`, slashSessOwner, "credential_in_url"},
		{"refused lowercase percent-escaped csrf cookie in User-Agent alongside literal percent", "https://a.test/x", []HARHeader{{Name: "Content-Type", Value: "application/json"}, {Name: "User-Agent", Value: "App/1.0 (100% alice%2ftoken1234)"}}, `{"_csrf":"alice/token1234"}`, []HARHeader{{Name: "Cookie", Value: "sid=sess-alice-9f8e7d6c5b4a; XSRF-TOKEN=alice/token1234"}}, "credential_in_body"},
		{"allowed non-percent case difference in session cookie text", "https://a.test/x", jsonType, `{"_csrf":"alice-token-1234","note":"sess%2fALICE%2f123456"}`, slashSessOwner, ""},
	} {
		refusal, _ := AccessReplayRefusal(AccessExchange{Method: "POST", URL: c.url, Headers: c.headers, Body: []byte(c.body)}, c.owner)
		if refusal != c.want {
			t.Errorf("%s: refusal = %q, want %q", c.name, refusal, c.want)
		}
	}

	// Verify control valid CSRF-only JSON body with slash session cookie is still admitted and swapped cleanly.
	ctrlExchange := AccessExchange{
		Method:  "POST",
		URL:     "https://a.test/x",
		Headers: append(slices.Clone(slashSessOwner), jsonType...),
		Body:    []byte(`{"_csrf":"alice-token-1234","note":"plain-public-note"}`),
	}
	csrfCtrl := AnalyzeAccessCookieCSRF(ctrlExchange, slashSessOwner)
	if !csrfCtrl.HasBody() {
		t.Fatalf("expected control JSON body to have CSRF body swap, got %+v", csrfCtrl)
	}
	_, carriedCtrl := SplitAccessHeaders(ctrlExchange.Headers)
	bobCtrl := []HARHeader{{Name: "Cookie", Value: "sid=sess/bob/654321; XSRF-TOKEN=bob-token-9999"}}
	extraCtrl, swappedCtrl, swapReason := ApplyAccessCookieCSRFWithReason(csrfCtrl, csrfCtrl.StripCarried(carriedCtrl), bobCtrl, ctrlExchange.Body)
	if swapReason != "" || len(extraCtrl) != 0 || string(swappedCtrl) != `{"_csrf":"bob-token-9999","note":"plain-public-note"}` {
		t.Fatalf("control swap: extra=%+v body=%q reason=%q", extraCtrl, swappedCtrl, swapReason)
	}
}

func TestAccessRoutesHoldNoSecret(t *testing.T) {
	if o := AccessOrigin("HTTPS://A.test./x"); o != "https://a.test:443" {
		t.Errorf("origin = %q", o)
	}
	if AccessOrigin("ftp://a.test/") != "" || AccessOrigin("/x") != "" {
		t.Error("a URL without a web origin has one")
	}
	route, object := AccessRoute("https://a.test/api/orders/1001?token=SECRET")
	if route != "/api/orders/{id}" || !object {
		t.Errorf("route = %q %v", route, object)
	}
	to := func(l string) string {
		return AccessRedirect("https://a.test/x", answer(302, "", HARHeader{"Location", l}))
	}
	if got := to("/signin?next=/x&ticket=SECRET"); got != "/signin" {
		t.Errorf("redirect = %q", got)
	}
	if got := to("https://b.test/cb?code=SECRET"); got != "another origin: /cb" {
		t.Errorf("redirect = %q", got)
	}
}

func TestAccessExchangeStaysInTheTask(t *testing.T) {
	tr, _ := openTraffic(t)
	record := func(task string, incomplete bool) string {
		id, err := tr.RecordWireExchange(WireExchange{TaskID: task, Method: "POST", URL: "http://a.test/x?q=1", Status: 200, Incomplete: incomplete,
			RequestHead: []byte("POST /x?q=1 HTTP/1.1\r\nHost: a.test\r\nCookie: sid=1\r\n\r\n"), RequestBody: []byte("in"),
			ResponseHead: []byte("HTTP/1.1 200 OK\r\nX-A: b\r\n\r\n"), ResponseBody: []byte("out")})
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	mine, other, cut := record("42", false), record("43", false), record("42", true)
	x, err := tr.AccessExchange(t.Context(), 42, " "+mine+" ")
	if err != nil || x.ID != mine || x.Method != "POST" || x.URL != "http://a.test/x?q=1" || string(x.Body) != "in" ||
		x.Answer.Status != 200 || string(x.Answer.Body) != "out" || !x.Answer.Whole ||
		findHeaderValue(x.Headers, "Cookie") != "sid=1" || findHeaderValue(x.Answer.Headers, "X-A") != "b" {
		t.Errorf("exchange = %+v, %v", x, err)
	}
	for sent, want := range map[string]string{"2\r\nin\r\n1;x=y\r\n!\r\n0\r\n\r\n": "in!", "0\r\n\r\n": "", `{"stored":"plain"}`: `{"stored":"plain"}`} {
		id, err := tr.RecordWireExchange(WireExchange{TaskID: "42", Method: "POST", URL: "http://a.test/x", Status: 200,
			RequestHead: []byte("POST /x HTTP/1.1\r\nHost: a.test\r\nTransfer-Encoding: chunked\r\n\r\n"), RequestBody: []byte(sent),
			ResponseHead: []byte("HTTP/1.1 200 OK\r\n\r\n")})
		if err != nil {
			t.Fatal(err)
		}
		if x, err := tr.AccessExchange(t.Context(), 42, id); err != nil || string(x.Body) != want {
			t.Errorf("request body %q is read as %q, %v", sent, x.Body, err)
		}
	}
	for _, id := range []string{other, cut, "", "1-1"} {
		if _, err := tr.AccessExchange(t.Context(), 42, id); err == nil {
			t.Errorf("exchange %q can be read", id)
		}
	}
}

func TestBlindResponseSecretsPreservesClassifiedCodeSecrets(t *testing.T) {
	t.Parallel()
	htmlBody := []byte(`<form><input type="password" name="code" value="issued12345"></form>`)
	if got := BlindResponseSecrets(200, []HARHeader{{Name: "Content-Type", Value: "text/html"}}, htmlBody); !slices.Contains(got, "issued12345") {
		t.Fatalf("HTML password input code not extracted: %v", got)
	}
	nestedJSON := []byte(`{"access_token":{"code":"issued12345"}}`)
	if got := BlindResponseSecrets(200, []HARHeader{{Name: "Content-Type", Value: "application/json"}}, nestedJSON); !slices.Contains(got, "issued12345") {
		t.Fatalf("nested credential JSON code not extracted: %v", got)
	}
	plainErr := []byte(`{"code":"NOT_FOUND","error":"missing"}`)
	if got := BlindResponseSecrets(404, []HARHeader{{Name: "Content-Type", Value: "application/json"}}, plainErr); slices.Contains(got, "NOT_FOUND") {
		t.Fatalf("ordinary error code should not be treated as secret: %v", got)
	}
}
