package traffic

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"slices"
	"strings"
	"testing"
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
		{"Host", "a.test"}, {"Cookie", "sid=1"}, {"authorization", "Bearer x"}, {"X-Api-Key", "k"}, {"X-CSRF-Token", "c"},
		{"X-User-Id", "5"}, {"X-Custom", accessJWT("alice", "c2ln")}, {"User-Agent", "ua"}, {"Accept", "*/*"}, {"referer", "https://a.test/"}, {"Sec-Fetch-User", "?1"},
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
	if got := names(credentials); got != "Cookie authorization X-Api-Key X-CSRF-Token X-User-Id X-Custom" {
		t.Errorf("credentials = %s", got)
	}
	if got := names(carried); got != "User-Agent Accept referer Sec-Fetch-User" {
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
