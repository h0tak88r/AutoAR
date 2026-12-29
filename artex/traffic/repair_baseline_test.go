package traffic

import (
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"
)

func TestRepairBaseline(t *testing.T) {
	t.Parallel()
	tr, _ := openTraffic(t)
	ctx := context.Background()
	ids := map[string]string{}
	add := func(name, task, method, target, cookie, body, answerHead, answer string, incomplete bool, headers ...string) {
		t.Helper()
		head := method + " " + target + " HTTP/1.1\r\nHost: a.test\r\n"
		if cookie != "" {
			head += "Cookie: " + cookie + "\r\n"
		}
		if body != "" {
			head += "Content-Type: application/x-www-form-urlencoded\r\n"
		}
		for _, h := range headers {
			head += h + "\r\n"
		}
		rawURL := target
		if strings.HasPrefix(target, "/") {
			rawURL = "https://a.test" + target
		}
		id, err := tr.RecordWireExchange(WireExchange{TaskID: task, Method: method, URL: rawURL, RequestHead: []byte(head + "\r\n"), RequestBody: []byte(body),
			ResponseHead: []byte("HTTP/1.1 " + answerHead + "\r\n\r\n"), ResponseBody: []byte(answer), Incomplete: incomplete})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tr.DB().Exec(`UPDATE exchanges SET ts=1000 WHERE id=?`, id); err != nil {
			t.Fatal(err)
		}
		ids[name] = id
	}
	get := func(name, target, cookie, answerHead, answer string) {
		t.Helper()
		add(name, "7", "GET", target, cookie, "", answerHead, answer, false)
	}
	look := func(name string) string {
		t.Helper()
		failed, err := tr.AccessExchange(ctx, 7, ids[name])
		if err != nil {
			t.Fatal(err)
		}
		x, ok, err := tr.RepairBaseline(ctx, 7, failed)
		if err != nil || ok != (x.ID != "") {
			t.Fatalf("%s: %v %v %v", name, x.ID, ok, err)
		}
		for n, id := range ids {
			if ok && id == x.ID {
				return n
			}
		}
		return ""
	}
	const okHead, payload = "200 OK", "%3Cscript%3E"

	// All rows have the same second: the order of the rows decides.
	get("first", "/s?q=1", "sid=alice0001", okHead, "one")
	get("second", "/s?q=2", "sid=bobby0002", okHead, "two")
	get("error", "/s?q=3", "sid=alice0001", "500 Oops", "no")
	get("payload", "/s?q="+payload, "sid=alice0001", okHead, "p")
	get("other route", "/t?q=1", "sid=alice0001", okHead, "t")
	add("other task", "8", "GET", "/s?q=4", "sid=alice0001", "", okHead, "x", false)
	add("other method", "7", "PUT", "/s?q=4", "sid=alice0001", "", okHead, "x", false)
	add("cut", "7", "GET", "/s?q=4", "sid=alice0001", "", okHead, "x", true)
	add("other port", "7", "GET", "https://a.test:8443/s?q=4", "sid=alice0001", "", okHead, "x", false)
	get("failed", "/s?q=9", "sid=alice0001", "403 Forbidden", "no")
	get("later", "/s?q=5", "sid=alice0001", okHead, "x")
	if got := look("failed"); got != "first" {
		t.Errorf("the same account: %q", got)
	}
	get("third account", "/s?q=9", "sid=carol0003", "403 Forbidden", "no")
	if got := look("third account"); got != "later" {
		t.Errorf("no exchange of the account: the newest one, got %q", got)
	}
	if got := look("first"); got != "" {
		t.Errorf("nothing came before: %q", got)
	}
	if got := look("other route"); got != "" {
		t.Errorf("another route: %q", got)
	}

	// An accepted request is not compared with itself, a refused one is.
	get("page", "/p?q=1", "", okHead, "x")
	get("page again", "/p?q=1", "", okHead, "x")
	if got := look("page again"); got != "" {
		t.Errorf("the same request: %q", got)
	}
	get("page refused", "/p?q=1", "", "403 Forbidden", "x")
	if got := look("page refused"); got != "page again" {
		t.Errorf("the same request before the refusal: %q", got)
	}

	// Redirects.
	get("away", "/r?u=1", "", "302 Found\r\nLocation: /one", "")
	get("to the login", "/r?u=2", "", "302 Found\r\nLocation: /login", "")
	get("no way", "/r?u=3", "", "302 Found\r\nLocation: /two", "")
	if got := look("no way"); got != "away" {
		t.Errorf("a redirect: %q", got)
	}
	get("no page", "/r?u=4", "", "404 Not Found", "")
	if got := look("no page"); got != "" {
		t.Errorf("a redirect is no normal answer for an error: %q", got)
	}

	// A login form with 200 is what an ended session gets for every page. Only the login
	// page itself has it as its normal answer.
	const loginForm = `<input type="password">`
	for _, route := range []string{"/go", "/login"} {
		get(route+" 1", route+"?n=1", "", okHead, "one")
		get(route+" 2", route+"?n=2", "", okHead, loginForm)
		get(route+" 3", route+"?n=3", "", okHead, "three")
	}
	if a, b := look("/go 3"), look("/login 3"); a != "/go 1" || b != "/login 2" {
		t.Errorf("before a login form: %q and %q", a, b)
	}

	// Payloads in a body cost a read; only a few are read.
	add("normal form", "7", "POST", "/f", "", "q=1", okHead, "x", false)
	for i := range repairBaselineReads - 1 {
		add(fmt.Sprint("form payload ", i), "7", "POST", "/f", "", fmt.Sprintf("q=%d%s", i, payload), okHead, "x", false)
	}
	add("form", "7", "POST", "/f", "", "q=2", okHead, "x", false)
	if got := look("form"); got != "normal form" {
		t.Errorf("behind payloads in bodies: %q", got)
	}
	// What another task did or what was cut takes none of the reads.
	add("normal form 3", "7", "POST", "/h", "", "q=1", okHead, "x", false)
	for i := range repairBaselineReads {
		add(fmt.Sprint("cut ", i), "7", "POST", "/h", "", "q=3", okHead, "x", true)
		add(fmt.Sprint("other task ", i), "8", "POST", "/h", "", "q=3", okHead, "x", false)
	}
	// A partial capture belongs to no task now. An older store may say otherwise.
	if _, err := tr.DB().Exec(`UPDATE exchanges SET task_id='7' WHERE incomplete=1`); err != nil {
		t.Fatal(err)
	}
	add("form 3", "7", "POST", "/h", "", "q=2", okHead, "x", false)
	if got := look("form 3"); got != "normal form 3" {
		t.Errorf("behind the rows of another task: %q", got)
	}
	add("normal form 2", "7", "POST", "/g", "", "q=1", okHead, "x", false)
	for i := range repairBaselineReads {
		add(fmt.Sprint("form payload 2 ", i), "7", "POST", "/g", "", fmt.Sprintf("q=%d%s", i, payload), okHead, "x", false)
	}
	add("form 2", "7", "POST", "/g", "", "q=2", okHead, "x", false)
	if got := look("form 2"); got != "" {
		t.Errorf("more reads than allowed: %q", got)
	}

	// Rows of another host are not looked through, and neither is an answer that is no
	// page or cannot be read.
	get("far behind", "/w?q=1", "", okHead, "x")
	for i := range repairBaselineRows {
		get(fmt.Sprint("other host ", i), "https://b.test/w?q=3", "", okHead, "x")
	}
	get("switched", "/w?q=3", "", "101 Switching Protocols", "")
	get("not decoded", "/w?q=3", "", okHead+"\r\nContent-Encoding: gzip", "x")
	get("behind them", "/w?q=2", "", okHead, "x")
	if got := look("behind them"); got != "far behind" {
		t.Errorf("behind the rows of another host: %q", got)
	}
	add("normal gzip", "7", "POST", "/z", "", "q=1", okHead, "x", false)
	var packed bytes.Buffer
	zw := gzip.NewWriter(&packed)
	_, _ = zw.Write([]byte("q=" + payload))
	_ = zw.Close()
	add("packed payload", "7", "POST", "/z", "", packed.String(), okHead, "x", false, "Content-Encoding: gzip")
	add("behind it", "7", "POST", "/z", "", "q=2", okHead, "x", false)
	if got := look("behind it"); got != "normal gzip" {
		t.Errorf("behind an encoded payload: %q", got)
	}

	// The time counts before the order of the rows.
	at := func(name string, ts int) {
		t.Helper()
		get(name, "/c?q="+strconv.Itoa(ts), "", okHead, "x")
		if _, err := tr.DB().Exec(`UPDATE exchanges SET ts=? WHERE id=?`, ts, ids[name]); err != nil {
			t.Fatal(err)
		}
	}
	at("at 5", 5)
	at("at 3", 3)
	at("at 9", 9)
	if got := look("at 9"); got != "at 5" {
		t.Errorf("the newest one: %q", got)
	}

	ctx, cancel := context.WithCancel(ctx)
	cancel()
	if _, ok, err := tr.RepairBaseline(ctx, 7, AccessExchange{ID: ids["failed"]}); err == nil || ok {
		t.Error("a cancelled lookup")
	}
	if _, _, err := (*Traffic)(nil).RepairBaseline(ctx, 7, AccessExchange{}); err == nil {
		t.Error("no store")
	}
}

func TestLoginHelpers(t *testing.T) {
	t.Parallel()
	to := func(status int, target string) AccessAnswer {
		return answer(status, "", HARHeader{"Location", target})
	}
	for _, c := range []struct {
		url  string
		a    AccessAnswer
		want bool
	}{
		{"https://a.test/x", to(302, "/login?next=/x"), true},
		{"https://a.test/x", to(302, "/home"), false},
		{"https://a.test/x", to(200, "/login"), false},
		{"https://a.test/x", to(400, "/login"), false},
		{"https://a.test/login", to(302, "/login?step=2"), false},
		{"https://a.test/Register", to(302, "/login"), false},
		{"https://a.test/password/reset", to(302, "/login"), false},
		{"https://a.test/logout", to(302, "/login"), false},
		{"https://a.test/x?next=/logout", to(302, "/login"), true},
		{"://", to(302, "/login"), false},
	} {
		if got := LoginRedirect(c.url, c.a); got != c.want {
			t.Errorf("%s: %v", c.url, got)
		}
	}
	for _, path := range []string{"signup", "sign-up", "sign_up", "forgot", "recovery", "activate", "verify", "confirm", "invite/7"} {
		if LoginRedirect("https://a.test/"+path, to(302, "/login")) {
			t.Errorf("%s leads to the login page when it works", path)
		}
	}
	if !LoginRoute("https://a.test/Login") || LoginRoute("https://a.test/x?u=/login") || LoginRoute("://") {
		t.Error("LoginRoute")
	}
	if !AsksForLogin(answer(200, `<input name=p type="password">`)) || AsksForLogin(answer(200, `<input name=password>`)) {
		t.Error("AsksForLogin")
	}
	if !LooksLikePayload("' or 1=1") || LooksLikePayload("alice@shop.test") {
		t.Error("LooksLikePayload")
	}
}

func sentText(values []SentValue) string {
	var out []string
	for _, v := range values {
		s := v.In + ":" + v.Name + "=" + v.Value
		if v.Secret {
			s += "!"
		}
		out = append(out, s)
	}
	return strings.Join(out, " ")
}

func TestSentValues(t *testing.T) {
	t.Parallel()
	jwt := accessJWT("alice", "c2ln")
	const form = "application/x-www-form-urlencoded"
	for _, c := range []struct {
		name, url, contentType, body string
		headers                      []HARHeader
		want                         string
	}{
		{"path and query", "https://a.test/u/7%27/x?q=a%20b&token=t1&&flag", "", "", nil, "path:0=u path:1=7' path:2=x query:q=a b query:token=t1! query:flag="},
		{"root", "https://a.test/", "", "", nil, ""},
		{"a token in the path", "https://a.test/r/" + jwt, "", "", nil, "path:0=r path:1=" + jwt + "!"},
		{"a reset token and an object", "https://a.test/reset/Zq7Lm2Xc9Vb4NkTr5Yw8/orders/17", "", "", nil, "path:0=reset path:1=Zq7Lm2Xc9Vb4NkTr5Yw8! path:2=orders path:3=17"},
		{"an object with a UUID", "https://a.test/o/0b8cc193-d0a4-4e3e-8d2d-a6c4b6134b93", "", "", nil, "path:0=o path:1=0b8cc193-d0a4-4e3e-8d2d-a6c4b6134b93"},
		{"one-time credentials", "https://a.test/?code=c1&ticket=t1&next=%2F%3Fcode%3Dc2", form, "SAMLResponse=r1&barcode=b", nil,
			"query:code=c1! query:ticket=t1! query:next=/?code=c2 query:code=c2! form:SAMLResponse=r1! form:barcode=b"},
		{"more of them", "https://a.test/?client_assertion=a1&wresult=w1&=v", "Application/X-WWW-Form-Urlencoded", "a=1", nil, "query:client_assertion=a1! query:wresult=w1! query:=v form:a=1"},
		{"one in JSON", "https://a.test/", "application/json", `{"code":"c1"}`, nil, "json:code=c1!"},
		{"user info", "https://bob:pw123@a.test/", "", "", nil, "url:userinfo=pw123!"},
		{"a credential in a URL", "https://a.test/?next=https%3A%2F%2Fa.test%2F%3Fapi_key%3Dk123%26x%3D1", "", "", nil, "query:next=https://a.test/?api_key=k123&x=1 query:api_key=k123!"},
		{"form", "https://a.test/", form, "a=1%2B&password=p", nil, "form:a=1+ form:password=p!"},
		{"form without a type", "https://a.test/", "", "a=1", nil, "form:a=1"},
		{"bad encoding", "https://a.test/", form, "a=%zz", nil, "form:a=%zz"},
		{"text", "https://a.test/", "text/plain", "a=1", nil, "body:body=a=1"},
		{"text without a type", "https://a.test/", "", "hello", nil, "body:body=hello"},
		{"multipart", "https://a.test/", "multipart/form-data; boundary=b", "--b\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\np\r\n--b\r\n" +
			"Content-Disposition: form-data; name=\"f\"; filename=\"../a.php\"\r\nContent-Type: image/png\r\n\r\nx=1\r\n--b--\r\n", nil,
			"form:password=p! form:f=../a.php form:f=image/png file:f=x=1"},
		{"multipart that is cut", "https://a.test/", "multipart/form-data; boundary=b", "--b\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n--b\r\nc", nil,
			"form:a=1 file:body=--b\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n--b\r\nc"},
		{"multipart without a boundary", "https://a.test/", "multipart/form-data", "a", nil, "file:body=a"},
		{"binary", "https://a.test/", "", "a=\xff", nil, "file:body=a=\xff"},
		{"XML", "https://a.test/", "text/xml", "<a><user>bob</user><x:password>p1</x:password></a>", nil, "body:body=<a><user>bob</user><x:password>p1</x:password></a> form:x:password=p1!"},
		{"XML in a field", "https://a.test/", form, "d=%3Cpassword%3Ep1%3C%2Fpassword%3E", nil, "form:d=<password>p1</password> form:password=p1!"},
		{"blank", "https://a.test/", form, " ", nil, ""},
		{"json", "https://a.test/", "application/json", `{"b":[1,{"c":"x"}],"a":"y","n":null,"auth":{"deep":[2,"z"]},"j":"` + jwt + `"}`, nil,
			"json:a=y json:deep=2! json:deep=z! json:b=1 json:c=x json:j=" + jwt + "!"},
		{"headers", "https://a.test/", "", "", []HARHeader{{"Authorization", "Bearer abc"}, {"Cookie", "a=1; sid=2"}, {"X-Lang", "en"}},
			"header:X-Lang=en header:Authorization=Bearer abc! header:Authorization=abc! header:Cookie=a=1; sid=2! cookie:a=1! cookie:sid=2!"},
		{"parts of credentials", "https://a.test/", "", "", []HARHeader{{"Authorization", "basic Ym9iOnB3OjE="}, {"Cookie", "sid=s%3A0123456789abcdef.sig"}},
			"header:Authorization=basic Ym9iOnB3OjE=! header:Authorization=Ym9iOnB3OjE=! header:Authorization=bob:pw:1! header:Authorization=pw:1! " +
				"header:Cookie=sid=s%3A0123456789abcdef.sig! cookie:sid=s%3A0123456789abcdef.sig! cookie:sid=s:0123456789abcdef.sig! cookie:sid=0123456789abcdef!"},
		{"tokens with and without parts", "https://a.test/", "", "", []HARHeader{{"Cookie", "a=0123456789abcdefgh; b=0123456789abcdef|sig"}},
			"header:Cookie=a=0123456789abcdefgh; b=0123456789abcdef|sig! cookie:a=0123456789abcdefgh! cookie:b=0123456789abcdef|sig! cookie:b=0123456789abcdef!"},
	} {
		x := AccessExchange{Method: "POST", URL: c.url, Headers: c.headers, Body: []byte(c.body)}
		if c.contentType != "" {
			x.Headers = append(x.Headers, HARHeader{"Content-Type", c.contentType})
			c.want = strings.TrimSpace(c.want + " header:Content-Type=" + c.contentType)
		}
		if got := sentText(SentValues(x)); got != c.want {
			t.Errorf("%s:\ngot  %s\nwant %s", c.name, got, c.want)
		}
	}
	many := strings.Repeat("--b\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n", repairFormParts+1) + "--b--\r\n"
	parts := SentValues(AccessExchange{URL: "https://a.test/", Headers: []HARHeader{{"Content-Type", "multipart/form-data; boundary=b"}}, Body: []byte(many)})
	if n := len(parts); n != repairFormParts+2 || parts[repairFormParts].In != SentInFile || parts[repairFormParts].Value != many {
		t.Errorf("%d values of a body with many parts", n)
	}
	for name, secret := range map[string]bool{"device_code": true, "user-code": true, "mfacode": true, "2fa_code": true, "sms_code": true, "otpcode": true, "Login_Code": true,
		"code_verifier": true, "code-verifier": true, "recovery_code": true, "backupCode": true, "country_code": false, "code_name": false,
		"dbPass": true, "userPIN": true, "db.pass": true, "compass": false, "pinned": false} {
		if got := SentValues(AccessExchange{URL: "https://a.test/?" + name + "=x"}); len(got) != 1 || got[0].Secret != secret {
			t.Errorf("%s: %+v", name, got)
		}
	}
	for v, want := range map[SentValue]bool{{In: ProbeInForm, Name: "user_password", Secret: true}: true, {In: ProbeInJSON, Name: "token", Secret: true}: false,
		{In: ProbeInHeader, Name: "X-Password", Secret: true}: false, {In: ProbeInCookie, Name: "pass", Secret: true}: false, {In: ProbeInForm, Name: "password"}: false} {
		if got := v.Password(); got != want {
			t.Errorf("%+v: %v", v, got)
		}
	}
	for name, want := range map[string]bool{"csrf_token": true, "X-XSRF-TOKEN": true, "authenticity_token": true, "__RequestVerificationToken": true, "_token": true, "access_token": false, "my_token": false} {
		if got := (SentValue{Name: name}).AntiForgery(); got != want {
			t.Errorf("%s: %v", name, got)
		}
	}
}

func TestAnswerSecrets(t *testing.T) {
	t.Parallel()
	page := `<input type="hidden" name="csrf_token" value="t1"><META content='t2' name='csrf-token'><input name=q value=x><input name=_token value=t3><input id="password"><p value="t4" name="token"><input id=pin value=t5><input id=f1 name=otp value=t6>`
	got := sentText(AnswerSecrets(answer(200, page, HARHeader{"Set-Cookie", "sid=s1; Path=/; Secure=1"}, HARHeader{"X-A", "b"})))
	if want := "header:Set-Cookie=sid=s1; Path=/; Secure=1! cookie:sid=s1! form:csrf_token=t1! form:csrf-token=t2! form:_token=t3! form:token=t4! form:pin=t5! form:otp=t6!"; got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
	page = `<textarea name="secret_key">t1</textarea><p>hi</p><textarea name="api_key"></textarea><p>Results</p><textarea name="note">n</textarea><input type="Password" name="p" value="t2"><input type="text" name="q" value="x"><button type="password" name="b" value="y">`
	if got, want := sentText(AnswerSecrets(answer(200, page))), "form:secret_key=t1! form:p=t2!"; got != want {
		t.Errorf("text areas and password fields:\ngot  %s\nwant %s", got, want)
	}
	page = `<add key="DbPassword" value="t1"/><add key="Lang" value="en"/><option name="userPin" value="t2">x</option><param name="q" value="x">`
	if got, want := sentText(AnswerSecrets(answer(200, page))), "form:key=DbPassword! form:DbPassword=t1! form:key=Lang! form:userPin=t2!"; got != want {
		t.Errorf("names and values:\ngot  %s\nwant %s", got, want)
	}
	doc := `<r data-token="t0"><a:accessToken kind="k1">t1<b x="k2"> t2 </b><a:accessToken>t3</a:accessToken><![CDATA[t4]]></a:accessToken><user>bob</user><password/><name id="n1">carl</name><w:pin>t5</w:pin><auth><token>t6</token>t7</auth></r>`
	if got, want := sentText(AnswerSecrets(answer(200, doc))), "form:data-token=t0! form:kind=k1! form:a:accesstoken=t1! form:x=k2! form:a:accesstoken=t2! form:a:accesstoken=t3! form:a:accesstoken=t4! form:w:pin=t5! form:auth=t6! form:auth=t7!"; got != want {
		t.Errorf("XML:\ngot  %s\nwant %s", got, want)
	}
	got = sentText(AnswerSecrets(answer(200, `[{"access_token":"t1","name":"bob"},{"name":"DB_PASSWORD","value":"t2","id":7},{"key":"apiKey","value":["t3"]},{"name":"lang","value":"en"},{"dbPass":"t4"}]`)))
	if want := "json:access_token=t1! json:value=t2! json:key=apiKey! json:value=t3! json:dbPass=t4!"; got != want {
		t.Errorf("JSON:\ngot  %s\nwant %s", got, want)
	}
}

func TestNormalAnswer(t *testing.T) {
	t.Parallel()
	const token = "Zq7Lm2Xc9Vb4NkTr"
	page := func(value, token string) string {
		return "<h1>Search</h1>\n<p>for " + value + "</p>\n<input name=csrf value=" + token + ">"
	}
	normal := answer(200, page("shoes", token))
	for _, c := range []struct {
		name      string
		a, normal AccessAnswer
		sent, was string
		want      bool
	}{
		{"the same", normal, normal, "", "", true},
		{"lines in another order", answer(200, "a\n b\r\nc"), answer(200, "c\na\nb\na"), "", "", true},
		{"one line more", answer(200, "a\nb"), answer(200, "a"), "", "", false},
		{"one line less", answer(200, "a"), answer(200, "a\nb"), "", "", false},
		{"another status", answer(201, "a"), answer(200, "a"), "", "", false},
		{"another redirect", answer(302, "", HARHeader{"Location", "/a"}), answer(302, "", HARHeader{"Location", "/b"}), "", "", false},
		{"the same redirect", answer(302, "", HARHeader{"location", "/a"}), answer(302, "", HARHeader{"Location", "/a"}), "", "", true},
		{"another token", answer(200, page("shoes", "Ab"+token)), normal, "", "", true},
		{"another key", answer(200, `<input name=api_key value=Ab`+token+`>`), answer(200, `<input name=api_key value=`+token+`>`), "", "", false},
		{"a short value of a token", answer(200, page("shoes", "49")), normal, "", "", false},
		{"text in a token", answer(200, page("shoes", `"root:x:0:0:root:/root"`)), answer(200, page("shoes", "a")), "", "", false},
		{"the value sent", answer(200, page("{{7*7}}", token)), normal, "{{7*7}}", "shoes", true},
		{"the value sent, encoded", answer(200, page("&lt;b&gt;", token)), normal, "<b>", "shoes", true},
		{"the value sent on the normal page only", answer(200, "shoes"), answer(200, "{{7*7}}"), "{{7*7}}", "shoes", false},
		{"another value", answer(200, page("49", token)), normal, "{{7*7}}", "shoes", false},
		{"bytes that are no text", answer(200, "a\xff"), answer(200, "a\xfe"), "", "", false},
	} {
		if got := NormalAnswer(c.a, c.normal, c.sent, c.was); got != c.want {
			t.Errorf("%s: %v", c.name, got)
		}
	}
	for n, want := range map[int]bool{repairPageTokens: true, repairPageTokens + 1: false} {
		a := answer(200, strings.Repeat("<input name=csrf value="+token+">\n", n))
		if NormalAnswer(a, a, "", "") != want {
			t.Errorf("%d tokens", n)
		}
	}
}

func TestRefusesToken(t *testing.T) {
	t.Parallel()
	for body, want := range map[string]bool{
		"<p>Invalid CSRF token</p>": true, "<p>The authenticity token is wrong</p>": true, "<p>Page expired</p>": true, "<h1>The change you wanted was rejected.</h1>": true, "<p>bad request</p>": false,
		`<input name="csrf_token" value="x"><p>Amount is wrong</p>`: false,
		`{"error":"invalid_csrf_token"}`:                            true, `{"errors":{"csrf_token":"is invalid"}}`: true, `{"csrf_token":"n3w","error":"amount"}`: false,
		`{"csrf_token":"n3w","errors":{"amount":"is invalid"}}`: false,
	} {
		if got := RefusesToken(answer(403, body)); got != want {
			t.Errorf("%s: %v", body, got)
		}
	}
}

func TestRefusesRequest(t *testing.T) {
	t.Parallel()
	for body, want := range map[string]bool{
		"<p>Hello</p>": false, "": false, `{"items":[{"id":7}]}`: false,
		`<input type="password">`: true, `{"code":401,"msg":"please login first"}`: true, `{"error":"missing parameter 'q'"}`: true, "<p>Access denied</p>": true,
	} {
		if got := RefusesRequest(answer(200, body)); got != want {
			t.Errorf("%s: %v", body, got)
		}
	}
}

func TestMaskNamed(t *testing.T) {
	t.Parallel()
	const token = "Zq7Lm2Xc9Vb4NkTr5Yw8"
	for text, want := range map[string]string{
		"nothing to hide":                                 "nothing to hide",
		"sid=abcd":                                        "sid=*",
		"sid=abc, page=abcd":                              "sid=abc, page=abcd",
		"token.value=abcd":                                "token.value=*",
		"a.sid : abcd;page=2":                             "a.sid : *;page=2",
		`{"sid": "abcd", "q": "wxyz"}`:                    `{"sid": "*", "q": "wxyz"}`,
		`\"sid\":\"abcd\"`:                                `\"sid\":\"*\"`,
		"&quot;sid&quot;:&quot;abcd&quot;":                "&quot;sid&quot;:&quot;*&quot;",
		"&#34;sid&#x22;:&#39;abcd&#x27;":                  "&#34;sid&#x22;:&#39;*&#x27;",
		`['sid'] => 'abcd'`:                               `['sid'] => '*'`,
		"api_key=Bearer abcd efgh":                        "api_key=Bearer * efgh",
		"sid=\nabcd":                                      "sid=\nabcd",
		"sid\t=\tabcd\tx":                                 "sid\t=\t*\tx",
		"sid=abcd\r\nx":                                   "sid=*\r\nx",
		"session-id: abcd":                                "session-id: *",
		"Authorization: Basic abcd":                       "Authorization: Basic *",
		"Authorization: Digest abcd":                      "Authorization: Digest *",
		"Authorization: Token abcd":                       "Authorization: Token *",
		"sid&#34;:&#x27;abcd&#x27;":                       "sid&#34;:&#x27;*&#x27;",
		"<b>sid=abcd</b> sid=abcd>x":                      "<b>sid=*</b> sid=*>x",
		"f(sid=abcd) {sid:abcd} sid=abcd,q sid=abcd;q":    "f(sid=*) {sid:*} sid=*,q sid=*;q",
		"sid=ab?cd sid=ab(cd sid=ab{cd sid=[abcd":         "sid=* sid=* sid=* sid=*",
		`sid="ab cd" sid='ab,cd' sid="ab'cd" sid='ab"cd'`: `sid="*" sid='*' sid="*" sid='*'`,
		"sid=\"abcd\nx":                                   "sid=\"*\nx",
		`sid=""; q="wxyz"`:                                `sid=""; q="wxyz"`,
		"dbPass=abcd compass=abcd":                        "dbPass=* compass=abcd",
		"u=%2Fx%3Fsid%3Dabcd":                             "u=%2Fx%3Fsid%3D*",
		"%7B%22sid%22%3A%22abcd%22%7D":                    "%7B%22sid%22%3A%22*",
		`x\u0026sid\u003dabcd\u0026q`:                     `x\u0026sid\u003d*\u0026q`,
		`define('DB_PASS', 'ab,cd'); f("q", "wxyz")`:      `define('DB_PASS', '*'); f("q", "wxyz")`,
		`x.setItem( "sid" , "ab'cd")`:                     `x.setItem( "sid" , "*")`,
		"db2Pass=abcd":                                    "db2Pass=*",
		`{\u0022sid\u0022:\u0022abcd\u0022}`:              `{\u0022sid\u0022:\u0022*\u0022}`,
		`sid\u0027\u003a\u0027abcd\u0027`:                 `sid\u0027\u003a\u0027*\u0027`,
		"%27sid%27%3A%27abcd":                             "%27sid%27%3A%27*",
		`f('pin', 'abcd') f("pin", "abcd") f("pin", "abc") f('pin', 'abc')`: `f('pin', '*') f("pin", "*") f("pin", "abc") f('pin', 'abc')`,
		"f(\"pin\", \"ab\ncd\") f('pin', 'ab\ncd')":                         "f(\"pin\", \"ab\ncd\") f('pin', 'ab\ncd')",
		"q=sid=abcd&sid=efgh":                                 "q=sid=*&sid=*",
		"sid sid=abcd":                                        "sid sid=*",
		"/reset/" + token + "/x?page=2":                       "/reset/*/x?page=2",
		"see /a%20b/" + token + " and /orders":                "see /a%20b/* and /orders",
		"/a%2Fb/" + token:                                     "/a%2Fb/*",
		"/reset/" + token + "%2B" + token:                     "/reset/*",
		"/reset/" + token + "." + token:                       "/reset/*",
		"/reset/" + token + "~" + token:                       "/reset/*",
		"/reset/" + token + "-" + token:                       "/reset/*",
		"/reset/" + token + "+" + token + "==":                "/reset/*",
		"/orders/17/0b8cc193-d0a4-4e3e-8d2d-a6c4b6134b93/%zz": "/orders/17/0b8cc193-d0a4-4e3e-8d2d-a6c4b6134b93/%zz",
	} {
		if got := MaskNamed(text, "*"); got != want {
			t.Errorf("%s:\ngot  %s\nwant %s", text, got, want)
		}
	}
}

func TestRequestText(t *testing.T) {
	t.Parallel()
	jwt := accessJWT("alice", "c2ln")
	show := func(name, value string) string {
		if name == "hide" || strings.Contains(value, "SECRET") || strings.Contains(value, "CLASSIFIED") {
			return "***"
		}
		return value
	}
	x := AccessExchange{Method: "POST", URL: "https://bob:pw@a.test/a%2Fb/x?q=%3Cb%3E&token=t1&n=SEC%2552ET&u=https%3A%2F%2Fa.test%2F%3Ftoken%3Dt2&u2=%2Fa%3Fb%3D1&hide=1&flag",
		Headers: []HARHeader{{"Host", "a.test"}, {"Authorization", "Bearer abc"}, {"X-Lang", "en"}, {"X-Note", "SECRET"}}}
	for _, c := range []struct{ contentType, body, want string }{
		{"application/x-www-form-urlencoded", "b=2&a=%3C&password=p", "b=2&a=%3C&password=*"},
		{"application/x-www-form-urlencoded", "CLASSIFIED=1&CLASSIFIED_token=p", "***=1&***=*"},
		{"application/json", `{"b":["<x>",1,true,null],"a":{"token":{"deep":1}},"hide":[5],"j":"` + jwt + `"}`, `{"a":{"token":"*"},"b":["<x>",1,true,null],"hide":["*"],"j":"*"}`},
		{"text/plain", "<a>", "<a>"},
		{"text/plain", "a SECRET", "***"},
		{"text/xml", "<a><b>1</b><password>p&amp;1</password></a>", "<a><b>1</b><password>*</password></a>"},
		{"application/x-www-form-urlencoded", "code=1&codec=2", "code=*&codec=2"},
		{"application/x-www-form-urlencoded", "q=" + jwt, "q=*"},
		{"application/json", `{"SAMLResponse":"r"}`, `{"SAMLResponse":"*"}`},
		{"multipart/form-data; boundary=b", "--b", "(a body of 3 bytes, not shown)"},
		{"image/png", "a\xff", "(a body of 2 bytes, not shown)"},
		{"text/plain", strings.Repeat("a", repairTextMax+1), "(a body of 65537 bytes, not shown)"},
		{"text/plain", strings.Repeat("a", repairTextMax), strings.Repeat("a", repairTextMax)},
		{"text/plain", "", ""},
	} {
		x.Body = []byte(c.body)
		y := x
		y.Headers = append(slices.Clone(x.Headers), HARHeader{"Content-Type", c.contentType})
		head, body := RequestText(y, "*", show)
		if want := "POST https://a.test/a%2Fb/x?q=%3Cb%3E&token=*&n=SEC%2552ET&u=*&u2=%2Fa%3Fb%3D1&hide=***&flag\nAuthorization: *\nX-Lang: en\nX-Note: ***\nContent-Type: " + c.contentType; head != strings.Replace(want, "SEC%2552ET", "***", 1) || body != c.want {
			t.Errorf("%s:\n%s\n%s", c.body, head, body)
		}
	}
	head, _ := RequestText(AccessExchange{Method: "GET", URL: "https://a.test/reset/Zq7Lm2Xc9Vb4NkTr5Yw8/orders/17/%3Cb%3E/SECRET/?next=%2F%3Fcode%3Dc1"}, "*", show)
	if want := "GET https://a.test/reset/*/orders/17/%3Cb%3E/***/?next=*"; head != want {
		t.Errorf("got  %s\nwant %s", head, want)
	}
	if head, _ = RequestText(AccessExchange{Method: "GET", URL: "https://a.test/x"}, "*", show); head != "GET https://a.test/x" {
		t.Errorf("without a query: %s", head)
	}
	calls := 0
	count := func(_, value string) string { calls++; return value }
	_, body := RequestText(AccessExchange{Method: "POST", URL: "https://a.test/", Body: []byte(strings.Repeat("a=1&", 9000) + "a=last")}, "*", count)
	if calls > repairTextParts || strings.Contains(body, "last") {
		t.Errorf("%d parts were looked at", calls)
	}
	if got := cleanEncoded("", strings.Repeat("%25", 9)+"41", "*", show); got != "%25%25%25%25%25%25%25%25%2541" {
		t.Errorf("percent signs: %s", got)
	}
	deep := "%41"
	for range repairDecodeRuns - 1 {
		deep = strings.ReplaceAll(deep, "%", "%25")
	}
	if got := cleanEncoded("", deep, "*", show); got != "*" {
		t.Errorf("encoded too often: %s", got)
	}
	for n, want := range map[int]int{repairTextMax: repairTextMax, repairTextMax + 1: 1} {
		if got := cleanEncoded("", strings.Repeat("a", n), "*", show); len(got) != want {
			t.Errorf("%d bytes: %d", n, len(got))
		}
	}
}
