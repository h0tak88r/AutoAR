package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/norma/agentcore"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"

	"github.com/Autumn-27/artex/db"
)

// The part of each refusal that names its cause.
const (
	urlEmpty       = "url is empty."
	urlNoScheme    = "url does not begin with http:// or https://."
	urlNoHost      = "url has no host."
	hostUnfilled   = "url has an unfilled placeholder in place of its host or port."
	targetUnfilled = "url still holds an unfilled placeholder."
	credUnfilled   = "holds a placeholder or a redaction marker instead of a credential."
)

func precheckInput(t testing.TB, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// wantProblem fails unless problem is the refusal of field for cause, or none when
// cause is empty.
func wantProblem(t *testing.T, what, problem, field, cause string) {
	t.Helper()
	if cause == "" {
		if problem != "" {
			t.Errorf("%s was refused: %s", what, problem)
		}
		return
	}
	if !strings.HasPrefix(problem, field+cause) {
		t.Errorf("%s: problem = %q, want %q", what, problem, field+cause)
	}
}

func TestHTTPPrecheckURL(t *testing.T) {
	t.Parallel()
	for raw, cause := range map[string]string{
		"":                             urlEmpty,
		"  ":                           urlEmpty,
		"example.com/x":                urlNoScheme,
		"//example.com/x":              urlNoScheme,
		"/admin":                       urlNoScheme,
		"localhost:8080/x":             urlNoScheme,
		"http:/example.com/x":          urlNoScheme,
		"ftp://example.com/x":          urlNoScheme,
		"ws://example.com/x":           urlNoScheme,
		"x?next=http://example.com/":   urlNoScheme,
		"{{BASE_URL}}/login":           urlNoScheme,
		"http://":                      urlNoHost,
		"http":                         urlNoHost,
		"http:///p":                    urlNoHost,
		"https://?q=1":                 urlNoHost,
		"https://#top":                 urlNoHost,
		"http://:8080/p":               urlNoHost,
		"http://user@/p":               urlNoHost,
		"http://<TARGET>/":             hostUnfilled,
		"https://{{HOST}}/x":           hostUnfilled,
		"https://api.{domain}/x":       hostUnfilled,
		"https://${host}:8443/x":       hostUnfilled,
		"https://$(hostname)/x":        hostUnfilled,
		"https://`hostname`/x":         hostUnfilled,
		"http://10.0.0.1:<PORT>/x":     hostUnfilled,
		"http://[TARGET]/x":            hostUnfilled,
		"http://[HOST]:8080/x":         hostUnfilled,
		"http://$TARGET/x":             hostUnfilled,
		"http://api.$target_host:80/x": hostUnfilled,
		"http://%TARGET%/x":            hostUnfilled,
		"http://%YOUR_HOST%":           hostUnfilled,
		"http://$TARGET_IP:8080/x":     hostUnfilled,
		"http://%TARGET_IP%/":          hostUnfilled,
		"http://$TARGET_URL/x":         hostUnfilled,
		"http://$HOST/x":               hostUnfilled,
		"http://%HOSTNAME%/x":          hostUnfilled,
		"http://api.$DOMAIN/x":         hostUnfilled,
		"http://$BASE_URL/x":           hostUnfilled,
		"http://%INSERT_HOST%/x":       hostUnfilled,
		"http://%REPLACE_ME%/x":        hostUnfilled,
		"http://a@b@/p":                urlNoHost,
		"http://" + strings.Repeat("a", precheckMaxHost-7) + "$TARGET/": hostUnfilled,
		"http://user:pw@<TARGET>/":                                      hostUnfilled,

		"http://example.com":                               "",
		" HTTPS://Example.com/x ":                          "",
		"http://target/x":                                  "",
		"http://YOUR_HOST/x":                               "",
		"http://my$targets.example/x":                      "",
		"http://$other.example/x":                          "",
		"http://user:<pw>@example.com/":                    "",
		"http://127.0.0.1:8080/x":                          "",
		"http://[::1]/x":                                   "",
		"http://[2001:db8::1]:8443/x":                      "",
		"http://[::ffff:10.0.0.1]/x":                       "",
		"http://[fe80::1%25eth0]:80/x":                     "",
		"http://m\xc3\xbcnchen.example/x":                  "",
		"http://m%C3%BCnchen.example/x":                    "",
		"http://xn--mnchen-3ya.example/%zz":                "",
		"http://" + strings.Repeat("a.", 600) + "$TARGET/": "", // longer than any host
	} {
		wantProblem(t, fmt.Sprintf("%.80q", raw), httpCallProblem("WebFetch", precheckInput(t, map[string]any{"url": raw})), "", cause)
		wantProblem(t, fmt.Sprintf("RawHTTP %.80q", raw), httpCallProblem("RawHTTP", precheckInput(t, map[string]any{"url": raw, "body": "x"})), "", cause)
	}
}

func TestHTTPPrecheckPathAndQuery(t *testing.T) {
	t.Parallel()
	for target, refused := range map[string]bool{
		"/<TARGET>/x":                    true,
		"/a?u=<target-url>":              true,
		"/a?u=%3CTARGET%3E":              true,
		"/a?u=%3cTarget%20Host%3e":       true,
		"/a?u=<HOST>":                    true,
		"/{{TARGET}}":                    true,
		"/{{ baseUrl }}/x":               true,
		"/%7B%7Bbase_url%7D%7D/x":        true,
		"/{{HOSTNAME}}":                  true,
		"/{DOMAIN}/x":                    true,
		"/{YOUR_ID}/x":                   true,
		"/?id=%7bYOUR_ID%7d":             true,
		"/a/${TARGET}":                   true,
		"/a/%24%7Btarget_url%7D":         true,
		"/a?u=%TARGET%":                  true,
		"/%BASE_URL%/a":                  true,
		"/a?id=<your user id>":           true,
		"/a?id=<INSERT_HERE>":            true,
		"/a?id={{replace-me}}":           true,
		"/a?u=http://<YOUR_SERVER_1>/cb": true,
		"/a?x=<b>1</b>&u=<TARGET>":       true,
		"/a?x={{7*7}}&u={{TARGET}}":      true,
		"/a?x=<<TARGET>":                 true,
		"/a?x=<" + strings.Repeat("Y", 80) + ">&u=<TARGET>": true,
		"/a?u=<URL>":             true,
		"/a?u=<Target+Host>":     true,
		"/a?q=%%TARGET%%":        true,
		"/a?x={TARGET}</TARGET>": true,
		"/a?x=<YOUR_" + strings.Repeat("X", precheckMaxName-5) + ">":            true,
		"/" + strings.Repeat("a", precheckMaxURL-len("/<TARGET>")) + "<TARGET>": true,

		"/{{YOUR_COMPANY_INTERNAL_HOST_NAME}}": true,

		"/a?q=%zz%TARGET":                          false,
		"/a?q={{7*7}}":                             false,
		"/a?q=%7B%7B7*7%7D%7D":                     false,
		"/a?q=${7*7}":                              false,
		"/a?q=<%= 7*7 %>":                          false,
		"/a?q=%23{7*7}":                            false,
		"/a?q={{config}}":                          false,
		"/a?q={{request.application}}":             false,
		"/a?q=${jndi:ldap://x.example/a}":          false,
		"/a?q=<svg>":                               false,
		"/a?q=<script>alert(1)</script>":           false,
		"/a?q=<i>x</i>":                            false,
		"/a?q=%{#a=1}":                             false,
		"/users/{id}/x":                            false,
		"/scan/{target}/{host}":                    false,
		"/a?q=%23{TARGET}":                         false,
		"/a?q=%25{HOST}":                           false,
		"/a?q=@{HOST}":                             false,
		"/a?q=%40{HOST}":                           false,
		"/a?q=*{HOST}":                             false,
		"/a?q=%2a{HOST}":                           false,
		"/a?q=%2A{HOST}":                           false,
		"/a?q=${HOSTNAME}":                         false,
		"/a?q=${HOST}":                             false,
		"/a?q=' OR n LIKE '%HOST%":                 false,
		"/a?q=' OR n LIKE '%target%":               false,
		"/a?q=%25TARGET%25":                        false,
		"/a?q=UPDATE%20TARGET%20SET":               false,
		"/a?q=%INSERT INTO%":                       false,
		"/a?q=%INSERT+INTO%":                       false,
		"/a?x=<url>http://a.example</url>":         false,
		"/a?x=%3CTARGET%3Ehttp://a%3C%2FTARGET%3E": false,
		"/a?x=%3cTARGET%3ehttp://a%3c%2fTARGET%3e": false,
		"/a?t=<TOKEN>&i=<ID>&u={{USER}}":           false,
		"/a?t=<your>&i=<insert>":                   false,
		"/a?t=TARGET&u=YOUR_ID":                    false,
		"/a?t=<TARGET":                             false,
		"/a?t={{TARGET}":                           false,
		"/a#<TARGET>":                              false,
		"/a?t=<TARGET.x>":                          false,
		"/a?x=<YOUR_" + strings.Repeat("X", precheckMaxName-4) + ">": false,
	} {
		cause := ""
		if refused {
			cause = targetUnfilled
		}
		wantProblem(t, fmt.Sprintf("%.80q", target), httpCallProblem("WebFetch", precheckInput(t, map[string]any{"url": "http://a.example" + target})), "", cause)
	}
	// Only the beginning of a very long URL is searched.
	long := "http://a.example/" + strings.Repeat("a", precheckMaxURL)
	wantProblem(t, "a very long URL", httpCallProblem("WebFetch", precheckInput(t, map[string]any{"url": long + "<TARGET>"})), "", "")
}

func TestHTTPPrecheckCredentials(t *testing.T) {
	t.Parallel()
	type header = map[string]string
	call := func(name, value string) string {
		return httpCallProblem("RawHTTP", precheckInput(t, map[string]any{"url": "http://a.example/", "headers": []header{{"name": "Accept", "value": "*/*"}, {"name": name, "value": value}}}))
	}
	for value, refused := range map[string]bool{
		"<TOKEN>": true, "<YOUR_TOKEN>": true, "{{TOKEN}}": true, "{{ accessToken }}": true, "${TOKEN}": true, "$TOKEN": true, "$token": true,
		"%TOKEN%": true, "{token}": true, "[YOUR TOKEN]": true, "YOUR_TOKEN": true, "YOUR_API_KEY": true, "YOUR-JWT-HERE": true,
		"<session>": true, "{{SESSION}}": true, "<admin_session_2>": true, "<YOUR_USERNAME>": true, "{{INSERT_VALUE}}": true,
		"<LOW_PRIV_TOKEN>": true, "<TOKEN_FROM_LOGIN>": true, "<JWT_FOR_USER_A>": true, "<paste token here>": true, "{{TOKEN_OF_USER_B}}": true,
		"<base64 credentials>": true, "[redacted]": true, "<redacted>": true, "[REDACTED]": true, "***": true, "****": true, `"<TOKEN>"`: true,
		"'<TOKEN>'": true, "<YOUR_" + strings.Repeat("X", precheckMaxName-7) + ">": true,

		"": false, "**": false, "{{7*7}}": false, "{{config}}": false, "{{config.SECRET_KEY}}": false, "${7*7}": false, "<%= token %>": false,
		"${jndi:ldap://x/token}": false, "<svg>": false, "<script>": false, "<script>alert(1)</script>": false, "%{token}": false,
		"{{session}}": false, "{{ cookie }}": false, "${session}": false, "${cookie}": false, "$session": false, "{{user}}": false, "<id>": false,
		"<invalid_token>": false, "<session_expired>": false, "INVALID_TOKEN": false, "token": false, "TOKEN": false, "your-api-key": false, "YOUR_NAME": false, "Your_Token": false,
		"eyJhbGciOiJub25lIn0.e30.": false, "abc<TOKEN>": false, "<TOKEN>abc": false, "<TOKEN><TOKEN>": false, "<>": false, "<" + strings.Repeat("TOKEN_", 12) + ">": false,
	} {
		cause := ""
		if refused {
			cause = " in headers " + credUnfilled
		}
		for name, form := range map[string]string{
			"Authorization": "Bearer %s", "authorization ": "%s", "Proxy-Authorization": "Basic  %s", "X-Api-Key": "%s", "X-Auth-Token": " %s ", "Cookie": "a=b; session=%s; c=d",
		} {
			wantProblem(t, name+" "+fmt.Sprintf(form, value), call(name, fmt.Sprintf(form, value)), "the header "+strings.TrimSpace(name), cause)
		}
		// The same text in a header that carries no credential is a payload or a mistake
		// the target answers.
		for _, name := range []string{"User-Agent", "X-Forwarded-For", "Referer", "Host", "Accept"} {
			wantProblem(t, name+" "+value, call(name, value), "", "")
		}
	}
	wantProblem(t, "a cookie header that is one placeholder", call("Cookie", "<session>"), "the header Cookie", " in headers "+credUnfilled)
	wantProblem(t, "cookies that hold a probe", call("Cookie", "a={{7*7}}; b=<svg>; c"), "", "")
	// The words that name a secret, and those that can stand beside one.
	for _, word := range strings.Fields(`token jwt session sessionid sid jsessionid phpsessid cookie key apikey password passwd secret credential credentials
		creds bearer auth authorization accesstoken authtoken redacted`) {
		wantProblem(t, word, call("Authorization", "Bearer <"+word+">"), "the header Authorization", " in headers "+credUnfilled)
	}
	for _, word := range strings.Fields(`your my the a b here insert replace with valid real actual full raw id value string base access refresh api client csrf xsrf
		service app login oauth user admin victim attacker owner guest other new old low high privileged priv from for of paste put`) {
		wantProblem(t, "token "+word, call("Authorization", "Bearer <token_"+word+">"), "the header Authorization", " in headers "+credUnfilled)
	}
	// A name that is no header name can hold anything, so it is not repeated.
	if p := call("Authorization: Bearer s3cr3t", "<TOKEN>"); !strings.HasPrefix(p, "a credential header in headers "+credUnfilled) || strings.Contains(p, "s3cr3t") {
		t.Errorf("problem = %q", p)
	}
	// Whoever means this very text learns how to send it.
	for _, p := range []string{call("Cookie", "a={{csrf_token}}"), httpCallProblem("RawHTTP", precheckInput(t, map[string]any{"url": "http://a.example/<TARGET>"}))} {
		if !strings.HasSuffix(p, "If this exact text is your test input, send it in raw_wire of RawHTTP.") {
			t.Errorf("problem = %q", p)
		}
	}
}

func TestHTTPPrecheckJudgesOnlyWhatIsSent(t *testing.T) {
	t.Parallel()
	type m = map[string]any
	ok, bad := m{"url": "http://a.example/x"}, m{"url": "http://<TARGET>/x"}
	badHeader := []m{{"name": "Authorization", "value": "Bearer <TOKEN>"}}
	noScheme := m{"url": "a.example"}
	for _, tc := range []struct {
		what, tool   string
		in           any
		field, cause string
	}{
		{"unused modes as empty objects", "RawHTTP", m{"url": "http://a.example/", "requests": []m{{}}, "desync_probe": m{"carrier": m{}, "smuggled": m{}, "follower": m{}}, "waf_differential": m{}}, "", ""},
		{"an empty call", "RawHTTP", m{}, "", urlEmpty},
		{"only empty modes", "RawHTTP", m{"requests": []m{{}}, "desync_probe": m{}}, "", urlEmpty},
		{"empty optional fields", "RawHTTP", m{"url": "http://a.example/", "body": "", "raw_wire": "", "tls_server_name": "", "headers": []m{}}, "", ""},
		{"placeholders in the body", "RawHTTP", m{"url": "http://a.example/", "body": "<TARGET> {{TOKEN}}"}, "", ""},
		{"raw bytes replace path and headers", "RawHTTP", m{"url": "http://a.example/<TARGET>", "raw_wire": "GET /<TARGET> HTTP/1.1\r\nAuthorization: Bearer <TOKEN>\r\n\r\n", "headers": badHeader}, "", ""},
		{"raw bytes need a host all the same", "RawHTTP", m{"url": "http://<TARGET>/", "raw_wire": "GET / HTTP/1.1\r\n\r\n"}, "", hostUnfilled},
		{"raw bytes without a URL", "RawHTTP", m{"raw_wire": "GET / HTTP/1.1\r\n\r\n"}, "", urlEmpty},

		{"a sequence", "RawHTTP", m{"requests": []m{ok, bad}}, "requests[1].", hostUnfilled},
		{"a sequence with an empty request", "RawHTTP", m{"requests": []m{ok, {}}}, "requests[1].", urlEmpty},
		{"a sequence that is right", "RawHTTP", m{"requests": []m{ok, ok}}, "", ""},
		{"a header of a sequence", "RawHTTP", m{"requests": []m{{"url": "http://a.example/", "headers": badHeader}}}, "the header Authorization in requests[0].headers ", credUnfilled},

		{"a desync probe with relative URLs", "RawHTTP", m{"desync_probe": m{"carrier": ok, "smuggled": m{"url": "/admin"}, "follower": m{"url": "witness"}}}, "", ""},
		{"a desync probe without a path", "RawHTTP", m{"desync_probe": m{"carrier": ok, "smuggled": m{"method": "GET"}, "follower": m{}}}, "", ""},
		{"a desync carrier", "RawHTTP", m{"desync_probe": m{"carrier": m{"url": "/x"}, "smuggled": m{"url": "/admin"}, "follower": m{"url": "/w"}}}, "desync_probe.carrier.", urlNoScheme},
		{"a smuggled path", "RawHTTP", m{"desync_probe": m{"carrier": ok, "smuggled": m{"url": "/{{TARGET}}"}, "follower": m{"url": "/w"}}}, "desync_probe.smuggled.", targetUnfilled},
		{"a smuggled host", "RawHTTP", m{"desync_probe": m{"carrier": ok, "smuggled": bad, "follower": m{"url": "/w"}}}, "desync_probe.smuggled.", targetUnfilled},
		{"a follower", "RawHTTP", m{"desync_probe": m{"carrier": ok, "smuggled": ok, "follower": m{"url": "/w", "headers": badHeader}}}, "the header Authorization in desync_probe.follower.headers ", credUnfilled},
		{"a smuggled URL that begins with a placeholder", "RawHTTP", m{"desync_probe": m{"carrier": ok, "smuggled": m{"url": "{TARGET}/x"}, "follower": m{"url": "/w"}}}, "desync_probe.smuggled.", targetUnfilled},
		{"a smuggled URL that begins with a bare name", "RawHTTP", m{"desync_probe": m{"carrier": ok, "smuggled": m{"url": "TARGET%2F%2F"}, "follower": m{"url": "/w"}}}, "", ""},
		{"smuggled raw bytes", "RawHTTP", m{"desync_probe": m{"carrier": ok, "smuggled": m{"url": "<TARGET>", "raw_wire": "GET / HTTP/1.1\r\n\r\n"}, "follower": m{"url": "/w"}}}, "", ""},
		{"a desync probe without its parts", "RawHTTP", m{"desync_probe": m{"carrier": ok}}, "", ""},

		{"a WAF baseline", "RawHTTP", m{"waf_differential": m{"benign_baseline": bad, "blocked_probe": ok}}, "waf_differential.benign_baseline.", hostUnfilled},
		{"a WAF probe", "RawHTTP", m{"waf_differential": m{"benign_baseline": ok, "blocked_probe": noScheme}}, "waf_differential.blocked_probe.", urlNoScheme},
		{"a WAF probe that is right", "RawHTTP", m{"waf_differential": m{"benign_baseline": ok, "blocked_probe": m{"url": "http://a.example/?q=<script>"}}}, "", ""},
		{"two modes", "RawHTTP", m{"url": "http://<TARGET>/", "requests": []m{bad}}, "", ""},

		{"race requests", "RaceHTTP", m{"requests": []m{ok, bad}}, "requests[1].", hostUnfilled},
		{"a race of one request", "RaceHTTP", m{"single": noScheme, "count": 5}, "single.", urlNoScheme},
		{"between rounds", "RaceHTTP", m{"single": ok, "count": 5, "rounds": 2, "between_rounds": bad}, "between_rounds.", hostUnfilled},
		{"a race that is right", "RaceHTTP", m{"requests": []m{ok, ok}, "rounds": 2, "between_rounds": ok}, "", ""},
		{"a race with both shapes", "RaceHTTP", m{"requests": []m{ok, ok}, "single": m{}}, "", ""},
		{"a race without requests", "RaceHTTP", m{}, "", ""},

		{"a deferred call", "ExecuteExtraTool", m{"tool_name": "RaceHTTP", "params": m{"single": bad}}, "single.", hostUnfilled},
		{"another deferred call", "ExecuteExtraTool", m{"tool_name": "AuthMatrix", "params": bad}, "", ""},
		{"another tool", "Bash", m{"url": "http://<TARGET>/", "command": "curl http://<TARGET>/"}, "", ""},
		{"an MCP tool", "mcp__x__WebFetch", bad, "", ""},
		{"an input of another type", "RawHTTP", m{"url": 5}, "", ""},
		{"headers of another type", "RawHTTP", m{"url": "http://<TARGET>/", "headers": m{"Authorization": "x"}}, "", ""},
		{"a count of another type", "RaceHTTP", m{"single": bad, "count": "5"}, "", ""},
		{"a list", "RaceHTTP", []string{"x"}, "", ""},
		{"a URL of another type", "WebFetch", m{"url": []string{"x"}}, "", ""},
	} {
		wantProblem(t, tc.what, httpCallProblem(tc.tool, precheckInput(t, tc.in)), tc.field, tc.cause)
	}
	for _, in := range []string{"", "{", `{"url":"http://<TARGET>/"`} {
		for _, tool := range []string{"WebFetch", "RawHTTP", "RaceHTTP", "ExecuteExtraTool"} {
			wantProblem(t, tool+" "+in, httpCallProblem(tool, []byte(in)), "", "")
		}
	}
}

// Every refusal is one constant text per field and cause, so the same mistake is
// recognised as a repeat, and no value of the call gets into it.
func TestHTTPPrecheckRefusalHoldsNoValue(t *testing.T) {
	t.Parallel()
	for _, in := range []string{
		`{"url":"s3cr3t.example/x"}`, `{"url":"http://:s3cr3t/"}`, `{"url":"http://<s3cr3t>/"}`, `{"url":"http://a/s3cr3t?x=<TARGET>"}`,
		`{"url":"http://a/s3cr3t","headers":[{"name":"Cookie","value":"a=s3cr3t; b=<TOKEN>"}]}`,
	} {
		p := httpCallProblem("RawHTTP", []byte(in))
		if p == "" || strings.Contains(p, "s3cr3t") {
			t.Errorf("%s: problem = %q", in, p)
		}
		// The words that other code reads as a control of the platform stay out.
		for _, marker := range []string{platformControlBanner, budgetReachedBanner, WorkerBudgetWrapup, "[Scope guard]", "[Egress proxy]"} {
			if strings.Contains(httpNotSent+p, marker) {
				t.Errorf("%s: the refusal holds %q", in, marker)
			}
		}
		if plannerControlToolRe.MatchString(p) || intentBindingRe.MatchString(p) || globalQuotaSmuggleRe.MatchString(p) {
			t.Errorf("%s: a fact that cites %q would count as smuggled", in, p)
		}
	}
}

// urlTool stands in for an HTTP tool and records the inputs it runs with.
func urlTool(name string, ran *[]string, mu *sync.Mutex) actool.CoreTool {
	return actool.Build(actool.Spec{Name: name, Description: name, Schema: map[string]any{"type": "object"},
		Run: func(_ context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			mu.Lock()
			defer mu.Unlock()
			*ran = append(*ran, string(in))
			return actool.Text("fetched"), nil
		}})
}

// A refused call reaches neither the inner hooks nor the tool, is marked as a
// refusal of the platform, and the next call works.
func TestHTTPPrecheckRunsBeforeTheOtherHooks(t *testing.T) {
	t.Parallel()
	var pre, post, stop int
	var ran []string
	var mu sync.Mutex
	const good = `{"url":"http://a.example/?q={{7*7}}"}`
	p := &turnsProvider{turns: [][]llm.StreamEvent{
		turn("tool_use", callEvents("c1", "WebFetch", `{"url":"http://<TARGET>/"}`)),
		turn("tool_use", callEvents("c2", "ExecuteExtraTool", `{"tool_name":"RawHTTP","params":{"url":"a.example"}}`)),
		turn("tool_use", callEvents("c3", "WebFetch", good)),
	}}
	s := newSession(agentcore.Options{Provider: p, Tools: []actool.CoreTool{urlTool("WebFetch", &ran, &mu), urlTool("ExecuteExtraTool", &ran, &mu)},
		Hooks: passingHooks{innerHooks{&pre, &post, &stop}}, PermissionMode: permission.ModeBypass, MaxTurns: 6})
	defer s.Close()
	results := map[string]db.Activity{}
	if _, _, err := captureRunSession(t.Context(), s, "go", func(a db.Activity) {
		if a.Kind == "tool_result" {
			results[a.ToolUseID] = a
		}
	}); err != nil {
		t.Fatal(err)
	}
	if pre != 1 || post != 1 || stop != 1 || !slices.Equal(ran, []string{good}) {
		t.Errorf("pre=%d post=%d stop=%d ran=%q", pre, post, stop, ran)
	}
	for id, want := range map[string]string{"c1": hostUnfilled, "c2": urlNoScheme} {
		a := results[id]
		if !a.IsError || !strings.HasPrefix(a.Detail, hookRefusalPrefix+" "+httpNotSent+want) || !strings.Contains(string(a.Metadata), `"hook_refused":true`) ||
			strings.Contains(string(a.Metadata), "platform_refus") {
			t.Errorf("%s: error=%v metadata=%s\n%s", id, a.IsError, a.Metadata, a.Detail)
		}
	}
	if results["c3"].IsError {
		t.Errorf("the correct call failed: %s", results["c3"].Detail)
	}
}

// passingHooks counts as innerHooks does and leaves the input alone.
type passingHooks struct{ innerHooks }

func (h passingHooks) PreToolUse(context.Context, string, []byte) (bool, string, []byte) {
	*h.pre++
	return false, "", nil
}

func TestHTTPPrecheckWithoutInnerHooks(t *testing.T) {
	t.Parallel()
	h := httpPrecheckHooks{}
	if block, _, _ := h.PreToolUse(t.Context(), "WebFetch", []byte(`{"url":"http://a.example/"}`)); block {
		t.Error("a correct call was refused")
	}
	if block, msg, _ := h.PreToolUse(t.Context(), "WebFetch", []byte(`{"url":"a.example"}`)); !block || !strings.HasPrefix(msg, httpNotSent) {
		t.Errorf("block=%v msg=%q", block, msg)
	}
	// A call that lost its arguments has no URL, but that is not what went wrong.
	if block, msg, _ := h.PreToolUse(t.Context(), "WebFetch", markCutCall([]byte(`{"url":"ht`), cutByLimit)); !block || !strings.Contains(msg, "output token limit") {
		t.Errorf("a cut call: block=%v msg=%q", block, msg)
	}
}

// The mode the check judges has to be the one the tool runs: a call the check calls
// empty has to be refused by the tool too.
func TestHTTPPrecheckAgreesWithTheTools(t *testing.T) {
	t.Parallel()
	ctx := wireTestContext("7", []string{"127.0.0.1/32"}, &fakeWireRecorder{})
	ts := NewToolSet(nil, "worker")
	for _, tc := range []struct {
		tool actool.CoreTool
		in   string
	}{
		{ts.rawHTTPTool(), `{}`},
		{ts.rawHTTPTool(), `{"requests":[{}],"desync_probe":{},"waf_differential":{}}`},
		{ts.rawHTTPTool(), `{"requests":[{"url":"http://127.0.0.1:1/"},{}]}`},
		{ts.rawHTTPTool(), `{"url":"//127.0.0.1:1/"}`},
		{ts.rawHTTPTool(), `{"url":"http:///p"}`},
		{ts.rawHTTPTool(), `{"desync_probe":{"carrier":{"url":"/x"},"smuggled":{"url":"/a"},"follower":{"url":"/b"}}}`},
		{ts.rawHTTPTool(), `{"waf_differential":{"benign_baseline":{"url":"http://127.0.0.1:1/"},"blocked_probe":{"url":"127.0.0.1:1"}}}`},
		{ts.raceHTTPTool(), `{"single":{},"count":2}`},
		{ts.raceHTTPTool(), `{"requests":[{"url":"http://127.0.0.1:1/"},{"url":"http://[TARGET]/"}]}`},
	} {
		if httpCallProblem(tc.tool.Name(), []byte(tc.in)) == "" {
			t.Errorf("%s %s passed the check", tc.tool.Name(), tc.in)
		}
		res, err := tc.tool.Call(ctx, json.RawMessage(tc.in), &actool.ToolContext{})
		if err != nil || !res.IsError {
			t.Errorf("%s %s: the tool took it: err=%v %s", tc.tool.Name(), tc.in, err, res.Flatten())
		}
	}
}

func precheckLargeInputs(t testing.TB) map[string][]byte {
	body := strings.Repeat("<TARGET> {{x}} ", 256<<10/15)
	many := make([]map[string]any, 32)
	for i := range many {
		many[i] = map[string]any{"url": "http://a.example/?q=" + strings.Repeat("<a", 4<<10), "headers": []map[string]string{{"name": "Cookie", "value": strings.Repeat("a=<b>;", 1<<10)}}}
	}
	return map[string][]byte{
		"body":  precheckInput(t, map[string]any{"url": "http://a.example/", "body": body}),
		"url":   precheckInput(t, map[string]any{"url": "http://a.example/?q=" + strings.Repeat("<{{%3C", 256<<10/6)}),
		"xml":   precheckInput(t, map[string]any{"url": "http://a.example/?q=" + strings.Repeat("<TARGET>", 32<<10) + "</TARGET>"}),
		"batch": precheckInput(t, map[string]any{"requests": many}),
	}
}

func TestHTTPPrecheckIsBounded(t *testing.T) {
	for name, in := range precheckLargeInputs(t) {
		start := time.Now()
		httpCallProblem("RaceHTTP", in)
		httpCallProblem("RawHTTP", in)
		if d := time.Since(start); d > 2*time.Second {
			t.Errorf("%s took %s", name, d)
		}
	}
}

func BenchmarkHTTPPrecheck(b *testing.B) {
	inputs := precheckLargeInputs(b)
	inputs["normal"] = precheckInput(b, map[string]any{"method": "POST", "url": "http://a.example/api/users/{id}?q=%7B%7B7*7%7D%7D", "body": "a=1",
		"headers": []map[string]string{{"name": "Cookie", "value": "session=0123456789abcdef; theme=dark"}, {"name": "Authorization", "value": "Bearer eyJhbGciOiJub25lIn0.e30."}}})
	for name, in := range inputs {
		tool := "RawHTTP"
		if name == "batch" {
			tool = "RaceHTTP"
		}
		b.Run(name, func(b *testing.B) {
			for b.Loop() {
				httpCallProblem(tool, in)
			}
		})
	}
}
