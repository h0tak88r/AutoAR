package rewrite

import (
	"net/http"
	"slices"
	"testing"
)

// A credential goes out over TLS, or over clear HTTP when the operator named
// that scheme. Everything else a rule writes is not concerned.
func TestCredentialsOverClearHTTP(t *testing.T) {
	secretURL := Action{Type: ActionReplaceURL, Regex: "KEY", Value: "s3cret", Sensitive: true}
	replaceAuth := Action{Type: ActionReplaceHeader, Name: "Authorization", Regex: "a", Value: "b"}
	secretReplace := replaceAuth
	secretReplace.Sensitive = true
	for _, c := range []struct {
		name, host, url string
		action          Action
		applied         bool
	}{
		{"plain header, http", "", "http://h.example/", setHeader("X-Test", "1"), true},
		{"header that only looks alike", "", "http://h.example/", setHeader("X-Authorization-Mode", "1"), true},
		{"deleting a credential, http", "", "http://h.example/", Action{Type: ActionDeleteHeader, Name: "Authorization"}, true},
		{"sensitive deletion, http", "", "http://h.example/", Action{Type: ActionDeleteHeader, Name: "Authorization", Sensitive: true}, true},
		{"changing the client's own credential, http", "", "http://h.example/", replaceAuth, true},
		{"credential, https", "", "https://h.example/", setHeader("Authorization", "x"), true},
		{"credential, https named", "https://h.example", "https://h.example/", setHeader("Authorization", "x"), true},
		{"credential, http named", "http://h.example", "http://h.example/", setHeader("Authorization", "x"), true},
		{"credential, http glob named", "HTTP://*.example", "http://h.example/", setHeader("Cookie", "x"), true},
		{"credential, http", "", "http://h.example/", setHeader("Authorization", "x"), false},
		{"credential, http, host alone", "h.example", "http://h.example/", setHeader("Cookie", "x"), false},
		{"credential, other spelling", "", "http://h.example/", setHeader("X_Api_Key", "x"), false},
		{"sensitive header, http", "", "http://h.example/", Action{Type: ActionSetHeader, Name: "X-Lab", Value: "x", Sensitive: true}, false},
		{"sensitive URL, http", "", "http://h.example/?k=KEY", secretURL, false},
		{"sensitive replacement, http", "", "http://h.example/", secretReplace, false},
		{"http named, https request", "http://h.example", "https://h.example/", setHeader("X-Test", "1"), false},
		{"https named, http request", "https://h.example", "http://h.example/", setHeader("X-Test", "1"), false},
	} {
		s := compile(t, Options{}, rule(1, PhaseRequest, 0, Matchers{Host: c.host}, c.action))
		res := s.Apply(PhaseRequest, Input{Request: request("GET", c.url, http.Header{"Authorization": {"aa"}}, "")})
		if res.Changed != c.applied || res.Withheld != 0 {
			t.Errorf("%s: changed=%v withheld=%d, want changed=%v", c.name, res.Changed, res.Withheld, c.applied)
		}
		if !c.applied && c.host == "" && (len(res.Lines) != 1 || res.Lines[0].Reason != ReasonClearHTTP) {
			t.Errorf("%s: trace %+v", c.name, res.Lines)
		}
	}
	for _, bad := range []string{"http://", "http://h.example/", "http://h.example:80", "ftp://h.example"} {
		if err := Validate(rule(1, PhaseRequest, 0, Matchers{Host: bad}, setHeader("X-A", "1"))); err == nil {
			t.Errorf("host %q accepted", bad)
		}
	}
}

// Response rules and rules that skip leave no credential on the request.
func TestCredentialRulesOnMisdirectedRequests(t *testing.T) {
	in := Input{Request: request("GET", "https://h.example/", nil, ""), Misdirected: true}
	if res := compile(t, Options{}, rule(4, PhaseRequest, 0, Matchers{}, setHeader("X-Test", "1"))).Apply(PhaseRequest, in); !res.Changed || res.Withheld != 0 {
		t.Errorf("an ordinary rule on a virtual host test: %+v", res)
	}
	if res := compile(t, Options{}, rule(4, PhaseRequest, 0, Matchers{Host: "other.example"}, setHeader("Cookie", "1"))).Apply(PhaseRequest, in); res.Withheld != 0 {
		t.Errorf("a rule for another host was counted: %+v", res)
	}
	res := compile(t, Options{}, rule(4, PhaseRequest, 0, Matchers{}, setHeader("Cookie", "1"))).Apply(PhaseRequest, in)
	if res.Changed || res.Withheld != 4 || len(res.Lines) != 1 || res.Lines[0].Reason != ReasonMisdirected {
		t.Errorf("a credential rule: %+v", res)
	}
	in.Response = response(200, nil, "ok")
	if res := compile(t, Options{}, rule(4, PhaseResponse, 0, Matchers{}, setHeader("Authorization", "1"))).Apply(PhaseResponse, in); !res.Changed || res.Withheld != 0 {
		t.Errorf("a response rule: %+v", res)
	}
}

func TestHeaderNamesIgnoreSeparators(t *testing.T) {
	for _, name := range []string{"X-Content_Length", "X.Host", "Upgrade-Insecure-Requests", "X_Forwarded_Host", "Tea"} {
		if err := Validate(rule(1, PhaseRequest, 0, Matchers{}, setHeader(name, "1"))); err != nil {
			t.Errorf("%s refused: %v", name, err)
		}
	}
	for _, name := range []string{"Host", "Content-Length", "Content_Length", "content.length", "Transfer_Encoding", "TRANSFER.ENCODING",
		"Connection", "Keep_Alive", "TE", "Trailer", "Expect", "Upgrade", "Proxy-Authorization", "Proxy_Authorization", "proxy.connection"} {
		if err := Validate(rule(1, PhaseRequest, 0, Matchers{}, setHeader(name, "1"))); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	for m, ok := range map[string]bool{"PATCH": true, "TRACE": false, "track": false, "CONNECT": false} {
		if err := Validate(rule(1, PhaseRequest, 0, Matchers{}, Action{Type: ActionSetMethod, Value: m})); (err == nil) != ok {
			t.Errorf("set_method %s: %v", m, err)
		}
	}

	h := http.Header{"X-Api-Key": {"1"}, "X_api_key": {"2"}, "X.api.key": {"3"}, "x_API_key": {"4"}, "X-Api-Key-Id": {"keep"}, "Xapikey": {"keep"}}
	res := compile(t, Options{}, rule(1, PhaseRequest, 0, Matchers{}, Action{Type: ActionDeleteHeader, Name: "x-api-key"})).
		Apply(PhaseRequest, Input{Request: request("GET", "https://h.example/", h, "")})
	var left []string
	for k := range res.Request.Header {
		left = append(left, k)
	}
	slices.Sort(left)
	if !slices.Equal(left, []string{"X-Api-Key-Id", "Xapikey"}) || len(h) != 6 {
		t.Errorf("left %v, client's headers %v", left, h)
	}
	// set_header and replace_header write the named header only.
	res = compile(t, Options{}, rule(1, PhaseRequest, 0, Matchers{}, setHeader("X-Api-Key", "n"))).
		Apply(PhaseRequest, Input{Request: request("GET", "https://h.example/", h, "")})
	if len(res.Request.Header) != 6 || res.Request.Header.Get("X-Api-Key") != "n" {
		t.Errorf("set_header: %v", res.Request.Header)
	}
	res = compile(t, Options{}, rule(1, PhaseRequest, 0, Matchers{}, Action{Type: ActionReplaceHeader, Name: "X-Api-Key", Regex: "^", Value: "n"})).
		Apply(PhaseRequest, Input{Request: request("GET", "https://h.example/", h, "")})
	if got := res.Request.Header["X-Api-Key"]; len(res.Request.Header) != 6 || !slices.Equal(got, []string{"n1"}) {
		t.Errorf("replace_header: %v", res.Request.Header)
	}
}

// Deleting a header through an equivalent spelling (X-Api-Key deleting a
// sensitive X_Api_Key) must preserve taint on BeforeHash in both request and
// response phases: keyed fingerprint when a TraceKey is set, omitted otherwise.
func TestDeleteEquivalentHeaderPreservesTaint(t *testing.T) {
	const secret = "tok-SECRET-equiv-0001"
	for _, phase := range []Phase{PhaseRequest, PhaseResponse} {
		for _, tc := range []struct {
			name    string
			key     []byte
			initial http.Header
			wantVal string
		}{
			{"keyed", testKey, nil, secret},
			{"unkeyed", nil, nil, secret},
			{"keyed_combined", testKey, http.Header{"X-Api-Key": {"plain"}}, "plain\n" + secret},
			{"unkeyed_combined", nil, http.Header{"X-Api-Key": {"plain"}}, "plain\n" + secret},
		} {
			t.Run(string(phase)+"/"+tc.name, func(t *testing.T) {
				s := compile(t, Options{TraceKey: tc.key},
					rule(1, phase, 0, Matchers{}, Action{Type: ActionSetHeader, Name: "X_Api_Key", Value: secret, Sensitive: true}),
					rule(2, phase, 1, Matchers{}, Action{Type: ActionDeleteHeader, Name: "X-Api-Key"}))
				in := Input{
					Request:  request("GET", "https://h.example/", tc.initial, ""),
					Response: response(200, tc.initial, ""),
				}
				res := s.Apply(phase, in)
				if len(res.Lines) != 2 {
					t.Fatalf("lines = %+v, want 2", res.Lines)
				}
				del := res.Lines[1]
				if del.Action != ActionDeleteHeader || del.Outcome != OutcomeApplied {
					t.Fatalf("delete line = %+v", del)
				}
				plain := sha256Hex([]byte(tc.wantVal))
				if del.BeforeHash == plain {
					t.Fatalf("delete emitted unkeyed SHA-256 BeforeHash: %+v", del)
				}
				if len(tc.key) == 0 {
					if del.BeforeHash != "" {
						t.Fatalf("without TraceKey, BeforeHash = %q, want empty", del.BeforeHash)
					}
				} else {
					wantFP := s.fingerprint([]byte(tc.wantVal))
					if del.BeforeHash != wantFP || len(del.BeforeHash) != 32 {
						t.Fatalf("with TraceKey, BeforeHash = %q, want keyed fingerprint %q", del.BeforeHash, wantFP)
					}
				}
			})
		}
	}
}
