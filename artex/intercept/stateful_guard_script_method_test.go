package intercept

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// TestClassifyHTTPActionScriptPositionalMethodMutations pins the mutation
// lease for script HTTP calls that carry the method as a positional string
// or behind a Perl arrow call. requests.request("POST", url) is the
// canonical requests spelling, http.client and aiohttp take the same shape,
// and LWP::UserAgent sends $ua->post(...) with no dot for the dotted
// pattern to see. Each mutating command here was classified read-only, so
// it could run beside another intent's mutation of the same stateful host
// and be recorded as that host's read-only baseline.
func TestClassifyHTTPActionScriptPositionalMethodMutations(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name    string
		command string
		wantMut bool
	}{
		{"python_requests_request_post", `python3 -c 'import requests; requests.request("POST", "https://target.lab.local/api", json={"a": 1})'`, true},
		{"python_requests_request_lower_delete", `python3 -c 'import requests; requests.request("delete", "https://target.lab.local/api/1")'`, true},
		{"python_session_request_put", `python3 -c 'import requests; s = requests.Session(); s.request("PUT", "https://target.lab.local/api")'`, true},
		{"python_httpx_request_patch", `python3 -c 'import httpx; httpx.request("PATCH", "https://target.lab.local/api")'`, true},
		{"python_requests_request_patch", `python3 -c 'import requests; requests.request("PATCH", "https://target.lab.local/api")'`, true},
		{"python_http_client_request_patch", `python3 -c 'import http.client; c = http.client.HTTPSConnection("target.lab.local"); c.request("PATCH", "/api", body="a=1")'`, true},
		{"python_aiohttp_request_post", `python3 -c 'import aiohttp; s.request("POST", "https://target.lab.local/api")'`, true},
		{"python_http_client_request_post", `python3 -c 'import http.client; c = http.client.HTTPSConnection("target.lab.local"); c.request("POST", "/api", body="a=1")'`, true},
		{"python_requests_request_get", `python3 -c 'import requests; requests.request("GET", "https://target.lab.local/api")'`, false},
		{"python_session_request_head", `python3 -c 'import requests; s.request("HEAD", "https://target.lab.local/api")'`, false},
		{"perl_lwp_post", `perl -MLWP::UserAgent -e '$ua = LWP::UserAgent->new; $ua->post("https://target.lab.local/api", [a => 1])'`, true},
		{"perl_lwp_delete", `perl -MLWP::UserAgent -e '$ua->delete("https://target.lab.local/api/1")'`, true},
		{"perl_lwp_get", `perl -MLWP::UserAgent -e '$ua->get("https://target.lab.local/api")'`, false},
		{"python_urllib_request_data", `python3 -c 'import urllib.request as u; req = u.Request("https://target.lab.local/api", data=b"a=1"); u.urlopen(req)'`, true},
		{"python_urllib_request_positional_data", `python3 -c 'import urllib.request as u; req = u.Request("https://target.lab.local/api", b"a=1"); u.urlopen(req)'`, true},
		{"python_urllib_request_no_data", `python3 -c 'import urllib.request as u; req = u.Request("https://target.lab.local/api"); u.urlopen(req)'`, false},
		{"python_urllib_request_data_none", `python3 -c 'import urllib.request as u; req = u.Request("https://target.lab.local/api", data=None); u.urlopen(req)'`, false},
		{"python_requests_prepared_request_post", `python3 -c 'import requests; req = requests.Request("POST", "https://target.lab.local/api"); requests.Session().send(req.prepare())'`, true},
		{"python_printed_documentation", `python3 -c 'print("requests.request(\"POST\", url) sends a body")'`, false},
		// A data= inside the quoted URL is query text, not a body: the
		// request stays a GET.
		{"python_urllib_request_url_data_query", `python3 -c 'import urllib.request as u; u.urlopen(u.Request("https://target.lab.local/api?data=abc"))'`, false},
		{"python_urllib_request_url_data_query_and_body", `python3 -c 'import urllib.request as u; u.urlopen(u.Request("https://target.lab.local/api?data=abc", data=b"a=1"))'`, true},
		// The data= keyword sits after a nested call building the URL, so
		// a scan that stops at the first closing paren never reaches it.
		{"python_urllib_request_nested_url_data", `python3 -c 'import urllib.request as u; req = u.Request(build(url), data=body); u.urlopen(req)'`, true},
		{"python_urllib_request_deep_nested_url_data", `python3 -c 'import urllib.request as u; req = u.Request(f(g(x)), data=body); u.urlopen(req)'`, true},
		{"python_urllib_request_nested_url_data_none", `python3 -c 'import urllib.request as u; req = u.Request(build(url), data=None); u.urlopen(req)'`, false},
		// Positional urllib bodies supplied through variables send a POST
		// even though neither the URL nor the body is a literal.
		{"python_urllib_request_positional_var_body", `python3 -c 'import urllib.request as u; req = u.Request("https://target.lab.local/api", body); u.urlopen(req)'`, true},
		{"python_urllib_request_positional_var_url_and_body", `python3 -c 'import urllib.request as u; url_var = "https://target.lab.local/api"; req = u.Request(url_var, body); u.urlopen(req)'`, true},
		{"python_urllib_request_positional_none", `python3 -c 'import urllib.request as u; req = u.Request(url, None); u.urlopen(req)'`, false},
		{"python_urllib_request_positional_literal_url_none", `python3 -c 'import urllib.request as u; req = u.Request("https://target.lab.local/api", None); u.urlopen(req)'`, false},
		{"python_urllib_from_import_positional_vars", `python3 -c 'from urllib.request import Request; url = "https://target.lab.local/api"; req = Request(url, payload)'`, true},
		// urlopen takes the body the same way, and its quoted URL query
		// text is not a data= argument either.
		{"python_urllib_urlopen_data_kwarg", `python3 -c 'import urllib.request as u; u.urlopen("https://target.lab.local/api", data=body)'`, true},
		{"python_urllib_urlopen_positional_body", `python3 -c 'import urllib.request as u; u.urlopen(url, body)'`, true},
		{"python_urllib_urlopen_data_none", `python3 -c 'import urllib.request as u; u.urlopen("https://target.lab.local/api", data=None)'`, false},
		{"python_urllib_urlopen_url_data_query", `python3 -c 'import urllib.request as u; u.urlopen("https://target.lab.local/api?data=abc")'`, false},
		// A data= nested inside another argument is not the constructor
		// body argument.
		{"python_urllib_request_nested_data_kwarg", `python3 -c 'import urllib.request as u; req = u.Request("https://target.lab.local/api", headers=make(data=body)); u.urlopen(req)'`, false},
		// requests.Request takes (method, url): the same two-identifier
		// shape is a read there, even when urllib is also imported.
		{"python_requests_request_var_method_get", `python3 -c 'import requests; method = "GET"; url = "https://target.lab.local/api"; req = requests.Request(method, url)'`, false},
		{"python_requests_request_var_method_with_urllib_import", `python3 -c 'import urllib.request as u; import requests; req = requests.Request(method, url)'`, false},
		{"python_requests_request_literal_get_with_urllib_import", `python3 -c 'import urllib.request as u; import requests; req = requests.Request("GET", "https://target.lab.local/api")'`, false},
		// Printed documentation keeps its exclusion when the literal
		// carries statement punctuation before the call shape.
		{"python_printed_documentation_semicolon", "python3 <<'EOF'\nprint(\"example; requests.request('POST', 'https://target.lab.local/api')\")\nEOF", false},
		{"python_printed_documentation_brace", "python3 <<'EOF'\nprint(\"example { requests.request('POST', 'https://target.lab.local/api') }\")\nEOF", false},
		{"python_printed_request_data_documentation", "python3 <<'EOF'\nprint(\"example; Request(url, data=body)\")\nEOF", false},
		// A real call after a printed literal with punctuation is code.
		{"python_printed_semicolon_then_post", `python3 -c 'import requests; print("a;b"); requests.request("POST", "https://target.lab.local/api")'`, true},
		{"python_printed_documentation_after_import_line", "python3 <<'EOF'\nimport requests\nprint(\"example; requests.request('POST', 'https://target.lab.local/api')\")\nEOF", false},
		// An apostrophe in a trailing comment is comment text, not the
		// start of a literal that swallows the next statement.
		{"python_comment_apostrophe_then_patch", "python3 <<'EOF'\nimport requests\nprint(\"ok\")  # don't\nrequests.request(\"PATCH\", \"https://target.lab.local/api\")\nEOF", true},
		// A comment between arguments is not part of the next argument,
		// so the data= after it still counts as the body.
		{"python_urllib_urlopen_comment_before_data", "python3 <<'EOF'\nimport urllib.request as u\nu.urlopen(url=\"https://target.lab.local/api\", # body follows\n          data=b\"a=1\")\nEOF", true},
		{"python_urllib_request_comment_before_data", "python3 <<'EOF'\nimport urllib.request as u\nreq = u.Request(url=\"https://target.lab.local/api\", # body follows\n                data=b\"a=1\")\nEOF", true},
		// A hash inside a quoted URL is fragment text, not a comment, and
		// data=None after a comment is still the no-body form.
		{"python_urllib_urlopen_hash_url_data_none", `python3 -c 'import urllib.request as u; u.urlopen("https://target.lab.local/api#frag", data=None)'`, false},
		{"python_urllib_urlopen_comment_before_data_none", "python3 <<'EOF'\nimport urllib.request as u\nu.urlopen(\"https://target.lab.local/api\", # no body\n          data=None)\nEOF", false},
		// Only the Python constant None is an absent body. Names that
		// spell the same idea in other languages can hold bytes here.
		{"python_urllib_urlopen_data_nil", `python3 -c 'import urllib.request as u; nil = b"a=1"; u.urlopen("https://target.lab.local/api", data=nil)'`, true},
		{"python_urllib_urlopen_data_null", `python3 -c 'import urllib.request as u; null = b"a=1"; u.urlopen("https://target.lab.local/api", data=null)'`, true},
		{"python_urllib_request_data_none_upper", `python3 -c 'import urllib.request as u; NONE = b"a=1"; req = u.Request("https://target.lab.local/api", data=NONE)'`, true},
		{"python_urllib_request_positional_nil", `python3 -c 'import urllib.request as u; nil = b"a=1"; req = u.Request("https://target.lab.local/api", nil)'`, true},
		// An alias that only changes the case of urlopen is the same
		// call, and its data=None form is still the no-body read.
		{"python_urllib_urlopen_case_alias_data", "python3 <<'EOF'\nfrom urllib.request import urlopen as URLopen\nURLopen(\"https://target.lab.local/api\", data=b\"a=1\")\nEOF", true},
		{"python_urllib_urlopen_case_alias_data_none", "python3 <<'EOF'\nfrom urllib.request import urlopen as URLopen\nURLopen(\"https://target.lab.local/api\", data=None)\nEOF", false},
		// A backslash-newline continuation between arguments is not
		// part of the next argument, so the data= after it counts
		// for urlopen and Request alike, and data=None after one is
		// still the no-body form.
		{"python_urllib_urlopen_continuation_before_data", "python3 <<'EOF'\nimport urllib.request as u\nu.urlopen(url=\"https://target.lab.local/api\", \\\n          data=b\"a=1\")\nEOF", true},
		{"python_urllib_request_continuation_before_data", "python3 <<'EOF'\nimport urllib.request as u\nreq = u.Request(url=\"https://target.lab.local/api\", \\\n                data=b\"a=1\")\nEOF", true},
		{"python_urllib_urlopen_continuation_before_data_none", "python3 <<'EOF'\nimport urllib.request as u\nu.urlopen(\"https://target.lab.local/api\", \\\n          data=None)\nEOF", false},
		{"python_urllib_request_continuation_before_data_none", "python3 <<'EOF'\nimport urllib.request as u\nreq = u.Request(\"https://target.lab.local/api\", \\\n                data=None)\nEOF", false},
		// The continuation joins the lines, so it can also split the
		// keyword itself.
		{"python_urllib_urlopen_continuation_in_data_keyword", "python3 <<'EOF'\nimport urllib.request as u\nu.urlopen(\"https://target.lab.local/api\", da\\\nta=b\"a=1\")\nEOF", true},
		// Floor division is one operator: the second slash of // must
		// not open a regex that swallows the statement break and the
		// quoted slash after it, leaving print as the statement start
		// of the real urlopen call.
		{"python_floor_division_then_urlopen_data", `python3 -c 'import urllib.request as u; print(4 // 2); note = "/"; u.urlopen("https://target.lab.local/api", data=b"x")'`, true},
		// A bare Request is the library whose import binds the name
		// last before the call. The later urllib import makes the
		// two-identifier form a body-bearing POST even though neither
		// argument name spells the urllib shape.
		{"python_bare_request_later_urllib_import", "python3 <<'EOF'\nfrom requests import Request\nfrom urllib.request import Request\nfrom urllib.request import urlopen\nurlopen(Request(req_target, blob))\nEOF", true},
		// The same pair in the other order binds the requests
		// constructor, whose (method, url) form stays a read.
		{"python_bare_request_later_requests_import", "python3 <<'EOF'\nfrom urllib.request import Request\nfrom requests import Request\nfrom urllib.request import urlopen\nurlopen(Request(req_target, blob))\nEOF", false},
		// An import named in a comment or a string binds nothing, so
		// it cannot override the real requests binding before it.
		{"python_bare_request_comment_import_ignored", "python3 <<'EOF'\nfrom requests import Request\n# from urllib.request import Request\nfrom urllib.request import urlopen\nurlopen(Request(req_target, blob))\nEOF", false},
		{"python_bare_request_string_import_ignored", "python3 <<'EOF'\nfrom requests import Request\nnote = \"from urllib.request import Request\"\nfrom urllib.request import urlopen\nurlopen(Request(req_target, blob))\nEOF", false},
		// An import after the call does not bind the name at the call,
		// so the argument-name heuristic decides and stays a read.
		{"python_bare_request_import_after_call", "python3 <<'EOF'\nfrom urllib.request import urlopen\nurlopen(Request(req_target, blob))\nfrom urllib.request import Request\nEOF", false},
		// The name can arrive in a longer import list, and a None
		// second argument is still the no-body form.
		{"python_bare_request_import_list", "python3 <<'EOF'\nfrom requests import Request\nfrom urllib.request import urlopen, Request\nurlopen(Request(req_target, blob))\nEOF", true},
		{"python_bare_request_later_urllib_import_none", "python3 <<'EOF'\nfrom requests import Request\nfrom urllib.request import Request, urlopen\nurlopen(Request(req_target, None))\nEOF", false},
		// A division slash must not be reinterpreted as a regex opener
		// by a later URL slash: the printed constructor after it is
		// documentation, and the statement break before print stands.
		{"python_division_then_printed_request", "python3 <<'EOF'\nmatch = 4; match / +2; print(\"Request('https://target.lab.local/api', data=b'x')\")\nEOF", false},
		// The same division before a real body-bearing call stays a
		// mutation: keeping the statement break must not hide it.
		{"python_division_then_urlopen_data", "python3 <<'EOF'\nimport urllib.request as u\nmatch = 4; match / +2; u.urlopen(\"https://target.lab.local/api\", data=b\"x\")\nEOF", true},
		// A commented or quoted urllib alias binds nothing, so it
		// cannot override the real requests alias: the GET form of
		// the requests constructor stays a read.
		{"python_commented_urllib_alias_ignored", "python3 <<'EOF'\nimport requests as r\n# import urllib.request as r\nr.Request(\"GET\", \"https://target.lab.local/api\")\nEOF", false},
		{"python_quoted_urllib_alias_ignored", "python3 <<'EOF'\nimport requests as r\nnote = \"import urllib.request as r\"\nr.Request(\"GET\", \"https://target.lab.local/api\")\nEOF", false},
		{"python_commented_from_urllib_import_ignored", "python3 <<'EOF'\nimport requests as request\n# from urllib import request\nrequest.Request(\"GET\", \"https://target.lab.local/api\")\nEOF", false},
		// A real urllib alias still decides the constructor shape:
		// its second positional argument is a body.
		{"python_real_urllib_alias_positional_body", "python3 <<'EOF'\nimport urllib.request as r\nr.Request(req_target, blob)\nEOF", true},
		// An import in another scope or under a condition that may
		// not execute does not rebind the module-level name, so it
		// cannot suppress the urllib body the module import built.
		{"python_function_local_requests_import_ignored", "python3 <<'EOF'\nfrom urllib.request import Request, urlopen\n\ndef unused():\n    from requests import Request\n\nurlopen(Request(\"https://target.lab.local/api\", b\"x\"))\nEOF", true},
		{"python_conditional_requests_import_ignored", "python3 <<'EOF'\nfrom urllib.request import Request, urlopen\nif False:\n    from requests import Request\nurlopen(Request(\"https://target.lab.local/api\", b\"x\"))\nEOF", true},
		{"python_same_line_conditional_requests_import_ignored", "python3 <<'EOF'\nfrom urllib.request import Request, urlopen\nif False: from requests import Request\nurlopen(Request(\"https://target.lab.local/api\", b\"x\"))\nEOF", true},
		// The trailing slash of a printed URL is not a regex close
		// either: the division slash before print must not swallow
		// the statement break and the print keyword.
		{"python_division_then_printed_request_trailing_slash", "python3 <<'EOF'\nmatch = 4; match / +2; print(\"Request('https://target.lab.local/', data=b'x')\")\nEOF", false},
		// A function-local urllib import governs calls in that
		// function, even when the module-level name is the requests
		// constructor: the positional body sends a POST.
		{"python_function_local_urllib_import_governs_call", "python3 <<'EOF'\nfrom requests import Request\n\ndef send():\n    from urllib.request import Request, urlopen\n    urlopen(Request(\"https://target.lab.local/api\", b\"x\"))\n\nsend()\nEOF", true},
		// The mirror image stays a read: a function-local requests
		// import governs its own function, and a function-local
		// urllib import in an unused function does not rebind the
		// module-level requests name.
		{"python_function_local_requests_import_governs_call", "python3 <<'EOF'\nfrom urllib.request import Request, urlopen\n\ndef send():\n    from requests import Request\n    urlopen(Request(req_target, blob))\n\nsend()\nEOF", false},
		{"python_unused_function_urllib_import_ignored", "python3 <<'EOF'\nfrom requests import Request\nfrom urllib.request import urlopen\n\ndef unused():\n    from urllib.request import Request\n\nurlopen(Request(req_target, blob))\nEOF", false},
		// A conditional module-level urllib import after the
		// requests binding may have rebound the name, so its
		// possible body is preserved.
		{"python_conditional_urllib_import_preserved", "python3 <<'EOF'\nfrom requests import Request\nfrom urllib.request import urlopen\nif cond:\n    from urllib.request import Request\nurlopen(Request(req_target, blob))\nEOF", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			input, _ := json.Marshal(map[string]string{"command": tc.command})
			hosts, mutating := ClassifyHTTPAction("Bash", input, "", "")
			if mutating != tc.wantMut {
				t.Errorf("ClassifyHTTPAction(%q) mutating = %v, want %v (hosts %v)", tc.command, mutating, tc.wantMut, hosts)
			}
		})
	}
}

// TestClassifyHTTPActionShellEscapedFallback pins the unparseable-text
// fallback for a shell-escaped script. The trailing syntax error stops
// the shell parse, but Bash runs the complete first line before it
// rejects the second, so the escaped quotes in the raw text must not
// hide the body argument from the scan. A data= inside the quoted URL
// and a printed example stay reads under the same decoding.
func TestClassifyHTTPActionShellEscapedFallback(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name    string
		command string
		wantMut bool
	}{
		{"urlopen_data", "python3 -c \"import urllib.request as r; r.urlopen(\\\"http://h/x\\\", data=b\\\"a=1\\\")\"\n(", true},
		{"urlopen_url_data_query", "python3 -c \"import urllib.request as r; r.urlopen(\\\"http://h/x?data=abc\\\")\"\n(", false},
		{"printed_request_data", "python3 -c \"print(\\\"example; Request(url, data=body)\\\")\"", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			input, _ := json.Marshal(map[string]string{"command": tc.command})
			hosts, mutating := ClassifyHTTPAction("Bash", input, tc.command, "")
			if mutating != tc.wantMut {
				t.Errorf("ClassifyHTTPAction(%q) mutating = %v, want %v (hosts %v)", tc.command, mutating, tc.wantMut, hosts)
			}
		})
	}
}

// TestScriptPositionalScanRepeatedNotesLinear pins the statement scan
// against repeated printed notes: restarting the statement-start search
// from offset 0 for every match is quadratic in the note count. Every
// note here is printed documentation, so the scan must also stay a read.
func TestScriptPositionalScanRepeatedNotesLinear(t *testing.T) {
	text := strings.Repeat(`print("example; Request(url, data=body)");`, 16384)
	idx := newStatementIndex(text)
	start := time.Now()
	if scriptPositionalMethodMutatingWithIndex(text, idx) {
		t.Fatalf("scriptPositionalMethodMutating(repeated notes) = true, want false")
	}
	if maxSteps := 2 * len(text); idx.buildSteps > maxSteps || idx.scanSteps > maxSteps {
		t.Fatalf("scriptPositionalMethodMutating(repeated notes) non-linear scan: buildSteps=%d scanSteps=%d (len=%d, want <= %d)",
			idx.buildSteps, idx.scanSteps, len(text), maxSteps)
	}
	if elapsed := time.Since(start); elapsed > 15*time.Second {
		t.Fatalf("scriptPositionalMethodMutating(repeated notes) took %v, want linear scan", elapsed)
	}
}

// TestScriptPositionalScanSingleStatementLinear pins the printed check
// against many matches inside one printed statement: rescanning the
// statement prefix for every match is quadratic in the match count,
// even though the statement index already found the start once. Every
// match here is printed documentation, so the scan must stay a read.
func TestScriptPositionalScanSingleStatementLinear(t *testing.T) {
	text := `print("` + strings.Repeat(`Request(url, data=body); `, 16384) + `")`
	idx := newStatementIndex(text)
	start := time.Now()
	if scriptPositionalMethodMutatingWithIndex(text, idx) {
		t.Fatalf("scriptPositionalMethodMutating(single printed statement) = true, want false")
	}
	if maxSteps := 2 * len(text); idx.buildSteps > maxSteps || idx.scanSteps > maxSteps {
		t.Fatalf("scriptPositionalMethodMutating(single printed statement) non-linear scan: buildSteps=%d scanSteps=%d (len=%d, want <= %d)",
			idx.buildSteps, idx.scanSteps, len(text), maxSteps)
	}
	if elapsed := time.Since(start); elapsed > 15*time.Second {
		t.Fatalf("scriptPositionalMethodMutating(single printed statement) took %v, want linear scan", elapsed)
	}
}
