package agent

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/evidence"
	"github.com/Autumn-27/artex/traffic"
	actool "github.com/Autumn-27/norma/tool"
)

func cite(role, rawURL string, status int, body string, headers ...string) citedExchange {
	x := citedExchange{role: role, AccessExchange: traffic.AccessExchange{ID: "x-1", Method: "GET", URL: rawURL,
		Answer: traffic.AccessAnswer{Status: status, Body: []byte(body), Whole: true}}}
	for i := 0; i+1 < len(headers); i += 2 {
		h := traffic.HARHeader{Name: headers[i], Value: headers[i+1]}
		if name, ok := strings.CutPrefix(h.Name, "req:"); ok {
			h.Name = name
			x.Headers = append(x.Headers, h)
		} else {
			x.Answer.Headers = append(x.Answer.Headers, h)
		}
	}
	return x
}

func TestImpactOracle(t *testing.T) {
	t.Parallel()
	const at = "https://app.test/go?next=x"
	const ok, doubt, refuse = "ok", "doubt", "refuse"
	for _, tc := range []struct {
		name, class, want string
		cited             []citedExchange
	}{
		{"redirect to another host", "Open Redirect", ok, []citedExchange{cite("proof", at, 302, "", "location", "https://evil.test/")}},
		{"scheme-relative", "open_redirect", ok, []citedExchange{cite("proof", at, 302, "", "Location", "//evil.test")}},
		{"backslashes", "CWE-601", ok, []citedExchange{cite("proof", at, 302, "", "Location", `/\evil.test`)}},
		{"more slashes", "CWE-601", ok, []citedExchange{cite("proof", at, 302, "", "Location", "////evil.test")}},
		{"tab in the slashes", "CWE-601", ok, []citedExchange{cite("proof", at, 302, "", "Location", "/\t/evil.test")}},
		{"user info", "open-redirect", ok, []citedExchange{cite("proof", at, 302, "", "Location", "https://app.test@evil.test/")}},
		{"scheme without slashes", "open-redirect", ok, []citedExchange{cite("proof", at, 302, "", "Location", "https:evil.test")}},
		{"script scheme", "open-redirect", ok, []citedExchange{cite("proof", at, 302, "", "Location", "javascript:alert(1)")}},
		{"refresh header", "open redirect", ok, []citedExchange{cite("proof", at, 200, "", "Refresh", "0;url=https://evil.test")}},
		{"redirect in the page", "open redirect", ok, []citedExchange{cite("proof", at, 200, `<META http-equiv="Refresh" content="0;url=//evil.test">`)}},
		{"script on an error page", "open redirect", ok, []citedExchange{cite("proof", at, 404, `<script src=/r.js>`)}},
		{"second hop", "open redirect", ok, []citedExchange{cite("proof", at, 302, "", "Location", "/next"), cite("proof", at, 302, "", "Location", "https://evil.test")}},
		{"same host", "Open Redirect", refuse, []citedExchange{cite("proof", at, 302, "", "Location", "https://APP.test/evil.test")}},
		{"same host with a final dot", "Open Redirect", refuse, []citedExchange{cite("proof", at, 302, "", "Location", "https://app.test./x")}},
		{"relative", "Open Redirect", refuse, []citedExchange{cite("", at, 302, "", "Location", "/home?u=https://evil.test")}},
		{"tab in a path of the site", "Open Redirect", refuse, []citedExchange{cite("proof", at, 302, "", "Location", "/ho\tme")}},
		{"script behind a redirect", "Open Redirect", refuse, []citedExchange{cite("proof", at, 302, "<script>location='//evil.test'</script>", "Location", "/home")}},
		{"script of a redirect without a target", "Open Redirect", ok, []citedExchange{cite("proof", at, 302, "<script>location='//evil.test'</script>")}},
		{"same host, the page with a final dot", "Open Redirect", refuse, []citedExchange{cite("proof", "https://app.test./go", 302, "", "Location", "https://app.test/x")}},
		{"a target that cannot be read", "Open Redirect", ok, []citedExchange{cite("proof", at, 302, "", "Location", "https://[evil.test/")}},
		{"the lowest redirect", "Open Redirect", ok, []citedExchange{cite("proof", at, 300, "", "Location", "https://evil.test/")}},
		{"target of a page that was not modified", "Open Redirect", refuse, []citedExchange{cite("proof", at, 304, "", "Location", "https://evil.test/")}},
		{"target of an error", "Open Redirect", refuse, []citedExchange{cite("proof", at, 400, "", "Location", "https://evil.test/")}},
		{"target of a new object", "Open Redirect", refuse, []citedExchange{cite("proof", at, 201, "", "Location", "https://evil.test/")}},
		{"an attribute of the page", "Open Redirect", ok, []citedExchange{cite("proof", at, 200, `<a onclick="location='//evil.test'">`)}},
		{"a window of the page", "Open Redirect", ok, []citedExchange{cite("proof", at, 200, `<a onclick="window.open('//evil.test')">`)}},
		{"a router of the page", "Open Redirect", ok, []citedExchange{cite("proof", at, 200, `<a onclick="router.navigate('//evil.test')">`)}},
		{"no location", "Open Redirect", refuse, []citedExchange{cite("proof", at, 302, "moved")}},
		{"rejected", "Open Redirect", refuse, []citedExchange{cite("proof", at, 400, "bad next")}},
		{"empty page", "Open Redirect", refuse, []citedExchange{cite("proof", at, 200, " \n")}},
		{"proof outweighs supporting", "Open Redirect", refuse, []citedExchange{cite("proof", at, 302, "", "Location", "/"), cite("supporting", at, 302, "", "Location", "https://evil.test")}},
		{"verification outweighs supporting", "Open Redirect", refuse, []citedExchange{cite("supporting", at, 302, "", "Location", "https://evil.test"), cite("verification", at, 302, "", "Location", "/")}},
		{"plain page", "Open Redirect", doubt, []citedExchange{cite("proof", at, 200, "you are leaving")}},
		{"only a baseline", "Open Redirect", doubt, []citedExchange{cite("baseline", at, 302, "", "Location", "/")}},

		{"page with a payload", "Reflected XSS", ok, []citedExchange{cite("proof", at, 200, "<svg onload=alert(1)>")}},
		{"stored, then shown", "stored_xss", ok, []citedExchange{cite("proof", at, 302, "", "Location", "/list"), cite("verification", at, 200, "<svg>")}},
		{"error page", "xss", ok, []citedExchange{cite("proof", at, 500, "<svg>")}},
		{"redirect without a target", "xss", ok, []citedExchange{cite("proof", at, 302, "<svg>")}},
		{"empty redirect", "Cross-Site Scripting", refuse, []citedExchange{cite("proof", at, 302, "", "Location", "/?q=<svg>")}},
		{"no content", "CWE-79", refuse, []citedExchange{cite("proof", at, 204, "")}},
		{"reflected xss empty submission", "Reflected XSS", refuse, []citedExchange{cite("proof", at, 204, "")}},
		{"stored xss empty submission", "stored_xss", doubt, []citedExchange{cite("proof", at, 204, "")}},
		{"persistent xss empty submission", "Persistent Cross-Site Scripting", doubt, []citedExchange{cite("proof", at, 204, "")}},
		{"redirect with a body", "XSS", doubt, []citedExchange{cite("proof", at, 302, `<a href="<svg>">`, "Location", "/")}},
		{"xss, only a baseline", "XSS", doubt, []citedExchange{cite("baseline", at, 200, "page")}},
		{"encoded, an attribute of the page ends like a handler", "XSS", refuse, []citedExchange{cite("proof", "https://app.test/s?q=%3Cb%3Ex", 200, `<meta name="a" content="b"><p>&lt;b&gt;x</p>`, "Content-Type", "text/html")}},
		{"encoded, the page speaks of scripts", "XSS", refuse, []citedExchange{cite("proof", "https://app.test/s?q=%3Cb%3Ex", 200, "<p>&lt;b&gt;x</p><p>needs javascript: on</p>", "Content-Type", "text/html")}},
		{"encoded, a number in brackets stands twice", "XSS", refuse, []citedExchange{cite("proof", "https://app.test/s?q=%3Cb%3E(1)%3C/b%3E", 200, "<p>&lt;b&gt;(1)&lt;/b&gt;</p><i>page (1)</i>", "Content-Type", "text/html")}},
		{"encoded, the end of an attribute stands twice", "XSS", refuse, []citedExchange{cite("proof", "https://app.test/s?q=%3Cmeta+content%3Dx%3E", 200, `<meta name="a" content="b"><p>&lt;meta content=x&gt;</p>`, "Content-Type", "text/html")}},
		{"encoded, and a handler with a space beside it", "XSS", ok, []citedExchange{cite("proof", "https://app.test/s?q=%3Cimg+src%3Dx+onerror+%3Dalert%60x%60%3E", 200, "<title>&lt;img src=x onerror =alert`x`&gt;</title><img src=\"x\" onerror =\"alert`x`\">", "Content-Type", "text/html")}},
		{"one value in an attribute, the last one is text", "XSS", doubt, []citedExchange{cite("proof", "https://app.test/s?q=%3Cb%3Ex&r=%3Cimg+src%3Dx%3E", 200, `<a title="&lt;b&gt;x">x</a><p>&lt;img src=x&gt;</p>`, "Content-Type", "text/html")}},

		{"two accounts", "IDOR", ok, []citedExchange{cite("baseline", at, 200, "a", "req:Cookie", "s=owner"), cite("proof", at, 200, "a", "req:Cookie", "s=other")}},
		{"no account", "BFLA", ok, []citedExchange{cite("baseline", at, 200, "a", "req:Cookie", "s=owner"), cite("proof", at, 200, "a")}},
		{"two objects", "BOLA", ok, []citedExchange{cite("proof", "https://app.test/o/1", 200, "a", "req:Cookie", "s=me"), cite("proof", "https://app.test/o/2", 200, "b", "req:Cookie", "s=me")}},
		{"one of two refused", "IDOR", ok, []citedExchange{cite("proof", at, 403, "", "req:Cookie", "s=a"), cite("proof", at, 200, "b", "req:Cookie", "s=b")}},
		{"the other of two refused", "IDOR", ok, []citedExchange{cite("proof", at, 200, "b", "req:Cookie", "s=b"), cite("proof", at, 403, "", "req:Cookie", "s=a")}},
		{"access, only a baseline", "IDOR", doubt, []citedExchange{cite("baseline", at, 403, "")}},
		{"access, two baselines only", "IDOR", doubt, []citedExchange{cite("baseline", at, 200, "a", "req:Cookie", "s=owner"), cite("baseline", at, 200, "a", "req:Cookie", "s=other")}},
		{"access, baseline pair plus unrelated proof", "IDOR", doubt, []citedExchange{cite("baseline", at, 200, "a", "req:Cookie", "s=owner"), cite("baseline", at, 200, "a", "req:Cookie", "s=other"), cite("proof", "https://app.test/other", 200, "ok")}},
		{"access, supporting fallback without proof", "IDOR", ok, []citedExchange{cite("baseline", at, 200, "a", "req:Cookie", "s=owner"), cite("supporting", at, 200, "a", "req:Cookie", "s=other")}},
		{"access, denied proof on baseline route plus unrelated proof", "IDOR", doubt, []citedExchange{cite("baseline", at, 200, "a", "req:Cookie", "s=owner"), cite("proof", at, 403, "no", "req:Cookie", "s=other"), cite("proof", "https://app.test/other", 200, "ok")}},
		{"all refused", "IDOR", refuse, []citedExchange{cite("baseline", at, 200, "a", "req:Cookie", "s=owner"), cite("proof", at, 403, "no", "req:Cookie", "s=other")}},
		{"all refused with 401", "IDOR", refuse, []citedExchange{cite("proof", at, 401, "no", "req:Cookie", "s=other")}},
		{"both accounts refused alike", "IDOR", refuse, []citedExchange{cite("baseline", at, 403, "no", "req:Cookie", "s=owner"), cite("proof", at, 403, "no", "req:Cookie", "s=other")}},
		{"two objects in the body", "IDOR", ok, []citedExchange{post(cite("baseline", at, 200, "a"), "id=1"), post(cite("proof", at, 200, "b"), "id=2")}},
		{"403 with error json still refused", "IDOR", refuse, []citedExchange{cite("baseline", at, 200, `{"id":1001,"invoice":"INV-1","customer":"alice"}`, "req:Cookie", "s=owner"), cite("proof", at, 403, `{"error":"forbidden"}`, "req:Cookie", "s=other")}},
		{"403 disclosing owner json invoice", "IDOR", ok, []citedExchange{cite("baseline", at, 200, `{"id":1001,"invoice":"INV-1","customer":"alice","total":"88.10"}`, "req:Cookie", "s=owner"), cite("proof", at, 403, `{"error":"forbidden","id":1001,"invoice":"INV-1","customer":"alice","total":"88.10"}`, "req:Cookie", "s=other")}},
		{"401 disclosing owner text invoice", "IDOR", ok, []citedExchange{cite("baseline", at, 200, "Invoice #1001 for Alice ($88.10)", "req:Cookie", "s=owner"), cite("proof", at, 401, "401 Unauthorized: Invoice #1001 for Alice ($88.10)", "req:Cookie", "s=other")}},
		{"sent to the login", "Insecure Direct Object Reference", refuse, []citedExchange{cite("proof", at, 302, "", "Location", "/account/sign-in?next=/o")}},
		{"sent to login.php", "IDOR", refuse, []citedExchange{cite("proof", at, 302, "", "Location", "/auth/login.php")}},
		{"sent to a login beside the page", "IDOR", refuse, []citedExchange{cite("proof", at, 302, "", "Location", "login.php")}},
		{"sent to log-in", "IDOR", refuse, []citedExchange{cite("proof", at, 302, "", "Location", "/log-in")}},
		{"sent to sso", "IDOR", refuse, []citedExchange{cite("proof", at, 302, "", "Location", "/sso/start")}},
		{"substring log-in in path is not a login redirect", "IDOR", doubt, []citedExchange{cite("proof", at, 302, "", "Location", "/catalog-inventory/7")}},
		{"substring blog-index is not a login redirect", "IDOR", doubt, []citedExchange{cite("proof", at, 302, "", "Location", "/blog-index")}},
		{"a word that ends like a login", "IDOR", doubt, []citedExchange{cite("proof", at, 302, "", "Location", "/blogon")}},
		{"a word that begins like a login", "IDOR", doubt, []citedExchange{cite("proof", at, 302, "", "Location", "/login-history")}},
		{"elsewhere is no refusal", "IDOR", doubt, []citedExchange{cite("proof", at, 302, "", "Location", "/orders")}},
		{"login page itself", "IDOR", doubt, []citedExchange{cite("proof", "https://app.test/login/step1", 302, "", "Location", "/login/step2")}},
		{"one exchange", "Broken Object-Level Authorization", doubt, []citedExchange{cite("proof", at, 200, "a")}},
		{"same request twice", "IDOR", doubt, []citedExchange{cite("baseline", at, 200, "a", "req:Cookie", "a=1; b=2"), cite("proof", at, 200, "a", "req:Cookie", "b=2; a=1")}},
		{"two routes", "IDOR", doubt, []citedExchange{cite("baseline", at, 200, "a"), cite("proof", "https://app.test/other", 200, "a")}},
		{"two hosts", "IDOR", doubt, []citedExchange{cite("baseline", at, 200, "a"), cite("proof", "https://api.test/go?next=x", 200, "a")}},

		{"file refused", "LFI", refuse, []citedExchange{cite("proof", at+"/../../etc/passwd", 404, "")}},
		{"file refused, the claim is blind", "Blind LFI", doubt, []citedExchange{cite("proof", at+"/../../etc/passwd", 404, "")}},

		{"another class", "NoSQL injection", ok, []citedExchange{cite("proof", at, 403, "")}},
		{"two classes", "Open Redirect to XSS", ok, []citedExchange{cite("proof", at, 403, "")}},
	} {
		got := ok
		if judge := impactJudge(db.RecordFindingInput{VulnClass: tc.class, Name: "on /go"}); judge != nil {
			switch v := judge(tc.cited); {
			case v.refuse != "" && v.doubt != "":
				t.Errorf("%s: refused and doubted", tc.name)
			case v.refuse != "":
				got = refuse
			case v.doubt != "":
				got = doubt
			}
		}
		if got != tc.want {
			t.Errorf("%s: %s, want %s", tc.name, got, tc.want)
		}
	}
	// The name counts when the class says little.
	if impactJudge(db.RecordFindingInput{VulnClass: "web", Name: "Reflected XSS in search"}) == nil {
		t.Error("the class in the name was not read")
	}
	if v := impactJudge(db.RecordFindingInput{VulnClass: "CWE-79", Name: "Stored XSS in profile"})([]citedExchange{cite("proof", at, 204, "")}); v.refuse != "" || v.doubt == "" {
		t.Errorf("stored XSS in name with 204 proof: %+v, want doubt", v)
	}
}

// An address that cannot be read proves nothing and stops nothing.
func TestImpactRedirectAddresses(t *testing.T) {
	t.Parallel()
	const next = "next=https%3A%2F%2Fevil.test%2F"
	to := func(page, location string) []citedExchange {
		return []citedExchange{cite("proof", page, 302, "", "Location", location)}
	}
	runImpactTests(t, []impactTest{
		{"the page cannot be read", "Open redirect", impactOK, to("https://app.test/%zz?"+next, "https://evil.test/")},
		{"a part of the path is no address", "Open redirect", impactOK, to("https://app.test/%25zz?"+next, "https://evil.test/")},
		{"another value is no address", "Open redirect", impactOK, to("https://app.test/go?n=%25zz&"+next, "https://evil.test/")},
		{"a sibling of a test host, with a port", "Open redirect", impactOK, to("https://www.evil.test:8443/go?next=https%3A%2F%2Fid.evil.test%2F", "https://id.evil.test/")},
		{"a name that begins like a test host", "Open redirect", impactOK, to("https://app.test/go?next=https%3A%2F%2Fhackerone.test%2F", "https://hackerone.test/")},
	})
}

type exchangeRecorder struct {
	failingFindingRecorder
	x   traffic.AccessExchange
	err error
}

func (r exchangeRecorder) FindingExchange(context.Context, int64, string) (traffic.AccessExchange, error) {
	return r.x, r.err
}

// What cannot be read contradicts nothing.
func TestImpactOracleNeedsWholeExchanges(t *testing.T) {
	t.Parallel()
	in, refs := db.RecordFindingInput{VulnClass: "xss", Name: "x"}, []db.TrafficRef{{TrafficID: "x-1", Role: "proof"}}
	empty := cite("", "https://app.test/", 302, "").AccessExchange
	ts := NewToolSet(nil, "worker")
	run := func(r FindingRecorder, refs []db.TrafficRef) string {
		ts.SetFindingRecorder(r)
		v := ts.checkFindingImpact(t.Context(), in, refs)
		return v.refuse + v.doubt
	}
	if run(exchangeRecorder{x: empty}, refs) == "" {
		t.Fatal("the empty answer was not refused")
	}
	cut, unanswered := empty, empty
	cut.Answer.Whole, unanswered.Answer.Status = false, 0
	for name, got := range map[string]string{
		"no reference": run(exchangeRecorder{x: empty}, nil),
		"unreadable":   run(exchangeRecorder{x: empty, err: errors.New("gone")}, refs),
		"cut off":      run(exchangeRecorder{x: cut}, refs),
		"no answer":    run(exchangeRecorder{x: unanswered}, refs),
		"no reader":    run(failingFindingRecorder{}, refs),
	} {
		if got != "" {
			t.Errorf("%s: %s", name, got)
		}
	}
	in.VulnClass = "csrf"
	if got := run(exchangeRecorder{x: empty}, refs); got != "" {
		t.Errorf("a class without a check: %s", got)
	}
}

func TestReportFindingImpactCheck(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	ensureTestSecrets(t, d)
	task, err := d.CreateTask("impact", "fixture", nil, 0, 0)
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
	record := func(path, head, body string) string {
		t.Helper()
		id, err := tr.RecordWireExchange(traffic.WireExchange{TaskID: strconv.FormatInt(task.ID, 10), Method: "GET", URL: "https://app.test" + path,
			RequestHead: []byte("GET " + path + " HTTP/1.1\r\nHost: app.test\r\n\r\n"), ResponseHead: []byte("HTTP/1.1 " + head + "\r\n\r\n"), ResponseBody: []byte(body)})
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	ts := NewToolSet(d.Exploration(task.ExplorationID), "worker-1")
	ts.SetTaskID(task.ID)
	ts.SetFindingRecorder(evidence.New(d, tr, t.TempDir()))
	woken := 0
	ts.SetNotifyFinding(func(int64, string, bool) { woken++ })
	report := func(class, path, refs string) actool.Result {
		t.Helper()
		return callGuardTool(t, ts.addFinding(), fmt.Sprintf(`{"vulnclass":%q,"name":"%s on %s","severity":"high","summary":"GET https://app.test%s","counterevidence":"tried two encodings"%s}`, class, class, path, path, refs))
	}
	ref := func(id string) string { return `,"traffic_refs":[{"traffic_id":"` + id + `","role":"proof"}]` }

	inside := record("/go", "302 Found\r\nLocation: /home", "")
	res := report("Open Redirect", "/go", ref(inside))
	if !res.IsError || !strings.Contains(res.Flatten(), "NOT registered") || !strings.Contains(res.Flatten(), inside+" is a 302 with an empty body") || len(findingNodes(t, ts)) != 0 || woken != 0 {
		t.Fatalf("a redirect inside the site was registered: %s", res.Flatten())
	}
	// The same claim without references is the operator's to judge, as before.
	if res = report("Open Redirect", "/go", ""); res.IsError || strings.Contains(res.Flatten(), "impact_check") {
		t.Fatalf("a report without traffic: %s", res.Flatten())
	}
	// A claim the traffic does not show is kept, with the doubt on record.
	res = report("IDOR", "/orders/7", ref(record("/orders/7", "200 OK", `{"id":7}`)))
	if res.IsError || !strings.Contains(res.Flatten(), `"impact_check":"the cited exchanges hold no pair`) || !strings.Contains(res.Flatten(), `"evidence_status":"bound"`) {
		t.Fatalf("an unproven claim: %s", res.Flatten())
	}
	var out db.RecordedFinding
	if err := json.Unmarshal([]byte(strings.SplitN(res.Flatten(), "\n", 2)[1]), &out); err != nil {
		t.Fatal(err)
	}
	f, err := d.GetFinding(out.FindingID)
	if err != nil || !strings.HasPrefix(f.Counterevidence, "tried two encodings\nImpact check: ") || f.Severity != "high" {
		t.Fatalf("counterevidence %q, severity %q, %v", f.Counterevidence, f.Severity, err)
	}
	res = report("Open Redirect", "/out", ref(record("/out", "302 Found\r\nLocation: https://evil.test/", "")))
	if res.IsError || strings.Contains(res.Flatten(), "impact_check") || woken != 3 {
		t.Fatalf("a proven redirect: %s", res.Flatten())
	}

	// Duplicate paths (fingerprint and triage) preserve impact_check in the
	// response and persist the warning on a finding owned by this task when
	// binding succeeds.
	res = report("IDOR", "/invoices/9", "")
	if res.IsError {
		t.Fatalf("initial IDOR without traffic: %s", res.Flatten())
	}
	var invOut db.RecordedFinding
	if err := json.Unmarshal([]byte(strings.SplitN(res.Flatten(), "\n", 2)[1]), &invOut); err != nil {
		t.Fatal(err)
	}
	invProof := record("/invoices/9", "200 OK", `{"id":9}`)
	dupRes := report("IDOR", "/invoices/9", ref(invProof))
	if dupRes.IsError || !strings.Contains(dupRes.Flatten(), `"duplicate_not_registered"`) ||
		!strings.Contains(dupRes.Flatten(), `"traffic_refs_status":"bound_to_existing_finding"`) ||
		!strings.Contains(dupRes.Flatten(), `"impact_check":"the cited exchanges hold no pair`) {
		t.Fatalf("fingerprint duplicate with impact doubt: %s", dupRes.Flatten())
	}
	invF, err := d.GetFinding(invOut.FindingID)
	if err != nil || !strings.Contains(invF.Counterevidence, "Impact check: the cited exchanges hold no pair") {
		t.Fatalf("fingerprint duplicate counterevidence not persisted: %q (%v)", invF.Counterevidence, err)
	}

	// Triage duplicate path: no URL in the second report (so fingerprint skips)
	// with triage matching the existing finding.
	res2 := report("IDOR", "/profiles/4", "")
	if res2.IsError {
		t.Fatalf("initial triage IDOR: %s", res2.Flatten())
	}
	var profOut db.RecordedFinding
	if err := json.Unmarshal([]byte(strings.SplitN(res2.Flatten(), "\n", 2)[1]), &profOut); err != nil {
		t.Fatal(err)
	}
	profProof := record("/profiles/4", "200 OK", `{"id":4}`)
	ts.SetTriageClient(dupTriageClient{target: profOut.FindingID})
	triageDup := callGuardTool(t, ts.addFinding(), fmt.Sprintf(`{"vulnclass":"IDOR","name":"Profile read","severity":"high","summary":"Readable profile without check","traffic_refs":[{"traffic_id":%q,"role":"proof"}]}`, profProof))
	ts.SetTriageClient(nil)
	if triageDup.IsError || !strings.Contains(triageDup.Flatten(), `"triage_confidence"`) ||
		!strings.Contains(triageDup.Flatten(), `"traffic_refs_status":"bound_to_existing_finding"`) ||
		!strings.Contains(triageDup.Flatten(), `"impact_check":"the cited exchanges hold no pair`) {
		t.Fatalf("triage duplicate with impact doubt: %s", triageDup.Flatten())
	}
	profF, err := d.GetFinding(profOut.FindingID)
	if err != nil || !strings.Contains(profF.Counterevidence, "Impact check: the cited exchanges hold no pair") {
		t.Fatalf("triage duplicate counterevidence not persisted: %q (%v)", profF.Counterevidence, err)
	}

	// Cross-task restriction: when binding to another task's finding is refused,
	// impact_check is still returned in the response, and the other task's
	// finding is never modified.
	otherTask, err := d.CreateTask("other-impact", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = d.DeleteFindingsByTask(otherTask.ID)
		_ = d.DeleteTask(otherTask.ID)
	}()
	otherTS := NewToolSet(d.Exploration(otherTask.ExplorationID), "worker-other")
	otherTS.SetTaskID(otherTask.ID)
	otherRec, err := otherTS.ts.RecordFinding(t.Context(), db.RecordFindingInput{
		TaskID: otherTask.ID, ExplorationID: otherTask.ExplorationID,
		VulnClass: "IDOR", Name: "Other IDOR", Severity: "high", Summary: "other", Counterevidence: "original",
	})
	if err != nil {
		t.Fatal(err)
	}
	ts.SetTriageClient(dupTriageClient{target: otherRec.FindingID})
	crossDup := callGuardTool(t, ts.addFinding(), fmt.Sprintf(`{"vulnclass":"IDOR","name":"Cross task IDOR","severity":"high","summary":"No url here","traffic_refs":[{"traffic_id":%q,"role":"proof"}]}`, profProof))
	ts.SetTriageClient(nil)
	if crossDup.IsError || !strings.Contains(crossDup.Flatten(), `"traffic_refs_status":"not_bound"`) ||
		!strings.Contains(crossDup.Flatten(), `"impact_check":"the cited exchanges hold no pair`) {
		t.Fatalf("cross-task duplicate response: %s", crossDup.Flatten())
	}
	otherF, err := d.GetFinding(otherRec.FindingID)
	if err != nil || otherF.Counterevidence != "original" {
		t.Fatalf("cross-task finding was modified: %q (%v)", otherF.Counterevidence, err)
	}
}

func TestSystemicFindingsAreOnePerHost(t *testing.T) {
	t.Parallel()
	in := func(name, summary string) db.RecordFindingInput {
		return db.RecordFindingInput{VulnClass: "misconfiguration", Name: name, Summary: summary}
	}
	first := FindingFingerprint(in("Missing HSTS header", "GET https://app.test/login has no Strict-Transport-Security"))
	for _, same := range []db.RecordFindingInput{
		in("Strict-Transport-Security not set on /api", "https://APP.test:443/api/v1/users answers without it"),
		{VulnClass: "CWE-319", Name: "HSTS header missing", Summary: "https://app.test/", AssetIDs: []int64{4}},
		{VulnClass: "CWE-693", Name: "Missing HSTS header", Summary: strings.Repeat("https://app.test/p ", 9)},
		{VulnClass: "CWE-693/CWE-319", Name: "Missing HSTS header", Summary: "https://app.test/p"},
	} {
		if got := FindingFingerprint(same); first == "" || got != first {
			t.Errorf("%q is another finding than the first", same.Name)
		}
	}
	cspFirst := FindingFingerprint(in("Missing CSP header", "https://app.test/login"))
	if cspFirst == "" {
		t.Fatal("expected systemic CSP fingerprint")
	}
	for _, other := range []db.RecordFindingInput{
		in("Missing HSTS header", "https://api.app.test/login"),
		in("Missing HSTS header", "https://app.test:8443/login"),
		in("Missing HSTS header", "https://app.test/login and https://api.app.test/login"),
		in("Missing HSTS header", "https://api.app.test/login and https://app.test/login"),
		in("Missing HSTS header", strings.Repeat("https://app.test/p ", 8)+"https://api.app.test/login"),
		in("Missing HSTS header", "no address"),
		in("Missing CSP header", "https://app.test/login"),
		in("Missing HSTS and CSP headers", "https://app.test/login"),
		in("Missing security headers", "https://app.test/login"),
		in("HSTS max-age is short", "https://app.test/login"),
		in("HSTS missing lets an attacker steal passwords", "https://app.test/login"),
	} {
		if got := FindingFingerprint(other); got == first {
			t.Errorf("%q (%s) was merged with the first", other.Name, other.Summary)
		}
	}
	// Explicit vulnerability classes must never collapse into a systemic finding
	// even when the finding name only mentions a missing header.
	for _, explicit := range []db.RecordFindingInput{
		{VulnClass: "stored_xss", Name: "Missing CSP permits arbitrary JavaScript", Summary: "https://app.test/search"},
		{VulnClass: "CWE-79", Name: "Missing CSP header", Summary: "https://app.test/search"},
		{VulnClass: "CWE-693/CWE-79", Name: "Missing CSP header", Summary: "https://app.test/search"},
		{VulnClass: "sqli", Name: "Missing HSTS header", Summary: "https://app.test/search"},
		{VulnClass: "idor", Name: "Missing HSTS header", Summary: "https://app.test/search"},
		{VulnClass: "open_redirect", Name: "Missing HSTS header", Summary: "https://app.test/search"},
	} {
		if key := systemicFindingKey(explicit, explicit.Summary); key != "" {
			t.Errorf("explicit class %q got systemic key %q", explicit.VulnClass, key)
		}
		if got := FindingFingerprint(explicit); got == first || got == cspFirst {
			t.Errorf("explicit class %q (%q) merged with systemic finding", explicit.VulnClass, explicit.Name)
		}
	}
	if key := systemicFindingKey(in("Missing HSTS header", ""), strings.Repeat("https://app.test/p ", 8)+"https://api.app.test/q"); key != "" {
		t.Errorf("truncated URL list certified single host: %q", key)
	}
	corpus := "https://app.test/a"
	for name, want := range map[string]string{
		"Missing HTTP security headers":                    "headers",
		"Session cookie without HttpOnly and Secure flags": "httponly,secure",
		"Missing HTTP security header HSTS":                "hsts",
		"Cookie lacks SameSite":                            "samesite",
		"No X-Frame-Options":                               "xfo",
		"Missing X-Content-Type-Options: nosniff":          "nosniff",
		"Referrer-Policy and Permissions-Policy missing":   "referrer,permissions",
		"Server version disclosure":                        "banner",
		"X-Powered-By reveals PHP 8.1":                     "banner",
		"Weak TLS configuration":                           "tls",
		"Missing CSP allows stored XSS":                    "",
		"CSP bypass through missing nonce":                 "",
		"Clickjacking, X-Frame-Options missing":            "",
		"Missing authorization on /admin":                  "",
		"SQL injection in search":                          "",
	} {
		key := systemicFindingKey(in(name, corpus), corpus)
		if want != "" {
			want = "systemic\x00" + want + "\x00app.test"
		}
		if key != want {
			t.Errorf("%q: key %q, want %q", name, key, want)
		}
	}
}

// The wire tools ask the guard before they send, for everything they are about
// to send.
func TestWireToolsKeepPredefinedAccountsFromLocking(t *testing.T) {
	t.Parallel()
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		http.Error(w, "wrong", http.StatusUnauthorized)
	}))
	defer srv.Close()
	tr, err := openTestTraffic(t, t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	tr.SetTaskLogins(func(int64) ([]traffic.TaskLogin, error) {
		return []traffic.TaskLogin{{Username: "alice", Password: "right", Predefined: true}}, nil
	})
	ctx := wireTestContext("7", []string{"127.0.0.0/8"}, tr)
	ts := NewToolSet(nil, "worker")
	login := fmt.Sprintf(`{"method":"POST","url":"%s/login","headers":[{"name":"Content-Type","value":"application/x-www-form-urlencoded"}],"body":"user=alice&password=guess"}`, srv.URL)
	page := fmt.Sprintf(`{"method":"GET","url":"%s/"}`, srv.URL)
	body := "user=alice&password=guess"
	raw, _ := json.Marshal(map[string]string{"url": srv.URL, "raw_wire": fmt.Sprintf("POST /login HTTP/1.1\r\nHost: %s\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: %d\r\n\r\n%s", strings.TrimPrefix(srv.URL, "http://"), len(body), body)})
	call := func(tool actool.CoreTool, input string) actool.Result {
		t.Helper()
		res, err := tool.Call(ctx, json.RawMessage(input), &actool.ToolContext{})
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	held := func(name string, tool actool.CoreTool, input, why string) {
		t.Helper()
		before := hits
		if res := call(tool, input); !res.IsError || !strings.Contains(res.Flatten(), why) || hits != before {
			t.Fatalf("%s: %d requests sent, %s", name, hits-before, res.Flatten())
		}
	}
	const many = "logins at once for the predefined account alice"
	held("race", ts.raceHTTPTool(), `{"single":`+login+`,"count":3}`, many)
	held("race in rounds", ts.raceHTTPTool(), `{"single":`+login+`,"count":2,"rounds":2}`, many)
	held("sequence", ts.rawHTTPTool(), `{"requests":[`+login+`,`+login+`,`+login+`]}`, many)
	held("filter variants", ts.rawHTTPTool(), `{"waf_differential":{"benign_baseline":`+page+`,"blocked_probe":`+login+`}}`, many)
	held("framing variants", ts.rawHTTPTool(), `{"desync_probe":{"carrier":`+page+`,"smuggled":`+login+`,"follower":`+page+`}}`, many)
	// What travels inside the carrier reaches the host of the carrier.
	elsewhere := strings.Replace(login, "127.0.0.1", "127.0.0.2", 1)
	held("framing variants for another host", ts.rawHTTPTool(), `{"desync_probe":{"carrier":`+page+`,"smuggled":`+elsewhere+`,"follower":`+page+`}}`, "whose password "+strings.TrimPrefix(srv.URL, "http://")+" has not")
	for range 2 {
		call(ts.rawHTTPTool(), string(raw))
	}
	if hits != 2 {
		t.Fatalf("%d logins reached the target, want 2", hits)
	}
	held("third login", ts.rawHTTPTool(), string(raw), "refused 2 times in a row on 127.0.0.1")
	if call(ts.rawHTTPTool(), page); hits != 3 {
		t.Fatal("a page that is no login was held")
	}
}

func TestWireToolsLoginGuardCoverageAndConcurrency(t *testing.T) {
	t.Parallel()
	var hits atomic.Int64
	var delay atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if d := time.Duration(delay.Load()); d > 0 {
			time.Sleep(d)
		}
		http.Error(w, "wrong", http.StatusUnauthorized)
	}))
	defer srv.Close()

	newEnv := func(t *testing.T) (context.Context, *ToolSet, *traffic.Traffic) {
		t.Helper()
		tr, err := openTestTraffic(t, t.TempDir(), "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { tr.Close() })
		tr.SetTaskLogins(func(int64) ([]traffic.TaskLogin, error) {
			return []traffic.TaskLogin{{Username: "alice", Password: "right", Predefined: true}}, nil
		})
		return wireTestContext("7", []string{"127.0.0.0/8"}, tr), NewToolSet(nil, "worker"), tr
	}

	login := fmt.Sprintf(`{"method":"POST","url":"%s/login","headers":[{"name":"Content-Type","value":"application/x-www-form-urlencoded"}],"body":"user=alice&password=guess"}`, srv.URL)
	page := fmt.Sprintf(`{"method":"GET","url":"%s/"}`, srv.URL)
	basicAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte("alice:guess"))
	basicLogin := fmt.Sprintf(`{"method":"GET","url":"%s/protected","headers":[{"name":"Authorization","value":%q}]}`, srv.URL, basicAuth)

	// 1. WAFDifferential counts baseline + blocked + variants together.
	t.Run("waf_differential_counts_baseline", func(t *testing.T) {
		ctx, ts, _ := newEnv(t)
		before := hits.Load()
		in := fmt.Sprintf(`{"waf_differential":{"benign_baseline":%s,"blocked_probe":%s,"variants":["content_type_extra_param"]}}`, login, login)
		res, err := ts.rawHTTPTool().Call(ctx, json.RawMessage(in), &actool.ToolContext{})
		if err != nil {
			t.Fatal(err)
		}
		if !res.IsError || !strings.Contains(res.Flatten(), "3 logins at once for the predefined account alice") || hits.Load() != before {
			t.Fatalf("waf_differential with baseline+blocked+1 variant was not held: hits=%d res=%s", hits.Load()-before, res.Flatten())
		}
	})

	// 2. DesyncProbe preserves follower query credentials and arbitrary Host headers.
	t.Run("desync_probe_preserves_follower_query_and_host", func(t *testing.T) {
		ctx, ts, _ := newEnv(t)
		// Follower query credentials with 2 variants -> 1 baseline + 2 variant sends = 3 > 2.
		before := hits.Load()
		followerQuery := fmt.Sprintf(`{"method":"GET","url":"/login?user=alice&password=guess","headers":[{"name":"Host","value":"internal.vhost.local"}]}`)
		in := fmt.Sprintf(`{"desync_probe":{"carrier":%s,"smuggled":%s,"follower":%s,"variants":["cl_te","te_cl"]}}`, page, page, followerQuery)
		res, err := ts.rawHTTPTool().Call(ctx, json.RawMessage(in), &actool.ToolContext{})
		if err != nil {
			t.Fatal(err)
		}
		if !res.IsError || !strings.Contains(res.Flatten(), "3 logins at once for the predefined account alice") || hits.Load() != before {
			t.Fatalf("desync_probe follower query login was not held: hits=%d res=%s", hits.Load()-before, res.Flatten())
		}

		// Smuggled request with differing Host header is not silently skipped.
		smuggledVhost := fmt.Sprintf(`{"method":"POST","url":"/login","headers":[{"name":"Host","value":"internal.vhost.local"},{"name":"Content-Type","value":"application/x-www-form-urlencoded"}],"body":"user=alice&password=guess"}`)
		in2 := fmt.Sprintf(`{"desync_probe":{"carrier":%s,"smuggled":%s,"follower":%s,"variants":["cl_te","te_cl","dual_cl"]}}`, page, smuggledVhost, page)
		res2, err := ts.rawHTTPTool().Call(ctx, json.RawMessage(in2), &actool.ToolContext{})
		if err != nil {
			t.Fatal(err)
		}
		if !res2.IsError || !strings.Contains(res2.Flatten(), "3 logins at once for the predefined account alice") || hits.Load() != before {
			t.Fatalf("desync_probe arbitrary-host smuggled login was not held: hits=%d res=%s", hits.Load()-before, res2.Flatten())
		}
	})

	// 3. RaceHTTP counts between_rounds across all repeated rounds.
	t.Run("race_between_rounds_counted", func(t *testing.T) {
		ctx, ts, _ := newEnv(t)
		before := hits.Load()
		in := fmt.Sprintf(`{"requests":[%s,%s],"rounds":4,"between_rounds":%s}`, page, page, login)
		res, err := ts.raceHTTPTool().Call(ctx, json.RawMessage(in), &actool.ToolContext{})
		if err != nil {
			t.Fatal(err)
		}
		if !res.IsError || !strings.Contains(res.Flatten(), "3 logins at once for the predefined account alice") || hits.Load() != before {
			t.Fatalf("race between_rounds logins were not held: hits=%d res=%s", hits.Load()-before, res.Flatten())
		}
	})

	// 4. Concurrent single-request RawHTTP calls cannot oversubscribe the budget.
	t.Run("concurrent_raw_http_reserves_budget", func(t *testing.T) {
		ctx, ts, _ := newEnv(t)
		delay.Store(int64(80 * time.Millisecond))
		defer delay.Store(0)
		before := hits.Load()

		var wg sync.WaitGroup
		var heldCount atomic.Int64
		for range 4 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				res, err := ts.rawHTTPTool().Call(ctx, json.RawMessage(basicLogin), &actool.ToolContext{})
				if err != nil {
					t.Errorf("rawHTTP err: %v", err)
					return
				}
				if res.IsError && strings.Contains(res.Flatten(), "login not sent") {
					heldCount.Add(1)
				}
			}()
		}
		wg.Wait()
		if got := hits.Load() - before; got != 2 {
			t.Fatalf("concurrent RawHTTP sent %d logins to target, want 2", got)
		}
		if heldCount.Load() != 2 {
			t.Fatalf("heldCount=%d, want 2", heldCount.Load())
		}

		// With 1 refusal already recorded, 2 concurrent calls only allow 1 through.
		ctx2, ts2, tr2 := newEnv(t)
		if _, err := tr2.RecordWireExchange(traffic.WireExchange{
			TaskID:       "7",
			Method:       "GET",
			URL:          srv.URL + "/protected",
			Status:       401,
			RequestHead:  []byte("GET /protected HTTP/1.1\r\nHost: " + strings.TrimPrefix(srv.URL, "http://") + "\r\nAuthorization: " + basicAuth + "\r\n\r\n"),
			ResponseHead: []byte("HTTP/1.1 401 Unauthorized\r\n\r\n"),
		}); err != nil {
			t.Fatal(err)
		}
		before2 := hits.Load()
		var held2 atomic.Int64
		for range 2 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				res, err := ts2.rawHTTPTool().Call(ctx2, json.RawMessage(basicLogin), &actool.ToolContext{})
				if err != nil {
					t.Errorf("rawHTTP err: %v", err)
					return
				}
				if res.IsError && strings.Contains(res.Flatten(), "login not sent") {
					held2.Add(1)
				}
			}()
		}
		wg.Wait()
		if got := hits.Load() - before2; got != 1 {
			t.Fatalf("after 1 refusal, concurrent RawHTTP sent %d logins, want 1", got)
		}
		if held2.Load() != 1 {
			t.Fatalf("after 1 refusal, held=%d, want 1", held2.Load())
		}
	})

	// 5. AuthMatrix checks login holds for alternate identities before each send
	// and keeps testing other identities on the same endpoint.
	t.Run("auth_matrix_holds_alternate_identity", func(t *testing.T) {
		var matrixMu sync.Mutex
		var seenAuth []string
		mSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			matrixMu.Lock()
			seenAuth = append(seenAuth, r.Method+" "+r.URL.Path+" "+r.Header.Get("Authorization"))
			matrixMu.Unlock()
			user, _, ok := r.BasicAuth()
			if !ok {
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
			if user == "alice" {
				http.Error(w, "bad pass", http.StatusUnauthorized)
				return
			}
			_, _ = w.Write([]byte(`{"ok":true,"item":1}`))
		}))
		defer mSrv.Close()

		tr, err := openTestTraffic(t, t.TempDir(), "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer tr.Close()
		tr.SetTaskLogins(func(int64) ([]traffic.TaskLogin, error) {
			return []traffic.TaskLogin{{Username: "alice", Password: "right", Predefined: true}}, nil
		})
		ctx := WithRunInfo(wireTestContext("7", []string{"127.0.0.1/32"}, tr), RunInfo{TaskID: 7, IntentID: 1})
		ts := NewToolSet(nil, "worker")

		// Seed 2 refusals for alice on this host so alice is held.
		aliceAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte("alice:wrong"))
		bobAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte("bob:pw"))
		charlieAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte("charlie:pw"))
		for range 2 {
			if _, err := tr.RecordWireExchange(traffic.WireExchange{
				TaskID:       "7",
				Method:       "GET",
				URL:          mSrv.URL + "/api/orders/1",
				Status:       401,
				RequestHead:  []byte("GET /api/orders/1 HTTP/1.1\r\nHost: " + strings.TrimPrefix(mSrv.URL, "http://") + "\r\nAuthorization: " + aliceAuth + "\r\n\r\n"),
				ResponseHead: []byte("HTTP/1.1 401 Unauthorized\r\n\r\n"),
			}); err != nil {
				t.Fatal(err)
			}
		}
		// Record a POST source exchange owned by bob (not predefined).
		srcID, err := tr.RecordWireExchange(traffic.WireExchange{
			TaskID:       "7",
			Method:       "POST",
			URL:          mSrv.URL + "/api/orders/1",
			Status:       200,
			RequestHead:  []byte("POST /api/orders/1 HTTP/1.1\r\nHost: " + strings.TrimPrefix(mSrv.URL, "http://") + "\r\nAuthorization: " + bobAuth + "\r\nContent-Type: application/json\r\n\r\n"),
			RequestBody:  []byte(`{"action":"update"}`),
			ResponseHead: []byte("HTTP/1.1 200 OK\r\n\r\n"),
			ResponseBody: []byte(`{"ok":true,"item":1}`),
		})
		if err != nil {
			t.Fatal(err)
		}
		in, _ := json.Marshal(map[string]any{
			"endpoints":       []string{srcID},
			"allow_mutations": true,
			"identities": []map[string]any{
				{"label": "alice_alt", "headers": []map[string]string{{"name": "Authorization", "value": aliceAuth}}},
				{"label": "charlie_alt", "headers": []map[string]string{{"name": "Authorization", "value": charlieAuth}}},
			},
		})
		res, err := ts.authMatrixTool().Call(ctx, in, &actool.ToolContext{})
		if err != nil {
			t.Fatal(err)
		}
		if res.IsError {
			t.Fatalf("AuthMatrix returned error: %s", res.Flatten())
		}
		var out authMatrixOutput
		flat := res.Flatten()
		jsonLine := ""
		for _, line := range strings.Split(flat, "\n") {
			if strings.HasPrefix(line, "{") {
				jsonLine = line
				break
			}
		}
		if err := json.Unmarshal([]byte(jsonLine), &out); err != nil {
			t.Fatalf("unmarshal AuthMatrix output: %v (%s)", err, flat)
		}
		if len(out.Endpoints) != 1 {
			t.Fatalf("endpoints=%d, want 1", len(out.Endpoints))
		}
		byLabel := map[string]authMatrixCell{}
		for _, c := range out.Endpoints[0].Results {
			byLabel[c.Identity] = c
		}
		if c, ok := byLabel["alice_alt"]; !ok || c.Error != "login_held" {
			t.Fatalf("alice_alt cell = %+v (present=%v), want Error=login_held", c, ok)
		}
		if c, ok := byLabel["charlie_alt"]; !ok || c.Error != "" || c.Status != 200 {
			t.Fatalf("charlie_alt cell = %+v (present=%v), want status=200 (other identities must still run)", c, ok)
		}
		matrixMu.Lock()
		defer matrixMu.Unlock()
		for _, h := range seenAuth {
			if strings.Contains(h, aliceAuth) {
				t.Fatalf("held alternate identity alice reached target: %v", seenAuth)
			}
		}
	})

	// 6. Absolute-form raw_wire request with query credentials observes 401s
	// consistently with admission, holding the 3rd sequential login.
	t.Run("raw_wire_absolute_form_observes_refusals", func(t *testing.T) {
		ctx, ts, _ := newEnv(t)
		before := hits.Load()
		host := strings.TrimPrefix(srv.URL, "http://")
		rawReq, _ := json.Marshal(map[string]string{
			"url":      srv.URL + "/",
			"raw_wire": fmt.Sprintf("GET %s/login?user=alice&password=guess HTTP/1.1\r\nHost: %s\r\n\r\n", srv.URL, host),
		})
		for i := range 2 {
			res, err := ts.rawHTTPTool().Call(ctx, rawReq, &actool.ToolContext{})
			if err != nil {
				t.Fatalf("attempt %d: %v", i, err)
			}
			if res.IsError {
				t.Fatalf("attempt %d unexpectedly failed: %s", i, res.Flatten())
			}
		}
		if got := hits.Load() - before; got != 2 {
			t.Fatalf("first two absolute-form logins sent %d requests, want 2", got)
		}
		res3, err := ts.rawHTTPTool().Call(ctx, rawReq, &actool.ToolContext{})
		if err != nil {
			t.Fatal(err)
		}
		if !res3.IsError || !strings.Contains(res3.Flatten(), "refused 2 times in a row") || hits.Load()-before != 2 {
			t.Fatalf("3rd absolute-form raw_wire login was not held: hits=%d res=%s", hits.Load()-before, res3.Flatten())
		}
	})
}
