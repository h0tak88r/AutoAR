package traffic

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	actool "github.com/Autumn-27/norma/tool"
)

func makeTestJWT(header, payload map[string]any, sig string) string {
	hb, _ := json.Marshal(header)
	pb, _ := json.Marshal(payload)
	return base64.RawURLEncoding.EncodeToString(hb) + "." +
		base64.RawURLEncoding.EncodeToString(pb) + "." + sig
}

func gzipBytes(t *testing.T, s string) string {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	if _, err := gz.Write([]byte(s)); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.String()
}

func TestTrafficSignalsDetectorsAndRedaction(t *testing.T) {
	t.Parallel()
	tr, _ := openTraffic(t)
	noneJWT := makeTestJWT(map[string]any{"alg": "none", "typ": "JWT"}, map[string]any{"sub": "alice"}, "secret-sig-value")
	jkuJWT := makeTestJWT(map[string]any{"alg": "RS256", "jku": "https://evil.example/jwks.json", "kid": "../../etc/passwd"}, map[string]any{"sub": "bob"}, "secret-sig-2")
	benignKidJWT := makeTestJWT(map[string]any{"alg": "RS256", "kid": "keys/2026-rot1"}, map[string]any{"sub": "carol", "exp": 2000000000}, "sig-3")
	awsSecret := "AKIAIOSFODNN7EXAMPLE"
	ghSecret := "ghp_1234567890abcdefghijklmnopqrstuvwxyz"
	googleKey := "AIzaSyD-1234567890abcdefghijklmnopqrstu"

	fixtures := []ExternalExchange{
		{
			// 1. CORS reflected cross-origin + credentials + accepted weak JWT (alg:none, missing exp)
			Method: "GET",
			URL:    "https://app.example.test/api/me",
			RequestHeaders: map[string]string{
				"Origin":        "https://attacker.example",
				"Authorization": "Bearer " + noneJWT,
			},
			Status: 200,
			ResponseHeaders: map[string]string{
				"Content-Type":                     "application/json",
				"Access-Control-Allow-Origin":      "https://attacker.example",
				"Access-Control-Allow-Credentials": "true",
			},
			ResponseBody: `{"user":"alice"}`,
		},
		{
			// Rejected 401 alg=none probe from worker MUST NOT flag weak_jwt.
			Method: "GET",
			URL:    "https://app.example.test/api/rejected-probe",
			RequestHeaders: map[string]string{
				"Authorization": "Bearer " + noneJWT,
			},
			Status: 401,
			ResponseHeaders: map[string]string{
				"Content-Type": "application/json",
			},
			ResponseBody: `{"error":"unauthorized"}`,
		},
		{
			// Benign kid containing single '/' MUST NOT flag suspicious_kid.
			Method: "GET",
			URL:    "https://app.example.test/api/benign-kid",
			RequestHeaders: map[string]string{
				"Authorization": "Bearer " + benignKidJWT,
			},
			Status: 200,
			ResponseHeaders: map[string]string{
				"Content-Type": "application/json",
			},
			ResponseBody: `{"ok":true}`,
		},
		{
			// Same-origin CORS must NOT flag; wildcard + credentials must be low (not high).
			Method: "GET",
			URL:    "https://app.example.test/api/same-origin",
			RequestHeaders: map[string]string{
				"Origin": "https://app.example.test",
			},
			Status: 200,
			ResponseHeaders: map[string]string{
				"Content-Type":                     "application/json",
				"Access-Control-Allow-Origin":      "https://app.example.test",
				"Access-Control-Allow-Credentials": "true",
			},
			ResponseBody: `{"ok":true}`,
		},
		{
			Method: "GET",
			URL:    "https://app.example.test/api/wildcard-cors",
			Status: 200,
			ResponseHeaders: map[string]string{
				"Content-Type":                     "application/json",
				"Access-Control-Allow-Origin":      "*",
				"Access-Control-Allow-Credentials": "true",
			},
			ResponseBody: `{"ok":true}`,
		},
		{
			// 2. Weak JWT with jku + path traversal kid + missing cookie flags
			Method: "POST",
			URL:    "https://app.example.test/api/login",
			RequestHeaders: map[string]string{
				"Authorization": "Bearer " + jkuJWT,
			},
			Status: 200,
			ResponseHeaders: map[string]string{
				"Content-Type": "application/json",
				"Set-Cookie":   "session_id=SUPER_SECRET_COOKIE_VAL; Path=/",
			},
			ResponseBody: `{"ok":true}`,
		},
		{
			// 3. SQL error disclosure + reflected HTML attr with unescaped metacharacters (gzipped)
			Method: "GET",
			URL:    "https://app.example.test/search?q=probe%22%3E%3Cimg&password=MY_SUPER_SECRET_PASSWORD",
			Status: 500,
			ResponseHeaders: map[string]string{
				"Content-Type":     "text/html; charset=utf-8",
				"Content-Encoding": "gzip",
			},
			ResponseBody: gzipBytes(t, `<html><body><input value="probe"><img">ERROR: syntax error at or near "probe" MY_SUPER_SECRET_PASSWORD</body></html>`),
		},
		{
			// Newer harmless reflection on same route/param/ctx (medium) to verify sample_id
			// still points to the high-severity unescaped reflection exchange when upgraded.
			Method: "GET",
			URL:    "https://app.example.test/search?q=harmless1",
			Status: 200,
			ResponseHeaders: map[string]string{
				"Content-Type": "text/html; charset=utf-8",
			},
			ResponseBody: `<html><body><input value="harmless1"></body></html>`,
		},
		{
			// 4. Reflected parameter in Location redirect header + script block
			Method: "GET",
			URL:    "https://app.example.test/redirect?next=https://evil.example/landing&cb=callbackMarker99",
			Status: 302,
			ResponseHeaders: map[string]string{
				"Content-Type": "text/html",
				"Location":     "https://evil.example/landing",
			},
			ResponseBody: `<html><script>var x = "callbackMarker99";</script></html>`,
		},
		{
			// 5. Exposed JS source map directive (low) + redacted secrets (AWS high, Google info)
			Method: "GET",
			URL:    "https://app.example.test/static/app.js",
			Status: 200,
			ResponseHeaders: map[string]string{
				"Content-Type": "application/javascript",
			},
			ResponseBody: "const cfg = {aws: '" + awsSecret + "', gh: '" + ghSecret + "', maps: '" + googleKey + "'};\n//# sourceMappingURL=app.js.map\n",
		},
		{
			// 6. Served .js.map file (medium)
			Method: "GET",
			URL:    "https://app.example.test/static/app.js.map",
			Status: 200,
			ResponseHeaders: map[string]string{
				"Content-Type": "application/json",
			},
			ResponseBody: `{"version":3,"sources":["src/app.ts"],"mappings":"AAAA"}`,
		},
		{
			// 7. Body > 128 KiB (140 KiB) with secret in prefix must still be scanned.
			Method: "GET",
			URL:    "https://app.example.test/large-bundle.js",
			Status: 200,
			ResponseHeaders: map[string]string{
				"Content-Type": "application/javascript",
			},
			ResponseBody: "const k = 'sk_live_9876543210abcdefgh';\n" + strings.Repeat("x", 140<<10),
		},
		{
			// 8. Duplicate CORS hit to verify deduplication count increments.
			Method: "GET",
			URL:    "https://app.example.test/api/me",
			RequestHeaders: map[string]string{
				"Origin": "https://attacker2.example",
			},
			Status: 200,
			ResponseHeaders: map[string]string{
				"Content-Type":                     "application/json",
				"Access-Control-Allow-Origin":      "https://attacker2.example",
				"Access-Control-Allow-Credentials": "true",
			},
			ResponseBody: `{"user":"alice"}`,
		},
		{
			// 9. Different root host must not appear in app.example.test or example.test reports.
			Method: "GET",
			URL:    "https://other.invalid/leak",
			Status: 200,
			ResponseHeaders: map[string]string{
				"Content-Type": "text/plain",
			},
			ResponseBody: awsSecret,
		},
	}

	for _, f := range fixtures {
		if err := tr.RecordExternal(f); err != nil {
			t.Fatal(err)
		}
	}

	rep, err := tr.Signals(context.Background(), "app.example.test", 50)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Scanned != 13 {
		t.Fatalf("scanned = %d, want 13", rep.Scanned)
	}
	rawJSON, _ := json.Marshal(rep)
	text := string(rawJSON)

	// No raw secrets, JWT tokens, passwords, or cookie values may ever leak.
	for _, forbidden := range []string{awsSecret, ghSecret, googleKey, "sk_live_9876543210abcdefgh", noneJWT, jkuJWT, "secret-sig-value", "SUPER_SECRET_COOKIE_VAL", "MY_SUPER_SECRET_PASSWORD"} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("passive signal output leaked sensitive value %q: %s", forbidden, text)
		}
	}

	find := func(kind, param, ctx string) *PassiveSignal {
		for i := range rep.Signals {
			s := &rep.Signals[i]
			if s.Kind == kind && (param == "" || s.Param == param) && (ctx == "" || s.Context == ctx) {
				return s
			}
		}
		return nil
	}

	// Rejected 401 alg=none and benign single-slash kid must produce zero JWT signals.
	for _, s := range rep.Signals {
		if s.Kind == "weak_jwt" && (s.Template == "/api/rejected-probe" || s.Template == "/api/benign-kid") {
			t.Fatalf("unexpected JWT false positive: %+v", s)
		}
		if s.Kind == "cors_misconfig" && s.Template == "/api/same-origin" {
			t.Fatalf("same-origin CORS falsely flagged: %+v", s)
		}
	}

	cors := find("cors_misconfig", "Access-Control-Allow-Origin", "reflected_origin_with_credentials")
	if cors == nil || cors.Severity != "high" || cors.Count != 2 || cors.SampleID == "" {
		t.Fatalf("expected deduped high cors_misconfig count=2, got %+v", cors)
	}
	wildcardCORS := find("cors_misconfig", "Access-Control-Allow-Origin", "wildcard_with_credentials")
	if wildcardCORS == nil || wildcardCORS.Severity != "low" {
		t.Fatalf("expected low wildcard CORS signal, got %+v", wildcardCORS)
	}
	if find("weak_jwt", "Authorization", "alg_none") == nil {
		t.Fatalf("missing accepted alg_none JWT signal")
	}
	if find("weak_jwt", "Authorization", "header_jku") == nil {
		t.Fatalf("missing jku JWT signal")
	}
	if find("weak_jwt", "Authorization", "suspicious_kid") == nil {
		t.Fatalf("missing suspicious_kid JWT signal")
	}
	if find("weak_jwt", "Authorization", "missing_exp") == nil {
		t.Fatalf("missing missing_exp JWT signal")
	}
	if find("error_disclosure", "postgres_error", "sql_error") == nil {
		t.Fatalf("missing postgres_error signal (gzipped response)")
	}
	reflAttr := find("reflected_param", "q", "html_attr")
	if reflAttr == nil || reflAttr.Severity != "high" || reflAttr.Count != 2 {
		t.Fatalf("expected upgraded high html_attr reflected_param count=2, got %+v", reflAttr)
	}
	// Verify SampleID points to the actual high-severity exchange (HTTP 500), not the harmless 200 one.
	sampleReq, sampleResp, err := tr.Get(reflAttr.SampleID)
	if err != nil || !strings.Contains(sampleReq, "probe") || !strings.Contains(sampleResp, "500") {
		t.Fatalf("upgraded signal sample_id=%s pointed to req=%q resp=%q (err=%v), want 500 high-severity exchange", reflAttr.SampleID, sampleReq, sampleResp, err)
	}
	if find("reflected_param", "password", "") != nil {
		t.Fatal("password parameter must never be reported as reflected_param")
	}
	if find("reflected_param", "next", "redirect_header") == nil {
		t.Fatalf("missing redirect_header reflection for next")
	}
	if find("reflected_param", "cb", "script_block") == nil {
		t.Fatalf("missing script_block reflection for cb")
	}
	awsSig := find("secret_leak", "aws_access_key", "response_body")
	if awsSig == nil || awsSig.Severity != "high" || !strings.Contains(awsSig.Detail, "AKIA****MPLE") {
		t.Fatalf("expected high redacted aws_access_key, got %+v", awsSig)
	}
	googleSig := find("secret_leak", "google_api_key", "response_body")
	if googleSig == nil || googleSig.Severity != "info" {
		t.Fatalf("expected info google_api_key, got %+v", googleSig)
	}
	if find("secret_leak", "stripe_live_key", "response_body") == nil {
		t.Fatal("expected stripe_live_key inside >128 KiB response body prefix to be detected")
	}
	jsDir := find("sourcemap_exposed", "", "js_directive")
	if jsDir == nil || jsDir.Severity != "low" {
		t.Fatalf("expected low js_directive sourcemap signal, got %+v", jsDir)
	}
	mapFile := find("sourcemap_exposed", "", "map_file")
	if mapFile == nil || mapFile.Severity != "medium" {
		t.Fatalf("expected medium map_file sourcemap signal, got %+v", mapFile)
	}
	if find("cookie_flags", "session_id", "missing_flags") == nil {
		t.Fatalf("missing cookie_flags for session_id")
	}

	// Subdomain suffix matching for declared root domain example.test.
	subRep, err := tr.SignalsWithOptions(context.Background(), SignalOptions{
		Host:              "example.test",
		IncludeSubdomains: true,
		Limit:             50,
	})
	if err != nil {
		t.Fatal(err)
	}
	if subRep.Scanned != 13 || len(subRep.Signals) == 0 {
		t.Fatalf("subdomain scan on example.test = scanned %d signals %d, want 13 and >0", subRep.Scanned, len(subRep.Signals))
	}
	for _, s := range subRep.Signals {
		if s.Host != "app.example.test" {
			t.Fatalf("expected preserved subdomain host app.example.test, got %q", s.Host)
		}
	}

	// Verify severity-first ordering (all high before medium before low before info).
	lastRank := -1
	for _, s := range rep.Signals {
		r := severityRank(s.Severity)
		if r < lastRank {
			t.Fatalf("signals out of severity order: %+v", rep.Signals)
		}
		lastRank = r
	}

	// Verify limit truncation and cache hit consistency.
	capped, err := tr.Signals(context.Background(), "app.example.test", 3)
	if err != nil {
		t.Fatal(err)
	}
	if len(capped.Signals) != 3 || !capped.SignalTruncated || capped.SignalCount != rep.SignalCount {
		t.Fatalf("capped report = %+v, want 3 truncated out of %d", capped, rep.SignalCount)
	}
}

func TestTrafficSignalsDeterminismWithManyParams(t *testing.T) {
	t.Parallel()
	tr, _ := openTraffic(t)
	var qs []string
	var bodyParts []string
	for i := 0; i < 24; i++ {
		k := fmt.Sprintf("p%02d", i)
		v := fmt.Sprintf("markerVal%02d", i)
		qs = append(qs, k+"="+v)
		bodyParts = append(bodyParts, v)
	}
	if err := tr.RecordExternal(ExternalExchange{
		Method:          "GET",
		URL:             "https://det.example.test/page?" + strings.Join(qs, "&"),
		Status:          200,
		ResponseHeaders: map[string]string{"Content-Type": "text/html"},
		ResponseBody:    "<html><body>" + strings.Join(bodyParts, " ") + "</body></html>",
	}); err != nil {
		t.Fatal(err)
	}
	var baseline []string
	for run := 0; run < 20; run++ {
		// Bypass cache each iteration to verify extractor determinism directly.
		tr.sigCacheMu.Lock()
		tr.sigCache = nil
		tr.sigCacheMu.Unlock()
		rep, err := tr.Signals(context.Background(), "det.example.test", 50)
		if err != nil {
			t.Fatal(err)
		}
		var keys []string
		for _, s := range rep.Signals {
			keys = append(keys, s.Key)
		}
		if run == 0 {
			baseline = keys
			if len(baseline) != 16 {
				t.Fatalf("expected 16 capped deterministic params, got %d", len(baseline))
			}
		} else if !slices.Equal(keys, baseline) {
			t.Fatalf("run %d non-deterministic: got %v, want %v", run, keys, baseline)
		}
	}
}

func TestTrafficSignalsPrefilterSpeedAndCache(t *testing.T) {
	tr, _ := openTraffic(t)
	// 250 exchanges x 30 KiB (~7.5 MiB of benign HTML) must scan well under 1s cold
	// with literal prefilters, and under 100ms when served from cache.
	benign := "<html><body>" + strings.Repeat("<div>normal page content without secrets or traces</div>", 550) + "</body></html>"
	for i := 0; i < 250; i++ {
		if err := tr.RecordExternal(ExternalExchange{
			Method:          "GET",
			URL:             fmt.Sprintf("https://perf.example.test/item/%d", i),
			Status:          200,
			ResponseHeaders: map[string]string{"Content-Type": "text/html"},
			ResponseBody:    benign,
		}); err != nil {
			t.Fatal(err)
		}
	}
	startCold := time.Now()
	rep, err := tr.Signals(context.Background(), "perf.example.test", 30)
	coldDur := time.Since(startCold)
	if err != nil || rep.Scanned != 250 {
		t.Fatalf("cold scan = (%d, %v), want 250", rep.Scanned, err)
	}
	if coldDur > 2*time.Second {
		t.Fatalf("cold scan of 250x30KiB took %v, want <2s", coldDur)
	}
	startWarm := time.Now()
	rep2, err := tr.Signals(context.Background(), "perf.example.test", 30)
	warmDur := time.Since(startWarm)
	if err != nil || rep2.Scanned != 250 {
		t.Fatalf("warm scan = (%d, %v)", rep2.Scanned, err)
	}
	if warmDur > 200*time.Millisecond {
		t.Fatalf("cached scan took %v, want <200ms", warmDur)
	}
	t.Logf("250x30KiB (~7.5MiB) cold=%v warm=%v", coldDur, warmDur)
}

func TestTrafficSignalsToolContract(t *testing.T) {
	t.Parallel()
	tr, _ := openTraffic(t)
	var tool actool.CoreTool
	for _, candidate := range tr.Tools() {
		if candidate.Name() == "traffic_signals" {
			tool = candidate
			break
		}
	}
	if tool == nil {
		t.Fatal("traffic_signals missing from Traffic.Tools()")
	}
	if !tool.IsReadOnly(json.RawMessage(`{"host":"app.example.test"}`)) {
		t.Fatal("traffic_signals must be read-only")
	}
	res, err := tool.Call(context.Background(), json.RawMessage(`{"host":"empty.example.test"}`), nil)
	if err != nil || res.IsError || !strings.Contains(res.Flatten(), "No passive signals") {
		t.Fatalf("empty traffic_signals call = (%v, %s)", err, res.Flatten())
	}
}

// A forged alg=none token proves nothing on a route that never checks
// credentials. It is a high lead only where the same route refuses other requests.
func TestTrafficSignalsAlgNoneNeedsARefusingRoute(t *testing.T) {
	t.Parallel()
	tr, _ := openTraffic(t)
	forged := makeTestJWT(map[string]any{"alg": "none", "typ": "JWT"}, map[string]any{"sub": "admin", "exp": 2000000000}, "")
	jsonCT := map[string]string{"Content-Type": "application/json"}
	bearer := map[string]string{"Authorization": "Bearer " + forged}
	for _, e := range []ExternalExchange{
		// Public route: answers the same with or without a token.
		{Method: "GET", URL: "https://app.example.test/api/health", Status: 200, RequestHeaders: bearer, ResponseHeaders: jsonCT, ResponseBody: `{"status":"ok"}`},
		// Protected route: refuses a request without a token, answers the forged one.
		{Method: "GET", URL: "https://app.example.test/api/admin", Status: 401, ResponseHeaders: jsonCT, ResponseBody: `{"error":"unauthorized"}`},
		{Method: "GET", URL: "https://app.example.test/api/admin", Status: 200, RequestHeaders: bearer, ResponseHeaders: jsonCT, ResponseBody: `{"users":[]}`},
		// A token the server itself issues with alg=none stays high.
		{Method: "POST", URL: "https://app.example.test/login", Status: 200, ResponseHeaders: map[string]string{
			"Content-Type": "application/json", "Set-Cookie": "auth=" + forged + "; Path=/; Secure; HttpOnly",
		}, ResponseBody: `{"ok":true}`},
	} {
		if err := tr.RecordExternal(e); err != nil {
			t.Fatal(err)
		}
	}
	rep, err := tr.Signals(context.Background(), "app.example.test", 50)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]PassiveSignal{}
	for _, s := range rep.Signals {
		if s.Kind == "weak_jwt" && s.Context == "alg_none" {
			got[s.Template] = s
		}
	}
	if s := got["/api/health"]; s.Severity != "low" || !strings.Contains(s.Detail, "acceptance unverified") {
		t.Fatalf("forged token on a public route = %+v, want a low unverified signal", s)
	}
	if s := got["/api/admin"]; s.Severity != "high" || !strings.Contains(s.Detail, "answers 401/403 to other requests") {
		t.Fatalf("forged token answered by a refusing route = %+v, want high", s)
	}
	if s := got["/login"]; s.Severity != "high" || s.Param != "auth" {
		t.Fatalf("server-issued alg=none cookie = %+v, want high", s)
	}
}

func TestTrafficSignalsCORSDefaultPortSameOrigin(t *testing.T) {
	t.Parallel()
	tr, _ := openTraffic(t)
	for _, e := range []ExternalExchange{
		{
			Method:         "GET",
			URL:            "https://app.example.test:443/api/https-default",
			RequestHeaders: map[string]string{"Origin": "https://app.example.test"},
			Status:         200,
			ResponseHeaders: map[string]string{
				"Content-Type":                     "application/json",
				"Access-Control-Allow-Origin":      "https://app.example.test",
				"Access-Control-Allow-Credentials": "true",
			},
			ResponseBody: `{"ok":true}`,
		},
		{
			Method:         "GET",
			URL:            "http://app.example.test:80/api/http-default",
			RequestHeaders: map[string]string{"Origin": "http://app.example.test"},
			Status:         200,
			ResponseHeaders: map[string]string{
				"Content-Type":                     "application/json",
				"Access-Control-Allow-Origin":      "http://app.example.test",
				"Access-Control-Allow-Credentials": "true",
			},
			ResponseBody: `{"ok":true}`,
		},
		{
			// Explicit non-default port differs from default port: still cross-origin.
			Method:         "GET",
			URL:            "https://app.example.test:8443/api/non-default",
			RequestHeaders: map[string]string{"Origin": "https://app.example.test"},
			Status:         200,
			ResponseHeaders: map[string]string{
				"Content-Type":                     "application/json",
				"Access-Control-Allow-Origin":      "https://app.example.test",
				"Access-Control-Allow-Credentials": "true",
			},
			ResponseBody: `{"ok":true}`,
		},
	} {
		if err := tr.RecordExternal(e); err != nil {
			t.Fatal(err)
		}
	}
	rep, err := tr.Signals(context.Background(), "app.example.test", 50)
	if err != nil {
		t.Fatal(err)
	}
	var corsRoutes []string
	for _, s := range rep.Signals {
		if s.Kind == "cors_misconfig" {
			corsRoutes = append(corsRoutes, s.Template)
		}
	}
	if !slices.Equal(corsRoutes, []string{"/api/non-default"}) {
		t.Fatalf("cors_misconfig routes = %v, want only [/api/non-default]", corsRoutes)
	}
}

func TestTrafficSignalsWeakJWTRedirectAndPublicRouteGating(t *testing.T) {
	t.Parallel()
	tr, _ := openTraffic(t)
	probeJWT := makeTestJWT(
		map[string]any{"alg": "RS256", "jku": "https://evil.example/jwks.json", "x5u": "https://evil.example/cert.pem", "kid": "../../etc/passwd"},
		map[string]any{"sub": "probe"},
		"sig",
	)
	jsonCT := map[string]string{"Content-Type": "application/json"}
	bearer := map[string]string{"Authorization": "Bearer " + probeJWT}

	for _, e := range []ExternalExchange{
		// 302/303/307 redirect to /login must NOT count as accepted JWT.
		{
			Method:          "GET",
			URL:             "https://app.example.test/api/redirect-login",
			Status:          302,
			RequestHeaders:  bearer,
			ResponseHeaders: map[string]string{"Location": "/login"},
		},
		// Public route ignoring Authorization: all request-side JWT checks stay low (unverified).
		{
			Method:          "GET",
			URL:             "https://app.example.test/api/public-probe",
			Status:          200,
			RequestHeaders:  bearer,
			ResponseHeaders: jsonCT,
			ResponseBody:    `{"ok":true}`,
		},
		// Protected route that refuses another request with 401: request-side checks upgrade.
		{
			Method:          "GET",
			URL:             "https://app.example.test/api/protected-probe",
			Status:          401,
			ResponseHeaders: jsonCT,
			ResponseBody:    `{"error":"unauthorized"}`,
		},
		{
			Method:          "GET",
			URL:             "https://app.example.test/api/protected-probe",
			Status:          200,
			RequestHeaders:  bearer,
			ResponseHeaders: jsonCT,
			ResponseBody:    `{"ok":true}`,
		},
		// Response-side Set-Cookie JWT with jku/kid flags high immediately without a 401.
		{
			Method: "POST",
			URL:    "https://app.example.test/api/issue-cookie",
			Status: 200,
			ResponseHeaders: map[string]string{
				"Content-Type": "application/json",
				"Set-Cookie":   "jwt=" + probeJWT + "; Path=/; HttpOnly; Secure",
			},
			ResponseBody: `{"ok":true}`,
		},
	} {
		if err := tr.RecordExternal(e); err != nil {
			t.Fatal(err)
		}
	}

	rep, err := tr.Signals(context.Background(), "app.example.test", 50)
	if err != nil {
		t.Fatal(err)
	}
	byRouteCtx := map[string]PassiveSignal{}
	for _, s := range rep.Signals {
		if s.Kind == "weak_jwt" {
			if s.Template == "/api/redirect-login" {
				t.Fatalf("302 login redirect must not trigger weak_jwt: %+v", s)
			}
			byRouteCtx[s.Template+"|"+s.Context] = s
		}
	}
	for _, ctx := range []string{"header_jku", "header_x5u", "suspicious_kid", "missing_exp"} {
		pub, ok := byRouteCtx["/api/public-probe|"+ctx]
		if !ok || pub.Severity != "low" || !strings.Contains(pub.Detail, "acceptance unverified") {
			t.Fatalf("public route %s = %+v (ok=%v), want low unverified", ctx, pub, ok)
		}
		wantProtSev := "high"
		if ctx == "missing_exp" {
			wantProtSev = "medium"
		}
		prot, ok := byRouteCtx["/api/protected-probe|"+ctx]
		if !ok || prot.Severity != wantProtSev || !strings.Contains(prot.Detail, "answers 401/403 to other requests") {
			t.Fatalf("protected route %s = %+v (ok=%v), want %s verified", ctx, prot, ok, wantProtSev)
		}
	}
	for _, ctx := range []string{"header_jku", "header_x5u", "suspicious_kid"} {
		respSig, ok := byRouteCtx["/api/issue-cookie|"+ctx]
		if !ok || respSig.Severity != "high" || respSig.Param != "jwt" {
			t.Fatalf("response-side Set-Cookie %s = %+v (ok=%v), want high", ctx, respSig, ok)
		}
	}
}

func TestTrafficSignalsDeleteHostClearsCache(t *testing.T) {
	t.Parallel()
	tr, _ := openTraffic(t)
	if err := tr.RecordExternal(ExternalExchange{
		Method:          "GET",
		URL:             "https://cache.example.test/leak",
		Status:          200,
		ResponseHeaders: map[string]string{"Content-Type": "text/plain"},
		ResponseBody:    "AKIAIOSFODNN7EXAMPLE",
	}); err != nil {
		t.Fatal(err)
	}
	rep, err := tr.Signals(context.Background(), "cache.example.test", 20)
	if err != nil || len(rep.Signals) == 0 {
		t.Fatalf("initial Signals = (%d, %v), want >=1", len(rep.Signals), err)
	}
	tr.sigCacheMu.Lock()
	cachedBefore := len(tr.sigCache)
	tr.sigCacheMu.Unlock()
	if cachedBefore == 0 {
		t.Fatal("expected signal cache entry after Signals scan")
	}
	if _, err := tr.DeleteHost("cache.example.test"); err != nil {
		t.Fatal(err)
	}
	tr.sigCacheMu.Lock()
	cachedAfter := len(tr.sigCache)
	tr.sigCacheMu.Unlock()
	if cachedAfter != 0 {
		t.Fatalf("expected DeleteHost to clear sigCache, got %d entries", cachedAfter)
	}
}

func TestTrafficSignalsNoSecretLeakInErrorsSourceMapsAndPaths(t *testing.T) {
	t.Parallel()
	tr, _ := openTraffic(t)

	errAWS := "AKIAIOSFODNN7LEAKERR"
	errMarker := "ERR_SNIPPET_SECRET_9911"
	sqlMarker := "SQL_NEAR_SECRET_8822"
	nodeMarker := "NODE_ERR_SECRET_7733"
	mapQuerySecret := "SOURCEMAP_QUERY_SECRET_6644"
	mapFragSecret := "SOURCEMAP_FRAG_SECRET_5555"
	mapUserPass := "MAP_USERINFO_PASS_4466"
	mapPathStripe := "sk_live_9876543210mapsecret"
	pathAWS := "AKIAIOSFODNN7PATHKEY"
	pathGH := "ghp_1234567890abcdefghijklmnopqrstuvwx99"
	pathStripe := "sk_live_1122334455667788path"
	pathJWT := makeTestJWT(map[string]any{"alg": "HS256", "typ": "JWT"}, map[string]any{"sub": "path-user"}, "PATH_JWT_SIG_3377")
	pathKV := "PATH_KV_TOKEN_2288"
	pathBearer := "PATH_BEARER_SECRET_1199"
	pathMixed := "aBcDeFgHiJkLmNoPqRsTuVwX"
	pathHex := "deadbeef0123456789abcdef"
	resetMarker := "reset-secret-marker"
	recordMarker := "record-secret-marker"
	resetPwMarker := "rstpwmarker"
	verifyMarker := "verify-secret-marker"
	confirmMarker := "confirm-secret-marker"
	inviteMarker := "invite-secret-marker"
	callbackMarker := "callback-secret-marker"
	magicMarker := "magic-secret-marker"
	recoveryMarker := "recovery-secret-marker"

	fixtures := []ExternalExchange{
		{
			Method:          "GET",
			URL:             "https://redact.example.test/api/panic",
			Status:          500,
			ResponseHeaders: map[string]string{"Content-Type": "text/plain"},
			ResponseBody:    "panic: leaked " + errAWS + " " + errMarker + "\ngoroutine 1 [running]:\nmain.main()",
		},
		{
			Method:          "GET",
			URL:             "https://redact.example.test/api/sqlite",
			Status:          500,
			ResponseHeaders: map[string]string{"Content-Type": "text/plain"},
			ResponseBody:    `SQLITE_ERROR: near "` + sqlMarker + `": syntax error`,
		},
		{
			Method:          "GET",
			URL:             "https://redact.example.test/api/node",
			Status:          500,
			ResponseHeaders: map[string]string{"Content-Type": "text/plain"},
			ResponseBody:    "Error: " + nodeMarker + "\n    at Object.run (/srv/app.js:42:13)",
		},
		{
			Method:          "GET",
			URL:             "https://redact.example.test/static/bundle.js",
			Status:          200,
			ResponseHeaders: map[string]string{"Content-Type": "application/javascript"},
			ResponseBody:    "console.log(1);\n//# sourceMappingURL=bundle.js.map?token=" + mapQuerySecret + "#" + mapFragSecret + "\n",
		},
		{
			Method:          "GET",
			URL:             "https://redact.example.test/static/cdn.js",
			Status:          200,
			ResponseHeaders: map[string]string{"Content-Type": "application/javascript"},
			ResponseBody:    "console.log(2);\n//# sourceMappingURL=https://u:" + mapUserPass + "@cdn.example.test/" + mapPathStripe + "/cdn.js.map?sig=" + mapQuerySecret + "\n",
		},
		{
			Method:          "GET",
			URL:             "https://redact.example.test/users/" + pathAWS + "/keys/" + pathStripe + "/git/" + pathGH,
			Status:          500,
			ResponseHeaders: map[string]string{"Content-Type": "text/plain"},
			ResponseBody:    "Traceback (most recent call last):\nValueError: boom",
		},
		{
			Method:          "GET",
			URL:             "https://redact.example.test/cb/" + pathJWT + "/token=" + pathKV + "/Bearer%20" + pathBearer + "/" + pathMixed + "/" + pathHex,
			Status:          500,
			ResponseHeaders: map[string]string{"Content-Type": "text/plain"},
			ResponseBody:    "Traceback (most recent call last):\nValueError: boom",
		},
		{
			Method:          "GET",
			URL:             "https://redact.example.test/reset/" + resetMarker,
			Status:          500,
			ResponseHeaders: map[string]string{"Content-Type": "text/plain"},
			ResponseBody:    "Traceback (most recent call last):\nValueError: boom",
		},
		{
			Method:          "GET",
			URL:             "https://redact.example.test/record/" + recordMarker,
			Status:          500,
			ResponseHeaders: map[string]string{"Content-Type": "text/plain"},
			ResponseBody:    "Traceback (most recent call last):\nValueError: boom",
		},
		{
			Method:          "GET",
			URL:             "https://redact.example.test/reset/password/" + resetPwMarker,
			Status:          500,
			ResponseHeaders: map[string]string{"Content-Type": "text/plain"},
			ResponseBody:    "Traceback (most recent call last):\nValueError: boom",
		},
		{
			Method:          "GET",
			URL:             "https://redact.example.test/verify/" + verifyMarker + "/confirm/" + confirmMarker + "/invite/" + inviteMarker,
			Status:          500,
			ResponseHeaders: map[string]string{"Content-Type": "text/plain"},
			ResponseBody:    "Traceback (most recent call last):\nValueError: boom",
		},
		{
			Method:          "GET",
			URL:             "https://redact.example.test/callback/" + callbackMarker + "/magic/" + magicMarker + "/recovery/" + recoveryMarker,
			Status:          500,
			ResponseHeaders: map[string]string{"Content-Type": "text/plain"},
			ResponseBody:    "Traceback (most recent call last):\nValueError: boom",
		},
		{
			Method:          "GET",
			URL:             "https://redact.example.test/record/list",
			Status:          500,
			ResponseHeaders: map[string]string{"Content-Type": "text/plain"},
			ResponseBody:    "Traceback (most recent call last):\nValueError: boom",
		},
	}
	for _, f := range fixtures {
		if err := tr.RecordExternal(f); err != nil {
			t.Fatal(err)
		}
	}
	// Also clear url_template on one row to exercise the rawURL fallback path directly.
	if _, err := tr.db.Exec(`UPDATE exchanges SET url_template = '' WHERE url LIKE '%` + pathAWS + `%'`); err != nil {
		t.Fatal(err)
	}

	forbidden := []string{
		errAWS, errMarker, sqlMarker, nodeMarker,
		mapQuerySecret, mapFragSecret, mapUserPass, mapPathStripe,
		pathAWS, pathGH, pathStripe, pathJWT, "PATH_JWT_SIG_3377",
		pathKV, pathBearer, pathMixed, pathHex,
		resetMarker, recordMarker, resetPwMarker,
		verifyMarker, confirmMarker, inviteMarker,
		callbackMarker, magicMarker, recoveryMarker,
	}

	checkReport := func(label string, rep SignalReport) {
		t.Helper()
		raw, err := json.Marshal(rep)
		if err != nil {
			t.Fatal(err)
		}
		text := string(raw)
		for _, secret := range forbidden {
			if strings.Contains(text, secret) {
				t.Fatalf("%s report leaked sensitive marker %q: %s", label, secret, text)
			}
		}
		var sawPanic, sawSQLite, sawNode, sawBundleMap, sawCDNMap bool
		var sawReset, sawRecord, sawResetPw, sawRecordList bool
		for _, sig := range rep.Signals {
			if sig.Kind == "error_disclosure" && sig.Param == "go_panic" {
				sawPanic = true
				if sig.Detail != "HTTP 500 stack_trace (go_panic)" {
					t.Fatalf("%s go_panic detail = %q, want fixed safe label", label, sig.Detail)
				}
			}
			if sig.Kind == "error_disclosure" && sig.Param == "sqlite_error" {
				sawSQLite = true
				if sig.Detail != "HTTP 500 sql_error (sqlite_error)" {
					t.Fatalf("%s sqlite_error detail = %q, want fixed safe label", label, sig.Detail)
				}
			}
			if sig.Kind == "error_disclosure" && sig.Param == "node_stack" {
				sawNode = true
				if sig.Detail != "HTTP 500 stack_trace (node_stack)" {
					t.Fatalf("%s node_stack detail = %q, want fixed safe label", label, sig.Detail)
				}
			}
			if sig.Kind == "sourcemap_exposed" && sig.Template == "/static/bundle.js" {
				sawBundleMap = true
				if sig.Detail != "sourceMappingURL reference: bundle.js.map" {
					t.Fatalf("%s bundle sourcemap detail = %q, want query/fragment stripped", label, sig.Detail)
				}
			}
			if sig.Kind == "sourcemap_exposed" && sig.Template == "/static/cdn.js" {
				sawCDNMap = true
				if sig.Detail != "sourceMappingURL reference: https://cdn.example.test/{secret}/cdn.js.map" {
					t.Fatalf("%s cdn sourcemap detail = %q", label, sig.Detail)
				}
			}
			if sig.Template == "/reset/{token}" && strings.Contains(sig.Key, "|/reset/{token}|") {
				sawReset = true
			}
			if sig.Template == "/record/{token}" && strings.Contains(sig.Key, "|/record/{token}|") {
				sawRecord = true
			}
			if sig.Template == "/reset/password/{token}" && strings.Contains(sig.Key, "|/reset/password/{token}|") {
				sawResetPw = true
			}
			if sig.Template == "/record/list" {
				sawRecordList = true
			}
		}
		if !sawPanic || !sawSQLite || !sawNode || !sawBundleMap || !sawCDNMap || !sawReset || !sawRecord || !sawResetPw || !sawRecordList {
			t.Fatalf("%s missing expected signals: panic=%v sqlite=%v node=%v bundleMap=%v cdnMap=%v reset=%v record=%v resetPw=%v recordList=%v; got %+v",
				label, sawPanic, sawSQLite, sawNode, sawBundleMap, sawCDNMap, sawReset, sawRecord, sawResetPw, sawRecordList, rep.Signals)
		}
	}

	// Cold cache scan.
	cold, err := tr.Signals(context.Background(), "redact.example.test", 50)
	if err != nil {
		t.Fatal(err)
	}
	checkReport("cold", cold)

	// Warm cache scan.
	warm, err := tr.Signals(context.Background(), "redact.example.test", 50)
	if err != nil {
		t.Fatal(err)
	}
	checkReport("warm", warm)

	// Verify cached entries themselves hold zero sensitive markers.
	tr.sigCacheMu.Lock()
	var cacheDump strings.Builder
	for k, v := range tr.sigCache {
		cacheDump.WriteString(k)
		b, _ := json.Marshal(v.signals)
		cacheDump.Write(b)
	}
	tr.sigCacheMu.Unlock()
	for _, secret := range forbidden {
		if strings.Contains(cacheDump.String(), secret) {
			t.Fatalf("sigCache retained sensitive marker %q", secret)
		}
	}
}

func TestTrafficSignalsDeleteHostConcurrentOverlapNoReintroduction(t *testing.T) {
	t.Parallel()
	tr, _ := openTraffic(t)
	if err := tr.RecordExternal(ExternalExchange{
		Method:          "GET",
		URL:             "https://overlap.example.test/leak",
		Status:          200,
		ResponseHeaders: map[string]string{"Content-Type": "text/plain"},
		ResponseBody:    "AKIAIOSFODNN7EXAMPLE",
	}); err != nil {
		t.Fatal(err)
	}

	inScan := make(chan struct{})
	resume := make(chan struct{})
	var once sync.Once
	tr.sigScanBeforeCache = func() {
		once.Do(func() {
			close(inScan)
			<-resume
		})
	}

	scanDone := make(chan SignalReport, 1)
	scanErr := make(chan error, 1)
	go func() {
		rep, err := tr.Signals(context.Background(), "overlap.example.test", 20)
		if err != nil {
			scanErr <- err
			return
		}
		scanDone <- rep
	}()

	// Wait until the first scan has read rowid=1 and is paused right before caching.
	<-inScan

	// Delete the host while the first scan is still in flight.
	deleted, err := tr.DeleteHost("overlap.example.test")
	if err != nil || deleted != 1 {
		t.Fatalf("DeleteHost = (%d, %v), want (1, nil)", deleted, err)
	}

	// Let the pre-delete scan finish and attempt to publish into sigCache.
	close(resume)
	select {
	case err := <-scanErr:
		t.Fatalf("in-flight scan failed: %v", err)
	case <-scanDone:
	}

	// Insert one neutral exchange, which reuses SQLite rowid=1 (same MAX(rowid), COUNT(*)).
	if err := tr.RecordExternal(ExternalExchange{
		Method:          "GET",
		URL:             "https://overlap.example.test/ok",
		Status:          200,
		ResponseHeaders: map[string]string{"Content-Type": "text/plain"},
		ResponseBody:    "ok",
	}); err != nil {
		t.Fatal(err)
	}

	// Post-delete scan must return 0 signals, not the deleted signal from stale cache.
	after, err := tr.Signals(context.Background(), "overlap.example.test", 20)
	if err != nil {
		t.Fatal(err)
	}
	if len(after.Signals) != 0 {
		t.Fatalf("post-delete Signals returned %d stale signal(s), want 0: %+v", len(after.Signals), after.Signals)
	}

	// Confirm it matches a fresh cold scan.
	tr.clearSignalCache()
	cold, err := tr.Signals(context.Background(), "overlap.example.test", 20)
	if err != nil {
		t.Fatal(err)
	}
	if len(cold.Signals) != 0 || after.Scanned != cold.Scanned {
		t.Fatalf("warm (%+v) != cold (%+v)", after, cold)
	}
}

func TestTrafficSignalsPathSanitizationPreservesReadableRoutesAndMasksSecrets(t *testing.T) {
	t.Parallel()
	preserved := []string{
		"/records/export",
		"/records/search",
		"/password/forgot",
		"/callback/google",
		"/invite/accept",
		"/api/GetUserProfileInfo",
		"/api/DownloadBackupFile",
		"/api/oauth2-configuration",
		"/api/web3-authentication",
		"/api/sha256-verification",
		"/api/USER_MANAGEMENT_API",
	}
	for _, p := range preserved {
		if got := sanitizeSignalPathSegments(p); got != p {
			t.Errorf("sanitizeSignalPathSegments(%q) = %q, want preserved %q", p, got, p)
		}
	}

	masked := map[string]string{
		"/reset/reset-secret-marker":        "/reset/{token}",
		"/record/record-secret-marker":      "/record/{token}",
		"/reset/password/rstpwmarker":       "/reset/password/{token}",
		"/verify/verify-secret-marker":      "/verify/{token}",
		"/invite/invite-secret-marker":      "/invite/{token}",
		"/callback/callback-secret-marker":  "/callback/{token}",
		"/api/aBcDeFgHiJkLmNoPqRsTuVwX":     "/api/{token}",
		"/api/tok-9a8f7b6c5d4e3f2a":         "/api/{token}",
		"/api/deadbeef0123456789abcdef":     "/api/{hex}",
		"/api/AKIAIOSFODNN7PATHKEY":         "/api/{secret}",
		"/api/sk_live_1122334455667788path": "/api/{secret}",
		"/api/9f8e7d6c5b4a3210XyZ":          "/api/{token}",
		"/api/ALLCAPSOPAQUETOKENWITHOUTSEP": "/api/{token}",
		"/download/SUPER_SECRET_COOKIE_VAL": "/download/{token}",
		"/api/MY_API_KEY_VALUE":             "/api/{token}",
		"/api/SuperSecretCookieVal":         "/api/{token}",
	}
	for in, want := range masked {
		if got := sanitizeSignalPathSegments(in); got != want {
			t.Errorf("sanitizeSignalPathSegments(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestTrafficSignalsMasksUpperSnakeSecretPathEndToEnd(t *testing.T) {
	t.Parallel()
	tr, _ := openTraffic(t)
	fixtures := []ExternalExchange{
		{
			Method: "GET",
			URL:    "https://upper.example.test/download/SUPER_SECRET_COOKIE_VAL",
			Status: 200,
			ResponseHeaders: map[string]string{
				"Content-Type": "text/plain",
				"Set-Cookie":   "session=stub",
			},
			ResponseBody: "ok",
		},
		{
			Method: "GET",
			URL:    "https://upper.example.test/api/USER_MANAGEMENT_API",
			Status: 200,
			ResponseHeaders: map[string]string{
				"Content-Type": "application/json",
				"Set-Cookie":   "session=stub",
			},
			ResponseBody: `{"ok":true}`,
		},
	}
	for _, f := range fixtures {
		if err := tr.RecordExternal(f); err != nil {
			t.Fatal(err)
		}
	}

	rep, err := tr.Signals(context.Background(), "upper.example.test", 50)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "SUPER_SECRET_COOKIE_VAL") {
		t.Fatalf("serialized report leaked SUPER_SECRET_COOKIE_VAL: %s", string(raw))
	}

	var sawMaskedDownload, sawReadableUpperAPI bool
	for _, sig := range rep.Signals {
		if strings.Contains(sig.Template, "SUPER_SECRET_COOKIE_VAL") || strings.Contains(sig.Key, "SUPER_SECRET_COOKIE_VAL") {
			t.Fatalf("signal leaked SUPER_SECRET_COOKIE_VAL in Template/Key: %+v", sig)
		}
		if sig.Kind == "cookie_flags" && sig.Template == "/download/{token}" && strings.Contains(sig.Key, "|/download/{token}|") {
			sawMaskedDownload = true
		}
		if sig.Kind == "cookie_flags" && sig.Template == "/api/USER_MANAGEMENT_API" && strings.Contains(sig.Key, "|/api/USER_MANAGEMENT_API|") {
			sawReadableUpperAPI = true
		}
	}
	if !sawMaskedDownload {
		t.Fatalf("expected masked /download/{token} cookie_flags signal, got %+v", rep.Signals)
	}
	if !sawReadableUpperAPI {
		t.Fatalf("expected readable /api/USER_MANAGEMENT_API cookie_flags signal, got %+v", rep.Signals)
	}
}

// A header line writes a secret as "name: value", and the unquoted form of that
// was not redacted: only "name=value" was.
func TestRedactSignalTextColonSeparatedSecrets(t *testing.T) {
	t.Parallel()
	cases := map[string]string{
		"password: hunter2":     "hunter2",
		"token: abcdef123456":   "abcdef123456",
		"X-Api-Key: 9f8e7d6c":   "9f8e7d6c",
		"cookie: sid=abc123":    "abc123",
		`X-Api-Key: "9f8e7d6c"`: "9f8e7d6c",
		"api-key: 'qwerty123'":  "qwerty123",
	}
	for in, secret := range cases {
		if got := redactSignalText(in); strings.Contains(got, secret) {
			t.Fatalf("redactSignalText(%q) = %q, still carries %q", in, got, secret)
		}
	}
	// A cookie field carries several pairs; the whole value goes, not only the
	// first recognized key.
	if got := redactSignalText("cookie: theme=dark; sid=qwerty123"); strings.Contains(got, "qwerty123") || strings.Contains(got, "dark") {
		t.Fatalf("a later cookie pair survived: %q", got)
	}
	// The separator stays on its line: a value on the next line is another
	// field, and that field's label has to survive.
	if got := redactSignalText("token:\nHost: internal.example"); !strings.Contains(got, "Host:") {
		t.Fatalf("a newline after the separator swallowed the next field's label: %q", got)
	}
}

// A redaction pass must stay inside the field it names: an object literal's
// later fields, a host and port, and a value on the next line each survive or
// redact as their own shape.
func TestRedactSignalTextFieldBoundaries(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		in       string
		want     string
		leakFree string
	}{
		// The cookie field wins over the quoted pass, so a quoted first pair
		// does not leave the later pairs visible.
		{in: `Cookie: "theme=dark"; sid=qwerty123`, want: "Cookie=[REDACTED]"},
		// The rest of an object literal is not a cookie value.
		{in: `const cfg = {cookie: true, upstream: "http://upstream.internal:8080/api"};`, leakFree: "http://upstream.internal:8080/api"},
		// A host and port is not an assignment.
		{in: "Host: token:8080", want: "Host: token:8080"},
		// A quoted value may sit on the line below its label.
		{in: "password:\n\"https://leaked.internal\"", want: "password=[REDACTED]"},
		// A numeric secret is still a secret; a port is not one.
		{in: "password=12345678", want: "password=[REDACTED]"},
		// A cookie field can start mid-line, and its quoted value can sit on
		// the next line.
		{in: "GET / Cookie: theme=dark; sid=qwerty123", want: "GET / Cookie=[REDACTED]"},
		{in: "cookie:\n\"https://cookie-secret.internal\"", want: "cookie=[REDACTED]"},
		// The same object literal with a space after the brace keeps its URL.
		{in: `{ cookie: true, upstream: "http://upstream.internal:8080/api"}`, leakFree: "http://upstream.internal:8080/api"},
		// A cookie field whose value is on the next line still redacts it.
		{in: "cookie: \n\"https://cookie-secret.internal\"", want: "cookie=[REDACTED]"},
		// A Set-Cookie value keeps its Expires date and loses the session.
		{in: "Set-Cookie: sid=secret123; Expires=Wed, 21 Oct 2026 07:28:00 GMT; Path=/", want: "Set-Cookie=[REDACTED]"},
		// A URL authority and a diagnostic are not assignments.
		{in: "http://token:8080/api", want: "http://token:8080/api"},
		{in: `unrecognized token: "'foo"`, want: `unrecognized token: "'foo"`},
		{in: `sqlite3.OperationalError: unrecognized token: "'foo"`, want: `sqlite3.OperationalError: unrecognized token: "'foo"`},
		{in: "upstream http://token:8080/api failed", want: "upstream http://token:8080/api failed"},
		{in: "https://token:8443/api", want: "https://token:8443/api"},
		// The same labels in a header block are assignments and still go.
		{in: `token: "abcdef123456"`, want: "token=[REDACTED]"},
		// A secret that merely contains a slash is still an assignment; only a
		// port with an optional path is left alone.
		{in: "token=abc/def", want: "token=[REDACTED]"},
		{in: "token:8080/api", want: "token:8080/api"},
		// A purely numeric secret is still redacted.
		{in: "session_id=482910", want: "session_id=[REDACTED]"},
		// A hyphenated JSON key is the same key.
		{in: `{"api-key":"s3cr3t-value"}`, want: `{"api-key":"[REDACTED]"}`},
	} {
		got := redactSignalText(tc.in)
		if tc.leakFree != "" {
			if !strings.Contains(got, tc.leakFree) {
				t.Errorf("redactSignalText(%q) = %q, lost %q", tc.in, got, tc.leakFree)
			}
			if strings.Contains(got, "theme") || strings.Contains(got, "sid=") {
				t.Errorf("redactSignalText(%q) = %q, kept a cookie pair", tc.in, got)
			}
			continue
		}
		if got != tc.want {
			t.Errorf("redactSignalText(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}
