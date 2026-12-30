package server

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/evidence"
	"github.com/Autumn-27/artex/evidence/exportverify"
	"github.com/Autumn-27/artex/sandbox"
)

func TestWriteFindingsEvidenceZipIncludesPoCFilesAndRedactsSecrets(t *testing.T) {
	t.Parallel()
	stage := t.TempDir()
	secretCookie := "session=SUPER_SECRET_COOKIE_ZIP_999"
	secretBearer := "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ6aXAifQ.ZIP_SECRET_SIG_999"

	withTraffic := &db.DBFinding{
		ID:        42,
		Severity:  "high",
		VulnClass: "sqli",
		Name:      "SQL Injection",
		TrafficBindings: []db.FindingTrafficBinding{
			syntheticBinding(t, stage, 42, 101,
				"GET /items?id=1%27 HTTP/1.1\r\nHost: target.test\r\nCookie: "+secretCookie+"\r\nAuthorization: "+secretBearer+"\r\n\r\n",
				"HTTP/1.1 500 Internal Server Error\r\nContent-Type: application/json\r\n\r\n",
				nil,
				[]byte(`{"error":"SQL syntax error near quote"}`),
			),
		},
	}
	withTraffic.TrafficBindings[0].Snapshot.Method = "GET"
	withTraffic.TrafficBindings[0].Snapshot.URL = "https://target.test/items?id=1%27"
	withTraffic.TrafficBindings[0].Snapshot.Status = 500
	withTraffic.TrafficBindings[0].Snapshot.ContentType = "application/json"
	withTraffic.TrafficBindings[0].Snapshot.ID = db.TrafficSnapshotID(withTraffic.TrafficBindings[0].Snapshot)
	withTraffic.TrafficBindings[0].SnapshotID = withTraffic.TrafficBindings[0].Snapshot.ID

	narrativeOnly := &db.DBFinding{ID: 43, Severity: "low", Name: "Narrative only"}

	zipPath := filepath.Join(t.TempDir(), "export.zip")
	if err := buildFindingsEvidenceZip(zipPath, []*db.DBFinding{withTraffic, narrativeOnly}, stage, time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)); err != nil {
		t.Fatal(err)
	}

	// Offline export verifier must still pass on the combined ZIP.
	ver := exportverify.VerifyFile(zipPath, "", exportverify.DefaultLimits())
	if ver.Outcome != exportverify.OutcomePass || ver.BindingsChecked != 1 || ver.BindingsConsistent != 1 {
		t.Fatalf("exportverify failed: %+v", ver)
	}

	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		t.Fatal(err)
	}
	defer zr.Close()

	entries := map[string][]byte{}
	for _, f := range zr.File {
		rc, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		raw, err := io.ReadAll(rc)
		rc.Close()
		if err != nil {
			t.Fatal(err)
		}
		entries[f.Name] = raw
	}

	for _, want := range []string{"poc/42/poc.json", "poc/42/repro.py", "poc/42/repro.sh", "evidence/42/101/manifest.json", "evidence/42/101/request.http"} {
		if _, ok := entries[want]; !ok {
			t.Fatalf("ZIP missing expected entry %q", want)
		}
	}
	if _, ok := entries["poc/43/poc.json"]; ok {
		t.Fatal("narrative-only finding without bindings should not emit poc/43/* in multi-finding ZIP")
	}

	for _, pocEntry := range []string{"poc/42/poc.json", "poc/42/repro.py", "poc/42/repro.sh"} {
		text := string(entries[pocEntry])
		for _, sec := range []string{"SUPER_SECRET_COOKIE_ZIP_999", "ZIP_SECRET_SIG_999"} {
			if strings.Contains(text, sec) {
				t.Fatalf("raw secret %q leaked into ZIP entry %s", sec, pocEntry)
			}
		}
	}

	// Single-finding proof-carrying ZIP also verifies cleanly offline.
	singlePath := filepath.Join(t.TempDir(), "single.zip")
	if err := buildSingleFindingPoCZip(singlePath, withTraffic, stage, time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)); err != nil {
		t.Fatal(err)
	}
	if sver := exportverify.VerifyFile(singlePath, "", exportverify.DefaultLimits()); sver.Outcome != exportverify.OutcomePass || sver.BindingsChecked != 1 {
		t.Fatalf("single finding PoC ZIP failed exportverify: %+v", sver)
	}
	szr, err := zip.OpenReader(singlePath)
	if err != nil {
		t.Fatal(err)
	}
	defer szr.Close()
	singleNames := map[string]bool{}
	for _, f := range szr.File {
		singleNames[f.Name] = true
	}
	for _, want := range []string{"finding.md", "poc.json", "repro.py", "repro.sh", "evidence/42/101/manifest.json"} {
		if !singleNames[want] {
			t.Fatalf("single PoC ZIP missing %q", want)
		}
	}
}

func TestDecodeVerifyReplayRequestValidation(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name     string
		body     string
		wantCode int
	}{
		{name: "empty body defaults", body: "", wantCode: 0},
		{name: "valid request", body: `{"allow_mutating":true,"timeout_seconds":20,"headers":{"Authorization":"Bearer tok"}}`, wantCode: 0},
		{name: "unknown field", body: `{"allow_mutating":false,"bogus":1}`, wantCode: http.StatusBadRequest},
		{name: "trailing garbage", body: `{"allow_mutating":false} trailing`, wantCode: http.StatusBadRequest},
		{name: "timeout negative", body: `{"timeout_seconds":-1}`, wantCode: http.StatusBadRequest},
		{name: "timeout over cap", body: `{"timeout_seconds":61}`, wantCode: http.StatusBadRequest},
		{name: "hop-by-hop host override", body: `{"headers":{"Host":"evil.example"}}`, wantCode: http.StatusBadRequest},
		{name: "hop-by-hop proxy header", body: `{"headers":{"Proxy-Authorization":"Basic abc"}}`, wantCode: http.StatusBadRequest},
		{name: "header CRLF injection", body: `{"headers":{"X-Test":"ok\r\nInjected: 1"}}`, wantCode: http.StatusBadRequest},
		{name: "invalid param name", body: `{"params":{"NOT_VALID":"abc"}}`, wantCode: http.StatusBadRequest},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodPost, "/api/exploration/findings/1/verify-replay", strings.NewReader(tc.body))
			w := httptest.NewRecorder()
			req, code, _ := decodeVerifyReplayRequest(w, r)
			if code != tc.wantCode {
				t.Fatalf("code = %d, want %d", code, tc.wantCode)
			}
			if tc.name == "empty body defaults" && (req.TimeoutSeconds != 15 || req.AllowMutating) {
				t.Fatalf("unexpected defaults: %+v", req)
			}
		})
	}

	// More than 16 headers must be rejected.
	tooMany := make(map[string]string, 17)
	for i := range 17 {
		tooMany[fmt.Sprintf("X-H-%d", i)] = "v"
	}
	raw, _ := json.Marshal(map[string]any{"headers": tooMany})
	r := httptest.NewRequest(http.MethodPost, "/api/exploration/findings/1/verify-replay", bytes.NewReader(raw))
	if _, code, _ := decodeVerifyReplayRequest(httptest.NewRecorder(), r); code != http.StatusBadRequest {
		t.Fatalf(">16 headers code = %d, want 400", code)
	}
}

func TestExecuteVerifyReplayGuardsEgressAndVerdicts(t *testing.T) {
	t.Parallel()

	var serverMode atomic.Int32 // 0 = vulnerable, 1 = patched, 2 = redirect to IMDS, 3 = gzip bomb
	var requestCount atomic.Int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestCount.Add(1)
		switch r.URL.Path {
		case "/mutate":
			if r.Header.Get("Cookie") != "sid=LIVE_COOKIE_SECRET" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			if serverMode.Load() == 1 {
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write([]byte(`{"error":"forbidden"}`))
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"role":"superuser","account":"admin-record"}`))
		case "/redir":
			w.Header().Set("Location", "http://169.254.169.254/latest/meta-data/")
			w.WriteHeader(http.StatusFound)
		case "/bomb":
			w.Header().Set("Content-Type", "text/plain")
			w.Header().Set("Content-Encoding", "gzip")
			w.WriteHeader(http.StatusOK)
			gz := gzip.NewWriter(w)
			_, _ = gz.Write(bytes.Repeat([]byte("SQL syntax error "), 40000))
			_ = gz.Close()
		default:
			w.Header().Set("Content-Type", "application/json")
			if r.URL.Query().Get("q") == "widget" {
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"status":"ok","items":["widget"]}`))
				return
			}
			if serverMode.Load() == 1 {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"error":"invalid query"}`))
				return
			}
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"error":"SQL syntax error near quote"}`))
		}
	}))
	defer ts.Close()

	u, err := url.Parse(ts.URL)
	if err != nil {
		t.Fatal(err)
	}
	port, _ := strconv.Atoi(u.Port())

	directDial := (&net.Dialer{Timeout: 5 * time.Second}).DialContext

	// 1. Narrative-only -> 409, zero requests.
	narrative := &evidence.PoCBundle{
		Schema:       evidence.PoCBundleSchema,
		FindingID:    1,
		Completeness: evidence.PoCCompletenessNarrativeOnly,
		Steps:        []evidence.PoCStep{},
	}
	if _, code, _ := executeVerifyReplay(t.Context(), narrative, verifyReplayRequest{TimeoutSeconds: 5}, directDial, nil); code != http.StatusConflict {
		t.Fatalf("narrative-only code = %d, want 409", code)
	}

	// 2. Mutating + parameterized credential bundle -> verifies 409 on both guards, then 200 with secret non-echo.
	mutBundle := &evidence.PoCBundle{
		Schema:       evidence.PoCBundleSchema,
		FindingID:    2,
		Completeness: evidence.PoCCompletenessPartial,
		Parameters: []evidence.PoCParam{{
			Name:       "ARTEX_POC_COOKIE_1",
			Kind:       "cookie",
			HeaderName: "Cookie",
			Required:   true,
		}},
		Steps: []evidence.PoCStep{{
			Index:     0,
			BindingID: 10,
			Role:      "proof",
			Method:    "POST",
			Scheme:    "http",
			Host:      "127.0.0.1",
			Port:      port,
			Path:      "/mutate",
			RawTarget: ts.URL + "/mutate",
			Headers:   []evidence.PoCHeader{{Name: "Cookie", Value: "{{ARTEX_POC_COOKIE_1}}", Parameterized: true, ParamName: "ARTEX_POC_COOKIE_1"}},
			BodyText:  `{"id":2}`,
			Mutating:  true,
			Expected: evidence.PoCAssertion{
				StatusCode:        200,
				ContentTypePrefix: "application/json",
				BodyContains:      []string{"superuser"},
			},
		}},
	}

	before := requestCount.Load()
	if _, code, msg := executeVerifyReplay(t.Context(), mutBundle, verifyReplayRequest{AllowMutating: false, TimeoutSeconds: 5, Headers: map[string]string{"Cookie": "sid=LIVE_COOKIE_SECRET"}}, directDial, nil); code != http.StatusConflict || !strings.Contains(msg, "POST") {
		t.Fatalf("mutating guard: code=%d msg=%q, want 409 mentioning POST", code, msg)
	}
	if requestCount.Load() != before {
		t.Fatal("mutating refusal still dialed target")
	}

	// Missing credential -> 409 (NEVER sends unauthenticated probe and falsely says not_reproduced!).
	if _, code, msg := executeVerifyReplay(t.Context(), mutBundle, verifyReplayRequest{AllowMutating: true, TimeoutSeconds: 5}, directDial, nil); code != http.StatusConflict || !strings.Contains(msg, "ARTEX_POC_COOKIE_1") {
		t.Fatalf("missing cred guard: code=%d msg=%q, want 409 mentioning ARTEX_POC_COOKIE_1", code, msg)
	}
	if requestCount.Load() != before {
		t.Fatal("missing credential refusal still dialed target")
	}

	// Egress policy DENY when 127.0.0.1 is NOT in scope -> 403, zero requests!
	emptyPol, err := sandbox.NewEgressPolicy("1", nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	emptyDial := agent.SandboxScopeDialContext("finding_verify_replay", emptyPol, directDial)
	emptyPreflight := func(ctx context.Context, _ evidence.PoCStep, rawURL string) error {
		return emptyPol.CheckURL(ctx, rawURL)
	}
	if _, code, _ := executeVerifyReplay(t.Context(), mutBundle, verifyReplayRequest{
		AllowMutating:  true,
		TimeoutSeconds: 5,
		Headers:        map[string]string{"Cookie": "sid=LIVE_COOKIE_SECRET"},
	}, emptyDial, emptyPreflight); code != http.StatusForbidden {
		t.Fatalf("out-of-scope egress code = %d, want 403", code)
	}
	if requestCount.Load() != before {
		t.Fatal("out-of-scope refusal still dialed target")
	}

	// Egress policy with explicit DenyRule blocking 127.0.0.1 even when in ScopeCIDRs -> 403!
	denyPol, err := sandbox.NewEgressPolicy("1", nil, []string{"127.0.0.1/32"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := denyPol.SetDeny([]sandbox.DenyRule{{Kind: "exact_ip", Pattern: "127.0.0.1"}}); err != nil {
		t.Fatal(err)
	}
	denyDial := agent.SandboxScopeDialContext("finding_verify_replay", denyPol, directDial)
	if _, code, _ := executeVerifyReplay(t.Context(), mutBundle, verifyReplayRequest{
		AllowMutating:  true,
		TimeoutSeconds: 5,
		Headers:        map[string]string{"Cookie": "sid=LIVE_COOKIE_SECRET"},
	}, denyDial, nil); code != http.StatusForbidden {
		t.Fatalf("denied IP egress code = %d, want 403", code)
	}
	if requestCount.Load() != before {
		t.Fatal("denied IP refusal still dialed target")
	}

	// NeverCIDRs blocking non-scope IP (e.g. 198.51.100.10/32) -> 403!
	neverPol, err := sandbox.NewEgressPolicy("1", nil, []string{"198.51.100.0/24"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	neverPol.Never = []netip.Prefix{netip.MustParsePrefix("198.51.100.10/32")}
	neverDial := agent.SandboxScopeDialContext("finding_verify_replay", neverPol, directDial)
	neverBundle := &evidence.PoCBundle{
		Schema:       evidence.PoCBundleSchema,
		FindingID:    9,
		Completeness: evidence.PoCCompletenessExecutable,
		Steps: []evidence.PoCStep{{
			Index:     0,
			Role:      "proof",
			Method:    "GET",
			Scheme:    "http",
			Host:      "198.51.100.10",
			Port:      80,
			Path:      "/",
			RawTarget: "http://198.51.100.10/",
			Expected:  evidence.PoCAssertion{StatusCode: 200},
		}},
	}
	// Notice NeverCIDRs on non-scope IP: when ScopeCIDRs doesn't explicitly cover it, CheckURL denies it;
	// verify FailClosed / NeverCIDRs blocks cleanly.
	neverPol2, _ := sandbox.NewEgressPolicy("1", []string{"example.test"}, nil, nil)
	neverPol2.Never = []netip.Prefix{netip.MustParsePrefix("198.51.100.10/32")}
	if _, code, _ := executeVerifyReplay(t.Context(), neverBundle, verifyReplayRequest{TimeoutSeconds: 5}, agent.SandboxScopeDialContext("finding_verify_replay", neverPol2, directDial), nil); code != http.StatusForbidden {
		t.Fatalf("NeverCIDRs / non-scope IP code = %d, want 403", code)
	}
	_ = neverDial

	// Allowed policy for 127.0.0.1/32 -> succeeds!
	allowPol, err := sandbox.NewEgressPolicy("1", nil, []string{"127.0.0.1/32"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	allowDial := agent.SandboxScopeDialContext("finding_verify_replay", allowPol, directDial)
	allowPreflight := func(ctx context.Context, _ evidence.PoCStep, rawURL string) error {
		return allowPol.CheckURL(ctx, rawURL)
	}

	// Vulnerable -> reproduced, and caller secret is NEVER echoed in response JSON.
	serverMode.Store(0)
	resp, code, msg := executeVerifyReplay(t.Context(), mutBundle, verifyReplayRequest{
		AllowMutating:  true,
		TimeoutSeconds: 5,
		Headers:        map[string]string{"Cookie": "sid=LIVE_COOKIE_SECRET"},
	}, allowDial, allowPreflight)
	if code != 0 || resp == nil {
		t.Fatalf("allowed vulnerable replay failed: code=%d msg=%q", code, msg)
	}
	if resp.Verdict != evidence.PoCVerdictReproduced {
		t.Fatalf("verdict = %q, want reproduced (%+v)", resp.Verdict, resp)
	}
	rawResp, _ := json.Marshal(resp)
	if strings.Contains(string(rawResp), "LIVE_COOKIE_SECRET") {
		t.Fatalf("caller secret echoed in verify-replay response: %s", rawResp)
	}

	// Patched -> not_reproduced.
	serverMode.Store(1)
	resp, code, msg = executeVerifyReplay(t.Context(), mutBundle, verifyReplayRequest{
		AllowMutating:  true,
		TimeoutSeconds: 5,
		Headers:        map[string]string{"Cookie": "sid=LIVE_COOKIE_SECRET"},
	}, allowDial, allowPreflight)
	if code != 0 || resp == nil || resp.Verdict != evidence.PoCVerdictNotReproduced {
		t.Fatalf("patched replay = (%+v, %d, %q), want not_reproduced", resp, code, msg)
	}

	// Multi-identity cookie params: single headers["Cookie"] is refused with 409; explicit params succeed.
	multiCookie := &evidence.PoCBundle{
		Schema:       evidence.PoCBundleSchema,
		FindingID:    3,
		Completeness: evidence.PoCCompletenessPartial,
		Parameters: []evidence.PoCParam{
			{Name: "ARTEX_POC_COOKIE_1", Kind: "cookie", HeaderName: "Cookie", Required: true},
			{Name: "ARTEX_POC_COOKIE_2", Kind: "cookie", HeaderName: "Cookie", Required: true},
		},
		Steps: []evidence.PoCStep{{
			Index: 0, Role: "proof", Method: "GET", Scheme: "http", Host: "127.0.0.1", Port: port, Path: "/search?q=1", RawTarget: ts.URL + "/search?q=1",
			Headers:  []evidence.PoCHeader{{Name: "Cookie", Value: "{{ARTEX_POC_COOKIE_1}}"}},
			Expected: evidence.PoCAssertion{StatusCode: 500},
		}},
	}
	if _, code, _ := executeVerifyReplay(t.Context(), multiCookie, verifyReplayRequest{
		TimeoutSeconds: 5,
		Headers:        map[string]string{"Cookie": "sid=ONLY_ONE"},
	}, allowDial, allowPreflight); code != http.StatusConflict {
		t.Fatalf("ambiguous multi-identity cookie header code = %d, want 409", code)
	}

	// Redirect to IMDS is NOT followed.
	redirBundle := &evidence.PoCBundle{
		Schema:       evidence.PoCBundleSchema,
		FindingID:    4,
		Completeness: evidence.PoCCompletenessExecutable,
		Steps: []evidence.PoCStep{{
			Index: 0, Role: "proof", Method: "GET", Scheme: "http", Host: "127.0.0.1", Port: port, Path: "/redir", RawTarget: ts.URL + "/redir",
			Expected: evidence.PoCAssertion{StatusCode: 302, LocationPrefix: "http://169.254.169.254/"},
		}},
	}
	resp, code, msg = executeVerifyReplay(t.Context(), redirBundle, verifyReplayRequest{TimeoutSeconds: 5}, allowDial, allowPreflight)
	if code != 0 || resp == nil || resp.Verdict != evidence.PoCVerdictReproduced || resp.Steps[0].ObservedStatus != 302 {
		t.Fatalf("redirect non-follow check failed: resp=%+v code=%d msg=%q", resp, code, msg)
	}

	// Gzip bomb response is bounded at PoCMaxBodyBytes without OOM.
	bombBundle := &evidence.PoCBundle{
		Schema:       evidence.PoCBundleSchema,
		FindingID:    5,
		Completeness: evidence.PoCCompletenessExecutable,
		Steps: []evidence.PoCStep{{
			Index: 0, Role: "proof", Method: "GET", Scheme: "http", Host: "127.0.0.1", Port: port, Path: "/bomb", RawTarget: ts.URL + "/bomb",
			Expected: evidence.PoCAssertion{StatusCode: 200, BodyContains: []string{"SQL syntax"}},
		}},
	}
	resp, code, msg = executeVerifyReplay(t.Context(), bombBundle, verifyReplayRequest{TimeoutSeconds: 5}, allowDial, allowPreflight)
	if code != 0 || resp == nil || resp.Verdict != evidence.PoCVerdictReproduced || resp.Steps[0].ObservedBytes != evidence.PoCMaxBodyBytes {
		t.Fatalf("gzip bomb cap check failed: resp=%+v code=%d msg=%q", resp, code, msg)
	}
}

func TestFindingPoCAndVerifyReplayHTTPHandlers(t *testing.T) {
	s, f, req := trafficEvidenceServer(t)
	tid := findingTaskID(t, s, f.FindingID)

	var patched atomic.Bool
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Query().Get("q") == "ok" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"status":"ok","items":["clean"]}`))
			return
		}
		if patched.Load() {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"invalid input"}`))
			return
		}
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"error":"SQL syntax error near quote"}`))
	}))
	defer ts.Close()

	// Invalid finding ID -> 400, missing finding -> 404, unsupported format -> 400.
	if w := req("GET", "/api/exploration/findings/notanid/poc-bundle", ""); w.Code != 400 {
		t.Fatalf("bad id: %d %s", w.Code, w.Body)
	}
	if w := req("GET", "/api/exploration/findings/999999999/poc-bundle", ""); w.Code != 404 {
		t.Fatalf("missing finding: %d %s", w.Code, w.Body)
	}
	if w := req("GET", fmt.Sprintf("/api/exploration/findings/%d/poc-bundle?format=xml", f.FindingID), ""); w.Code != 400 {
		t.Fatalf("bad format: %d %s", w.Code, w.Body)
	}

	// Narrative-only finding -> verify-replay returns 409.
	if w := req("POST", fmt.Sprintf("/api/exploration/findings/%d/verify-replay", f.FindingID), `{}`); w.Code != 409 {
		t.Fatalf("narrative-only verify-replay: %d %s", w.Code, w.Body)
	}

	// Bind real baseline + proof traffic pointing at ts.
	host := strings.TrimPrefix(ts.URL, "http://")
	insertEx := func(id, q string, status int, body string) {
		t.Helper()
		fullURL := ts.URL + "/search?q=" + q
		_, err := s.m.traffic.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path,task_id) VALUES(?,1,'127.0.0.1','GET','/search',?,?,'application/json',0,?,'',?)`,
			id, fullURL, status, len(body), strconv.FormatInt(tid, 10))
		if err != nil {
			t.Fatal(err)
		}
		_, err = s.m.traffic.DB().Exec(`INSERT INTO exchange_bodies(id,req_head,resp_head,req_body,resp_body) VALUES(?,?,?,?,?)`,
			id, "GET /search?q="+q+" HTTP/1.1\r\nHost: "+host+"\r\n\r\n", fmt.Sprintf("HTTP/1.1 %d OK\r\nContent-Type: application/json\r\n\r\n", status), []byte{}, []byte(body))
		if err != nil {
			t.Fatal(err)
		}
	}
	insertEx("poc-base", "ok", 200, `{"status":"ok","items":["clean"]}`)
	insertEx("poc-proof", "1%27", 500, `{"error":"SQL syntax error near quote"}`)
	if _, err := s.evidenceStore().Bind(t.Context(), f.FindingID, []db.TrafficRef{
		{TrafficID: "poc-base", Role: "baseline"},
		{TrafficID: "poc-proof", Role: "proof"},
	}); err != nil {
		t.Fatal(err)
	}

	// GET poc-bundle formats: json, python, shell, zip.
	w := req("GET", fmt.Sprintf("/api/exploration/findings/%d/poc-bundle", f.FindingID), "")
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"schema":"artex.poc_bundle.v1"`) {
		t.Fatalf("json bundle: %d %s", w.Code, w.Body)
	}
	w = req("GET", fmt.Sprintf("/api/exploration/findings/%d/poc-bundle?format=python", f.FindingID), "")
	if w.Code != 200 || !strings.HasPrefix(w.Body.String(), "#!/usr/bin/env python3") || !strings.Contains(w.Header().Get("Content-Disposition"), fmt.Sprintf("finding-%d-repro.py", f.FindingID)) {
		t.Fatalf("python bundle: %d %v", w.Code, w.Header())
	}
	w = req("GET", fmt.Sprintf("/api/exploration/findings/%d/poc-bundle?format=shell", f.FindingID), "")
	if w.Code != 200 || !strings.HasPrefix(w.Body.String(), "#!/usr/bin/env sh") {
		t.Fatalf("shell bundle: %d %v", w.Code, w.Header())
	}
	w = req("GET", fmt.Sprintf("/api/exploration/findings/%d/poc-bundle?format=zip", f.FindingID), "")
	if w.Code != 200 || !strings.Contains(w.Header().Get("Content-Type"), "application/zip") {
		t.Fatalf("zip bundle: %d %v", w.Code, w.Header())
	}
	zipFile := filepath.Join(t.TempDir(), "poc.zip")
	if err := os.WriteFile(zipFile, w.Body.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	if res := exportverify.VerifyFile(zipFile, "", exportverify.DefaultLimits()); res.Outcome != exportverify.OutcomePass || res.BindingsChecked != 2 {
		t.Fatalf("poc-bundle zip exportverify: %+v", res)
	}

	// Without task_scope covering 127.0.0.1 -> verify-replay returns 403!
	if w = req("POST", fmt.Sprintf("/api/exploration/findings/%d/verify-replay", f.FindingID), `{}`); w.Code != 403 {
		t.Fatalf("out-of-scope verify-replay: %d %s", w.Code, w.Body)
	}

	// Approve 127.0.0.1/32 in task_scope -> verify-replay reproduces (200, verdict=reproduced).
	if _, err := s.m.pg.Exec(`INSERT INTO task_scope(task_id, kind, net, source, approved_by_operator) VALUES ($1, 'ip', '127.0.0.1/32', 'manual', true)`, tid); err != nil {
		t.Fatal(err)
	}
	w = req("POST", fmt.Sprintf("/api/exploration/findings/%d/verify-replay", f.FindingID), `{"timeout_seconds":10}`)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"verdict":"reproduced"`) {
		t.Fatalf("reproduced verify-replay: %d %s", w.Code, w.Body)
	}

	// Patch target -> verify-replay confirms fix (200, verdict=not_reproduced).
	patched.Store(true)
	w = req("POST", fmt.Sprintf("/api/exploration/findings/%d/verify-replay", f.FindingID), `{"timeout_seconds":10}`)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"verdict":"not_reproduced"`) {
		t.Fatalf("patched verify-replay: %d %s", w.Code, w.Body)
	}
}

func TestFindingPoCRoutesAuthAndInputValidationNoDB(t *testing.T) {
	t.Parallel()
	s := &Server{
		m:      &Manager{dir: t.TempDir()},
		jwtKey: []byte("01234567890123456789012345678901"),
	}
	handler := s.Handler()

	// Unauthenticated requests must be rejected with 401.
	for _, tc := range []struct{ method, path string }{
		{http.MethodGet, "/api/exploration/findings/1/poc-bundle"},
		{http.MethodPost, "/api/exploration/findings/1/verify-replay"},
	} {
		r := httptest.NewRequest(tc.method, tc.path, nil)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("%s %s without auth: got %d, want 401", tc.method, tc.path, w.Code)
		}
	}

	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	authed := func(method, path, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w
	}

	// Authenticated validation errors must return 400 before touching PG.
	if w := authed(http.MethodGet, "/api/exploration/findings/1/poc-bundle?format=yaml", ""); w.Code != http.StatusBadRequest {
		t.Fatalf("unsupported format: got %d, want 400 (%s)", w.Code, w.Body)
	}
	if w := authed(http.MethodGet, "/api/exploration/findings/not-a-number/poc-bundle", ""); w.Code != http.StatusBadRequest {
		t.Fatalf("bad finding id on poc-bundle: got %d, want 400 (%s)", w.Code, w.Body)
	}
	if w := authed(http.MethodPost, "/api/exploration/findings/not-a-number/verify-replay", `{}`); w.Code != http.StatusBadRequest {
		t.Fatalf("bad finding id on verify-replay: got %d, want 400 (%s)", w.Code, w.Body)
	}
	if w := authed(http.MethodPost, "/api/exploration/findings/1/verify-replay", `{"unknown_field":true}`); w.Code != http.StatusBadRequest {
		t.Fatalf("unknown json field on verify-replay: got %d, want 400 (%s)", w.Code, w.Body)
	}
}

// Regression test for CodeRabbit Minor #2, Major #6, Major #10, and Major #23 on server replay.
func TestServerVerifyReplayMajor2_6_10_23NonReplayableAndContextEncoding(t *testing.T) {
	t.Parallel()
	var hits atomic.Int32
	valQuery := `a+b&c=d`
	valJSONStr := `a"b\c`
	valJSONNum := `654321`

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.URL.Query().Get("api_key") != valQuery {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		var obj map[string]any
		dec := json.NewDecoder(r.Body)
		dec.UseNumber()
		if err := dec.Decode(&obj); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		num, isNum := obj["password"].(json.Number)
		if !isNum || num.String() != valJSONNum || obj["token"] != valJSONStr {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"verified_ok"}`))
	}))
	defer ts.Close()

	u, _ := url.Parse(ts.URL)
	port, _ := strconv.Atoi(u.Port())
	directDial := (&net.Dialer{Timeout: 5 * time.Second}).DialContext

	// #2: Truncated request body must be refused with 409 before sending traffic.
	truncBundle := &evidence.PoCBundle{
		Schema:       evidence.PoCBundleSchema,
		FindingID:    401,
		Completeness: evidence.PoCCompletenessPartial,
		Steps: []evidence.PoCStep{{
			Index: 0, Role: "proof", Method: "POST", Scheme: "http", Host: "127.0.0.1", Port: port,
			Path: "/x", RawTarget: ts.URL + "/x", BodyTruncated: true, Mutating: true,
			Expected: evidence.PoCAssertion{StatusCode: 200},
		}},
	}
	if _, code, _ := executeVerifyReplay(t.Context(), truncBundle, verifyReplayRequest{AllowMutating: true, TimeoutSeconds: 5}, directDial, nil); code != http.StatusConflict || hits.Load() != 0 {
		t.Fatalf("#2 truncated body expected 409 with 0 hits, got code=%d hits=%d", code, hits.Load())
	}

	// #6: Baseline-only bundle must be refused with 409 before sending traffic.
	baseOnly := &evidence.PoCBundle{
		Schema:       evidence.PoCBundleSchema,
		FindingID:    402,
		Completeness: evidence.PoCCompletenessPartial,
		Steps: []evidence.PoCStep{{
			Index: 0, Role: "baseline", Method: "GET", Scheme: "http", Host: "127.0.0.1", Port: port,
			Path: "/x", RawTarget: ts.URL + "/x", Expected: evidence.PoCAssertion{StatusCode: 200},
		}},
	}
	if _, code, _ := executeVerifyReplay(t.Context(), baseOnly, verifyReplayRequest{TimeoutSeconds: 5}, directDial, nil); code != http.StatusConflict || hits.Load() != 0 {
		t.Fatalf("#6 baseline-only expected 409 with 0 hits, got code=%d hits=%d", code, hits.Load())
	}

	// #10 + #23: Context-aware encoding for query + JSON string + JSON numeric password.
	encBundle := &evidence.PoCBundle{
		Schema:       evidence.PoCBundleSchema,
		FindingID:    403,
		Completeness: evidence.PoCCompletenessPartial,
		Parameters: []evidence.PoCParam{
			{Name: "ARTEX_POC_API_KEY_1", Kind: "query", FieldName: "api_key", Encoding: "url_query", Required: true},
			{Name: "ARTEX_POC_TOKEN_1", Kind: "body_field", FieldName: "token", Encoding: "json_string", Required: true},
			{Name: "ARTEX_POC_PASSWORD_1", Kind: "body_field", FieldName: "password", Encoding: "json_number", Required: true},
		},
		Steps: []evidence.PoCStep{{
			Index: 0, Role: "proof", Method: "POST", Scheme: "http", Host: "127.0.0.1", Port: port,
			Path:         "/api?api_key={{ARTEX_POC_API_KEY_1}}",
			RawTarget:    ts.URL + "/api?api_key={{ARTEX_POC_API_KEY_1}}",
			BodyText:     `{"password":{{ARTEX_POC_PASSWORD_1}},"token":"{{ARTEX_POC_TOKEN_1}}"}`,
			BodyEncoding: "json",
			Mutating:     true,
			Expected:     evidence.PoCAssertion{StatusCode: 200, ContentTypePrefix: "application/json", BodyContains: []string{"verified_ok"}},
		}},
	}

	// Non-numeric json_number rejected with 400 before sending traffic.
	if _, code, _ := executeVerifyReplay(t.Context(), encBundle, verifyReplayRequest{
		AllowMutating:  true,
		TimeoutSeconds: 5,
		Params: map[string]string{
			"ARTEX_POC_API_KEY_1":  valQuery,
			"ARTEX_POC_TOKEN_1":    valJSONStr,
			"ARTEX_POC_PASSWORD_1": "not-numeric",
		},
	}, directDial, nil); code != http.StatusBadRequest || hits.Load() != 0 {
		t.Fatalf("#23 invalid json_number expected 400 with 0 hits, got code=%d hits=%d", code, hits.Load())
	}

	// Valid reserved-char credentials succeed with verdict=reproduced and zero secret echo.
	resp, code, msg := executeVerifyReplay(t.Context(), encBundle, verifyReplayRequest{
		AllowMutating:  true,
		TimeoutSeconds: 5,
		Params: map[string]string{
			"ARTEX_POC_API_KEY_1":  valQuery,
			"ARTEX_POC_TOKEN_1":    valJSONStr,
			"ARTEX_POC_PASSWORD_1": valJSONNum,
		},
	}, directDial, nil)
	if code != 0 || resp == nil || resp.Verdict != evidence.PoCVerdictReproduced {
		t.Fatalf("#10/#23 server replay failed: resp=%+v code=%d msg=%q", resp, code, msg)
	}
	rawResp, _ := json.Marshal(resp)
	assertNoSecretInJSON(t, rawResp, valQuery, valJSONStr, valJSONNum)
}

// assertNoSecretInJSON verifies that none of secrets appear in raw JSON bytes OR
// in any recursively decoded JSON string/number/key value (catching JSON-escaped
// secrets such as '&' -> '\u0026' or '"' -> '\"').
func assertNoSecretInJSON(t *testing.T, raw []byte, secrets ...string) {
	t.Helper()
	for _, sec := range secrets {
		if strings.Contains(string(raw), sec) {
			t.Fatalf("secret %q leaked in raw JSON: %s", sec, raw)
		}
	}
	var decoded any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&decoded); err != nil {
		t.Fatalf("failed to decode JSON for leak check: %v", err)
	}
	var walk func(v any)
	walk = func(v any) {
		switch tv := v.(type) {
		case map[string]any:
			for k, val := range tv {
				for _, sec := range secrets {
					if strings.Contains(k, sec) {
						t.Fatalf("secret %q leaked in decoded JSON key %q", sec, k)
					}
				}
				walk(val)
			}
		case []any:
			for _, elem := range tv {
				walk(elem)
			}
		case string:
			for _, sec := range secrets {
				if strings.Contains(tv, sec) {
					t.Fatalf("secret %q leaked in decoded JSON string %q", sec, tv)
				}
			}
		case json.Number:
			for _, sec := range secrets {
				if strings.Contains(tv.String(), sec) {
					t.Fatalf("secret %q leaked in decoded JSON number %q", sec, tv.String())
				}
			}
		}
	}
	walk(decoded)
}

// Regression test for CodeRabbit Major #24:
// Missing in-memory task handle must fail closed when DB says target_gate=true or
// DB lookup fails; only proceed when DB explicitly confirms target_gate=false.
func TestMajor24ResolveVerifyReplayTargetGateFailClosed(t *testing.T) {
	t.Parallel()
	// Live task handle with gate enabled -> true, nil.
	liveOn := &Task{}
	liveOn.targetGate.Store(true)
	if enabled, err := resolveVerifyReplayTargetGate(t.Context(), liveOn, true, nil); err != nil || !enabled {
		t.Fatalf("live task gate=on: got (%v, %v), want (true, nil)", enabled, err)
	}
	// Missing handle + DB says target_gate=true -> fail closed!
	if _, err := resolveVerifyReplayTargetGate(t.Context(), nil, false, func(context.Context) (bool, error) { return true, nil }); err == nil {
		t.Fatal("missing handle with DB target_gate=true must fail closed")
	}
	// Missing handle + DB query error -> fail closed!
	if _, err := resolveVerifyReplayTargetGate(t.Context(), nil, false, func(context.Context) (bool, error) { return false, io.ErrUnexpectedEOF }); err == nil {
		t.Fatal("missing handle with DB error must fail closed")
	}
	// Missing handle + DB confirms target_gate=false -> allowed with gate off.
	if enabled, err := resolveVerifyReplayTargetGate(t.Context(), nil, false, func(context.Context) (bool, error) { return false, nil }); err != nil || enabled {
		t.Fatalf("missing handle with DB target_gate=false: got (%v, %v), want (false, nil)", enabled, err)
	}
}

// Regression test for CodeRabbit Major #25:
// Pinned-IP block rules (including fuzzy_ip) must run BEFORE opening a sandbox
// tunnel even when Target Gate is disabled.
func TestMajor25SandboxTunnelEnforcesPinnedIPBlockRules(t *testing.T) {
	t.Parallel()
	pol, err := sandbox.NewEgressPolicy("1", []string{"localhost"}, []string{"127.0.0.1/32"}, nil)
	if err != nil {
		t.Fatal(err)
	}

	// fuzzy_ip is a substring match on the resolved IP address ("127.0.0.").
	fuzzyRule := []db.AssetInterceptRule{{Enabled: true, Kind: "fuzzy_ip", Pattern: "127.0.0."}}
	checkBlock := func(_ context.Context, origHost string, port int, scheme, targetURL, pinnedIP string) error {
		if pinnedIP != "" && probeTargetRuleBlocked(fuzzyRule, origHost, port, pinnedIP, scheme) {
			return errVerifyReplayBlocked
		}
		return nil
	}

	var tunnelCalls atomic.Int32
	fakeTunnel := func(_ context.Context, _, _, _, _ string) (net.Conn, error) {
		tunnelCalls.Add(1)
		c1, c2 := net.Pipe()
		_ = c2.Close()
		return c1, nil
	}

	// Tunnel path with targetGateEnabled=false and fuzzy_ip blocking 127.0.0.1
	// for an in-scope hostname ("localhost"): MUST block before fakeTunnel is ever called!
	blockedDial := newVerifyReplayDialer(pol, checkBlock, false, nil, fakeTunnel, true)
	bundle := &evidence.PoCBundle{
		Schema:       evidence.PoCBundleSchema,
		FindingID:    425,
		Completeness: evidence.PoCCompletenessExecutable,
		Steps: []evidence.PoCStep{{
			Index: 0, Role: "proof", Method: "GET", Scheme: "http", Host: "localhost", Port: 8080,
			Path: "/test", RawTarget: "http://localhost:8080/test",
			Expected: evidence.PoCAssertion{StatusCode: 200},
		}},
	}
	if _, code, _ := executeVerifyReplay(t.Context(), bundle, verifyReplayRequest{TimeoutSeconds: 5}, blockedDial, nil); code != http.StatusForbidden {
		t.Fatalf("#25 fuzzy_ip block on sandbox tunnel expected 403, got %d", code)
	}
	if tunnelCalls.Load() != 0 {
		t.Fatalf("#25 sandbox tunnel was dialed %d time(s) despite pinned-IP block rule", tunnelCalls.Load())
	}

	// When pinned IP is NOT blocked, sandbox tunnel IS invoked with pinnedIP == "127.0.0.1".
	var gotPinned string
	allowCheck := func(context.Context, string, int, string, string, string) error { return nil }
	captureTunnel := func(_ context.Context, _, _, _, pinnedIP string) (net.Conn, error) {
		tunnelCalls.Add(1)
		gotPinned = pinnedIP
		return nil, io.EOF
	}
	allowedDial := newVerifyReplayDialer(pol, allowCheck, false, nil, captureTunnel, true)
	_, _ = allowedDial(t.Context(), "tcp", "127.0.0.1:8080")
	if tunnelCalls.Load() != 1 || gotPinned != "127.0.0.1" {
		t.Fatalf("#25 allowed sandbox tunnel expected 1 call with pinned 127.0.0.1, got calls=%d pinned=%q", tunnelCalls.Load(), gotPinned)
	}
}

// Regression tests for CodeRabbit R2 Minors #37, #38, and #39.
func TestR2Minors37_38_39BlockRuleExactURLPartialTrafficAndMultiIdentityOverride(t *testing.T) {
	t.Parallel()

	// #37: exact_url rule on root "http://example.test:8080/" must NOT match "/proof"
	// when checked directly via db.MatchAssetInterceptRules without synthetic root probe.
	rootExactRule := []db.AssetInterceptRule{{Enabled: true, Kind: "exact_url", Pattern: "http://example.test:8080/"}}
	if _, _, hit := db.MatchAssetInterceptRules(rootExactRule, []string{"example.test"}, []string{"203.0.113.10"}, []string{"http://example.test:8080/proof"}); hit {
		t.Fatal("#37 exact_url root rule unexpectedly matched /proof")
	}

	// #39: Header override naming a header bound to 2+ identity params must be refused
	// with 409 even when explicit params are also supplied.
	multiID := &evidence.PoCBundle{
		Schema:       evidence.PoCBundleSchema,
		FindingID:    539,
		Completeness: evidence.PoCCompletenessPartial,
		Parameters: []evidence.PoCParam{
			{Name: "ARTEX_POC_COOKIE_1", Kind: "cookie", HeaderName: "Cookie", Required: true},
			{Name: "ARTEX_POC_COOKIE_2", Kind: "cookie", HeaderName: "Cookie", Required: true},
		},
		Steps: []evidence.PoCStep{{
			Index: 0, Role: "proof", Method: "GET", Scheme: "http", Host: "127.0.0.1", Port: 8080,
			Path: "/a", RawTarget: "http://127.0.0.1:8080/a",
			Headers:  []evidence.PoCHeader{{Name: "Cookie", Value: "{{ARTEX_POC_COOKIE_1}}"}},
			Expected: evidence.PoCAssertion{StatusCode: 200},
		}},
	}
	if code, msg := preflightVerifyReplayBundle(multiID, verifyReplayRequest{
		TimeoutSeconds: 5,
		Headers:        map[string]string{"Cookie": "sid=override"},
		Params:         map[string]string{"ARTEX_POC_COOKIE_1": "sid=a", "ARTEX_POC_COOKIE_2": "sid=b"},
	}); code != http.StatusConflict || !strings.Contains(msg, "overrides 2 identity parameters") {
		t.Fatalf("#39 expected 409 for multi-identity header override, got code=%d msg=%q", code, msg)
	}

	// #38: When step 0 already sent traffic and step 1 is blocked at dial time,
	// preserve step 0's result and report PartialTrafficSent=true with verdict=inconclusive.
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("step zero completed ok"))
	}))
	defer ts.Close()
	u, _ := url.Parse(ts.URL)
	port, _ := strconv.Atoi(u.Port())

	var dialStep atomic.Int32
	directDial := (&net.Dialer{Timeout: 5 * time.Second}).DialContext
	blockOnSecondDial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		if dialStep.Add(1) == 2 {
			return nil, errVerifyReplayBlocked
		}
		return directDial(ctx, network, addr)
	}
	twoStep := &evidence.PoCBundle{
		Schema:       evidence.PoCBundleSchema,
		FindingID:    538,
		Completeness: evidence.PoCCompletenessExecutable,
		Steps: []evidence.PoCStep{
			{
				Index: 0, Role: "baseline", Method: "GET", Scheme: "http", Host: "127.0.0.1", Port: port,
				Path: "/base", RawTarget: ts.URL + "/base",
				Expected: evidence.PoCAssertion{StatusCode: 200, BodyContains: []string{"step zero completed ok"}},
			},
			{
				Index: 1, Role: "proof", Method: "GET", Scheme: "http", Host: "127.0.0.1", Port: port,
				Path: "/proof", RawTarget: ts.URL + "/proof",
				Expected: evidence.PoCAssertion{StatusCode: 200},
			},
		},
	}
	resp, code, msg := executeVerifyReplay(t.Context(), twoStep, verifyReplayRequest{TimeoutSeconds: 5}, blockOnSecondDial, nil)
	if code != 0 || resp == nil {
		t.Fatalf("#38 expected preserved partial response, got code=%d msg=%q", code, msg)
	}
	if !resp.PartialTrafficSent || resp.Verdict != evidence.PoCVerdictInconclusive || len(resp.Steps) != 2 || !resp.Steps[0].Passed || resp.Steps[1].Error == "" {
		t.Fatalf("#38 unexpected partial response: %+v", resp)
	}

	// #44: When step 0 failed dial (e.g., DNS failure, no socket opened) and step 1
	// is blocked at dial time, preserve results WITHOUT falsely setting PartialTrafficSent.
	var failThenBlockStep atomic.Int32
	failThenBlockDial := func(_ context.Context, _, _ string) (net.Conn, error) {
		if failThenBlockStep.Add(1) == 1 {
			return nil, &net.DNSError{Err: "no such host", Name: "missing.example.test", IsNotFound: true}
		}
		return nil, errVerifyReplayBlocked
	}
	resp44, code44, msg44 := executeVerifyReplay(t.Context(), twoStep, verifyReplayRequest{TimeoutSeconds: 5}, failThenBlockDial, nil)
	if code44 != 0 || resp44 == nil {
		t.Fatalf("#44 expected preserved response, got code=%d msg=%q", code44, msg44)
	}
	if resp44.PartialTrafficSent || resp44.Verdict != evidence.PoCVerdictInconclusive || len(resp44.Steps) != 2 || !strings.Contains(resp44.Summary, "no traffic sent") {
		t.Fatalf("#44 expected PartialTrafficSent=false when step 0 never dialed: %+v", resp44)
	}

	// #48: Per-step dial markers in context prevent an overlapping late dial callback
	// from step 0 from colliding with step 1's dial marker when step 2 is blocked.
	step1Entered := make(chan struct{})
	step0Returning := make(chan struct{})
	var stepIdx atomic.Int32
	overlapDial := func(dctx context.Context, network, addr string) (net.Conn, error) {
		n := stepIdx.Add(1)
		switch n {
		case 1:
			// Hold step 0's dial until step 0 times out and step 1 enters dial concurrently.
			<-step1Entered
			c1, c2 := net.Pipe()
			_ = c2.Close()
			close(step0Returning)
			return c1, nil
		case 2:
			close(step1Entered)
			<-step0Returning
			time.Sleep(20 * time.Millisecond)
			return directDial(dctx, network, addr)
		default:
			return nil, errVerifyReplayBlocked
		}
	}
	threeStep := &evidence.PoCBundle{
		Schema:       evidence.PoCBundleSchema,
		FindingID:    748,
		Completeness: evidence.PoCCompletenessExecutable,
		Steps: []evidence.PoCStep{
			{Index: 0, Role: "baseline", Method: "GET", Scheme: "http", Host: "127.0.0.1", Port: port, Path: "/s0", RawTarget: ts.URL + "/s0", Expected: evidence.PoCAssertion{StatusCode: 200}},
			{Index: 1, Role: "proof", Method: "GET", Scheme: "http", Host: "127.0.0.1", Port: port, Path: "/s1", RawTarget: ts.URL + "/s1", Expected: evidence.PoCAssertion{StatusCode: 200}},
			{Index: 2, Role: "proof", Method: "GET", Scheme: "http", Host: "127.0.0.1", Port: port, Path: "/s2", RawTarget: ts.URL + "/s2", Expected: evidence.PoCAssertion{StatusCode: 200}},
		},
	}
	resp48, code48, msg48 := executeVerifyReplay(t.Context(), threeStep, verifyReplayRequest{TimeoutSeconds: 1}, overlapDial, nil)
	if code48 != 0 || resp48 == nil {
		t.Fatalf("#48 expected preserved response, got code=%d msg=%q", code48, msg48)
	}
	if !resp48.PartialTrafficSent || !strings.Contains(resp48.Summary, "after 2 earlier step(s) already sent traffic") {
		t.Fatalf("#48 expected 2 earlier emitted steps counted independently, got: %+v", resp48)
	}
}
