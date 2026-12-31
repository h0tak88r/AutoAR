package evidence

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
)

func stagePoCBlob(t *testing.T, dir string, body []byte) string {
	t.Helper()
	sum := sha256.Sum256(body)
	hash := hex.EncodeToString(sum[:])
	sub := filepath.Join(dir, "blobs", hash[:2])
	if err := os.MkdirAll(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sub, hash+".bin"), body, 0o600); err != nil {
		t.Fatal(err)
	}
	return hash
}

func makePoCBinding(t *testing.T, dir string, findingID, bindingID int64, role, method, rawURL, reqHead, respHead string, status int, ct string, reqBody, respBody []byte) db.FindingTrafficBinding {
	t.Helper()
	snap := db.TrafficEvidenceSnapshot{
		SourceTrafficID: fmt.Sprintf("ex-%d", bindingID),
		CapturedAt:      1700000000,
		URL:             rawURL,
		Method:          method,
		Status:          status,
		ContentType:     ct,
		ReqHead:         reqHead,
		RespHead:        respHead,
		ReqHash:         stagePoCBlob(t, dir, reqBody),
		RespHash:        stagePoCBlob(t, dir, respBody),
		ReqLen:          int64(len(reqBody)),
		RespLen:         int64(len(respBody)),
		CreatedAt:       time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC),
	}.Normalize()
	snap.ID = db.TrafficSnapshotID(snap)
	return db.FindingTrafficBinding{
		ID:         bindingID,
		FindingID:  findingID,
		SnapshotID: snap.ID,
		Role:       role,
		Note:       role + " note",
		Position:   int(bindingID),
		CreatedAt:  snap.CreatedAt,
		Snapshot:   snap,
	}
}

func TestBuildPoCBundleNarrativeOnly(t *testing.T) {
	t.Parallel()
	f := &db.DBFinding{
		ID:        10,
		Name:      "Unbound Finding",
		VulnClass: "logic_bug",
		Severity:  "medium",
		Summary:   "Observed via manual CLI output.",
	}
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	b, err := BuildPoCBundle(f, nil, now)
	if err != nil {
		t.Fatal(err)
	}
	if b.Schema != PoCBundleSchema {
		t.Fatalf("schema = %q, want %q", b.Schema, PoCBundleSchema)
	}
	if b.Completeness != PoCCompletenessNarrativeOnly {
		t.Fatalf("completeness = %q, want %q", b.Completeness, PoCCompletenessNarrativeOnly)
	}
	if !slices.Contains(b.Warnings, "no_bound_traffic") {
		t.Fatalf("warnings = %v, want no_bound_traffic", b.Warnings)
	}
	if b.Steps == nil || len(b.Steps) != 0 {
		t.Fatalf("steps = %#v, want empty non-nil slice", b.Steps)
	}
}

func TestBuildPoCBundleOrderingAssertionsCompressionAndCaps(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	store := New(nil, nil, dir)

	// Compress proof response with gzip to confirm safe decompression.
	var gzBuf bytes.Buffer
	gzw := gzip.NewWriter(&gzBuf)
	_, _ = gzw.Write([]byte(`{"error":"You have an error in your SQL syntax near quote","detail":"unclosed string","email":"victim@corp.example","request_id":"550e8400-e29b-41d4-a716-446655440000","timestamp":"2026-06-01T12:00:00Z","jwt":"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SecretSignature999"}`))
	_ = gzw.Close()

	// Compress baseline response with zlib deflate.
	var zlBuf bytes.Buffer
	zlw := zlib.NewWriter(&zlBuf)
	_, _ = zlw.Write([]byte(`{"status":"ok","items":[{"id":1,"title":"Public item"}]}`))
	_ = zlw.Close()

	// Put proof BEFORE baseline in input order to verify baseline is sorted first.
	proofBinding := makePoCBinding(t, dir, 42, 2, "proof", "GET",
		"https://app.example.test:8443/search?q=1%27+OR+1=1--",
		"GET /search?q=1%27+OR+1=1-- HTTP/1.1\r\nHost: app.example.test:8443\r\nConnection: keep-alive\r\nContent-Length: 0\r\nTransfer-Encoding: identity\r\nProxy-Connection: keep-alive\r\nAccept-Encoding: gzip, br\r\nAccept: application/json\r\nX-Trace: clean-value\r\n\r\n",
		"HTTP/1.1 500 Internal Server Error\r\nContent-Type: application/json; charset=utf-8\r\nContent-Encoding: gzip\r\n\r\n",
		500, "application/json", nil, gzBuf.Bytes(),
	)
	baseBinding := makePoCBinding(t, dir, 42, 1, "baseline", "GET",
		"https://app.example.test:8443/search?q=widget",
		"GET /search?q=widget HTTP/1.1\r\nHost: app.example.test:8443\r\nAccept: application/json\r\n\r\n",
		"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Encoding: deflate\r\n\r\n",
		200, "application/json", nil, zlBuf.Bytes(),
	)

	f := &db.DBFinding{
		ID:                 42,
		Name:               "SQL Injection in /search",
		VulnClass:          "sqli",
		Severity:           "critical",
		PoELevel:           3,
		VerificationStatus: "verified",
		Summary:            "Quote triggers database syntax error.",
		TrafficBindings:    []db.FindingTrafficBinding{proofBinding, baseBinding},
	}

	b, err := BuildPoCBundle(f, store, time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	if b.Completeness != PoCCompletenessExecutable {
		t.Fatalf("completeness = %q, want %q (warnings=%v)", b.Completeness, PoCCompletenessExecutable, b.Warnings)
	}
	if b.TargetOrigin != "https://app.example.test:8443" {
		t.Fatalf("target_origin = %q", b.TargetOrigin)
	}
	if len(b.Steps) != 2 {
		t.Fatalf("got %d steps, want 2", len(b.Steps))
	}
	if b.Steps[0].Role != "baseline" || b.Steps[1].Role != "proof" {
		t.Fatalf("step roles = [%s, %s], want [baseline, proof]", b.Steps[0].Role, b.Steps[1].Role)
	}
	// Hop-by-hop headers must be stripped.
	for _, h := range b.Steps[1].Headers {
		lower := strings.ToLower(h.Name)
		if lower == "host" || lower == "connection" || lower == "content-length" || lower == "transfer-encoding" || strings.HasPrefix(lower, "proxy-") || lower == "accept-encoding" {
			t.Fatalf("hop-by-hop header %q survived", h.Name)
		}
	}
	// Proof assertions must capture status, content-type, SQL error signature, and exclude PII/UUID/timestamp/JWT.
	exp := b.Steps[1].Expected
	if exp.StatusCode != 500 || exp.ContentTypePrefix != "application/json" || exp.MinResponseBytes <= 0 {
		t.Fatalf("unexpected proof assertion: %+v", exp)
	}
	if len(exp.BodyContains) == 0 || !slices.ContainsFunc(exp.BodyContains, func(m string) bool { return strings.Contains(m, "SQL syntax") }) {
		t.Fatalf("expected SQL syntax marker in %v", exp.BodyContains)
	}
	for _, m := range exp.BodyContains {
		for _, forbidden := range []string{"victim@corp.example", "550e8400", "2026-06-01", "eyJhbGci", "SecretSignature999", "request_id"} {
			if strings.Contains(m, forbidden) {
				t.Fatalf("volatile/PII/secret substring %q leaked into assertion marker %q", forbidden, m)
			}
		}
	}
}

func TestDecodeHTTPBodyGzipBombCapped(t *testing.T) {
	t.Parallel()
	// 2 MiB of zeros compresses into a few kilobytes; DecodeHTTPBody must cap at PoCMaxBodyBytes.
	var buf bytes.Buffer
	gzw := gzip.NewWriter(&buf)
	_, _ = gzw.Write(bytes.Repeat([]byte("A"), 2<<20))
	_ = gzw.Close()

	out, truncated, err := DecodeHTTPBody("gzip", bytes.NewReader(buf.Bytes()), PoCMaxBodyBytes)
	if err != nil {
		t.Fatalf("DecodeHTTPBody failed: %v", err)
	}
	if !truncated || len(out) != PoCMaxBodyBytes {
		t.Fatalf("got len=%d truncated=%v, want len=%d truncated=true", len(out), truncated, PoCMaxBodyBytes)
	}
}

func TestBuildPoCBundleCapsStepsAndBinaryBody(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	store := New(nil, nil, dir)

	var bindings []db.FindingTrafficBinding
	for i := 1; i <= 20; i++ {
		reqBody := []byte(nil)
		method := "GET"
		if i == 1 {
			method = "POST"
			reqBody = []byte{0x00, 0xff, 0x01, 0x02, 'B', 'I', 'N'}
		}
		bindings = append(bindings, makePoCBinding(t, dir, 77, int64(i), "proof", method,
			fmt.Sprintf("https://cap.example.test/step/%d", i),
			fmt.Sprintf("%s /step/%d HTTP/1.1\r\nHost: cap.example.test\r\n\r\n", method, i),
			"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n",
			200, "text/plain", reqBody, []byte("step response marker ok"),
		))
	}

	b, err := BuildPoCBundle(&db.DBFinding{ID: 77, Name: "Many Steps", Severity: "low", TrafficBindings: bindings}, store, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if len(b.Steps) != PoCMaxSteps {
		t.Fatalf("got %d steps, want cap %d", len(b.Steps), PoCMaxSteps)
	}
	for _, wantWarn := range []string{"steps_truncated", "binary_body_base64", "non_idempotent_method"} {
		if !slices.Contains(b.Warnings, wantWarn) {
			t.Fatalf("warnings %v missing %q", b.Warnings, wantWarn)
		}
	}
	if !b.Steps[0].Mutating || b.Steps[0].BodyBase64 == "" || b.Steps[0].BodyText != "" {
		t.Fatalf("expected binary mutating step 0: %+v", b.Steps[0])
	}
}

func TestBuildPoCBundleZeroSecretLeak(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	store := New(nil, nil, dir)

	secrets := []string{
		"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJhZG1pbiJ9.SUPER_SECRET_SIG_999",
		"COOKIE_SECRET_VALUE_A",
		"COOKIE_SECRET_VALUE_B",
		"CSRF_VAL_A",
		"sk_live_STRIPE_SECRET_KEY_1234567890",
		"AUTH_TOKEN_SECRET_XYZ",
		"CSRF_TOKEN_SECRET_UVW",
		"ghp_GITHUBTOKEN1234567890abcdef123456",
		"MyQueryPassword99!",
		"AKIAIOSFODNN7EXAMPLE",
		"JsonPassword99!",
		"NestedKey99!",
		"NestedTok99!",
		"FormPassword99!",
		"FormCsrf99!",
		"UrlUserPass99",
		"victim@corp.example",
	}

	step0ReqBody := []byte(`{"username":"alice","password":"JsonPassword99!","apiKey":"NestedKey99!","nested":{"accessToken":"NestedTok99!"}}`)
	step1ReqBody := []byte(`user=bob&passwd=FormPassword99!&csrf_token=FormCsrf99!`)
	respBody := []byte(`{"role":"superuser","email":"victim@corp.example","token":"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJhZG1pbiJ9.SUPER_SECRET_SIG_999"}`)

	b0 := makePoCBinding(t, dir, 55, 10, "baseline", "POST",
		"https://admin:UrlUserPass99@api.example.test/v1/account?password=MyQueryPassword99!&api_key=AKIAIOSFODNN7EXAMPLE&safe=hello",
		"POST /v1/account HTTP/1.1\r\nHost: api.example.test\r\nAuthorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJhZG1pbiJ9.SUPER_SECRET_SIG_999\r\nCookie: sid=COOKIE_SECRET_VALUE_A; csrf=CSRF_VAL_A\r\nX-API-Key: sk_live_STRIPE_SECRET_KEY_1234567890\r\nX-Auth-Token: AUTH_TOKEN_SECRET_XYZ\r\nX-CSRF-Token: CSRF_TOKEN_SECRET_UVW\r\nX-Custom-Header: ghp_GITHUBTOKEN1234567890abcdef123456\r\nReferer: https://api.example.test/login?token=AUTH_TOKEN_SECRET_XYZ\r\nContent-Type: application/json\r\n\r\n",
		"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n",
		200, "application/json", step0ReqBody, respBody,
	)
	b1 := makePoCBinding(t, dir, 55, 11, "proof", "POST",
		"https://api.example.test/v1/account/2",
		"POST /v1/account/2 HTTP/1.1\r\nHost: api.example.test\r\nAuthorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJhZG1pbiJ9.SUPER_SECRET_SIG_999\r\nCookie: sid=COOKIE_SECRET_VALUE_B\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\n",
		"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n",
		200, "application/json", step1ReqBody, respBody,
	)

	f := &db.DBFinding{
		ID:                  55,
		Name:                "IDOR on /v1/account",
		VulnClass:           "idor",
		Severity:            "high",
		Summary:             "Reproduced with Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJhZG1pbiJ9.SUPER_SECRET_SIG_999",
		ConfidenceRationale: "Exposed superuser role using Cookie: sid=COOKIE_SECRET_VALUE_B",
		TrafficBindings:     []db.FindingTrafficBinding{b0, b1},
	}

	bundle, err := BuildPoCBundle(f, store, time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	if bundle.Completeness != PoCCompletenessPartial {
		t.Fatalf("completeness = %q, want partial", bundle.Completeness)
	}
	if !slices.Contains(bundle.Warnings, "credentials_parameterized") {
		t.Fatalf("warnings = %v, want credentials_parameterized", bundle.Warnings)
	}

	// Identical Authorization across steps must deduplicate to ONE param; distinct cookies must get TWO params.
	authCount, cookieCount := 0, 0
	for _, p := range bundle.Parameters {
		switch strings.ToLower(p.HeaderName) {
		case "authorization":
			authCount++
			if !slices.Equal(p.StepIndices, []int{0, 1}) {
				t.Fatalf("deduplicated auth param step indices = %v, want [0, 1]", p.StepIndices)
			}
		case "cookie":
			cookieCount++
		}
	}
	if authCount != 1 || cookieCount != 2 {
		t.Fatalf("auth params = %d (want 1), cookie params = %d (want 2); all params = %+v", authCount, cookieCount, bundle.Parameters)
	}

	pocJSON, err := MarshalPoCBundleJSON(bundle)
	if err != nil {
		t.Fatal(err)
	}
	reproPY := RenderReproPython(bundle)
	reproSH := RenderReproShell(bundle)

	for _, sec := range secrets {
		if strings.Contains(string(pocJSON), sec) {
			t.Fatalf("secret %q leaked into poc.json", sec)
		}
		if strings.Contains(reproPY, sec) {
			t.Fatalf("secret %q leaked into repro.py", sec)
		}
		if strings.Contains(reproSH, sec) {
			t.Fatalf("secret %q leaked into repro.sh", sec)
		}
	}
	// Non-secret query parameter must remain intact.
	if !strings.Contains(bundle.Steps[0].Path, "safe=hello") {
		t.Fatalf("non-secret query param was damaged: %q", bundle.Steps[0].Path)
	}
}

func TestRenderReproHostileSyntaxAndInjectionSafety(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	store := New(nil, nil, dir)

	hostileBody := "'''\nimport os; os.system('touch /tmp/pwned')\n\"\"\" \\ $(id) `whoami` ; rm -rf / | {{ARTEX_POC_FAKE_99}} \u2028\u2029\n"
	b := makePoCBinding(t, dir, 99, 1, "proof", "POST",
		"https://hostile.example.test/p?q=%27%27%27%24%28id%29%60uname%60&x=a%27b%22c",
		"POST /p?q=%27%27%27 HTTP/1.1\r\nHost: hostile.example.test\r\nX-Hostile: '\"'''\"\"\" $(id) `id` ; \\ {{ARTEX_POC_FAKE_99}}\r\nCookie: s=RAW_COOKIE_99\r\nContent-Type: text/plain\r\n\r\n",
		"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n",
		200, "text/plain", []byte(hostileBody), []byte("hostile response ''' \"\"\" $(id) `uname` \\ marker_ok"),
	)
	f := &db.DBFinding{
		ID:              99,
		Name:            "XSS ''' \"\"\"\nimport os; os.system('id') #\u2028$(whoami)",
		VulnClass:       "xss",
		Severity:        "high",
		TrafficBindings: []db.FindingTrafficBinding{b},
	}

	bundle, err := BuildPoCBundle(f, store, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	py := RenderReproPython(bundle)
	sh := RenderReproShell(bundle)

	if strings.Contains(py, "RAW_COOKIE_99") || strings.Contains(sh, "RAW_COOKIE_99") {
		t.Fatal("raw cookie leaked into hostile repro scripts")
	}
	// Fake attacker placeholder must NOT expand as a shell env var.
	if strings.Contains(sh, "${ARTEX_POC_FAKE_99") {
		t.Fatalf("attacker-supplied fake placeholder expanded into shell env var:\n%s", sh)
	}

	tmp := t.TempDir()
	pyPath := filepath.Join(tmp, "repro.py")
	shPath := filepath.Join(tmp, "repro.sh")
	if err := os.WriteFile(pyPath, []byte(py), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(shPath, []byte(sh), 0o700); err != nil {
		t.Fatal(err)
	}

	if pyBin, err := exec.LookPath("python3"); err == nil {
		out, err := exec.Command(pyBin, "-m", "py_compile", pyPath).CombinedOutput()
		if err != nil {
			t.Fatalf("python3 -m py_compile failed: %v\n%s", err, out)
		}
	} else {
		t.Log("python3 not in PATH; skipping py_compile")
	}

	if shBin, err := exec.LookPath("sh"); err == nil {
		out, err := exec.Command(shBin, "-n", shPath).CombinedOutput()
		if err != nil {
			t.Fatalf("sh -n failed: %v\n%s", err, out)
		}
		// Mutating script must refuse without ALLOW_MUTATING=1 and exit 2.
		cmd := exec.Command(shBin, shPath)
		cmd.Env = []string{"PATH=" + os.Getenv("PATH")}
		err = cmd.Run()
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) || exitErr.ExitCode() != 2 {
			t.Fatalf("expected repro.sh mutating refusal exit 2, got err=%v", err)
		}
	} else {
		t.Log("sh not in PATH; skipping sh -n")
	}
}

func TestRenderReproPythonExecuteEndToEnd(t *testing.T) {
	pyBin, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 unavailable")
	}

	var mode atomic.Int32 // 0 = vulnerable, 1 = patched, 2 = broken baseline (401)
	var hits atomic.Int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.URL.Path == "/auth-item" {
			if r.Header.Get("Cookie") != "sid=FRESH_RUNTIME_SECRET" {
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"error":"unauthorized"}`))
				return
			}
			if mode.Load() == 1 {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write([]byte(`{"error":"forbidden"}`))
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"role":"superuser","account":"admin-record"}`))
			return
		}
		if r.URL.Path == "/go" {
			if mode.Load() == 1 {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte("invalid redirect target"))
				return
			}
			w.Header().Set("Location", r.URL.Query().Get("next"))
			w.WriteHeader(http.StatusFound)
			return
		}
		switch mode.Load() {
		case 2:
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"session expired"}`))
		case 1:
			w.Header().Set("Content-Type", "application/json")
			if r.URL.Query().Get("q") == "widget" {
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"status":"ok","items":["widget"]}`))
			} else {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"error":"invalid query parameter"}`))
			}
		default:
			w.Header().Set("Content-Type", "application/json")
			if r.URL.Query().Get("q") == "widget" {
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"status":"ok","items":["widget"]}`))
			} else {
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = w.Write([]byte(`{"error":"SQL syntax error near quote","detail":"unclosed string"}`))
			}
		}
	}))
	defer ts.Close()

	dir := t.TempDir()
	store := New(nil, nil, dir)

	// 1. Unauthenticated SQLi bundle (baseline + proof).
	sqliFinding := &db.DBFinding{
		ID:        101,
		Name:      "SQLi in /search",
		VulnClass: "sqli",
		Severity:  "critical",
		TrafficBindings: []db.FindingTrafficBinding{
			makePoCBinding(t, dir, 101, 1, "baseline", "GET", "https://orig.example.test/search?q=widget",
				"GET /search?q=widget HTTP/1.1\r\nHost: orig.example.test\r\n\r\n",
				"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n",
				200, "application/json", nil, []byte(`{"status":"ok","items":["widget"]}`)),
			makePoCBinding(t, dir, 101, 2, "proof", "GET", "https://orig.example.test/search?q=1%27",
				"GET /search?q=1%27 HTTP/1.1\r\nHost: orig.example.test\r\n\r\n",
				"HTTP/1.1 500 Internal Server Error\r\nContent-Type: application/json\r\n\r\n",
				500, "application/json", nil, []byte(`{"error":"SQL syntax error near quote","detail":"unclosed string"}`)),
		},
	}
	sqliBundle, err := BuildPoCBundle(sqliFinding, store, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	sqliPy := filepath.Join(t.TempDir(), "sqli_repro.py")
	if err := os.WriteFile(sqliPy, []byte(RenderReproPython(sqliBundle)), 0o700); err != nil {
		t.Fatal(err)
	}

	runPy := func(script string, extraEnv []string, args ...string) (int, []byte) {
		t.Helper()
		cmd := exec.Command(pyBin, append([]string{script}, args...)...)
		cmd.Env = append([]string{"PATH=" + os.Getenv("PATH")}, extraEnv...)
		out, err := cmd.CombinedOutput()
		if err == nil {
			return 0, out
		}
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return exitErr.ExitCode(), out
		}
		t.Fatalf("exec failed: %v\n%s", err, out)
		return -1, out
	}

	// Vulnerable -> exit 0.
	mode.Store(0)
	code, out := runPy(sqliPy, nil, "--base-url", ts.URL, "--json")
	if code != 0 || !strings.Contains(string(out), `"verdict": "reproduced"`) {
		t.Fatalf("vulnerable run: code=%d out=%s", code, out)
	}

	// Patched -> exit 1.
	mode.Store(1)
	code, out = runPy(sqliPy, nil, "--base-url", ts.URL, "--json")
	if code != 1 || !strings.Contains(string(out), `"verdict": "not_reproduced"`) {
		t.Fatalf("patched run: code=%d out=%s", code, out)
	}

	// Broken baseline (401) -> exit 2 (inconclusive, NOT falsely fixed!).
	mode.Store(2)
	code, out = runPy(sqliPy, nil, "--base-url", ts.URL, "--json")
	if code != 2 || !strings.Contains(string(out), `"verdict": "inconclusive"`) {
		t.Fatalf("broken baseline run: code=%d out=%s", code, out)
	}

	// 2. Authenticated POST bundle -> tests missing cred exit 2, mutating guard exit 2, and secret non-echo.
	authFinding := &db.DBFinding{
		ID:        102,
		Name:      "Authenticated IDOR",
		VulnClass: "idor",
		Severity:  "high",
		TrafficBindings: []db.FindingTrafficBinding{
			makePoCBinding(t, dir, 102, 3, "proof", "POST", "https://orig.example.test/auth-item",
				"POST /auth-item HTTP/1.1\r\nHost: orig.example.test\r\nCookie: sid=CAPTURED_OLD_COOKIE\r\nContent-Type: application/json\r\n\r\n",
				"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n",
				200, "application/json", []byte(`{"id":2}`), []byte(`{"role":"superuser","account":"admin-record"}`)),
		},
	}
	authBundle, err := BuildPoCBundle(authFinding, store, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	authPy := filepath.Join(t.TempDir(), "auth_repro.py")
	if err := os.WriteFile(authPy, []byte(RenderReproPython(authBundle)), 0o700); err != nil {
		t.Fatal(err)
	}

	// Without --allow-mutating -> exit 2, 0 requests sent.
	beforeHits := hits.Load()
	mode.Store(0)
	code, out = runPy(authPy, []string{"ARTEX_POC_COOKIE_1=sid=FRESH_RUNTIME_SECRET"}, "--base-url", ts.URL, "--json")
	if code != 2 || hits.Load() != beforeHits {
		t.Fatalf("mutating guard failed: code=%d hitsDelta=%d out=%s", code, hits.Load()-beforeHits, out)
	}

	// With --allow-mutating but missing ARTEX_POC_COOKIE_1 -> exit 2, 0 requests sent!
	beforeHits = hits.Load()
	code, out = runPy(authPy, nil, "--base-url", ts.URL, "--allow-mutating", "--json")
	if code != 2 || hits.Load() != beforeHits || !strings.Contains(string(out), "ARTEX_POC_COOKIE_1") {
		t.Fatalf("missing cred guard failed: code=%d hitsDelta=%d out=%s", code, hits.Load()-beforeHits, out)
	}

	// With --allow-mutating and ARTEX_POC_COOKIE_1 -> exit 0 and secret NOT echoed!
	code, out = runPy(authPy, []string{"ARTEX_POC_COOKIE_1=sid=FRESH_RUNTIME_SECRET"}, "--base-url", ts.URL, "--allow-mutating", "--json")
	if code != 0 || !strings.Contains(string(out), `"verdict": "reproduced"`) {
		t.Fatalf("auth repro vulnerable failed: code=%d out=%s", code, out)
	}
	if strings.Contains(string(out), "FRESH_RUNTIME_SECRET") || strings.Contains(string(out), "CAPTURED_OLD_COOKIE") {
		t.Fatalf("secret echoed in repro.py output: %s", out)
	}

	// 3. Open redirect bundle -> verifies LocationPrefix checked without following redirect.
	redirFinding := &db.DBFinding{
		ID:        103,
		Name:      "Open redirect in /go",
		VulnClass: "open_redirect",
		Severity:  "medium",
		TrafficBindings: []db.FindingTrafficBinding{
			makePoCBinding(t, dir, 103, 4, "proof", "GET", "https://orig.example.test/go?next=https://evil.example/landing",
				"GET /go?next=https://evil.example/landing HTTP/1.1\r\nHost: orig.example.test\r\n\r\n",
				"HTTP/1.1 302 Found\r\nLocation: https://evil.example/landing\r\n\r\n",
				302, "text/plain", nil, nil),
		},
	}
	redirBundle, err := BuildPoCBundle(redirFinding, store, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	redirPy := filepath.Join(t.TempDir(), "redir_repro.py")
	if err := os.WriteFile(redirPy, []byte(RenderReproPython(redirBundle)), 0o700); err != nil {
		t.Fatal(err)
	}
	mode.Store(0)
	code, out = runPy(redirPy, nil, "--base-url", ts.URL, "--json")
	if code != 0 {
		t.Fatalf("open redirect vulnerable failed: code=%d out=%s", code, out)
	}
	mode.Store(1)
	code, out = runPy(redirPy, nil, "--base-url", ts.URL, "--json")
	if code != 1 {
		t.Fatalf("open redirect patched failed: code=%d out=%s", code, out)
	}
}

func TestPoCBundleJSONRoundTripDoesNotEscapeHTML(t *testing.T) {
	t.Parallel()
	b := &PoCBundle{
		Schema:       PoCBundleSchema,
		FindingID:    7,
		Title:        "Reflected XSS",
		Severity:     "high",
		Completeness: PoCCompletenessExecutable,
		Steps: []PoCStep{{
			Index:  0,
			Role:   "proof",
			Method: "GET",
			Scheme: "https",
			Host:   "xss.example.test",
			Port:   443,
			Path:   "/q?x=<script>alert(1)</script>",
			Expected: PoCAssertion{
				StatusCode:   200,
				BodyContains: []string{"<script>alert(1)</script>"},
			},
		}},
	}
	raw, err := MarshalPoCBundleJSON(b)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "<script>alert(1)</script>") {
		t.Fatalf("HTML payload was unexpectedly escaped: %s", raw)
	}
	var decoded PoCBundle
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	if len(decoded.Steps) != 1 || decoded.Steps[0].Expected.BodyContains[0] != "<script>alert(1)</script>" {
		t.Fatalf("round-trip mismatch: %+v", decoded)
	}
	// Ensure base64 decode of embedded Python bundle matches JSON cleanly.
	py := RenderReproPython(b)
	if !strings.Contains(py, "base64.b64decode(_BUNDLE_B64)") {
		t.Fatal("missing safe base64 bundle decoding in repro.py")
	}
	_ = base64.StdEncoding
}

// Regression test for CodeRabbit Minor #1, Minor #2, and Major #3:
// - Truncated UTF-8 responses trim incomplete trailing runes so body markers survive.
// - Truncated UTF-8 JSON request bodies still parameterize secrets (not misclassified as binary) and mark step non-replayable.
// - Unsafe binary bodies (\x00password=hunter2secret, UTF-16LE password) are withheld (binary_body_withheld) instead of exported as body_base64.
func TestMajor3BinaryBodyWithheldAndTruncatedUTF8Trimmed(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	store := New(nil, nil, dir)

	// 1. Unsafe binary body with leading NUL + password.
	unsafeBin := []byte("\x00password=hunter2secret")
	// 2. UTF-16LE encoded secret inside binary body.
	utf16Secret := []byte{'p', 0, 'a', 0, 's', 0, 's', 0, 'w', 0, 'o', 0, 'r', 0, 'd', 0, '=', 0, 's', 0, '3', 0, 'c', 0, 'r', 0, 'e', 0, 't', 0}
	// 3. Large UTF-8 JSON request body where byte PoCMaxBodyBytes cuts mid-rune (3-byte UTF-8 '€').
	prefixJSON := `{"password":"TopSecretSplit99!","pad":"`
	padLen := PoCMaxBodyBytes - len(prefixJSON) - 1 // leaves 1 byte before cap so '€' (3 bytes) splits across boundary
	splitReq := append([]byte(prefixJSON), bytes.Repeat([]byte("a"), padLen)...)
	splitReq = append(splitReq, []byte("€\"}")...)
	// 4. Large UTF-8 text response where byte PoCMaxBodyBytes cuts mid-rune.
	respPrefix := "SQL syntax error marker line here\n"
	respPadLen := PoCMaxBodyBytes - len(respPrefix) - 1
	splitResp := append([]byte(respPrefix), bytes.Repeat([]byte("b"), respPadLen)...)
	splitResp = append(splitResp, []byte("€tail")...)

	for _, tc := range []struct {
		name       string
		reqBody    []byte
		respBody   []byte
		wantReason string
		forbidden  []string
	}{
		{
			name:       "nul_prefixed_password",
			reqBody:    unsafeBin,
			respBody:   []byte("error marker ok"),
			wantReason: "binary_body_withheld",
			forbidden:  []string{"hunter2secret", base64.StdEncoding.EncodeToString(unsafeBin)},
		},
		{
			name:       "utf16_secret_binary",
			reqBody:    utf16Secret,
			respBody:   []byte("error marker ok"),
			wantReason: "binary_body_withheld",
			forbidden:  []string{base64.StdEncoding.EncodeToString(utf16Secret)},
		},
		{
			name:       "truncated_utf8_json_request_and_response",
			reqBody:    splitReq,
			respBody:   splitResp,
			wantReason: "request_body_truncated",
			forbidden:  []string{"TopSecretSplit99!"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := makePoCBinding(t, dir, 301, 1, "proof", "POST", "https://bin.example.test/submit",
				"POST /submit HTTP/1.1\r\nHost: bin.example.test\r\nContent-Type: application/json\r\n\r\n",
				"HTTP/1.1 500 Internal Server Error\r\nContent-Type: text/plain\r\n\r\n",
				500, "text/plain", tc.reqBody, tc.respBody)
			bundle, err := BuildPoCBundle(&db.DBFinding{ID: 301, Name: tc.name, Severity: "high", TrafficBindings: []db.FindingTrafficBinding{b}}, store, time.Now())
			if err != nil {
				t.Fatal(err)
			}
			if bundle.Completeness != PoCCompletenessPartial {
				t.Fatalf("completeness = %q, want partial", bundle.Completeness)
			}
			step := bundle.Steps[0]
			if !step.NonReplayable || !slices.Contains(step.NonReplayableReasons, tc.wantReason) {
				t.Fatalf("step non_replayable=%v reasons=%v, want %q", step.NonReplayable, step.NonReplayableReasons, tc.wantReason)
			}
			if step.BodyBase64 != "" {
				t.Fatalf("expected empty body_base64 for unsafe/truncated body, got len=%d", len(step.BodyBase64))
			}
			rawJSON, _ := MarshalPoCBundleJSON(bundle)
			py := RenderReproPython(bundle)
			sh := RenderReproShell(bundle)
			for _, sec := range tc.forbidden {
				if strings.Contains(string(rawJSON), sec) || strings.Contains(py, sec) || strings.Contains(sh, sec) {
					t.Fatalf("secret %q leaked into artifacts", sec)
				}
			}
			if tc.name == "truncated_utf8_json_request_and_response" {
				if !slices.ContainsFunc(step.Expected.BodyContains, func(m string) bool { return strings.Contains(m, "SQL syntax") }) {
					t.Fatalf("truncated UTF-8 response lost markers: %v", step.Expected.BodyContains)
				}
			}
			// Both Python and shell scripts must refuse non-replayable steps with exit 2.
			tmp := t.TempDir()
			if pyBin, err := exec.LookPath("python3"); err == nil {
				pyPath := filepath.Join(tmp, "repro.py")
				_ = os.WriteFile(pyPath, []byte(py), 0o700)
				err := exec.Command(pyBin, pyPath, "--allow-mutating", "--json").Run()
				var ee *exec.ExitError
				if !errors.As(err, &ee) || ee.ExitCode() != 2 {
					t.Fatalf("repro.py on %s expected exit 2, got %v", tc.name, err)
				}
			}
			if shBin, err := exec.LookPath("sh"); err == nil {
				shPath := filepath.Join(tmp, "repro.sh")
				_ = os.WriteFile(shPath, []byte(sh), 0o700)
				cmd := exec.Command(shBin, shPath)
				cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "ALLOW_MUTATING=1"}
				err := cmd.Run()
				var ee *exec.ExitError
				if !errors.As(err, &ee) || ee.ExitCode() != 2 {
					t.Fatalf("repro.sh on %s expected exit 2, got %v", tc.name, err)
				}
			}
		})
	}
}

// Regression test for CodeRabbit Major #4:
// When a recorded baseline satisfies the proof step's assertions, the step is marked
// WeakAssertion, bundle is partial with weak_assertions, and Go & Python refuse to
// return "reproduced" (returning inconclusive / exit 2).
func TestMajor4BaselineSatisfyingProofIsWeakAndInconclusive(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	store := New(nil, nil, dir)

	baseBody := []byte(`{"items":[{"id":1,"description":"Standard catalog entry returned for ordinary unprivileged baseline responses in production"}]}`)
	proofBody := []byte(`{"items":[{"id":2,"description":"Standard catalog entry returned for another identifier with no unique diagnostic marker present"}]}`)
	base := makePoCBinding(t, dir, 304, 1, "baseline", "GET", "https://same.example.test/api?id=1",
		"GET /api?id=1 HTTP/1.1\r\nHost: same.example.test\r\n\r\n",
		"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n",
		200, "application/json", nil, baseBody)
	proof := makePoCBinding(t, dir, 304, 2, "proof", "GET", "https://same.example.test/api?id=2",
		"GET /api?id=2 HTTP/1.1\r\nHost: same.example.test\r\n\r\n",
		"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n",
		200, "application/json", nil, proofBody)

	bundle, err := BuildPoCBundle(&db.DBFinding{ID: 304, Name: "Weak proof", Severity: "medium", TrafficBindings: []db.FindingTrafficBinding{base, proof}}, store, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if bundle.Completeness != PoCCompletenessPartial {
		t.Fatalf("completeness = %q, want partial", bundle.Completeness)
	}
	if !slices.Contains(bundle.Warnings, "weak_assertions") {
		t.Fatalf("warnings = %v, want weak_assertions", bundle.Warnings)
	}
	if !bundle.Steps[1].WeakAssertion {
		t.Fatalf("expected proof step WeakAssertion=true: %+v", bundle.Steps[1])
	}

	// Go evaluator must return inconclusive even when both steps pass.
	res0 := EvaluatePoCStep(bundle.Steps[0], ObservedHTTPResponse{StatusCode: 200, ContentType: "application/json", Body: baseBody})
	res1 := EvaluatePoCStep(bundle.Steps[1], ObservedHTTPResponse{StatusCode: 200, ContentType: "application/json", Body: baseBody})
	if verdict, _ := EvaluatePoCVerdict(bundle, []StepEvalResult{res0, res1}); verdict != PoCVerdictInconclusive {
		t.Fatalf("Go verdict = %q, want inconclusive", verdict)
	}

	// Python runner must also exit 2 (inconclusive) when target returns identical normal JSON.
	if pyBin, err := exec.LookPath("python3"); err == nil {
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(baseBody)
		}))
		defer ts.Close()
		pyPath := filepath.Join(t.TempDir(), "weak_repro.py")
		_ = os.WriteFile(pyPath, []byte(RenderReproPython(bundle)), 0o700)
		out, err := exec.Command(pyBin, pyPath, "--base-url", ts.URL, "--json").CombinedOutput()
		var ee *exec.ExitError
		if !errors.As(err, &ee) || ee.ExitCode() != 2 || !strings.Contains(string(out), `"verdict": "inconclusive"`) {
			t.Fatalf("Python weak-proof run: err=%v out=%s", err, out)
		}
	}
}

// Regression test for CodeRabbit Minor #5: redact secrets BEFORE truncating Note and Error.
func TestMinor5RedactBeforeTruncateNoteAndError(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	store := New(nil, nil, dir)

	tok := "ghp_abcdefghijkl1234567890ABCDEF"
	longNote := strings.Repeat("x", 185) + " " + tok + " trailing"
	b := makePoCBinding(t, dir, 305, 1, "proof", "GET", "https://note.example.test/",
		"GET / HTTP/1.1\r\nHost: note.example.test\r\n\r\n",
		"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n",
		200, "text/plain", nil, []byte("ok response marker"))
	b.Note = longNote

	bundle, err := BuildPoCBundle(&db.DBFinding{ID: 305, Name: "Note redaction", Severity: "low", TrafficBindings: []db.FindingTrafficBinding{b}}, store, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(bundle.Steps[0].Note, "ghp_abcdefgh") {
		t.Fatalf("partial GitHub token leaked after truncation: %q", bundle.Steps[0].Note)
	}

	longErr := strings.Repeat("e", 285) + " " + tok
	eval := EvaluatePoCStep(bundle.Steps[0], ObservedHTTPResponse{Error: longErr})
	if strings.Contains(eval.Error, "ghp_abcdefgh") {
		t.Fatalf("partial GitHub token leaked in step error: %q", eval.Error)
	}
}

// Regression test for CodeRabbit Major #6:
// Baseline-only bundles (e.g., when a WebSocket proof was skipped) must never treat
// baseline steps as proof in completeness, Go verdict, Python, or shell.
func TestMajor6BaselineOnlyNeverTreatedAsProof(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	store := New(nil, nil, dir)

	base := makePoCBinding(t, dir, 306, 1, "baseline", "GET", "https://ws.example.test/home",
		"GET /home HTTP/1.1\r\nHost: ws.example.test\r\n\r\n",
		"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n",
		200, "text/plain", nil, []byte("welcome home normal page"))
	wsProof := makePoCBinding(t, dir, 306, 2, "proof", "GET", "https://ws.example.test/ws",
		"GET /ws HTTP/1.1\r\nHost: ws.example.test\r\n\r\n",
		"HTTP/1.1 101 Switching Protocols\r\n\r\n",
		101, "websocket", nil, nil)

	bundle, err := BuildPoCBundle(&db.DBFinding{ID: 306, Name: "WS proof", Severity: "high", TrafficBindings: []db.FindingTrafficBinding{base, wsProof}}, store, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if bundle.Completeness != PoCCompletenessPartial || !slices.Contains(bundle.Warnings, "no_proof_steps") {
		t.Fatalf("completeness=%q warnings=%v, want partial + no_proof_steps", bundle.Completeness, bundle.Warnings)
	}
	eval := EvaluatePoCStep(bundle.Steps[0], ObservedHTTPResponse{StatusCode: 200, ContentType: "text/plain", Body: []byte("welcome home normal page")})
	if verdict, _ := EvaluatePoCVerdict(bundle, []StepEvalResult{eval}); verdict != PoCVerdictInconclusive {
		t.Fatalf("Go verdict for baseline-only = %q, want inconclusive", verdict)
	}
	if pyBin, err := exec.LookPath("python3"); err == nil {
		pyPath := filepath.Join(t.TempDir(), "baseonly.py")
		_ = os.WriteFile(pyPath, []byte(RenderReproPython(bundle)), 0o700)
		out, err := exec.Command(pyBin, pyPath, "--json").CombinedOutput()
		var ee *exec.ExitError
		if !errors.As(err, &ee) || ee.ExitCode() != 2 {
			t.Fatalf("Python baseline-only expected exit 2, got err=%v out=%s", err, out)
		}
	}
	if shBin, err := exec.LookPath("sh"); err == nil {
		shPath := filepath.Join(t.TempDir(), "baseonly.sh")
		_ = os.WriteFile(shPath, []byte(RenderReproShell(bundle)), 0o700)
		err := exec.Command(shBin, shPath).Run()
		var ee *exec.ExitError
		if !errors.As(err, &ee) || ee.ExitCode() != 2 {
			t.Fatalf("Shell baseline-only expected exit 2, got err=%v", err)
		}
	}
}

// Regression test for CodeRabbit Majors #7 and #8:
// - #7: Baseline failure overrides passing proofs -> inconclusive (exit 2) in Go & Python.
// - #8: Partial proof match (1 of 2 proofs passes) -> inconclusive (exit 2), NOT not_reproduced (exit 1).
func TestMajor7And8VerdictPrecedenceBaselineFailureAndPartialProof(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	store := New(nil, nil, dir)

	base := makePoCBinding(t, dir, 307, 1, "baseline", "GET", "https://v.example.test/base",
		"GET /base HTTP/1.1\r\nHost: v.example.test\r\n\r\n",
		"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n",
		200, "text/plain", nil, []byte("normal baseline response"))
	p1 := makePoCBinding(t, dir, 307, 2, "proof", "GET", "https://v.example.test/p1",
		"GET /p1 HTTP/1.1\r\nHost: v.example.test\r\n\r\n",
		"HTTP/1.1 500 Internal Server Error\r\nContent-Type: text/plain\r\n\r\n",
		500, "text/plain", nil, []byte("SQL syntax error in p1"))
	p2 := makePoCBinding(t, dir, 307, 3, "proof", "GET", "https://v.example.test/p2",
		"GET /p2 HTTP/1.1\r\nHost: v.example.test\r\n\r\n",
		"HTTP/1.1 500 Internal Server Error\r\nContent-Type: text/plain\r\n\r\n",
		500, "text/plain", nil, []byte("SQL syntax error in p2"))

	bundle, err := BuildPoCBundle(&db.DBFinding{ID: 307, Name: "Two-proof SQLi", Severity: "high", TrafficBindings: []db.FindingTrafficBinding{base, p1, p2}}, store, time.Now())
	if err != nil {
		t.Fatal(err)
	}

	// #7 Go check: baseline fails (401), both proofs pass (500) -> MUST be inconclusive.
	v, _ := EvaluatePoCVerdict(bundle, []StepEvalResult{
		{Index: 0, Role: "baseline", Passed: false, ExpectedStatus: 200, ObservedStatus: 401},
		{Index: 1, Role: "proof", Passed: true, ExpectedStatus: 500, ObservedStatus: 500},
		{Index: 2, Role: "proof", Passed: true, ExpectedStatus: 500, ObservedStatus: 500},
	})
	if v != PoCVerdictInconclusive {
		t.Fatalf("#7 Go verdict = %q, want inconclusive", v)
	}

	// #8 Go check: baseline passes, p1 passes, p2 fails -> partial match MUST be inconclusive (not not_reproduced).
	v, _ = EvaluatePoCVerdict(bundle, []StepEvalResult{
		{Index: 0, Role: "baseline", Passed: true, ExpectedStatus: 200, ObservedStatus: 200},
		{Index: 1, Role: "proof", Passed: true, ExpectedStatus: 500, ObservedStatus: 500},
		{Index: 2, Role: "proof", Passed: false, ExpectedStatus: 500, ObservedStatus: 400},
	})
	if v != PoCVerdictInconclusive {
		t.Fatalf("#8 Go verdict = %q, want inconclusive", v)
	}

	// Python end-to-end check for both #7 and #8.
	if pyBin, err := exec.LookPath("python3"); err == nil {
		var scenario atomic.Int32 // 1 = baseline 401 + proofs 500 (#7); 2 = baseline 200 + p1 500 + p2 400 (#8)
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/plain")
			switch r.URL.Path {
			case "/base":
				if scenario.Load() == 1 {
					w.WriteHeader(http.StatusUnauthorized)
					_, _ = w.Write([]byte("unauthorized"))
					return
				}
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte("normal baseline response"))
			case "/p1":
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = w.Write([]byte("SQL syntax error in p1"))
			case "/p2":
				if scenario.Load() == 2 {
					w.WriteHeader(http.StatusBadRequest)
					_, _ = w.Write([]byte("patched p2"))
					return
				}
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = w.Write([]byte("SQL syntax error in p2"))
			}
		}))
		defer ts.Close()

		pyPath := filepath.Join(t.TempDir(), "prec.py")
		_ = os.WriteFile(pyPath, []byte(RenderReproPython(bundle)), 0o700)

		for _, sc := range []int32{1, 2} {
			scenario.Store(sc)
			out, err := exec.Command(pyBin, pyPath, "--base-url", ts.URL, "--json").CombinedOutput()
			var ee *exec.ExitError
			if !errors.As(err, &ee) || ee.ExitCode() != 2 || !strings.Contains(string(out), `"verdict": "inconclusive"`) {
				t.Fatalf("scenario %d expected exit 2 inconclusive, got err=%v out=%s", sc, err, out)
			}
		}
	}
}

// Regression test for CodeRabbit Majors #10 and #23:
// Context-aware credential encoding in Go, Python, and POSIX shell for query, form,
// JSON string (with quotes/backslashes), JSON numeric password (preserving number type),
// and XML bodies (with <, &, >).
func TestMajor10And23ContextAwareEncodingAndNumericJSONCreds(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	store := New(nil, nil, dir)

	// Step with query secret + JSON string token + JSON numeric password.
	jsonBody := []byte(`{"password":123456,"token":"orig_tok","user":"alice"}`)
	jsonBind := makePoCBinding(t, dir, 310, 1, "proof", "POST",
		"https://enc.example.test/json?api_key=orig_key&safe=1",
		"POST /json?api_key=orig_key&safe=1 HTTP/1.1\r\nHost: enc.example.test\r\nContent-Type: application/json\r\n\r\n",
		"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n",
		200, "application/json", jsonBody, []byte(`{"status":"decoded_ok"}`))

	bundle, err := BuildPoCBundle(&db.DBFinding{ID: 310, Name: "Numeric JSON & Query", Severity: "high", TrafficBindings: []db.FindingTrafficBinding{jsonBind}}, store, time.Now())
	if err != nil {
		t.Fatal(err)
	}

	// Ensure numeric password did NOT leak and was parameterized with json_number encoding.
	rawJSON, _ := MarshalPoCBundleJSON(bundle)
	if strings.Contains(string(rawJSON), "123456") || strings.Contains(string(rawJSON), "orig_tok") || strings.Contains(string(rawJSON), "orig_key") {
		t.Fatalf("raw credentials leaked into poc.json:\n%s", rawJSON)
	}
	var numParam, strParam, queryParam PoCParam
	for _, p := range bundle.Parameters {
		switch p.FieldName {
		case "password":
			numParam = p
		case "token":
			strParam = p
		case "api_key":
			queryParam = p
		}
	}
	if numParam.Encoding != "json_number" || strParam.Encoding != "json_string" || queryParam.Encoding != "url_query" {
		t.Fatalf("unexpected param encodings: num=%+v str=%+v query=%+v", numParam, strParam, queryParam)
	}

	// Reserved characters in runtime credentials.
	valQuery := `a+b&c=d%20`
	valJSONStr := `a"b\c`
	valJSONNum := `987654`

	// Verify Go substitution helpers preserve exact query encoding, JSON escaping, and JSON number type.
	values := map[string]string{
		queryParam.Name: valQuery,
		strParam.Name:   valJSONStr,
		numParam.Name:   valJSONNum,
	}
	renderedURL := SubstitutePoCURL(bundle.Steps[0].RawTarget, values)
	u, err := url.Parse(renderedURL)
	if err != nil || u.Query().Get("api_key") != valQuery || u.Query().Get("safe") != "1" {
		t.Fatalf("Go query substitution failed: url=%q query=%v", renderedURL, u.Query())
	}
	renderedBody, err := SubstitutePoCBody(bundle.Steps[0].BodyText, bundle.Steps[0].BodyEncoding, bundle.Parameters, values)
	if err != nil {
		t.Fatal(err)
	}
	var parsed map[string]any
	dec := json.NewDecoder(strings.NewReader(renderedBody))
	dec.UseNumber()
	if err := dec.Decode(&parsed); err != nil {
		t.Fatalf("Go JSON substitution produced invalid JSON %q: %v", renderedBody, err)
	}
	if parsed["token"] != valJSONStr {
		t.Fatalf("Go JSON string = %#v, want %q", parsed["token"], valJSONStr)
	}
	if num, ok := parsed["password"].(json.Number); !ok || num.String() != valJSONNum {
		t.Fatalf("Go JSON numeric password = %T(%v), want json.Number(%s)", parsed["password"], parsed["password"], valJSONNum)
	}
	// Non-numeric password must be rejected.
	if err := ValidatePoCParamValue(numParam, "not-a-number"); err == nil {
		t.Fatal("expected error for non-numeric json_number value")
	}

	// Verify live execution of BOTH repro.py AND repro.sh against httptest.Server!
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("api_key") != valQuery || r.URL.Query().Get("safe") != "1" {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte("bad query: " + r.URL.RawQuery))
			return
		}
		var obj map[string]any
		d := json.NewDecoder(r.Body)
		d.UseNumber()
		if err := d.Decode(&obj); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte("bad json"))
			return
		}
		num, isNum := obj["password"].(json.Number)
		if !isNum || num.String() != valJSONNum || obj["token"] != valJSONStr {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte("wrong json values"))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"decoded_ok"}`))
	}))
	defer ts.Close()

	env := []string{
		"PATH=" + os.Getenv("PATH"),
		queryParam.Name + "=" + valQuery,
		strParam.Name + "=" + valJSONStr,
		numParam.Name + "=" + valJSONNum,
	}

	if pyBin, err := exec.LookPath("python3"); err == nil {
		pyPath := filepath.Join(t.TempDir(), "enc_repro.py")
		_ = os.WriteFile(pyPath, []byte(RenderReproPython(bundle)), 0o700)
		cmd := exec.Command(pyBin, pyPath, "--base-url", ts.URL, "--allow-mutating", "--json")
		cmd.Env = env
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("repro.py context-encoded replay failed: %v\n%s", err, out)
		}
		// Non-numeric json_number env var must fail with exit 2.
		badCmd := exec.Command(pyBin, pyPath, "--base-url", ts.URL, "--allow-mutating", "--json")
		badCmd.Env = []string{"PATH=" + os.Getenv("PATH"), queryParam.Name + "=" + valQuery, strParam.Name + "=" + valJSONStr, numParam.Name + "=abc"}
		err = badCmd.Run()
		var ee *exec.ExitError
		if !errors.As(err, &ee) || ee.ExitCode() != 2 {
			t.Fatalf("repro.py invalid json_number expected exit 2, got %v", err)
		}
	}

	if shBin, err := exec.LookPath("sh"); err == nil {
		shPath := filepath.Join(t.TempDir(), "enc_repro.sh")
		_ = os.WriteFile(shPath, []byte(RenderReproShell(bundle)), 0o700)
		if out, err := exec.Command(shBin, "-n", shPath).CombinedOutput(); err != nil {
			t.Fatalf("sh -n failed: %v\n%s", err, out)
		}
		if _, err := exec.LookPath("curl"); err == nil {
			cmd := exec.Command(shBin, shPath, ts.URL)
			cmd.Env = append(env, "ALLOW_MUTATING=1")
			out, err := cmd.CombinedOutput()
			if err != nil || !strings.Contains(string(out), `"decoded_ok"`) {
				t.Fatalf("repro.sh context-encoded replay failed: err=%v out=%s", err, out)
			}
		}
	}
}

// Regression test for CodeRabbit Major #14 and Minors #9, #11, #12, #13:
// - #14: Raw http.client exception text never leaks substituted credentials.
// - #9: Unsupported Content-Encoding (br) returns inconclusive (exit 2), not fixed (exit 1).
// - #11: Same-origin Location assertion remaps to --base-url origin.
// - #12: Repeated request headers are preserved by repro.py.
// - #13: Overall per-request monotonic deadline caps slow-drip response reads.
func TestMajor14AndMinors9_11_12_13ReproPythonSafetyAndFidelity(t *testing.T) {
	pyBin, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 unavailable")
	}

	dir := t.TempDir()
	store := New(nil, nil, dir)

	// 1. #14: Cookie with trailing newline must NOT leak secret in repro.py JSON output.
	secretCookie := "sid=TOPSECRET_LEAK_GUARD_999\n"
	authBind := makePoCBinding(t, dir, 314, 1, "proof", "GET", "https://orig.example.test/me",
		"GET /me HTTP/1.1\r\nHost: orig.example.test\r\nCookie: sid=old\r\n\r\n",
		"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n",
		200, "text/plain", nil, []byte("secret profile marker"))
	authBundle, err := BuildPoCBundle(&db.DBFinding{ID: 314, Name: "Cookie leak guard", Severity: "high", TrafficBindings: []db.FindingTrafficBinding{authBind}}, store, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	authPy := filepath.Join(t.TempDir(), "err_leak.py")
	_ = os.WriteFile(authPy, []byte(RenderReproPython(authBundle)), 0o700)
	cmd := exec.Command(pyBin, authPy, "--base-url", "http://127.0.0.1:1", "--json")
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "ARTEX_POC_COOKIE_1=" + secretCookie}
	out, err := cmd.CombinedOutput()
	var ee *exec.ExitError
	if !errors.As(err, &ee) || ee.ExitCode() != 2 {
		t.Fatalf("#14 expected exit 2, got err=%v out=%s", err, out)
	}
	if strings.Contains(string(out), "TOPSECRET_LEAK_GUARD_999") {
		t.Fatalf("#14 secret leaked in repro.py output: %s", out)
	}

	// 2. #9 (br encoding -> inconclusive), #11 (same-origin Location remap), #12 (repeated headers), #13 (slow drip deadline).
	var ts *httptest.Server
	ts = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/br":
			w.Header().Set("Content-Encoding", "br")
			w.Header().Set("Content-Type", "text/plain")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("raw-brotli-bytes"))
		case "/same-redir":
			w.Header().Set("Location", ts.URL+"/admin/panel")
			w.WriteHeader(http.StatusFound)
		case "/dup-hdr":
			vals := r.Header.Values("X-Forwarded-For")
			w.Header().Set("Content-Type", "text/plain")
			if slices.Equal(vals, []string{"one", "two"}) {
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte("duplicate headers preserved ok"))
			} else {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(strings.Join(vals, ",")))
			}
		case "/slow":
			w.Header().Set("Content-Type", "text/plain")
			w.WriteHeader(http.StatusOK)
			fl, _ := w.(http.Flusher)
			for range 15 {
				select {
				case <-r.Context().Done():
					return
				case <-time.After(120 * time.Millisecond):
					_, _ = w.Write([]byte("chunk "))
					if fl != nil {
						fl.Flush()
					}
				}
			}
		}
	}))
	defer ts.Close()

	// #9: br response -> exit 2 (inconclusive).
	brBind := makePoCBinding(t, dir, 315, 1, "proof", "GET", "https://orig.example.test/br",
		"GET /br HTTP/1.1\r\nHost: orig.example.test\r\n\r\n",
		"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n",
		200, "text/plain", nil, []byte("expected decoded text"))
	brBundle, _ := BuildPoCBundle(&db.DBFinding{ID: 315, Name: "BR", Severity: "low", TrafficBindings: []db.FindingTrafficBinding{brBind}}, store, time.Now())
	brPy := filepath.Join(t.TempDir(), "br.py")
	_ = os.WriteFile(brPy, []byte(RenderReproPython(brBundle)), 0o700)
	out, err = exec.Command(pyBin, brPy, "--base-url", ts.URL, "--json").CombinedOutput()
	if !errors.As(err, &ee) || ee.ExitCode() != 2 || !strings.Contains(string(out), `"unsupported_response_encoding"`) {
		t.Fatalf("#9 expected exit 2 unsupported_response_encoding, got err=%v out=%s", err, out)
	}

	// #11: same-origin redirect remapped to ts.URL -> exit 0 (reproduced).
	redirBind := makePoCBinding(t, dir, 316, 1, "proof", "GET", "https://orig.example.test/same-redir",
		"GET /same-redir HTTP/1.1\r\nHost: orig.example.test\r\n\r\n",
		"HTTP/1.1 302 Found\r\nLocation: https://orig.example.test/admin/panel\r\n\r\n",
		302, "", nil, nil)
	redirBundle, _ := BuildPoCBundle(&db.DBFinding{ID: 316, Name: "Same-origin redirect", Severity: "medium", TrafficBindings: []db.FindingTrafficBinding{redirBind}}, store, time.Now())
	redirPy := filepath.Join(t.TempDir(), "redir.py")
	_ = os.WriteFile(redirPy, []byte(RenderReproPython(redirBundle)), 0o700)
	out, err = exec.Command(pyBin, redirPy, "--base-url", ts.URL, "--json").CombinedOutput()
	if err != nil || !strings.Contains(string(out), `"verdict": "reproduced"`) {
		t.Fatalf("#11 same-origin Location remap failed: err=%v out=%s", err, out)
	}

	// #12: repeated request headers preserved -> exit 0.
	dupBind := makePoCBinding(t, dir, 317, 1, "proof", "GET", "https://orig.example.test/dup-hdr",
		"GET /dup-hdr HTTP/1.1\r\nHost: orig.example.test\r\nX-Forwarded-For: one\r\nX-Forwarded-For: two\r\n\r\n",
		"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n",
		200, "text/plain", nil, []byte("duplicate headers preserved ok"))
	dupBundle, _ := BuildPoCBundle(&db.DBFinding{ID: 317, Name: "Repeated headers", Severity: "medium", TrafficBindings: []db.FindingTrafficBinding{dupBind}}, store, time.Now())
	dupPy := filepath.Join(t.TempDir(), "dup.py")
	_ = os.WriteFile(dupPy, []byte(RenderReproPython(dupBundle)), 0o700)
	out, err = exec.Command(pyBin, dupPy, "--base-url", ts.URL, "--json").CombinedOutput()
	if err != nil || !strings.Contains(string(out), `"verdict": "reproduced"`) {
		t.Fatalf("#12 repeated headers failed: err=%v out=%s", err, out)
	}

	// #13: slow drip server exceeds overall --timeout 0.4 -> exits 2 with request_timeout.
	slowBind := makePoCBinding(t, dir, 318, 1, "proof", "GET", "https://orig.example.test/slow",
		"GET /slow HTTP/1.1\r\nHost: orig.example.test\r\n\r\n",
		"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n",
		200, "text/plain", nil, []byte("finished body marker"))
	slowBundle, _ := BuildPoCBundle(&db.DBFinding{ID: 318, Name: "Slow drip", Severity: "low", TrafficBindings: []db.FindingTrafficBinding{slowBind}}, store, time.Now())
	slowPy := filepath.Join(t.TempDir(), "slow.py")
	_ = os.WriteFile(slowPy, []byte(RenderReproPython(slowBundle)), 0o700)
	start := time.Now()
	out, err = exec.Command(pyBin, slowPy, "--base-url", ts.URL, "--timeout", "0.4", "--json").CombinedOutput()
	elapsed := time.Since(start)
	if !errors.As(err, &ee) || ee.ExitCode() != 2 || !strings.Contains(string(out), `"request_timeout"`) {
		t.Fatalf("#13 slow drip timeout failed: err=%v elapsed=%v out=%s", err, elapsed, out)
	}
	if elapsed > 1*time.Second {
		t.Fatalf("#13/#26 deadline did not bound slow drip: elapsed=%v", elapsed)
	}
}

// Regression test for CodeRabbit Majors #15, #16, #18 and Minor #17:
// - #15: Crafted HTTP method X'`PWN`' is shell-escaped in printf & curl -X (never executes PWN).
// - #16: Multi-origin baseline (a.test) + proof (b.test) hit their OWN origins when no override is given.
// - #17: curl uses --path-as-is --globoff.
// - #18: Text body starting with '@/etc/passwd' and large 160 KiB body stream via stdin (--data-binary @-).
func TestMajors15_16_18ReproShellEscapingPerStepOriginAndStdinBody(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	store := New(nil, nil, dir)

	// #15: Crafted method with single quote + backticks in PoCBundle directly.
	craftedBundle := &PoCBundle{
		Schema:       PoCBundleSchema,
		FindingID:    315,
		Title:        "Crafted method",
		Severity:     "high",
		Completeness: PoCCompletenessPartial,
		TargetOrigin: "https://a.test",
		Steps: []PoCStep{{
			Index:    0,
			Role:     "proof",
			Method:   "X'`PWN`'",
			Scheme:   "https",
			Host:     "a.test",
			Port:     443,
			Path:     "/x",
			Mutating: true,
			Expected: PoCAssertion{StatusCode: 200},
		}},
	}
	craftedSH := RenderReproShell(craftedBundle)
	if strings.Contains(craftedSH, "`PWN`") {
		t.Fatalf("#15 unsanitized backtick method appeared in repro.sh:\n%s", craftedSH)
	}

	// #16 + #17 + #18: Two origins + @/etc/passwd body + 160 KiB body.
	largeBody := bytes.Repeat([]byte("A"), 160*1024)
	atBody := []byte("@/etc/passwd")
	b0 := makePoCBinding(t, dir, 316, 1, "baseline", "POST", "https://a.test/s/../../base?x={1,2}",
		"POST /s/../../base?x={1,2} HTTP/1.1\r\nHost: a.test\r\nContent-Type: text/plain\r\n\r\n",
		"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n",
		200, "text/plain", atBody, []byte("base ok response"))
	b1 := makePoCBinding(t, dir, 316, 2, "proof", "POST", "https://b.test/proof",
		"POST /proof HTTP/1.1\r\nHost: b.test\r\nContent-Type: text/plain\r\n\r\n",
		"HTTP/1.1 500 Internal Server Error\r\nContent-Type: text/plain\r\n\r\n",
		500, "text/plain", largeBody, []byte("SQL syntax error large body"))

	multiBundle, err := BuildPoCBundle(&db.DBFinding{ID: 316, Name: "Multi-origin", Severity: "high", TrafficBindings: []db.FindingTrafficBinding{b0, b1}}, store, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	sh := RenderReproShell(multiBundle)

	// #16: Each step defaults to its own origin.
	if !strings.Contains(sh, `STEP_ORIGIN=${OVERRIDE_BASE_URL:-'https://a.test'}`) ||
		!strings.Contains(sh, `STEP_ORIGIN=${OVERRIDE_BASE_URL:-'https://b.test'}`) {
		t.Fatalf("#16 per-step origins missing in repro.sh:\n%s", sh)
	}
	// #17: --path-as-is and --globoff present.
	if !strings.Contains(sh, "--path-as-is --globoff") {
		t.Fatalf("#17 missing --path-as-is --globoff in repro.sh")
	}
	// #18: uses --data-binary @- via heredoc stdin, never literal '--data-binary '@/etc/passwd''.
	if strings.Contains(sh, "--data-binary '@/etc/passwd'") || !strings.Contains(sh, "--data-binary @-") {
		t.Fatalf("#18 text body not piped via stdin:\n%s", sh)
	}

	if shBin, err := exec.LookPath("sh"); err == nil {
		tmp := t.TempDir()
		shPath := filepath.Join(tmp, "multi.sh")
		_ = os.WriteFile(shPath, []byte(sh), 0o700)
		if out, err := exec.Command(shBin, "-n", shPath).CombinedOutput(); err != nil {
			t.Fatalf("sh -n failed: %v\n%s", err, out)
		}
		if _, err := exec.LookPath("curl"); err == nil {
			var gotBodies [][]byte
			ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				raw, _ := io.ReadAll(r.Body)
				gotBodies = append(gotBodies, raw)
				w.WriteHeader(http.StatusOK)
			}))
			defer ts.Close()
			cmd := exec.Command(shBin, shPath, ts.URL)
			cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "ALLOW_MUTATING=1"}
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("repro.sh live execution failed (ARG_MAX or stdin error): %v\n%s", err, out)
			}
			if len(gotBodies) != 2 || !bytes.Equal(gotBodies[0], atBody) || !bytes.Equal(gotBodies[1], largeBody) {
				t.Fatalf("repro.sh body mismatch: count=%d len0=%d len1=%d", len(gotBodies), len(gotBodies[0]), len(gotBodies[1]))
			}
		}
	}
}

// Regression test for CodeRabbit Major #22 and Minors #19, #20, #21:
// - #22: Multipart form field name="password" and XML <password> / attribute api_key parameterized; malformed XML/multipart withheld.
// - #19: Captured Host header differing from URL authority marks step non-replayable (host_header_override).
// - #20: Duplicate-key or multi-value JSON with secrets is withheld instead of silently rewritten; secret-free duplicate keys stay verbatim.
// - #21: Never emits literal "[REDACTED]" into step.BodyText.
func TestMajor22AndMinors19_20_21MultipartXMLHostOverrideAndJSONDupKeys(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	store := New(nil, nil, dir)

	// #22a: Multipart form-data with password field.
	mpBody := []byte("--bound123\r\nContent-Disposition: form-data; name=\"user\"\r\n\r\nalice\r\n--bound123\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nhunter2secret\r\n--bound123--\r\n")
	mpBind := makePoCBinding(t, dir, 322, 1, "proof", "POST", "https://mp.example.test/upload",
		"POST /upload HTTP/1.1\r\nHost: mp.example.test\r\nContent-Type: multipart/form-data; boundary=bound123\r\n\r\n",
		"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n",
		200, "text/plain", mpBody, []byte("upload accepted ok"))
	mpBundle, err := BuildPoCBundle(&db.DBFinding{ID: 322, Name: "Multipart", Severity: "high", TrafficBindings: []db.FindingTrafficBinding{mpBind}}, store, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	mpJSON, _ := MarshalPoCBundleJSON(mpBundle)
	if strings.Contains(string(mpJSON), "hunter2secret") || len(mpBundle.Parameters) != 1 || mpBundle.Steps[0].NonReplayable {
		t.Fatalf("#22 multipart parameterization failed: nonReplay=%v params=%+v json=%s", mpBundle.Steps[0].NonReplayable, mpBundle.Parameters, mpJSON)
	}

	// #22b: XML element + attribute secrets (including XXE DOCTYPE entity preserved!).
	xmlBody := []byte(`<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><login api_key="AttrSecret99"><user>alice</user><password>hunter2secret</password><data>&xxe;</data></login>`)
	xmlBind := makePoCBinding(t, dir, 323, 1, "proof", "POST", "https://xml.example.test/rpc",
		"POST /rpc HTTP/1.1\r\nHost: xml.example.test\r\nContent-Type: application/xml\r\n\r\n",
		"HTTP/1.1 200 OK\r\nContent-Type: application/xml\r\n\r\n",
		200, "application/xml", xmlBody, []byte(`<resp>root:x:0:0:root</resp>`))
	xmlBundle, err := BuildPoCBundle(&db.DBFinding{ID: 323, Name: "XML XXE", Severity: "critical", TrafficBindings: []db.FindingTrafficBinding{xmlBind}}, store, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	xmlJSON, _ := MarshalPoCBundleJSON(xmlBundle)
	if strings.Contains(string(xmlJSON), "hunter2secret") || strings.Contains(string(xmlJSON), "AttrSecret99") {
		t.Fatalf("#22 XML secret leaked: %s", xmlJSON)
	}
	if !strings.Contains(xmlBundle.Steps[0].BodyText, "&xxe;") || xmlBundle.Steps[0].BodyEncoding != "xml" || len(xmlBundle.Parameters) != 2 {
		t.Fatalf("#22 XML parameterization damaged payload: body=%q enc=%q params=%+v", xmlBundle.Steps[0].BodyText, xmlBundle.Steps[0].BodyEncoding, xmlBundle.Parameters)
	}
	// Context-aware XML escaping on replay.
	xmlVals := map[string]string{xmlBundle.Parameters[0].Name: `<a&b>"'`, xmlBundle.Parameters[1].Name: `x<y&z`}
	replayedXML, err := SubstitutePoCBody(xmlBundle.Steps[0].BodyText, xmlBundle.Steps[0].BodyEncoding, xmlBundle.Parameters, xmlVals)
	if err != nil || !strings.Contains(replayedXML, "&lt;a&amp;b&gt;&quot;&#39;") || !strings.Contains(replayedXML, "x&lt;y&amp;z") {
		t.Fatalf("#10/#22 XML escaping failed: err=%v body=%q", err, replayedXML)
	}

	// #22c: Malformed XML must be withheld rather than exported raw.
	badXMLBind := makePoCBinding(t, dir, 324, 1, "proof", "POST", "https://xml.example.test/bad",
		"POST /bad HTTP/1.1\r\nHost: xml.example.test\r\nContent-Type: application/xml\r\n\r\n",
		"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n",
		200, "text/plain", []byte(`<login><password>malformedSecret99`), []byte("xml err"))
	badXMLBundle, _ := BuildPoCBundle(&db.DBFinding{ID: 324, Name: "Bad XML", Severity: "low", TrafficBindings: []db.FindingTrafficBinding{badXMLBind}}, store, time.Now())
	if !badXMLBundle.Steps[0].NonReplayable || strings.Contains(badXMLBundle.Steps[0].BodyText, "malformedSecret99") {
		t.Fatalf("#22 malformed XML was not withheld: %+v", badXMLBundle.Steps[0])
	}

	// #19: Host header override marks step non-replayable.
	hostBind := makePoCBinding(t, dir, 319, 1, "proof", "GET", "https://target.example.test/reset",
		"GET /reset HTTP/1.1\r\nHost: evil-override.example\r\n\r\n",
		"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n",
		200, "text/plain", nil, []byte("reset link evil-override.example"))
	hostBundle, _ := BuildPoCBundle(&db.DBFinding{ID: 319, Name: "Host header injection", Severity: "high", TrafficBindings: []db.FindingTrafficBinding{hostBind}}, store, time.Now())
	if !hostBundle.Steps[0].NonReplayable || !slices.Contains(hostBundle.Steps[0].NonReplayableReasons, "host_header_override") || hostBundle.Completeness != PoCCompletenessPartial {
		t.Fatalf("#19 Host override not flagged: step=%+v completeness=%q", hostBundle.Steps[0], hostBundle.Completeness)
	}

	// #20 + #21: Duplicate JSON keys + secret -> withheld (never rewrites dropping keys, never emits [REDACTED]).
	dupSecretBind := makePoCBinding(t, dir, 320, 1, "proof", "POST", "https://dup.example.test/role",
		"POST /role HTTP/1.1\r\nHost: dup.example.test\r\nContent-Type: application/json\r\n\r\n",
		"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n",
		200, "application/json", []byte(`{"token":"SecretDupTok99","r":"u","r":"admin"}`), []byte(`{"ok":true}`))
	dupSecretBundle, _ := BuildPoCBundle(&db.DBFinding{ID: 320, Name: "Dup JSON secret", Severity: "high", TrafficBindings: []db.FindingTrafficBinding{dupSecretBind}}, store, time.Now())
	if !dupSecretBundle.Steps[0].NonReplayable || !slices.Contains(dupSecretBundle.Steps[0].NonReplayableReasons, "duplicate_or_multi_value_json") ||
		strings.Contains(dupSecretBundle.Steps[0].BodyText, "SecretDupTok99") || strings.Contains(dupSecretBundle.Steps[0].BodyText, "[REDACTED]") {
		t.Fatalf("#20/#21 duplicate JSON with secret not safely withheld: %+v", dupSecretBundle.Steps[0])
	}

	// #20b: Secret-free duplicate-key JSON is preserved verbatim!
	dupCleanBind := makePoCBinding(t, dir, 321, 1, "proof", "POST", "https://dup.example.test/role",
		"POST /role HTTP/1.1\r\nHost: dup.example.test\r\nContent-Type: application/json\r\n\r\n",
		"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n",
		200, "application/json", []byte(`{"r":"u","r":"admin"}`), []byte(`{"role":"admin"}`))
	dupCleanBundle, _ := BuildPoCBundle(&db.DBFinding{ID: 321, Name: "Dup JSON clean", Severity: "high", TrafficBindings: []db.FindingTrafficBinding{dupCleanBind}}, store, time.Now())
	if dupCleanBundle.Steps[0].NonReplayable || dupCleanBundle.Steps[0].BodyText != `{"r":"u","r":"admin"}` {
		t.Fatalf("#20 secret-free duplicate JSON was mutated: %+v", dupCleanBundle.Steps[0])
	}
}

// Regression tests for CodeRabbit R2 Majors #29, #31, #32, #33, #34, #35 and Minor #30.
func TestR2Majors29_31_32_33_34_35AndMinor30SanitizerHardening(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	store := New(nil, nil, dir)

	// #29: Repeated escaped sensitive key whose last value is empty must be withheld.
	dupEscaped := []byte(`{"pass\u0077ord":"probe-one","pass\u0077ord":""}`)
	b29 := makePoCBinding(t, dir, 529, 1, "proof", "POST", "https://r2.example.test/dup",
		"POST /dup HTTP/1.1\r\nHost: r2.example.test\r\nContent-Type: application/json\r\n\r\n",
		"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n",
		200, "application/json", dupEscaped, []byte(`{"ok":true}`))
	bun29, err := BuildPoCBundle(&db.DBFinding{ID: 529, Name: "R2 #29", Severity: "high", TrafficBindings: []db.FindingTrafficBinding{b29}}, store, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	raw29, _ := MarshalPoCBundleJSON(bun29)
	if !bun29.Steps[0].NonReplayable || !slices.Contains(bun29.Steps[0].NonReplayableReasons, "duplicate_or_multi_value_json") ||
		strings.Contains(string(raw29), "probe-one") {
		t.Fatalf("#29 shadowed escaped sensitive duplicate leaked or not withheld: step=%+v json=%s", bun29.Steps[0], raw29)
	}

	// #35: Valid huge JSON number (1e999) + escaped sensitive key must still parameterize cleanly;
	// malformed JSON with escaped sensitive key must fail closed.
	bigNumJSON := []byte(`{"pass\u0077ord":"probe-password","n":1e999}`)
	b35 := makePoCBinding(t, dir, 535, 1, "proof", "POST", "https://r2.example.test/bignum",
		"POST /bignum HTTP/1.1\r\nHost: r2.example.test\r\nContent-Type: application/json\r\n\r\n",
		"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n",
		200, "application/json", bigNumJSON, []byte(`{"ok":true}`))
	bun35, err := BuildPoCBundle(&db.DBFinding{ID: 535, Name: "R2 #35", Severity: "high", TrafficBindings: []db.FindingTrafficBinding{b35}}, store, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	raw35, _ := MarshalPoCBundleJSON(bun35)
	if bun35.Steps[0].NonReplayable || strings.Contains(string(raw35), "probe-password") || !strings.Contains(bun35.Steps[0].BodyText, "1e999") || len(bun35.Parameters) != 1 {
		t.Fatalf("#35 big-number JSON sanitization failed: step=%+v params=%+v", bun35.Steps[0], bun35.Parameters)
	}

	malformedEsc := []byte(`{"pass\u0077ord":"probe-malformed", broken`)
	b35Bad := makePoCBinding(t, dir, 536, 1, "proof", "POST", "https://r2.example.test/badjson",
		"POST /badjson HTTP/1.1\r\nHost: r2.example.test\r\nContent-Type: application/json\r\n\r\n",
		"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n",
		200, "text/plain", malformedEsc, []byte("err"))
	bun35Bad, _ := BuildPoCBundle(&db.DBFinding{ID: 536, Name: "R2 #35 malformed", Severity: "high", TrafficBindings: []db.FindingTrafficBinding{b35Bad}}, store, time.Now())
	if !bun35Bad.Steps[0].NonReplayable || strings.Contains(bun35Bad.Steps[0].BodyText, "probe-malformed") {
		t.Fatalf("#35 malformed JSON with escaped secret not withheld: %+v", bun35Bad.Steps[0])
	}

	// #30: Captured string containing the raw-sentinel prefix must NOT be rewritten.
	sentinelCollision := []byte(`{"password":123456,"role":"__ARTEX_RAW_JSON_PARAM__ARTEX_POC_PASSWORD_1__"}`)
	b30 := makePoCBinding(t, dir, 530, 1, "proof", "POST", "https://r2.example.test/sentinel",
		"POST /sentinel HTTP/1.1\r\nHost: r2.example.test\r\nContent-Type: application/json\r\n\r\n",
		"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n",
		200, "application/json", sentinelCollision, []byte(`{"ok":true}`))
	bun30, err := BuildPoCBundle(&db.DBFinding{ID: 530, Name: "R2 #30", Severity: "high", TrafficBindings: []db.FindingTrafficBinding{b30}}, store, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	replayed30, err := SubstitutePoCBody(bun30.Steps[0].BodyText, bun30.Steps[0].BodyEncoding, bun30.Parameters, map[string]string{bun30.Parameters[0].Name: "654321"})
	if err != nil {
		t.Fatal(err)
	}
	var obj30 map[string]any
	dec30 := json.NewDecoder(strings.NewReader(replayed30))
	dec30.UseNumber()
	if err := dec30.Decode(&obj30); err != nil {
		t.Fatalf("#30 invalid JSON: %q (%v)", replayed30, err)
	}
	if obj30["role"] != "__ARTEX_RAW_JSON_PARAM__ARTEX_POC_PASSWORD_1__" {
		t.Fatalf("#30 captured role string was corrupted by sentinel collision: %#v", obj30["role"])
	}
	if num, ok := obj30["password"].(json.Number); !ok || num.String() != "654321" {
		t.Fatalf("#30 numeric password mismatch: %#v", obj30["password"])
	}

	// #31: Multipart part headers carrying Authorization / X-API-Key must be parameterized.
	mpHdrBody := []byte("--b31\r\nContent-Disposition: form-data; name=\"doc\"\r\nAuthorization: Bearer PART_BEARER_SECRET_999\r\nX-API-Key: PART_APIKEY_SECRET_999\r\n\r\nhello world\r\n--b31--\r\n")
	b31 := makePoCBinding(t, dir, 531, 1, "proof", "POST", "https://r2.example.test/mp",
		"POST /mp HTTP/1.1\r\nHost: r2.example.test\r\nContent-Type: multipart/form-data; boundary=b31\r\n\r\n",
		"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n",
		200, "text/plain", mpHdrBody, []byte("ok marker"))
	bun31, err := BuildPoCBundle(&db.DBFinding{ID: 531, Name: "R2 #31", Severity: "high", TrafficBindings: []db.FindingTrafficBinding{b31}}, store, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	raw31, _ := MarshalPoCBundleJSON(bun31)
	py31 := RenderReproPython(bun31)
	sh31 := RenderReproShell(bun31)
	for _, sec := range []string{"PART_BEARER_SECRET_999", "PART_APIKEY_SECRET_999"} {
		if strings.Contains(string(raw31), sec) || strings.Contains(py31, sec) || strings.Contains(sh31, sec) {
			t.Fatalf("#31 multipart part header secret %q leaked into artifacts", sec)
		}
	}
	if len(bun31.Parameters) != 2 {
		t.Fatalf("#31 expected 2 parameterized part headers, got %+v", bun31.Parameters)
	}

	// #32: Nested XML text under sensitive ancestor <password><value>probe-two</value></password>.
	xmlNested := []byte(`<req><password><value>probe-two</value></password><other>visible</other></req>`)
	b32 := makePoCBinding(t, dir, 532, 1, "proof", "POST", "https://r2.example.test/xmlnested",
		"POST /xmlnested HTTP/1.1\r\nHost: r2.example.test\r\nContent-Type: application/xml\r\n\r\n",
		"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n",
		200, "text/plain", xmlNested, []byte("ok marker"))
	bun32, err := BuildPoCBundle(&db.DBFinding{ID: 532, Name: "R2 #32", Severity: "high", TrafficBindings: []db.FindingTrafficBinding{b32}}, store, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(bun32.Steps[0].BodyText, "probe-two") || !strings.Contains(bun32.Steps[0].BodyText, "<other>visible</other>") || len(bun32.Parameters) != 1 {
		t.Fatalf("#32 sensitive XML ancestor did not parameterize descendant: body=%q params=%+v", bun32.Steps[0].BodyText, bun32.Parameters)
	}

	// #34: Complete XML attribute name boundary (foocookie must NOT steal replacement from cookie).
	xmlAttr := []byte(`<x foocookie="benign-val" cookie="benign-val"/>`)
	b34 := makePoCBinding(t, dir, 534, 1, "proof", "POST", "https://r2.example.test/xmlattr",
		"POST /xmlattr HTTP/1.1\r\nHost: r2.example.test\r\nContent-Type: application/xml\r\n\r\n",
		"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n",
		200, "text/plain", xmlAttr, []byte("ok marker"))
	bun34, err := BuildPoCBundle(&db.DBFinding{ID: 534, Name: "R2 #34", Severity: "high", TrafficBindings: []db.FindingTrafficBinding{b34}}, store, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(bun34.Steps[0].BodyText, `foocookie="benign-val"`) || !strings.Contains(bun34.Steps[0].BodyText, `cookie="{{ARTEX_POC_`) {
		t.Fatalf("#34 XML attribute boundary failed: body=%q", bun34.Steps[0].BodyText)
	}

	// #33: 11,000 sensitive XML elements (~242 KiB) must sanitize cleanly in single O(N) pass.
	var bigXML bytes.Buffer
	bigXML.WriteString("<root>")
	for range 11000 {
		bigXML.WriteString("<password>x</password>")
	}
	bigXML.WriteString("</root>")
	b33 := makePoCBinding(t, dir, 533, 1, "proof", "POST", "https://r2.example.test/bigxml",
		"POST /bigxml HTTP/1.1\r\nHost: r2.example.test\r\nContent-Type: application/xml\r\n\r\n",
		"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n",
		200, "text/plain", bigXML.Bytes(), []byte("ok marker"))
	bun33, err := BuildPoCBundle(&db.DBFinding{ID: 533, Name: "R2 #33", Severity: "high", TrafficBindings: []db.FindingTrafficBinding{b33}}, store, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if bun33.Steps[0].NonReplayable || strings.Contains(bun33.Steps[0].BodyText, "<password>x</password>") {
		t.Fatalf("#33 large XML failed: nonReplay=%v reasons=%v", bun33.Steps[0].NonReplayable, bun33.Steps[0].NonReplayableReasons)
	}
}

// Non-parallel allocation bound regression test for CodeRabbit R2 Major #33:
// 11,000 sensitive XML elements (~242 KiB) previously allocated ~3.9 GiB via O(N^2)
// per-span string rebuilds; single-pass strings.Builder must stay well under 64 MiB.
func TestR2Major33XMLSinglePassLinearMemory(t *testing.T) {
	var bigXML bytes.Buffer
	bigXML.WriteString("<root>")
	for range 11000 {
		bigXML.WriteString("<password>x</password>")
	}
	bigXML.WriteString("</root>")
	xmlStr := bigXML.String()

	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	res := sanitizeXMLBody(xmlStr, 0, newParamRegistry())
	runtime.ReadMemStats(&after)

	if res.withheldReason != "" || strings.Contains(res.text, "<password>x</password>") {
		t.Fatalf("#33 sanitizeXMLBody failed: withheld=%q", res.withheldReason)
	}
	allocated := after.TotalAlloc - before.TotalAlloc
	if allocated > 64<<20 {
		t.Fatalf("#33 XML replacement allocated %d bytes (>64 MiB); expected single-pass O(N)", allocated)
	}
}

// Regression test for CodeRabbit R2 Minors #27 and #28:
// - #27: Explicit --header Host / Accept-Encoding overrides auto headers without duplicates.
// - #28: Empty POST/PUT/PATCH sends Content-Length: 0 unless caller supplied framing.
func TestR2Minors27_28ReproPythonFramingAndSkipAutoHeaders(t *testing.T) {
	pyBin, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 unavailable")
	}
	dir := t.TempDir()
	store := New(nil, nil, dir)

	var gotCL string
	var gotHostCount, gotAECount int
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotCL = r.Header.Get("Content-Length")
		gotHostCount = len(r.Header.Values("Host")) // Go moves single Host to r.Host; extra Host stays in Header
		if r.Host != "" {
			gotHostCount++
		}
		gotAECount = len(r.Header.Values("Accept-Encoding"))
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("empty post framed ok"))
	}))
	defer ts.Close()

	b := makePoCBinding(t, dir, 527, 1, "proof", "POST", "https://orig.example.test/empty-post",
		"POST /empty-post HTTP/1.1\r\nHost: orig.example.test\r\n\r\n",
		"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n",
		200, "text/plain", nil, []byte("empty post framed ok"))
	bun, err := BuildPoCBundle(&db.DBFinding{ID: 527, Name: "Empty POST", Severity: "medium", TrafficBindings: []db.FindingTrafficBinding{b}}, store, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	pyPath := filepath.Join(t.TempDir(), "framing.py")
	_ = os.WriteFile(pyPath, []byte(RenderReproPython(bun)), 0o700)

	out, err := exec.Command(pyBin, pyPath, "--base-url", ts.URL, "--allow-mutating", "--header", "Host:override.example", "--header", "Accept-Encoding:identity", "--json").CombinedOutput()
	if err != nil {
		t.Fatalf("#27/#28 repro.py failed: %v\n%s", err, out)
	}
	if gotCL != "0" {
		t.Fatalf("#28 empty POST Content-Length = %q, want \"0\"", gotCL)
	}
	if gotHostCount != 1 || gotAECount != 1 {
		t.Fatalf("#27 duplicate auto headers: hostCount=%d aeCount=%d, want 1 and 1", gotHostCount, gotAECount)
	}
}

// Regression tests for CodeRabbit R3 Major #41 and Minors #40, #42, #43.
func TestR3Major41AndMinors40_42_43(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	store := New(nil, nil, dir)

	// #41: Uninspectable malformed JSON with escaped sensitive key AFTER syntax error
	// must fail closed (json_parse_failed, non_replayable) and never leak probe-password.
	malformedAfterErr := []byte(`{"broken": invalid, "pass\u0077ord":"probe-password"}`)
	for _, ct := range []string{"application/json", "text/plain"} {
		b := makePoCBinding(t, dir, 641, 1, "proof", "POST", "https://r3.example.test/broken",
			fmt.Sprintf("POST /broken HTTP/1.1\r\nHost: r3.example.test\r\nContent-Type: %s\r\n\r\n", ct),
			"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n",
			200, "text/plain", malformedAfterErr, []byte("ok marker"))
		bun, err := BuildPoCBundle(&db.DBFinding{ID: 641, Name: "R3 #41 " + ct, Severity: "high", TrafficBindings: []db.FindingTrafficBinding{b}}, store, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := MarshalPoCBundleJSON(bun)
		if !bun.Steps[0].NonReplayable || !slices.Contains(bun.Steps[0].NonReplayableReasons, "json_parse_failed") || strings.Contains(string(raw), "probe-password") {
			t.Fatalf("#41 (%s) malformed JSON leaked or not withheld: step=%+v", ct, bun.Steps[0])
		}
	}

	// #42: Multipart part headers must be registered in deterministic sorted key order.
	mpTwoHdrs := []byte("--b42\r\nContent-Disposition: form-data; name=\"doc\"\r\nX-Auth-Token: AUTH_VAL_A\r\nX-Access-Token: ACCESS_VAL_B\r\n\r\nhello\r\n--b42--\r\n")
	b42 := makePoCBinding(t, dir, 642, 1, "proof", "POST", "https://r3.example.test/mp",
		"POST /mp HTTP/1.1\r\nHost: r3.example.test\r\nContent-Type: multipart/form-data; boundary=b42\r\n\r\n",
		"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n",
		200, "text/plain", mpTwoHdrs, []byte("ok marker"))
	for i := range 40 {
		bun, err := BuildPoCBundle(&db.DBFinding{ID: 642, Name: "R3 #42", Severity: "high", TrafficBindings: []db.FindingTrafficBinding{b42}}, store, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		if len(bun.Parameters) != 2 || bun.Parameters[0].FieldName != "X-Access-Token" || bun.Parameters[1].FieldName != "X-Auth-Token" {
			t.Fatalf("#42 non-deterministic multipart header param order on iter %d: %+v", i, bun.Parameters)
		}
	}

	// #43: Unicode-escaped sentinel string in JSON must not collide with generated raw-JSON sentinel.
	escapedSentinel := []byte(`{"password":123456,"role":"\u005f\u005fARTEX_RAW_JSON_PARAM\u005f\u005fARTEX_POC_PASSWORD_1\u005f\u005f"}`)
	b43 := makePoCBinding(t, dir, 643, 1, "proof", "POST", "https://r3.example.test/esc",
		"POST /esc HTTP/1.1\r\nHost: r3.example.test\r\nContent-Type: application/json\r\n\r\n",
		"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n",
		200, "application/json", escapedSentinel, []byte(`{"ok":true}`))
	bun43, err := BuildPoCBundle(&db.DBFinding{ID: 643, Name: "R3 #43", Severity: "high", TrafficBindings: []db.FindingTrafficBinding{b43}}, store, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	replayed43, err := SubstitutePoCBody(bun43.Steps[0].BodyText, bun43.Steps[0].BodyEncoding, bun43.Parameters, map[string]string{bun43.Parameters[0].Name: "654321"})
	if err != nil {
		t.Fatal(err)
	}
	var obj43 map[string]any
	dec43 := json.NewDecoder(strings.NewReader(replayed43))
	dec43.UseNumber()
	if err := dec43.Decode(&obj43); err != nil {
		t.Fatalf("#43 invalid JSON: %q (%v)", replayed43, err)
	}
	if obj43["role"] != "__ARTEX_RAW_JSON_PARAM__ARTEX_POC_PASSWORD_1__" {
		t.Fatalf("#43 escaped sentinel string was corrupted: %#v", obj43["role"])
	}
	if num, ok := obj43["password"].(json.Number); !ok || num.String() != "654321" {
		t.Fatalf("#43 numeric password mismatch: %#v", obj43["password"])
	}

	// #40: Absolute monotonic deadline enforced during slow-drip response headers in repro.py.
	if pyBin, err := exec.LookPath("python3"); err == nil {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		go func() {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			defer conn.Close()
			buf := make([]byte, 1024)
			_, _ = conn.Read(buf)
			_, _ = conn.Write([]byte("HTTP/1.1 200 OK\r\n"))
			for i := range 15 {
				time.Sleep(120 * time.Millisecond)
				if _, werr := fmt.Fprintf(conn, "X-Drip-%d: ok\r\n", i); werr != nil {
					return
				}
			}
			_, _ = conn.Write([]byte("Content-Length: 2\r\n\r\nok"))
		}()

		b40 := makePoCBinding(t, dir, 640, 1, "proof", "GET", "https://orig.example.test/drip-headers",
			"GET /drip-headers HTTP/1.1\r\nHost: orig.example.test\r\n\r\n",
			"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n",
			200, "text/plain", nil, []byte("expected response marker"))
		bun40, _ := BuildPoCBundle(&db.DBFinding{ID: 640, Name: "R3 #40", Severity: "low", TrafficBindings: []db.FindingTrafficBinding{b40}}, store, time.Now())
		py40 := filepath.Join(t.TempDir(), "drip_hdr.py")
		_ = os.WriteFile(py40, []byte(RenderReproPython(bun40)), 0o700)

		start := time.Now()
		out, err := exec.Command(pyBin, py40, "--base-url", "http://"+ln.Addr().String(), "--timeout", "0.4", "--json").CombinedOutput()
		elapsed := time.Since(start)
		var ee *exec.ExitError
		if !errors.As(err, &ee) || ee.ExitCode() != 2 || !strings.Contains(string(out), `"request_timeout"`) {
			t.Fatalf("#40 slow-drip header deadline failed: err=%v elapsed=%v out=%s", err, elapsed, out)
		}
		if elapsed > 1*time.Second {
			t.Fatalf("#40 watchdog did not bound slow-drip headers: elapsed=%v", elapsed)
		}
	}
}

// Regression tests for CodeRabbit R4 Major #47 and Minors #45, #46.
func TestR4Major47AndMinors45_46(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	store := New(nil, nil, dir)

	// #47: Trailing malformed JSON document after valid '{}' must fail closed (json_parse_failed)
	// and never leak escaped sensitive key/value.
	trailingMalformed := []byte(`{} {"broken": invalid, "pass\u0077ord":"probe-password"}`)
	b47 := makePoCBinding(t, dir, 747, 1, "proof", "POST", "https://r4.example.test/trail",
		"POST /trail HTTP/1.1\r\nHost: r4.example.test\r\nContent-Type: application/json\r\n\r\n",
		"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n",
		200, "text/plain", trailingMalformed, []byte("ok marker"))
	bun47, err := BuildPoCBundle(&db.DBFinding{ID: 747, Name: "R4 #47", Severity: "high", TrafficBindings: []db.FindingTrafficBinding{b47}}, store, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	raw47, _ := MarshalPoCBundleJSON(bun47)
	if !bun47.Steps[0].NonReplayable || !slices.Contains(bun47.Steps[0].NonReplayableReasons, "json_parse_failed") || strings.Contains(string(raw47), "probe-password") {
		t.Fatalf("#47 trailing malformed JSON leaked or not withheld: step=%+v", bun47.Steps[0])
	}

	// #47b: Fully valid secret-free NDJSON remains replayable verbatim!
	validNDJSON := []byte("{\"a\":1}\n{\"b\":2}")
	b47Clean := makePoCBinding(t, dir, 748, 1, "proof", "POST", "https://r4.example.test/ndjson",
		"POST /ndjson HTTP/1.1\r\nHost: r4.example.test\r\nContent-Type: application/json\r\n\r\n",
		"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n",
		200, "text/plain", validNDJSON, []byte("ok marker"))
	bun47Clean, err := BuildPoCBundle(&db.DBFinding{ID: 748, Name: "R4 #47b", Severity: "low", TrafficBindings: []db.FindingTrafficBinding{b47Clean}}, store, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if bun47Clean.Steps[0].NonReplayable || bun47Clean.Steps[0].BodyText != string(validNDJSON) {
		t.Fatalf("#47b valid secret-free NDJSON was altered or withheld: %+v", bun47Clean.Steps[0])
	}

	// #46: Declared application/graphql request body stays replayable as text.
	gqlBody := []byte(`{ user(id: "1") { id name } }`)
	b46 := makePoCBinding(t, dir, 746, 1, "proof", "POST", "https://r4.example.test/graphql",
		"POST /graphql HTTP/1.1\r\nHost: r4.example.test\r\nContent-Type: application/graphql\r\n\r\n",
		"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n",
		200, "application/json", gqlBody, []byte(`{"data":{"user":{"id":"1","name":"alice"}}}`))
	bun46, err := BuildPoCBundle(&db.DBFinding{ID: 746, Name: "R4 #46", Severity: "high", TrafficBindings: []db.FindingTrafficBinding{b46}}, store, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if bun46.Steps[0].NonReplayable || bun46.Steps[0].BodyText != string(gqlBody) || bun46.Steps[0].BodyEncoding != "text" {
		t.Fatalf("#46 GraphQL request body was incorrectly withheld or modified: %+v", bun46.Steps[0])
	}

	// #45 & #49: Watchdog callback in repro.py binds per-step sock & flag via
	// default args and uses only those bound parameters inside its body.
	py := RenderReproPython(bun46)
	const watchdogDef = "def _abort_on_deadline(sock=active_sock, flag=step_timed_out):"
	const watchdogNext = "watchdog = threading.Timer("
	startIdx := strings.Index(py, watchdogDef)
	if startIdx < 0 {
		t.Fatal("#45 repro.py watchdog callback must bind per-step sock and flag defaults")
	}
	afterDef := py[startIdx+len(watchdogDef):]
	endIdx := strings.Index(afterDef, watchdogNext)
	if endIdx < 0 {
		t.Fatal("#49 missing watchdog Timer setup after _abort_on_deadline definition")
	}
	watchdogBody := afterDef[:endIdx]
	if !strings.Contains(watchdogBody, "flag[0] = True") ||
		!strings.Contains(watchdogBody, "sock.shutdown(socket.SHUT_RDWR)") ||
		!strings.Contains(watchdogBody, "sock.close()") {
		t.Fatalf("#49 _abort_on_deadline body must use bound flag and sock parameters; got:\n%s", watchdogBody)
	}
	if strings.Contains(watchdogBody, "step_timed_out") || strings.Contains(watchdogBody, "active_sock") {
		t.Fatalf("#49 _abort_on_deadline body must not reference outer loop variables step_timed_out or active_sock; got:\n%s", watchdogBody)
	}
}

func TestR5Major50AndMinor1(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	store := New(nil, nil, dir)

	// #50a: Non-JSON Content-Type (application/javascript) with JSON-shaped body
	// and \uXXXX-escaped sensitive key must be sanitized through the JSON path.
	escapedJSBody := []byte(`{"pass\u0077ord":"review-only-password","action":"login"}`)
	bJS := makePoCBinding(t, dir, 750, 1, "proof", "POST", "https://r5.example.test/js-login",
		"POST /js-login HTTP/1.1\r\nHost: r5.example.test\r\nContent-Type: application/javascript\r\n\r\n",
		"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n",
		200, "application/json", escapedJSBody, []byte(`{"status":"authenticated_marker"}`))
	bunJS, err := BuildPoCBundle(&db.DBFinding{ID: 750, Name: "R5 #50a", Severity: "high", TrafficBindings: []db.FindingTrafficBinding{bJS}}, store, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	rawJS, _ := MarshalPoCBundleJSON(bunJS)
	pyJS := RenderReproPython(bunJS)
	shJS := RenderReproShell(bunJS)
	for label, doc := range map[string]string{"poc.json": string(rawJS), "repro.py": pyJS, "repro.sh": shJS} {
		if strings.Contains(doc, "review-only-password") {
			t.Fatalf("#50a leaked secret into %s", label)
		}
	}
	if bunJS.Steps[0].NonReplayable || bunJS.Steps[0].BodyEncoding != "json" || !strings.Contains(bunJS.Steps[0].BodyText, "{{ARTEX_POC_PASSWORD_1}}") {
		t.Fatalf("#50a expected parameterized JSON body for application/javascript payload; got step=%+v", bunJS.Steps[0])
	}

	// #50b: Non-JSON Content-Type (application/graphql) carrying a valid JSON body
	// with an escaped sensitive key is also parameterized with zero leak.
	bGQLJSON := makePoCBinding(t, dir, 751, 1, "proof", "POST", "https://r5.example.test/gql-json",
		"POST /gql-json HTTP/1.1\r\nHost: r5.example.test\r\nContent-Type: application/graphql\r\n\r\n",
		"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n",
		200, "application/json", escapedJSBody, []byte(`{"status":"authenticated_marker"}`))
	bunGQLJSON, err := BuildPoCBundle(&db.DBFinding{ID: 751, Name: "R5 #50b", Severity: "high", TrafficBindings: []db.FindingTrafficBinding{bGQLJSON}}, store, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	rawGQLJSON, _ := MarshalPoCBundleJSON(bunGQLJSON)
	if strings.Contains(string(rawGQLJSON), "review-only-password") || !strings.Contains(bunGQLJSON.Steps[0].BodyText, "{{ARTEX_POC_PASSWORD_1}}") {
		t.Fatalf("#50b expected parameterized JSON body for application/graphql JSON payload; got step=%+v", bunGQLJSON.Steps[0])
	}

	// #50c: Non-JSON Content-Type (application/javascript) with malformed JSON
	// containing \u escapes must fail closed (json_parse_failed) with zero leak.
	malformedJS := []byte(`{"broken": invalid, "pass\u0077ord":"review-only-password"}`)
	bJSMal := makePoCBinding(t, dir, 752, 1, "proof", "POST", "https://r5.example.test/js-malformed",
		"POST /js-malformed HTTP/1.1\r\nHost: r5.example.test\r\nContent-Type: application/javascript\r\n\r\n",
		"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n",
		200, "text/plain", malformedJS, []byte("ok marker"))
	bunJSMal, err := BuildPoCBundle(&db.DBFinding{ID: 752, Name: "R5 #50c", Severity: "high", TrafficBindings: []db.FindingTrafficBinding{bJSMal}}, store, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	rawJSMal, _ := MarshalPoCBundleJSON(bunJSMal)
	if !bunJSMal.Steps[0].NonReplayable || !slices.Contains(bunJSMal.Steps[0].NonReplayableReasons, "json_parse_failed") || strings.Contains(string(rawJSMal), "review-only-password") {
		t.Fatalf("#50c expected malformed JSON-shaped application/javascript payload to fail closed; got step=%+v", bunJSMal.Steps[0])
	}

	// #50d: Declared application/graphql with a GraphQL query (non-JSON, no \u)
	// continues to fall through cleanly and stay replayable as text.
	gqlQuery := []byte(`{ user(id: "1") { id name } }`)
	bGQL := makePoCBinding(t, dir, 753, 1, "proof", "POST", "https://r5.example.test/graphql",
		"POST /graphql HTTP/1.1\r\nHost: r5.example.test\r\nContent-Type: application/graphql\r\n\r\n",
		"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n",
		200, "application/json", gqlQuery, []byte(`{"data":{"user":{"id":"1","name":"alice"}}}`))
	bunGQL, err := BuildPoCBundle(&db.DBFinding{ID: 753, Name: "R5 #50d", Severity: "high", TrafficBindings: []db.FindingTrafficBinding{bGQL}}, store, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if bunGQL.Steps[0].NonReplayable || bunGQL.Steps[0].BodyEncoding != "text" || bunGQL.Steps[0].BodyText != string(gqlQuery) {
		t.Fatalf("#50d expected application/graphql query to remain replayable as text; got step=%+v", bunGQL.Steps[0])
	}

	// #1: trimTruncatedUTF8 trims only genuine split multibyte UTF-8 runes (2/3/4 bytes)
	// and never strips invalid trailing binary bytes (e.g. 0xFF) or NUL buffers.
	for _, tc := range []struct {
		name      string
		in        []byte
		wantValid bool
		wantLen   int
	}{
		{name: "split_2byte", in: []byte{'o', 'k', 0xC3}, wantValid: true, wantLen: 2},
		{name: "split_3byte_1", in: []byte{'o', 'k', 0xE2}, wantValid: true, wantLen: 2},
		{name: "split_3byte_2", in: []byte{'o', 'k', 0xE2, 0x82}, wantValid: true, wantLen: 2},
		{name: "split_4byte_3", in: []byte{'o', 'k', 0xF0, 0x9F, 0x98}, wantValid: true, wantLen: 2},
		{name: "invalid_0xff_tail", in: []byte{'o', 'k', 0xFF}, wantValid: false, wantLen: 3},
		{name: "stray_continuation", in: []byte{'o', 'k', 0x80}, wantValid: false, wantLen: 3},
		{name: "nul_with_split_rune", in: []byte{'o', 0x00, 0xE2}, wantValid: false, wantLen: 3},
		{name: "invalid_mid_plus_split", in: []byte{0xFF, 'o', 'k', 0xE2}, wantValid: false, wantLen: 4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := trimTruncatedUTF8(tc.in)
			if len(got) != tc.wantLen {
				t.Fatalf("len(trimTruncatedUTF8(%x)) = %d, want %d", tc.in, len(got), tc.wantLen)
			}
			if tc.wantValid && !utf8.Valid(got) {
				t.Fatalf("expected valid UTF-8 after trim, got %x", got)
			}
			if !tc.wantValid && bytes.IndexByte(got, 0) < 0 && utf8.Valid(got) {
				t.Fatalf("expected binary/invalid UTF-8 to remain invalid, got %x", got)
			}
		})
	}

	// #1b: Truncated response ending in invalid binary byte 0xFF remains classified as binary
	// (no text markers extracted), whereas a split 4-byte UTF-8 rune retains its markers.
	respPrefix := "SQL syntax error marker line here\n"
	binTruncResp := append([]byte(respPrefix), bytes.Repeat([]byte("z"), PoCMaxBodyBytes-len(respPrefix)-1)...)
	binTruncResp = append(binTruncResp, 0xFF, 'x') // byte PoCMaxBodyBytes-1 is 0xFF (not a UTF-8 prefix)
	bBinResp := makePoCBinding(t, dir, 754, 1, "proof", "GET", "https://r5.example.test/bin-resp",
		"GET /bin-resp HTTP/1.1\r\nHost: r5.example.test\r\n\r\n",
		"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n\r\n",
		200, "application/octet-stream", nil, binTruncResp)
	bunBinResp, err := BuildPoCBundle(&db.DBFinding{ID: 754, Name: "R5 #1b-bin", Severity: "medium", TrafficBindings: []db.FindingTrafficBinding{bBinResp}}, store, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if len(bunBinResp.Steps[0].Expected.BodyContains) != 0 {
		t.Fatalf("#1b truncated binary response ending in 0xFF should remain binary with no text markers; got %v", bunBinResp.Steps[0].Expected.BodyContains)
	}

	utf8Split4Resp := append([]byte(respPrefix), bytes.Repeat([]byte("z"), PoCMaxBodyBytes-len(respPrefix)-3)...)
	utf8Split4Resp = append(utf8Split4Resp, []byte("😀tail")...) // 4-byte rune split across 256 KiB cap
	bUTF8Resp := makePoCBinding(t, dir, 755, 1, "proof", "GET", "https://r5.example.test/utf8-resp",
		"GET /utf8-resp HTTP/1.1\r\nHost: r5.example.test\r\n\r\n",
		"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n",
		200, "text/plain", nil, utf8Split4Resp)
	bunUTF8Resp, err := BuildPoCBundle(&db.DBFinding{ID: 755, Name: "R5 #1b-utf8", Severity: "high", TrafficBindings: []db.FindingTrafficBinding{bUTF8Resp}}, store, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(bunUTF8Resp.Steps[0].Expected.BodyContains, func(m string) bool { return strings.Contains(m, "SQL syntax") }) {
		t.Fatalf("#1b truncated 4-byte UTF-8 response lost markers: %v", bunUTF8Resp.Steps[0].Expected.BodyContains)
	}
}

func TestR6NestedSensitiveJSONLinearSentinelsAndGraphQLUnicode(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	store := New(nil, nil, dir)

	// 1. Nested sensitive JSON objects inside arrays/containers preserve sensitive
	// ancestor context across both application/json and application/javascript.
	nestedBodies := []struct {
		name      string
		ct        string
		body      string
		forbidden []string
	}{
		{
			name:      "json_credentials_array_objects",
			ct:        "application/json",
			body:      `{"credentials":[{"type":"password","value":"probe-nested-value"}],"action":"login"}`,
			forbidden: []string{"probe-nested-value"},
		},
		{
			name:      "js_credentials_array_objects",
			ct:        "application/javascript",
			body:      `{"credentials":[{"type":"password","value":"probe-nested-value"}],"action":"login"}`,
			forbidden: []string{"probe-nested-value"},
		},
		{
			name:      "deep_nested_typed_secrets",
			ct:        "application/json",
			body:      `{"secrets":{"nested":[{"pin":987654,"active":true,"data":"probe-deep-secret"}]},"public":"keep-visible"}`,
			forbidden: []string{"987654", "probe-deep-secret"},
		},
	}
	for i, tc := range nestedBodies {
		b := makePoCBinding(t, dir, int64(760+i), 1, "proof", "POST", "https://r6.example.test/nested",
			"POST /nested HTTP/1.1\r\nHost: r6.example.test\r\nContent-Type: "+tc.ct+"\r\n\r\n",
			"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n",
			200, "application/json", []byte(tc.body), []byte(`{"status":"authenticated_marker"}`))
		bun, err := BuildPoCBundle(&db.DBFinding{ID: int64(760 + i), Name: tc.name, Severity: "high", TrafficBindings: []db.FindingTrafficBinding{b}}, store, time.Now())
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if bun.Steps[0].NonReplayable || bun.Steps[0].BodyEncoding != "json" || len(bun.Parameters) == 0 {
			t.Fatalf("%s: expected replayable parameterized JSON step; got params=%d step=%+v", tc.name, len(bun.Parameters), bun.Steps[0])
		}
		rawJSON, _ := MarshalPoCBundleJSON(bun)
		py := RenderReproPython(bun)
		sh := RenderReproShell(bun)
		for _, secret := range tc.forbidden {
			for label, doc := range map[string]string{"poc.json": string(rawJSON), "repro.py": py, "repro.sh": sh} {
				if strings.Contains(doc, secret) {
					t.Fatalf("%s: secret %q leaked into %s", tc.name, secret, label)
				}
			}
		}
		if tc.name == "deep_nested_typed_secrets" && !strings.Contains(bun.Steps[0].BodyText, "keep-visible") {
			t.Fatalf("%s: non-sensitive sibling field was unexpectedly altered: %s", tc.name, bun.Steps[0].BodyText)
		}
	}

	// 2. Harmless Unicode escapes in secret-free application/graphql remain replayable,
	// while escaped sensitive keys or malformed \u escapes still fail closed.
	gqlSafeUnicode := []byte(`{ user(id: "\u0031", emoji: "\uD83D\uDE00") { id } }`)
	bGQLSafe := makePoCBinding(t, dir, 766, 1, "proof", "POST", "https://r6.example.test/graphql",
		"POST /graphql HTTP/1.1\r\nHost: r6.example.test\r\nContent-Type: application/graphql\r\n\r\n",
		"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n",
		200, "application/json", gqlSafeUnicode, []byte(`{"data":{"user":{"id":"1"}}}`))
	bunGQLSafe, err := BuildPoCBundle(&db.DBFinding{ID: 766, Name: "R6 GraphQL safe unicode", Severity: "medium", TrafficBindings: []db.FindingTrafficBinding{bGQLSafe}}, store, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if bunGQLSafe.Steps[0].NonReplayable || bunGQLSafe.Steps[0].BodyEncoding != "text" || bunGQLSafe.Steps[0].BodyText != string(gqlSafeUnicode) {
		t.Fatalf("secret-free GraphQL with \\u escapes should stay replayable; got step=%+v", bunGQLSafe.Steps[0])
	}

	for i, bad := range []struct {
		name   string
		body   string
		secret string
	}{
		{name: "gql_escaped_password_braced", body: `{ login(pass\u{77}ord: "secret-val") { ok } }`, secret: "secret-val"},
		{name: "gql_escaped_password_4hex", body: `{ login(pass\u0077ord: "secret-val") { ok } }`, secret: "secret-val"},
		{name: "gql_mutation_escaped_password", body: `mutation { login(pass\u0077ord: "secret-val") { ok } }`, secret: "secret-val"},
		{name: "gql_malformed_unicode", body: `{ user(id: "\u003") { id } }`, secret: ""},
		{name: "gql_lone_surrogate", body: `{ user(id: "\uD800") { id } }`, secret: ""},
	} {
		bBad := makePoCBinding(t, dir, int64(767+i), 1, "proof", "POST", "https://r6.example.test/graphql",
			"POST /graphql HTTP/1.1\r\nHost: r6.example.test\r\nContent-Type: application/graphql\r\n\r\n",
			"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n",
			200, "application/json", []byte(bad.body), []byte(`{"data":{"ok":true}}`))
		bunBad, err := BuildPoCBundle(&db.DBFinding{ID: int64(767 + i), Name: bad.name, Severity: "high", TrafficBindings: []db.FindingTrafficBinding{bBad}}, store, time.Now())
		if err != nil {
			t.Fatalf("%s: %v", bad.name, err)
		}
		rawBad, _ := MarshalPoCBundleJSON(bunBad)
		if !bunBad.Steps[0].NonReplayable {
			t.Fatalf("%s: expected step to be withheld (NonReplayable=true); got step=%+v", bad.name, bunBad.Steps[0])
		}
		if bad.secret != "" && strings.Contains(string(rawBad), bad.secret) {
			t.Fatalf("%s: leaked secret %q into poc.json", bad.name, bad.secret)
		}
	}
}

func TestR6LinearJSONSentinelReplacementMemory(t *testing.T) {
	dir := t.TempDir()
	store := New(nil, nil, dir)

	// Single-pass O(N) typed JSON sentinel replacement on 4,000 numeric credentials.
	var arr strings.Builder
	arr.Grow(4000 * 20)
	arr.WriteByte('[')
	for i := 1; i <= 4000; i++ {
		if i > 1 {
			arr.WriteByte(',')
		}
		fmt.Fprintf(&arr, `{"password":%d}`, 100000+i)
	}
	arr.WriteByte(']')
	bulkBytes := []byte(arr.String())
	bBulk := makePoCBinding(t, dir, 765, 1, "proof", "POST", "https://r6.example.test/bulk",
		"POST /bulk HTTP/1.1\r\nHost: r6.example.test\r\nContent-Type: application/json\r\n\r\n",
		"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n",
		200, "application/json", bulkBytes, []byte(`{"status":"bulk_ok_marker"}`))

	// Direct micro-check on replaceJSONRawSentinels: 4,000 distinct sentinels
	// must run in a single O(N) pass (< 4 MiB, vs >800 MiB with quadratic ReplaceAll).
	directSet := make(map[string]struct{}, 4000)
	var encodedWithSentinels strings.Builder
	encodedWithSentinels.Grow(4000 * 64)
	encodedWithSentinels.WriteByte('[')
	for i := 1; i <= 4000; i++ {
		if i > 1 {
			encodedWithSentinels.WriteByte(',')
		}
		name := fmt.Sprintf("ARTEX_POC_PASSWORD_%d", i)
		directSet[name] = struct{}{}
		fmt.Fprintf(&encodedWithSentinels, `{"password":"%s%s__"}`, jsonRawSentinelPrefix, name)
	}
	encodedWithSentinels.WriteByte(']')
	directIn := encodedWithSentinels.String()
	var dirBefore, dirAfter runtime.MemStats
	runtime.ReadMemStats(&dirBefore)
	directOut := replaceJSONRawSentinels(directIn, jsonRawSentinelPrefix, directSet)
	runtime.ReadMemStats(&dirAfter)
	if strings.Contains(directOut, jsonRawSentinelPrefix) ||
		!strings.Contains(directOut, `"password":{{ARTEX_POC_PASSWORD_1}}`) ||
		!strings.Contains(directOut, `"password":{{ARTEX_POC_PASSWORD_4000}}`) {
		t.Fatalf("replaceJSONRawSentinels did not rewrite all 4,000 sentinels cleanly")
	}
	if dirAlloc := dirAfter.TotalAlloc - dirBefore.TotalAlloc; dirAlloc > 4<<20 {
		t.Fatalf("replaceJSONRawSentinels allocated %d bytes (>4 MiB) on 4,000 sentinels; expected O(N) single pass", dirAlloc)
	}

	// Warm up lazy one-time secret-detector regex compilation before measuring
	// end-to-end sanitizeRequestBodyBytes allocations on 4,000 numeric credentials.
	_ = redactText("warmup")

	params := newParamRegistry()
	var memBefore, memAfter runtime.MemStats
	runtime.ReadMemStats(&memBefore)
	res := sanitizeRequestBodyBytes(bulkBytes, "application/json", "application/json", 0, params)
	runtime.ReadMemStats(&memAfter)

	if res.withheldReason != "" || len(params.list()) != 4000 {
		t.Fatalf("bulk numeric JSON: withheld=%q params=%d, want empty & 4000", res.withheldReason, len(params.list()))
	}
	if strings.Contains(res.text, "100001") || strings.Contains(res.text, "104000") ||
		strings.Contains(res.text, jsonRawSentinelPrefix) {
		t.Fatalf("bulk numeric JSON leaked raw value or unresolved sentinel")
	}
	if !strings.Contains(res.text, `"password":{{ARTEX_POC_PASSWORD_1}}`) ||
		!strings.Contains(res.text, `"password":{{ARTEX_POC_PASSWORD_4000}}`) {
		t.Fatalf("bulk numeric JSON missing expected unquoted placeholders")
	}
	// Quadratic strings.ReplaceAll previously allocated >800 MiB; single-pass O(N)
	// stays well below 128 MiB even with -race sync.Pool overhead in redactText.
	if allocDelta := memAfter.TotalAlloc - memBefore.TotalAlloc; allocDelta > 128<<20 {
		t.Fatalf("bulk 4000-sentinel sanitizeRequestBodyBytes allocated %d bytes (>128 MiB), possible regression to quadratic replacement", allocDelta)
	}

	// Also verify full BuildPoCBundle end-to-end on the 4,000-entry payload.
	bunBulk, err := BuildPoCBundle(&db.DBFinding{ID: 765, Name: "R6 bulk numeric sentinels", Severity: "high", TrafficBindings: []db.FindingTrafficBinding{bBulk}}, store, time.Now())
	if err != nil {
		t.Fatalf("BuildPoCBundle bulk numeric JSON: %v", err)
	}
	if bunBulk.Steps[0].NonReplayable || len(bunBulk.Parameters) != 4000 {
		t.Fatalf("BuildPoCBundle bulk numeric JSON: NonReplayable=%v params=%d, want false & 4000", bunBulk.Steps[0].NonReplayable, len(bunBulk.Parameters))
	}
}

func TestR7GraphQLTokenCheckJSFailClosedAndLinearBraceDecode(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	store := New(nil, nil, dir)

	// 1 & 2. Fail-closed cases:
	// - application/javascript carrying \x77 alongside valid \u0031
	// - application/graphql with # comment or comma between sensitive ident and ':' (with and without \u)
	// - application/graphql block string or unrecognized \x escape
	for i, tc := range []struct {
		name   string
		ct     string
		body   string
		secret string
	}{
		{
			name:   "js_hex_escape_with_unicode",
			ct:     "application/javascript",
			body:   `{"x":"\u0031","pass\x77ord":"review-only-password"}`,
			secret: "review-only-password",
		},
		{
			name:   "gql_comment_between_key_and_colon_with_unicode",
			ct:     "application/graphql",
			body:   "{ login(password # comment\n: \"review-only-password\", id: \"\\u0031\") { ok } }",
			secret: "review-only-password",
		},
		{
			name:   "gql_comma_between_key_and_colon_with_unicode",
			ct:     "application/graphql",
			body:   `{ login(password,: "review-only-password", id: "\u0031") { ok } }`,
			secret: "review-only-password",
		},
		{
			name:   "gql_comment_between_key_and_colon_no_unicode",
			ct:     "application/graphql",
			body:   "{ login(password # comment\n: \"review-only-password\") { ok } }",
			secret: "review-only-password",
		},
		{
			name:   "gql_mutation_comment_no_unicode",
			ct:     "application/graphql",
			body:   "mutation { login(password # comment\n: \"review-only-password\") { ok } }",
			secret: "review-only-password",
		},
		{
			name:   "gql_block_string_fail_closed",
			ct:     "application/graphql",
			body:   `{ user(bio: """review-only-password""", id: "\u0031") { id } }`,
			secret: "review-only-password",
		},
		{
			name:   "gql_invalid_hex_escape",
			ct:     "application/graphql",
			body:   `{ user(id: "\x31") { id } }`,
			secret: "",
		},
	} {
		b := makePoCBinding(t, dir, int64(780+i), 1, "proof", "POST", "https://r7.example.test/check",
			"POST /check HTTP/1.1\r\nHost: r7.example.test\r\nContent-Type: "+tc.ct+"\r\n\r\n",
			"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n",
			200, "application/json", []byte(tc.body), []byte(`{"status":"ok_marker"}`))
		bun, err := BuildPoCBundle(&db.DBFinding{ID: int64(780 + i), Name: tc.name, Severity: "high", TrafficBindings: []db.FindingTrafficBinding{b}}, store, time.Now())
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		raw, _ := MarshalPoCBundleJSON(bun)
		py := RenderReproPython(bun)
		sh := RenderReproShell(bun)
		if !bun.Steps[0].NonReplayable {
			t.Fatalf("%s: expected step to be withheld (NonReplayable=true); got step=%+v", tc.name, bun.Steps[0])
		}
		if tc.secret != "" {
			for label, doc := range map[string]string{"poc.json": string(raw), "repro.py": py, "repro.sh": sh} {
				if strings.Contains(doc, tc.secret) {
					t.Fatalf("%s: leaked secret %q into %s", tc.name, tc.secret, label)
				}
			}
		}
	}

	// Secret-free application/graphql with \u escape stays replayable as text.
	safeGQL := []byte(`{ user(id: "\u0031") { id name } }`)
	bSafe := makePoCBinding(t, dir, 790, 1, "proof", "POST", "https://r7.example.test/graphql",
		"POST /graphql HTTP/1.1\r\nHost: r7.example.test\r\nContent-Type: application/graphql\r\n\r\n",
		"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n",
		200, "application/json", safeGQL, []byte(`{"data":{"user":{"id":"1","name":"alice"}}}`))
	bunSafe, err := BuildPoCBundle(&db.DBFinding{ID: 790, Name: "R7 safe graphql", Severity: "medium", TrafficBindings: []db.FindingTrafficBinding{bSafe}}, store, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if bunSafe.Steps[0].NonReplayable || bunSafe.Steps[0].BodyEncoding != "text" || bunSafe.Steps[0].BodyText != string(safeGQL) {
		t.Fatalf("secret-free GraphQL query should remain replayable; got step=%+v", bunSafe.Steps[0])
	}

	// 3. Repeated unclosed `\u{` (256 KiB) in decodeUnicodeEscapes must run in O(N) (<50ms).
	repeated := strings.Repeat(`\u{`, (PoCMaxBodyBytes/3)+1)
	start := time.Now()
	_, ok := decodeUnicodeEscapes(repeated, false)
	elapsed := time.Since(start)
	if !ok {
		t.Fatalf("non-strict decodeUnicodeEscapes unexpectedly returned ok=false")
	}
	if elapsed > 200*time.Millisecond {
		t.Fatalf("decodeUnicodeEscapes on 256 KiB repeated \\u{ took %v (>200ms), possible quadratic scan", elapsed)
	}
	if _, strictOK := decodeUnicodeEscapes(repeated, true); strictOK {
		t.Fatalf("strict decodeUnicodeEscapes must fail closed on unclosed \\u{")
	}
}

// assertNoSecretInBundleArtifacts checks poc.json (including decoded body_base64
// payloads), repro.py (including decoded _BUNDLE_B64 JSON and any nested
// body_base64 payloads), and repro.sh for raw secret leaks.
func assertNoSecretInBundleArtifacts(t *testing.T, label string, bun *PoCBundle, secrets ...string) {
	t.Helper()
	raw, err := MarshalPoCBundleJSON(bun)
	if err != nil {
		t.Fatalf("%s: marshal poc.json: %v", label, err)
	}
	py := RenderReproPython(bun)
	sh := RenderReproShell(bun)

	docs := map[string]string{
		"poc.json": string(raw),
		"repro.py": py,
		"repro.sh": sh,
	}
	var parsed PoCBundle
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatalf("%s: unmarshal poc.json: %v", label, err)
	}
	for i, step := range parsed.Steps {
		if step.BodyBase64 != "" {
			dec, err := base64.StdEncoding.DecodeString(step.BodyBase64)
			if err != nil {
				t.Fatalf("%s: decode step %d body_base64: %v", label, i, err)
			}
			docs[fmt.Sprintf("poc.json/step[%d]/body_base64", i)] = string(dec)
		}
	}
	if start := strings.Index(py, "_BUNDLE_B64 = (\n"); start >= 0 {
		rest := py[start+len("_BUNDLE_B64 = (\n"):]
		if end := strings.Index(rest, ")\n"); end >= 0 {
			var b64 strings.Builder
			for line := range strings.SplitSeq(rest[:end], "\n") {
				line = strings.TrimSpace(line)
				line = strings.Trim(line, `"`)
				b64.WriteString(line)
			}
			decBundle, err := base64.StdEncoding.DecodeString(b64.String())
			if err != nil {
				t.Fatalf("%s: decode repro.py _BUNDLE_B64: %v", label, err)
			}
			docs["repro.py/_BUNDLE_B64"] = string(decBundle)
			var pyParsed PoCBundle
			if err := json.Unmarshal(decBundle, &pyParsed); err == nil {
				for i, step := range pyParsed.Steps {
					if step.BodyBase64 != "" {
						decBody, err := base64.StdEncoding.DecodeString(step.BodyBase64)
						if err != nil {
							t.Fatalf("%s: decode repro.py step %d body_base64: %v", label, i, err)
						}
						docs[fmt.Sprintf("repro.py/_BUNDLE_B64/step[%d]/body_base64", i)] = string(decBody)
					}
				}
			}
		}
	}

	for _, secret := range secrets {
		if secret == "" {
			continue
		}
		for docName, doc := range docs {
			if strings.Contains(doc, secret) {
				t.Fatalf("%s: leaked %q into %s", label, secret, docName)
			}
		}
	}
}

func TestR8GraphQLCommentEscapesAndCredentialAliases(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	store := New(nil, nil, dir)

	// 1a. GraphQL comment containing backslash Unicode escape is withheld with zero leak.
	commentEscaped := "# {\"pass\\u0077ord\":\"probe-comment-value\"}\n{ user(id: \"1\") { id } }"
	bEscComment := makePoCBinding(t, dir, 800, 1, "proof", "POST", "https://r8.example.test/graphql",
		"POST /graphql HTTP/1.1\r\nHost: r8.example.test\r\nContent-Type: application/graphql\r\n\r\n",
		"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n",
		200, "application/json", []byte(commentEscaped), []byte(`{"data":{"user":{"id":"1"}}}`))
	bunEscComment, err := BuildPoCBundle(&db.DBFinding{ID: 800, Name: "R8 escaped comment", Severity: "high", TrafficBindings: []db.FindingTrafficBinding{bEscComment}}, store, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if !bunEscComment.Steps[0].NonReplayable {
		t.Fatalf("GraphQL comment with \\u escape must be withheld; got step=%+v", bunEscComment.Steps[0])
	}
	assertNoSecretInBundleArtifacts(t, "R8 escaped comment", bunEscComment, "probe-comment-value")

	// 1b. GraphQL # comments are stripped from exported bodies so harmless prose
	// queries stay replayable AND whitespace-separated secrets in comments
	// (e.g. `# password review-comment-value`) can never leak into artifacts.
	for i, tc := range []struct {
		body      string
		wantText  string
		forbidden string
	}{
		{
			body:     "# fetch user\n{ user(id: \"\\u0031\") { id } }",
			wantText: `{ user(id: "\u0031") { id } }`,
		},
		{
			body:     "# refresh the token\n{ user { id } }",
			wantText: `{ user { id } }`,
		},
		{
			body:      "# password review-comment-value\n{ user { id } }",
			wantText:  `{ user { id } }`,
			forbidden: "review-comment-value",
		},
	} {
		bHarmless := makePoCBinding(t, dir, int64(801+i*20), 1, "proof", "POST", "https://r8.example.test/graphql",
			"POST /graphql HTTP/1.1\r\nHost: r8.example.test\r\nContent-Type: application/graphql\r\n\r\n",
			"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n",
			200, "application/json", []byte(tc.body), []byte(`{"data":{"user":{"id":"1"}}}`))
		bunHarmless, err := BuildPoCBundle(&db.DBFinding{ID: int64(801 + i*20), Name: "R8 graphql comment strip", Severity: "medium", TrafficBindings: []db.FindingTrafficBinding{bHarmless}}, store, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		if bunHarmless.Steps[0].NonReplayable || bunHarmless.Steps[0].BodyText != tc.wantText || bunHarmless.Steps[0].BodyEncoding != "text" {
			t.Fatalf("GraphQL comment %q expected replayable BodyText=%q; got step=%+v", tc.body, tc.wantText, bunHarmless.Steps[0])
		}
		if tc.forbidden != "" {
			assertNoSecretInBundleArtifacts(t, "R8 comment stripped secret", bunHarmless, tc.forbidden)
		}
	}

	// 1c. GraphQL comment carrying explicit credential assignment still fails closed.
	commentAssign := "# apiToken: probe-comment-assign\n{ user(id: \"1\") { id } }"
	bCommentAssign := makePoCBinding(t, dir, 825, 1, "proof", "POST", "https://r8.example.test/graphql",
		"POST /graphql HTTP/1.1\r\nHost: r8.example.test\r\nContent-Type: application/graphql\r\n\r\n",
		"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n",
		200, "application/json", []byte(commentAssign), []byte(`{"data":{"user":{"id":"1"}}}`))
	bunCommentAssign, err := BuildPoCBundle(&db.DBFinding{ID: 825, Name: "R8 comment assignment", Severity: "high", TrafficBindings: []db.FindingTrafficBinding{bCommentAssign}}, store, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if !bunCommentAssign.Steps[0].NonReplayable {
		t.Fatalf("GraphQL comment with credential assignment must be withheld; got step=%+v", bunCommentAssign.Steps[0])
	}
	assertNoSecretInBundleArtifacts(t, "R8 comment assignment", bunCommentAssign, "probe-comment-assign")

	// 2. Credential aliases (apiToken, apiSecret, pw, user_pass, user-pass, userPass) caught across
	// GraphQL, JSON, and form bodies; non-credential counters, policies, real *pass words, and
	// pagination/cursor tokens remain non-sensitive.
	for _, nonSensitive := range []string{
		"tokenCount", "maxTokens", "passwordPolicy", "passwordMinLength", "secretCount", "keyCount",
		"hasToken", "primaryKey", "tokenizer", "keyword",
		"bypass", "compass", "surpass", "trespass", "canPass", "skipPass", "byPass",
		"nextToken", "pageToken", "prevToken", "previousToken", "cursorToken", "continuationToken",
		"resumeToken", "syncToken", "scrollToken", "offsetToken", "batchToken",
		"next_token", "page_token", "continuation_token", "next-page-token",
	} {
		if isSensitiveFieldName(nonSensitive) {
			t.Fatalf("isSensitiveFieldName(%q) = true, want false", nonSensitive)
		}
	}
	for _, sensitive := range []string{
		"apiToken", "apiSecret", "pw", "user_pass", "user-pass", "userPass",
		"oauth_token", "jwtToken", "signingKey", "masterKey", "encryptionKey",
	} {
		if !isSensitiveFieldName(sensitive) {
			t.Fatalf("isSensitiveFieldName(%q) = false, want true", sensitive)
		}
	}

	for i, tc := range []struct {
		name           string
		ct             string
		body           string
		wantWithheld   bool
		wantParams     int
		wantKeepSubstr string
	}{
		{
			name:           "json_aliases_pass_and_pagination",
			ct:             "application/json",
			body:           `{"apiToken":"probe-api-token","apiSecret":"probe-api-secret","pw":"probe-pw-val","user_pass":"plain-review-secret","user-pass":"plain-review-secret-2","userPass":"plain-review-secret-3","password":123456,"tokenCount":5,"maxTokens":100,"nextToken":"cursor-abc","pageToken":"page-xyz","bypass":true}`,
			wantWithheld:   false,
			wantParams:     7,
			wantKeepSubstr: `"nextToken":"cursor-abc"`,
		},
		{
			name:           "form_aliases_pass_and_pagination",
			ct:             "application/x-www-form-urlencoded",
			body:           "apiToken=probe-api-token&apiSecret=probe-api-secret&pw=probe-pw-val&user_pass=plain-review-secret&user-pass=plain-review-secret-2&userPass=plain-review-secret-3&tokenCount=5&maxTokens=100&nextToken=cursor-abc&pageToken=page-xyz",
			wantWithheld:   false,
			wantParams:     6,
			wantKeepSubstr: "nextToken=cursor-abc&pageToken=page-xyz",
		},
		{
			name:         "graphql_apiToken",
			ct:           "application/graphql",
			body:         `{ login(apiToken: "probe-api-token") { ok } }`,
			wantWithheld: true,
		},
		{
			name:         "graphql_apiSecret",
			ct:           "application/graphql",
			body:         `{ login(apiSecret: "probe-api-secret") { ok } }`,
			wantWithheld: true,
		},
		{
			name:         "graphql_pw",
			ct:           "application/graphql",
			body:         `{ login(pw: "probe-pw-val") { ok } }`,
			wantWithheld: true,
		},
		{
			name:         "graphql_user_pass",
			ct:           "application/graphql",
			body:         `{ login(user_pass: "plain-review-secret") { ok } }`,
			wantWithheld: true,
		},
		{
			name:         "graphql_userPass",
			ct:           "application/graphql",
			body:         `{ login(userPass: "plain-review-secret-3") { ok } }`,
			wantWithheld: true,
		},
		{
			name:           "graphql_pagination_nextToken_replayable",
			ct:             "application/graphql",
			body:           `{ items(nextToken: "cursor-abc", pageToken: "page-xyz") { id } }`,
			wantWithheld:   false,
			wantParams:     0,
			wantKeepSubstr: `nextToken: "cursor-abc"`,
		},
	} {
		b := makePoCBinding(t, dir, int64(802+i), 1, "proof", "POST", "https://r8.example.test/alias",
			"POST /alias HTTP/1.1\r\nHost: r8.example.test\r\nContent-Type: "+tc.ct+"\r\n\r\n",
			"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n",
			200, "application/json", []byte(tc.body), []byte(`{"status":"ok_marker"}`))
		bun, err := BuildPoCBundle(&db.DBFinding{ID: int64(802 + i), Name: tc.name, Severity: "high", TrafficBindings: []db.FindingTrafficBinding{b}}, store, time.Now())
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		assertNoSecretInBundleArtifacts(t, tc.name, bun,
			"probe-api-token", "probe-api-secret", "probe-pw-val",
			"plain-review-secret", "plain-review-secret-2", "plain-review-secret-3")
		if bun.Steps[0].NonReplayable != tc.wantWithheld {
			t.Fatalf("%s: NonReplayable=%v, want %v (step=%+v)", tc.name, bun.Steps[0].NonReplayable, tc.wantWithheld, bun.Steps[0])
		}
		if !tc.wantWithheld && len(bun.Parameters) != tc.wantParams {
			t.Fatalf("%s: expected %d parameterized credentials; got %d (%+v)", tc.name, tc.wantParams, len(bun.Parameters), bun.Parameters)
		}
		if tc.wantKeepSubstr != "" && !strings.Contains(bun.Steps[0].BodyText, tc.wantKeepSubstr) {
			t.Fatalf("%s: expected non-sensitive %q preserved in %q", tc.name, tc.wantKeepSubstr, bun.Steps[0].BodyText)
		}
	}

	// 3. Binary-safe body verifies assertNoSecretInBundleArtifacts decodes body_base64 and _BUNDLE_B64 cleanly.
	safePNG := []byte{0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d, 'I', 'H', 'D', 'R'}
	bPNG := makePoCBinding(t, dir, 830, 1, "proof", "POST", "https://r8.example.test/upload",
		"POST /upload HTTP/1.1\r\nHost: r8.example.test\r\nContent-Type: image/png\r\n\r\n",
		"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n",
		200, "application/json", safePNG, []byte(`{"uploaded":"ok_marker"}`))
	bunPNG, err := BuildPoCBundle(&db.DBFinding{ID: 830, Name: "R8 safe binary png", Severity: "low", TrafficBindings: []db.FindingTrafficBinding{bPNG}}, store, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if bunPNG.Steps[0].NonReplayable || bunPNG.Steps[0].BodyBase64 == "" {
		t.Fatalf("safe PNG should export as body_base64; got step=%+v", bunPNG.Steps[0])
	}
	assertNoSecretInBundleArtifacts(t, "R8 safe binary png", bunPNG, "plain-review-secret")
}
