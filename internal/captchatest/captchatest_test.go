package captchatest

import (
	"context"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// newRunner is a Runner wired for tests: a plain client (so it can reach the
// local httptest server, which an SSRF-guarded client would refuse), no real
// sleeping.
func newRunner(c Classifier) Runner {
	return Runner{
		Client:     &http.Client{Timeout: 5 * time.Second},
		Classifier: c,
		Throttle:   0,
		Sleep:      func(time.Duration) {},
	}
}

func run(t *testing.T, r Runner, tgt Target, kinds ...ProbeKind) *Report {
	t.Helper()
	rep, err := r.Run(context.Background(), tgt, kinds)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	return rep
}

func probe(rep *Report, k ProbeKind) *ProbeResult {
	for i := range rep.Probes {
		if rep.Probes[i].Kind == k {
			return &rep.Probes[i]
		}
	}
	return nil
}

// A server that accepts everything (no server-side verification): every probe
// that gets sent must be flagged as a bug.
func TestServerAcceptsWithoutToken_Flagged(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	defer srv.Close()

	tgt := Target{
		Method: http.MethodPost, URL: srv.URL,
		Headers:    map[string]string{"Content-Type": "application/x-www-form-urlencoded"},
		Body:       "user=a&pass=b&g-recaptcha-response=REAL",
		TokenParam: "g-recaptcha-response", TokenIn: TokenInForm,
	}
	rep := run(t, newRunner(Classifier{}), tgt)

	if !rep.Vulnerable {
		t.Fatalf("expected vulnerable, got summary %q", rep.Summary)
	}
	for _, k := range []ProbeKind{ProbeNoToken, ProbeEmptyToken, ProbeGarbageToken, ProbeDirect} {
		p := probe(rep, k)
		if p == nil || !p.Bug || !p.Accepted {
			t.Errorf("%s: expected accepted+bug, got %+v", k, p)
		}
		if p.Finding == "" {
			t.Errorf("%s: a confirmed bug must carry a finding title", k)
		}
	}
	// reused_token is absent without a used token.
	if probe(rep, ProbeReusedToken) != nil {
		t.Error("reused_token should be skipped when no used_token is set")
	}
}

// A server that correctly rejects a missing/invalid token (403): no bug.
func TestServerCorrectlyRejects_NoBug(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		_ = req.ParseForm()
		tok := req.PostForm.Get("g-recaptcha-response")
		if tok == "" || tok == GarbageToken {
			w.WriteHeader(http.StatusForbidden)
			_, _ = io.WriteString(w, "captcha verification failed")
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	tgt := Target{
		Method: http.MethodPost, URL: srv.URL,
		Headers:    map[string]string{"Content-Type": "application/x-www-form-urlencoded"},
		Body:       "user=a&g-recaptcha-response=REAL",
		TokenParam: "g-recaptcha-response", TokenIn: TokenInForm,
	}
	rep := run(t, newRunner(Classifier{}), tgt)

	if rep.Vulnerable {
		t.Fatalf("expected no bug, got bugs: %v", rep.Bugs)
	}
	for _, p := range rep.Probes {
		if p.Sent && p.Bug {
			t.Errorf("%s flagged against a server that rejects: status=%d", p.Kind, p.Status)
		}
	}
}

// Token reuse accepted: the server validates a token the first time but also
// accepts a stale, previously-used token → flagged.
func TestTokenReuseAccepted_Flagged(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		_ = req.ParseForm()
		tok := req.PostForm.Get("captcha")
		// Rejects blank/garbage, but accepts any non-empty "looks real" token,
		// including a used one (the bug).
		if tok == "" || tok == GarbageToken {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	tgt := Target{
		Method: http.MethodPost, URL: srv.URL,
		Headers:    map[string]string{"Content-Type": "application/x-www-form-urlencoded"},
		Body:       "captcha=REAL",
		TokenParam: "captcha", TokenIn: TokenInForm,
		UsedToken: "USED-TOKEN-FROM-A-PRIOR-SUBMISSION",
	}
	rep := run(t, newRunner(Classifier{}), tgt, ProbeNoToken, ProbeGarbageToken, ProbeReusedToken)

	// no_token and garbage are correctly rejected here.
	if p := probe(rep, ProbeNoToken); p == nil || p.Bug {
		t.Errorf("no_token should not be flagged: %+v", p)
	}
	if p := probe(rep, ProbeGarbageToken); p == nil || p.Bug {
		t.Errorf("garbage_token should not be flagged: %+v", p)
	}
	// But reuse of a stale token is accepted → the bug.
	p := probe(rep, ProbeReusedToken)
	if p == nil || !p.Bug {
		t.Fatalf("reused_token should be flagged: %+v", p)
	}
	if !strings.Contains(p.Finding, "reuse") {
		t.Errorf("reuse finding title unexpected: %q", p.Finding)
	}
	if !rep.Vulnerable {
		t.Error("report should be vulnerable when reuse is accepted")
	}
}

// Endpoint reachable directly (gate not enforced): a server that only applies
// the captcha check when a gate cookie is present, but acts on the request
// anyway when it is absent → flagged by the direct probe.
func TestEndpointReachableWithoutGate_Flagged(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		// Direct probe strips the Cookie; the endpoint still performs the action.
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "action performed")
	}))
	defer srv.Close()

	tgt := Target{
		Method: http.MethodPost, URL: srv.URL,
		Headers: map[string]string{
			"Content-Type": "application/json",
			"Cookie":       "gate=passed; session=abc",
		},
		Body:       `{"amount":10,"token":"REAL"}`,
		TokenParam: "token", TokenIn: TokenInJSON,
	}
	rep := run(t, newRunner(Classifier{}), tgt, ProbeDirect)

	p := probe(rep, ProbeDirect)
	if p == nil || !p.Bug {
		t.Fatalf("direct_no_gate should be flagged: %+v", p)
	}
	if !strings.Contains(p.Finding, "not enforced") {
		t.Errorf("direct finding title unexpected: %q", p.Finding)
	}
}

// The attempt cap is a hard limit: at most MaxAttempts requests leave the
// runner, and the rest are recorded as skipped (never sent).
func TestAttemptCapEnforced(t *testing.T) {
	var hits int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits++
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	tgt := Target{
		Method: http.MethodPost, URL: srv.URL,
		Headers:    map[string]string{"Content-Type": "application/x-www-form-urlencoded"},
		Body:       "captcha=REAL",
		TokenParam: "captcha", TokenIn: TokenInForm,
		UsedToken: "USED",
	}
	r := newRunner(Classifier{})
	r.MaxAttempts = 2

	// Ask for all 5 kinds; only 2 may actually be sent.
	rep := run(t, r, tgt, AllProbeKinds...)

	if rep.Attempts != 2 {
		t.Errorf("attempts = %d, want 2", rep.Attempts)
	}
	if hits != 2 {
		t.Errorf("server saw %d requests, want 2 (cap must be enforced before sending)", hits)
	}
	sent, skipped := 0, 0
	for _, p := range rep.Probes {
		if p.Sent {
			sent++
		}
		if p.Skipped != "" {
			skipped++
		}
	}
	if sent != 2 || skipped != 3 {
		t.Errorf("sent=%d skipped=%d, want sent=2 skipped=3", sent, skipped)
	}
}

// The cap can never exceed the hard ceiling, even if a caller asks for more.
func TestAttemptCapClampedToCeiling(t *testing.T) {
	r := Runner{Client: &http.Client{}, MaxAttempts: 9999, Sleep: func(time.Duration) {}}
	rep, err := r.Run(context.Background(), Target{
		URL: "http://127.0.0.1:0", TokenParam: "c", TokenIn: TokenInForm, Body: "c=x",
	}, []ProbeKind{ProbeNoToken})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if rep.AttemptCap != MaxProbeAttempts {
		t.Errorf("attempt cap = %d, want clamped to %d", rep.AttemptCap, MaxProbeAttempts)
	}
}

// Throttle is applied between sent probes (never before the first).
func TestThrottleBetweenProbes(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	var sleeps []time.Duration
	r := Runner{
		Client:   &http.Client{Timeout: 5 * time.Second},
		Throttle: 250 * time.Millisecond,
		Sleep:    func(d time.Duration) { sleeps = append(sleeps, d) },
	}
	tgt := Target{
		Method: http.MethodPost, URL: srv.URL,
		Headers: map[string]string{"Content-Type": "application/x-www-form-urlencoded"},
		Body:    "captcha=REAL", TokenParam: "captcha", TokenIn: TokenInForm,
	}
	rep := run(t, r, tgt, ProbeNoToken, ProbeEmptyToken, ProbeGarbageToken)
	if rep.Attempts != 3 {
		t.Fatalf("attempts = %d, want 3", rep.Attempts)
	}
	// 3 sent requests → 2 throttle pauses (none before the first).
	if len(sleeps) != 2 {
		t.Errorf("throttle called %d times, want 2", len(sleeps))
	}
	for _, d := range sleeps {
		if d != 250*time.Millisecond {
			t.Errorf("throttle = %v, want 250ms", d)
		}
	}
}

// A body regex that signals a captcha error forces a "rejected" verdict even
// behind a 200 — so a soft-fail page is not a false positive.
func TestClassifierRejectBodyOverridesStatus(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)                                      // 200 ...
		_, _ = io.WriteString(w, "Please complete the captcha challenge") // ... but a rejection
	}))
	defer srv.Close()

	c := Classifier{RejectBodyRe: regexp.MustCompile(`(?i)captcha`)}
	tgt := Target{
		Method: http.MethodPost, URL: srv.URL,
		Headers: map[string]string{"Content-Type": "application/x-www-form-urlencoded"},
		Body:    "captcha=REAL", TokenParam: "captcha", TokenIn: TokenInForm,
	}
	rep := run(t, newRunner(c), tgt, ProbeNoToken)
	if rep.Vulnerable {
		t.Errorf("reject-body regex should prevent a false positive, got bugs %v", rep.Bugs)
	}
}

// ── Pure builder unit tests ─────────────────────────────────────────────────

func TestBuildRequestTokenLocations(t *testing.T) {
	ctx := context.Background()

	// form: no_token removes the field, garbage sets it.
	t.Run("form", func(t *testing.T) {
		tgt := Target{Method: "POST", URL: "https://x.test/a", Body: "u=1&captcha=REAL", TokenParam: "captcha", TokenIn: TokenInForm}
		req, err := BuildRequest(ctx, tgt, ProbeNoToken)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(req.Body)
		if strings.Contains(string(b), "captcha") {
			t.Errorf("no_token form still has captcha: %s", b)
		}
		req, _ = BuildRequest(ctx, tgt, ProbeGarbageToken)
		b, _ = io.ReadAll(req.Body)
		if !strings.Contains(string(b), GarbageToken) {
			t.Errorf("garbage form missing garbage token: %s", b)
		}
	})

	// query: empty_token keeps the key with no value.
	t.Run("query", func(t *testing.T) {
		tgt := Target{Method: "GET", URL: "https://x.test/a?captcha=REAL&z=1", TokenParam: "captcha", TokenIn: TokenInQuery}
		req, err := BuildRequest(ctx, tgt, ProbeNoToken)
		if err != nil {
			t.Fatal(err)
		}
		if req.URL.Query().Has("captcha") {
			t.Errorf("no_token query still has captcha: %s", req.URL.RawQuery)
		}
	})

	// json: no_token deletes the key; the body stays valid JSON.
	t.Run("json", func(t *testing.T) {
		tgt := Target{Method: "POST", URL: "https://x.test/a", Body: `{"amount":5,"tok":"REAL"}`, TokenParam: "tok", TokenIn: TokenInJSON}
		req, err := BuildRequest(ctx, tgt, ProbeNoToken)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(req.Body)
		if strings.Contains(string(b), "tok") {
			t.Errorf("no_token json still has tok: %s", b)
		}
		if !strings.Contains(string(b), "amount") {
			t.Errorf("no_token json dropped other fields: %s", b)
		}
	})

	// header: case-insensitive removal; direct also strips Cookie.
	t.Run("header", func(t *testing.T) {
		tgt := Target{Method: "POST", URL: "https://x.test/a",
			Headers: map[string]string{"X-Captcha-Token": "REAL", "Cookie": "s=1"},
			Body:    "x=1", TokenParam: "x-captcha-token", TokenIn: TokenInHeader}
		req, err := BuildRequest(ctx, tgt, ProbeDirect)
		if err != nil {
			t.Fatal(err)
		}
		if req.Header.Get("X-Captcha-Token") != "" {
			t.Error("direct probe kept the captcha header")
		}
		if req.Header.Get("Cookie") != "" {
			t.Error("direct probe kept the Cookie header")
		}
	})
}

func TestBuildRequestReusedTokenNeedsValue(t *testing.T) {
	_, err := BuildRequest(context.Background(), Target{
		URL: "https://x.test/a", Body: "c=1", TokenParam: "c", TokenIn: TokenInForm,
	}, ProbeReusedToken)
	if err == nil {
		t.Error("reused_token without used_token should error")
	}
}

func TestDefaultProbeKindsDropsReuseWithoutToken(t *testing.T) {
	without := DefaultProbeKinds(Target{URL: "x", TokenParam: "c", TokenIn: TokenInForm})
	for _, k := range without {
		if k == ProbeReusedToken {
			t.Error("reuse probe should be absent without a used token")
		}
	}
	with := DefaultProbeKinds(Target{URL: "x", TokenParam: "c", TokenIn: TokenInForm, UsedToken: "u"})
	found := false
	for _, k := range with {
		if k == ProbeReusedToken {
			found = true
		}
	}
	if !found {
		t.Error("reuse probe should be present with a used token")
	}
}

// Guard rail: there must be NO captcha-solving, OCR, solver-service, or
// bot-evasion code path anywhere in this package. Prose in comments and in
// string literals legitimately NAMES these things (to say the tool does not do
// them), so this scans the real code surface instead — the imports the package
// pulls in and the identifiers it defines or calls. A solver/OCR/evasion path
// would show up there: a dependency (gosseract/gocv/tesseract bindings, a
// 2captcha/anticaptcha/capmonster client, a stealth/undetected browser) or a
// function named for solving/decoding a challenge.
func TestNoSolverOrOCRCodePath(t *testing.T) {
	forbiddenImport := []string{
		"ocr", "tesseract", "gosseract", "gocv", "opencv",
		"2" + "captcha", "anti" + "captcha", "capmonster", "deathbycaptcha",
		"captchasolver", "solvecaptcha", "stealth", "undetected", "puppeteer", "playwright",
	}
	forbiddenIdent := []string{
		"solvecaptcha", "captchasolve", "solvechallenge", "ocr", "tesseract",
		"decodecaptcha", "readcaptcha", "answercaptcha", "stealth", "evadebot", "bypasschallenge",
	}
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue // the test file names the forbidden terms on purpose
		}
		// Parse WITHOUT comments so doc prose is not scanned.
		file, err := parser.ParseFile(fset, f, nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", f, err)
		}
		for _, imp := range file.Imports {
			path := strings.ToLower(strings.Trim(imp.Path.Value, `"`))
			for _, bad := range forbiddenImport {
				if strings.Contains(path, bad) {
					t.Errorf("%s imports %q — a solver/OCR/evasion dependency is forbidden", f, path)
				}
			}
		}
		ast.Inspect(file, func(n ast.Node) bool {
			id, ok := n.(*ast.Ident)
			if !ok {
				return true
			}
			low := strings.ToLower(id.Name)
			for _, bad := range forbiddenIdent {
				if strings.Contains(low, bad) {
					t.Errorf("%s defines/uses identifier %q — a solver/OCR/evasion code path is forbidden", f, id.Name)
				}
			}
			return true
		})
	}
}
