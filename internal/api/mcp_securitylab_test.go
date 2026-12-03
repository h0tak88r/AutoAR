package api

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// args builds the getStr/getInt pair mcpCallTool hands its tool handlers.
func slArgs(m map[string]any) (func(string) string, func(string, int) int) {
	getStr := func(k string) string { s, _ := m[k].(string); return strings.TrimSpace(s) }
	getInt := func(k string, def int) int {
		if f, ok := m[k].(float64); ok {
			return int(f)
		}
		if i, ok := m[k].(int); ok {
			return i
		}
		return def
	}
	return getStr, getInt
}

func slCall(t *testing.T, name string, m map[string]any) string {
	t.Helper()
	getStr, getInt := slArgs(m)
	res, handled := callSecurityLabTool(name, getStr, getInt)
	if !handled {
		t.Fatalf("%s: not handled by callSecurityLabTool", name)
	}
	if res["isError"] == true {
		t.Fatalf("%s returned an error result: %v", name, res)
	}
	content, _ := res["content"].([]map[string]any)
	if len(content) == 0 {
		t.Fatalf("%s: empty content", name)
	}
	text, _ := content[0]["text"].(string)
	return text
}

// The payload libraries live in browser <script> assets; these assert the
// server-side parse actually produces the whole library, not a truncated or
// empty one.
func TestSecurityLabLibrariesParse(t *testing.T) {
	cats, err := SSRFPayloadCategories()
	if err != nil {
		t.Fatalf("SSRFPayloadCategories: %v", err)
	}
	total := 0
	for _, c := range cats {
		if c.Name == "" {
			t.Error("SSRF category with no name")
		}
		total += len(c.Payloads)
	}
	if len(cats) < 5 || total < 300 {
		t.Errorf("SSRF library looks truncated: %d categories, %d payloads", len(cats), total)
	}

	xs, err := XSSPayloads()
	if err != nil {
		t.Fatalf("XSSPayloads: %v", err)
	}
	if len(xs) < 400 {
		t.Errorf("XSS library looks truncated: %d payloads", len(xs))
	}
	zeroClick := 0
	for _, p := range xs {
		if p.Code == "" {
			t.Error("XSS payload with no code")
			break
		}
		if !p.UserInteraction {
			zeroClick++
		}
	}
	// userInteraction is a bool in the source; if it ever decoded as the zero
	// value for every row this would be 0 or len(xs), and the filter that
	// matters most (zero-click payloads) would be useless.
	if zeroClick == 0 || zeroClick == len(xs) {
		t.Errorf("userInteraction did not decode: %d of %d payloads are zero-click", zeroClick, len(xs))
	}

	ds, err := ReconDorks()
	if err != nil {
		t.Fatalf("ReconDorks: %v", err)
	}
	if len(ds) < 50 {
		t.Errorf("dork database looks truncated: %d dorks", len(ds))
	}
	tiers := map[string]int{}
	for _, d := range ds {
		if d.Title == "" || d.Query == "" {
			t.Errorf("dork with empty title/query: %+v", d)
		}
		tiers[d.Severity]++
	}
	for _, want := range []string{"critical", "high", "medium", "low", "info"} {
		if tiers[want] == 0 {
			t.Errorf("no dorks in the %q tier — severity tagging broke", want)
		}
	}
	// Worst-first ordering is what makes a truncated result useful.
	if ds[0].Severity != "critical" {
		t.Errorf("first dork is %q, want critical (worst-first order)", ds[0].Severity)
	}
}

// dorks.js is a hand-maintained JS object literal. The converter must handle
// comments, single quotes, embedded double quotes and trailing commas — and
// must FAIL rather than silently return half a database.
func TestJSObjectLiteralToJSON(t *testing.T) {
	ok := []struct {
		name, in, want string
	}{
		{"bare keys and single quotes", `{ title: 'x' }`, `{ "title": "x" }`},
		{"embedded double quotes", `{ q: 'a"b' }`, `{ "q": "a\"b" }`},
		{"line comment", "{ a: '1', // note\n b: '2' }", "{ \"a\": \"1\", \n \"b\": \"2\" }"},
		{"block comment", `{ /* hi */ a: '1' }`, `{  "a": "1" }`},
		{"trailing comma in object", `{ a: '1', }`, `{ "a": "1" }`},
		{"trailing comma in array", `{ a: ['1', '2',] }`, `{ "a": ["1", "2"] }`},
		{"trailing comma before comment", "{ a: ['1', /* x */] }", `{ "a": ["1" ] }`},
		{"json literals", `{ a: true, b: false, c: null }`, `{ "a": true, "b": false, "c": null }`},
		{"escaped quote", `{ a: 'it\'s' }`, `{ "a": "it's" }`},
	}
	for _, tc := range ok {
		got, err := jsObjectLiteralToJSON(tc.in)
		if err != nil {
			t.Errorf("%s: unexpected error: %v", tc.name, err)
			continue
		}
		if got != tc.want {
			t.Errorf("%s:\n got %q\nwant %q", tc.name, got, tc.want)
		}
	}

	bad := []struct{ name, in string }{
		{"unterminated string", `{ a: 'oops }`},
		{"unterminated block comment", `{ a: '1' /* oops }`},
		{"expression, not data", `{ a: btoa('x') }`},
		{"unterminated json string", `{ a: "oops }`},
	}
	for _, tc := range bad {
		if _, err := jsObjectLiteralToJSON(tc.in); err == nil {
			t.Errorf("%s: expected an error, got none", tc.name)
		}
	}
}

// The FOFA dork used to be `'…qbase64=' + btoa('domain="{T}"')`, which baked
// {T} inside the base64 where the UI's target substitution could never reach
// it — so it always searched for the literal "{T}". It is declarative now.
func TestFofaDorkSubstitutesTheTarget(t *testing.T) {
	ds, err := ReconDorks()
	if err != nil {
		t.Fatalf("ReconDorks: %v", err)
	}
	var fofa *Dork
	for i := range ds {
		for _, p := range ds[i].Platforms {
			if p == "fofa" {
				fofa = &ds[i]
			}
		}
	}
	if fofa == nil {
		t.Skip("no fofa dork in the database")
	}
	if fofa.B64Query == "" {
		t.Fatal("fofa dork has no b64query — the base64 is baked in again, so {T} can never be substituted")
	}
	if q := fofa.DorkQuery("example.com"); !strings.Contains(q, "example.com") || strings.Contains(q, "{T}") {
		t.Errorf("DorkQuery = %q, want the target substituted", q)
	}
	u := fofa.DorkURL("example.com")
	enc := u[strings.Index(u, "qbase64=")+len("qbase64="):]
	dec, err := base64.StdEncoding.DecodeString(strings.ReplaceAll(enc, "%3D", "="))
	if err != nil {
		t.Fatalf("URL base64 does not decode (%q): %v", enc, err)
	}
	if !strings.Contains(string(dec), "example.com") {
		t.Errorf("decoded fofa query = %q, want the target in it", dec)
	}
}

func TestGoogleDorkBuildsASearchURL(t *testing.T) {
	d := Dork{Platforms: []string{"google"}, Query: `site:{T} ext:env`}
	got := d.DorkURL("example.com")
	if !strings.HasPrefix(got, "https://www.google.com/search?q=") {
		t.Errorf("DorkURL = %q, want a Google search URL", got)
	}
	if !strings.Contains(got, "example.com") {
		t.Errorf("DorkURL = %q, want the target substituted", got)
	}
	// A platform whose query is already a full URL must be left alone.
	full := Dork{Platforms: []string{"crtsh"}, Query: "https://crt.sh/?q=%25.{T}"}
	if got := full.DorkURL("example.com"); got != "https://crt.sh/?q=%25.example.com" {
		t.Errorf("DorkURL rewrote a full URL: %q", got)
	}
}

func TestSSRFPayloadsTool(t *testing.T) {
	// No arguments: the category index, so a model can narrow.
	idx := slCall(t, "ssrf_payloads", map[string]any{})
	if !strings.Contains(idx, "categories") || !strings.Contains(idx, "category") {
		t.Errorf("index call did not return the category list: %q", idx)
	}

	// Cloud metadata is the payoff case — it must be reachable by text.
	got := slCall(t, "ssrf_payloads", map[string]any{"q": "169.254.169.254", "limit": 5})
	if !strings.Contains(got, "169.254.169.254") {
		t.Errorf("q=169.254.169.254 returned nothing useful: %q", got)
	}
	if !strings.Contains(got, `"full"`) {
		t.Error("result has no 'full' field — callers need the request-ready URL")
	}

	if got := slCall(t, "ssrf_payloads", map[string]any{"q": "zzz-no-such-payload"}); !strings.Contains(got, "no SSRF payload matched") {
		t.Errorf("miss should say so plainly, got %q", got)
	}
}

func TestXSSPayloadsTool(t *testing.T) {
	// The zero-click filter is the one that changes what a PoC can claim.
	got := slCall(t, "xss_payloads", map[string]any{"user_interaction": "no", "limit": 200})
	if !strings.Contains(got, "userInteraction") {
		t.Errorf("result does not carry userInteraction: %q", got)
	}
	if strings.Contains(got, `"userInteraction": true`) {
		t.Error("user_interaction=no returned a payload that needs interaction")
	}

	got = slCall(t, "xss_payloads", map[string]any{"event": "onerror", "limit": 5})
	if !strings.Contains(strings.ToLower(got), "onerror") {
		t.Errorf("event=onerror returned nothing matching: %q", got)
	}
}

func TestReconDorksTool(t *testing.T) {
	got := slCall(t, "recon_dorks", map[string]any{"target": "acme.test", "severity": "critical", "limit": 5})
	if !strings.Contains(got, "acme.test") {
		t.Errorf("target was not substituted: %q", got)
	}
	if strings.Contains(got, "{T}") {
		t.Errorf("result still contains the {T} placeholder: %q", got)
	}
	if !strings.Contains(got, `"url"`) {
		t.Error("result has no 'url' field — callers need something to open")
	}

	if got := slCall(t, "recon_dorks", map[string]any{"platform": "shodan", "limit": 5}); !strings.Contains(got, "shodan") {
		t.Errorf("platform=shodan returned nothing matching: %q", got)
	}
}

func TestSecurityLabToolsAreRegistered(t *testing.T) {
	// The five libraries fold into the `security_lab` umbrella; each stays
	// reachable through its action, and the handlers are unchanged.
	var umbrella *mcpTool
	for i := range mcpTools {
		if mcpTools[i].Name == "security_lab" {
			umbrella = &mcpTools[i]
		}
	}
	if umbrella == nil {
		t.Fatal("security_lab umbrella is not in mcpTools")
	}
	if umbrella.Description == "" || umbrella.InputSchema == nil {
		t.Error("security_lab is missing a description or schema")
	}
	for action, target := range mcpAliases["security_lab"] {
		if _, handled := callSecurityLabTool(target, func(string) string { return "" }, func(_ string, d int) int { return d }); !handled {
			t.Errorf("security_lab action=%s dispatches to %q, which callSecurityLabTool does not handle", action, target)
		}
	}
	if _, handled := callSecurityLabTool("not_a_tool", func(string) string { return "" }, func(_ string, d int) int { return d }); handled {
		t.Error("callSecurityLabTool claimed to handle an unknown tool")
	}
}

// chdirRepoRoot moves to the module root for the duration of a test. The
// takeover grid is shipped as files beside the binary (web/static/data), not
// embedded, so it resolves relative to the working directory — which under
// `go test` is the package directory, not where the binary would run.
func chdirRepoRoot(t *testing.T) {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("Getwd: %v", err)
	}
	dir := wd
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			break
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Skip("module root not found")
		}
		dir = parent
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatalf("Chdir(%s): %v", dir, err)
	}
	t.Cleanup(func() { _ = os.Chdir(wd) })
}

func TestTakeoverFingerprintsTool(t *testing.T) {
	chdirRepoRoot(t)

	subs, err := SubdomainTakeoverFingerprints()
	if err != nil {
		t.Fatalf("SubdomainTakeoverFingerprints: %v", err)
	}
	dns, err := DNSTakeoverFingerprints()
	if err != nil {
		t.Fatalf("DNSTakeoverFingerprints: %v", err)
	}
	if len(subs) < 50 || len(dns) < 20 {
		t.Errorf("grid looks truncated: %d subdomain, %d dns", len(subs), len(dns))
	}

	// Both kinds in one call by default.
	got := slCall(t, "takeover_fingerprints", map[string]any{"limit": 200})
	if !strings.Contains(got, `"kind": "subdomain"`) || !strings.Contains(got, `"kind": "dns"`) {
		t.Error("default call did not return both kinds")
	}

	// kind filter must exclude the other side.
	got = slCall(t, "takeover_fingerprints", map[string]any{"kind": "dns", "limit": 200})
	if strings.Contains(got, `"kind": "subdomain"`) {
		t.Error("kind=dns returned subdomain rows")
	}

	// A text search a hunter would actually run.
	if got := slCall(t, "takeover_fingerprints", map[string]any{"q": "github"}); !strings.Contains(strings.ToLower(got), "github") {
		t.Errorf("q=github matched nothing: %q", got)
	}
	if got := slCall(t, "takeover_fingerprints", map[string]any{"q": "zzz-no-such-engine"}); !strings.Contains(got, "no takeover fingerprint matched") {
		t.Errorf("miss should say so plainly, got %q", got)
	}
}

// Away from the repo root the grid is genuinely absent; the tool must say where
// it looked instead of returning an empty list as if nothing matched.
func TestTakeoverFingerprintsReportsMissingData(t *testing.T) {
	wd, _ := os.Getwd()
	if err := os.Chdir(t.TempDir()); err != nil {
		t.Fatalf("Chdir: %v", err)
	}
	t.Cleanup(func() { _ = os.Chdir(wd) })

	getStr, getInt := slArgs(map[string]any{})
	res, handled := callSecurityLabTool("takeover_fingerprints", getStr, getInt)
	if !handled {
		t.Fatal("not handled")
	}
	if res["isError"] != true {
		t.Errorf("expected an error result when the data files are missing, got %v", res)
	}
	text, _ := res["content"].([]map[string]any)[0]["text"].(string)
	if !strings.Contains(text, "web/static/data") {
		t.Errorf("error should name the path it looked for, got %q", text)
	}
}

// An unseeded table must say so rather than return an empty list that reads
// like a search miss — the catalog is seeded at API start-up, not on demand.
func TestKeyhackSearchExplainsAnEmptyCatalog(t *testing.T) {
	setupCredsTestDB(t) // throwaway sqlite, schema applied, deliberately NOT seeded

	for _, args := range []map[string]any{{}, {"q": "slack"}} {
		got := slCall(t, "keyhack_search", args)
		if !strings.Contains(got, "keyhack_templates") || !strings.Contains(got, "not a search miss") {
			t.Errorf("args=%v: message does not explain the empty catalog: %q", args, got)
		}
		if !strings.Contains(got, "catalog ready") {
			t.Errorf("args=%v: message should point at the start-up log line: %q", args, got)
		}
	}
}
