package nuclei

import (
	"compress/gzip"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	nucleiSDK "github.com/projectdiscovery/nuclei/v3/lib"
	"github.com/projectdiscovery/nuclei/v3/pkg/model"
	"github.com/projectdiscovery/nuclei/v3/pkg/model/types/severity"
	nucleiOutput "github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/interactsh"
)

func TestSanitizeNucleiTarget(t *testing.T) {
	cases := []struct {
		name   string
		in     string
		want   string
		wantOK bool
	}{
		{"plain host", "example.com", "example.com", true},
		{"subdomain", "sub.example.com", "sub.example.com", true},
		{"host with port", "example.com:8080", "example.com:8080", true},
		{"https url", "https://example.com", "https://example.com", true},
		{"http url with path", "http://example.com/a/b", "http://example.com/a/b", true},
		{"trims surrounding whitespace", "  example.com\t", "example.com", true},
		{"empty", "", "", false},
		{"only whitespace", "   ", "", false},
		{"internal space", "exa mple.com", "", false},
		{"angle brackets", "e<b>x.com", "", false},
		{"double quote", `ex"ample.com`, "", false},
		{"single quote", "ex'ample.com", "", false},
		{"backtick", "ex`ample.com", "", false},
		{"non-http scheme", "ftp://example.com", "", false},
		{"scheme without host", "http://", "", false},
		{"printf placeholder", "http://ex%sample.com", "", false},
		{"trailing percent", "example.com%", "", false},
		{"underscore is not a host", "not_a_host", "", false},
		{"html-escaped bracket is rejected after unescape", "example.com&lt;script", "", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := sanitizeNucleiTarget(tc.in)
			if got != tc.want || ok != tc.wantOK {
				t.Errorf("sanitizeNucleiTarget(%q) = (%q, %v), want (%q, %v)",
					tc.in, got, ok, tc.want, tc.wantOK)
			}
		})
	}
}

func TestReadTargetLines(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "targets.txt")
	content := strings.Join([]string{
		"example.com",
		"example.com",     // duplicate -> deduped
		"https://foo.com", // valid URL
		"bad target",      // contains a space -> skipped
		"<script>",        // angle brackets -> skipped
		"example.com:443", // host:port -> valid
		"",                // blank line -> skipped
		"sub.example.com",
	}, "\n")
	if err := os.WriteFile(path, []byte(content), 0644); err != nil {
		t.Fatal(err)
	}

	got, err := readTargetLines(path)
	if err != nil {
		t.Fatalf("readTargetLines error: %v", err)
	}
	want := []string{"example.com", "https://foo.com", "example.com:443", "sub.example.com"}
	if len(got) != len(want) {
		t.Fatalf("readTargetLines returned %d targets %v, want %d %v", len(got), got, len(want), want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("target[%d] = %q, want %q (full: %v)", i, got[i], want[i], got)
		}
	}
}

func TestReadTargetLinesMissingFile(t *testing.T) {
	if _, err := readTargetLines(filepath.Join(t.TempDir(), "does-not-exist.txt")); err == nil {
		t.Fatal("expected an error reading a missing target file, got nil")
	}
}

func TestCountLines(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "count.txt")
	// Two blank lines (one interior, one trailing) must not be counted.
	if err := os.WriteFile(path, []byte("a\nb\n\nc\n"), 0644); err != nil {
		t.Fatal(err)
	}
	n, err := countLines(path)
	if err != nil {
		t.Fatalf("countLines error: %v", err)
	}
	if n != 3 {
		t.Errorf("countLines = %d, want 3", n)
	}
}

func TestCountLinesEmptyFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "empty.txt")
	if err := os.WriteFile(path, []byte(""), 0644); err != nil {
		t.Fatal(err)
	}
	n, err := countLines(path)
	if err != nil {
		t.Fatalf("countLines error: %v", err)
	}
	if n != 0 {
		t.Errorf("countLines(empty) = %d, want 0", n)
	}
}

func TestCountLinesMissingFile(t *testing.T) {
	if _, err := countLines(filepath.Join(t.TempDir(), "does-not-exist.txt")); err == nil {
		t.Fatal("expected an error counting lines in a missing file, got nil")
	}
}

func TestScanRequestHeadersDefault(t *testing.T) {
	t.Setenv("AUTOAR_SCAN_USER_AGENT", "") // force the default branch

	got := scanRequestHeaders()
	if len(got) != 1 {
		t.Fatalf("scanRequestHeaders() = %#v, want exactly one header", got)
	}
	if !strings.HasPrefix(got[0], "User-Agent: ") {
		t.Errorf("header %q is missing the 'User-Agent: ' prefix", got[0])
	}
	// The default must look like a real browser, not nuclei's self-identifying UA
	// (commodity WAFs reject the latter, producing silent false negatives).
	if !strings.Contains(got[0], "Mozilla/5.0") || !strings.Contains(got[0], "Chrome/") {
		t.Errorf("default User-Agent %q does not look like a browser", got[0])
	}
	if strings.Contains(strings.ToLower(got[0]), "nuclei") {
		t.Errorf("default User-Agent %q must not identify as nuclei", got[0])
	}
}

func TestScanRequestHeadersOverride(t *testing.T) {
	const custom = "MyScanner/1.2 (contact@example.com)"
	t.Setenv("AUTOAR_SCAN_USER_AGENT", custom)

	got := scanRequestHeaders()
	want := "User-Agent: " + custom
	if len(got) != 1 || got[0] != want {
		t.Fatalf("scanRequestHeaders() = %#v, want [%q]", got, want)
	}
}

func TestExtractDomainFromURL(t *testing.T) {
	cases := []struct{ in, want string }{
		{"https://example.com/path", "example.com"},
		{"http://example.com", "example.com"},
		{"https://sub.example.com:8443/a/b", "sub.example.com:8443"},
		{"http://example.com/", "example.com"},
		{"example.com", "example.com"},
		{"example.com/foo", "example.com"},
	}
	for _, tc := range cases {
		if got := extractDomainFromURL(tc.in); got != tc.want {
			t.Errorf("extractDomainFromURL(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestDirExists(t *testing.T) {
	dir := t.TempDir()
	if !dirExists(dir) {
		t.Errorf("dirExists(%q) = false, want true", dir)
	}

	file := filepath.Join(dir, "file.txt")
	if err := os.WriteFile(file, []byte("x"), 0644); err != nil {
		t.Fatal(err)
	}
	if dirExists(file) {
		t.Errorf("dirExists(%q) = true, want false (it is a regular file)", file)
	}
	if dirExists(filepath.Join(dir, "missing")) {
		t.Errorf("dirExists(missing path) = true, want false")
	}
}

func TestMaxHelper(t *testing.T) {
	cases := []struct{ a, b, want int }{
		{3, 7, 7},
		{7, 3, 7},
		{4, 4, 4},
		{-1, -5, -1},
	}
	for _, tc := range cases {
		if got := max(tc.a, tc.b); got != tc.want {
			t.Errorf("max(%d, %d) = %d, want %d", tc.a, tc.b, got, tc.want)
		}
	}
}

func TestBuildEngineReleasesInitLockOnPanic(t *testing.T) {
	orig := newNucleiEngine
	t.Cleanup(func() { newNucleiEngine = orig })
	newNucleiEngine = func(context.Context, ...nucleiSDK.NucleiSDKOptions) (*nucleiSDK.NucleiEngine, error) {
		panic("sdk constructor blew up")
	}
	func() {
		defer func() { _ = recover() }()
		_, _ = buildEngine(context.Background(), "x")
	}()
	if !nucleiEngineInitMu.TryLock() {
		t.Fatal("nucleiEngineInitMu still held after a constructor panic — every later nuclei run would hang")
	}
	nucleiEngineInitMu.Unlock()
}

func TestBuildEngineFailsWhenNothingCompiles(t *testing.T) {
	if testing.Short() {
		t.Skip("builds a real nuclei engine")
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "broken.yaml"), []byte("id: broken\nthis is: [not a template\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	engine, err := buildEngine(context.Background(), dir,
		nucleiSDK.DisableUpdateCheck(),
		nucleiSDK.WithVerbosity(nucleiSDK.VerbosityOptions{Silent: true}),
		nucleiSDK.WithTemplatesOrWorkflows(nucleiSDK.TemplateSources{Templates: []string{dir}}),
		nucleiSDK.WithSandboxOptions(false, true),
	)
	if err == nil {
		engine.Close()
		t.Fatal("want an error for a template dir that compiles to zero templates")
	}
	if !nucleiEngineInitMu.TryLock() {
		t.Fatal("init lock held after a failed build")
	}
	nucleiEngineInitMu.Unlock()
}

// A template that nuclei does not load is refused with nuclei's own reason; of a
// folder, only when none of them loads.
func TestValidateTemplateFileSaysWhy(t *testing.T) {
	if testing.Short() {
		t.Skip("builds a real nuclei engine")
	}
	dir := t.TempDir()
	const (
		http = "http:\n  - method: GET\n    path:\n      - \"{{BaseURL}}/\"\n"
		word = "    matchers:\n      - type: word\n        words: [x]\n"
	)
	head := func(sev string) string {
		return "id: example\ninfo:\n  name: Example\n  author: autoar\n  severity: " + sev + "\n"
	}
	for name, c := range map[string]struct{ raw, want string }{
		"good":        {head("high") + http + word, ""},
		"max-request": {head("high") + http + "    max-request: 1\n" + word, "line 10: field max-request not found in type http.Request"},
		"yaml":        {"id: example\nthis is: [not a template\n", "did not find expected ',' or ']'"},
		"regex":       {head("high") + http + "    matchers:\n      - type: regex\n        regex: ['(']\n", "could not compile regex: ("},
		"no author":   {strings.Replace(head("high"), "  author: autoar\n", "", 1) + http + word, "no template author field provided"},
		"no request":  {head("high"), "no requests defined"},
		"info":        {head("info") + http + word, "its severity is info"},
		"headless":    {head("high") + "headless:\n  - steps:\n      - action: navigate\n        args:\n          url: \"{{BaseURL}}\"\n", "headless templates are not run"},
	} {
		file := filepath.Join(dir, name+".yaml")
		if err := os.WriteFile(file, []byte(c.raw), 0o600); err != nil {
			t.Fatal(err)
		}
		err := ValidateTemplateFile(context.Background(), file)
		if c.want == "" {
			if err != nil {
				t.Errorf("%s: %v", name, err)
			}
			continue
		}
		if !errors.Is(err, ErrTemplateRefused) || !strings.Contains(err.Error(), c.want) || strings.Contains(err.Error(), dir) || strings.Contains(err.Error(), "\n") {
			t.Errorf("%s: %v, want one line with %q and no path", name, err, c.want)
		}
	}
	if err := ValidateTemplateFile(context.Background(), dir); err != nil {
		t.Errorf("folder with a good one: %v", err)
	}
	_ = os.Remove(filepath.Join(dir, "good.yaml"))
	if err := ValidateTemplateFile(context.Background(), dir); err == nil || !strings.Contains(err.Error(), "headless.yaml: headless templates") {
		t.Errorf("folder without a good one: %v", err)
	}

	// A fault of this machine is not nuclei's verdict on the template.
	if err := ValidateTemplateFile(context.Background(), filepath.Join(dir, "gone.yaml")); err == nil || errors.Is(err, ErrTemplateRefused) {
		t.Errorf("a file that cannot be read: %v", err)
	}
	t.Setenv("TMPDIR", filepath.Join(dir, "gone"))
	if err := ValidateTemplateFile(context.Background(), filepath.Join(dir, "yaml.yaml")); err == nil || errors.Is(err, ErrTemplateRefused) {
		t.Errorf("without a temporary folder: %v", err)
	}
}

// TestRunGlobalTemplateBlocksLocalNetwork runs templates that would reach a
// loopback server, as their target or by naming it themselves: any member can
// start one and read what it matched, so nothing may arrive there.
func TestRunGlobalTemplateBlocksLocalNetwork(t *testing.T) {
	if testing.Short() {
		t.Skip("builds a real nuclei engine")
	}
	var arrived atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		arrived.Add(1)
		_, _ = w.Write([]byte("autoar-sandbox-marker"))
	}))
	defer srv.Close()
	dir := t.TempDir()
	addr := strings.TrimPrefix(srv.URL, "http://")
	targets := filepath.Join(dir, "targets.txt")
	if err := os.WriteFile(targets, []byte(srv.URL+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	match := "\n    matchers:\n      - type: word\n        words:\n          - autoar-sandbox-marker\n"
	for name, body := range map[string]string{
		"target":     "http:\n  - method: GET\n    path:\n      - '{{BaseURL}}/'" + match,
		"fixed-host": "http:\n  - method: GET\n    path:\n      - 'http://" + addr + "/'" + match,
		"variable":   "variables:\n  h: '" + addr + "'\nhttp:\n  - method: GET\n    path:\n      - 'http://{{h}}/'" + match,
		"tcp":        "tcp:\n  - host:\n      - '" + addr + "'\n    inputs:\n      - data: \"GET / HTTP/1.0\\r\\n\\r\\n\"" + match,
	} {
		tpl := filepath.Join(dir, name+".yaml")
		if err := os.WriteFile(tpl, []byte("id: autoar-"+name+"\ninfo:\n  name: x\n  author: autoar\n  severity: low\n"+body), 0o600); err != nil {
			t.Fatal(err)
		}
		arrived.Store(0)
		if err := RunGlobalTemplate(context.Background(), targets, tpl, filepath.Join(dir, name+".json"), 5,
			func(*nucleiOutput.ResultEvent) { t.Errorf("%s: matched on the server itself", name) }); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if n := arrived.Load(); n != 0 {
			t.Errorf("%s: %d request(s) reached the loopback server", name, n)
		}
	}
}

// TestBuildEngineExcludesInfoTemplates proves buildEngine never loads an
// info-severity template: a dir holding one info and one high template must
// compile to exactly the high one.
func TestBuildEngineExcludesInfoTemplates(t *testing.T) {
	if testing.Short() {
		t.Skip("builds a real nuclei engine")
	}
	dir := t.TempDir()
	tpl := func(id, sev string) string {
		return "id: " + id + "\ninfo:\n  name: " + id + "\n  author: autoar\n  severity: " + sev +
			"\nhttp:\n  - method: GET\n    path:\n      - \"{{BaseURL}}/\"\n    matchers:\n      - type: word\n        words:\n          - \"x\"\n"
	}
	if err := os.WriteFile(filepath.Join(dir, "info.yaml"), []byte(tpl("autoar-info-tpl", "info")), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "high.yaml"), []byte(tpl("autoar-high-tpl", "high")), 0o600); err != nil {
		t.Fatal(err)
	}
	engine, err := buildEngine(context.Background(), dir,
		nucleiSDK.DisableUpdateCheck(),
		nucleiSDK.WithVerbosity(nucleiSDK.VerbosityOptions{Silent: true}),
		nucleiSDK.WithTemplatesOrWorkflows(nucleiSDK.TemplateSources{Templates: []string{dir}}),
		nucleiSDK.WithSandboxOptions(false, true),
	)
	if err != nil {
		t.Fatalf("buildEngine: %v", err)
	}
	defer engine.Close()
	tmpls := engine.GetTemplates()
	if len(tmpls) != 1 {
		t.Fatalf("compiled %d templates, want 1 (info must be excluded)", len(tmpls))
	}
	if id := tmpls[0].ID; id != "autoar-high-tpl" {
		t.Fatalf("compiled template id = %q, want the high one (info leaked through)", id)
	}
}

// TestBuildEngineBoundsOASTCache: every engine keeps at most oastCacheSize sent
// callback requests (each one pins its full response), and nothing else about
// the SDK's interactsh setup changes.
func TestBuildEngineBoundsOASTCache(t *testing.T) {
	want := *interactsh.DefaultOptions(nil, nil, nil)
	if oastCacheSize >= want.CacheSize {
		t.Fatalf("oastCacheSize = %d, not below the SDK default %d", oastCacheSize, want.CacheSize)
	}
	want.CacheSize = oastCacheSize
	if got := interactsh.Options(oastOptions()); !reflect.DeepEqual(got, want) {
		t.Fatalf("interactsh options = %+v, want the SDK defaults with the smaller cache %+v", got, want)
	}

	if testing.Short() {
		t.Skip("builds a real nuclei engine")
	}
	dir := t.TempDir()
	tpl := "id: autoar-oast-tpl\ninfo:\n  name: oast\n  author: autoar\n  severity: high\n" +
		"http:\n  - method: GET\n    path:\n      - \"{{BaseURL}}/?u={{interactsh-url}}\"\n    matchers:\n      - type: word\n        part: interactsh_protocol\n        words:\n          - \"dns\"\n"
	if err := os.WriteFile(filepath.Join(dir, "oast.yaml"), []byte(tpl), 0o600); err != nil {
		t.Fatal(err)
	}
	engine, err := buildEngine(context.Background(), dir,
		nucleiSDK.DisableUpdateCheck(),
		nucleiSDK.WithVerbosity(nucleiSDK.VerbosityOptions{Silent: true}),
		nucleiSDK.WithTemplatesOrWorkflows(nucleiSDK.TemplateSources{Templates: []string{dir}}),
	)
	if err != nil {
		t.Fatalf("buildEngine: %v", err)
	}
	defer engine.Close()
	// The client keeps its options private; reading them is enough here.
	o := reflect.ValueOf(engine.GetExecuterOptions().Interactsh).Elem().FieldByName("options").Elem()
	if got := o.FieldByName("CacheSize").Int(); got != oastCacheSize {
		t.Fatalf("engine keeps %d callback requests, want %d", got, oastCacheSize)
	}
	if got := o.FieldByName("ServerURL").String(); got != want.ServerURL {
		t.Fatalf("engine uses interactsh server %q, want the SDK default %q", got, want.ServerURL)
	}
	for _, f := range []string{"Output", "Progress", "IssuesClient"} {
		if o.FieldByName(f).IsNil() {
			t.Errorf("interactsh option %s is not set: callback matches would be lost", f)
		}
	}
}

// TestBuildEngineCapsResponseSize: a scan reads at most MaxResponseRead of a
// page, counted after decompression, so a small compressed answer cannot put
// 10 MB in memory. A match before that point is still found.
func TestBuildEngineCapsResponseSize(t *testing.T) {
	if testing.Short() {
		t.Skip("builds a real nuclei engine")
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Encoding", "gzip")
		zw := gzip.NewWriter(w)
		filler := strings.Repeat("a", MaxResponseRead/2)
		_, _ = io.WriteString(zw, "autoar-start"+filler+"autoar-middle"+filler+"autoar-end")
		_ = zw.Close()
	}))
	defer srv.Close()

	dir := t.TempDir()
	tpl := "id: autoar-size-tpl\ninfo:\n  name: size\n  author: autoar\n  severity: high\n" +
		"http:\n  - method: GET\n    path:\n      - \"{{BaseURL}}/\"\n    matchers:\n"
	for _, m := range []string{"start", "middle", "end"} {
		tpl += "      - type: word\n        name: " + m + "\n        words:\n          - \"autoar-" + m + "\"\n"
	}
	if err := os.WriteFile(filepath.Join(dir, "size.yaml"), []byte(tpl), 0o600); err != nil {
		t.Fatal(err)
	}
	engine, err := buildEngine(context.Background(), dir,
		nucleiSDK.DisableUpdateCheck(),
		nucleiSDK.WithVerbosity(nucleiSDK.VerbosityOptions{Silent: true}),
		nucleiSDK.WithTemplatesOrWorkflows(nucleiSDK.TemplateSources{Templates: []string{dir}}),
	)
	if err != nil {
		t.Fatalf("buildEngine: %v", err)
	}
	defer engine.Close()
	engine.LoadTargets([]string{srv.URL}, false)
	var mu sync.Mutex
	matched := map[string]bool{}
	if err := engine.ExecuteWithCallback(func(e *nucleiOutput.ResultEvent) {
		mu.Lock()
		defer mu.Unlock()
		matched[e.MatcherName] = true
	}); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if want := map[string]bool{"start": true, "middle": true}; !reflect.DeepEqual(matched, want) {
		t.Fatalf("matched %v, want %v: reading must stop at %d decompressed bytes", matched, want, MaxResponseRead)
	}
}

func TestKeepProof(t *testing.T) {
	hit := func(s severity.Severity) *nucleiOutput.ResultEvent {
		return &nucleiOutput.ResultEvent{Info: model.Info{SeverityHolder: severity.Holder{Severity: s}}, Request: "GET / HTTP/1.1", Response: "HTTP/1.1 200 OK\r\n\r\na\x00\xff" + strings.Repeat("b", 2*proofResponse)}
	}
	for s, kept := range map[severity.Severity]bool{severity.Info: false, severity.Low: false, severity.Undefined: false, severity.Medium: true, severity.Critical: true} {
		e := hit(s)
		keepProof(e)
		if (e.Request != "") != kept || (e.Response != "") != kept || len(e.Response) > proofResponse || strings.Contains(e.Response, "\x00") {
			t.Errorf("%s: request %q, response of %d bytes", s, e.Request, len(e.Response))
		}
	}
}
