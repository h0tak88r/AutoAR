package ghidra

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestClient_Configured(t *testing.T) {
	if New("", "").Configured() {
		t.Fatal("empty base URL must be unconfigured")
	}
	if !New("http://ghidra:9090/", "").Configured() {
		t.Fatal("base URL must enable the client")
	}
	if got := New("http://ghidra:9090/", "").BaseURL(); got != "http://ghidra:9090" {
		t.Fatalf("trailing slash kept: %q", got)
	}
}

func TestClient_CallWithoutURLReturnsErrNotConfigured(t *testing.T) {
	c := New("", "")
	if _, err := c.Health(context.Background()); !errors.Is(err, ErrNotConfigured) {
		t.Fatalf("want ErrNotConfigured, got %v", err)
	}
	if _, err := c.Upload(context.Background(), "a.bin", strings.NewReader("x")); !errors.Is(err, ErrNotConfigured) {
		t.Fatalf("upload: want ErrNotConfigured, got %v", err)
	}
}

func TestClient_SendsBearerTokenAndDecodesJSON(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/health" {
			t.Errorf("path = %q", r.URL.Path)
		}
		if got := r.Header.Get("Authorization"); got != "Bearer secret" {
			t.Errorf("authorization = %q", got)
		}
		if got := r.Header.Get("Accept"); got != "application/json" {
			t.Errorf("accept = %q", got)
		}
		_, _ = io.WriteString(w, `{"status":"ok"}`)
	}))
	defer srv.Close()

	got, err := New(srv.URL, "secret").Health(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != `{"status":"ok"}` {
		t.Fatalf("body = %s", got)
	}
}

func TestClient_UploadPostsMultipartFile(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/jobs" {
			t.Errorf("%s %s", r.Method, r.URL.Path)
		}
		if ct := r.Header.Get("Content-Type"); !strings.HasPrefix(ct, "multipart/form-data") {
			t.Errorf("content-type = %q", ct)
		}
		file, header, err := r.FormFile("file")
		if err != nil {
			t.Errorf("form file: %v", err)
			return
		}
		defer file.Close()
		if header.Filename != "sample.bin" {
			t.Errorf("filename = %q", header.Filename)
		}
		body, _ := io.ReadAll(file)
		if string(body) != "\x7fELF payload" {
			t.Errorf("body = %q", body)
		}
		_, _ = io.WriteString(w, `{"job_id":"j1","status":"queued"}`)
	}))
	defer srv.Close()

	got, err := New(srv.URL, "").Upload(context.Background(), "sample.bin", strings.NewReader("\x7fELF payload"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(got), `"job_id":"j1"`) {
		t.Fatalf("body = %s", got)
	}
}

func TestClient_UploadNormalizesDeduplicatedResponse(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"status":"done","cache_hit":true,"reused_job_id":"old-7"}`)
	}))
	defer srv.Close()

	got, err := New(srv.URL, "").Upload(context.Background(), "same.bin", strings.NewReader("x"))
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(got, &m); err != nil {
		t.Fatal(err)
	}
	if m["job_id"] != "old-7" {
		t.Fatalf("job_id not normalized: %s", got)
	}
	if m["cache_hit"] != true {
		t.Fatalf("cache_hit dropped: %s", got)
	}
}

func TestClient_UploadRejectsEmptyFilename(t *testing.T) {
	if _, err := New("http://ghidra:9090", "").Upload(context.Background(), "  ", strings.NewReader("x")); err == nil {
		t.Fatal("empty filename accepted")
	}
}

func TestClient_PathsAndQuery(t *testing.T) {
	var got []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		line := r.URL.RequestURI()
		if r.Method != http.MethodGet {
			line = r.Method + " " + line
		}
		got = append(got, line)
		_, _ = io.WriteString(w, `{}`)
	}))
	defer srv.Close()
	c := New(srv.URL, "")
	ctx := context.Background()

	_, _ = c.Job(ctx, "job-1")
	_, _ = c.Functions(ctx, "job-1", "main", 20, 50)
	_, _ = c.Decompile(ctx, "job-1", "0x401000")
	_, _ = c.Strings(ctx, "job-1", 6, 0, 10)
	_, _ = c.SecurityFunctions(ctx, "job-1", "high", "memory", "copy", 70, 0, 25)
	_, _ = c.Summary(ctx, "job-1")
	_, _ = c.Imports(ctx, "job-1", 20, 50)
	_, _ = c.Xrefs(ctx, "job-1", "0x401000")
	_, _ = c.Jobs(ctx, 30)
	_, _ = c.Cancel(ctx, "job-1")

	want := []string{
		"/v1/jobs/job-1",
		"/v1/results/job-1/functions?limit=50&offset=20&q=main",
		"/v1/results/job-1/function/0x401000/decompile",
		"/v1/results/job-1/strings?limit=10&min_length=6",
		"/v1/results/job-1/security/functions?band=high&category=memory&limit=25&min_score=70&q=copy",
		"/v1/results/job-1/summary",
		"/v1/results/job-1/imports?limit=50&offset=20",
		"/v1/results/job-1/xrefs/0x401000",
		"/v1/jobs?limit=30",
		"POST /v1/jobs/job-1/cancel",
	}
	if len(got) != len(want) {
		t.Fatalf("requests = %v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("request %d = %q, want %q", i, got[i], want[i])
		}
	}
}

func TestClient_HTTPErrorCarriesStatusAndBody(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_, _ = io.WriteString(w, `{"detail":"job not found"}`)
	}))
	defer srv.Close()

	_, err := New(srv.URL, "").Summary(context.Background(), "missing")
	if err == nil {
		t.Fatal("404 treated as success")
	}
	if !strings.Contains(err.Error(), "404") || !strings.Contains(err.Error(), "job not found") {
		t.Fatalf("error = %v", err)
	}
}

func TestClient_ResponseSizeIsCapped(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(strings.Repeat("x", maxResponseBytes+1)))
	}))
	defer srv.Close()

	if _, err := New(srv.URL, "").Health(context.Background()); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("oversized body accepted: %v", err)
	}
}

func TestClient_ValidIDRejectsPathShaping(t *testing.T) {
	c := New("http://ghidra:9090", "")
	for _, id := range []string{"", "  ", "../etc/passwd", "a/b", "job?x=1", strings.Repeat("a", 129)} {
		if _, err := c.Job(context.Background(), id); err == nil {
			t.Errorf("job id %q accepted", id)
		}
	}
}

func TestClient_DecompileRequiresAddr(t *testing.T) {
	if _, err := New("http://ghidra:9090", "").Decompile(context.Background(), "job-1", " "); err == nil {
		t.Fatal("empty addr accepted")
	}
}

func TestClient_ContextCancellationStopsRequest(t *testing.T) {
	block := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-block
	}))
	defer srv.Close()
	defer close(block)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := New(srv.URL, "").Health(ctx); err == nil {
		t.Fatal("cancelled context produced a result")
	}
}

func TestClient_RejectsNonHTTPSSchemesAndEmbeddedCreds(t *testing.T) {
	for _, raw := range []string{"file:///etc/passwd", "ftp://ghidra:9090", "gopher://127.0.0.1:9090", "http://user:pass@ghidra:9090"} {
		if _, err := New(raw, "").Health(context.Background()); err == nil {
			t.Errorf("base URL %q was accepted", raw)
		}
		if _, err := New(raw, "").Upload(context.Background(), "a.bin", strings.NewReader("x")); err == nil {
			t.Errorf("upload accepted base URL %q", raw)
		}
	}
}

func TestClient_DisablesEnvProxy(t *testing.T) {
	proxyCalled := false
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxyCalled = true
		w.WriteHeader(http.StatusTeapot)
	}))
	defer proxy.Close()
	t.Setenv("HTTP_PROXY", proxy.URL)
	t.Setenv("HTTPS_PROXY", proxy.URL)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"status":"ok"}`)
	}))
	defer srv.Close()

	c := New(srv.URL, "secret")
	if tr, ok := c.http.Transport.(*http.Transport); !ok || tr.Proxy != nil {
		t.Fatalf("expected *http.Transport with Proxy==nil, got %#v", c.http.Transport)
	}
	if _, err := c.Health(context.Background()); err != nil {
		t.Fatalf("health failed with env proxy set: %v", err)
	}
	if proxyCalled {
		t.Fatal("client dialed HTTP_PROXY despite Proxy: nil")
	}
}

func TestClient_RefusesCrossHostRedirect(t *testing.T) {
	var otherAuth string
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		otherAuth = r.Header.Get("Authorization")
		_, _ = io.WriteString(w, `{"status":"hijacked"}`)
	}))
	defer other.Close()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+"/v1/health", http.StatusFound)
	}))
	defer srv.Close()

	if _, err := New(srv.URL, "top-secret").Health(context.Background()); err == nil || !strings.Contains(err.Error(), "different host") {
		t.Fatalf("cross-host redirect was not refused: %v", err)
	}
	if otherAuth != "" {
		t.Fatalf("bearer token leaked to redirect host: %q", otherAuth)
	}
}

func TestClient_UploadEnforcesClientSizeCap(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		_, _ = io.WriteString(w, `{"job_id":"j1"}`)
	}))
	defer srv.Close()

	c := New(srv.URL, "")
	c.maxUploadBytes = 16
	if _, err := c.Upload(context.Background(), "big.bin", strings.NewReader(strings.Repeat("A", 32))); err == nil || !strings.Contains(err.Error(), "exceeds maximum client limit") {
		t.Fatalf("oversized upload was not refused client-side: %v", err)
	}
}

func TestClient_ValidAddrRejectsTraversal(t *testing.T) {
	c := New("http://ghidra:9090", "")
	for _, bad := range []string{"", " ", "..", "../strings", "0x401000/../../health", "0x401000?x=1", "0x401000#frag", strings.Repeat("a", 65)} {
		if _, err := c.Decompile(context.Background(), "job-1", bad); err == nil {
			t.Errorf("Decompile accepted bad addr %q", bad)
		}
		if _, err := c.Xrefs(context.Background(), "job-1", bad); err == nil {
			t.Errorf("Xrefs accepted bad addr %q", bad)
		}
	}
}

func TestClient_TrimsJobIDInRequestPath(t *testing.T) {
	var got []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = append(got, r.URL.RequestURI())
		_, _ = io.WriteString(w, `{}`)
	}))
	defer srv.Close()
	c := New(srv.URL, "")
	ctx := context.Background()

	if _, err := c.Job(ctx, " job-1 "); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Decompile(ctx, "\tjob-1\n", " 0x401000 "); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"/v1/jobs/job-1",
		"/v1/results/job-1/function/0x401000/decompile",
	}
	if len(got) != len(want) {
		t.Fatalf("requests = %v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("request %d = %q, want %q", i, got[i], want[i])
		}
	}
}

// connServer counts the connections it accepts and reports when one closes.
func connServer(t *testing.T, h http.HandlerFunc) (url string, opened func() int, closed <-chan struct{}) {
	t.Helper()
	var mu sync.Mutex
	n := 0
	gone := make(chan struct{}, 1)
	srv := httptest.NewUnstartedServer(h)
	srv.Config.ConnState = func(_ net.Conn, st http.ConnState) {
		switch st {
		case http.StateNew:
			mu.Lock()
			n++
			mu.Unlock()
		case http.StateClosed:
			select {
			case gone <- struct{}{}:
			default:
			}
		}
	}
	srv.Start()
	t.Cleanup(srv.Close)
	return srv.URL, func() int { mu.Lock(); defer mu.Unlock(); return n }, gone
}

func TestClient_FromEnvIsSharedUntilTheSettingsChange(t *testing.T) {
	var auth []string
	url, opened, closed := connServer(t, func(w http.ResponseWriter, r *http.Request) {
		auth = append(auth, r.Header.Get("Authorization"))
		_, _ = io.WriteString(w, `{}`)
	})
	health := func(c *Client) {
		t.Helper()
		if _, err := c.Health(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("ARTEX_GHIDRA_URL", url)
	t.Setenv("ARTEX_GHIDRA_API_KEY", "one")
	first := FromEnv()
	health(first)
	health(FromEnv())
	if FromEnv() != first || opened() != 1 {
		t.Fatalf("same settings: shared %v, %d connections; want one client on one connection", FromEnv() == first, opened())
	}

	t.Setenv("ARTEX_GHIDRA_API_KEY", "two")
	second := FromEnv()
	if second == first {
		t.Fatal("the client of the old key was returned")
	}
	select {
	case <-closed:
	case <-time.After(10 * time.Second):
		t.Fatal("the idle connection of the replaced client stayed open")
	}
	health(second)
	if len(auth) != 3 || auth[1] != "Bearer one" || auth[2] != "Bearer two" {
		t.Fatal("a request did not carry the key that was set at its time")
	}

	t.Setenv("ARTEX_GHIDRA_URL", url+"/base")
	if c := FromEnv(); c == second || c.BaseURL() != url+"/base" {
		t.Fatalf("after a change of URL the client points at %q", c.BaseURL())
	}
	t.Setenv("ARTEX_GHIDRA_URL", "")
	if FromEnv().Configured() {
		t.Fatal("still configured after the URL was removed")
	}
	if New(url, "two") == New(url, "two") {
		t.Fatal("New must not share")
	}
}

func TestClient_FromEnvParallelCallsShareOneClient(t *testing.T) {
	url, _, _ := connServer(t, func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, `{}`) })
	t.Setenv("ARTEX_GHIDRA_URL", url)
	for round := range 50 {
		t.Setenv("ARTEX_GHIDRA_API_KEY", strconv.Itoa(round))
		clients := make([]*Client, 16)
		start := make(chan struct{})
		var wg sync.WaitGroup
		for i := range clients {
			wg.Go(func() {
				<-start
				clients[i] = FromEnv()
				if _, err := clients[i].Health(context.Background()); err != nil {
					t.Error(err)
				}
			})
		}
		close(start)
		wg.Wait()
		for _, c := range clients {
			if c != clients[0] {
				t.Fatal("parallel calls built more than one client")
			}
		}
	}
}
