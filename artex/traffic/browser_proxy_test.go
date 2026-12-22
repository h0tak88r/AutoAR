package traffic

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

func TestBrowserProxyRequestPreservesUpgradeConnectionHeader(t *testing.T) {
	head := "GET http://app.example.test/ws HTTP/1.1\r\nHost: app.example.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nProxy-Authorization: Basic x\r\n\r\n"
	req, err := readBrowserProxyRequest(bufio.NewReader(strings.NewReader(head)))
	if err != nil {
		t.Fatal(err)
	}
	got := string(req.head)
	for _, want := range []string{"Connection: Upgrade\r\n", "Upgrade: websocket\r\n"} {
		if !strings.Contains(got, want) {
			t.Fatalf("upgrade head missing %q: %q", want, got)
		}
	}
	if strings.Contains(got, "Proxy-Authorization") || strings.Contains(got, "Connection: close") {
		t.Fatalf("upgrade head leaked or forced close: %q", got)
	}
	plain := "GET http://app.example.test/ HTTP/1.1\r\nHost: app.example.test\r\nConnection: keep-alive\r\n\r\n"
	req, err = readBrowserProxyRequest(bufio.NewReader(strings.NewReader(plain)))
	if err != nil {
		t.Fatal(err)
	}
	got = string(req.head)
	if strings.Contains(got, "Connection: keep-alive") || !strings.Contains(got, "Connection: close\r\n") {
		t.Fatalf("plain HTTP connection header = %q, want close", got)
	}
}

func TestChromiumBackgroundNoiseFilter(t *testing.T) {
	cases := []struct {
		host, path string
		noise      bool
	}{
		{"clients2.google.com", "/time/1/current?cup2key=x", true},
		{"redirector.gvt1.com", "", true},
		{"www.google.com", "", true},
		{"www.google.com", "/gen_204?x=1", true},
		{"accounts.google.com", "/o/oauth2/v2/auth", false},
		{"app.example.test", "/api/items", false},
		{"www.google.com", "/search?q=target", false},
	}
	for _, tc := range cases {
		if got := IsChromiumBackgroundNoise(tc.host, tc.path); got != tc.noise {
			t.Errorf("IsChromiumBackgroundNoise(%q,%q) = %v, want %v", tc.host, tc.path, got, tc.noise)
		}
	}
}

func TestBrowserProxyTaskScopedCaptureIsolationAndNoiseFilter(t *testing.T) {
	tr, _, _ := startProxy(t)
	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintf(w, "ok %s", r.URL.Path)
	}))
	defer target.Close()
	targetAddr := strings.TrimPrefix(target.URL, "https://")

	var mu sync.Mutex
	dialed := []string{}
	makeProxy := func(taskID string) *BrowserProxy {
		t.Helper()
		bp, err := StartBrowserProxy(BrowserProxyConfig{
			Traffic: tr,
			TaskID:  taskID,
			Dial: func(ctx context.Context, network, target string, open DialFunc) (net.Conn, error) {
				mu.Lock()
				dialed = append(dialed, target)
				mu.Unlock()
				if strings.HasPrefix(target, "blocked.example:") {
					return nil, errors.New("egress denied: blocked.example")
				}
				if taskID == "101" && strings.HasPrefix(target, "other-task-only.example:") {
					return nil, errors.New("egress denied: task 101")
				}
				if taskID == "202" && strings.HasPrefix(target, "task101-only.example:") {
					return nil, errors.New("egress denied: task 202")
				}
				if target == "browser-target.test:443" {
					target = targetAddr
				}
				return open(ctx, network, target)
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = bp.Close() })
		return bp
	}
	bp101 := makeProxy("101")
	bp202 := makeProxy("202")
	if !strings.HasPrefix(bp101.AuthURL(), "http://artex-task:") || bp101.URL() == bp101.AuthURL() {
		t.Fatalf("browser proxy auth URL = %q, bare = %q", bp101.AuthURL(), bp101.URL())
	}

	const perTask = 8
	var wg sync.WaitGroup
	errCh := make(chan error, perTask*2)
	for i := 0; i < perTask; i++ {
		for _, tc := range []struct {
			task string
			bp   *BrowserProxy
		}{{"101", bp101}, {"202", bp202}} {
			wg.Add(1)
			go func(i int, taskID string, bp *BrowserProxy) {
				defer wg.Done()
				client := proxyClient(t, tr, bp.AuthURL())
				client.CloseIdleConnections()
				resp, err := client.Get("https://browser-target.test/" + taskID + "/" + fmt.Sprint(i))
				if err != nil {
					errCh <- fmt.Errorf("task %s GET: %w", taskID, err)
					return
				}
				_, _ = io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
				if resp.StatusCode != 200 {
					errCh <- fmt.Errorf("task %s status %d", taskID, resp.StatusCode)
				}
			}(i, tc.task, tc.bp)
		}
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}

	rows, err := tr.DB().Query(`SELECT task_id, url, req_head FROM exchanges e JOIN exchange_bodies b ON b.id=e.id`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	seen := map[string]int{}
	for rows.Next() {
		var taskID, rawURL, reqHead string
		if err := rows.Scan(&taskID, &rawURL, &reqHead); err != nil {
			t.Fatal(err)
		}
		seen[taskID]++
		u, _ := url.Parse(rawURL)
		if !strings.HasPrefix(u.Path, "/"+taskID+"/") {
			t.Fatalf("cross-talk: task %s got URL %q", taskID, rawURL)
		}
		if strings.Contains(strings.ToLower(reqHead), "proxy-authorization") || strings.Contains(reqHead, "artex-task") {
			t.Fatalf("internal proxy credentials leaked into recorded request: %s", reqHead)
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if seen["101"] != perTask || seen["202"] != perTask {
		t.Fatalf("task exchange counts = %v, want 101:%d 202:%d", seen, perTask, perTask)
	}

	// Plain HTTP keep-alive attempts must still never record Proxy-Authorization
	// on any follow-up request.
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "plain-ok")
	}))
	defer plain.Close()
	plainClient := proxyClient(t, tr, bp101.AuthURL())
	for i := 0; i < 3; i++ {
		resp, err := plainClient.Get(fmt.Sprintf("%s/plain/%d", plain.URL, i))
		if err != nil {
			t.Fatalf("plain browser request %d: %v", i, err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
	}
	var leaked int
	if err := tr.DB().QueryRow(`SELECT COUNT(*) FROM exchange_bodies b JOIN exchanges e ON e.id=b.id
WHERE e.task_id='101' AND e.url LIKE '%/plain/%' AND (lower(b.req_head) LIKE '%proxy-authorization%' OR b.req_head LIKE '%artex-task%')`).Scan(&leaked); err != nil {
		t.Fatal(err)
	}
	if leaked != 0 {
		t.Fatalf("%d plain browser exchanges leaked proxy credentials", leaked)
	}
	var plainRows int
	if err := tr.DB().QueryRow(`SELECT COUNT(*) FROM exchanges WHERE task_id='101' AND url LIKE '%/plain/%'`).Scan(&plainRows); err != nil || plainRows != 3 {
		t.Fatalf("plain browser rows = %d err=%v, want 3", plainRows, err)
	}

	// Background Chromium requests are filtered before dialing/recording.
	before := len(dialed)
	noiseClient := proxyClient(t, tr, bp101.AuthURL())
	resp, err := noiseClient.Get("http://clients2.google.com/time/1/current?cup2key=x")
	if err != nil {
		t.Fatalf("noise request error: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 403 {
		t.Fatalf("noise status = %d, want 403", resp.StatusCode)
	}
	mu.Lock()
	afterNoise := len(dialed)
	mu.Unlock()
	if afterNoise != before {
		t.Fatalf("noise request reached policy dial: %v", dialed[before:afterNoise])
	}
	var noiseRows int
	if err := tr.DB().QueryRow(`SELECT COUNT(*) FROM exchanges WHERE host='clients2.google.com'`).Scan(&noiseRows); err != nil || noiseRows != 0 {
		t.Fatalf("noise exchanges = %d err=%v", noiseRows, err)
	}

	// Without explicit AllowUnauthenticated, a bare URL request is refused.
	bare := proxyClient(t, tr, bp101.URL())
	resp, err = bare.Get("http://example.test/101/bare")
	if err == nil {
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.StatusCode == 200 {
			t.Fatal("unauthenticated browser proxy request was accepted by default")
		}
	}

	// A task-scoped proxy rejects another task's signed credentials.
	wrongURL, _ := url.Parse(bp101.URL())
	authURL, _ := url.Parse(bp202.AuthURL())
	wrongURL.User = authURL.User
	wrong := proxyClient(t, tr, wrongURL.String())
	resp, err = wrong.Get("https://browser-target.test/101/wrong-auth")
	if err == nil {
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.StatusCode == 200 {
			t.Fatal("task 202 credentials were accepted by task 101 browser proxy")
		}
	}

	// Policy-dial refusal stops the upstream connection before the target.
	var blockedDialed atomic.Bool
	bpBlocked, err := StartBrowserProxy(BrowserProxyConfig{
		Traffic: tr, TaskID: "303",
		Dial: func(ctx context.Context, network, target string, open DialFunc) (net.Conn, error) {
			if strings.HasPrefix(target, "blocked.example:") {
				blockedDialed.Store(true)
				return nil, errors.New("egress denied: blocked.example")
			}
			if target == "browser-target.test:443" {
				target = targetAddr
			}
			return open(ctx, network, target)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer bpBlocked.Close()
	blockedClient := proxyClient(t, tr, bpBlocked.AuthURL())
	resp, err = blockedClient.Get("http://blocked.example/denied")
	if err == nil {
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.StatusCode == 200 {
			t.Fatal("policy-denied target returned 200")
		}
	}
	if !blockedDialed.Load() {
		t.Fatal("policy dial was not consulted for blocked.example")
	}
}
