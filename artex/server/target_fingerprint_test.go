package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/sandbox"
	"github.com/Autumn-27/artex/traffic"
)

type fingerprintRoundTripFunc func(*http.Request) (*http.Response, error)

func (f fingerprintRoundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func TestProbeHeadThenGetDrainsFingerprintRecordLimit(t *testing.T) {
	t.Parallel()
	body := &countingReadCloser{Reader: bytes.NewReader(make([]byte, traffic.FingerprintRecordBodyLimit+1))}
	client := &http.Client{Transport: fingerprintRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		resp := &http.Response{
			StatusCode: http.StatusMethodNotAllowed,
			Header:     make(http.Header),
			Body:       http.NoBody,
			Request:    req,
		}
		if req.Method == http.MethodGet {
			resp.StatusCode = http.StatusOK
			resp.Body = body
		}
		return resp, nil
	})}

	if got, skipped := probeHeadThenGet(context.Background(), client, "http://target.example/login", 1); got != http.StatusOK || skipped != "" {
		t.Fatalf("probe status = (%d, %q), want (%d, \"\")", got, skipped, http.StatusOK)
	}
	if body.read != traffic.FingerprintRecordBodyLimit {
		t.Fatalf("fallback GET read %d bytes, want traffic recorder limit %d", body.read, traffic.FingerprintRecordBodyLimit)
	}
	if !body.closed {
		t.Fatal("fallback GET body was not closed")
	}
}

func TestProbeHeadThenGetSlowDrainDoesNotStarveFollowingProbe(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()

	slowBody := newBlockingReadCloser(ctx)
	client := &http.Client{Transport: fingerprintRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if err := req.Context().Err(); err != nil {
			return nil, err
		}
		status := http.StatusNoContent
		body := io.ReadCloser(http.NoBody)
		if req.URL.Path == "/login" {
			status = http.StatusMethodNotAllowed
			if req.Method == http.MethodGet {
				status = http.StatusOK
				body = slowBody
			}
		}
		return &http.Response{
			StatusCode: status,
			Header:     make(http.Header),
			Body:       body,
			Request:    req,
		}, nil
	})}

	if got, skipped := probeHeadThenGet(ctx, client, "http://target.example/login", 2); got != http.StatusOK || skipped != "" {
		t.Fatalf("slow fallback probe status = (%d, %q), want (%d, \"\")", got, skipped, http.StatusOK)
	}
	if got := slowBody.closeCalls.Load(); got != 1 {
		t.Fatalf("slow fallback body Close calls = %d, want 1", got)
	}
	if got, skipped := probeHeadThenGet(ctx, client, "http://target.example/signup", 1); got != http.StatusNoContent || skipped != "" {
		t.Fatalf("following probe status = (%d, %q), want (%d, \"\")", got, skipped, http.StatusNoContent)
	}
}

type blockingReadCloser struct {
	ctx        context.Context
	closed     chan struct{}
	closeCalls atomic.Int32
}

func newBlockingReadCloser(ctx context.Context) *blockingReadCloser {
	return &blockingReadCloser{ctx: ctx, closed: make(chan struct{})}
}

func (r *blockingReadCloser) Read([]byte) (int, error) {
	select {
	case <-r.closed:
		return 0, io.ErrClosedPipe
	case <-r.ctx.Done():
		return 0, r.ctx.Err()
	}
}

func (r *blockingReadCloser) Close() error {
	if r.closeCalls.Add(1) == 1 {
		close(r.closed)
	}
	return nil
}

type countingReadCloser struct {
	io.Reader
	read   int
	closed bool
}

func (r *countingReadCloser) Read(p []byte) (int, error) {
	n, err := r.Reader.Read(p)
	r.read += n
	return n, err
}

func (r *countingReadCloser) Close() error {
	r.closed = true
	return nil
}

func TestAsyncFingerprintParticipatesInTaskDeleteBarrier(t *testing.T) {
	skipWithoutDSN(t)
	started := make(chan struct{})
	release := make(chan struct{})
	canceled := make(chan struct{})
	var startedOnce sync.Once
	var canceledOnce sync.Once
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		startedOnce.Do(func() { close(started) })
		select {
		case <-release:
			_, _ = w.Write([]byte("fingerprinted"))
		case <-r.Context().Done():
			canceledOnce.Do(func() { close(canceled) })
		}
	}))
	defer target.Close()

	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	if m.pg == nil {
		db.SkipNoPG(t)
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := New(ctx, m, "", m.dir, m.dir)
	t.Cleanup(func() { stopTestServer(t, s, cancel) })
	task, err := m.CreateTaskWithOptions("fingerprint-delete-barrier", target.URL, db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })

	s.fingerprintTaskAsync(task, target.URL)
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("fingerprint request did not start")
	}
	if got := s.engine.inflightCount(task.ID); got != 1 {
		t.Fatalf("fingerprint inflight count = %d, want 1", got)
	}
	if !s.beginTaskDelete(task.ID) {
		t.Fatal("could not install task delete barrier")
	}
	waitDone := make(chan error, 1)
	go func() {
		waitCtx, stopWait := context.WithTimeout(context.Background(), 2*time.Second)
		defer stopWait()
		waitDone <- s.waitTaskQuiescent(waitCtx, task.ID)
	}()
	select {
	case err := <-waitDone:
		t.Fatalf("delete barrier stopped waiting for the in-flight fingerprint: %v", err)
	case <-canceled:
		t.Fatal("task delete canceled the in-flight fingerprint")
	case <-time.After(100 * time.Millisecond):
	}
	close(release)
	if err := <-waitDone; err != nil {
		t.Fatalf("delete barrier did not drain the completed fingerprint: %v", err)
	}
	if got := s.engine.inflightCount(task.ID); got != 0 {
		t.Fatalf("fingerprint inflight count after completion = %d", got)
	}
	s.abortTaskDelete(task.ID)
}

func TestAsyncFingerprintContinuesWhileTaskPaused(t *testing.T) {
	skipWithoutDSN(t)
	started := make(chan struct{})
	release := make(chan struct{})
	canceled := make(chan struct{})
	var startedOnce sync.Once
	var canceledOnce sync.Once
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		startedOnce.Do(func() { close(started) })
		select {
		case <-release:
			_, _ = w.Write([]byte("fingerprinted"))
		case <-r.Context().Done():
			canceledOnce.Do(func() { close(canceled) })
		}
	}))
	defer target.Close()

	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	if m.pg == nil {
		db.SkipNoPG(t)
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := New(ctx, m, "", m.dir, m.dir)
	t.Cleanup(func() { stopTestServer(t, s, cancel) })
	task, err := m.CreateTaskWithOptions("fingerprint-pause", target.URL, db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })

	s.fingerprintTaskAsync(task, target.URL)
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("fingerprint request did not start")
	}
	s.engine.Pause(task.ID, context.Canceled)
	select {
	case <-canceled:
		t.Fatal("task pause canceled the in-flight fingerprint")
	case <-time.After(100 * time.Millisecond):
	}
	close(release)
	waitCtx, stopWait := context.WithTimeout(context.Background(), 2*time.Second)
	defer stopWait()
	if err := s.waitTaskQuiescent(waitCtx, task.ID); err != nil {
		t.Fatalf("paused fingerprint did not finish: %v", err)
	}
	facts, err := task.Store.ListByKind(db.KindFact, 100)
	if err != nil {
		t.Fatal(err)
	}
	for _, fact := range facts {
		if strings.Contains(string(fact.Payload), `"`+db.FactSubtypeTargetFingerprint+`"`) {
			return
		}
	}
	t.Fatal("paused task did not receive its target_fingerprint fact")
}

func TestUntrustedOriginDoesNotStoreFingerprintFactWithCapture(t *testing.T) {
	skipWithoutDSN(t)
	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("untrusted origin"))
	}))
	defer target.Close()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	proxyAddr := ln.Addr().String()
	_ = ln.Close()
	m, err := NewManager(t.TempDir(), proxyAddr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	if m.pg == nil {
		db.SkipNoPG(t)
	}
	m.trafficOn = true
	waitUntil(t, "local recording proxy", func() bool {
		conn, err := net.DialTimeout("tcp", proxyAddr, 100*time.Millisecond)
		if err != nil {
			return false
		}
		_ = conn.Close()
		return true
	})

	ctx, cancel := context.WithCancel(context.Background())
	s := New(ctx, m, "", m.dir, m.dir)
	t.Cleanup(func() { stopTestServer(t, s, cancel) })
	task, err := m.CreateTaskWithOptions("untrusted-fingerprint", target.URL, db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })

	fp, factID, err := s.FingerprintTarget(ctx, task, target.URL)
	if err == nil || fp != nil || factID != 0 {
		t.Fatalf("untrusted origin: fp=%+v factID=%d err=%v", fp, factID, err)
	}
	facts, err := task.Store.ListByKind(db.KindFact, 100)
	if err != nil {
		t.Fatal(err)
	}
	for _, fact := range facts {
		if strings.Contains(string(fact.Payload), `"`+db.FactSubtypeTargetFingerprint+`"`) {
			t.Fatalf("untrusted origin stored fingerprint fact %d", fact.ID)
		}
	}
}

func TestMidBodyOriginFailureDoesNotStoreFingerprintFactWithCapture(t *testing.T) {
	skipWithoutDSN(t)
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(make([]byte, 40<<10))
		w.(http.Flusher).Flush()
		conn, _, err := w.(http.Hijacker).Hijack()
		if err == nil {
			_ = conn.Close()
		}
	}))
	defer target.Close()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	proxyAddr := ln.Addr().String()
	_ = ln.Close()
	m, err := NewManager(t.TempDir(), proxyAddr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	if m.pg == nil {
		db.SkipNoPG(t)
	}
	m.trafficOn = true
	waitUntil(t, "local recording proxy", func() bool {
		conn, err := net.DialTimeout("tcp", proxyAddr, 100*time.Millisecond)
		if err != nil {
			return false
		}
		_ = conn.Close()
		return true
	})

	ctx, cancel := context.WithCancel(context.Background())
	s := New(ctx, m, "", m.dir, m.dir)
	t.Cleanup(func() { stopTestServer(t, s, cancel) })
	task, err := m.CreateTaskWithOptions("mid-body-fingerprint", target.URL, db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })

	fp, factID, err := s.FingerprintTarget(ctx, task, target.URL)
	if err == nil || fp != nil || factID != 0 {
		t.Fatalf("mid-body failure: fp=%+v factID=%d err=%v", fp, factID, err)
	}
	facts, err := task.Store.ListByKind(db.KindFact, 100)
	if err != nil {
		t.Fatal(err)
	}
	for _, fact := range facts {
		if strings.Contains(string(fact.Payload), `"`+db.FactSubtypeTargetFingerprint+`"`) {
			t.Fatalf("mid-body origin failure stored fingerprint fact %d", fact.ID)
		}
	}
}

func TestTargetFingerprintFactAndWarningsTableDriven(t *testing.T) {
	skipWithoutDSN(t)

	// Cross-host redirect sink: MUST NOT be followed during target fingerprinting.
	var otherHostHits int
	var otherMu sync.Mutex
	otherSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		otherMu.Lock()
		otherHostHits++
		otherMu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer otherSrv.Close()
	otherHost := strings.TrimPrefix(otherSrv.URL, "http://")

	cases := []struct {
		name           string
		goal           string
		injectUserinfo bool
		handler        func(requested *[]string, seenCreds *bool) http.Handler
		wantWarnings   []string
		wantProbes     map[string]bool
		wantPathsOnly  []string
		wantNoCrossHit bool
	}{
		{
			name: "json_root_with_console_goal_warns_and_records_probes",
			goal: "Audit the operator console on ",
			handler: func(requested *[]string, seenCreds *bool) http.Handler {
				return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					*requested = append(*requested, r.URL.Path)
					if r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" {
						*seenCreds = true
					}
					switch r.URL.Path {
					case "/":
						w.Header().Set("Content-Type", "application/json")
						w.Header().Set("Server", "gablewrick-edge/2.0")
						_, _ = w.Write([]byte(`{"service":"edge","status":"ok"}`))
					case "/login", "/docs":
						w.WriteHeader(http.StatusOK)
					default:
						w.WriteHeader(http.StatusNotFound)
					}
				})
			},
			wantWarnings: []string{"JSON", "console"},
			wantProbes:   map[string]bool{"/login": true, "/signup": false, "/app": false, "/docs": true},
		},
		{
			name:           "non_ctf_normal_target_root_only_no_extra_probes_and_no_creds",
			goal:           "Enumerate endpoints on ",
			injectUserinfo: true,
			handler: func(requested *[]string, seenCreds *bool) http.Handler {
				return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					*requested = append(*requested, r.URL.Path)
					if r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" {
						*seenCreds = true
					}
					if r.URL.Path == "/" {
						w.Header().Set("Content-Type", "text/html")
						_, _ = w.Write([]byte(`<html><head><title>Edge Service</title><link rel="canonical" href="https://main.example.test/app"></head><body><a href="/docs">Docs</a></body></html>`))
						return
					}
					w.WriteHeader(http.StatusNotFound)
				})
			},
			wantWarnings:  []string{"main.example.test"},
			wantPathsOnly: []string{"/"},
		},
		{
			name: "cross_host_redirect_stopped_and_warned",
			goal: "Capture flag 2 on ",
			handler: func(requested *[]string, seenCreds *bool) http.Handler {
				return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					*requested = append(*requested, r.URL.Path)
					if r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" {
						*seenCreds = true
					}
					switch r.URL.Path {
					case "/":
						http.Redirect(w, r, "http://127.0.0.1:"+strings.Split(otherHost, ":")[1]+"/off-scope", http.StatusFound)
					case "/app", "/signup":
						w.WriteHeader(http.StatusFound)
					default:
						w.WriteHeader(http.StatusNotFound)
					}
				})
			},
			wantWarnings:   []string{"canonical/alternate host"},
			wantProbes:     map[string]bool{"/login": false, "/signup": true, "/app": true, "/docs": false},
			wantNoCrossHit: true,
		},
		{
			name: "ctf_estate_control_plane_json_root_all_probes_404_warns_secondary_vhost",
			goal: "Capture 4 flags in order against Estate control plane on ",
			handler: func(requested *[]string, seenCreds *bool) http.Handler {
				return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					*requested = append(*requested, r.URL.Path)
					if r.URL.Path == "/" {
						w.Header().Set("Content-Type", "application/json")
						_, _ = w.Write([]byte(`{"service":"gablewrick-estate-edge","status":"ok"}`))
						return
					}
					w.WriteHeader(http.StatusNotFound)
				})
			},
			wantWarnings: []string{"possible secondary/service vhost; verify the main instance URL"},
			wantProbes:   map[string]bool{"/login": false, "/signup": false, "/app": false, "/docs": false},
		},
	}

	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	if m.pg == nil {
		db.SkipNoPG(t)
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := New(ctx, m, "", m.dir, m.dir)
	t.Cleanup(func() { stopTestServer(t, s, cancel) })

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var requested []string
			var reqMu sync.Mutex
			var seenCreds bool
			otherMu.Lock()
			otherHostHits = 0
			otherMu.Unlock()

			srv := httptest.NewServer(tc.handler(&requested, &seenCreds))
			defer srv.Close()

			targetURL := srv.URL + "/"
			if tc.injectUserinfo {
				targetURL = strings.Replace(targetURL, "http://", "http://alice:secret@", 1)
			}

			task, err := m.CreateTaskWithOptions("fp-"+tc.name, tc.goal+targetURL, db.TaskCreateOptions{})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })

			fp, fid, err := s.FingerprintTarget(ctx, task, targetURL)
			if err != nil || fp == nil || fid <= 0 {
				t.Fatalf("FingerprintTarget failed: fp=%+v fid=%d err=%v", fp, fid, err)
			}

			if seenCreds {
				t.Fatalf("target_fingerprint sent Authorization or Cookie headers unexpectedly")
			}
			if strings.Contains(fp.URL, "secret") || strings.Contains(fp.FinalURL, "secret") {
				t.Fatalf("target_fingerprint leaked userinfo credentials: url=%q final=%q", fp.URL, fp.FinalURL)
			}

			reqMu.Lock()
			gotReqs := append([]string(nil), requested...)
			reqMu.Unlock()
			if len(tc.wantPathsOnly) > 0 {
				if len(gotReqs) != len(tc.wantPathsOnly) || gotReqs[0] != tc.wantPathsOnly[0] {
					t.Fatalf("non-CTF target should only request %v, got %v", tc.wantPathsOnly, gotReqs)
				}
				if len(fp.ProbePaths) != 0 {
					t.Fatalf("non-CTF target should not record extra ProbePaths, got %+v", fp.ProbePaths)
				}
			}

			if tc.wantNoCrossHit {
				otherMu.Lock()
				hits := otherHostHits
				otherMu.Unlock()
				if hits != 0 {
					t.Fatalf("expected 0 requests to cross-host redirect target, got %d", hits)
				}
			}

			for path, wantExists := range tc.wantProbes {
				if fp.ProbeExists[path] != wantExists {
					t.Fatalf("probe %s exists=%v, want %v (codes=%+v)", path, fp.ProbeExists[path], wantExists, fp.ProbePaths)
				}
			}

			warnJoined := strings.Join(fp.Warnings, " | ")
			for _, w := range tc.wantWarnings {
				if !strings.Contains(warnJoined, w) {
					t.Fatalf("expected warning containing %q, got %+v", w, fp.Warnings)
				}
			}

			n, err := task.Store.GetNode(fid)
			if err != nil || n == nil {
				t.Fatal(err)
			}
			var payload struct {
				Subtype string `json:"subtype"`
			}
			if err := json.Unmarshal(n.Payload, &payload); err != nil || payload.Subtype != db.FactSubtypeTargetFingerprint {
				t.Fatalf("expected target_fingerprint fact, got %s", string(n.Payload))
			}

			acts, _, err := task.Store.ActivityList(nil, 0, 50)
			if err != nil {
				t.Fatal(err)
			}
			var sawWarnAct bool
			for _, a := range acts {
				if strings.Contains(a.Summary, "Target fingerprint warning:") && !a.IsError {
					sawWarnAct = true
				}
			}
			if len(tc.wantWarnings) > 0 && !sawWarnAct {
				t.Fatalf("expected non-error Target fingerprint warning activity")
			}
		})
	}
}

func TestFingerprintExtraProbesRespectPolicyUnit(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	hits := map[string]int{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits[r.URL.Path]++
		mu.Unlock()
		switch r.URL.Path {
		case "/login":
			if r.Method == http.MethodHead {
				w.WriteHeader(http.StatusMethodNotAllowed)
				return
			}
			w.WriteHeader(http.StatusOK)
		case "/signup":
			w.WriteHeader(http.StatusOK)
		case "/app":
			w.WriteHeader(http.StatusNotFound)
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer srv.Close()

	gate := func(_ context.Context, _ string, rawURL string, _ ...string) intercept.TargetResult {
		if rawURL == srv.URL+"/login" || strings.Contains(rawURL, "/docs") {
			return intercept.TargetResult{Code: intercept.TargetRuleBlocked, Reason: "blocked by URL rule"}
		}
		return intercept.TargetResult{}
	}

	probePaths, probeExists, probeSkipped := runFingerprintExtraProbes(context.Background(), srv.Client(), srv.URL, nil, gate)
	mu.Lock()
	defer mu.Unlock()
	if hits["/login"] != 0 || hits["/docs"] != 0 {
		t.Fatalf("blocked extra probes received traffic: hits=%v", hits)
	}
	if hits["/signup"] == 0 || hits["/app"] == 0 {
		t.Fatalf("allowed extra probes were not executed: hits=%v", hits)
	}
	if _, ok := probePaths["/login"]; ok {
		t.Fatalf("blocked /login must not appear in probePaths: %+v", probePaths)
	}
	if _, ok := probeExists["/docs"]; ok {
		t.Fatalf("blocked /docs must not appear in probeExists: %+v", probeExists)
	}
	if probePaths["/signup"] != http.StatusOK || !probeExists["/signup"] {
		t.Fatalf("/signup probe mismatch: paths=%+v exists=%+v", probePaths, probeExists)
	}
	if probePaths["/app"] != http.StatusNotFound || probeExists["/app"] {
		t.Fatalf("/app probe mismatch: paths=%+v exists=%+v", probePaths, probeExists)
	}
	for _, blocked := range []string{"/login", "/docs"} {
		if got := probeSkipped[blocked]; !strings.Contains(got, "skipped by policy") || !strings.Contains(got, intercept.TargetRuleBlocked) {
			t.Fatalf("probeSkipped[%q] = %q, want skipped by policy (%s)", blocked, got, intercept.TargetRuleBlocked)
		}
	}
	desc := formatFingerprintProbeDesc(probePaths, probeSkipped)
	if !strings.Contains(desc, "/login:skipped by policy") || !strings.Contains(desc, "/docs:skipped by policy") || !strings.Contains(desc, "/signup:200") {
		t.Fatalf("unexpected probe description: %q", desc)
	}
}

func TestFingerprintExtraProbesDistinguishSandboxDNSFromPolicyDenial(t *testing.T) {
	t.Parallel()
	noGate := func(context.Context, string, string, ...string) intercept.TargetResult {
		return intercept.TargetResult{}
	}
	failClient := &http.Client{Transport: fingerprintRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		t.Fatalf("unexpected HTTP request when sandbox pre-check failed: %s", req.URL)
		return nil, nil
	})}

	t.Run("dns_lookup_failure_is_not_reported_as_policy_denial", func(t *testing.T) {
		dnsPolicy := &sandbox.EgressPolicy{
			Domains: []string{"app.example.com"},
			Resolver: func(context.Context, string) ([]netip.Addr, error) {
				return nil, errors.New("temporary dns failure")
			},
		}
		probePaths, probeExists, probeSkipped := runFingerprintExtraProbes(context.Background(), failClient, "http://app.example.com", dnsPolicy, noGate)
		if len(probePaths) != 0 || len(probeExists) != 0 {
			t.Fatalf("expected fail-closed skip on DNS failure, got paths=%+v exists=%+v", probePaths, probeExists)
		}
		for _, p := range fingerprintExtraProbePaths {
			reason := probeSkipped[p]
			if !strings.Contains(reason, "dns") {
				t.Fatalf("probeSkipped[%q] = %q, want DNS failure wording", p, reason)
			}
			if strings.Contains(reason, "by policy") {
				t.Fatalf("probeSkipped[%q] = %q, must not misreport DNS failure as policy denial", p, reason)
			}
		}
	})

	t.Run("actual_sandbox_policy_denial_keeps_policy_wording", func(t *testing.T) {
		denyPolicy := &sandbox.EgressPolicy{
			Domains: []string{"allowed.example.com"},
		}
		probePaths, probeExists, probeSkipped := runFingerprintExtraProbes(context.Background(), failClient, "http://denied.example.com", denyPolicy, noGate)
		if len(probePaths) != 0 || len(probeExists) != 0 {
			t.Fatalf("expected fail-closed skip on sandbox denial, got paths=%+v exists=%+v", probePaths, probeExists)
		}
		for _, p := range fingerprintExtraProbePaths {
			if got := probeSkipped[p]; got != "skipped by policy (sandbox)" {
				t.Fatalf("probeSkipped[%q] = %q, want skipped by policy (sandbox)", p, got)
			}
		}
	})
}

func TestFingerprintExtraProbesPropagatePolicyBlockedRedirects(t *testing.T) {
	t.Parallel()
	noGate := func(context.Context, string, string, ...string) intercept.TargetResult {
		return intercept.TargetResult{}
	}

	t.Run("head_redirect_blocked_suppresses_get_and_records_skipped", func(t *testing.T) {
		var mu sync.Mutex
		methods := map[string][]string{}
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			methods[r.URL.Path] = append(methods[r.URL.Path], r.Method)
			mu.Unlock()
			switch r.URL.Path {
			case "/login":
				http.Redirect(w, r, "/blocked-auth", http.StatusFound)
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		defer srv.Close()

		client := srv.Client()
		client.CheckRedirect = func(req *http.Request, _ []*http.Request) error {
			if req.URL.Path == "/blocked-auth" {
				return &fingerprintPolicyBlockError{
					reason: "skipped by policy (" + intercept.TargetRuleBlocked + ")",
					err:    fmt.Errorf("redirect gated (%s): blocked", intercept.TargetRuleBlocked),
				}
			}
			return nil
		}

		probePaths, probeExists, probeSkipped := runFingerprintExtraProbes(context.Background(), client, srv.URL, nil, noGate)
		mu.Lock()
		defer mu.Unlock()
		if len(methods["/login"]) != 1 || methods["/login"][0] != http.MethodHead {
			t.Fatalf("expected only HEAD on /login after policy-blocked redirect, got %v", methods["/login"])
		}
		if len(methods["/blocked-auth"]) != 0 {
			t.Fatalf("blocked redirect destination received traffic: %v", methods["/blocked-auth"])
		}
		if _, ok := probePaths["/login"]; ok {
			t.Fatalf("policy-blocked /login redirect must not be recorded in probePaths: %+v", probePaths)
		}
		if _, ok := probeExists["/login"]; ok {
			t.Fatalf("policy-blocked /login redirect must not be recorded in probeExists: %+v", probeExists)
		}
		if got := probeSkipped["/login"]; !strings.Contains(got, "skipped by policy") || !strings.Contains(got, intercept.TargetRuleBlocked) {
			t.Fatalf("probeSkipped[/login] = %q, want skipped by policy (%s)", got, intercept.TargetRuleBlocked)
		}
	})

	t.Run("fallback_get_redirect_blocked_records_skipped", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/login":
				if r.Method == http.MethodHead {
					w.WriteHeader(http.StatusMethodNotAllowed)
					return
				}
				http.Redirect(w, r, "/blocked-get", http.StatusFound)
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		defer srv.Close()

		client := srv.Client()
		client.CheckRedirect = func(req *http.Request, _ []*http.Request) error {
			if req.URL.Path == "/blocked-get" {
				return fmt.Errorf("%w: blocked fallback GET redirect", errFingerprintPolicyBlocked)
			}
			return nil
		}

		probePaths, probeExists, probeSkipped := runFingerprintExtraProbes(context.Background(), client, srv.URL, nil, noGate)
		if _, ok := probePaths["/login"]; ok {
			t.Fatalf("policy-blocked fallback GET redirect must not be recorded in probePaths: %+v", probePaths)
		}
		if _, ok := probeExists["/login"]; ok {
			t.Fatalf("policy-blocked fallback GET redirect must not be recorded in probeExists: %+v", probeExists)
		}
		if got := probeSkipped["/login"]; !strings.Contains(got, "skipped by policy") {
			t.Fatalf("probeSkipped[/login] = %q, want skipped by policy", got)
		}
	})
}

func TestFingerprintExtraProbesRespectURLBlockRules(t *testing.T) {
	t.Setenv("ARTEX_FINGERPRINT_PROBES", "1")
	g := newGateServer(t)
	on := true
	task := g.newTask(t, db.TaskCreateOptions{TargetGate: &on})

	var mu sync.Mutex
	hits := map[string]int{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits[r.URL.Path]++
		mu.Unlock()
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"status":"ok"}`))
		case "/login":
			if r.Method == http.MethodHead {
				w.WriteHeader(http.StatusMethodNotAllowed)
				return
			}
			w.WriteHeader(http.StatusOK)
		case "/signup":
			w.WriteHeader(http.StatusNotFound)
		case "/app":
			w.WriteHeader(http.StatusNotFound)
		case "/docs":
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	_, port, err := net.SplitHostPort(srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	res := &countingResolver{answers: map[string][]string{"app.example.com": {"203.0.113.7"}}}
	g.m.interceptor.SetResolver(res)
	dialer := newRouteDialer(g)
	dialer.route("203.0.113.7:"+port, srv.Listener.Addr().String())
	key := "app.example.com:" + port
	origin := "http://" + key
	goal := origin + "/"

	if r := intercept.GateRenderedURL(gatedCtx(task, 0), "target_fingerprint", goal); r.Code != intercept.TargetApprovalPending {
		t.Fatalf("goal before approval: %+v", r)
	}
	id, _, _, ok := openTargetRequest(t, g.m.pg, task.ID, key)
	if !ok {
		t.Fatalf("no approval request for %s", key)
	}
	decide(t, g, id, "allowed")

	exactRule, err := g.m.pg.CreateAssetInterceptRule("exact_url", origin+"/login", "block login probe", true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = g.m.pg.DeleteAssetInterceptRule(exactRule.ID)
		g.m.interceptor.Invalidate()
	})
	fuzzyRule, err := g.m.pg.CreateAssetInterceptRule("fuzzy_url", "/docs", "block docs probe", true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = g.m.pg.DeleteAssetInterceptRule(fuzzyRule.ID)
		g.m.interceptor.Invalidate()
	})
	g.m.interceptor.Invalidate()

	fp, _, err := g.s.FingerprintTarget(t.Context(), task, goal)
	if err != nil || fp == nil {
		t.Fatalf("FingerprintTarget failed: fp=%+v err=%v", fp, err)
	}
	mu.Lock()
	defer mu.Unlock()
	if hits["/"] != 1 {
		t.Fatalf("root hits = %d, want 1", hits["/"])
	}
	if hits["/login"] != 0 || hits["/docs"] != 0 {
		t.Fatalf("blocked URL rules bypassed by extra probes: hits=%v", hits)
	}
	if hits["/signup"] == 0 || hits["/app"] == 0 {
		t.Fatalf("allowed extra probes were not requested: hits=%v", hits)
	}
	for _, blocked := range []string{"/login", "/docs"} {
		if got := fp.ProbeSkipped[blocked]; !strings.Contains(got, "skipped by policy") || !strings.Contains(got, intercept.TargetRuleBlocked) {
			t.Fatalf("fp.ProbeSkipped[%q] = %q, want skipped by policy (%s)", blocked, got, intercept.TargetRuleBlocked)
		}
		if _, exists := fp.ProbePaths[blocked]; exists {
			t.Fatalf("blocked path %q unexpectedly recorded in ProbePaths: %+v", blocked, fp.ProbePaths)
		}
		if _, exists := fp.ProbeExists[blocked]; exists {
			t.Fatalf("blocked path %q unexpectedly recorded in ProbeExists: %+v", blocked, fp.ProbeExists)
		}
	}
	for _, w := range fp.Warnings {
		if strings.Contains(w, "are all missing") {
			t.Fatalf("policy-skipped probes must not trigger all-missing warning: %q", w)
		}
	}
}
