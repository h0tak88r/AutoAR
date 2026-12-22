package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sandbox"
)

func setTestSandboxRequired(t *testing.T) {
	t.Helper()
	prev := agent.CurrentSandboxExecutor()
	agent.SetSandboxExecutor(&agent.SandboxExecutor{Mode: sandbox.ModeRequired})
	t.Cleanup(func() { agent.SetSandboxExecutor(prev) })
}

func TestFingerprintTargetSandboxBlocksUnscopedLoopbackWithGateOff(t *testing.T) {
	skipWithoutDSN(t)
	setTestSandboxRequired(t)

	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<html><head><title>INTERNAL-SECRET</title></head><body>secret</body></html>`))
	}))
	defer srv.Close()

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

	off := false
	task, err := m.CreateTaskWithOptions("fp-sandbox-unscoped", "Check "+srv.URL, db.TaskCreateOptions{TargetGate: &off})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })

	fp, fid, err := s.FingerprintTarget(ctx, task, srv.URL+"/")
	if err == nil || fp != nil || fid != 0 {
		t.Fatalf("expected unscoped loopback fingerprint to be blocked in required sandbox mode, got fp=%+v fid=%d err=%v", fp, fid, err)
	}
	if !strings.Contains(err.Error(), "sandbox target_fingerprint blocked") {
		t.Fatalf("unexpected error: %v", err)
	}
	if hits.Load() != 0 {
		t.Fatalf("internal loopback target was reached %d times despite ARTEX_SANDBOX=required", hits.Load())
	}
}

func TestFingerprintTargetSandboxAllowsApprovedScopeAndBlocksOthers(t *testing.T) {
	skipWithoutDSN(t)
	setTestSandboxRequired(t)

	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<html><head><title>Scoped Target</title></head><body>ok</body></html>`))
	}))
	defer srv.Close()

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

	off := false
	task, err := m.CreateTaskWithOptions("fp-sandbox-scoped", "Check "+srv.URL, db.TaskCreateOptions{TargetGate: &off})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })

	// Explicitly approve 127.0.0.1/32 for this task; IMDS remains out of scope.
	tid, err := strconv.ParseInt(task.ID, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.assets.AddOperatorScope(tid, "cidr", "127.0.0.1/32", "test"); err != nil {
		t.Fatal(err)
	}

	// Out-of-scope IMDS must still be blocked.
	if fp, _, err := s.FingerprintTarget(ctx, task, "http://169.254.169.254/latest/meta-data/"); err == nil || fp != nil {
		t.Fatalf("expected IMDS to be blocked, got fp=%+v err=%v", fp, err)
	}

	// Approved loopback scope succeeds.
	fp, fid, err := s.FingerprintTarget(ctx, task, srv.URL+"/")
	if err != nil || fp == nil || fid <= 0 || fp.Title != "Scoped Target" {
		t.Fatalf("expected approved target fingerprint to succeed, got fp=%+v fid=%d err=%v", fp, fid, err)
	}
	if hits.Load() != 1 {
		t.Fatalf("expected 1 hit to approved target, got %d", hits.Load())
	}
}

func TestFingerprintTargetSandboxFailsClosedWithoutPolicy(t *testing.T) {
	skipWithoutDSN(t)
	setTestSandboxRequired(t)

	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	if m.pg == nil {
		db.SkipNoPG(t)
	}
	task, err := m.CreateTaskWithOptions("fp-sandbox-no-policy", "Check "+srv.URL, db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })

	// Server without manager/pg and context without SandboxRunInfo must fail closed.
	s := &Server{}
	fp, fid, err := s.FingerprintTarget(context.Background(), task, srv.URL+"/")
	if err == nil || fp != nil || fid != 0 {
		t.Fatalf("expected fail-closed when sandbox policy is missing, got fp=%+v fid=%d err=%v", fp, fid, err)
	}
	if !strings.Contains(err.Error(), "sandbox target_fingerprint blocked") {
		t.Fatalf("unexpected error: %v", err)
	}
	if hits.Load() != 0 {
		t.Fatalf("target was reached %d times despite missing sandbox policy", hits.Load())
	}
}
