package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func newEgressTestServer(dir string) *Server {
	return &Server{
		m:           &Manager{dir: dir, tasks: map[string]*Task{"7": {}}},
		sandboxMode: "required",
	}
}

func writeEgressLog(t *testing.T, dir, taskID string, lines []string) string {
	t.Helper()
	p := filepath.Join(dir, "egress-audit", taskID, "egress.jsonl")
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func egressLine(i int) string {
	return fmt.Sprintf(`{"task_id":"7","ts":"2026-12-06T01:39:43Z","host":"h%d.example","port":443,"resolved_ip":"1.2.3.4","protocol":"https-connect","decision":"allow","bytes":%d}`, i, i)
}

func callTaskEgress(s *Server, id string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, "/api/tasks/"+id+"/egress", nil)
	req.SetPathValue("id", id)
	rec := httptest.NewRecorder()
	s.taskEgress(rec, req)
	return rec
}

func decodeTaskEgress(t *testing.T, rec *httptest.ResponseRecorder) taskEgressResponse {
	t.Helper()
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	var resp taskEgressResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode: %v body=%s", err, rec.Body.String())
	}
	if resp.Entries == nil {
		t.Fatalf("entries is null, want []: %s", rec.Body.String())
	}
	if body := rec.Body.String(); strings.Contains(body, os.TempDir()) {
		t.Fatalf("response leaked a filesystem path: %s", body)
	}
	return resp
}

func TestTaskEgressNoScope(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	resp := decodeTaskEgress(t, callTaskEgress(newEgressTestServer(dir), "7"))
	if resp.SandboxMode != "required" {
		t.Errorf("sandbox_mode=%q", resp.SandboxMode)
	}
	if resp.ScopeError == "" {
		t.Error("scope_error empty without a database")
	}
	if len(resp.Domains) != 0 || len(resp.CIDRs) != 0 {
		t.Errorf("scope=%v/%v, want empty", resp.Domains, resp.CIDRs)
	}
	if resp.AllowRuleCount != 0 {
		t.Errorf("allow_rule_count=%d", resp.AllowRuleCount)
	}
	if resp.AuditWritten || resp.AuditSize != 0 || resp.AuditMTime != "" {
		t.Errorf("missing audit log: written=%v size=%d mtime=%q", resp.AuditWritten, resp.AuditSize, resp.AuditMTime)
	}
	if len(resp.Entries) != 0 || resp.EntriesTruncated {
		t.Errorf("entries=%v truncated=%v, want empty/false", resp.Entries, resp.EntriesTruncated)
	}
}

// TestTaskEgressScopeErrorGeneric covers #1066: the raw scope-read error (for
// example Postgres error text) goes to the server log, and the response carries
// only the generic label.
func TestTaskEgressScopeErrorGeneric(t *testing.T) {
	dir := t.TempDir()
	var logs bytes.Buffer
	prev := log.Writer()
	log.SetOutput(&logs)
	t.Cleanup(func() { log.SetOutput(prev) })

	resp := decodeTaskEgress(t, callTaskEgress(newEgressTestServer(dir), "7"))
	if resp.ScopeError != taskEgressScopeErrorLabel {
		t.Errorf("scope_error=%q, want the generic label %q", resp.ScopeError, taskEgressScopeErrorLabel)
	}
	if !strings.Contains(logs.String(), "no database") {
		t.Errorf("the raw scope error was not logged: %q", logs.String())
	}
}

func TestTaskEgressEntries(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	p := writeEgressLog(t, dir, "7", []string{egressLine(1), egressLine(2), egressLine(3)})
	fi, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	resp := decodeTaskEgress(t, callTaskEgress(newEgressTestServer(dir), "7"))
	if !resp.AuditWritten || resp.AuditSize != fi.Size() {
		t.Fatalf("written=%v size=%d want %d", resp.AuditWritten, resp.AuditSize, fi.Size())
	}
	if _, err := time.Parse(time.RFC3339, resp.AuditMTime); err != nil {
		t.Errorf("audit_mtime=%q: %v", resp.AuditMTime, err)
	}
	if len(resp.Entries) != 3 {
		t.Fatalf("entries=%d, want 3: %+v", len(resp.Entries), resp.Entries)
	}
	for i, e := range resp.Entries {
		if want := fmt.Sprintf("h%d.example", i+1); e.Host != want {
			t.Errorf("entries[%d].host=%q, want %q (newest last)", i, e.Host, want)
		}
		if e.Decision != "allow" || e.Port != 443 || e.Bytes != int64(i+1) {
			t.Errorf("entries[%d]=%+v, want the stored record", i, e)
		}
	}
	if resp.EntriesTruncated {
		t.Error("entries_truncated=true for a small log")
	}
}

func TestTaskEgressTruncatesTail(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	const n = 2000 // comfortably past both 100 entries and 256 KiB
	lines := make([]string, n)
	for i := range lines {
		lines[i] = egressLine(i)
	}
	writeEgressLog(t, dir, "7", lines)
	resp := decodeTaskEgress(t, callTaskEgress(newEgressTestServer(dir), "7"))
	if !resp.EntriesTruncated {
		t.Error("entries_truncated=false for an oversized log")
	}
	if len(resp.Entries) != egressMaxEntries {
		t.Fatalf("entries=%d, want %d", len(resp.Entries), egressMaxEntries)
	}
	// The tail is contiguous and ends at the newest record: a partial first
	// line in the read window must be dropped, not parsed.
	for i, e := range resp.Entries {
		if want := fmt.Sprintf("h%d.example", n-egressMaxEntries+i); e.Host != want {
			t.Fatalf("entries[%d].host=%q, want %q", i, e.Host, want)
		}
	}
}

func TestTaskEgressRejectsSymlink(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	target := filepath.Join(dir, "tasks", "7", "worker-written.jsonl")
	if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(target, []byte(egressLine(1)+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "egress-audit", "7", "egress.jsonl")
	if err := os.MkdirAll(filepath.Dir(link), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	resp := decodeTaskEgress(t, callTaskEgress(newEgressTestServer(dir), "7"))
	if resp.AuditWritten || len(resp.Entries) != 0 || resp.AuditSize != 0 {
		t.Fatalf("symlinked log served: written=%v size=%d entries=%+v", resp.AuditWritten, resp.AuditSize, resp.Entries)
	}
}

func TestTaskEgressCanonicalTaskID(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeEgressLog(t, dir, "7", []string{egressLine(1)})
	s := newEgressTestServer(dir)
	s.m.tasks["007"] = &Task{}
	resp := decodeTaskEgress(t, callTaskEgress(s, "007"))
	if !resp.AuditWritten || len(resp.Entries) != 1 {
		t.Fatalf("written=%v entries=%d, want the task-7 log", resp.AuditWritten, len(resp.Entries))
	}
}

func TestTaskEgressBadID(t *testing.T) {
	t.Parallel()
	s := newEgressTestServer(t.TempDir())
	for _, id := range []string{"abc", "0", "-3", ""} {
		if rec := callTaskEgress(s, id); rec.Code != http.StatusBadRequest {
			t.Errorf("id %q: status=%d, want 400", id, rec.Code)
		}
	}
}

func TestTaskEgressUnknownTask(t *testing.T) {
	t.Parallel()
	if rec := callTaskEgress(newEgressTestServer(t.TempDir()), "8"); rec.Code != http.StatusNotFound {
		t.Errorf("status=%d, want 404", rec.Code)
	}
}
