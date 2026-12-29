package server

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/sandbox"
)

func TestReadNewEgressLogIsIncrementalAndKeepsPartialTail(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	taskDir := filepath.Join(dir, "egress-audit", "7")
	if err := os.MkdirAll(taskDir, 0o755); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(taskDir, "egress.jsonl")
	old := sandbox.EgressLogEntry{TaskID: "7", TS: "2026-12-19T14:00:00Z", Host: "old.example", Port: 80, Protocol: "http", Decision: "error"}
	raw, _ := json.Marshal(old)
	if err := os.WriteFile(path, append(raw, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
	cur := &egressAuditCursor{}
	if got, err := readNewEgressLog(dir, "7", cur); err != nil || len(got) != 0 {
		t.Fatalf("first read = %v, %v; want no historical entries", got, err)
	}

	e1 := sandbox.EgressLogEntry{TaskID: "7", TS: "2026-12-19T14:56:32Z", Host: "10.0.0.5", Port: 43300, Protocol: "capture-https-connect", Decision: "error"}
	e2 := sandbox.EgressLogEntry{TaskID: "7", TS: "2026-12-19T14:56:33Z", Host: "10.0.0.5", Port: 43300, Protocol: "capture-https-connect", Decision: "error"}
	e3 := sandbox.EgressLogEntry{TaskID: "7", TS: "2026-12-19T14:56:34Z", Host: "10.0.0.5", Port: 43300, Protocol: "capture-https-connect", Decision: "error"}
	blob, _ := json.Marshal(e1)
	blob = append(blob, '\n')
	b2, _ := json.Marshal(e2)
	blob = append(blob, b2...)
	blob = append(blob, '\n')
	b3, _ := json.Marshal(e3)
	partial := b3[:len(b3)/2]
	blob = append(blob, partial...)
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write(blob); err != nil {
		t.Fatal(err)
	}
	f.Close()

	got, err := readNewEgressLog(dir, "7", cur)
	if err != nil || len(got) != 2 || got[0].TS != e1.TS || got[1].TS != e2.TS {
		t.Fatalf("incremental read = %+v, err=%v; want first two complete entries", got, err)
	}
	if got, err := readNewEgressLog(dir, "7", cur); err != nil || len(got) != 0 {
		t.Fatalf("partial line was consumed early: %+v, err=%v", got, err)
	}
	f, err = os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write(append(b3[len(b3)/2:], '\n')); err != nil {
		t.Fatal(err)
	}
	f.Close()
	got, err = readNewEgressLog(dir, "7", cur)
	if err != nil || len(got) != 1 || got[0].TS != e3.TS {
		t.Fatalf("completed partial line = %+v, err=%v", got, err)
	}
}

func TestMarkStartupTaskCapturesHistoricalCutoff(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	taskDir := filepath.Join(dir, "egress-audit", "7")
	if err := os.MkdirAll(taskDir, 0o755); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(taskDir, "egress.jsonl")
	oldEntry := sandbox.EgressLogEntry{TaskID: "7", TS: "2026-12-19T14:00:00Z", Host: "old.example", Port: 80, Protocol: "http", Decision: "error"}
	raw, _ := json.Marshal(oldEntry)
	oldLine := append(raw, '\n')
	if err := os.WriteFile(path, oldLine, 0o644); err != nil {
		t.Fatal(err)
	}
	l := &stagnationLink{m: &Manager{dir: dir}, auditCursors: map[string]*egressAuditCursor{}}
	l.markStartupTask("7")
	cur := l.auditCursors["7"]
	if cur == nil || !cur.initialized || cur.offset != int64(len(oldLine)) || cur.info == nil {
		t.Fatalf("startup cursor = %+v, want cutoff at existing size %d", cur, len(oldLine))
	}
	newEntry := sandbox.EgressLogEntry{TaskID: "7", TS: "2026-12-19T14:00:01Z", Host: "new.example", Port: 80, Protocol: "http", Decision: "error"}
	newRaw, _ := json.Marshal(newEntry)
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write(append(newRaw, '\n')); err != nil {
		t.Fatal(err)
	}
	f.Close()
	got, err := readNewEgressLog(dir, "7", cur)
	if err != nil || len(got) != 1 || got[0].Host != "new.example" {
		t.Fatalf("post-startup read = %+v, err=%v; want only the new entry", got, err)
	}
	// A log absent at startup is read from zero once created.
	l.markStartupTask("8")
	if cur8 := l.auditCursors["8"]; cur8 == nil || !cur8.pendingNew {
		t.Fatalf("missing startup log cursor = %+v, want pendingNew", cur8)
	}
	taskDir8 := filepath.Join(dir, "egress-audit", "8")
	if err := os.MkdirAll(taskDir8, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(taskDir8, "egress.jsonl"), oldLine, 0o644); err != nil {
		t.Fatal(err)
	}
	got8, err := readNewEgressLog(dir, "8", l.auditCursors["8"])
	if err != nil || len(got8) != 1 {
		t.Fatalf("new startup log read = %+v, err=%v; want one entry", got8, err)
	}
}

func TestStagnationMarkStartupTaskNilAuditCursors(t *testing.T) {
	t.Parallel()
	l := &stagnationLink{m: &Manager{dir: t.TempDir()}}
	l.markStartupTask("42")
	if l.auditCursors["42"] == nil {
		t.Fatal("markStartupTask did not initialize auditCursors entry on zero-map stagnationLink")
	}
}

func TestReadNewEgressLogRefusesSymlink(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	taskDir := filepath.Join(dir, "egress-audit", "7")
	if err := os.MkdirAll(taskDir, 0o755); err != nil {
		t.Fatal(err)
	}
	victim := filepath.Join(t.TempDir(), "outside.jsonl")
	if err := os.WriteFile(victim, []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victim, filepath.Join(taskDir, "egress.jsonl")); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	if _, err := readNewEgressLog(dir, "7", &egressAuditCursor{}); err == nil {
		t.Fatal("symlinked egress audit was followed")
	}
}

// A log file that did not exist at the first poll is a live log: its first
// records must be read from offset zero when the proxy creates it.
func TestReadNewEgressLogReadsNewFileFromZero(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	cur := &egressAuditCursor{}
	if _, err := readNewEgressLog(dir, "7", cur); err == nil {
		t.Fatal("missing log returned no error")
	}
	taskDir := filepath.Join(dir, "egress-audit", "7")
	if err := os.MkdirAll(taskDir, 0o755); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(taskDir, "egress.jsonl")
	var b strings.Builder
	for i := 0; i < 5; i++ {
		e := sandbox.EgressLogEntry{TaskID: "7", TS: "2026-12-19T14:56:32Z", Host: "10.0.0.5", Port: 43300, Protocol: "capture-https-connect", Decision: "error"}
		raw, _ := json.Marshal(e)
		b.Write(raw)
		b.WriteByte('\n')
	}
	if err := os.WriteFile(path, []byte(b.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	got, err := readNewEgressLog(dir, "7", cur)
	if err != nil || len(got) != 5 {
		t.Fatalf("new live log read = %d entries, err=%v; want 5", len(got), err)
	}
}

// A single line longer than the scan window must not stall the cursor: the
// reader skips the oversized chunk and still delivers following valid records.
// The suffix of an oversized line after the skipped scan window must be
// discarded through its newline, not parsed as a standalone record.
func TestReadNewEgressLogDiscardsOversizedLineSuffix(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	taskDir := filepath.Join(dir, "egress-audit", "7")
	if err := os.MkdirAll(taskDir, 0o755); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(taskDir, "egress.jsonl")
	if err := os.WriteFile(path, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	cur := &egressAuditCursor{}
	if _, err := readNewEgressLog(dir, "7", cur); err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(strings.Repeat("x", 1<<20) + "{}\n"); err != nil {
		t.Fatal(err)
	}
	f.Close()
	for i := 0; i < 3; i++ {
		got, err := readNewEgressLog(dir, "7", cur)
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != 0 {
			t.Fatalf("oversized line suffix parsed as record: %+v", got)
		}
	}
	good, _ := json.Marshal(sandbox.EgressLogEntry{TaskID: "7", TS: "2026-12-19T14:56:32Z", Host: "10.0.0.5", Port: 43300, Protocol: "capture-https-connect", Decision: "error"})
	f, err = os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write(append(good, '\n')); err != nil {
		t.Fatal(err)
	}
	f.Close()
	got, err := readNewEgressLog(dir, "7", cur)
	if err != nil || len(got) != 1 || got[0].Host != "10.0.0.5" {
		t.Fatalf("record after oversized line = %+v, err=%v", got, err)
	}
}

func TestReadNewEgressLogSkipsOversizedLine(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	taskDir := filepath.Join(dir, "egress-audit", "7")
	if err := os.MkdirAll(taskDir, 0o755); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(taskDir, "egress.jsonl")
	if err := os.WriteFile(path, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	cur := &egressAuditCursor{}
	if _, err := readNewEgressLog(dir, "7", cur); err != nil {
		t.Fatal(err)
	}
	good, _ := json.Marshal(sandbox.EgressLogEntry{TaskID: "7", TS: "2026-12-19T14:56:32Z", Host: "10.0.0.5", Port: 43300, Protocol: "capture-https-connect", Decision: "error"})
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(strings.Repeat("x", (1<<20)+128) + "\n"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write(append(good, '\n')); err != nil {
		t.Fatal(err)
	}
	f.Close()
	var got []sandbox.EgressLogEntry
	for i := 0; i < 3 && len(got) == 0; i++ {
		entries, err := readNewEgressLog(dir, "7", cur)
		if err != nil {
			t.Fatal(err)
		}
		got = entries
	}
	if len(got) != 1 || got[0].Host != "10.0.0.5" || got[0].Port != 43300 {
		t.Fatalf("oversized line stalled cursor: entries=%+v", got)
	}
}
