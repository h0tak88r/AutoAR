package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sandbox"
)

// Bounds on the audit tail this endpoint reads. The file grows for the whole
// task lifetime, so the reader must not load it whole.
const (
	egressTailBytes  = 256 << 10
	egressMaxEntries = 100
)

// taskEgressScopeErrorLabel is what the card shows when the task scope cannot
// be read (#1066): the raw error text (Postgres messages, table names) goes to
// the server log instead of the response, which the operator's browser reads.
const taskEgressScopeErrorLabel = "The task scope could not be read; see the server log."

type taskEgressResponse struct {
	SandboxMode      string                   `json:"sandbox_mode"`
	Domains          []string                 `json:"domains"`
	CIDRs            []string                 `json:"cidrs"`
	AllowRuleCount   int                      `json:"allow_rule_count"`
	ScopeError       string                   `json:"scope_error"`
	AuditWritten     bool                     `json:"audit_written"`
	AuditSize        int64                    `json:"audit_size"`
	AuditMTime       string                   `json:"audit_mtime"`
	Entries          []sandbox.EgressLogEntry `json:"entries"`
	EntriesTruncated bool                     `json:"entries_truncated"`
}

// GET /api/tasks/{id}/egress exposes why a task's sandbox traffic was blocked:
// the allowlist the egress proxy was started with, the proxy's recent decisions
// from egress.jsonl, and whether that log exists at all. Every failure degrades
// into a field (scope_error, audit_written=false) instead of an error response.
func (s *Server) taskEgress(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	tid, err := strconv.ParseInt(id, 10, 64)
	if err != nil || tid <= 0 {
		writeErr(w, 400, "invalid task id")
		return
	}
	if _, ok := s.m.Task(id); !ok {
		writeErr(w, 404, "task not found")
		return
	}
	resp := taskEgressResponse{
		SandboxMode: s.sandboxMode,
		Domains:     []string{},
		CIDRs:       []string{},
		Entries:     []sandbox.EgressLogEntry{},
	}
	pg := s.m.PG()
	info, scopeErr := taskSandboxRunInfoChecked(pg, s.m.dir, id)
	if scopeErr != nil {
		// Raw error text stays server-side; the card gets the generic label.
		log.Printf("[task %s] egress scope read failed: %v", id, scopeErr)
		resp.ScopeError = taskEgressScopeErrorLabel
	}
	if len(info.ScopeDomains) > 0 {
		resp.Domains = info.ScopeDomains
	}
	if len(info.ScopeCIDRs) > 0 {
		resp.CIDRs = info.ScopeCIDRs
	}
	resp.AllowRuleCount = countTaskAllowRules(pg, tid)
	resp.AuditWritten, resp.AuditSize, resp.AuditMTime, resp.Entries, resp.EntriesTruncated = tailEgressLog(s.m.dir, strconv.FormatInt(tid, 10))
	writeJSON(w, 200, resp)
}

// countTaskAllowRules reports the task's enabled allow rules that actually grant
// egress. Only these kinds are folded into the allowlist (server/sandbox.go);
// exact_url and the fuzzy kinds match tool-call interception, not connections.
// A read error counts as 0: the same error is already in the server log.
func countTaskAllowRules(pg *db.DB, tid int64) int {
	if pg == nil {
		return 0
	}
	var n int
	if err := pg.QueryRow(`SELECT count(*) FROM task_intercept_rules WHERE task_id=$1 AND enabled=true AND action='allow' AND kind IN ('exact_domain','domain_suffix','cidr','exact_ip')`, tid).Scan(&n); err != nil {
		return 0
	}
	return n
}

// tailEgressLog reads the newest-last records of <dataDir>/egress-audit/<id>/egress.jsonl,
// the proxy-written audit log (sandbox.DefaultAuditRoot is that same directory
// under the server's data dir). Any error leaves the log reported as unwritten
// so the caller can say the audit trail is missing.
func tailEgressLog(dataDir, taskID string) (written bool, size int64, mtime string, entries []sandbox.EgressLogEntry, truncated bool) {
	return tailEgressLogN(dataDir, taskID, egressMaxEntries)
}

// tailEgressLogN is tailEgressLog keeping at most maxEntries records.
func tailEgressLogN(dataDir, taskID string, maxEntries int) (written bool, size int64, mtime string, entries []sandbox.EgressLogEntry, truncated bool) {
	entries = []sandbox.EgressLogEntry{}
	root, err := os.OpenRoot(dataDir)
	if err != nil {
		return
	}
	defer root.Close()
	rel := filepath.Join("egress-audit", taskID, "egress.jsonl")
	// The audit subtree is writable by the worker's container user, so a
	// symlink here could point the panel at any other file in the data root.
	// Lstat does not follow the final component: links and non-regular files
	// are not audit logs.
	lfi, err := root.Lstat(rel)
	if err != nil || !lfi.Mode().IsRegular() {
		return
	}
	f, err := root.Open(rel)
	if err != nil {
		return
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		return
	}
	written = true
	size = fi.Size()
	mtime = fi.ModTime().UTC().Format(time.RFC3339)
	off := int64(0)
	if size > egressTailBytes {
		off = size - egressTailBytes
		truncated = true
	}
	if _, err := f.Seek(off, io.SeekStart); err != nil {
		return
	}
	buf, err := io.ReadAll(io.LimitReader(f, egressTailBytes))
	if err != nil {
		return
	}
	if off > 0 {
		// The window may start mid-line: drop the partial record before it.
		i := bytes.IndexByte(buf, '\n')
		if i < 0 {
			return
		}
		buf = buf[i+1:]
	}
	for _, line := range bytes.Split(buf, []byte{'\n'}) {
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		var e sandbox.EgressLogEntry
		if json.Unmarshal(line, &e) != nil {
			continue
		}
		entries = append(entries, e)
	}
	if len(entries) > maxEntries {
		entries = entries[len(entries)-maxEntries:]
		truncated = true
	}
	return
}

// egressAuditCursor tracks how much of one task's egress.jsonl has been read.
// A cursor that first observes an existing file starts at its current end, so
// a server restart never replays old audit lines as fresh target-health
// failures. If the file was absent when first polled, it is a newly created
// live log: it is read from offset zero as soon as the proxy creates it.
type egressAuditCursor struct {
	offset      int64
	info        os.FileInfo
	initialized bool
	pendingNew  bool
	// discard skips the rest of an oversized line whose prefix was already
	// consumed, until its terminating newline, so a later suffix is never parsed.
	discard bool
}

// newStartupEgressCursor captures the current end of an existing audit log
// before a restored/startup task runs, so its first scan skips only history
// that existed at startup and still reads every new record. A log absent at
// startup stays pendingNew and is read from offset zero when created.
func newStartupEgressCursor(dataDir, taskID string) *egressAuditCursor {
	cur := &egressAuditCursor{}
	if strings.TrimSpace(dataDir) == "" || strings.TrimSpace(taskID) == "" {
		return cur
	}
	root, err := os.OpenRoot(dataDir)
	if err != nil {
		return cur
	}
	defer root.Close()
	rel := filepath.Join("egress-audit", taskID, "egress.jsonl")
	lfi, err := root.Lstat(rel)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			cur.pendingNew = true
		}
		return cur
	}
	if !lfi.Mode().IsRegular() {
		return cur
	}
	f, err := root.Open(rel)
	if err != nil {
		return cur
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		return cur
	}
	cur.info = fi
	cur.offset = fi.Size()
	cur.initialized = true
	return cur
}

// readNewEgressLog reads complete JSONL records appended to
// <dataDir>/egress-audit/<taskID>/egress.jsonl since cur.offset. A partial
// trailing line stays unread until its newline arrives. The audit subtree is
// writable by the worker container user, so the same Lstat + os.Root rules as
// tailEgressLogN apply: links and non-regular files are refused.
func readNewEgressLog(dataDir, taskID string, cur *egressAuditCursor) ([]sandbox.EgressLogEntry, error) {
	if cur == nil {
		return nil, errors.New("nil egress audit cursor")
	}
	root, err := os.OpenRoot(dataDir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	rel := filepath.Join("egress-audit", taskID, "egress.jsonl")
	lfi, err := root.Lstat(rel)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			// Known absent before any record: when the proxy creates this file,
			// read it from offset zero instead of skipping the first poll window.
			cur.initialized = false
			cur.pendingNew = true
			cur.offset = 0
			cur.info = nil
			cur.discard = false
		}
		return nil, err
	}
	if !lfi.Mode().IsRegular() {
		return nil, errors.New("egress audit is not a regular file")
	}
	f, err := root.Open(rel)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, errors.New("egress audit is not a regular file")
	}
	if !cur.initialized || cur.info == nil || !os.SameFile(cur.info, fi) || fi.Size() < cur.offset {
		if cur.pendingNew || (cur.initialized && (cur.info == nil || !os.SameFile(cur.info, fi) || fi.Size() < cur.offset)) {
			cur.offset = 0
		} else {
			// Existing historical file at startup: suppress records written before
			// this reader existed.
			cur.offset = fi.Size()
		}
		cur.discard = false
		cur.info = fi
		cur.initialized = true
		cur.pendingNew = false
		if cur.offset >= fi.Size() {
			return nil, nil
		}
	}
	cur.info = fi
	if fi.Size() == cur.offset {
		return nil, nil
	}
	if _, err := f.Seek(cur.offset, io.SeekStart); err != nil {
		return nil, err
	}
	const maxScan = 1 << 20
	raw, err := io.ReadAll(io.LimitReader(f, maxScan))
	if err != nil {
		return nil, err
	}
	if cur.discard {
		i := bytes.IndexByte(raw, '\n')
		if i < 0 {
			cur.offset += int64(len(raw))
			return nil, nil
		}
		cur.offset += int64(i + 1)
		cur.discard = false
		raw = raw[i+1:]
	}
	var entries []sandbox.EgressLogEntry
	consumed := 0
	for {
		i := bytes.IndexByte(raw[consumed:], '\n')
		if i < 0 {
			break
		}
		line := raw[consumed : consumed+i]
		consumed += i + 1
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		var e sandbox.EgressLogEntry
		if json.Unmarshal(line, &e) != nil {
			continue
		}
		entries = append(entries, e)
	}
	if consumed == 0 && len(raw) == maxScan {
		// A single line longer than the scan window must not stall the cursor
		// forever: skip the oversized chunk and discard the rest of that line on
		// the next poll instead of parsing its suffix as a new record.
		cur.offset += int64(len(raw))
		cur.discard = true
		return entries, nil
	}
	cur.offset += int64(consumed)
	return entries, nil
}
