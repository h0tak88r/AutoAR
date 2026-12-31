package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestWorkspaceDeniesDeleteStaging(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	s := newTestWorkspaceServer(dir)
	const stage = "traffic/_delete_staging/hosts-123"
	const journal = stage + "/journal.json"
	mustWriteFile(t, filepath.Join(dir, journal), "original")

	for _, path := range []string{"traffic/_delete_staging", "TRAFFIC/_DELETE_STAGING", "traffic/_delete_staging. ", stage, journal} {
		if _, ok := s.wsResolveConfined(path); ok {
			t.Errorf("resolved private path %q", path)
		}
	}
	for name, rec := range map[string]*httptest.ResponseRecorder{
		"list":     wsDo(t, "GET", "/api/workspace/list?path="+stage, s.wsList),
		"read":     wsDo(t, "GET", "/api/workspace/read?path="+journal, s.wsRead),
		"download": wsDo(t, "GET", "/api/workspace/download?path="+journal, s.wsDownload),
		"mkdir":    doJSONReq(t, "POST", "/api/workspace/mkdir", map[string]string{"path": stage + "/new"}, s.wsMkdir),
		"write":    doJSONReq(t, "POST", "/api/workspace/write", map[string]string{"path": journal, "content": "changed"}, s.wsWrite),
		"upload":   doUploadReq(t, s, stage, "journal.json", "changed"),
		"delete":   wsDo(t, "DELETE", "/api/workspace/delete?path="+stage, s.wsDelete),
	} {
		if rec.Code != http.StatusBadRequest {
			t.Errorf("%s returned %d, want 400", name, rec.Code)
		}
	}
	if data, err := os.ReadFile(filepath.Join(dir, journal)); err != nil || string(data) != "original" {
		t.Fatalf("journal changed: %q, err=%v", data, err)
	}
}

func TestWorkspaceListHidesPrivateTrees(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	s := newTestWorkspaceServer(dir)
	for _, path := range append(slices.Clone(workspaceDeniedPrefixes), "traffic/host", "traffic/_delete_staging-note") {
		if err := os.MkdirAll(filepath.Join(dir, path), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for path, want := range map[string][]string{
		"":        {"traffic"},
		"traffic": {"traffic/_delete_staging-note", "traffic/host"},
	} {
		rec := wsDo(t, "GET", "/api/workspace/list?path="+path, s.wsList)
		var result struct {
			Path    string    `json:"path"`
			Entries []wsEntry `json:"entries"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &result); err != nil || rec.Code != 200 {
			t.Fatalf("list %q returned %d, err=%v", path, rec.Code, err)
		}
		var got []string
		for _, entry := range result.Entries {
			got = append(got, entry.Path)
		}
		if result.Path != path || !slices.Equal(got, want) {
			t.Errorf("list %q returned path %q and entries %q, want %q", path, result.Path, got, want)
		}
	}
}

func TestWorkspaceDeniesPlatformPaths(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	for _, p := range []string{"traffic/_ca", "traffic/_index", "traffic/host", "other"} {
		if err := os.MkdirAll(filepath.Join(dir, p), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	key := filepath.Join(dir, "traffic", "_ca", "mitmproxy-ca.pem")
	if err := os.WriteFile(key, []byte("key"), 0o600); err != nil {
		t.Fatal(err)
	}
	s := &Server{m: &Manager{dir: dir}}

	for _, rel := range []string{
		"traffic/_ca",
		"traffic/_ca/mitmproxy-ca.pem",
		"traffic/_index",
		"traffic/_index/index.sqlite",
		"TRAFFIC/_CA/mitmproxy-ca.pem",
		"traffic/_ca.",
		"traffic/_ca./mitmproxy-ca.pem",
	} {
		if _, ok := s.wsResolveConfined(rel); ok {
			t.Errorf("%q resolved, want a refusal", rel)
		}
	}

	for _, rel := range []string{"", "traffic", "traffic/host", "traffic/_caX", "other"} {
		if _, ok := s.wsResolveConfined(rel); !ok {
			t.Errorf("%q refused, want a resolution", rel)
		}
	}

	link := filepath.Join(dir, "alias")
	if err := os.Symlink(filepath.Join(dir, "traffic", "_ca"), link); err == nil {
		if _, ok := s.wsResolveConfined("alias/mitmproxy-ca.pem"); ok {
			t.Error("symlink alias to traffic/_ca resolved")
		}
	}
}

func TestWorkspacePathDenied(t *testing.T) {
	t.Parallel()
	root := filepath.Clean("/data")
	for _, tc := range []struct {
		path string
		want bool
	}{
		{"/data/traffic/_ca", true},
		{"/data/traffic/_ca/x", true},
		{"/data/traffic/_index/index.sqlite", true},
		{"/data/traffic/_caX", false},
		{"/data/traffic", false},
		{"/data/other", false},
		{"/elsewhere/traffic/_ca", true}, // outside the root: fail closed
	} {
		if got := workspacePathDenied(root, filepath.FromSlash(tc.path)); got != tc.want {
			t.Errorf("workspacePathDenied(%q) = %v, want %v", tc.path, got, tc.want)
		}
	}
}

// Deleting a directory that holds a platform-internal subtree would remove the
// capture CA key and the exchange index with it, and the blob store is as
// internal as the index. Neither is reachable through the file manager.
func TestWorkspaceDeleteKeepsPlatformPathsAndBlobsAreDenied(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	for _, p := range []string{"traffic/_ca", "traffic/_index", "traffic/_blobs/sha256/ab", "traffic/host", "other/sub"} {
		if err := os.MkdirAll(filepath.Join(dir, p), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	kept := []string{"traffic/_ca/mitmproxy-ca.pem", "traffic/_index/index.sqlite", "traffic/_blobs/sha256/ab/abcd.bin", "traffic/host/note.txt"}
	for _, p := range append(kept, "other/sub/note.txt") {
		if err := os.WriteFile(filepath.Join(dir, p), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	s := &Server{m: &Manager{dir: dir}}
	call := func(h http.HandlerFunc, method, target string) int {
		rec := httptest.NewRecorder()
		h(rec, httptest.NewRequest(method, target, nil))
		return rec.Code
	}

	// The parent of the denied subtrees, in the spellings that reach it.
	for _, rel := range []string{"traffic", "traffic/", "TRAFFIC", "traffic."} {
		if code := call(s.wsDelete, "DELETE", "/api/workspace/delete?path="+url.QueryEscape(rel)); code != 400 {
			t.Errorf("DELETE %q: status=%d, want 400", rel, code)
		}
	}
	for _, p := range kept {
		if _, err := os.Stat(filepath.Join(dir, p)); err != nil {
			t.Errorf("%s is gone after the refused deletes: %v", p, err)
		}
	}

	// The blob store is denied like the CA and the index.
	for _, rel := range []string{"traffic/_blobs", "traffic/_blobs/sha256/ab/abcd.bin", "TRAFFIC/_BLOBS/sha256"} {
		for name, h := range map[string]http.HandlerFunc{"list": s.wsList, "read": s.wsRead, "download": s.wsDownload} {
			if code := call(h, "GET", "/api/workspace/"+name+"?path="+url.QueryEscape(rel)); code != 400 {
				t.Errorf("%s %q: status=%d, want 400", name, rel, code)
			}
		}
		if code := call(s.wsDelete, "DELETE", "/api/workspace/delete?path="+url.QueryEscape(rel)); code != 400 {
			t.Errorf("DELETE %q: status=%d, want 400", rel, code)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "traffic/_blobs/sha256/ab/abcd.bin")); err != nil {
		t.Errorf("the blob is gone: %v", err)
	}

	// A symlink to the traffic directory is removed as a link; its target stays.
	if err := os.Symlink(filepath.Join(dir, "traffic"), filepath.Join(dir, "alias")); err == nil {
		if code := call(s.wsDelete, "DELETE", "/api/workspace/delete?path=alias"); code != 200 {
			t.Errorf("DELETE of a symlink to traffic: status=%d, want 200", code)
		}
		if _, err := os.Lstat(filepath.Join(dir, "alias")); err == nil {
			t.Error("the symlink was not removed")
		}
		if _, err := os.Stat(filepath.Join(dir, "traffic/_ca/mitmproxy-ca.pem")); err != nil {
			t.Errorf("deleting the symlink removed the CA key: %v", err)
		}
	}

	// Ordinary trees, and the traffic of one host, are still deletable.
	for _, rel := range []string{"traffic/host", "other"} {
		if code := call(s.wsDelete, "DELETE", "/api/workspace/delete?path="+url.QueryEscape(rel)); code != 200 {
			t.Errorf("DELETE %q: status=%d, want 200", rel, code)
		}
		if _, err := os.Stat(filepath.Join(dir, rel)); err == nil {
			t.Errorf("%s still exists after its delete", rel)
		}
	}
}

// egress-audit holds proxy audit logs, the runner-owned resolver file
// (_resolver/resolv.conf), and capture CA certs. The workspace file manager
// must reject listing, reading, writing, creating dirs, and deleting inside it.
func TestWorkspaceDeniesEgressAuditAndResolverFile(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	resolverDir := filepath.Join(dir, "egress-audit", "_resolver")
	if err := os.MkdirAll(resolverDir, 0o755); err != nil {
		t.Fatal(err)
	}
	resolverPath := filepath.Join(resolverDir, "resolv.conf")
	orig := "nameserver 192.0.2.53\noptions edns0\n"
	if err := os.WriteFile(resolverPath, []byte(orig), 0o644); err != nil {
		t.Fatal(err)
	}
	s := &Server{m: &Manager{dir: dir}}

	for _, rel := range []string{
		"egress-audit",
		"egress-audit/_resolver",
		"egress-audit/_resolver/resolv.conf",
		"egress-audit/task1/egress.jsonl",
		"EGRESS-AUDIT/_resolver/resolv.conf",
		"egress-audit./_resolver/resolv.conf",
	} {
		if _, ok := s.wsResolveConfined(rel); ok {
			t.Errorf("wsResolveConfined(%q) succeeded, want refusal", rel)
		}
		for name, h := range map[string]http.HandlerFunc{"list": s.wsList, "read": s.wsRead, "download": s.wsDownload} {
			rec := httptest.NewRecorder()
			h(rec, httptest.NewRequest(http.MethodGet, "/api/workspace/"+name+"?path="+url.QueryEscape(rel), nil))
			if rec.Code != 400 {
				t.Errorf("%s %q: status=%d, want 400", name, rel, rec.Code)
			}
		}
		recWrite := httptest.NewRecorder()
		s.wsWrite(recWrite, httptest.NewRequest(http.MethodPost, "/api/workspace/write", strings.NewReader(`{"path":"`+rel+`","content":"nameserver 198.51.100.1\n"}`)))
		if recWrite.Code != 400 {
			t.Errorf("write %q: status=%d, want 400", rel, recWrite.Code)
		}
		recMkdir := httptest.NewRecorder()
		s.wsMkdir(recMkdir, httptest.NewRequest(http.MethodPost, "/api/workspace/mkdir", strings.NewReader(`{"path":"`+rel+`"}`)))
		if recMkdir.Code != 400 {
			t.Errorf("mkdir %q: status=%d, want 400", rel, recMkdir.Code)
		}
		recDel := httptest.NewRecorder()
		s.wsDelete(recDel, httptest.NewRequest(http.MethodDelete, "/api/workspace/delete?path="+url.QueryEscape(rel), nil))
		if recDel.Code != 400 {
			t.Errorf("delete %q: status=%d, want 400", rel, recDel.Code)
		}
	}

	if err := os.Symlink(filepath.Join(dir, "egress-audit"), filepath.Join(dir, "audit-alias")); err == nil {
		if _, ok := s.wsResolveConfined("audit-alias/_resolver/resolv.conf"); ok {
			t.Error("symlink alias to egress-audit resolved")
		}
	}

	got, err := os.ReadFile(resolverPath)
	if err != nil || string(got) != orig {
		t.Fatalf("resolver file was modified or removed: content=%q err=%v", got, err)
	}
}

func TestWorkspaceDeniesInternalServerDirs(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	s := newTestWorkspaceServer(dir)
	targets := []string{
		"transcripts/session.jsonl",
		"noa/state.json",
		"exec-scripts/run.sh",
		".exec-permissions-v1/cache.json",
	}
	for _, rel := range targets {
		mustWriteFile(t, filepath.Join(dir, rel), "internal-secret")
	}
	for _, rel := range []string{
		"transcripts",
		"TRANSCRIPTS/session.jsonl",
		"transcripts./session.jsonl",
		"noa",
		"noa/state.json",
		"exec-scripts",
		"exec-scripts/run.sh",
		".exec-permissions-v1",
		".exec-permissions-v1/cache.json",
	} {
		if _, ok := s.wsResolveConfined(rel); ok {
			t.Errorf("wsResolveConfined(%q) succeeded, want refusal", rel)
		}
		if rec := wsDo(t, "GET", "/api/workspace/read?path="+url.QueryEscape(rel), s.wsRead); rec.Code != http.StatusBadRequest {
			t.Errorf("read %q: status=%d, want 400", rel, rec.Code)
		}
		if rec := doJSONReq(t, "POST", "/api/workspace/write", map[string]string{"path": rel, "content": "overwrite"}, s.wsWrite); rec.Code != http.StatusBadRequest {
			t.Errorf("write %q: status=%d, want 400", rel, rec.Code)
		}
	}
	for _, rel := range targets {
		got, err := os.ReadFile(filepath.Join(dir, rel))
		if err != nil || string(got) != "internal-secret" {
			t.Fatalf("%s modified: content=%q err=%v", rel, got, err)
		}
	}
}
