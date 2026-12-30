package sourceintel

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

func writeFixture(t *testing.T, root, rel, content string) {
	t.Helper()
	full := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", full, err)
	}
	if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
		t.Fatalf("write %s: %v", full, err)
	}
}

func TestExtractDirMultiLanguageFixtures(t *testing.T) {
	t.Parallel()
	root := t.TempDir()

	awsSample := "AKIA" + "IOSFODNN7EXAMPLE"
	// Go fixture
	writeFixture(t, root, "go/server.go", `package main
import (
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
)

const apiKey = "`+awsSample+`"

func registerRoutes(r *Router) {
	http.HandleFunc("/healthz", healthHandler)
	http.HandleFunc("POST /api/v1/reports", requireAuth(reportHandler))
	r.GET("/api/v1/users/:id", authMiddleware, getUser)
	r.DELETE("/api/v1/orders/{orderId}", deleteOrder)
}

func getUser(w http.ResponseWriter, r *http.Request) {
	_ = r.Header.Get("Authorization")
	id := r.URL.Query().Get("id")
	q := fmt.Sprintf("SELECT * FROM users WHERE id = '%s'", id)
	_ = q
	_, _ = exec.Command("sh", "-c", id).Output()
	_, _ = http.Get(id)
	_, _ = os.ReadFile(filepath.Join("/var/data", id))
	http.Redirect(w, r, id, http.StatusFound)
}
`)

	// Python (Flask + FastAPI + Django) fixture
	writeFixture(t, root, "py/app.py", `from flask import Flask, render_template_string, send_file
import os, pickle, subprocess, yaml, requests

@app.route("/login", methods=["GET", "POST"])
def login():
    return "ok"

@router.post("/api/v2/export")
def export_data(user=Depends(get_current_user), target_url: str = ""):
    cursor.execute(f"SELECT * FROM exports WHERE owner = '{user}'")
    subprocess.run(target_url, shell=True)
    pickle.loads(b"data")
    yaml.load(target_url)
    yaml.load(target_url, Loader=yaml.SafeLoader)
    requests.get(target_url)
    send_file(target_url)
    return render_template_string(target_url)
`)
	writeFixture(t, root, "py/urls.py", `from django.urls import path
urlpatterns = [
    path("accounts/<int:account_id>/profile/", views.profile),
]
`)

	// Express + Next.js fixtures
	writeFixture(t, root, "js/server.js", `const express = require('express');
const cp = require('child_process');
const fs = require('fs');
const app = express();
app.get("port");
app.get("/api/items/:itemId", verifyToken, getItem);
app.post("/api/webhook", (req, res) => {
  cp.exec(req.body.cmd);
  fetch(req.body.url);
  fs.readFile(path.join(baseDir, req.body.name), () => {});
  res.redirect(req.query.next);
});
`)
	writeFixture(t, root, "app/api/orders/[id]/route.ts", `import { getServerSession } from "next-auth";
export async function GET(req: Request) {
  const session = await getServerSession();
  return Response.json({ session });
}
export async function DELETE(req: Request) {
  return Response.json({ ok: true });
}
`)
	writeFixture(t, root, "pages/api/admin/preview.tsx", `export default function handler(req, res) {
  if (req.method === "POST") {
    return <div dangerouslySetInnerHTML={{ __html: req.body.html }} />;
  }
}
`)

	// Spring Java fixture
	writeFixture(t, root, "java/UserController.java", `package com.example;
@RestController
@RequestMapping("/api/v1")
public class UserController {
    @PreAuthorize("hasRole('ADMIN')")
    @GetMapping("/users/{userId}")
    public User getUser(String userId) throws Exception {
        stmt.executeQuery("SELECT * FROM users WHERE id=" + userId);
        new ObjectInputStream(in).readObject();
        Runtime.getRuntime().exec(userId);
        return null;
    }

    @PostMapping(path = "/users/import")
    public void importUsers() {}
}
`)

	// PHP fixture
	writeFixture(t, root, "php/routes.php", `<?php
Route::get('/php/users/{id}', [UserController::class, 'show'])->middleware('auth:sanctum');
Route::post('/php/import', function () {
    $obj = unserialize($_POST['data']);
    shell_exec($_POST['cmd']);
    mysqli_query($conn, "SELECT * FROM items WHERE id=" . $_GET['id']);
});
`)

	// Skipped directories must not be scanned
	writeFixture(t, root, "node_modules/pkg/index.js", `app.get("/should-not-appear", fn);`)
	writeFixture(t, root, "vendor/lib/routes.go", `http.HandleFunc("/vendor-hidden", fn)`)
	writeFixture(t, root, ".git/hooks/pre.py", `os.system("evil")`)

	surf, err := ExtractDir(root, ExtractOptions{RepoName: "demo-app"})
	if err != nil {
		t.Fatalf("ExtractDir: %v", err)
	}
	if surf.Schema != SchemaVersion {
		t.Fatalf("schema = %q, want %q", surf.Schema, SchemaVersion)
	}
	if surf.RepoName != "demo-app" {
		t.Fatalf("repo_name = %q, want demo-app", surf.RepoName)
	}
	if surf.Stats.FilesScanned != 8 {
		t.Fatalf("files_scanned = %d, want 8 (languages=%v)", surf.Stats.FilesScanned, surf.Languages)
	}

	// Verify expected routes and absence of false positives / skipped dirs.
	type routeKey struct{ method, path string }
	routeMap := map[routeKey]SourceRoute{}
	for _, r := range surf.Routes {
		if strings.Contains(r.Path, "should-not-appear") || strings.Contains(r.Path, "vendor-hidden") {
			t.Fatalf("skipped directory leaked route: %+v", r)
		}
		if r.Path == "/Authorization" || r.Path == "/id" || r.Path == "/port" {
			t.Fatalf("non-route getter misclassified as route: %+v", r)
		}
		routeMap[routeKey{r.Method, r.Path}] = r
	}

	wantRoutes := []struct {
		method, path, auth string
		wantParam          string
	}{
		{"ANY", "/healthz", AuthHintPublic, ""},
		{"POST", "/api/v1/reports", AuthHintProtected, ""},
		{"GET", "/api/v1/users/:id", AuthHintProtected, "id"},
		{"DELETE", "/api/v1/orders/{orderId}", AuthHintUnknown, "orderId"},
		{"GET", "/login", AuthHintPublic, ""},
		{"POST", "/login", AuthHintPublic, ""},
		{"POST", "/api/v2/export", AuthHintProtected, ""},
		{"ANY", "/accounts/<int:account_id>/profile/", AuthHintUnknown, "account_id"},
		{"GET", "/api/items/:itemId", AuthHintProtected, "itemId"},
		{"POST", "/api/webhook", AuthHintUnknown, ""},
		{"GET", "/api/orders/[id]", AuthHintProtected, "id"},
		{"DELETE", "/api/orders/[id]", AuthHintUnknown, "id"},
		{"POST", "/api/admin/preview", AuthHintUnknown, ""},
		{"GET", "/api/v1/users/{userId}", AuthHintProtected, "userId"},
		{"POST", "/api/v1/users/import", AuthHintUnknown, ""},
		{"GET", "/php/users/{id}", AuthHintProtected, "id"},
		{"POST", "/php/import", AuthHintUnknown, ""},
	}
	for _, w := range wantRoutes {
		got, ok := routeMap[routeKey{w.method, w.path}]
		if !ok {
			t.Errorf("missing expected route %s %s (got: %+v)", w.method, w.path, routeMap)
			continue
		}
		if got.AuthHint != w.auth {
			t.Errorf("route %s %s auth_hint = %q, want %q", w.method, w.path, got.AuthHint, w.auth)
		}
		if w.wantParam != "" {
			foundParam := false
			for _, p := range got.Params {
				if p == w.wantParam {
					foundParam = true
					break
				}
			}
			if !foundParam {
				t.Errorf("route %s %s params = %v, want %q", w.method, w.path, got.Params, w.wantParam)
			}
		}
	}

	// Verify all canonical sink kinds were detected.
	sinkKinds := map[string]int{}
	for _, sk := range surf.Sinks {
		sinkKinds[sk.Kind]++
		if sk.File == "" || sk.Line <= 0 {
			t.Errorf("sink missing file:line: %+v", sk)
		}
	}
	for _, wantKind := range []string{
		SinkSQLi, SinkRCE, SinkDeserialization, SinkSSRF,
		SinkSSTI, SinkPathTraversal, SinkOpenRedirect, SinkXSS, SinkHardcodedSecret,
	} {
		if sinkKinds[wantKind] == 0 {
			t.Errorf("expected at least one %q sink, got counts=%v", wantKind, sinkKinds)
		}
	}

	// Verify yaml.load with SafeLoader did NOT trigger a second deserialization sink in py/app.py.
	pyYamlSinks := 0
	for _, sk := range surf.Sinks {
		if sk.Kind == SinkDeserialization && sk.File == "py/app.py" && strings.Contains(sk.Snippet, "SafeLoader") {
			pyYamlSinks++
		}
	}
	if pyYamlSinks != 0 {
		t.Fatalf("yaml.load with SafeLoader should not be flagged as deserialization sink")
	}

	// Verify raw AWS secret NEVER appears anywhere in serialized surface.
	rawJSON, err := json.Marshal(surf)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(rawJSON), awsSample) {
		t.Fatalf("raw AWS key leaked into serialized surface: %s", string(rawJSON))
	}
}

func TestExtractDirRejectsSymlinkEscapeOutsideRoot(t *testing.T) {
	t.Parallel()
	outside := t.TempDir()
	outsideFile := filepath.Join(outside, "secret.py")
	outsideStripe := "sk_" + "live_" + "outsideSecretValue123456"
	if err := os.WriteFile(outsideFile, []byte(`
@app.get("/escaped-secret-route")
def secret():
    api_key = "`+outsideStripe+`"
    os.system("id")
`), 0o600); err != nil {
		t.Fatal(err)
	}
	outsideDir := filepath.Join(outside, "extdir")
	if err := os.MkdirAll(outsideDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outsideDir, "leaked.go"), []byte(`package p
func f() { http.HandleFunc("/escaped-dir-route", h) }
`), 0o600); err != nil {
		t.Fatal(err)
	}

	root := t.TempDir()
	writeFixture(t, root, "ok.go", `package main
func init() { http.HandleFunc("/in-root", h) }
`)
	if err := os.Symlink(outsideFile, filepath.Join(root, "escape.py")); err != nil {
		t.Skipf("symlink unavailable on this filesystem: %v", err)
	}
	if err := os.Symlink(outsideDir, filepath.Join(root, "escape_dir")); err != nil {
		t.Skipf("dir symlink unavailable on this filesystem: %v", err)
	}

	surf, err := ExtractDir(root, ExtractOptions{})
	if err != nil {
		t.Fatalf("ExtractDir: %v", err)
	}
	if surf.Stats.SymlinksRejected < 2 {
		t.Fatalf("symlinks_rejected = %d, want >= 2", surf.Stats.SymlinksRejected)
	}
	for _, r := range surf.Routes {
		if strings.Contains(r.Path, "escaped") {
			t.Fatalf("escaped symlink route was extracted: %+v", r)
		}
	}
	if len(surf.Routes) != 1 || surf.Routes[0].Path != "/in-root" {
		t.Fatalf("routes = %+v, want only /in-root", surf.Routes)
	}
}

func TestSecretRedactionInExtractAndParseSurfaceJSON(t *testing.T) {
	t.Parallel()
	awsKey := "AKIA" + "IOSFODNN7EXAMPLE"
	ghTok := "ghp_" + "1234567890abcdef1234567890abcdef1234"
	stripeKey := "sk_" + "live_" + "9876543210abcdef98765432"
	jwtSecret := "superSecretProdJwtSigningKey_998877"
	dbPass := "MyProdDBPass!2026"
	secrets := []string{awsKey, ghTok, stripeKey, jwtSecret, dbPass}

	root := t.TempDir()
	writeFixture(t, root, "config.py", `
AWS_KEY = "`+awsKey+`"
GH_TOKEN = "`+ghTok+`"
STRIPE_KEY = "`+stripeKey+`"
JWT_SECRET = "`+jwtSecret+`"
db_password = "`+dbPass+`"
ENV_SECRET = os.environ.get("JWT_SECRET")
PLACEHOLDER_KEY = "changeme"
`)

	surf, err := ExtractDir(root, ExtractOptions{})
	if err != nil {
		t.Fatalf("ExtractDir: %v", err)
	}
	if len(surf.Sinks) < 5 {
		t.Fatalf("expected >= 5 hardcoded_secret sinks, got %d: %+v", len(surf.Sinks), surf.Sinks)
	}
	raw, err := json.Marshal(surf)
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	for _, sec := range secrets {
		if strings.Contains(text, sec) {
			t.Fatalf("raw secret %q leaked into ExtractDir output: %s", sec, text)
		}
	}
	if !strings.Contains(text, "[REDACTED]") {
		t.Fatalf("expected [REDACTED] marker in snippets: %s", text)
	}

	// Verify ParseSurfaceJSON ALSO redacts externally provided unredacted JSON.
	externalJSON := `{
		"schema": "artex.source_surface.v1",
		"repo_name": "ext",
		"sinks": [
			{"kind": "hardcoded_secret", "file": "cfg.js", "line": 3, "symbol": "jwt_secret", "snippet": "const jwt_secret = \"superSecretProdJwtSigningKey_998877\""},
			{"kind": "ssrf", "file": "api.js", "line": 9, "symbol": "fetch", "snippet": "fetch('https://admin:MyProdDBPass!2026@internal/hook')"}
		]
	}`
	parsed, err := ParseSurfaceJSON([]byte(externalJSON))
	if err != nil {
		t.Fatalf("ParseSurfaceJSON: %v", err)
	}
	parsedBytes, _ := json.Marshal(parsed)
	for _, sec := range []string{"superSecretProdJwtSigningKey_998877", "MyProdDBPass!2026"} {
		if strings.Contains(string(parsedBytes), sec) {
			t.Fatalf("raw secret %q survived ParseSurfaceJSON: %s", sec, string(parsedBytes))
		}
	}
}

func TestSurfaceHashDeterministicAndOrderIndependent(t *testing.T) {
	t.Parallel()
	a := &Surface{
		Schema:   SchemaVersion,
		RepoName: "repo-a",
		RootHint: "/tmp/a",
		Routes: []SourceRoute{
			{Method: "POST", Path: "/api/orders", File: "orders.go", Line: 20, AuthHint: AuthHintProtected},
			{Method: "GET", Path: "/api/users/{id}", File: "users.go", Line: 10, AuthHint: AuthHintUnknown, Params: []string{"id"}},
		},
		Sinks: []SourceSink{
			{Kind: SinkSSRF, File: "hook.go", Line: 40, Symbol: "http.Get", Snippet: "http.Get(u)"},
			{Kind: SinkSQLi, File: "users.go", Line: 15, Symbol: "db.Query", Snippet: `fmt.Sprintf("SELECT * FROM users WHERE id=%s", id)`},
		},
	}
	b := &Surface{
		Schema:   SchemaVersion,
		RepoName: "repo-b",
		RootHint: "/other/path",
		Routes: []SourceRoute{
			{Method: "get", Path: "api/users/{id}", File: "./users.go", Line: 10, AuthHint: "", Params: []string{"id"}},
			{Method: "post", Path: "/api//orders", File: "orders.go", Line: 20, AuthHint: "PROTECTED"},
		},
		Sinks: []SourceSink{
			{Kind: "sql_injection", File: "users.go", Line: 15, Symbol: "db.Query", Snippet: `fmt.Sprintf("SELECT * FROM users WHERE id=%s", id)`},
			{Kind: SinkSSRF, File: "hook.go", Line: 40, Symbol: "http.Get", Snippet: "http.Get(u)"},
		},
	}

	ha := a.SurfaceHash()
	hb := b.SurfaceHash()
	if len(ha) != 64 {
		t.Fatalf("hash length = %d, want 64", len(ha))
	}
	if ha != hb {
		t.Fatalf("hashes differ for canonically identical surfaces:\na=%s\nb=%s", ha, hb)
	}

	b.Sinks = append(b.Sinks, SourceSink{Kind: SinkRCE, File: "exec.go", Line: 5, Symbol: "exec.Command", Snippet: "exec.Command(cmd)"})
	if hc := b.SurfaceHash(); hc == ha {
		t.Fatal("adding a sink did not change SurfaceHash")
	}
}

func TestExtractDirRespectsSafetyCaps(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	for i := 0; i < 5; i++ {
		writeFixture(t, root, filepath.ToSlash(filepath.Join("pkg", string(rune('a'+i))+".go")), `package pkg
func init() {
	http.HandleFunc("/r1", h)
	http.HandleFunc("/r2", h)
	http.HandleFunc("/r3", h)
	exec.Command("sh", "-c", x)
	exec.Command("bash", "-c", y)
}
`)
	}
	surf, err := ExtractDir(root, ExtractOptions{
		MaxFiles:  3,
		MaxRoutes: 2,
		MaxSinks:  1,
	})
	if err != nil {
		t.Fatalf("ExtractDir: %v", err)
	}
	if !surf.Stats.FilesTruncated || surf.Stats.FilesScanned != 3 {
		t.Fatalf("expected files_truncated=true and files_scanned=3, got %+v", surf.Stats)
	}
	if !surf.Stats.RoutesTruncated || len(surf.Routes) != 2 {
		t.Fatalf("expected routes_truncated=true and 2 routes, got len=%d stats=%+v", len(surf.Routes), surf.Stats)
	}
	if !surf.Stats.SinksTruncated || len(surf.Sinks) != 1 {
		t.Fatalf("expected sinks_truncated=true and 1 sink, got len=%d stats=%+v", len(surf.Sinks), surf.Stats)
	}
}

func TestSecretRedactionCompleteQuotedCredentialsAndFileProvenance(t *testing.T) {
	t.Parallel()
	pwWithApostrophe := `abc'def_SuperSecretSuffix99`
	pwWithEscapedQuote := `foo\"bar_AnotherSecret88`
	pwSingleWithDouble := `xy"zw_SingleQuotedSecret77`
	unclosedSecret := `unclosedSecretTail_123456`
	awsInFile := "AKIA" + "IOSFODNN7EXAMPLE"

	root := t.TempDir()
	writeFixture(t, root, "keys/"+awsInFile+".py", `
db_password = "`+pwWithApostrophe+`"
api_key = "`+pwWithEscapedQuote+`"
client_secret = '`+pwSingleWithDouble+`'
@app.get("/check")
def check():
    return "ok"
`)

	surf, err := ExtractDir(root, ExtractOptions{RepoName: "repo-" + awsInFile})
	if err != nil {
		t.Fatalf("ExtractDir: %v", err)
	}
	raw, err := json.Marshal(surf)
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	for _, leak := range []string{
		pwWithApostrophe, "def_SuperSecretSuffix99",
		pwWithEscapedQuote, "bar_AnotherSecret88",
		pwSingleWithDouble, "zw_SingleQuotedSecret77",
		awsInFile,
	} {
		if strings.Contains(text, leak) {
			t.Fatalf("secret fragment %q leaked into serialized surface: %s", leak, text)
		}
	}
	if len(surf.Sinks) < 3 {
		t.Fatalf("expected >= 3 hardcoded_secret sinks, got %d: %+v", len(surf.Sinks), surf.Sinks)
	}

	// Unclosed truncated secret literal must redact to end-of-line (fail closed).
	unclosedLine := `db_password = "` + unclosedSecret
	redactedUnclosed := RedactSecrets(unclosedLine)
	if strings.Contains(redactedUnclosed, unclosedSecret) || !strings.Contains(redactedUnclosed, "[REDACTED]") {
		t.Fatalf("unclosed secret literal leaked: %q", redactedUnclosed)
	}

	// ParseSurfaceJSON must also fail closed for hardcoded_secret with unusual/unmatched syntax.
	ext := `{
		"schema": "artex.source_surface.v1",
		"sinks": [
			{"kind": "hardcoded_secret", "file": "cfg/` + awsInFile + `.go", "line": 1, "symbol": "raw", "snippet": "RAW_UNQUOTED_SECRET_VALUE_9999"}
		]
	}`
	parsed, err := ParseSurfaceJSON([]byte(ext))
	if err != nil {
		t.Fatalf("ParseSurfaceJSON: %v", err)
	}
	pb, _ := json.Marshal(parsed)
	if strings.Contains(string(pb), "RAW_UNQUOTED_SECRET_VALUE_9999") || strings.Contains(string(pb), awsInFile) {
		t.Fatalf("unredacted secret or filename leaked through ParseSurfaceJSON: %s", string(pb))
	}
}

func TestTrailingSlashDjangoRegexSpringControllersAndNextJSAuth(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	writeFixture(t, root, "go/mux.go", `package main
func routes() {
	http.HandleFunc("/assets/", assetsHandler)
	http.HandleFunc("/assets", exactAssetsHandler)
}
`)
	writeFixture(t, root, "py/urls.py", `from django.urls import re_path
urlpatterns = [
    re_path(r"^items/(?P<item_id>[0-9]+)/$", views.item_detail),
]
`)
	writeFixture(t, root, "java/Controllers.java", `package com.example;
@RestController
@RequestMapping("/a")
public class FirstController {
    @GetMapping("/one")
    public void one() {}
}

@RestController
@RequestMapping("/b")
public class SecondController {
    @GetMapping("/two")
    public void two() {}
}

@RestController
public class ThirdController {
    @GetMapping("/three")
    public void three() {}
}
`)
	writeFixture(t, root, "pages/api/items.ts", `import { getServerSession } from "next-auth";
export default async function handler(req, res) {
  if (req.method === "GET") {
    const s = await getServerSession(req, res);
    return res.json({ s });
  }
  if (req.method === "DELETE") {
    return res.json({ ok: true });
  }
}
`)
	writeFixture(t, root, "pages/api/guarded.ts", `import { getServerSession } from "next-auth";
export default async function handler(req, res) {
  const s = await getServerSession(req, res);
  if (req.method === "GET") {
    return res.json({ s });
  }
  if (req.method === "DELETE") {
    return res.json({ ok: true });
  }
}
`)

	surf, err := ExtractDir(root, ExtractOptions{})
	if err != nil {
		t.Fatalf("ExtractDir: %v", err)
	}
	type rk struct{ method, path string }
	got := map[rk]SourceRoute{}
	for _, r := range surf.Routes {
		got[rk{r.Method, r.Path}] = r
	}

	if _, ok := got[rk{"ANY", "/assets/"}]; !ok {
		t.Fatalf("missing trailing-slash route /assets/: %+v", got)
	}
	if _, ok := got[rk{"ANY", "/assets"}]; !ok {
		t.Fatalf("missing non-trailing-slash route /assets: %+v", got)
	}
	dj, ok := got[rk{"ANY", "/items/{item_id}/"}]
	if !ok {
		t.Fatalf("missing normalized Django re_path /items/{item_id}/: %+v", got)
	}
	if len(dj.Params) != 1 || dj.Params[0] != "item_id" {
		t.Fatalf("Django re_path params = %v, want [item_id]", dj.Params)
	}
	for _, wantPath := range []string{"/a/one", "/b/two", "/three"} {
		if _, ok := got[rk{"GET", wantPath}]; !ok {
			t.Fatalf("missing Spring route GET %s (got: %+v)", wantPath, got)
		}
	}
	if _, bad := got[rk{"GET", "/a/two"}]; bad {
		t.Fatalf("first Spring controller prefix leaked onto second controller: %+v", got)
	}
	if got[rk{"GET", "/api/items"}].AuthHint != AuthHintProtected {
		t.Fatalf("Pages GET /api/items auth = %q, want protected", got[rk{"GET", "/api/items"}].AuthHint)
	}
	if got[rk{"DELETE", "/api/items"}].AuthHint != AuthHintUnknown {
		t.Fatalf("Pages DELETE /api/items auth = %q, want unknown", got[rk{"DELETE", "/api/items"}].AuthHint)
	}
	if got[rk{"GET", "/api/guarded"}].AuthHint != AuthHintProtected || got[rk{"DELETE", "/api/guarded"}].AuthHint != AuthHintProtected {
		t.Fatalf("Pages shared guard should protect both GET and DELETE: %+v", got)
	}
}

func TestExtractDirSkipsSymlinksIntoExcludedDirsAndAllowsNormalAliases(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	writeFixture(t, root, "vendor/dep/routes.go", `package dep
func f() { http.HandleFunc("/vendor-link-hidden", h) }
`)
	writeFixture(t, root, "real/app.go", `package app
func f() { http.HandleFunc("/real-route", h) }
`)
	if err := os.Symlink("vendor/dep", filepath.Join(root, "alias_vendor_dir")); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	if err := os.Symlink("vendor/dep/routes.go", filepath.Join(root, "alias_vendor_file.go")); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	if err := os.Symlink("real", filepath.Join(root, "alias_real_dir")); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}

	surf, err := ExtractDir(root, ExtractOptions{})
	if err != nil {
		t.Fatalf("ExtractDir: %v", err)
	}
	foundReal := false
	for _, r := range surf.Routes {
		if strings.Contains(r.Path, "vendor-link-hidden") {
			t.Fatalf("symlink into vendor leaked route: %+v", r)
		}
		if r.Path == "/real-route" {
			foundReal = true
		}
	}
	if !foundReal {
		t.Fatalf("expected /real-route to remain eligible: %+v", surf.Routes)
	}
}

func TestBoundedCollectorCanonicalOrderAndOrderIndependentHash(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	// Create files whose lexicographical filenames sort z -> a while routes
	// inside z.go sort earlier (/a-route) than routes in a.go (/z-route).
	writeFixture(t, root, "a.go", `package p
func f() {
	http.HandleFunc("/z-route", h)
	http.HandleFunc("/y-route", h)
}
`)
	writeFixture(t, root, "z.go", `package p
func f() {
	http.HandleFunc("/a-route", h)
	http.HandleFunc("/b-route", h)
}
`)
	surf, err := ExtractDir(root, ExtractOptions{MaxRoutes: 2})
	if err != nil {
		t.Fatalf("ExtractDir: %v", err)
	}
	if !surf.Stats.RoutesTruncated || len(surf.Routes) != 2 {
		t.Fatalf("got len=%d truncated=%v, want 2 true", len(surf.Routes), surf.Stats.RoutesTruncated)
	}
	if surf.Routes[0].Path != "/a-route" || surf.Routes[1].Path != "/b-route" {
		t.Fatalf("bounded retention lost canonical order: %+v", surf.Routes)
	}

	// Conflicting duplicates must resolve identically regardless of input order.
	s1 := &Surface{
		Schema: SchemaVersion,
		Routes: []SourceRoute{
			{Method: "GET", Path: "/dup", File: "f.go", Line: 1, Handler: "alpha", AuthHint: AuthHintPublic, Params: []string{"b"}},
			{Method: "GET", Path: "/dup", File: "f.go", Line: 1, Handler: "beta", AuthHint: AuthHintProtected, Params: []string{"a"}},
		},
		Sinks: []SourceSink{
			{Kind: SinkSQLi, File: "f.go", Line: 2, Symbol: "q", Snippet: "snip-b"},
			{Kind: SinkSQLi, File: "f.go", Line: 2, Symbol: "q", Snippet: "snip-a"},
		},
	}
	s2 := &Surface{
		Schema: SchemaVersion,
		Routes: []SourceRoute{s1.Routes[1], s1.Routes[0]},
		Sinks:  []SourceSink{s1.Sinks[1], s1.Sinks[0]},
	}
	if s1.SurfaceHash() != s2.SurfaceHash() {
		t.Fatal("reversed conflicting duplicates produced different SurfaceHash")
	}

	// Unambiguous list boundary encoding: ["a,b"] vs ["a", "b"].
	u1 := &Surface{Schema: SchemaVersion, Routes: []SourceRoute{{Method: "GET", Path: "/p", File: "f.go", Line: 1, Params: []string{"a,b"}}}}
	u2 := &Surface{Schema: SchemaVersion, Routes: []SourceRoute{{Method: "GET", Path: "/p", File: "f.go", Line: 1, Params: []string{"a", "b"}}}}
	if u1.SurfaceHash() == u2.SurfaceHash() {
		t.Fatal("SurfaceHash collided on [\"a,b\"] vs [\"a\",\"b\"]")
	}

	// Trailing slash produces distinct hash.
	ts1 := &Surface{Schema: SchemaVersion, Routes: []SourceRoute{{Method: "GET", Path: "/assets", File: "f.go", Line: 1}}}
	ts2 := &Surface{Schema: SchemaVersion, Routes: []SourceRoute{{Method: "GET", Path: "/assets/", File: "f.go", Line: 1}}}
	if ts1.SurfaceHash() == ts2.SurfaceHash() {
		t.Fatal("SurfaceHash collided on /assets vs /assets/")
	}

	// SurfaceHash hashes the entire retained surface even above DefaultMaxRoutes.
	big1 := &Surface{Schema: SchemaVersion}
	big2 := &Surface{Schema: SchemaVersion}
	for i := 0; i <= DefaultMaxRoutes+5; i++ {
		r := SourceRoute{Method: "GET", Path: "/r/" + strings.Repeat("a", 1) + "/" + string(rune('a'+(i%26))) + "/" + string(rune('a'+((i/26)%26))), File: "f.go", Line: i + 1}
		big1.Routes = append(big1.Routes, r)
		big2.Routes = append(big2.Routes, r)
	}
	big2.Routes[len(big2.Routes)-1].Path += "/changed"
	if big1.SurfaceHash() == big2.SurfaceHash() {
		t.Fatal("SurfaceHash ignored route past DefaultMaxRoutes")
	}
}

func TestExtractDirPreservesRootWhitespaceAndErrorsOnUnreadableRoot(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" {
		t.Skip("trailing-space dir names and chmod 000 are POSIX-specific")
	}
	base := t.TempDir()
	spaced := filepath.Join(base, "repo ")
	if err := os.MkdirAll(spaced, 0o755); err != nil {
		t.Fatal(err)
	}
	writeFixture(t, spaced, "app.go", `package main
func f() { http.HandleFunc("/spaced-ok", h) }
`)
	// Create a sibling without the trailing space that must NOT be scanned instead.
	trimmedSibling := filepath.Join(base, "repo")
	if err := os.MkdirAll(trimmedSibling, 0o755); err != nil {
		t.Fatal(err)
	}
	writeFixture(t, trimmedSibling, "wrong.go", `package main
func f() { http.HandleFunc("/wrong-sibling", h) }
`)

	surf, err := ExtractDir(spaced, ExtractOptions{})
	if err != nil {
		t.Fatalf("ExtractDir(spaced): %v", err)
	}
	if len(surf.Routes) != 1 || surf.Routes[0].Path != "/spaced-ok" {
		t.Fatalf("expected only /spaced-ok from trailing-space root, got: %+v", surf.Routes)
	}

	// Unreadable root must return an error rather than a silent empty surface.
	if os.Geteuid() != 0 {
		unreadable := filepath.Join(base, "unreadable")
		if err := os.MkdirAll(unreadable, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(unreadable, 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(unreadable, 0o755) })
		if _, err := ExtractDir(unreadable, ExtractOptions{}); err == nil {
			t.Fatal("expected error when scan root cannot be listed")
		}
	}
}

func TestBraceDeltaOutsideStringsGoRawBacktick(t *testing.T) {
	t.Parallel()
	opens, closes := braceDeltaOutsideStrings("sep := `\\`; if ok {")
	if opens != 1 || closes != 0 {
		t.Fatalf("braceDeltaOutsideStrings got opens=%d closes=%d, want 1, 0", opens, closes)
	}

	jsOpens, jsCloses := braceDeltaForLang("const s = `a \\` { b`; if (ok) {", "javascript")
	if jsOpens != 1 || jsCloses != 0 {
		t.Fatalf("braceDeltaForLang(javascript) got opens=%d closes=%d, want 1, 0", jsOpens, jsCloses)
	}

	root := t.TempDir()
	writeFixture(t, root, "raw.go", "package main\nimport (\"net/http\"; \"os/exec\")\nfunc run(w http.ResponseWriter, r *http.Request) {\n\tcmd := r.URL.Query().Get(\"cmd\")\n\tsep := `\\`\n\t_ = sep\n\t_ = exec.Command(\"sh\", \"-c\", cmd).Run()\n}\n")
	surf, err := ExtractDir(root, ExtractOptions{})
	if err != nil {
		t.Fatalf("ExtractDir: %v", err)
	}
	found := false
	for _, s := range surf.Sinks {
		if s.Function == "run" && s.Param == "cmd" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected sink attributed to Function=run Param=cmd, got %+v", surf.Sinks)
	}
}

// Route::match takes its methods before the path, as an array or one string.
func TestExtractLaravelMatchRoutes(t *testing.T) {
	root := t.TempDir()
	writeFixture(t, root, "routes/web.php", `<?php
Route::match(['get', 'POST'], '/orders/{id}', [OrderController::class, 'edit']);
Route::match(array('put'), '/old/{id}', [OldController::class, 'update']);
Route::match('delete', '/single/{id}', [SingleController::class, 'drop']);
Route::match(self::METHODS, '/skipped', [X::class, 'y']);
Route::match(['get', /* 'post', */ 'put'], '/comment', [NoteController::class, 'edit']);
Route::match(['delete' => 'patch', '/*x' => 'put'], '/keyed', [KeyController::class, 'edit']);
Route::match([Verb::GET], '/constant', [ConstController::class, 'show']);
Route::get('/plain', [PlainController::class, 'show']);
`)
	surf, err := ExtractDir(root, ExtractOptions{})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, r := range surf.Routes {
		got = append(got, r.Method+" "+r.Path+" "+r.Handler)
	}
	slices.Sort(got)
	want := []string{
		"ANY /constant ConstController@show",
		"DELETE /single/{id} SingleController@drop",
		"GET /comment NoteController@edit",
		"GET /orders/{id} OrderController@edit",
		"GET /plain PlainController@show",
		"PATCH /keyed KeyController@edit",
		"POST /orders/{id} OrderController@edit",
		"PUT /comment NoteController@edit",
		"PUT /keyed KeyController@edit",
		"PUT /old/{id} OldController@update",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("routes:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}
