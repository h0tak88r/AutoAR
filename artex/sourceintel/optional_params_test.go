package sourceintel

import (
	"encoding/json"
	"strings"
	"testing"
)

// The ? of an optional parameter is not the start of a query string.
func TestExtractRoutesKeepsOptionalParameters(t *testing.T) {
	root := t.TempDir()
	writeFixture(t, root, "routes/web.php", `<?php
Route::get('/users/{id?}', [UserController::class, 'show']);
Route::get('/files/{dir?}/{name}', [FileController::class, 'get']);
Route::get('/search?q=x', [SearchController::class, 'find']);
`)
	writeFixture(t, root, "js/routes.js", `router.get('/u/:id?/posts/:post?', getPost);
router.get('/n/:num(\\d+)?', getNumber);
router.get('/tab/:id?view=full', getTab);
router.get('/three/:a?/:b?/:c?', getThree);
router.get('/archive/urn:note?/PRIVATE_FIXTURE', getArchive);
router.get('/range/:from-:to?/PRIVATE_FIXTURE', getRange);
`)
	surf, err := ExtractDir(root, ExtractOptions{})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, r := range surf.Routes {
		got[r.Path] = strings.Join(r.Params, ",")
	}
	for path, params := range map[string]string{
		"/users/{id}":         "id",
		"/files/{dir}/{name}": "dir,name",
		"/search":             "",
		"/u/:id/posts/:post":  "id,post",
		"/n/:num(\\\\d+)":     "num",
		"/tab/:id":            "id",
		"/three/:a/:b/:c":     "a,b,c",
		"/archive/urn:note":   "",
		"/range/:from-:to":    "from",
	} {
		if p, ok := got[path]; !ok || p != params {
			t.Errorf("route %s: found %v, params %q, want %q; all routes %v", path, ok, p, params, got)
		}
	}
	if out, err := json.Marshal(surf.Routes); err != nil || strings.Contains(string(out), "PRIVATE_FIXTURE") {
		t.Errorf("a query string is part of the routes: %s, %v", out, err)
	}
}
