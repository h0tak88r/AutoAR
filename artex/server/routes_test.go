package server

import (
	"go/ast"
	"go/parser"
	"go/token"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/server/perm"
)

// The routes requireAuth serves without a session. They must be exactly the
// routes tagged perm.Public.
var wantPublicRoutes = []string{
	"GET /api/auth/status",
	"POST /api/auth/init",
	"POST /api/auth/login",
	"POST /api/auth/change-password",
	"POST /api/auth/logout",
	"GET /api/health",
	"GET /api/ready",
}

// Every API route is registered with a permission, and the public ones are
// exactly the routes requireAuth exempts.
func TestEveryRouteHasPermission(t *testing.T) {
	t.Parallel()
	s := &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef")}
	mux := s.apiRoutes()
	if len(mux.perms) < 250 {
		t.Fatalf("only %d routes recorded; the route table looks incomplete", len(mux.perms))
	}
	var public []string
	for pattern, p := range mux.perms {
		switch p {
		case perm.Public:
			public = append(public, pattern)
		case perm.Authenticated, perm.Admin:
		default:
			t.Errorf("%s: unknown permission %v", pattern, p)
		}
	}
	slices.Sort(public)
	want := slices.Clone(wantPublicRoutes)
	slices.Sort(want)
	if !slices.Equal(public, want) {
		t.Errorf("public routes = %v, want %v", public, want)
	}

	// requireAuth without a token: a route is served only if it is public.
	wildcard := regexp.MustCompile(`\{[^}]*\}`)
	h := s.requireAuth(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) }))
	for pattern, p := range mux.perms {
		method, path, ok := strings.Cut(pattern, " ")
		if !ok {
			t.Errorf("%s: pattern has no method", pattern)
			continue
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(method, wildcard.ReplaceAllString(path, "x"), nil))
		if exempt := rec.Code == 204; exempt != (p == perm.Public) {
			t.Errorf("%s: requireAuth exempt=%v, but permission is %v", pattern, exempt, p)
		}
	}
}

// No file in the package registers an API route without Server.handle. The
// only allowed direct calls are the one inside handle and the two root mux
// routes that split /api/ from the web UI: root.Handle("/api/", ...) and
// root.HandleFunc("/", ...). Any other root route, such as
// root.HandleFunc("GET /api/leak", ...), would skip requireAuth.
func TestNoRawRouteRegistration(t *testing.T) {
	t.Parallel()
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		src, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		f, err := parser.ParseFile(fset, name, src, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok || (sel.Sel.Name != "HandleFunc" && sel.Sel.Name != "Handle") {
				return true
			}
			recv, _ := sel.X.(*ast.Ident)
			switch {
			case name == "routes.go" && recv != nil && recv.Name == "mux":
			case name == "server.go" && recv != nil && recv.Name == "root" && rootRouteAllowed(sel.Sel.Name, call):
			default:
				t.Errorf("%s: raw %s call; register API routes with s.handle", fset.Position(call.Pos()), sel.Sel.Name)
			}
			return true
		})
	}
}

// rootRouteAllowed reports whether a root mux call registers one of the two
// allowed patterns.
func rootRouteAllowed(method string, call *ast.CallExpr) bool {
	if len(call.Args) == 0 {
		return false
	}
	lit, ok := call.Args[0].(*ast.BasicLit)
	if !ok || lit.Kind != token.STRING {
		return false
	}
	pattern, err := strconv.Unquote(lit.Value)
	if err != nil {
		return false
	}
	return (method == "Handle" && pattern == "/api/") || (method == "HandleFunc" && pattern == "/")
}

// The real handler answers 401 without a session for every authenticated
// route, so the permission check is part of the production chain.
func TestHandlerDeniesAuthenticatedRoutesWithoutSession(t *testing.T) {
	t.Parallel()
	s := &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef")}
	h := s.Handler()
	wildcard := regexp.MustCompile(`\{[^}]*\}`)
	for pattern, p := range s.apiRoutes().perms {
		if p != perm.Authenticated {
			continue
		}
		method, path, _ := strings.Cut(pattern, " ")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(method, wildcard.ReplaceAllString(path, "x"), nil))
		if rec.Code != 401 {
			t.Errorf("%s without a session: status %d, want 401", pattern, rec.Code)
		}
	}
}

// A route added to the mux without a permission is denied with 403, even
// with a valid session, and an authenticated route needs a session even when
// its path falls under the /api/auth/ prefix that requireAuth exempts.
// Unknown paths and methods behave as before. The routes go through
// handlerFor, the same chain Handler builds.
func TestUntaggedRouteIsForbidden(t *testing.T) {
	s := &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef")}
	tok, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	mux := newAPIMux()
	s.handle(mux, "GET /api/tagged", perm.Authenticated, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) })
	s.handle(mux, "GET /api/auth/open", perm.Public, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) })
	reached := false
	mux.HandleFunc("GET /api/untagged/{id}", func(w http.ResponseWriter, _ *http.Request) {
		reached = true
		w.WriteHeader(204)
	})
	mux.HandleFunc("GET /api/auth/untagged", func(w http.ResponseWriter, _ *http.Request) {
		reached = true
		w.WriteHeader(204)
	})
	wildcardReached := false
	s.handle(mux, "GET /api/{kind}/items/list", perm.Authenticated, func(w http.ResponseWriter, _ *http.Request) {
		wildcardReached = true
		w.WriteHeader(204)
	})
	h := s.handlerFor(mux)
	for _, tc := range []struct {
		method, path string
		bearer       bool
		want         int
	}{
		{"GET", "/api/tagged", true, 204},
		{"GET", "/api/tagged", false, 401},
		{"GET", "/api/auth/open", false, 204},
		{"GET", "/api/untagged/1", true, 403},
		{"GET", "/api/untagged/1", false, 401},
		{"GET", "/api/auth/untagged", false, 403},
		{"GET", "/api/missing", true, 404},
		{"POST", "/api/tagged", true, 405},
		{"GET", "/api//tagged", true, 307}, // the mux's own path clean-up redirect, as before
	} {
		reached = false
		r := httptest.NewRequest(tc.method, tc.path, nil)
		if tc.bearer {
			r.Header.Set("Authorization", "Bearer "+tok)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		if rec.Code != tc.want || reached {
			t.Errorf("%s %s bearer=%v: status=%d reached=%v, want %d", tc.method, tc.path, tc.bearer, rec.Code, reached, tc.want)
		}
	}

	// "GET /api/{kind}/items/list" matches /api/auth/items/list, which requireAuth
	// exempts by prefix. The recorded permission still requires a session.
	for _, tc := range []struct {
		bearer bool
		want   int
	}{{false, 401}, {true, 204}} {
		wildcardReached = false
		r := httptest.NewRequest("GET", "/api/auth/items/list", nil)
		if tc.bearer {
			r.Header.Set("Authorization", "Bearer "+tok)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		if rec.Code != tc.want || wildcardReached != tc.bearer {
			t.Errorf("GET /api/auth/items/list bearer=%v: status=%d reached=%v, want %d", tc.bearer, rec.Code, wildcardReached, tc.want)
		}
	}
}

func TestHandleWithoutPermissionPanics(t *testing.T) {
	t.Parallel()
	defer func() {
		if recover() == nil {
			t.Fatal("handle with a zero permission did not panic")
		}
	}()
	(&Server{}).handle(newAPIMux(), "GET /api/x", 0, func(http.ResponseWriter, *http.Request) {})
}
