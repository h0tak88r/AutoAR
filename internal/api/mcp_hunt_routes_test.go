package api

import (
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
)

var huntRouteVar = regexp.MustCompile(`\{[^}]*\}|:\w+|\*\w+`)

// huntRouteShape is a route without the names of its variables and its query.
func huntRouteShape(route string) string {
	route, _, _ = strings.Cut(route, "?")
	return strings.TrimSuffix(huntRouteVar.ReplaceAllString(route, "{}"), "/")
}

// huntEveryRoute reads the routes of the engine from its source and AutoAR's own from its
// router. Some routes of the engine are put together while it starts; all of them stand in
// routeClasses, which TestEveryRouteIsClassified there keeps equal to what is registered.
func huntEveryRoute(t *testing.T) map[string]bool {
	t.Helper()
	out := map[string]bool{}
	files, _ := filepath.Glob("../../artex/server/*.go")
	handled := regexp.MustCompile(`\bs\.handle\(mux, "([A-Z]+ /api/[^"]*)"`)
	classified := regexp.MustCompile(`"([A-Z]+ /api/[^"\s]*)"`)
	for _, f := range files {
		route := handled
		if filepath.Base(f) == "autoar_routes_test.go" {
			route = classified
		} else if strings.HasSuffix(f, "_test.go") {
			continue
		}
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range route.FindAllStringSubmatch(string(src), -1) {
			out[m[1]] = true
		}
	}
	if len(out) < 340 {
		t.Fatalf("only %d routes found in artex/server: they are registered another way now", len(out))
	}
	gin.SetMode(gin.TestMode)
	r := gin.New()
	registerHuntEngineRoutes(r, func(*gin.Context) {})
	for _, own := range r.Routes() {
		if !strings.HasPrefix(own.Path, "/hunt") { // the engine's pages themselves
			out[own.Method+" "+own.Path] = true
		}
	}
	return out
}

// A page of the hunts that comes later must not forget MCP: each route has an action, or a
// reason why it has none.
func TestEveryHuntRouteIsReachableOverMCP(t *testing.T) {
	sent := map[string]string{} // shape of a route → the action
	for _, h := range huntTools {
		for _, a := range h.tool.actions {
			if a.Name == "" {
				continue
			}
			routes := strings.Split(a.Route, " + ")
			if keep := huntKeeps[h.tool.name+"."+a.Name]; keep.list != "" {
				routes = append(routes, keep.list)
			}
			for _, r := range routes {
				sent[huntRouteShape(r)] = h.tool.name + " action=" + a.Name
			}
		}
	}
	reasons := map[string]string{}
	for r, why := range huntNotOverMCP {
		reasons[huntRouteShape(r)] = why
	}
	there := map[string]bool{}
	for _, r := range slices.Sorted(maps.Keys(huntEveryRoute(t))) {
		shape := huntRouteShape(r)
		there[shape] = true
		if (sent[shape] == "") == (reasons[shape] == "") {
			t.Errorf("%s: give it an action in mcp_hunt_tables.go or a reason in huntNotOverMCP, one of both (action %q, reason %q)", r, sent[shape], reasons[shape])
		}
	}
	for shape, who := range sent {
		if !there[shape] {
			t.Errorf("%s sends %s, which does not exist", who, shape)
		}
	}
	for shape := range reasons {
		if !there[shape] {
			t.Errorf("huntNotOverMCP names %s, which does not exist", shape)
		}
	}
}

// The tables are written by hand, so they are held to their own rules.
func TestHuntActionTablesAreComplete(t *testing.T) {
	types := []string{"", "int", "ints", "x60", "page0", "skip", "none", "on", "kept", "word", "list", "same", "all", "spread", "form", "wait"}
	keeps := maps.Clone(huntKeeps)
	for _, h := range huntTools {
		if len(h.about) > 2000 {
			t.Errorf("%s: clients cut a description of %d characters", h.tool.name, len(h.about))
		}
		seen := map[string]bool{}
		for _, a := range h.tool.actions {
			if a.Name == "" {
				continue
			}
			who := h.tool.name + "." + a.Name
			delete(keeps, who)
			if seen[a.Name] || huntNever[a.Name] != "" || h.tool.other[a.Name] != "" {
				t.Errorf("%s has its name twice", who)
			}
			seen[a.Name] = true
			must, may := h.tool.takes(a)
			if slices.Contains(append(must, may...), "action") {
				t.Errorf("%s: action is taken, it names what the tool does", who)
			}
			for _, name := range append(must, may...) {
				// What hunt_setup takes in its fields is told by action=help.
				if h.tool.props[name] == nil && !h.brief {
					t.Errorf("%s: %s is not in the tool's schema", who, name)
				}
			}
			for _, arg := range a.args() {
				if arg.Fixed == nil && !slices.Contains(types, arg.Type) {
					t.Errorf("%s: %s has the unknown type %q", who, arg.Name, arg.Type)
				}
			}
			if final := strings.Contains(a.Does, "final") || strings.Contains(a.Does, "for good"); final && !slices.Contains(must, "confirm") && a.Name != "assets_delete" {
				t.Errorf("%s is final and does not ask for confirm", who)
			}
		}
		for word, to := range h.tool.other {
			if !seen[to] && huntNever[to] == "" {
				t.Errorf("%s: %q leads to %q, which is no action", h.tool.name, word, to)
			}
		}
	}
	for who := range keeps {
		t.Errorf("huntKeeps names %s, which is no action", who)
	}
}
