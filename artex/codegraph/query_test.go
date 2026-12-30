package codegraph

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/sourceintel"
)

const shop = `
-- go.mod --
module example.com/shop
-- main.go --
package main

import "net/http"

type app struct{ s store }

func main() {
	a := &app{}
	http.HandleFunc("/items", a.items)
	http.HandleFunc("/ping", func(w http.ResponseWriter, r *http.Request) {
		a.s.ping()
	})
}

func (a *app) items(w http.ResponseWriter, r *http.Request) {
	a.s.find(r.FormValue("id"))
	a.s.find("again")
	r.Header.Get("X-Key").Trim()
}
-- store.go --
package main

type store struct{}

func (s store) find(id string) { query(id) }
func (s store) ping()          { query("1"); loop(3) }

func query(q string) {}

func loop(n int) { back(n - 1) }
func back(n int) { loop(n) }
func unused()    {}
-- store_test.go --
package main

import "testing"

func TestFind(t *testing.T) { store{}.find("1") }
func TestHelper(t *testing.T) { find() }
func find() {}
-- web/app.ts --
export function find(id: string) { return query(id); }
function query(q: string) { return fetch(q); }
class Store { find(id: string) { return find(id); } }
setup();
function setup() {}
`

func views(vs []SymbolView) string {
	var names []string
	for _, v := range vs {
		names = append(names, strings.TrimPrefix(v.Name, "example.com/shop."))
	}
	return strings.Join(names, " ")
}

func TestFindSymbols(t *testing.T) {
	ix := build(t, shop)
	for _, c := range []struct {
		q     SymbolQuery
		total int
		want  string
	}{
		{SymbolQuery{Query: "find"}, 5, "store.find find Store.find find TestFind"},
		{SymbolQuery{Query: "FIND"}, 5, "store.find find Store.find find TestFind"},
		{SymbolQuery{Query: "ind"}, 5, "store.find find Store.find TestFind find"},
		{SymbolQuery{Query: "store.find"}, 2, "Store.find store.find"},
		{SymbolQuery{Query: "store.find()"}, 2, "Store.find store.find"},
		{SymbolQuery{Query: "find", Lang: "typescript"}, 2, "find Store.find"},
		{SymbolQuery{Query: "find", Kind: "method"}, 2, "store.find Store.find"},
		{SymbolQuery{Query: "store", Kind: KindStruct, Lang: "go"}, 1, "store"},
		{SymbolQuery{Query: "web/app.ts:find"}, 2, "find Store.find"},
		{SymbolQuery{Query: "app.ts:quer"}, 1, "query"},
		{SymbolQuery{Query: "pp.ts:query"}, 0, ""},
		{SymbolQuery{Query: "main.go:11"}, 1, "ANY /ping"},
		{SymbolQuery{Query: "main.go:13"}, 1, "main"},
		{SymbolQuery{Query: "main.go:2"}, 0, ""},
		{SymbolQuery{Query: "./main.go:13"}, 1, "main"},
		{SymbolQuery{Query: "./app.ts:query"}, 1, "query"},
		{SymbolQuery{Query: "find", Limit: 2}, 5, "store.find find"},
		{SymbolQuery{Query: "nothing"}, 0, ""},
		{SymbolQuery{Query: strings.Repeat("find", 200)}, 0, ""},
	} {
		res := ix.FindSymbols(c.q)
		if got := views(res.Symbols); got != c.want || res.Total != c.total || res.Cut != (len(res.Symbols) < c.total) {
			t.Errorf("%+v: %d %q cut %v", c.q, res.Total, got, res.Cut)
		}
	}
	v := ix.FindSymbols(SymbolQuery{Query: "app.items"}).Symbols[0]
	want := SymbolView{ID: v.ID, Name: "example.com/shop.app.items", Kind: KindMethod, Lang: "go", File: "main.go", Line: 15, EndLine: 19, Params: []string{"w", "r"}, Callers: 1}
	if fmt.Sprint(v) != fmt.Sprint(want) {
		t.Errorf("view %+v", v)
	}
}

func TestSummary(t *testing.T) {
	ix := build(t, shop)
	res := ix.FindSymbols(SymbolQuery{})
	var got []string
	for _, v := range res.Symbols {
		got = append(got, fmt.Sprintf("%s [%s] [%s]", v.Name, v.EntryKind, v.Route))
	}
	compare(t, "entries", got, `
example.com/shop.main [main] []
example.com/shop.app.items [] [ANY /items]
example.com/shop.ANY /ping [] [ANY /ping]
`)
	if res.Total != len(ix.Symbols) || res.Files != 4 || res.Calls != len(ix.Calls) || res.Cut || res.ByLang["typescript"] != 5 || res.ByKind[KindStruct] != 2 {
		t.Errorf("%+v", res)
	}
	if res = ix.FindSymbols(SymbolQuery{Limit: 1}); !res.Cut || len(res.Symbols) != 1 {
		t.Errorf("limit: %+v", res)
	}
	// A language or kind that is not there gets an answer to go on with.
	for _, q := range []SymbolQuery{{Query: "find", Lang: "js"}, {Query: "find", Kind: "func"}, {Query: "find", Lang: "c++", Kind: "method"}} {
		if res := ix.FindSymbols(q); res.Total != 0 || !strings.HasSuffix(res.Note, "Without them 5 symbols fit: go 3, typescript 2; function 3, method 2") {
			t.Errorf("%+v: %d, note %q", q, res.Total, res.Note)
		}
	}
	if res := ix.FindSymbols(SymbolQuery{Query: "nowhere", Lang: "go"}); res.Total != 0 || res.Note != "" {
		t.Errorf("a name that is nowhere: %+v", res)
	}
	if res = ix.FindSymbols(SymbolQuery{Lang: "typescript"}); res.Total != 5 || len(res.Symbols) != 0 || res.Note != "" {
		t.Errorf("language: %+v", res)
	}
}

// graphText shows a result as a line for the nodes and one for each edge.
func graphText(res GraphResult) []string {
	names := map[int]string{-1: "-"}
	if res.Symbol != nil {
		names[res.Symbol.ID] = views([]SymbolView{*res.Symbol})
	}
	for _, n := range res.Nodes {
		names[n.ID] = views([]SymbolView{n})
	}
	out := []string{"nodes " + views(res.Nodes)}
	for _, e := range res.Edges {
		line := fmt.Sprintf("%s:%d %s -> %s %s %s", e.File, e.Line, names[e.From], names[e.To], e.Kind, e.Certainty)
		if e.Name != "" {
			line += " " + e.Name
		}
		if e.Count > 0 {
			line += fmt.Sprintf(" +%d", e.Count)
		}
		out = append(out, strings.TrimSpace(line))
	}
	return out
}

func TestGraph(t *testing.T) {
	ix := build(t, shop)
	for _, c := range []struct {
		q    GraphQuery
		want string
	}{
		{GraphQuery{Symbol: "shop.store.find", MaxDepth: 1}, `
nodes app.items TestFind
main.go:16 app.items -> store.find call exact +1
store_test.go:5 TestFind -> store.find call exact`},
		{GraphQuery{Symbol: "store.go:query"}, `
nodes store.find store.ping app.items TestFind ANY /ping
store.go:5 store.find -> query call exact
store.go:6 store.ping -> query call exact
main.go:16 app.items -> store.find call exact +1
store_test.go:5 TestFind -> store.find call exact
main.go:11 ANY /ping -> store.ping call exact`},
		{GraphQuery{Symbol: "app.items", Direction: "callees"}, `
nodes store.find query
main.go:16 app.items -> store.find call exact +1
main.go:16 app.items -> - call  r.FormValue
main.go:18 app.items -> - call  r.Header.Get
main.go:18 app.items -> - call  ...Trim
store.go:5 store.find -> query call exact`},
		{GraphQuery{Symbol: "main", Direction: "callees", MaxDepth: 99}, `
nodes app.items ANY /ping store.find store.ping query loop back
main.go:9 main -> - call  http.HandleFunc +1
main.go:9 main -> app.items ref exact
main.go:10 main -> ANY /ping ref exact
main.go:16 app.items -> store.find call exact +1
main.go:11 ANY /ping -> store.ping call exact
store.go:5 store.find -> query call exact
store.go:6 store.ping -> query call exact
store.go:6 store.ping -> loop call exact
store.go:10 loop -> back call exact`},
		{GraphQuery{Symbol: "back", Direction: "callees", MaxDepth: 4}, `
nodes loop
store.go:11 back -> loop call exact
store.go:10 loop -> back call exact`},
		{GraphQuery{Symbol: "setup"}, `
nodes
web/app.ts:4 - -> setup call exact`},
		{GraphQuery{Symbol: "unused"}, "nodes"},
	} {
		res, err := ix.Graph(c.q)
		if err != nil || res.Symbol == nil || res.Cut || res.Ambiguous || res.Unknown {
			t.Errorf("%+v: %v %+v", c.q, err, res)
			continue
		}
		got := graphText(res)
		got[0] = strings.TrimSpace(got[0])
		compare(t, fmt.Sprintf("%+v", c.q), got, c.want)
	}
}

func TestGraphNames(t *testing.T) {
	ix := build(t, shop)
	for _, c := range []struct {
		symbol             string
		ambiguous, unknown bool
		candidates         string
	}{
		{"find", true, false, "find store.find Store.find find"},
		{"app.ts:find", true, false, "find Store.find"},
		{"querry", false, true, "query query"},
		{"nobody.unus", false, true, "unused"},
		{"FIND", false, true, "find Store.find store.find find TestFind"},
		{"zzzzzzzz", false, true, ""},
		{"zz", false, true, ""},
	} {
		res, err := ix.Graph(GraphQuery{Symbol: c.symbol})
		if err != nil || res.Symbol != nil || res.Ambiguous != c.ambiguous || res.Unknown != c.unknown || len(res.Edges) > 0 || res.Total != len(res.Candidates) || (res.Note != "") != c.unknown {
			t.Errorf("%s: %v %+v", c.symbol, err, res)
		}
		got, want := strings.Fields(views(res.Candidates)), strings.Fields(c.candidates)
		slices.Sort(got)
		slices.Sort(want)
		if !slices.Equal(got, want) {
			t.Errorf("%s: candidates %q", c.symbol, got)
		}
	}
	// A class stands for itself where no function has the name.
	if res, _ := ix.Graph(GraphQuery{Symbol: "shop.store"}); res.Symbol == nil || res.Symbol.Kind != KindStruct {
		t.Errorf("struct: %+v", res)
	}
	if res, _ := ix.Graph(GraphQuery{Symbol: "store.go:5"}); res.Symbol == nil || res.Symbol.Name != "example.com/shop.store.find" {
		t.Errorf("file and line: %+v", res)
	}
	for _, q := range []GraphQuery{{}, {Symbol: "  "}, {Symbol: "main", Direction: "up"}, {Symbol: strings.Repeat("a", 500)}} {
		if res, err := ix.Graph(q); err == nil {
			t.Errorf("%+v: %+v", q, res)
		}
	}
}

func TestGraphLimits(t *testing.T) {
	var b strings.Builder
	b.WriteString("-- a.py --\ndef target(): pass\ndef hub():\n    target()\n")
	for i := range 300 {
		fmt.Fprintf(&b, "    f%d()\n", i)
	}
	for i := range 300 {
		fmt.Fprintf(&b, "def f%d():\n    target()\n    f%d(1)\n    hub()\n", i, (i+1)%300)
	}
	ix := build(t, b.String())
	for _, q := range []GraphQuery{{Symbol: "target"}, {Symbol: "hub", Direction: "callees", MaxDepth: 4}} {
		res, err := ix.Graph(q)
		if err != nil || !res.Cut || len(res.Nodes) != maxGraphNodes || len(res.Edges) > maxGraphEdges {
			t.Errorf("%+v: %v, %d nodes, %d edges, cut %v", q, err, len(res.Nodes), len(res.Edges), res.Cut)
		}
		ids := map[int]bool{-1: true, res.Symbol.ID: true}
		for _, n := range res.Nodes {
			ids[n.ID] = true
		}
		for _, e := range res.Edges {
			if !ids[e.From] || !ids[e.To] {
				t.Fatalf("%+v: an edge to a function that is not in the answer: %+v", q, e)
			}
		}
	}
	if res, _ := ix.Graph(GraphQuery{Symbol: "hub", Direction: "callees", MaxDepth: 3}); len(res.Edges) != maxGraphEdges {
		t.Errorf("%d edges", len(res.Edges))
	}
	// Many functions of one name: at most 20 are named.
	b.Reset()
	for i := range 50 {
		fmt.Fprintf(&b, "-- d%d.py --\ndef same(): pass\n", i)
	}
	if res, _ := build(t, b.String()).Graph(GraphQuery{Symbol: "same"}); !res.Ambiguous || len(res.Candidates) != maxCandidates || res.Total != 50 {
		t.Errorf("candidates: %+v", res)
	}
}

// What stands in front of a name can hold a secret, so it is not shown.
func TestGraphShowsNames(t *testing.T) {
	ix := build(t, `
-- a.py --
def f():
    connect("pass" + "word-of-a-test")
    clients["word-of-a-test"].get(1)
    make("word-of-a-test").send()
`)
	res, err := ix.Graph(GraphQuery{Symbol: "f", Direction: "callees"})
	if err != nil || len(res.Edges) != 4 {
		t.Fatalf("%v %+v", err, res)
	}
	text, _ := json.Marshal(res)
	if strings.Contains(string(text), "word") || !strings.Contains(string(text), `"name":"...get"`) {
		t.Errorf("%s", text)
	}
}

func TestHandler(t *testing.T) {
	ix := build(t, shop+`
-- web/server.ts --
import express from "express";
import { list, users } from "./handlers";
const app = express();
app.get("/list", auth, list);
app.get("/user", users.show);
app.get("/gone", missing);
app.post("/inline", async (req, res) => { res.send("x"); });
function auth(req, res, next) { next(); }
-- web/handlers.ts --
export function list(req, res) {}
export const users = { show(req, res) {} };
-- src/ItemController.java --
package shop;
@RestController
class ItemController {
    @GetMapping("/java")
    public String one() { return "a"; }
}
-- py/app.py --
from flask import Flask
app = Flask(__name__)
@app.route("/py")
def page(): return "x"
-- py/urls.py --
from django.urls import path
from .views import View
urlpatterns = [path("view", View.as_view())]
-- py/views.py --
class View:
    def get(self): return "x"
    def post(self): return "x"
`)
	var got []string
	for _, f := range ix.Files {
		for _, r := range f.Scan.Routes {
			id, how := ix.Handler(f, r)
			if (id < 0) != (how == "") {
				t.Errorf("%s: %d %q", r.Path, id, how)
			}
			got = append(got, fmt.Sprintf("%s %s: %s", r.Method, r.Path, strings.TrimSpace(name(ix, id)+" "+how)))
		}
	}
	compare(t, "handlers", got, `
ANY /items: example.com/shop.app.items exact
ANY /ping: example.com/shop.ANY /ping exact
GET /py: page exact
ANY /view: View exact
GET /java: ItemController.one exact
GET /gone: (file)
POST /inline: POST /inline exact
GET /list: list exact
GET /user: users.show exact
`)
	if id, how := ix.Handler(ix.File("py/urls.py"), sourceintel.SourceRoute{Method: "POST", Path: "/view", Handler: "View.as_view()", Line: 3}); name(ix, id) != "View.post" || how != Exact {
		t.Errorf("a method of a class: %s %q", name(ix, id), how)
	}
	if id, how := ix.Handler(ix.File("main.go"), sourceintel.SourceRoute{Method: "GET", Path: "/x"}); id != -1 || how != "" {
		t.Errorf("a route without a handler: %d %q", id, how)
	}
	for _, r := range ix.File("web/server.ts").Scan.Routes {
		if r.Path == "/inline" {
			r.Line += 2 // no literal is there, and the one above is of another route
			if id, how := ix.Handler(ix.File("web/server.ts"), r); id != -1 || how != "" {
				t.Errorf("a literal that is not there: %s %q", name(ix, id), how)
			}
		}
	}
	// One resolver looks for the handlers of all files, each in its own language.
	both := build(t, `
-- api/pages.py --
def show(request): return "x"
-- api/urls.py --
urlpatterns = [path("api", show)]
-- web/pages.js --
function show(req, res) {}
-- web/server.js --
app.get("/web", show);
`)
	r := &resolver{tables: both.tables}
	got = nil
	for _, f := range both.Files {
		for _, route := range f.Scan.Routes {
			if id, how := r.handler(f, route); id >= 0 {
				got = append(got, route.Path+": "+both.Symbols[id].File+" "+how)
			}
		}
	}
	compare(t, "handlers of two languages", got, "/api: api/pages.py name\n/web: web/pages.js name")
	rails := build(t, `
-- config/routes.rb --
get "/a", to: "users#show"
-- app/controllers/users_controller.rb --
class UsersController
  def show; end
end
-- app/controllers/admin/other_controller.rb --
class OtherController
  def show; end
end
-- app/controllers/api/other_controller.rb --
module Api
  class OtherController
    def show; end
  end
end
`)
	id, how := rails.Handler(rails.File("config/routes.rb"), sourceintel.SourceRoute{Method: "GET", Path: "/a", Handler: "users@show", Line: 1})
	if name(rails, id) != "UsersController.show" || how != Exact {
		t.Errorf("rails: %s %q", name(rails, id), how)
	}
	for _, h := range []string{"nobody@show", "users@gone", "other@show"} { // there are two OtherController
		id, how = rails.Handler(rails.File("config/routes.rb"), sourceintel.SourceRoute{Method: "GET", Path: "/a", Handler: h, Line: 1})
		if id != -1 || how != "" {
			t.Errorf("%s: %s %q", h, name(rails, id), how)
		}
	}
}
