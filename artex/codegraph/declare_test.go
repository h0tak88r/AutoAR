package codegraph

import (
	"fmt"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/sourceintel"
)

func routeLines(f *FileInfo) []string {
	var out []string
	for _, r := range f.Scan.Routes {
		h := r.HandlerRef()
		name := strings.TrimPrefix(h.Owner+"."+h.Name, ".")
		if h.Inline {
			name = "inline"
		}
		if r.AuthHint == "protected" {
			name += " protected"
		}
		out = append(out, strings.TrimSpace(fmt.Sprintf("%d %s %s %s", r.Line, r.Method, r.Path, name)))
	}
	slices.SortStableFunc(out, func(a, b string) int {
		var n, m int
		fmt.Sscan(a, &n)
		fmt.Sscan(b, &m)
		return n - m
	})
	return out
}

// Prettier, Black and gofmt put the arguments of a long call on lines of their own. The
// route has the line of the call, and all that it has when it is written on one.
func TestLongDeclarations(t *testing.T) {
	for _, tc := range []struct{ name, file, src, want string }{
		{"javascript", "a.js", `const router = express.Router();
router.get("/one", list);
router.post(
  "/pets/:id/adopt", // the path
  validate(schema),
  adopt, // then, nothing
);
router.put(
  "/pets/:id",
  asyncHandler(async (req, res) => {
    router.get("/within", list);
  }),
);
fastify.patch(
  "/pets/:id",
  { schema: { body: pet }, preHandler: check },
  change,
);
router.delete("", drop); router.get("", list);
api.get("");
app.get(
  key,
  list,
);
app.get(
  "/count", async (req, res) => res.json(await cache.get("count")));
app.get("/last",
  auth, list); app.get("/first", list);
app.patch(
  "/ratio",
  limit(sizes.get(w/h), names.get("Host")),
  list,
);
fastify.put(
  "/options",
  { preHandler: (req, reply, done) => { done(); }, schema: { body: pet } },
  requireAuth,
  change,
);
router.head(
  "/guarded",
  guard((req) => req.user, { strict: true }),
  requireAuth,
  list,
);
router.get ("/spaced",
  list);
app.get("/c", list); app.post("/d", { x: 1 },
  list);
`, `
			2 GET /one list
			3 POST /pets/:id/adopt adopt
			8 PUT /pets/:id inline
			11 GET /within list
			14 PATCH /pets/:id change
			19 DELETE / drop
			19 GET / list
			25 GET /count inline
			27 GET /last list
			28 GET /first list
			29 PATCH /ratio list
			34 PUT /options inline protected
			40 HEAD /guarded inline protected
			46 GET /spaced list
			48 GET /c list
			48 POST /d list`},
		{"typescript", "a.ts", "app.use(\"/a\");\r\nrouter.all(\r\n  `/b`,\r\n  function (req: { a: string }, res: Response): void {\r\n  });\r\nrouter.route('/c').get(read).put(change);\r\n",
			"2 ANY /b inline\n6 GET /c read\n6 PUT /c change"},
		{"chain", "a.js", `router
  .use(auth)
  .get("/one", list)
  .post("/two", check, (req, res) => {
    res.json(1);
  }).put("/three",
    change)
  .get("name")
  .param("/four", list);
other.router.get("/five", list).get("/six", auth, list);
request(server)
  .get("/seven", list);
module.exports = Router()
  .use(auth)
  .get("/eight", list);
router.route()
  .get("/nine", list);
`, `
			3 GET /one list
			4 POST /two inline
			6 PUT /three change
			10 GET /five list
			10 GET /six list
			15 GET /eight list
			17 GET /nine list`},
		{"route", "a.js", `router.route("/").get(auth, list).post(auth, create);
router
  .route("/:id")
  .all(auth)
  .get(read)
  .put(
    validate(pet),
    (req, res) => {
      res.json(1);
    },
  )
  .delete();
router.get("/after", list);
`, `
			1 GET / list
			1 POST / create
			4 ANY /:id auth
			5 GET /:id read
			6 PUT /:id inline
			13 GET /after list`},
		{"python", "a.py", `@app.get("/one")
def one():
    pass

@router.post(
    "/pets/{id}/adopt",
    response_model=Pet,
    responses={404: {"model": Gone}},
    dependencies=[Depends(function)], tags={"a"},
)
@audit(
    "adopt",
)
def adopt(id: int):
    pass

@router.get("")
async def pets():
    pass

@app.route(
    "/feed", methods=["PUT", "POST"]
)
def feed():
    pass

@login_required
@app.route(
    "/mine",
    methods=["GET"],
)
def mine():
    pass

urlpatterns = [
    path(
        "shop/<int:id>/",
        views.shop,
        name="shop",
    ),
    re_path(
        r"^old/$", views.old),
    path("", views.home),
    path("api/", include([
        path("users/", views.users),
        path("items/", views.items),
    ])),
]

@app.route(
    "/page", defaults={"page": 1},
    methods=["DELETE"],
)
def page():
    pass
`, `
			1 GET /one one
			5 POST /pets/{id}/adopt adopt
			17 GET / pets
			21 POST /feed feed
			21 PUT /feed feed
			28 GET /mine mine protected
			36 ANY /shop/<int:id>/ views.shop
			41 ANY /old/ views.old
			43 ANY / views.home
			44 ANY /api/ include
			45 ANY /users/ views.users
			46 ANY /items/ views.items
			50 DELETE /page page`},
		{"go", "a.go", `package a

func routes() {
	mux.HandleFunc("GET /one", s.one)
	mux.HandleFunc(
		"POST /two",
		s.two,
	)
	mux.Handle("PUT /three",
		login(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			v := r.Header.Get("a")
		})))
	g.GET("/four",
		limit(rate{n: 1}), h.four)
	g.POST("", login, h.create)
	r.Header.Get("")
	r.With(requireAuth).
		Get("/six", h.six)
	r.With(login).Get("/seven",
		h.seven)
	g.GET("/eight", h.eight).
		POST("/nine", h.nine)
	api().
		PATCH("/ten", h.ten)
	g.GET("", h.all).POST("", h.make)
	app.Get("", h.root)
}
`, `
			4 GET /one s.one
			5 POST /two s.two
			9 PUT /three inline
			13 GET /four h.four
			15 POST / h.create
			18 GET /six h.six protected
			19 GET /seven h.seven
			21 GET /eight h.eight
			22 POST /nine h.nine
			24 PATCH /ten h.ten
			25 GET / h.all
			25 POST / h.make
			26 GET / h.root`},
		{"cache", "a.go", "package a\nfunc a() {\n\tm.Put(\"\", v)\n\tcache.Get(\n\t\t\"\", v)\n\tg.GET(\"\", h)\n}\n", "6 GET / h"},
		{"java", "A.java", `@RestController
@RequestMapping(
    "/base"
)
public class A {
  @PostMapping(
      value = "/two",
      consumes = "application/json"
  )
  public Pet two(@RequestBody Pet p) { return p; }

  @RequestMapping(value = "/three",
      method = RequestMethod.PUT)
  public Pet three() { return null; }

  @PatchMapping(
      "/four") public Pet four() { return null; }
  @DeleteMapping("/five") public void five() {}

  @PreAuthorize("hasRole('ADMIN')")
  @GetMapping(
      value = "/six",
      produces = "application/json"
  )
  public Pet six() { return null; }
}
`, `
			6 POST /base/two two
			12 PUT /base/three three
			16 PATCH /base/four four
			18 DELETE /base/five five
			21 GET /base/six six protected`},
		{"php", "a.php", `<?php
Route::get('/one', [PetController::class, 'one']);
Route::post(
    '/two', // two
    [PetController::class, 'two']
)->middleware('auth');
Route::put(
    '/three',
    function ($id) {
        return cache()->get('a');
    }
);
Route::get('', [PetController::class, 'all']);
Route::middleware('auth')->get('/five', function (Request $request) {
    return $request->user();
});
Route::middleware('auth')
    ->delete('/six', [PetController::class, 'six']);
$this->client()->get('/seven', []);
Route::patch(
    'eight',
    [PetController::class, 'eight']
);
`, `
			2 GET /one PetController.one
			3 POST /two PetController.two protected
			7 PUT /three inline
			13 GET / PetController.all
			14 GET /five inline protected
			18 DELETE /six PetController.six protected
			20 PATCH /eight PetController.eight`},
		{"no language of these", "a.rb", "get(\n  \"/a\")", ""},
		{"most lines", "a.js", "app.get(" + strings.Repeat("\n", 199) + `"/a", b);`, "1 GET /a b"},
		{"too many lines", "a.js", "app.get(" + strings.Repeat("\n", 200) + `"/a", b);`, ""},
		{"longest", "a.js", "app.get(\n\"/a\"," + strings.Repeat(" ", 19_992) + "b);", "1 GET /a b"},
		{"too long", "a.js", "app.get(\n\"/a\"," + strings.Repeat(" ", 19_993) + "b);", ""},
		{"largest file", "a.js", `app.get("",b);app.get("/b", b);` + "\n" + strings.Repeat("/", 512<<10-38), "1 GET / b\n1 GET /b b"},
		{"too large with the path", "a.js", `app.get("",b);app.get("/b", b);` + "\n" + strings.Repeat("/", 512<<10-37), "1 GET /b b"},
		{"brackets that do not fit", "a.js", ")]} app.get(\n\"/a\", b", ""},
		{"end in a text", "a.js", `app.get("`, ""},
		{"end behind a bracket", "a.js", `app.get(`, ""},
		{"nothing in front", "a.js", `.("/a", b).get("/b", c)`, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, want := strings.Join(routeLines(newFile(tc.file, tc.src)), "\n"), strings.ReplaceAll(strings.TrimSpace(tc.want), "\t", "")
			if got != want {
				t.Errorf("got\n%s\nwant\n%s", got, want)
			}
		})
	}
}

// A file whose routes were not all looked for says so.
func TestPartialFiles(t *testing.T) {
	ix := build(t, "-- a.js --\napp.get("+strings.Repeat("\n", maxDeclareLines)+"'/a', b);\n-- b.rs --\n"+strings.Repeat("a", 5000)+"\n-- c.js --\napp.get(\n'/a', b);\n-- d.js --\napp.get('',b);\n"+
		strings.Repeat("/", sourceintel.DefaultMaxFileBytes-15)+"\n")
	if want := []string{"routes and sinks of a part only: 3 files, the first is a.js"}; !slices.Equal(ix.Truncated, want) {
		t.Errorf("%q", ix.Truncated)
	}
}

// Many declarations on one line must not take a copy of the line each.
func TestDeclarationsOnOneLine(t *testing.T) {
	const n = 8000
	for file, src := range map[string]string{
		"a.js":  strings.Repeat(`app.get("",b);`, n),
		"b.js":  "app.route('/" + strings.Repeat("a", 10_000) + "')" + strings.Repeat(".get(b)", n),
		"a.go":  "package a\nfunc a() {" + strings.Repeat(`r.GET("",b);`, n) + "}\n",
		"a.php": "<?php " + strings.Repeat("Route::a()->get('',b);", n),
		"a.py":  strings.Repeat(`path("",b),`, n),
	} {
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		f := newFile(file, src)
		runtime.ReadMemStats(&after)
		// With the race detector a sync.Pool drops what it holds at random.
		if used := (after.TotalAlloc - before.TotalAlloc) >> 20; used > 60 && slowdown == 1 {
			t.Errorf("%s: %d MiB for %d KiB", file, used, len(src)>>10)
		}
		if file == "a.js" && len(f.Scan.Routes) != n || file != "a.js" && !f.Scan.Partial {
			t.Errorf("%s: %d routes, partial %v", file, len(f.Scan.Routes), f.Scan.Partial)
		}
	}
}

// The handler can stand further behind the start of such a declaration, and in a wrapper.
func TestLongDeclarationHandler(t *testing.T) {
	gap := strings.Repeat("\n", 20)
	ix := build(t, `
-- a.js --
const router = express.Router();
function adopt(req, res) { adoptOne(); }
function adoptOne() {}
router.post(
  "/adopt",`+gap+`
  adopt,
);
router.put(
  "/one",`+gap+`
  (req, res) => { adoptOne(); },
);
router.delete(
  "/two",
  asyncHandler(async (req, res) => { adoptOne(); }),
);
router.route("/three")
  .get(adopt)
  .put(
    check,
    (req, res) => { adoptOne(); },
  );
-- a.go --
package a

func routes(mux *http.ServeMux) {
	mux.HandleFunc(
		"POST /adopt",`+gap+`
		func(w http.ResponseWriter, r *http.Request) { adoptOne() },
	)
	mux.Handle("/one", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { adoptOne() }))
	mux.Handle("/two",
		limit(login(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { adoptOne() })), 3))
	mux.Handle("/three",
		a(b(c(d(func() { adoptOne() })))))
	mux.Handle("/four", a(b(c(func() { adoptOne() }))))
}

func adoptOne() {}
`)
	var got []string
	for _, f := range ix.Files {
		for _, route := range f.Scan.Routes {
			id, how := ix.Handler(f, route)
			got = append(got, strings.TrimSpace(fmt.Sprintf("%s %s %s %s %s", f.Path, route.Method, route.Path, name(ix, id), how)))
		}
	}
	slices.Sort(got)
	for i, s := range ix.Symbols[1:] {
		if s.Line == ix.Symbols[i].Line && s.File == ix.Symbols[i].File {
			t.Errorf("two symbols: %s and %s", ix.Symbols[i].Name, s.Name)
		}
	}
	compare(t, "handlers", got, `
		a.go ANY /four ANY /four exact
		a.go ANY /one ANY /one exact
		a.go ANY /three (file) 
		a.go ANY /two ANY /two exact
		a.go POST /adopt POST /adopt exact
		a.js DELETE /two DELETE /two exact
		a.js GET /three adopt exact
		a.js POST /adopt adopt exact
		a.js PUT /one PUT /one exact
		a.js PUT /three PUT /three exact`)
}
