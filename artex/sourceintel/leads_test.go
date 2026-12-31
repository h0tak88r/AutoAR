package sourceintel

import (
	"encoding/json"
	"fmt"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

func extractFiles(t *testing.T, files map[string]string) *Surface {
	t.Helper()
	root := t.TempDir()
	for name, content := range files {
		writeFixture(t, root, name, content)
	}
	s, err := ExtractDir(root, ExtractOptions{})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// leadLines writes each lead on one line: kind method route (parameter) file:line.
func leadLines(s *Surface) []string {
	var out []string
	for _, l := range s.Leads() {
		line := fmt.Sprintf("%s %s %s (%s) %s:%d", l.Kind, l.Method, l.Path, l.Param, l.File, l.Line)
		if l.Router != "" {
			line += " under " + l.Router
		}
		if l.Unsure {
			line += " unsure"
		}
		out = append(out, line)
	}
	return out
}

func checkLeads(t *testing.T, s *Surface, want ...string) {
	t.Helper()
	got := leadLines(s)
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("leads:\n  %s\nwant:\n  %s", strings.Join(got, "\n  "), strings.Join(want, "\n  "))
	}
}

func TestLeadsOfEachFramework(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		files map[string]string
		want  []string
	}{
		"flask": {map[string]string{"app.py": `from flask import request
@app.route("/orders/<int:order_id>")
def order(order_id):
    db.execute("SELECT * FROM orders WHERE id = %s" % order_id)

@app.route("/search")
def search():
    """Search.

    Text with def fake(): in it.
    """
    q = request.args.get("q", "")
    try:
        db.execute(f"SELECT * FROM items WHERE name LIKE '%{q}%'")
    except Exception:
        pass

@app.route("/ping", methods=["POST"])
@login_required
def ping():
    data = request.get_json()
    host = data["host"]
    os.system("ping -c1 " + host)

@app.route("/report")
def report():
    os.system("make report")

def helper(x):
    os.system(x)
`}, []string{
			"sqli GET /orders/<int:order_id> (order_id) app.py:4", "sqli GET /search (q) app.py:14",
			"rce POST /ping (host) app.py:23", "rce GET /report () app.py:27",
		}},
		"fastapi": {map[string]string{"api/main.py": `
@router.post("/items/{item_id}/export")
async def export_item(
    item_id: int,
    item: Item,
    fmt: str = "csv",
    user=Depends(current_user),
):
    subprocess.run(f"export {item.name}", shell=True)
    requests.get(user)

@router.get("/items/{item_id}/file")
async def item_file(item_id: int, path: str):
    return send_file(path)
`}, []string{
			"rce POST /items/{item_id}/export (name) api/main.py:9", "ssrf POST /items/{item_id}/export () api/main.py:10",
			"path_traversal GET /items/{item_id}/file (path) api/main.py:14",
		}},
		"django, with the views in another file": {map[string]string{"shop/urls.py": `
urlpatterns = [
    path("orders/<int:pk>/", views.order_detail),
    path("reports/", views.ReportView.as_view()),
]
`, "shop/views.py": `
def order_detail(request, pk):
    cursor.execute("SELECT * FROM t WHERE id = %s" % pk)

class ReportView(View):
    def get(self, request):
        return render_template_string(request.GET["name"])

    def post(self, request):
        cmd = request.POST.get("cmd")
        os.system(cmd)
`}, []string{
			"sqli ANY /orders/<int:pk>/ (pk) shop/views.py:3",
			"ssti GET /reports/ (name) shop/views.py:7", "rce POST /reports/ (cmd) shop/views.py:11",
		}},
		"express": {map[string]string{"server.js": `
app.get("/users/:id", (req, res) => { res.send("}"); db.query("SELECT * FROM users WHERE id = " + req.params.id); });
app.post("/ping", auth, function (req, res) {
  const { host: target, count = 1 } = req.body;
  if (target) {
    exec("ping " + target);
  }
});
app.get("/proxy", wrap(async (req, res) => {
  const r = await fetch(req.query.url);
}));
app.get("/items", list);
function list(req, res) {
  db.query("SELECT * FROM items ORDER BY " + req.query["sort"]);
}
app.get("/files/:name", ctl.show.bind(ctl));
class Files {
  async show(req, res) {
    exec(` + "`cat ${req.params.name}`" + `);
  }
}
app.delete("/x", h.del);
const h = {
  del: async (req, res) => {
    eval(req.body.x);
  },
};
`}, []string{
			"sqli GET /users/:id (id) server.js:2", "rce POST /ping (host) server.js:6", "ssrf GET /proxy (url) server.js:10",
			"sqli GET /items (sort) server.js:14", "rce GET /files/:name (name) server.js:19", "rce DELETE /x (x) server.js:25",
		}},
		"express, with routers and controllers": {map[string]string{"routes/orders.js": `
router.get("/:id", auth, orders.getOne);
router.post("/", auth, orders.create);
`, "routes/users/index.js": `
router.get("/:id", users.getOne);
`, "controllers/orders.controller.js": `
exports.getOne = async (req, res) => {
  const id = req.params.id;
  await db.query("SELECT * FROM orders WHERE id = " + id);
};
exports.create = async (req, res) => {
  cp.execSync("notify " + req.body.note);
};
`, "controllers/users.js": `
exports.getOne = async (req, res) => {
  await db.query("SELECT * FROM users WHERE id = " + req.params.id);
};
`}, []string{
			"sqli GET /:id (id) controllers/orders.controller.js:4 under orders",
			"rce POST / (note) controllers/orders.controller.js:7 under orders",
			"sqli GET /:id (id) controllers/users.js:3 under users",
		}},
		"next": {map[string]string{"app/api/files/[name]/route.ts": `
export async function GET(req: Request, { params }) {
  const { searchParams } = new URL(req.url);
  const dir = searchParams.get("dir");
  exec("ls " + dir);
}
export async function POST(req: Request) {
  const body = await req.json();
  exec("touch " + body.name);
}
`}, []string{"rce GET /api/files/[name] (dir) app/api/files/[name]/route.ts:5", "rce POST /api/files/[name] (name) app/api/files/[name]/route.ts:9"}},
		"spring": {map[string]string{"src/UserController.java": `
@RequestMapping("/api/v1")
public class UserController {
    @GetMapping("/users/{userId}")
    public User getUser(@PathVariable String userId) throws Exception {
        stmt.executeQuery("SELECT * FROM users WHERE id=" + userId);
    }

    @PostMapping("/ping")
    public void ping(@RequestBody PingRequest body) {
        Runtime.getRuntime().exec("ping " + body.getHost());
    }

    @GetMapping("/fetch")
    public String fetch(@RequestParam("u") String target)
    {
        return new URL(target).openStream().toString();
    }
}
`}, []string{
			"sqli GET /api/v1/users/{userId} (userId) src/UserController.java:6",
			"rce POST /api/v1/ping (host) src/UserController.java:11", "ssrf GET /api/v1/fetch (u) src/UserController.java:17",
		}},
		"laravel": {map[string]string{"routes/api.php": `<?php
Route::get('/orders/{id}', [\App\Http\Controllers\OrderController::class, 'show']);
Route::post('/import', 'ImportController@show');
`, "app/Http/Controllers/OrderController.php": `<?php
class OrderController extends Controller
{
    public function show(
        Request $request,
        ?int $id = null
    ) {
        return DB::select("SELECT * FROM orders WHERE id = " . $id);
    }
    private function load($file) { return include($file); }
}
`, "app/Http/Controllers/ImportController.php": `<?php
class ImportController extends Controller
{
    public function show(Request $request)
    {
        $data = $request->input('payload');
        return unserialize($data);
    }
}
`}, []string{
			"sqli GET /orders/{id} (id) app/Http/Controllers/OrderController.php:8",
			"deserialization POST /import (payload) app/Http/Controllers/ImportController.php:7",
		}},
		"php pages": {map[string]string{"shop/public/item.php": `<?php
$id = $_GET['id'];
mysqli_query($db, "SELECT * FROM items WHERE id = $id");
include($_GET['page']);
include("header.php");
`, "old/item.php": `<?php
$q = $_REQUEST;
shell_exec($q['cmd']);
`, "lib/util.php": `<?php
function run($c) { shell_exec($c); }
`}, []string{
			"sqli ANY /item.php (id) shop/public/item.php:3", "path_traversal ANY /item.php (page) shop/public/item.php:4",
			"rce ANY /old/item.php (cmd) old/item.php:3",
		}},
		"go": {map[string]string{"main.go": `package main

func (s *Server) routes() {
	mux.HandleFunc("GET /users/{id}", s.user)
	r.GET("/files/:name", auth, readFile)
	r.Get("/reports/{id}", s.report())
	r.Post("/run", s.auth(s.run))
	mux.HandleFunc("/inline", func(w http.ResponseWriter, r *http.Request) {
		cmd := r.FormValue("cmd")
		exec.Command("sh", "-c", cmd).Run()
	})
}

func (s *Server) user(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	s.db.Query(fmt.Sprintf("SELECT * FROM users WHERE id = '%s'", id))
}

func readFile(c *gin.Context) {
	os.ReadFile(filepath.Join("/srv", c.Param("name")))
}

func (s *Server) report() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		http.Redirect(w, r, q.Get("next"), 302)
	}
}

func (s *Server) run(w http.ResponseWriter, r *http.Request) {
	json.NewDecoder(r.Body).Decode(&in)
	exec.Command("sh", "-c", in.Cmd).Run()
}
`}, []string{
			"sqli GET /users/{id} (id) main.go:16", "path_traversal GET /files/:name (name) main.go:20",
			"open_redirect GET /reports/{id} (next) main.go:26", "rce POST /run (Cmd) main.go:32", "rce ANY /inline (cmd) main.go:10",
		}},
		"handlers behind a middleware call, and before other arguments": {map[string]string{"router.go": `package main

func routes(r *gin.Engine, h *Jobs) {
	r.POST("/run", middleware.Auth(), run)
	r.POST("/exec", AuthRequired("admin", 1), h.Exec) // a, b
	r.Get("/list", func(w http.ResponseWriter, r *http.Request) { exec.Command(r.FormValue("dir"), "a") })
}

func run(c *gin.Context) {
	exec.Command("sh", "-c", c.PostForm("cmd"))
}

func (h *Jobs) Exec(c *gin.Context) {
	exec.Command("sh", "-c", c.PostForm("job"))
}
`, "server.js": `
app.get("/ping", (req, res) => exec("ping " + req.query.host, cb));
app.get("/pong", wrap(function (req, res) { exec("pong " + req.query.host, cb) }, opts))
`, "routes/web.php": `<?php
Route::get('/orders/{id}', 'OrderController@show')->middleware(['auth', 'verified']);
Route::get('/run', function ($a, $b) { return trim(shell_exec($_GET['c']), $a); });
Route::get('/x', 'OrderController@list');
`, "OrderController.php": `<?php
class OrderController extends Controller {
    public function show($id) {
        return DB::select("SELECT * FROM orders WHERE id = " . $id);
    }
}
`}, []string{
			"rce POST /run (cmd) router.go:10", "rce POST /exec (job) router.go:14", "rce GET /list (dir) router.go:6",
			"rce GET /ping (host) server.js:2", "rce GET /pong (host) server.js:3",
			"sqli GET /orders/{id} (id) OrderController.php:4", "rce GET /run (c) routes/web.php:3",
		}},
		"a signature of many lines": {map[string]string{"XController.java": `
public class XController {
    @PostMapping("/run")
    public String run(
        @RequestParam(defaultValue = "}") String a,
        @Valid(groups = {A.class}) @RequestParam String b,
        @RequestParam String host
    ) {
        Runtime.getRuntime().exec("ping " + host);
    }
}
`, "app/RunController.php": `<?php
class RunController extends Controller {
    public function run(
        Request $request,
        A $a,
        B $b,
        C $c,
        ?int $d = null
    ) {
        shell_exec($request->input('cmd') . $d);
    }
}
`, "routes/web.php": `<?php
Route::post('/php', 'RunController@run');
`}, []string{"rce POST /run (host) XController.java:9", "rce POST /php (cmd) app/RunController.php:10"}},
		"methods without a modifier, and on the line of their annotation": {map[string]string{"X.java": `
class X {
    @GetMapping("/a")
    String a(@RequestParam String p) {
        Runtime.getRuntime().exec(p);
    }
    @GetMapping("/b")
    public String b(@RequestParam String q) {
        Runtime.getRuntime().exec(q);
    }
    @GetMapping("/c") public String c() { return "c"; }
    @GetMapping("/d") public String d(@RequestParam String r) { return Runtime.getRuntime().exec(r); }
    public String e(String r) { return Runtime.getRuntime().exec(r); }
}
`}, []string{"rce GET /a (p) X.java:5", "rce GET /b (q) X.java:9", "rce GET /d (r) X.java:12"}},
		"an inline handler of a long path": {map[string]string{"server.js": `
app.get("/a", list);
app.post("/api/v1/organizations/:organizationId/projects/:projectId/environments/:environmentId/run", (req, res) => {
  exec(req.body.cmd);
});
`}, []string{"rce POST /api/v1/organizations/:organizationId/projects/:projectId/environments/:environmentId/run (cmd) server.js:4"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			checkLeads(t, extractFiles(t, tc.files), tc.want...)
		})
	}
}

// The parameter of a lead is one that the request has.
func TestLeadParameters(t *testing.T) {
	t.Parallel()
	flask := func(body string) map[string]string {
		return map[string]string{"app.py": "@app.route('/a/<id>', methods=['GET', 'POST'])\ndef a(id):\n" + body}
	}
	express := func(body string) map[string]string {
		return map[string]string{"app.js": "app.all('/a/:id', (req, res) => {\n" + body + "});\n"}
	}
	for name, tc := range map[string]struct {
		files map[string]string
		want  string
	}{
		"arguments that hold no input": {map[string]string{"api.py": `
@app.get("/a")
def a(session: SessionDep, db: orm.AsyncSession, req: Request, jobs: BackgroundTasks, name: str):
    session.execute(f"SELECT * FROM t WHERE {db} {req} {jobs} name = '{name}'")
`}, "sqli GET /a (name) api.py:4"},
		"a call on the body": {map[string]string{"api.py": `
@app.post("/a")
def a(item: Item, name: str):
    os.system(item.check() + name)
`}, "rce POST /a (name) api.py:4"},
		"a call on the body alone":    {express("  exec(req.body.toString());\n"), "rce ANY /a/:id () app.js:2"},
		"a call on the body, a field": {express("  exec(req.body.trim() + req.query.q.trim());\n"), "rce ANY /a/:id (q) app.js:2"},
		"a Laravel request": {map[string]string{"C.php": "<?php\nRoute::get('/a', 'AController@a');\nclass AController {\n  function a(StoreRequest $req, $id) {\n    system($req->cmd() . $id);\n  }\n}\n"},
			"rce GET /a (id) C.php:5"},

		"a path parameter":                    {flask("    os.system(id)\n"), "rce GET,POST /a/<id> (id) app.py:3"},
		"it gets another value":               {flask("    id = session['uid']\n    os.system(id)\n"), "rce GET,POST /a/<id> () app.py:4"},
		"it is read again":                    {flask("    id = int(id)\n    id += 1\n    os.system(id)\n"), "rce GET,POST /a/<id> (id) app.py:5"},
		"another value, in a function inside": {flask("    x = request.args['x']\n    def b():\n        x = 1\n    os.system(x)\n"), "rce GET,POST /a/<id> () app.py:6"},
		"the default of an argument": {map[string]string{"api.py": "@app.get('/a')\ndef a(\n    q: str = '',\n    n: int = 1,\n):\n    os.system(q)\n"},
			"rce GET /a (q) api.py:6"},
		"no variable of the framework": {express("  const id = crypto.randomUUID();\n  exec('mkdir ' + id);\n"), "rce ANY /a/:id () app.js:3"},
		"nor in a function inside":     {express("  list((id) => exec(id));\n"), "rce ANY /a/:id () app.js:2"},
		"a value joined in PHP":        {map[string]string{"a.php": "<?php\n$q = $_GET['q'];\n$q .= 'x';\nsystem($q);\n"}, "rce ANY /a.php (q) a.php:4"},
		"another value in PHP":         {map[string]string{"a.php": "<?php\n$q = $_GET['q'];\n$q = 'x';\nsystem($q);\n"}, ""},
		"a default in PHP":             {map[string]string{"a.php": "<?php\n$q = $_GET['q'];\nif ($q == '') {\n  $q = 'x';\n}\nsystem($q);\n"}, "rce ANY /a.php (q) a.php:6"},
		"a default in the other branch": {map[string]string{"a.php": "<?php\nif (isset($_GET['q'])) {\n  $q = $_GET['q'];\n} else {\n  $q = 'x';\n}\nsystem($q);\n"},
			"rce ANY /a.php (q) a.php:7"},
		"a default in a function": {express("  let x = req.query.x;\n  if (!x) {\n    x = 'y';\n  }\n  exec(x);\n"), "rce ANY /a/:id (x) app.js:6"},
		"a default in Python": {flask("    # Runs x.\n\n    x = request.args.get('x')\n    if not x:\n        x = 'y'\n    os.system(x)\n"),
			"rce GET,POST /a/<id> (x) app.py:8"},
		"another value after a branch in Python": {flask("    if id:\n        log(id)\n    id = 1\n    os.system(id)\n"), "rce GET,POST /a/<id> () app.py:6"},
		"a named argument is no value":           {flask("    x = request.args['x']\n    log(\n        x='y',\n    )\n    os.system(x)\n"), "rce GET,POST /a/<id> (x) app.py:7"},
		"another value in Go": {map[string]string{"main.go": "func a(w http.ResponseWriter, r *http.Request) {\n\tq := r.FormValue(\"q\")\n\tq = \"ls\"\n\texec.Command(q)\n}\nr.GET(\"/a\", a)\n"},
			"rce GET /a () main.go:4"},

		"the body takes POST":            {flask("    os.system(request.form['x'])\n"), "rce POST /a/<id> (x) app.py:3"},
		"the same through a variable":    {flask("    data = request.get_json()\n    x = data['x']\n    os.system(x)\n"), "rce POST /a/<id> (x) app.py:5"},
		"either place":                   {flask("    os.system(request.values['x'])\n"), "rce GET,POST /a/<id> (x) app.py:3"},
		"a route without POST":           {map[string]string{"app.py": "@app.get('/a')\ndef a():\n    os.system(request.form['x'])\n"}, "rce GET /a (x) app.py:3"},
		"any method, a field":            {express("  exec(req.body.x);\n"), "rce POST /a/:id (x) app.js:2"},
		"any method, unpacked":           {express("  const { x } = req.body;\n  exec(x);\n"), "rce POST /a/:id (x) app.js:3"},
		"any method, unpacked from GET":  {express("  const { x } = req.query;\n  exec(x);\n"), "rce ANY /a/:id (x) app.js:3"},
		"a PHP page":                     {map[string]string{"a.php": "<?php\n$q = $_POST['q'];\nsystem($q);\n"}, "rce POST /a.php (q) a.php:3"},
		"a PHP page that reads a cookie": {map[string]string{"a.php": "<?php\nsystem($_COOKIE['q']);\n"}, "rce ANY /a.php (q) a.php:2"},
		"a PHP page that reads either":   {map[string]string{"a.php": "<?php\nsystem($_GET['q']);\nsystem($_POST['q']);\n"}, "rce ANY /a.php (q) a.php:2"},
		"any method in Go": {map[string]string{"main.go": "http.HandleFunc(\"/a\", a)\nfunc a(w http.ResponseWriter, r *http.Request) {\n\tjson.NewDecoder(r.Body).Decode(&in)\n\texec.Command(in.X)\n}\n"},
			"rce POST /a (X) main.go:4"},
		"any method in Java": {map[string]string{"A.java": "@RequestMapping(\"/a\")\npublic void a(@RequestBody Job job) {\n  Runtime.getRuntime().exec(job.getCmd());\n}\n"},
			"rce POST /a (cmd) A.java:3"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var want []string
			if tc.want != "" {
				want = []string{tc.want}
			}
			checkLeads(t, extractFiles(t, tc.files), want...)
		})
	}
}

// Text about a dangerous call, or about a route, is no code.
func TestLeadsSkipComments(t *testing.T) {
	t.Parallel()
	s := extractFiles(t, map[string]string{
		"app.py": `
@app.get("/doc")
def doc():
    """Never call os.system(request.args["a"]).

    os.system(request.args["b"])
    @app.get("/example")
    def example(): pass
    """
    x = 1  # os.system(request.args["c"])
    y = """
    os.system(request.args["d"])
    """
    os.system("""echo # """ + request.args["e"])  # """ not request.args["f"]

@app.get("/next")
def next():
    'it' "'''" "#"
    os.system(request.args["g"])
`,
		"server.js": `
/* app.get("/old", (req, res) => {
  exec(req.query.a);
}); */
app.get("/new", (req, res) => {
  res.send("x"); // exec(req.query.b) ?> exec(req.query.b)
  exec("curl https://" + req.query.c); /* exec(req.query.d) */ fetch(req.query.e);
  const glob = "src/**/*.js", re = /https?:\/\//, t = ` + "`" + `
    src/* // ` + "`" + `; exec(req.query.f);
  exec(req.query.g.replace(/[/*?]/g, "").replace(/[^/*]/g, ""));
  exec(req.query.h);
});
`,
		"p.php": `<?php
/*
system($_GET['a']);
*/
$f = #[Pure] fn() => 1; /**/ system($_GET['b']);
echo 1; # system($_GET['c']);
?> <p>http://localhost</p> <?php system($_GET['d']); ?>
<td>it&#39;s /* <?php system($_GET['e']); ?>
<?php // list ?> <?php system($_GET['f']); ?>
C:\<?php /* system($_GET['g']); */ ?>
`,
		"q.php":   "<p>a /* b</p> <?php system($_GET['h']); ?>\n",
		"main.go": "package a\n\nfunc routes() {\n\tr.GET(\"/go\", run)\n}\n\nfunc run() {\n\ta := `C:\\` // exec.Command(a)\n\texec.Command(a)\n}\n",
	})
	checkLeads(t, s,
		"rce GET /doc (e) app.py:14", "rce GET /next (g) app.py:19",
		"rce GET /new (c) server.js:7", "ssrf GET /new (c) server.js:7", "rce GET /new (f) server.js:9", "rce GET /new (g) server.js:10", "rce GET /new (h) server.js:11",
		"rce ANY /p.php (b) p.php:5", "rce ANY /p.php (d) p.php:7", "rce ANY /p.php (e) p.php:8", "rce ANY /p.php (f) p.php:9", "rce ANY /q.php (h) q.php:1", "rce GET /go () main.go:9")
	if got := s.Paths(func(string) bool { return true }); slices.Contains(got, "/old") || slices.Contains(got, "/example") {
		t.Errorf("paths = %v", got)
	}
	if len(s.Sinks) != 23 {
		t.Errorf("%d sinks, want the ones in comments too", len(s.Sinks))
	}
}

// What cannot be tied to a route, or is not the application's own code, gives none.
func TestLeadsInDoubt(t *testing.T) {
	t.Parallel()
	const router = `router.get("/users", %s);
router.get("/orders", %s);
`
	list := func(table string) string {
		return "exports.list = (req, res) => {\n  db.query(\"SELECT * FROM " + table + " ORDER BY \" + req.query.sort);\n};\n"
	}
	for name, tc := range map[string]struct {
		files map[string]string
		want  []string
	}{
		"two functions of one name": {map[string]string{
			"routes/all.js": fmt.Sprintf(router, "u.list", "o.list"), "lib/users.js": list("users"), "lib/orders.js": list("orders"),
		}, nil},
		"the same, told apart by the object in front": {map[string]string{
			"routes/all.js": fmt.Sprintf(router, "users.list", "ordersController.list"), "lib/users.js": list("users"), "lib/orders_controller.js": list("orders"),
		}, []string{"sqli GET /users (sort) lib/users.js:2", "sqli GET /orders (sort) lib/orders_controller.js:2"}},
		"one function behind two routes": {map[string]string{"routes/all.js": fmt.Sprintf(router, "listAll", "listAll"),
			"lib/list.js": strings.ReplaceAll(list("users"), "exports.list", "exports.listAll")}, nil},
		"one function that the object in front names, behind two routes": {map[string]string{"routes/all.js": fmt.Sprintf(router, "users.list", "users.list"),
			"lib/users.js": list("users")}, []string{"sqli GET /users (sort) lib/users.js:2", "sqli GET /orders (sort) lib/users.js:2"}},
		"the same behind five routes": {map[string]string{"routes/all.js": `
router.get("/a", users.list);
router.get("/b", users.list);
router.get("/c", users.list);
router.post("/a", users.list);
router.get("/d", users.list);
`, "lib/users.js": list("users")}, []string{"sqli GET,POST /a (sort) lib/users.js:2", "sqli GET /b (sort) lib/users.js:2", "sqli GET /c (sort) lib/users.js:2"}},
		"one route and two functions of its name": {map[string]string{"routes/all.js": `router.get("/users", u.list);`, "lib/users.js": list("users"), "lib/orders.js": list("orders")}, nil},
		"a common name says nothing": {map[string]string{"routes/all.js": `router.get("/users", handler);`,
			"lib/users.js": strings.ReplaceAll(list("users"), "exports.list", "exports.handler")}, nil},
		"two classes of one file with a method of the same name": {map[string]string{"router.go": `package main

func routes() {
	r.GET("/users", users.List)
	r.GET("/orders", orders.List)
}

func (h *UserHandler) List(c *gin.Context) {
	exec.Command(c.Query("sort"))
}
`, "server.js": `
app.get("/a", carsController.list);
app.get("/b", bikesController.list);
class CarController {
  list(req, res) {
    exec(req.query.sort);
  }
}
`}, []string{"rce GET /users (sort) router.go:9", "rce GET /a (sort) server.js:6"}},
		"the same, with an object that says nothing": {map[string]string{"router.go": `package main

func routes() {
	r.GET("/users", h.List)
	r.GET("/orders", o.List)
}

func (h *UserHandler) List(c *gin.Context) {
	exec.Command(c.Query("sort"))
}
`}, nil},
		"the same function behind two routes of its file": {map[string]string{"main.go": `package main

func routes() {
	r.GET("/run", h.Run)
	r.GET("/v1/run", h.Run)
}

func (h *Handler) Run(c *gin.Context) {
	exec.Command(c.Query("cmd"))
}
`}, []string{"rce GET /run (cmd) main.go:9", "rce GET /v1/run (cmd) main.go:9"}},
		"the class before the name of the file": {map[string]string{"users.go": `package main

func routes() {
	r.GET("/users", users.List)
	r.GET("/admin", admin.List)
}

func (h *AdminHandler) List(c *gin.Context) {
	exec.Command(c.Query("sort"))
}
`}, []string{"rce GET /admin (sort) users.go:9"}},
		"one function of the file behind two routes": {map[string]string{"server.js": `
app.get("/a", list);
app.get("/b", list);
app.get("/c", orders.list);
function list(req, res) {
  exec(req.query.sort);
}
`}, []string{"rce GET /a (sort) server.js:6", "rce GET /b (sort) server.js:6"}},
		"the function under the decorator is the handler": {map[string]string{"app.py": `
class Job:
    def start(self, cmd):
        os.system(cmd)

@app.route("/start")
def start():
    return "ok"

@app.route("/stop")
@app.route("/end")
def stop(cmd):
    os.system(cmd)
`}, []string{"rce GET /stop (cmd) app.py:13", "rce GET /end (cmd) app.py:13"}},
		"the method under the annotation is the handler": {map[string]string{"C.java": `
@RequestMapping("/a")
class A {
    @GetMapping("/list")
    public String list(@RequestParam String p) {
        Runtime.getRuntime().exec(p);
    }
}
@RequestMapping("/b")
class B {
    @GetMapping("/list")
    public String list(@RequestParam String p) {
        return p;
    }
}
`}, []string{"rce GET /a/list (p) C.java:6"}},
		"a function of the same name in a file that nothing names": {map[string]string{"routes/all.js": fmt.Sprintf(router, "users.make", "x"),
			"controllers/users.js": "exports.make = (req, res) => {};\n", "lib/archive.js": strings.ReplaceAll(list("users"), "exports.list", "exports.make")},
			[]string{"sqli GET /users (sort) lib/archive.js:2 unsure"}},
		"code of the browser": {map[string]string{"src/api.js": `
export const load = async () => { const r = await fetch("/api/x"); eval(r.code); };
api.get("/client").then((r) => {
  fetch(r.next);
});
`}, nil},
		"tests, secrets and other people's code": {map[string]string{
			"test_app.py":         "@app.get('/a')\ndef a():\n    os.system(request.args['x'])\n",
			"third_party/util.js": "app.get('/b', (req, res) => { exec(req.query.x); });\n",
			"tests/a.php":         "<?php\nsystem($_GET['x']);\n",
			"app.py":              "KEY = 'AKIA" + "IOSFODNN7EXAMPLE'\n@app.get('/c')\ndef c():\n    pass\n",
		}, []string{}},
		"a file with one route": {map[string]string{"app.py": "@app.get('/a')\ndef a():\n    return run(1)\n\ndef run(x):\n    os.system(x)\n"},
			[]string{"rce GET /a () app.py:6 unsure"}},
		"a file with two routes": {map[string]string{"app.py": "@app.get('/a')\ndef a():\n    return run(1)\n\n@app.get('/b')\ndef b():\n    pass\n\ndef run(x):\n    os.system(x)\n\nos.system('x')\n"}, nil},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			checkLeads(t, extractFiles(t, tc.files), tc.want...)
		})
	}
}

func TestLeadOfAMissingGuard(t *testing.T) {
	t.Parallel()
	route := func(method, path, guard string) string {
		return fmt.Sprintf("@app.%s(%q)\n%sdef f%d(id): pass\n\n", method, path, guard, len(path))
	}
	const login = "@login_required\n"
	users := route("get", "/users/{id}", login) + route("put", "/users/{id}", login)
	for name, tc := range map[string]struct {
		code string
		want []string
	}{
		"one of three":                  {users + route("delete", "/users/{id}", ""), []string{"missing_guard DELETE /users/{id} () app.py:9"}},
		"public ones do not count":      {users + route("post", "/login", "") + route("get", "/health", "") + route("get", "/admin/stats", ""), []string{"missing_guard GET /admin/stats () app.py:15"}},
		"as many without as with":       {users + route("delete", "/users/{id}", "") + route("get", "/admin/stats", ""), nil},
		"one guarded route is no habit": {route("get", "/users/{id}", login) + route("delete", "/x", ""), nil},
		"nothing worth a guard":         {users + route("get", "/about", ""), nil},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			checkLeads(t, extractFiles(t, map[string]string{"app.py": tc.code}), tc.want...)
		})
	}
}

// A file of a target can be made to break or to stall the reader.
func TestLeadsOfHostileSource(t *testing.T) {
	const deep = 2 * maxBlockDepth
	open := func(line string) string { return strings.Repeat("  "+line+"\n", deep) }
	python := ""
	for i := range deep {
		python += strings.Repeat(" ", i) + "def f(request, a):\n"
	}
	for name, files := range map[string]map[string]string{
		"nested functions": {
			"a.py":   python + strings.Repeat(" ", deep) + "os.system(a)\n",
			"a.php":  "<?php\nclass AController {\n" + open("function f($a) {") + "system($a);\n",
			"a.js":   open("function f(a) {") + "exec(req.query.a);\n",
			"a.go":   open("func f(a string) {") + "exec.Command(a)\n",
			"A.java": open("public void f(@RequestParam String a) {") + "Runtime.getRuntime().exec(a);\n",
		},
		"a line of empty strings": {"a.py": "os.system(x)\nx = " + strings.Repeat(`""`, 200_000)},
		"a line of many routes":   {"a.py": "@a..route('/x', methods=[" + strings.Repeat("a,", 16_000) + "])\n"},
	} {
		start := time.Now()
		s := extractFiles(t, files)
		s.Leads()
		if s.Stats.FilesScanned != len(files) {
			t.Errorf("%s: stats = %+v", name, s.Stats)
		}
		if took := time.Since(start); took > 8*time.Second {
			t.Errorf("%s: took %v", name, took)
		}
	}
	lines := strings.Split(strings.Repeat("@app.get('/a')\n", 1000), "\n")
	for _, ctx := range []string{pythonRouteAuthContext(lines, 900), javaRouteAuthContext(lines, 900)} {
		if n := strings.Count(ctx, "\n"); n > 20 {
			t.Errorf("%d lines are read around a route", n)
		}
	}
	allocated := func(routes, calls int) uint64 {
		src := "@a..route('/x', methods=[" + strings.Repeat("a,", routes) + "])\n" + strings.Repeat("os.system(x)\n", calls)
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		scanSourceFile("python", "a.py", src, 200)
		runtime.ReadMemStats(&after)
		return after.TotalAlloc - before.TotalAlloc
	}
	if both, apart := allocated(8000, 2000), allocated(8000, 1)+allocated(1, 2000); both > 2*apart {
		t.Errorf("8000 routes and 2000 calls take %d bytes in one file and %d in two", both, apart)
	}
	f := &flowReader{}
	for range deep {
		f.push(&codeBlock{})
	}
	if len(f.stack) != maxBlockDepth {
		t.Errorf("%d nested blocks are followed", len(f.stack))
	}
}

// Of two routes that become one lead, the login hint of both counts.
func TestLeadOfTwoMethods(t *testing.T) {
	t.Parallel()
	route := func(method, guard, body string) string {
		return fmt.Sprintf("@app.%s('/x/{id}')\n%sdef %s(id):\n    %s\n\n", method, guard, method, body)
	}
	const login, public = "@login_required\n", "@allow_anonymous\n"
	for name, tc := range map[string]struct {
		guards [2]string
		hint   string
	}{
		"alike":  {[2]string{login, login}, AuthHintProtected},
		"unlike": {[2]string{public, login}, AuthHintUnknown},
	} {
		leads := extractFiles(t, map[string]string{"a.py": route("get", tc.guards[0], "os.system(id)") + route("delete", tc.guards[1], "os.system(id)")}).Leads()
		if len(leads) != 1 || leads[0].Method != "DELETE,GET" || leads[0].AuthHint != tc.hint {
			t.Errorf("%s: leads = %+v, want one with the hint %s", name, leads, tc.hint)
		}
	}

	files := map[string]string{}
	for i, method := range []string{"get", "post", "get"} {
		pad := strings.Repeat("\n", 9*i)
		files[string(rune('a'+i))+".py"] = pad + route("put", login, "pass") + route("patch", login, "pass") + route(method, "", "pass")
	}
	s := extractFiles(t, files)
	want := leadLines(s)
	if len(want) != 1 {
		t.Fatalf("leads = %q", want)
	}
	for range 100 {
		if got := leadLines(s); !slices.Equal(got, want) {
			t.Fatalf("leads = %q, before %q", got, want)
		}
	}
}

// A document tells the handlers of its routes by name only.
func TestLeadsOfADocument(t *testing.T) {
	t.Parallel()
	long := "/api/" + strings.Repeat("long/", 20) + ":id"
	raw, err := json.Marshal(extractFiles(t, map[string]string{
		"app.py":    "@app.get('/a')\ndef a(x):\n    os.system(x)\n\n@app.get('/b')\ndef b(): pass\n",
		"server.js": "app.get('/c', list);\napp.post('" + long + "', (req, res) => {\n  exec(req.query.x);\n});\n",
	}))
	if err != nil {
		t.Fatal(err)
	}
	s, err := ParseSurfaceJSON(raw)
	if err != nil {
		t.Fatal(err)
	}
	checkLeads(t, s, "rce GET /a (x) app.py:3", "rce POST "+long+" (x) server.js:3")
}

// Documents written before sinks had a function, or by the script of the skill, name
// none: the route right above stands in for it.
func TestLeadsOfADocumentWithoutFunctions(t *testing.T) {
	t.Parallel()
	doc := func(sink string) *Surface {
		t.Helper()
		s, err := ParseSurfaceJSON([]byte(`{"schema":"` + SchemaVersion + `","repo_name":"r","languages":["python"],"routes":[
			{"method":"GET","path":"/a","file":"app.py","line":3,"handler":"a","auth_hint":"unknown"},
			{"method":"POST","path":"/b","file":"app.py","line":10,"handler":"b","auth_hint":"protected"},
			{"method":"GET","path":"/c","file":"urls.js","line":3,"handler":"c","auth_hint":"unknown"},
			{"method":"GET","path":"/d","file":"urls.js","line":5,"handler":"d","auth_hint":"unknown"}],
			"sinks":[` + sink + `]}`))
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	checkLeads(t, doc(`{"kind":"rce","file":"app.py","line":12},{"kind":"rce","file":"app.py","line":1},{"kind":"rce","file":"urls.js","line":9,"snippet":"exec(x)"},{"kind":"rce","file":"tests/app.py","line":12}`),
		"rce POST /b () app.py:12 unsure")
	checkLeads(t, doc(`{"kind":"rce","file":"app.py","line":5,"function":"b","param":"x"},{"kind":"sqli","file":"app.py","line":5}`),
		"rce POST /b (x) app.py:5")
}

func TestSurfacePaths(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		files map[string]string
		want  []string
	}{
		"routes": {map[string]string{
			"routes/orders.js": "router.get('/:id', a);\nrouter.get('/all', b);\nrouter.put('/:id', c);\n",
			"test/x.js":        "router.get('/test', a);\n",
		}, []string{"/all", "/orders/:id"}},
		"scripts": {map[string]string{"www/index.php": "<?php\n", "admin/users.php": "<?php\n", "tests/a.php": "<?php\n", "tool.py": "a = 1\n"},
			[]string{"/admin/users.php", "/index.php"}},
		"the application itself": {map[string]string{
			"shop/app.py": "@app.route('/')\ndef a(): pass\n", "cmd/shop/main.go": "http.HandleFunc(\"/{b}\", b)\nr.GET(\"/:c\", c)\n",
			"shop/web.js": "app.get('/:d', d);\n", "shop/urls.py": "path('<int:e>', views.e)\npath('admin/', admin.site.urls)\n",
			"blog/urls.py": "path('<int:f>', views.f)\npath('x/', include('x.urls'))\n", "HomeController.java": "@GetMapping(\"/{g}\")\npublic String g() {}\n",
		}, []string{"/", "/:c", "/:d", "/<int:e>", "/<int:f>", "/admin", "/x", "/{b}", "/{g}"}},
		"a router in a directory": {map[string]string{
			"orders/index.js": "router.get('/:id', a);\n", "carts/routes.py": "@router.get('/{id}')\ndef a(id): pass\n", "shops/urls.py": "path('<int:id>', views.a)\n",
		}, []string{"/carts/{id}", "/orders/:id", "/shops/<int:id>"}},
		"a framework": {map[string]string{"public/index.php": "<?php\n", "routes/web.php": "<?php\nRoute::get('/orders', 'OrderController@index');\n"},
			[]string{"/orders"}},
	} {
		if got := extractFiles(t, tc.files).Paths(func(string) bool { return true }); !slices.Equal(got, tc.want) {
			t.Errorf("%s: paths = %v, want %v", name, got, tc.want)
		}
	}
}

func TestLeadOrder(t *testing.T) {
	t.Parallel()
	want := []Lead{
		{Kind: SinkRCE, Param: "x", Path: "/z"},
		{Kind: SinkSQLi, Param: "x", Path: "/a"},
		{Kind: SinkSQLi, Param: "x", Path: "/b"},
		{Kind: SinkRCE, Path: "/a"},
		{Kind: SinkRCE, Param: "x", Path: "/a", Unsure: true},
		{Kind: SinkRCE, Path: "/a", Unsure: true},
		{Kind: LeadMissingGuard, Path: "/a"},
	}
	got := slices.Clone(want)
	slices.Reverse(got)
	slices.SortFunc(got, CompareLeads)
	if !slices.Equal(got, want) {
		t.Errorf("order = %+v", got)
	}
}

// Not each name on a line is the variable of that name.
func TestNamesOfVariables(t *testing.T) {
	for _, tc := range []struct{ lang, line, want string }{
		{"python", "run(id)", "id"}, {"python", "run(user.id)", ""}, {"python", `run(user["id"])`, ""}, {"python", "run(user['id'])", ""}, {"python", "run(1id)", "id"},
		{"python", `run(cfg["x-id"])`, ""}, {"python", `run(cfg.get("x-id"), id)`, "id"}, {"python", "run(cfg[id])", "id"}, {"javascript", "run(cfg['a.id'])", ""},
		{"php", "run($id);", "id"}, {"php", "run($user->id);", ""}, {"php", "run(row()->id);", ""}, {"php", "run($$id);", ""},
		{"ruby", "run(id)", "id"}, {"ruby", "run(:id)", ""}, {"ruby", "run(id: 1)", ""}, {"ruby", "run(user.id)", ""},
	} {
		f := &flowReader{lang: tc.lang, stack: []*codeBlock{{vars: map[string]input{"id": {name: "id"}}}}}
		plain := ""
		if tc.lang == "ruby" {
			plain = Mask(tc.lang, tc.line, true)
		}
		if got := f.param(tc.line, plain).name; got != tc.want {
			t.Errorf("%s: %s: %q, want %q", tc.lang, tc.line, got, tc.want)
		}
	}
}

// The function and the parameter travel with a surface but are no part of its hash:
// a source ingested before they existed is still the same source.
func TestSinkFunctionAndParam(t *testing.T) {
	t.Parallel()
	s := extractFiles(t, map[string]string{"app.py": "@app.get('/a')\ndef a():\n    os.system(request.args['x'])\n"})
	raw, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	back, err := ParseSurfaceJSON(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(back.Sinks) != 1 || back.Sinks[0].Function != "a" || back.Sinks[0].Param != "x" {
		t.Fatalf("sinks = %+v", back.Sinks)
	}
	hash := s.SurfaceHash()
	s.Sinks[0].Function, s.Sinks[0].Param = "", ""
	if s.SurfaceHash() != hash {
		t.Error("the hash of the surface changed")
	}

	secret := "AKIA" + "IOSFODNN7EXAMPLE"
	c := newBoundedSinkCollector(5, 100)
	at := SourceSink{Kind: SinkRCE, File: "a.py", Line: 1}
	for _, v := range [][2]string{{"", ""}, {"b", "y"}, {"a", "x"}, {"c", "a b"}} {
		at.Function, at.Param = v[0], v[1]
		c.add(at)
	}
	at.Line, at.Function, at.Param = 2, secret, secret
	c.add(at)
	got, _ := c.finalize()
	if len(got) != 2 || got[0].Function != "a" || got[0].Param != "x" {
		t.Errorf("sinks = %+v, want the first name in order", got)
	}
	if raw, _ := json.Marshal(got); strings.Contains(string(raw), secret) {
		t.Errorf("a key is shown: %s", raw)
	}
}
