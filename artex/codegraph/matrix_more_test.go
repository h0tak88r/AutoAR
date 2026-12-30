package codegraph

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/sourceintel"
)

// matrixGap is a project with a route that lacks what stands between the marks. want is
// what is reported then, nothing without the gap.
type matrixGap struct {
	name string
	want []string
	text string
}

var matrixGaps = []matrixGap{
	{"next files", []string{"POST /api/teams authentication 3/4 high"}, `
-- app/api/teams/route.ts --
import { withAuth } from "@/lib/auth";
export const GET = withAuth(async (req) => Response.json([]));
export const POST = @@withAuth(@@async (req) => Response.json([])@@)@@;
-- app/api/teams/[id]/route.ts --
import { auth } from "@/lib/auth";
export async function GET(req) {
  const session = await auth();
  if (!session) return new Response("no", { status: 401 });
  return Response.json(1);
}
export async function DELETE(req) {
  const session = await auth();
  if (!session) return new Response("no", { status: 401 });
  return Response.json(1);
}
-- pages/api/orders.ts --
import { withAuth } from "../../lib/auth";
async function handler(req, res) { res.json(1); }
export default withAuth(handler);
-- pages/api/users.js --
const { withAuth } = require("../../lib/auth");
async function handler(req, res) { res.json(1); }
module.exports = withAuth(handler);
-- pages/api/files.ts --
import { withAuth } from "../../lib/auth";
async function handler(req, res) { res.json(1); }
const secured = withAuth(handler);
export default secured;
`},
	{"check of the content type", []string{"DELETE /orders/{id} authentication 3/4 high"}, matrixGo(`func routes(r chi.Router) {
	r.Use(middleware.AllowContentType("application/json"), middleware.AllowContentEncoding("gzip"))
	r.Use(csrf.Protect(key))
	r.With(requireAuth).Get("/orders", a)
	r.With(requireAuth).Post("/orders", b)
	r.With(requireAuth).Get("/orders/{id}", c)
	r.With(requireAuth).Put("/orders/{id}", d)
	r.With(requireAuth).Post("/orders/{id}/pay", e)
	r@@.With(requireAuth)@@.Delete("/orders/{id}", f)
}`, "")},
	{"routes of a chain", []string{"DELETE /:id authentication 3/4 high"}, `
-- pens.js --
const router = express.Router();
router.route("/").get(requireAuth, list).post(requireAuth, create);
router
  .route("/:id")
  .get(requireAuth, show)
  .put(requireAuth, update)
  .delete(@@requireAuth, @@remove);
router.route("/:id/copy").all(requireAuth).post(copy);
function list(req, res) { res.json(1); }
function create(req, res) { res.json(1); }
function show(req, res) { res.json(1); }
function update(req, res) { res.json(1); }
function remove(req, res) { res.json(1); }
function copy(req, res) { res.json(1); }
module.exports = router;
`},
	{"check of a value", []string{"PUT /users/:id authentication 3/4 high"}, `
-- app.js --
const app = express();
app.get("/users", requireAuth, (req, res) => res.json(1));
app.post("/users", requireAuth, (req, res) => res.json(1));
app.get("/users/:id", requireAuth, (req, res) => res.json(1));
app.patch("/users/:id", requireAuth, (req, res) => res.json(1));
app.post("/users/:id/lock", requireAuth, (req, res) => res.json(1));
app.put("/users/:id", @@requireAuth, @@(req, res) => {
  if (!isValidRole(req.body.role)) return res.status(400).json({ error: "role" });
  if (!isValidHexToken(req.params.id)) return res.status(400).json({ error: "id" });
  res.json(1);
});
`},
	{"models of the answer", []string{"PUT /roles/{id} authentication 3/4 high"}, `
-- main.py --
from fastapi import FastAPI, Depends
app = FastAPI()

@app.get("/roles", response_model=list[Role], tags=["admin"], dependencies=[Depends(get_current_user)])
def list_roles(): return []

@app.post("/roles", response_model=Role, responses={403: Denied}, dependencies=[Depends(get_current_user)])
def create_role(body: AdminCreate): return 1

@app.get("/roles/{id}", response_model=Role)
def show_role(id: int, user=Depends(get_current_user)): return 1

@app.put("/roles/{id}", response_model=Role)
def update_role(id: int, body: AdminUpdate@@, user=Depends(get_current_user)@@): return 1

@app.delete("/roles/{id}", response_model=RolePublic)
def drop_role(id: int, user=Depends(get_current_user)): return 1

@app.post("/roles/{id}/copy", response_model=Role)
def copy_role(id: int, user=Depends(get_current_user)): return 1
`},
	{"types of the answer in C#", []string{"DELETE /api/roles/{id} authentication 3/4 high"}, `
-- RolesController.cs --
using Microsoft.AspNetCore.Mvc;

[ApiController]
[Route("api/roles")]
public class RolesController : ControllerBase
{
    [HttpGet, Authorize, ProducesResponseType(typeof(Role))]
    public IActionResult All() { return Ok(); }
    [HttpPost, Authorize, ProducesResponseType(typeof(Role))]
    public IActionResult Create([FromBody] AdminUser body) { return Ok(); }
    [HttpGet("{id}"), Authorize, ProducesResponseType(typeof(Role))]
    public IActionResult Show(int id) { return Ok(); }
    [HttpPut("{id}"), Authorize, ProducesResponseType(typeof(Role))]
    public IActionResult Update(int id, [FromBody] AdminUser body) { return Ok(); }
    [HttpDelete("{id}")@@, Authorize@@, ProducesResponseType(typeof(Role))]
    public IActionResult Drop(int id) { return Ok(); }
    [HttpPost("{id}/copy"), Authorize, ProducesResponseType(typeof(PublicRole))]
    public IActionResult Copy(int id) { return Ok(); }
}
`},
	{"role below the login of the class", []string{"DELETE /users/{id} authorization 3/4 high"}, `
-- src/main/java/a/UserController.java --
package a;

@RestController
@RequestMapping("/users")
@PreAuthorize("isAuthenticated()")
public class UserController {
    @GetMapping
    @PreAuthorize("hasRole('ADMIN')")
    public List<User> list() { return null; }
    @PostMapping
    @PreAuthorize("hasRole('ADMIN')")
    public User create(@RequestBody AdminUser body) { return null; }
    @GetMapping("/{id}")
    @PreAuthorize("hasRole('ADMIN')")
    public User show(@PathVariable long id) { return null; }
    @PutMapping("/{id}")
    @PreAuthorize("hasRole('ADMIN')")
    public User update(@PathVariable long id, @RequestBody AdminUser body) { return null; }
    @PatchMapping("/{id}")
    @PreAuthorize("hasRole('ADMIN')")
    public User patch(@PathVariable long id) { return null; }
    @DeleteMapping("/{id}")
    @@@PreAuthorize("hasRole('ADMIN')")@@
    public void delete(@PathVariable long id) { }
}
`},
	{"policy below the login of the class", []string{"DELETE /api/users/{id} authorization 3/4 high"}, `
-- UsersController.cs --
using Microsoft.AspNetCore.Mvc;

[ApiController]
[Route("api/users")]
[Authorize]
public class UsersController : ControllerBase
{
    [HttpGet, Authorize(Roles = "Admin")]
    public IActionResult All() { return Ok(); }
    [HttpPost, Authorize(Policy = "Admins")]
    public IActionResult Create() { return Ok(); }
    [HttpGet("{id}"), Authorize("Admins")]
    public IActionResult Show(int id) { return Ok(); }
    [HttpPut("{id}"), Authorize(Roles = "Admin")]
    public IActionResult Update(int id) { return Ok(); }
    [HttpPatch("{id}"), Authorize(Roles = "Admin")]
    public IActionResult Patch(int id) { return Ok(); }
    [HttpDelete("{id}")@@, Authorize(Roles = "Admin")@@]
    public IActionResult Drop(int id) { return Ok(); }
}
`},
	{"handlers of echo", []string{"DELETE /reports/:id authentication 3/4 medium"}, `
-- server.go --
package e

import "github.com/labstack/echo/v4"

func (h *Handler) routes(e *echo.Echo) {
	e.GET("/reports", h.Reports, mustLogin)
	e.GET("/reports/:id", h.Report, mustLogin)
	e.PUT("/reports/:id", h.SetReport, mustLogin)
	e.POST("/reports/:id/roles", h.RolesOfReport, mustLogin)
	e.DELETE("/reports/:id", h.AdminDropReport@@, mustLogin@@)
}

type Handler struct{}

func (h *Handler) Reports(c echo.Context) error { return nil }
func (h *Handler) Report(c echo.Context) error { return nil }
func (h *Handler) SetReport(c echo.Context) error { return nil }
func (h *Handler) RolesOfReport(c echo.Context) error { return nil }
func (h *Handler) AdminDropReport(c echo.Context) error { return nil }
func mustLogin(next echo.HandlerFunc) echo.HandlerFunc { return next }
`},
	{"checks in handlers of echo", []string{"DELETE /reports/:id authentication 3/4 medium"}, `
-- server.go --
package e

import "github.com/labstack/echo/v4"

func (h *Handler) routes(e *echo.Echo) {
	e.GET("/reports", h.Reports, audit)
	e.GET("/reports/:id", h.Report, audit)
	e.PUT("/reports/:id", h.SetReport, audit)
	e.POST("/reports/:id/run", h.Run, audit)
	e.DELETE("/reports/:id", h.Drop, audit)
}

type Handler struct{}

func (h *Handler) Reports(c echo.Context) error { if !loggedIn(c) { return echo.ErrUnauthorized }; return nil }
func (h *Handler) Report(c echo.Context) error { if !loggedIn(c) { return echo.ErrUnauthorized }; return nil }
func (h *Handler) SetReport(c echo.Context) error { if !loggedIn(c) { return echo.ErrUnauthorized }; return nil }
func (h *Handler) Run(c echo.Context) error { if !loggedIn(c) { return echo.ErrUnauthorized }; return nil }
func (h *Handler) Drop(c echo.Context) error { @@if !loggedIn(c) { return echo.ErrUnauthorized }; @@return nil }
func loggedIn(c echo.Context) bool { return c.Get("x") != nil }
func audit(next echo.HandlerFunc) echo.HandlerFunc { return next }
`},
	{"decorator above the route", []string{"DELETE /a/<id> authentication 4/5 medium"}, `
-- app.py --
from flask import Flask
app = Flask(__name__)

@app.get("/a")
@login_required
def a(): return 1

@app.post("/a")
@login_required
def b(): return 1

@app.get("/a/<id>")
@login_required
def c(id): return 1

@app.put("/a/<id>")
@login_required
def d(id): return 1

@login_required
@app.delete("/a/<id>")
@@@login_required@@
def e(id): return 1
`},
	{"writes that only look open", []string{"PUT /api/orgs/{id}/sso authentication 4/5 high"}, matrixGo(`func routes(m *http.ServeMux) {
	m.HandleFunc("GET /api/orgs", requireAuth(a))
	m.HandleFunc("POST /api/orgs", requireAuth(b))
	m.HandleFunc("PUT /api/orgs/{id}", requireAuth(c))
	m.HandleFunc("PUT /api/orgs/{id}/sso", @@requireAuth(@@d@@)@@)
	m.HandleFunc("DELETE /api/oauth/clients/{id}", requireAuth(e))
	m.HandleFunc("POST /api/devices/register", requireAuth(f))
	m.HandleFunc("POST /api/status", requireAuth(g))
	m.HandleFunc("GET /api/orgs/{id}", requireAuth(h))
}`, "")},
	{"hash of a key", []string{"POST /keys authentication 5/6 high"}, `
-- app.js --
const app = express();
app.get("/keys", requireAuth, (req, res) => res.json(1));
app.post("/keys", @@requireAuth, @@(req, res) => {
  const hash = crypto.createHmac("sha256", secret).update(req.body.name).digest("hex");
  res.json(hash);
});
app.get("/keys/:id", requireAuth, (req, res) => res.json(1));
app.put("/keys/:id", requireAuth, (req, res) => res.json(1));
app.delete("/keys/:id", requireAuth, (req, res) => res.json(1));
app.post("/keys/:id/sign", requireAuth, (req, res) => res.json(createSignature(req.body)));
`},
	{"path that is not allowed", []string{"DELETE /f/{name} authentication 3/4 medium"}, matrixGo(`func routes(m *http.ServeMux) {
	m.HandleFunc("GET /f", a)
	m.HandleFunc("GET /f/{name}", b)
	m.HandleFunc("PUT /f/{name}", c)
	m.HandleFunc("POST /f/{name}/x", d)
	m.HandleFunc("DELETE /f/{name}", e)
}`, `func a(w http.ResponseWriter, r *http.Request) { u := userFrom(w, r); if u == nil { return }; work(w) }
func b(w http.ResponseWriter, r *http.Request) { u := userFrom(w, r); if u == nil { return }; work(w) }
func c(w http.ResponseWriter, r *http.Request) { u := userFrom(w, r); if u == nil { return }; work(w) }
func d(w http.ResponseWriter, r *http.Request) { u := userFrom(w, r); if u == nil { return }; work(w) }
func e(w http.ResponseWriter, r *http.Request) { @@u := userFrom(w, r); if u == nil { return }; @@p := safePath(w, r.PathValue("name")); if p == "" { return }; work(p) }

func userFrom(w http.ResponseWriter, r *http.Request) *User {
	if r.Header.Get("X") == "" {
		http.Error(w, "no", http.StatusUnauthorized)
		return nil
	}
	return &User{}
}

func safePath(w http.ResponseWriter, path string) string {
	if !strings.HasPrefix(path, allowRoot) {
		http.Error(w, "no", http.StatusForbidden)
		return ""
	}
	return path
}`)},
	{"login in the else branch", []string{"POST /a/<id>/z authentication 3/4 medium"}, `
-- app.py --
from flask import Flask, session, redirect
app = Flask(__name__)

@app.route("/a")
def a():
    if "user" in session:
        return page()
    else:
        return redirect("/login")

@app.route("/a/<id>")
def b(id):
    if "user" in session:
        return page()
    else:
        return redirect("/login")

@app.route("/a/<id>/x", methods=["POST"])
def c(id):
    if "user" in session:
        return page()
    else:
        return redirect("/login")

@app.route("/a/<id>/y", methods=["POST"])
def d(id):
    if "user" in session:
        return page()
    else:
        return redirect("/login")

@app.route("/a/<id>/z", methods=["POST"])
def e(id):
    @@if "user" not in session: return redirect("/login")@@
    row = find(id)
    if not row:
        return redirect("/login")
    return page()
`},
	{"packages of one repository", nil, `
-- package.json --
{"name": "all"}
-- api/package.json --
{"name": "api"}
-- api/app.js --
const app = express();
app.get("/orders", requireAuth, (req, res) => 1);
app.post("/orders", requireAuth, (req, res) => 1);
app.get("/orders/:id", requireAuth, (req, res) => 1);
app.put("/orders/:id", requireAuth, (req, res) => 1);
app.delete("/orders/:id", requireAuth, (req, res) => 1);
-- mailer/package.json --
{"name": "mailer"}
-- mailer/app.js --
const app = express();
app.post("/send", (req, res) => 1);
`},
	{"one package", []string{"POST /send authentication 5/6 high"}, `
-- package.json --
{"name": "api"}
-- api/app.js --
const app = express();
app.get("/orders", requireAuth, (req, res) => 1);
app.post("/orders", requireAuth, (req, res) => 1);
app.get("/orders/:id", requireAuth, (req, res) => 1);
app.put("/orders/:id", requireAuth, (req, res) => 1);
app.delete("/orders/:id", requireAuth, (req, res) => 1);
-- mailer/app.js --
const app = express();
app.post("/send", @@requireAuth, @@(req, res) => 1);
`},
	{"plugins of fastify", []string{"PUT /devices/:id authentication 3/4 medium"}, `
-- app.js --
const fastify = require("fastify")();
fastify.register(require("./devices"), { logLevel: "warn", prefix: "/devices" });
-- devices.js --
async function devices(fastify, opts) {
  fastify.get("/", { preHandler: [requireAuth], schema: roleSchema }, async (req, reply) => 1);
  fastify.get("/:id", { preHandler: [requireAuth] }, async (req, reply) => 1);
  fastify.delete("/:id", { preHandler: [requireAuth] }, async (req, reply) => 1);
  fastify.put("/:id", { @@preHandler: [requireAuth], @@schema: roleSchema }, async (req, reply) => 1);
}
module.exports = devices;
`},
	{"includes of django", []string{"ANY /shop/books/<int:pk>/loan/ authentication 3/4 medium"}, `
-- shop/__init__.py --
-- project/urls.py --
from django.urls import include, path
urlpatterns = [
    path("shop/", include("shop.urls")),
]
-- shop/urls.py --
from django.urls import path
from . import views

urlpatterns = [
    path("books/", views.books),
    path("books/<int:pk>/", views.book),
    path("books/<int:pk>/loan/", views.loan),
    path("books/<int:pk>/drop/", views.drop),
]
-- shop/views.py --
@login_required
def books(request): return None

@login_required
def book(request, pk): return None

@@@login_required@@
def loan(request, pk): return None

@login_required
def drop(request, pk): return None
`},
	{"endpoints of an extension", []string{"PUT /orders/{id} authentication 4/5 medium"}, `
-- Program.cs --
var app = builder.Build();
app.MapGroup("/orders").MapOrders();
app.Run();
-- OrderEndpoints.cs --
public static class OrderEndpoints
{
    public static void MapOrders(this RouteGroupBuilder group)
    {
        group.MapGet("/", All).RequireAuthorization();
        group.MapPost("/", Create).RequireAuthorization();
        group.MapGet("/{id}", Show).RequireAuthorization();
        group.MapPut("/{id}", Update)@@.RequireAuthorization()@@;
        group.MapDelete("/{id}", Drop).RequireAuthorization();
    }
    static IResult All() { return null; }
    static IResult Create() { return null; }
    static IResult Show(int id) { return null; }
    static IResult Update(int id) { return null; }
    static IResult Drop(int id) { return null; }
}
`},
	{"guard of rocket in a module", []string{"DELETE /parcels/<id> authentication 3/4 medium"}, `
-- src/main.rs --
#[macro_use] extern crate rocket;

#[get("/parcels")]
fn list(session: auth::Session) -> String { String::new() }

#[post("/parcels", data = "<body>")]
fn create(session: auth::Session, body: Json<AdminUser>) -> String { String::new() }

#[get("/parcels/<id>")]
fn show(session: auth::Session, id: u32) -> String { String::new() }

#[delete("/parcels/<id>")]
fn remove(@@session: auth::Session, @@id: u32) -> String { String::new() }
`},
	{"reads where only writes have it", []string{"GET /books/:id authorization 5/6 medium"}, matrixGo(`func routes(r chi.Router) {
	r.Use(requireLogin)
	r.With(requirePermission("write")).Put("/books/:id", a)
	r.With(requirePermission("write")).Delete("/books/:id", b)
	r.With(requirePermission("write")).Post("/books/:id/publish", c)
	r.With(requirePermission("write")).Post("/books/:id/cover", d)
	r.With(requirePermission("write")).Post("/books/:id/archive", e)
	r@@.With(requirePermission("read"))@@.Get("/books/:id", f)
}`, "")},
}

func TestMatrixGaps(t *testing.T) {
	for _, p := range matrixGaps {
		t.Run(p.name, func(t *testing.T) {
			if got := matrixOutliers(matrixOf(t, matrixText(p.text, true))); !slices.Equal(got, append([]string{}, p.want...)) {
				t.Errorf("with a gap: %q, want %q", got, p.want)
			}
			if got := matrixOutliers(matrixOf(t, matrixText(p.text, false))); len(got) > 0 {
				t.Errorf("without a gap: %q", got)
			}
		})
	}
}

// matrixJS is an Express application with these lines.
func matrixJS(lines string) string { return "-- a.js --\nconst app = express();\n" + lines + "\n" }

// matrixMounts are calls that mount n files behind a guard.
func matrixMounts(n int) string {
	var b strings.Builder
	for i := range n {
		fmt.Fprintf(&b, "app.use(\"/m%d\", requireAuth, require(\"./m%d\"));\n", i, i)
	}
	return b.String()
}

// matrixLoaders are functions that need each other and refuse nothing.
func matrixLoaders(n int) string {
	var b strings.Builder
	for i := range n {
		fmt.Fprintf(&b, "def get_user%d(user=Depends(get_user%d)): return user\n", i, i+1)
	}
	return b.String() + fmt.Sprintf("def get_user%d(): return 1\n", n)
}

// matrixDRF is a view of the Django REST framework with this body of get_permissions.
func matrixDRF(body string) string {
	return "-- urls.py --\nfrom django.urls import path\nimport views\nurlpatterns = [path(\"x/\", views.X.as_view())]\n" +
		"-- views.py --\nclass X(APIView):\n    def get_permissions(self):\n" + body + "\n    def get(self, request): return 1\n"
}

func TestMatrixGuardsMore(t *testing.T) {
	for _, c := range []struct{ name, route, want, text string }{
		{"csrf of gorilla", "POST /x", "csrf.Protect csrf router", matrixGo(`func routes(r chi.Router) {
	r.Use(csrf.Protect(key))
	r.Post("/x", a)
}`, "")},
		{"role of the one who asks", "GET /x", "isValidRole authorization handler", matrixJS(`app.get("/x", (req, res) => {
  if (!isValidRole(req.user)) return res.end();
  res.json(1);
});`)},
		{"token of the request", "GET /x", "isValidToken authentication handler", matrixJS(`app.get("/x", (req, res) => {
  if (!isValidToken(req.headers.authorization)) return res.end();
  res.json(1);
});`)},
		{"list of paths", "POST /ops/x", "requireAdmin authorization router", matrixJS(`app.use(["/admin", "/ops"], requireAdmin);
app.post("/ops/x", (req, res) => res.json(1));`)},
		{"route outside of the list of paths", "POST /shop/x", "", matrixJS(`app.use(["/admin", "/ops"], requireAdmin);
app.post("/shop/x", (req, res) => res.json(1));`)},
		{"path with a name", "POST /shop/x", "", matrixJS(`const PRIVATE = ["/admin"];
app.use(PRIVATE, requireAdmin);
app.post("/shop/x", (req, res) => res.json(1));`)},
		{"path that is a pattern", "POST /shop/x", "", matrixJS(`app.use(/^\/internal/, requireAdmin);
app.post("/shop/x", (req, res) => res.json(1));`)},
		{"two functions", "POST /x", "requireAuth authentication router, isOwner authorization router", matrixJS(`app.use(requireAuth, isOwner);
app.post("/x", (req, res) => res.json(1));`)},
		{"fiber", "GET /x", "jwtware.New authentication router", matrixGo(`func routes(app *fiber.App) {
	app.Use(jwtware.New(jwtware.Config{}))
	app.Get("/x", a)
}`, "")},
		{"jwt of echo", "GET /x", "echojwt.WithConfig authentication router", matrixGo(`func routes(e *echo.Echo) {
	e.Use(echojwt.WithConfig(echojwt.Config{}))
	e.GET("/x", a)
}`, "")},
		{"basic auth of fiber", "GET /x", "basicauth.New authentication router", matrixGo(`func routes(app *fiber.App) {
	app.Use(basicauth.New(basicauth.Config{}))
	app.Get("/x", a)
}`, "")},
		{"expressjwt", "GET /x", "expressjwt authentication router", matrixJS(`app.use(expressjwt({ secret, algorithms: ["HS256"] }));
app.get("/x", (req, res) => res.json(1));`)},
		{"first route of a line", "GET /x", "", matrixJS(`app.get("/x", a).post("/x", requireAuth, b);`)},
		{"second route of a line", "POST /x", "requireAuth authentication registration", matrixJS(`app.get("/x", a).post("/x", requireAuth, b);`)},
		{"one function with and without a guard", "POST /x", "requireAuth authentication registration", matrixJS(`app.get("/x", a).post("/x", requireAuth, a);`)},
		{"empty paths in a line", "POST /", "requireAuth authentication registration", matrixGo(`func routes(g *gin.RouterGroup) {
	g.GET("", a).POST("", requireAuth, b)
}`, "")},
		{"path that ends as another", "GET /a/x", "requireAuth authentication registration", matrixJS(`app.get("/x", a).get("/a/x", requireAuth, b);`)},
		{"route with one function", "GET /x", "", matrixJS(`app.route("/x").get(a).post(requireAuth, b);`)},
		{"route with two functions", "POST /x", "requireAuth authentication registration", matrixJS(`app.route("/x").get(a).post(requireAuth, b);`)},
		{"all methods of a route", "POST /x", "requireAuth authentication router", matrixJS(`app.route("/x")
  .all(requireAuth)
  .post(b);`)},
		{"all methods of a path", "POST /x", "requireAuth authentication router", matrixJS(`app.all("/x", requireAuth);
app.post("/x", a);`)},
		{"all methods of the path above it", "POST /x/y", "", matrixJS(`app.all("/x", requireAuth);
app.post("/x/y", a);`)},
		{"all methods of a wildcard in a constant", "POST /x/y", "requireAuth authentication router", matrixJS(`const below = "/x/*";
app.all(below, requireAuth);
app.post("/x/y", b);`)},
		{"all methods of a wildcard with a name", "POST /x/y", "requireAuth authentication router", matrixJS(`app.all("/x/*rest", requireAuth);
app.post("/x/y", a);`)},
		{"wildcard in brackets", "POST /y", "requireAuth authentication router", matrixJS(`app.use("/{*any}", requireAuth);
app.post("/y", a);`)},
		{"wildcard of koa", "POST /x/y", "requireAuth authentication router", matrixJS(`router.use("/x/(.*)", requireAuth);
router.post("/x/y", a);`)},
		{"all methods behind it", "GET /x", "", matrixJS(`app.route("/x").get(a).all(requireAuth).post(b);`)},
		{"functions written in a line", "POST /x", "requireAuth authentication registration", matrixJS(`app.route("/x").post(requireAuth, (req, res) => { save(req); }).get((req, res) => { res.json(1); });`)},
		{"functions written in a line, the other one", "GET /x", "", matrixJS(`app.route("/x").post(requireAuth, (req, res) => { save(req); }).get((req, res) => { res.json(1); });`)},
		{"check in one of two functions in a line", "POST /x", "own check authentication handler", matrixJS(`app.route("/x").post((req, res) => { if (!req.user) return res.sendStatus(401); save(req); }).get((req, res) => { res.json(1); });`)},
		{"check in the function of the route behind", "GET /x", "", matrixJS(`app.route("/x").get(show).post((req, res) => { if (!req.user) return res.sendStatus(401); save(req); });`)},
		{"check in the other one", "GET /x", "own check authentication handler", matrixJS(`app.route("/x").post((req, res) => { save(req); }).get((req, res) => { if (!req.user) return res.sendStatus(401); res.json(1); });`)},
		{"constant", "GET /x", "authenticate authentication registration", matrixJS(`const gate = passport.authenticate("jwt");
app.get("/x", gate, (req, res) => res.json(1));`)},
		{"constant with a list", "POST /x", "requireAuth authentication registration, csrf csrf registration", matrixJS(`const gate = [requireAuth, csrf];
app.post("/x", gate, (req, res) => res.json(1));`)},
		{"spread of a list", "POST /x", "requireAuth authentication registration", matrixJS(`const secure = [requireAuth, audit];
app.post("/x", ...secure, (req, res) => res.json(1));`)},
		{"constant of a module", "POST /x", "authenticate authentication registration", matrixJS(`const mw = require("./mw");
app.post("/x", mw.gate, (req, res) => res.json(1));
-- mw.js --
const gate = passport.authenticate("jwt");
module.exports = { gate };`)},
		{"exported constant of a module", "POST /x", "requireAuth authentication registration", matrixJS(`const mw = require("./mw");
app.post("/x", mw.gate, (req, res) => res.json(1));
-- mw.js --
exports.gate = [requireAuth];`)},
		{"member of another object", "POST /x", "", matrixJS(`const mw = require("./mw");
app.post("/x", a.mw.gate, b.gate, (req, res) => res.json(1));
-- mw.js --
exports.gate = [requireAuth];`)},
		{"constant of a constant", "POST /x", "", matrixJS(`const inner = [requireAuth];
const gate = [inner];
app.post("/x", gate, (req, res) => res.json(1));`)},
		{"class of laravel", "DELETE /pets/{pet}", "EnsureTokenIsValid authentication router", `
-- routes/web.php --
<?php
use App\Http\Middleware\EnsureTokenIsValid;
Route::delete('/pets/{pet}', [PetController::class, 'drop'])->middleware(EnsureTokenIsValid::class);
-- app/Http/Middleware/EnsureTokenIsValid.php --
<?php
namespace App\Http\Middleware;
class EnsureTokenIsValid
{
    public function handle($request, $next)
    {
        if ($request->input('token') !== 'x') { return redirect('home'); }
        return $next($request);
    }
}
`},
		{"class of laravel with a plain name", "DELETE /pets/{pet}", "Gatekeeper authentication router", `
-- routes/web.php --
<?php
use App\Http\Middleware\Gatekeeper;
Route::delete('/pets/{pet}', [PetController::class, 'drop'])->middleware(Gatekeeper::class);
-- app/Http/Middleware/Gatekeeper.php --
<?php
namespace App\Http\Middleware;
class Gatekeeper
{
    public function handle($request, $next)
    {
        if (!$request->input('x')) { abort(401); }
        return $next($request);
    }
}
`},
		{"middleware of a class for another function", "GET /pets", "", `
-- routes/web.php --
<?php
Route::get('/pets', [PetController::class, 'index']);
-- app/Http/Controllers/PetController.php --
<?php
namespace App\Http\Controllers;
class PetController extends Controller
{
    public function __construct() { $this->middleware('auth')->only('show'); }
    public function index() { return 1; }
    public function show() { return 1; }
}
`},
		{"can of laravel", "PUT /post/{post}", "can authorization registration", `
-- routes/web.php --
<?php
Route::put('/post/{post}', [PostController::class, 'update'])->can('update', 'post');
`},
		{"alias of python", "GET /x", "current_user authentication parameter", `
-- a.py --
app = FastAPI()
UserDep = Annotated[User, Depends(current_user)]

@app.get("/x")
def x(user: UserDep):
    return 1
`},
		{"alias of another file", "GET /x", "current_user authentication parameter", `
-- deps.py --
UserDep = Annotated[User, Depends(current_user)]
-- a.py --
from deps import UserDep
app = FastAPI()

@app.get("/x")
def x(user: UserDep):
    return 1
`},
		{"body of fastapi", "PUT /x", "", `
-- a.py --
app = FastAPI()

@app.put("/x")
def x(body: CurrentAccountPatch, other: AdminUser = Body(...)):
    return 1
`},
		{"body of axum", "PUT /x", "", `
-- src/main.rs --
fn app() -> Router { Router::new().route("/x", put(x)) }
async fn x(Json(body): Json<AuthUser>, Query(q): Query<CurrentUser>) -> String { String::new() }
`},
		{"body of spring", "PUT /x", "", `
-- A.java --
@RestController
class A {
    @PutMapping("/x")
    String x(@RequestBody CurrentAccount body, CurrentAccountPatch other) { return ""; }
}
`},
		{"body of C#", "PUT /x", "", `
-- A.cs --
public class A : ControllerBase
{
    [HttpPut("/x")]
    public IActionResult X([FromBody] AdminUser body) { return Ok(); }
}
`},
		{"body that is a class of the project", "PUT /x", "", `
-- a.py --
app = FastAPI()

class AdminUser(BaseModel):
    name: str

@app.put("/x")
def x(body: AdminUser):
    return 1
`},
		{"schema of fastify", "GET /x", "requireAuth authentication registration", `
-- a.js --
fastify.get("/x", { schema: adminUser, preHandler: requireAuth }, async (req, reply) => 1);
`},
		{"dependency of another route of the function", "GET /a", "", `
-- a.py --
app = FastAPI()

@app.get("/a")
@app.get("/b", dependencies=[Depends(get_current_user)])
def x():
    return 1
`},
		{"several routes of one function, the upper one", "GET /a", "login_required authentication decorator", `
-- a.py --
app = Flask(__name__)

@app.route("/a")
@login_required
@app.route("/b")
def x():
    return 1
`},
		{"several routes of one function, the lower one", "GET /b", "", `
-- a.py --
app = Flask(__name__)

@app.route("/a")
@login_required
@app.route("/b")
def x():
    return 1
`},
		{"loader that aborts", "GET /x", "load_actor authentication helper", `
-- a.py --
app = Flask(__name__)

@app.get("/x")
def x():
    actor = load_actor()
    return work(actor)

def load_actor():
    if "X" not in request.headers:
        abort(401)
    return 1
`},
		{"login of next", "ANY /api/auth/[...nextauth]", "open: the login of next-auth", `
-- app/api/auth/[...nextauth]/route.ts --
const handler = NextAuth(options);
export { handler as GET, handler as POST };
`},
		{"answer for an error with a 401", "GET /x", "", `
-- a.py --
app = Flask(__name__)

@app.get("/x")
def x():
    try:
        return work()
    except Exception as e:
        return fail(e)

def fail(e):
    if e.args:
        abort(401)
    return 1
`},
		{"loader with a 403", "GET /x", "", `
-- a.py --
app = Flask(__name__)

@app.get("/x")
def x():
    return work(load_account())

def load_account():
    if "X" not in request.args:
        abort(403)
    return 1
`},
		{"hook that loads", "GET /x", "before authentication router", `
-- a.py --
app = Flask(__name__)

@app.before_request
def before():
    g.actor = load_actor()

@app.get("/x")
def x():
    return 1

def load_actor():
    if "X" not in request.headers:
        abort(401)
    return 1
`},
		{"login that is only a page for the wrong password", "POST /x", "", matrixJS(`app.post("/x", (req, res) => {
  const row = db.find(req.body.name);
  if (!row) {
    return res.redirect("/login");
  }
  res.json(1);
});`)},
		{"else branch in script", "GET /x", "own check authentication handler", matrixJS(`app.get("/x", (req, res) => {
  if (req.session.user) {
    res.json(1);
  } else {
    res.redirect("/login");
  }
});`)},
		{"value of the session", "GET /x", "own check authentication handler", `
-- a.py --
app = Flask(__name__)

@app.get("/x")
def x():
    uid = session.get("uid")
    if uid:
        return page()
    else:
        return redirect(url_for('login'))
`},
		{"forbidden path", "GET /x", "", matrixGo(`func routes(m *http.ServeMux) { m.HandleFunc("GET /x", a) }`, `func a(w http.ResponseWriter, r *http.Request) {
	if !local(r.Header.Get("X-Path")) {
		http.Error(w, "forbidden path", http.StatusBadRequest)
		return
	}
}`)},
		{"403 for everybody", "GET /x", "", matrixGo(`func routes(m *http.ServeMux) { m.HandleFunc("GET /x", a) }`, `func a(w http.ResponseWriter, r *http.Request) {
	if closed {
		http.Error(w, "no", http.StatusForbidden)
		return
	}
}`)},
		{"403 for the wrong person", "GET /x", "own check authorization handler", matrixGo(`func routes(m *http.ServeMux) { m.HandleFunc("GET /x", a) }`, `func a(w http.ResponseWriter, r *http.Request) {
	if row(r).By != r.Header.Get("X-User") {
		http.Error(w, "no", http.StatusForbidden)
		return
	}
}`)},
		{"403 of a file with an owner", "GET /x", "own check authorization handler", matrixGo(`func routes(m *http.ServeMux) { m.HandleFunc("GET /x", serveFile) }`, `func serveFile(w http.ResponseWriter, r *http.Request) {
	if row(r).Owner != r.Header.Get("X-Owner") {
		http.Error(w, "no", http.StatusForbidden)
		return
	}
}`)},
		{"block of rails", "GET /x", "before_action authentication class", `
-- config/routes.rb --
Rails.application.routes.draw do
  get "/x", to: "things#x"
end
-- app/controllers/things_controller.rb --
class ThingsController < ActionController::Base
  before_action do
    head :unauthorized unless request.headers["X"] == "1"
  end
  def x; end
end
`},
		{"filter of rails with a condition", "GET /x", "", `
-- config/routes.rb --
Rails.application.routes.draw do
  get "/x", to: "things#x"
end
-- app/controllers/things_controller.rb --
class ThingsController < ActionController::Base
  before_action :require_login, if: :json?
  def x; end
end
`},
		{"filter for all pages but those of devise", "GET /x", "require_login authentication class", `
-- config/routes.rb --
Rails.application.routes.draw do
  get "/x", to: "things#x"
end
-- app/controllers/things_controller.rb --
class ThingsController < ActionController::Base
  before_action :require_login, unless: :devise_controller?
  def x; end
end
`},
		{"filter that is only taken away for some", "GET /x", "require_login authentication class", `
-- config/routes.rb --
Rails.application.routes.draw do
  get "/x", to: "things#x"
end
-- app/controllers/things_controller.rb --
class ThingsController < ActionController::Base
  before_action :require_login
  skip_before_action :require_login, if: :json?
  def x; end
end
`},
		{"absolute path below a parent in C#", "GET /x", "Authorize authentication class", `
-- A.cs --
[Authorize]
[Route("api/[controller]")]
public class Base : ControllerBase { }

public class PensController : Base
{
    [HttpGet("/x")]
    public IActionResult X() { return Ok(); }
}
`},
		{"attribute of C# that nothing closes", "GET /x", "Authorize authentication class", `
-- A.cs --
([
[Authorize]
public class A : ControllerBase
{
    [HttpGet("/x")]
    public IActionResult X() { return Ok(); }
}
`},
		{"class of C# in two files", "GET /pens/x", "Authorize authentication class", `
-- A.cs --
[Authorize]
[Route("pens")]
public partial class PensController : ControllerBase { }
-- B.cs --
public partial class PensController
{
    [HttpGet("x")]
    public IActionResult X() { return Ok(); }
}
`},
		{"route of the class and of its parent in C#", "GET /pens/x", "", `
-- A.cs --
[Route("api")]
public class Base : ControllerBase { }

[Route("pens")]
public class PensController : Base
{
    [HttpGet("x")]
    public IActionResult X() { return Ok(); }
}
`},
		{"pages of next, default export", "ANY /api/a", "withAuth authentication registration", `
-- pages/api/a.ts --
async function handler(req, res) { res.json(1); }
export default withAuth(handler);
`},
		{"pages of next, name of the export", "ANY /api/a", "withAuth authentication registration", `
-- pages/api/a.ts --
async function handler(req, res) { res.json(1); }
const secured = withAuth(handler);
export default secured;
`},
		{"pages of next, module", "ANY /api/a", "withAuth authentication registration", `
-- pages/api/a.js --
async function handler(req, res) { res.json(1); }
module.exports = withAuth(handler);
`},
		{"route of the parent in C#", "GET /api/Pens/{id}", "Authorize authentication class", `
-- A.cs --
[Authorize]
[Route("api/[controller]")]
public class Base : ControllerBase { }

public class PensController : Base
{
    [HttpGet("{id}")]
    public IActionResult X(int id) { return Ok(); }
}
`},
		{"filter type of C#", "GET /x", "RequireLogin authentication decorator", `
-- A.cs --
public class A : ControllerBase
{
    [HttpGet("/x")]
    [ServiceFilter(typeof(RequireLogin))]
    public IActionResult X() { return Ok(); }
}
`},
		{"router of express in a file that is mounted", "GET /posts/:id", "requireAuth authentication registration", `
-- app.js --
const express = require("express");
const app = express();
app.use("/posts", require("./posts"));
-- posts.js --
const express = require("express");
const router = express.Router();
router.get("/:id", requireAuth, (req, res) => res.json(1));
module.exports = router;
`},
		{"router of express in routers in each other", "GET /api/posts/:id", "requireAuth authentication router", `
-- app.js --
import express from "express";
import api from "./api";
const app = express();
app.use("/api", requireAuth, api);
-- api.js --
import express from "express";
import posts from "./posts";
const router = express.Router();
router.use("/posts", posts);
export default router;
-- posts.js --
import express from "express";
const router = express.Router();
router.get("/:id", (req, res) => res.json(1));
export default router;
`},
		{"router of another file", "GET /posts/:id", "requireAuth authentication router", `
-- app.js --
const app = express();
app.use("/posts", requireAuth, require("./posts"));
-- posts.js --
const router = require("./base");
router.get("/:id", (req, res) => res.json(1));
module.exports = router;
-- base.js --
module.exports = make();
`},
		{"one of 300 files that are mounted", "GET /m299/x", "requireAuth authentication router", "-- app.js --\nconst app = express();\n" + matrixMounts(300) +
			"-- m299.js --\nconst router = require(\"express\").Router();\nrouter.get(\"/x\", (req, res) => 1);\nmodule.exports = router;\n"},
		{"validator", "PUT /x", "", matrixJS(`app.put("/x", validateUser, (req, res) => res.json(1));
function validateUser(req, res, next) {
  if (!req.body.name) return res.status(400).json({ error: "name" });
  next();
}`)},
		{"validator with the word of a role", "PUT /x", "", matrixJS(`app.put("/x", checkRolesExisted, (req, res) => res.json(1));
function checkRolesExisted(req, res, next) {
  for (const r of req.body.roles) if (!ROLES.includes(r)) return res.status(400).json({ error: r });
  next();
}`)},
		{"check of the token", "PUT /x", "validateToken authentication registration", matrixJS(`app.put("/x", validateToken, (req, res) => res.json(1));
function validateToken(req, res, next) {
  if (!req.get("X-Key")) return res.status(401).json({ error: "no" });
  next();
}`)},
		{"check of the owner", "PUT /x", "checkOwner authorization registration", matrixJS(`app.put("/x", checkOwner, (req, res) => res.json(1));
function checkOwner(req, res, next) {
  if (row(req).owner !== req.get("X-Owner")) return res.status(403).json({ error: "no" });
  next();
}`)},
		{"check that is not in the tree", "PUT /x", "validateUser authentication registration", matrixJS(`app.put("/x", validateUser, (req, res) => res.json(1));`)},
		{"check that sends away in its own way", "PUT /x", "checkLogin authentication registration", matrixJS(`app.put("/x", checkLogin, (req, res) => res.json(1));
function checkLogin(req, res, next) {
  if (!req.session.user) return res.redirect("/");
  next();
}`)},
		{"check with a guard of its own", "PUT /x", "checkAccount tenant registration", matrixJS(`app.put("/x", checkAccount, (req, res) => res.json(1));
async function checkAccount(req, res, next) {
  await requireLogin(req);
  next();
}`)},
		{"check of a limit", "PUT /x", "checkRateLimit rate_limit registration", matrixJS(`app.put("/x", checkRateLimit, (req, res) => res.json(1));
function checkRateLimit(req, res, next) {
  if (full(req.ip)) return res.status(429).end();
  next();
}`)},
		{"check of a form", "PUT /x", "checkCsrf csrf registration", matrixJS(`app.put("/x", checkCsrf, (req, res) => res.json(1));
function checkCsrf(req, res, next) {
  if (req.body.t !== want(req)) return res.status(419).end();
  next();
}`)},
		{"validator in front of all", "GET /x", "", `
-- a.py --
app = Flask(__name__)

@app.before_request
def check_user():
    if len(request.args) > 9:
        abort(400)

@app.get("/x")
def x():
    return 1
`},
		{"check in front of all", "GET /x", "check_user authentication router", `
-- a.py --
app = Flask(__name__)

@app.before_request
def check_user():
    if "X" not in request.headers:
        abort(401)

@app.get("/x")
def x():
    return 1
`},
		{"filters of rails that look and that check", "GET /x", "check_member tenant class", `
-- config/routes.rb --
Rails.application.routes.draw do
  get "/x", to: "things#x"
end
-- app/controllers/things_controller.rb --
class ThingsController < ActionController::Base
  before_action :check_account
  before_action :check_member
  def x; end
  def check_account
    head :not_found if params[:account].blank?
  end
  def check_member
    head :forbidden unless Member.exists?(params[:id])
  end
end
`},
		{"loader of a row", "GET /x", "", `
-- a.py --
app = FastAPI()

def get_user_or_404(id: int, db=Depends(get_db)):
    row = db.get(User, id)
    if not row:
        raise HTTPException(status_code=404)
    return row

@app.get("/x")
def x(row=Depends(get_user_or_404)):
    return 1
`},
		{"loader of the one who asks", "GET /x", "get_user authentication parameter", `
-- a.py --
app = FastAPI()

def get_user(key: str = Header()):
    if key not in KEYS:
        raise HTTPException(status_code=401)
    return KEYS[key]

@app.get("/x")
def x(user=Depends(get_user)):
    return 1
`},
		{"loader with a login behind it", "GET /x", "get_team tenant parameter", `
-- a.py --
app = FastAPI()

def get_team(id: int, user=Depends(find_user)):
    return db.get(Team, id)

def find_user(key: str, user=Depends(get_current_user)):
    return user

def get_current_user(key: str = Header()):
    raise HTTPException(401)

@app.get("/x")
def x(team=Depends(get_team)):
    return 1
`},
		{"loaders that need each other", "GET /x", "", `
-- a.py --
app = FastAPI()

def get_team(user=Depends(get_user)):
    return 1

def get_user(team=Depends(get_team)):
    return 1

@app.get("/x")
def x(team=Depends(get_team)):
    return 1
`},
		{"chain of loaders that is too long", "GET /x", "get_user0 authentication parameter", "-- a.py --\napp = FastAPI()\n" + matrixLoaders(matrixDepth+3) + "\n@app.get(\"/x\")\ndef x(user=Depends(get_user0)): return 1\n"},
		{"class of a check", "GET /x", "CheckRole authorization parameter", `
-- a.py --
app = FastAPI()

class CheckRole:
    def __init__(self, name):
        self.name = name

    def __call__(self, request: Request):
        raise HTTPException(403)

@app.get("/x")
def x(ok=Depends(CheckRole("admin"))):
    return 1
`},
		{"objects that work for a user", "GET /x", "", `
-- a.py --
app = FastAPI()

@app.get("/x")
def x(a=Depends(get_user_manager), b=Depends(get_user_dao), c=Depends(get_user_crud)):
    return 1
`},
		{"check of pundit", "GET /x/:id", "authorize authorization handler", `
-- config/routes.rb --
Rails.application.routes.draw do
  get "/x/:id", to: "things#x"
end
-- app/controllers/things_controller.rb --
class ThingsController < ActionController::Base
  def x
    @thing = Thing.find(params[:id])
    authorize @thing
  end
end
`},
		{"check of cancan", "GET /x/:id", "authorize! authorization handler", `
-- config/routes.rb --
Rails.application.routes.draw do
  get "/x/:id", to: "things#x"
end
-- app/controllers/things_controller.rb --
class ThingsController < ActionController::Base
  def x
    authorize! :read, Thing.find(params[:id])
  end
end
`},
		{"all of fiber is for one path", "GET /users/:id", "", matrixGo(`func routes(app *fiber.App) {
	app.All("/users", requireAuth)
	app.Get("/users/:id", a)
}`, "")},
		{"all of fiber for the same path", "GET /users/:id", "requireAuth authentication router", matrixGo(`func routes(app *fiber.App) {
	app.All("/users/:key", requireAuth)
	app.Get("/users/:id", a)
}`, "")},
		{"all of fiber with a star", "GET /users/:id", "requireAuth authentication router", matrixGo(`func routes(app *fiber.App) {
	app.All("/users/*", requireAuth)
	app.Get("/users/:id", a)
}`, "")},
		{"use of fiber", "GET /users/:id", "requireAuth authentication router", matrixGo(`func routes(app *fiber.App) {
	app.Use("/users", requireAuth)
	app.Get("/users/:id", a)
}`, "")},
		{"permissions of a method", "ANY /x/", "IsAuthenticated authentication class, IsOwner authorization class", matrixDRF(`        first = [IsAuthenticated]
        more = [IsOwner]
        return [permission() for permission in first + more]`)},
		{"permissions of a method that matches", "ANY /x/", "", matrixDRF(`        match self.action:
            case "list": return [IsOwner()]
        return [IsAuthenticated()]`)},
		{"permissions of another language", "GET /x", "", `
-- config/routes.rb --
Rails.application.routes.draw do
  get "/x", to: "things#x"
end
-- app/controllers/things_controller.rb --
class ThingsController < ActionController::Base
  def x; end
  def get_permissions
    [IsAuthenticated]
  end
end
`},
		{"permissions of a method for each action", "ANY /x/", "", matrixDRF(`        if self.request.method == "POST":
            return [IsAdminUser()]
        return [IsAuthenticated()]`)},
		{"no permissions for some actions", "ANY /x/", "", matrixDRF(`        perms = {"list": [AllowAny()]}
        return perms.get(self.action, [IsAuthenticated()])`)},
		{"no permissions", "ANY /x/", "open: marked as open: AllowAny", matrixDRF(`        return [AllowAny()]`)},
		{"no permissions under a condition", "ANY /x/", "", matrixDRF(`        if self.action == "list":
            return [AllowAny()]
        return super().get_permissions()`)},
		{"login for all but one path", "GET /x", "expressJwt authentication router", matrixJS(`app.use(expressJwt({ secret: key }).unless({ useOriginalUrl: false, path: ["/y"] }));
app.get("/x", (req, res) => 1);`)},
		{"login for all but this path", "GET /x", "", matrixJS(`app.use(expressJwt({ secret: key }).unless({ useOriginalUrl: false, path: ["/y", "/x"] }));
app.get("/x", (req, res) => 1);`)},
		{"login for all but the path above", "GET /x/y", "expressJwt authentication router", matrixJS(`app.use(expressJwt({ secret: key }).unless({ path: "/x" }));
app.get("/x/y", (req, res) => 1);`)},
		{"all with a beginning", "GET /apis/x", "requireAuth authentication router", matrixJS(`app.all("/api*", requireAuth);
app.get("/apis/x", (req, res) => 1);`)},
		{"use with a beginning", "GET /ops/x", "requireAuth authentication router", matrixJS(`app.use("/ops*", requireAuth);
app.get("/ops/x", (req, res) => 1);`)},
		{"use with another beginning", "GET /x", "", matrixJS(`app.use("/ops*", requireAuth);
app.get("/x", (req, res) => 1);`)},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := matrixRoute(t, c.text, c.route); got != c.want {
				t.Errorf("got  %s\nwant %s", got, c.want)
			}
		})
	}
}

// Ruby calls a check without brackets. Any other name of this kind stays what it is.
func TestMatrixBareCalls(t *testing.T) {
	ix := build(t, `
-- a.rb --
class PapersController < ApplicationController
  def show
    authorize @paper
    verify_token = 1
    log_access @paper
    save verify_token
  end
end
-- a.cpp --
struct Page {
  Page(int id) : requireOwner(id) {}
  int requireOwner;
};
`)
	var got []string
	for _, c := range ix.Calls {
		got = append(got, c.Name)
	}
	if !slices.Equal(got, []string{"authorize"}) {
		t.Errorf("calls %q", got)
	}
}

// What app.all puts in front of other routes is no route, and neither is a request.
func TestMatrixRows(t *testing.T) {
	for line, want := range map[string]string{
		`app.all("/x", requireAuth);`:                                       "",
		`app.all("/x", auth.requireRole("admin"));`:                         "",
		`app.route("/x").all(load).get(show);`:                              "GET /x",
		`app.route("/x").all(show);`:                                        "ANY /x",
		`app.route("/x").all(requireAuth);`:                                 "",
		`app.all("/x", requireAuth, show);`:                                 "ANY /x",
		`app.all("/x", toNodeHandler(auth));`:                               "ANY /x",
		`app.all("/x", requireAuth(show));`:                                 "",
		`app.get("/x", requireAuth);`:                                       "GET /x",
		`app.all("/x", adminX); function adminX(req, res) { res.json(1); }`: "ANY /x",
		`app.all("/x", adminX); async function adminX(req, res, next) { try { res.json(1); } catch (e) { next(e); } }`:               "ANY /x",
		`app.all("/x", adminX("a")); function adminX(role) { return function (req, res, next) { res.json(role); }; }`:                "ANY /x",
		`app.all("/x", adminX); function adminX(req, res, next) { if (!req.user) return res.sendStatus(401); next(); }`:              "",
		`app.all("/x", adminX); function adminX(req, res, next) { return check(role)(req, res, next); }`:                             "",
		`app.all("/x", adminX("a")); function adminX(role) { return (req, res, next) => can(role) ? next() : res.sendStatus(403); }`: "",
		`app.route("/x").get(show).all(requireAuth);`:                                                                                "GET /x",
		`app.route("/x").get(show).post(show);`:                                                                                      "GET|POST /x",
		`app.route("/x").get(show).post(csrf, show);`:                                                                                "GET /x POST /x",
		`app.route("/x").get(show); axios.get("/y");`:                                                                                "GET /x",
		`const r = await api.get("/x").then(requested);`:                                                                             "",
		`server.get("/x");`:                       "",
		`func a(c *client) { c.Get("/x") }`:       "",
		`func a(r chi.Router) { r.Get("/x", b) }`: "GET /x",
	} {
		text := matrixJS(line)
		if strings.HasPrefix(line, "func") {
			text = matrixGo(line, "")
		}
		m := newMatrixBuild(context.Background(), build(t, text))
		rows, _ := m.rows("")
		var got []string
		for _, r := range rows {
			got = append(got, r.Method+" "+r.Path)
		}
		slices.Sort(got)
		if strings.Join(got, " ") != want {
			t.Errorf("%s: %q, want %q", line, got, want)
		}
	}
}

// A guard that holds for some requests does not count, and says so in the reason.
func TestMatrixSome(t *testing.T) {
	routes := `app.get("/a", requireAuth, (req, res) => 1);
app.post("/a", requireAuth, (req, res) => 1);
app.get("/a/:id", requireAuth, (req, res) => 1);
app.put("/a/:id", requireAuth, (req, res) => 1);
app.patch("/a/:id", requireAuth, (req, res) => 1);
app.delete("/a/:id", (req, res) => 1);`
	rails := `
-- config/routes.rb --
Rails.application.routes.draw do
  resources :pens, only: [:index, :create, :show, :update]
  resources :cups, only: [:destroy]
end
-- app/controllers/pens_controller.rb --
class PensController < ActionController::Base
  before_action :require_login
  def index; end
  def create; end
  def show; end
  def update; end
end
-- app/controllers/cups_controller.rb --
class CupsController < ActionController::Base
  before_action :require_login, if: :json?, only: :destroy
  def destroy; end
end
`
	if res := matrixOf(t, rails); len(res.Invariants) != 1 || res.Invariants[0].Confidence != "medium" || !strings.Contains(res.Invariants[0].Outliers[0].Reason, "require_login is only asked for some requests") {
		t.Errorf("rails: %+v", res.Invariants)
	}
	views := "-- urls.py --\nfrom django.urls import path\nimport views\nurlpatterns = [\n"
	classes := "-- views.py --\n"
	for i := range 6 {
		views += fmt.Sprintf("    path(\"x/<int:id>/a%d/\", views.X%d.as_view()),\n", i, i)
		body := "    permission_classes = [IsAuthenticated]\n"
		if i == 5 {
			body = "    def get_permissions(self):\n        if self.request.method == \"POST\":\n            return [IsAdminUser()]\n        return [IsAuthenticated()]\n"
		}
		classes += fmt.Sprintf("class X%d(APIView):\n%s    def get(self, request, id): return 1\n", i, body)
	}
	if res := matrixOf(t, views+"]\n"+classes); len(res.Invariants) != 1 || res.Invariants[0].Confidence != "medium" || !strings.Contains(res.Invariants[0].Outliers[0].Reason, "IsAdminUser is only asked for some requests") {
		t.Errorf("django: %+v", res.Invariants)
	}
	for use, want := range map[string]string{
		"":                                "high",
		"app.use(/^\\/a/, requireLogin);": "medium",
		"app.use(new RegExp(prefix), requireLogin);":                       "medium",
		"app.use(basePath, requireLogin);":                                 "medium",
		"app.use(/^\\/a/, compression());":                                 "high",
		"app.use(requireLogin().unless({ path: [\"/a/:id\"] }));":          "medium",
		"app.use(requireLogin().unless({ path: [\"/b\", /^\\/a/] }));":     "medium",
		"app.use(requireLogin().unless({ path: [{ url: \"/a/:id\" }] }));": "medium",
		"app.use(requireLogin().unless(isOpen));":                          "medium",
		"app.use(compression().unless({ path: [\"/a/:id\"] }));":           "high",
	} {
		res := matrixOf(t, matrixJS(use+"\n"+routes))
		if len(res.Invariants) != 1 || res.Invariants[0].Confidence != want {
			t.Errorf("%s: %q, want %s", use, matrixOutliers(res), want)
			continue
		}
		if said := strings.Contains(res.Invariants[0].Outliers[0].Reason, "requireLogin is only asked for some requests"); said != (want == "medium") {
			t.Errorf("%s: %s", use, res.Invariants[0].Outliers[0].Reason)
		}
	}
}

// Where a handler lets people in, or a path says nothing about whether a write is open.
func TestMatrixOpenMore(t *testing.T) {
	for _, c := range []struct {
		method, path, does string
		open               bool
	}{
		{"POST", "/api/session", "login", true},
		{"POST", "/session", "create session", true},
		{"POST", "/password-recovery/{email}", "recover password", true},
		{"POST", "/api/access", strings.Join(nameWords("login_for_access_token"), " "), true},
		{"POST", "/api/access", "", false},
		{"POST", "/api/session", "save", true},
		{"DELETE", "/api/session", "save", false},
		{"POST", "/api/sessions", "", true},
		{"POST", "/auth/sessions", "", true},
		{"DELETE", "/api/sessions/{id}", "", false},
		{"POST", "/api/sessions/{id}", "", false},
		{"POST", "/games/sessions", "", false},
		{"POST", "/api/auth", "", true},
		{"POST", "/auth/token", "", true},
		{"POST", "/api/v1/token", "", true},
		{"POST", "/api/tokens", "", false},
		{"POST", "/api/projects/{id}/token", "", false},
		{"POST", "/projects/{id}/auth/token", "", false},
		{"POST", "/api/token/rules", "", false},
		{"POST", "/api/authenticate", "", true},
		{"POST", "/users/authenticate", "", true},
		{"POST", "/api/verify-email", "", true},
		{"GET", "/api/verify-email/{token}", "", true},
		{"POST", "/api/auth/magic-link", "", true},
		{"POST", "/projects/{id}/magic-link", "", false},
		{"POST", "/api/auth/otp/verify", "", true},
		{"POST", "/api/otp/verify", "", true},
		{"POST", "/api/otp/devices", "", false},
		{"POST", "/api/verify", "", false},
		{"POST", "/users/{id}/otp/verify", "", false},
		{"POST", "/api/auth/google", "", true},
		{"GET", "/auth/github", "", true},
		{"DELETE", "/auth/github", "", false},
		{"POST", "/auth/google/keys", "", false},
		{"POST", "/api/google", "", false},
		{"DELETE", "/admin/{id}", "logout user", false},
		{"POST", "/classes/session", "create session", false},
		{"DELETE", "/users/{id}", "sign out", false},
		{"GET", "/saml/metadata", "", true},
		{"POST", "/saml/acs", "", true},
		{"POST", "/oauth/token", "", true},
		{"GET", "/oauth/clients/{id}", "", true},
		{"DELETE", "/oauth/clients/{id}", "", false},
		{"POST", "/oauth/clients", "", false},
		{"PUT", "/orgs/{id}/sso", "", false},
		{"POST", "/orgs/{id}/saml", "", false},
		{"POST", "/devices/register", "", false},
		{"POST", "/auth/register", "", true},
		{"POST", "/api/register", "", true},
		{"GET", "/events/{id}/register", "", false},
		{"GET", "/status", "", true},
		{"POST", "/status", "", false},
		{"PUT", "/version", "", false},
		{"POST", "/metrics", "", false},
	} {
		r := &matrixRow{MatrixRoute: MatrixRoute{Method: c.method, Path: c.path}, does: c.does, segments: matrixSegments(c.path), write: matrixWrites(c.method), object: strings.Contains(c.path, "{")}
		if got := r.explain(guardsFound{}); (got != "") != c.open {
			t.Errorf("%s %s %s: %q", c.method, c.path, c.does, got)
		}
	}
}

func TestMatrixSignature(t *testing.T) {
	for _, c := range []struct {
		body string
		want bool
	}{
		{`const event = stripe.webhooks.constructEvent(req.body, sig, secret);`, true},
		{`if (!crypto.timingSafeEqual(a, b)) return res.end();`, true},
		{`if (!verifySignature(req)) return res.end();`, true},
		{`const sig = req.headers["x-hub-signature-256"];
  if (sig !== expected) return res.end();`, true},
		{`if (req.get("X-Signature") !== expected) return res.end();`, true},
		{`const sig = req.headers["x-signature"];
  log(sig);`, false},
		{`const sig = req.headers["x-signature"];
  if (sig === undefined) return res.end();`, false},
		{`const hash = crypto.createHmac("sha256", secret).update(req.body.name).digest("hex");`, false},
		{`const url = storage.createSignature(req.body.name);`, false},
	} {
		got := matrixRoute(t, matrixJS("app.post(\"/hooks/x\", (req, res) => {\n  "+c.body+"\n  res.json(1);\n});"), "POST /hooks/x")
		if strings.Contains(got, "signature") != c.want {
			t.Errorf("%s: %q", c.body, got)
		}
	}
}

// The first text of the call that declares a route is empty where the path is that of the router.
func TestMatrixEmptyPath(t *testing.T) {
	const text = "-- a.go --\npackage a\n\nfunc routes(g *gin.RouterGroup) {\n\tlog(name); g.POST(\"\", requireAuth, a)\n\tlog(\"\"); g.POST(\"/x\", requireAuth, a)\n}\n"
	ix := build(t, text)
	m := newMatrixBuild(context.Background(), ix)
	x := m.file("a.go")
	for _, c := range []struct {
		path string
		line int
		want string
	}{{"/", 4, "POST"}, {"/orders/", 4, "POST"}, {"/x", 4, "log"}, {"/x", 5, "POST"}} {
		at := x.registration(sourceintel.SourceRoute{Path: c.path, Line: c.line, File: "a.go"})
		if at < 0 || x.word(at) != c.want {
			t.Errorf("%s in line %d: token %d", c.path, c.line, at)
		}
	}
	row := m.safeRow(ix.File("a.go"), sourceintel.SourceRoute{Method: "POST", Path: "/", Line: 4, File: "a.go", Handler: "a"}, nil)
	if row == nil || len(row.Guards) != 1 || row.Guards[0].Name != "requireAuth" {
		t.Errorf("%+v", row)
	}
}

// A secret in a path is found before the path is cut.
func TestMatrixSecretAtTheCut(t *testing.T) {
	secret := "AKIA" + strings.Repeat("Q7", 8)
	for _, n := range []int{maxNameBytes - 60, maxNameBytes - 30, maxNameBytes - 14, maxNameBytes - 8, maxNameBytes - 4} {
		path := "/things/" + strings.Repeat("a", n-9) + "/" + secret + "/x"
		var b strings.Builder
		for i := range 5 {
			fmt.Fprintf(&b, "app.post(\"%s%d\", requireAuth, (req, res) => 1);\n", path, i)
		}
		fmt.Fprintf(&b, "app.post(\"%s\", (req, res) => 1);\n", path)
		data, err := json.Marshal(matrixOf(t, matrixJS(b.String())))
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(sourceintel.RedactSecrets(string(data)), secret[:8]) { // as the tool shows it
			t.Errorf("%d: a part of the secret is left", n)
		}
	}
	r := &matrixRow{MatrixRoute: MatrixRoute{Method: "GET", Path: "/x"}, segments: []string{"swagger-" + strings.Repeat("a", 20) + "-" + secret}}
	if got := r.explain(guardsFound{}); !strings.HasPrefix(got, "public path: swagger") || strings.Contains(got, secret[:8]) {
		t.Error(got)
	}
}

func TestMatrixHandlerText(t *testing.T) {
	res := matrixOf(t, `
-- routes/web.php --
<?php
Route::controller(OrderController::class)->middleware('auth')->group(function () {
    Route::delete('/orders/{order}', 'destroy')->withoutMiddleware('auth');
    Route::get('/orders', 'index');
});
`)
	if len(res.Unguarded) != 1 || res.Unguarded[0].Handler != "'destroy'" {
		t.Errorf("%+v", res.Unguarded)
	}
}

// Many routes that share a class or long helpers must not each read them again.
func TestMatrixHostileShapes(t *testing.T) {
	routes := 1500 / min(slowdown, 5)
	for _, c := range []struct {
		name string
		text func(b *strings.Builder)
	}{
		{"long helpers", func(b *strings.Builder) {
			b.WriteString("-- r.go --\npackage a\nimport \"net/http\"\nfunc r(m *http.ServeMux) {\n")
			for i := range routes {
				fmt.Fprintf(b, "m.HandleFunc(\"/x%d\", h%d)\n", i, i)
			}
			b.WriteString("}\n-- h.go --\npackage a\nimport \"net/http\"\n")
			for i := range routes {
				fmt.Fprintf(b, "func h%d(w http.ResponseWriter, r *http.Request) { c0(r); c1(r); c2(r) }\n", i)
			}
			for f := range 3 {
				fmt.Fprintf(b, "-- c%d.go --\npackage a\nimport \"net/http\"\nfunc c%d(r *http.Request) {\n%s}\n", f, f, strings.Repeat("if x := look(r); x != nil { y = x }\n", 4000/min(slowdown, 5)))
			}
		}},
		{"filters of rails", func(b *strings.Builder) {
			b.WriteString("-- config/routes.rb --\nRails.application.routes.draw do\n")
			for i := range routes {
				fmt.Fprintf(b, "  get \"/x%d\", to: \"pens#a%d\"\n", i, i)
			}
			b.WriteString("end\n-- app/controllers/pens_controller.rb --\nclass PensController < ApplicationController\n")
			for i := range 2 * routes {
				fmt.Fprintf(b, "  before_action :f%d, only: :a1\n", i)
			}
			for i := range routes {
				fmt.Fprintf(b, "  def a%d\n  end\n", i)
			}
			b.WriteString("end\n")
		}},
		{"middleware of laravel", func(b *strings.Builder) {
			b.WriteString("-- routes/web.php --\n<?php\nuse App\\Http\\Controllers\\PenController;\n")
			for i := range routes {
				fmt.Fprintf(b, "Route::get('/x%d', [PenController::class, 'a%d']);\n", i, i)
			}
			b.WriteString("-- app/Http/Controllers/PenController.php --\n<?php\nnamespace App\\Http\\Controllers;\nclass PenController extends Controller {\n  public function __construct() {\n")
			for i := range 2 * routes {
				fmt.Fprintf(b, "    $this->middleware('auth')->only('a%d');\n", i)
			}
			b.WriteString("  }\n")
			for i := range routes {
				fmt.Fprintf(b, "  public function a%d() {}\n", i)
			}
			b.WriteString("}\n")
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			var b strings.Builder
			c.text(&b)
			ix := build(t, b.String())
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			start := time.Now()
			res := ix.Matrix(ctx, MatrixQuery{})
			t.Logf("%d routes in %v", res.RoutesTotal, time.Since(start))
			m := newMatrixBuild(ctx, ix)
			m.rows("")
			looks := 0 // at tokens, which no slow machine changes
			for _, x := range m.files {
				looks += x.looks
			}
			if looks > 5_000_000 {
				t.Errorf("%d looks", looks)
			}
			if res.RoutesTotal != routes || slices.Contains(res.Truncated, matrixLate) {
				t.Errorf("%d of %d routes, %q", res.RoutesTotal, routes, res.Truncated)
			}
		})
	}
}
