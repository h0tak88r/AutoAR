package codegraph

import (
	"context"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
	"time"
)

// matrixText returns a project with, or without, what stands between the marks @@.
func matrixText(text string, gap bool) string {
	parts := strings.Split(text, "@@")
	for i := range parts {
		if gap && i%2 == 1 {
			parts[i] = ""
		}
	}
	return strings.Join(parts, "")
}

func matrixOf(t *testing.T, text string) MatrixResult {
	t.Helper()
	return build(t, text).Matrix(context.Background(), MatrixQuery{})
}

// matrixOutliers returns the routes without a guard, those with an explanation in brackets.
func matrixOutliers(res MatrixResult) []string {
	out := []string{}
	for _, inv := range res.Invariants {
		for _, o := range inv.Outliers {
			line := fmt.Sprintf("%s %s%s %s %d/%d %s", o.Method, o.Mount, o.Path, inv.Kind, inv.Holds, inv.Of, o.Confidence)
			if o.Explained != "" {
				line = "(" + line + ")"
			}
			out = append(out, line)
		}
	}
	return out
}

// matrixRoute returns the guards of a route as name kind way, and why it may be open.
func matrixRoute(t *testing.T, text, route string) string {
	t.Helper()
	ix := build(t, text)
	m := newMatrixBuild(context.Background(), ix)
	rows, _ := m.rows("")
	for _, r := range rows {
		if r.Method+" "+r.Mount+r.Path == route {
			var out []string
			for _, g := range r.Guards {
				out = append(out, g.Name+" "+g.Kind+" "+g.Way)
			}
			if r.explained != "" {
				out = append(out, "open: "+r.explained)
			}
			return strings.Join(out, ", ")
		}
	}
	for _, r := range rows {
		t.Logf("%s %s%s", r.Method, r.Mount, r.Path)
	}
	t.Fatalf("no route %s", route)
	return ""
}

func TestMatrixFrameworks(t *testing.T) {
	for _, p := range matrixProjects {
		t.Run(p.name, func(t *testing.T) {
			res := matrixOf(t, matrixText(p.text, true))
			if got := matrixOutliers(res); !slices.Equal(got, []string{p.want}) {
				t.Errorf("with a gap: %q, want %q", got, p.want)
			}
			if want := strings.Join(strings.Fields(p.want)[:2], " "); len(res.Unguarded) != 1 || res.Unguarded[0].Method+" "+res.Unguarded[0].Mount+res.Unguarded[0].Path != want {
				t.Errorf("unguarded %v, want %s", res.Unguarded, want)
			}
			if res = matrixOf(t, matrixText(p.text, false)); len(res.Invariants) > 0 || len(res.Unguarded) > 0 {
				t.Errorf("without a gap: %q, unguarded %v", matrixOutliers(res), res.Unguarded)
			}
		})
	}
}

// matrixOrg is a service whose handlers check the member themselves. Line 1 of the
// handler of route skip is left out.
func matrixOrg(routes, skip int) string {
	var reg, funcs strings.Builder
	for i := range routes {
		method := []string{"Get", "Post", "Put", "Delete"}[i%4]
		fmt.Fprintf(&reg, "\tr.%s(\"/api/org/{id}/thing%d\", s.handle%d)\n", method, i, i)
		check := "\tif err := s.requireOrgMember(r); err != nil {\n\t\thttp.Error(w, \"no\", 403)\n\t\treturn\n\t}\n"
		if i == skip {
			check = "\t// s.requireOrgMember(r) is not needed here\n"
		}
		fmt.Fprintf(&funcs, "func (s *Server) handle%d(w http.ResponseWriter, r *http.Request) {\n%s\ts.store.Do(%d)\n}\n\n", i, check, i)
	}
	return "-- go.mod --\nmodule example.com/org\n-- a.go --\npackage org\n\nfunc (s *Server) routes(r chi.Router) {\n" + reg.String() + "}\n-- b.go --\npackage org\n\n" +
		"type Server struct{ store *Store }\n\nfunc (s *Server) requireOrgMember(r *http.Request) error { return nil }\n\n" + funcs.String()
}

func TestMatrixOneOfTwenty(t *testing.T) {
	res := matrixOf(t, matrixOrg(20, 7))
	if len(res.Invariants) != 1 || res.Schema != InvariantSchema || res.RoutesTotal != 20 {
		t.Fatalf("%+v", res)
	}
	inv := res.Invariants[0]
	if inv.Group != "/api/org/{} in a.go" || inv.Kind != guardTenant || !slices.Equal(inv.Guard, []string{"requireOrgMember"}) || inv.Holds != 19 || inv.Of != 20 || inv.Confidence != "high" {
		t.Errorf("%+v", inv)
	}
	if o := inv.Outliers[0]; len(inv.Outliers) != 1 || o.Method != "DELETE" || o.Path != "/api/org/{id}/thing7" || o.Handler != "example.com/org.Server.handle7" || o.File != "a.go" || o.Line != 11 || o.Reason == "" || len(o.Guards) != 0 {
		t.Errorf("%+v", inv.Outliers)
	}
	if e := inv.Examples; len(e) != 3 || len(e[0].Guards) != 1 || e[0].Guards[0] != (RouteGuard{"requireOrgMember", guardTenant, "handler", "b.go", 8}) && e[0].Guards[0].File != "b.go" {
		t.Errorf("%+v", e)
	}
	if got := matrixOutliers(matrixOf(t, matrixOrg(20, -1))); len(got) != 0 {
		t.Errorf("no gap: %q", got)
	}
	if other := matrixOf(t, matrixOrg(20, 7)); other.Invariants[0].ID != inv.ID || other.Invariants[0].Outliers[0].ID != inv.Outliers[0].ID {
		t.Error("another id")
	}
	if other := matrixOf(t, matrixOrg(20, 8)); other.Invariants[0].ID != inv.ID || other.Invariants[0].Outliers[0].ID == inv.Outliers[0].ID {
		t.Error("the id is not that of the group, or not that of the route")
	}
}

// Go code around the routes of one server: funcs are handlers of the names a to z.
func matrixGo(routes, funcs string) string {
	var b strings.Builder
	b.WriteString("-- go.mod --\nmodule example.com/x\n-- a.go --\npackage x\n\n" + routes + "\n-- b.go --\npackage x\n\n" + funcs + "\n")
	for c := 'a'; c <= 'z'; c++ {
		if !strings.Contains(funcs, "func "+string(c)+"(") {
			fmt.Fprintf(&b, "\nfunc %c(w http.ResponseWriter, r *http.Request) { work(w) }\n", c)
		}
	}
	return b.String()
}

func TestMatrixGuards(t *testing.T) {
	for _, c := range []struct{ name, route, want, text string }{
		{"group", "GET /x", "requireAuth authentication router", matrixGo(`func routes(r chi.Router) {
	r.Group(func(r chi.Router) {
		r.Use(requireAuth)
		r.Get("/x", a)
	})
	r.Get("/y", b)
}`, "")},
		{"group next to it", "GET /y", "", matrixGo(`func routes(r chi.Router) {
	r.Group(func(r chi.Router) {
		r.Use(requireAuth)
		r.Get("/x", a)
	})
	r.Get("/y", b)
}`, "")},
		{"use behind the route", "GET /x", "", matrixGo(`func routes(r chi.Router) {
	r.Get("/x", a)
	r.Use(requireAuth)
}`, "")},
		{"wrapped twice, with logs", "GET /x", "requireAuth authentication registration, adminOnly authorization registration", matrixGo(`func routes(m *http.ServeMux) {
	m.Handle("GET /x", logging(requireAuth(adminOnly(http.HandlerFunc(a)))))
}`, "")},
		{"names that say nothing", "GET /x", "", matrixGo(`func routes(r chi.Router) {
	r.Use(middleware.RequestID, middleware.Logger, middleware.Recoverer, cors.Handler(opts), middleware.Timeout(60))
	r.Get("/x", a)
}`, "")},
		{"unknown name that refuses", "GET /x", "gate authentication router", matrixGo(`func routes(r chi.Router) {
	r.Use(gate)
	r.Get("/x", a)
}`, `func gate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X") == "" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}`)},
		{"unknown name that only looks at the status", "GET /x", "", matrixGo(`func routes(r chi.Router) {
	r.Use(count)
	r.Get("/x", a)
}`, `func count(next http.Handler) http.Handler {
	if status == http.StatusUnauthorized {
		failures++
	}
	return next
}`)},
		{"router of a caller", "GET /admin/x", "requireAuth authentication router", matrixGo(`func routes(r chi.Router) {
	r.Route("/admin", func(r chi.Router) {
		r.Use(requireAuth)
		admin(r)
	})
}

func admin(r chi.Router) { r.Get("/x", a) }`, "")},
		{"two callers, one without", "GET /x", "", matrixGo(`func routes(r, p chi.Router) {
	r.Use(requireAuth)
	admin(r)
	admin(p)
}

func admin(r chi.Router) { r.Get("/x", a) }`, "")},
		{"list of middleware", "GET /x", "requireAuth authentication router", matrixGo(`func routes(m *http.ServeMux) {
	chain := alice.New(logging, requireAuth)
	m.Handle("GET /x", chain.ThenFunc(a))
}`, "")},
		{"the router is wrapped at the end", "GET /x", "requireAuth authentication router", matrixGo(`func routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /x", a)
	return requireAuth(mux)
}`, "")},
		{"in the handler", "GET /x", "currentUser authentication handler", matrixGo(`func routes(r chi.Router) { r.Get("/x", a) }`, `func a(w http.ResponseWriter, r *http.Request) {
	u := currentUser(r)
	if u == nil {
		http.Error(w, "no", 401)
		return
	}
}`)},
		{"in the handler without a way out", "GET /x", "", matrixGo(`func routes(r chi.Router) { r.Get("/x", a) }`, `func a(w http.ResponseWriter, r *http.Request) {
	u := currentUser(r)
	log.Print(u)
}`)},
		{"open when it holds", "GET /x", "", matrixGo(`func routes(r chi.Router) { r.Get("/x", a) }`, `func a(w http.ResponseWriter, r *http.Request) {
	if isAdmin(r) {
		writeAll(w)
		return
	}
	writeSome(w)
}`)},
		{"work with the same words", "POST /x", "", matrixGo(`func routes(r chi.Router) { r.Post("/x", a) }`, `func a(w http.ResponseWriter, r *http.Request) {
	u, err := createUser(name)
	if err != nil {
		return
	}
	if err := checkEmail(u.Email); err != nil {
		return
	}
	if !checkUserExists(u.ID) {
		return
	}
}`)},
		{"in a helper", "GET /x", "requireAuth authentication helper", matrixGo(`func routes(r chi.Router) { r.Get("/x", a) }`, `func a(w http.ResponseWriter, r *http.Request) {
	begin(w, r)
	work(w)
}

func begin(w http.ResponseWriter, r *http.Request) { requireAuth(w, r) }`)},
		{"own answer", "GET /x", "own check authorization handler", matrixGo(`func routes(r chi.Router) { r.Get("/x", a) }`, `func a(w http.ResponseWriter, r *http.Request) {
	if owner[r.PathValue("id")] != r.Header.Get("X-Id") {
		http.Error(w, "no", http.StatusForbidden)
		return
	}
}`)},
		{"own answer behind the login", "GET /x", "currentUser authentication handler, own check authorization handler", matrixGo(`func routes(r chi.Router) { r.Get("/x", a) }`, `func a(w http.ResponseWriter, r *http.Request) {
	u := currentUser(r)
	if u == nil {
		http.Error(w, "no", 401)
		return
	}
	if u.ID != r.PathValue("id") {
		http.Error(w, "no", 403)
		return
	}
}`)},
		{"in a comment", "GET /x", "", matrixGo(`func routes(r chi.Router) {
	// r.Use(requireAuth)
	r.Get("/x", a) // requireAuth
}`, "")},
		{"path of use", "GET /api/x", "requireAuth authentication router", `
-- a.js --
const app = express();
app.use("/api", requireAuth);
app.use("/apiary", adminOnly);
app.get("/api/x", (req, res) => res.json(1));
`},
		{"inline middleware", "GET /x", "(inline) authentication registration", `
-- a.js --
const app = express();
app.get("/x", (req, res, next) => { if (!req.user) { return res.sendStatus(401); } next(); }, (req, res) => res.json(1));
`},
		{"handlers in a list", "POST /x", "requireAuth authentication registration, isOwner authorization registration", `
-- a.js --
const app = express();
app.post("/x", [requireAuth, isOwner, save]);
function save(req, res) {}
`},
		{"router that is called auth", "GET /x", "", `
-- a.js --
const auth = require("./auth");
const app = express();
app.use(auth);
app.get("/x", (req, res) => res.json(1));
-- auth.js --
const router = require("express").Router();
router.post("/login", (req, res) => res.json(1));
module.exports = router;
`},
		{"rate limit and csrf", "POST /x", "rateLimiter rate_limit router, csrfProtection csrf router", `
-- a.js --
const app = express();
app.use(rateLimiter, csrfProtection, helmet());
app.post("/x", (req, res) => res.json(1));
`},
		{"early return in script", "GET /x", "isOwner authorization handler", `
-- a.js --
const app = express();
app.get("/x", async (req, res) => {
  if (!(await isOwner(req.user, req.params.id))) return res.end();
  res.json(1);
});
`},
		{"flask, raise", "GET /x", "is_admin authorization handler", `
-- a.py --
app = Flask(__name__)

@app.route("/x")
def x():
    if not is_admin(g.user):
        raise Stop()
    return "x"
`},
		{"rocket guard", "GET /x", "User authentication parameter", `
-- a.rs --
#[get("/x")]
fn x(user: User, db: Db) -> String { String::new() }
`},
		{"spring class, open method", "GET /x", "open: marked as open: permitAll", `
-- A.java --
@RestController
@PreAuthorize("hasRole('X')")
class A {
    @GetMapping("/x")
    @PreAuthorize("permitAll()")
    String x() { return ""; }
}
`},
		{"spring parameter", "GET /x", "AuthenticationPrincipal authentication parameter", `
-- A.java --
@RestController
class A {
    @GetMapping("/x")
    String x(@AuthenticationPrincipal User user) { return ""; }
}
`},
		{"base controller", "GET /x", "Authorize authentication class", `
-- A.cs --
[Authorize]
public class Base : ControllerBase { }

public class A : Base
{
    [HttpGet("/x")]
    public IActionResult X() { return Ok(); }
}
`},
		{"rails parent and skip", "GET /x", "open: marked as open: skip_before_action", `
-- config/routes.rb --
Rails.application.routes.draw do
  get "/x", to: "things#x"
end
-- app/controllers/application_controller.rb --
class ApplicationController < ActionController::Base
  before_action :authenticate_user!
end
-- app/controllers/things_controller.rb --
class ThingsController < ApplicationController
  skip_before_action :authenticate_user!, only: [:x]
  def x; end
end
`},
		{"rails module", "GET /admin/users", "require_admin authorization class", `
-- config/routes.rb --
Rails.application.routes.draw do
  namespace :admin do
    resources :users
  end
  resources :users
end
-- app/controllers/admin/base_controller.rb --
class Admin::BaseController < ActionController::Base
  before_action :require_admin
end
-- app/controllers/admin/users_controller.rb --
module Admin
  class UsersController < BaseController
    before_action :set_user
    def index; end
  end
end
-- app/controllers/users_controller.rb --
class UsersController < ActionController::Base
  def index; end
  def destroy; end
end
`},
		{"flask guard with a decorator", "GET /a/x", "login_required authentication router", `
-- a.py --
bp = Blueprint("a", __name__, url_prefix="/a")

@bp.before_request
@login_required
def before():
    pass

@bp.get("/x")
def x():
    return 1
`},
		{"laravel groups", "POST /v1/b/c", "can.create authorization router, auth authentication router", `
-- routes/api.php --
<?php
Route::group(['middleware' => ['auth:sanctum'], 'prefix' => 'v1'], function () {
    Route::prefix('b')->group(function () {
        Route::post('/c', [A::class, 'store'])->middleware('can.create');
    });
});
`},
		{"laravel without", "POST /x", "", `
-- routes/api.php --
<?php
Route::middleware('auth')->group(function () {
    Route::post('/x', [A::class, 'store'])->withoutMiddleware('auth');
});
`},
		{"axum in parts", "GET /me", "auth authentication router", `
-- a.rs --
use axum::Router;
fn app() -> Router {
    let mine = Router::new().route("/me", get(me));
    let public = Router::new().route("/items", get(items));
    Router::new().merge(public).merge(mine.layer(from_fn(auth)))
}
async fn me() {}
async fn items() {}
`},
		{"axum merged below a layer", "GET /me", "auth authentication router", `
-- a.rs --
use axum::Router;
fn app() -> Router {
    let mine: Router = Router::new().route("/me", get(me));
    Router::new().merge(mine).layer(from_fn(auth)).route("/open", get(me))
}
async fn me() {}
`},
		{"axum behind the layer", "GET /me", "", `
-- a.rs --
use axum::Router;
fn app() -> Router {
    Router::new().route("/x", get(me)).layer(from_fn(auth)).route("/me", get(me))
}
async fn me() {}
`},
		{"router that is called public", "GET /x", "open: marked as open: publicGroup", matrixGo(`func routes(r *gin.Engine) {
	publicGroup := r.Group("/")
	publicGroup.GET("/x", a)
}`, "")},
		{"function that is called public", "GET /x", "open: marked as open: publicRoutes", matrixGo(`func publicRoutes(r *gin.Engine) { r.GET("/x", a) }`, "")},
		{"axum with many routes", "GET /me", "auth authentication router", "\n-- a.rs --\nuse axum::Router;\nfn app() -> Router {\n    let mine = Router::new()" +
			strings.Repeat(".route(\"/x\", get(me))", 20) + ".route(\"/me\", get(me))" + strings.Repeat(".route(\"/y\", get(me))", 20) + ";\n    Router::new().nest(\"/\", mine).layer(from_fn(auth))\n}\nasync fn me() {}\n"},
		{"router that a route is declared with", "GET /x", "", matrixGo(`func main() {
	m := http.NewServeMux()
	m.HandleFunc("GET /x", a)
	handle(m, "GET /y", requireAuth, b)
}`, "func handle(m *http.ServeMux, p string, g Guard, h http.HandlerFunc) { m.HandleFunc(p, h) }")},
		{"function that tests call often", "GET /x", "requireAuth authentication router", matrixGo("func main() { http.ListenAndServe(\":80\", requireAuth(app())) }\n\nfunc app() http.Handler {\n\tm := http.NewServeMux()\n\tm.HandleFunc(\"GET /x\", a)\n\treturn m\n}", "") +
			"\n-- app_test.go --\npackage x\n\nfunc TestApp(t *testing.T) {\n" + strings.Repeat("\tapp()\n", 11*matrixCallers) + "}\n"},
		{"options of the object that a function is called on", "GET /x", "", matrixGo("func main() {\n\tsrv := New(WithExecPrivilege(true))\n\thttp.ListenAndServe(\":80\", srv.Handler())\n}\n\ntype Server struct{}\n\nfunc New(o Option) *Server { return &Server{} }\n\nfunc (s *Server) Handler() http.Handler {\n\tm := http.NewServeMux()\n\tm.HandleFunc(\"GET /x\", a)\n\treturn m\n}", "")},
		{"variable of the same name", "GET /x", "requireAuth authentication router", matrixGo(`func main() {
	r := http.NewServeMux()
	r.HandleFunc("GET /x", a)
	http.ListenAndServe(":80", requireAuth(r))
}

func other(r *Thing) { http.ListenAndServe(":81", log(r)) }

func third() {
	r := load()
	http.ListenAndServe(":82", log(r))
}

func (r *Thing) fourth() { http.ListenAndServe(":83", log(r)) }`, "")},
		{"router of the whole file", "GET /x", "requireAuth authentication router", matrixGo(`var api = http.NewServeMux()

func routes() { api.HandleFunc("GET /x", a) }

func main() { http.ListenAndServe(":80", requireAuth(api)) }`, "")},
		{"parameter with the name of the router", "GET /x", "requireAuth authentication router", matrixGo(`var api = http.NewServeMux()

func routes() { api.HandleFunc("GET /x", a) }

func main() { http.ListenAndServe(":80", requireAuth(api)) }

func other(api *Thing) { http.ListenAndServe(":81", log(api)) }`, "")},
		{"receiver with the name of the router", "GET /x", "requireAuth authentication router", matrixGo(`var api = http.NewServeMux()

func routes() { api.HandleFunc("GET /x", a) }

func main() { http.ListenAndServe(":80", requireAuth(api)) }

func (api *Thing) other() { http.ListenAndServe(":81", log(api)) }`, "")},
		{"router in a function in a function", "GET /api/x", "requireAuth authentication router", `
-- a.js --
function main() {
  const apiRouter = express.Router();
  apiRouter.get("/x", (req, res) => 1);
  function start() { app.use("/api", requireAuth, apiRouter); }
  start();
}
`},
		{"router in a closure", "GET /x", "requireAuth authentication router", matrixGo(`func main() {
	api := http.NewServeMux()
	api.HandleFunc("GET /x", a)
	run(func() { http.ListenAndServe(":80", requireAuth(api)) })
}`, "")},
		{"guard behind many declarations", "GET /x", "requireAuth authentication router", matrixGo("func main() {\n\tm := http.NewServeMux()\n\tm.HandleFunc(\"GET /x\", a)\n"+
			strings.Repeat("\thandle(m, \"GET /y\", b)\n", 2*matrixPlaces)+"\thttp.ListenAndServe(\":80\", requireAuth(m))\n}", "")},
		{"choice", "GET /x", "", `
-- a.js --
app.get("/x", (req, res) => {
  const list = isAdmin(req) ? all : some;
  const who = currentUser(req) || "nobody";
  res.json(list);
});
`},
		{"or return", "GET /x", "is_admin authorization handler", `
-- a.php --
<?php
Route::get('/x', [A::class, 'x']);
class A {
    public function x() {
        is_admin($this->user) or die();
        return 1;
    }
}
`},
		{"rust question mark", "GET /x", "current_user authentication handler", `
-- a.rs --
#[get("/x")]
fn x(req: Request) -> Result<String, E> {
    current_user(&req)?;
    Ok(String::new())
}
`},
		{"router by reference", "GET /x", "requireAuth authentication router", matrixGo(`func main() {
	var r Router
	r.Use(requireAuth)
	routes(&r)
}

func routes(r *Router) { r.Get("/x", a) }`, "")},
		{"behind the route in its chain", "GET /x", "", `
-- a.js --
app.get("/x", (req, res) => 1).use(requireAuth);
`},
		{"router of another file", "GET /x", "requireAuth authentication router", `
-- a.js --
import { router } from "./router";
router.get("/x", (req, res) => 1);
-- router.js --
export const router = express.Router();
router.use(requireAuth);
`},
		{"words in an inline function", "GET /x", "", `
-- a.js --
app.get("/x", (req, res, next) => { count(requireAuth); next(); }, (req, res) => 1);
`},
		{"function that answers", "GET /x", "", `
-- a.js --
app.get("/x", (req, res) => { if (!req.query.a) { fail(res); } res.json(1); });
function fail(res) { res.status(403).end(); }
`},
		{"laravel controller", "GET /x", "auth authentication class", `
-- routes/web.php --
<?php
Route::get('/x', [ThingController::class, 'x']);
-- ThingController.php --
<?php
class ThingController {
    public function __construct() {
        $this->middleware('auth')->only('x');
        $this->middleware('can:edit')->except('x');
    }
    public function x() { return 1; }
}
`},
		{"django permission classes", "ANY /x/", "IsAuthenticated authentication class", `
-- urls.py --
from views import X
urlpatterns = [path("x/", X.as_view())]
-- views.py --
class Base(APIView):
    permission_classes = [IsAuthenticated]

class X(Base):
    def get(self, request):
        return 1
`},
		{"wrapped later", "GET /x", "adminOnly authorization router, requireAuth authentication router", matrixGo(`func main() {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /x", a)
	var h http.Handler = logging(mux)
	h = compress(h)
	h = adminOnly(h)
	srv := &http.Server{Handler: requireAuth(h)}
	srv.ListenAndServe()
}`, "")},
		{"a function that gets the router", "GET /x", "", matrixGo(`func main() {
	mux := http.NewServeMux()
	setupAuth(mux)
	mux.HandleFunc("GET /x", a)
}`, "")},
		{"two mounts below one guard", "GET /x", "requireAuth authentication router", matrixGo(`func main() {
	r := chi.NewRouter()
	r.Use(requireAuth)
	all(r)
}

func all(r chi.Router) {
	r.Route("/v1", func(r chi.Router) { sub(r) })
	r.Route("/v2", func(r chi.Router) { sub(r) })
}

func sub(r chi.Router) { r.Get("/x", a) }`, "")},
		{"echo", "GET /x", "requireAuth authentication registration", matrixGo(`import "github.com/labstack/echo/v4"

func routes(e *echo.Echo) { e.GET("/x", a, requireAuth) }`, "")},
		{"gin group", "GET /in/x", "AuthRequired authentication router", matrixGo(`func routes(r *gin.Engine) {
	in := r.Group("/in")
	in.Use(AuthRequired())
	{
		in.GET("/x", a)
	}
}`, "")},
		{"refusal in a function with a plain name", "GET /x", "gate authorization helper", matrixGo(`func routes(r chi.Router) { r.Get("/x", a) }`, `func a(w http.ResponseWriter, r *http.Request) {
	thing, ok := gate(w, r)
	if !ok {
		return
	}
	work(thing)
}

func gate(w http.ResponseWriter, r *http.Request) (*Thing, bool) {
	http.Error(w, "no", http.StatusForbidden)
	return nil, false
}`)},
		{"function that turns errors into answers", "GET /x", "", matrixGo(`func routes(r chi.Router) { r.Get("/x", a) }`, `func a(w http.ResponseWriter, r *http.Request) {
	if err := work(r); err != nil {
		writeError(w, err)
		return
	}
}

func writeError(w http.ResponseWriter, err error) {
	if err == ErrNo {
		http.Error(w, "no", http.StatusForbidden)
	}
}`)},
		{"redirect to the login", "GET /x", "own check authentication handler", `
-- a.js --
const app = express();
app.get("/x", (req, res) => {
  if (!req.session.userId) {
    return res.redirect("/login");
  }
  res.json(1);
});
`},
		{"all", "GET /api/x", "requireAuth authentication router", `
-- a.js --
const app = express();
app.all("/api/*", requireAuth);
app.get("/api/x", (req, res) => res.json(1));
`},
		{"option of the route", "GET /x", "requireAuth authentication registration", `
-- a.js --
fastify.get("/x", { preHandler: [requireAuth] }, async (req, reply) => 1);
`},
		{"session of a database", "GET /x", "", `
-- a.py --
app = FastAPI()

@app.get("/x")
def x(db=Depends(get_session), other: Session = Depends(get_async_session)):
    return 1
`},
		{"open permission classes", "GET /x", "open: marked as open: AllowAny", `
-- a.py --
@app.get("/x")
@permission_classes([AllowAny])
def x():
    return 1
`},
		{"drogon filter", "GET /x", "LoginFilter authentication registration", `
-- a.cc --
#include <drogon/drogon.h>
int main() {
    app().registerHandler("/x", [](const HttpRequestPtr &req, Callback &&callback) { callback(1); }, {Get, "LoginFilter"});
}
`},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := matrixRoute(t, c.text, c.route); got != c.want {
				t.Errorf("got  %s\nwant %s", got, c.want)
			}
		})
	}
}

func TestMatrixOpen(t *testing.T) {
	for _, c := range []struct{ method, path, want string }{
		{"GET", "/health", "public path: health"},
		{"GET", "/api/v1/healthz", "public path: healthz"},
		{"POST", "/api/auth/login", "public path: login"},
		{"POST", "/users/reset-password/:token", "public path: reset-password"},
		{"POST", "/api/auth/reset", "public path: reset"},
		{"POST", "/api/v1/refresh", "public path: refresh"},
		{"POST", "/users/register", "public path: register"},
		{"POST", "/tools/:key/reset", ""},
		{"POST", "/cache/refresh", ""},
		{"POST", "/users/:id/reset-password", ""},
		{"POST", "/events/:id/register", ""},
		{"GET", "/oauth/:provider/callback", "public path: oauth"},
		{"GET", "/static/*", "static files: static"},
		{"POST", "/static/x", ""},
		{"GET", "/api/assets", ""},
		{"POST", "/api/public/contact", "public path: public"},
		{"GET", "/orders/status", ""},
		{"GET", "/status/:id", ""},
		{"GET", "/loginhistory", ""},
		{"POST", "/", ""},
		{"POST", "/webhooks/pay", ""},
	} {
		r := &matrixRow{MatrixRoute: MatrixRoute{Method: c.method, Path: c.path}, segments: matrixSegments(c.path), write: matrixWrites(c.method), object: strings.Contains(c.path, ":")}
		if got := r.explain(guardsFound{}); got != c.want {
			t.Errorf("%s %s: %q, want %q", c.method, c.path, got, c.want)
		}
	}
	hook := func(body string) string {
		return matrixGo(`func routes(r chi.Router) { r.Post("/webhooks/pay", a) }`, "func a(w http.ResponseWriter, r *http.Request) {\n"+body+"\n}")
	}
	if got := matrixRoute(t, hook("if err := verifySignature(r); err != nil {\nreturn\n}"), "POST /webhooks/pay"); !strings.Contains(got, "open: webhook that checks a signature") {
		t.Error(got)
	}
	if got := matrixRoute(t, hook("// verifySignature(r)"), "POST /webhooks/pay"); got != "" {
		t.Error(got)
	}
}

// matrixList is a Go server with these routes: method, path and what is around its handler.
func matrixList(routes ...string) string {
	var b strings.Builder
	for i, r := range routes {
		f := strings.Fields(r)
		handler := string(rune('a' + i%26))
		for _, wrap := range slices.Backward(f[2:]) {
			handler = wrap + "(" + handler + ")"
		}
		fmt.Fprintf(&b, "\tm.HandleFunc(%q, %s)\n", f[0]+" "+f[1], handler)
	}
	return matrixGo("func routes(m *http.ServeMux) {\n"+b.String()+"}", "")
}

func TestMatrixRules(t *testing.T) {
	for _, c := range []struct {
		name   string
		want   []string
		note   string // in one of the notes
		routes []string
	}{
		{"names that count as one", nil, "4 of 4 routes have requireLogin or requireAdmin", []string{
			"GET /t requireLogin", "POST /t requireLogin", "GET /t/{id} requireLogin", "DELETE /t/{id} requireAdmin"}},
		{"another right instead", nil, "has requireAdmin instead", []string{
			"GET /t requireMember", "POST /t requireMember", "GET /t/{id} requireMember", "PUT /t/{id} requireMember", "DELETE /t/{id} requireAdmin"}},
		{"only logged in where others are members", []string{"DELETE /t/{id} tenant 3/4 high"}, "", []string{
			"GET /t requireAuth requireMember", "POST /t requireAuth requireMember", "GET /t/{id} requireAuth requireMember", "PUT /t/{id} requireAuth requireMember",
			"PATCH /t/{id} requireAuth requireMember", "DELETE /t/{id} requireAuth"}},
		{"areas with rules of their own", nil, "", []string{
			"GET /admin/a requireAdmin", "POST /admin/b requireAdmin", "GET /admin/c requireAdmin", "POST /admin/d requireAdmin",
			"GET /shop/a", "GET /shop/b", "GET /shop/c", "POST /shop/d"}},
		{"a gap in one of two areas", []string{"POST /admin/d authorization 3/4 medium"}, "", []string{
			"GET /admin/a requireAdmin", "POST /admin/b requireAdmin", "GET /admin/c requireAdmin", "POST /admin/d",
			"GET /shop/a", "GET /shop/b", "GET /shop/c", "GET /shop/d"}},
		{"a small area without the rule of all others", nil, "", []string{
			"GET /a/1 requireAuth", "GET /a/2 requireAuth", "GET /a/3 requireAuth", "GET /a/4 requireAuth", "GET /b/1 requireAuth", "GET /b/2 requireAuth", "GET /b/3 requireAuth",
			"GET /b/4 requireAuth", "GET /b/5 requireAuth", "GET /b/6 requireAuth", "GET /b/7 requireAuth", "GET /b/8 requireAuth", "GET /b/9 requireAuth", "GET /b/10 requireAuth", "GET /b/11 requireAuth", "GET /b/12 requireAuth",
			"GET /news/1", "GET /news/2", "GET /news/3", "GET /news/4"}},
		{"areas without the rule are the larger part", nil, "", []string{
			"GET /a/1", "GET /a/2", "GET /a/3", "GET /a/4", "GET /b/1", "GET /b/2", "GET /b/3", "GET /b/4", "GET /c requireAuth", "GET /d requireAuth", "GET /e requireAuth", "GET /f"}},
		{"three of five", nil, "", []string{"GET /t requireAuth", "POST /t requireAuth", "PATCH /t/{id} requireAuth", "DELETE /t/{id}", "PUT /t/{id}"}},
		{"everybody may read", []string{"POST /t/{id}/x authentication 3/4 medium"}, "", []string{
			"GET /t", "GET /t/a", "GET /t/b", "GET /t/c", "GET /t/d", "GET /t/e", "POST /t requireAuth", "PUT /t/{id} requireAuth", "DELETE /t/{id} requireAuth", "POST /t/{id}/x"}},
		{"too few", nil, "", []string{"GET /t requireAuth", "POST /t requireAuth", "DELETE /t/{id}"}},
		{"two of four", nil, "", []string{"GET /t requireAuth", "POST /t requireAuth", "DELETE /t/{id}", "PUT /t/{id}"}},
		{"open routes in the middle", []string{"DELETE /t/{id} authentication 4/5 medium", "(POST /login authentication 4/5 low)", "(GET /health authentication 4/5 low)"}, "", []string{
			"GET /health", "POST /login", "GET /version requireAuth", "GET /t requireAuth", "POST /t requireAuth", "GET /u requireAuth", "GET /v requireAuth", "DELETE /t/{id}"}},
		{"limit", []string{"POST /t/d rate_limit 3/4 low"}, "", []string{"POST /t/a rateLimit", "POST /t/b rateLimit", "POST /t/c rateLimit", "POST /t/d"}},
		{"csrf is for writes", nil, "", []string{"POST /t/a csrfProtect", "POST /t/b csrfProtect", "POST /t/c csrfProtect", "GET /t/d", "PUT /t/e csrfProtect"}},
		{"csrf", []string{"PUT /t/e csrf 4/5 medium"}, "", []string{"POST /t/a csrfProtect", "POST /t/b csrfProtect", "POST /t/c csrfProtect", "DELETE /t/d csrfProtect", "PUT /t/e"}},
		{"a list among many gaps", []string{"GET /t/f authentication 6/8 low", "GET /t/g authentication 6/8 low"}, "", []string{
			"GET /t/a requireAuth", "GET /t/b requireAuth", "GET /t/c requireAuth", "GET /t/d requireAuth", "GET /t/e requireAuth", "GET /t/h requireAuth", "GET /t/f", "GET /t/g"}},
		{"start page of go", []string{"GET /{$} authentication 5/6 medium"}, "", []string{
			"GET /{$}", "GET /t requireAuth", "POST /t requireAuth", "GET /t/{id} requireAuth", "PUT /t/{id} requireAuth", "DELETE /t/{id} requireAuth"}},
		{"object behind the root", []string{"GET /{id} authentication 5/6 high"}, "", []string{
			"GET /{id}", "GET /t requireAuth", "POST /t requireAuth", "GET /t/{id} requireAuth", "PUT /t/{id} requireAuth", "DELETE /t/{id} requireAuth"}},
		{"a new one has no member yet", []string{"POST /t tenant 5/6 low"}, "", []string{
			"POST /t requireAuth", "GET /t/{id} requireAuth requireMember", "PUT /t/{id} requireAuth requireMember", "PATCH /t/{id} requireAuth requireMember",
			"DELETE /t/{id} requireAuth requireMember", "POST /t/{id}/x requireAuth requireMember"}},
		{"a new one has no owner yet", []string{"POST /t authorization 5/6 low"}, "", []string{
			"POST /t requireAuth", "GET /t/{id} requireAuth requireOwner", "PUT /t/{id} requireAuth requireOwner", "PATCH /t/{id} requireAuth requireOwner",
			"DELETE /t/{id} requireAuth requireOwner", "POST /t/{id}/x requireAuth requireOwner"}},
		{"a new one without a login", []string{"POST /t authentication 5/6 high"}, "", []string{
			"POST /t", "GET /t/{id} requireAuth requireMember", "PUT /t/{id} requireAuth requireMember", "PATCH /t/{id} requireAuth requireMember",
			"DELETE /t/{id} requireAuth requireMember", "POST /t/{id}/x requireAuth requireMember"}},
		{"a new one without anything", []string{"POST /t tenant 5/6 high"}, "", []string{
			"POST /t", "GET /t/{id} requireMember", "PUT /t/{id} requireMember", "PATCH /t/{id} requireMember", "DELETE /t/{id} requireMember", "POST /t/{id}/x requireMember"}},
		{"a new one needs csrf as well", []string{"POST /t csrf 5/6 medium"}, "", []string{
			"POST /t requireAuth", "POST /t/{id}/a requireAuth csrfProtect", "PUT /t/{id} requireAuth csrfProtect", "PATCH /t/{id} requireAuth csrfProtect",
			"DELETE /t/{id} requireAuth csrfProtect", "POST /t/{id}/x requireAuth csrfProtect"}},
		{"members are asked for without an object too", []string{"POST /t tenant 5/6 high"}, "", []string{
			"POST /t requireAuth", "GET /t requireAuth requireMember", "PUT /t/{id} requireAuth requireMember", "PATCH /t/{id} requireAuth requireMember",
			"DELETE /t/{id} requireAuth requireMember", "POST /t/{id}/x requireAuth requireMember"}},
		{"no guard at all", nil, "no route has a guard", []string{"GET /t", "POST /t", "GET /t/{id}", "DELETE /t/{id}", "PUT /t/{id}"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			res := matrixOf(t, matrixList(c.routes...))
			got := matrixOutliers(res)
			if !slices.Equal(got, append([]string{}, c.want...)) {
				t.Errorf("got  %q\nwant %q\nnotes %q", got, c.want, res.Notes)
			}
			if !slices.ContainsFunc(res.Notes, func(n string) bool { return strings.Contains(n, c.note) }) && c.note != "" {
				t.Errorf("notes %q", res.Notes)
			}
			if strings.HasPrefix(c.name, "no guard") && (len(res.Notes) != 1 || len(res.Unguarded) != 0) {
				t.Errorf("%q, unguarded %v", res.Notes, res.Unguarded)
			}
		})
	}
}

func TestMatrixWrites(t *testing.T) {
	for method, want := range map[string]bool{"POST": true, "PUT": true, "PATCH": true, "DELETE": true, "GET|POST": true, "GET": false, "GET|OPTIONS": false, "ANY": false, "HEAD": false} {
		if matrixWrites(method) != want {
			t.Errorf("%s: %v", method, !want)
		}
	}
}

// A right that a wider group has says nothing about the login that a route lacks.
func TestMatrixTwoKinds(t *testing.T) {
	res := matrixOf(t, matrixList(
		"GET /a/b/1 requireAdmin requireMember", "GET /a/b/2 requireAdmin requireMember", "GET /a/b/3 requireAdmin requireMember", "POST /a/b/4 requireAuth",
		"GET /a/1 requireMember", "GET /a/2 requireMember", "GET /a/3 requireMember", "GET /a/4 requireMember", "GET /a/5 requireMember", "GET /a/6 requireMember", "GET /a/7 requireMember"))
	if len(res.Invariants) != 1 || res.Invariants[0].Kind != guardAuthorization || !strings.HasPrefix(res.Invariants[0].Outliers[0].Reason, "3 others") {
		t.Errorf("%+v", res.Invariants)
	}
}

func TestMatrixStart(t *testing.T) {
	for text, want := range map[string]string{
		"app.get(\"/\", (req, res) => 1);":    "open: start page",
		"router.get(\"/\", (req, res) => 1);": "",
	} {
		if got := matrixRoute(t, "-- a.js --\n"+text+"\n", "GET /"); got != want {
			t.Errorf("%s: %q", text, got)
		}
	}
	if got := matrixRoute(t, matrixGo(`func routes(m *http.ServeMux) { m.HandleFunc("/", a) }`, ""), "ANY /"); got != "open: start page" {
		t.Error(got)
	}
	if got := matrixRoute(t, matrixGo(`func routes(m *http.ServeMux) { m.Handle("/api/", other) }`, ""), "ANY /api/"); got != "open: hands on to other handlers" {
		t.Error(got)
	}
}

func TestMatrixUnknownGuard(t *testing.T) {
	project := func(missing string, body string) string {
		var reg, funcs strings.Builder
		for _, c := range "abcdef" {
			fmt.Fprintf(&reg, "\tr.Post(\"/t/%c\", %c)\n", c, c)
			text := body
			if string(c) == missing {
				text = "\twork(w)\n"
			}
			fmt.Fprintf(&funcs, "func %c(w http.ResponseWriter, r *http.Request) {\n%s}\n\n", c, text)
		}
		return matrixGo("func routes(r chi.Router) {\n"+reg.String()+"}", "func enter(r *http.Request) error { return nil }\n\nfunc parseBody(r *http.Request) error { return nil }\n\n"+funcs.String())
	}
	enter := "\tif err := enter(r); err != nil {\n\t\treturn\n\t}\n"
	for _, c := range []struct {
		name, missing, body string
		want                []string
	}{
		{"missing once", "d", enter, []string{"POST /t/d other 5/6 medium"}},
		{"everywhere", "", enter, nil},
		{"not a check", "d", "\tif err := parseBody(r); err != nil {\n\t\treturn\n\t}\n", nil},
		{"no way out", "d", "\tenter(r)\n", nil},
		{"loads something", "d", "\tthing, err := enter(r)\n\tif err != nil {\n\t\treturn\n\t}\n\tuse(thing)\n", nil},
		{"from elsewhere", "d", "\tif err := lib.Enter(r); err != nil {\n\t\treturn\n\t}\n", nil},
	} {
		if got := matrixOutliers(matrixOf(t, project(c.missing, c.body))); !slices.Equal(got, append([]string{}, c.want...)) {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}

func TestMatrixHelperRoutes(t *testing.T) {
	text := matrixGo(`func (s *Server) routes(mux *http.ServeMux) {
	s.handle(mux, "GET /t", perm.Authenticated, s.a)
	s.handle(mux, "POST /t", perm.Authenticated, s.b)
	s.handle(mux, "GET /t/{id}", perm.Authenticated, s.c)
	s.handle(mux, "PUT /t/{id}", perm.Authenticated, s.d)
	s.handle(mux, "DELETE /t/{id}", perm.None, s.e)
	s.handle(mux, "GET /info", perm.Public, s.f)
	s.handle(mux, "GET "+base, perm.Public, s.f)
}

func (s *Server) handle(mux *http.ServeMux, pattern string, need perm.Need, h http.HandlerFunc) {
	mux.HandleFunc(pattern, h)
}`, `type Server struct{}

func (s *Server) a(w http.ResponseWriter, r *http.Request) {}
func (s *Server) b(w http.ResponseWriter, r *http.Request) {}
func (s *Server) c(w http.ResponseWriter, r *http.Request) {}
func (s *Server) d(w http.ResponseWriter, r *http.Request) {}
func (s *Server) e(w http.ResponseWriter, r *http.Request) {}
func (s *Server) f(w http.ResponseWriter, r *http.Request) {}
-- a_test.go --
package x

func try(s *Server, mux *http.ServeMux) {
	s.handle(mux, "GET /t9", perm.Public, s.f)
	s.handle(mux, base, perm.Public, s.f)
}
`)
	res := matrixOf(t, text)
	if got, want := matrixOutliers(res), []string{"DELETE /t/{id} authentication 4/5 medium"}; res.RoutesTotal != 6 || !slices.Equal(got, want) {
		t.Fatalf("%d routes, %q, want %q", res.RoutesTotal, got, want)
	}
	if h := res.Invariants[0].Outliers[0].Handler; h != "example.com/x.Server.e" {
		t.Error(h)
	}
	if len(res.Notes) != 1 || !strings.HasPrefix(res.Notes[0], "1 routes are declared with a path") {
		t.Errorf("%q", res.Notes)
	}
}

func TestMatrixUnknownHandler(t *testing.T) {
	res := matrixOf(t, strings.Replace(matrixList("GET /t requireAuth", "POST /t requireAuth", "GET /t/{id} requireAuth", "PUT /t/{id} requireAuth", "PATCH /t/{id} requireAuth", "DELETE /t/{id}"), `/{id}", f)`, `/{id}", lib.Remove)`, 1))
	if got, want := matrixOutliers(res), []string{"DELETE /t/{id} authentication 3/4 low"}; !slices.Equal(got, want) || !res.Invariants[0].Outliers[0].Unknown {
		t.Errorf("%q, want %q", got, want)
	}
	if len(res.Notes) != 1 || !strings.Contains(res.Notes[0], "handlers of 1 routes were not found") {
		t.Errorf("%q", res.Notes)
	}
}

func TestMatrixUnder(t *testing.T) {
	text := matrixList("GET /a/1 requireAuth", "POST /a/2 requireAuth", "PUT /a/3 requireAuth", "DELETE /a/4", "GET /ab/1", "GET /b/{id}/x requireAuth") + `
-- web/a.js --
const app = express();
app.get("/a/9", (req, res) => 1);
-- web/a_test.go --
package web

func x(m *http.ServeMux) { m.HandleFunc("GET /a/7", y) }
-- vendor/v/v.go --
package v

func x(m *http.ServeMux) { m.HandleFunc("GET /a/8", y) }
`
	ix := build(t, text)
	for under, want := range map[string]int{"": 7, "/a": 5, "/a/": 5, "/b/:id": 1, "web": 1, "web/a.js": 1, "we": 0, "a.go": 6, "./a.go": 6, "../x": 0, "/": 7} {
		if res := ix.Matrix(context.Background(), MatrixQuery{Under: under}); res.RoutesTotal != want {
			t.Errorf("%q: %d routes, want %d", under, res.RoutesTotal, want)
		}
	}
	if res := ix.Matrix(context.Background(), MatrixQuery{Under: "/a"}); len(res.Invariants) != 1 || res.Invariants[0].Outliers[0].Path != "/a/4" {
		t.Errorf("%q", matrixOutliers(res))
	}
}

func TestMatrixNoRoutes(t *testing.T) {
	for _, text := range []string{"-- a.go --\npackage a\n", "-- a.py --\n\"\"\"\n@app.get(\"/x\")\ndef x(): pass\n\"\"\"\n",
		"-- a.js --\nconst r = await api.get(\"/x\", { headers });\napi.get(\"/y\");\nconst save = (form) => api.post(\"/z\", form);\napi.put(\"/u\", form).then(done);\n"} {
		res := matrixOf(t, text)
		if res.RoutesTotal != 0 || len(res.Notes) != 0 {
			t.Errorf("%s: %+v", text, res)
		}
		out, _ := json.Marshal(res)
		if strings.Contains(string(out), "null") {
			t.Errorf("%s", out)
		}
	}
}

func TestMatrixStopped(t *testing.T) {
	ix := build(t, matrixOrg(20, 7))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if res := ix.Matrix(ctx, MatrixQuery{}); len(res.Truncated) != 1 || !strings.HasPrefix(res.Truncated[0], "time") || len(res.Invariants) != 0 {
		t.Errorf("%+v", res)
	}
}

// A search that is stopped in the middle gives only routes that were read to the end.
func TestMatrixStoppedLater(t *testing.T) {
	ix := build(t, matrixText(matrixProjects[0].text, false))
	all, _ := newMatrixBuild(context.Background(), ix).rows("")
	some := false
	for limit := range 400 {
		m := newMatrixBuild(context.Background(), ix)
		n := 0
		m.stop = func() bool { n++; return n > limit }
		rows, cut := m.rows("")
		if len(rows) < len(all) && cut == "" {
			t.Fatalf("%d of %d routes, and it does not say so", len(rows), len(all))
		}
		some = some || len(rows) > 0 && cut != ""
		for i, r := range rows {
			if len(r.Guards) != len(all[i].Guards) {
				t.Fatalf("stopped after %d: %s %v", limit, r.Path, r.Guards)
			}
		}
	}
	if !some {
		t.Error("never stopped between two routes")
	}
}

func TestMatrixManyGaps(t *testing.T) {
	for gaps, want := range map[int]int{5: 5, 6: 0} {
		var routes []string
		for i := range 40 {
			routes = append(routes, fmt.Sprintf("POST /t/x%d%s", i, map[bool]string{false: " requireAuth"}[i < gaps]))
		}
		res := matrixOf(t, matrixList(routes...))
		if got := matrixOutliers(res); len(got) != want {
			t.Errorf("%d gaps: %q", gaps, got)
		}
		note := "/t in a.go: 34 of 40 routes have requireAuth, 6 do not: too many for outliers, see unguarded_routes"
		if got := slices.Contains(res.Notes, note); got != (want == 0) || len(res.Notes) > 1 {
			t.Errorf("%d gaps: %q", gaps, res.Notes)
		}
	}
}

// The note about many gaps is only for a rule that holds, and that no smaller group has told.
func TestMatrixManyGapsNote(t *testing.T) {
	routes := func(prefix, guards, less string, n, gaps int) (out []string) {
		for i := range n {
			out = append(out, fmt.Sprintf("POST %s/x%d%s", prefix, i, map[bool]string{false: guards, true: less}[i < gaps]))
		}
		return out
	}
	for _, c := range []struct {
		routes []string
		want   []string
	}{
		{routes("/t", " requireAuth", "", 40, 20), nil},
		{routes("/t", " requireAuth requireOwner", " requireAuth", 40, 6), []string{"/t in a.go: 34 of 40 routes have requireOwner, 6 do not: too many for outliers"}},
		{slices.Concat(routes("/a", " requireAuth", "", 10, 2), routes("/b", " requireAuth", "", 10, 2), routes("/c", " requireAuth", "", 10, 2)), nil},
	} {
		if res := matrixOf(t, matrixList(c.routes...)); !slices.Equal(res.Notes, c.want) {
			t.Errorf("%q: %q, want %q, outliers %q", c.routes[0], res.Notes, c.want, matrixOutliers(res))
		}
	}
}

// A large tree is cut and says so, and gives the same bytes each time.
func TestMatrixLarge(t *testing.T) {
	var routes []string
	for i := range 500 {
		guard := " requireAuth"
		if i%10 == 9 {
			guard = ""
		}
		routes = append(routes, fmt.Sprintf("%s /area%d/%s/{id}/%s%s", []string{"GET", "POST", "DELETE"}[i%3], i/10, strings.Repeat("long", 10), fmt.Sprint("x", i), guard))
	}
	ix := build(t, matrixList(routes...))
	start := time.Now()
	res := ix.Matrix(context.Background(), MatrixQuery{Limit: 1000})
	if took := time.Since(start); took > 20*time.Second {
		t.Errorf("%v", took)
	}
	first, err := json.Marshal(res)
	if err != nil || len(first) > maxMatrixBytes {
		t.Fatalf("%d bytes, %v", len(first), err)
	}
	if res.RoutesTotal != 500 || res.InvariantsTotal != 50 || res.UnguardedTotal != 50 || len(res.Invariants) == 0 || len(res.Unguarded) == 0 || len(res.Groups) == 0 || len(res.Truncated) != 1 {
		t.Errorf("%d routes, %d of %d invariants, %d of %d unguarded, %d groups, %q", res.RoutesTotal, len(res.Invariants), res.InvariantsTotal, len(res.Unguarded), res.UnguardedTotal, len(res.Groups), res.Truncated)
	}
	for range max(10/slowdown, 1) {
		if again, _ := json.Marshal(ix.Matrix(context.Background(), MatrixQuery{Limit: 1000})); string(again) != string(first) {
			t.Fatal("another result")
		}
	}
	if res = ix.Matrix(context.Background(), MatrixQuery{Limit: 2}); len(res.Invariants) != 2 || res.InvariantsTotal != 50 {
		t.Errorf("%d of %d", len(res.Invariants), res.InvariantsTotal)
	}
	// The short form of the whole result is the same, and leaves the whole one as it is.
	all := ix.Matrix(context.Background(), MatrixQuery{All: true})
	whole := fmt.Sprintf("%+v", all)
	if short, _ := json.Marshal(all.Short(1000)); string(short) != string(first) {
		t.Error("another short form")
	}
	if len(all.Invariants) != 50 || len(all.Routes) != 500 || fmt.Sprintf("%+v", all) != whole {
		t.Errorf("%d invariants, %d routes, or changed", len(all.Invariants), len(all.Routes))
	}
}

// Routers that hand on to each other, and one place that all routes go through.
func TestMatrixTangled(t *testing.T) {
	var b strings.Builder
	b.WriteString("-- a.js --\n")
	for i := range 60 {
		fmt.Fprintf(&b, "const r%dRouter = express.Router();\n", i)
	}
	for i := range 60 {
		for k := range 20 {
			fmt.Fprintf(&b, "r%dRouter.use(r%dRouter);\n", i, (i+7*k+1)%60)
		}
		fmt.Fprintf(&b, "r%dRouter.get(\"/x%d\", (req, res) => 1);\n", i, i)
	}
	for i := range 60 {
		fmt.Fprintf(&b, "-- m%d.js --\nconst router = express.Router();\nrouter.use(require(\"./m%d\"));\nrouter.get(\"/y\", (req, res) => 1);\nmodule.exports = router;\n", i, (i+1)%60)
	}
	b.WriteString("-- g.go --\npackage g\n\nfunc a(r chi.Router) { b(r); r.Get(\"/a\", h) }\nfunc b(r chi.Router) { a(r); r.Get(\"/b\", h) }\nfunc h(w http.ResponseWriter, r *http.Request) { h(w, r) }\n")
	ix := build(t, b.String())
	start := time.Now()
	if res := ix.Matrix(context.Background(), MatrixQuery{}); res.RoutesTotal != 122 || !strings.Contains(fmt.Sprint(res.Truncated), "handed on too often") {
		t.Errorf("%d routes, %q", res.RoutesTotal, res.Truncated)
	}
	m := newMatrixBuild(context.Background(), ix)
	f := ix.File("a.js")
	if m.row(f, f.Scan.Routes[0], nil); len(m.seen) != matrixVisits {
		t.Errorf("%d places for one route", len(m.seen))
	}
	if took := time.Since(start); took > 60*time.Second {
		t.Errorf("%v", took)
	}
}

// Where a limit hides a guard the route is no sure gap, and the result says so.
func TestMatrixLimits(t *testing.T) {
	many := func(n int, text string) string { return strings.Repeat(text, n) }
	var chain strings.Builder
	for i := range 2 * matrixDepth {
		fmt.Fprintf(&chain, "const r%dRouter = express.Router();\nr%dRouter.use(r%dRouter);\n", i, i+1, i)
	}
	chain.WriteString("r0Router.post(\"/x\", (req, res) => 1);\n")
	const head = "-- a.go --\npackage a\n\nfunc h(w http.ResponseWriter, r *http.Request) {}\n"
	for _, c := range []struct {
		name, text, want string
	}{
		{"uses", head + "func main() {\n\tr := chi.NewRouter()\n" + many(matrixUses+1, "\tr.Use(logging)\n") + "\tr.Post(\"/x\", h)\n}\n", "used or handed on"},
		{"definitions", head + "func main() {\n" + many(matrixUses+1, "\tr = chi.NewRouter()\n") + "\tr.Post(\"/x\", h)\n}\n", "used or handed on"},
		{"callers", head + "func routes(r chi.Router) { r.Post(\"/x\", h) }\nfunc main() {\n\tr := chi.NewRouter()\n" + many(matrixCallers+1, "\troutes(r)\n") + "}\n", "used or handed on"},
		{"many callers", head + "func routes(r chi.Router) { r.Post(\"/x\", h) }\nfunc main() {\n\tr := chi.NewRouter()\n" + many(10*matrixCallers+1, "\troutes(r)\n") + "}\n", "used or handed on"},
		{"places", "-- a.js --\nconst aRouter = express.Router();\naRouter.post(\"/x\", (req, res) => 1);\n" + many(matrixPlaces+1, "app.use(\"/a\", aRouter);\n"), "used or handed on"},
		{"depth", "-- a.js --\n" + chain.String(), "used or handed on"},
		{"requires", matrixJS(`app.post("/x", (req, res) => 1);`) + many(matrixRequires, "require('./b')\n"), "require or include calls"},
		{"includes", "-- a.py --\napp = Flask(__name__)\n@app.post('/x')\ndef x(): return 1\n" + many(matrixRequires, "include('b.c')\n"), "require or include calls"},
		{"fewer requires", matrixJS(`app.post("/x", (req, res) => 1);`) + many(matrixRequires-1, "require('./b')\n"), ""},
		{"calls of the handler", "-- a.go --\npackage a\n\nfunc main() { r := chi.NewRouter(); r.Post(\"/x\", h) }\nfunc h(w http.ResponseWriter, r *http.Request) {\n" + many(matrixCalls+1, "\tstep()\n") + "}\nfunc step() {}\n", "more than 40 calls"},
		{"few", head + "func routes(r chi.Router) { r.Post(\"/x\", h) }\nfunc main() {\n\tr := chi.NewRouter()\n" + many(matrixUses, "\tr.Use(logging)\n") + many(matrixCallers, "\troutes(r)\n") + "}\n", ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			res := matrixOf(t, c.text)
			if got := strings.Join(res.Truncated, "\n"); res.RoutesTotal != 1 || (c.want == "") != (got == "") || !strings.Contains(got, c.want) {
				t.Errorf("%d routes, %q, want %q", res.RoutesTotal, got, c.want)
			}
		})
	}
}

// Only the route that has the limit is marked.
func TestMatrixLimitOfOneRoute(t *testing.T) {
	res := matrixOf(t, "-- a.js --\nconst aRouter = express.Router();\nconst bRouter = express.Router();\n"+strings.Repeat("aRouter.use(log);\n", matrixUses+1)+
		"aRouter.post(\"/x\", (req, res) => 1);\nbRouter.post(\"/y\", (req, res) => 1);\nbRouter.post(\"/z\", (req, res) => 1);\n")
	if got := fmt.Sprint(res.Truncated); res.RoutesTotal != 3 || !strings.Contains(got, "routers of 1 routes") {
		t.Errorf("%d routes, %s", res.RoutesTotal, got)
	}
}

func TestMatrixConfidence(t *testing.T) {
	for _, c := range []struct {
		row        matrixRow
		kind       string
		have, lack int
		want       string
	}{
		{matrixRow{write: true}, guardAuthentication, 5, 1, "high"},
		{matrixRow{object: true}, guardTenant, 18, 2, "high"},
		{matrixRow{object: true}, guardTenant, 17, 2, "medium"},
		{matrixRow{write: true}, guardAuthentication, 4, 1, "medium"},
		{matrixRow{}, guardAuthentication, 50, 1, "medium"},
		{matrixRow{}, guardAuthentication, 17, 2, "low"},
		{matrixRow{write: true}, guardCSRF, 50, 1, "medium"},
		{matrixRow{write: true}, guardRateLimit, 50, 1, "low"},
		{matrixRow{write: true}, guardOther, 50, 1, "medium"},
		{matrixRow{write: true}, guardOther, 4, 1, "low"},
		{matrixRow{write: true}, guardOther, 17, 2, "low"},
		{matrixRow{write: true, partial: true}, guardAuthentication, 50, 1, "low"},
		{matrixRow{write: true, MatrixRoute: MatrixRoute{Unknown: true}}, guardAuthentication, 50, 1, "low"},
	} {
		if got, reason := c.row.confidence(c.kind, c.have, c.lack); got != c.want || reason == "" {
			t.Errorf("%+v %s %d %d: %s, want %s", c.row, c.kind, c.have, c.lack, got, c.want)
		}
	}
}

// Names as long as they can be still give a result that is short enough.
func TestMatrixLongNames(t *testing.T) {
	long := strings.Repeat("<", 300)
	row := MatrixRoute{Method: "POST", Path: clip(long, maxNameBytes), Mount: clip(long, maxNameBytes), Handler: clip(long, maxNameBytes), File: clip(long, maxNameBytes)}
	for range matrixGuards {
		row.Guards = append(row.Guards, RouteGuard{Name: long[:100], Kind: guardOther, Way: "handler", File: row.File})
	}
	res := MatrixResult{}
	for range max(maxInvariants/slowdown, 2) {
		res.Invariants = append(res.Invariants, Invariant{Outliers: slices.Repeat([]MatrixOutlier{{MatrixRoute: row}}, 10), Examples: []MatrixRoute{row, row, row}})
	}
	for range maxMatrixGroups {
		res.Groups = append(res.Groups, MatrixGroup{Key: row.File, Guards: slices.Repeat([]GuardCount{{Name: long[:100]}}, 6)})
		res.Unguarded = append(res.Unguarded, row)
		res.Notes = append(res.Notes, row.File)
	}
	whole := fmt.Sprintf("%+v", res)
	res, all := res.Short(0), res
	if fmt.Sprintf("%+v", all) != whole {
		t.Error("the whole result changed")
	}
	if text, _ := json.Marshal(res); len(text) > maxMatrixBytes || len(res.Invariants) != 1 || len(res.Invariants[0].Outliers) != 1 || len(res.Truncated) != 1 {
		t.Errorf("%d bytes, %d invariants, %q", len(text), len(res.Invariants), res.Truncated)
	}
	if res := (MatrixResult{Invariants: make([]Invariant, maxInvariants+1)}).Short(maxInvariants + 1); len(res.Invariants) != maxInvariants {
		t.Errorf("%d invariants", len(res.Invariants))
	}
}

// Files that are cut off or damaged anywhere give a result all the same.
func TestMatrixDamaged(t *testing.T) {
	rng := rand.New(rand.NewPCG(1, 2))
	projects := slices.Clone(matrixGaps)
	for _, p := range matrixProjects {
		projects = append(projects, matrixGap{p.name, []string{p.want}, p.text})
	}
	rounds := max(25/slowdown, 1)
	for _, p := range projects {
		text := []byte(matrixText(p.text, true))
		for range rounds {
			broken := slices.Clone(text)
			for range 1 + rng.IntN(6) {
				at := rng.IntN(len(broken))
				switch rng.IntN(4) {
				case 0:
					broken = append(broken[:at:at], broken[min(at+rng.IntN(40), len(broken)):]...)
				case 1:
					broken = slices.Insert(broken, at, []byte("(){}[]\"'`<>\xff\x00\r\n;,=@#")[rng.IntN(20)])
				case 2:
					broken[at] = byte(rng.IntN(256))
				case 3:
					broken = append(broken[:at:at], append(slices.Repeat([]byte("(["), 300), broken[at:]...)...)
				}
				if len(broken) == 0 {
					broken = []byte("x")
				}
			}
			ix := Build(context.Background(), tree(string(broken)), Limits{})
			res := ix.Matrix(context.Background(), MatrixQuery{})
			if _, err := json.Marshal(res); err != nil || strings.Contains(fmt.Sprint(res.Truncated), "could not be read") {
				t.Fatalf("%v, %q in\n%q", err, res.Truncated, broken)
			}
		}
		crlf := tree(string(text))
		for i := range crlf.Files {
			crlf.Files[i].Content = strings.ReplaceAll(crlf.Files[i].Content, "\n", "\r\n")
		}
		if got := matrixOutliers(Build(context.Background(), crlf, Limits{}).Matrix(context.Background(), MatrixQuery{})); !slices.Equal(got, append([]string{}, p.want...)) {
			t.Errorf("%s with other line ends: %q", p.name, got)
		}
	}
}

func TestMatrixNames(t *testing.T) {
	for name, want := range map[string]string{
		"requireOrgMember": "require org member", "require_org_member": "require org member", "OAuth2Guard": "oauth guard", "HTTPAuth": "http auth", "rateLimit": "ratelimit",
		"rate_limit": "ratelimit", "$user2": "user", "": "", "a\xffb": "a b", "\u00c9tatAuth": "\u00e9tat auth", "API-Key": "apikey",
	} {
		if got := strings.Join(nameWords(name), " "); got != want {
			t.Errorf("%q: %q, want %q", name, got, want)
		}
	}
	for name, want := range map[string]string{
		"requireAuth": guardAuthentication, "login_required": guardAuthentication, "JwtAuthGuard": guardAuthentication, "authMiddleware": guardAuthentication, "Protect": guardAuthentication,
		"ensureLoggedIn": guardAuthentication, "requireAdmin": guardAuthorization, "Authorize": guardAuthorization, "can": guardAuthorization, "checkPermission": guardAuthorization,
		"isOwner": guardAuthorization, "requireWorkspaceMember": guardTenant, "csrfProtection": guardCSRF, "throttle": guardRateLimit, "publicLimiter": guardRateLimit,
		"logger": "", "cors": "", "authController": "", "userService": "", "getUser": "", "createSession": "", "compress": "", "requestID": "", "user": "", "optionalAuth": "", "authLogger": "",
		"requireAuthMethod": guardAuthentication, "AllowContentType": "", "AllowMethods": "", "checkHexFormat": "", "nosurf": guardCSRF, "jwtware": guardAuthentication,
		"isTeamManager": guardTenant, "teamManager": "", "get_user_manager": "", "publicOnly": "", "sessionStore": "", "registerAdmin": "", "updateRole": "", "getPermissions": "",
	} {
		if got := readGuardName(name).inFront(false); got != want {
			t.Errorf("%s: %q, want %q", name, got, want)
		}
	}
}
