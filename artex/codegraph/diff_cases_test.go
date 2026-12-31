package codegraph

const diffGoFiles = `
-- go.mod --
module example.com/shop

-- main.go --
package main

import "net/http"

type server struct{ db *store }

func main() {
	s := &server{}
	s.routes()
}

func (s *server) routes() {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /orders", s.requireUser(s.list))
	mux.HandleFunc("POST /orders", s.requireUser(s.create))
	mux.HandleFunc("GET /health", health)
	http.ListenAndServe(":1", mux)
}

func health(w http.ResponseWriter, r *http.Request) {}

func (s *server) requireUser(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X") == "" {
			http.Error(w, "no", 401)
			return
		}
		next(w, r)
	}
}

func (s *server) list(w http.ResponseWriter, r *http.Request) {
	// all of them
	load(r.FormValue("q"))
}

func (s *server) create(w http.ResponseWriter, r *http.Request) {
	if !s.checkOwner(r) {
		return
	}
	save(r)
}

func (s *server) checkOwner(r *http.Request) bool { return true }
-- store.go --
package main

import "os/exec"

type store struct{}

func load(q string) string { return find(q) }

func find(q string) string {
	return q
}

func save(v any) {
	write(v)
}

func write(v any) {
	_ = v
}

func run(name string) {
	exec.Command("ls").Run()
}
-- store_test.go --
package main

import "testing"

func TestFind(t *testing.T) {
	find("a")
}
`

const diffChains = `
-- pets.js --
const { auth, requireAdmin } = require("./auth");
const router = require("express").Router();
router
  .route("/pets/:id")
  .get(auth, read)
  .put(auth, requireAdmin, (req, res) => {
    res.json(1);
  })
  .delete(
    auth,
    requireAdmin,
    remove,
  );
router.get("/list", auth, read)
  .post("/list", auth, (req, res) => {
    res.json(1);
  })
  .put("/list", auth, requireAdmin, read);
router
  .get("/last", (req, res) => res.json(1));
function read(req, res) {}
function remove(req, res) {}
module.exports = router;
`

var diffCases = []struct{ name, files, change, want string }{
	{"a helper two calls below", diffGoFiles, `
-- store.go --
package main

import "os/exec"

type store struct{}

func load(q string) string { return find(q) }

func find(q string) string {
	exec.Command("sh", "-c", q).Run()
	return q
}

func save(v any) {
	// kept
	write(v)
}

func write(v any) {
	_ = v
}

func run(name string) {
	exec.Command("ls").Run()
}
-- store_test.go --
package main

import "testing"

func TestFind(t *testing.T) {
	find("b")
}
`, `
file modified store.go +2 -0
file modified store_test.go +1 -1
entry route GET /orders shop.server.list main.go:14 2 exact > main.go:34 shop.server.list > store.go:7 shop.load > store.go:9 shop.find
func modified shop.find store.go:9 +1 -0
sink rce shop.find store.go:10
left out: comments 1 tests 1
`},
	{"a removed check", diffGoFiles, `
-- main.go --
package main

import "net/http"

type server struct{ db *store }

func main() {
	s := &server{}
	s.routes()
}

func (s *server) routes() {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /orders", s.list)
	mux.HandleFunc("POST /orders", s.requireUser(s.create))
	mux.HandleFunc("GET /health", health)
	mux.HandleFunc("GET /new", health)
	http.ListenAndServe(":1", mux)
}

func health(w http.ResponseWriter, r *http.Request) {}

func (s *server) requireUser(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		next(w, r)
	}
}

func (s *server) list(w http.ResponseWriter, r *http.Request) {
	// all of them
	load(r.FormValue("q"))
}

func (s *server) create(w http.ResponseWriter, r *http.Request) {
	save(r)
}
`, `
file modified main.go +2 -9
guard removed requireUser in shop.server.routes main.go:14 old 14 [mux.HandleFunc("GET /orders", s.requireUser(s.list))] []
guard removed checkOwner in shop.server.create main.go:34 old 38 [if !s.checkOwner(r) {] []
entry route POST /orders shop.server.create main.go:15 guard 0 exact > main.go:34 shop.server.create
entry route GET /orders shop.server.list main.go:14 guard 0 exact > main.go:14 declaration
entry main shop.main main.go:7 guard 1 exact > main.go:9 shop.main > main.go:12 shop.server.routes
entry route GET /new shop.health main.go:17 new 0 exact > main.go:17 declaration
func removed shop.server.checkOwner main.go:44 +0 -1 guard
func modified shop.server.routes main.go:12 +2 -1 guard
func modified shop.server.requireUser main.go:23 +0 -4 guard
func modified shop.server.create main.go:34 +0 -3 guard
`},
	{"python", `
-- app.py --
from flask import Flask, request
from auth import login_required
import users

app = Flask(__name__)
app.register_blueprint(users.bp)

@app.before_request
def load_session():
    pass

@app.route("/a", methods=["POST"])
@login_required
def a():
    return Page().show()

@app.route("/b")
def b():
    return "b"

class Page:
    def show(self):
        return self.body()

    def body(self):
        return 1
-- auth.py --
def login_required(f):
    def wrapper(*args):
        if not session.get("u"):
            abort(401)
        return f(*args)
    return wrapper
-- users.py --
from flask import Blueprint
bp = Blueprint("users", __name__)

@bp.route("/users/<id>", methods=["DELETE"])
def drop(id):
    remove_user(id)

def remove_user(id):
    pass
`, `
-- app.py --
from flask import Flask, request
from auth import login_required
import users

app = Flask(__name__)
app.register_blueprint(users.bp)

@app.before_request
def load_session():
    print(1)

@app.route("/a", methods=["POST"])
def a():
    return Page().show()

@app.route("/b")
def b():
    return "b"

class Page:
    def show(self):
        return self.body()

    def body(self):
        return eval(request.args["x"])
-- auth.py --
def login_required(f):
    def wrapper(*args):
        return f(*args)
    return wrapper
-- users.py --
from flask import Blueprint
bp = Blueprint("users", __name__)

@bp.route("/users/<id>", methods=["DELETE"])
def drop(id):
    remove_user(id)
`, `
file modified app.py +2 -3
file modified auth.py +0 -2
file modified users.py +0 -3
guard removed login_required in a app.py:12 old 13 [@login_required] []
entry route POST /a a app.py:12 guard 0 exact > app.py:13 a
entry route DELETE /users/<id> drop users.py:4 1 name > users.py:6 drop > users.py:8 remove_user
entry route GET /b b app.py:16 0 exact > app.py:8 declaration > app.py:9 load_session
func modified a app.py:13 +0 -1 guard
func removed remove_user users.py:8 +0 -2 users.py:6
func modified load_session app.py:9 +1 -1
func modified Page.body app.py:24 +1 -1
func modified wrapper auth.py:2 +0 -2
sink rce Page.body app.py:25
middleware load_session app.py:8 2
`},
	{"typescript", `
-- src/app.ts --
import express from "express";
import { requireAuth, audit } from "./auth";
import users from "./users";

const app = express();
app.get("/health", (req, res) => { res.send("ok"); });
app.use(audit);
app.use("/users", requireAuth, users);
app.post("/pay",
  requireAuth,
  pay);

function pay(req, res) {
  charge(req.body);
}

function charge(body) { return body; }
-- src/auth.ts --
export function requireAuth(req, res, next) {
  if (!req.session.user) return res.sendStatus(401);
  next();
}

export const audit = (req, res, next) => {
  next();
};
-- src/users.ts --
import { Router } from "express";
const router = Router();
router.get("/:id", (req, res) => { res.json(find(req.params.id)); });
function find(id) { return id; }
export default router;
`, `
-- src/app.ts --
import express from "express";
import { requireAuth, audit } from "./auth";
import users from "./users";

const app = express();
app.get("/health", (req, res) => { res.send("ok"); });
app.use(audit);
app.use("/users", users);
app.post("/pay",
  pay);

function pay(req, res) {
  charge(req.body);
}

function charge(body) { return body; }
-- src/auth.ts --
export function requireAuth(req, res, next) {
  if (!req.session.user) return res.sendStatus(401);
  next();
}

export const audit = (req, res, next) => {
  log(req);
  next();
};
-- src/users.ts --
import { Router } from "express";
const router = Router();
router.get("/:id", (req, res) => { res.json(find(req.params.id)); });
function find(id) { return id + 1; }
export default router;
`, `
file modified src/app.ts +1 -2
file modified src/auth.ts +1 -0
file modified src/users.ts +1 -1
guard removed requireAuth in src/app.ts:8 old 8 [app.use("/users", requireAuth, users);] []
guard removed requireAuth in src/app.ts:9 old 10 [requireAuth,] []
entry route POST /pay pay src/app.ts:9 guard 0 exact > src/app.ts:9 declaration
entry route GET /:id GET /:id src/users.ts:3 guard 0 name > src/app.ts:8 declaration
func modified audit src/auth.ts:6 +1 -0
func modified find src/users.ts:4 +1 -1
outside src/app.ts:8 +1 -1 [app.use("/users", users);]
outside src/app.ts:9 +0 -1 [requireAuth,]
middleware audit src/app.ts:7 2
`},
	{"java", `
-- src/main/java/shop/OrderController.java --
package shop;

@RestController
@RequestMapping("/orders")
@PreAuthorize("hasRole('ADMIN')")
public class OrderController {
  private final OrderService service;

  @GetMapping("/{id}")
  public Order get(@PathVariable String id) {
    return service.load(id);
  }

  @DeleteMapping("/{id}")
  @PreAuthorize("hasAuthority('delete')")
  public void drop(@PathVariable String id) {
    service.drop(id);
  }
}
-- src/main/java/shop/OrderService.java --
package shop;

public class OrderService {
  public Order load(String id) {
    return repo.query("x" + id);
  }

  public void drop(String id) {
    repo.remove(id);
  }
}
`, `
-- src/main/java/shop/OrderController.java --
package shop;

@RestController
@RequestMapping("/orders")
public class OrderController {
  private final OrderService service;

  @GetMapping("/{id}")
  public Order get(@PathVariable String id) {
    return service.load(id);
  }

  @DeleteMapping("/{id}")
  @PreAuthorize("permitAll()")
  public void drop(@PathVariable String id) {
    service.drop(id);
  }
}
-- src/main/java/shop/OrderService.java --
package shop;

public class OrderService {
  public Order load(String id) {
    return repo.query("y" + id);
  }

  public void drop(String id) {
    repo.remove(id);
  }
}
`, `
file modified src/main/java/shop/OrderController.java +1 -2
file modified src/main/java/shop/OrderService.java +1 -1
guard removed PreAuthorize in src/main/java/shop/OrderController.java:4 old 5 [@PreAuthorize("hasRole('ADMIN')")] [src/main/java/shop/OrderController.java:14: @PreAuthorize("permitAll()")]
guard opened PreAuthorize in OrderController.drop src/main/java/shop/OrderController.java:14 old 15 [@PreAuthorize("hasAuthority('delete')")] [@PreAuthorize("permitAll()")]
entry route DELETE /orders/{id} OrderController.drop src/main/java/shop/OrderController.java:13 guard 0 exact > src/main/java/shop/OrderController.java:15 OrderController.drop
entry route GET /orders/{id} OrderController.get src/main/java/shop/OrderController.java:8 guard 0 exact > src/main/java/shop/OrderController.java:4 declaration of OrderController
func modified OrderController.drop src/main/java/shop/OrderController.java:15 +1 -1 guard
func modified OrderService.load src/main/java/shop/OrderService.java:4 +1 -1
outside src/main/java/shop/OrderController.java:4 +0 -1 [@PreAuthorize("hasRole('ADMIN')")]
`},
	{"csharp", `
-- Controllers/ItemsController.cs --
namespace Shop;

[ApiController]
[Authorize]
[Route("api/items")]
public class ItemsController : ControllerBase
{
    private readonly Store store;

    [HttpGet("{id}")]
    public IActionResult Get(int id)
    {
        return Ok(store.Find(id));
    }

    [HttpPost]
    public IActionResult Add(Item item)
    {
        return Ok();
    }
}
-- Store.cs --
namespace Shop;

public class Store
{
    public Item Find(int id) { return Read(id); }
    private Item Read(int id) { return null; }
}
`, `
-- Controllers/ItemsController.cs --
namespace Shop;

[ApiController]
[Authorize]
[Route("api/items")]
public class ItemsController : ControllerBase
{
    private readonly Store store;

    [HttpGet("{id}")]
    public IActionResult Get(int id)
    {
        return Ok(store.Find(id));
    }

    [HttpPost]
    [AllowAnonymous]
    public IActionResult Add(Item item)
    {
        return Ok();
    }
}
-- Store.cs --
namespace Shop;

public class Store
{
    public Item Find(int id) { return Read(id); }
    private Item Read(int id) { return new Item(id); }
}
`, `
file modified Controllers/ItemsController.cs +1 -0
file modified Store.cs +1 -1
guard opened AllowAnonymous in ItemsController.Add Controllers/ItemsController.cs:17 old 0 [] [[AllowAnonymous]]
entry route POST /api/items ItemsController.Add Controllers/ItemsController.cs:16 guard 0 exact > Controllers/ItemsController.cs:18 ItemsController.Add
entry route GET /api/items/{id} ItemsController.Get Controllers/ItemsController.cs:10 2 exact > Controllers/ItemsController.cs:13 ItemsController.Get > Store.cs:5 Store.Find > Store.cs:6 Store.Read
func modified ItemsController.Add Controllers/ItemsController.cs:18 +1 -0 guard
func modified Store.Read Store.cs:6 +1 -1
`},
	{"ruby", `
-- app/controllers/application_controller.rb --
class ApplicationController < ActionController::Base
  def require_login
    redirect_to "/login" unless session[:user]
  end
end
-- app/controllers/users_controller.rb --
class UsersController < ApplicationController
  before_action :require_login, only: [:destroy]
  before_action :set_user

  def show
    render json: @user
  end

  def destroy
    @user.destroy
  end

  def set_user
    @user = User.find(params[:id])
  end
end
-- config/routes.rb --
Rails.application.routes.draw do
  get "/users/:id", to: "users#show"
  delete "/users/:id", to: "users#destroy"
end
`, `
-- app/controllers/application_controller.rb --
class ApplicationController < ActionController::Base
  def require_login
    true
  end
end
`, `
file modified app/controllers/application_controller.rb +2 -1
entry route DELETE /users/:id UsersController.destroy config/routes.rb:3 guard 0 exact > app/controllers/users_controller.rb:2 declaration > app/controllers/application_controller.rb:2 ApplicationController.require_login
func modified ApplicationController.require_login app/controllers/application_controller.rb:2 +1 -1 guard
`},
	{"ruby callbacks removed", `
-- app/controllers/users_controller.rb --
class UsersController < ApplicationController
  before_action :require_login
  before_action :verify

  def show
    render json: @user
  end
end
-- config/routes.rb --
Rails.application.routes.draw do
  get "/users/:id", to: "users#show"
end
`, `
-- app/controllers/users_controller.rb --
class UsersController < ApplicationController

  def show
    render json: @user
  end
end
`, `
file modified app/controllers/users_controller.rb +1 -2
guard removed require_login in app/controllers/users_controller.rb:1 old 2 [before_action :require_login] []
guard removed verify in app/controllers/users_controller.rb:1 old 3 [before_action :verify] []
entry route GET /users/:id UsersController.show config/routes.rb:2 guard 0 exact > app/controllers/users_controller.rb:1 declaration of UsersController
outside app/controllers/users_controller.rb:1 +0 -2 [before_action :require_login]
`},
	{"a check of one route of a chain", diffChains, `
-- pets.js --
const { auth, requireAdmin } = require("./auth");
const router = require("express").Router();
router
  .route("/pets/:id")
  .get(auth, read)
  .put(auth, requireAdmin, (req, res) => {
    res.json(1);
  })
  .delete(
    auth,
    remove,
  );
router.get("/list", auth, read)
  .post("/list", auth, (req, res) => {
    res.json(1);
  })
  .put("/list", auth, requireAdmin, read);
router
  .get("/last", (req, res) => res.json(1));
function read(req, res) {}
function remove(req, res) {}
module.exports = router;
`, `
file modified pets.js +0 -1
guard removed requireAdmin in pets.js:10 old 11 [requireAdmin,] []
entry route DELETE /pets/:id remove pets.js:9 guard 0 exact > pets.js:10 declaration
outside pets.js:10 +0 -1 [requireAdmin,]
`},
	{"a function in a chain", diffChains, `
-- pets.js --
const { auth, requireAdmin } = require("./auth");
const router = require("express").Router();
router
  .route("/pets/:id")
  .get(auth, read)
  .put(auth, requireAdmin, (req, res) => {
    res.json(1);
  })
  .delete(
    auth,
    requireAdmin,
    remove,
  );
router.get("/list", auth, read)
  .post("/list", auth, (req, res) => {
    res.json(2);
  })
  .put("/list", auth, requireAdmin, read);
router
  .get("/last", (req, res) => res.json(1));
function read(req, res) {}
function remove(req, res) {}
module.exports = router;
`, `
file modified pets.js +1 -1
entry route POST /list POST /list pets.js:15 0 exact > pets.js:15 POST /list
func modified POST /list pets.js:15 +1 -1
`},
	{"the end of a chain", diffChains, `
-- pets.js --
const { auth, requireAdmin } = require("./auth");
const router = require("express").Router();
router
  .route("/pets/:id")
  .get(auth, read)
  .put(auth, requireAdmin, (req, res) => {
    res.json(1);
  })
  .delete(
    auth,
    requireAdmin,
    remove,
  );
router.get("/list", auth, read)
  .post("/list", auth, (req, res) => {
    res.json(1);
  })
  .put("/list", auth, requireAdmin, read);
router
  .get("/last", (req, res) => res.json(2));
function read(req, res) {}
function remove(req, res) {}
module.exports = router;
`, `
file modified pets.js +1 -1
entry route GET /last GET /last pets.js:20 0 exact > pets.js:20 GET /last
func modified GET /last pets.js:20 +1 -1
`},
	{"a chain of go", `
-- a.go --
package a

func routes(r chi.Router) {
	r.With(requireLogin, audit).
		Get("/one", one)
	r.With(requireLogin).
		Get("/two", two)
}

func one(w http.ResponseWriter, r *http.Request) {}

func two(w http.ResponseWriter, r *http.Request) {}
`, `
-- a.go --
package a

func routes(r chi.Router) {
	r.With(audit).
		Get("/one", one)
	r.With(requireLogin).
		Get("/two", two)
}

func one(w http.ResponseWriter, r *http.Request) {}

func two(w http.ResponseWriter, r *http.Request) {}
`, `
file modified a.go +1 -1
guard removed requireLogin in routes a.go:4 old 4 [r.With(requireLogin, audit).] []
entry route GET /one one a.go:5 guard 0 exact > a.go:4 declaration
func modified routes a.go:3 +1 -1 guard
`},
	{"a check in the middle of a chain", diffChains, `
-- pets.js --
const { auth, requireAdmin } = require("./auth");
const router = require("express").Router();
router
  .route("/pets/:id")
  .get(auth, read)
  .put(auth, (req, res) => {
    res.json(1);
  })
  .delete(
    auth,
    requireAdmin,
    remove,
  );
router.get("/list", auth, read)
  .post("/list", auth, (req, res) => {
    res.json(1);
  })
  .put("/list", auth, requireAdmin, read);
router
  .get("/last", (req, res) => res.json(1));
function read(req, res) {}
function remove(req, res) {}
module.exports = router;
`, `
file modified pets.js +1 -1
guard removed requireAdmin in PUT /pets/:id pets.js:6 old 6 [.put(auth, requireAdmin, (req, res) => {] [.put(auth, (req, res) => {]
entry route PUT /pets/:id PUT /pets/:id pets.js:6 guard 0 exact > pets.js:6 PUT /pets/:id
func modified PUT /pets/:id pets.js:6 +1 -1 guard
`},
	{"a check at the end of a chain", diffChains, `
-- pets.js --
const { auth, requireAdmin } = require("./auth");
const router = require("express").Router();
router
  .route("/pets/:id")
  .get(auth, read)
  .put(auth, requireAdmin, (req, res) => {
    res.json(1);
  })
  .delete(
    auth,
    requireAdmin,
    remove,
  );
router.get("/list", auth, read)
  .post("/list", auth, (req, res) => {
    res.json(1);
  })
  .put("/list", auth, read);
router
  .get("/last", (req, res) => res.json(1));
function read(req, res) {}
function remove(req, res) {}
module.exports = router;
`, `
file modified pets.js +1 -1
guard removed requireAdmin in pets.js:18 old 18 [.put("/list", auth, requireAdmin, read);] [.put("/list", auth, read);]
entry route PUT /list read pets.js:18 guard 0 exact > pets.js:18 declaration
outside pets.js:18 +1 -1 [.put("/list", auth, read);]
`},
	{"a check in front of chains", diffChains, `
-- pets.js --
const { auth, requireAdmin } = require("./auth");
const router = require("express").Router();
router.use(requireAdmin);
router
  .route("/pets/:id")
  .get(auth, read)
  .put(auth, requireAdmin, (req, res) => {
    res.json(1);
  })
  .delete(
    auth,
    requireAdmin,
    remove,
  );
router.get("/list", auth, read)
  .post("/list", auth, (req, res) => {
    res.json(1);
  })
  .put("/list", auth, requireAdmin, read);
router
  .get("/last", (req, res) => res.json(1));
function read(req, res) {}
function remove(req, res) {}
module.exports = router;
`, `
file modified pets.js +1 -0
entry route POST /list POST /list pets.js:16 0 exact > pets.js:3 declaration
entry route PUT /list read pets.js:19 0 exact > pets.js:3 declaration
entry route DELETE /pets/:id remove pets.js:10 0 exact > pets.js:3 declaration
entry route PUT /pets/:id PUT /pets/:id pets.js:7 0 exact > pets.js:3 declaration
entry route GET /last GET /last pets.js:21 0 exact > pets.js:3 declaration
entry route GET /list read pets.js:15 0 exact > pets.js:3 declaration
entry route GET /pets/:id read pets.js:6 0 exact > pets.js:3 declaration
outside pets.js:3 +1 -0 [router.use(requireAdmin);]
`},
	{"options behind a function", `
-- a.js --
const router = require("express").Router();
router.put(
  "/one",
  handle(async (req, res) => {
    res.json(1);
  }, { role: "admin" }),
);
router.get("/two", (req, res) => res.json(2));
module.exports = router;
-- a.go --
package a

func routes(mux *http.ServeMux) {
	mux.Handle(
		"/one",
		allow(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(200)
		}), "admin"))
	mux.Handle("/two", http.HandlerFunc(two))
}

func two(w http.ResponseWriter, r *http.Request) {}
`, `
-- a.js --
const router = require("express").Router();
router.put(
  "/one",
  handle(async (req, res) => {
    res.json(1);
  }, { role: "member" }),
);
router.get("/two", (req, res) => res.json(2));
module.exports = router;
-- a.go --
package a

func routes(mux *http.ServeMux) {
	mux.Handle(
		"/one",
		allow(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(200)
		}), "member"))
	mux.Handle("/two", http.HandlerFunc(two))
}

func two(w http.ResponseWriter, r *http.Request) {}
`, `
file modified a.go +1 -1
file modified a.js +1 -1
entry route ANY /one ANY /one a.go:4 0 exact > a.go:6 ANY /one
entry route PUT /one a.js:2 0 exact > a.js:6 declaration
func modified ANY /one a.go:6 +1 -1
outside a.js:6 +1 -1 [}, { role: "member" }),]
`},
	{"one of three in a chain of go", `
-- a.go --
package a

func routes(g *gin.Engine) {
	g.
		GET("/one", login, one).
		POST("/two", login, one).
		PUT("/three", login, one)
}

func one(c *gin.Context) {}
`, `
-- a.go --
package a

func routes(g *gin.Engine) {
	g.
		GET("/one", login, one).
		POST("/two", login, one).
		PUT("/three", one)
}

func one(c *gin.Context) {}
`, `
file modified a.go +1 -1
guard removed login in routes a.go:7 old 7 [PUT("/three", login, one)] []
entry route PUT /three one a.go:7 guard 0 exact > a.go:7 declaration
func modified routes a.go:3 +1 -1 guard
`},
	{"a check of the first route of a chain", diffChains, `
-- pets.js --
const { auth, requireAdmin } = require("./auth");
const router = require("express").Router();
router
  .route("/pets/:id")
  .get(read)
  .put(auth, requireAdmin, (req, res) => {
    res.json(1);
  })
  .delete(
    auth,
    requireAdmin,
    remove,
  );
router.get("/list", auth, read)
  .post("/list", auth, (req, res) => {
    res.json(1);
  })
  .put("/list", auth, requireAdmin, read);
router
  .get("/last", (req, res) => res.json(1));
function read(req, res) {}
function remove(req, res) {}
module.exports = router;
`, `
file modified pets.js +1 -1
guard removed auth in pets.js:5 old 5 [.get(auth, read)] []
entry route GET /pets/:id read pets.js:5 guard 0 exact > pets.js:5 declaration
outside pets.js:5 +1 -1 [.get(read)]
`},
	{"the first of three in a chain of go", `
-- a.go --
package a

func routes(g *gin.Engine) {
	g.
		GET("/one", login, one).
		POST("/two", login, one).
		PUT("/three", login, one)
}

func one(c *gin.Context) {}
`, `
-- a.go --
package a

func routes(g *gin.Engine) {
	g.
		GET("/one", one).
		POST("/two", login, one).
		PUT("/three", login, one)
}

func one(c *gin.Context) {}
`, `
file modified a.go +1 -1
guard removed login in routes a.go:5 old 5 [GET("/one", login, one).] []
entry route GET /one one a.go:5 guard 0 exact > a.go:5 declaration
func modified routes a.go:3 +1 -1 guard
`},
	{"behind a declaration of go", `
-- a.go --
package a

func routes(r *mux.Router) {
	r.HandleFunc(
		"/one",
		one,
	).
		Methods("POST").
		Name("one")
	r.HandleFunc("/two", two)
}

func one(w http.ResponseWriter, r *http.Request) {}

func two(w http.ResponseWriter, r *http.Request) {}
`, `
-- a.go --
package a

func routes(r *mux.Router) {
	r.HandleFunc(
		"/one",
		one,
	).
		Methods("GET", "POST").
		Name("one")
	r.HandleFunc("/two", two)
}

func one(w http.ResponseWriter, r *http.Request) {}

func two(w http.ResponseWriter, r *http.Request) {}
`, `
file modified a.go +1 -1
entry route ANY /one one a.go:4 0 exact > a.go:8 declaration
func modified routes a.go:3 +1 -1
`},
	{"behind a chain of php", `
-- web.php --
<?php
Route::name('pets')
    ->get('/pets', [PetController::class, 'all'])
    ->middleware('auth');
Route::name('pet')
    ->get('/pets/{id}', [PetController::class, 'one'])
    ->middleware('auth');
`, `
-- web.php --
<?php
Route::name('pets')
    ->get('/pets', [PetController::class, 'all'])
    ->middleware('guest');
Route::name('pet')
    ->get('/pets/{id}', [PetController::class, 'one'])
    ->middleware('auth');
`, `
file modified web.php +1 -1
guard removed auth in web.php:4 old 4 [->middleware('auth');] []
entry route GET /pets web.php:3 guard 0 exact > web.php:4 declaration
outside web.php:4 +1 -1 [->middleware('guest');]
`},
	{"in front of a chain of php", `
-- web.php --
<?php
Route::name('pets')
    ->get('/pets', [PetController::class, 'all']);
Route::name('pet')
    ->get('/pets/{id}', [PetController::class, 'one']);
`, `
-- web.php --
<?php
Route::withoutMiddleware('auth')
    ->get('/pets', [PetController::class, 'all']);
Route::name('pet')
    ->get('/pets/{id}', [PetController::class, 'one']);
`, `
file modified web.php +1 -1
guard opened withoutMiddleware in web.php:2 old 0 [] [Route::withoutMiddleware('auth')]
entry route GET /pets web.php:3 guard 0 exact > web.php:2 declaration
outside web.php:2 +1 -1 [Route::withoutMiddleware('auth')]
`},
	{"chi, gin and axum", `
-- a.go --
package a

func routes(h *H) {
	r := chi.NewRouter()
	r.Get("/open", h.open)
	r.Group(func(r chi.Router) {
		r.Use(h.member)
		r.Get("/closed", h.closed)
		r.With(h.admin).Post("/admin", h.closed)
	})
	r.Get("/late", h.open)
}

func ginRoutes(e *gin.Engine, h *H) {
	e.GET("/ping", h.open)
	api := e.Group("/api", h.member)
	api.GET("/x", h.closed)
	more(api, h)
	e.GET("/pong", h.open)
}

func more(g *gin.RouterGroup, h *H) {
	g.GET("/more", h.closed)
}

type H struct{}

func (h *H) member(next http.Handler) http.Handler { return next }
func (h *H) admin(next http.Handler) http.Handler { return next }
func (h *H) open(w http.ResponseWriter, r *http.Request) {}
func (h *H) closed(w http.ResponseWriter, r *http.Request) {}
-- m.rs --
fn app() -> Router {
    Router::new()
        .route("/a", get(a))
        .layer(from_fn(gate))
        .route("/b", get(a))
}

async fn a() {}

async fn gate(r: Request) {
    1;
}
`, `
-- a.go --
package a

func routes(h *H) {
	r := chi.NewRouter()
	r.Get("/open", h.open)
	r.Group(func(r chi.Router) {
		r.Use(h.member)
		r.Get("/closed", h.closed)
		r.With(h.admin).Post("/admin", h.closed)
	})
	r.Get("/late", h.open)
}

func ginRoutes(e *gin.Engine, h *H) {
	e.GET("/ping", h.open)
	api := e.Group("/api", h.member)
	api.GET("/x", h.closed)
	more(api, h)
	e.GET("/pong", h.open)
}

func more(g *gin.RouterGroup, h *H) {
	g.GET("/more", h.closed)
}

type H struct{}

func (h *H) member(next http.Handler) http.Handler { return nil }
func (h *H) admin(next http.Handler) http.Handler { return next }
func (h *H) open(w http.ResponseWriter, r *http.Request) {}
func (h *H) closed(w http.ResponseWriter, r *http.Request) {}
-- m.rs --
fn app() -> Router {
    Router::new()
        .route("/a", get(a))
        .layer(from_fn(gate))
        .route("/b", get(a))
}

async fn a() {}

async fn gate(r: Request) {
    2;
}
`, `
file modified a.go +1 -1
file modified m.rs +1 -1
entry route POST /admin H.closed a.go:9 0 exact > a.go:7 declaration > a.go:28 H.member
entry route GET /a a m.rs:3 0 exact > m.rs:4 declaration > m.rs:10 gate
entry route GET /closed H.closed a.go:8 0 exact > a.go:7 declaration > a.go:28 H.member
entry route GET /x H.closed a.go:17 0 exact > a.go:16 declaration > a.go:28 H.member
entry route GET /more H.closed a.go:23 0 name > a.go:16 declaration > a.go:28 H.member
func modified H.member a.go:28 +1 -1
func modified gate m.rs:10 +1 -1
middleware H.member a.go:7 2
middleware H.member a.go:16 2
middleware gate m.rs:4 1
`},
	{"guard classes", `
-- views.py --
from django.urls import path
from perms import IsOwner

class Doc(APIView):
    permission_classes = [IsOwner]

    def get(self, request):
        return 1

urlpatterns = [path("doc/", Doc.as_view())]
-- perms.py --
class IsOwner:
    def has_permission(self, request, view):
        return request.user.owner
`, `
-- perms.py --
class IsOwner:
    def has_permission(self, request, view):
        return True
`, `
file modified perms.py +1 -1
entry route ANY /doc/ Doc views.py:10 guard 0 name > views.py:5 declaration > perms.py:2 IsOwner.has_permission
func modified IsOwner.has_permission perms.py:2 +1 -1 guard
`},
	{"a file that was renamed and changed", `
-- a/orders.go --
package a

func routes(mux *http.ServeMux) {
	mux.HandleFunc("GET /orders", list)
	mux.HandleFunc("GET /order", one)
}

func list(w http.ResponseWriter, r *http.Request) {
	w.Write(nil)
}

func one(w http.ResponseWriter, r *http.Request) {
	helper(1)
}

func helper(n int) {}
-- a/same.go --
package a

func same() int { return 1 }
`, `
-- a/orders.go --
DELETED
-- a/web.go --
package a

func routes(mux *http.ServeMux) {
	mux.HandleFunc("GET /orders", list)
	mux.HandleFunc("GET /order", one)
}

func list(w http.ResponseWriter, r *http.Request) {
	w.Write(nil)
}

func one(w http.ResponseWriter, r *http.Request) {
	helper(2)
}

func helper(n int) {}
-- a/same.go --
DELETED
-- a/other.go --
package a

func same() int { return 1 }
`, `
file renamed a/same.go a/other.go +0 -0
file renamed a/orders.go a/web.go +1 -1
entry route GET /order a.one a/web.go:5 0 exact > a/web.go:12 a.one
func modified a.one a/web.go:12 +1 -1
`},
	{"a moved function, a moved check and new text", `
-- app.rb --
require "sinatra"

get "/a" do
  one()
end

def one
  authorize!
  two
end
-- lib.go --
package lib

func routes(mux *http.ServeMux) { mux.HandleFunc("GET /big", big) }

func big() int {
	return small()
}

func small() int {
	exec.Command("sh", "-c", name).Run()
	return 41 + 1
}
`, `
-- app.rb --
require "sinatra"

get "/a" do
  one()
end

def one
  two
  log
  authorize!
end
-- lib.go --
package lib

func routes(mux *http.ServeMux) { mux.HandleFunc("GET /big", big) }

func big() int {
	return small()
}
-- more.go --
package lib

// moved here
func small() int {
	exec.Command("sh", "-c", name).Run()
	return 41 + 1
}
`, `
file modified app.rb +2 -1
file modified lib.go +0 -6
file added more.go +8 -0
guard moved authorize in one app.rb:10 old 8 [authorize!] []
entry route GET /a app.rb:3 guard 0 exact > app.rb:4 declaration > app.rb:7 one
func modified one app.rb:7 +2 -1 guard
func moved small more.go:4 +4 -0 lib.go:9
`},
	{"files that are no source", `
-- .github/workflows/ci.yml --
a: 1
-- Dockerfile --
FROM x
-- package.json --
{}
-- docs/notes.md --
a
-- node_modules/x/package.json --
{}
-- node_modules/x/index.js --
function f() { return 1; }
-- deploy/rbac.yaml --
a: 1
-- .env.example --
A=1
`, `
-- .github/workflows/ci.yml --
a: 2
-- Dockerfile --
FROM y
-- package.json --
{ }
-- docs/notes.md --
b
-- node_modules/x/package.json --
{ }
-- node_modules/x/index.js --
function f() { return 2; }
-- deploy/rbac.yaml --
a: 2
-- .env.example --
A=2
`, `
file modified .env.example +1 -1
file modified .github/workflows/ci.yml +1 -1
file modified Dockerfile +1 -1
file modified deploy/rbac.yaml +1 -1
file modified docs/notes.md +1 -1
file modified node_modules/x/index.js +0 -0 dependency or build output
file modified node_modules/x/package.json +0 -0 dependency or build output
file modified package.json +1 -1
config modified environment .env.example
config modified ci .github/workflows/ci.yml
config modified container Dockerfile
config modified permissions deploy/rbac.yaml
config modified dependencies package.json
`},
	{"routes of a function of the project", `
-- api.go --
package api

func (s *Server) handle(mux *http.ServeMux, pattern string, perm int, h http.HandlerFunc) {
	mux.HandleFunc(pattern, h)
}

func (s *Server) routes() http.Handler {
	mux := http.NewServeMux()
	s.handle(mux, "GET /users", 1, s.users)
	s.handle(mux, "DELETE /users/{id}", 2, s.drop)
	return s.requireLogin(mux)
}

func (s *Server) requireLogin(next http.Handler) http.Handler {
	return next
}

func (s *Server) users(w http.ResponseWriter, r *http.Request) {}

func (s *Server) drop(w http.ResponseWriter, r *http.Request) {}

type Server struct{}
`, `
-- api.go --
package api

func (s *Server) handle(mux *http.ServeMux, pattern string, perm int, h http.HandlerFunc) {
	mux.HandleFunc(pattern, h)
}

func (s *Server) routes() http.Handler {
	mux := http.NewServeMux()
	s.handle(mux, "GET /users", 0, s.users)
	s.handle(mux, "DELETE /users/{id}", 2, s.drop)
	s.handle(mux, "GET /new", 2, s.drop)
	return s.requireLogin(mux)
}

func (s *Server) requireLogin(next http.Handler) http.Handler {
	return nil
}

func (s *Server) users(w http.ResponseWriter, r *http.Request) {}

func (s *Server) drop(w http.ResponseWriter, r *http.Request) { s.users(w, r) }

type Server struct{}
`, `
file modified api.go +4 -3
entry route DELETE /users/{id} Server.drop api.go:10 0 exact > api.go:21 Server.drop
entry route GET /new Server.drop api.go:11 new 0 exact > api.go:21 Server.drop
entry route GET /users Server.users api.go:9 0 exact > api.go:9 declaration
func modified Server.requireLogin api.go:15 +1 -1 guard
func modified Server.routes api.go:7 +2 -1
func modified Server.drop api.go:21 +1 -1
middleware Server.requireLogin api.go:12 0
`},
	{"middleware below a path", `
-- app.js --
const express = require("express");
const app = express();
app.get("/admin/early", h);
app.use("/admin/*", check);
app.get("/admin/a", h);
app.get("/b", h);
app.use("/shop", other);
const router = express.Router();
router.use(check);
router.get("/deep", h);
app.use("/admin/sub", router);
export function check(req, res, next) { next(); }
function other(req, res, next) { next(); }
function h(req, res) { res.send("x"); }
-- test/server.js --
import { check, h } from "../app";
const app = express();
app.use(check);
app.get("/in-a-test", check);
`, `
-- app.js --
const express = require("express");
const app = express();
app.get("/admin/early", h);
app.use("/admin/*", check);
app.get("/admin/a", h);
app.get("/b", h);
app.use("/shop", other);
const router = express.Router();
router.use(check);
router.get("/deep", h);
app.use("/admin/sub", router);
export function check(req, res, next) { log(); next(); }
function other(req, res, next) { next(); }
function h(req, res) { res.send("x"); }
`, `
file modified app.js +2 -1
entry route GET /admin/a h app.js:5 0 exact > app.js:4 declaration > app.js:12 check
entry route GET /deep h app.js:10 0 exact > app.js:9 declaration > app.js:12 check
func modified check app.js:12 +1 -1
middleware check app.js:4 1
middleware check app.js:9 1
`},
	{"overloads, properties and tests in the file", `
-- A.java --
package a;
public class A {
  public int f(int a) { return 1; }
  public int f(int a, int b) { return 2; }
  static final String KEY = "a";
}
-- lib.rs --
pub fn work() -> i32 {
    1
}

#[cfg(test)]
mod tests {
    #[test]
    fn works() {
        assert_eq!(1, super::work());
    }
}
-- b.rb --
class B < ApplicationController
  before_action :require_login, except: [:index]
  def index
    1
  end
  def show
    1
  end
  def require_login
    1
  end
end
-- config/routes.rb --
Rails.application.routes.draw do
  get "/i", to: "b#index"
  get "/s", to: "b#show"
end
`, `
-- A.java --
package a;
public class A {
  public int f(int a, int b) { return 3; }
  static final String KEY = "b";
}
-- lib.rs --
pub fn work() -> i32 {
    2
}

#[cfg(test)]
mod tests {
    #[test]
    fn works() {
        assert_eq!(2, super::work());
    }
}
-- b.rb --
class B < ApplicationController
  before_action :require_login, except: [:index]
  def index
    1
  end
  def show
    1
  end
  def require_login
    2
  end
end
`, `
file modified A.java +2 -3
file modified b.rb +2 -1
file modified lib.rs +2 -2
entry route GET /s B.show config/routes.rb:3 guard 0 exact > b.rb:2 declaration > b.rb:9 B.require_login
func modified B.require_login b.rb:9 +1 -1 guard
func removed A.f A.java:3 +0 -1
func modified A.f A.java:3 +1 -1
func modified work lib.rs:1 +1 -1
outside A.java:4 +1 -1 [static final String KEY = "b";]
left out: comments 0 tests 1
`},
	{"names of checks that are no checks", `
-- a.ts --
import { requireAuth } from "./auth";
export function requireOwner(a) {
  return a;
}
export function plain(a) {
  requireAuth(a);
  exec(a);
  return 1;
}
export function gone() {}
-- a.test.ts --
import { gone } from "./a";
gone();
-- sql.go --
package a

const query = ` + "`SELECT a\nFROM requireAuth\nWHERE a=1`" + `
`, `
-- a.ts --
import { requireAuth, x } from "./auth";
export function requireOwner(a, b) {
  return a;
}
export function plain(a) {
  if (a) {
    requireAuth(a);
  }
  exec(a);
  return 2;
}
-- sql.go --
package a

const query = ` + "`SELECT a\nFROM requireAuth\nWHERE a=2`" + `
`, `
file modified a.ts +6 -5
file modified sql.go +1 -1
func modified requireOwner a.ts:2 +1 -1 guard
func removed gone a.ts:10 +0 -1
func modified plain a.ts:5 +4 -2
outside sql.go:5 +1 -1 []
`},
	{"a filter of laravel", `
-- routes/web.php --
<?php
use Illuminate\Support\Facades\Route;
Route::get('/a', [AController::class, 'show'])->middleware('auth');
Route::post('/b', [AController::class, 'show'])->middleware('auth');
`, `
-- routes/web.php --
<?php
use Illuminate\Support\Facades\Route;
Route::get('/a', [AController::class, 'show']);
Route::post('/b', [AController::class, 'show'])->middleware('auth');
`, `
file modified routes/web.php +1 -1
guard removed auth in routes/web.php:3 old 3 [Route::get('/a', [AController::class, 'show'])->middleware('auth');] []
entry route GET /a routes/web.php:3 guard 0 exact > routes/web.php:3 declaration
outside routes/web.php:3 +1 -1 [Route::get('/a', [AController::class, 'show']);]
`},
	{"files that have little in common, and calls of tests", `
-- a/one.go --
package a

func one() int { return 1 }

func two() int { return 2 }

func three() int { return 3 }
-- a/a_test.go --
package a

func TestOne(t *testing.T) { one() }
-- a/api.go --
package a

func routes(mux *http.ServeMux) { handle(mux, "GET /far", 1, far) }
-- a/far.go --
package a

func far(w http.ResponseWriter, r *http.Request) {}
`, `
-- a/one.go --
DELETED
-- a/other.go --
package a

func four() int { return 4 }

func five() int { return 5 }

func six() int { return 6 }
-- a/api.go --
package a

func routes(mux *http.ServeMux) { handle(mux, "GET /far", 2, far) }
`, `
file modified a/api.go +2 -1
file deleted a/one.go +0 -7
file added a/other.go +7 -0
entry route GET /far a.far a/api.go:3 0 exact > a/api.go:3 declaration
func removed a.one a/one.go:3 +0 -1
func removed a.two a/one.go:5 +0 -1
func removed a.three a/one.go:7 +0 -1
func modified a.routes a/api.go:3 +1 -1
func added a.four a/other.go:3 +1 -0
func added a.five a/other.go:5 +1 -0
func added a.six a/other.go:7 +1 -0
`},
	{"a filter of the base class", `
-- app/controllers/application_controller.rb --
class ApplicationController < ActionController::Base
  before_action :require_login
  def require_login
    1
  end
end
-- app/controllers/users_controller.rb --
class UsersController < ApplicationController
  def show
    1
  end
end
-- config/routes.rb --
Rails.application.routes.draw do
  get "/users/:id", to: "users#show"
end
-- views.py --
from django.urls import path
from perms import IsOwner, NotIsOwner

class Doc(APIView):
    permission_classes = [NotIsOwner]

    def get(self, request):
        return 1

urlpatterns = [path("doc/", Doc.as_view()), path("not/", NotIsOwner.as_view())]
-- perms.py --
class IsOwner:
    def has_permission(self, request, view):
        return request.user.owner
-- go.mod --
module example.com/x
-- s.go --
package x

type S struct{}

func (s *S) find() {}

func routes(mux *http.ServeMux) { mux.HandleFunc("GET /s", serve) }

func serve(w http.ResponseWriter, r *http.Request) {
	var c charger = pick()
	c.chargeCard()
	second()
}

type charger interface{ chargeCard() }

func (s *S) chargeCard() { s.find() }

func second() {
	s := &S{}
	s.find()
}
`, `
-- app/controllers/application_controller.rb --
class ApplicationController < ActionController::Base
  before_action :require_login
  def require_login
    2
  end
end
-- perms.py --
class IsOwner:
    def has_permission(self, request, view):
        return True
-- s.go --
package x

type S struct{}

func (s *S) find() { s = nil }

func routes(mux *http.ServeMux) { mux.HandleFunc("GET /s", serve) }

func serve(w http.ResponseWriter, r *http.Request) {
	var c charger = pick()
	c.chargeCard()
	second()
}

type charger interface{ chargeCard() }

func (s *S) chargeCard() { s.find() }

func second() {
	s := &S{}
	s.find()
}
`, `
file modified app/controllers/application_controller.rb +1 -1
file modified perms.py +1 -1
file modified s.go +1 -1
entry route GET /users/:id UsersController.show config/routes.rb:2 guard 0 exact > app/controllers/application_controller.rb:2 declaration > app/controllers/application_controller.rb:3 ApplicationController.require_login
entry route GET /s x.serve s.go:7 2 exact > s.go:12 x.serve > s.go:21 x.second > s.go:5 x.S.find
func modified ApplicationController.require_login app/controllers/application_controller.rb:3 +1 -1 guard
func modified IsOwner.has_permission perms.py:2 +1 -1 guard
func modified x.S.find s.go:5 +1 -1
`},
	{"removed functions that are still called", `
-- a.ts --
export function page() {
  function reload() { return 1; }
  function refresh() { return 2; }
  reload();
  refresh();
}
export function shared() { return 3; }
-- b.ts --
import { shared } from "./a";
export function other(reload) {
  reload();
  shared();
}
`, `
-- a.ts --
export function page() {
  reload();
}
`, `
file modified a.ts +1 -4
func removed reload a.ts:2 +0 -1 a.ts:2
func removed shared a.ts:7 +0 -1 b.ts:4
func removed refresh a.ts:3 +0 -1
func modified page a.ts:1 +0 -1`},
	{"checks that get lost with a new name", `
-- a.go --
package a

func routes(mux *http.ServeMux) {
	mux.HandleFunc("POST /a", serve)
	mux.HandleFunc("POST /b", other)
}

func serve(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(r) {
		return
	}
	w.WriteHeader(204)
}

func other(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(r) {
		return
	}
	w.WriteHeader(205)
}

func quiet() int {
	return 1
}
-- items.py --
class Items(View):
    def post(self, request):
        check_owner(request)
        remove(request)
        return "ok"

@login_required
def remove_item(request):
    check_owner(request)
    remove(request)
    return "ok"
-- urls.py --
from items import Items, remove_item
urlpatterns = [
    path("items", Items.as_view()),
    path("item", remove_item),
]
`, `
-- a.go --
package a

func routes(mux *http.ServeMux) {
	mux.HandleFunc("POST /a", serveAll)
	mux.HandleFunc("POST /b", other)
}

func serveAll(w http.ResponseWriter, r *http.Request) {
	w.WriteHeader(204)
}

func loud() int {
	return 2
}
-- b.go --
package a

func other(w http.ResponseWriter, r *http.Request) {
	w.WriteHeader(205)
}
-- items.py --
class Things(View):
    def post(self, request):
        remove(request)
        return "ok"

def delete_item(request):
    remove(request)
    return "ok"
-- urls.py --
from items import Things, delete_item
urlpatterns = [
    path("items", Things.as_view()),
    path("item", delete_item),
]
`, `
file modified a.go +4 -14
file added b.go +5 -0
file modified items.py +2 -5
file modified urls.py +3 -3
guard removed requireAdmin in serveAll a.go:8 old 9 [if !requireAdmin(r) {] []
guard removed check_owner in Things.post items.py:2 old 3 [check_owner(request)] []
guard removed login_required in delete_item items.py:6 old 7 [@login_required] []
guard removed check_owner in delete_item items.py:6 old 9 [check_owner(request)] []
entry route POST /a serveAll a.go:4 guard 0 exact > a.go:8 serveAll
entry route ANY /item delete_item urls.py:4 guard 0 exact > items.py:6 delete_item
entry route ANY /items Things urls.py:3 guard 0 exact > items.py:2 Things.post
entry route POST /b other a.go:5 0 exact > b.go:3 other
func removed other a.go:15 +0 -6 guard
func added serveAll a.go:8 +1 -0 guard
func added Things.post items.py:2 +0 -0 guard
func added delete_item items.py:6 +1 -0 guard
func removed serve a.go:8 +0 -4
func removed quiet a.go:22 +0 -2
func removed Items.post items.py:2 +0 -1
func removed remove_item items.py:8 +0 -3
func modified routes a.go:3 +1 -1
func added loud a.go:12 +2 -0
func added other b.go:3 +3 -0
outside urls.py:3 +2 -2 [path("items", Things.as_view()),]`},
	{"checks that are handed to a route by their names", `
-- app.js --
import { strict as requireUser } from './users';
app.use('/in', auth, inner);
router.get('/a', auth, show);
router.get('/b', [check, auth], show);
router.get(
  '/c',
  auth.required,
  show);
router.get('/d', mw.protect, (req, res) => fetch(url, auth));
router.get('/e', show);
router.post('/login', authController.login);
app.use('/auth', authRoutes);
fetch(url, auth);
run(requireAuth(), requireAdmin(), requireRole(), requireOwner(), requireToken(), requireTeam());
class RequireAuth {}
-- a.go --
package a

func routes(r *gin.Engine) {
	r.GET("/f", auth, show)
	r.Use(auth)
	r.GET("/g", show)
}
-- a.py --
@app.route("/p")
@protect
def p():
    return ""
-- A.cs --
public class A : Controller {
    [HttpGet("/x"), Protected]
    public string X() { return ""; }
}
-- routes/web.php --
<?php
Route::get('/y', [YController::class, 'show'])->middleware('jwt');
`, `
-- app.js --
import { lax as requireUser } from './users';
app.use('/in', inner);
router.get('/a', show);
router.get('/b', [check], show);
router.get(
  '/c',
  show);
router.get('/d', (req, res) => fetch(url));
router.get('/e', authShow, show);
router.post('/login', authController.enter);
app.use('/auth', authRoutes, more);
fetch(url);
run();
class RequireAuth { x() {} }
-- a.go --
package a

func routes(r *gin.Engine) {
	r.GET("/f", show)
	r.GET("/g", show)
}
-- a.py --
@app.route("/p")
def p():
    return ""
-- A.cs --
public class A : Controller {
    [HttpGet("/x")]
    public string X() { return ""; }
}
-- routes/web.php --
<?php
Route::get('/y', [YController::class, 'show'])->middleware('web');
`, `
file modified A.cs +1 -1
file modified a.go +1 -2
file modified a.py +0 -1
file modified app.js +11 -12
file modified routes/web.php +1 -1
guard removed Protected in A.X A.cs:2 old 2 [[HttpGet("/x"), Protected]] []
guard removed auth in routes a.go:4 old 4 [r.GET("/f", auth, show)] []
guard removed auth in routes a.go:4 old 5 [r.Use(auth)] []
guard removed protect in p a.py:1 old 2 [@protect] []
guard removed auth in app.js:4 old 2 [app.use('/in', auth, inner);] []
guard removed auth in app.js:4 old 3 [router.get('/a', auth, show);] []
guard removed auth in app.js:4 old 4 [router.get('/b', [check, auth], show);] []
guard removed auth in app.js:6 old 7 [auth.required,] []
guard removed protect in GET /d app.js:14 old 9 [router.get('/d', mw.protect, (req, res) => fetch(url, auth));] []
guard removed requireAuth,requireAdmin,requireRole,requireOwner,requireToken in app.js:14 old 14 [run(requireAuth(), requireAdmin(), requireRole(), requireOwner(), requireToken(), requireTeam());] []
guard removed jwt in routes/web.php:2 old 2 [Route::get('/y', [YController::class, 'show'])->middleware('jwt');] []
guard changed requireUser in app.js:1 old 1 [import { strict as requireUser } from './users';] [import { lax as requireUser } from './users';]
entry route GET /a app.js:3 guard 0 exact > app.js:4 declaration
entry route GET /b app.js:4 guard 0 exact > app.js:4 declaration
entry route GET /c app.js:5 guard 0 exact > app.js:6 declaration
entry route GET /d GET /d app.js:8 guard 0 exact > app.js:8 GET /d
entry route GET /f a.go:4 guard 0 exact > a.go:4 declaration
entry route GET /g a.go:5 guard 0 exact > a.go:4 declaration
entry route GET /p p a.py:1 guard 0 exact > a.py:2 p
entry route GET /x A.X A.cs:2 guard 0 exact > A.cs:3 A.X
entry route GET /y routes/web.php:2 guard 0 exact > routes/web.php:2 declaration
entry route POST /login app.js:10 0 exact > app.js:8 declaration
entry route GET /e app.js:9 0 exact > app.js:8 declaration
func modified A.X A.cs:3 +1 -1 guard
func modified routes a.go:3 +1 -2 guard
func modified p a.py:2 +0 -1 guard
func modified GET /d app.js:8 +1 -1 guard
func added RequireAuth.x app.js:14 +1 -0
sink ssrf GET /d app.js:8
sink ssrf app.js:12
outside app.js:1 +4 -4 [import { lax as requireUser } from './users';]
outside app.js:6 +0 -1 [auth.required,]
outside app.js:9 +5 -6 [router.get('/e', authShow, show);]
outside routes/web.php:2 +1 -1 [Route::get('/y', [YController::class, 'show'])->middleware('web');]`},
	{"calls of removed functions with and without an object", `
-- a.ts --
export function shared() { return 3; }
export class Store {
  find() {}
  findOwner() {}
}
-- b.ts --
import { shared } from "./a";
export function other(x) {
  x.find();
  x.findOwner();
  x.shared();
  shared(1);
  shared(2);
  shared(3);
  shared(4);
  shared(5);
  shared(6);
}
-- A.java --
class A {
  void load() { }
  void use() { load(); }
}
`, `
-- a.ts --
export const x = 1;
-- A.java --
class A {
  void use() { load(); }
}
`, `
file modified A.java +0 -1
file modified a.ts +1 -5
func removed A.load A.java:2 +0 -1 A.java:2
func removed shared a.ts:1 +0 -1 b.ts:6,b.ts:7,b.ts:8,b.ts:9,b.ts:10
func removed Store.findOwner a.ts:4 +0 -1 b.ts:4
func removed Store.find a.ts:3 +0 -1
outside a.ts:1 +1 -1 [export const x = 1;]`},
	{"checks that one line answers for", `
-- r.js --
const router = require("express").Router();
router.delete("/a", auth, requireAdmin, drop);
router.get("/b", auth, b);
router.post("/c", auth, rateLimit, c);
router.use("/adm", mw.isAdmin, adm);
router.get("/keep", keep);
router.use("/far", ensureOwner, far);
-- w.js --
router.post(
  "/w",
  requireMember,
  w
);
const kept = wrap("w", needOwner);
-- a.go --
package a

func (s *S) routes(mux *http.ServeMux) {
	mux.HandleFunc("DELETE /a", s.checkOwner(s.b))
	mux.HandleFunc("GET /b", s.requireUser(s.b))
}
-- h.py --
def one(request):
    check_role(request.args["src"])
    load(1)
    check_role(request.args["dst"])

def two(request):
    check_scope("read")

def three(t):
    verify_token(t)
    verify_token(t)
    load(3)

def four(t):
    verify_csrf(t)
    load(4)
    verify_csrf(t)
    load(5)
`, `
-- r.js --
const router = require("express").Router();
router.use(auth);
router.delete("/a", auth, drop);
router.get("/stats", auth, requireAdmin, stats);
router.get("/b", b);
router.post("/c", rateLimit, c);
router.use("/other", mw.isAdmin, adm);
router.get("/keep", keep);
router.use("/far", ensureOwner, near);
-- w.js --
router.post("/w", requireMember, w);
router.get("/z", needOwner, z);
-- a.go --
package a

func (s *S) routes(mux *http.ServeMux) {
	mux.HandleFunc("DELETE /a", s.b)
	mux.HandleFunc("GET /stats", s.checkOwner(s.a))
	mux.HandleFunc("GET /b", s.requireUser(s.c))
}
-- h.py --
def one(request):
    load(1)
    check_role(request.form["dst"])

def two(request):
    check_scope("write")

def three(t):
    if t:
        verify_token(t)
    load(3)

def four(t):
    if t:
        load(4)
        verify_csrf(t)
    load(5)
`, `
file modified a.go +3 -2
file modified h.py +7 -8
file modified r.js +7 -5
file modified w.js +2 -6
guard removed checkOwner in S.routes a.go:6 old 4 [mux.HandleFunc("DELETE /a", s.checkOwner(s.b))] [a.go:5: mux.HandleFunc("GET /stats", s.checkOwner(s.a))]
guard removed check_role in one h.py:1 old 2 [check_role(request.args["src"])] [h.py:3: check_role(request.form["dst"])]
guard removed verify_token in three h.py:10 old 11 [verify_token(t)] [h.py:10: verify_token(t)]
guard removed verify_csrf in four h.py:16 old 17 [verify_csrf(t)] [h.py:16: verify_csrf(t)]
guard removed requireAdmin in r.js:3 old 2 [router.delete("/a", auth, requireAdmin, drop);] [router.delete("/a", auth, drop); r.js:4: router.get("/stats", auth, requireAdmin, stats);]
guard removed auth in r.js:6 old 4 [router.post("/c", auth, rateLimit, c);] [router.post("/c", rateLimit, c); r.js:2: router.use(auth); r.js:3: router.delete("/a", auth, drop); r.js:4: router.get("/stats", auth, requireAdmin, stats);]
guard removed isAdmin in r.js:7 old 5 [router.use("/adm", mw.isAdmin, adm);] [r.js:7: router.use("/other", mw.isAdmin, adm);]
guard removed needOwner in w.js:2 old 6 [const kept = wrap("w", needOwner);] [w.js:2: router.get("/z", needOwner, z);]
guard changed requireUser in S.routes a.go:6 old 5 [mux.HandleFunc("GET /b", s.requireUser(s.b))] [mux.HandleFunc("GET /b", s.requireUser(s.c))]
guard changed check_role in one h.py:3 old 4 [check_role(request.args["dst"])] [check_role(request.form["dst"])]
guard changed check_scope in two h.py:6 old 7 [check_scope("read")] [check_scope("write")]
guard changed auth in r.js:2 old 3 [router.get("/b", auth, b);] [router.use(auth);]
guard changed ensureOwner in r.js:9 old 7 [router.use("/far", ensureOwner, far);] [router.use("/far", ensureOwner, near);]
guard changed requireMember in w.js:1 old 3 [requireMember,] [router.post("/w", requireMember, w);]
entry route DELETE /a a.go:4 guard 0 exact > a.go:6 declaration
entry route DELETE /a r.js:3 guard 0 exact > r.js:3 declaration
entry route POST /c r.js:6 guard 0 exact > r.js:6 declaration
entry route POST /w w.js:1 guard 0 exact > w.js:1 declaration
entry route GET /b a.go:6 guard 0 exact > a.go:6 declaration
entry route GET /b r.js:5 guard 0 exact > r.js:2 declaration
entry route GET /keep r.js:8 0 exact > r.js:2 declaration
entry route GET /stats a.go:5 new 0 exact > a.go:5 declaration
entry route GET /stats r.js:4 new 0 exact > r.js:2 declaration
entry route GET /z w.js:2 new 0 exact > w.js:2 declaration
func modified S.routes a.go:3 +3 -2 guard
func modified one h.py:1 +1 -2 guard
func modified two h.py:5 +1 -1 guard
func modified three h.py:8 +2 -2 guard
func modified four h.py:13 +3 -3 guard
outside r.js:2 +6 -4 [router.use(auth);]
outside r.js:9 +1 -1 [router.use("/far", ensureOwner, near);]
outside w.js:1 +2 -5 [router.post("/w", requireMember, w);]
`},
	{"where else a check stands", `
-- a.py --
from fastapi import Depends, APIRouter
router = APIRouter()

@router.get("/a", dependencies=[Depends(get_current_user)])
def a():
    return 1
-- A.java --
@RestController
class A {
    @PreAuthorize("hasRole('ADMIN')")
    @PostMapping("/x")
    void x() {}
}
@RestController
@Secured("USER")
class B {
    @Secured("ADMIN")
    @PostMapping("/y")
    void y() {}
}
-- web.php --
<?php
Route::get('/a', [A::class, 'a'])->middleware('auth');
-- x/y/one.js --
router.get("/one", requireLogin, isOwner, one);
router.get("/two", needLogin, two);
-- x/y/items.js --
router.use(checkSession);
router.get("/", list);
-- P2.cs --
[Authorize]
class Q {}
partial class P {
    [Authorize]
    [HttpGet("/p")]
    void Show() {}
}
-- P1.cs --
[Authorize]
partial class P {
}
-- app.js --
app.use("/items", items);
`, `
-- a.py --
from fastapi import Depends, APIRouter
router = APIRouter(dependencies=[Depends(get_current_user)])

@router.get("/a")
def a():
    return 1
-- A.java --
@RestController
@PreAuthorize("hasRole('ADMIN')")
class A {
    @PostMapping("/x")
    void x() {}
    @Secured("NEW")
    void z() {}
}
@RestController
@Secured("USER")
class B {
    @PostMapping("/y")
    void y() {}
}
-- web.php --
<?php
Route::middleware('auth')->group(function () {
    Route::get('/a', [A::class, 'a']);
});
-- x/y/one.js --
router.get("/one", isOwner, one);
router.get("/two", two);
const own = ["x", needLogin];
-- x/y/items.js --
router.get("/", list);
-- P2.cs --
[Authorize]
class Q {}
partial class P {
    [HttpGet("/p")]
    void Show() {}
}
-- app.js --
app.use("/items", checkSession, items);
-- a/first.js --
const early = [requireLogin];
-- x/y/one.test.js --
const inTest = [requireLogin];
-- x/y/two.js --
import { requireLogin } from "./auth";
const near = [requireLogin];
const again = [requireLogin, requireLogin];
-- x/a.js --
const far = [needLogin];
-- x/yz.js --
const farther = [needLogin];
-- x/y/a.js --
const beside = [needLogin];
-- x/z.js --
const above = [requireLogin];
const below = [requireLogin];
`, `
file modified A.java +3 -2
file modified P2.cs +0 -1
file modified a.py +2 -2
file added a/first.js +1 -0
file modified app.js +1 -2
file modified web.php +3 -1
file added x/a.js +1 -0
file added x/y/a.js +1 -0
file modified x/y/items.js +0 -1
file modified x/y/one.js +3 -2
file added x/y/one.test.js +1 -0
file added x/y/two.js +3 -0
file added x/yz.js +1 -0
file added x/z.js +3 -0
guard removed PreAuthorize in A.x A.java:3 old 3 [@PreAuthorize("hasRole('ADMIN')")] [A.java:2: @PreAuthorize("hasRole('ADMIN')")]
guard removed Secured in B.y A.java:11 old 10 [@Secured("ADMIN")] [A.java:10: @Secured("USER") A.java:6: @Secured("NEW")]
guard removed Authorize in P.Show P2.cs:3 old 4 [[Authorize]] []
guard removed get_current_user in a a.py:4 old 4 [@router.get("/a", dependencies=[Depends(get_current_user)])] [a.py:2: router = APIRouter(dependencies=[Depends(get_current_user)])]
guard removed auth in web.php:4 old 2 [Route::get('/a', [A::class, 'a'])->middleware('auth');] [web.php:2: Route::middleware('auth')->group(function () {]
guard removed checkSession in x/y/items.js:1 old 1 [router.use(checkSession);] [app.js:1: app.use("/items", checkSession, items);]
guard removed requireLogin in x/y/one.js:1 old 1 [router.get("/one", requireLogin, isOwner, one);] [router.get("/one", isOwner, one); x/y/two.js:2: const near = [requireLogin]; x/y/two.js:3: const again = [requireLogin, requireLogin]; x/z.js:1: const above = [requireLogin];]
guard removed needLogin in x/y/one.js:3 old 2 [router.get("/two", needLogin, two);] [x/y/one.js:3: const own = ["x", needLogin]; x/y/a.js:1: const beside = [needLogin]; x/a.js:1: const far = [needLogin];]
entry route GET / x/y/items.js:1 guard 0 exact > x/y/items.js:1 declaration
entry route GET /a a a.py:4 guard 0 exact > a.py:5 a
entry route GET /a web.php:3 guard 0 exact > web.php:4 declaration
entry route GET /one x/y/one.js:1 guard 0 exact > x/y/one.js:1 declaration
entry route GET /two x/y/one.js:2 guard 0 exact > x/y/one.js:3 declaration
entry route POST /x A.java:4 0 exact > A.java:2 declaration of A
func modified A.x A.java:5 +0 -1 guard
func modified B.y A.java:13 +0 -1 guard
func modified P.Show P2.cs:5 +0 -1 guard
func modified a a.py:5 +1 -1 guard
func added A.z A.java:7 +2 -0
outside A.java:2 +1 -0 [@PreAuthorize("hasRole('ADMIN')")]
outside a.py:2 +1 -1 [router = APIRouter(dependencies=[Depends(get_current_user)])]
outside a/first.js:1 +1 -0 [const early = [requireLogin];]
outside app.js:1 +1 -1 [app.use("/items", checkSession, items);]
outside web.php:2 +2 -1 [Route::middleware('auth')->group(function () {]
outside x/a.js:1 +1 -0 [const far = [needLogin];]
outside x/y/a.js:1 +1 -0 [const beside = [needLogin];]
outside x/y/items.js:1 +0 -1 [router.use(checkSession);]
outside x/y/one.js:1 +3 -2 [router.get("/one", isOwner, one);]
outside x/y/two.js:2 +2 -0 [const near = [requireLogin];]
outside x/yz.js:1 +1 -0 [const farther = [needLogin];]
outside x/z.js:1 +2 -0 [const above = [requireLogin];]
`},
	{"imports and types that are something else now", `
-- src/app.js --
import { check, other } from './strict';
import express from 'express';
import { gone, requireUser } from './gone';
import { requireAuth } from './strict';
const app = express();
app.get('/a', check, show);
function show(req, res) {}
module.exports = { app };
-- a.go --
package a

import (
	"fmt"
	mw "example.com/strict"
	"example.com/one/log"
)

type Claims struct{ Admin bool }

type Same struct{ A int }
-- m.py --
from strict import guard
from strict import *

class V(TenantMixin, View):
    def get(self, request):
        return "x"

class Alone(View):
    pass
-- urls.py --
from m import V
urlpatterns = [path("v", V.as_view())]
-- Role.java --
enum Role { ADMIN, USER }
`, `
-- src/app.js --
import { check, other } from './lax';
import express from 'express';
import { extra } from './extra';
import { requireAuth } from './lax';
const app = express();
app.get('/a', check, show);
function show(req, res) {}
module.exports = { app, show };
-- a.go --
package a

import (
	"fmt"
	mw "example.com/lax"
	"example.com/two/log"
	"os"
)

type Fresh struct{ A int }

type Same struct{ A int }

type Claims struct{ Admin, Root bool }
-- m.py --
from lax import guard
from strict import *

class V(View):
    def get(self, request):
        return "x"
-- urls.py --
from m import V
urlpatterns = [path("v", V.as_view())]
-- Role.java --
enum Role { USER, ADMIN }
`, `
file modified Role.java +1 -1
file modified a.go +6 -3
file modified m.py +2 -5
file modified src/app.js +4 -4
guard changed guard in m.py:1 old 1 [from strict import guard] [from lax import guard]
guard changed requireAuth in src/app.js:4 old 4 [import { requireAuth } from './strict';] [import { requireAuth } from './lax';]
entry route ANY /v V urls.py:2 0 exact > m.py:4 declaration of V
outside Role.java:1 +1 -1 [enum Role { USER, ADMIN }]
outside a.go:5 +2 -2 [mw "example.com/lax"]
outside a.go:10 +0 -1 [type Claims struct{ Admin bool }]
outside a.go:14 +1 -0 [type Claims struct{ Admin, Root bool }]
outside m.py:1 +1 -1 [from lax import guard]
outside m.py:4 +1 -1 [class V(View):]
outside m.py:6 +0 -1 [pass]
outside src/app.js:1 +1 -1 [import { check, other } from './lax';]
outside src/app.js:4 +1 -1 [import { requireAuth } from './lax';]
outside src/app.js:8 +1 -1 [module.exports = { app, show };]`},
}
