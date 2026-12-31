package codegraph

// matrixProjects are small applications, each with one route that lacks what stands
// between the marks.
var matrixProjects = []struct{ name, want, text string }{
	{"go chi", "DELETE /api/orders/{id} authentication 4/5 high", `
-- go.mod --
module example.com/shop
-- main.go --
package main

import "github.com/go-chi/chi/v5"

func main() {
	r := chi.NewRouter()
	r.Use(logger)
	r.Get("/health", health)
	r.Route("/api", func(r chi.Router) {
		r.With(requireAuth).Get("/orders", listOrders)
		r.With(requireAuth).Post("/orders", createOrder)
		r.With(requireAuth).Get("/orders/{id}", showOrder)
		r.With(requireAuth).Put("/orders/{id}", updateOrder)
		r@@.With(requireAuth)@@.Delete("/orders/{id}", deleteOrder)
		r.Group(func(r chi.Router) {
			r.Use(requireAuth)
			r.Get("/users", listUsers)
			r.Get("/users/{id}", showUser)
		})
	})
}
-- handlers.go --
package main

import "net/http"

func health(w http.ResponseWriter, r *http.Request)      {}
func listOrders(w http.ResponseWriter, r *http.Request)  {}
func createOrder(w http.ResponseWriter, r *http.Request) {}
func showOrder(w http.ResponseWriter, r *http.Request)   {}
func updateOrder(w http.ResponseWriter, r *http.Request) {}
func deleteOrder(w http.ResponseWriter, r *http.Request) {}
func listUsers(w http.ResponseWriter, r *http.Request)   {}
func showUser(w http.ResponseWriter, r *http.Request)    {}
func logger(next http.Handler) http.Handler              { return next }
func requireAuth(next http.Handler) http.Handler         { return next }
`},
	{"go gin", "POST /admin/keys authorization 5/6 high", `
-- go.mod --
module example.com/shop
-- routes/routes.go --
package routes

import "github.com/gin-gonic/gin"

func Setup(r *gin.Engine, h *Handlers) {
	r.Use(gin.Recovery())
	r.POST("/login", h.Login)
	admin := r.Group("/admin")
	users(admin, h)
	admin.POST("/keys", @@middleware.AdminOnly(), @@h.CreateKey)
}

func users(g *gin.RouterGroup, h *Handlers) {
	g.GET("/users", middleware.AdminOnly(), h.ListUsers)
	g.POST("/users", middleware.AdminOnly(), h.CreateUser)
	g.GET("/users/:id", middleware.AdminOnly(), h.ShowUser)
	g.PUT("/users/:id", middleware.AdminOnly(), h.UpdateUser)
	g.DELETE("/users/:id", middleware.AdminOnly(), h.DeleteUser)
}

type Handlers struct{}

func (h *Handlers) Login(c *gin.Context)      {}
func (h *Handlers) CreateKey(c *gin.Context)  {}
func (h *Handlers) ListUsers(c *gin.Context)  {}
func (h *Handlers) CreateUser(c *gin.Context) {}
func (h *Handlers) ShowUser(c *gin.Context)   {}
func (h *Handlers) UpdateUser(c *gin.Context) {}
func (h *Handlers) DeleteUser(c *gin.Context) {}
`},
	{"go net/http", "POST /v1/tasks/{id}/kill authentication 3/4 high", `
-- go.mod --
module example.com/run
-- server.go --
package run

import "net/http"

type Server struct{ mux *http.ServeMux }

func (s *Server) routes() {
	s.mux.HandleFunc("GET /v1/health", s.health)
	s.mux.HandleFunc("GET /v1/tasks", s.withAuth(s.list))
	s.mux.HandleFunc("POST /v1/tasks", s.withAuth(s.create))
	s.mux.HandleFunc("GET /v1/tasks/{id}", s.withAuth(s.show))
	s.mux.HandleFunc("DELETE /v1/tasks/{id}", s.withAuth(s.remove))
	s.mux.HandleFunc("POST /v1/tasks/{id}/kill", @@s.withAuth(@@s.kill@@)@@)
	s.mux.Handle("POST /v1/tasks/{id}/run", s.withAuth(http.HandlerFunc(s.run)))
}

func (s *Server) withAuth(next http.HandlerFunc) http.HandlerFunc     { return next }
func (s *Server) health(w http.ResponseWriter, r *http.Request)       {}
func (s *Server) list(w http.ResponseWriter, r *http.Request)         {}
func (s *Server) create(w http.ResponseWriter, r *http.Request)       {}
func (s *Server) show(w http.ResponseWriter, r *http.Request)         {}
func (s *Server) remove(w http.ResponseWriter, r *http.Request)       {}
func (s *Server) kill(w http.ResponseWriter, r *http.Request)         {}
func (s *Server) run(w http.ResponseWriter, r *http.Request)          {}
`},
	{"express", "PUT /users/:id authentication 4/5 high", `
-- app.js --
const express = require("express");
const users = require("./routes/users");
const { requireAuth } = require("./middleware/auth");
const app = express();
app.use(express.json());
app.get("/status", (req, res) => res.json({ ok: true }));
app.use("/orders", requireAuth, require("./routes/orders"));
app.use("/users", users);
app.listen(3000);
-- middleware/auth.js --
function requireAuth(req, res, next) {
  if (!req.user) return res.status(401).end();
  next();
}
module.exports = { requireAuth };
-- routes/users.js --
const router = require("express").Router();
const { requireAuth } = require("../middleware/auth");
router.get("/", requireAuth, (req, res) => res.json([]));
router.post("/", requireAuth, async (req, res) => { res.json(await create(req.body)); });
router.get("/:id", requireAuth, (req, res) => res.json({}));
router.put("/:id", @@requireAuth, @@(req, res) => res.json({}));
router.delete("/:id", requireAuth, (req, res) => res.json({}));
module.exports = router;
-- routes/orders.js --
const router = require("express").Router();
router.get("/", (req, res) => res.json([]));
router.get("/:id", (req, res) => res.json({}));
router.post("/", (req, res) => res.json({}));
module.exports = router;
`},
	{"fastapi", "DELETE /api/projects/{project_id} authentication 4/5 high", `
-- main.py --
from fastapi import FastAPI, Depends
from routers import projects, admin
from security import get_current_user

app = FastAPI()
app.include_router(projects.router, prefix="/api")
app.include_router(admin.router, prefix="/admin", dependencies=[Depends(get_current_user)])

@app.get("/health")
def health():
    return {}
-- security.py --
def get_current_user(token: str):
    return token
-- routers/projects.py --
from fastapi import APIRouter, Depends
from security import get_current_user
from db import get_db

router = APIRouter()

@router.get("/projects")
async def list_projects(db=Depends(get_db), user=Depends(get_current_user)):
    return []

@router.post("/projects")
async def create_project(body: Project, user: User = Depends(get_current_user)):
    return {}

@router.get("/projects/{project_id}")
async def get_project(project_id: int, user: User = Depends(get_current_user)):
    return {}

@router.put("/projects/{project_id}", dependencies=[Depends(get_current_user)])
async def update_project(project_id: int):
    return {}

@router.delete("/projects/{project_id}")
async def delete_project(project_id: int, db=Depends(get_db)@@, user=Depends(get_current_user)@@):
    return {}
-- routers/admin.py --
from fastapi import APIRouter

router = APIRouter()

@router.get("/stats")
def stats():
    return {}

@router.post("/reindex")
def reindex():
    return {}
`},
	{"flask", "POST /notes/<int:note_id>/share authentication 3/4 high", `
-- app.py --
from flask import Flask, g, abort
from admin import bp
from functools import wraps

app = Flask(__name__)
app.register_blueprint(bp, url_prefix="/admin")

def login_required(f):
    @wraps(f)
    def inner(*args, **kwargs):
        return f(*args, **kwargs)
    return inner

@app.route("/login", methods=["GET", "POST"])
def login():
    return "x"

@app.route("/notes")
@login_required
def notes():
    return "x"

@app.route("/notes", methods=["POST"])
@login_required
def create_note():
    return "x"

@app.route("/notes/<int:note_id>")
@login_required
def show_note(note_id):
    return "x"

@app.route("/notes/<int:note_id>/share", methods=["POST"])
@@@login_required
@@def share_note(note_id):
    return "x"
-- admin.py --
from flask import Blueprint, g, abort

bp = Blueprint("admin", __name__)

@bp.before_request
def gate():
    if not g.staff:
        abort(403)

@bp.route("/users")
def users():
    return "x"

@bp.route("/users/<id>", methods=["DELETE"])
def delete_user(id):
    return "x"
`},
	{"django", "ANY /invoices/<int:id>/void/ authentication 3/4 high", `
-- shop/urls.py --
from django.urls import path
from . import views

urlpatterns = [
    path("invoices/", views.invoices),
    path("invoices/new/", views.create_invoice),
    path("invoices/<int:id>/", views.InvoiceView.as_view()),
    path("invoices/<int:id>/send/", views.send_invoice),
    path("invoices/<int:id>/void/", views.void_invoice),
    path("invoices/<int:id>/pdf/", views.PdfView.as_view()),
]
-- shop/views.py --
from django.contrib.auth.decorators import login_required
from django.contrib.auth.mixins import LoginRequiredMixin
from rest_framework.permissions import IsAuthenticated

@login_required
def invoices(request):
    return None

@login_required
def create_invoice(request):
    return None

class InvoiceView(LoginRequiredMixin, View):
    def get(self, request, id):
        return None

@login_required
def send_invoice(request, id):
    return None

@@@login_required
@@def void_invoice(request, id):
    return None

class PdfView(APIView):
    permission_classes = [IsAuthenticated]

    def get(self, request, id):
        return None
`},
	{"spring", "DELETE /api/orders/{id} authorization 4/5 high", `
-- src/main/java/shop/OrderController.java --
package shop;

@RestController
@RequestMapping("/api/orders")
public class OrderController {
    @GetMapping
    @PreAuthorize("hasRole('CLERK')")
    public List<Order> list() { return null; }

    @PostMapping
    @PreAuthorize("hasRole('CLERK')")
    public Order create(@RequestBody Order order) { return null; }

    @GetMapping("/{id}")
    @PreAuthorize("hasRole('CLERK')")
    public Order show(@PathVariable long id) { return null; }

    @PutMapping("/{id}")
    @PreAuthorize("hasRole('CLERK')")
    public Order update(@PathVariable long id) { return null; }

    @DeleteMapping("/{id}")
    @@@PreAuthorize("hasRole('CLERK')")@@
    public void delete(@PathVariable long id) { }
}
-- src/main/java/shop/AdminController.java --
package shop;

@RestController
@Secured("ROLE_ADMIN")
@RequestMapping("/api/admin")
public class AdminController {
    @GetMapping("/users")
    public List<User> users() { return null; }

    @DeleteMapping("/users/{id}")
    public void delete(@PathVariable long id) { }
}
`},
	{"laravel", "DELETE /posts/{post} authentication 4/5 high", `
-- routes/web.php --
<?php
use App\Http\Controllers\PostController;

Route::get('/login', [AuthController::class, 'form']);
Route::middleware(['auth', 'verified'])->group(function () {
    Route::get('/posts', [PostController::class, 'index']);
    Route::post('/posts', [PostController::class, 'store']);
    Route::get('/posts/{post}', [PostController::class, 'show']);
    Route::put('/posts/{post}', [PostController::class, 'update']);
});
Route::delete('/posts/{post}', [PostController::class, 'destroy'])@@->middleware('auth')@@;
Route::get('/profile', [ProfileController::class, 'show'])->middleware('auth');
-- app/Http/Controllers/PostController.php --
<?php
namespace App\Http\Controllers;

class PostController extends Controller
{
    public function index() { return 1; }
    public function store() { return 1; }
    public function show($post) { return 1; }
    public function update($post) { return 1; }
    public function destroy($post) { return 1; }
}
-- app/Http/Controllers/ProfileController.php --
<?php
namespace App\Http\Controllers;

class ProfileController extends Controller
{
    public function show() { return 1; }
}
`},
	{"asp.net", "PUT /api/orders/{id} authentication 4/5 high", `
-- Controllers/OrdersController.cs --
using Microsoft.AspNetCore.Mvc;

[ApiController]
[Route("api/orders")]
public class OrdersController : ControllerBase
{
    [HttpGet, Authorize]
    public IActionResult List() { return Ok(); }

    [HttpPost]
    [Authorize(Policy = "Clerk")]
    public IActionResult Create(Order order) { return Ok(); }

    [HttpGet("{id}")]
    [Authorize]
    public IActionResult Show(int id) { return Ok(); }

    [HttpPut("{id}")]
    @@[Authorize]@@
    public IActionResult Update(int id) { return Ok(); }

    [HttpDelete("{id}")]
    [Authorize]
    public IActionResult Delete(int id) { return Ok(); }
}
-- Controllers/AdminController.cs --
using Microsoft.AspNetCore.Mvc;

[Authorize(Roles = "Admin")]
[Route("api/admin")]
public class AdminController : ControllerBase
{
    [HttpGet("users")]
    public IActionResult Users() { return Ok(); }

    [AllowAnonymous]
    [HttpGet("version")]
    public IActionResult Version() { return Ok(); }
}
`},
	{"asp.net endpoints", "DELETE /todos/{id} authentication 3/4 high", `
-- Program.cs --
var builder = WebApplication.CreateBuilder(args);
var app = builder.Build();
app.MapGet("/health", () => "ok").AllowAnonymous();
var admin = app.MapGroup("/admin").RequireAuthorization("Admin");
admin.MapGet("/users", () => "x");
admin.MapDelete("/users/{id}", (int id) => "x");
app.MapGet("/todos", () => "x").RequireAuthorization();
app.MapPost("/todos", (Todo t) => "x")
    .WithName("create")
    .RequireAuthorization();
app.MapGet("/todos/{id}", (int id) => "x").RequireAuthorization();
app.MapDelete("/todos/{id}", (int id) => "x")@@.RequireAuthorization()@@;
app.Run();
`},
	{"rails", "DELETE /posts/:id authentication 4/5 high", `
-- config/routes.rb --
Rails.application.routes.draw do
  get "/login", to: "sessions#new"
  resources :posts
  resources :comments, only: [:index, :create]
end
-- app/controllers/application_controller.rb --
class ApplicationController < ActionController::Base
  def authenticate_user!
    redirect_to "/login" unless current_user
  end
end
-- app/controllers/posts_controller.rb --
class PostsController < ApplicationController
  before_action :authenticate_user!, only: [:index, :show, :create, :update@@, :destroy@@]

  def index; end
  def show; end
  def create; end
  def update; end
  def destroy; end
end
-- app/controllers/comments_controller.rb --
class CommentsController < ApplicationController
  before_action :authenticate_user!, only: %i[index create]

  def index; end
  def create; end
end
-- app/controllers/sessions_controller.rb --
class SessionsController < ApplicationController
  def new; end
end
`},
	{"axum", "DELETE /api/items/{id} authentication 4/5 high", `
-- src/main.rs --
use axum::{routing::{get, post, delete}, Router, middleware};

async fn main() {
    let app = Router::new()
        .route("/health", get(health))
        .nest("/api", api().route_layer(middleware::from_fn(require_auth)))
        .route("/api/items/{id}", delete(remove)@@.layer(middleware::from_fn(require_auth))@@);
}

fn api() -> Router {
    Router::new()
        .route("/items", get(list).post(create))
        .route("/items/{id}", get(show).put(update))
        .route("/users", get(users))
}

async fn health() {}
async fn list() {}
async fn create() {}
async fn show() {}
async fn update() {}
async fn remove() {}
async fn users() {}
async fn require_auth(req: Request, next: Next) -> Response { next.run(req).await }
`},
	{"actix", "POST /v1/export authentication 5/6 high", `
-- src/main.rs --
use actix_web::{web, App, HttpServer};

async fn main() {
    HttpServer::new(move || {
        App::new()
            .service(web::scope("/v1/jobs").wrap(HttpAuthentication::bearer(validate)).configure(jobs))
            .service(web::resource("/v1/export")@@.wrap(HttpAuthentication::bearer(validate))@@.route(web::post().to(export)))
            .service(web::resource("/v1/import").wrap(HttpAuthentication::bearer(validate)).route(web::post().to(import)))
    })
}

fn jobs(cfg: &mut web::ServiceConfig) {
    cfg.route("", web::get().to(list))
        .route("", web::post().to(create))
        .route("/{id}", web::get().to(show))
        .route("/{id}", web::delete().to(remove));
}

async fn export() {}
async fn import() {}
async fn list() {}
async fn create() {}
async fn show(id: web::Path<u32>) {}
async fn remove(id: web::Path<u32>) {}
`},
}
