package codegraph

import "testing"

func TestLanguages(t *testing.T) {
	for _, c := range languageCases {
		t.Run(c.name, func(t *testing.T) {
			ix := build(t, c.files)
			compare(t, "symbols", symbolLines(ix), c.symbols)
			compare(t, "edges", edgeLines(ix), c.edges)
			if len(ix.Truncated) > 0 {
				t.Errorf("truncated: %q", ix.Truncated)
			}
		})
	}
}

var languageCases = []struct{ name, files, symbols, edges string }{
	{"go", `
-- go.mod --
module example.com/shop

-- main.go --
package main

import (
	"net/http"

	"example.com/shop/store"
	ext "example.com/other/store"
)

type server struct {
	db    *store.DB
	names []store.Item
	saver Saver
	logger
}

type logger struct{ prefix string }

func (l *logger) logf(msg string, _ ...any) {}

// Saver is implemented by store.DB and by nothing else.
type Saver interface {
	Save(it store.Item) error
	Close() error
}

var hook = func(s string) string { return trim(s) }

func trim(s string) string { return s }

func main() {
	s := &server{db: store.Open("x")}
	mux := http.NewServeMux()
	mux.HandleFunc("/items", s.items)
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		s.logf("health")
	})
	go s.run()
	defer hook("a")
	ext.Open("no")
	http.ListenAndServe(":1", mux)
}

func (s *server) items(w http.ResponseWriter, r *http.Request) {
	it, err := s.db.Get(r.FormValue("id"))
	if err != nil {
		return
	}
	it.Check()
	s.saver.Save(it)
	for _, n := range s.names {
		n.Check()
	}
	var x any = it
	if v, ok := x.(*store.Item); ok {
		v.Check()
	}
	x.(fmtLike).Check()
	store.Map([]int{1}, func(n int) int { trim("in"); return n })
	kind := store.Kind(3)
	_ = kind
}

func (s *server) run() { s.db.Close() }

type fmtLike interface{ Check() }
-- store/db.go --
package store

type Kind int

type Item struct{ ID string }

func (i Item) Check() bool { return i.ID != "" }

type DB struct{ path string }

func Open(path string) *DB { return &DB{path: path} }

func (d *DB) Get(id string) (Item, error) { return Item{ID: id}, nil }
func (d *DB) Save(it Item) error          { return d.write(it) }
func (d *DB) Close() error                { return nil }
func (d *DB) write(it Item) error         { return nil }

func Map[T, U any](in []T, f func(T) U) []U {
	var out []U
	for _, v := range in {
		out = append(out, f(v))
	}
	return out
}

type list[T any] struct{ items []T }

func (l *list[T]) add(v T) { l.items = append(l.items, v) }

func fill() {
	l := &list[int]{}
	l.add(1)
}
-- store/db_test.go --
package store_test

import (
	"testing"

	"example.com/shop/store"
)

func TestGet(t *testing.T) {
	d := store.Open("t")
	d.Get("1")
}
-- store/other.go --
package store

type other struct{}

func (other) Save(it Item) error { return nil }
`, `
main.go:10-15 struct example.com/shop.server
main.go:17-17 struct example.com/shop.logger
main.go:19-19 method example.com/shop.logger.logf(msg, _)
main.go:22-25 interface example.com/shop.Saver
main.go:27-27 function example.com/shop.hook(s)
main.go:29-29 function example.com/shop.trim(s)
main.go:31-42 function example.com/shop.main()
main.go:35-37 function example.com/shop.ANY /health(w, r)
main.go:44-62 method example.com/shop.server.items(w, r)
main.go:64-64 method example.com/shop.server.run()
main.go:66-66 interface example.com/shop.fmtLike
store/db.go:3-3 class example.com/shop/store.Kind
store/db.go:5-5 struct example.com/shop/store.Item
store/db.go:7-7 method example.com/shop/store.Item.Check()
store/db.go:9-9 struct example.com/shop/store.DB
store/db.go:11-11 function example.com/shop/store.Open(path)
store/db.go:13-13 method example.com/shop/store.DB.Get(id)
store/db.go:14-14 method example.com/shop/store.DB.Save(it)
store/db.go:15-15 method example.com/shop/store.DB.Close()
store/db.go:16-16 method example.com/shop/store.DB.write(it)
store/db.go:18-24 function example.com/shop/store.Map(in, f)
store/db.go:26-26 struct example.com/shop/store.list
store/db.go:28-28 method example.com/shop/store.list.add(v)
store/db.go:30-33 function example.com/shop/store.fill()
store/db_test.go:9-12 function example.com/shop/store_test.TestGet(t)
store/other.go:3-3 struct example.com/shop/store.other
store/other.go:5-5 method example.com/shop/store.other.Save(it)
`, `
main.go:27 example.com/shop.hook -> example.com/shop.trim exact
main.go:32 example.com/shop.main -> example.com/shop/store.Open exact
main.go:33 example.com/shop.main -> http.NewServeMux?
main.go:34 example.com/shop.main -> mux.HandleFunc?
main.go:34 example.com/shop.main ~> example.com/shop.server.items exact
main.go:35 example.com/shop.main -> mux.HandleFunc?
main.go:35 example.com/shop.main ~> example.com/shop.ANY /health exact
main.go:36 example.com/shop.ANY /health -> example.com/shop.logger.logf exact
main.go:38 example.com/shop.main -> example.com/shop.server.run exact
main.go:39 example.com/shop.main -> example.com/shop.hook exact
main.go:40 example.com/shop.main -> ext.Open?
main.go:41 example.com/shop.main -> http.ListenAndServe?
main.go:45 example.com/shop.server.items -> example.com/shop/store.DB.Get exact
main.go:45 example.com/shop.server.items -> r.FormValue?
main.go:49 example.com/shop.server.items -> example.com/shop/store.Item.Check exact
main.go:50 example.com/shop.server.items -> example.com/shop/store.DB.Save name
main.go:52 example.com/shop.server.items -> example.com/shop/store.Item.Check exact
main.go:56 example.com/shop.server.items -> example.com/shop/store.Item.Check exact
main.go:58 example.com/shop.server.items -> example.com/shop/store.Item.Check name
main.go:59 example.com/shop.server.items -> example.com/shop/store.Map exact
main.go:59 example.com/shop.server.items -> example.com/shop.trim exact
main.go:64 example.com/shop.server.run -> example.com/shop/store.DB.Close exact
store/db.go:14 example.com/shop/store.DB.Save -> example.com/shop/store.DB.write exact
store/db.go:21 example.com/shop/store.Map -> f?
store/db.go:32 example.com/shop/store.fill -> example.com/shop/store.list.add exact
store/db_test.go:10 example.com/shop/store_test.TestGet -> example.com/shop/store.Open exact
store/db_test.go:11 example.com/shop/store_test.TestGet -> example.com/shop/store.DB.Get exact
`},
	{"python", `
-- app/main.py --
import os
from flask import Flask, request
from .db import Store, connect as conn
from app import util
import app.util as u2

app = Flask(__name__)
store = Store("x")

@app.route("/items/<id>")
@login_required
def show(id, *, verbose=False):
    item = store.find(id)
    util.audit(
        "def fake(): pass",
        item,
    )
    return render(item)

def render(item):
    def inner(x: str) -> str:
        return x.strip()
    u2.audit(1, 2)
    return inner(item.name)

class Admin(Store):
    kind = "a"

    def __init__(self, path):
        super().__init__(path)
        self.backup: Store = conn(path)

    async def find(self, id):
        self.check(id)
        self.backup.find(id)
        return await other(id)

    @staticmethod
    def make(): return Admin("p")

if __name__ == "__main__":
    app.run()
    a = Admin.make()
    a.check(1)
    for x in unknown():
        x.check(2)
-- app/db.py --
class Store:
    def __init__(self, path):
        self.path = path

    def find(self, id):
        return self.query("select " + id)

    def query(self, sql): return sql

    def check(self, id):
        return len(id)

def connect(path) -> "Store":
    return Store(path)
-- app/util.py --
def audit(what, *args, **kw):
    print(what)
-- app/__init__.py --
-- tests/test_db.py --
from app.db import Store

def test_find():
    s = Store("t")
    s.find(1)
`, `
app/db.py:1-11 class Store
app/db.py:2-3 method Store.__init__(path)
app/db.py:5-6 method Store.find(id)
app/db.py:8-8 method Store.query(sql)
app/db.py:10-11 method Store.check(id)
app/db.py:13-14 function connect(path)
app/main.py:10/12-18 function show(id, verbose)
app/main.py:20-24 function render(item)
app/main.py:21-22 function inner(x)
app/main.py:26-39 class Admin
app/main.py:29-31 method Admin.__init__(path)
app/main.py:33-36 method Admin.find(id)
app/main.py:38/39-39 method Admin.make()
app/util.py:1-2 function audit(what, args, kw)
tests/test_db.py:3-5 function test_find()
`, `
app/db.py:6 Store.find -> Store.query exact
app/db.py:11 Store.check -> len?
app/db.py:14 connect -> Store.__init__ exact
app/main.py:7 (file) -> Flask?
app/main.py:8 (file) -> Store.__init__ exact
app/main.py:10 show -> app.route?
app/main.py:13 show -> Store.find exact
app/main.py:14 show -> audit exact
app/main.py:18 show -> render exact
app/main.py:22 inner -> x.strip?
app/main.py:23 render -> audit exact
app/main.py:24 render -> inner exact
app/main.py:30 Admin.__init__ -> Store.__init__ exact
app/main.py:31 Admin.__init__ -> connect exact
app/main.py:34 Admin.find -> Store.check exact
app/main.py:35 Admin.find -> Store.find | Admin.find name
app/main.py:36 Admin.find -> other?
app/main.py:39 Admin.make -> Admin.__init__ exact
app/main.py:42 (file) -> app.run?
app/main.py:43 (file) -> Admin.make exact
app/main.py:44 (file) -> Store.check name
app/main.py:45 (file) -> unknown?
app/main.py:46 (file) -> x.check?
tests/test_db.py:4 test_find -> Store.__init__ exact
tests/test_db.py:5 test_find -> Store.find exact
`},
	{"typescript", `
-- src/server.ts --
import express, { Request } from "express";
import { UserService, makeService as make } from "./users";
import * as util from "./util.js";
import def from "./util";
const { audit } = require("./util");

const app = express();
const service: UserService = make("x");

app.get("/users/:id", async (req: Request, res) => {
  const user = await service.find(req.params.id);
  res.json(user);
});
app.post("/users", create);

async function create(req, res) {
  util.audit("a", { b: 1, c: [2, 3] });
  audit("b");
  def();
  const n = new UserService(null);
  n.find("x");
  list(req).map((x) => show(x));
}

const show = (x: string) => x.trim();
export const list = async <T,>(r: Request): Promise<T[]> => {
  return r.items?.filter(Boolean);
};

export class Panel extends React.Component<Props> {
  state = { a: 1 };
  handle = (e) => { this.submit(e); };
  static of() { return new Panel(); }
  get title() { return util.audit("t"); }
  submit(e) {
    if (e) { show(e); }
    for (const x of e.items) { x.find(1); }
    this.props.onSubmit(e);
    return <Row onClick={this.handle} />;
  }
}
-- src/users.ts --
import { audit } from "./util";

export interface Finder {
  find(id: string): Promise<User>;
}

export abstract class Base {
  protected log(m: string): void { audit(m); }
}

export class UserService extends Base implements Finder {
  constructor(private readonly db: Db) { super(); }

  async find(id: string): Promise<User> {
    this.log(id);
    return this.db.get(id);
  }
}

export function makeService(name: string): UserService {
  return new UserService({ get: function (id) { return id; } });
}
-- src/util.ts --
export function audit(what: string, extra = {}) { console.log(what); }
export default function () { audit("d"); }
function find(a) { return a; }
`, `
src/server.ts:10-13 function GET /users/:id(req, res)
src/server.ts:16-23 function create(req, res)
src/server.ts:25-25 function show(x)
src/server.ts:26-28 function list(r)
src/server.ts:30-41 class Panel
src/server.ts:32-32 method Panel.handle(e)
src/server.ts:33-33 method Panel.of()
src/server.ts:34-34 method Panel.title()
src/server.ts:35-40 method Panel.submit(e)
src/users.ts:3-5 interface Finder
src/users.ts:7-9 class Base
src/users.ts:8-8 method Base.log(m)
src/users.ts:11-18 class UserService
src/users.ts:12-12 method UserService.constructor(db)
src/users.ts:14-17 method UserService.find(id)
src/users.ts:20-22 function makeService(name)
src/users.ts:21-21 function get(id)
src/util.ts:1-1 function audit(what, extra)
src/util.ts:2-2 function default()
src/util.ts:3-3 function find(a)
`, `
src/server.ts:5 (file) -> require?
src/server.ts:7 (file) -> express?
src/server.ts:8 (file) -> makeService exact
src/server.ts:10 (file) -> app.get?
src/server.ts:10 (file) ~> GET /users/:id exact
src/server.ts:11 GET /users/:id -> UserService.find exact
src/server.ts:12 GET /users/:id -> res.json?
src/server.ts:14 (file) -> app.post?
src/server.ts:14 (file) ~> create exact
src/server.ts:17 create -> audit exact
src/server.ts:18 create -> audit exact
src/server.ts:19 create -> default exact
src/server.ts:20 create -> UserService.constructor exact
src/server.ts:21 create -> UserService.find exact
src/server.ts:22 create -> list exact
src/server.ts:22 create -> ...map?
src/server.ts:22 create -> show exact
src/server.ts:25 show -> x.trim?
src/server.ts:27 list -> r.items.filter?
src/server.ts:32 Panel.handle -> Panel.submit exact
src/server.ts:33 Panel.of -> Panel exact
src/server.ts:34 Panel.title -> audit exact
src/server.ts:36 Panel.submit -> show exact
src/server.ts:37 Panel.submit -> x.find? ambiguous 1
src/server.ts:38 Panel.submit -> this.props.onSubmit?
src/server.ts:39 Panel.submit ~> Panel.handle exact
src/users.ts:8 Base.log -> audit exact
src/users.ts:12 UserService.constructor -> Base exact
src/users.ts:15 UserService.find -> Base.log exact
src/users.ts:16 UserService.find -> this.db.get?
src/users.ts:21 makeService -> UserService.constructor exact
src/util.ts:1 audit -> console.log?
src/util.ts:2 default -> audit exact
`},
	{"javascript", `
-- app.js --
const db = require('./db');
const { save } = require('./db');
var Router = require('express').Router;

function Shop(name) {
  this.name = name;
}
Shop.prototype.open = function (door) {
  this.check(door);
};
Shop.prototype.check = function check(d) { return db.find(d); };

module.exports = {
  start(port) { return new Shop(port).open(1); },
  stop: function () { save(1); },
  run: async () => save(2),
};
exports.extra = function (a) { return module.exports.start(a); };
-- db.js --
exports.find = (id) => query('function no() { }' + id);
exports.save = save;
function save(x) { query(x); }
function query(sql) { return /[}{(]/.test(sql); }
-- page.js --
function setup() { init(); }
function init() {}
$(document).ready(function () { setup(); });
`, `
app.js:5-7 function Shop(name)
app.js:8-10 method Shop.open(door)
app.js:11-11 method Shop.check(d)
app.js:14-14 function start(port)
app.js:15-15 function stop()
app.js:16-16 function run()
app.js:18-18 function extra(a)
db.js:1-1 function find(id)
db.js:3-3 function save(x)
db.js:4-4 function query(sql)
page.js:1-1 function setup()
page.js:2-2 function init()
`, `
app.js:1 (file) -> require?
app.js:2 (file) -> require?
app.js:3 (file) -> require?
app.js:9 Shop.open -> Shop.check exact
app.js:11 Shop.check -> find exact
app.js:14 start -> Shop exact
app.js:14 start -> Shop.open exact
app.js:15 stop -> save exact
app.js:16 run -> save exact
app.js:18 extra -> start exact
db.js:1 find -> query exact
db.js:2 (file) ~> save exact
db.js:3 save -> query exact
db.js:4 query -> ...test?
page.js:1 setup -> init exact
page.js:3 (file) -> $?
page.js:3 (file) -> ...ready?
page.js:3 (file) -> setup exact
`},
	{"java", `
-- src/main/java/com/shop/web/ItemController.java --
package com.shop.web;

import com.shop.data.ItemRepo;
import com.shop.data.*;
import static com.shop.data.Texts.clean;
import java.util.List;

@RestController
@RequestMapping({"/a", "/b"})
public class ItemController extends BaseController implements Finder<Item> {
    @Autowired
    private ItemRepo repo;
    private final List<Item> items = new ArrayList<>();

    public ItemController(ItemRepo repo) {
        this.repo = repo;
    }

    @GetMapping("/{id}")
    @PreAuthorize("hasRole('A')")
    public Item show(@PathVariable("id") String id, @RequestParam(required = false) int n) throws IOException {
        check(id);
        Item it = repo.find(clean(id));
        it.touch();
        new Thread(new Runnable() {
            @Override
            public void run() { repo.find("x"); }
        }).start();
        items.forEach(x -> log(x));
        return it;
    }

    private void log(Item x) { System.out.println(x); }

    void over(int a) { over(a, 1); }
    void over(int a, int b) { over(a); }

    static class Inner {
        void go() { Texts.clean("a"); }
    }
}
-- src/main/java/com/shop/web/BaseController.java --
package com.shop.web;

abstract class BaseController {
    protected void check(String id) { if (id == null) throw new IllegalArgumentException(id); }
}
-- src/main/java/com/shop/data/ItemRepo.java --
package com.shop.data;

public interface ItemRepo {
    Item find(String id);
    default Item first() { return find("1"); }
}
-- src/main/java/com/shop/data/SqlRepo.java --
package com.shop.data;

class SqlRepo implements ItemRepo {
    public Item find(String id) { return new Item(id); }
}
-- src/main/java/com/shop/data/Item.java --
package com.shop.data;

public record Item(String id) {
    void touch() { }
}
enum Color { RED { int code() { return 1; } }; int code() { return 0; } }
class Texts { static String clean(String s) { return s.trim(); } }
`, `
src/main/java/com/shop/data/Item.java:3-5 class Item
src/main/java/com/shop/data/Item.java:4-4 method Item.touch()
src/main/java/com/shop/data/Item.java:6-6 enum Color
src/main/java/com/shop/data/Item.java:6-6 method Color.code()
src/main/java/com/shop/data/Item.java:6-6 method Color.code()
src/main/java/com/shop/data/Item.java:7-7 class Texts
src/main/java/com/shop/data/Item.java:7-7 method Texts.clean(s)
src/main/java/com/shop/data/ItemRepo.java:3-6 interface ItemRepo
src/main/java/com/shop/data/ItemRepo.java:5-5 method ItemRepo.first()
src/main/java/com/shop/data/SqlRepo.java:3-5 class SqlRepo
src/main/java/com/shop/data/SqlRepo.java:4-4 method SqlRepo.find(id)
src/main/java/com/shop/web/BaseController.java:3-5 class BaseController
src/main/java/com/shop/web/BaseController.java:4-4 method BaseController.check(id)
src/main/java/com/shop/web/ItemController.java:8/10-41 class ItemController
src/main/java/com/shop/web/ItemController.java:15-17 method ItemController.ItemController(repo)
src/main/java/com/shop/web/ItemController.java:19/21-31 method ItemController.show(id, n)
src/main/java/com/shop/web/ItemController.java:25-28 class ItemController.Runnable$1
src/main/java/com/shop/web/ItemController.java:26/27-27 method ItemController.Runnable$1.run()
src/main/java/com/shop/web/ItemController.java:33-33 method ItemController.log(x)
src/main/java/com/shop/web/ItemController.java:35-35 method ItemController.over(a)
src/main/java/com/shop/web/ItemController.java:36-36 method ItemController.over(a, b)
src/main/java/com/shop/web/ItemController.java:38-40 class ItemController.Inner
src/main/java/com/shop/web/ItemController.java:39-39 method ItemController.Inner.go()
`, `
src/main/java/com/shop/data/Item.java:7 Texts.clean -> s.trim?
src/main/java/com/shop/data/ItemRepo.java:5 ItemRepo.first -> SqlRepo.find name
src/main/java/com/shop/data/SqlRepo.java:4 SqlRepo.find -> Item exact
src/main/java/com/shop/web/BaseController.java:4 BaseController.check -> IllegalArgumentException?
src/main/java/com/shop/web/ItemController.java:13 (file) -> ArrayList?
src/main/java/com/shop/web/ItemController.java:22 ItemController.show -> BaseController.check exact
src/main/java/com/shop/web/ItemController.java:23 ItemController.show -> SqlRepo.find name
src/main/java/com/shop/web/ItemController.java:23 ItemController.show -> Texts.clean exact
src/main/java/com/shop/web/ItemController.java:24 ItemController.show -> Item.touch exact
src/main/java/com/shop/web/ItemController.java:25 ItemController.show -> Thread?
src/main/java/com/shop/web/ItemController.java:28 ItemController.show -> ...start?
src/main/java/com/shop/web/ItemController.java:25 ItemController.show -> Runnable?
src/main/java/com/shop/web/ItemController.java:27 ItemController.Runnable$1.run -> SqlRepo.find name
src/main/java/com/shop/web/ItemController.java:29 ItemController.show -> items.forEach?
src/main/java/com/shop/web/ItemController.java:29 ItemController.show -> ItemController.log exact
src/main/java/com/shop/web/ItemController.java:33 ItemController.log -> System.out.println?
src/main/java/com/shop/web/ItemController.java:35 ItemController.over -> ItemController.over exact
src/main/java/com/shop/web/ItemController.java:36 ItemController.over -> ItemController.over exact
src/main/java/com/shop/web/ItemController.java:39 ItemController.Inner.go -> Texts.clean exact
`},
	{"csharp", `
-- Web/UsersController.cs --
using Shop.Data;
using static Shop.Data.Helpers;
using Repo = Shop.Data.UserRepo;

namespace Shop.Web
{
    [ApiController]
    [Route("users")]
    public class UsersController : ControllerBase
    {
        private readonly IUserRepo _repo;
        public string Name { get; set; } = "x";
        public int Count { get { return Clean("n").Length; } }

        public UsersController(IUserRepo repo) => _repo = repo;

        [HttpGet("{id}")]
        public async Task<IActionResult> Get(int id, [FromQuery] string q = "a")
        {
            var user = await _repo.FindAsync(id);
            var other = new Repo();
            other.Extra();
            Local(1);
            return Ok(user);

            int Local(int x) { return Twice(x); }
        }

        private static int Twice(int x) => x * 2;
#if DEBUG
        void Debug() { Twice(1); }
#endif
    }
}
-- Data/UserRepo.cs --
namespace Shop.Data;

public interface IUserRepo { Task<User> FindAsync(int id); }

public partial class UserRepo : IUserRepo
{
    public async Task<User> FindAsync(int id)
    {
        using (var c = Open()) { lock (c) { return Read(c); } }
    }
}
public partial class UserRepo
{
    public void Extra() { FindAsync(2); }
    T Read<T>(T c) where T : class { return c; }
}
public static class Helpers { public static string Clean(this string s) { return s.Trim(); } }
`, `
Data/UserRepo.cs:3-3 interface IUserRepo
Data/UserRepo.cs:5-11 class UserRepo
Data/UserRepo.cs:7-10 method UserRepo.FindAsync(id)
Data/UserRepo.cs:12-16 class UserRepo
Data/UserRepo.cs:14-14 method UserRepo.Extra()
Data/UserRepo.cs:15-15 method UserRepo.Read(c)
Data/UserRepo.cs:17-17 class Helpers
Data/UserRepo.cs:17-17 method Helpers.Clean(s)
Web/UsersController.cs:7/9-33 class UsersController
Web/UsersController.cs:15-15 method UsersController.UsersController(repo)
Web/UsersController.cs:17/18-27 method UsersController.Get(id, q)
Web/UsersController.cs:26-26 function Local(x)
Web/UsersController.cs:29-29 method UsersController.Twice(x)
Web/UsersController.cs:31-31 method UsersController.Debug()
`, `
Data/UserRepo.cs:9 UserRepo.FindAsync -> Open?
Data/UserRepo.cs:9 UserRepo.FindAsync -> UserRepo.Read exact
Data/UserRepo.cs:14 UserRepo.Extra -> UserRepo.FindAsync exact
Data/UserRepo.cs:17 Helpers.Clean -> s.Trim?
Web/UsersController.cs:13 (file) -> Helpers.Clean exact
Web/UsersController.cs:20 UsersController.Get -> UserRepo.FindAsync name
Web/UsersController.cs:21 UsersController.Get -> UserRepo exact
Web/UsersController.cs:22 UsersController.Get -> UserRepo.Extra exact
Web/UsersController.cs:23 UsersController.Get -> Local exact
Web/UsersController.cs:24 UsersController.Get -> Ok?
Web/UsersController.cs:26 Local -> UsersController.Twice exact
Web/UsersController.cs:31 UsersController.Debug -> UsersController.Twice exact
`},
	{"php", `
-- src/UserController.php --
<html><?php
namespace App\Http;

use App\Models\User;
use App\Services\{Mailer, Audit as Log};
use function App\Support\clean;

#[Route('/users')]
class UserController extends Controller
{
    use Logs;

    private Mailer $mailer;

    public function __construct(private Log $log, Mailer $m)
    {
        $this->mailer = $m;
    }

    #[Get('/{id}')]
    public function show(Request $request, int $id = 1): ?User
    {
        $user = User::find(clean($id));
        $this->mailer->send($user, "function no() {}");
        $this->log->write('x');
        $this->note('a');
        self::twice(2);
        $f = function ($x) use ($user) { return $x; };
        $g = fn($x) => $this->note($x);
        return $user;
    }

    public static function twice($n) { return $n * 2; }
}
-- src/User.php --
<?php
namespace App\Models;

class User extends Model
{
    public static function find($id): static { return new static($id); }
}
-- src/Services.php --
<?php
namespace App\Services;

class Mailer { public function send($to, $body) { \mail($to, $body); } }
class Audit { function write($m) { file_put_contents('a', $m); } }
-- src/Logs.php --
<?php
namespace App\Http;

trait Logs { protected function note($m) { helper($m); } }
abstract class Controller {}
-- src/support.php --
<?php
namespace App\Support;

function clean($s) { return trim($s); }
-- old/index.php --
<?php
include 'lib.php';
if ($_GET['a']) {
    helper($_GET['a']);
}
?>
<p>function not() {}</p>
-- old/lib.php --
<?php
function helper($x) {
    global $db;
    return $db->query($x);
}
`, `
old/lib.php:2-5 function helper(x)
src/Logs.php:4-4 trait Logs
src/Logs.php:4-4 method Logs.note(m)
src/Logs.php:5-5 class Controller
src/Services.php:4-4 class Mailer
src/Services.php:4-4 method Mailer.send(to, body)
src/Services.php:5-5 class Audit
src/Services.php:5-5 method Audit.write(m)
src/User.php:4-7 class User
src/User.php:6-6 method User.find(id)
src/UserController.php:8/9-34 class UserController
src/UserController.php:15-18 method UserController.__construct(log, m)
src/UserController.php:20/21-31 method UserController.show(request, id)
src/UserController.php:28-28 function $f(x)
src/UserController.php:33-33 method UserController.twice(n)
src/support.php:4-4 function clean(s)
`, `
old/index.php:4 (file) -> helper exact
old/lib.php:4 helper -> $db.query?
src/Logs.php:4 Logs.note -> helper name
src/Services.php:4 Mailer.send -> mail?
src/Services.php:5 Audit.write -> file_put_contents?
src/User.php:6 User.find -> User exact
src/UserController.php:23 UserController.show -> User.find exact
src/UserController.php:23 UserController.show -> clean exact
src/UserController.php:24 UserController.show -> Mailer.send exact
src/UserController.php:25 UserController.show -> Audit.write exact
src/UserController.php:26 UserController.show -> Logs.note exact
src/UserController.php:27 UserController.show -> UserController.twice exact
src/UserController.php:29 UserController.show -> Logs.note exact
src/support.php:4 clean -> trim?
`},
	{"ruby", `
-- app/controllers/users_controller.rb --
class UsersController < ApplicationController
  before_action :require_login, only: [:show]

  def show
    @user = User.find_by_token(params[:id])
    audit @user, "def no"
    notifier = Notifier.new(@user)
    notifier.deliver
    render json: @user if @user.active?
  end

  def one = User.count_all

  private

  def require_login
    redirect_to root_path unless logged_in?
  end
end
-- app/controllers/application_controller.rb --
class ApplicationController < ActionController::Base
  def audit(user, what = nil)
    Rails.logger.info("x")
  end

  def logged_in?
    !!session[:u]
  end
end
-- app/models/user.rb --
module Shop
  class User < ApplicationRecord
    class << self
      def count_all; 1; end
    end

    def self.find_by_token(t)
      where(token: t).first
    end

    def active?
      if state == 1
        true
      end
    end
  end
end
-- lib/notifier.rb --
class Notifier
  def initialize(user)
    @user = user
  end

  def deliver
    [1].each do |x|
      send_mail(x)
    end
  end

  def send_mail(x) puts x end
end
`, `
app/controllers/application_controller.rb:1-9 class ApplicationController
app/controllers/application_controller.rb:2-4 method ApplicationController.audit(user, what)
app/controllers/application_controller.rb:6-8 method ApplicationController.logged_in?()
app/controllers/users_controller.rb:1-19 class UsersController
app/controllers/users_controller.rb:4-10 method UsersController.show()
app/controllers/users_controller.rb:12-12 method UsersController.one()
app/controllers/users_controller.rb:16-18 method UsersController.require_login()
app/models/user.rb:1-17 module Shop
app/models/user.rb:2-16 class Shop.User
app/models/user.rb:4-4 method Shop.User.count_all()
app/models/user.rb:7-9 method Shop.User.find_by_token(t)
app/models/user.rb:11-15 method Shop.User.active?()
lib/notifier.rb:1-13 class Notifier
lib/notifier.rb:2-4 method Notifier.initialize(user)
lib/notifier.rb:6-10 method Notifier.deliver()
lib/notifier.rb:12-12 method Notifier.send_mail(x)
`, `
app/controllers/application_controller.rb:3 ApplicationController.audit -> Rails.logger.info?
app/controllers/users_controller.rb:2 (file) ~> UsersController.require_login exact
app/controllers/users_controller.rb:5 UsersController.show -> Shop.User.find_by_token name
app/controllers/users_controller.rb:6 UsersController.show -> ApplicationController.audit exact
app/controllers/users_controller.rb:7 UsersController.show -> Notifier.initialize exact
app/controllers/users_controller.rb:8 UsersController.show -> Notifier.deliver exact
app/controllers/users_controller.rb:9 UsersController.show -> Shop.User.active? name
app/controllers/users_controller.rb:12 UsersController.one -> Shop.User.count_all name
app/controllers/users_controller.rb:17 UsersController.require_login -> ApplicationController.logged_in? exact
app/models/user.rb:8 Shop.User.find_by_token -> where?
lib/notifier.rb:8 Notifier.deliver -> Notifier.send_mail exact
`},
	{"rust", `
-- src/main.rs --
mod db;
mod util;
use crate::db::{Store, open as open_store};
use util::*;

struct App { store: Store, names: Vec<String> }

impl App {
    fn new(store: Store) -> Self { App { store, names: vec![] } }

    pub async fn handle<T: Into<String>>(&self, id: T) -> Result<(), Error>
    where
        T: Clone,
    {
        let r = self.store.find(&id.into())?;
        r.check();
        Self::twice(2);
        match r { Some(x) => clean(x), None => {} }
        Ok(())
    }

    fn twice(n: i32) -> i32 { n * 2 }
}

#[tokio::main]
async fn main() {
    let store = open_store("x");
    let app = App::new(store);
    app.handle("1").await.unwrap();
    let f = |x: i32| App::twice(x);
    db::open("y");
    println!("fn no() {}", clean("a"));
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn works() { App::twice(1); }
}
-- src/db.rs --
pub struct Store { path: String }
pub struct Row;

pub trait Find { fn find(&self, id: &str) -> Option<Row>; fn all(&self) { self.find("*"); } }

impl Find for Store {
    fn find(&self, id: &str) -> Option<Row> { crate::util::clean(id); None }
}
impl Row { pub fn check(&self) {} }
impl<'a> Drop for Store { fn drop(&mut self) {} }

pub fn open(path: &str) -> Store { Store { path: path.into() } }
macro_rules! no { ($x:expr) => { fn hidden() { } } }
-- src/util.rs --
pub fn clean(s: &str) -> String { s.trim().to_string() }
`, `
src/db.rs:1-1 struct Store
src/db.rs:2-2 struct Row
src/db.rs:4-4 trait Find
src/db.rs:4-4 method Find.all()
src/db.rs:7-7 method Store.find(id)
src/db.rs:9-9 method Row.check()
src/db.rs:10-10 method Store.drop()
src/db.rs:12-12 function open(path)
src/main.rs:6-6 struct App
src/main.rs:9-9 method App.new(store)
src/main.rs:11-20 method App.handle(id)
src/main.rs:22-22 method App.twice(n)
src/main.rs:25/26-33 function main()
src/main.rs:35/36-40 module tests
src/main.rs:38/39-39 function tests.works()
src/util.rs:1-1 function clean(s)
`, `
src/db.rs:4 Find.all -> Store.find name
src/db.rs:7 Store.find -> clean exact
src/db.rs:12 open -> path.into?
src/main.rs:15 App.handle -> Store.find exact
src/main.rs:15 App.handle -> id.into?
src/main.rs:16 App.handle -> Row.check exact
src/main.rs:17 App.handle -> App.twice exact
src/main.rs:18 App.handle -> clean exact
src/main.rs:27 main -> open exact
src/main.rs:28 main -> App.new exact
src/main.rs:29 main -> App.handle exact
src/main.rs:29 main -> ...unwrap?
src/main.rs:30 main -> App.twice exact
src/main.rs:31 main -> open exact
src/main.rs:32 main -> clean exact
src/main.rs:39 tests.works -> App.twice exact
src/util.rs:1 clean -> s.trim?
src/util.rs:1 clean -> ...to_string?
`},
	{"c", `
-- src/main.c --
#include <stdio.h>
#include "util.h"

#define CALL(x) do_it(x)

struct conn { int fd; char *name; };
typedef struct { int a; } point_t;

static int parse(const char *s, size_t n);

static int
parse(const char *s, size_t n)
{
	char buf[16];
	strcpy(buf, s);
#ifdef BIG
	if (n > 1) {
#else
	if (n > 2) {
#endif
		return copy_name(buf);
	}
	return sizeof(buf);
}

int main(int argc, char **argv)
{
	struct conn c = { 1, "x" };
	void (*cb)(int) = on_event;
	for (int i = 0; i < argc; i++)
		parse(argv[i], 1);
	register_cb(on_event);
	cb(1);
	return ((int (*)(void))exit)();
}

static void on_event(int e) { print_it(e); }
-- src/util.h --
int copy_name(const char *s);
static inline void print_it(int e) { printf("%d {", e); }
-- src/util.c --
#include "util.h"
int copy_name(const char *s) { return s[0]; }
`, `
src/main.c:6-6 struct conn
src/main.c:11-24 function parse(s, n)
src/main.c:26-35 function main(argc, argv)
src/main.c:37-37 function on_event(e)
src/util.c:2-2 function copy_name(s)
src/util.h:2-2 function print_it(e)
`, `
src/main.c:15 parse -> strcpy?
src/main.c:21 parse -> copy_name exact
src/main.c:29 main ~> on_event exact
src/main.c:31 main -> parse exact
src/main.c:32 main -> register_cb?
src/main.c:32 main ~> on_event exact
src/main.c:33 main -> cb?
src/main.c:37 on_event -> print_it exact
src/util.h:2 print_it -> printf?
`},
	{"cpp", `
-- src/store.hpp --
#pragma once
namespace shop {
class Base {
public:
  virtual ~Base();
  virtual void open(int n) = 0;
};

class Store : public Base {
public:
  Store(const std::string& path) : path_(path), n_{1} { init(); }
  void open(int n) override;
  std::string name() const { return path_; }
  static Store* make();
private:
  void init();
  std::string path_;
  std::unique_ptr<Store> next_;
};
template <typename T> T twice(T x) { return x + x; }
}
-- src/store.cpp --
#include "store.hpp"
namespace shop {
void Store::open(int n) {
  this->init();
  next_->open(1);
  auto f = [this](int x) { init(); };
}
void Store::init() {}
}
shop::Store* shop::Store::make() { return new Store("a"); }
int run(shop::Store& s, shop::Base* b)
{
  s.open(1);
  b->open(2);
  shop::twice<int>(3);
  shop::Store local("x");
  local.name();
  auto p = std::make_unique<shop::Store>("y");
  p->open(3);
  return static_cast<int>(1);
}
bool operator==(const shop::Store& a, const shop::Store& b) { return a.name() == b.name(); }
`, `
src/store.cpp:2-9 module shop
src/store.cpp:3-7 method shop.Store.open(n)
src/store.cpp:8-8 method shop.Store.init()
src/store.cpp:10-10 method shop.Store.make()
src/store.cpp:11-21 function run(s, b)
src/store.cpp:22-22 function operator==(a, b)
src/store.hpp:2-21 module shop
src/store.hpp:3-7 class shop.Base
src/store.hpp:9-19 class shop.Store
src/store.hpp:11-11 method shop.Store.Store(path)
src/store.hpp:13-13 method shop.Store.name()
src/store.hpp:20-20 function shop.twice(x)
`, `
src/store.cpp:4 shop.Store.open -> shop.Store.init exact
src/store.cpp:5 shop.Store.open -> shop.Store.open exact
src/store.cpp:6 shop.Store.open -> shop.Store.init exact
src/store.cpp:10 shop.Store.make -> shop.Store.Store exact
src/store.cpp:13 run -> shop.Store.open exact
src/store.cpp:14 run -> shop.Store.open name
src/store.cpp:15 run -> shop.twice exact
src/store.cpp:16 run -> shop.Store.Store exact
src/store.cpp:17 run -> shop.Store.name exact
src/store.cpp:18 run -> std::make_unique?
src/store.cpp:19 run -> shop.Store.open exact
src/store.cpp:22 operator== -> shop.Store.name exact
src/store.cpp:22 operator== -> shop.Store.name exact
src/store.hpp:11 shop.Store.Store -> shop.Store.init exact
`},
}
