package sourceintel

import (
	"strings"
	"testing"
)

func TestRustRoutes(t *testing.T) {
	for name, tc := range map[string]struct{ file, src, want string }{
		// The wrap holds for all of the application, a layer for what stands before it.
		"a guard before a layer": {"a.rs", "App::new().wrap(auth).layer(auth).route(\"/a\", get(b));\nRouter::new().route(\"/c\", get(d)).layer(auth).route(\"/e\", get(f));\n", "\n1 GET /a b protected\n2 GET /c d protected\n2 GET /e f unknown"},
		"actix-web": {"src/main.rs", `use actix_web::{get, post, web, App, HttpServer};

#[get("/hosts/{id}")]
async fn host(path: web::Path<String>, info: web::Query<Info>) -> impl Responder {
    let id = path.into_inner();
    // #[get("/comment")]
    std::process::Command::new("sh")
        .arg("-c")
        .arg(format!("ping {}", id))
        .output();
    let page = info.page.clone();
    Command::new(page);
}

/// Docs with #[post("/docs")]
#[utoipa::path(post, path = "/ignored")]
#[route("/both", method = "GET", method = "POST", wrap = "RequireAuth")]
#[allow(dead_code)]
pub(crate) async fn both() -> &'static str { "}" }

#[actix_web::delete("/users/{id}")]
async fn drop_user(user: AuthenticatedUser, id: web::Path<u32>) -> HttpResponse {
    todo!()
}

#[get("/login")]
async fn login(form: web::Form<LoginForm>) {}

#[actix_web::main]
async fn main() -> std::io::Result<()> {
    HttpServer::new(|| {
        App::new()
            .route("/ping", web::get().to(ping))
            .route("/run", web::post().to(|body: web::Bytes| async move {
                Command::new(body);
            }))
            .service(both)
            .service(
                web::scope("/api")
                    .wrap(HttpAuthentication::bearer(check))
                    .service(host)
                    .service(web::resource("/items")
                        .route(web::get().to(items::list))
                        .route(web::method(Method::PATCH).to(items::patch)))
                    .service(web::scope("/v1").route("", web::get().to(root)).route("/a", web::route().to(any)))
                    .configure(config),
            )
            .service(web::resource("/plain").to(plain))
    })
    .bind(("0.0.0.0", 80))?
    .run()
    .await
}

fn config(cfg: &mut web::ServiceConfig) {
    cfg.service(web::resource("/cfg").route(web::get().to(cfg_get)));
    cfg.route("/cfg2", web::put().to(cfg_put));
}
`, `
3 GET /api/hosts/{id} host protected id
17 GET /both both protected
17 POST /both both protected
21 DELETE /users/{id} drop_user protected id
26 GET /login login public
33 GET /ping ping public
34 POST /run inline unknown
43 GET /api/items items@list protected
44 PATCH /api/items items@patch protected
45 GET /api/v1 root protected
45 ANY /api/v1/a any protected
48 ANY /plain plain unknown
56 GET /api/cfg cfg_get protected
57 PUT /api/cfg2 cfg_put protected
7 rce Command::new in host (id)
12 rce Command::new in host (page)
35 rce Command::new in POST /run (body)
30 entry main main`},
		"axum": {"src/lib.rs", `pub fn app(state: AppState) -> Router {
    let api = Router::new()
        .route("/users", get(list_users).post(users::create))
        .route(
            "/users/{id}",
            get(show_user)
                .delete(drop_user),
        )
        .route_layer(middleware::from_fn_with_state(state.clone(), require_auth))
        .route("/late", get(late));
    let text = "x.route(\"/text\", get(a))";
    Router::new()
        .route("/", get(|| async { "}" }).post(|State(a): State<A>, Json(b): Json<B>| async { "}" }))
        .route("/run", axum::routing::post(|Query(q): Query<Cmd>| async move {
            Command::new(q.cmd);
        }))
        .nest("/api", api)
        .nest("/admin", admin_routes())
        .nest("/v2", Router::new().route("/ping", any(ping)))
        .route("/me", get(me)).route("/you", get(you)).route("/it", get(it))
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}
fn admin_routes() -> Router<AppState> {
    let users = Router::new().route("/{id}", get(admin_user));
    Router::new().route("/stats", get(stats)).nest("/users", users).layer(from_extractor::<RequireAdmin>())
}
async fn show_user(Path(user_id): Path<String>, State(db): State<Db>) {
    sqlx::query(&format!(
        "SELECT * FROM users WHERE id = '{}'",
        user_id
    ))
    .fetch_one(&db);
}
async fn late(body: Json<Claims>, user: Option<User>) {}
async fn stats(headers: HeaderMap) {
    let h = headers.get("x-cmd").unwrap();
    Command::new(h);
    map.route("key", value);
}
async fn me(claims: Claims) {}
async fn you(AuthUser(user): AuthUser) {}
async fn it(Extension(user): Extension<User>) {}
`, `
3 GET /api/users list_users protected
3 POST /api/users users@create protected
4 GET /api/users/{id} show_user protected id
4 DELETE /api/users/{id} drop_user protected id
10 GET /api/late late unknown
13 GET / inline unknown
13 POST / inline unknown
14 POST /run inline unknown
19 ANY /v2/ping ping unknown
20 GET /me me protected
20 GET /you you protected
20 GET /it it protected
25 GET /admin/users/{id} admin_user protected id
26 GET /admin/stats stats protected
15 rce Command::new in POST /run (cmd)
29 sqli sql_format_or_concat in show_user (user_id)
38 rce Command::new in stats (x-cmd)`},
		"rocket": {"src/routes.rs", `#[macro_use] extern crate rocket;
#[get("/files/<name>?<raw>&<page>")]
fn file(name: String, raw: bool, page: Option<u32>) -> Option<NamedFile> {
    NamedFile::open(Path::new("static").join(name)).ok()
}
#[post("/users", data = "<user>")]
fn add_user(user: Json<User>, db: &State<Db>) {}
#[delete("/users/<user>")]
fn drop_user(user: User) {}
#[get("/me")]
fn me(user: User) -> String {
    user.name
}
#[rocket::get("/<path..>", rank = 2)]
async fn rest(path: PathBuf, _admin: Admin) {}
#[route(PUT, uri = "/raw")]
fn raw(maybe: Option<User>) {}
#[get("/loose")]
fn loose() {}
#[launch]
fn rocket() -> _ {
    rocket::build()
        .mount("/api", routes![file, add_user, self::drop_user, me])
        .mount("/", routes![rest, raw])
}
`, `
2 GET /api/files/<name> file unknown name page raw
6 POST /api/users add_user unknown user
8 DELETE /api/users/<user> drop_user unknown user
10 GET /api/me me protected
14 GET /<path..> rest protected path
16 PUT /raw raw unknown
18 GET /loose loose unknown
4 path_traversal NamedFile::open in file (name)`},
		"warp, poem and tide": {"src/web.rs", `async fn serve() {
    let hello = warp::path("hello")
        .and(warp::path::param())
        .and(warp::path::end())
        .and(warp::get())
        .and_then(hello_handler);
    let sum = warp::path!("sum" / u32 / "of" / u32).and(with_auth()).map(|a: u32, b| {
        libc::system(a);
    });
    let base = warp::path("base");
    let two = warp::post().and(warp::path("two")).and(warp::body::json()).then(two)
        .or(warp::path("three").and(warp::path("four")).map(four));
    warp::serve(hello.or(sum)).run(addr).await;
    let app = Route::new().at("/poem/:id", get(show).put(store)).at("/all", poem_all).with(JwtMiddleware);
    let mut app = tide::new();
    app.at("/tide").get(tide_get).post(tide_post);
    vec.at("/x");
}
`, `
2 GET /hello/{param} hello_handler unknown param
7 ANY /sum/{param}/of/{param} inline protected param
11 POST /two two unknown
12 ANY /three/four four unknown
14 GET /poem/:id show protected id
14 PUT /poem/:id store protected id
14 ANY /all poem_all protected
16 GET /tide tide_get unknown
16 POST /tide tide_post unknown
8 rce libc::system in ANY /sum/{param}/of/{param}`},
		"a handler in two scopes": {"src/two.rs", `#[get("/a")]
async fn a() {}
fn f() {
    App::new().service(web::scope("/x").service(a)).service(web::scope("/y").service(a));
}
`, `
1 GET /a a unknown`},
		"no routes": {"src/client.rs", `fn f() {
    let v = map.get("/a");
    client.get("/a").send();
    #[cfg(feature = "x")]
    let p = Path::new("/x");
    router.nest(name, other);
    scope("a");
    let r = Router::new();
    warp::path("a").or(warp::path("b")).map(h);
    "#[get(\"/b\")]";
}
#[get]
fn g() {}
#[get("/no/function")]
struct A;
macro_rules! route { ($p:expr) => { app.route($p, get(h)) } }
`, ``},
	} {
		t.Run(name, func(t *testing.T) { checkScan(t, tc.file, tc.src, tc.want) })
	}
}

func TestRustSinks(t *testing.T) {
	for want, lines := range map[string][]string{
		"rce": {
			`Command::new(program).spawn();`, `std::process::Command::new(&args[1]);`, `Command::new("sh").arg("-c").arg(cmd).output();`, `Command::new("/bin/bash").args(["-c", &cmd]);`, `Command::new("cmd").args(&["/C", &cmd]);`,
			`Command::new(format!("/bin/{}", name));`, `libc::system(c.as_ptr());`, `unsafe { libc::execvp(p, args); }`,
		},
		"sqli": {
			`sqlx::query(&format!("SELECT * FROM t WHERE a = '{}'", a));`, `sqlx::query_as::<_, User>(&format!("SELECT * FROM t WHERE a = '{a}'"));`, `client.query(&format!(r#"DELETE FROM t WHERE a = "{}""#, a), &[]);`,
			`diesel::sql_query(format!("UPDATE t SET a = {a:?}"));`, `let q = "SELECT a FROM b WHERE c = ".to_string() + &c;`, `let q = String::from("SELECT a FROM b WHERE c = ") + c;`,
		},
		"ssrf": {
			`reqwest::get(&url).await?;`, `reqwest::blocking::get(url);`, `ureq::get(&u).call();`, `client.get(&url).send();`, `self.http_client.post(target_uri);`, `reqwest::Client::new().get(format!("https://{}/a", host));`,
		},
		"xss":           {`Html(format!("<b>{}</b>", name))`, `PreEscaped(name)`, `axum::response::Html(format!("<b>{name}</b>"));`},
		"memory_safety": {`unsafe { std::slice::from_raw_parts(p, n) };`, `let x = unsafe { v.get_unchecked(i) };`, `unsafe { std::mem::transmute::<u32, f32>(a) };`, `unsafe { ptr::copy(a, b, n); v.set_len(n); }`, `unsafe { std::str::from_utf8_unchecked(b) };`},
		"": {
			`Command::new("ls").arg(dir);`, `Command::new("sh").arg("script.sh").arg(a);`, `Command::new("sh").arg("-c").arg("ls");`, `Command::new(SHELL).arg("-l");`, `Command::new(config::SHELL);`, `Command::new(env!("CARGO_PKG_NAME"));`, `clap::Command::new(name);`, `Command::new(name).version("1").about("a");`,
			`fn system(cmd: &str) {}`, `other.system(cmd);`, `"Command::new(x)";`, `// Command::new(x)`, `/* a /* b */ Command::new(x) */`, `let s = r#"" + Command::new(x)"#;`, `MyCommand::new(x);`,
			`sqlx::query!("SELECT * FROM t WHERE a = ?", a);`, `sqlx::query("SELECT * FROM t WHERE a = $1").bind(a);`, `format!("SELECT * FROM {TABLE} WHERE a = ?");`, `format!("SELECT a FROM b WHERE c = '{{}}'");`, `format!("SELECT a FROM {}", TABLE);`, `info!("SELECT a FROM {}", b);`, `format!("select {}", a);`,
			`reqwest::get("https://example.com");`, `client.get(&key);`, `map.get(&url);`, `cache.get(url);`, `ureq::get(BASE_URL);`, `Html("<b>a</b>");`, `Html(page);`, `PreEscaped("<b>");`,
			`file.set_len(0);`, `use std::mem::transmute;`, `v.get_unchecked(i);`, `unsafe { do_it(); }`, `unsafe { cell.get_unchecked() };`, `unsafe impl Send for A {}`, `ptr::copy(a, b, n);`, `fs::copy(a, b);`,
			`File::open(path);`, `fs::read_to_string(&path);`, `Path::new("a").join(name);`, `serde_yaml::from_str(&text);`, `Tera::one_off(&text, &ctx, true);`,
		},
	} {
		for _, line := range lines {
			var kinds []string
			for _, s := range ScanFile("a.rs", "fn f() {\n    "+line+"\n}\n").Sinks {
				kinds = append(kinds, s.Kind)
			}
			if got := strings.Join(kinds, " "); got != want {
				t.Errorf("%s is %q, want %q", line, got, want)
			}
		}
	}
	// These count with a request only.
	route := "#[get(\"/a\")]\nfn show() {\n    "
	for line, want := range map[string]string{
		`File::open(path);`: SinkPathTraversal, `tokio::fs::read_to_string(&path);`: SinkPathTraversal, `std::fs::write(path, data);`: SinkPathTraversal, `NamedFile::open_async(p).await;`: SinkPathTraversal,
		`let p = Path::new(ROOT).join(name);`: SinkPathTraversal, `let p = PathBuf::from("a").join(&name);`: SinkPathTraversal,
		`bincode::deserialize(&data);`: SinkDeserialization, `serde_yaml::from_str::<Conf>(&text);`: SinkDeserialization, `rmp_serde::from_slice(&data);`: SinkDeserialization,
		`Tera::one_off(&text, &ctx, true);`: SinkSSTI, `handlebars.render_template(&text, &data);`: SinkSSTI, `Template::render(name, ctx);`: SinkSSTI,
		`File::open("a.txt");`: "", `fs::read(CONFIG);`: "", `Path::new("a").join("b");`: "", `serde_json::from_str(&text);`: "", `Template::render("index", ctx);`: "", `File::options();`: "", `include_str!("a").len();`: "", `fs::metadata(path);`: "",
	} {
		got := ""
		for _, s := range ScanFile("a.rs", route+line+"\n}\n").Sinks {
			got += s.Kind
		}
		if got != want {
			t.Errorf("%s is %q, want %q", line, got, want)
		}
	}
}

func TestRustDataFlow(t *testing.T) {
	src := `fn clean(s: &str) -> String { s.to_owned() }

pub fn routes() -> Router {
    Router::new()
        .route("/run", get(run)).route("/query/{id}", get(query))
        .route("/file", get(file)).route("/fetch", post(fetch))
        .route("/page", get(page)).route("/load", post(load))
        .route("/tpl", post(tpl)).route("/fixed", get(fixed))
}

async fn run(
    Query(params): Query<HashMap<String, String>>,
) -> impl IntoResponse {
    if let Some(cmd) = params.get("cmd") {
        let line = clean(cmd);
        Command::new("sh")
            .arg("-c")
            // the command
            .arg(&line)
            .spawn();
    }
}

async fn query(Path((org, id)): Path<(String, String)>) {
    let sql = format!(
        "SELECT * FROM t WHERE org = '{}'",
        clean(&org),
    );
}

async fn file(req: HttpRequest) {
    let name = clean(req.match_info().get("name").unwrap());
    let mut text = String::new();
    File::open(name).unwrap().read_to_string(&mut text);
}

async fn fetch(Form(Target { url, .. }): Form<Target>) {
    let url = clean(&url);
    reqwest::get(url).await;
}

async fn page(q: Query<Search>) -> Html<String> {
    let term = clean(&q.term);
    Html(format!("<p>{term}</p>"))
}

async fn load(body: Bytes) {
    let data = body;
    let conf: Conf = serde_yaml::from_slice(&data).unwrap();
}

async fn tpl(req: HttpRequest) {
    let text = req.query_string();
    Tera::one_off(&clean(text), &ctx, true);
}

async fn fixed(Query(q): Query<Search>) {
    let mut name = q.name;
    name = String::new();
    Command::new(name);
}

fn open(path: &Path) {
    let f = File::open(path);
}
`
	// The paths of a program that takes no requests.
	checkScan(t, "src/walk.rs", `fn walk(entry: DirEntry, path: PathBuf) {
    let copy = path.clone();
    fs::read(copy);
    let p = entry.path();
    fs::read(p);
}
`, ``)
	checkScan(t, "src/a.rs", src, `
5 GET /run run unknown
5 GET /query/{id} query unknown id
6 GET /file file unknown
6 POST /fetch fetch unknown
7 GET /page page unknown
7 POST /load load unknown
8 POST /tpl tpl unknown
8 GET /fixed fixed unknown
16 rce Command::new in run (cmd)
25 sqli sql_format_or_concat in query (org)
34 path_traversal File::open in file (name)
39 ssrf reqwest::get in fetch (url)
44 xss Html in page (term)
49 deserialization serde_yaml::from_slice in load (body)
54 ssti Tera::one_off in tpl (query_string)
60 rce Command::new in fixed
64 path_traversal File::open in open`)
	checkLeads(t, extractFiles(t, map[string]string{"src/a.rs": src}),
		"rce GET /run (cmd) src/a.rs:16", "sqli GET /query/{id} (org) src/a.rs:25", "path_traversal GET /file (name) src/a.rs:34",
		"ssrf POST /fetch (url) src/a.rs:39", "xss GET /page (term) src/a.rs:44", "deserialization POST /load (body) src/a.rs:49",
		"ssti POST /tpl (query_string) src/a.rs:54", "rce GET /fixed () src/a.rs:60")

	// The routes of a module in another file.
	checkLeads(t, extractFiles(t, map[string]string{
		"src/main.rs":  "fn main() {\n    App::new().route(\"/run\", web::post().to(tools::run)).route(\"/b\", web::get().to(b));\n}\n",
		"src/tools.rs": "pub async fn run(form: web::Json<Run>) {\n    Command::new(&form.program);\n}\n",
	}), "rce POST /run (program) src/tools.rs:2")
}

func TestRustTestCode(t *testing.T) {
	checkScan(t, "src/a.rs", `#[cfg(test)]
use a::b;
struct A {
    #[cfg(test)]
    counter: u32,
}
#[cfg(not(test))]
fn real(x: &str) {
    Command::new(x);
}
#[cfg(any(test, feature = "tools"))]
fn also(x: &str) {
    Command::new(x);
}
#[cfg(all(test, unix))]
fn helper(x: &str)
where
    A: B,
{
    Command::new(x);
}
#[cfg(test)]
#[allow(unused)]
mod tests {
    const S: &str = "}";
    #[get("/test")]
    async fn handler() {}
    #[tokio::test]
    async fn runs() {
        Command::new(x);
        TcpListener::bind("a").accept();
    }
    fn main() {}
}
#[test]
fn single() { Command::new(x); }
#[test_case(1)]
fn case(x: &str) { Command::new(x); }
#[testing]
fn last(x: &str) {
    Command::new(x);
}
enum B {
    #[cfg(test)]
    C
}
fn end(x: &str) { Command::new(x); }
`, `
9 rce Command::new in real
13 rce Command::new in also
41 rce Command::new in last
47 rce Command::new in end`)
	checkScan(t, "src/b.rs", "#![cfg(test)]\nfn a() { Command::new(x); }\nfn b() { Command::new(x); }\n", "")
}

func TestRustUnsafe(t *testing.T) {
	checkScan(t, "src/a.rs", `fn one(p: *const u8) {
    let x = unsafe {
        check(p);
        let s = slice::from_raw_parts(p, 4);
        ptr::copy(p, q, 4);
        s.get_unchecked(1)
    };
    let y = v.get_unchecked(1);
    unsafe { ptr::read(p) };
    unsafe {
        call(p);
    }
}
pub unsafe extern "C" fn two(p: *mut u8, n: usize) -> &'static str
where
    u8: Copy,
{
    if n > 0 {
        ptr::write(p, 0);
        unsafe { v.set_len(n) }
    }
}
trait T { unsafe fn three(&self); }
fn four() { v.set_len(1); unsafe { transmute(a) } }
unsafe fn get_unchecked(&self, i: usize) -> &T { self.0.get_unchecked(i) }
`, `
4 memory_safety from_raw_parts in one
9 memory_safety read in one
19 memory_safety write in two
24 memory_safety transmute in four
25 memory_safety get_unchecked in get_unchecked`)
}

func TestRustEntrypoints(t *testing.T) {
	checkScan(t, "src/lib.rs", `#[no_mangle]
pub extern "C" fn plain(a: u32) -> u32 { a }
#[unsafe(no_mangle)]
#[allow(non_snake_case)]
pub unsafe extern "C" fn attributes() {}
#[export_name = "other"]
pub extern "system" fn named() {}
#[no_mangle]
pub static A: u32 = 1;
#[no_mangle]
pub fn rust_only() {}
#[no_mangle]
pub extern "system" fn Java_com_example_App_name(env: JNIEnv) {}
#[wasm_bindgen]
pub fn wasm(a: &str) {}
#[wasm_bindgen]
extern "C" { fn alert(s: &str); }
extern "C" {
    #[wasm_bindgen]
    fn imported(s: &str);
}
#[tokio::main]
async fn main() {
    lambda_http::run(service_fn(handler)).await
}
fn listen<F: Fn(u8) -> u8>(f: F) {
    let l = TcpListener::bind("0.0.0.0:80").unwrap();
    loop { let (s, _) = l.accept().unwrap(); }
}
fn bound() { let l = TcpListener::bind("0.0.0.0:80"); }
fn main_loop() { run(service_fn(x)) }
`, `
2 entry exported plain
5 entry exported attributes
7 entry exported named
13 entry jni Java_com_example_App_name
15 entry exported wasm
23 entry main main
24 entry serverless handler
26 entry network listen
31 entry serverless x`)
	checkScan(t, "fuzz/fuzz_targets/parse.rs", "#![no_main]\nfuzz_target!(|data: &[u8]| {\n    parse(data);\n});\n", "2 entry fuzz_target parse")
	checkScan(t, "build.rs", "fn main() { q.accept(); run(a); }\n", "")
}

func TestRustFunctionNames(t *testing.T) {
	checkScan(t, "src/a.rs", `impl<'a, T: Into<String>> Page<'a, T> {
    pub(crate) async unsafe fn first<X>(
        &'a self,
        a: X,
    ) -> Result<(), Box<dyn Error>>
    where
        X: Fn(u8) -> u8,
    {
        fn inner(x: &str) {
            Command::new(x);
        }
        Command::new(x);
    }
}
impl Display for crate::Name {
    fn fmt(&self) { Command::new(x); }
}
pub trait Run: Send {
    fn declared(&self) -> u8;
    fn default(&self) {
        match a {
            Some(x) => {
                Command::new(x);
            }
            None => {}
        }
        if a {
        } else if b {
        } else {
        }
        Command::new(x);
    }
}
const fn last() { Command::new(x); }
Command::new(x);
fn bounds<P>(
    a: P,
) -> Vec<P>
where
    P: Into<
        Option<u8>,
    >,
{
    Command::new(x);
}
`, `
44 rce Command::new in bounds
10 rce Command::new in Page.inner
12 rce Command::new in Page.first
16 rce Command::new in Name.fmt
23 rce Command::new in Run.default
31 rce Command::new in Run.default
34 rce Command::new in last
35 rce Command::new`)
}

func TestRustFiles(t *testing.T) {
	for rel, want := range map[string]bool{
		"src/a.rs": true, "src/latest.rs": true, "src/tests.rs": false, "src/test.rs": false, "src/a_test.rs": false, "src/test_a.rs": false, "tests/a.rs": false,
		"src/bindings.rs": false, "src/a.pb.rs": false, "target/debug/a.rs": false,
	} {
		if got := FirstPartyPath(rel); got != want {
			t.Errorf("%s: %v, want %v", rel, got, want)
		}
	}
}
