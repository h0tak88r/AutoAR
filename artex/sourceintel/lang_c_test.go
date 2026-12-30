package sourceintel

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

// scanned writes what one file holds, one thing on a line:
//
//	3 GET /a/{id} handler protected id
//	5 rce system in handler (id)
//	7 entry main main
func scanned(file, src string) []string {
	var out []string
	f := ScanFile(file, src)
	for _, r := range f.Routes {
		h := r.HandlerRef()
		name := h.Name
		if h.Owner != "" {
			name = h.Owner + "@" + name
		}
		if h.Inline {
			name = "inline"
		}
		out = append(out, strings.TrimSpace(fmt.Sprintf("%d %s %s %s %s %s", r.Line, r.Method, r.Path, name, r.AuthHint, strings.Join(r.Params, " "))))
	}
	for _, s := range f.Sinks {
		line := fmt.Sprintf("%d %s %s", s.Line, s.Kind, s.Symbol)
		if s.Function != "" {
			line += " in " + s.Function
		}
		if s.Param != "" {
			line += " (" + s.Param + ")"
		}
		out = append(out, line)
	}
	for _, e := range f.Entrypoints {
		out = append(out, fmt.Sprintf("%d entry %s %s", e.Line, e.Kind, e.Name))
	}
	return out
}

// checkScan compares what a file holds with want, one thing on a line, in any order.
func checkScan(t *testing.T, file, src, want string) {
	t.Helper()
	sorted := func(in []string) string {
		in = slices.Clone(in)
		slices.Sort(in)
		return strings.Join(in, "\n  ")
	}
	var lines []string
	for _, line := range strings.Split(want, "\n") {
		if line = strings.TrimSpace(line); line != "" {
			lines = append(lines, line)
		}
	}
	for _, end := range []string{"\n", "\r\n"} {
		if got := scanned(file, strings.ReplaceAll(src, "\n", end)); sorted(got) != sorted(lines) {
			t.Errorf("%s with %q has\n  %s\nwant\n  %s", file, end, sorted(got), sorted(lines))
		}
	}
}

func TestCRoutes(t *testing.T) {
	for name, tc := range map[string]struct{ file, src, want string }{
		"Crow": {"src/main.cpp", `#include "crow.h"
#define ROUTE(x) CROW_ROUTE(app, "/macro")
int main() {
    crow::App<AuthMiddleware> app;
    crow::Blueprint bp("shop");
    // CROW_ROUTE(app, "/comment")(index);
    CROW_ROUTE(app, "/")(index);
    CROW_ROUTE(app, "/hosts/<string>/<int>")
        .methods("POST"_method, crow::HTTPMethod::PUT)
    ([&](const crow::request& req, std::string host, int count) {
        std::string cmd = "ping " + host;
        system(cmd.c_str());
        return "}";
    });
    CROW_ROUTE(app, "/admin").CROW_MIDDLEWARES(app, AuthMiddleware)([]() { return "ok"; });
    CROW_BP_ROUTE(bp, "/items/<int>").methods(crow::HTTPMethod::Delete)(dropItem);
    std::string s = "CROW_ROUTE(app, \"/text\")(a)";
    app.port(80).run();
}
`, `
7 GET / index unknown
8 POST /hosts/<string:host>/<int:count> inline unknown count host
8 PUT /hosts/<string:host>/<int:count> inline unknown count host
15 GET /admin inline protected
16 DELETE /shop/items/<int> dropItem unknown int
12 rce system in PUT /hosts/<string:host>/<int:count> (host)
3 entry main main`},
		"Drogon": {"controllers/UserCtrl.h", `#pragma once
namespace api {
namespace v1 {
class User : public drogon::HttpController<User>
{
  public:
    METHOD_LIST_BEGIN
    METHOD_ADD(User::login, "/token?userId={1}&passwd={2}", Post);
    METHOD_ADD(User::info, "/{id}/info", Get, "LoginFilter");
    ADD_METHOD_TO(User::list, "/users", Get, Options, "CorsFilter");
    METHOD_LIST_END
    void login(const HttpRequestPtr &req, std::function<void(const HttpResponsePtr &)> &&callback);
    void Get(const std::string &path, Handler h);
};
}
}
class Page : public drogon::HttpSimpleController<Page>
{
    PATH_LIST_BEGIN
    PATH_ADD("/page", drogon::Get, "api::AuthFilter");
    PATH_LIST_END
};
`, `
8 POST /api/v1/User/token User@login unknown
9 GET /api/v1/User/{id}/info User@info protected id
10 GET /users User@list unknown
10 OPTIONS /users User@list unknown
20 GET /page Page@asyncHandleHttpRequest protected`},
		"Drogon, with functions": {"main.cc", `int main()
{
    drogon::app()
        .registerHandler("/ping/{host}",
            [](const HttpRequestPtr &req,
               std::function<void(const HttpResponsePtr &)> &&callback,
               const std::string &host)
            {
                system(("ping " + host).c_str());
            },
            {Get, "LoginFilter"});
    app().registerHandler("/run", &run, {Post});
    app().registerHandler("/any", &Tools::any);
}
`, `
4 GET /ping/{host} inline protected host
12 POST /run run unknown
13 ANY /any Tools@any unknown
9 rce system in GET /ping/{host} (host)
1 entry main main`},
		"cpp-httplib": {"server.cpp", `void start(httplib::Server &svr) {
    svr.Get("/hi", [](const httplib::Request &req, httplib::Response &res) {
        auto name = req.get_param_value("file");
        std::ifstream in("/srv/" + name);
    });
    svr.Post(R"(/items/(\d+))", saveItem);
    svr.Put("/items", requireLogin(saveItem));
    svr.Delete("/items", std::bind(&Items::drop, this, _1, _2));
    httplib::Client cli("localhost", 80);
    cli.Get("/hi", headers);
    cli.Post("/items", body, "text/plain");
    auto r = cli.Get("/hi");
    http_client.Get("/hi", headers);
    cache.Get("key", value);
}
`, `
2 GET /hi inline unknown
6 POST /items/(\d+) saveItem unknown
7 PUT /items inline protected
8 DELETE /items Items@drop unknown
4 path_traversal fstream in GET /hi (file)`},
		"Pistache and restinio": {"api.cc", `void Api::setup() {
    using namespace Rest;
    Routes::Get(router, "/users/:id", Routes::bind(&Api::show, this));
    Rest::Routes::Post(router, "/users", Routes::bind(&Api::add, this));
    router->http_get("/files", listFiles);
    Routes::Get(router, path, handler);
}
void Api::show(const Rest::Request& request, Http::ResponseWriter response) {
    auto id = request.param(":id").as<std::string>();
    std::string sql = "SELECT * FROM users WHERE id = '" + id + "'";
    sqlite3_exec(db, sql.c_str(), 0, 0, 0);
}
`, `
3 GET /users/:id Api@show unknown id
4 POST /users Api@add unknown
5 GET /files listFiles unknown
10 sqli sql_format_or_concat in Api.show (id)`},
		"oat++": {"controller/User.hpp", `class UserController : public oatpp::web::server::api::ApiController {
public:
  ENDPOINT("GET", "/users/{userId}", getUser,
           PATH(String, userId), QUERY(String, sort),
           AUTHORIZATION(std::shared_ptr<Auth>, auth)) {
    std::string cmd = "id " + sort;
    system(cmd.c_str());
  }
  ENDPOINT("POST", "users", addUser, BODY_DTO(Object<User>, user)) {
    system(user->name->c_str());
  }
};
`, `
3 GET /users/{userId} getUser protected userId
9 POST /users addUser unknown
7 rce system in UserController.getUser (sort)
10 rce system in UserController.addUser (name)`},
		"Mongoose": {"main.c", `static void fn(struct mg_connection *c, int ev, void *ev_data) {
  if (ev == MG_EV_HTTP_MSG) {
    struct mg_http_message *hm = (struct mg_http_message *) ev_data;
    if (mg_http_match_uri(hm, "/api/ping")) {
      char host[100], cmd[200];
      mg_http_get_var(&hm->body, "host", host, sizeof(host));
      snprintf(cmd, sizeof(cmd), "ping -c1 %s", host);
      system(cmd);
    } else if (mg_match(hm->uri, mg_str("/api/list"), NULL)) {
      handle_list(c, hm);
    }
    else if (mg_vcmp(&hm->uri, "/api/save") == 0 && mg_vcmp(&hm->method, "POST") == 0)
    {
      strcpy(host, hm->body.ptr);
      popen(host, "r");
    } else {
      struct mg_http_serve_opts opts = {.root_dir = s_root};
      mg_http_serve_dir(c, hm, &opts);
    }
  }
}
int main(void) {
  mg_http_listen(&mgr, "http://0.0.0.0:8000", fn, NULL);
  mg_register_http_endpoint(nc, "/old", old_handler);
}
`, `
4 ANY /api/ping inline public
9 ANY /api/list handle_list unknown
12 POST /api/save inline unknown
24 ANY /old old_handler unknown
8 rce system in ANY /api/ping (host)
14 memory_safety strcpy in POST /api/save (body)
15 rce popen in POST /api/save (body)
22 entry main main
23 entry network fn`},
		"CivetWeb and libevent": {"web.c", `void setup(struct mg_context *ctx, struct evhttp *http) {
	mg_set_request_handler(ctx, "/status", status_handler, 0);
	mg_set_request_handler(ctx, EXIT_URI, exit_handler, 0);
	evhttp_set_cb(http, "/dump", dump_cb, NULL);
	evhttp_set_gencb(http, any_cb, NULL);
}
static int status_handler(struct mg_connection *conn, void *cbdata)
{
	const struct mg_request_info *ri = mg_get_request_info(conn);
	char name[64];
	mg_get_var(ri->query_string, strlen(ri->query_string), "name", name, sizeof(name));
	FILE *f = fopen(name, "r");
	if (0 == strcmp(ri->local_uri, "/status/all")) return all(conn);
	return 200;
}
`, `
2 ANY /status status_handler public
4 ANY /dump dump_cb unknown
13 ANY /status/all all public
12 path_traversal fopen in status_handler (name)
5 entry network any_cb`},
		"libmicrohttpd": {"httpd.c", `static enum MHD_Result
answer(void *cls, struct MHD_Connection *connection,
       const char *url, const char *method,
       const char *version, const char *upload_data,
       size_t *upload_data_size, void **con_cls)
{
  if (0 != strcmp(method, "GET"))
    return MHD_NO;
  if (0 == strcmp(url, "/run"))
    {
      const char *cmd = MHD_lookup_connection_value(connection, MHD_GET_ARGUMENT_KIND, "cmd");
      system(cmd);
      return MHD_YES;
    }
  if (strcmp(url, "/last") != 0)
    return not_found(connection);
  if (!strcmp(url, "/up") && !strcmp(method, MHD_HTTP_METHOD_POST)) return upload(connection);
  FILE *f = fopen(url, "rb");
  return MHD_YES;
}
int same(const char *url) {
  if (strcmp(url, "/elsewhere") == 0) return 1;
  return 0;
}
int main() {
  d = MHD_start_daemon(MHD_USE_THREAD, PORT, NULL, NULL, &answer, NULL, MHD_OPTION_END);
}
`, `
9 ANY /run inline unknown
15 ANY /last answer unknown
17 POST /up upload unknown
12 rce system in ANY /run (cmd)
18 path_traversal fopen in answer (url)
25 entry main main
26 entry network answer`},
		"Boost.Beast": {"beast.cpp", `void handle(http::request<http::string_body>& req) {
    if (req.target() == "/run") {
        std::string cmd = req.body();
        system(cmd.c_str());
    }
    if (req.method() == http::verb::get) return;
}
void Session::accept() { acceptor_.async_accept(socket_, handler); }
`, `
2 ANY /run inline unknown
4 rce system in ANY /run (body)
8 entry network Session::accept`},
		"a header has no calls": {"httplib.h", `class Server {
public:
  Server &Get(const std::string &pattern, Handler handler);
};
inline void a(Server &svr) { svr.Get("/a", b); }
`, ``},
	} {
		t.Run(name, func(t *testing.T) { checkScan(t, tc.file, tc.src, tc.want) })
	}
}

func TestCSinks(t *testing.T) {
	for want, lines := range map[string][]string{
		"rce": {
			`system(cmd);`, `std::system(cmd.c_str());`, `x = popen(argv[1], "r");`, `return system(a ? b : "c");`, `system((cmd));`, `if (system(cmd)) {`,
			`execl("/bin/sh", "sh", "-c", cmd, (char *)NULL);`, `execvp(argv[0], argv);`, `execle("/bin/sh", "sh", "-c", cmd, NULL, env);`, `posix_spawn(&pid, path, NULL, NULL, args, env);`,
			`WinExec(cmd, SW_SHOW);`, `ShellExecuteA(NULL, "open", file, NULL, NULL, 1);`, `CreateProcessW(NULL, line, NULL, NULL, 0, 0, NULL, NULL, &si, &pi);`,
			`ShellExecuteEx(&info);`, `system("ls " DIR " " + name);`,
		},
		"sqli": {
			`snprintf(q, sizeof(q), "SELECT * FROM users WHERE name='%s'", name);`,
			`std::string q = "DELETE FROM t WHERE id=" + id;`, `auto q = fmt::format("SELECT a FROM b WHERE c={}", c);`, `q = std::format("INSERT INTO t VALUES ({})", c);`,
			`ss << "UPDATE t SET a='" << a << "'";`, `asprintf(&q, "SELECT a " "FROM b WHERE c=%s", c);`,
			`mysql_query(conn, ("SELECT a FROM b WHERE c=" + c).c_str());`, `char *q = sqlite3_mprintf("SELECT a FROM b WHERE c='%s'", c);`,
		},
		"ssrf": {
			`curl_easy_setopt(curl, CURLOPT_URL, url);`, `httplib::Client cli(host);`, `auto r = httplib::Client(host.c_str()).Get("/");`,
		},
		"memory_safety": {
			`gets(buf);`, `strcpy(buf, argv[1]);`, `strcat(buf, name);`, `sprintf(buf, "%s", name);`, `sprintf(buf, "%-20s|", name);`, `sprintf(buf, fmt);`, `vsprintf(buf, fmt, ap);`,
			`scanf("%s", buf);`, `sscanf(line, "%d %s", &n, buf);`, `fscanf(f, "%[^,]", buf);`, `memcpy(dst, src, ntohl(len));`, `memcpy(dst, src, w * h);`,
			`p = malloc(width * height * 4);`, `p = malloc(2 + n * m);`, `p = alloca(strlen(name) + 1);`, `p = (char *)malloc(atoi(argv[1]));`, `p = realloc(p, rows * cols);`,
			`printf(msg);`, `fprintf(stderr, msg);`, `syslog(LOG_ERR, msg.c_str());`, `snprintf(buf, sizeof(buf), name);`, `printk(ptr->text);`, `strcpy(a, b); strcpy(c, d);`,
			`strcpy(dst, (char *)src);`,
		},
		"": {
			`system("ls");`, `system(CLEAR);`, `system(NULL);`, `system(win ? "cls" : "clear");`, `obj.system(cmd);`, `obj->system(cmd);`, `Shell::system(cmd);`, `int system(const char *cmd);`, `int system(const char *);`,
			`extern FILE *popen(const char *, const char *);`, `system(const char *cmd)`, `void system(void)`, `execl("/bin/ls", "ls", "-l", (char *)0);`, `execl("/bin/ls", "ls", dir, NULL);`, `execvp("ls", argv);`, `execle("/bin/sh", "sh", "-c", "ls " DIR, (char *)0, env);`, `CreateProcess(NULL, NULL, 0, 0, 0, 0, 0, 0, &si, &pi);`,
			`#define run(x) system(x)`, `  # define run(x) system(x)`, `puts("system(cmd)");`, `// system(cmd);`, `/* system(cmd); */`, `char c = '"'; puts("a"); // system(b)`, `auto s = R"(" system(cmd))";`,
			`sqlite3_exec(db, "SELECT a FROM b", 0, 0, 0);`, `snprintf(q, n, "SELECT a FROM b WHERE c=%d", id);`, `std::cout << "SELECT a FROM b" << n;`, `LOG(INFO) << "UPDATE t SET a" << n;`, `printf("SELECT a FROM b\n");`, `printf("DELETE a FROM %s", b);`, `fprintf(f, "SELECT a FROM %s", b);`,
			`char *q = sqlite3_mprintf("SELECT a FROM b WHERE c=%Q", c);`, `std::string s = "select one " + a;`,
			`curl_easy_setopt(curl, CURLOPT_URL, "https://example.com");`, `curl_easy_setopt(curl, CURLOPT_TIMEOUT, n);`, `httplib::Client cli("localhost", port);`, `httplib::Client(const std::string &host);`,
			`strncpy(a, b, sizeof(a));`, `snprintf(buf, sizeof(buf), "%s", name);`, `strlcpy(a, b, n);`, `memcpy(a, b, sizeof(a));`, `memcpy(a, b, n);`, `memcpy(a, b, n * sizeof(*a));`, `memcpy(a, b, 4 * n);`, `memcpy(a, *b, *n);`, `memcpy(a, b, N * n + 1);`,
			`p = malloc(n * sizeof(int));`, `p = malloc((n + 1) * sizeof *p);`, `p = malloc((size_t)w * h);`, `p = malloc(a + 4 * n);`, `p = malloc(strlen(s) + 1);`, `p = malloc(sizeof(struct a) * COUNT);`, `p = calloc(w, h);`, `void *malloc(size_t n);`, `p = malloc((size_t) *n);`,
			`strcpy(buf, "abc");`, `strcpy(buf, DEFAULT_NAME);`, `sprintf(buf, "%d", n);`, `sprintf(buf, "%.10s", name);`, `sprintf(buf, "100%% sure");`, `scanf("%d", &n);`, `scanf("%99s", buf);`, `sscanf(s, "%*s %d", &n);`, `sscanf("a b", "%s %s", a, b);`, `scanf("%ms", &p);`,
			`printf("%s", msg);`, `printf(_("text"));`, `printf(ok ? "a" : "b");`, `printf(fmt, a);`, `printf(USAGE);`, `fputs(msg, stderr);`, `fprintf(stderr, usage);`, `printf("%" PRIu64 "\n", n);`, `printf(gettext(msg), a);`,
			`char *strcpy(char *dst, const char *src);`, `strcpy(char *dst, const char *src)`, `widget.gets(a);`, `char *gets(char *s);`, `using std::strcpy;`, `FILE *f = fopen(path, "r");`, `std::ifstream in(path);`, `int fd = open(path, O_RDONLY);`,
			`std::filesystem::remove(path);`,
		},
	} {
		for _, line := range lines {
			var kinds []string
			for _, s := range ScanFile("a.cpp", "void f() {\n  "+line+"\n}\n").Sinks {
				kinds = append(kinds, s.Kind)
			}
			if got := strings.Join(kinds, " "); got != want {
				t.Errorf("%s is %q, want %q", line, got, want)
			}
		}
	}
	// What opens a file counts with a request only.
	route := "void f() { svr.Get(\"/a\", show); }\nvoid show() {\n  "
	for _, line := range []string{
		`fopen(path, "r");`, `int fd = open(path, O_RDONLY);`, `openat(dir, path, O_RDONLY);`, `std::ifstream in(path);`, `std::ofstream out{dir + name};`, `std::filesystem::remove(path);`, `fs::copy_file(a, b);`,
		`HANDLE h = CreateFileA(path, GENERIC_READ, 0, 0, 0, 0, 0);`, `mg_http_serve_file(c, hm, path, &opts);`, `auto r = HttpResponse::newFileResponse(path);`, `opendir(path);`,
	} {
		if got := ScanFile("a.cpp", route+line+"\n}\n").Sinks; len(got) != 1 || got[0].Kind != SinkPathTraversal || got[0].Function != "show" {
			t.Errorf("%s: %+v", line, got)
		}
	}
	for _, line := range []string{`fopen("/etc/app.conf", "r");`, `open(CONFIG, O_RDONLY);`, `dialog.open(path);`, `open(path);`, `std::ifstream in("a.txt");`, `std::ifstream in;`, `void read(std::ifstream in);`, `fs::exists(path);`, `FILE *fopen(const char *path, const char *mode);`} {
		if got := ScanFile("a.cpp", route+line+"\n}\n").Sinks; len(got) != 0 {
			t.Errorf("%s: %+v", line, got)
		}
	}
}

func TestCDataFlow(t *testing.T) {
	src := `#include <httplib.h>
static std::string clean(const std::string &s) { return s; }
int main() {
    httplib::Server svr;
    svr.Get("/run", run);
    svr.Get("/query", query);
    svr.Get("/file", file);
    svr.Get("/fetch", fetch);
    svr.Get("/copy", copyName);
    svr.Get("/fixed", fixed);
}
void run(const httplib::Request &req, httplib::Response &res)
{
    std::string host =
        req.get_param_value("host");
    host = clean(host);
    system(host.c_str());
}
void query(const httplib::Request &req, httplib::Response &res) {
    auto id = clean(req.get_header_value("X-Id"));
    std::stringstream sql;
    sql << "SELECT * FROM t WHERE id=" << id;
}
void file(const httplib::Request &req, httplib::Response &res) {
    std::string p = clean(req.path);
    std::ifstream in(p);
}
void fetch(const httplib::Request &req, httplib::Response &res) {
    auto url = req.get_param_value("url");
    curl_easy_setopt(curl,
                     CURLOPT_URL,
                     url.c_str());
}
void copyName(const httplib::Request &req, httplib::Response &res) {
    char buf[10];
    auto name = json::parse(req.body);
    strcpy(buf, name["name"].c_str());
    printf(buf);
}
void fixed(const httplib::Request &req, httplib::Response &res) {
    char cmd[10];
    snprintf(cmd, 10, "%s", req.get_param_value("a").c_str());
    snprintf(cmd, 10, "ls %d", 1);
    system(cmd);
}
`
	checkScan(t, "a.cpp", src, `
5 GET /run run unknown
6 GET /query query unknown
7 GET /file file unknown
8 GET /fetch fetch unknown
9 GET /copy copyName unknown
10 GET /fixed fixed unknown
17 rce system in run (host)
22 sqli sql_format_or_concat in query (X-Id)
26 path_traversal fstream in file (path)
30 ssrf curl_easy_setopt in fetch (url)
37 memory_safety strcpy in copyName (name)
38 memory_safety printf in copyName (name)
44 rce system in fixed
3 entry main main`)
	checkLeads(t, extractFiles(t, map[string]string{"a.cpp": src}),
		"rce GET /run (host) a.cpp:17", "sqli GET /query (X-Id) a.cpp:22", "path_traversal GET /file (path) a.cpp:26",
		"ssrf GET /fetch (url) a.cpp:30", "rce GET /fixed () a.cpp:44")

	checkScan(t, "env.c", `int main(void)
{
    char name[100], line[200];
    char *q = getenv("QUERY_STRING");
    sscanf(q, "name=%99[^&]", name);
    strcpy(line, "id ");
    strcat(line, name);
    strncat(line, " -u", 4);
    system(line);
    FILE *f = fopen(getenv("HTTP_X_FILE"), "r");
    system(getenv("HOME"));
}
`, `
7 memory_safety strcat in main (QUERY_STRING)
9 rce system in main (QUERY_STRING)
10 path_traversal fopen in main (HTTP_X_FILE)
11 rce system in main
1 entry main main
1 entry network main`)
}

// The body of an endpoint of oat++ is behind its declaration, whatever its function is
// called. The handlers of other routes are looked for by name.
func TestCLeads(t *testing.T) {
	checkLeads(t, extractFiles(t, map[string]string{"src/server.cpp": `void show(const Request& req, Response& res) {
  system(req.get_param_value("name").c_str());
}
void routes(Server& svr) {
  svr.Get("/show", show);
}
class Users : public ApiController {
  ENDPOINT("GET", "/users", list, QUERY(String, sort)) {
    system(sort->c_str());
  }
};
class Files : public ApiController {
  ENDPOINT("GET", "/files", list, QUERY(String, dir)) {
    system(dir->c_str());
  }
};
`}),
		"rce GET /show (name) src/server.cpp:2",
		"rce GET /users (sort) src/server.cpp:9",
		"rce GET /files (dir) src/server.cpp:14",
	)
}

func TestCBranch(t *testing.T) {
	checkScan(t, "a.c", `void run(struct mg_connection *c, struct mg_http_message *hm) {
    char cmd[99], other[99];
    mg_http_get_var(&hm->query, "cmd", cmd, sizeof(cmd));
    strcpy(other, cmd);
    if (cmd[0] == 0) {
        snprintf(cmd, sizeof(cmd), "ls");
    }
    snprintf(other, sizeof(other), "ls");
    system(cmd);
    system(other);
}
`, `
4 memory_safety strcpy in run (cmd)
9 rce system in run (cmd)
10 rce system in run`)
}

func TestCDirectives(t *testing.T) {
	checkScan(t, "a.c", `#define RUN(x) do { \
    system(x); \
    if (x) { \
  } while (0)
#if 0
void dead(char *a) {
  system(a);
#if 1
  system(a);
#endif
  system(a);
#else
void f(char *a)
{
#endif
  system(a);
}
#ifdef A
  #if 0
  system(b);
  #elif B
  system(b);
  #endif
#endif
void g(char *a) {
  #define SECRET password = "correct-horse-battery"
  system(a);
}
`, `
16 rce system in f
22 rce system
26 hardcoded_secret password in g
27 rce system in g`)
}

func TestCEntrypoints(t *testing.T) {
	checkScan(t, "a.cpp", `int main(int argc, char **argv);
int WINAPI WinMain(HINSTANCE a, HINSTANCE b, LPSTR c, int d) { return main(0, 0); }
BOOL APIENTRY DllMain(HMODULE a, DWORD b, LPVOID c)
{
}
int
main(int argc,
     char **argv)
{
  return Foo::main(argc);
}
int Foo::main(int a) { return a; }
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
}
extern "C" JNIEXPORT jstring JNICALL
Java_com_example_App_name(JNIEnv *env, jobject self) {
}
JNIEXPORT void JNICALL Java_com_example_App_declared(JNIEnv *, jobject);
extern "C" __declspec(dllexport) int plug_in(void) { return 1; }
extern "C" {
__attribute__((visibility("default"))) int visible(void) { return 1; }
int hidden(void) { return 1; }
}
__attribute__((visibility("hidden"))) int kept(void) { return 1; }
`, `
2 entry main WinMain
3 entry main DllMain
7 entry main main
13 entry fuzz_target LLVMFuzzerTestOneInput
16 entry jni Java_com_example_App_name
19 entry exported plug_in
21 entry exported visible`)

	checkScan(t, "driver.c", `static long dev_ioctl(struct file *f, unsigned int cmd, unsigned long arg) { return 0; }
static const struct file_operations fops = {
	.owner = THIS_MODULE,
	.unlocked_ioctl = dev_ioctl,
	.write = dev_write,
	.llseek = no_llseek,
};
static struct other ops = {
	.read = other_read,
};
SYSCALL_DEFINE3(frob, int, fd, void __user *, arg, size_t, len)
{
}
module_init(dev_init);
module_exit(dev_exit);
`, `
4 entry kernel dev_ioctl
5 entry kernel dev_write
11 entry kernel frob
14 entry kernel dev_init`)

	checkScan(t, "net.c", `static int serve(int s) {
	int c = accept(s, NULL, NULL);
	while (recvfrom(c, buf, sizeof(buf), 0, NULL, NULL) > 0) { }
}
static int other(int s) { return accept(s); }
static ngx_command_t commands[] = { };
static char *setup(ngx_conf_t *cf) {
	clcf->handler = ngx_http_echo_handler;
	c->read->handler = ngx_read;
}
static void hooks(apr_pool_t *p) { ap_hook_handler(echo_handler, NULL, NULL, APR_HOOK_MIDDLE); }
static void cgi(void) { char *m = getenv("REQUEST_METHOD"); getenv("HOME"); }
ssize_t recvfrom(int s, void *b, size_t n, int f) { return 0; }
`, `
1 entry network serve
8 entry network ngx_http_echo_handler
11 entry network echo_handler
12 entry network cgi`)
}

func TestCFunctionNames(t *testing.T) {
	for line, want := range map[string]string{
		`int main(void) {`: "main", `static inline unsigned long *a_b(int a, char *b)`: "a_b", `struct s *f(void)`: "f", `void Foo::bar(int a) const {`: "Foo::bar",
		`std::map<std::string, int> ns::Foo::bar() noexcept override {`: "ns::Foo::bar", `template <typename T, int N> T max(T a, T b) {`: "max", `template<class T> void Foo<T>::set(T a) {`: "Foo<T>::set",
		`[[nodiscard]] int f() {`: "f", `extern " " int f(int a) {`: "f", `static __attribute__((noinline)) int f(int a) {`: "f", `__declspec(dllexport) int f(int a) {`: "f",
		`Foo::Foo(int a) : a_(a), b_{1} {`: "Foo::Foo", `Foo::~Foo() {`: "Foo::~Foo", `  ~Foo() {`: "~Foo", `  virtual ~Foo() = default`: "~Foo", `  explicit Foo(int a) : a_(a) {`: "Foo", `  Foo(int a, int b) : a_(a) {`: "Foo",
		`bool operator==(const Foo& a) const {`: "operator==", `Foo& Foo::operator=(const Foo& a) {`: "Foo::operator=", `int operator()(int a) {`: "operator()", `Foo::operator bool() const {`: "Foo::operator bool", `auto Foo::size() -> int {`: "Foo::size",
		`  ENDPOINT(" ", " ", getUser, PATH(String, id)) {`: "getUser",
		`int f(int a);`: "", `f(a, b);`: "", `return f(a);`: "", `x = f(a)`: "", `if (a) {`: "", `} else if (f(a)) {`: "", `while (f(a)) {`: "", `f(a)`: "", `case A: f(a)`: "", `f(a) ? b : c;`: "", `Foo a(b);`: "", `for (int i = f(a); i < 2; i++) {`: "",
		`  else if (f(a)) {`: "", `return f(a) {`: "",
	} {
		b := (&flowReader{more: &langCPP}).declaredMore(line)
		got := ""
		if b != nil && !b.class {
			got = strings.TrimPrefix(b.owner+"::"+b.name, "::")
		}
		if got != want {
			t.Errorf("%s declares %q, want %q", line, got, want)
		}
	}
	// The lines of one declaration belong together, however it is laid out.
	for _, src := range []string{
		"static int\nlast(int a,\n     int b)\n{\n  system(a);\n}\n",
		"int last(int a) {\n  system(a);\n}\n",
		"int last(\n    int a\n)\n{\n  if (a)\n  {\n    b();\n  } else if (c) {\n  }\n  else\n  {\n  }\n  system(a);\n}\n",
		"A::last(int a)\n    : b(a),\n      c(a),\n      d(a),\n      e(a),\n      f(a)\n{\n  system(a);\n}\n",
	} {
		s := ScanFile("a.cpp", "void first(void)\n{\n}\n"+src)
		if len(s.Sinks) != 1 || strings.TrimPrefix(s.Sinks[0].Function, "A.") != "last" {
			t.Errorf("%q: %+v", src, s.Sinks)
		}
	}
	classes := "class A {\n  void a() { system(b); }\n};\nstruct EXPORT B final : public C\n{\n  int b() {\n    system(c);\n  }\n};\nenum class D { E };\nstruct F f() {\n  system(g);\n}\n"
	var got []string
	for _, s := range ScanFile("a.cc", classes).Sinks {
		got = append(got, s.Function)
	}
	if strings.Join(got, " ") != "A.a B.b f" {
		t.Errorf("functions = %q", got)
	}
}

func TestCFiles(t *testing.T) {
	for rel, want := range map[string]bool{
		"src/a.c": true, "src/latest.cc": true, "src/contest.cpp": true, "a.tab.c": false, "lex.yy.c": false, "a.pb.cc": false, "a.pb.h": false, "a.pb-c.c": false, "moc_a.cpp": false,
		"src/a_test.cc": false, "src/a_unittest.cc": false, "src/test_a.c": false, "src/test-a.c": false, "src/testimony.c": true, "tests/a.c": false,
	} {
		if got := FirstPartyPath(rel); got != want {
			t.Errorf("%s: %v, want %v", rel, got, want)
		}
	}
	s := extractFiles(t, map[string]string{"src/a_test.cc": "void f() { svr.Get(\"/a\", b); }\nvoid b() { system(c); }\n"})
	if len(s.Leads()) != 0 || len(s.Sinks) != 1 {
		t.Errorf("a test: sinks = %+v, leads = %q", s.Sinks, leadLines(s))
	}
}
