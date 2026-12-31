package sourceintel

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

// routeLines writes each route of a scan on one line, in the order of their lines.
func routeLines(routes []SourceRoute) []string {
	routes = slices.Clone(routes)
	slices.SortStableFunc(routes, func(a, b SourceRoute) int { return a.Line - b.Line })
	var out []string
	for _, r := range routes {
		out = append(out, strings.TrimRight(fmt.Sprintf("%d %s %s %s %s %s", r.Line, r.Method, r.Path, r.Handler, r.AuthHint, strings.Join(r.Params, ",")), " "))
	}
	return out
}

// sinkLines does the same for the dangerous calls: line kind function (parameter).
func sinkLines(sinks []SourceSink) []string {
	sinks = slices.Clone(sinks)
	slices.SortStableFunc(sinks, func(a, b SourceSink) int { return a.Line - b.Line })
	var out []string
	for _, s := range sinks {
		out = append(out, fmt.Sprintf("%d %s %s %s (%s)", s.Line, s.Kind, s.Symbol, s.Function, s.Param))
	}
	return out
}

func entryLines(entries []Entrypoint) []string {
	var out []string
	for _, e := range entries {
		out = append(out, fmt.Sprintf("%d %s %s", e.Line, e.Kind, e.Name))
	}
	return out
}

func checkLines(t *testing.T, name string, got []string, want string) {
	t.Helper()
	var lines []string
	for line := range strings.Lines(want) {
		if line = strings.TrimSpace(line); line != "" {
			lines = append(lines, line)
		}
	}
	if !slices.Equal(got, lines) {
		t.Errorf("%s:\n  %s\nwant:\n  %s", name, strings.Join(got, "\n  "), strings.Join(lines, "\n  "))
	}
}

func TestCSharpRoutes(t *testing.T) {
	for name, tc := range map[string]struct{ file, src, want string }{
		"attributes": {"Api/OrdersController.cs", `using System;
namespace Shop.Api
{
    // [Route("api/old")]
    [ApiController, Route("api/[controller]")]
    [Authorize(Roles = "admin")]
    public class OrdersController : ControllerBase
    {
        private readonly IOrders _orders = new Orders("{");
        public OrdersController(IOrders orders) { _orders = orders; }

        [HttpGet]
        public IEnumerable<Order> List([FromQuery(Name = "page-size")] int size, [FromHeader(Name = Names.Tenant)] string tenant, CancellationToken ct)
            => _orders.All(size);

        [HttpGet("{id:int}")]
        [AllowAnonymous]
        public async Task<ActionResult<Order>> Get(int id, [FromServices] IClock clock)
        {
            if (id == 0) { return NotFound(); }
            return await _orders.Find(id);
        }

        [HttpPost, Route("new")]
        public IActionResult Create(
            [FromBody] Order order,
            [FromQuery] string? source = "web")
        {
            return Ok();
        }

        [AcceptVerbs("PUT", "PATCH", Route = "{id}/[action]")]
        public IActionResult StateAsync(Guid id, [FromForm] string state) => Ok();

        [HttpDelete("~/orders/{**path}"), Obsolete("[HttpGet(\"no\")]")]
        public IActionResult Remove(string path) => Ok();

        [HttpGet("/{page?}")]
        [HttpGet("first/{code:regex(^\\d{{3}}$)}")]
        public IActionResult Page(int page = 1) => Ok();

        [HttpGet(Routes.Hidden)]
        public IActionResult Unknown() => Ok();

        [HttpGet(Name = "status")]
        internal IActionResult NotPublic() => Ok();

        [NonAction]
        public IActionResult Helper() => Ok();

        private class Nested { public int X; }

        [HttpHead(
            "exists/{id}",
            Name = "exists")] public IActionResult Exists(string id) => Ok();
    }
}
`, `
12 GET /api/Orders OrdersController.List protected page-size,tenant
16 GET /api/Orders/{id} OrdersController.Get public id
24 POST /api/Orders/new OrdersController.Create protected source
32 PATCH /api/Orders/{id}/State OrdersController.StateAsync protected id,state
32 PUT /api/Orders/{id}/State OrdersController.StateAsync protected id,state
35 DELETE /orders/{path} OrdersController.Remove protected path
38 GET /{page} OrdersController.Page protected page
39 GET /api/Orders/first/{code} OrdersController.Page protected code,page
53 HEAD /api/Orders/exists/{id} OrdersController.Exists protected id
`},
		"without attributes": {"Controllers/HomeController.cs", `
[Area("Admin")]
public class HomeController : Controller
{
    public IActionResult Index() => View();
    [HttpPost]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> Edit(int id, EditModel model, string[] tags) { return View(); }
    [Authorize]
    public ActionResult Secret() { return View(); }
    [ActionName("sign-in")]
    public ActionResult SignIn(string returnUrl) { return View(); }
    public string Name(string x) => x;
    public static ActionResult Shared() => null;
    protected ActionResult Inner() => null;
    ActionResult Hidden() => null;
    [ChildActionOnly] public ActionResult Menu() => null;
}
public abstract class BaseController : Controller {
    public IActionResult Any() => View();
}
public class Service { public IActionResult Run(string x) => null; }
public class ItemsController : ApiController
{
    public IHttpActionResult GetItem(int id) { return Ok(); }
    public HttpResponseMessage Send([FromUri] Filter filter) { return null; }
}
[RoutePrefix("api/v2/books")]
public class BooksController : ApiController
{
    [Route("")] [HttpGet] public IHttpActionResult All() { return Ok(); }
    [Route("{isbn}"), HttpPut] public IHttpActionResult Put(string isbn) { return Ok(); }
    [Route("any")] public IHttpActionResult Any() { return Ok(); }
    public IHttpActionResult Rest() { return Ok(); }
}
[Route("a"), Route("b")]
public class TwoController
{
    [HttpGet("x")] public int X() => 1;
    [HttpGet("/alone")] public int Alone() => 1;
}
[Route(Paths.Three)]
public class ThreeController
{
    [HttpGet("x")] public int X() => 1;
}
`, `
5 ANY /Admin/Home/Index HomeController.Index unknown
6 POST /Admin/Home/Edit HomeController.Edit unknown id,tags
10 ANY /Admin/Home/Secret HomeController.Secret protected
12 ANY /Admin/Home/sign-in HomeController.SignIn unknown returnUrl
25 GET /api/Items ItemsController.GetItem unknown id
26 ANY /api/Items ItemsController.Send unknown
31 GET /api/v2/books BooksController.All unknown
32 PUT /api/v2/books/{isbn} BooksController.Put unknown isbn
33 ANY /api/v2/books/any BooksController.Any unknown
34 ANY /api/v2/books BooksController.Rest unknown
39 GET /a/x TwoController.X unknown
39 GET /b/x TwoController.X unknown
40 GET /alone TwoController.Alone unknown
`},
		"minimal": {"Program.cs", `var builder = WebApplication.CreateBuilder(args);
var app = builder.Build();
app.MapGet("/", () => "hello; {world");
app.MapGet("/items/{id:int}", async (int id, [FromQuery] string q, Db db) =>
{
    if (id > 1) { return Results.NotFound(); }
    return Results.Ok(q);
})
.WithName("item")
.RequireAuthorization("admin");
app.MapPost("/items", Items.Create).AllowAnonymous();
var api = app.MapGroup("/api").RequireAuthorization();
var v1 = api
    .MapGroup("v1/{tenant}");
v1.MapDelete("/users/{name}", RemoveUser);
v1.MapGet("/open", [AllowAnonymous] (HttpContext context) => "x");
v1.MapMethods("/many", new[] { "GET", "PURGE" }, (string many) => many);
app.MapGroup("/chain").MapPut("/x", Put).RequireAuthorization();
app.MapHub<Chat.ChatHub>("/chat");
app.MapControllerRoute("default", "{controller=Home}/{action=Index}/{id?}");
app.MapGet(Routes.Hidden, () => 1);
var hidden = app.MapGroup(Routes.Admin);
hidden.MapGet("/x", () => 1);
var late = app.MapGroup("/late");
late.MapGet("", () => 1);
late.RequireAuthorization();
// app.MapGet("/comment", () => 1);
var text = "app.MapGet(\"/text\", () => 1)";
app.MapGet("/login", Login);
app.Run();
static IResult RemoveUser(string name) => Results.Ok();
class Items
{
    [Authorize] public static IResult Create(NewItem item, string tag) => Results.Ok();
}
`, `
3 GET / inline unknown
4 GET /items/{id} inline protected id,q
11 POST /items Items.Create public tag
15 DELETE /api/v1/{tenant}/users/{name} RemoveUser protected name,tenant
16 GET /api/v1/{tenant}/open inline public tenant
17 ANY /api/v1/{tenant}/many inline protected many,tenant
17 GET /api/v1/{tenant}/many inline protected many,tenant
18 PUT /chain/x Put protected
19 ANY /chat ChatHub unknown
25 GET /late inline protected
29 GET /login Login public
`},
		"pages": {"src/Areas/Shop/Pages/Orders/Index.cshtml.cs", `[Authorize]
public class IndexModel : PageModel
{
    [BindProperty] public string Name { get; set; }
    [BindProperty(SupportsGet = true)]
    public Filter Filter { get; set; }
    public string Title { get; set; }
    public void OnGet(int? id) { }
    public async Task<IActionResult> OnPostDeleteAsync(int id) { return Page(); }
    public void Online() { }
    private void OnPut() { }
}
`, `
8 GET /Shop/Orders IndexModel.OnGet protected Name,id
9 POST /Shop/Orders IndexModel.OnPostDeleteAsync protected Name,id
`},
		"page outside of its folder": {"Edit.cshtml.cs", "public class EditModel : PageModel {\n public void OnGet() {}\n}\n", ""},
		"web service": {"site/www/Api.asmx.cs", `public class Api : WebService {
    [WebMethod(Description = "x")]
    public string Find(string name) { return name; }
    public string Other(string name) { return name; }
}`, "2 POST /Api.asmx/Find Api.Find unknown name"},
		"handler": {"Files/Get.ashx.cs", "public class Get : IHttpHandler {\n  public void ProcessRequest(HttpContext context) { }\n}", "2 ANY /Files/Get.ashx Get.ProcessRequest unknown"},
		"functions": {"Functions.cs", `public static class Functions {
    [FunctionName("Hello")]
    public static async Task<IActionResult> Run(
        [HttpTrigger(AuthorizationLevel.Anonymous, "get", "post", Route = "hello/{name?}")] HttpRequest req, string name) { return null; }
    [Function(nameof(Keyed))]
    public HttpResponseData Keyed([HttpTrigger(AuthorizationLevel.Function)] HttpRequestData req) { return null; }
    [Function("Clean")]
    public void Clean([TimerTrigger("0 */5 * * * *")] TimerInfo timer) { }
    [FunctionName("Example")]
    public static IActionResult Plain([HttpTrigger(AuthorizationLevel.Admin, "get", Route = null)] HttpRequest req) { return null; }
    [FunctionName("Hidden")]
    public static IActionResult Hidden([HttpTrigger(AuthorizationLevel.Admin, "get", Route = Routes.Hidden)] HttpRequest req) { return null; }
}`, `
3 GET /api/hello/{name} Functions.Run public name
3 POST /api/hello/{name} Functions.Run public name
6 ANY /api/Keyed Functions.Keyed protected
10 GET /api/Example Functions.Plain protected
`},
	} {
		for _, src := range []string{tc.src, strings.ReplaceAll(tc.src, "\n", "\r\n")} {
			checkLines(t, name, routeLines(ScanFile(tc.file, src).Routes), tc.want)
		}
	}
}

func TestCSharpAuthHints(t *testing.T) {
	const anonymous, authorize = "[AllowAnonymous]", "[Authorize(Policy = \"p\")]"
	for _, tc := range []struct{ class, method, want string }{
		{"", "", AuthHintUnknown}, {authorize, "", AuthHintProtected}, {"", authorize, AuthHintProtected}, {authorize, authorize, AuthHintProtected},
		{anonymous, "", AuthHintPublic}, {"", anonymous, AuthHintPublic}, {authorize, anonymous, AuthHintPublic}, {anonymous, authorize, AuthHintPublic},
		{"[RequirePermission(\"x\")]", "", AuthHintProtected}, {"", "[ValidateAntiForgeryToken]", AuthHintUnknown}, {"", "[Obsolete(\"use [Authorize]\")]", AuthHintUnknown},
	} {
		src := tc.class + "\npublic class AController : Controller {\n" + tc.method + "\n[HttpGet(\"/x\")]\npublic int X() => 1;\n}\n"
		if r := ScanFile("a.cs", src).Routes; len(r) != 1 || r[0].AuthHint != tc.want {
			t.Errorf("class %q, method %q: %+v, want %s", tc.class, tc.method, r, tc.want)
		}
	}
	// The method that handles an endpoint stands elsewhere in the file.
	for attribute, want := range map[string]string{"": AuthHintUnknown, authorize: AuthHintProtected, anonymous: AuthHintPublic} {
		src := "public class A {\npublic static void Map(WebApplication app) { app.MapGet(\"/x\", X); }\n" + attribute + "\npublic static int X() => 1;\n}\n"
		if r := ScanFile("a.cs", src).Routes; len(r) != 1 || r[0].AuthHint != want {
			t.Errorf("the handler has %q: %+v, want %s", attribute, r, want)
		}
	}
}

func TestCSharpSinks(t *testing.T) {
	for line, want := range map[string]string{
		`var c = new SqlCommand($"SELECT {1,5} FROM a WHERE b = {x}", db);`:           SinkSQLi,
		`Process.Start("notepad.exe");`:                                               "",
		`Process.Start("cmd", "/c " + name);`:                                         SinkRCE,
		`Process.Start(new ProcessStartInfo("git", args) { A = 1 });`:                 SinkRCE + " " + SinkRCE,
		`var p = new ProcessStartInfo("git", "status");`:                              "",
		`p.Arguments = $"-c {name}";`:                                                 SinkRCE,
		`p.Arguments = "-c";`:                                                         "",
		`log("Process.Start(x)");`:                                                    "",
		`await CSharpScript.EvaluateAsync<int>(code);`:                                SinkRCE,
		`var c = new SqlCommand("SELECT * FROM a WHERE b = '" + x + "'", db);`:        SinkSQLi,
		`var c = new SqlCommand("SELECT * FROM a WHERE b = @b", db);`:                 "",
		`var c = new SqlCommand(sql, db);`:                                            "",
		`c.CommandText = string.Format("EXEC p {0}", x);`:                             SinkSQLi,
		`c.CommandText = "SELECT a FROM b";`:                                          "",
		`db.Users.FromSqlRaw($"SELECT * FROM users WHERE a = {x}")`:                   SinkSQLi,
		`db.Users.FromSqlRaw("SELECT * FROM users WHERE a = {0}", x)`:                 "",
		`db.Users.FromSqlInterpolated($"SELECT * FROM users WHERE a = {x}")`:          "",
		`db.Database.ExecuteSqlAsync($"DELETE FROM users WHERE a = {x}")`:             "",
		`db.Database.SqlQuery<int>("SELECT a FROM b WHERE c = " + x)`:                 SinkSQLi,
		`conn.Query<User>("SELECT * FROM users WHERE a = @x", new { x = y + 1 });`:    "",
		`conn.Query<User>($"SELECT * FROM users WHERE a = '{x}'");`:                   SinkSQLi,
		`var sql = string.Format("SELECT * FROM users WHERE a = {0}", x);`:            SinkSQLi,
		`var sql = $"SELECT * FROM {TableName} WHERE a = @a";`:                        "",
		`_logger.LogInformation($"DELETE FROM cart for {x}");`:                        "",
		`throw new Exception("SELECT a FROM b failed: " + x);`:                        "",
		`var s = File.ReadAllText(Path.Combine(root, name));`:                         SinkPathTraversal,
		`var s = File.ReadAllText(Path.Combine(root, Path.GetFileName(name)));`:       SinkPathTraversal,
		`var s = File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "a.json"));`: "",
		`File.WriteAllText("a.txt", text);`:                                           "",
		`File.Copy("a.txt", target);`:                                                 SinkPathTraversal,
		`using var f = new FileStream(path, FileMode.Open);`:                          SinkPathTraversal,
		`return PhysicalFile(path, "text/plain");`:                                    SinkPathTraversal,
		`foreach (var f in Directory.GetFiles(dir)) {`:                                SinkPathTraversal,
		`if (File.Exists(path) && Directory.Exists(path)) {`:                          "",
		`var r = await _httpClient.GetAsync(url);`:                                    SinkSSRF,
		`var r = await new HttpClient().GetStringAsync($"http://{host}/x");`:          SinkSSRF,
		`var r = await _httpClient.GetAsync($"https://api.test/users/{id}");`:         "",
		`var r = await _httpClient.GetAsync($"users/{id}");`:                          "",
		`var r = await _httpClient.GetAsync(_options.BaseUrl + "/users");`:            "",
		`var r = await _repository.GetAsync(id);`:                                     "",
		`var r = await _cache.GetStringAsync(key);`:                                   "",
		`var r = WebRequest.Create(new Uri(url));`:                                    SinkSSRF,
		`var r = WebRequest.Create("http://a.test/");`:                                "",
		`var s = client.DownloadString(url);`:                                         SinkSSRF,
		`var m = new HttpRequestMessage(HttpMethod.Get, url);`:                        SinkSSRF,
		`var m = new HttpRequestMessage(HttpMethod.Get, "/x/" + id);`:                 "",
		`var o = new BinaryFormatter().Deserialize(stream);`:                          SinkDeserialization,
		`var o = JsonSerializer.Deserialize<A>(text);`:                                "",
		`s.TypeNameHandling = TypeNameHandling.Auto;`:                                 SinkDeserialization,
		`s.TypeNameHandling = TypeNameHandling.None;`:                                 "",
		`var j = new JavaScriptSerializer(new SimpleTypeResolver());`:                 SinkDeserialization,
		`var j = new JavaScriptSerializer();`:                                         "",
		`return new HtmlString("<b>" + name + "</b>");`:                               SinkXSS,
		`return new HtmlString("<b>");`:                                               "",
		`return new HtmlString(HtmlEncoder.Default.Encode(name));`:                    "",
		`Response.Write(name);`:                                                       SinkXSS,
		`Response.Write(Server.HtmlEncode(name));`:                                    "",
		`<a title="@Html.Raw(Model.Title)">it's</a>`:                                  SinkXSS,
		`@Html.Raw("<br>")`:                                                      "",
		`@Html.Raw(Json.Serialize(Model))`:                                       "",
		`@((MarkupString)text)`:                                                  SinkXSS,
		`return Redirect(returnUrl);`:                                            SinkOpenRedirect,
		`Response.Redirect(Request.QueryString["next"]);`:                        SinkOpenRedirect,
		`return Redirect("/home?x=" + x);`:                                       "",
		`return Redirect(Url.Action("Index"));`:                                  "",
		`return LocalRedirect(returnUrl);`:                                       "",
		`return RedirectToAction(name);`:                                         "",
		`return Url.IsLocalUrl(u) ? Redirect(u) : NotFound();`:                   "",
		`public IActionResult Redirect(string url)`:                              "",
		`var html = Engine.Razor.RunCompile(template, "key", null, model);`:      SinkSSTI,
		`var html = Razor.Parse("Hello");`:                                       "",
		`fixed (byte* p = buffer) {`:                                             SinkMemorySafety,
		`public fixed int Size[4];`:                                              "",
		`Buffer.MemoryCopy(a, b, n, n);`:                                         SinkMemorySafety,
		`var a = "Server=db;User Id=sa;Password=Sup3rFake!;";`:                   SinkHardcodedSecret,
		`var a = "Server=db;User Id=sa;Password={0};";`:                          "",
		`var a = "Server=db;User Id=sa;Password=changeme;";`:                     "",
		`var a = "see ?user=a and Password=Sup3rFake";`:                          SinkHardcodedSecret,
		`var password = Configuration["Db:Password"];`:                           "",
		`var password = Environment.GetEnvironmentVariable("DB_PASSWORD");`:      "",
		`var apiKey = builder.Configuration.GetValue<string>("Payment:ApiKey");`: "",
		`var apiKey = "fake-value-of-a-key";`:                                    SinkHardcodedSecret,
	} {
		var kinds []string
		for _, s := range ScanFile("a.cs", line+"\n").Sinks {
			kinds = append(kinds, s.Kind)
		}
		if got := strings.Join(kinds, " "); got != want {
			t.Errorf("%s\n  is %q, want %q", line, got, want)
		}
	}
}

// From the request to each kind of call: directly, through a variable, through a
// function that gives it back, and as an argument that the framework fills.
func TestCSharpDataFlow(t *testing.T) {
	files := map[string]string{"Controllers/ToolsController.cs": `
[Route("tools")]
public class ToolsController : Controller
{
    [HttpGet("run")]
    public IActionResult Run([FromQuery(Name = "cmd")] string command)
    {
        var clean = Clean(command);
        Process.Start("sh", clean);
        return Ok();
    }

    [HttpPost("find")]
    public IActionResult Find([FromBody] Search search)
    {
        string name = search.Name;
        var sql = "SELECT * FROM users WHERE name = '" + name + "'";
        return Ok(_db.Query(sql));
    }

    [HttpGet("file/{name}")]
    public IActionResult File(string name)
    {
        var path = Path.Combine(_root, name);
        return PhysicalFile(path, "text/plain");
    }

    [HttpGet("fetch")]
    public async Task<string> Fetch()
    {
        string url = Request.Query["url"];
        return await _http.GetStringAsync(url);
    }

    [HttpPost("load")]
    public async Task<object> Load()
    {
        var form = await Request.ReadFormAsync();
        var data = form["data"];
        return new BinaryFormatter().Deserialize(Decode(data));
    }

    [HttpGet("go")]
    public IActionResult Go(string next) => Redirect(next);

    [HttpGet("show")]
    public void Show()
    {
        var title = HttpContext.Request.Headers["X-Title"];
        title = "constant";
        Response.Write(title + Request.Cookies["theme"]);
    }

    [HttpGet("render")]
    public string Render()
    {
        var template = RouteData.Values["template"].ToString();
        return Engine.Razor.RunCompile(template, "key");
    }

    [HttpGet("fixed")]
    public void Fixed(string name)
    {
        name = "ls";
        Process.Start(name);
    }

    [HttpGet("own")]
    public void Own(IClock clock) => Process.Start(clock.Name);

    private static string Clean(string x) => x.Trim();
    private void Unused(string x) { Process.Start(x); }
}
`, "Program.cs": `var app = WebApplication.Create();
app.MapGet("/ping", (string host) => Process.Start("ping", host));
app.MapPost("/user/{id}", async (int id, HttpContext context) =>
{
    var c = new SqlCommand("DELETE FROM users WHERE id = " + id);
    if (context.Request.Query.TryGetValue("x", out var x)) { }
});
app.MapGet("/sorted", (ShopDb db, string sort) => db.Items.FromSqlRaw($"SELECT * FROM items ORDER BY {sort}"));
app.MapGet("/tool", (Shop.Database db) => Process.Start(db.Tool));
`}
	want := []string{
		"rce GET /tools/run (cmd) Controllers/ToolsController.cs:9",
		"sqli POST /tools/find (Name) Controllers/ToolsController.cs:17",
		"path_traversal GET /tools/file/{name} (name) Controllers/ToolsController.cs:25",
		"ssrf GET /tools/fetch (url) Controllers/ToolsController.cs:32",
		"deserialization POST /tools/load (data) Controllers/ToolsController.cs:40",
		"open_redirect GET /tools/go (next) Controllers/ToolsController.cs:44",
		"xss GET /tools/show (theme) Controllers/ToolsController.cs:51",
		"ssti GET /tools/render (template) Controllers/ToolsController.cs:58",
		"rce GET /tools/fixed () Controllers/ToolsController.cs:65",
		"rce GET /tools/own () Controllers/ToolsController.cs:69",
		"rce GET /ping (host) Program.cs:2",
		"sqli POST /user/{id} (id) Program.cs:5",
		"sqli GET /sorted (sort) Program.cs:8",
		"rce GET /tool () Program.cs:9",
	}
	checkLeads(t, extractFiles(t, files), want...)
	for name, src := range files {
		files[name] = strings.ReplaceAll(src, "\n", "\r\n")
	}
	checkLeads(t, extractFiles(t, files), want...)
}

// The path that a group of endpoints hangs on stands in another file: it is named after
// its own. The routes of a controller, and those of the application, are whole.
func TestCSharpRouters(t *testing.T) {
	checkLeads(t, extractFiles(t, map[string]string{
		"Program.cs": `var app = WebApplication.Create();
app.MapGroup("/todos").MapTodos();
app.MapGet("/{id}", (string id) => Process.Start(id));
var all = app;
all.MapGet("/{key}", (string key) => Process.Start(key));
`,
		"Startup.cs": `public class Startup {
  public void Configure(IApplicationBuilder app) {
    app.UseEndpoints(endpoints => {
      endpoints.MapGet("/{name}", (string name) => Process.Start(name));
    });
  }
}
`,
		"Api/TodosEndpoints.cs": `public static class TodosEndpoints {
  public static void MapTodos(this RouteGroupBuilder group) {
    group.MapGet("/{id}", (string id) => Process.Start(id));
  }
}
`,
		"Api/Users.cs": `public static class Users {
  public static void MapUsers(this RouteGroupBuilder group) {
    group.MapGet("/{id}", (string id) => Process.Start(id));
  }
}
`,
		"PageController.cs": `public class PageController : Controller {
  [HttpGet("/{page}")]
  public IActionResult Page(string page) { Process.Start(page); }
}
`,
	}),
		"rce GET /{id} (id) Program.cs:3",
		"rce GET /{key} (key) Program.cs:5",
		"rce GET /{name} (name) Startup.cs:4",
		"rce GET /{id} (id) Api/TodosEndpoints.cs:3 under Todos",
		"rce GET /{id} (id) Api/Users.cs:3 under Users",
		"rce GET /{page} (page) PageController.cs:3",
	)
}

func TestCSharpFunctions(t *testing.T) {
	src := `namespace A;
[Serializable] public sealed partial class Outer<T> : Base where T : class
{
    [Obsolete] public Outer(string a) : base(a) { Process.Start(a); }
    public T this[int i] { get { Process.Start(a); return x; } }
    protected internal static async Task<Dictionary<string, int>> Many<K>(K k, (int a, int b) t)
        where K : new()
    {
        if (Check (k)) {
            Process.Start(k);
        }
        string Local(string x)
        {
            return Process.Start(x);
        }
        void Plain() => Process.Start(k);
        Process.Start(k);
        foreach (var x in Load(k)) { Process.Start(x); }
    }
    Task IWorker.RunAsync(CancellationToken token)
    {
        return Process.Start(token);
    }
    public record struct Point(int X);
    public int Size => Process.Start(k);
}
`
	checkLines(t, "functions", sinkLines(ScanFile("a.cs", src).Sinks), `
4 rce Process.Start Outer.Outer ()
5 rce Process.Start  ()
10 rce Process.Start Outer.Many ()
14 rce Process.Start Outer.Local ()
16 rce Process.Start Outer.Plain ()
17 rce Process.Start Outer.Many ()
18 rce Process.Start Outer.Many ()
22 rce Process.Start Outer.RunAsync ()
25 rce Process.Start  ()
`)
}

func TestCSharpEntrypoints(t *testing.T) {
	for file, tc := range map[string]struct{ src, want string }{
		"Main.cs": {`class Program {
    static async Task<int> Main(string[] args) { return Main2(args); }
    public void Main(int x) { }
}
public class Worker : BackgroundService {
    protected override async Task ExecuteAsync(CancellationToken token) { }
    public Task StartAsync(CancellationToken token) => null;
}
public class Cleaner(ILogger<Cleaner> log)
    : IHostedService, IDisposable
{
    public Task StartAsync(CancellationToken token) => null;
    public Task ExecuteAsync() => null;
}
public class Report : IJob {
    public Task Execute(IJobExecutionContext context) => null;
}
public class NoJob : IJobs {
    public void Other() {
        static int Main() => 1;
    }
    public Task Execute(IJobExecutionContext context) => null;
}
public static class Native {
    [UnmanagedCallersOnly(EntryPoint = "add_two")] public static int Add(int a) => a + 2;
    [DllExport("run")]
    public static int Run(int a) => a;
    [DllImport("x")] public static extern int Imported(int a);
}
`, `
2 main Program.Main
6 job Worker.ExecuteAsync
12 job Cleaner.StartAsync
16 job Report.Execute
25 exported add_two
27 exported run
`},
		"src/Program.cs": {"// Main(\nusing A;\nvar builder = WebApplication.CreateBuilder(args);\n", "3 main Program"},
		"Setup.cs":       {"var builder = WebApplication.CreateBuilder(args);\n", ""},
		"Functions.cs": {`public class Functions {
    [Function("Clean")]
    public void Clean([TimerTrigger("0 */5 * * * *")] TimerInfo timer) { }
    [FunctionName("Order")] public static void Run([QueueTrigger("orders", Connection = "x")] string message, ILogger log) { }
    [FunctionName("Http")] public static void Http([HttpTrigger("get")] HttpRequest r) { }
}`, "3 job Clean (TimerTrigger)\n4 serverless Order (QueueTrigger)"},
		"Handler.cs": {"class H : IHttpHandler {\n  public void ProcessRequest(HttpContext c) { }\n [WebMethod] public int X() => 1;\n}", "2 network H.ProcessRequest\n3 network H.X"},
		"H.ashx.cs":  {"class H : IHttpHandler {\n  public void ProcessRequest(HttpContext c) { }\n}", ""},
	} {
		checkLines(t, file, entryLines(ScanFile(file, tc.src).Entrypoints), tc.want)
	}
}

func TestCSharpFirstParty(t *testing.T) {
	for rel, want := range map[string]bool{
		"src/Orders.cs": true, "src/Contest.cs": true, "src/Program.cs": true, "Views/Index.cshtml": true,
		"src/OrdersTests.cs": false, "src/OrderTest.cs": false, "src/OrderSpecs.cs": false, "src/Form1.Designer.cs": false, "src/A.g.cs": false, "src/A.g.i.cs": false,
		"src/AssemblyInfo.cs": false, "Migrations/AppModelSnapshot.cs": false, "src/A.generated.cs": false,
	} {
		if got := FirstPartyPath(rel); got != want {
			t.Errorf("%s: %v, want %v", rel, got, want)
		}
	}
}

// What the readers look for.
var csharpShapes = []string{
	"[Route(\"a\")] ", "[Route(\"a\")]\n", "[HttpGet(\n", "[HttpGet(\"{a}\"), HttpGet(\"b\")] public int A(int a) => 1;\n", "public class AController : Controller {\n", "public int A(",
	"public int A([FromBody] int a,\n", "app.MapGet(\"/a\", (int a) => {\n", "app.MapGet(\"/a\", a);", "a = a.MapGroup(\"/a\");\n", "File.Open(a); ", "Html.Raw(", "\"SELECT a FROM b\" + a ",
}

var rubyShapes = []string{
	"resources :a do\n", "resources :a, :b\n", "resources " + strings.Repeat(":a, ", 700) + ":b\n", "scope \"/a\" do\n", "get \"/a\" => \"b#c\",\n", "get \"/a\" do |a|\n", "end\n",
	"namespace :a do\n  task :b\n", "before_action :authenticate_user!, only: [\n", "where(\"#{a}\") ", "system a, ", "`#{a}` ", "a.html_safe ", "(a).", "raw a if b ", "params[:a] ", "def a = b\n",
	"resources " + strings.Repeat(":a, ", 90) + "only: [" + strings.Repeat(":a, ", 90) + ":b]\n", "match " + strings.Repeat("\"/a\", ", 90) + "via: [" + strings.Repeat(":a, ", 90) + ":b]\n",
}

var csharpTokens = words(`( ) [ ] { } < > , ; : . => = ? ?? + " ' \ @" $" """ // /* */ #if^0 #endif a A b() if else return new public static async class interface^IA record^A( namespace^A; ` +
	`class^AController^:^Controller [Route("a")] [Route("[controller]/{a}")] [HttpGet] [HttpGet(" [HttpPost("a")] [Authorize] [AllowAnonymous] public^IActionResult^A( [FromBody] [FromQuery(Name^=^"b")] int^a, app.MapGet( .MapGroup( .RequireAuthorization() "/a" ` +
	`var^a^=^ Request.Query["a"] Request.Form[" Process.Start( File.Open( Path.Combine( Html.Raw( new^SqlCommand( "SELECT^a^FROM^b"^+^ .CommandText^= HttpClient .GetAsync( JsonConvert.DeserializeObject( Main( [Function("a")] @page^"/a" @Html.Raw( TcpListener`)

var rubyTokens = words(`( ) [ ] { } < > , ; : . :: => = ? | + " ' \ / # % #{ %w[ <<~A A =begin =end do end a :a |a| if unless while case rescue def^a def^self.a( class^AController^<^B module^A private public ` +
	`resources^:a resource^ get^ post^"/a" match^ to:^"b#c" => via:^ namespace^:a scope^"/a" member^do collection^do only:^[:a except:^ before_action^:authenticate_user! skip_before_action^ map^"/a" run^A use^Rack::Auth before^do authenticate! halt^401 ` +
	`params[:a] params.require(:a) a^= system( exec^ eval( raw^ .html_safe render^inline:^ send_file^ Marshal.load( URI.open( where(" find_by_sql "SELECT^a^FROM^b"^+^ ` + "` %x( Sinatra::Base Grape::API route_param^:a TCPServer")

func TestManagedHostileSource(t *testing.T) {
	for file, units := range map[string][]string{
		"controllers/a_controller.cs": csharpShapes, "config/routes.rb": rubyShapes, "controllers/a_controller.rb": rubyShapes,
	} {
		for i, unit := range units {
			if slowdown > 1 && i%4 != 0 {
				continue
			}
			src := "class A {\n" + strings.Repeat(unit, hostileSize/len(unit))
			inTime(t, file, unit, func() { extractFiles(t, map[string]string{file: src}) })
		}
	}
	// What a class says goes for each of its methods.
	const class = "public class AController : Controller {\n"
	many := func(unit string) string { return strings.Repeat(unit, hostileSize/2/len(unit)) }
	for name, src := range map[string]string{
		"a class and a method":       many("[Route(\"a\")]\n") + class + many("[HttpGet(\"b\")]\n") + "public int A() => 1;\n}\n",
		"a class and its methods":    many("[Route(\"a\")]\n") + class + many("[HttpGet(\"b\")] public int A() => 1;\n"),
		"a class without routes":     many("[Route(\"a\")]\n") + class + many("public void A() {}\n"),
		"long paths":                 many("[Route(\""+strings.Repeat("a", 200)+"\")]\n") + class + many("[HttpGet(\""+strings.Repeat("b", 200)+"\")] public int A() => 1;\n"),
		"a long name":                many("[Route(\"[controller]\")]\n") + "public class A" + strings.Repeat("b", 3000) + "Controller : Controller {\n" + many("[HttpGet] public int A() => 1;\n"),
		"a method of many endpoints": many("app.MapGet(\"/a\", B);\n") + "class A {\n" + many("[C] ") + "public int B() => 1;\n",
	} {
		inTime(t, "a.cs", name, func() {
			if f := ScanFile("a.cs", src); len(f.Routes) > maxFileRoutes {
				t.Errorf("%s: %d routes", name, len(f.Routes))
			}
		})
	}
}
