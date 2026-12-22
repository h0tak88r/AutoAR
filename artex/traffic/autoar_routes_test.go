package traffic

import (
	"context"
	"encoding/base64"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
)

type sentRequest struct {
	method, path, body string
	head               [2]string
	status             int
	ctype, answer      string
	set                [2]string // a response header
}

func recordFor(tr *Traffic, task string, xs ...sentRequest) {
	for _, x := range xs {
		f := newFlow("app.example.com", x.method, x.path, []byte(x.body), []byte(x.answer), func(f *mproxy.Flow) {
			if x.status > 0 {
				f.Response.StatusCode = x.status
			}
			if x.ctype != "" {
				f.Response.Header.Set("Content-Type", x.ctype)
			}
			if x.head[0] != "" {
				f.Request.Header.Set(x.head[0], x.head[1])
			}
			if x.set[0] != "" {
				f.Response.Header.Set(x.set[0], x.set[1])
			}
			if strings.HasPrefix(x.body, "email=") {
				f.Request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			}
		})
		tr.recordViews(flowRequestView(f.Request), flowResponseView(f.Response), nil, task)
	}
}

func routeOf(t *testing.T, tr *Traffic, path string, facts ...string) Route {
	t.Helper()
	rs, err := tr.TaskRoutes(context.Background(), 7, facts)
	if err != nil {
		t.Fatal(err)
	}
	r, ok := FindRoute(rs, "app.example.com", path)
	if !ok {
		t.Fatalf("no route %s in %+v", path, rs)
	}
	return r
}

func TestTaskRoutesMethodsAndAccounts(t *testing.T) {
	tr, _ := openTraffic(t)
	as := func(token string) [2]string { return [2]string{"Authorization", "Bearer " + token} }
	recordFor(tr, "7",
		sentRequest{method: "POST", path: "/api/login", body: `{"email":"alice@example.com","password":"x"}`, answer: `{"token":"alice-token-000001"}`},
		sentRequest{method: "POST", path: "/api/login", body: `{"email":"Alice@example.com","password":"x"}`, answer: `{"token":"alice-token-000002"}`},
		sentRequest{method: "GET", path: "/api/orders/5001?full=1", head: as("alice-token-000001"), answer: `{}`},
		sentRequest{method: "GET", path: "/api/orders/5002", head: as("alice-token-000002"), answer: `{}`},
		sentRequest{method: "GET", path: "/api/orders/5002", status: 401, answer: `{}`},
	)
	recordFor(tr, "8", sentRequest{method: "PUT", path: "/api/orders/5002", answer: `{}`})
	r := routeOf(t, tr, "/api/orders/{orderId}", "PUT /api/orders/{id} exists in the app, not called")
	if r.Accounts != 1 || r.Unsure || !r.LetIn || r.Sent["GET"] != 3 || r.Sent["PUT"] != 0 {
		t.Fatalf("two sessions of one account are one account, and another task's request does not count: %+v", r)
	}
	if got := r.Missing(); !slices.Equal(got, []string{"PUT"}) {
		t.Fatalf("missing = %v", got)
	}
	// The next call reads only what is new.
	recordFor(tr, "7",
		sentRequest{method: "POST", path: "/api/login", body: `{"email":"bob@example.com","password":"x"}`, answer: `{"token":"bob-token-00000001"}`},
		sentRequest{method: "PUT", path: "/api/orders/5001", head: as("bob-token-00000001"), status: 403, answer: `{}`},
	)
	r = routeOf(t, tr, "/api/orders/5001", "PUT /api/orders/A was refused")
	if r.Accounts != 2 || r.Sent["GET"] != 3 || r.Sent["PUT"] != 1 || len(r.Missing()) != 0 {
		t.Fatalf("after the second account: %+v", r)
	}
}

func TestTaskRoutesCookieSessions(t *testing.T) {
	tr, _ := openTraffic(t)
	cookie := func(s string) [2]string { return [2]string{"Cookie", s} }
	login := func(who, sid, with string) sentRequest {
		return sentRequest{method: "POST", path: "/login", body: "email=" + who + "%40example.com&password=x", head: cookie(with), status: 303,
			set: [2]string{"Set-Cookie", "session=" + sid + "; Path=/; HttpOnly"}}
	}
	recordFor(tr, "7",
		sentRequest{method: "GET", path: "/login", set: [2]string{"Set-Cookie", "csrf=shared-csrf-1; Path=/"}},
		login("alice", "aaaaaaaa", "csrf=shared-csrf-1"),
		login("bob", "bbbbbbbb", "csrf=shared-csrf-1"),
		sentRequest{method: "GET", path: "/notes/1", head: cookie("csrf=shared-csrf-1; session=aaaaaaaa"), set: [2]string{"Set-Cookie", "session=aaaarenewed; Path=/"}},
		sentRequest{method: "GET", path: "/notes/1", head: cookie("csrf=shared-csrf-1; session=aaaarenewed")},
	)
	if r := routeOf(t, tr, "/notes/{id}"); r.Accounts != 1 || r.Unsure {
		t.Fatalf("a renewed session is the same account: %+v", r)
	}
	recordFor(tr, "7", sentRequest{method: "GET", path: "/notes/1", head: cookie("session=bbbbbbbb")})
	if r := routeOf(t, tr, "/notes/{id}"); r.Accounts != 2 || r.Unsure {
		t.Fatalf("two accounts: %+v", r)
	}
	recordFor(tr, "7", sentRequest{method: "GET", path: "/keys", head: [2]string{"X-Api-Key", "dk_somebody"}})
	if r := routeOf(t, tr, "/keys"); r.Accounts != 0 || !r.Unsure {
		t.Fatalf("a key of nobody known: %+v", r)
	}
}

func TestTaskRoutesSignedTokens(t *testing.T) {
	tr, _ := openTraffic(t)
	jwt := func(sub string, n int) string {
		return "eyJhbGciOiJIUzI1NiJ9." + base64.RawURLEncoding.EncodeToString(fmt.Appendf(nil, `{"sub":%q,"n":%d}`, sub, n)) + ".c2ln"
	}
	recordFor(tr, "7",
		sentRequest{method: "GET", path: "/me", head: [2]string{"Authorization", "Bearer " + jwt("u1", 1)}},
		sentRequest{method: "POST", path: "/login", body: `{"username":"alice","password":"x"}`, answer: `{"data":{"access":"` + jwt("u1", 2) + `"}}`},
		sentRequest{method: "GET", path: "/me", head: [2]string{"Authorization", "Bearer " + jwt("u1", 2)}},
		sentRequest{method: "GET", path: "/me", head: [2]string{"Authorization", "Bearer " + jwt("u1", 3)}},
	)
	if r := routeOf(t, tr, "/me"); r.Accounts != 1 || r.Unsure {
		t.Fatalf("renewed tokens of one subject are one account: %+v", r)
	}
}

func TestTaskRoutesKnownMethods(t *testing.T) {
	tr, _ := openTraffic(t)
	script := `const api=(p,o={})=>fetch('/api'+p,{...o});
const save=(id,data)=>api('/users/'+id,{method:'PATCH',body:JSON.stringify(data)});
function quick(id,s){return call('PUT', '/api/v1/tickets/' + encodeURIComponent(id), {status:s})}
axios.delete(` + "`/api/v1/files/${id}`" + `).then(x);
$.ajax({url: base + "/invites", data: d, method: "POST"});`
	recordFor(tr, "7",
		sentRequest{method: "GET", path: "/static/app.js", ctype: "application/javascript", answer: script},
		sentRequest{method: "GET", path: "/openapi.json", answer: `{"openapi":"3.0.0","servers":[{"url":"/v3"}],"paths":{"/pets/{petId}":{"get":{},"put":{},"parameters":[]}}}`},
		sentRequest{method: "GET", path: "/docs", ctype: "text/html", answer: `<form action="/search"><input></form><form method=post action=/contact><tr><td><code>DELETE</code></td><td>/api/v2/orgs/{org}/keys/{id}</td></tr>`},
		sentRequest{method: "OPTIONS", path: "/api/items/3", status: 204, set: [2]string{"Allow", "GET, HEAD, POST"}},
		sentRequest{method: "GET", path: "/api/users/101"},
		sentRequest{method: "GET", path: "/api/v1/tickets/4"},
		sentRequest{method: "GET", path: "/api/v1/files/4"},
		sentRequest{method: "GET", path: "/api/v2/orgs/acme/keys/9"},
		sentRequest{method: "GET", path: "/api/v2/orgs/acme/invites"},
	)
	for path, want := range map[string]string{
		"/api/users/{id}": "PATCH", "/api/v1/tickets/{id}": "PUT", "/api/v1/files/{id}": "DELETE", "/v3/pets/{id}": "GET PUT",
		"/contact": "POST", "/search": "GET", "/api/v2/orgs/acme/keys/{id}": "DELETE", "/api/v2/orgs/{org}/keys/{id}": "DELETE",
		"/api/items/{id}": "GET POST", "/api/v2/orgs/acme/invites": "POST",
	} {
		r := routeOf(t, tr, path)
		if got := strings.Join(r.Missing(), " "); got != want {
			t.Errorf("%s: missing %q, want %q", path, got, want)
		}
	}
}

// A document's template joins what was sent to each of its instances, and a last
// placeholder in a surface means a name when nothing else was requested.
func TestTaskRoutesJoinTemplates(t *testing.T) {
	tr, _ := openTraffic(t)
	recordFor(tr, "7",
		sentRequest{method: "GET", path: "/api/orgs/acme/tickets/1"},
		sentRequest{method: "PATCH", path: "/api/orgs/other/tickets/2"},
		sentRequest{method: "GET", path: "/api/orgs/acme"},
		sentRequest{method: "GET", path: "/api/v1/users/1"},
		sentRequest{method: "GET", path: "/api/v2/users/1"},
	)
	facts := []string{`{"summary":"GET/PATCH /api/orgs/{slug}/tickets/{id}, PATCH /api/orgs/{slug}, then DELETE /tickets/{id} in the script. PATCH /api/orgs/acme/tickets/1 gave 403. Docs: GET /api/{version}/users/{id}"}`}
	for _, path := range []string{"/api/orgs/{org}/tickets/{id}", "/api/orgs/acme/tickets/{id}"} {
		if r := routeOf(t, tr, path, facts...); r.Sent["GET"] != 1 || r.Sent["PATCH"] != 1 || strings.Join(r.Missing(), " ") != "DELETE" {
			t.Errorf("%s: %+v", path, r)
		}
	}
	if r := routeOf(t, tr, "/api/orgs/{org}", facts...); r.Sent["GET"] != 1 || strings.Join(r.Missing(), " ") != "PATCH" {
		t.Errorf("%+v", r)
	}
	rs, _ := tr.TaskRoutes(context.Background(), 7, facts)
	if len(rs) != 5 {
		t.Errorf("routes: %+v", rs)
	}
}

func TestTaskRoutesPathsAndLimits(t *testing.T) {
	for _, c := range []struct {
		pattern, path string
		last, want    bool
	}{
		{"/users/{id}", "/users/{id}", false, true},
		{"/users/{id}", "/users/me", false, false},
		{"/users/{id}", "/users/me", true, true},
		{"/orgs/{id}/users", "/orgs/acme/users", false, true},
		{"/orgs/acme/users", "/orgs/other/users", true, false},
		{"/api/*", "/api/a/b", false, true},
		{"/api/x", "/api/x/y", true, false},
	} {
		if got := pathFits(c.pattern, c.path, c.last); got != c.want {
			t.Errorf("pathFits(%q, %q, %v) = %v", c.pattern, c.path, c.last, got)
		}
	}
	for in, want := range map[string]string{"": "/", "/a/12/": "/a/{id}", "/a/:id?x=1": "/a/{id}", "/a/%7Bid%7D": "/a/{id}", "/a/<id>/b": "/a/{id}/b"} {
		if got := routePath(in); got != want {
			t.Errorf("routePath(%q) = %q, want %q", in, got, want)
		}
	}
	var none *Traffic
	if rs, err := none.TaskRoutes(context.Background(), 7, nil); err != nil || rs != nil {
		t.Fatal("no recorder, no routes")
	}
}

// A wordlist run leaves thousands of paths; the planner and every record_coverage
// call read them.
func TestTaskRoutesManyPaths(t *testing.T) {
	l := &routeLog{routes: map[routeKey]*Route{}, known: map[knownMethod]bool{}, who: newIdentities()}
	for i := range 6000 {
		k := routeKey{"app.example.com", fmt.Sprintf("/api/a%d/list%d", i%50, i)}
		l.routes[k] = &Route{Host: k.host, Path: k.path, Sent: map[string]int{"GET": 1}, who: map[string]bool{}}
	}
	for i := range routeKnownMax {
		l.learn(knownMethod{host: "app.example.com", path: fmt.Sprintf("/api/{id}/item%d", i), method: "PUT", partial: i%2 == 0})
	}
	start := time.Now()
	rs := l.result(nil)
	if d := time.Since(start); d > 2*time.Second || len(rs) != 7000 {
		t.Errorf("%d routes in %s", len(rs), d)
	}
}
