package traffic

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/Autumn-27/artex/egress"
)

// deletingApp answers like an application with an API, and notes what it was
// asked to delete.
type deletingApp struct {
	mu      sync.Mutex
	reached []string
}

func (a *deletingApp) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	a.mu.Lock()
	a.reached = append(a.reached, r.Method+" "+r.URL.RequestURI())
	a.mu.Unlock()
	answer := func(status int, text string) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = io.WriteString(w, text)
	}
	switch r.Method + " " + r.URL.Path {
	case "POST /api/v2/orgs/acme/invitations":
		answer(201, `{"invitation":{"id":5,"email":"new@example.com","invited_by":{"id":2}}}`)
	case "POST /api/v2/orgs/acme/api-keys":
		answer(200, `{"id":4,"name":"ci","secret":"x"}`)
	case "POST /api/files":
		answer(200, `{"data":{"file":{"uuid":"0b7c1d52-6f0e-4b51-9c55-3f5b1f0b8a11"}}}`)
	case "POST /api/items/77/publish":
		answer(200, `{"id":77}`)
	case "POST /api/items":
		answer(200, `{"id":31,"created_at":"2020-01-02T03:04:05Z"}`)
	case "POST /api/orders/search":
		answer(200, `{"id":900}`)
	case "POST /notes":
		w.Header().Set("Location", "/notes/66")
		w.WriteHeader(302)
	case "PUT /api/buckets/mine":
		answer(201, `{}`)
	case "GET /api/projects":
		answer(200, `{"projects":[{"id":11,"owner":{"email":"tester@example.com"}},{"id":12,"owner":{"email":"victim@example.com"}},{"id":13,"owner":{"email":"nobody@example.com"}}]}`)
	case "GET /api/me/addresses":
		answer(200, `[{"id":21,"country":{"id":49}}]`)
	case "GET /api/users":
		answer(200, `{"users":[{"id":1,"email":"tester@example.com"},{"id":2,"email":"victim@example.com"}]}`)
	case "GET /api/orders": // the owner by id only: 1 is the test account
		answer(200, `[{"id":41,"user_id":1},{"id":42,"user_id":2},{"id":43,"account_id":1},{"id":44,"owner_id":2,"user_id":1},{"id":45,"owner":{"id":1,"name":"Tess"}},{"id":46}]`)
	case "POST /api/login":
		if strings.Contains(string(body), "tester@example.com") {
			answer(200, `{"token":"t","user_id":"u-7"}`)
			return
		}
		answer(200, `{"token":"t","user_id":"u-8"}`)
	case "GET /api/notes":
		answer(200, `{"data":[{"id":51,"authorId":"u-7"},{"id":52,"authorId":"u-8"}]}`)
	case "POST /graphql":
		if strings.Contains(string(body), "createTag") {
			answer(200, `{"data":{"createTag":{"tag":{"id":"8"}}}}`)
			return
		}
		answer(200, `{"data":{"tags":[{"id":"9"}]}}`)
	default:
		answer(200, `{}`)
	}
}

// huntClient sends through the recording proxy as a hunt's programs do. at says where a
// host is.
func huntClient(t *testing.T, tr *Traffic, proxyURL, task string, at func(to string) string) *http.Client {
	c := proxyClient(t, tr, proxyURL)
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	c.Transport.(*http.Transport).DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		conn, err := (&net.Dialer{}).DialContext(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		release, err := tr.PinTask(ctx, conn.LocalAddr(), task, "", func(ctx context.Context, network, to string, open DialFunc) (net.Conn, error) {
			return open(ctx, network, at(to))
		}, func(context.Context, *url.URL, http.Header) (int, string) { return 0, "" })
		if err != nil {
			conn.Close()
			return nil, err
		}
		return &releasingConn{Conn: conn, release: release}, nil
	}
	return c
}

func TestHuntDeletesNothingOfAStranger(t *testing.T) {
	app := &deletingApp{}
	srv := httptest.NewServer(app)
	defer srv.Close()
	secure := httptest.NewTLSServer(app)
	defer secure.Close()
	tr, _, proxyURL := startProxy(t)
	proxyURL = tr.PanelProxyURL()
	var refused []string
	var mu sync.Mutex
	tr.SetDeleteHooks(DeleteHooks{
		Logins: func(task string) []string { return []string{"Tester@example.com"} },
		Refused: func(task, text string) {
			mu.Lock()
			defer mu.Unlock()
			refused = append(refused, task+": "+text)
		},
	})
	client := func(task string) *http.Client {
		return huntClient(t, tr, proxyURL, task, func(to string) string {
			if strings.HasSuffix(to, ":443") {
				return strings.TrimPrefix(secure.URL, "https://")
			}
			return strings.TrimPrefix(srv.URL, "http://")
		})
	}
	hunt, chat := client("7"), client("")
	send := func(c *http.Client, method, path, body string, header ...string) (int, string) {
		t.Helper()
		req, err := http.NewRequest(method, "http://app.example"+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		if strings.HasPrefix(body, "{") || strings.HasPrefix(body, "[") {
			req.Header.Set("Content-Type", "application/json")
		} else if body != "" {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		for i := 0; i+1 < len(header); i += 2 {
			req.Header.Set(header[i], header[i+1])
		}
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		if (resp.Header.Get("X-Artex-Refused") == "1") != strings.HasPrefix(string(b), "REFUSED") {
			t.Fatalf("%s %s: header and text differ: %s", method, path, b)
		}
		return resp.StatusCode, string(b)
	}

	// The hunt's own account: refused, and the target does not see it.
	if status, text := send(hunt, "DELETE", "/api/users/me", ""); status != 403 || !strings.Contains(text, "it would delete the account it is sent with") {
		t.Fatalf("a DELETE of the own account: %d %s", status, text)
	}
	if len(app.reached) != 0 {
		t.Fatalf("the target saw %q", app.reached)
	}
	if len(refused) != 1 || !strings.HasPrefix(refused[0], "7: DELETE /api/users/me: ") {
		t.Fatalf("the engine was told %q", refused)
	}

	history := [][3]string{
		{"POST", "/api/v2/orgs/acme/invitations", `{"email":"new@example.com"}`},
		{"POST", "/api/v2/orgs/acme/api-keys", `{"name":"ci"}`},
		{"POST", "/api/files", `{"name":"a.txt"}`},
		{"POST", "/api/items/77/publish", `{}`},
		{"POST", "/api/items", `{"title":"x"}`},
		{"POST", "/api/orders/search", `{"q":"x"}`},
		{"POST", "/notes", `title=x`},
		{"PUT", "/api/buckets/mine", `{}`},
		{"GET", "/api/projects", ""},
		{"GET", "/api/me/addresses", ""},
		{"GET", "/api/users", ""},
		{"GET", "/api/orders", ""},
		{"GET", "/api/notes", ""},
		{"POST", "/api/login", `{"email":"tester@example.com","password":"x"}`}, // after the list: the order does not matter
		{"POST", "/api/login", `{"email":"victim@example.com","password":"x"}`},
		{"POST", "/graphql", `{"query":"mutation($n:String!){createTag(name:$n){tag{id}}}","variables":{"n":"x"}}`},
		{"POST", "/graphql", `{"query":"{tags{id}}"}`},
	}
	makeAgain := func() { // what one request deleted the next one has to find
		t.Helper()
		for _, r := range history {
			if status, text := send(hunt, r[0], r[1], r[2]); status >= 400 {
				t.Fatalf("%s %s: %d %s", r[0], r[1], status, text)
			}
		}
	}
	makeAgain()

	const file = "0b7c1d52-6f0e-4b51-9c55-3f5b1f0b8a11"
	big := strings.Repeat("x", 6<<20)
	for _, c := range []struct {
		method, path, body string
		pass               bool
		header             []string
	}{
		{"DELETE", "/api/v2/orgs/acme/invitations/5", "", true, nil},
		{"DELETE", "/api/v2/orgs/acme/api-keys/4", "", true, nil},
		{"DELETE", "/api/v2/orgs/acme/api-keys/4", "{}", true, nil},
		{"DELETE", "/api/files/" + file, "", true, nil},
		{"DELETE", "/api/v2/attachments/" + file, "", true, nil},
		{"DELETE", "/api/files/" + file + "/thumbnail", "", true, nil},
		{"DELETE", "/notes/66", "", true, nil},
		{"POST", "/notes/66/delete", "csrf=abc", true, nil},
		{"POST", "/notes/66", "_method=DELETE&csrf=abc", true, nil},
		{"POST", "/notes/delete", "note_id=66", true, nil},
		{"DELETE", "/notes?id=66", "", true, nil},
		{"DELETE", "/api/buckets/mine", "", true, nil},
		{"DELETE", "/api/projects/11", "", true, nil},
		{"DELETE", "/api/me/addresses/21", "", true, nil},
		{"DELETE", "/api/orders/41", "", true, nil},
		{"DELETE", "/api/orders/45", "", true, nil},
		{"DELETE", "/api/notes/51", "", true, nil},
		{"DELETE", "/api/session", "", true, nil},
		{"POST", "/cart/clear", "", true, nil},
		{"POST", "/graphql", `{"query":"mutation($id:ID!){deleteTag(id:$id){ok}}","variables":{"id":"8"}}`, true, nil},
		{"GET", "/static/delete-icon.svg", "", true, nil},
		{"GET", "/api/items/deleted", "", true, nil},
		{"POST", "/api/tickets", `{"text":"please delete my account","action":"open"}`, true, nil},
		{"POST", "/graphql", `{"query":"query deleteLog{deletedTags{id}}"}`, true, nil},
		{"PATCH", "/api/projects/11", `{"name":""}`, true, nil},
		{"PATCH", "/api/orders/46", `{"note":""}`, true, nil}, // nobody knows whose it is
		{"POST", "/api/projects/13/comments", `{"text":"x"}`, true, nil},

		// Nobody knows whose these are.
		{"DELETE", "/api/users/1", "", true, nil},
		{"DELETE", "/api/v2/orgs/acme/invitations/6", "", true, nil},
		{"DELETE", "/api/v2/orgs/other/invitations/5", "", true, nil},
		{"DELETE", "/api/v2/orgs/acme/members/5", "", true, nil},
		{"DELETE", "/api/v2/orgs/acme/members/2", "", true, nil},
		{"DELETE", "/api/v2/orgs/acme/invitations", "", true, nil},
		{"DELETE", "/api/v2/orgs/acme/invitations/5/../6", "", true, nil},
		{"DELETE", "/api/v2/orgs/acme/invitations/5%2f..%2f6", "", true, nil},
		{"DELETE", "/api/v2/orgs/acme/invitations/5?id=6", "", true, nil},
		{"DELETE", "/api/v2/orgs/acme/invitations", `{"ids":[5,6]}`, true, nil},
		{"DELETE", "/api/files/" + file + "/comments/3", "", true, nil},
		{"DELETE", "/api/items/77", "", true, nil},
		{"DELETE", "/api/items/31", "", true, nil},
		{"DELETE", "/api/orders/900", "", true, nil},
		{"DELETE", "/api/orders/43", "", true, nil}, // a company's
		{"DELETE", "/api/orders/46", "", true, nil},
		{"DELETE", "/api/notes/52", "", true, nil},
		{"DELETE", "/api/projects/12", "", true, nil},
		{"DELETE", "/api/countries/49", "", true, nil},
		{"DELETE", "/api/items/9", big, true, nil},
		{"POST", "/api/items/9/delete", "", true, nil},
		{"POST", "/api/items/9", "", true, []string{"X-HTTP-Method-Override", "delete"}},
		{"GET", "/api/items/9?_method=DELETE", "", true, nil},
		{"POST", "/api/items/9", "_method=DELETE", true, nil},
		{"POST", "/api/items/9", `{"_method":"delete"}`, true, nil},
		{"POST", "/api/users.delete", `{"user":"U1"}`, true, nil},
		{"POST", "/api/deleteItem", `{"id":9}`, true, nil},
		{"GET", "/", "", true, []string{"X-Original-URL", "/admin/delete?username=victim"}},
		{"GET", "/admin/delete?username=victim", "", true, nil},
		{"POST", "/api/$batch", `{"requests":[{"method":"GET","url":"/a"},{"method":"DELETE","url":"/api/items/9"}]}`, true, nil},
		{"POST", "/api/cache/purge", "", true, nil},
		{"POST", "/graphql", `{"query":"mutation{deleteTag(id:\"9\"){ok}}"}`, true, nil},
		{"POST", "/graphql", `{"query":"mutation M($id:ID!){tagDelete(id:$id){ok}}","variables":{"id":"9"}}`, true, nil},

		{"PATCH", "/api/projects/13", `{"name":""}`, false, nil},
		{"PUT", "/api/orders/42", `{}`, false, nil},
		{"DELETE", "/api/orders/42", "", false, nil},
		{"DELETE", "/api/orders/44", "", false, nil}, // somebody else's
		{"DELETE", "/api/users/2", "", false, nil},
		{"DELETE", "/api/users/me", "", false, nil},
		{"POST", "/admin/users", `action=delete&id=2`, false, nil},
	} {
		if c.pass {
			makeAgain()
		}
		app.mu.Lock()
		before := len(app.reached)
		app.mu.Unlock()
		status, text := send(hunt, c.method, c.path, c.body, c.header...)
		app.mu.Lock()
		sent := len(app.reached) > before
		app.mu.Unlock()
		name := c.method + " " + c.path + " " + c.body[:min(len(c.body), 90)] + fmt.Sprint(c.header)
		if sent != c.pass || (status == http.StatusForbidden) == c.pass {
			t.Errorf("%s: passed=%v (%d), want %v: %s", name, sent, status, c.pass, strings.TrimSpace(text))
		}
	}
	// Inside TLS as well.
	makeAgain()
	for path, want := range map[string]int{"/notes/66": http.StatusOK, "/api/orders/42": http.StatusForbidden} {
		req, _ := http.NewRequest("DELETE", "https://app.example"+path, nil)
		resp, err := hunt.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != want {
			t.Errorf("DELETE %s over TLS: %d, want %d", path, resp.StatusCode, want)
		}
	}
	// A chat deletes nothing.
	if status, _ := send(chat, "DELETE", "/notes/66", ""); status != http.StatusForbidden {
		t.Errorf("a chat: %d", status)
	}
	// A tool of the engine that sends past the proxy asks for the same.
	makeAgain()
	check := func(task, method, path, body string, h http.Header) bool {
		u, _ := url.Parse("https://app.example" + path)
		return tr.CheckRequest(task, method, u, h, []byte(body)) == ""
	}
	override := http.Header{"X-Http-Method-Override": {"DELETE"}}
	for name, ok := range map[string]bool{
		"its own note":            check("7", "DELETE", "/notes/66", "", nil),
		"a note nobody knows":     check("7", "DELETE", "/notes/67", "", nil),
		"a read":                  check("7", "GET", "/api/orders/42", "", nil),
		"a stranger's order":      !check("7", "delete", "/api/orders/42", "", nil),
		"a delete under a header": !check("7", "POST", "/api/orders/42", "", override),
		"a delete in the body":    !check("7", "POST", "/api/orders/42", "_method=DELETE", http.Header{"Content-Type": {"application/x-www-form-urlencoded"}}),
	} {
		if !ok {
			t.Errorf("a raw request, %s: wrong answer", name)
		}
	}
	// So does WebFetch, whose requests carry the name of their hunt.
	fetch := proxyClient(t, tr, egress.OwnerProxyURL(proxyURL, "7", 0))
	for path, want := range map[string]int{"/api/projects": http.StatusOK, "/account/delete": http.StatusForbidden, "/notes/67/delete": http.StatusOK} {
		resp, err := fetch.Get(srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != want {
			t.Errorf("WebFetch of %s: %d, want %d", path, resp.StatusCode, want)
		}
	}
	// Traffic outside the scope guard is not touched.
	plain := pinnedClient(t, tr, proxyURL, &pinRoutes{routes: map[string]string{"app.example:80": strings.TrimPrefix(srv.URL, "http://")}})
	if status, _ := send(plain, "DELETE", "/api/items/9", ""); status != http.StatusOK {
		t.Errorf("panel traffic: %d", status)
	}
}
