package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

type fakeMgr struct {
	list        []TenantInfo
	prov, susp  []string
	res, deprov []string
	purged      bool
}

func (f *fakeMgr) List() ([]TenantInfo, error) { return f.list, nil }
func (f *fakeMgr) Provision(sub, email string) (string, error) {
	f.prov = append(f.prov, sub+"|"+email)
	return "URL: https://" + sub + "\nLogin: admin / secretpw", nil
}
func (f *fakeMgr) Suspend(sub string) error { f.susp = append(f.susp, sub); return nil }
func (f *fakeMgr) Resume(sub string) error  { f.res = append(f.res, sub); return nil }
func (f *fakeMgr) Deprovision(sub string, purge bool) error {
	f.deprov = append(f.deprov, sub)
	f.purged = purge
	return nil
}
func (f *fakeMgr) ContainerState(string) string { return "running" }

type fakeAPI struct {
	created []string
	roles   map[int64]string
	deleted []int64
}

func (f *fakeAPI) Health(string) bool { return true }
func (f *fakeAPI) ListUsers(string) ([]TenantUser, error) {
	return []TenantUser{{ID: 1, Username: "admin", Role: "admin"}}, nil
}
func (f *fakeAPI) CreateUser(_, u, _, r string) error {
	f.created = append(f.created, u+":"+r)
	return nil
}
func (f *fakeAPI) SetRole(_ string, id int64, r string) error {
	if f.roles == nil {
		f.roles = map[int64]string{}
	}
	f.roles[id] = r
	return nil
}
func (f *fakeAPI) SetDisabled(string, int64, bool) error     { return nil }
func (f *fakeAPI) ResetPassword(string, int64, string) error { return nil }
func (f *fakeAPI) DeleteUser(_ string, id int64) error       { f.deleted = append(f.deleted, id); return nil }

func testServer(t *testing.T) (*httptest.Server, *fakeMgr, *fakeAPI, *http.Client) {
	t.Helper()
	mgr := &fakeMgr{list: []TenantInfo{{Subdomain: "amir", Email: "a@x.com", Status: "active"}}}
	api := &fakeAPI{}
	auth := NewAuth("op-pw", "sekret", time.Hour)
	srv := NewServer(auth, mgr, api, "autoar.app", false)
	ts := httptest.NewServer(srv.Routes())
	t.Cleanup(ts.Close)
	jar, _ := cookiejar.New(nil)
	return ts, mgr, api, &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func login(t *testing.T, ts *httptest.Server, c *http.Client, pw string) {
	t.Helper()
	r, err := c.PostForm(ts.URL+"/login", url.Values{"password": {pw}})
	if err != nil {
		t.Fatal(err)
	}
	r.Body.Close()
}

func TestAuthGate(t *testing.T) {
	ts, _, _, c := testServer(t)
	// Unauthenticated: page redirects to /login, API is 401.
	r, _ := c.Get(ts.URL + "/")
	if r.StatusCode != http.StatusSeeOther || !strings.Contains(r.Header.Get("Location"), "/login") {
		t.Fatalf("dashboard without auth = %d loc=%s", r.StatusCode, r.Header.Get("Location"))
	}
	r.Body.Close()
	r, _ = c.Post(ts.URL+"/api/tenants", "application/json", strings.NewReader(`{}`))
	if r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("api without auth = %d", r.StatusCode)
	}
	r.Body.Close()
	// Wrong then right password.
	login(t, ts, c, "nope")
	r, _ = c.Get(ts.URL + "/")
	if r.StatusCode != http.StatusSeeOther {
		t.Fatal("bad password should not authenticate")
	}
	r.Body.Close()
	login(t, ts, c, "op-pw")
	r, _ = c.Get(ts.URL + "/")
	if r.StatusCode != 200 {
		t.Fatalf("dashboard after login = %d", r.StatusCode)
	}
	r.Body.Close()
}

func TestProvisionAndLifecycle(t *testing.T) {
	ts, mgr, _, c := testServer(t)
	login(t, ts, c, "op-pw")

	// Invalid input rejected before shelling out.
	r, _ := c.Post(ts.URL+"/api/tenants", "application/json", strings.NewReader(`{"sub":"Bad!","email":"a@x.com"}`))
	if r.StatusCode != 400 {
		t.Fatalf("invalid sub = %d", r.StatusCode)
	}
	r.Body.Close()
	if len(mgr.prov) != 0 {
		t.Fatal("invalid input must not provision")
	}

	// Valid provision.
	r, _ = c.Post(ts.URL+"/api/tenants", "application/json", strings.NewReader(`{"sub":"sara","email":"s@x.com"}`))
	var pr struct{ Output string }
	json.NewDecoder(r.Body).Decode(&pr)
	r.Body.Close()
	if r.StatusCode != 200 || !strings.Contains(pr.Output, "sara") || fmt.Sprint(mgr.prov) != "[sara|s@x.com]" {
		t.Fatalf("provision: status=%d out=%q prov=%v", r.StatusCode, pr.Output, mgr.prov)
	}

	// suspend / resume / deprovision(purge).
	c.Post(ts.URL+"/api/tenants/amir/suspend", "", nil)
	c.Post(ts.URL+"/api/tenants/amir/resume", "", nil)
	c.Post(ts.URL+"/api/tenants/amir/deprovision", "application/json", strings.NewReader(`{"purge":true}`))
	if fmt.Sprint(mgr.susp) != "[amir]" || fmt.Sprint(mgr.res) != "[amir]" || fmt.Sprint(mgr.deprov) != "[amir]" || !mgr.purged {
		t.Fatalf("lifecycle: susp=%v res=%v deprov=%v purge=%v", mgr.susp, mgr.res, mgr.deprov, mgr.purged)
	}
}

func TestUserManagement(t *testing.T) {
	ts, _, api, c := testServer(t)
	login(t, ts, c, "op-pw")

	c.Post(ts.URL+"/api/tenants/amir/users", "application/json", strings.NewReader(`{"username":"pat","password":"pw123456","role":"member"}`))
	if fmt.Sprint(api.created) != "[pat:member]" {
		t.Fatalf("create user: %v", api.created)
	}
	c.Post(ts.URL+"/api/tenants/amir/users/1", "application/json", strings.NewReader(`{"role":"admin"}`))
	if api.roles[1] != "admin" {
		t.Fatalf("set role: %v", api.roles)
	}
	c.Post(ts.URL+"/api/tenants/amir/users/1/delete", "", nil)
	if fmt.Sprint(api.deleted) != "[1]" {
		t.Fatalf("delete: %v", api.deleted)
	}
	// A GET of the users list proxies through.
	r, _ := c.Get(ts.URL + "/api/tenants/amir/users")
	var lr struct{ Users []TenantUser }
	json.NewDecoder(r.Body).Decode(&lr)
	r.Body.Close()
	if len(lr.Users) != 1 || lr.Users[0].Username != "admin" {
		t.Fatalf("list users: %+v", lr.Users)
	}
}

// Exercises the real HTTPTenantAPI (login + token reuse + user calls) against a
// fake AutoAR, via an injected env resolver.
func TestHTTPTenantAPIAgainstFakeAutoAR(t *testing.T) {
	var logins int
	created := ""
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/health":
			w.WriteHeader(200)
		case r.URL.Path == "/api/auth/login":
			logins++
			json.NewEncoder(w).Encode(map[string]any{"token": "tok123", "expires_in": 3600, "role": "admin"})
		case r.URL.Path == "/api/users" && r.Method == "GET":
			if r.Header.Get("Authorization") != "Bearer tok123" {
				w.WriteHeader(401)
				return
			}
			json.NewEncoder(w).Encode(map[string]any{"users": []TenantUser{{ID: 1, Username: "admin", Role: "admin"}}})
		case r.URL.Path == "/api/users" && r.Method == "POST":
			var b map[string]string
			json.NewDecoder(r.Body).Decode(&b)
			created = b["username"] + ":" + b["role"]
			w.WriteHeader(201)
		default:
			w.WriteHeader(404)
		}
	}))
	defer fake.Close()

	resolver := func(sub string) (string, string, string, error) { return "admin", "pw", fake.URL, nil }
	api := NewHTTPTenantAPI(resolver)

	if !api.Health("amir") {
		t.Fatal("health should be true against the fake")
	}
	users, err := api.ListUsers("amir")
	if err != nil || len(users) != 1 || users[0].Username != "admin" {
		t.Fatalf("list users: %v err=%v", users, err)
	}
	if err := api.CreateUser("amir", "pat", "pw12345678", "member"); err != nil || created != "pat:member" {
		t.Fatalf("create: %q err=%v", created, err)
	}
	// Second call reuses the cached token — only one login total.
	api.ListUsers("amir")
	if logins != 1 {
		t.Fatalf("token not cached: %d logins", logins)
	}
}
