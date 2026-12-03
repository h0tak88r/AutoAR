package main

import (
	"encoding/json"
	"html/template"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
)

type Server struct {
	auth    *Auth
	tm      TenantManager
	api     AutoARAPI
	baseDom string
	secure  bool // set Secure on cookies (behind HTTPS)
	tmpl    *template.Template
}

func NewServer(auth *Auth, tm TenantManager, api AutoARAPI, baseDom string, secure bool) *Server {
	return &Server{auth: auth, tm: tm, api: api, baseDom: baseDom, secure: secure,
		tmpl: template.Must(template.New("t").Parse(pageTmpl))}
}

var subRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,28}[a-z0-9])?$`)
var emailRe = regexp.MustCompile(`^[^@\s]+@[^@\s]+\.[^@\s]+$`)

func (s *Server) Routes() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "ok") })
	mux.HandleFunc("GET /login", s.loginPage)
	mux.HandleFunc("POST /login", s.doLogin)
	mux.HandleFunc("POST /logout", s.doLogout)

	mux.HandleFunc("GET /{$}", s.auth.Require(s.dashboard))
	mux.HandleFunc("GET /tenant/{sub}", s.auth.Require(s.tenantPage))

	mux.HandleFunc("POST /api/tenants", s.auth.Require(s.provision))
	mux.HandleFunc("POST /api/tenants/{sub}/suspend", s.auth.Require(s.tenantAction("suspend")))
	mux.HandleFunc("POST /api/tenants/{sub}/resume", s.auth.Require(s.tenantAction("resume")))
	mux.HandleFunc("POST /api/tenants/{sub}/deprovision", s.auth.Require(s.deprovision))

	mux.HandleFunc("GET /api/tenants/{sub}/users", s.auth.Require(s.listUsers))
	mux.HandleFunc("POST /api/tenants/{sub}/users", s.auth.Require(s.createUser))
	mux.HandleFunc("POST /api/tenants/{sub}/users/{id}", s.auth.Require(s.updateUser))
	mux.HandleFunc("POST /api/tenants/{sub}/users/{id}/delete", s.auth.Require(s.deleteUser))
	return mux
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}
func fail(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

func (s *Server) loginPage(w http.ResponseWriter, r *http.Request) {
	if s.auth.LoggedIn(r) {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	s.render(w, "login", map[string]any{"Err": r.URL.Query().Get("e") != ""})
}

func (s *Server) doLogin(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	if s.auth.Login(w, r.FormValue("password"), s.secure) {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/login?e=1", http.StatusSeeOther)
}

func (s *Server) doLogout(w http.ResponseWriter, r *http.Request) {
	s.auth.Logout(w)
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

type tenantRow struct {
	TenantInfo
	State  string
	Health bool
}

func (s *Server) dashboard(w http.ResponseWriter, r *http.Request) {
	list, err := s.tm.List()
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	rows := make([]tenantRow, 0, len(list))
	for _, t := range list {
		row := tenantRow{TenantInfo: t, State: s.tm.ContainerState(t.Subdomain)}
		if t.Status == "active" {
			row.Health = s.api.Health(t.Subdomain)
		}
		rows = append(rows, row)
	}
	s.render(w, "dashboard", map[string]any{"Tenants": rows, "BaseDom": s.baseDom})
}

func (s *Server) tenantPage(w http.ResponseWriter, r *http.Request) {
	sub := r.PathValue("sub")
	if !subRe.MatchString(sub) {
		http.Error(w, "bad subdomain", 400)
		return
	}
	var info *TenantInfo
	if list, _ := s.tm.List(); list != nil {
		for i := range list {
			if list[i].Subdomain == sub {
				info = &list[i]
			}
		}
	}
	if info == nil {
		http.Error(w, "no such tenant", 404)
		return
	}
	data := map[string]any{"Sub": sub, "Info": info, "BaseDom": s.baseDom, "State": s.tm.ContainerState(sub)}
	if info.Status == "active" {
		if users, err := s.api.ListUsers(sub); err != nil {
			data["UsersErr"] = err.Error()
		} else {
			data["Users"] = users
		}
	} else {
		data["UsersErr"] = "instance is " + info.Status + " — start it to manage users"
	}
	s.render(w, "tenant", data)
}

// ── Tenant lifecycle ──────────────────────────────────────────────────────────

func (s *Server) provision(w http.ResponseWriter, r *http.Request) {
	var b struct{ Sub, Email string }
	if err := readJSON(r, &b); err != nil {
		fail(w, 400, "bad json")
		return
	}
	b.Sub = strings.ToLower(strings.TrimSpace(b.Sub))
	b.Email = strings.TrimSpace(b.Email)
	if !subRe.MatchString(b.Sub) || !emailRe.MatchString(b.Email) {
		fail(w, 400, "invalid subdomain or email")
		return
	}
	out, err := s.tm.Provision(b.Sub, b.Email)
	if err != nil {
		fail(w, 500, strings.TrimSpace(out+"\n"+err.Error()))
		return
	}
	writeJSON(w, 200, map[string]string{"output": out})
}

func (s *Server) tenantAction(action string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		sub := r.PathValue("sub")
		if !subRe.MatchString(sub) {
			fail(w, 400, "bad subdomain")
			return
		}
		var err error
		if action == "suspend" {
			err = s.tm.Suspend(sub)
		} else {
			err = s.tm.Resume(sub)
		}
		if err != nil {
			fail(w, 500, err.Error())
			return
		}
		writeJSON(w, 200, map[string]string{"status": "ok"})
	}
}

func (s *Server) deprovision(w http.ResponseWriter, r *http.Request) {
	sub := r.PathValue("sub")
	if !subRe.MatchString(sub) {
		fail(w, 400, "bad subdomain")
		return
	}
	var b struct{ Purge bool }
	_ = readJSON(r, &b)
	if err := s.tm.Deprovision(sub, b.Purge); err != nil {
		fail(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]string{"status": "ok"})
}

// ── Users (proxied to the tenant's AutoAR) ───────────────────────────────────

func (s *Server) listUsers(w http.ResponseWriter, r *http.Request) {
	sub := r.PathValue("sub")
	users, err := s.api.ListUsers(sub)
	if err != nil {
		fail(w, 502, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"users": users})
}

func (s *Server) createUser(w http.ResponseWriter, r *http.Request) {
	sub := r.PathValue("sub")
	var b struct{ Username, Password, Role string }
	if err := readJSON(r, &b); err != nil {
		fail(w, 400, "bad json")
		return
	}
	if b.Role != "admin" && b.Role != "member" {
		b.Role = "member"
	}
	if strings.TrimSpace(b.Username) == "" || b.Password == "" {
		fail(w, 400, "username and password required")
		return
	}
	if err := s.api.CreateUser(sub, b.Username, b.Password, b.Role); err != nil {
		fail(w, 502, err.Error())
		return
	}
	writeJSON(w, 200, map[string]string{"status": "ok"})
}

func (s *Server) updateUser(w http.ResponseWriter, r *http.Request) {
	sub := r.PathValue("sub")
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		fail(w, 400, "bad id")
		return
	}
	var b struct {
		Role     *string `json:"role"`
		Disabled *bool   `json:"disabled"`
		Password *string `json:"password"`
	}
	if err := readJSON(r, &b); err != nil {
		fail(w, 400, "bad json")
		return
	}
	switch {
	case b.Role != nil:
		err = s.api.SetRole(sub, id, *b.Role)
	case b.Disabled != nil:
		err = s.api.SetDisabled(sub, id, *b.Disabled)
	case b.Password != nil:
		err = s.api.ResetPassword(sub, id, *b.Password)
	default:
		fail(w, 400, "nothing to update")
		return
	}
	if err != nil {
		fail(w, 502, err.Error())
		return
	}
	writeJSON(w, 200, map[string]string{"status": "ok"})
}

func (s *Server) deleteUser(w http.ResponseWriter, r *http.Request) {
	sub := r.PathValue("sub")
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		fail(w, 400, "bad id")
		return
	}
	if err := s.api.DeleteUser(sub, id); err != nil {
		fail(w, 502, err.Error())
		return
	}
	writeJSON(w, 200, map[string]string{"status": "ok"})
}

func readJSON(r *http.Request, v any) error {
	return json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(v)
}

func (s *Server) render(w http.ResponseWriter, name string, data any) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := s.tmpl.ExecuteTemplate(w, name, data); err != nil {
		http.Error(w, err.Error(), 500)
	}
}
