package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// TenantUser is a user inside one tenant's AutoAR (mirrors its /api/users shape).
type TenantUser struct {
	ID          int64      `json:"id"`
	Username    string     `json:"username"`
	Role        string     `json:"role"`
	Disabled    bool       `json:"disabled"`
	LastLoginAt *time.Time `json:"last_login_at,omitempty"`
}

// AutoARAPI manages users inside a tenant's AutoAR over its HTTP API.
type AutoARAPI interface {
	Health(sub string) bool
	ListUsers(sub string) ([]TenantUser, error)
	CreateUser(sub, username, password, role string) error
	SetRole(sub string, id int64, role string) error
	SetDisabled(sub string, id int64, disabled bool) error
	ResetPassword(sub string, id int64, password string) error
	DeleteUser(sub string, id int64) error
}

// EnvResolver returns a tenant's admin credentials and API base URL (read from
// its tenantctl env file). Injected so tests can point at a fake AutoAR.
type EnvResolver func(sub string) (user, pass, baseURL string, err error)

// NewFileEnvResolver reads a tenant's admin credentials from
// $cloudDir/tenants.d/<sub>.env and its published host port from the registry
// ($cloudDir/tenants.tsv), and targets it at http://127.0.0.1:<port>. The panel
// runs on the host (so it can drive tenantctl + the host Caddy), so it reaches
// each instance by its localhost port rather than a container name.
func NewFileEnvResolver(cloudDir string) EnvResolver {
	return func(sub string) (string, string, string, error) {
		kv, err := parseEnvFile(filepath.Join(cloudDir, "tenants.d", sub+".env"))
		if err != nil {
			return "", "", "", err
		}
		u, p := kv["DASHBOARD_USER"], kv["DASHBOARD_PASSWORD"]
		if u == "" || p == "" {
			return "", "", "", fmt.Errorf("no admin credentials in env file for %q", sub)
		}
		port, err := tenantPort(cloudDir, sub)
		if err != nil {
			return "", "", "", err
		}
		return u, p, "http://127.0.0.1:" + port, nil
	}
}

// tenantPort looks up a tenant's published host port (column 4) in the registry.
func tenantPort(cloudDir, sub string) (string, error) {
	f, err := os.Open(filepath.Join(cloudDir, "tenants.tsv"))
	if err != nil {
		return "", err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		c := strings.Split(sc.Text(), "\t")
		if len(c) >= 4 && c[0] == sub {
			return c[3], nil
		}
	}
	return "", fmt.Errorf("no port for tenant %q in registry", sub)
}

func parseEnvFile(path string) (map[string]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	kv := map[string]string{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if ok {
			kv[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	return kv, sc.Err()
}

type cachedTok struct {
	token   string
	expires time.Time
}

// HTTPTenantAPI talks to each tenant's AutoAR, logging in with its admin creds
// and caching the short-lived token per tenant.
type HTTPTenantAPI struct {
	resolve EnvResolver
	client  *http.Client
	mu      sync.Mutex
	tokens  map[string]cachedTok
}

func NewHTTPTenantAPI(resolve EnvResolver) *HTTPTenantAPI {
	return &HTTPTenantAPI{resolve: resolve, client: &http.Client{Timeout: 15 * time.Second}, tokens: map[string]cachedTok{}}
}

func (a *HTTPTenantAPI) baseURL(sub string) (string, error) {
	_, _, base, err := a.resolve(sub)
	return base, err
}

func (a *HTTPTenantAPI) token(sub string) (string, string, error) {
	user, pass, base, err := a.resolve(sub)
	if err != nil {
		return "", "", err
	}
	a.mu.Lock()
	if t, ok := a.tokens[sub]; ok && time.Now().Before(t.expires) {
		a.mu.Unlock()
		return t.token, base, nil
	}
	a.mu.Unlock()

	body, _ := json.Marshal(map[string]string{"username": user, "password": pass})
	resp, err := a.client.Post(base+"/api/auth/login", "application/json", bytes.NewReader(body))
	if err != nil {
		return "", "", err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
	if resp.StatusCode != 200 {
		return "", "", fmt.Errorf("login to %s failed: %s", sub, strings.TrimSpace(string(raw)))
	}
	var lr struct {
		Token     string `json:"token"`
		ExpiresIn int    `json:"expires_in"`
	}
	if err := json.Unmarshal(raw, &lr); err != nil || lr.Token == "" {
		return "", "", fmt.Errorf("login to %s: bad response", sub)
	}
	ttl := lr.ExpiresIn
	if ttl <= 0 {
		ttl = 3600
	}
	a.mu.Lock()
	a.tokens[sub] = cachedTok{token: lr.Token, expires: time.Now().Add(time.Duration(ttl-60) * time.Second)}
	a.mu.Unlock()
	return lr.Token, base, nil
}

// do sends an authenticated request to a tenant and returns the body on 2xx.
func (a *HTTPTenantAPI) do(sub, method, path string, payload any) ([]byte, error) {
	tok, base, err := a.token(sub)
	if err != nil {
		return nil, err
	}
	var rdr io.Reader
	if payload != nil {
		b, _ := json.Marshal(payload)
		rdr = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, base+path, rdr)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := a.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("%s %s → %d: %s", method, path, resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	return raw, nil
}

func (a *HTTPTenantAPI) Health(sub string) bool {
	base, err := a.baseURL(sub)
	if err != nil {
		return false
	}
	resp, err := a.client.Get(base + "/health")
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	return resp.StatusCode == 200
}

func (a *HTTPTenantAPI) ListUsers(sub string) ([]TenantUser, error) {
	raw, err := a.do(sub, "GET", "/api/users", nil)
	if err != nil {
		return nil, err
	}
	var r struct {
		Users []TenantUser `json:"users"`
	}
	if err := json.Unmarshal(raw, &r); err != nil {
		return nil, err
	}
	return r.Users, nil
}

func (a *HTTPTenantAPI) CreateUser(sub, username, password, role string) error {
	_, err := a.do(sub, "POST", "/api/users", map[string]string{"username": username, "password": password, "role": role})
	return err
}

func (a *HTTPTenantAPI) SetRole(sub string, id int64, role string) error {
	_, err := a.do(sub, "PUT", "/api/users/"+strconv.FormatInt(id, 10), map[string]any{"role": role})
	return err
}

func (a *HTTPTenantAPI) SetDisabled(sub string, id int64, disabled bool) error {
	_, err := a.do(sub, "PUT", "/api/users/"+strconv.FormatInt(id, 10), map[string]any{"disabled": disabled})
	return err
}

func (a *HTTPTenantAPI) ResetPassword(sub string, id int64, password string) error {
	_, err := a.do(sub, "PUT", "/api/users/"+strconv.FormatInt(id, 10), map[string]any{"password": password})
	return err
}

func (a *HTTPTenantAPI) DeleteUser(sub string, id int64) error {
	_, err := a.do(sub, "DELETE", "/api/users/"+strconv.FormatInt(id, 10), nil)
	return err
}
