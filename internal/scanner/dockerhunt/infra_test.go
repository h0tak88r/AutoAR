package dockerhunt

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func probeServer(t *testing.T, routes map[string]func(http.ResponseWriter, *http.Request)) []InfraExposure {
	t.Helper()
	var methods []string
	mux := http.NewServeMux()
	for p, h := range routes {
		h := h
		mux.HandleFunc(p, func(w http.ResponseWriter, r *http.Request) {
			methods = append(methods, r.Method)
			h(w, r)
		})
	}
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		methods = append(methods, r.Method)
		http.NotFound(w, r)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	out := probeBase(context.Background(), &http.Client{Timeout: 5 * time.Second}, srv.URL)
	for _, m := range methods {
		if m != http.MethodGet {
			t.Fatalf("probe sent %s; probes must be read-only", m)
		}
	}
	return out
}

func kinds(list []InfraExposure) map[string]InfraExposure {
	m := map[string]InfraExposure{}
	for _, e := range list {
		m[e.Kind] = e
	}
	return m
}

func TestProbeOpenRegistryListsCatalog(t *testing.T) {
	got := kinds(probeServer(t, map[string]func(http.ResponseWriter, *http.Request){
		"/v2/": func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Docker-Distribution-Api-Version", "registry/2.0")
			w.Write([]byte("{}"))
		},
		"/v2/_catalog": func(w http.ResponseWriter, r *http.Request) {
			w.Write([]byte(`{"repositories":["internal/api","internal/worker"]}`))
		},
	}))
	e, ok := got["registry-open"]
	if !ok || e.Severity != "high" || len(e.Items) != 2 {
		t.Fatalf("open registry: %+v", got)
	}
}

func TestProbeAuthRegistryIsInventory(t *testing.T) {
	got := kinds(probeServer(t, map[string]func(http.ResponseWriter, *http.Request){
		"/v2/": func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Docker-Distribution-Api-Version", "registry/2.0")
			w.Header().Set("Www-Authenticate", `Basic realm="Registry"`)
			w.WriteHeader(http.StatusUnauthorized)
		},
	}))
	if e, ok := got["registry-auth"]; !ok || e.Actionable() {
		t.Fatalf("auth registry should be inventory: %+v", got)
	}
}

func TestProbeDockerEngineAPI(t *testing.T) {
	got := kinds(probeServer(t, map[string]func(http.ResponseWriter, *http.Request){
		"/version": func(w http.ResponseWriter, r *http.Request) {
			w.Write([]byte(`{"Version":"27.3.1","ApiVersion":"1.47","Os":"linux","KernelVersion":"6.8.0"}`))
		},
	}))
	if e, ok := got["docker-api-open"]; !ok || e.Severity != "critical" {
		t.Fatalf("engine API: %+v", got)
	}
	// A JSON /version that is not Docker's is ignored.
	got = kinds(probeServer(t, map[string]func(http.ResponseWriter, *http.Request){
		"/version": func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(`{"version":"1.2.3"}`)) },
	}))
	if _, ok := got["docker-api-open"]; ok {
		t.Fatal("non-Docker /version matched")
	}
}

func TestProbePortainerWithoutAdmin(t *testing.T) {
	got := kinds(probeServer(t, map[string]func(http.ResponseWriter, *http.Request){
		"/api/system/status": func(w http.ResponseWriter, r *http.Request) {
			w.Write([]byte(`{"Version":"2.21.0","InstanceID":"abc"}`))
		},
		"/api/users/admin/check": func(w http.ResponseWriter, r *http.Request) {
			http.Error(w, `{"message":"No administrator account found inside the database"}`, http.StatusNotFound)
		},
	}))
	if e, ok := got["portainer-no-admin"]; !ok || e.Severity != "high" {
		t.Fatalf("portainer: %+v", got)
	}
}

func TestProbeHarborPublicProjects(t *testing.T) {
	got := kinds(probeServer(t, map[string]func(http.ResponseWriter, *http.Request){
		"/api/v2.0/ping": func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(`"Pong"`)) },
		"/api/v2.0/systeminfo": func(w http.ResponseWriter, r *http.Request) {
			w.Write([]byte(`{"auth_mode":"db_auth","self_registration":true}`))
		},
		"/api/v2.0/projects": func(w http.ResponseWriter, r *http.Request) {
			w.Write([]byte(`[{"name":"library","repo_count":0},{"name":"backend","repo_count":4}]`))
		},
	}))
	e, ok := got["harbor-public-projects"]
	if !ok || e.Severity != "medium" || len(e.Items) != 1 {
		t.Fatalf("harbor: %+v", got)
	}
}

func TestProbeNothingOnPlainSite(t *testing.T) {
	if got := probeServer(t, nil); len(got) != 0 {
		t.Fatalf("plain site produced %+v", got)
	}
}
