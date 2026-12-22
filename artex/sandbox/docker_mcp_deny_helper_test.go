package sandbox

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
)

// denyDocker is a Docker API fake that keeps the Env of every egress proxy it
// is asked to create. MCP containers cannot be created on it (500), so an MCP
// call stops right after the task's proxy and worker are in place.
type denyDocker struct {
	mu      sync.Mutex
	proxies [][]string
}

func (f *denyDocker) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p := r.URL.Path
	switch {
	case r.Method == http.MethodGet && p == "/networks":
		_ = json.NewEncoder(w).Encode([]map[string]any{
			{"Name": DefaultEgressNet, "Driver": "bridge", "IPAM": map[string]any{"Config": []map[string]string{{"Subnet": "172.30.0.0/24", "Gateway": "172.30.0.1"}}}},
		})
	case r.Method == http.MethodGet && strings.HasPrefix(p, "/networks/artex-task-"):
		_ = json.NewEncoder(w).Encode(map[string]any{
			"Internal": true,
			"Driver":   "bridge", "Options": fakeIsolatedBridgeOptions(), "Labels": map[string]string{LabelManagedBy: ManagedByRunner, LabelTask: strings.TrimPrefix(p, "/networks/artex-task-")},
		})
	case r.Method == http.MethodGet && strings.HasPrefix(p, "/networks/"):
		_ = json.NewEncoder(w).Encode(map[string]any{"Internal": false, "Labels": map[string]string{}})
	case r.Method == http.MethodPost && p == "/containers/create":
		var spec struct{ Env []string }
		_ = json.NewDecoder(r.Body).Decode(&spec)
		name := r.URL.Query().Get("name")
		switch {
		case strings.HasPrefix(name, "artex-egress-"):
			f.mu.Lock()
			f.proxies = append(f.proxies, spec.Env)
			f.mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]string{"Id": "proxy-1"})
		case strings.HasPrefix(name, "artex-worker-"):
			_ = json.NewEncoder(w).Encode(map[string]string{"Id": "worker-1"})
		default:
			http.Error(w, "no MCP container on this fake", http.StatusInternalServerError)
		}
	case r.Method == http.MethodDelete && strings.HasPrefix(p, "/containers/"):
		w.WriteHeader(http.StatusNoContent)
	case r.Method == http.MethodPost && strings.HasSuffix(p, "/start"):
		w.WriteHeader(http.StatusNoContent)
	default:
		w.WriteHeader(http.StatusOK)
	}
}

// denyEnvs is the ARTEX_DENY_RULES value of every proxy created so far.
func (f *denyDocker) denyEnvs() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, env := range f.proxies {
		v := "(unset)"
		for _, kv := range env {
			if rest, ok := strings.CutPrefix(kv, "ARTEX_DENY_RULES="); ok {
				v = rest
			}
		}
		out = append(out, v)
	}
	return slices.Clone(out)
}

func newDenyBackend(t *testing.T, f *denyDocker) *DockerBackend {
	t.Helper()
	b := newFakeDockerBackend(t, f)
	ws, au := t.TempDir(), t.TempDir()
	b.cfg.WorkspaceRoot, b.cfg.HostWorkspaceRoot = ws, ws
	b.cfg.AuditRoot, b.cfg.HostAuditRoot = au, au
	b.cfg.MCPProfiles = map[string]MCPProfile{"fixture": {Image: "test:local", Command: "/usr/bin/python3", MemoryMiB: 512}}
	return b
}
