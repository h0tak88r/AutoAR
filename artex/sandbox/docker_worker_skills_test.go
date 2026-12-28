package sandbox

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"

	"gopkg.in/yaml.v3"
)

// workerBinds starts one task against a fake Docker API whose runner container
// has the given mounts and returns the worker container's binds.
func workerBinds(t *testing.T, mounts []mountPair) []string {
	t.Helper()
	return workerBindsForInspect(t, map[string]any{"Mounts": mounts})
}

// workerBindsForInspect is workerBinds with the runner's whole inspect body.
func workerBindsForInspect(t *testing.T, inspect map[string]any) []string {
	t.Helper()
	return workerBindsIn(t, "/opt/artex", inspect)
}

// workerBindsIn is workerBindsForInspect for an install whose data/ and keys/
// sit under the host dir install.
func workerBindsIn(t *testing.T, install string, inspect map[string]any) []string {
	t.Helper()
	cfg := DockerConfig{
		WorkspaceRoot:     t.TempDir(),
		HostWorkspaceRoot: install + "/data/tasks",
		AuditRoot:         t.TempDir(),
		HostAuditRoot:     install + "/data/egress-audit",
		HostKeysRoot:      install + "/keys",
	}

	var mu sync.Mutex
	var got []string
	createdNets := map[string]map[string]any{}
	b := newFakeDockerBackendWithConfig(t, cfg, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/containers/") && strings.HasSuffix(r.URL.Path, "/json"):
			_ = json.NewEncoder(w).Encode(inspect)
		case r.Method == http.MethodGet && r.URL.Path == "/networks":
			_ = json.NewEncoder(w).Encode([]map[string]any{{
				"Name":   DefaultEgressNet,
				"Driver": "bridge",
				"IPAM":   map[string]any{"Config": []map[string]string{{"Subnet": "172.30.0.0/16", "Gateway": "172.30.0.1"}}},
			}})
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/networks/"):
			name := strings.TrimPrefix(r.URL.Path, "/networks/")
			mu.Lock()
			spec, ok := createdNets[name]
			mu.Unlock()
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_ = json.NewEncoder(w).Encode(spec)
		case r.Method == http.MethodPost && r.URL.Path == "/networks/create":
			var spec map[string]any
			_ = json.NewDecoder(r.Body).Decode(&spec)
			if name, _ := spec["Name"].(string); name != "" {
				mu.Lock()
				createdNets[name] = spec
				mu.Unlock()
			}
			_, _ = w.Write([]byte("{}"))
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/connect"):
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/containers/"):
			w.WriteHeader(http.StatusNotFound)
		case r.Method == http.MethodPost && r.URL.Path == "/containers/create":
			if strings.HasPrefix(r.URL.Query().Get("name"), "artex-worker-") {
				var spec struct {
					HostConfig struct {
						Binds []string
					}
				}
				_ = json.NewDecoder(r.Body).Decode(&spec)
				mu.Lock()
				got = spec.HostConfig.Binds
				mu.Unlock()
				_ = json.NewEncoder(w).Encode(map[string]string{"Id": "worker-1"})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]string{"Id": "proxy-1"})
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/start"):
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
	}))

	if _, err := b.ensureTask(context.Background(), "t1", nil, nil, nil); err != nil {
		t.Fatalf("ensureTask: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	return got
}

func skillsBinds(binds []string) []string {
	var out []string
	for _, b := range binds {
		if strings.Contains(b, ":"+WorkerSkillsDir) {
			out = append(out, b)
		}
	}
	return out
}

// Skills added or edited on the host after the worker image was built must
// reach the worker, so the runner shares the panel's skill dir read-only.
func TestWorkerMountsRunnerSkillsBindReadOnly(t *testing.T) {
	got := skillsBinds(workerBinds(t, []mountPair{
		{Type: "bind", Source: "/opt/artex/data/tasks", Destination: "/app/data/tasks"},
		{Type: "bind", Source: "/opt/artex/skills", Destination: "/app/skills"},
	}))
	if want := []string{"/opt/artex/skills:/app/skills:ro"}; !slices.Equal(got, want) {
		t.Fatalf("worker skills binds = %q, want %q", got, want)
	}
}

func TestWorkerMountsRunnerSkillsVolumeReadOnly(t *testing.T) {
	volume := []mountPair{
		{Type: "volume", Name: "artex_skills", Source: "/var/lib/docker/volumes/artex_skills/_data", Destination: "/app/skills"},
	}
	for name, hostConfig := range map[string]map[string]any{
		"HostConfig.Mounts": {"Mounts": []map[string]any{{"Type": "volume", "Source": "artex_skills", "Target": "/app/skills", "ReadOnly": true}}},
		"HostConfig.Binds":  {"Binds": []string{"artex_skills:/app/skills:ro"}},
	} {
		t.Run(name, func(t *testing.T) {
			got := skillsBinds(workerBindsForInspect(t, map[string]any{"Mounts": volume, "HostConfig": hostConfig}))
			if want := []string{"artex_skills:/app/skills:ro"}; !slices.Equal(got, want) {
				t.Fatalf("worker skills binds = %q, want %q", got, want)
			}
		})
	}
}

// An engine that reports neither a bind nor a mount spec for the volume gives
// no proof the whole volume is mounted, so the worker keeps the image's skills.
func TestWorkerSkipsRunnerSkillsVolumeWithoutMountSpec(t *testing.T) {
	got := skillsBinds(workerBinds(t, []mountPair{
		{Type: "volume", Name: "artex_data", Source: "/var/lib/docker/volumes/artex_data/_data", Destination: "/app/skills"},
	}))
	if len(got) != 0 {
		t.Fatalf("worker skills binds = %q, want none without HostConfig.Mounts or HostConfig.Binds", got)
	}
}

func TestWorkerKeepsImageSkillsWithoutRunnerMount(t *testing.T) {
	if got := skillsBinds(workerBinds(t, []mountPair{
		{Type: "bind", Source: "/opt/artex/data/tasks", Destination: "/app/data/tasks"},
	})); len(got) != 0 {
		t.Fatalf("worker skills binds = %q, want none (image copy)", got)
	}
}

// Inspect's Mounts list does not show a volume subpath, so passing the volume
// name on would hand the worker the whole volume.
func TestWorkerSkipsRunnerSkillsVolumeSubpath(t *testing.T) {
	got := skillsBinds(workerBindsForInspect(t, map[string]any{
		"Mounts": []mountPair{
			{Type: "volume", Name: "artex_data", Source: "/var/lib/docker/volumes/artex_data/_data", Destination: "/app/skills"},
		},
		"HostConfig": map[string]any{"Mounts": []map[string]any{{
			"Type": "volume", "Source": "artex_data", "Target": "/app/skills", "ReadOnly": true,
			"VolumeOptions": map[string]any{"Subpath": "skills"},
		}}},
	}))
	if len(got) != 0 {
		t.Fatalf("worker skills binds = %q, want none for a volume subpath", got)
	}
}

func TestWorkerSkipsRunnerSkillsInArtexDirs(t *testing.T) {
	for _, src := range []string{
		"/opt/artex",               // the install dir holds data/ and keys/
		"/opt/artex/data",          // holds every task's workspace
		"/opt/artex/data/tasks",    // the workspace root itself
		"/opt/artex/data/tasks/t2", // another task's workspace
		"/opt/artex/data/egress-audit",
		"/opt/artex/keys",
		"/",
	} {
		t.Run(src, func(t *testing.T) {
			got := skillsBinds(workerBinds(t, []mountPair{
				{Type: "bind", Source: src, Destination: "/app/skills"},
			}))
			if len(got) != 0 {
				t.Fatalf("worker skills binds = %q, want none for a source overlapping ARTEX's dirs", got)
			}
		})
	}
}

func TestWorkerSkipsRunnerSkillsBindInSystemDirs(t *testing.T) {
	for _, src := range []string{"/etc", "/etc/artex/skills", "/root/.ssh/skills", "/run/skills", "/var/run/skills", "/proc/1/root", "/sys/kernel", "/dev/shm/skills", "/var/lib/docker/volumes/artex_data/_data", "/var"} {
		t.Run(src, func(t *testing.T) {
			got := skillsBinds(workerBinds(t, []mountPair{
				{Type: "bind", Source: src, Destination: "/app/skills"},
			}))
			if len(got) != 0 {
				t.Fatalf("worker skills binds = %q, want none for a bind in a system dir", got)
			}
		})
	}
}

// Installs cloned at /root/ARTEX are common, so a skills bind under /root is
// allowed unless it is /root, an ancestor of it, or under a hidden entry there.
func TestWorkerMountsRunnerSkillsBindUnderRoot(t *testing.T) {
	got := skillsBinds(workerBindsIn(t, "/root/ARTEX", map[string]any{"Mounts": []mountPair{
		{Type: "bind", Source: "/root/ARTEX/skills", Destination: "/app/skills"},
	}}))
	if want := []string{"/root/ARTEX/skills:/app/skills:ro"}; !slices.Equal(got, want) {
		t.Fatalf("worker skills binds = %q, want %q", got, want)
	}
}

func TestWorkerSkipsRunnerSkillsBindInRootHome(t *testing.T) {
	// /root/ARTEX is neither hidden nor an ancestor of /root: only the ARTEX-dir
	// check refuses it, because it holds data/ and keys/.
	for _, src := range []string{"/root", "/", "/root/.ssh", "/root/.docker/x", "/root/.config/skills", "/root/ARTEX"} {
		t.Run(src, func(t *testing.T) {
			got := skillsBinds(workerBindsIn(t, "/root/ARTEX", map[string]any{"Mounts": []mountPair{
				{Type: "bind", Source: src, Destination: "/app/skills"},
			}}))
			if len(got) != 0 {
				t.Fatalf("worker skills binds = %q, want none", got)
			}
		})
	}
}

// Without an absolute host path the overlap checks have nothing to compare, and
// a relative bind source would be read as a volume name.
func TestWorkerSkipsRunnerSkillsWithoutAbsoluteSource(t *testing.T) {
	for name, m := range map[string]mountPair{
		"volume empty":    {Type: "volume", Name: "artex_skills"},
		"volume relative": {Type: "volume", Name: "artex_skills", Source: "volumes/artex_skills/_data"},
		"bind empty":      {Type: "bind"},
		"bind relative":   {Type: "bind", Source: "skills"},
	} {
		t.Run(name, func(t *testing.T) {
			m.Destination = "/app/skills"
			got := skillsBinds(workerBindsForInspect(t, map[string]any{
				"Mounts":     []mountPair{m},
				"HostConfig": map[string]any{"Binds": []string{"artex_skills:/app/skills:ro"}},
			}))
			if len(got) != 0 {
				t.Fatalf("worker skills binds = %q, want none for source %q", got, m.Source)
			}
		})
	}
}

func TestWorkerSkipsRunnerSkillsSourceWithColon(t *testing.T) {
	got := skillsBinds(workerBinds(t, []mountPair{
		{Type: "bind", Source: "/opt/ar:tex/skills", Destination: "/app/skills"},
	}))
	if len(got) != 0 {
		t.Fatalf("worker skills binds = %q, want none for a source containing ':'", got)
	}
}

// The runner must mount the same skill dir as the panel, read-only, or the
// worker sees different skills than the Skill tool lists.
func TestComposeRunnerSharesPanelSkills(t *testing.T) {
	type service struct {
		Volumes []string
	}
	load := func(file string) map[string]service {
		raw, err := os.ReadFile("../" + file)
		if err != nil {
			t.Fatal(err)
		}
		var project struct{ Services map[string]service }
		if err := yaml.Unmarshal(raw, &project); err != nil {
			t.Fatal(err)
		}
		return project.Services
	}
	skillsMount := func(svc service) (src, opts string, ok bool) {
		for _, v := range svc.Volumes {
			if parts := strings.Split(v, ":"); len(parts) >= 2 && parts[1] == WorkerSkillsDir {
				return parts[0], strings.Join(parts[2:], ":"), true
			}
		}
		return "", "", false
	}
	for file, want := range map[string]struct{ panelOpts, runnerOpts string }{
		"docker-compose.yml": {"", "ro"},
	} {
		t.Run(file, func(t *testing.T) {
			services := load(file)
			panelSrc, panelOpts, ok := skillsMount(services["artex"])
			if !ok || panelOpts != want.panelOpts {
				t.Fatalf("artex mounts %s with opts %q (found %v), want %q", WorkerSkillsDir, panelOpts, ok, want.panelOpts)
			}
			runnerSrc, runnerOpts, ok := skillsMount(services["artex-runner"])
			if !ok || runnerSrc != panelSrc || runnerOpts != want.runnerOpts {
				t.Fatalf("artex-runner mounts %q (opts %q) at %s, want the artex source %q with opts %q", runnerSrc, runnerOpts, WorkerSkillsDir, panelSrc, want.runnerOpts)
			}
		})
	}
}
