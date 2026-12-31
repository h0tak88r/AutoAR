package sandbox

import (
	"context"
	"encoding/json"
	"maps"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

func TestTaskBridgeHostIsolation(t *testing.T) {
	const ipv4 = "com.docker.network.bridge.gateway_mode_ipv4"
	const inhibit = "com.docker.network.bridge.inhibit_ipv4"
	const ipv6 = "com.docker.network.bridge.gateway_mode_ipv6"
	for _, tc := range []struct {
		name                                                                    string
		internal, existing, conflict, unsupported, dualStack, isolated, wantErr bool
		dropCreatedOptions                                                      bool
		podman, allowUnisolatedPodman                                           bool
		wantCreates                                                             int
		wantDeletes                                                             int
	}{
		{name: "create", internal: true, wantCreates: 1},
		{name: "ordinary egress", wantCreates: 1},
		{name: "reuse isolated", internal: true, existing: true, isolated: true, wantCreates: 0},
		{name: "legacy bridge", internal: true, existing: true, wantErr: true, wantCreates: 0},
		{name: "conflicting legacy bridge", internal: true, conflict: true, wantErr: true, wantCreates: 1},
		{name: "conflicting isolated bridge", internal: true, conflict: true, isolated: true, wantCreates: 1},
		{name: "unisolated IPv6 gateway", internal: true, existing: true, isolated: true, dualStack: true, wantErr: true, wantCreates: 0},
		{name: "unsupported daemon", internal: true, unsupported: true, wantErr: true, wantCreates: 1},
		// A daemon that returns 201 Created while silently dropping Docker's
		// bridge isolation options must fail closed on the first exec and clean
		// up the newly created unisolated network.
		{name: "created_network_dropped_options_rejected", internal: true, dropCreatedOptions: true, wantErr: true, wantCreates: 1, wantDeletes: 1},
		// Podman accepts-but-ignores Docker's com.docker.network.bridge.*
		// options, so fail closed by default unless the operator explicitly
		// opts in via AllowUnisolatedPodmanBridge.
		{name: "podman_fails_closed_by_default", internal: true, podman: true, wantErr: true, wantCreates: 0},
		{name: "podman_existing_fails_closed_by_default", internal: true, existing: true, podman: true, wantErr: true, wantCreates: 0},
		{name: "podman_explicit_opt_in", internal: true, podman: true, allowUnisolatedPodman: true, wantCreates: 1},
		{name: "podman_existing_explicit_opt_in", internal: true, existing: true, podman: true, allowUnisolatedPodman: true, wantCreates: 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var mu sync.Mutex
			exists := tc.existing
			createdInternal := tc.internal
			createdLabels := map[string]string{LabelManagedBy: ManagedByRunner, LabelTask: "fixture"}
			createdOpts := map[string]string{}
			if tc.isolated {
				createdOpts[ipv4] = "isolated"
				createdOpts[inhibit] = "true"
			}
			creates := 0
			deletes := 0
			cfg := DockerConfig{AllowUnisolatedPodmanBridge: tc.allowUnisolatedPodman}
			backend := newFakeDockerBackendWithConfig(t, cfg, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodGet && r.URL.Path == "/_ping" {
					if tc.podman {
						w.Header().Set("Libpod-Api-Version", "6.2.1")
					}
					w.Write([]byte("OK"))
					return
				}
				mu.Lock()
				defer mu.Unlock()
				switch r.Method {
				case http.MethodGet:
					if !exists {
						http.NotFound(w, r)
						return
					}
					json.NewEncoder(w).Encode(map[string]any{
						"Driver":     "bridge",
						"Internal":   createdInternal,
						"EnableIPv6": tc.dualStack,
						"Options":    createdOpts,
						"Labels":     createdLabels,
					})
				case http.MethodPost:
					creates++
					var spec struct {
						Driver   string
						Internal bool
						Labels   map[string]string
						Options  map[string]string
					}
					if err := json.NewDecoder(r.Body).Decode(&spec); err != nil {
						t.Error(err)
					}
					if spec.Internal != tc.internal || spec.Driver != "bridge" {
						t.Error("wrong network type")
					}
					if tc.internal && !tc.podman && (spec.Options[ipv4] != "isolated" || spec.Options[inhibit] != "true" || spec.Options[ipv6] != "isolated") {
						t.Error("missing task bridge gateway isolation")
					}
					if tc.internal && tc.podman && len(spec.Options) != 0 {
						t.Error("podman must omit Docker bridge isolation options")
					}
					if !tc.internal && len(spec.Options) != 0 {
						t.Error("egress network should keep its default routing")
					}
					if tc.conflict {
						exists = true
						w.WriteHeader(http.StatusConflict)
						return
					}
					if tc.unsupported {
						http.Error(w, "unsupported option", http.StatusBadRequest)
						return
					}
					exists = true
					createdInternal = spec.Internal
					createdLabels = spec.Labels
					if tc.dropCreatedOptions {
						createdOpts = map[string]string{}
					} else {
						createdOpts = spec.Options
					}
					w.WriteHeader(http.StatusCreated)
					_ = json.NewEncoder(w).Encode(map[string]string{"Id": "created-id"})
				case http.MethodDelete:
					if r.URL.Path == "/networks/created-id" {
						deletes++
						exists = false
						w.WriteHeader(http.StatusNoContent)
						return
					}
					http.NotFound(w, r)
				}
			}))
			taskID := "fixture"
			if !tc.internal {
				taskID = ""
			}
			err := backend.ensureNetwork(t.Context(), "test-net", tc.internal, taskID)
			mu.Lock()
			defer mu.Unlock()
			if (err != nil) != tc.wantErr {
				t.Errorf("want error %t, got %v", tc.wantErr, err)
			}
			if creates != tc.wantCreates {
				t.Errorf("unexpected create count %d, want %d", creates, tc.wantCreates)
			}
			if deletes != tc.wantDeletes {
				t.Errorf("unexpected delete count %d, want %d", deletes, tc.wantDeletes)
			}
		})
	}
}

func fakeIsolatedBridgeOptions() map[string]string {
	return map[string]string{
		"com.docker.network.bridge.gateway_mode_ipv4": "isolated",
		"com.docker.network.bridge.gateway_mode_ipv6": "isolated",
		"com.docker.network.bridge.inhibit_ipv4":      "true",
	}
}

func TestLegacyTaskBridgeMigration(t *testing.T) {
	const name = "custom-task-17"
	const privateValue = "private-label-value"
	labels := map[string]string{LabelManagedBy: ManagedByRunner, LabelTask: "17"}
	foreign := map[string]string{LabelTask: "17", "note": privateValue}
	old := []string{"old-id"}
	attached := map[string]any{"Containers": map[string]any{"one": struct{}{}, "two": struct{}{}}}
	for _, tc := range []struct {
		name                   string
		before, recheck, after map[string]any
		inventory              string
		deleteCode, createCode int
		omitCreatedID          bool
		wantDeletes            []string
		wantCreates            int
		wantErr                string
	}{
		{name: "idle", wantDeletes: old, wantCreates: 1},
		{name: "empty inventory", inventory: "[]", wantDeletes: old, wantCreates: 1},
		{name: "missing IPv6 isolation", before: map[string]any{"EnableIPv6": true, "Options": map[string]string{
			bridgeIPv4Mode: "isolated", bridgeInhibitIPv4: "true",
		}}, wantDeletes: old, wantCreates: 1},
		{name: "foreign", before: map[string]any{"Labels": foreign}, wantErr: "untrusted labels (0 attached"},
		{name: "foreign in use", before: map[string]any{"Labels": foreign, "Internal": false, "Containers": attached["Containers"]}, wantErr: "untrusted labels (2 attached"},
		{name: "foreign unknown endpoints", before: map[string]any{"Labels": foreign, "Containers": nil}, wantErr: "attached endpoint count unknown"},
		{name: "different task", before: map[string]any{"Labels": map[string]string{LabelManagedBy: ManagedByRunner, LabelTask: privateValue}}, wantErr: "untrusted labels (0 attached"},
		{name: "not internal", before: map[string]any{"Internal": false}, wantErr: "internal"},
		{name: "not a bridge", before: map[string]any{"Driver": "overlay"}, wantErr: "bridge"},
		{name: "wrong mode", before: map[string]any{"Options": map[string]string{bridgeIPv4Mode: "nat"}}, wantErr: "incompatible"},
		{name: "different name", before: map[string]any{"Name": "custom-task-18"}, wantErr: "identity"},
		{name: "missing ID", before: map[string]any{"Id": ""}, wantErr: "identity"},
		{name: "name instead of ID", before: map[string]any{"Id": name}, wantErr: "identity"},
		{name: "unconfirmed endpoints", before: map[string]any{"Containers": nil}, wantErr: "cannot verify"},
		{name: "in use", before: attached, wantErr: "2 attached"},
		{name: "unknown inventory", inventory: "null", wantErr: "inventory"},
		{name: "malformed inventory", inventory: "[", wantErr: "list containers"},
		{name: "incomplete inventory", inventory: "[{}]", wantErr: "inventory"},
		{name: "stopped and never started", inventory: `[{"NetworkSettings":{"Networks":{"other":{"NetworkID":"old-id"}}}},
			{"HostConfig":{"NetworkMode":"custom-task-17"}}]`, wantErr: "2 container"},
		{name: "attached during inventory", recheck: attached, wantErr: "2 attached"},
		{name: "replaced during inventory", recheck: map[string]any{"Id": "other-id"}, wantErr: "changed"},
		{name: "disappeared during delete", deleteCode: http.StatusNotFound, wantDeletes: old, wantErr: "remove legacy"},
		{name: "attached during delete", deleteCode: http.StatusConflict, after: attached, wantDeletes: old, wantErr: "2 attached"},
		{name: "create conflict", createCode: http.StatusConflict, wantDeletes: old, wantCreates: 1, wantErr: "cannot verify replacement"},
		{name: "create without ID", omitCreatedID: true, wantDeletes: old, wantCreates: 1, wantErr: "cannot verify replacement"},
		{name: "replaced after create", after: map[string]any{"Id": "other-id"}, wantDeletes: old, wantCreates: 1, wantErr: "cannot verify replacement"},
		{name: "attached after create", after: attached, wantDeletes: old, wantCreates: 1, wantErr: "2 attached"},
		{name: "lost ownership after create", after: map[string]any{"Labels": nil}, wantDeletes: old, wantCreates: 1, wantErr: "untrusted"},
		{name: "daemon dropped options", after: map[string]any{"Options": nil}, wantDeletes: []string{"old-id", "new-id"}, wantCreates: 1, wantErr: "lacks isolated"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var mu sync.Mutex
			var deletes []string
			var creates, lists, inspections int
			b := newFakeDockerBackendWithConfig(t, DockerConfig{TaskNetPrefix: "custom-task-"}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				defer mu.Unlock()
				switch r.Method + " " + r.URL.Path {
				case "GET /_ping":
					w.WriteHeader(http.StatusOK)
				case "GET /networks/" + name:
					inspections++
					n := map[string]any{"Name": name, "Id": "old-id", "Labels": labels, "Driver": "bridge", "Internal": true, "Containers": map[string]any{}}
					if creates > 0 {
						n["Id"], n["Options"] = "new-id", fakeIsolatedBridgeOptions()
					} else {
						maps.Copy(n, tc.before)
						if lists > 0 {
							maps.Copy(n, tc.recheck)
						}
					}
					if len(deletes) > 0 {
						maps.Copy(n, tc.after)
					}
					_ = json.NewEncoder(w).Encode(n)
				case "GET /containers/json":
					lists++
					if r.URL.Query().Get("all") != "true" {
						t.Error("stopped containers must be included")
					}
					if tc.inventory != "" {
						_, _ = w.Write([]byte(tc.inventory))
					} else {
						_, _ = w.Write([]byte(`[{"HostConfig":{"NetworkMode":"other"}}]`))
					}
				case "DELETE /networks/old-id", "DELETE /networks/new-id":
					if lists == 0 || inspections < 2 {
						t.Error("deleted without checking users and re-inspecting the network")
					}
					deletes = append(deletes, strings.TrimPrefix(r.URL.Path, "/networks/"))
					if tc.deleteCode != 0 {
						w.WriteHeader(tc.deleteCode)
						return
					}
					w.WriteHeader(http.StatusNoContent)
				case "POST /networks/create":
					creates++
					var spec struct {
						Name, Driver             string
						Internal, CheckDuplicate bool
						Labels, Options          map[string]string
					}
					if err := json.NewDecoder(r.Body).Decode(&spec); err != nil {
						t.Error(err)
					}
					if !slices.Equal(deletes, old) || spec.Name != name || spec.Driver != "bridge" || !spec.Internal || !spec.CheckDuplicate ||
						!maps.Equal(spec.Labels, labels) || !maps.Equal(spec.Options, fakeIsolatedBridgeOptions()) {
						t.Errorf("unexpected replacement after deleting %v: %+v", deletes, spec)
					}
					if tc.createCode != 0 {
						w.WriteHeader(tc.createCode)
						return
					}
					w.WriteHeader(http.StatusCreated)
					if !tc.omitCreatedID {
						_, _ = w.Write([]byte(`{"Id":"new-id"}`))
					}
				default:
					t.Errorf("unexpected request %s %s", r.Method, r.URL)
					http.NotFound(w, r)
				}
			}))
			err := b.ensureNetwork(t.Context(), name, true, "17")
			if err != nil && strings.Contains(err.Error(), privateValue) {
				t.Error("network error exposed private label data")
			}
			if tc.wantErr == "" && err != nil || tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), name) || !strings.Contains(err.Error(), tc.wantErr)) {
				t.Errorf("got %v, want error containing %q and network name", err, tc.wantErr)
			}
			mu.Lock()
			defer mu.Unlock()
			if !slices.Equal(deletes, tc.wantDeletes) || creates != tc.wantCreates || (creates > 0 && inspections < 3) {
				t.Errorf("deletes=%v, creates=%d, inspections=%d, want deletes=%v, creates=%d and post-create verification", deletes, creates, inspections, tc.wantDeletes, tc.wantCreates)
			}
		})
	}
}

func TestComposeAllowUnisolatedPodmanBridge(t *testing.T) {
	for _, file := range []string{"docker-compose.yml", "docker-compose.ghcr.yml", "docker-compose.sandbox.yml"} {
		t.Run(file, func(t *testing.T) {
			raw, err := os.ReadFile("../" + file)
			if err != nil {
				t.Fatal(err)
			}
			var project struct {
				Services map[string]struct{ Environment map[string]string }
			}
			if err := yaml.Unmarshal(raw, &project); err != nil {
				t.Fatal(err)
			}
			const want = "${ARTEX_ALLOW_UNISOLATED_PODMAN_BRIDGE:-}"
			for name, svc := range project.Services {
				got, ok := svc.Environment[EnvAllowUnisolatedPodmanBridge]
				if ok != (name == "artex-runner") || (ok && got != want) {
					t.Errorf("%s: %s on %s = %q (present=%v), want %q on artex-runner only", file, EnvAllowUnisolatedPodmanBridge, name, got, ok, want)
				}
			}
		})
	}
}

func TestSharedNetworkRollbackSerializedWithReuse(t *testing.T) {
	var mu sync.Mutex
	exists := false
	creates := 0
	deletes := 0
	postCreateInspects := 0
	firstCreateDone := make(chan struct{})
	var firstCreateOnce sync.Once

	backend := newFakeDockerBackendWithConfig(t, DockerConfig{}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			mu.Lock()
			if !exists {
				mu.Unlock()
				http.NotFound(w, r)
				return
			}
			postCreateInspects++
			inspectNum := postCreateInspects
			mu.Unlock()
			if inspectNum == 1 {
				// Simulate a transient post-create inspection failure on Task A
				// after briefly pausing so an unserialized Task B would race in
				// and reuse the network before rollback deletes it.
				time.Sleep(40 * time.Millisecond)
				http.Error(w, "transient inspect error", http.StatusInternalServerError)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"Driver":   "bridge",
				"Internal": false,
				"Labels":   map[string]string{LabelManagedBy: ManagedByRunner},
			})
		case http.MethodPost:
			mu.Lock()
			creates++
			exists = true
			mu.Unlock()
			firstCreateOnce.Do(func() { close(firstCreateDone) })
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]string{"Id": "shared-id"})
		case http.MethodDelete:
			mu.Lock()
			deletes++
			exists = false
			mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
	}))

	errA := make(chan error, 1)
	errB := make(chan error, 1)
	go func() {
		errA <- backend.ensureNetwork(context.Background(), "egress-net", false, "")
	}()
	<-firstCreateDone
	go func() {
		errB <- backend.ensureNetwork(context.Background(), "egress-net", false, "")
	}()

	if err := <-errA; err == nil {
		t.Fatalf("Task A unexpectedly succeeded despite post-create inspection failure")
	}
	if err := <-errB; err != nil {
		t.Fatalf("Task B failed: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if !exists {
		t.Fatalf("egress-net was deleted by Task A's rollback after Task B succeeded")
	}
	if creates != 2 || deletes != 1 {
		t.Fatalf("unexpected create/delete counts: creates=%d deletes=%d, want creates=2 deletes=1", creates, deletes)
	}
}
