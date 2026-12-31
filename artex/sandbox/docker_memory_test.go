package sandbox

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

const (
	memoryWorker = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	memoryProxy  = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	memoryMCP    = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
	workerRow    = `{"Id":"` + memoryWorker + `","Labels":{"artex.managed_by":"artex-runner","artex.task":"private-task","artex.component":"worker"}}`
	workerList   = "[" + workerRow + "]"
	workerInfo   = `{"Id":"` + memoryWorker + `","Config":{"Labels":{"artex.managed_by":"artex-runner"}},"HostConfig":{"Memory":4294967296},"State":{"Running":true}}`
)

func TestDockerMemorySnapshotCountsConfiguredAndRunning(t *testing.T) {
	b := newFakeDockerBackendWithConfig(t, DockerConfig{ObserveDockerMemory: true}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("unexpected %s", r.Method)
		}
		switch r.URL.Path {
		case "/containers/json":
			if q := r.URL.Query(); q.Get("all") != "true" || q.Get("filters") != `{"label":["artex.managed_by=artex-runner"]}` {
				t.Errorf("unexpected list query: %s", r.URL.RawQuery)
			}
			io.WriteString(w, `[`+workerRow+`,
				{"Id":"`+memoryProxy+`","Labels":{"artex.managed_by":"artex-runner","artex.component":"egress-proxy"}},
				{"Id":"`+memoryMCP+`","Labels":{"artex.managed_by":"artex-runner","artex.component":"mcp"}},
				{"Id":"foreign","Labels":{"artex.managed_by":"another-runner"}}]`)
		case "/containers/" + memoryWorker + "/json":
			io.WriteString(w, workerInfo)
		case "/containers/" + memoryProxy + "/json":
			io.WriteString(w, `{"Id":"`+memoryProxy+`","Config":{"Labels":{"artex.managed_by":"artex-runner"}},"HostConfig":{"Memory":268435456},"State":{"Running":true}}`)
		case "/containers/" + memoryMCP + "/json":
			io.WriteString(w, `{"Id":"`+memoryMCP+`","Config":{"Labels":{"artex.managed_by":"artex-runner"}},"HostConfig":{"Memory":1073741824},"State":{"Running":false}}`)
		default:
			t.Errorf("unexpected request: %s", r.URL)
			http.NotFound(w, r)
		}
	}))
	var snap DockerMemorySnapshot
	b.collectDockerMemoryInventory(t.Context(), &snap)
	if !snap.InventoryReady || snap.ConfiguredLimitMiB != 5376 || snap.RunningLimitMiB != 4352 || snap.UnknownComponents != 0 || snap.InventoryError != "" {
		t.Fatalf("inventory = %+v", snap)
	}
}

func TestDockerMemorySnapshotRejectsMalformedAndUnknown(t *testing.T) {
	const foreign = `{"Id":"` + memoryWorker + `","Labels":{"artex.managed_by":"other"}}`
	for _, tc := range []struct {
		name, list, inspect, wantErr string
		unknown                      int
	}{
		{"null list", "null", "", "decode container list failed", 0},
		{"trailing list", "[] {}", "", "decode container list failed", 0},
		{"duplicate list key", `[{"Id":"1","Id":"2"}]`, "", "decode container list failed", 0},
		{"mixed case id", `[{"Id":"1","ID":"2"}]`, "", "decode container list failed", 0},
		{"missing labels", `[{"Id":"` + memoryWorker + `","Labels":null}]`, "", "malformed container list entry", 1},
		{"missing id", `[{"Labels":{"artex.managed_by":"artex-runner"}}]`, "", "malformed container list entry", 1},
		{"invalid id", `[{"Id":"..","Labels":{"artex.managed_by":"artex-runner"}}]`, "", "malformed container list entry", 1},
		{"nonhex id", strings.Replace(workerList, memoryWorker, strings.Repeat("x", 64), 1), "", "malformed container list entry", 1},
		{"incomplete entries", `[null,{}]`, "", "malformed container list entry", 2},
		{"duplicate id", "[" + workerRow + "," + workerRow + "]", "", "duplicate container list entry", 1},
		{"duplicate id foreign last", "[" + workerRow + "," + foreign + "]", "", "duplicate container list entry", 1},
		{"duplicate id foreign first", "[" + foreign + "," + workerRow + "]", "", "duplicate container list entry", 1},
		{"inspect failure", workerList, "", "inspect container failed", 1},
		{"changed id", workerList, strings.Replace(workerInfo, memoryWorker, memoryMCP, 1), "container identity mismatch", 1},
		{"changed owner", workerList, strings.Replace(workerInfo, "artex-runner", "other", 1), "container ownership changed during inspection", 1},
		{"unlimited", workerList, strings.Replace(workerInfo, "4294967296", "0", 1), "unparseable container limits", 1},
		{"missing memory", workerList, strings.Replace(workerInfo, `"Memory":4294967296`, "", 1), "unparseable container limits", 1},
		{"missing running", workerList, strings.Replace(workerInfo, `"Running":true`, "", 1), "unparseable container limits", 1},
		{"deep nesting", workerList, strings.TrimSuffix(workerInfo, "}") + `,"Extra":` + strings.Repeat("[", 65) + strings.Repeat("]", 65) + "}", "decode container inspect failed", 1},
		{"trailing inspect", workerList, workerInfo + " garbage", "decode container inspect failed", 1},
		{"duplicate running", workerList, strings.Replace(workerInfo, "true", `true,"Running":false`, 1), "decode container inspect failed", 1},
		{"mixed case running", workerList, strings.Replace(workerInfo, "true", `true,"running":false`, 1), "decode container inspect failed", 1},
		{"folded state alias", workerList, strings.TrimSuffix(workerInfo, "}") + `,"\u017ftate":{"Running":false}}`, "decode container inspect failed", 1},
		{"duplicate label", workerList, strings.Replace(workerInfo, `"artex-runner"`, `"other","artex.managed_by":"artex-runner"`, 1), "decode container inspect failed", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := newFakeDockerBackendWithConfig(t, DockerConfig{ObserveDockerMemory: true}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/containers/json":
					io.WriteString(w, tc.list)
				case "/containers/" + memoryWorker + "/json":
					if tc.inspect == "" {
						if tc.wantErr != "inspect container failed" {
							t.Errorf("unexpected inspect")
						}
						http.Error(w, "private daemon error", http.StatusNotFound)
						return
					}
					io.WriteString(w, tc.inspect)
				default:
					t.Errorf("unexpected request: %s", r.URL)
					http.NotFound(w, r)
				}
			}))
			var snap DockerMemorySnapshot
			b.collectDockerMemoryInventory(t.Context(), &snap)
			if snap.InventoryReady || snap.InventoryError != tc.wantErr || snap.UnknownComponents != tc.unknown || snap.ConfiguredLimitMiB != 0 || snap.RunningLimitMiB != 0 {
				t.Fatalf("snapshot = %+v, want err=%q unknown=%d", snap, tc.wantErr, tc.unknown)
			}
		})
	}
}

func TestDockerMemoryCaseSensitiveMapKeys(t *testing.T) {
	b := newFakeDockerBackendWithConfig(t, DockerConfig{ObserveDockerMemory: true}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/containers/json":
			io.WriteString(w, `[{"Id":"`+memoryWorker+`","Labels":{"artex.managed_by":"artex-runner","ARTEX.MANAGED_BY":"other"},"NetworkSettings":{"Networks":{"app":{},"App":{}}}}]`)
		case "/containers/" + memoryWorker + "/json":
			io.WriteString(w, `{"Id":"`+memoryWorker+`","Config":{"Volumes":{"/Data":{},"/data":{}},"Labels":{"artex.managed_by":"artex-runner"}},"HostConfig":{"Memory":1048577},"State":{"Running":true}}`)
		default:
			http.NotFound(w, r)
		}
	}))
	var snap DockerMemorySnapshot
	b.collectDockerMemoryInventory(t.Context(), &snap)
	if !snap.InventoryReady || snap.ConfiguredLimitMiB != 2 || snap.RunningLimitMiB != 2 {
		t.Fatalf("case-sensitive map or rounding: %+v", snap)
	}
}

func TestDockerMemoryRejectsRedirectedList(t *testing.T) {
	b := newFakeDockerBackendWithConfig(t, DockerConfig{ObserveDockerMemory: true}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/containers/json" {
			http.Redirect(w, r, "/unfiltered", http.StatusTemporaryRedirect)
			return
		}
		t.Errorf("followed redirect to %s", r.URL.Path)
		io.WriteString(w, "[]")
	}))
	var snap DockerMemorySnapshot
	b.collectDockerMemoryInventory(t.Context(), &snap)
	if snap.InventoryReady || snap.InventoryError != "list containers failed" {
		t.Fatalf("redirected list = %+v", snap)
	}
}

// Use a virtual clock to exercise the Compose probe interval, slow responses
// and shutdown without making wall-clock timing part of the assertions.
func TestDockerMemoryHealthProbeCadence(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b := NewDockerBackend(DockerConfig{ObserveDockerMemory: true})
		var lists atomic.Int32
		b.http.Transport = cancelTestTransport(func(r *http.Request) (*http.Response, error) {
			body := ""
			switch r.URL.Path {
			case "/_ping":
			case "/networks":
				body = "[]"
			case "/containers/json":
				lists.Add(1)
				body = workerList
			case "/containers/" + memoryWorker + "/json":
				body = workerInfo
				if lists.Load() > 1 {
					body = strings.Replace(body, "4294967296", "8589934592", 1)
				}
			default:
				t.Errorf("unexpected request: %s", r.URL)
			}
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
		})
		rs, err := NewRunnerServer("testtoken", "test", b)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		b.StartMemoryObservation(ctx)
		b.StartMemoryObservation(ctx)
		synctest.Wait()
		if count := lists.Load(); count != 1 {
			t.Fatalf("duplicate sampler: %d lists", count)
		}
		for i, want := range []int64{4096, 8192, 8192} {
			if i > 0 {
				time.Sleep(5 * time.Second)
				synctest.Wait()
			}
			req := httptest.NewRequest(http.MethodGet, "/v1/health", nil)
			rec := httptest.NewRecorder()
			rs.Handler().ServeHTTP(rec, req)
			if rec.Code != http.StatusUnauthorized || strings.Contains(rec.Body.String(), "memory") {
				t.Fatalf("unauthenticated health: %d %s", rec.Code, rec.Body)
			}
			req.Header.Set("Authorization", "Bearer testtoken")
			rec = httptest.NewRecorder()
			rs.Handler().ServeHTTP(rec, req)
			var h HealthResponse
			if err := json.Unmarshal(rec.Body.Bytes(), &h); err != nil || rec.Code != 200 || h.Memory == nil {
				t.Fatalf("health %d: %v, %s", rec.Code, err, rec.Body)
			}
			if !h.Memory.InventoryReady || h.Memory.InventoryAgeSeconds >= 5 || h.Memory.ConfiguredLimitMiB != want || h.Memory.RunningLimitMiB != want {
				t.Fatalf("probe %d got stale inventory: %+v", i, h.Memory)
			}
			var wire struct {
				Memory map[string]json.RawMessage `json:"memory"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &wire); err != nil || len(wire.Memory) != 5 {
				t.Fatalf("unexpected memory: %s", rec.Body)
			}
			for _, key := range []string{"inventory_ready", "configured_limit_mib", "running_limit_mib", "unknown_components", "inventory_age_seconds"} {
				if wire.Memory[key] == nil {
					t.Errorf("missing %s", key)
				}
			}
		}
	})
}

func TestDockerMemoryHealthKeepsSlowFailure(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b := NewDockerBackend(DockerConfig{ObserveDockerMemory: true})
		var calls int
		release := make(chan struct{})
		b.http.Transport = cancelTestTransport(func(r *http.Request) (*http.Response, error) {
			calls++
			switch calls {
			case 1: // No listing returned before the deadline.
				<-r.Context().Done()
				return nil, r.Context().Err()
			case 2:
				select {
				case <-release:
				case <-r.Context().Done():
					return nil, r.Context().Err()
				}
			}
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("[]"))}, nil
		})
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		b.StartMemoryObservation(ctx)
		time.Sleep(11 * time.Second)
		synctest.Wait()
		if snap := b.MemorySnapshot(); snap.InventoryReady || snap.InventoryError != "list containers failed" {
			t.Fatalf("timed out listing: %+v", snap)
		}
		close(release)
		synctest.Wait()
		if snap := b.MemorySnapshot(); !snap.InventoryReady || snap.InventoryError != "" || snap.ConfiguredLimitMiB != 0 {
			t.Fatalf("empty inventory after recovery: %+v", snap)
		}
	})
}

func TestDockerMemorySnapshotStalledInspectDoesNotBlockHealth(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b := NewDockerBackend(DockerConfig{ObserveDockerMemory: true})
		var calls atomic.Int32
		var canceled atomic.Bool
		b.http.Transport = cancelTestTransport(func(r *http.Request) (*http.Response, error) {
			body := workerList
			switch r.URL.Path {
			case "/_ping":
				body = ""
			case "/networks":
				body = "[]"
			case "/containers/json":
			case "/containers/" + memoryWorker + "/json":
				if calls.Add(1) == 1 {
					time.Sleep(6 * time.Second)
				} else {
					<-r.Context().Done()
					canceled.Store(true)
					return nil, r.Context().Err()
				}
				body = workerInfo
			default:
				t.Errorf("unexpected request: %s", r.URL)
			}
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
		})
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		b.StartMemoryObservation(ctx)
		synctest.Wait()
		rs := &RunnerServer{backend: b}
		start := time.Now()
		for range 2 {
			rec := httptest.NewRecorder()
			rs.handleHealth(rec, httptest.NewRequest(http.MethodGet, "/v1/health", nil))
			var h HealthResponse
			if err := json.Unmarshal(rec.Body.Bytes(), &h); err != nil || rec.Code != 200 || h.Memory == nil || h.Memory.InventoryReady || h.Memory.InventoryError != "inventory pending" || time.Since(start) != 0 {
				t.Fatalf("pending health: %v, %d %s", err, rec.Code, rec.Body)
			}
		}
		time.Sleep(7 * time.Second)
		synctest.Wait()
		if snap := b.MemorySnapshot(); snap.InventoryReady || snap.InventoryError != "inventory refresh pending" || snap.InventoryAgeSeconds != 7 || snap.ConfiguredLimitMiB != 4096 || calls.Load() != 2 {
			t.Fatalf("slow observation=%+v, inspects=%d", snap, calls.Load())
		}
		cancel()
		synctest.Wait()
		time.Sleep(12 * time.Second)
		if !canceled.Load() || calls.Load() != 2 || b.MemorySnapshot().ConfiguredLimitMiB != 4096 {
			t.Fatalf("shutdown canceled=%v inspects=%d", canceled.Load(), calls.Load())
		}
	})
}

func TestDockerMemorySnapshotDisabledSkipsContainerInventory(t *testing.T) {
	b := newFakeDockerBackendWithConfig(t, DockerConfig{}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/_ping":
		case "/networks":
			io.WriteString(w, "[]")
		default:
			t.Errorf("unexpected %s", r.URL)
		}
	}))
	b.StartMemoryObservation(t.Context())
	rs := &RunnerServer{backend: b}
	rec := httptest.NewRecorder()
	rs.handleHealth(rec, httptest.NewRequest(http.MethodGet, "/v1/health", nil))
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(rec.Body.Bytes(), &raw); err != nil || rec.Code != 200 || raw["memory"] != nil || b.MemorySnapshot() != nil {
		t.Fatalf("disabled health: %v, %d %s", err, rec.Code, rec.Body)
	}
}

func TestDockerMemoryTimeoutKeepsFirstErrorAndCountsUniqueComponents(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b := NewDockerBackend(DockerConfig{ObserveDockerMemory: true})
		row := func(id string) string { return strings.Replace(workerRow, memoryWorker, id, 1) }
		foreign := strings.Replace(row(strings.Repeat("d", 64)), "artex-runner", "other", 1)
		b.http.Transport = cancelTestTransport(func(r *http.Request) (*http.Response, error) {
			switch r.URL.Path {
			case "/containers/json":
				body := "[" + strings.Join([]string{workerRow, row(memoryProxy), row(memoryMCP), row(memoryMCP), foreign, row(strings.Repeat("e", 64))}, ",") + "]"
				return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
			case "/containers/" + memoryWorker + "/json":
				return &http.Response{StatusCode: 404, Body: http.NoBody}, nil
			case "/containers/" + memoryProxy + "/json":
				<-r.Context().Done()
				return nil, r.Context().Err()
			}
			t.Fatalf("unexpected request: %s", r.URL)
			return nil, nil
		})
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		var snap DockerMemorySnapshot
		b.collectDockerMemoryInventory(ctx, &snap)
		if snap.InventoryReady || snap.UnknownComponents != 4 || snap.InventoryError != "inspect container failed" {
			t.Fatalf("inventory after timeout: %+v", snap)
		}
	})
}
