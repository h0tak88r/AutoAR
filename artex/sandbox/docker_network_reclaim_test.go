package sandbox

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

const poolsFullMessage = "all predefined address pools have been fully subnetted"

type engineNetwork struct {
	id, name string
	labels   map[string]string
}

type engineContainer struct {
	id, name, networkMode string
	labels                map[string]string
	networks              map[string]string // network name -> network ID, "" before the first start
}

// networkEngine is a Docker Engine fake that keeps networks and containers.
// Like the engine, it has a limited number of address ranges and refuses a
// container on a missing network. It records removals that would break a
// container; the real engine allows them when the container is stopped.
type networkEngine struct {
	mu         sync.Mutex
	limit      int
	seq        int
	networks   []*engineNetwork
	containers []*engineContainer
	creates    map[string]int // network name -> create requests
	deleted    []string       // network names
	broken     []string       // removals of a network in use
	listCode   int            // status of the container list, 0 means 200

	onContainerList   func() // called without the lock
	onContainerListed func() // the same, after the list was taken
	onNetworkCreated  func(name string)
}

func newNetworkEngine(limit int) *networkEngine {
	e := &networkEngine{limit: limit, creates: map[string]int{}}
	e.addNetwork(DefaultEgressNet, map[string]string{LabelManagedBy: ManagedByRunner})
	return e
}

func (e *networkEngine) addNetwork(name string, labels map[string]string) *engineNetwork {
	e.seq++
	n := &engineNetwork{id: fmt.Sprintf("net-%d", e.seq), name: name, labels: labels}
	e.networks = append(e.networks, n)
	return n
}

func (e *networkEngine) addTaskNetwork(taskID string) *engineNetwork {
	return e.addNetwork(DefaultTaskNetPrefix+taskID, map[string]string{LabelManagedBy: ManagedByRunner, LabelTask: taskID})
}

func (e *networkEngine) network(ref string) *engineNetwork {
	for _, n := range e.networks {
		if n.name == ref || n.id == ref {
			return n
		}
	}
	return nil
}

func (e *networkEngine) usedBy(n *engineNetwork) string {
	for _, c := range e.containers {
		if _, ok := c.networks[n.name]; ok || c.networkMode == n.name || c.networkMode == n.id {
			return c.name
		}
	}
	return ""
}

func (e *networkEngine) names() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	var out []string
	for _, n := range e.networks {
		out = append(out, n.name)
	}
	return out
}

func (e *networkEngine) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p := r.URL.Path
	if r.Method == http.MethodGet && p == "/containers/json" && e.onContainerList != nil {
		e.onContainerList()
	}
	if r.Method == http.MethodGet && p == "/containers/json" && e.onContainerListed != nil {
		defer e.onContainerListed() // runs after the unlock
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	fail := func(code int, msg string) {
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(map[string]string{"message": msg})
	}
	switch {
	case r.Method == http.MethodGet && p == "/networks":
		// The label filter is ignored on purpose: the runner must check labels itself.
		out := []map[string]any{}
		for i, n := range e.networks {
			out = append(out, map[string]any{"Id": n.id, "Name": n.name, "Labels": n.labels, "Driver": "bridge",
				"IPAM": map[string]any{"Config": []map[string]string{{"Subnet": fmt.Sprintf("172.20.%d.0/24", i)}}}})
		}
		_ = json.NewEncoder(w).Encode(out)
	case r.Method == http.MethodPost && p == "/networks/create":
		var spec struct {
			Name   string
			Labels map[string]string
		}
		_ = json.NewDecoder(r.Body).Decode(&spec)
		e.creates[spec.Name]++
		if len(e.networks) >= e.limit {
			fail(http.StatusInternalServerError, poolsFullMessage)
			return
		}
		n := e.addNetwork(spec.Name, spec.Labels)
		if e.onNetworkCreated != nil {
			e.mu.Unlock()
			e.onNetworkCreated(spec.Name)
			e.mu.Lock()
		}
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]string{"Id": n.id})
	case r.Method == http.MethodPost && strings.HasSuffix(p, "/connect"):
		w.WriteHeader(http.StatusOK)
	case r.Method == http.MethodGet && strings.HasPrefix(p, "/networks/"):
		n := e.network(strings.TrimPrefix(p, "/networks/"))
		if n == nil {
			fail(http.StatusNotFound, "no such network")
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"Id": n.id, "Driver": "bridge", "Internal": n.name != DefaultEgressNet, "Labels": n.labels,
			"Options": map[string]string{bridgeIPv4Mode: "isolated", bridgeInhibitIPv4: "true"}})
	case r.Method == http.MethodDelete && strings.HasPrefix(p, "/networks/"):
		n := e.network(strings.TrimPrefix(p, "/networks/"))
		if n == nil {
			fail(http.StatusNotFound, "no such network")
			return
		}
		if by := e.usedBy(n); by != "" {
			e.broken = append(e.broken, n.name+" used by "+by)
		}
		e.deleted = append(e.deleted, n.name)
		e.networks = slices.DeleteFunc(e.networks, func(x *engineNetwork) bool { return x == n })
		w.WriteHeader(http.StatusNoContent)
	case r.Method == http.MethodGet && p == "/containers/json":
		if e.listCode != 0 {
			fail(e.listCode, "synthetic failure")
			return
		}
		if r.URL.Query().Get("all") != "true" {
			fail(http.StatusBadRequest, "stopped containers left out")
			return
		}
		out := []map[string]any{}
		for _, c := range e.containers {
			nets := map[string]any{}
			for name, id := range c.networks {
				nets[name] = map[string]string{"NetworkID": id}
			}
			out = append(out, map[string]any{"Id": c.id, "Labels": c.labels, "State": "exited",
				"HostConfig": map[string]string{"NetworkMode": c.networkMode}, "NetworkSettings": map[string]any{"Networks": nets}})
		}
		_ = json.NewEncoder(w).Encode(out)
	case r.Method == http.MethodPost && p == "/containers/create":
		var spec struct {
			Labels     map[string]string
			HostConfig struct{ NetworkMode string }
		}
		_ = json.NewDecoder(r.Body).Decode(&spec)
		n := e.network(spec.HostConfig.NetworkMode)
		if n == nil {
			fail(http.StatusNotFound, "network "+spec.HostConfig.NetworkMode+" not found")
			return
		}
		e.seq++
		c := &engineContainer{id: fmt.Sprintf("ctr-%d", e.seq), name: r.URL.Query().Get("name"), labels: spec.Labels,
			networkMode: n.name, networks: map[string]string{n.name: n.id}}
		e.containers = append(e.containers, c)
		_ = json.NewEncoder(w).Encode(map[string]string{"Id": c.id})
	case r.Method == http.MethodPost && strings.HasSuffix(p, "/start"):
		id := strings.TrimSuffix(strings.TrimPrefix(p, "/containers/"), "/start")
		for _, c := range e.containers {
			if c.id == id && e.network(c.networkMode) != nil {
				w.WriteHeader(http.StatusNoContent)
				return
			}
		}
		fail(http.StatusNotFound, "no such container or network")
	case r.Method == http.MethodDelete && strings.HasPrefix(p, "/containers/"):
		ref := strings.TrimPrefix(p, "/containers/")
		e.containers = slices.DeleteFunc(e.containers, func(c *engineContainer) bool { return c.id == ref || c.name == ref })
		w.WriteHeader(http.StatusNoContent)
	default:
		http.NotFound(w, r)
	}
}

func newNetworkEngineBackend(t *testing.T, e *networkEngine) *DockerBackend {
	t.Helper()
	b := newFakeDockerBackend(t, e)
	b.cfg.WorkspaceRoot, b.cfg.HostWorkspaceRoot = t.TempDir(), t.TempDir()
	b.cfg.AuditRoot, b.cfg.HostAuditRoot = t.TempDir(), t.TempDir()
	return b
}

func (e *networkEngine) assertNothingBroken(t *testing.T) {
	t.Helper()
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(e.broken) > 0 {
		t.Fatalf("removed networks in use: %v", e.broken)
	}
}

// orphan adds a network without containers of a task the runner tracks.
func (e *networkEngine) orphan(b *DockerBackend, taskID string) *engineNetwork {
	n := e.addTaskNetwork(taskID)
	seedTask(b, taskID, "", "", n.id)
	return n
}

func TestFullAddressPoolsReclaimUnusedTaskNetworks(t *testing.T) {
	e := newNetworkEngine(4)
	for _, id := range []string{"1", "2", "3"} {
		e.addTaskNetwork(id)
	}
	b := newNetworkEngineBackend(t, e)
	if n, err := b.Recover(t.Context()); err != nil || n != 3 {
		t.Fatalf("Recover = %d, %v, want the three tasks", n, err)
	}
	if _, err := b.ensureTask(t.Context(), "9", nil, nil, nil); err != nil {
		t.Fatalf("new task while unused networks hold every range: %v", err)
	}
	if e.creates["artex-task-9"] != 2 {
		t.Fatalf("create requests = %d, want 2", e.creates["artex-task-9"])
	}
	// A task whose network was removed gets a new one with its next command.
	if _, err := b.ensureTask(t.Context(), "1", nil, nil, nil); err != nil {
		t.Fatalf("next command of a reclaimed task: %v", err)
	}
	if e.network("artex-task-1") == nil {
		t.Fatal("the network was not created again")
	}
	// Delete settles a task whose network is already gone.
	if err := b.Delete(t.Context(), "2"); err != nil {
		t.Fatalf("delete of a reclaimed task: %v", err)
	}
	e.assertNothingBroken(t)
}

func TestFullAddressPoolsWithoutUnusedNetworksFailAfterOneRetry(t *testing.T) {
	e := newNetworkEngine(2)
	e.addNetwork("someone-elses", nil)
	b := newNetworkEngineBackend(t, e)
	if _, err := b.ensureTask(t.Context(), "9", nil, nil, nil); !errors.Is(err, errAddressPoolsFull) {
		t.Fatalf("err = %v, want the full pools", err)
	}
	if e.creates["artex-task-9"] != 2 || len(e.deleted) != 0 {
		t.Fatalf("create requests = %d, deleted = %v; want 2 and none", e.creates["artex-task-9"], e.deleted)
	}
}

func TestOtherNetworkErrorsAreNotRetried(t *testing.T) {
	creates := 0
	b := newFakeDockerBackend(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/networks/create" {
			creates++
			http.Error(w, "synthetic failure", http.StatusInternalServerError)
			return
		}
		http.NotFound(w, r)
	}))
	err := b.ensureNetwork(t.Context(), "artex-task-9", true, "9")
	if err == nil || errors.Is(err, errAddressPoolsFull) || creates != 1 {
		t.Fatalf("err = %v, creates = %d, want one plain failure", err, creates)
	}
}

func TestReclaimRemovesOnlyUnusedNetworksOfTrackedTasks(t *testing.T) {
	e := newNetworkEngine(100)
	b := newNetworkEngineBackend(t, e)
	e.orphan(b, "1")
	keep := []string{DefaultEgressNet}
	add := func(name string, labels map[string]string) {
		e.addNetwork(name, labels)
		keep = append(keep, name)
	}
	for _, id := range []string{"2", "3", "4", "5", "7", "8"} {
		seedTask(b, id, "", "", "")
	}
	add("artex-task-2", map[string]string{LabelManagedBy: "someone-else", LabelTask: "2"})
	add("artex-task-3", map[string]string{LabelTask: "3"})
	add("artex-task-4", map[string]string{LabelManagedBy: ManagedByRunner})
	add("artex-task-5", nil)
	add("artex-task-6", map[string]string{LabelManagedBy: ManagedByRunner, LabelTask: "7"})
	add("other-8", map[string]string{LabelManagedBy: ManagedByRunner, LabelTask: "8"})
	add("artex-task-9", map[string]string{LabelManagedBy: ManagedByRunner, LabelTask: "9"}) // not tracked

	// Attached: a stopped worker, one that never started (name only), one created
	// with the network's ID, and a foreign container joined by hand.
	use := func(taskID, mode string, joined bool) {
		n := e.orphan(b, taskID)
		keep = append(keep, n.name)
		c := &engineContainer{id: "ctr-" + taskID, name: "ctr-" + taskID, networkMode: mode}
		if mode == "ID" {
			c.networkMode = n.id
		}
		if joined {
			c.networks = map[string]string{n.name: n.id}
		}
		e.containers = append(e.containers, c)
	}
	use("20", "artex-task-20", true)
	use("21", "artex-task-21", false)
	use("22", "ID", false)
	use("23", "bridge", true)

	removed, err := b.reclaimTaskNetworks(t.Context())
	if err != nil || removed != 1 {
		t.Fatalf("reclaim = %d, %v, want 1 removed", removed, err)
	}
	if got := e.names(); !slices.Equal(got, keep) {
		t.Fatalf("networks left = %v, want %v", got, keep)
	}
}

func TestReclaimKeepsNetworksWhenContainersAreUnknown(t *testing.T) {
	e := newNetworkEngine(100)
	b := newNetworkEngineBackend(t, e)
	e.orphan(b, "1")
	e.listCode = http.StatusInternalServerError
	if removed, err := b.reclaimTaskNetworks(t.Context()); err == nil || removed != 0 || len(e.deleted) != 0 {
		t.Fatalf("reclaim = %d, %v, deleted %v; want an error and nothing removed", removed, err, e.deleted)
	}
}

// A network without a container yet belongs to a task being set up.
func TestReclaimSkipsNetworkBetweenCreateAndAttach(t *testing.T) {
	e := newNetworkEngine(100)
	b := newNetworkEngineBackend(t, e)
	var removed int
	var rerr error
	e.onNetworkCreated = func(string) { removed, rerr = b.reclaimTaskNetworks(context.Background()) }
	if _, err := b.ensureTask(t.Context(), "9", nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	if rerr != nil || removed != 0 || len(e.deleted) != 0 {
		t.Fatalf("reclaim during setup removed %d (%v), err %v", removed, e.deleted, rerr)
	}
}

// waitsForTaskLock reports whether a task setup is blocked on its lifecycle lock.
func waitsForTaskLock() bool {
	buf := make([]byte, 1<<20)
	for g := range strings.SplitSeq(string(buf[:runtime.Stack(buf, true)]), "\n\n") {
		if strings.Contains(g, "sync.(*Mutex).Lock") && strings.Contains(g, "ensureTaskStateCapture") {
			return true
		}
	}
	return false
}

// A command that arrives between the container check and the removal waits, then
// creates the network again.
func TestCommandDuringReclaimWaitsAndRecreatesTheNetwork(t *testing.T) {
	e := newNetworkEngine(100)
	b := newNetworkEngineBackend(t, e)
	old := e.orphan(b, "1").id
	done := make(chan error, 1)
	lists := 0
	e.onContainerList = func() {
		// The second list is the check under the task's lock.
		if lists++; lists != 2 {
			return
		}
		go func() {
			_, err := b.ensureTask(context.Background(), "1", nil, nil, nil)
			done <- err
		}()
		deadline := time.After(10 * time.Second)
		for !waitsForTaskLock() {
			select {
			case <-deadline:
				t.Error("the command did not reach the task lock")
				return
			case err := <-done:
				done <- err
				t.Error("the command did not wait for the removal")
				return
			case <-time.After(time.Millisecond):
			}
		}
	}
	if n, err := b.reclaimTaskNetworks(t.Context()); err != nil || n != 1 {
		t.Fatalf("reclaim = %d, %v", n, err)
	}
	if err := <-done; err != nil {
		t.Fatalf("command: %v", err)
	}
	if n := e.network("artex-task-1"); n == nil || n.id == old {
		t.Fatalf("network = %+v, want a new one", n)
	}
	e.assertNothingBroken(t)
}

// The network of a running task is kept without touching the task's lock, so a
// slow Docker cannot delay its stop.
func TestReclaimDoesNotLockTasksWithNetworksInUse(t *testing.T) {
	e := newNetworkEngine(100)
	b := newNetworkEngineBackend(t, e)
	n := e.orphan(b, "1")
	e.containers = append(e.containers, &engineContainer{id: "w", name: "w", networkMode: n.name})
	lists := 0
	e.onContainerList = func() {
		lists++
		if tc := b.tasks["1"]; !tc.cleanupMu.TryLock() {
			t.Error("the lock of a running task is held during the container list")
		} else {
			tc.cleanupMu.Unlock()
		}
	}
	if removed, err := b.reclaimTaskNetworks(t.Context()); err != nil || removed != 0 || lists != 1 {
		t.Fatalf("reclaim = %d, %v after %d container lists, want none removed after one", removed, err, lists)
	}
}

// A task that gets its worker after the first container list is running: it is
// skipped without a second list under its lock.
func TestReclaimSkipsTaskStartedAfterTheFirstCheck(t *testing.T) {
	e := newNetworkEngine(100)
	b := newNetworkEngineBackend(t, e)
	e.orphan(b, "1")
	lists := 0
	e.onContainerList = func() { lists++ }
	e.onContainerListed = func() {
		e.onContainerListed = nil
		if _, err := b.ensureTask(context.Background(), "1", nil, nil, nil); err != nil {
			t.Error(err)
		}
	}
	if removed, err := b.reclaimTaskNetworks(t.Context()); err != nil || removed != 0 || lists != 1 {
		t.Fatalf("reclaim = %d, %v after %d container lists, want none removed after one", removed, err, lists)
	}
	e.assertNothingBroken(t)
}

func TestReclaimWaitEndsWithTheCaller(t *testing.T) {
	b := newNetworkEngineBackend(t, newNetworkEngine(100))
	b.reclaiming <- struct{}{} // another task is reclaiming
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	if _, err := b.reclaimTaskNetworks(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want the caller's deadline", err)
	}
}

// Tasks start and stop while the pools are short: no network in use is removed
// and no start fails.
func TestConcurrentTasksReclaimNetworks(t *testing.T) {
	const tasks = 8
	e := newNetworkEngine(tasks + 2)
	b := newNetworkEngineBackend(t, e)
	for i := range tasks + 1 {
		e.orphan(b, fmt.Sprint(100+i))
	}
	var wg sync.WaitGroup
	for i := range tasks {
		wg.Go(func() {
			id := fmt.Sprint(i + 1)
			for round := range 15 {
				if _, err := b.ensureTask(context.Background(), id, nil, nil, nil); err != nil {
					t.Errorf("task %s round %d: %v", id, round, err)
					return
				}
				// Containers vanish behind the runner's back, as after a prune.
				e.mu.Lock()
				e.containers = slices.DeleteFunc(e.containers, func(c *engineContainer) bool { return c.labels[LabelTask] == id })
				e.mu.Unlock()
				if round%3 == 0 {
					if err := b.Delete(context.Background(), id); err != nil {
						t.Errorf("delete %s: %v", id, err)
					}
				}
			}
		})
	}
	wg.Wait()
	e.assertNothingBroken(t)
}
