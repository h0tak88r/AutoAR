package sandbox

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
)

// fakeDockerConflict routes container create/inspect/remove against an
// in-memory holder so createContainer's 409 path can be exercised without a
// Docker daemon.
type fakeDockerConflict struct {
	mu          sync.Mutex
	creates     int
	removes     []string
	inspected   []string
	holder      *holderSpec
	createAfter int // first createAfter creates return 409
	// swapOnInspect: when set, the fake resolves this name->ID mapping for
	// DELETE requests instead of the holder's ID, simulating a foreign
	// container taking the name between the inspect and the remove.
}
type holderSpec struct {
	id    string
	image string
	env   []string
	labels
}
type labels map[string]string

func (f *fakeDockerConflict) handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/containers/create":
			f.creates++
			if f.creates <= f.createAfter {
				w.WriteHeader(http.StatusConflict)
				_, _ = w.Write([]byte("Conflict. The container name is already in use."))
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]string{"Id": "fresh-" + fmt.Sprint(f.creates)})
		case r.Method == http.MethodGet && len(r.URL.Path) > len("/containers/") && r.URL.Path[len(r.URL.Path)-5:] == "/json":
			name := r.URL.Path[len("/containers/") : len(r.URL.Path)-5]
			f.inspected = append(f.inspected, name)
			if f.holder == nil {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"Id": f.holder.id,
				"Config": map[string]any{
					"Image":  f.holder.image,
					"Env":    f.holder.env,
					"Labels": f.holder.labels,
				},
			})
		case r.Method == http.MethodDelete && len(r.URL.Path) > len("/containers/"):
			name := r.URL.Path[len("/containers/"):]
			f.removes = append(f.removes, name)
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
	})
}

func newConflictBackend(t *testing.T, fake *fakeDockerConflict) *DockerBackend {
	t.Helper()
	b := NewDockerBackend(DockerConfig{WorkspaceRoot: t.TempDir(), AuditRoot: t.TempDir()})
	srv := httptest.NewServer(fake.handler())
	t.Cleanup(srv.Close)
	transport := b.http.Transport.(*http.Transport)
	transport.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", srv.Listener.Addr().String())
	}
	t.Cleanup(transport.CloseIdleConnections)
	return b
}

func conflictSpec(taskID string) map[string]any {
	return map[string]any{
		"Image": "artex-egress:latest",
		"Labels": map[string]string{
			LabelTask:      taskID,
			LabelComponent: ComponentProxy,
			LabelManagedBy: ManagedByRunner,
		},
		"Env": []string{"ARTEX_TASK_ID=" + taskID, "ARTEX_SCOPE_DOMAINS=example.com"},
	}
}

// TestCreateConflictReclaimsMatchingHolder: even a holder that matches the
// spec in labels, image and env is NEVER adopted — the inspect does not
// compare privileged, capabilities, network mode, mounts, user or DNS, so the
// only state the runner can vouch for is a fresh create from the current
// spec. A matching holder is removed by ID and recreated.
func TestCreateConflictReclaimsMatchingHolder(t *testing.T) {
	spec := conflictSpec("t1")
	fake := &fakeDockerConflict{createAfter: 1, holder: &holderSpec{
		id:     "existing-proxy",
		image:  "artex-egress:latest",
		env:    []string{"ARTEX_TASK_ID=t1", "ARTEX_SCOPE_DOMAINS=example.com", "EXTRA=1"},
		labels: labels{LabelTask: "t1", LabelComponent: ComponentProxy, LabelManagedBy: ManagedByRunner},
	}}
	b := newConflictBackend(t, fake)
	id, err := b.createContainer(context.Background(), "artex-egress-t1", spec)
	if err != nil {
		t.Fatalf("createContainer = %v, want reclaim+recreate", err)
	}
	if id == "existing-proxy" {
		t.Fatal("createContainer adopted a holder instead of recreating it")
	}
	if len(fake.removes) != 1 {
		t.Fatalf("matching holder must be reclaimed, got removes %v", fake.removes)
	}
	// The reclaim must delete by the inspected holder's ID, never by name.
	if fake.removes[0] != "existing-proxy" {
		t.Fatalf("reclaim must remove holder by ID %q, got remove of %q", "existing-proxy", fake.removes[0])
	}
}

func TestCreateConflictReclaimsOutdatedHolder(t *testing.T) {
	spec := conflictSpec("t1")
	// Same task, but the holder predates a scope change: its env lacks the
	// ARTEX_SCOPE_DOMAINS the spec carries. Every runner-managed same-task
	// holder is reclaimed regardless (no holder is ever adopted), so a stale
	// scope can never survive a 409.
	fake := &fakeDockerConflict{createAfter: 1, holder: &holderSpec{
		id:     "stale-proxy",
		image:  "artex-egress:latest",
		env:    []string{"ARTEX_TASK_ID=t1"},
		labels: labels{LabelTask: "t1", LabelComponent: ComponentProxy, LabelManagedBy: ManagedByRunner},
	}}
	b := newConflictBackend(t, fake)
	id, err := b.createContainer(context.Background(), "artex-egress-t1", spec)
	if err != nil {
		t.Fatalf("createContainer = %v, want reclaim+recreate", err)
	}
	if id == "stale-proxy" {
		t.Fatal("createContainer adopted a stale-scope holder")
	}
	if len(fake.removes) != 1 {
		t.Fatalf("want exactly one reclaim, got removes %v", fake.removes)
	}
	// The reclaim must delete by the inspected holder's ID, never by name:
	// a foreign container that takes the name between the inspect and the
	// remove must not be deletable through this path.
	if fake.removes[0] != "stale-proxy" {
		t.Fatalf("reclaim must remove holder by ID %q, got remove of %q", "stale-proxy", fake.removes[0])
	}
}

// TestCreateConflictReclaimsRemovedSpecKey: once #821/#910 land, the spec may
// REMOVE an ARTEX_* key (unset ARTEX_DENY_RULES / ARTEX_EGRESS_UPSTREAM). The
// holder that still carries the old value must be reclaimed, not adopted.
func TestCreateConflictReclaimsRemovedSpecKey(t *testing.T) {
	spec := conflictSpec("t1")
	// Same task and image, spec is a subset of the holder env, but the
	// holder carries an ARTEX_* key the spec no longer sets.
	fake := &fakeDockerConflict{createAfter: 1, holder: &holderSpec{
		id:     "stale-rules",
		image:  "artex-egress:latest",
		env:    []string{"ARTEX_TASK_ID=t1", "ARTEX_SCOPE_DOMAINS=example.com", "ARTEX_DENY_RULES=old-value"},
		labels: labels{LabelTask: "t1", LabelComponent: ComponentProxy, LabelManagedBy: ManagedByRunner},
	}}
	b := newConflictBackend(t, fake)
	id, err := b.createContainer(context.Background(), "artex-egress-t1", spec)
	if err != nil {
		t.Fatalf("createContainer = %v, want reclaim+recreate", err)
	}
	if id == "stale-rules" {
		t.Fatal("createContainer adopted a holder carrying a removed ARTEX_* key")
	}
	if len(fake.removes) != 1 {
		t.Fatalf("want exactly one reclaim, got removes %v", fake.removes)
	}
	if fake.removes[0] != "stale-rules" {
		t.Fatalf("reclaim must remove holder by ID, got remove of %q", fake.removes[0])
	}
}

// TestCreateConflictVanishedHolderNeverRemovesByName: when the holder vanishes
// (inspect 404), the reclaim must go straight to the recreate without any
// remove call - a remove-by-name there could delete a foreign container that
// took the name in the meantime.
func TestCreateConflictVanishedHolderNeverRemovesByName(t *testing.T) {
	fake := &fakeDockerConflict{createAfter: 1, holder: nil}
	b := newConflictBackend(t, fake)
	id, err := b.createContainer(context.Background(), "artex-egress-t1", conflictSpec("t1"))
	if err != nil {
		t.Fatalf("createContainer = %v, want recreate after vanished holder", err)
	}
	if id == "" {
		t.Fatal("createContainer returned empty ID")
	}
	if len(fake.removes) != 0 {
		t.Fatalf("vanished holder must not trigger any remove, got removes %v", fake.removes)
	}
}

// TestCreateConflictRefusesSpecWithoutLabels: when the spec's labels are
// missing or of an unexpected type, same-task ownership cannot be proven from
// the managed-by label alone — the reclaim must refuse instead of removing a
// holder that only looks runner-managed.
func TestCreateConflictRefusesSpecWithoutLabels(t *testing.T) {
	// Each subtest gets a fresh fake so the 409-on-first-create state is
	// not consumed by the previous subtest.
	newFake := func() *fakeDockerConflict {
		return &fakeDockerConflict{createAfter: 1, holder: &holderSpec{
			id:     "managed-holder",
			image:  "artex-egress:latest",
			env:    []string{"ARTEX_TASK_ID=t1", "ARTEX_SCOPE_DOMAINS=example.com"},
			labels: labels{LabelTask: "t1", LabelComponent: ComponentProxy, LabelManagedBy: ManagedByRunner},
		}}
	}
	for name, mutate := range map[string]func(map[string]any){
		"missing labels":   func(spec map[string]any) { delete(spec, "Labels") },
		"wrong label type": func(spec map[string]any) { spec["Labels"] = []string{"not", "a", "map"} },
		"nil labels":       func(spec map[string]any) { spec["Labels"] = nil },
	} {
		t.Run(name, func(t *testing.T) {
			spec := conflictSpec("t1")
			mutate(spec)
			fake := newFake()
			b := newConflictBackend(t, fake)
			_, err := b.createContainer(context.Background(), "artex-egress-t1", spec)
			if err == nil {
				t.Fatal("createContainer reclaimed a holder without provable same-task ownership")
			}
			if len(fake.removes) != 0 {
				t.Fatalf("holder must never be removed on unprovable ownership, got removes %v", fake.removes)
			}
		})
	}
}

func TestCreateConflictRefusesForeignHolder(t *testing.T) {
	spec := conflictSpec("t1")
	fake := &fakeDockerConflict{createAfter: 1, holder: &holderSpec{
		id:     "foreign",
		image:  "artex-egress:latest",
		env:    []string{"ARTEX_TASK_ID=t1", "ARTEX_SCOPE_DOMAINS=example.com"},
		labels: labels{}, // no runner trust labels
	}}
	b := newConflictBackend(t, fake)
	_, err := b.createContainer(context.Background(), "artex-egress-t1", spec)
	if err == nil {
		t.Fatal("createContainer adopted a foreign container")
	}
	if len(fake.removes) != 0 {
		t.Fatalf("foreign holder must never be removed, got removes %v", fake.removes)
	}
}

func TestCreateConflictRefusesOtherTasksHolder(t *testing.T) {
	spec := conflictSpec("t1")
	fake := &fakeDockerConflict{createAfter: 1, holder: &holderSpec{
		id:     "other-task-proxy",
		image:  "artex-egress:latest",
		env:    []string{"ARTEX_TASK_ID=t2", "ARTEX_SCOPE_DOMAINS=example.com"},
		labels: labels{LabelTask: "t2", LabelComponent: ComponentProxy, LabelManagedBy: ManagedByRunner},
	}}
	b := newConflictBackend(t, fake)
	_, err := b.createContainer(context.Background(), "artex-egress-t1", spec)
	if err == nil {
		t.Fatal("createContainer adopted another task's container")
	}
	if len(fake.removes) != 0 {
		t.Fatalf("another task's holder must never be removed, got removes %v", fake.removes)
	}
}
