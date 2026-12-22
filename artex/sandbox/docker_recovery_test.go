package sandbox

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func TestDockerRecoveredWorkerStartsAfterProxyReconciliation(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	b := NewDockerBackend(DockerConfig{WorkspaceRoot: root, AuditRoot: root})
	labels := func(component string) map[string]string {
		// A worker created by this runner carries the policy mode; one without
		// it is replaced (see TestDockerReplacesWorkerCreatedWithAnotherPolicyMode).
		return map[string]string{
			LabelManagedBy: ManagedByRunner, LabelTask: "t1", LabelComponent: component,
			LabelLandlock: LandlockEnforce,
		}
	}
	var proxyStarted, workerStarted, oldProxyRemoved atomic.Bool
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + r.URL.Path {
		case "GET /containers/json":
			_ = json.NewEncoder(w).Encode([]any{
				map[string]any{"Id": "old-proxy", "Labels": labels(ComponentProxy), "State": "exited"},
				map[string]any{"Id": "old-worker", "Labels": labels(ComponentWorker), "State": "exited"},
			})
		case "GET /networks/artex-task-t1":
			_ = json.NewEncoder(w).Encode(map[string]any{"Internal": true, "Driver": "bridge", "Options": fakeIsolatedBridgeOptions(), "Labels": labels(ComponentWorker)})
		case "GET /networks/egress-net":
			_, _ = w.Write([]byte("{}"))
		case "GET /networks":
			_, _ = w.Write([]byte(`[{"Name":"egress-net","Driver":"bridge","IPAM":{"Config":[{"Subnet":"172.18.0.0/16"}]}}]`))
		case "DELETE /containers/old-proxy":
			oldProxyRemoved.Store(true)
			w.WriteHeader(http.StatusNoContent)
		case "DELETE /containers/artex-egress-t1", "POST /networks/egress-net/connect":
			w.WriteHeader(http.StatusNoContent)
		case "POST /containers/create":
			if name := r.URL.Query().Get("name"); name != "artex-egress-t1" {
				t.Errorf("unexpected container creation: %s", name)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]string{"Id": "new-proxy"})
		case "POST /containers/new-proxy/start":
			proxyStarted.Store(true)
			w.WriteHeader(http.StatusNoContent)
		case "GET /containers/old-worker/json":
			_, _ = w.Write([]byte(`{"HostConfig":{"ExtraHosts":[]}}`))
		case "POST /containers/old-worker/start":
			if !proxyStarted.Load() {
				t.Error("worker started before the proxy was reconciled")
			}
			workerStarted.Store(true)
			w.WriteHeader(http.StatusNoContent)
		case "POST /containers/old-worker/exec":
			if !workerStarted.Load() {
				http.Error(w, "worker is not running", http.StatusConflict)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]string{"Id": "exec-1"})
		case "POST /exec/exec-1/start":
			w.WriteHeader(http.StatusOK)
		case "GET /exec/exec-1/json":
			_, _ = w.Write([]byte("{\"ExitCode\":0,\"Running\":false}"))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(fake.Close)
	transport := b.http.Transport.(*http.Transport)
	transport.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", fake.Listener.Addr().String())
	}
	t.Cleanup(transport.CloseIdleConnections)
	if n, err := b.Recover(ctx); err != nil || n != 1 {
		t.Fatalf("Recover = %d, %v, want 1 task", n, err)
	}
	// Recover does not know the proxy's scope or never-list: it removes it.
	if !oldProxyRemoved.Load() {
		t.Fatal("Recover kept the old proxy")
	}
	res, err := b.Exec(ctx, "t1", ExecRequest{Argv: []string{"true"}, TimeoutMS: 1000})
	if err != nil || res.ExitCode != 0 {
		t.Fatalf("Exec after recovery = %+v, %v", res, err)
	}
}
