package sandbox

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// DockerConfig configures the DockerBackend for artex-runner.
type DockerConfig struct {
	MCPProfiles       map[string]MCPProfile // administrator-owned; never populated from exec requests
	SocketPath        string                // default /var/run/docker.sock
	WorkerImage       string                // default artex-worker:local
	ProxyImage        string                // default artex-egress-proxy:local
	WorkspaceRoot     string                // panel/runner path, default /app/data/tasks
	HostWorkspaceRoot string                // host path used in Docker bind mounts (defaults to WorkspaceRoot)
	AuditRoot         string                // proxy-only egress audit log dir (never mounted into worker)
	HostAuditRoot     string                // host path used in Docker bind mounts for AuditRoot
	KeysRoot          string                // key dir (jwt.key, secret.key); resolved only to refuse extra binds into it
	HostKeysRoot      string                // host path backing KeysRoot, for the refused-roots gate
	TaskNetPrefix     string                // default artex-task-
	EgressNet         string                // default egress-net
	// TaskDNS overrides the DNS servers of the egress proxy. The worker does
	// not resolve names, so it keeps no DNS configuration. Empty keeps
	// Docker's default (the embedded resolver at 127.0.0.11). On Docker
	// Desktop, and any host where the embedded resolver forwards to a slow
	// upstream, per-request DNS overhead can exceed the egress proxy's
	// resolve budget; explicit servers keep it low.
	TaskDNS []string
	// CaptureUpstream is the recording proxy's host:port on CaptureNet. Set, a
	// task's egress proxy is chained to it while an exec request says capture
	// is on, and every new worker mounts the task's capture CA directory
	// read-only at WorkerCaptureDir. Empty keeps traffic capture out of the
	// sandbox (the proxy dials targets directly, as before).
	CaptureUpstream string
	// CaptureNet is the internal network a chained proxy reaches the recording
	// proxy on (default capture-net). Only the panel and the chained proxies
	// are on it; a proxy joins it while it is chained and its subnet is on
	// every proxy's never-list.
	CaptureNet string
	// WorkerMemoryMiB limits each new Docker worker. Zero uses the 2 GiB default.
	WorkerMemoryMiB int64
	// WorkerKVM hands /dev/kvm to the task worker so an Android emulator runs
	// with hardware acceleration instead of TCG. Off by default: the device
	// lets the agent create virtual machines, which widens the sandbox.
	WorkerKVM bool
	// WorkerKVMGID is the group of /dev/kvm on the host (usually root:kvm 0660).
	// The worker runs as uid 10001, so it needs this supplementary group to open
	// the device. 0 adds no group.
	WorkerKVMGID int
}

// captureRequest is the capture state one exec request asks for.
type captureRequest struct {
	on    bool
	token string // ExecCapture.Token
}

// labelCaptureCA marks a worker created with the capture CA mount.
const labelCaptureCA = "artex.capture_ca"

// captureCAFile is the recording CA inside a task's capture directory.
const captureCAFile = "ca.pem"

// captureEnvNames are the CA variables proxyEnv sets for local Bash; in the
// worker they name the capture CA, or are dropped when capture is not chained.
var captureEnvNames = []string{"SSL_CERT_FILE", "CURL_CA_BUNDLE", "REQUESTS_CA_BUNDLE", "GIT_SSL_CAINFO", "NODE_EXTRA_CA_CERTS"}

type taskContainers struct {
	mcps      map[string]*mcpContainer // protected by cleanupMu
	mcpEpoch  uint64                   // protected by mu; invalidates calls arriving before pause/delete
	taskID    string
	workerID  string
	proxyID   string
	proxyAddr string
	netName   string
	scopeHash string
	// capture is the traffic capture state the last exec request asked for,
	// when the runner has a capture upstream, and captureToken the capture
	// token it carried; workerCapture says the worker has the capture CA
	// mount. All three are protected by cleanupMu.
	capture       bool
	captureToken  string
	workerCapture bool
	// cleanupMu serializes creation, recovery on exec, and cleanup for this task.
	// Commands may execute concurrently, but lifecycle changes share this lock.
	cleanupMu sync.Mutex
}

// cleanupTimeout bounds Docker calls that must still complete after the
// caller's request context is gone (a paused or deleted task). Cleanup never
// inherits cancellation: a cancelled request must not turn into a silent no-op
// while a worker or proxy keeps running.
const cleanupTimeout = 30 * time.Second

// cleanupContext detaches from ctx cancellation and applies a fresh bound.
func cleanupContext(ctx context.Context) (context.Context, context.CancelFunc) {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithTimeout(context.WithoutCancel(ctx), cleanupTimeout)
}

// DockerBackend implements Backend using Docker Engine's Unix socket REST API.
type DockerBackend struct {
	cfg            DockerConfig
	http           *http.Client
	mu             sync.Mutex
	tasks          map[string]*taskContainers
	runtimeChecked bool
	runtimeGVisor  bool
	// hostRootMu guards cfg.HostWorkspaceRoot, cfg.HostAuditRoot and
	// cfg.HostKeysRoot: tasks are set up concurrently and each setup may
	// record a host root discovered from the runner's own mounts.
	hostRootMu sync.Mutex
	// engineKnown/podman record which engine answered /_ping.
	engineKnown atomic.Bool
	podman      atomic.Bool
}

// hostRoot reads one of the host roots hostRootMu guards.
func (b *DockerBackend) hostRoot(field *string) string {
	b.hostRootMu.Lock()
	defer b.hostRootMu.Unlock()
	return *field
}

// setHostRoot records a discovered host root in a field hostRootMu guards.
func (b *DockerBackend) setHostRoot(field *string, v string) {
	b.hostRootMu.Lock()
	defer b.hostRootMu.Unlock()
	*field = v
}

func (b *DockerBackend) workerMemoryBytes() int64 {
	mib := b.cfg.WorkerMemoryMiB
	if mib <= 0 {
		mib = DefaultWorkerMemoryMiB
	}
	return mib << 20
}

// NewDockerBackend creates a DockerBackend talking to cfg.SocketPath.
func NewDockerBackend(cfg DockerConfig) *DockerBackend {
	if cfg.SocketPath == "" {
		cfg.SocketPath = "/var/run/docker.sock"
	}
	if cfg.WorkerImage == "" {
		cfg.WorkerImage = DefaultWorkerImage
	}
	if cfg.ProxyImage == "" {
		cfg.ProxyImage = DefaultProxyImage
	}
	if cfg.WorkspaceRoot == "" {
		cfg.WorkspaceRoot = DefaultWorkspaceRoot
	}
	if cfg.HostWorkspaceRoot == "" {
		cfg.HostWorkspaceRoot = cfg.WorkspaceRoot
	}
	if cfg.AuditRoot == "" {
		cfg.AuditRoot = DefaultAuditRoot
	}
	if cfg.HostAuditRoot == "" {
		cfg.HostAuditRoot = cfg.AuditRoot
	}
	if cfg.KeysRoot == "" {
		cfg.KeysRoot = DefaultKeysRoot
	}
	if cfg.HostKeysRoot == "" {
		cfg.HostKeysRoot = cfg.KeysRoot
	}
	if cfg.TaskNetPrefix == "" {
		cfg.TaskNetPrefix = DefaultTaskNetPrefix
	}
	if cfg.EgressNet == "" {
		cfg.EgressNet = DefaultEgressNet
	}
	if cfg.CaptureNet == "" {
		cfg.CaptureNet = DefaultCaptureNet
	}
	sock := cfg.SocketPath
	tr := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", sock)
		},
	}
	return &DockerBackend{
		cfg:   cfg,
		http:  &http.Client{Transport: tr},
		tasks: map[string]*taskContainers{},
	}
}

func (b *DockerBackend) dockerDo(ctx context.Context, method, path string, body any) (*http.Response, error) {
	var r io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		r = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://docker"+path, r)
	if err != nil {
		return nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := b.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrDockerUnavailable, err)
	}
	return resp, nil
}

// Ping verifies the Docker daemon is reachable.
func (b *DockerBackend) Ping(ctx context.Context) error {
	resp, err := b.dockerDo(ctx, http.MethodGet, "/_ping", nil)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("%w: ping HTTP %d", ErrDockerUnavailable, resp.StatusCode)
	}
	b.podman.Store(resp.Header.Get("Libpod-Api-Version") != "")
	b.engineKnown.Store(true)
	return nil
}

// tmpfsOwner returns the tmpfs options that give the worker user ownership.
// Podman rejects Docker's uid=/gid= tmpfs options ("unknown mount option");
// its U option chowns the tmpfs to the container user (WorkerUID:WorkerGID).
func (b *DockerBackend) tmpfsOwner(ctx context.Context) string {
	if !b.engineKnown.Load() {
		_ = b.Ping(ctx) // unreachable engine: the create right after reports the real error
	}
	if b.podman.Load() {
		return "U"
	}
	return fmt.Sprintf("uid=%d,gid=%d", WorkerUID, WorkerGID)
}

// WorkerCount returns the number of tracked task workers.
func (b *DockerBackend) WorkerCount() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.tasks)
}

// TaskIDs returns a sorted snapshot of task IDs currently tracked by the backend.
func (b *DockerBackend) TaskIDs() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	ids := make([]string, 0, len(b.tasks))
	for id := range b.tasks {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

// Recover discovers existing runner-created containers by label on startup.
// It strictly filters by artex.managed_by=artex-runner so it never adopts foreign containers.
func (b *DockerBackend) Recover(ctx context.Context) (int, error) {
	filters, _ := json.Marshal(map[string][]string{
		"label": {LabelManagedBy + "=" + ManagedByRunner},
	})
	resp, err := b.dockerDo(ctx, http.MethodGet, "/containers/json?all=true&filters="+url.QueryEscape(string(filters)), nil)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return 0, fmt.Errorf("%w: list containers HTTP %d: %s", ErrDockerUnavailable, resp.StatusCode, string(raw))
	}
	var list []struct {
		ID     string            `json:"Id"`
		Labels map[string]string `json:"Labels"`
		State  string            `json:"State"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&list); err != nil {
		return 0, err
	}
	var proxies []string
	b.mu.Lock()
	for _, c := range list {
		if c.Labels[LabelManagedBy] != ManagedByRunner {
			continue
		}
		tid := c.Labels[LabelTask]
		if ValidateTaskID(tid) != nil {
			continue
		}
		tc := b.tasks[tid]
		if tc == nil {
			tc = &taskContainers{taskID: tid, netName: b.cfg.TaskNetPrefix + tid}
			b.tasks[tid] = tc
		}
		switch c.Labels[LabelComponent] {
		case ComponentWorker:
			tc.workerID = c.ID
			tc.workerCapture = c.Labels[labelCaptureCA] == "1"
		case ComponentProxy:
			// Its scope and never-list are not known here, and a runner update
			// may have changed them: remove it. ensureTask starts a new one at
			// the task's next command. It stays tracked in case removal fails.
			tc.proxyID = c.ID
			proxies = append(proxies, c.ID)
		case componentMCP:
			name := c.Labels[labelMCPName]
			if mcpNameRE.MatchString(name) {
				if tc.mcps == nil {
					tc.mcps = make(map[string]*mcpContainer)
				}
				tc.mcps[name] = &mcpContainer{id: c.ID, fingerprint: c.Labels[labelMCPConfig]}
			}
		}
	}
	n := len(b.tasks)
	b.mu.Unlock()
	for _, id := range proxies {
		if err := b.removeContainer(ctx, id); err != nil {
			log.Printf("[runner] recover: %v", err)
		}
	}
	return n, nil
}

func (b *DockerBackend) ensureNetwork(ctx context.Context, name string, internal bool, taskID string) error {
	resp, err := b.dockerDo(ctx, http.MethodGet, "/networks/"+url.PathEscape(name), nil)
	if err != nil {
		return err
	}
	if resp.StatusCode == http.StatusOK {
		var existing struct {
			Internal bool              `json:"Internal"`
			Labels   map[string]string `json:"Labels"`
		}
		derr := json.NewDecoder(resp.Body).Decode(&existing)
		resp.Body.Close()
		if derr != nil {
			return fmt.Errorf("inspect existing network %s: %w", name, derr)
		}
		if internal && !existing.Internal {
			return fmt.Errorf("existing network %s is not internal=true (refusing to attach worker)", name)
		}
		if taskID != "" {
			if existing.Labels[LabelManagedBy] != ManagedByRunner || existing.Labels[LabelTask] != taskID {
				return fmt.Errorf("existing task network %s has untrusted labels %v (refusing to attach worker)", name, existing.Labels)
			}
		}
		return nil
	}
	resp.Body.Close()
	labels := map[string]string{LabelManagedBy: ManagedByRunner}
	if taskID != "" {
		labels[LabelTask] = taskID
	}
	payload := map[string]any{
		"Name":           name,
		"CheckDuplicate": true,
		"Driver":         "bridge",
		"Internal":       internal,
		"Labels":         labels,
	}
	cresp, err := b.dockerDo(ctx, http.MethodPost, "/networks/create", payload)
	if err != nil {
		return err
	}
	defer cresp.Body.Close()
	if cresp.StatusCode >= 300 && cresp.StatusCode != http.StatusConflict {
		raw, _ := io.ReadAll(io.LimitReader(cresp.Body, 4096))
		return fmt.Errorf("create network %s: HTTP %d: %s", name, cresp.StatusCode, string(raw))
	}
	return nil
}

// proxyNeverList is the ARTEX_NEVER_CIDRS of a task's proxy: neverCIDRs, the
// subnets of the egress network, of the capture network and of the task
// network, the gateway of every bridge network (an address of the Docker
// host), and the NAT64 forms of the denied IPv4 ranges. Every task's proxy is
// on the egress network and accepts any client that reaches it, and the panel
// is on the capture network, so no scope may open either. chained says the
// proxy joins the capture network: its subnet must then be found. Networks
// created later are not on the list, nor are the host's other addresses.
func (b *DockerBackend) proxyNeverList(ctx context.Context, taskNet string, chained bool) (string, error) {
	resp, err := b.dockerDo(ctx, http.MethodGet, "/networks", nil)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return "", fmt.Errorf("list networks: HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	var nets []struct {
		Name, Driver string
		IPAM         struct {
			Config []struct{ Subnet, Gateway string }
		}
	}
	if err := json.NewDecoder(resp.Body).Decode(&nets); err != nil {
		return "", fmt.Errorf("list networks: %w", err)
	}
	never := mustParsePrefixes(neverCIDRs)
	add := func(p netip.Prefix) {
		if !slices.ContainsFunc(never, func(q netip.Prefix) bool { return q.Bits() <= p.Bits() && q.Contains(p.Addr()) }) {
			never = append(never, p)
		}
	}
	egress, capture := false, false
	for _, n := range nets {
		for _, c := range n.IPAM.Config {
			if (n.Name == b.cfg.EgressNet || n.Name == b.cfg.CaptureNet || n.Name == taskNet) && c.Subnet != "" {
				p, err := netip.ParsePrefix(c.Subnet)
				if err != nil {
					return "", fmt.Errorf("network %s: subnet %q: %w", n.Name, c.Subnet, err)
				}
				add(p.Masked())
				egress = egress || n.Name == b.cfg.EgressNet
				capture = capture || n.Name == b.cfg.CaptureNet
			}
			if n.Driver == "bridge" && c.Gateway != "" {
				a, err := netip.ParseAddr(c.Gateway)
				if err != nil {
					return "", fmt.Errorf("network %s: gateway %q: %w", n.Name, c.Gateway, err)
				}
				add(netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen()))
			}
		}
	}
	if !egress {
		return "", fmt.Errorf("network %s: no subnet found", b.cfg.EgressNet)
	}
	if chained && !capture {
		return "", fmt.Errorf("network %s: no subnet found", b.cfg.CaptureNet)
	}
	never, _ = withNAT64Never(never, nil)
	return joinPrefixes(never), nil
}

func (b *DockerBackend) connectNetwork(ctx context.Context, netName, containerID string) error {
	resp, err := b.dockerDo(ctx, http.MethodPost, "/networks/"+url.PathEscape(netName)+"/connect", map[string]any{
		"Container": containerID,
	})
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		if strings.Contains(string(raw), "already exists") {
			return nil
		}
		return fmt.Errorf("connect %s to %s: HTTP %d: %s", containerID, netName, resp.StatusCode, string(raw))
	}
	return nil
}

// removeNetwork deletes one task network. A 404 proves the network is already
// absent and therefore counts as success; every transport or non-2xx failure is
// returned so cleanup cannot report success while the network survives.
func (b *DockerBackend) removeNetwork(ctx context.Context, name string) error {
	if name == "" {
		return nil
	}
	resp, err := b.dockerDo(ctx, http.MethodDelete, "/networks/"+url.PathEscape(name), nil)
	if err != nil {
		return fmt.Errorf("remove network %s: %w", name, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return nil
	}
	if resp.StatusCode >= 300 {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("remove network %s: HTTP %d: %s", name, resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	return nil
}

// Docker also returns 409 for conflicts unrelated to removal.
func containerRemovalInProgress(idOrName string, body []byte) bool {
	var conflict struct {
		Message string `json:"message"`
	}
	if json.Unmarshal(body, &conflict) != nil {
		return false
	}
	return conflict.Message == "removal of container "+idOrName+" is already in progress" ||
		conflict.Message == "container is marked for removal"
}

// waitContainerGone bounds the inspect requests and the pauses between them.
// Only an inspect 404 confirms that the container has disappeared.
func (b *DockerBackend) waitContainerGone(ctx context.Context, idOrName string) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	path := "/containers/" + url.PathEscape(idOrName) + "/json"
	for ctx.Err() == nil {
		resp, err := b.dockerDo(ctx, http.MethodGet, path, nil)
		if err == nil {
			resp.Body.Close()
		}
		if ctx.Err() != nil {
			break
		}
		if err != nil {
			return fmt.Errorf("inspect container %s during removal: %w", idOrName, err)
		}
		switch resp.StatusCode {
		case http.StatusNotFound:
			return nil
		case http.StatusOK:
			// The container is still present.
		default:
			return fmt.Errorf("inspect container %s during removal: HTTP %d", idOrName, resp.StatusCode)
		}
		select {
		case <-ctx.Done():
		case <-time.After(100 * time.Millisecond):
		}
	}
	return fmt.Errorf("remove container %s: removal still in progress: %w", idOrName, ctx.Err())
}

// removeContainer force-deletes one container. A 404 also proves absence.
func (b *DockerBackend) removeContainer(ctx context.Context, idOrName string) error {
	if idOrName == "" {
		return nil
	}
	resp, err := b.dockerDo(ctx, http.MethodDelete, "/containers/"+url.PathEscape(idOrName)+"?force=true&v=true", nil)
	if err != nil {
		return fmt.Errorf("remove container %s: %w", idOrName, err)
	}
	raw, readErr := io.ReadAll(io.LimitReader(resp.Body, 4096))
	resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound || resp.StatusCode < 300 {
		return nil
	}
	if resp.StatusCode == http.StatusConflict && readErr == nil && containerRemovalInProgress(idOrName, raw) {
		return b.waitContainerGone(ctx, idOrName)
	}
	return fmt.Errorf("remove container %s: HTTP %d: %s", idOrName, resp.StatusCode, strings.TrimSpace(string(raw)))
}

func (b *DockerBackend) startContainer(ctx context.Context, id string) error {
	_, err := b.startContainerStatus(ctx, id)
	return err
}

// startContainerStatus reports started=false when the container was already
// running (HTTP 304).
func (b *DockerBackend) startContainerStatus(ctx context.Context, id string) (started bool, err error) {
	resp, err := b.dockerDo(ctx, http.MethodPost, "/containers/"+url.PathEscape(id)+"/start", nil)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotModified {
		return false, nil
	}
	if resp.StatusCode >= 300 {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return false, fmt.Errorf("start container %s: HTTP %d: %s", id, resp.StatusCode, string(raw))
	}
	return true, nil
}

// A create that fails with 409 is usually an artifact of daemon contention:
// a prior create committed its container while the response never reached
// this process (leaving the name held by a container we no longer track), or
// the best-effort remove preceding the create did not take effect. Never
// fail a task over a name this runner itself owns: reclaim the name when the
// holder is provably ours (remove by ID, recreate from the current spec) and
// surface anything foreign. A matching holder is NEVER adopted: the inspect
// does not compare the security-relevant container settings (privileged,
// capabilities, network mode, mounts, user, DNS), so a holder that merely
// matches labels, image and env may still differ in ways the runner cannot
// see — recreating from the current spec is the only state the runner can
// vouch for.
var (
	errReclaimName       = errors.New("container name held by a runner-managed container")
	errForeignNameHolder = errors.New("container name held by a container not managed by this runner")
)

func (b *DockerBackend) createContainer(ctx context.Context, name string, spec map[string]any) (string, error) {
	resp, err := b.dockerDo(ctx, http.MethodPost, "/containers/create?name="+url.QueryEscape(name), spec)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusConflict {
		reclaimID, holdErr := b.reclaimNameHolder(ctx, name, spec)
		if !errors.Is(holdErr, errReclaimName) {
			return "", fmt.Errorf("create container %s: HTTP 409: %w", name, holdErr)
		}
		// Ours (or gone between the create and the inspect): reclaim the
		// name and retry the create exactly once. A second 409 after a
		// successful reclaim is reported, not retried further.
		//
		// reclaimID is the inspected holder's ID: the removal targets that
		// container by ID, never the name, so a foreign container that
		// takes the name between the inspect and the remove cannot be
		// deleted by mistake (TOCTOU). An empty reclaimID means the holder
		// vanished (inspect 404): the name is already free, no remove is
		// needed before the retry.
		if reclaimID != "" {
			if rmErr := b.removeContainer(ctx, reclaimID); rmErr != nil {
				return "", fmt.Errorf("create container %s: reclaim after HTTP 409: %w", name, rmErr)
			}
		}
		retryResp, retryErr := b.dockerDo(ctx, http.MethodPost, "/containers/create?name="+url.QueryEscape(name), spec)
		if retryErr != nil {
			return "", fmt.Errorf("create container %s (retry after 409): %w", name, retryErr)
		}
		defer retryResp.Body.Close()
		if retryResp.StatusCode >= 300 {
			raw, _ := io.ReadAll(io.LimitReader(retryResp.Body, 4096))
			return "", fmt.Errorf("create container %s: HTTP %d after reclaim: %s", name, retryResp.StatusCode, strings.TrimSpace(string(raw)))
		}
		var out struct {
			ID string `json:"Id"`
		}
		if err := json.NewDecoder(retryResp.Body).Decode(&out); err != nil {
			return "", err
		}
		return out.ID, nil
	}
	if resp.StatusCode >= 300 {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return "", fmt.Errorf("create container %s: HTTP %d: %s", name, resp.StatusCode, string(raw))
	}
	var out struct {
		ID string `json:"Id"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return "", err
	}
	return out.ID, nil
}

// reclaimNameHolder resolves the holder of a conflicting container name for
// reclaim. It NEVER adopts an existing holder: the inspect does not compare
// the security-relevant container settings (privileged, capabilities, network
// mode, mounts, user, DNS), so a holder that merely matches labels, image and
// env may still differ in ways the runner cannot see. The caller always
// removes the holder by ID and recreates it from the current spec.
//
// It returns (holderID, errReclaimName) when the holder is runner-managed for
// the same task/component (safe to remove by ID and recreate), ("",
// errReclaimName) when the holder vanished (inspect 404: nothing holds the
// name, no remove is needed before the recreate), and errForeignNameHolder
// when the name belongs to anything this runner cannot prove it created
// (never removed).
func (b *DockerBackend) reclaimNameHolder(ctx context.Context, name string, spec map[string]any) (string, error) {
	resp, err := b.dockerDo(ctx, http.MethodGet, "/containers/"+url.PathEscape(name)+"/json", nil)
	if err != nil {
		return "", fmt.Errorf("inspect conflicting container %s: %w", name, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		// The holder vanished between the conflicting create and this
		// inspect. Nothing holds the name: let the caller recreate it
		// without any remove (removing by name here could delete a
		// foreign container that took the name in the meantime).
		return "", errReclaimName
	}
	if resp.StatusCode >= 300 {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return "", fmt.Errorf("inspect conflicting container %s: HTTP %d: %s", name, resp.StatusCode, string(raw))
	}
	var info struct {
		ID     string `json:"Id"`
		Config struct {
			Labels map[string]string `json:"Labels"`
		} `json:"Config"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&info); err != nil {
		return "", fmt.Errorf("decode conflicting container %s: %w", name, err)
	}
	if info.Config.Labels[LabelManagedBy] != ManagedByRunner {
		return "", fmt.Errorf("%w (labels %v)", errForeignNameHolder, info.Config.Labels)
	}
	// A runner-managed holder for a different task or component belongs to
	// that task: refuse to remove it under this name. A spec without labels,
	// or with labels of an unexpected type, cannot prove same-task ownership
	// either — refuse rather than fall back to the managed-by label alone.
	specLabels, ok := spec["Labels"].(map[string]string)
	if !ok {
		return "", fmt.Errorf("%w (spec labels missing or invalid)", errForeignNameHolder)
	}
	for k, v := range specLabels {
		if info.Config.Labels[k] != v {
			return "", fmt.Errorf("%w (labels %v)", errForeignNameHolder, info.Config.Labels)
		}
	}
	// Ours: remove by ID and let the caller recreate from the current spec,
	// so the replacement can never carry stale settings this inspect never
	// compared (privileged, capabilities, network mode, mounts, user, DNS).
	return info.ID, errReclaimName
}

// mountPair is one mount of the runner's own container. Type is the Docker mount
// type ("bind", "volume", "tmpfs"); only a bind maps a real host path, so callers
// that resolve a host path from a destination must require Type == "bind".
type mountPair struct {
	Source      string `json:"Source"`
	Destination string `json:"Destination"`
	Type        string `json:"Type"`
}

// selfMounts inspects the runner's own container (by hostname) via the Docker API
// and returns its bind mounts. It returns nil when not running in a container or on
// any API error, so callers fall back to their configured paths.
func (b *DockerBackend) selfMounts(ctx context.Context) []mountPair {
	hostname, err := os.Hostname()
	if err != nil || hostname == "" {
		return nil
	}
	resp, err := b.dockerDo(ctx, http.MethodGet, "/containers/"+url.PathEscape(hostname)+"/json", nil)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil
	}
	var info struct {
		Mounts []mountPair `json:"Mounts"`
	}
	if json.NewDecoder(resp.Body).Decode(&info) != nil {
		return nil
	}
	return info.Mounts
}

// hostPathForDest returns the host Source of the runner's own bind mount whose
// Destination equals dest (cleaned), or "" if there is none. Only bind mounts are
// considered: a volume or tmpfs Source is not a host path the daemon would bind the
// same way for a worker.
func (b *DockerBackend) hostPathForDest(ctx context.Context, dest string) string {
	clean := filepath.Clean(dest)
	for _, m := range b.selfMounts(ctx) {
		if m.Type == "bind" && filepath.Clean(m.Destination) == clean && m.Source != "" {
			return m.Source
		}
	}
	return ""
}

func (b *DockerBackend) resolveHostWorkspaceRoot(ctx context.Context) string {
	cur := b.hostRoot(&b.cfg.HostWorkspaceRoot)
	if filepath.IsAbs(cur) && cur != b.cfg.WorkspaceRoot {
		return cur
	}
	// When running inside Docker (artex-runner container), inspect our own container
	// mounts via the Docker API to discover the exact host path backing WorkspaceRoot.
	if h := b.hostPathForDest(ctx, b.cfg.WorkspaceRoot); h != "" {
		b.setHostRoot(&b.cfg.HostWorkspaceRoot, h)
		return h
	}
	if abs, err := filepath.Abs(cur); err == nil {
		return abs
	}
	return cur
}

func (b *DockerBackend) resolveHostAuditRoot(ctx context.Context) string {
	cur := b.hostRoot(&b.cfg.HostAuditRoot)
	if filepath.IsAbs(cur) && cur != b.cfg.AuditRoot {
		return cur
	}
	if h := b.hostPathForDest(ctx, b.cfg.AuditRoot); h != "" {
		b.setHostRoot(&b.cfg.HostAuditRoot, h)
		return h
	}
	if abs, err := filepath.Abs(cur); err == nil {
		return abs
	}
	return cur
}

// resolveHostKeysRoot returns the host path backing the key dir, used only to refuse
// extra binds that resolve into it. The stock runner no longer mounts the key dir --
// that would expose jwt.key/secret.key to the runner on every install just to learn
// the path -- so the host path is found without the mount, in order:
//
//  1. an explicit operator override: ARTEX_HOST_KEYS_ROOT (absolute, != KeysRoot);
//  2. the key dir's own mount, if an operator still identity-mounts it (legacy);
//  3. derived from the discovered host workspace root by applying the in-container
//     offset from WorkspaceRoot to KeysRoot. Compose binds data/ and keys/ as
//     siblings of the install dir, so with /app/data/tasks mounted from host X the
//     keys live at Clean(X + "../../keys"); only taken when the workspace root was
//     actually discovered on the host (differs from the in-container path);
//  4. "" when nothing locates it -- the default-deny allowlist already refuses every
//     extra bind, and an in-container path would not be a host path.
func (b *DockerBackend) resolveHostKeysRoot(ctx context.Context) string {
	if cur := b.hostRoot(&b.cfg.HostKeysRoot); filepath.IsAbs(cur) && cur != b.cfg.KeysRoot {
		return cur
	}
	if h := b.hostPathForDest(ctx, b.cfg.KeysRoot); h != "" {
		b.setHostRoot(&b.cfg.HostKeysRoot, h)
		return h
	}
	if hostWS := b.resolveHostWorkspaceRoot(ctx); hostWS != b.cfg.WorkspaceRoot {
		if rel, err := filepath.Rel(b.cfg.WorkspaceRoot, b.cfg.KeysRoot); err == nil {
			if h := filepath.Clean(filepath.Join(hostWS, rel)); filepath.IsAbs(h) {
				b.setHostRoot(&b.cfg.HostKeysRoot, h)
				return h
			}
		}
	}
	return ""
}

// buildExtraBindPolicy resolves the operator allowlist and the refused ARTEX dirs
// for one spawn. An allowlisted root is honoured only when identity bind-mounted
// (ROOT:ROOT) into the runner, so its symlinks can be resolved here.
func (b *DockerBackend) buildExtraBindPolicy(ctx context.Context) extraBindPolicy {
	p := extraBindPolicy{
		allowRootsInRunner: map[string]string{},
		refusedHostRoots:   append([]string(nil), staticRefusedHostRoots...),
	}
	p.allowRoots = parseBindRoots(os.Getenv(EnvWorkerExtraBindRoots))

	mounts := b.selfMounts(ctx)
	for _, r := range p.allowRoots {
		mounted := false
		for _, m := range mounts {
			if m.Type == "bind" && filepath.Clean(m.Destination) == r && filepath.Clean(m.Source) == r {
				mounted = true
				break
			}
		}
		if mounted {
			p.allowRootsInRunner[r] = r
		} else {
			log.Printf("[runner] %s root %q is not identity-mounted (%s:%s:ro) into the runner; binds under it will be refused", EnvWorkerExtraBindRoots, r, r, r)
		}
	}

	// ARTEX's own runtime dirs are refused areas (with their parents, so /app/data
	// and the install dir are covered too). Each is added both cleaned and, best
	// effort, fully symlink-resolved: normalizeExtraBind compares the symlink-resolved
	// realSource against this set, so a symlinked install path would otherwise let a
	// resolved source slip past. When the host path is not visible in the runner,
	// EvalSymlinks fails and only the cleaned form is kept (no regression).
	addRefused := func(d string) {
		if d == "" {
			return
		}
		c := filepath.Clean(d)
		p.refusedHostRoots = append(p.refusedHostRoots, c)
		if parent := filepath.Dir(c); parent != c && parent != "/" {
			p.refusedHostRoots = append(p.refusedHostRoots, parent)
		}
	}
	for _, d := range []string{
		b.resolveHostWorkspaceRoot(ctx),
		b.resolveHostAuditRoot(ctx),
		b.resolveHostKeysRoot(ctx),
	} {
		addRefused(d)
		if real, err := filepath.EvalSymlinks(d); err == nil {
			addRefused(real)
		}
	}
	return p
}

func (b *DockerBackend) hostTaskDir(ctx context.Context, taskID string) string {
	return filepath.Join(b.resolveHostWorkspaceRoot(ctx), taskID)
}

func (b *DockerBackend) localTaskDir(taskID string) string {
	return filepath.Join(b.cfg.WorkspaceRoot, taskID)
}

func (b *DockerBackend) hostAuditDir(ctx context.Context, taskID string) string {
	return filepath.Join(b.resolveHostAuditRoot(ctx), taskID)
}

func (b *DockerBackend) localAuditDir(taskID string) string {
	return filepath.Join(b.cfg.AuditRoot, taskID)
}

// The capture CA directory of a task lives under the audit root, which only
// the runner writes, next to the per-task audit directories: "_capture-ca"
// cannot be a task id. The worker mounts its own task's directory read-only;
// the proxy's audit mount never includes it.
func (b *DockerBackend) hostCaptureDir(ctx context.Context, taskID string) string {
	return filepath.Join(b.resolveHostAuditRoot(ctx), "_capture-ca", taskID)
}

func (b *DockerBackend) localCaptureDir(taskID string) string {
	return filepath.Join(b.cfg.AuditRoot, "_capture-ca", taskID)
}

// taskResolverFile renders the per-task resolver file bound into the egress
// proxy under gVisor. Docker's Dns option only feeds the embedded resolver
// (127.0.0.11), which never answers under the gVisor runtime.
func taskResolverFile(servers []string) []byte {
	var rb strings.Builder
	for _, d := range servers {
		rb.WriteString("nameserver " + d + "\n")
	}
	rb.WriteString("options edns0\n")
	return []byte(rb.String())
}

// resolverDirName is the runner-only directory, under the audit root, of the
// resolver file bound into the egress proxies under gVisor. A task ID starts
// with a letter or a digit (isValidTaskID), so it is never a task's audit
// directory.
const (
	resolverDirName  = "_resolver"
	resolverFileName = "resolv.conf"
)

func isGVisorRuntime(name, path string) bool {
	n := strings.ToLower(strings.TrimSpace(name))
	p := strings.ToLower(strings.TrimSpace(path))
	return strings.Contains(n, "runsc") || strings.Contains(n, "gvisor") ||
		strings.Contains(p, "runsc") || strings.Contains(p, "gvisor")
}

// usesGVisorRuntime reports whether the Docker daemon's default container
// runtime is gVisor (runsc). Standard runtimes (runc, crun) run Docker's
// embedded DNS at 127.0.0.11, which forwards to HostConfig.Dns while resolving
// capture-net container names such as artex:8788. Over-mounting /etc/resolv.conf
// is therefore restricted to gVisor, where 127.0.0.11 does not answer.
func (b *DockerBackend) usesGVisorRuntime(ctx context.Context) bool {
	b.mu.Lock()
	checked := b.runtimeChecked
	gvisor := b.runtimeGVisor
	b.mu.Unlock()
	if checked {
		return gvisor
	}
	resp, err := b.dockerDo(ctx, http.MethodGet, "/info", nil)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return false
	}
	var info struct {
		DefaultRuntime string `json:"DefaultRuntime"`
		Runtimes       map[string]struct {
			Path string `json:"path"`
		} `json:"Runtimes"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&info); err != nil {
		return false
	}
	name := info.DefaultRuntime
	path := ""
	if rt, ok := info.Runtimes[name]; ok {
		path = rt.Path
	}
	gvisor = isGVisorRuntime(name, path)
	if name != "" || len(info.Runtimes) > 0 {
		b.mu.Lock()
		b.runtimeChecked = true
		b.runtimeGVisor = gvisor
		b.mu.Unlock()
	}
	return gvisor
}

// writeTaskResolverFile writes the resolver file of the egress proxies. The
// file is the same for every task (ARTEX_TASK_DNS), and it is kept out of the
// tasks' audit directories: a task's proxy has its audit directory mounted
// read-write and owns it (10001:10001), so a file the runner wrote there by
// name and bound by path could be swapped for a link, for the runner (root)
// to write through or for Docker to bind from anywhere on the host. All writes
// and renames are anchored on os.Root directory descriptors and never open the
// target by name for writing; a link at AuditRoot or _resolver is refused.
func (b *DockerBackend) writeTaskResolverFile() error {
	if fi, err := os.Lstat(b.cfg.AuditRoot); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
			return fmt.Errorf("%s is not a directory", b.cfg.AuditRoot)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.MkdirAll(b.cfg.AuditRoot, 0o755); err != nil {
		return err
	}
	if fi, err := os.Lstat(b.cfg.AuditRoot); err != nil {
		return err
	} else if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
		return fmt.Errorf("%s is not a directory", b.cfg.AuditRoot)
	}
	auditRoot, err := os.OpenRoot(b.cfg.AuditRoot)
	if err != nil {
		return err
	}
	defer auditRoot.Close()
	if err := auditRoot.Mkdir(resolverDirName, 0o755); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	fi, err := auditRoot.Lstat(resolverDirName)
	if err != nil {
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
		return fmt.Errorf("%s is not a directory", filepath.Join(b.cfg.AuditRoot, resolverDirName))
	}
	dirRoot, err := auditRoot.OpenRoot(resolverDirName)
	if err != nil {
		return err
	}
	defer dirRoot.Close()
	var nonce [8]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return err
	}
	tmpName := ".resolv-" + hex.EncodeToString(nonce[:])
	tmp, err := dirRoot.OpenFile(tmpName, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return err
	}
	_, err = tmp.Write(taskResolverFile(b.cfg.TaskDNS))
	if err == nil {
		err = tmp.Chmod(0o644)
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = dirRoot.Rename(tmpName, resolverFileName)
	}
	if err != nil {
		_ = dirRoot.Remove(tmpName)
	}
	return err
}

// writeCaptureCA replaces the task's capture CA when it changed. The PEM was
// validated (certificates only) by ValidateExecRequest.
func (b *DockerBackend) writeCaptureCA(taskID, pem string) error {
	dir := b.localCaptureDir(taskID)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	path := filepath.Join(dir, captureCAFile)
	if cur, err := os.ReadFile(path); err == nil && string(cur) == pem {
		return nil
	}
	tmp, err := os.CreateTemp(dir, ".ca-*.pem")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.WriteString(pem); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o644); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// captureExecEnv is req.Env for the exec: with capture on, the panel's CA
// variables (paths on the panel, not in the worker) are replaced by the
// worker's capture CA when the proxy is chained, and dropped when it is not.
// Without capture the env is unchanged.
func captureExecEnv(env map[string]string, capture, chained, mounted bool) map[string]string {
	if !capture {
		return env
	}
	out := make(map[string]string, len(env)+len(captureEnvNames))
	for k, v := range env {
		out[k] = v
	}
	for _, k := range captureEnvNames {
		delete(out, k)
		if chained && mounted {
			out[k] = WorkerCaptureDir + "/" + captureCAFile
		}
	}
	return out
}

// scopeFingerprint identifies the egress policy a proxy was built for. Fields
// are length-prefixed: joining with "," and "|" let two different policies
// (["a,b"] and ["a","b"], or a pattern containing the separator) hash the same,
// so a changed scope could keep the old proxy and the change would not apply.
func scopeFingerprint(domains, cidrs []string, deny []DenyRule) string {
	d := append([]string(nil), domains...)
	c := append([]string(nil), cidrs...)
	sort.Strings(d)
	sort.Strings(c)
	r := append([]DenyRule(nil), deny...)
	sort.Slice(r, func(i, j int) bool {
		if r[i].Kind != r[j].Kind {
			return r[i].Kind < r[j].Kind
		}
		return r[i].Pattern < r[j].Pattern
	})
	var b strings.Builder
	writeStrings := func(items []string) {
		b.WriteString(strconv.Itoa(len(items)))
		b.WriteByte(';')
		for _, it := range items {
			b.WriteString(strconv.Itoa(len(it)))
			b.WriteByte(':')
			b.WriteString(it)
		}
	}
	writeStrings(d)
	writeStrings(c)
	// Block rules belong in the fingerprint: without them a rule saved while a
	// task is running would keep the old proxy policy until the worker is
	// recreated, and the block would silently not apply.
	b.WriteString(strconv.Itoa(len(r)))
	b.WriteByte(';')
	for _, rule := range r {
		for _, field := range []string{rule.Kind, rule.Pattern} {
			b.WriteString(strconv.Itoa(len(field)))
			b.WriteByte(':')
			b.WriteString(field)
		}
	}
	return b.String()
}

func (b *DockerBackend) ensureTask(ctx context.Context, taskID string, scopeDomains, scopeCIDRs []string, denyRules []DenyRule) (*taskContainers, error) {
	return b.ensureTaskCapture(ctx, taskID, scopeDomains, scopeCIDRs, denyRules, nil)
}

// ensureTaskCapture is ensureTask that also sets the task's capture state;
// nil keeps the state of the last request that set it.
func (b *DockerBackend) ensureTaskCapture(ctx context.Context, taskID string, scopeDomains, scopeCIDRs []string, denyRules []DenyRule, capture *captureRequest) (*taskContainers, error) {
	b.mu.Lock()
	tc := b.tasks[taskID]
	if tc == nil {
		tc = &taskContainers{taskID: taskID, netName: b.cfg.TaskNetPrefix + taskID}
		b.tasks[taskID] = tc
	}
	b.mu.Unlock()
	return b.ensureTaskStateCapture(ctx, tc, scopeDomains, scopeCIDRs, denyRules, nil, capture)
}

// MCP callers pin a lifecycle epoch so a pause/delete cannot revive task resources.
func (b *DockerBackend) ensureTaskState(ctx context.Context, tc *taskContainers, scopeDomains, scopeCIDRs []string, denyRules []DenyRule, epoch *uint64) (*taskContainers, error) {
	return b.ensureTaskStateCapture(ctx, tc, scopeDomains, scopeCIDRs, denyRules, epoch, nil)
}

// workerKVMSpec returns the HostConfig entries that hand /dev/kvm to a worker.
// The group matters: the device is root:kvm 0660 on the host and the worker
// runs as uid 10001, so without the supplementary group open() fails.
func workerKVMSpec(gid int) (devices []map[string]string, groups []string) {
	devices = []map[string]string{{
		"PathOnHost":        "/dev/kvm",
		"PathInContainer":   "/dev/kvm",
		"CgroupPermissions": "rw",
	}}
	if gid > 0 {
		groups = []string{strconv.Itoa(gid)}
	}
	return devices, groups
}

func (b *DockerBackend) ensureTaskStateCapture(ctx context.Context, tc *taskContainers, scopeDomains, scopeCIDRs []string, denyRules []DenyRule, epoch *uint64, capture *captureRequest) (*taskContainers, error) {
	tc.cleanupMu.Lock()
	defer tc.cleanupMu.Unlock()
	// Delete may have completed while this request waited for the lifecycle lock.
	b.mu.Lock()
	current := b.tasks[tc.taskID] == tc && (epoch == nil || tc.mcpEpoch == *epoch)
	b.mu.Unlock()
	if !current {
		return nil, fmt.Errorf("%w: task %s was stopped or deleted", ErrNotFound, tc.taskID)
	}

	taskID := tc.taskID
	netName := b.cfg.TaskNetPrefix + taskID
	tc.netName = netName
	proxyName := ProxyName(taskID)
	workerName := "artex-worker-" + taskID
	if capture != nil {
		tc.capture = capture.on && b.cfg.CaptureUpstream != ""
		tc.captureToken = capture.token
	}
	// Capture off keeps the fingerprint of before, so the proxy of a task
	// that never turns capture on is not recreated. A new capture token (the
	// panel restarted) recreates a chained proxy, which holds the old one.
	sh := scopeFingerprint(scopeDomains, scopeCIDRs, denyRules)
	if tc.capture {
		sh += "|capture=" + b.cfg.CaptureUpstream + "|" + b.cfg.CaptureNet + "|" + tc.captureToken
	}
	// A worker without the capture CA mount (created before the runner had a
	// capture upstream) cannot trust the recording CA: replace it.
	if tc.capture && tc.workerID != "" && !tc.workerCapture {
		if err := b.removeContainer(ctx, tc.workerID); err != nil {
			return nil, err
		}
		tc.workerID = ""
	}

	if tc.scopeHash == sh {
		proxyOK := false
		if tc.proxyID != "" {
			started, err := b.startContainerStatus(ctx, tc.proxyID)
			proxyOK = err == nil
			if started {
				// A restarted container can come back on a different address.
				tc.proxyAddr = b.containerAddr(ctx, tc.proxyID, netName)
			}
		}
		if !proxyOK && tc.proxyID != "" {
			b.removeContainer(ctx, tc.proxyID)
			tc.proxyID, tc.proxyAddr = "", ""
		}
		if proxyOK {
			if err := b.ensureWorkerStarted(ctx, tc); err != nil {
				return nil, err
			}
			if tc.workerID != "" {
				return tc, nil
			}
		}
	}

	// Prepare per-task workspace directory (owned by 10001:10001 when running as root)
	// and separate proxy-only audit directory (NEVER mounted into the worker).
	localDir := b.localTaskDir(taskID)
	if err := os.MkdirAll(localDir, 0o775); err != nil {
		log.Printf("[runner] mkdir %s: %v", localDir, err)
	} else {
		_ = os.Chown(localDir, WorkerUID, WorkerGID)
	}
	localAudit := b.localAuditDir(taskID)
	if err := os.MkdirAll(localAudit, 0o775); err != nil {
		log.Printf("[runner] mkdir audit %s: %v", localAudit, err)
	} else {
		_ = os.Chown(localAudit, WorkerUID, WorkerGID)
	}

	// Ensure per-task internal network (no direct egress) and shared egress-net for the proxy.
	if err := b.ensureNetwork(ctx, netName, true, taskID); err != nil {
		return nil, err
	}
	if err := b.ensureNetwork(ctx, b.cfg.EgressNet, false, ""); err != nil {
		return nil, err
	}

	// Recreate proxy if missing or scope changed.
	if tc.proxyID == "" || tc.scopeHash != sh {
		// The old proxy goes first: it must not outlive a failed replacement.
		b.removeContainer(ctx, proxyName)
		tc.proxyID, tc.proxyAddr = "", ""
		if tc.capture {
			if err := b.ensureNetwork(ctx, b.cfg.CaptureNet, true, ""); err != nil {
				return nil, err
			}
		}
		never, err := b.proxyNeverList(ctx, netName, tc.capture)
		if err != nil {
			return nil, err
		}
		denyJSON := "[]"
		if len(denyRules) > 0 {
			raw, err := json.Marshal(denyRules)
			if err != nil {
				return nil, fmt.Errorf("marshal deny rules: %w", err)
			}
			denyJSON = string(raw)
		}
		proxyEnv := []string{
			"ARTEX_TASK_ID=" + taskID,
			"ARTEX_SCOPE_DOMAINS=" + strings.Join(scopeDomains, ","),
			"ARTEX_SCOPE_CIDRS=" + strings.Join(scopeCIDRs, ","),
			"ARTEX_DENY_RULES=" + denyJSON,
			fmt.Sprintf("ARTEX_PROXY_PORT=%d", DefaultProxyPort),
			fmt.Sprintf("ARTEX_SOCKS_PORT=%d", DefaultSocksPort),
			"ARTEX_EGRESS_LOG_PATH=/audit/egress.jsonl",
			"ARTEX_NEVER_CIDRS=" + never,
		}
		if tc.capture {
			proxyEnv = append(proxyEnv,
				EnvCaptureUpstream+"="+b.cfg.CaptureUpstream,
				EnvCaptureToken+"="+tc.captureToken,
				fmt.Sprintf("ARTEX_CAPTURE_DIRECT_PORT=%d", DefaultCaptureDirectPort))
		}
		proxySpec := map[string]any{
			"Image": b.cfg.ProxyImage,
			"User":  fmt.Sprintf("%d:%d", WorkerUID, WorkerGID),
			"Env":   proxyEnv,
			"Labels": map[string]string{
				LabelTask:      taskID,
				LabelComponent: ComponentProxy,
				LabelManagedBy: ManagedByRunner,
			},
			"HostConfig": map[string]any{
				"ReadonlyRootfs": true,
				"CapDrop":        []string{"ALL"},
				"SecurityOpt":    []string{"no-new-privileges:true"},
				"PidsLimit":      int64(128),
				"Memory":         int64(256 << 20),
				"NanoCpus":       int64(500_000_000),
				"NetworkMode":    netName,
				"Binds":          []string{b.hostAuditDir(ctx, taskID) + ":/audit:rw"},
			},
		}
		// Omit "Dns" when unset so the serialized spec stays byte-identical
		// to the pre-feature form for ARTEX_TASK_DNS-less deployments.
		if len(b.cfg.TaskDNS) > 0 {
			hostCfg := proxySpec["HostConfig"].(map[string]any)
			hostCfg["Dns"] = b.cfg.TaskDNS
			// On standard Docker (runc), HostConfig.Dns already configures the
			// upstream servers behind Docker's embedded resolver (127.0.0.11),
			// which must stay active so capture-net container names (artex:8788)
			// resolve. Only under gVisor (runsc) does 127.0.0.11 fail to answer,
			// so only gVisor gets the direct /etc/resolv.conf bind mount.
			if b.usesGVisorRuntime(ctx) {
				if err := b.writeTaskResolverFile(); err != nil {
					return nil, fmt.Errorf("write task resolver file: %w", err)
				}
				hostCfg["Binds"] = append(hostCfg["Binds"].([]string), filepath.Join(b.resolveHostAuditRoot(ctx), resolverDirName, resolverFileName)+":/etc/resolv.conf:ro")
			}
		}
		pid, err := b.createContainer(ctx, proxyName, proxySpec)
		if err != nil {
			return nil, err
		}
		if err := b.connectNetwork(ctx, b.cfg.EgressNet, pid); err != nil {
			b.removeContainer(ctx, pid)
			return nil, err
		}
		if tc.capture {
			// The recording proxy is on the capture network only.
			if err := b.connectNetwork(ctx, b.cfg.CaptureNet, pid); err != nil {
				b.removeContainer(ctx, pid)
				return nil, err
			}
		}
		if err := b.startContainer(ctx, pid); err != nil {
			b.removeContainer(ctx, pid)
			return nil, err
		}
		tc.proxyID = pid
		tc.proxyAddr = b.containerAddr(ctx, pid, netName)
		tc.scopeHash = sh
	}

	// Recover does not know the proxy's scope. After reconciling the proxy,
	// start any tracked worker before reusing it, including workers found stopped
	// after a Docker restart.
	if err := b.ensureWorkerStarted(ctx, tc); err != nil {
		return nil, err
	}

	// Create worker container strictly matching CONTRACT.md §4.
	if tc.workerID == "" {
		if err := b.removeContainer(ctx, workerName); err != nil {
			log.Printf("[runner] remove stale worker %s before create: %v", workerName, err)
		}
		proxyURL := fmt.Sprintf("http://%s:%d", proxyName, DefaultProxyPort)
		socksURL := fmt.Sprintf("socks5h://%s:%d", proxyName, DefaultSocksPort)
		owner := b.tmpfsOwner(ctx)
		workerSpec := map[string]any{
			"Image":      b.cfg.WorkerImage,
			"Cmd":        []string{"/usr/local/bin/artex-exec-wrap", "--init"},
			"User":       fmt.Sprintf("%d:%d", WorkerUID, WorkerGID),
			"WorkingDir": "/workspace",
			"Env": []string{
				"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
				"HOME=/home/exec",
				"LANG=C.UTF-8",
				"TERM=xterm",
				"PYTHONPYCACHEPREFIX=" + WorkerPycachePrefix,
				"PYTHONDONTWRITEBYTECODE=1",
				"PYTHONNOUSERSITE=1",
				"HTTP_PROXY=" + proxyURL,
				"HTTPS_PROXY=" + proxyURL,
				"ALL_PROXY=" + socksURL,
				"NO_PROXY=localhost,127.0.0.1",
				"http_proxy=" + proxyURL,
				"https_proxy=" + proxyURL,
				"all_proxy=" + socksURL,
				"no_proxy=localhost,127.0.0.1",
			},
			"Labels": map[string]string{
				LabelTask:      taskID,
				LabelComponent: ComponentWorker,
				LabelManagedBy: ManagedByRunner,
			},
			"HostConfig": map[string]any{
				"ReadonlyRootfs": true,
				"CapDrop":        []string{"ALL"},
				"SecurityOpt":    []string{"no-new-privileges:true"},
				"PidsLimit":      int64(512),
				"Memory":         b.workerMemoryBytes(),
				"NanoCpus":       int64(2_000_000_000),
				// The pycache prefix mirrors absolute source paths. Only the subtrees for
				// writable source directories are writable, so py_compile still works and
				// the prebuilt stdlib entries stay on the read-only rootfs.
				"Tmpfs": map[string]string{
					"/tmp":                             "rw,noexec,nosuid,size=512m",
					"/home/exec":                       "rw,nosuid,size=128m," + owner + ",mode=0700",
					WorkerPycachePrefix + "/workspace": "rw,noexec,nosuid,size=64m," + owner + ",mode=0700",
					WorkerPycachePrefix + "/tmp":       "rw,noexec,nosuid,size=64m," + owner + ",mode=0700",
					WorkerPycachePrefix + "/home/exec": "rw,noexec,nosuid,size=64m," + owner + ",mode=0700",
				},
				"Binds": append(
					[]string{b.hostTaskDir(ctx, taskID) + ":/workspace:rw"},
					b.workerExtraBinds(ctx)...,
				),
				"NetworkMode": netName,
			},
		}
		withCapture := b.cfg.CaptureUpstream != ""
		if withCapture {
			// The capture CA directory exists, empty while capture is off, so
			// turning capture on needs no new worker.
			if err := os.MkdirAll(b.localCaptureDir(taskID), 0o755); err != nil {
				return nil, fmt.Errorf("create capture CA directory: %w", err)
			}
			hc := workerSpec["HostConfig"].(map[string]any)
			hc["Binds"] = append(hc["Binds"].([]string), b.hostCaptureDir(ctx, taskID)+":"+WorkerCaptureDir+":ro")
			workerSpec["Labels"].(map[string]string)[labelCaptureCA] = "1"
		}
		if b.cfg.WorkerKVM {
			hc := workerSpec["HostConfig"].(map[string]any)
			devices, groups := workerKVMSpec(b.cfg.WorkerKVMGID)
			hc["Devices"] = devices
			if len(groups) > 0 {
				hc["GroupAdd"] = groups
			}
		}
		wid, err := b.createContainer(ctx, workerName, workerSpec)
		if err != nil {
			return nil, err
		}
		if err := b.startContainer(ctx, wid); err != nil {
			if rmErr := b.removeContainer(ctx, wid); rmErr != nil {
				log.Printf("[runner] remove failed worker %s after start error: %v", wid, rmErr)
			}
			return nil, err
		}
		tc.workerID = wid
		tc.workerCapture = withCapture
	}

	return tc, nil
}

// ensureWorkerStarted runs under the task lifecycle lock. Clear a stale ID only
// after Docker confirms removal or absence so cleanup can be retried on failure.
func (b *DockerBackend) ensureWorkerStarted(ctx context.Context, tc *taskContainers) error {
	if tc.workerID == "" {
		return nil
	}
	if startErr := b.startContainer(ctx, tc.workerID); startErr != nil {
		if removeErr := b.removeContainer(ctx, tc.workerID); removeErr != nil {
			return errors.Join(startErr, removeErr)
		}
		tc.workerID = ""
	}
	return nil
}

// Exec runs req.Argv directly inside the task's worker container via /usr/local/bin/artex-exec-wrap
// (zero shell interpolation, isolated process group, SIGTERM -> 5s -> SIGKILL on timeout).
func (b *DockerBackend) Exec(ctx context.Context, taskID string, req ExecRequest) (ExecResponse, error) {
	capture := req.Capture != nil
	chained := capture && b.cfg.CaptureUpstream != ""
	if chained {
		if err := b.writeCaptureCA(taskID, req.Capture.CACertPEM); err != nil {
			return ExecResponse{}, fmt.Errorf("write capture CA: %w", err)
		}
	}
	state := &captureRequest{on: capture}
	if capture {
		state.token = req.Capture.Token
	}
	tc, err := b.ensureTaskCapture(ctx, taskID, req.ScopeDomains, req.ScopeCIDRs, req.DenyRules, state)
	if err != nil {
		return ExecResponse{}, err
	}
	tc.cleanupMu.Lock()
	workerID := tc.workerID
	proxyHosts := []string{ProxyName(taskID)}
	if tc.proxyAddr != "" {
		proxyHosts = append(proxyHosts, tc.proxyAddr)
	}
	tc.cleanupMu.Unlock()
	req.Env = captureExecEnv(req.Env, capture, chained, tc.workerCapture)
	if workerID == "" {
		return ExecResponse{}, fmt.Errorf("%w: task %s worker was removed", ErrNotFound, taskID)
	}

	resp, err := b.execContainer(ctx, workerID, req, func(ctx context.Context) error { return b.removeExecWorker(ctx, tc, workerID) })
	resp.ProxyHosts = proxyHosts
	return resp, err
}

// containerAddr returns "" when the inspect fails. Only the proxy's name is
// then kept out of task scope.
func (b *DockerBackend) containerAddr(ctx context.Context, id, netName string) string {
	resp, err := b.dockerDo(ctx, http.MethodGet, "/containers/"+url.PathEscape(id)+"/json", nil)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	var info struct {
		NetworkSettings struct {
			Networks map[string]struct {
				IPAddress string `json:"IPAddress"`
			} `json:"Networks"`
		} `json:"NetworkSettings"`
	}
	if resp.StatusCode != http.StatusOK || json.NewDecoder(resp.Body).Decode(&info) != nil {
		return ""
	}
	return info.NetworkSettings.Networks[netName].IPAddress
}

func (b *DockerBackend) execContainer(ctx context.Context, workerID string, req ExecRequest, cleanup func(context.Context) error) (ExecResponse, error) {
	start := time.Now()
	// Wrap argv with artex-exec-wrap so every exec gets its own process group,
	// enforces timeout_ms (SIGTERM group -> 5s -> SIGKILL -> exit 124) without
	// relying on any agent-writable state.
	wrappedArgv := make([]string, 0, len(req.Argv)+4)
	wrappedArgv = append(wrappedArgv,
		"/usr/local/bin/artex-exec-wrap",
		strconv.Itoa(req.TimeoutMS),
		"--",
	)
	wrappedArgv = append(wrappedArgv, req.Argv...)

	envList := make([]string, 0, len(req.Env))
	for k, v := range req.Env {
		envList = append(envList, k+"="+v)
	}
	sort.Strings(envList)

	createResp, err := b.dockerDo(ctx, http.MethodPost, "/containers/"+url.PathEscape(workerID)+"/exec", map[string]any{
		"AttachStdout": true,
		"AttachStderr": true,
		"Tty":          false,
		"User":         fmt.Sprintf("%d:%d", WorkerUID, WorkerGID),
		"WorkingDir":   req.Workdir,
		"Env":          envList,
		"Cmd":          wrappedArgv,
	})
	if err != nil {
		return ExecResponse{}, err
	}
	defer createResp.Body.Close()
	if createResp.StatusCode >= 300 {
		raw, _ := io.ReadAll(io.LimitReader(createResp.Body, 4096))
		return ExecResponse{}, fmt.Errorf("create exec: HTTP %d: %s", createResp.StatusCode, string(raw))
	}
	var created struct {
		ID string `json:"Id"`
	}
	if err := json.NewDecoder(createResp.Body).Decode(&created); err != nil {
		return ExecResponse{}, err
	}

	// Give the HTTP start stream a small buffer over timeout_ms (5s SIGKILL grace + 5s slack).
	execCtx, cancel := context.WithTimeout(ctx, time.Duration(req.TimeoutMS)*time.Millisecond+12*time.Second)
	defer cancel()
	interrupted := func(err error, res ExecResponse) (ExecResponse, error) {
		// Only our execution deadline is a tool timeout. Check before cleanup,
		// which may outlive the deadline after an unrelated transport failure.
		timedOut := errors.Is(execCtx.Err(), context.DeadlineExceeded) && ctx.Err() == nil
		if cleanupErr := cleanup(ctx); cleanupErr != nil || !timedOut || ctx.Err() != nil {
			return ExecResponse{}, errors.Join(err, cleanupErr)
		}
		// Successful removal proves the command cannot continue running.
		res.ExitCode = 124
		res.TimedOut = true
		res.DurationMS = time.Since(start).Milliseconds()
		return res, nil
	}

	execStart := time.Now()
	startResp, err := b.dockerDo(execCtx, http.MethodPost, "/exec/"+url.PathEscape(created.ID)+"/start", map[string]any{
		"Detach": false,
		"Tty":    false,
	})
	if err != nil {
		return interrupted(err, ExecResponse{})
	}
	defer startResp.Body.Close()
	if startResp.StatusCode >= 300 {
		return ExecResponse{}, errors.Join(fmt.Errorf("start exec: HTTP %d", startResp.StatusCode), cleanup(ctx))
	}

	stdout, stderr, truncated, streamErr := demuxDockerStream(startResp.Body, MaxOutputBytes)
	if err := errors.Join(streamErr, execCtx.Err()); err != nil {
		return interrupted(err, ExecResponse{Stdout: stdout, Stderr: stderr, Truncated: truncated})
	}

	ic, cancelInspect := cleanupContext(ctx)
	defer cancelInspect()
	inspectResp, err := b.dockerDo(ic, http.MethodGet, "/exec/"+url.PathEscape(created.ID)+"/json", nil)
	if err != nil {
		return ExecResponse{}, errors.Join(err, cleanup(ctx))
	}
	defer inspectResp.Body.Close()
	var ins struct {
		ExitCode *int  `json:"ExitCode"`
		Running  *bool `json:"Running"`
	}
	decodeErr := json.NewDecoder(inspectResp.Body).Decode(&ins)
	completed := ins.ExitCode != nil && ins.Running != nil && !*ins.Running
	if decodeErr != nil || inspectResp.StatusCode != http.StatusOK || !completed {
		return ExecResponse{}, errors.Join(fmt.Errorf("cannot prove exec completed (HTTP %d): %v", inspectResp.StatusCode, decodeErr), cleanup(ctx))
	}

	exitCode := *ins.ExitCode
	// artex-exec-wrap exits 124 when it enforces timeout_ms, but the command
	// itself can also exit 124 (coreutils `timeout N cmd` does). Only the
	// wrapper's own timeout can take timeout_ms or longer, so a 124 that came
	// back sooner is the command's exit code: keep the worker.
	timedOut := exitCode == 124 && time.Since(execStart) >= time.Duration(req.TimeoutMS)*time.Millisecond
	if timedOut || ctx.Err() != nil {
		// Process-group timeout cannot kill setsid/double-fork descendants.
		// Destroy the captured container, including its PID namespace and cgroup.
		cleanupErr := cleanup(ctx)
		// Inspection and cleanup outlive the caller. Preserve cancellation
		// even if Docker reports exit 0 or cleanup fails independently.
		if err := errors.Join(ctx.Err(), cleanupErr); err != nil {
			return ExecResponse{}, err
		}
	}
	return ExecResponse{
		ExitCode:   exitCode,
		Stdout:     stdout,
		Stderr:     stderr,
		Truncated:  truncated,
		TimedOut:   timedOut,
		DurationMS: time.Since(start).Milliseconds(),
	}, nil
}

// removeExecWorker removes the exact container that ran this exec. A timeout
// also terminates sibling execs in that task, while preserving /workspace.
// Never remove a replacement worker, or forget a failed cleanup.
func (b *DockerBackend) removeExecWorker(ctx context.Context, tc *taskContainers, workerID string) error {
	tc.cleanupMu.Lock()
	defer tc.cleanupMu.Unlock()
	cctx, cancel := cleanupContext(ctx)
	defer cancel()
	if err := b.removeContainer(cctx, workerID); err != nil {
		return fmt.Errorf("exec cleanup for task %s: %w", tc.taskID, err)
	}
	b.clearWorkerID(tc, workerID)
	return nil
}

// Kill terminates EVERY uid-10001 process inside the task's worker container
// (excluding PID 1) by running a root exec scanning /proc directly — never
// trusting any agent-writable state. If root exec fails or reports surviving
// processes, Kill falls back to force-removing the worker container so no
// process can ever survive Pause/Stop (preserving /workspace for the next exec).
// The worker ID is cleared only once the container is proven stopped or absent;
// a cleanup that cannot be proven returns an error so the caller can retry.
func (b *DockerBackend) Kill(ctx context.Context, taskID string) error {
	b.mu.Lock()
	tc := b.tasks[taskID]
	b.mu.Unlock()
	if tc == nil {
		return fmt.Errorf("%w: task %s", ErrNotFound, taskID)
	}

	tc.cleanupMu.Lock()
	defer tc.cleanupMu.Unlock()
	b.mu.Lock()
	tc.mcpEpoch++
	b.mu.Unlock()
	mcpErr := b.removeMCPs(ctx, tc)
	return errors.Join(mcpErr, b.killCaptured(ctx, tc))
}

// killCaptured runs the kill sequence for the worker recorded in tc. It must be
// called with tc.cleanupMu held. tc.workerID is mutated under b.mu so a
// concurrent ensureTask cannot resurrect a half-removed container.
func (b *DockerBackend) killCaptured(ctx context.Context, tc *taskContainers) error {
	workerID := tc.workerID
	if workerID == "" {
		return nil
	}

	err := b.killWorkerByProcScan(ctx, workerID)
	if err == nil {
		return nil
	}
	if errors.Is(err, ErrNotFound) {
		// The worker container is gone: nothing can survive it.
		b.clearWorkerID(tc, workerID)
		return nil
	}

	// Fail closed: force-remove the worker container (kernel destroys the
	// entire PID namespace & cgroup) while keeping /workspace and the task
	// network/proxy intact so the next exec recreates a clean worker.
	log.Printf("[runner] /proc uid kill for task %s failed (%v); force-removing worker container", tc.taskID, err)
	cctx, cancel := cleanupContext(ctx)
	defer cancel()
	if rerr := b.removeContainer(cctx, workerID); rerr != nil {
		// Keep the ID: a retry must still be able to find and remove the worker,
		// and a paused task must not look cleaned up while the container lives.
		return fmt.Errorf("kill task %s: proc scan: %v; %w", tc.taskID, err, rerr)
	}
	b.clearWorkerID(tc, workerID)
	return nil
}

func (b *DockerBackend) clearWorkerID(tc *taskContainers, workerID string) {
	b.mu.Lock()
	if cur := b.tasks[tc.taskID]; cur == tc && cur.workerID == workerID {
		cur.workerID = ""
	}
	b.mu.Unlock()
}

func (b *DockerBackend) killWorkerByProcScan(ctx context.Context, workerID string) error {
	resp, err := b.dockerDo(ctx, http.MethodPost, "/containers/"+url.PathEscape(workerID)+"/exec", map[string]any{
		"AttachStdout": true,
		"AttachStderr": true,
		"Tty":          false,
		"User":         fmt.Sprintf("%d:%d", WorkerUID, WorkerGID),
		"Cmd":          []string{"/usr/local/bin/artex-exec-wrap", "--kill-uid", strconv.Itoa(WorkerUID)},
	})
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return fmt.Errorf("%w: worker %s gone", ErrNotFound, workerID)
	}
	if resp.StatusCode >= 300 {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("kill exec create: HTTP %d: %s", resp.StatusCode, string(raw))
	}
	var created struct {
		ID string `json:"Id"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&created); err != nil {
		return err
	}
	kctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	sresp, err := b.dockerDo(kctx, http.MethodPost, "/exec/"+url.PathEscape(created.ID)+"/start", map[string]any{
		"Detach": false,
		"Tty":    false,
	})
	if err != nil {
		return err
	}
	_, _ = io.Copy(io.Discard, sresp.Body)
	sresp.Body.Close()

	insResp, err := b.dockerDo(context.Background(), http.MethodGet, "/exec/"+url.PathEscape(created.ID)+"/json", nil)
	if err != nil {
		return err
	}
	defer insResp.Body.Close()
	var ins struct {
		ExitCode int `json:"ExitCode"`
	}
	if err := json.NewDecoder(insResp.Body).Decode(&ins); err != nil {
		return err
	}
	if ins.ExitCode != 0 {
		return fmt.Errorf("kill-uid exited %d", ins.ExitCode)
	}
	return nil
}

// Delete kills and removes the task's worker container, egress proxy container, and
// per-task internal network, while preserving /app/data/tasks/<id> on disk.
// The task stays in the in-memory map until every resource is proven stopped or
// absent: a failed cleanup must remain visible and retryable instead of leaving
// a worker or proxy running while the control plane forgets its identifiers.
func (b *DockerBackend) Delete(ctx context.Context, taskID string) error {
	b.mu.Lock()
	tc := b.tasks[taskID]
	b.mu.Unlock()
	if tc == nil {
		return fmt.Errorf("%w: task %s", ErrNotFound, taskID)
	}

	tc.cleanupMu.Lock()
	defer tc.cleanupMu.Unlock()
	b.mu.Lock()
	tc.mcpEpoch++
	b.mu.Unlock()

	cctx, cancel := cleanupContext(ctx)
	defer cancel()

	if err := b.removeMCPs(cctx, tc); err != nil {
		return err
	}

	// Removing the worker also stops its processes and detaches the network
	// endpoint. A process scan alone leaves PID 1 and the endpoint alive.
	workerID := tc.workerID
	if err := b.removeContainer(cctx, workerID); err != nil {
		return fmt.Errorf("delete task %s worker: %w", taskID, err)
	}
	b.clearWorkerID(tc, workerID)

	var errs []error
	if err := b.removeContainer(cctx, tc.proxyID); err != nil {
		errs = append(errs, err)
	} else {
		tc.proxyID = ""
	}
	if err := b.removeNetwork(cctx, tc.netName); err != nil {
		errs = append(errs, err)
	} else {
		tc.netName = ""
	}
	if len(errs) > 0 {
		return fmt.Errorf("delete task %s: %w", taskID, errors.Join(errs...))
	}

	// The capture CA is a public certificate; nothing else lives there.
	_ = os.RemoveAll(b.localCaptureDir(taskID))

	b.mu.Lock()
	if b.tasks[taskID] == tc {
		delete(b.tasks, taskID)
	}
	b.mu.Unlock()
	return nil
}

// demuxDockerStream parses Docker's 8-byte multiplexed stdout/stderr framing
// ([stream_type, 0, 0, 0, size_be32]) and caps each stream at maxBytes.
func demuxDockerStream(r io.Reader, maxBytes int) (stdout, stderr string, truncated bool, err error) {
	var outBuf, errBuf bytes.Buffer
	hdr := make([]byte, 8)
	for {
		if _, err := io.ReadFull(r, hdr); err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return outBuf.String(), errBuf.String(), truncated, err
		}
		streamType := hdr[0]
		frameLen := int64(binary.BigEndian.Uint32(hdr[4:8]))
		if frameLen <= 0 {
			continue
		}
		var dst *bytes.Buffer
		if streamType == 2 {
			dst = &errBuf
		} else {
			dst = &outBuf
		}
		rem := int64(maxBytes - dst.Len())
		if rem > 0 {
			take := frameLen
			if take > rem {
				take = rem
				truncated = true
			}
			if _, err := io.CopyN(dst, r, take); err != nil {
				return outBuf.String(), errBuf.String(), truncated, err
			}
			frameLen -= take
		} else {
			truncated = true
		}
		if frameLen > 0 {
			if _, err := io.CopyN(io.Discard, r, frameLen); err != nil {
				return outBuf.String(), errBuf.String(), truncated, err
			}
		}
	}
	return outBuf.String(), errBuf.String(), truncated, nil
}
