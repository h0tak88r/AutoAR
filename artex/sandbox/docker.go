package sandbox

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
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
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Autumn-27/artex/landlock"
)

// DockerConfig configures the DockerBackend for artex-runner.
type DockerConfig struct {
	// MCPMemoryBudgetMiB optionally caps all resident stdio MCP containers.
	MCPMemoryBudgetMiB int64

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
	// TaskExtraHosts adds Docker host:address mappings to the egress proxy and
	// worker. It only changes name resolution; task scope rules still apply.
	TaskExtraHosts []string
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
	// WorkerHeavyMemoryMiB is the opt-in heavy worker profile limit. Zero keeps
	// heavy disabled. New heavy workers use this fixed administrator value.
	WorkerHeavyMemoryMiB int64
	// ADBAllowEndpoints are exact ip:port ADB platform endpoints passed to
	// each task egress proxy (SOCKS5 CONNECT only) and the first one to the
	// worker and MCP containers as ARTEX_ADB_ENDPOINT for the task-scoped ADB
	// broker. Never a CIDR, never written to task_scope, never an HTTP/HTTPS
	// target.
	ADBAllowEndpoints []netip.AddrPort
	// ADBSerial is the single ADB device serial exposed to tasks when
	// ADBAllowEndpoints is set. The egress proxy's ADB protocol filter and the
	// task broker refuse every other device serial. Empty refuses all ADB
	// protocol traffic on the configured endpoints.
	ADBSerial string
	// EgressUpstreamProxy is the operator's proxy that the task egress proxies
	// open every connection to a target through (EnvEgressUpstreamProxy, checked
	// with ParseUpstreamProxy). Empty connects directly.
	EgressUpstreamProxy string
	// AllowUnisolatedPodmanBridge explicitly opts in to creating or reusing
	// Podman task bridges without Docker Engine 28+ isolated gateway options
	// (EnvAllowUnisolatedPodmanBridge). False by default (fail closed).
	AllowUnisolatedPodmanBridge bool
	// WorkerKVM hands /dev/kvm to the task worker so an Android emulator runs
	// with hardware acceleration instead of TCG. Off by default: the device
	// lets the agent create virtual machines, which widens the sandbox.
	WorkerKVM bool
	// WorkerKVMGID is the group of /dev/kvm on the host (usually root:kvm 0660).
	// The worker runs as uid 10001, so it needs this supplementary group to open
	// the device. 0 adds no group.
	WorkerKVMGID int
	// Landlock is the filesystem policy mode handed to artex-exec-wrap:
	// LandlockEnforce when empty, LandlockRequired to fail closed where the
	// kernel cannot enforce it, or LandlockOff.
	Landlock string
	// ObserveDockerMemory enables the read-only Docker memory observation in
	// runner health. Default false leaves existing behavior unchanged.
	ObserveDockerMemory bool
}

// captureRequest is the capture state one exec request asks for.
type captureRequest struct {
	on    bool
	token string // ExecCapture.Token
	caPEM string
}

// labelCaptureCA marks a worker created with the capture CA mount.
const labelCaptureCA = "artex.capture_ca"

// captureCAFile is the recording CA inside a task's capture directory.
const captureCAFile = "ca.pem"

// captureWgetRCFile is a GNU wget config in the same read-only capture
// directory. wget ignores SSL_CERT_FILE and CURL_CA_BUNDLE and reads its CA
// file from WGETRC instead (see captureExecEnv).
const captureWgetRCFile = "wgetrc"

// captureWgetRCEnv is the environment variable GNU wget reads a config file from.
const captureWgetRCEnv = "WGETRC"

// captureWgetRCPath is that config inside the worker.
const captureWgetRCPath = WorkerCaptureDir + "/" + captureWgetRCFile

// captureWgetRCContent trusts the recording CA mounted in the worker and keeps
// certificate checks on. ca_certificate replaces wget's default CA set; while
// capture is chained every captured HTTP(S) connection is intercepted and
// signed with the recording CA, so that is the trust anchor the worker needs.
const captureWgetRCContent = "ca_certificate = " + WorkerCaptureDir + "/" + captureCAFile + "\ncheck_certificate = on\n"

// captureEnvNames are the CA variables proxyEnv sets for local Bash; in the
// worker they name the capture CA, or are dropped when capture is not chained.
var captureEnvNames = []string{"SSL_CERT_FILE", "CURL_CA_BUNDLE", "REQUESTS_CA_BUNDLE", "GIT_SSL_CAINFO", "NODE_EXTRA_CA_CERTS"}

type taskContainers struct {
	generation string                   // protected by b.mu
	mcps       map[string]*mcpContainer // protected by cleanupMu
	mcpEpoch   uint64                   // protected by mu; invalidates calls arriving before pause/delete
	stopping   bool                     // protected by mu; refuse new calls during the sweep
	taskID     string
	workerID   string
	// workerLandlock is the policy mode the worker container was created with,
	// from its label (empty for a worker created before the label existed).
	// workerModeKnown is false for a task tracked without a container of ours
	// (only tests build that state directly), so the runner does not try to
	// reconcile a worker it never created.
	workerLandlock      string
	workerModeKnown     bool
	workerMemoryProfile WorkerMemoryProfile
	proxyID             string
	netName             string
	scopeHash           string
	proxyExtraHosts     string
	// capture is the traffic capture state the last exec request asked for,
	// when the runner has a capture upstream, and captureToken the capture
	// token it carried; workerCapture says the worker has the capture CA
	// mount. workerExtraHosts is the canonical ExtraHosts fingerprint, and
	// workerRecovered says its actual HostConfig still needs verification.
	// panelDial tracks whether panel-to-proxy egress-dial has been enabled for
	// this task, panelDialToken is the current proxy's per-task secret,
	// proxyOnCaptureNet records whether the current proxy container is attached
	// to CaptureNet, and proxyHasCaptureNever records whether its
	// ARTEX_NEVER_CIDRS included CaptureNet's subnet.
	// These fields are protected by cleanupMu.
	capture              bool
	captureToken         string
	panelDial            bool
	panelDialToken       string
	proxyOnCaptureNet    bool
	proxyHasCaptureNever bool
	workerCapture        bool
	workerExtraHosts     string
	workerRecovered      bool
	// cleanupMu serializes creation, recovery on exec, and cleanup for this task.
	// Commands may execute concurrently, but lifecycle changes share this lock.
	cleanupMu sync.Mutex
	// admitMu fences an admitted exec's start against Kill and Delete: the
	// start holds it shared, so concurrent execs can start and run their
	// lifecycle setup meanwhile, and Kill and Delete hold it exclusively, so
	// their epoch bump and sweep cannot complete between an exec's final
	// admission check and its start request returning. The write of the
	// task's tunnel list by an exec holds it shared too: after a stop, the
	// list stays as the panel has it. Lock order: admitMu, then cleanupMu,
	// then proxyMu.
	admitMu sync.RWMutex
	// proxyMu guards the proxy's addresses and start time, which Exec reads once
	// a command has finished: cleanupMu can be held across Docker requests
	// without a deadline. Lock order: cleanupMu, then proxyMu.
	proxyMu          sync.Mutex
	proxyAddr        string
	proxyCaptureAddr string
	proxyStarted     int64
	// tunnelMu serializes the changes of TunnelsFile. It comes after admitMu
	// and cleanupMu, and no other lock is taken under it.
	tunnelMu sync.Mutex
	// listMu guards listWrites, the writes of the tunnel list that hold admitMu
	// shared, and stops, the Kills and Deletes that wait for them, by the
	// generation of the worker that they are for (empty: any). No other lock is
	// taken under it, and b.mu can be held.
	listMu     sync.Mutex
	listWrites map[context.Context]context.CancelFunc
	stops      map[string]int
}

// untilStop is ctx for a write of the tunnel list by a command in this worker.
// It also ends when a Kill or Delete comes, which must not wait for a Docker API
// that does not say the address of the worker. done has to be called at the end
// of the write.
func (tc *taskContainers) untilStop(ctx context.Context, generation string) (_ context.Context, done func()) {
	ctx, cancel := context.WithCancel(ctx)
	tc.listMu.Lock()
	defer tc.listMu.Unlock()
	if tc.stops[""]+tc.stops[generation] > 0 {
		cancel()
	}
	if tc.listWrites == nil {
		tc.listWrites = map[context.Context]context.CancelFunc{}
	}
	tc.listWrites[ctx] = cancel
	return ctx, func() {
		cancel()
		tc.listMu.Lock()
		defer tc.listMu.Unlock()
		delete(tc.listWrites, ctx)
	}
}

// endWrites ends the writes of the tunnel list for a Kill or Delete, which calls
// lockAdmission next. With a generation, the caller has found under b.mu that it
// is the one of the task and still holds b.mu. No write is of a later worker
// then, and one that a later worker begins goes on.
func (tc *taskContainers) endWrites(generation string) {
	tc.listMu.Lock()
	defer tc.listMu.Unlock()
	if tc.stops == nil {
		tc.stops = map[string]int{}
	}
	tc.stops[generation]++
	for _, cancel := range tc.listWrites {
		cancel()
	}
}

// lockAdmission takes admitMu exclusively, after endWrites.
func (tc *taskContainers) lockAdmission(generation string) {
	tc.admitMu.Lock()
	tc.listMu.Lock()
	tc.stops[generation]--
	tc.listMu.Unlock()
}

// setProxyAddr records an inspect of the proxy, after retireProxyAddr. The
// revision never goes back: a start time the inspect could not read keeps it,
// and one behind it (the daemon's clock stepped back) moves it one past
// instead. A task's first revision falls back to the current time, so the
// panel can order the report after those of an earlier runner or proxy.
func (tc *taskContainers) setProxyAddr(addr string, started int64) {
	tc.proxyMu.Lock()
	tc.proxyAddr = addr
	if started == 0 && tc.proxyStarted == 0 {
		started = time.Now().UnixNano()
	}
	if started != 0 {
		tc.proxyStarted = max(started, tc.proxyStarted+1)
	}
	tc.proxyMu.Unlock()
}

// retireProxyAddr clears the address before the proxy is removed or restarted.
// The revision moves one past the retired one, so the panel drops a late report
// of the old address; the next proxy starts later and reports a higher one.
func (tc *taskContainers) retireProxyAddr() {
	tc.proxyMu.Lock()
	tc.proxyAddr = ""
	tc.proxyCaptureAddr = ""
	if tc.proxyStarted != 0 {
		tc.proxyStarted++
	}
	tc.proxyMu.Unlock()
}

func (tc *taskContainers) setProxyCaptureAddr(addr string) {
	tc.proxyMu.Lock()
	tc.proxyCaptureAddr = addr
	tc.proxyMu.Unlock()
}

func (tc *taskContainers) getProxyCaptureAddr() string {
	tc.proxyMu.Lock()
	defer tc.proxyMu.Unlock()
	return tc.proxyCaptureAddr
}

func (tc *taskContainers) proxyAddrKnown() bool {
	tc.proxyMu.Lock()
	defer tc.proxyMu.Unlock()
	return tc.proxyAddr != ""
}

// cleanupTimeout bounds Docker calls that must still complete after the
// caller's request context is gone (a paused or deleted task). Cleanup never
// inherits cancellation: a cancelled request must not turn into a silent no-op
// while a worker or proxy keeps running.
const cleanupTimeout = 30 * time.Second

// defaultExecDeadlineGrace is added on top of req.TimeoutMS for the HTTP exec
// start stream and inspect wait (5s SIGKILL grace + slack).
const defaultExecDeadlineGrace = 12 * time.Second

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
	inventoryReady bool // protected by mu
	runtimeChecked bool
	runtimeGVisor  bool
	// reclaiming holds one token while reclaimTaskNetworks runs: a mutex whose
	// wait ends with the caller's context. A caller may hold its task's cleanupMu.
	reclaiming chan struct{}
	// sharedNetLock serializes creation, validation, rollback, and reuse of
	// shared networks (egress-net, capture-net) so a post-create inspection
	// failure cannot roll back a network another task already validated.
	sharedNetLock chan struct{}
	mcpStarting   chan struct{}               // serializes budget checks through container creation
	mcpChanged    chan struct{}               // protected by mu, closed on removal or task stop
	mcpPending    map[string]pendingMCPCreate // protected by mu, keyed by Docker name
	// hostRootMu guards cfg.HostWorkspaceRoot, cfg.HostAuditRoot and
	// cfg.HostKeysRoot: tasks are set up concurrently and each setup may
	// record a host root discovered from the runner's own mounts.
	hostRootMu sync.Mutex
	// engineKnown/podman record which engine answered /_ping.
	engineKnown atomic.Bool
	podman      atomic.Bool
	// A single observer publishes immutable snapshots for the health handler.
	memoryOnce sync.Once
	memory     atomic.Pointer[DockerMemorySnapshot]
	// execDeadlineGrace overrides defaultExecDeadlineGrace in unit tests when > 0.
	execDeadlineGrace time.Duration
}

func (b *DockerBackend) execGrace() time.Duration {
	if b.execDeadlineGrace > 0 {
		return b.execDeadlineGrace
	}
	return defaultExecDeadlineGrace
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

func (b *DockerBackend) validateWorkerMemoryProfile(profile WorkerMemoryProfile) (WorkerMemoryProfile, error) {
	p, err := NormalizeWorkerMemoryProfile(string(profile))
	if err != nil {
		return "", err
	}
	if _, err := b.workerMemoryBytesForProfile(p); err != nil {
		return "", err
	}
	return p, nil
}

func (b *DockerBackend) workerMemoryBytesForProfile(profile WorkerMemoryProfile) (int64, error) {
	p, err := NormalizeWorkerMemoryProfile(string(profile))
	if err != nil {
		return 0, err
	}
	if p == WorkerMemoryProfileHeavy {
		if b.cfg.WorkerHeavyMemoryMiB <= 0 {
			return 0, fmt.Errorf("%w: heavy worker memory profile is not configured", ErrBadRequest)
		}
		return b.cfg.WorkerHeavyMemoryMiB << 20, nil
	}
	return b.workerMemoryBytes(), nil
}

// WorkerMemoryProfiles reports the configured standard and heavy memory limits.
func (b *DockerBackend) WorkerMemoryProfiles() (standardMiB, heavyMiB int64) {
	standard := b.cfg.WorkerMemoryMiB
	if standard <= 0 {
		standard = DefaultWorkerMemoryMiB
	}
	heavy := int64(0)
	if b.cfg.WorkerHeavyMemoryMiB > 0 {
		heavy = b.cfg.WorkerHeavyMemoryMiB
	}
	return standard, heavy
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
	if cfg.Landlock == "" {
		cfg.Landlock = LandlockEnforce
	}
	sock := cfg.SocketPath
	dial := func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "unix", sock)
	}
	tr := &http.Transport{Proxy: nil, DialContext: dial}
	return &DockerBackend{
		cfg:   cfg,
		http:  &http.Client{Transport: tr},
		tasks: map[string]*taskContainers{},

		reclaiming:    make(chan struct{}, 1),
		sharedNetLock: make(chan struct{}, 1),
		mcpStarting:   make(chan struct{}, 1),
		mcpChanged:    make(chan struct{}),
		mcpPending:    make(map[string]pendingMCPCreate),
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

// dockerExecStart starts an exec on a dedicated, never pooled connection.
// The daemon hijacks this connection and writes raw worker output on it, so
// it must not share transport state with pooled Docker API calls or with
// other execs. Asking for the upgrade makes the daemon answer 101 and hand
// the raw stream over explicitly; engines that ignore the upgrade answer
// 200 with the same raw stream, which callers also accept. The caller owns
// resp.Body and must close it; closing it closes the connection.
func (b *DockerBackend) dockerExecStart(ctx context.Context, execID string) (*http.Response, error) {
	raw, err := json.Marshal(map[string]any{"Detach": false, "Tty": false})
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		"http://docker/exec/"+url.PathEscape(execID)+"/start", bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "tcp")
	// Do not set req.Close: it adds "Connection: close" next to the upgrade.
	// Docker Engine 29 answers 101 with "Connection: close" instead of "Upgrade"
	// (leaving Go with http.NoBody and lost output), and proxied sockets such as
	// OrbStack honor it by cutting the stream right after 101 before the command
	// starts. DisableKeepAlives below keeps the connection unpooled without that
	// header for an upgrade request.
	// Clone the pooled transport with keep-alives off, so this connection is
	// dialed fresh, never pooled, and never handed to another call. Go does
	// not add "Connection: close" to an upgrade request.
	client := b.http
	if tr, ok := b.http.Transport.(*http.Transport); ok {
		clone := tr.Clone()
		clone.DisableKeepAlives = true
		client = &http.Client{Transport: clone}
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrDockerUnavailable, err)
	}
	// A 101 that Go did not treat as a protocol switch has an empty body, so
	// reading it would report an exec with no output that ended at once.
	// Refuse it: a switched connection is the only body that is also a writer.
	if resp.StatusCode == http.StatusSwitchingProtocols {
		if _, ok := resp.Body.(io.Writer); !ok {
			_ = resp.Body.Close()
			return nil, fmt.Errorf("%w: exec start answered 101 without a protocol switch (Connection: %q, Upgrade: %q)",
				ErrDockerUnavailable, resp.Header.Get("Connection"), resp.Header.Get("Upgrade"))
		}
	}
	// After a 101 upgrade the transport no longer watches ctx for us, and a
	// stalled stream must still die with the exec deadline or caller cancel.
	body := &stopOnCloseBody{ReadCloser: resp.Body}
	body.stop = context.AfterFunc(ctx, func() { _ = body.ReadCloser.Close() })
	resp.Body = body
	return resp, nil
}

type stopOnCloseBody struct {
	io.ReadCloser
	stop func() bool
}

func (s *stopOnCloseBody) Close() error {
	s.stop()
	return s.ReadCloser.Close()
}

// drainClose reads a bounded remainder and closes resp.Body, so a pooled
// connection returns clean instead of being held open until the caller
// returns. Exec create and inspect bodies are small JSON documents.
func drainClose(resp *http.Response) {
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	_ = resp.Body.Close()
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
	// Always ping: the podman detection (Libpod-Api-Version header) must not
	// rely on engineKnown, which a health-check may have set without the header.
	_ = b.Ping(ctx)
	if b.podman.Load() {
		return "U"
	}
	return fmt.Sprintf("uid=%d,gid=%d", WorkerUID, WorkerGID)
}

// LandlockMode reports the worker filesystem policy mode this backend uses.
func (b *DockerBackend) LandlockMode() string {
	if b.cfg.Landlock == "" {
		return LandlockEnforce
	}
	return b.cfg.Landlock
}

// WorkerCount returns the number of tracked task workers.
func (b *DockerBackend) WorkerCount() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.tasks)
}

// TaskIDs returns a sorted snapshot of task IDs currently tracked by the backend.
func (b *DockerBackend) TaskIDs() []string {
	ids, _, _ := b.taskInventory()
	return ids
}

func (b *DockerBackend) taskInventory() ([]string, map[string]string, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	ids := make([]string, 0, len(b.tasks))
	generations := make(map[string]string, len(b.tasks))
	for id, task := range b.tasks {
		if task.generation == "" {
			task.generation = workerGeneration("docker", "")
		}
		ids = append(ids, id)
		generations[id] = task.generation
	}
	sort.Strings(ids)
	return ids, generations, b.inventoryReady
}

// Recover discovers existing runner-created containers by label on startup.
// It strictly filters by artex.managed_by=artex-runner so it never adopts foreign containers.
func (b *DockerBackend) Recover(ctx context.Context) (int, error) {
	b.mu.Lock()
	b.inventoryReady = false
	b.mu.Unlock()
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
			tc.generation = workerGeneration("docker", c.ID)
			tc.workerCapture = c.Labels[labelCaptureCA] == "1"
			tc.workerRecovered = true
			tc.workerLandlock = c.Labels[LabelLandlock]
			tc.workerModeKnown = true
			rawProfile := c.Labels[LabelWorkerMemoryProfile]
			if rawProfile == "" {
				tc.workerMemoryProfile = WorkerMemoryProfileStandard
			} else if profile, err := NormalizeWorkerMemoryProfile(rawProfile); err == nil {
				tc.workerMemoryProfile = profile
			} else {
				// Keep the unknown label so a request cannot silently reuse the
				// container as standard; the profile conflict check rejects it.
				tc.workerMemoryProfile = WorkerMemoryProfile(rawProfile)
			}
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
	var kept error
	for _, id := range proxies {
		if err := b.removeContainer(ctx, id); err != nil {
			log.Printf("[runner] recover: %v", err)
			// Started without the setting, it would keep connecting directly.
			if b.cfg.EgressUpstreamProxy != "" {
				kept = errors.Join(kept, err)
			}
		}
	}
	// A failed delete can leave just the network. Keep its immutable ID so
	// cleanup cannot remove a network that later takes the same name.
	nets, err := b.dockerDo(ctx, http.MethodGet, "/networks?filters="+url.QueryEscape(string(filters)), nil)
	if err != nil {
		return n, err
	}
	defer nets.Body.Close()
	if nets.StatusCode != http.StatusOK {
		return n, fmt.Errorf("list task networks: HTTP %d", nets.StatusCode)
	}
	var networks []struct {
		ID     string `json:"Id"`
		Name   string
		Labels map[string]string
	}
	if err := json.NewDecoder(nets.Body).Decode(&networks); err != nil {
		return n, err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, network := range networks {
		id := network.Labels[LabelTask]
		if network.Labels[LabelManagedBy] == ManagedByRunner && ValidateTaskID(id) == nil &&
			network.Name == b.cfg.TaskNetPrefix+id && network.ID != "" && b.tasks[id] == nil {
			b.tasks[id] = &taskContainers{taskID: id, netName: network.ID}
		}
	}
	b.inventoryReady = true
	return len(b.tasks), kept
}

const (
	bridgeIPv4Mode    = "com.docker.network.bridge.gateway_mode_ipv4"
	bridgeIPv6Mode    = "com.docker.network.bridge.gateway_mode_ipv6"
	bridgeInhibitIPv4 = "com.docker.network.bridge.inhibit_ipv4"
)

// isPodman reports whether the daemon behind this backend is Podman (via the
// Libpod-Api-Version ping header). It pings on every call so the detection
// never relies on engineKnown, which a health-check may have set without ever
// seeing the header (the same race tmpfsOwner guards against).
func (b *DockerBackend) isPodman(ctx context.Context) bool {
	_ = b.Ping(ctx)
	return b.podman.Load()
}

type networkInspection struct {
	ID                   string `json:"Id"`
	Name, Driver         string
	Internal, EnableIPv6 bool
	Labels, Options      map[string]string
	Containers           map[string]json.RawMessage
}

var errLegacyTaskBridge = errors.New("lacks isolated bridge gateways")

func (b *DockerBackend) checkNetwork(ctx context.Context, name string, internal bool, taskID string) (networkInspection, error) {
	var existing networkInspection
	resp, err := b.dockerDo(ctx, http.MethodGet, "/networks/"+url.PathEscape(name), nil)
	if err != nil {
		return existing, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return existing, fmt.Errorf("network %s: %w", name, ErrNotFound)
	}
	if resp.StatusCode != http.StatusOK {
		return existing, fmt.Errorf("inspect network %s: HTTP %d", name, resp.StatusCode)
	}
	if err := json.NewDecoder(resp.Body).Decode(&existing); err != nil {
		return existing, fmt.Errorf("inspect existing network %s: %w", name, err)
	}
	if taskID != "" && (existing.Labels[LabelManagedBy] != ManagedByRunner || existing.Labels[LabelTask] != taskID) {
		endpoints := "attached endpoint count unknown"
		if existing.Containers != nil {
			endpoints = fmt.Sprintf("%d attached endpoint(s)", len(existing.Containers))
		}
		return existing, fmt.Errorf("existing task network %s has untrusted labels (%s), resolve the name conflict before retrying", name, endpoints)
	}
	if internal && !existing.Internal {
		return existing, fmt.Errorf("existing network %s is not internal=true (refusing to attach worker)", name)
	}
	if taskID == "" || !internal {
		return existing, nil
	}
	if existing.Driver != "bridge" {
		return existing, fmt.Errorf("existing task network %s is not a bridge network", name)
	}
	pingErr := b.Ping(ctx)
	if b.podman.Load() {
		if !b.cfg.AllowUnisolatedPodmanBridge {
			return existing, fmt.Errorf("existing task network %s on Podman cannot enforce isolated bridge gateways; use Docker Engine 28+ or set %s=1 to explicitly opt in", name, EnvAllowUnisolatedPodmanBridge)
		}
		return existing, nil
	}
	if existing.Options[bridgeIPv4Mode] == "isolated" && existing.Options[bridgeInhibitIPv4] == "true" &&
		(!existing.EnableIPv6 || existing.Options[bridgeIPv6Mode] == "isolated") {
		return existing, nil
	}
	if pingErr != nil {
		return existing, fmt.Errorf("cannot identify engine for network %s: %w", name, pingErr)
	}
	// Only absent options identify an older runner's network. Never
	// overwrite an explicitly conflicting bridge configuration.
	for key, want := range taskBridgeOptions() {
		if v, ok := existing.Options[key]; ok && v != want {
			return existing, fmt.Errorf("existing task network %s has incompatible %s", name, key)
		}
	}
	if name != b.cfg.TaskNetPrefix+taskID || existing.Name != name || existing.ID == "" || existing.ID == name {
		return existing, fmt.Errorf("cannot verify identity of legacy task network %s", name)
	}
	if err := existing.checkEmpty(); err != nil {
		return existing, err
	}
	return existing, fmt.Errorf("existing task network %s %w", name, errLegacyTaskBridge)
}

func taskBridgeOptions() map[string]string {
	return map[string]string{bridgeIPv4Mode: "isolated", bridgeIPv6Mode: "isolated", bridgeInhibitIPv4: "true"}
}

func (n networkInspection) checkEmpty() error {
	if n.Containers == nil {
		return fmt.Errorf("cannot verify attached endpoints on task network %s", n.Name)
	}
	if count := len(n.Containers); count != 0 {
		return fmt.Errorf("task network %s has %d attached endpoint(s), remove the attached containers before retrying", n.Name, count)
	}
	return nil
}

// removeLegacyTaskBridge runs under the task lifecycle lock. Network inspect
// omits stopped containers, so also check the unfiltered container inventory
// and recheck the name and endpoints before deleting by immutable ID.
func (b *DockerBackend) removeLegacyTaskBridge(ctx context.Context, n networkInspection, taskID string) error {
	users, err := b.listNetworkUsers(ctx)
	if err != nil {
		return fmt.Errorf("check users of task network %s: %w", n.Name, err)
	}
	if users == nil {
		return fmt.Errorf("missing container inventory for task network %s", n.Name)
	}
	count := 0
	for i, user := range users {
		if user.HostConfig.NetworkMode == "" && user.NetworkSettings.Networks == nil {
			return fmt.Errorf("incomplete container inventory for task network %s", n.Name)
		}
		if networkInUse(users[i:i+1], n.ID, n.Name) {
			count++
		}
	}
	if count != 0 {
		return fmt.Errorf("task network %s is referenced by %d container(s), remove them before retrying", n.Name, count)
	}
	current, err := b.checkNetwork(ctx, n.Name, true, taskID)
	if err != nil && !errors.Is(err, errLegacyTaskBridge) {
		return err
	}
	if err == nil || current.ID != n.ID {
		return fmt.Errorf("task network %s changed during migration, retry after checking its owner", n.Name)
	}
	if err := b.deleteNetwork(ctx, n.ID); err != nil {
		// Docker refuses a delete if an endpoint joined after the last check.
		if latest, _ := b.checkNetwork(ctx, n.Name, true, taskID); latest.ID == n.ID && len(latest.Containers) > 0 {
			return errors.Join(latest.checkEmpty(), err)
		}
		return fmt.Errorf("remove legacy task network %s: %w", n.Name, err)
	}
	return nil
}

func (b *DockerBackend) ensureNetwork(ctx context.Context, name string, internal bool, taskID string) error {
	if taskID == "" && b.sharedNetLock != nil {
		select {
		case b.sharedNetLock <- struct{}{}:
			defer func() { <-b.sharedNetLock }()
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	existing, err := b.checkNetwork(ctx, name, internal, taskID)
	migrating := errors.Is(err, errLegacyTaskBridge)
	if migrating {
		if err := b.removeLegacyTaskBridge(ctx, existing, taskID); err != nil {
			return err
		}
	} else if !errors.Is(err, ErrNotFound) {
		return err
	}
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
	// Docker Engine 28+ enforces isolated task bridge gateways so workers
	// cannot reach host services bound on the bridge gateway. Podman ignores
	// Docker's com.docker.network.bridge.* options, so fail closed unless the
	// operator explicitly opted in via ARTEX_ALLOW_UNISOLATED_PODMAN_BRIDGE=1.
	if internal && taskID != "" {
		if b.isPodman(ctx) {
			if !b.cfg.AllowUnisolatedPodmanBridge {
				return fmt.Errorf("refusing to create task network %s on Podman: Podman ignores Docker isolated bridge gateway options (%s/%s); use Docker Engine 28+ or set %s=1 to explicitly opt in", name, bridgeIPv4Mode, bridgeInhibitIPv4, EnvAllowUnisolatedPodmanBridge)
			}
			log.Printf("[runner] WARNING: creating Podman task network %s without isolated bridge gateways (%s=1)", name, EnvAllowUnisolatedPodmanBridge)
		} else {
			payload["Options"] = taskBridgeOptions()
		}
	}
	createdID, err := b.createNetwork(ctx, name, payload)
	if errors.Is(err, errAddressPoolsFull) {
		// Task networks nothing uses may hold the ranges: free them, try once more.
		n, rerr := b.reclaimTaskNetworks(ctx)
		log.Printf("[runner] no address range left for network %s: removed %d unused task network(s), trying once more", name, n)
		if rerr != nil {
			log.Printf("[runner] reclaim task networks: %v", rerr)
		}
		createdID, err = b.createNetwork(ctx, name, payload)
	}
	if err != nil {
		return err
	}
	// Always verify the created or pre-existing network so a daemon that
	// silently drops isolated-gateway options fails closed on the very first
	// task exec, cleaning up any unisolated network we just created.
	current, err := b.checkNetwork(ctx, name, internal, taskID)
	if migrating {
		// A conflict or a same-name replacement must never trigger another
		// migration or a rollback against a network we did not create.
		if createdID == "" || createdID == name || createdID == existing.ID || current.ID != createdID || current.Name != name {
			return errors.Join(fmt.Errorf("cannot verify replacement of task network %s", name), err)
		}
		if err == nil {
			return current.checkEmpty()
		}
		if !errors.Is(err, errLegacyTaskBridge) {
			return err
		}
	}
	if err != nil && createdID != "" && createdID != name {
		cctx, cancel := cleanupContext(ctx)
		defer cancel()
		if migrating {
			_ = b.removeLegacyTaskBridge(cctx, current, taskID)
		} else {
			_ = b.removeNetwork(cctx, createdID)
		}
	}
	return err
}

// createNetwork returns the ID for safe rollback. A name conflict or an
// engine that omits the ID leaves no ownership proof for deletion.
func (b *DockerBackend) createNetwork(ctx context.Context, name string, payload map[string]any) (string, error) {
	resp, err := b.dockerDo(ctx, http.MethodPost, "/networks/create", payload)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusConflict {
		return "", nil
	}
	if resp.StatusCode >= 300 {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		if addressPoolsFull(string(raw)) {
			return "", fmt.Errorf("create network %s: %w: HTTP %d: %s", name, errAddressPoolsFull, resp.StatusCode, string(raw))
		}
		return "", fmt.Errorf("create network %s: HTTP %d: %s", name, resp.StatusCode, string(raw))
	}
	var created struct {
		ID string `json:"Id"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&created); err != nil && !errors.Is(err, io.EOF) {
		return "", fmt.Errorf("decode created network %s: %w", name, err)
	}
	return created.ID, nil
}

// EgressUpstreamProxyConfigured reports whether ARTEX_EGRESS_UPSTREAM_PROXY is
// configured on this Docker runner without disclosing its URL or credentials.
func (b *DockerBackend) EgressUpstreamProxyConfigured() bool {
	return b.cfg.EgressUpstreamProxy != ""
}

// InfrastructureNeverCIDRs returns the common hard-deny CIDRs plus the Docker
// egress/capture network subnets and bridge gateways for runner health.
func (b *DockerBackend) InfrastructureNeverCIDRs(ctx context.Context) ([]string, error) {
	prefixes, err := b.collectDockerNeverPrefixes(ctx, "", false, false)
	if err != nil {
		return nil, err
	}
	out := make([]string, len(prefixes))
	for i, p := range prefixes {
		out[i] = p.String()
	}
	return out, nil
}

// proxyNeverList is the ARTEX_NEVER_CIDRS of a task's proxy: neverCIDRs, the
// subnets of the egress network, of the capture network and of the task
// network, the gateway of every bridge network (an address of the Docker
// host), and the NAT64 forms of the denied IPv4 ranges. Every task's proxy is
// on the egress network and accepts any client that reaches it, and the panel
// is on the capture network, so no scope may open either. requireCapture says
// the proxy joins the capture network: its subnet must then be found. Networks
// created later are not on the list, nor are the host's other addresses.
func (b *DockerBackend) proxyNeverList(ctx context.Context, taskNet string, requireCapture bool) (string, bool, error) {
	never, hasCapture, err := b.collectDockerNeverPrefixesWithCapture(ctx, taskNet, requireCapture, true)
	if err != nil {
		return "", false, err
	}
	return joinPrefixes(never), hasCapture, nil
}

func (b *DockerBackend) collectDockerNeverPrefixes(ctx context.Context, taskNet string, chained, requireEgress bool) ([]netip.Prefix, error) {
	never, _, err := b.collectDockerNeverPrefixesWithCapture(ctx, taskNet, chained, requireEgress)
	return never, err
}

func (b *DockerBackend) collectDockerNeverPrefixesWithCapture(ctx context.Context, taskNet string, chained, requireEgress bool) ([]netip.Prefix, bool, error) {
	resp, err := b.dockerDo(ctx, http.MethodGet, "/networks", nil)
	if err != nil {
		return nil, false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return nil, false, fmt.Errorf("list networks: HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	var nets []struct {
		Name, Driver string
		IPAM         struct {
			Config []struct{ Subnet, Gateway string }
		}
	}
	if err := json.NewDecoder(resp.Body).Decode(&nets); err != nil {
		return nil, false, fmt.Errorf("list networks: %w", err)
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
			if ((b.cfg.EgressNet != "" && n.Name == b.cfg.EgressNet) ||
				(b.cfg.CaptureNet != "" && n.Name == b.cfg.CaptureNet) ||
				(taskNet != "" && n.Name == taskNet)) && c.Subnet != "" {
				p, err := netip.ParsePrefix(c.Subnet)
				if err != nil {
					return nil, false, fmt.Errorf("network %s: subnet %q: %w", n.Name, c.Subnet, err)
				}
				add(p.Masked())
				egress = egress || (b.cfg.EgressNet != "" && n.Name == b.cfg.EgressNet)
				capture = capture || (b.cfg.CaptureNet != "" && n.Name == b.cfg.CaptureNet)
			}
			if n.Driver == "bridge" && c.Gateway != "" {
				a, err := netip.ParseAddr(c.Gateway)
				if err != nil {
					return nil, false, fmt.Errorf("network %s: gateway %q: %w", n.Name, c.Gateway, err)
				}
				add(netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen()))
			}
		}
	}
	if requireEgress && !egress {
		return nil, false, fmt.Errorf("network %s: no subnet found", b.cfg.EgressNet)
	}
	if chained && !capture {
		return nil, false, fmt.Errorf("network %s: no subnet found", b.cfg.CaptureNet)
	}
	never, _ = withNAT64Never(never, nil)
	return never, capture, nil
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
	err := b.deleteNetwork(ctx, name)
	if errors.Is(err, ErrNotFound) {
		return nil
	}
	return err
}

// Unlike idempotent cleanup, migration must stop if the inspected network
// disappeared before Docker could delete it.
func (b *DockerBackend) deleteNetwork(ctx context.Context, name string) error {
	resp, err := b.dockerDo(ctx, http.MethodDelete, "/networks/"+url.PathEscape(name), nil)
	if err != nil {
		return fmt.Errorf("remove network %s: %w", name, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return fmt.Errorf("remove network %s: %w", name, ErrNotFound)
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
	Name        string `json:"Name"` // volume name, for Type == "volume"
	// Subpath is the volume subpath mounted, from HostConfig.Mounts: the Mounts
	// list itself names only the volume.
	Subpath string `json:"Subpath"`
	// wholeSpec is set when HostConfig.Binds, or HostConfig.Mounts without a
	// subpath, names this destination, so the mount is known to be the whole source.
	wholeSpec bool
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
		Mounts     []mountPair `json:"Mounts"`
		HostConfig struct {
			Binds  []string `json:"Binds"`
			Mounts []struct {
				Target        string `json:"Target"`
				VolumeOptions *struct {
					Subpath string `json:"Subpath"`
				} `json:"VolumeOptions"`
			} `json:"Mounts"`
		} `json:"HostConfig"`
	}
	if json.NewDecoder(resp.Body).Decode(&info) != nil {
		return nil
	}
	for i := range info.Mounts {
		m := &info.Mounts[i]
		dest := filepath.Clean(m.Destination)
		for _, hb := range info.HostConfig.Binds {
			if parts := strings.Split(hb, ":"); len(parts) >= 2 && filepath.Clean(parts[1]) == dest {
				m.wholeSpec = true
			}
		}
		for _, hm := range info.HostConfig.Mounts {
			if filepath.Clean(hm.Target) != dest {
				continue
			}
			if hm.VolumeOptions != nil && hm.VolumeOptions.Subpath != "" {
				m.Subpath = hm.VolumeOptions.Subpath
			} else {
				m.wholeSpec = true
			}
		}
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

// workerSkillsBind returns the read-only worker bind of the skill dir the runner
// shares with the panel at WorkerSkillsDir (a host bind, or a named volume on
// Docker Desktop), or "" when the runner has no such mount and the worker keeps
// the skills baked into its image. A mount that cannot be passed on exactly, has
// no absolute host Source to check, or overlaps ARTEX's task, audit, data or key
// dirs (or, for a bind, a system dir), is skipped with a log line.
func (b *DockerBackend) workerSkillsBind(ctx context.Context) string {
	for _, m := range b.selfMounts(ctx) {
		if filepath.Clean(m.Destination) != WorkerSkillsDir {
			continue
		}
		skip := func(why string) string {
			log.Printf("[runner] not mounting the runner's %s into workers (%s %q): %s; workers keep the image's skills", WorkerSkillsDir, m.Type, m.Source, why)
			return ""
		}
		var src string
		switch {
		case m.Subpath != "":
			// A worker bind can name only the whole volume, and a daemon that
			// ignored a subpath option would mount all of it.
			return skip("it is a volume subpath, which a worker bind would widen to the whole volume")
		case m.Type == "bind":
			src = m.Source
		case m.Type == "volume" && m.Name != "" && m.wholeSpec:
			src = m.Name
		case m.Type == "volume":
			// An engine that reports subpaths elsewhere, or not at all, gives no
			// proof that the whole volume is what the runner sees.
			return skip("its inspect shows no HostConfig.Binds entry or subpath-free HostConfig.Mounts entry for it, so it may not be the whole volume")
		default:
			return skip("only a host bind or a whole named volume can be passed on")
		}
		if !filepath.IsAbs(m.Source) {
			return skip("its inspect shows no absolute host path to check against the protected areas")
		}
		if strings.ContainsRune(src, ':') || hasControlChar(src) {
			return skip("the source contains ':' or a control character and cannot be expressed as a bind spec")
		}
		refused := b.skillsRefusedHostRoots(ctx)
		if m.Type == "bind" {
			// A volume's Source sits under the engine's data root by design.
			// /root is narrowed to its hidden entries: installs cloned at
			// /root/ARTEX keep ./skills there.
			if skillsBindInRootHome(m.Source) {
				return skip("it is /root, an ancestor of it, or under a hidden entry in /root")
			}
			for _, r := range staticRefusedHostRoots {
				if r != "/root" {
					refused = append(refused, r)
				}
			}
		}
		if rr, ok := pathOverlaps(m.Source, refused); ok {
			return skip("it overlaps the protected area " + rr)
		}
		return src + ":" + WorkerSkillsDir + ":ro"
	}
	return ""
}

// skillsBindInRootHome reports whether src is /root, an ancestor of it, or at or
// under a hidden entry directly in /root (such as /root/.ssh). It is lexical,
// like skillsRefusedHostRoots.
func skillsBindInRootHome(src string) bool {
	if bindWithin(src, "/root") {
		return true
	}
	rel, err := filepath.Rel("/root", filepath.Clean(src))
	if err != nil || rel == ".." || strings.HasPrefix(rel, "../") {
		return false
	}
	return strings.HasPrefix(rel, ".")
}

// skillsRefusedHostRoots are the host dirs a shared skill dir may not overlap:
// the task workspace, audit and key roots and the data dir above the first two.
// Unlike the extra-bind policy, the install dir above the keys is not refused,
// since it holds the panel's ./skills. The check is lexical and best effort
// against a misconfigured mount: the runner cannot see host paths, so a symlinked
// source or a volume whose local driver binds a host dir is not resolved.
func (b *DockerBackend) skillsRefusedHostRoots(ctx context.Context) []string {
	ws, audit := b.resolveHostWorkspaceRoot(ctx), b.resolveHostAuditRoot(ctx)
	var roots []string
	for _, d := range []string{ws, filepath.Dir(ws), audit, filepath.Dir(audit), b.resolveHostKeysRoot(ctx)} {
		if d == "" {
			continue
		}
		if d = filepath.Clean(d); d == "/" || slices.Contains(roots, d) {
			continue
		}
		roots = append(roots, d)
	}
	return roots
}

func (b *DockerBackend) resolveHostWorkspaceRoot(ctx context.Context) string {
	return b.resolveHostRoot(ctx, &b.cfg.HostWorkspaceRoot, b.cfg.WorkspaceRoot)
}

func (b *DockerBackend) resolveHostAuditRoot(ctx context.Context) string {
	return b.resolveHostRoot(ctx, &b.cfg.HostAuditRoot, b.cfg.AuditRoot)
}

func (b *DockerBackend) resolveHostRoot(ctx context.Context, field *string, root string) string {
	cur := b.hostRoot(field)
	if filepath.IsAbs(cur) && cur != root {
		return cur
	}
	// When running inside Docker (artex-runner container), inspect our own container
	// mounts via the Docker API to discover the exact host path backing root.
	if h := b.hostPathForDest(ctx, root); h != "" {
		b.setHostRoot(field, h)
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

// writeCaptureCA replaces the task's capture CA when it changed and keeps the
// wget config next to it. The PEM was validated (certificates only) by
// ValidateExecRequest.
func (b *DockerBackend) writeCaptureCA(taskID, pem string) error {
	// The wget config is written even when ca.pem is unchanged: an upgraded
	// runner must add it to a capture directory that already holds the same CA.
	if err := b.writeCaptureFile(taskID, captureWgetRCFile, ".wgetrc-*", []byte(captureWgetRCContent)); err != nil {
		return fmt.Errorf("write capture %s: %w", captureWgetRCFile, err)
	}
	return b.writeCaptureFile(taskID, captureCAFile, ".ca-*.pem", []byte(pem))
}

func (b *DockerBackend) writeCaptureFile(taskID, name, tmpPattern string, data []byte) error {
	return writeCaptureFileIn(b.localCaptureDir(taskID), name, tmpPattern, data)
}

// writeCaptureFileIn atomically replaces dir/name with data (mode 0644) through
// a hidden temp file in the same directory. When the file already holds the
// same content nothing is written, so repeated calls leave the directory
// unchanged and no temp files behind. Both backends share it for the capture
// files (ca.pem, wgetrc and the Docker-only playwright config).
func writeCaptureFileIn(dir, name, tmpPattern string, data []byte) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	path := filepath.Join(dir, name)
	// Reuse the file only when it is a regular file (not a symlink) with the
	// right mode; a matching file whose mode the worker cannot read is replaced
	// through the temp-file path below, which also repairs the mode.
	if cur, err := os.ReadFile(path); err == nil && string(cur) == string(data) {
		if info, lerr := os.Lstat(path); lerr == nil && info.Mode().IsRegular() && info.Mode().Perm() == 0o644 {
			return nil
		}
	}
	tmp, err := os.CreateTemp(dir, tmpPattern)
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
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
// When chained and callToken is set, the runner also injects per-exec proxy
// URLs carrying CallTokenUser:callToken so the egress proxy attributes only
// this Bash call's traffic. Without capture the env is unchanged.
func captureExecEnv(env map[string]string, capture, chained, mounted bool, proxyHost, callToken string) map[string]string {
	if !capture {
		return env
	}
	out := make(map[string]string, len(env)+len(captureEnvNames)+5)
	for k, v := range env {
		out[k] = v
	}
	for _, k := range captureEnvNames {
		delete(out, k)
		if chained && mounted {
			out[k] = WorkerCaptureDir + "/" + captureCAFile
		}
	}
	if chained && proxyHost != "" && isValidHexToken(callToken) {
		proxyURL := fmt.Sprintf("http://%s:%s@%s", CallTokenUser, callToken, net.JoinHostPort(proxyHost, strconv.Itoa(DefaultProxyPort)))
		out["HTTP_PROXY"] = proxyURL
		out["HTTPS_PROXY"] = proxyURL
		out["http_proxy"] = proxyURL
		out["https_proxy"] = proxyURL
	}
	// GNU wget ignores the CA variables above; its trust anchor comes from
	// WGETRC pointing at the config written next to the CA. Drop any value
	// whenever capture is on but the proxy is not chained or the worker has no
	// CA mount, the same way the CA variables are dropped.
	delete(out, captureWgetRCEnv)
	if chained && mounted {
		out[captureWgetRCEnv] = captureWgetRCPath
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
		for _, field := range []string{rule.Kind, rule.Pattern, rule.Spares} {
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

// taskAdmission records the runtime and policy accepted for an exec or MCP call.
// It is read under cleanupMu inside the same hold as the admission check in
// ensureTaskStateCaptureAdmitted, so a Kill that takes cleanupMu after
// admission bumps the epoch past the snapshot instead of being folded into
// it: the admission rechecks then fence the launch.
type taskAdmission struct {
	workerID      string
	workerCapture bool
	proxyID       string
	scopeHash     string
	epoch         uint64
}

// Caller holds cleanupMu. A session can wait behind another MCP call
// before it even enters the memory queue.
func (tc *taskContainers) admissionSnapshot() taskAdmission {
	return taskAdmission{
		workerID: tc.workerID, workerCapture: tc.workerCapture,
		proxyID: tc.proxyID, scopeHash: tc.scopeHash, epoch: tc.mcpEpoch,
	}
}

// ensureTaskCapture is ensureTask that also sets the task's capture state;
// nil keeps the state of the last request that set it.
func (b *DockerBackend) ensureTaskCapture(ctx context.Context, taskID string, scopeDomains, scopeCIDRs []string, denyRules []DenyRule, capture *captureRequest) (*taskContainers, error) {
	tc, _, err := b.ensureTaskCaptureAdmitted(ctx, taskID, scopeDomains, scopeCIDRs, denyRules, capture)
	return tc, err
}

// ensureTaskCaptureAdmitted is ensureTaskCapture that also returns the
// admission snapshot Exec rechecks before launching its command.
func (b *DockerBackend) ensureTaskCaptureAdmitted(ctx context.Context, taskID string, scopeDomains, scopeCIDRs []string, denyRules []DenyRule, capture *captureRequest) (*taskContainers, taskAdmission, error) {
	return b.ensureTaskCaptureAdmittedProfile(ctx, taskID, scopeDomains, scopeCIDRs, denyRules, capture, WorkerMemoryProfileStandard)
}

func (b *DockerBackend) ensureTaskCaptureAdmittedProfile(ctx context.Context, taskID string, scopeDomains, scopeCIDRs []string, denyRules []DenyRule, capture *captureRequest, profile WorkerMemoryProfile) (*taskContainers, taskAdmission, error) {
	tc, epoch, err := b.taskForSetup(taskID)
	if err != nil {
		return nil, taskAdmission{}, err
	}
	var admitted taskAdmission
	admittedTC, err := b.ensureTaskStateCaptureAdmitted(ctx, tc, scopeDomains, scopeCIDRs, denyRules, &epoch, capture, profile, &admitted)
	return admittedTC, admitted, err
}

// Pin the epoch before waiting for cleanupMu. A request already waiting when
// Kill takes that lock must not inherit the new epoch. A request arriving
// during the sweep must not queue up to restart the just-stopped worker.
func (b *DockerBackend) taskForSetup(taskID string) (*taskContainers, uint64, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	tc := b.tasks[taskID]
	if tc == nil {
		tc = &taskContainers{taskID: taskID, netName: b.cfg.TaskNetPrefix + taskID}
		b.tasks[taskID] = tc
	}
	if tc.stopping {
		return nil, 0, fmt.Errorf("%w: task %s is stopping", ErrNotFound, taskID)
	}
	return tc, tc.mcpEpoch, nil
}

// MCP callers pin a lifecycle epoch so a pause/delete cannot revive task resources.
func (b *DockerBackend) ensureTaskState(ctx context.Context, tc *taskContainers, scopeDomains, scopeCIDRs []string, denyRules []DenyRule, epoch *uint64) (*taskContainers, error) {
	return b.ensureTaskStateCapture(ctx, tc, scopeDomains, scopeCIDRs, denyRules, epoch, nil)
}

func (b *DockerBackend) ensureTaskStateCapture(ctx context.Context, tc *taskContainers, scopeDomains, scopeCIDRs []string, denyRules []DenyRule, epoch *uint64, capture *captureRequest) (*taskContainers, error) {
	return b.ensureTaskStateCaptureAdmitted(ctx, tc, scopeDomains, scopeCIDRs, denyRules, epoch, capture, WorkerMemoryProfileStandard, nil)
}

func (b *DockerBackend) ensureTaskStateCaptureProfile(ctx context.Context, tc *taskContainers, scopeDomains, scopeCIDRs []string, denyRules []DenyRule, epoch *uint64, capture *captureRequest, profile WorkerMemoryProfile) (*taskContainers, error) {
	return b.ensureTaskStateCaptureAdmitted(ctx, tc, scopeDomains, scopeCIDRs, denyRules, epoch, capture, profile, nil)
}

func canonicalExtraHost(mapping string) string {
	host, address, ok := strings.Cut(mapping, ":")
	if !ok {
		return mapping
	}
	if len(address) >= 2 && address[0] == '[' && address[len(address)-1] == ']' {
		address = address[1 : len(address)-1]
	}
	if addr, err := netip.ParseAddr(address); err == nil {
		address = addr.String()
	}
	return strings.ToLower(host) + ":" + address
}

func extraHostsFingerprint(hosts []string) string {
	if len(hosts) == 0 {
		return ""
	}
	canonical := make([]string, len(hosts))
	for i, host := range hosts {
		canonical[i] = canonicalExtraHost(host)
	}
	slices.Sort(canonical)
	raw, _ := json.Marshal(canonical)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func (b *DockerBackend) applyTaskExtraHosts(hostCfg map[string]any) {
	if len(b.cfg.TaskExtraHosts) > 0 {
		hostCfg["ExtraHosts"] = b.cfg.TaskExtraHosts
	}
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

// ensureTaskStateCaptureAdmitted holds cleanupMu from the admission check
// through worker setup. When admitted is non-nil it fills the snapshot from
// the final state before that hold is released, so no Kill can slip between
// admission and the snapshot: a later Kill bumps the epoch past it.
func (b *DockerBackend) ensureTaskStateCaptureAdmitted(ctx context.Context, tc *taskContainers, scopeDomains, scopeCIDRs []string, denyRules []DenyRule, epoch *uint64, capture *captureRequest, profile WorkerMemoryProfile, admitted *taskAdmission) (*taskContainers, error) {
	normalized, err := b.validateWorkerMemoryProfile(profile)
	if err != nil {
		return nil, err
	}
	profile = normalized
	// Callers without a cancellation signal can wait on the mutex directly.
	if epoch != nil && ctx.Done() != nil {
		if err := tc.lockSetup(ctx); err != nil {
			return nil, err
		}
	} else {
		tc.cleanupMu.Lock()
	}
	defer tc.cleanupMu.Unlock()
	snapshot := func() (*taskContainers, error) {
		if admitted != nil {
			*admitted = tc.admissionSnapshot()
		}
		return tc, nil
	}
	// Delete may have completed while this request waited for the lifecycle lock.
	b.mu.Lock()
	current := b.tasks[tc.taskID] == tc && (epoch == nil || tc.mcpEpoch == *epoch)
	b.mu.Unlock()
	if !current {
		return nil, fmt.Errorf("%w: task %s was stopped or deleted", ErrNotFound, tc.taskID)
	}

	if tc.workerID != "" {
		existing := tc.workerMemoryProfile
		if existing == "" {
			existing = WorkerMemoryProfileStandard
		}
		if existing != profile {
			return nil, fmt.Errorf("%w: task worker uses memory profile %q; requested %q", ErrBadRequest, existing, profile)
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if capture != nil && capture.on && b.cfg.CaptureUpstream != "" {
		if err := b.writeCaptureCA(tc.taskID, capture.caPEM); err != nil {
			return nil, fmt.Errorf("write capture CA: %w", err)
		}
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
	extraHostsHash := extraHostsFingerprint(b.cfg.TaskExtraHosts)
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
		tc.workerMemoryProfile = ""
		tc.workerExtraHosts = ""
		tc.workerRecovered = false
	}
	// The policy mode is part of the worker's contract. A worker created under
	// another mode - including one created before this runner recorded the mode,
	// or the earlier of two runner restarts - may hold background processes and
	// interactive tmux sessions the current mode would not allow, and its image
	// may even predate the policy flag. Replace it; /workspace survives.
	if tc.workerID != "" && tc.workerModeKnown && tc.workerLandlock != b.LandlockMode() {
		log.Printf("[runner] task %s: replacing worker %s created with landlock=%q for configured %q", taskID, tc.workerID, tc.workerLandlock, b.LandlockMode())
		if err := b.removeContainer(ctx, tc.workerID); err != nil {
			return nil, err
		}
		tc.workerID = ""
		tc.workerMemoryProfile = ""
		tc.workerExtraHosts = ""
		tc.workerRecovered = false
		tc.workerLandlock = ""
	}

	if tc.scopeHash == sh && tc.proxyExtraHosts == extraHostsHash {
		proxyOK := false
		needCaptureNet := tc.capture || tc.panelDial
		proxyCanReuse := !needCaptureNet || (tc.proxyHasCaptureNever && tc.proxyOnCaptureNet && tc.panelDialToken != "")
		if tc.proxyID != "" && proxyCanReuse {
			started, err := b.startContainerStatus(ctx, tc.proxyID)
			proxyOK = err == nil
			if started {
				// A restarted container can come back on a different address.
				tc.retireProxyAddr()
				tc.setProxyAddr(b.containerAddr(ctx, tc.proxyID, netName))
			} else if proxyOK && !tc.proxyAddrKnown() {
				// The last inspect failed or was canceled. The revision moves
				// only once the address is read.
				if addr, at := b.containerAddr(ctx, tc.proxyID, netName); addr != "" {
					tc.retireProxyAddr()
					tc.setProxyAddr(addr, at)
				}
			}
		}
		if !proxyOK && tc.proxyID != "" && !proxyCanReuse {
			// Fall through to proxy reconciliation below.
		} else if !proxyOK && tc.proxyID != "" {
			tc.retireProxyAddr()
			b.removeContainer(ctx, tc.proxyID)
			tc.proxyID = ""
			tc.proxyExtraHosts = ""
			tc.panelDialToken = ""
			tc.proxyOnCaptureNet = false
			tc.proxyHasCaptureNever = false
		}
		if proxyOK {
			if err := b.ensureWorkerStarted(ctx, tc); err != nil {
				return nil, err
			}
			if tc.workerID != "" {
				return snapshot()
			}
		}
	}

	if err := b.ensureProxyLocked(ctx, tc, scopeDomains, scopeCIDRs, denyRules, sh, extraHostsHash, tc.panelDial); err != nil {
		return nil, err
	}

	// Recover does not know the proxy's scope. After reconciling the proxy,
	// start any tracked worker before reusing it, including workers found stopped
	// after a Docker restart.
	if err := b.ensureWorkerStarted(ctx, tc); err != nil {
		return nil, err
	}

	// Create worker container strictly matching CONTRACT.md §4.
	if tc.workerID == "" {
		workerMemoryBytes, memErr := b.workerMemoryBytesForProfile(profile)
		if memErr != nil {
			return nil, memErr
		}
		if err := b.removeContainer(ctx, workerName); err != nil {
			log.Printf("[runner] remove stale worker %s before create: %v", workerName, err)
		}
		proxyURL := fmt.Sprintf("http://%s:%d", proxyName, DefaultProxyPort)
		socksURL := fmt.Sprintf("socks5h://%s:%d", proxyName, DefaultSocksPort)
		owner := b.tmpfsOwner(ctx)
		workerEnvList := []string{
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
		}
		if len(b.cfg.ADBAllowEndpoints) > 0 {
			workerEnvList = append(workerEnvList, adbClientEnv(b.cfg.ADBAllowEndpoints[0], socksURL, b.cfg.ADBSerial)...)
		}
		workerSpec := map[string]any{
			"Image":      b.cfg.WorkerImage,
			"Cmd":        []string{"/usr/local/bin/artex-exec-wrap", "--init"},
			"User":       fmt.Sprintf("%d:%d", WorkerUID, WorkerGID),
			"WorkingDir": "/workspace",
			"Env":        workerEnvList,
			"Labels": map[string]string{
				LabelTask:                taskID,
				LabelComponent:           ComponentWorker,
				LabelManagedBy:           ManagedByRunner,
				LabelLandlock:            b.LandlockMode(),
				LabelWorkerMemoryProfile: string(profile),
			},
			"HostConfig": map[string]any{
				"ReadonlyRootfs": true,
				"CapDrop":        []string{"ALL"},
				"SecurityOpt":    []string{"no-new-privileges:true"},
				"PidsLimit":      int64(512),
				"Memory":         workerMemoryBytes,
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
		b.applyTaskExtraHosts(workerSpec["HostConfig"].(map[string]any))
		if skills := b.workerSkillsBind(ctx); skills != "" {
			hc := workerSpec["HostConfig"].(map[string]any)
			hc["Binds"] = append(hc["Binds"].([]string), skills)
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
		b.mu.Lock()
		tc.workerID = wid
		tc.generation = workerGeneration("docker", wid)
		b.mu.Unlock()
		tc.workerCapture = withCapture
		tc.workerExtraHosts = extraHostsHash
		tc.workerRecovered = false
		tc.workerLandlock = b.LandlockMode()
		tc.workerModeKnown = true
		tc.workerMemoryProfile = profile
	}

	return snapshot()
}

// ensureProxyLocked reconciles the per-task egress proxy container and its
// networks under tc.cleanupMu. When needPanelDial is true, the proxy is also
// guaranteed to carry a valid panel-dial token, include CaptureNet's subnet in
// ARTEX_NEVER_CIDRS, and be attached to the internal CaptureNet so the panel
// can reach DefaultPanelDialPort without joining egress-net.
func (b *DockerBackend) ensureProxyLocked(ctx context.Context, tc *taskContainers, scopeDomains, scopeCIDRs []string, denyRules []DenyRule, sh, extraHostsHash string, needPanelDial bool) error {
	taskID := tc.taskID
	netName := b.cfg.TaskNetPrefix + taskID
	tc.netName = netName
	proxyName := ProxyName(taskID)
	needCaptureNet := tc.capture || needPanelDial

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
		if fi, err := os.Lstat(filepath.Join(localAudit, "egress.jsonl")); err == nil && fi.Mode().IsRegular() {
			_ = os.Chown(filepath.Join(localAudit, "egress.jsonl"), WorkerUID, WorkerGID)
		}
	}

	// Ensure per-task internal network (no direct egress) and shared egress-net for the proxy.
	if err := b.ensureNetwork(ctx, netName, true, taskID); err != nil {
		return err
	}
	if err := b.ensureNetwork(ctx, b.cfg.EgressNet, false, ""); err != nil {
		return err
	}

	// If an existing proxy already matches scope/extraHosts, has a valid token
	// (when panel-dial is needed), and already has CaptureNet in its never-list,
	// we can attach it to CaptureNet in place without disrupting active worker
	// connections.
	if tc.proxyID != "" && tc.scopeHash == sh && tc.proxyExtraHosts == extraHostsHash {
		canAttachInPlace := !needCaptureNet || (tc.proxyHasCaptureNever && (!needPanelDial || IsValidPanelDialToken(tc.panelDialToken)))
		if canAttachInPlace {
			if needCaptureNet && !tc.proxyOnCaptureNet {
				if b.cfg.CaptureNet == "" {
					return errors.New("capture network is not configured for panel egress dial")
				}
				if err := b.ensureNetwork(ctx, b.cfg.CaptureNet, true, ""); err != nil {
					return err
				}
				if err := b.connectNetwork(ctx, b.cfg.CaptureNet, tc.proxyID); err != nil {
					return err
				}
				tc.proxyOnCaptureNet = true
				tc.setProxyCaptureAddr("")
			}
			started, err := b.startContainerStatus(ctx, tc.proxyID)
			if err == nil {
				if started {
					tc.retireProxyAddr()
					tc.setProxyAddr(b.containerAddr(ctx, tc.proxyID, netName))
				} else if !tc.proxyAddrKnown() {
					if addr, at := b.containerAddr(ctx, tc.proxyID, netName); addr != "" {
						tc.retireProxyAddr()
						tc.setProxyAddr(addr, at)
					}
				}
				if needPanelDial {
					tc.panelDial = true
				}
				return nil
			}
		}
	}

	// Recreate the proxy: it is missing, its scope/mappings changed, or it must
	// be rebuilt with CaptureNet in ARTEX_NEVER_CIDRS and a panel-dial token.
	// The old proxy goes first: it must not outlive a failed replacement.
	tc.retireProxyAddr()
	b.removeContainer(ctx, proxyName)
	tc.proxyID = ""
	tc.proxyExtraHosts = ""
	tc.panelDialToken = ""
	tc.proxyOnCaptureNet = false
	tc.proxyHasCaptureNever = false
	if needCaptureNet {
		if b.cfg.CaptureNet == "" {
			return errors.New("capture network is not configured")
		}
		if err := b.ensureNetwork(ctx, b.cfg.CaptureNet, true, ""); err != nil {
			return err
		}
	}
	never, hasCaptureNever, err := b.proxyNeverList(ctx, netName, needCaptureNet)
	if err != nil {
		return err
	}
	panelToken, err := newPanelDialToken()
	if err != nil {
		return err
	}
	denyJSON := "[]"
	if len(denyRules) > 0 {
		raw, err := json.Marshal(denyRules)
		if err != nil {
			return fmt.Errorf("marshal deny rules: %w", err)
		}
		denyJSON = string(raw)
	}
	proxyCIDRs := strings.Join(scopeCIDRs, ",")
	if b.cfg.EgressUpstreamProxy != "" {
		proxyCIDRs += "," + EgressNeedsUpstream
	}
	proxyEnv := []string{
		"ARTEX_TASK_ID=" + taskID,
		"ARTEX_SCOPE_DOMAINS=" + strings.Join(scopeDomains, ","),
		"ARTEX_SCOPE_CIDRS=" + proxyCIDRs,
		"ARTEX_DENY_RULES=" + denyJSON,
		fmt.Sprintf("ARTEX_PROXY_PORT=%d", DefaultProxyPort),
		fmt.Sprintf("ARTEX_SOCKS_PORT=%d", DefaultSocksPort),
		"ARTEX_EGRESS_LOG_PATH=/audit/egress.jsonl",
		"ARTEX_NEVER_CIDRS=" + never,
		EnvADBAllowEndpoints + "=" + FormatADBAllowEndpoints(b.cfg.ADBAllowEndpoints),
		fmt.Sprintf("%s=%d", EnvPanelDialPort, DefaultPanelDialPort),
		EnvPanelDialToken + "=" + panelToken,
	}
	if b.cfg.ADBSerial != "" {
		proxyEnv = append(proxyEnv, EnvADBSerial+"="+b.cfg.ADBSerial)
	}
	if b.cfg.EgressUpstreamProxy != "" {
		proxyEnv = append(proxyEnv, EnvEgressUpstreamProxy+"="+b.cfg.EgressUpstreamProxy)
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
	b.applyTaskExtraHosts(proxySpec["HostConfig"].(map[string]any))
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
				return fmt.Errorf("write task resolver file: %w", err)
			}
			hostCfg["Binds"] = append(hostCfg["Binds"].([]string), filepath.Join(b.resolveHostAuditRoot(ctx), resolverDirName, resolverFileName)+":/etc/resolv.conf:ro")
		}
	}
	pid, err := b.createContainer(ctx, proxyName, proxySpec)
	if err != nil {
		return err
	}
	if err := b.connectNetwork(ctx, b.cfg.EgressNet, pid); err != nil {
		b.removeContainer(ctx, pid)
		return err
	}
	if needCaptureNet {
		// Both the recording proxy and the panel-dial channel use the internal
		// capture network; the panel stays off egress-net and workers stay off
		// capture-net.
		if err := b.connectNetwork(ctx, b.cfg.CaptureNet, pid); err != nil {
			b.removeContainer(ctx, pid)
			return err
		}
	}
	if err := b.startContainer(ctx, pid); err != nil {
		b.removeContainer(ctx, pid)
		return err
	}
	tc.proxyID = pid
	tc.panelDialToken = panelToken
	tc.proxyOnCaptureNet = needCaptureNet
	tc.proxyHasCaptureNever = hasCaptureNever
	if needPanelDial {
		tc.panelDial = true
	}
	tc.setProxyAddr(b.containerAddr(ctx, pid, netName))
	tc.scopeHash = sh
	tc.proxyExtraHosts = extraHostsHash
	return nil
}

// EnsureEgressDial ensures the task's egress proxy is running with the latest
// scope, deny rules, and capture state, attached to the internal capture
// network, and returns its panel-dial listener address and per-task secret.
// It never creates a worker container.
func (b *DockerBackend) EnsureEgressDial(ctx context.Context, taskID string, req EgressDialRequest) (EgressDialResponse, error) {
	if err := ValidateTaskID(taskID); err != nil {
		return EgressDialResponse{}, err
	}
	if b.cfg.CaptureNet == "" {
		return EgressDialResponse{}, fmt.Errorf("%w: capture network is not configured for panel egress dial", ErrBadRequest)
	}
	tc, epoch, err := b.taskForSetup(taskID)
	if err != nil {
		return EgressDialResponse{}, err
	}
	if ctx.Done() != nil {
		if err := tc.lockSetup(ctx); err != nil {
			return EgressDialResponse{}, err
		}
	} else {
		tc.cleanupMu.Lock()
	}
	defer tc.cleanupMu.Unlock()

	b.mu.Lock()
	current := b.tasks[tc.taskID] == tc && tc.mcpEpoch == epoch
	b.mu.Unlock()
	if !current {
		return EgressDialResponse{}, fmt.Errorf("%w: task %s was stopped or deleted", ErrNotFound, tc.taskID)
	}
	if err := ctx.Err(); err != nil {
		return EgressDialResponse{}, err
	}
	if req.Capture != nil && b.cfg.CaptureUpstream != "" {
		if err := b.writeCaptureCA(tc.taskID, req.Capture.CACertPEM); err != nil {
			return EgressDialResponse{}, fmt.Errorf("write capture CA: %w", err)
		}
	}
	tc.capture = req.Capture != nil && b.cfg.CaptureUpstream != ""
	if tc.capture {
		tc.captureToken = req.Capture.Token
	} else {
		tc.captureToken = ""
	}
	sh := scopeFingerprint(req.ScopeDomains, req.ScopeCIDRs, req.DenyRules)
	extraHostsHash := extraHostsFingerprint(b.cfg.TaskExtraHosts)
	if tc.capture {
		sh += "|capture=" + b.cfg.CaptureUpstream + "|" + b.cfg.CaptureNet + "|" + tc.captureToken
	}
	if err := b.ensureProxyLocked(ctx, tc, req.ScopeDomains, req.ScopeCIDRs, req.DenyRules, sh, extraHostsHash, true); err != nil {
		return EgressDialResponse{}, err
	}
	// A panel dial needs no worker. Without one the tunnels open nothing: the last address
	// of the worker can be the one of another container of the task by now.
	err = b.syncTunnels(ctx, tc, tc.workerID, nil)
	if err != nil && ctx.Err() == nil {
		err = b.syncTunnels(ctx, tc, "", nil)
	}
	if err != nil {
		return EgressDialResponse{}, err
	}
	captureIP := tc.getProxyCaptureAddr()
	if captureIP == "" {
		captureIP, _ = b.containerAddr(ctx, tc.proxyID, b.cfg.CaptureNet)
		if captureIP != "" {
			tc.setProxyCaptureAddr(captureIP)
		}
	}
	if captureIP == "" {
		return EgressDialResponse{}, fmt.Errorf("egress proxy %s has no IP on network %s", ProxyName(taskID), b.cfg.CaptureNet)
	}
	if !IsValidPanelDialToken(tc.panelDialToken) {
		return EgressDialResponse{}, fmt.Errorf("egress proxy %s has no valid panel dial token", ProxyName(taskID))
	}
	return EgressDialResponse{
		Addr:  net.JoinHostPort(captureIP, strconv.Itoa(DefaultPanelDialPort)),
		Token: tc.panelDialToken,
	}, nil
}

func (b *DockerBackend) inspectContainerExtraHosts(ctx context.Context, id string) ([]string, error) {
	resp, err := b.dockerDo(ctx, http.MethodGet, "/containers/"+url.PathEscape(id)+"/json", nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return nil, nil
	}
	if resp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("inspect worker %s ExtraHosts: HTTP %d: %s", id, resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	var info struct {
		HostConfig struct {
			ExtraHosts []string `json:"ExtraHosts"`
		} `json:"HostConfig"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&info); err != nil {
		return nil, fmt.Errorf("decode worker %s ExtraHosts: %w", id, err)
	}
	return info.HostConfig.ExtraHosts, nil
}

// ensureWorkerStarted runs under the task lifecycle lock. A recovered worker
// is checked against its actual HostConfig and removed when its mappings differ
// so the caller can recreate it. Clear a stale ID only after removal or absence.
func (b *DockerBackend) ensureWorkerStarted(ctx context.Context, tc *taskContainers) error {
	if tc.workerID == "" {
		return nil
	}
	if tc.workerRecovered {
		hosts, err := b.inspectContainerExtraHosts(ctx, tc.workerID)
		if err != nil {
			return err
		}
		tc.workerExtraHosts = extraHostsFingerprint(hosts)
		tc.workerRecovered = false
	}
	if tc.workerExtraHosts != extraHostsFingerprint(b.cfg.TaskExtraHosts) {
		if err := b.removeContainer(ctx, tc.workerID); err != nil {
			return err
		}
		tc.workerID = ""
		tc.workerMemoryProfile = ""
		tc.workerExtraHosts = ""
		tc.workerRecovered = false
		return nil
	}
	if startErr := b.startContainer(ctx, tc.workerID); startErr != nil {
		if removeErr := b.removeContainer(ctx, tc.workerID); removeErr != nil {
			return errors.Join(startErr, removeErr)
		}
		tc.workerID = ""
		tc.workerMemoryProfile = ""
		tc.workerExtraHosts = ""
		tc.workerRecovered = false
	}
	return nil
}

// Exec runs req.Argv directly inside the task's worker container via /usr/local/bin/artex-exec-wrap
// (zero shell interpolation, isolated process group, SIGTERM -> 5s -> SIGKILL on timeout).
func (b *DockerBackend) Exec(ctx context.Context, taskID string, req ExecRequest) (ExecResponse, error) {
	if _, err := b.validateWorkerMemoryProfile(req.WorkerMemoryProfile); err != nil {
		return ExecResponse{}, err
	}
	capture := req.Capture != nil
	chained := capture && b.cfg.CaptureUpstream != ""
	state := &captureRequest{on: capture}
	if capture {
		state.token = req.Capture.Token
		state.caPEM = req.Capture.CACertPEM
	}
	// The snapshot is read inside the admission hold, not after it: a Kill
	// that takes cleanupMu next bumps the epoch past the snapshot, so the
	// rechecks below fence this launch instead of comparing post-Kill
	// state with itself.
	tc, admitted, err := b.ensureTaskCaptureAdmittedProfile(ctx, taskID, req.ScopeDomains, req.ScopeCIDRs, req.DenyRules, state, req.WorkerMemoryProfile)
	if err != nil {
		return ExecResponse{}, err
	}
	workerID := admitted.workerID
	epoch := admitted.epoch
	callToken := ""
	if req.Capture != nil {
		callToken = req.Capture.CallToken
	}
	req.Env = captureExecEnv(req.Env, capture, chained, admitted.workerCapture, ProxyName(taskID), callToken)
	if workerID == "" {
		return ExecResponse{}, fmt.Errorf("%w: task %s worker was removed", ErrNotFound, taskID)
	}
	// Admission is rechecked at the setup-to-command handoff. Pause cancels
	// the task context and separately calls Kill, whose sweep bumps the
	// lifecycle epoch under cleanupMu and, on success, leaves the same
	// worker available. Without the recheck, a sweep that finishes after
	// the workdir setup stops but before the command starts would not
	// fence this exec: it would launch on the captured worker ID after
	// the sweep, before cancellation is observed. A changed epoch or a
	// replaced worker means the task was stopped or deleted meanwhile.
	// checkLocked runs with cleanupMu held. start holds admitMu shared from
	// the final check through the exec start request returning, so a Kill
	// cannot bump the epoch and finish its sweep in between: it waits for
	// the start, and its sweep then sees the started command. cleanupMu is
	// released before the start request, so a concurrent exec can still run
	// its lifecycle setup (and replace the proxy) while this command
	// starts, and a finished command never waits on that setup to report.
	stopped := fmt.Errorf("%w: task %s was stopped or deleted", ErrNotFound, taskID)
	checkLocked := func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if tc.mcpEpoch != epoch || tc.workerID != workerID {
			return stopped
		}
		return nil
	}
	admit := &admissionGate{
		check: func() error {
			tc.cleanupMu.Lock()
			defer tc.cleanupMu.Unlock()
			return checkLocked()
		},
		start: func(start func() (*http.Response, error)) (*http.Response, bool, error) {
			tc.admitMu.RLock()
			defer tc.admitMu.RUnlock()
			tc.cleanupMu.Lock()
			err := checkLocked()
			tc.cleanupMu.Unlock()
			if err != nil {
				return nil, false, err
			}
			resp, err := start()
			return resp, true, err
		},
	}

	// Like the start of a command: a stop waits for the write, and after a stop
	// or with another worker nothing is written. It does not wait for Docker to
	// say the address, see untilStop. cleanupMu is free during the write. Only
	// a request with a list waits for it after the command. The write is known
	// before the check: the cleanup of a worker that comes after it ends it too.
	syncTunnels := func(list *[]Tunnel) error {
		tc.admitMu.RLock()
		defer tc.admitMu.RUnlock()
		write, done := tc.untilStop(ctx, workerGeneration("docker", workerID))
		defer done()
		if err := admit.check(); err != nil {
			return err
		}
		err := b.syncTunnels(write, tc, workerID, list)
		if err != nil {
			if write.Err() != nil && ctx.Err() == nil {
				return stopped
			}
			// A worker that another command removed meanwhile has no address: that is
			// not a failure of the runner, which would pause the task.
			if gone := admit.check(); gone != nil {
				return gone
			}
		}
		return err
	}
	if err := syncTunnels(nil); err != nil {
		return ExecResponse{}, err
	}

	// The worker always asks for a policy; MCP containers below pass "" instead,
	// which keeps the argv an administrator's older MCP image was built for.
	replaced := false
	resp, err := b.execContainer(ctx, workerID, req, func(ctx context.Context) error {
		gone, err := b.removeExecWorker(ctx, tc, workerID)
		replaced = replaced || gone
		return err
	}, b.LandlockMode(), admit)
	// Read the address after the command: another exec may have recreated the
	// proxy meanwhile, and the panel keeps the address of the last response.
	tc.proxyMu.Lock()
	resp.ProxyHosts = []string{ProxyName(taskID)}
	if tc.proxyAddr != "" {
		resp.ProxyHosts = append(resp.ProxyHosts, tc.proxyAddr)
	}
	resp.ProxyRevision = tc.proxyStarted
	tc.proxyMu.Unlock()
	if err == nil && req.Tunnels != nil {
		// Not before the end of the command: when a pause or a stop cuts the call off, the
		// egress proxy keeps the list that the ledger of the panel still has.
		err = syncTunnels(req.Tunnels)
		resp.TunnelsRouted = err == nil
	}
	if err != nil && replaced && ctx.Err() == nil {
		// This command did not fail on its own and the runner is not broken:
		// the cleanup of another command had already removed the worker.
		err = fmt.Errorf("%w: %w", ErrWorkerReplaced, err)
	}
	return resp, err
}

// containerAddr returns the container's address on netName and its start time
// in Unix nanoseconds, or "" and 0 when the inspect fails. Without an address,
// only the proxy's name is kept out of task scope until a later command of the
// task reads it.
func (b *DockerBackend) containerAddr(ctx context.Context, id, netName string) (string, int64) {
	resp, err := b.dockerDo(ctx, http.MethodGet, "/containers/"+url.PathEscape(id)+"/json", nil)
	if err != nil {
		return "", 0
	}
	defer resp.Body.Close()
	var info struct {
		State struct {
			StartedAt string `json:"StartedAt"`
		} `json:"State"`
		NetworkSettings struct {
			Networks map[string]struct {
				IPAddress string `json:"IPAddress"`
			} `json:"Networks"`
		} `json:"NetworkSettings"`
	}
	if resp.StatusCode != http.StatusOK || json.NewDecoder(resp.Body).Decode(&info) != nil {
		return "", 0
	}
	var started int64
	if t, err := time.Parse(time.RFC3339Nano, info.State.StartedAt); err == nil && t.Unix() > 0 {
		started = t.UnixNano()
	}
	return info.NetworkSettings.Networks[netName].IPAddress, started
}

// errWorkdirSetup marks a workdir setup process proven stopped with a
// nonzero exit that is not a confirmed policy refusal. The caller reports
// it as an exit 126 exec result, like ErrWorkerPolicy, not a backend error.
var errWorkdirSetup = errors.New("workdir setup failed")

// ensureExecWorkdir creates req.Workdir inside the worker before the real exec
// runs. Per-intent directories under /workspace are created lazily: nothing
// else in the exec path makes them, so Docker would fail the exec create with
// an OCI chdir error when the directory is missing. A failed mkdir fails the
// exec closed instead of letting the real command run in the wrong directory.
//
// The workdir is cleaned with POSIX path rules before the prefix check, so a
// traversal path such as /workspace/../tmp/foo cannot slip past a raw prefix
// match and get created outside /workspace. Anything that cleans to a path
// outside /workspace is rejected outright: ValidateExecRequest already
// refuses such workdirs at the runner door, so no legitimate caller passes
// one, and rejecting here keeps this helper fail-closed on its own. An empty
// workdir and /workspace itself need no mkdir and are skipped.
//
// The mkdir runs through artex-exec-wrap with the same landlockMode and path
// grants as the command it prepares for. It is a write performed on the
// task's behalf, so it must honour the same filesystem boundary: a bare
// mkdir would follow a task-writable symlink out of /workspace and create
// the directory in worker-local storage the policy protects (for example
// /dev/shm). Routing setup through the wrapper also makes required mode
// fail before any mutation: when the policy cannot be enforced the wrapper
// refuses without running mkdir, so no setup write is committed ahead of a
// command that then never runs.
//
// The setup stderr is returned on success, never discarded: in the default
// enforce mode a worker that cannot install Landlock warns and runs the
// mkdir unconfined, and that warning is the only record that the setup
// write was unconfined. The caller surfaces it even when the command then
// never starts (for example Docker rejects its exec create), so no wrapper
// of the command's own ever gets to warn.
//
// A setup process proven stopped with a nonzero exit never started the
// command, whatever the cause: the wrapper's own policy refusal (exit 126
// and its refusal marker at the start of stderr, ErrWorkerPolicy), a
// worker image that cannot resolve mkdir at all (exit 127, even when the
// directory already exists), or an ordinary mkdir denial
// (errWorkdirSetup). The caller surfaces all of these as an exit 126 exec
// result naming the setup failure, instead of a backend error the runner
// maps to HTTP 500 and the panel treats as an outage that pauses the
// whole task, including independent root-workdir work. The setup runs
// with the command's request environment, so it does not depend on the
// image's default environment alone; that environment is validated (PATH
// and loader or shell hooks are reserved) and reaches the same worker as
// the same user the command would run as.
//
// Once the setup start has been sent, a lost acknowledgement, a broken
// stream, or an inspect that cannot prove the process stopped (Running
// still true, or either field missing: Docker reports ExitCode 0 for a
// running exec) leaves completion ambiguous. Like the command path, that
// invokes cleanup on the captured worker instead of returning and letting
// a retry or a replacement worker observe writes from a launch reported as
// failed. Failures before the start is sent, and a setup proven stopped
// with a nonzero exit, leave the worker alone.
// The second result reports whether the setup stream reader capped the
// setup stderr, so a result carrying that stderr never presents a
// shortened diagnostic as complete.
func (b *DockerBackend) ensureExecWorkdir(ctx context.Context, workerID string, req ExecRequest, landlockMode string, cleanup func(context.Context) error) (string, bool, error) {
	workdir := req.Workdir
	if workdir == "" {
		return "", false, nil
	}
	clean := path.Clean(workdir)
	if clean == "/workspace" {
		return "", false, nil
	}
	if !strings.HasPrefix(clean, "/workspace/") {
		return "", false, fmt.Errorf("workdir %q is outside /workspace", workdir)
	}
	workdir = clean
	mctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	createResp, err := b.dockerDo(mctx, http.MethodPost, "/containers/"+url.PathEscape(workerID)+"/exec", map[string]any{
		"AttachStdout": true,
		"AttachStderr": true,
		"Tty":          false,
		"User":         fmt.Sprintf("%d:%d", WorkerUID, WorkerGID),
		"WorkingDir":   "/workspace",
		"Env":          execEnvList(req.Env),
		"Cmd": wrappedExecArgv(ExecRequest{
			Argv:       []string{"mkdir", "-p", "--", workdir},
			TimeoutMS:  8000,
			PathGrants: req.PathGrants,
		}, landlockMode),
	})
	// A create failure starts nothing, so the worker is left alone.
	if err != nil {
		return "", false, fmt.Errorf("create workdir exec for %s: %w", workdir, err)
	}
	defer createResp.Body.Close()
	if createResp.StatusCode >= 300 {
		raw, _ := io.ReadAll(io.LimitReader(createResp.Body, 4096))
		return "", false, fmt.Errorf("create workdir exec for %s: HTTP %d: %s", workdir, createResp.StatusCode, string(raw))
	}
	var created struct {
		ID string `json:"Id"`
	}
	if err := json.NewDecoder(createResp.Body).Decode(&created); err != nil {
		return "", false, fmt.Errorf("create workdir exec for %s: %w", workdir, err)
	}
	// ambiguous reports a failure after the start was sent, where the setup
	// process cannot be proven stopped: clean up the captured worker, as
	// the command path does, and keep any setup stderr already read.
	ambiguous := func(setupStderr string, truncated bool, err error) (string, bool, error) {
		if detail := strings.TrimSpace(setupStderr); detail != "" {
			err = errors.Join(err, fmt.Errorf("workdir setup stderr: %s", detail))
		}
		return setupStderr, truncated, errors.Join(err, cleanup(ctx))
	}
	startResp, err := b.dockerDo(mctx, http.MethodPost, "/exec/"+url.PathEscape(created.ID)+"/start", map[string]any{
		"Detach": false,
		"Tty":    false,
	})
	if err != nil {
		return ambiguous("", false, fmt.Errorf("start workdir exec for %s: %w", workdir, err))
	}
	if startResp.StatusCode >= 300 {
		raw, _ := io.ReadAll(io.LimitReader(startResp.Body, 4096))
		startResp.Body.Close()
		return ambiguous("", false, fmt.Errorf("start workdir exec for %s: HTTP %d: %s", workdir, startResp.StatusCode, strings.TrimSpace(string(raw))))
	}
	// Keep the setup stderr: when the wrapper refuses (required mode with no
	// enforceable policy, an invalid grant) or the policy denies the mkdir,
	// that line is the reason the exec fails closed, and a bare exit code
	// would hide it. On a zero exit it can still carry the enforce-mode
	// degradation warning for an unconfined mkdir, which the caller
	// surfaces instead of discarding.
	_, setupStderr, setupTruncated, streamErr := demuxDockerStream(startResp.Body, 4096)
	startResp.Body.Close()
	if streamErr != nil {
		return ambiguous(setupStderr, setupTruncated, fmt.Errorf("read workdir exec stream for %s: %w", workdir, streamErr))
	}
	inspectResp, err := b.dockerDo(mctx, http.MethodGet, "/exec/"+url.PathEscape(created.ID)+"/json", nil)
	if err != nil {
		return ambiguous(setupStderr, setupTruncated, fmt.Errorf("inspect workdir exec for %s: %w", workdir, err))
	}
	defer inspectResp.Body.Close()
	if inspectResp.StatusCode >= 300 {
		raw, _ := io.ReadAll(io.LimitReader(inspectResp.Body, 4096))
		return ambiguous(setupStderr, setupTruncated, fmt.Errorf("inspect workdir exec for %s: HTTP %d: %s", workdir, inspectResp.StatusCode, strings.TrimSpace(string(raw))))
	}
	var ins struct {
		ExitCode *int  `json:"ExitCode"`
		Running  *bool `json:"Running"`
	}
	if err := json.NewDecoder(inspectResp.Body).Decode(&ins); err != nil {
		return ambiguous(setupStderr, setupTruncated, fmt.Errorf("inspect workdir exec for %s: %w", workdir, err))
	}
	if ins.Running == nil || *ins.Running || ins.ExitCode == nil {
		return ambiguous(setupStderr, setupTruncated, fmt.Errorf("cannot prove workdir exec for %s completed (running=%v, exit code present=%v)", workdir, ins.Running != nil && *ins.Running, ins.ExitCode != nil))
	}
	if *ins.ExitCode != 0 {
		// Proven stopped: the worker is left alone and the command never
		// ran. A confirmed policy refusal keeps the wrapper's own stderr:
		// the marker must open it, so a mkdir failure that merely echoes
		// the marker text in a crafted path is not reclassified as one.
		// Every other proven-stopped failure returns a stderr naming the
		// setup, so the exit 126 result is not mistaken for the command's
		// own exit code.
		if detail := strings.TrimSpace(setupStderr); *ins.ExitCode == 126 && strings.HasPrefix(detail, "artex-exec-wrap: "+landlock.RefusedNotice+":") {
			return setupStderr, setupTruncated, fmt.Errorf("%w: %s", ErrWorkerPolicy, detail)
		}
		detail := fmt.Sprintf("workdir setup failed: mkdir -p -- %s exited %d", workdir, *ins.ExitCode)
		if cause := strings.TrimSpace(setupStderr); cause != "" {
			detail += ": " + cause
		}
		return detail + "\n", setupTruncated, fmt.Errorf("%w: %s", errWorkdirSetup, detail)
	}
	return setupStderr, setupTruncated, nil
}

// prependSetupStderr puts the workdir setup stderr ahead of the command's
// own stderr, so a degradation warning from an unconfined mkdir stays
// visible in the result. It is not duplicated when the command wrapper
// emitted the same warning. The second result reports whether the
// per-stream cap cut the command's stderr to make room.
func prependSetupStderr(stderr, setupStderr string) (string, bool) {
	setup := strings.TrimSpace(setupStderr)
	if setup == "" || strings.Contains(stderr, setup) {
		return stderr, false
	}
	if strings.Contains(stderr, landlock.DegradedNotice) && strings.Contains(setup, landlock.DegradedNotice) {
		return stderr, false
	}
	combined := setup + "\n" + stderr
	if len(combined) > MaxOutputBytes {
		return combined[:MaxOutputBytes], true
	}
	return combined, false
}

// execEnvList renders a request environment for the Docker exec API in a
// stable order. The workdir setup and the command get the same list.
func execEnvList(env map[string]string) []string {
	out := make([]string, 0, len(env))
	for k, v := range env {
		out = append(out, k+"="+v)
	}
	sort.Strings(out)
	return out
}

// admissionGate rechecks task admission at the setup-to-command handoff.
// check is the post-setup recheck. start runs the final recheck and the
// exec start request as one fenced step: the lifecycle lock is held across
// both, so a Kill sweep cannot complete between the check and the start
// and leave the command launching behind it.
type admissionGate struct {
	check func() error
	// start reports whether the start was attempted: a failed admission
	// check starts nothing and leaves the worker alone, while a failed
	// start request may have launched the command and needs cleanup.
	start func(start func() (*http.Response, error)) (resp *http.Response, attempted bool, err error)
}

// execContainer runs one command in a container. landlockMode is the filesystem
// policy mode for this call; the empty string omits the flag entirely, which is
// what an MCP container gets: those images are administrator-supplied, may
// contain a wrapper that predates the flag, and are outside the worker policy.
// admit, when set, rechecks task admission after the workdir setup and again
// as part of starting the command, so a Pause sweep that finished during
// setup fences the launch instead of the command starting after it.
func (b *DockerBackend) execContainer(ctx context.Context, workerID string, req ExecRequest, cleanup func(context.Context) error, landlockMode string, admit *admissionGate) (ExecResponse, error) {
	start := time.Now()
	setupStderr, setupTruncated, err := b.ensureExecWorkdir(ctx, workerID, req, landlockMode, cleanup)
	if err != nil {
		if errors.Is(err, ErrWorkerPolicy) || errors.Is(err, errWorkdirSetup) {
			// The setup process was proven stopped and the command never
			// ran. Report an exit 126 result naming the cause, not a
			// backend outage that pauses the whole task. The setup reader
			// caps stderr, so carry its truncation flag into the result.
			return ApplyLandlockHint(ExecResponse{
				ExitCode:   126,
				Stderr:     setupStderr,
				Truncated:  setupTruncated,
				DurationMS: time.Since(start).Milliseconds(),
			}, landlockMode), nil
		}
		return ExecResponse{}, err
	}
	// The setup write already happened. If the command then never starts,
	// no command wrapper emits the degradation warning the setup wrapper
	// may have printed, so every failure from here carries the setup
	// stderr instead of discarding it.
	withSetupStderr := func(err error) error {
		if detail := strings.TrimSpace(setupStderr); err != nil && detail != "" {
			return errors.Join(err, fmt.Errorf("workdir setup stderr: %s", detail))
		}
		return err
	}
	if admit != nil {
		if err := admit.check(); err != nil {
			return ExecResponse{}, withSetupStderr(err)
		}
	}
	wrappedArgv := wrappedExecArgv(req, landlockMode)
	envList := execEnvList(req.Env)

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
		return ExecResponse{}, withSetupStderr(err)
	}
	if createResp.StatusCode >= 300 {
		raw, _ := io.ReadAll(io.LimitReader(createResp.Body, 4096))
		drainClose(createResp)
		return ExecResponse{}, withSetupStderr(fmt.Errorf("create exec: HTTP %d: %s", createResp.StatusCode, string(raw)))
	}
	var created struct {
		ID string `json:"Id"`
	}
	decodeErr := json.NewDecoder(createResp.Body).Decode(&created)
	drainClose(createResp)
	if decodeErr != nil {
		return ExecResponse{}, withSetupStderr(decodeErr)
	}

	// Give the HTTP start stream a small buffer over timeout_ms (5s SIGKILL grace + 5s slack).
	execCtx, cancel := context.WithTimeout(ctx, time.Duration(req.TimeoutMS)*time.Millisecond+b.execGrace())
	defer cancel()
	interrupted := func(err error, res ExecResponse) (ExecResponse, error) {
		// Only our execution deadline is a tool timeout. Check before cleanup,
		// which may outlive the deadline after an unrelated transport failure.
		timedOut := errors.Is(execCtx.Err(), context.DeadlineExceeded) && ctx.Err() == nil
		if cleanupErr := cleanup(ctx); cleanupErr != nil || !timedOut || ctx.Err() != nil {
			return ExecResponse{}, errors.Join(withSetupStderr(err), cleanupErr)
		}
		// Successful removal proves the command cannot continue running.
		var prependTruncated bool
		res.Stderr, prependTruncated = prependSetupStderr(res.Stderr, setupStderr)
		res.Truncated = res.Truncated || prependTruncated || setupTruncated
		res.ExitCode = 124
		res.TimedOut = true
		res.DurationMS = time.Since(start).Milliseconds()
		return res, nil
	}

	// Recheck admission as part of launching: a sweep that finished while
	// the exec was being created must still fence it, and a sweep that
	// arrives now must wait for the start request instead of completing
	// in the gap between the check and the start. Nothing has started
	// yet on a failed check, so the worker is left alone. The result is
	// handled after the gate releases the lifecycle lock, so cleanup
	// below can take it.
	execStart := time.Now()
	var startResp *http.Response
	if admit != nil {
		var attempted bool
		startResp, attempted, err = admit.start(func() (*http.Response, error) {
			return b.dockerExecStart(execCtx, created.ID)
		})
		if err != nil && !attempted {
			return ExecResponse{}, withSetupStderr(err)
		}
	} else {
		startResp, err = b.dockerExecStart(execCtx, created.ID)
	}
	if err != nil {
		return interrupted(err, ExecResponse{})
	}
	if startResp.StatusCode != http.StatusOK && startResp.StatusCode != http.StatusSwitchingProtocols {
		_ = startResp.Body.Close()
		return ExecResponse{}, errors.Join(withSetupStderr(fmt.Errorf("start exec: HTTP %d", startResp.StatusCode)), cleanup(ctx))
	}

	stdout, stderr, truncated, streamErr := demuxDockerStream(startResp.Body, MaxOutputBytes)
	_ = startResp.Body.Close()
	if err := errors.Join(streamErr, execCtx.Err()); err != nil {
		return interrupted(err, ExecResponse{Stdout: stdout, Stderr: stderr, Truncated: truncated})
	}

	var ins struct {
		ExitCode *int  `json:"ExitCode"`
		Running  *bool `json:"Running"`
	}
	// The stream can end before the exec process exits: the command can close
	// its stdout and stderr and keep running, and the daemon records the exit
	// a moment after the stream closes. While Docker says Running=true, wait
	// for the final state until the exec deadline, because the command may
	// still run until then. Completion stays strict: Docker must report
	// Running=false and an ExitCode. Any other answer fails closed at once.
	var lastStatus int
	var followUpCtxErr error
	completed, stillRunning := false, false
	delay := 5 * time.Millisecond
	for attempt := 0; ; attempt++ {
		// stillRunning reflects only this iteration. A later poll that reports
		// Running=false (or omits Running) must not inherit a true from an
		// earlier Running=true poll, or the wait would report "still running"
		// after the command had in fact stopped.
		stillRunning = false
		// The first inspect uses a detached context, so a caller cancel cannot
		// hide the final state. Follow-up polls (the command was still running)
		// are bounded by execCtx, so a stalled /exec/<id>/json cannot extend
		// teardown past the exec deadline. The cancel is reported after the loop.
		var ic context.Context
		var cancelInspect context.CancelFunc
		if attempt == 0 {
			ic, cancelInspect = cleanupContext(ctx)
		} else {
			ic, cancelInspect = context.WithTimeout(execCtx, cleanupTimeout)
		}
		inspectResp, err := b.dockerDo(ic, http.MethodGet, "/exec/"+url.PathEscape(created.ID)+"/json", nil)
		if err != nil {
			cancelInspect()
			if attempt > 0 {
				return ExecResponse{}, errors.Join(withSetupStderr(err), execCtx.Err(), cleanup(ctx))
			}
			return ExecResponse{}, errors.Join(withSetupStderr(err), cleanup(ctx))
		}
		ins.ExitCode, ins.Running = nil, nil
		decodeErr = json.NewDecoder(inspectResp.Body).Decode(&ins)
		lastStatus = inspectResp.StatusCode
		drainClose(inspectResp)
		cancelInspect()
		if decodeErr != nil || lastStatus != http.StatusOK || ins.Running == nil {
			if attempt > 0 && decodeErr != nil {
				followUpCtxErr = execCtx.Err()
			}
			break
		}
		if !*ins.Running {
			completed = ins.ExitCode != nil
			break
		}
		stillRunning = true
		select {
		case <-execCtx.Done():
		case <-time.After(delay):
			delay = min(delay*2, 250*time.Millisecond)
			continue
		}
		break
	}
	if decodeErr != nil || lastStatus != http.StatusOK || !completed {
		cause := fmt.Errorf("cannot prove exec completed (HTTP %d): %v", lastStatus, decodeErr)
		if stillRunning && execCtx.Err() != nil {
			cause = fmt.Errorf("cannot prove exec completed: still running when the wait ended: %w", execCtx.Err())
		} else if followUpCtxErr != nil {
			cause = errors.Join(cause, followUpCtxErr)
		}
		return ExecResponse{}, errors.Join(withSetupStderr(cause), cleanup(ctx))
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
			return ExecResponse{}, withSetupStderr(err)
		}
	}
	stderr, prependTruncated := prependSetupStderr(stderr, setupStderr)
	return ApplyLandlockHint(ExecResponse{
		ExitCode:   exitCode,
		Stdout:     stdout,
		Stderr:     stderr,
		Truncated:  truncated || prependTruncated || setupTruncated,
		TimedOut:   timedOut,
		DurationMS: time.Since(start).Milliseconds(),
	}, landlockMode), nil
}

// wrappedExecArgv is the argv artex-runner hands to the exec API: the wrapper
// (process group, timeout kill, no shell interpolation) and the command. An
// empty landlockMode omits the policy flag, which is what an administrator's
// MCP image, built against an older wrapper, keeps working with.
func wrappedExecArgv(req ExecRequest, landlockMode string) []string {
	argv := []string{"/usr/local/bin/artex-exec-wrap"}
	if landlockMode != "" {
		argv = append(argv, landlockExecFlag(landlockMode))
		argv = append(argv, pathGrantArgs(req.PathGrants)...)
	}
	if req.ExecID != "" {
		argv = append(argv, "--exec-id="+req.ExecID)
	}
	argv = append(argv, strconv.Itoa(req.TimeoutMS), "--")
	return append(argv, req.Argv...)
}

// pathGrantArgs renders validated grants as wrapper flags. An invalid grant is
// dropped rather than forwarded: ValidateExecRequest already rejected it, and
// the wrapper validates again.
func pathGrantArgs(grants []PathGrant) []string {
	out := make([]string, 0, len(grants))
	for _, g := range grants {
		rule, err := g.LandlockRule()
		if err != nil {
			continue
		}
		switch g.Access {
		case PathGrantRead:
			out = append(out, "--allow-read="+rule.Path)
		case PathGrantWrite:
			out = append(out, "--allow-write="+rule.Path)
		}
	}
	return out
}

// removeExecWorker removes the exact container that ran this exec. A timeout
// also terminates sibling execs in that task, while preserving /workspace.
// Never remove a replacement worker, or forget a failed cleanup.
//
// alreadyGone reports that this container was no longer the task's worker when
// the cleanup got its turn: another cleanup had removed it first, which is what
// ended this exec.
func (b *DockerBackend) removeExecWorker(ctx context.Context, tc *taskContainers, workerID string) (alreadyGone bool, err error) {
	tc.cleanupMu.Lock()
	defer tc.cleanupMu.Unlock()
	b.mu.Lock()
	alreadyGone = b.tasks[tc.taskID] != tc || tc.workerID != workerID
	b.mu.Unlock()
	cctx, cancel := cleanupContext(ctx)
	defer cancel()
	if err := b.removeContainer(cctx, workerID); err != nil {
		return alreadyGone, fmt.Errorf("exec cleanup for task %s: %w", tc.taskID, err)
	}
	b.clearWorkerID(tc, workerID)
	return alreadyGone, nil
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

	// Exclusive admitMu waits out any admitted exec start in flight, so the
	// sweep below sees every command that passed its final admission check.
	tc.endWrites("")
	tc.lockAdmission("")
	defer tc.admitMu.Unlock()
	tc.cleanupMu.Lock()
	defer tc.cleanupMu.Unlock()
	b.mu.Lock()
	tc.mcpEpoch++
	tc.stopping = true
	b.mu.Unlock()
	defer b.finishTaskStop(tc)
	mcpErr := b.removeMCPs(ctx, tc)
	return errors.Join(mcpErr, b.killCaptured(ctx, tc))
}

// The caller still holds cleanupMu. Invalidate requests that arrived
// during deletion even if cleanup failed and the task remains registered.
func (b *DockerBackend) finishTaskStop(tc *taskContainers) {
	b.mu.Lock()
	tc.stopping = false
	tc.mcpEpoch++
	b.mu.Unlock()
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
		cur.workerMemoryProfile = ""
		cur.workerExtraHosts = ""
		cur.workerRecovered = false
	}
	b.mu.Unlock()
}

// CancelExec stops only the single command matching execID inside the task's
// existing worker container without removing the container or affecting
// sibling execs.
func (b *DockerBackend) CancelExec(ctx context.Context, taskID, execID string) error {
	if err := ValidateTaskID(taskID); err != nil {
		return err
	}
	if err := ValidateExecID(execID); err != nil {
		return err
	}
	b.mu.Lock()
	tc := b.tasks[taskID]
	b.mu.Unlock()
	if tc == nil {
		return fmt.Errorf("%w: task %s", ErrNotFound, taskID)
	}
	tc.cleanupMu.Lock()
	workerID := tc.workerID
	tc.cleanupMu.Unlock()
	if workerID == "" {
		return fmt.Errorf("%w: task %s worker not running", ErrNotFound, taskID)
	}
	return b.runWorkerWrapCmd(ctx, workerID, []string{"/usr/local/bin/artex-exec-wrap", "--kill-exec", execID}, "kill-exec")
}

func (b *DockerBackend) killWorkerByProcScan(ctx context.Context, workerID string) error {
	return b.runWorkerWrapCmd(ctx, workerID, []string{"/usr/local/bin/artex-exec-wrap", "--kill-uid", strconv.Itoa(WorkerUID)}, "kill-uid")
}

func (b *DockerBackend) runWorkerWrapCmd(ctx context.Context, workerID string, cmd []string, label string) error {
	resp, err := b.dockerDo(ctx, http.MethodPost, "/containers/"+url.PathEscape(workerID)+"/exec", map[string]any{
		"AttachStdout": true,
		"AttachStderr": true,
		"Tty":          false,
		"User":         fmt.Sprintf("%d:%d", WorkerUID, WorkerGID),
		"Cmd":          cmd,
	})
	if err != nil {
		return err
	}
	if resp.StatusCode == http.StatusNotFound {
		drainClose(resp)
		return fmt.Errorf("%w: worker %s gone", ErrNotFound, workerID)
	}
	if resp.StatusCode >= 300 {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		drainClose(resp)
		return fmt.Errorf("%s exec create: HTTP %d: %s", label, resp.StatusCode, string(raw))
	}
	var created struct {
		ID string `json:"Id"`
	}
	decodeErr := json.NewDecoder(resp.Body).Decode(&created)
	drainClose(resp)
	if decodeErr != nil {
		return decodeErr
	}
	if created.ID == "" {
		return fmt.Errorf("%s exec create returned an empty ID", label)
	}
	kctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	sresp, err := b.dockerExecStart(kctx, created.ID)
	if err != nil {
		return err
	}
	if sresp.StatusCode != http.StatusOK && sresp.StatusCode != http.StatusSwitchingProtocols {
		_ = sresp.Body.Close()
		return fmt.Errorf("start %s exec: HTTP %d", label, sresp.StatusCode)
	}
	_, copyErr := io.Copy(io.Discard, sresp.Body)
	_ = sresp.Body.Close()
	if copyErr != nil {
		return fmt.Errorf("read %s exec output: %w", label, copyErr)
	}

	insResp, err := b.dockerDo(kctx, http.MethodGet, "/exec/"+url.PathEscape(created.ID)+"/json", nil)
	if err != nil {
		return err
	}
	if insResp.StatusCode != http.StatusOK {
		drainClose(insResp)
		return fmt.Errorf("inspect %s exec: HTTP %d", label, insResp.StatusCode)
	}
	var ins struct {
		Running  *bool
		ExitCode *int `json:"ExitCode"`
	}
	decodeErr = json.NewDecoder(insResp.Body).Decode(&ins)
	drainClose(insResp)
	if decodeErr != nil {
		return decodeErr
	}
	if ins.Running == nil || *ins.Running || ins.ExitCode == nil {
		return fmt.Errorf("cannot prove %s completed", label)
	}
	if *ins.ExitCode != 0 {
		return fmt.Errorf("%s exited %d", label, *ins.ExitCode)
	}
	return nil
}

// Delete kills and removes the task's worker container, egress proxy container, and
// per-task internal network, while preserving /app/data/tasks/<id> on disk.
// The task stays in the in-memory map until every resource is proven stopped or
// absent: a failed cleanup must remain visible and retryable instead of leaving
// a worker or proxy running while the control plane forgets its identifiers.
func (b *DockerBackend) Delete(ctx context.Context, taskID string) error {
	return b.deleteTask(ctx, taskID, "")
}

func (b *DockerBackend) deleteTask(ctx context.Context, taskID, generation string) error {
	b.mu.Lock()
	tc := b.tasks[taskID]
	if tc != nil && generation != "" && tc.generation != generation {
		tc = nil // for an older worker: the commands of this one go on
	}
	if tc != nil {
		tc.endWrites(generation)
	}
	b.mu.Unlock()
	if tc == nil {
		return fmt.Errorf("%w: task %s", ErrNotFound, taskID)
	}

	// Exclusive admitMu waits out any admitted exec start in flight, so the
	// removal below cannot race a command that just passed admission.
	tc.lockAdmission(generation)
	defer tc.admitMu.Unlock()
	tc.cleanupMu.Lock()
	defer tc.cleanupMu.Unlock()
	b.mu.Lock()
	// A queued delete may have waited through another delete and recreation.
	if b.tasks[taskID] != tc || (generation != "" && tc.generation != generation) {
		b.mu.Unlock()
		return ErrNotFound
	}
	// Unlike a Kill sweep, Delete must keep callers waiting until the
	// resource removal finishes. They recheck the epoch under cleanupMu.
	tc.mcpEpoch++
	b.mu.Unlock()
	defer b.finishTaskStop(tc)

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
