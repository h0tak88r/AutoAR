package sandbox

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/landlock"
)

// Kubernetes-specific labels and annotations. Task IDs may contain characters or
// lengths that Kubernetes names and label values reject, so objects are keyed by a
// short hash of the task ID (LabelTaskHash) and carry the real ID in an annotation.
const (
	LabelTaskHash    = "artex.task_hash"
	AnnotationTaskID = "artex.task"
	AnnotationScope  = "artex.scope_hash"
	// AnnotationLandlock records the policy mode a worker pod was created with,
	// so a runner started with a different mode replaces the pod (and the
	// interactive sessions it holds) instead of reusing a weaker one.
	AnnotationLandlock = "artex.landlock"
	// AnnotationCaptureCA marks a worker pod created with the read-only
	// capture CA mount at WorkerCaptureDir, so an adopted worker created
	// without it is replaced when traffic capture turns on.
	AnnotationCaptureCA = "artex.capture_ca"
	kubeSATokenPath     = "/var/run/secrets/kubernetes.io/serviceaccount/token"
	kubeSACAPath        = "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt"
	kubeSANSPath        = "/var/run/secrets/kubernetes.io/serviceaccount/namespace"
	kubeDefaultTimeout  = 2 * time.Minute
)

// KubeConfig configures the KubernetesBackend for artex-runner.
type KubeConfig struct {
	APIServer string // default https://$KUBERNETES_SERVICE_HOST:$KUBERNETES_SERVICE_PORT
	TokenPath string // default service-account token path (re-read on every request: bound tokens rotate)
	CAPath    string // default service-account CA path
	Namespace string // default: the runner's own namespace

	WorkerImage      string
	ProxyImage       string
	ImagePullPolicy  string // IfNotPresent by default
	RuntimeClassName string // optional, e.g. gvisor or kata
	ServiceAccount   string // service account for worker/proxy pods (token is never mounted)

	// DataClaim is the PersistentVolumeClaim shared with the panel and the runner.
	// Workers mount <TasksSubPath>/<task id> at /workspace; proxies mount
	// <AuditSubPath>/<task id> at /audit.
	DataClaim    string
	TasksSubPath string // default "tasks"
	AuditSubPath string // default "egress-audit"

	// WorkspaceRoot and AuditRoot are where the runner itself mounts the same two
	// directories, so it can create and chown per-task directories before a pod
	// mounts them (kubelet would otherwise create them root:root 0755).
	WorkspaceRoot string
	AuditRoot     string

	// ProxyDeniedCIDRs are added to DefaultProxyDeniedCIDRs, the egress "except"
	// list on the proxy's per-task NetworkPolicy (defence in depth below the proxy's
	// own allowlist). Scope CIDRs of the task are added back as explicit allow rules.
	ProxyDeniedCIDRs []string
	// DNSNamespace/DNSPodLabels select the cluster DNS pods the proxy may query.
	// Empty labels fall back to k8s-app=kube-dns (never every pod in the namespace).
	DNSNamespace string
	DNSPodLabels map[string]string
	// ClusterCIDRs are the cluster's pod, service and node CIDRs. No task scope
	// can open them (NetworkPolicy except + proxy deny). Without them, scope
	// CIDRs that overlap private, loopback or link-local ranges are refused.
	// Where the API server endpoints (default/kubernetes) lie outside them, as
	// on managed clusters, list their addresses too: only the Service IP is added.
	ClusterCIDRs []string

	PodReadyTimeout time.Duration

	// PinNode, when set, schedules task pods onto that node (nodeAffinity on
	// metadata.name). Needed when DataClaim is ReadWriteOnce: every pod mounting it
	// must share a node.
	PinNode string

	// SELinuxLevel, when set, is put on every task pod as
	// securityContext.seLinuxOptions.level, matching the panel and the runner:
	// on SELinux-enforcing nodes every pod otherwise gets its own MCS
	// categories, the kubelet relabels only the volume's mount root, and
	// subPath mounts of pre-existing directories fail with EACCES even as root.
	SELinuxLevel string

	// Worker resources; defaults mirror DockerBackend (2 CPU, 2Gi).
	WorkerCPULimit    string
	WorkerMemoryLimit string

	// Landlock is the filesystem policy mode passed to artex-exec-wrap:
	// LandlockEnforce when empty, LandlockRequired to fail closed where a node
	// cannot enforce it, or LandlockOff.
	Landlock string

	// CaptureUpstream is the recording proxy's host:port in the cluster (for
	// example "<release>-panel:8788"). Set, a task's egress proxy is chained to
	// it while an exec request says capture is on, and every new worker mounts
	// the task's capture CA directory read-only at WorkerCaptureDir. Empty keeps
	// traffic capture out of the Kubernetes sandbox.
	CaptureUpstream string
	// CapturePodLabels selects the recording proxy pods in the runner's
	// namespace for per-task proxy NetworkPolicies (egress to CaptureUpstream's
	// port and ingress from those pods on DefaultCaptureDirectPort). Required
	// whenever CaptureUpstream is set.
	CapturePodLabels map[string]string

	// allowPlainHTTP lets tests use an http:// fake API server. Never set in
	// production: the service-account token would travel in clear.
	allowPlainHTTP bool
}

// kubeTask is never modified once stored in KubernetesBackend.tasks: updates
// store a new copy under mu, so readers holding a pointer never race.
type kubeTask struct {
	generation string // immutable once published
	taskID     string
	hash       string
	scopeHash  string
	workerPod  string // pod names are unique per generation (kubePodName)
	workerUID  string
	// workerLandlock is the policy mode the worker pod was created with, from
	// its annotation (empty for a pod created before the annotation existed).
	workerLandlock string
	// workerCapture reports whether the worker pod mounts the capture CA
	// directory read-only at WorkerCaptureDir.
	workerCapture bool
	proxyPod      string
	proxyUID      string
	proxyIP       string // ClusterIP of the per-task proxy Service
	proxyCreated  int64  // the Service's creation time, which orders its ClusterIPs
	// capture and captureToken record the traffic capture chain state of the
	// task's current proxy pod and NetworkPolicy.
	capture      bool
	captureToken string
	// selinuxStale marks an adopted task with a pod that does not run at the
	// configured SELinux level: its pods are replaced on first use.
	selinuxStale bool
	// verified is set once this process has applied the task's policies and
	// probed its network; adopted tasks (Recover) are re-checked on first use.
	verified bool
}

type kubeTaskLock struct {
	sync.Mutex
	refs    int
	deletes int // Deletes done under this lock, so a queued exec does not resurrect the task
}

// KubernetesBackend implements Backend by creating per-task worker and egress-proxy
// pods through the Kubernetes API. It needs no container runtime socket: isolation
// comes from pod security settings and per-task NetworkPolicies.
type KubernetesBackend struct {
	*kubeClient
	cfg            KubeConfig
	mu             sync.Mutex
	tasks          map[string]*kubeTask
	inventoryReady bool // protected by mu
	// locks serialises ensureTask, Kill and Delete per task so they never race to
	// delete and recreate each other's pods. Entries are reference counted and
	// removed when unused.
	locks map[string]*kubeTaskLock
	// never: prefixes no task scope may open (neverCIDRs, ClusterCIDRs, API
	// server, NAT64 forms of ProxyDeniedCIDRs).
	never []netip.Prefix
	// capturePort is the parsed TCP port of cfg.CaptureUpstream (0 when unset).
	capturePort int
}

// DefaultProxyDeniedCIDRs mirrors the proxy's default-denied IPv4 prefixes that a
// NetworkPolicy ipBlock can express inside 0.0.0.0/0.
var DefaultProxyDeniedCIDRs = []string{
	"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "100.100.100.200/32", "127.0.0.0/8",
	"168.63.129.16/32", "169.254.0.0/16", "172.16.0.0/12", "192.0.0.192/32", "192.168.0.0/16",
	"224.0.0.0/4", "240.0.0.0/4",
}

// kubeProbePublicAddr is dialled from the worker to prove it has no direct egress.
// A deny probe passes only when it prints kubeProbeBlocked.
const (
	kubeProbePublicAddr = "1.1.1.1/443"
	kubeProbeBlocked    = "artex-probe:blocked"
)

// NewKubernetesBackend builds a backend from cfg, filling defaults from the
// in-cluster environment.
//
// Deployment requirements the runner cannot enforce through the pod API:
//   - kubelet podPidsLimit: pods have no per-pod PID limit field, so a fork bomb
//     in a worker is bounded only by the node setting.
//   - a dedicated task namespace with Pod Security Admission "restricted".
//   - ResourceQuota/LimitRange and a cap on concurrent tasks for that namespace.
//   - /tmp and the writable pycache subtrees in the worker are memory emptyDirs
//     without noexec.
//   - the shared data volume has no per-task quota: one task can fill it.
//   - commands of one task run concurrently in one worker and share Kill.
func NewKubernetesBackend(cfg KubeConfig) (*KubernetesBackend, error) {
	if cfg.APIServer == "" {
		host, port := os.Getenv("KUBERNETES_SERVICE_HOST"), os.Getenv("KUBERNETES_SERVICE_PORT")
		if host == "" || port == "" {
			return nil, errors.New("kubernetes backend: KUBERNETES_SERVICE_HOST/PORT unset and no API server configured")
		}
		cfg.APIServer = "https://" + net.JoinHostPort(host, port)
	}
	cfg.APIServer = strings.TrimRight(cfg.APIServer, "/")
	if cfg.TokenPath == "" {
		cfg.TokenPath = kubeSATokenPath
	}
	if cfg.CAPath == "" {
		cfg.CAPath = kubeSACAPath
	}
	if cfg.Namespace == "" {
		raw, err := os.ReadFile(kubeSANSPath)
		if err != nil {
			return nil, fmt.Errorf("kubernetes backend: namespace not set and %s unreadable: %w", kubeSANSPath, err)
		}
		cfg.Namespace = strings.TrimSpace(string(raw))
	}
	if cfg.WorkerImage == "" {
		cfg.WorkerImage = DefaultWorkerImage
	}
	if cfg.ProxyImage == "" {
		cfg.ProxyImage = DefaultProxyImage
	}
	if cfg.ImagePullPolicy == "" {
		cfg.ImagePullPolicy = "IfNotPresent"
	}
	if cfg.Landlock == "" {
		cfg.Landlock = LandlockEnforce
	}
	if cfg.DataClaim == "" {
		return nil, errors.New("kubernetes backend: data PersistentVolumeClaim name is required")
	}
	if cfg.TasksSubPath == "" {
		cfg.TasksSubPath = "tasks"
	}
	if cfg.AuditSubPath == "" {
		cfg.AuditSubPath = "egress-audit"
	}
	if seLinuxLevel := cfg.SELinuxLevel; seLinuxLevel != "" {
		m := kubeSELinuxLevelRE.FindStringSubmatch(seLinuxLevel)
		if m == nil || m[1] == m[2] {
			return nil, fmt.Errorf("Invalid seLinux level: %q (want s0:cN,cM with N != M in 0..1023)", seLinuxLevel)
		}
	}
	// Workers mount <tasks>/<id>, proxies <audit>/<id>: the two trees must be
	// distinct and not nested, or a task ID could name the other tree.
	sub := []string{path.Clean(cfg.TasksSubPath), path.Clean(cfg.AuditSubPath)}
	for _, p := range sub {
		if path.IsAbs(p) || p == "." || p == ".." || strings.HasPrefix(p, "../") {
			return nil, fmt.Errorf("kubernetes backend: sub path %q must be a relative directory without ..", p)
		}
	}
	if strings.HasPrefix(sub[0]+"/", sub[1]+"/") || strings.HasPrefix(sub[1]+"/", sub[0]+"/") {
		return nil, fmt.Errorf("kubernetes backend: tasks sub path %q and audit sub path %q overlap", sub[0], sub[1])
	}
	cfg.TasksSubPath, cfg.AuditSubPath = sub[0], sub[1]
	if cfg.WorkspaceRoot == "" {
		cfg.WorkspaceRoot = DefaultWorkspaceRoot
	}
	if cfg.AuditRoot == "" {
		cfg.AuditRoot = DefaultAuditRoot
	}
	never := mustParsePrefixes(neverCIDRs)
	for _, c := range cfg.ClusterCIDRs {
		p, err := configPrefix(c)
		if err != nil {
			return nil, fmt.Errorf("kubernetes backend: cluster CIDR %q: %v", c, err)
		}
		never = append(never, p.Masked())
	}
	apiURL, err := url.Parse(cfg.APIServer)
	if err != nil {
		return nil, fmt.Errorf("kubernetes backend: API server %q: %v", cfg.APIServer, err)
	}
	for _, h := range []string{os.Getenv("KUBERNETES_SERVICE_HOST"), apiURL.Hostname()} {
		if a, err := netip.ParseAddr(h); err == nil && !slices.ContainsFunc(never, func(p netip.Prefix) bool { return p.Contains(a.Unmap()) }) {
			never = append(never, netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen()))
		}
	}
	// The proxy's public rule excepts the defaults, the configured extras and the
	// IPv4 never-reachable ranges, skipping any already covered.
	var extra []netip.Prefix
	for _, c := range cfg.ProxyDeniedCIDRs {
		p, err := configPrefix(c)
		if err != nil || !p.Addr().Is4() {
			return nil, fmt.Errorf("kubernetes backend: denied CIDR %q is not an IPv4 CIDR", c)
		}
		extra = append(extra, p.Masked())
	}
	never, denied := withNAT64Never(never, extra)
	cfg.ProxyDeniedCIDRs = nil
	for _, p := range denied {
		cfg.ProxyDeniedCIDRs = append(cfg.ProxyDeniedCIDRs, p.String())
	}
	if cfg.DNSNamespace == "" {
		cfg.DNSNamespace = "kube-system"
	}
	if len(cfg.DNSPodLabels) == 0 {
		cfg.DNSPodLabels = map[string]string{"k8s-app": "kube-dns"}
	}
	if cfg.WorkerCPULimit == "" {
		cfg.WorkerCPULimit = "2"
	}
	if cfg.WorkerMemoryLimit == "" {
		cfg.WorkerMemoryLimit = "2Gi"
	}
	if cfg.PodReadyTimeout <= 0 {
		cfg.PodReadyTimeout = kubeDefaultTimeout
	}
	cfg.CaptureUpstream = strings.TrimSpace(cfg.CaptureUpstream)
	capturePort := 0
	if cfg.CaptureUpstream != "" {
		host, portStr, err := net.SplitHostPort(cfg.CaptureUpstream)
		if err != nil || strings.TrimSpace(host) == "" || strings.ContainsAny(host, " \t/\\") {
			return nil, fmt.Errorf("kubernetes backend: invalid capture upstream %q (want host:port)", cfg.CaptureUpstream)
		}
		p, err := strconv.Atoi(portStr)
		if err != nil || p < 1 || p > 65535 {
			return nil, fmt.Errorf("kubernetes backend: invalid capture upstream port %q", cfg.CaptureUpstream)
		}
		if len(cfg.CapturePodLabels) == 0 {
			return nil, errors.New("kubernetes backend: capture pod labels are required when capture upstream is set")
		}
		cloned := make(map[string]string, len(cfg.CapturePodLabels))
		for k, v := range cfg.CapturePodLabels {
			if strings.TrimSpace(k) == "" {
				return nil, errors.New("kubernetes backend: capture pod label key must not be empty")
			}
			cloned[k] = v
		}
		cfg.CapturePodLabels = cloned
		capturePort = p
	}

	client, err := newKubeClient(cfg.APIServer, cfg.TokenPath, cfg.CAPath, cfg.Namespace, cfg.allowPlainHTTP)
	if err != nil {
		return nil, err
	}
	return &KubernetesBackend{
		kubeClient:  client,
		cfg:         cfg,
		tasks:       map[string]*kubeTask{},
		locks:       map[string]*kubeTaskLock{},
		never:       never,
		capturePort: capturePort,
	}, nil
}

// LandlockMode reports the worker filesystem policy mode this backend uses.
func (b *KubernetesBackend) LandlockMode() string {
	if b.cfg.Landlock == "" {
		return LandlockEnforce
	}
	return b.cfg.Landlock
}

// Namespace returns the namespace task pods are created in.
func (b *KubernetesBackend) Namespace() string { return b.cfg.Namespace }

// KubeConfigFromEnv reads the Kubernetes backend settings:
//
//	ARTEX_KUBE_NAMESPACE            namespace for task pods (default: the runner's own)
//	ARTEX_KUBE_DATA_CLAIM           shared data PersistentVolumeClaim (required)
//	ARTEX_KUBE_TASKS_SUBPATH        default "tasks"
//	ARTEX_KUBE_AUDIT_SUBPATH        default "egress-audit"
//	ARTEX_KUBE_IMAGE_PULL_POLICY    default IfNotPresent
//	ARTEX_KUBE_RUNTIME_CLASS        optional RuntimeClass (gvisor, kata, ...)
//	ARTEX_KUBE_SERVICE_ACCOUNT      service account for task pods (token never mounted)
//	ARTEX_KUBE_PROXY_DENIED_CIDRS   comma list added to DefaultProxyDeniedCIDRs
//	ARTEX_KUBE_CLUSTER_CIDRS        pod, service and node CIDRs no scope may open, and
//	                                the API server endpoint addresses when outside them
//	ARTEX_KUBE_DNS_NAMESPACE        default kube-system
//	ARTEX_KUBE_DNS_LABELS           comma list of k=v; default k8s-app=kube-dns
//	ARTEX_KUBE_POD_READY_TIMEOUT    Go duration; default 2m
//	ARTEX_KUBE_PIN_NODE             node name task pods must run on (ReadWriteOnce data volume)
//	ARTEX_KUBE_SELINUX_LEVEL        shared SELinux MCS level for panel, runner and task pods
//	ARTEX_KUBE_WORKER_CPU_LIMIT     default "2"
//	ARTEX_KUBE_WORKER_MEMORY_LIMIT  default "2Gi"
//	ARTEX_LANDLOCK                  worker filesystem policy: "enforce" (default, degrades
//	                                with a warning on a node that cannot enforce it),
//	                                "required" (fails such an exec closed) or "off";
//	                                see docs/SANDBOX.md (gVisor support is version dependent)
//	ARTEX_CAPTURE_UPSTREAM          recording proxy host:port (empty disables capture chain)
//	ARTEX_KUBE_CAPTURE_LABELS       comma list of k=v selecting the recording proxy pods
//	                                (required when ARTEX_CAPTURE_UPSTREAM is set)
func KubeConfigFromEnv() (KubeConfig, error) {
	get := func(k string) string { return strings.TrimSpace(os.Getenv(k)) }
	cfg := KubeConfig{
		Namespace:        get("ARTEX_KUBE_NAMESPACE"),
		DataClaim:        get("ARTEX_KUBE_DATA_CLAIM"),
		TasksSubPath:     get("ARTEX_KUBE_TASKS_SUBPATH"),
		AuditSubPath:     get("ARTEX_KUBE_AUDIT_SUBPATH"),
		ImagePullPolicy:  get("ARTEX_KUBE_IMAGE_PULL_POLICY"),
		RuntimeClassName: get("ARTEX_KUBE_RUNTIME_CLASS"),
		ServiceAccount:   get("ARTEX_KUBE_SERVICE_ACCOUNT"),
		DNSNamespace:     get("ARTEX_KUBE_DNS_NAMESPACE"),
		PinNode:          get("ARTEX_KUBE_PIN_NODE"),
		SELinuxLevel:     get("ARTEX_KUBE_SELINUX_LEVEL"),
		ClusterCIDRs:     ParseCSV(get("ARTEX_KUBE_CLUSTER_CIDRS")),
		CaptureUpstream:  get(EnvCaptureUpstream),

		WorkerCPULimit:    get("ARTEX_KUBE_WORKER_CPU_LIMIT"),
		WorkerMemoryLimit: get("ARTEX_KUBE_WORKER_MEMORY_LIMIT"),
	}
	landlockMode, err := ParseLandlockMode(get(EnvLandlockMode))
	if err != nil {
		return KubeConfig{}, err
	}
	cfg.Landlock = landlockMode
	if v := get("ARTEX_KUBE_PROXY_DENIED_CIDRS"); v != "" {
		for _, c := range ParseCSV(v) {
			p, err := netip.ParsePrefix(c)
			if err != nil || !p.Addr().Is4() {
				return KubeConfig{}, fmt.Errorf("ARTEX_KUBE_PROXY_DENIED_CIDRS: %q is not an IPv4 CIDR", c)
			}
			cfg.ProxyDeniedCIDRs = append(cfg.ProxyDeniedCIDRs, p.Masked().String())
		}
	}
	if v := get("ARTEX_KUBE_DNS_LABELS"); v != "" {
		cfg.DNSPodLabels = map[string]string{}
		for _, kv := range ParseCSV(v) {
			k, val, ok := strings.Cut(kv, "=")
			if !ok || k == "" {
				return KubeConfig{}, fmt.Errorf("ARTEX_KUBE_DNS_LABELS: %q is not key=value", kv)
			}
			cfg.DNSPodLabels[k] = val
		}
	}
	if v := get("ARTEX_KUBE_CAPTURE_LABELS"); v != "" {
		cfg.CapturePodLabels = map[string]string{}
		for _, kv := range ParseCSV(v) {
			k, val, ok := strings.Cut(kv, "=")
			if !ok || k == "" {
				return KubeConfig{}, fmt.Errorf("ARTEX_KUBE_CAPTURE_LABELS: %q is not key=value", kv)
			}
			cfg.CapturePodLabels[k] = val
		}
	}
	if v := get("ARTEX_KUBE_POD_READY_TIMEOUT"); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil || d <= 0 {
			return KubeConfig{}, fmt.Errorf("ARTEX_KUBE_POD_READY_TIMEOUT: %q is not a positive duration", v)
		}
		cfg.PodReadyTimeout = d
	}
	if v := cfg.SELinuxLevel; v != "" {
		m := kubeSELinuxLevelRE.FindStringSubmatch(v)
		if m == nil || m[1] == m[2] {
			return KubeConfig{}, fmt.Errorf("ARTEX_KUBE_SELINUX_LEVEL: %q (want s0:cN,cM with N != M in 0..1023)", v)
		}
	}
	switch cfg.ImagePullPolicy {
	case "", "Always", "IfNotPresent", "Never":
	default:
		return KubeConfig{}, fmt.Errorf("ARTEX_KUBE_IMAGE_PULL_POLICY: %q (want Always, IfNotPresent or Never)", cfg.ImagePullPolicy)
	}
	return cfg, nil
}

// kubeSELinuxLevelRE matches the MCS levels the chart admits
// (sandbox.selinuxLevel in deploy/helm/artex): s0 and two categories in
// c0..c1023, without leading zeros, so equal strings are equal categories.
var kubeSELinuxLevelRE = regexp.MustCompile(`^s0:(c(?:[0-9]|[1-9][0-9]{1,2}|10[01][0-9]|102[0-3])),(c(?:[0-9]|[1-9][0-9]{1,2}|10[01][0-9]|102[0-3]))$`)

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// kubeTaskHash keys a task's objects: 128 bits, short enough for names and labels.
func kubeTaskHash(taskID string) string { return sha256Hex(taskID)[:32] }

// kubeTaskID validates a task ID as given: ValidateTaskID trims, but here the
// raw ID names directories and annotations.
func kubeTaskID(id string) error {
	if id != strings.TrimSpace(id) {
		return fmt.Errorf("%w: task id has surrounding whitespace", ErrBadRequest)
	}
	return ValidateTaskID(id)
}

// kubePodNameRE matches task pod names: artex-<w|p>-<task hash>-<generation>.
var kubePodNameRE = regexp.MustCompile(`^artex-([wp])-([0-9a-f]{32})-[0-9a-f]{6}$`)

// kubePodName returns a new pod name for the task, never old. Each pod gets a
// fresh name, so an exec still on its way to a replaced pod fails (404) instead
// of landing in its replacement before that one is verified.
func kubePodName(prefix, hash, old string) string {
	for {
		var r [3]byte
		_, _ = rand.Read(r[:])
		if n := prefix + hash + "-" + hex.EncodeToString(r[:]); n != old {
			return n
		}
	}
}

func taskSelector(hash string) string {
	return "?labelSelector=" + url.QueryEscape(LabelManagedBy+"="+ManagedByRunner+","+LabelTaskHash+"="+hash)
}

// owned reports whether an object carries the runner's labels for this task.
func owned(m kubeObjectMeta, hash string) bool {
	return m.Labels[LabelManagedBy] == ManagedByRunner && m.Labels[LabelTaskHash] == hash
}

// Ping verifies the API server is reachable and the runner may list pods.
func (b *KubernetesBackend) Ping(ctx context.Context) error {
	err := b.do(ctx, http.MethodGet, b.nsPath("pods")+"?limit=1&labelSelector="+url.QueryEscape(LabelManagedBy+"="+ManagedByRunner), nil, nil)
	if err != nil && !errors.Is(err, ErrDockerUnavailable) {
		return fmt.Errorf("%w: %v", ErrDockerUnavailable, err)
	}
	return err
}

// WorkerCount returns the number of tracked tasks.
func (b *KubernetesBackend) WorkerCount() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.tasks)
}

// TaskIDs returns a sorted snapshot of task IDs currently tracked by the backend.
func (b *KubernetesBackend) TaskIDs() []string {
	ids, _, _ := b.taskInventory()
	return ids
}

func (b *KubernetesBackend) taskInventory() ([]string, map[string]string, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	ids := make([]string, 0, len(b.tasks))
	generations := make(map[string]string, len(b.tasks))
	for id, task := range b.tasks {
		ids = append(ids, id)
		generations[id] = task.generation
	}
	sort.Strings(ids)
	return ids, generations, b.inventoryReady
}

// Recover rebuilds task state from pods carrying artex.managed_by=artex-runner.
// Only pods named by kubePodName, a valid task annotation whose hash matches
// their label, and services with a real ClusterIP are adopted. Other managed
// resources can be tracked for cleanup alone. Adopted tasks are unverified:
// their first exec re-applies the policies and re-runs the probes.
func (b *KubernetesBackend) Recover(ctx context.Context) (int, error) {
	b.mu.Lock()
	b.inventoryReady = false
	b.mu.Unlock()
	var list struct {
		Items []kubePod `json:"items"`
	}
	sel := url.QueryEscape(LabelManagedBy + "=" + ManagedByRunner)
	if err := b.do(ctx, http.MethodGet, b.nsPath("pods")+"?labelSelector="+sel, nil, &list); err != nil {
		return 0, err
	}
	var svcs struct {
		Items []struct {
			Metadata kubeObjectMeta `json:"metadata"`
			Spec     struct {
				ClusterIP string `json:"clusterIP"`
			} `json:"spec"`
		} `json:"items"`
	}
	if err := b.do(ctx, http.MethodGet, b.nsPath("services")+"?labelSelector="+sel, nil, &svcs); err != nil {
		return 0, err
	}
	var policies struct {
		Items []struct{ Metadata kubeObjectMeta } `json:"items"`
	}
	policyErr := b.do(ctx, http.MethodGet, b.nsPath("networkpolicies")+"?labelSelector="+sel, nil, &policies)
	svcIP := map[string]string{}
	svcCreated := map[string]int64{}
	for _, s := range svcs.Items {
		if h := s.Metadata.Labels[LabelTaskHash]; s.Metadata.Name == "artex-p-"+h && net.ParseIP(s.Spec.ClusterIP) != nil {
			svcIP[h] = s.Spec.ClusterIP
			svcCreated[h] = s.Metadata.createdNano()
		}
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, p := range list.Items {
		if p.Metadata.Labels[LabelManagedBy] != ManagedByRunner {
			continue
		}
		tid := p.Metadata.Annotations[AnnotationTaskID]
		m := kubePodNameRE.FindStringSubmatch(p.Metadata.Name)
		if kubeTaskID(tid) != nil || kubeTaskHash(tid) != p.Metadata.Labels[LabelTaskHash] || m == nil || m[2] != kubeTaskHash(tid) ||
			map[string]string{"w": ComponentWorker, "p": ComponentProxy}[m[1]] != p.Metadata.Labels[LabelComponent] {
			continue
		}
		kt := &kubeTask{taskID: tid, hash: kubeTaskHash(tid), proxyIP: svcIP[kubeTaskHash(tid)], proxyCreated: svcCreated[kubeTaskHash(tid)]}
		if cur := b.tasks[tid]; cur != nil {
			cp := *cur
			kt = &cp
		}
		// A terminating pod is still present, but must never be reused.
		if p.Metadata.Deletion != nil {
			if b.tasks[tid] == nil {
				kt.generation = workerGeneration("kube", "")
				b.tasks[tid] = kt
			}
			continue
		}
		switch p.Metadata.Labels[LabelComponent] {
		case ComponentWorker:
			kt.workerPod, kt.workerUID = p.Metadata.Name, p.Metadata.UID
			kt.workerLandlock = p.Metadata.Annotations[AnnotationLandlock]
			kt.workerCapture = p.Metadata.Annotations[AnnotationCaptureCA] == "1"
		case ComponentProxy:
			kt.proxyPod, kt.proxyUID = p.Metadata.Name, p.Metadata.UID
			kt.scopeHash = p.Metadata.Annotations[AnnotationScope]
		}
		// The scope hash covers the level, but it is only an annotation: check
		// the spec too. Without a configured level nothing is checked, because
		// a platform may assign one itself (OpenShift does).
		if want := b.cfg.SELinuxLevel; want != "" && !p.runsAtSELinuxLevel(want) {
			log.Printf("[runner] task %s: pod %s does not run at SELinux level %s, its pods will be replaced", tid, p.Metadata.Name, want)
			kt.selinuxStale, kt.verified = true, false
		}
		kt.generation = workerGeneration("kube", kt.workerUID)
		b.tasks[tid] = kt
	}
	// Pods are deleted first. A service or policy may be the only resource
	// left when the runner restarts during cleanup.
	trackResidual := func(m kubeObjectMeta, policy bool) {
		id := m.Annotations[AnnotationTaskID]
		hash := kubeTaskHash(id)
		if kubeTaskID(id) != nil || !owned(m, hash) || b.tasks[id] != nil {
			return
		}
		component := m.Labels[LabelComponent]
		if (component == ComponentProxy && m.Name == "artex-p-"+hash) ||
			(policy && component == ComponentWorker && m.Name == "artex-w-"+hash) {
			b.tasks[id] = &kubeTask{taskID: id, hash: hash, generation: workerGeneration("kube", "")}
		}
	}
	for _, svc := range svcs.Items {
		trackResidual(svc.Metadata, false)
	}
	if policyErr != nil {
		return len(b.tasks), policyErr
	}
	for _, policy := range policies.Items {
		trackResidual(policy.Metadata, true)
	}
	b.inventoryReady = true
	return len(b.tasks), nil
}

func (b *KubernetesBackend) taskLabels(kt *kubeTask, component string) map[string]string {
	return map[string]string{
		LabelManagedBy: ManagedByRunner,
		LabelTaskHash:  kt.hash,
		LabelComponent: component,
	}
}

func (b *KubernetesBackend) meta(name string, kt *kubeTask, component string, extra map[string]string) map[string]any {
	ann := map[string]string{AnnotationTaskID: kt.taskID}
	for k, v := range extra {
		ann[k] = v
	}
	m := map[string]any{"name": name, "annotations": ann}
	labels := map[string]string{LabelManagedBy: ManagedByRunner, LabelTaskHash: kt.hash}
	if component != "" {
		labels[LabelComponent] = component
	}
	m["labels"] = labels
	return m
}

func (b *KubernetesBackend) localCaptureDir(taskID string) string {
	return filepath.Join(b.cfg.AuditRoot, "_capture-ca", taskID)
}

// writeCaptureCA atomically replaces the task's capture CA file when its
// contents change and keeps the wget config next to it, mirroring
// DockerBackend.writeCaptureCA; captureExecEnv sets WGETRC on both backends.
// The PEM was validated (certificates only) by ValidateExecRequest.
func (b *KubernetesBackend) writeCaptureCA(taskID, pem string) error {
	dir := b.localCaptureDir(taskID)
	// The wget config is written even when ca.pem is unchanged: an upgraded
	// runner must add it to a capture directory that already holds the same CA.
	if err := writeCaptureFileIn(dir, captureWgetRCFile, ".wgetrc-*", []byte(captureWgetRCContent)); err != nil {
		return fmt.Errorf("write capture %s: %w", captureWgetRCFile, err)
	}
	return writeCaptureFileIn(dir, captureCAFile, ".ca-*.pem", []byte(pem))
}

// prepareDirs creates the per-task workspace and audit directories owned by the
// worker uid, mirroring DockerBackend (best effort: the runner may lack CAP_CHOWN
// when the volume is already owned by 10001). When capture chaining is enabled,
// it also ensures the per-task capture CA directory exists so kubelet can mount
// it read-only into the worker pod even while capture is off.
func (b *KubernetesBackend) prepareDirs(taskID string) {
	for _, dir := range []string{filepath.Join(b.cfg.WorkspaceRoot, taskID), filepath.Join(b.cfg.AuditRoot, taskID)} {
		if err := os.MkdirAll(dir, 0o775); err != nil {
			if os.IsPermission(err) {
				log.Printf("[runner] mkdir %s: %v (SELinux enforcing on the node? set sandbox.selinuxLevel in the Helm chart)", dir, err)
			} else {
				log.Printf("[runner] mkdir %s: %v", dir, err)
			}
			continue
		}
		_ = os.Chown(dir, WorkerUID, WorkerGID)
	}
	if b.cfg.CaptureUpstream != "" {
		if err := os.MkdirAll(b.localCaptureDir(taskID), 0o755); err != nil {
			log.Printf("[runner] mkdir %s: %v", b.localCaptureDir(taskID), err)
		}
	}
}

func (b *KubernetesBackend) podSecurity() (map[string]any, map[string]any) {
	pod := map[string]any{
		"runAsUser":    WorkerUID,
		"runAsGroup":   WorkerGID,
		"runAsNonRoot": true,
		"seccompProfile": map[string]any{
			"type": "RuntimeDefault",
		},
	}
	ctr := map[string]any{
		"allowPrivilegeEscalation": false,
		"readOnlyRootFilesystem":   true,
		"privileged":               false,
		"capabilities":             map[string]any{"drop": []string{"ALL"}},
	}
	if b.cfg.SELinuxLevel != "" {
		// The admission policy requires the same level on the pod and the
		// container security contexts.
		pod["seLinuxOptions"] = map[string]any{"level": b.cfg.SELinuxLevel}
		ctr["seLinuxOptions"] = map[string]any{"level": b.cfg.SELinuxLevel}
	}
	return pod, ctr
}

func (b *KubernetesBackend) basePodSpec() map[string]any {
	podSec, _ := b.podSecurity()
	spec := map[string]any{
		"restartPolicy":                 "Always",
		"automountServiceAccountToken":  false,
		"enableServiceLinks":            false,
		"hostNetwork":                   false,
		"hostPID":                       false,
		"hostIPC":                       false,
		"shareProcessNamespace":         false,
		"terminationGracePeriodSeconds": 5,
		"securityContext":               podSec,
	}
	if b.cfg.ServiceAccount != "" {
		spec["serviceAccountName"] = b.cfg.ServiceAccount
	}
	if b.cfg.RuntimeClassName != "" {
		spec["runtimeClassName"] = b.cfg.RuntimeClassName
	}
	if b.cfg.PinNode != "" {
		spec["affinity"] = map[string]any{"nodeAffinity": map[string]any{
			"requiredDuringSchedulingIgnoredDuringExecution": map[string]any{
				"nodeSelectorTerms": []any{map[string]any{"matchFields": []any{map[string]any{
					"key": "metadata.name", "operator": "In", "values": []string{b.cfg.PinNode},
				}}}},
			},
		}}
	}
	return spec
}

func (b *KubernetesBackend) neverList() string { return joinPrefixes(b.never) }

// InfrastructureNeverCIDRs returns the runner's hard-deny CIDRs (common
// never-list plus cluster/API CIDRs and NAT64 forms) for runner health.
func (b *KubernetesBackend) InfrastructureNeverCIDRs(context.Context) ([]string, error) {
	if len(b.never) == 0 {
		return nil, nil
	}
	out := make([]string, len(b.never))
	for i, p := range b.never {
		out[i] = p.String()
	}
	return out, nil
}

func (b *KubernetesBackend) proxyPodObj(name string, kt *kubeTask, scopeDomains, scopeCIDRs []string, denyRules []DenyRule) (map[string]any, error) {
	raw, err := json.Marshal(denyRules)
	if err != nil {
		// Never fall back to an empty list: that widens egress by starting the
		// proxy with no block rules. Fail the setup instead.
		return nil, fmt.Errorf("marshal deny rules: %w", err)
	}
	denyJSON := string(raw)
	_, ctrSec := b.podSecurity()
	spec := b.basePodSpec()
	// ndots 1: scope names are looked up as given, not first as *.svc.cluster.local.
	spec["dnsConfig"] = map[string]any{"options": []any{map[string]any{"name": "ndots", "value": "1"}}}
	env := []any{
		map[string]any{"name": "ARTEX_TASK_ID", "value": kt.taskID},
		map[string]any{"name": "ARTEX_SCOPE_DOMAINS", "value": strings.Join(scopeDomains, ",")},
		map[string]any{"name": "ARTEX_SCOPE_CIDRS", "value": strings.Join(scopeCIDRs, ",")},
		map[string]any{"name": "ARTEX_PROXY_PORT", "value": strconv.Itoa(DefaultProxyPort)},
		map[string]any{"name": "ARTEX_SOCKS_PORT", "value": strconv.Itoa(DefaultSocksPort)},
		map[string]any{"name": "ARTEX_EGRESS_LOG_PATH", "value": "/audit/egress.jsonl"},
		map[string]any{"name": "ARTEX_NEVER_CIDRS", "value": b.neverList()},
		map[string]any{"name": "ARTEX_DENY_RULES", "value": denyJSON},
	}
	ports := []any{
		map[string]any{"name": "http-proxy", "containerPort": DefaultProxyPort, "protocol": "TCP"},
		map[string]any{"name": "socks", "containerPort": DefaultSocksPort, "protocol": "TCP"},
	}
	if kt.capture {
		env = append(env,
			map[string]any{"name": EnvCaptureUpstream, "value": b.cfg.CaptureUpstream},
			map[string]any{"name": EnvCaptureToken, "value": kt.captureToken},
			map[string]any{"name": "ARTEX_CAPTURE_DIRECT_PORT", "value": strconv.Itoa(DefaultCaptureDirectPort)},
		)
		ports = append(ports, map[string]any{"name": "capture-direct", "containerPort": DefaultCaptureDirectPort, "protocol": "TCP"})
	}
	spec["containers"] = []any{map[string]any{
		"name":            kubeProxyName,
		"image":           b.cfg.ProxyImage,
		"imagePullPolicy": b.cfg.ImagePullPolicy,
		"env":             env,
		"ports":           ports,
		"readinessProbe": map[string]any{
			"tcpSocket":     map[string]any{"port": DefaultProxyPort},
			"periodSeconds": 2,
		},
		"securityContext": ctrSec,
		"resources": map[string]any{
			"requests": map[string]string{"cpu": "50m", "memory": "32Mi"},
			"limits":   map[string]string{"cpu": "500m", "memory": "256Mi"},
		},
		"volumeMounts": []any{map[string]any{
			"name": "data", "mountPath": "/audit", "subPath": path.Join(b.cfg.AuditSubPath, kt.taskID),
		}},
	}}
	spec["volumes"] = []any{map[string]any{
		"name": "data", "persistentVolumeClaim": map[string]any{"claimName": b.cfg.DataClaim},
	}}
	return map[string]any{
		"apiVersion": "v1",
		"kind":       "Pod",
		"metadata":   b.meta(name, kt, ComponentProxy, map[string]string{AnnotationScope: kt.scopeHash}),
		"spec":       spec,
	}, nil
}

// workerBaseEnv is the environment every worker command runs with, matching the
// DockerBackend worker container.
func workerBaseEnv(proxyIP string) [][2]string {
	return workerBaseEnvWithCallToken(proxyIP, "")
}

func workerBaseEnvWithCallToken(proxyIP, callToken string) [][2]string {
	proxyHostPort := net.JoinHostPort(proxyIP, strconv.Itoa(DefaultProxyPort))
	proxyURL := "http://" + proxyHostPort
	if isValidHexToken(callToken) {
		proxyURL = fmt.Sprintf("http://%s:%s@%s", CallTokenUser, callToken, proxyHostPort)
	}
	socksURL := "socks5h://" + net.JoinHostPort(proxyIP, strconv.Itoa(DefaultSocksPort))
	return [][2]string{
		{"PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"},
		{"HOME", "/home/exec"}, {"LANG", "C.UTF-8"}, {"TERM", "xterm"},
		{"PYTHONPYCACHEPREFIX", WorkerPycachePrefix}, {"PYTHONDONTWRITEBYTECODE", "1"}, {"PYTHONNOUSERSITE", "1"},
		{"HTTP_PROXY", proxyURL}, {"HTTPS_PROXY", proxyURL}, {"ALL_PROXY", socksURL}, {"NO_PROXY", "localhost,127.0.0.1"},
		{"http_proxy", proxyURL}, {"https_proxy", proxyURL}, {"all_proxy", socksURL}, {"no_proxy", "localhost,127.0.0.1"},
	}
}

func (b *KubernetesBackend) workerPodObj(name string, kt *kubeTask) map[string]any {
	_, ctrSec := b.podSecurity()
	env := []any{}
	for _, kv := range workerBaseEnv(kt.proxyIP) {
		env = append(env, map[string]any{"name": kv[0], "value": kv[1]})
	}
	spec := b.basePodSpec()
	// The worker never talks to cluster DNS (its NetworkPolicy only reaches the
	// proxy ClusterIP); a resolver pointing nowhere keeps lookups from leaking.
	spec["dnsPolicy"] = "None"
	spec["dnsConfig"] = map[string]any{"nameservers": []string{"127.0.0.1"}}
	mounts := []any{
		map[string]any{"name": "data", "mountPath": "/workspace", "subPath": path.Join(b.cfg.TasksSubPath, kt.taskID)},
		map[string]any{"name": "tmp", "mountPath": "/tmp"},
		map[string]any{"name": "home", "mountPath": "/home/exec"},
		// Only the pycache subtrees for writable source directories are
		// writable, as in DockerBackend; the prebuilt stdlib entries stay on
		// the read-only rootfs.
		map[string]any{"name": "pycache-workspace", "mountPath": WorkerPycachePrefix + "/workspace"},
		map[string]any{"name": "pycache-tmp", "mountPath": WorkerPycachePrefix + "/tmp"},
		map[string]any{"name": "pycache-home", "mountPath": WorkerPycachePrefix + "/home/exec"},
	}
	ann := map[string]string{AnnotationLandlock: b.LandlockMode()}
	if b.cfg.CaptureUpstream != "" {
		mounts = append(mounts, map[string]any{
			"name":      "data",
			"mountPath": WorkerCaptureDir,
			"subPath":   path.Join(b.cfg.AuditSubPath, "_capture-ca", kt.taskID),
			"readOnly":  true,
		})
		ann[AnnotationCaptureCA] = "1"
	}
	spec["containers"] = []any{map[string]any{
		"name":            kubeWorkerName,
		"image":           b.cfg.WorkerImage,
		"imagePullPolicy": b.cfg.ImagePullPolicy,
		"command":         []string{"/usr/local/bin/artex-exec-wrap", "--init"},
		"workingDir":      "/workspace",
		"env":             env,
		"securityContext": ctrSec,
		"resources": map[string]any{
			"requests": map[string]string{"cpu": "100m", "memory": "128Mi"},
			"limits":   map[string]string{"cpu": b.cfg.WorkerCPULimit, "memory": b.cfg.WorkerMemoryLimit, "ephemeral-storage": "1Gi"},
		},
		"volumeMounts": mounts,
	}}
	spec["volumes"] = []any{
		map[string]any{"name": "data", "persistentVolumeClaim": map[string]any{"claimName": b.cfg.DataClaim}},
		map[string]any{"name": "tmp", "emptyDir": map[string]any{"medium": "Memory", "sizeLimit": "512Mi"}},
		map[string]any{"name": "home", "emptyDir": map[string]any{"medium": "Memory", "sizeLimit": "128Mi"}},
		map[string]any{"name": "pycache-workspace", "emptyDir": map[string]any{"medium": "Memory", "sizeLimit": "64Mi"}},
		map[string]any{"name": "pycache-tmp", "emptyDir": map[string]any{"medium": "Memory", "sizeLimit": "64Mi"}},
		map[string]any{"name": "pycache-home", "emptyDir": map[string]any{"medium": "Memory", "sizeLimit": "64Mi"}},
	}
	return map[string]any{
		"apiVersion": "v1",
		"kind":       "Pod",
		"metadata":   b.meta(name, kt, ComponentWorker, ann),
		"spec":       spec,
	}
}

func (b *KubernetesBackend) proxyServiceObj(name string, kt *kubeTask) map[string]any {
	return map[string]any{
		"apiVersion": "v1",
		"kind":       "Service",
		"metadata":   b.meta(name, kt, ComponentProxy, nil),
		"spec": map[string]any{
			"type":     "ClusterIP",
			"selector": b.taskLabels(kt, ComponentProxy),
			"ports": []any{
				map[string]any{"name": "http-proxy", "port": DefaultProxyPort, "targetPort": DefaultProxyPort, "protocol": "TCP"},
				map[string]any{"name": "socks", "port": DefaultSocksPort, "targetPort": DefaultSocksPort, "protocol": "TCP"},
			},
		},
	}
}

func proxyPorts() []any {
	return []any{
		map[string]any{"protocol": "TCP", "port": DefaultProxyPort},
		map[string]any{"protocol": "TCP", "port": DefaultSocksPort},
	}
}

// Isolation does not depend on any NetworkPolicy outside this file. Each task pod
// is selected by its own per-task policy covering both Ingress and Egress, so
// everything not listed is denied for it. The runner creates both policies
// before any pod, removes them only once the pods are gone (Delete,
// cleanupTask), re-applies them for adopted tasks, and waitNetworkReady proves
// the worker's egress deny is in effect before the first command runs. A
// namespace default-deny (the Helm chart ships one) is extra defence in depth.
//
// workerPolicyObj lets the task's worker reach only its own proxy.
func (b *KubernetesBackend) workerPolicyObj(name string, kt *kubeTask) map[string]any {
	return map[string]any{
		"apiVersion": "networking.k8s.io/v1",
		"kind":       "NetworkPolicy",
		"metadata":   b.meta(name, kt, ComponentWorker, nil),
		"spec": map[string]any{
			"podSelector": map[string]any{"matchLabels": b.taskLabels(kt, ComponentWorker)},
			"policyTypes": []string{"Ingress", "Egress"},
			"ingress":     []any{},
			"egress": []any{map[string]any{
				"to":    []any{map[string]any{"podSelector": map[string]any{"matchLabels": b.taskLabels(kt, ComponentProxy)}}},
				"ports": proxyPorts(),
			}},
		},
	}
}

// proxyPolicyObj admits only the task's worker and lets the proxy reach cluster DNS,
// public addresses, and the task's scope CIDRs.
func (b *KubernetesBackend) proxyPolicyObj(name string, kt *kubeTask, scopeCIDRs []string) map[string]any {
	egress := []any{
		map[string]any{
			"to": []any{map[string]any{
				"namespaceSelector": map[string]any{"matchLabels": map[string]string{"kubernetes.io/metadata.name": b.cfg.DNSNamespace}},
				"podSelector":       map[string]any{"matchLabels": b.cfg.DNSPodLabels},
			}},
			"ports": []any{
				map[string]any{"protocol": "UDP", "port": 53},
				map[string]any{"protocol": "TCP", "port": 53},
			},
		},
		map[string]any{"to": []any{map[string]any{"ipBlock": map[string]any{"cidr": "0.0.0.0/0", "except": b.cfg.ProxyDeniedCIDRs}}}},
	}
	// NetworkPolicy rules add up, so each scope block carries the never-reachable
	// prefixes inside it as except, and a block inside one of them is dropped.
	var scopeBlocks []any
scope:
	for _, sp := range scopePrefixes(scopeCIDRs) {
		blk := map[string]any{"cidr": sp.String()}
		var except []string
		for _, n := range b.never {
			if n.Bits() <= sp.Bits() && n.Contains(sp.Addr()) {
				continue scope
			}
			// The API server rejects an IPv4-mapped except (::ffff:0:0/96) under
			// an IPv6 block ("must be a strict subset of cidr"). Mapped
			// addresses leave the pod as IPv4, where the IPv4 rules apply, and
			// the proxy unmaps them before its checks.
			if sp.Bits() < n.Bits() && sp.Contains(n.Addr()) && !n.Addr().Is4In6() {
				except = append(except, n.String())
			}
		}
		if len(except) > 0 {
			blk["except"] = except
		}
		scopeBlocks = append(scopeBlocks, map[string]any{"ipBlock": blk})
	}
	if len(scopeBlocks) > 0 {
		egress = append(egress, map[string]any{"to": scopeBlocks})
	}
	ingress := []any{map[string]any{
		"from":  []any{map[string]any{"podSelector": map[string]any{"matchLabels": b.taskLabels(kt, ComponentWorker)}}},
		"ports": proxyPorts(),
	}}
	if kt.capture {
		ingress = append(ingress, map[string]any{
			"from":  []any{map[string]any{"podSelector": map[string]any{"matchLabels": b.cfg.CapturePodLabels}}},
			"ports": []any{map[string]any{"protocol": "TCP", "port": DefaultCaptureDirectPort}},
		})
		egress = append(egress, map[string]any{
			"to":    []any{map[string]any{"podSelector": map[string]any{"matchLabels": b.cfg.CapturePodLabels}}},
			"ports": []any{map[string]any{"protocol": "TCP", "port": b.capturePort}},
		})
	}
	return map[string]any{
		"apiVersion": "networking.k8s.io/v1",
		"kind":       "NetworkPolicy",
		"metadata":   b.meta(name, kt, ComponentProxy, nil),
		"spec": map[string]any{
			"podSelector": map[string]any{"matchLabels": b.taskLabels(kt, ComponentProxy)},
			"policyTypes": []string{"Ingress", "Egress"},
			"ingress":     ingress,
			"egress":      egress,
		},
	}
}

// configPrefix parses a configured CIDR. A /0 would make an except equal to its
// block, which the API server rejects; an IPv4-mapped prefix would never match.
func configPrefix(c string) (netip.Prefix, error) {
	p, err := netip.ParsePrefix(strings.TrimSpace(c))
	if err != nil {
		return p, err
	}
	if p.Bits() == 0 || p.Addr().Is4In6() {
		return p, fmt.Errorf("must not be /0 or IPv4-mapped")
	}
	return p.Masked(), nil
}

// scopePrefixes parses scope CIDRs and IPs; ValidateExecRequest
// (sandbox/validate.go) checks and canonicalizes entries.
// An IPv4-mapped prefix is read as the IPv4 range it maps, so the private-range
// filter and the never-reachable excepts apply to it.
func scopePrefixes(cidrs []string) []netip.Prefix {
	var out []netip.Prefix
	for _, c := range cidrs {
		if p, err := netip.ParsePrefix(c); err == nil {
			if p.Addr().Is4In6() && p.Bits() >= 96 {
				p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
			}
			out = append(out, p.Masked())
		} else if a, err := netip.ParseAddr(c); err == nil {
			out = append(out, netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen()))
		}
	}
	return out
}

// scopeForCluster drops, when ClusterCIDRs is not configured, scope CIDRs that
// overlap private, loopback or link-local ranges: they could cover the cluster's
// own pods, services or nodes. Like the invalid entries ValidateExecRequest
// (sandbox/validate.go) drops, they are dropped rather than failing every
// command: the narrower scope fails closed.
func (b *KubernetesBackend) scopeForCluster(cidrs []string) []string {
	if len(b.cfg.ClusterCIDRs) > 0 {
		return cidrs
	}
	out := cidrs[:0:0]
	for _, c := range cidrs {
		if ps := scopePrefixes([]string{c}); len(ps) == 1 && !slices.ContainsFunc(defaultDeniedPrefixes, ps[0].Overlaps) {
			out = append(out, c)
		}
	}
	if n := len(cidrs) - len(out); n > 0 {
		log.Printf("[runner] dropped %d scope CIDRs overlapping private ranges (set ARTEX_KUBE_CLUSTER_CIDRS to allow them)", n)
	}
	return out
}

// applyPolicy creates a NetworkPolicy or replaces an existing one carrying the
// runner's labels for the same task (with its resourceVersion, as the API server
// requires). A policy someone else created under that name is never overwritten.
func (b *KubernetesBackend) applyPolicy(ctx context.Context, obj map[string]any) error {
	meta := obj["metadata"].(map[string]any)
	name, hash := meta["name"].(string), meta["labels"].(map[string]string)[LabelTaskHash]
	err := b.create(ctx, "networkpolicies", obj, nil)
	if !isKubeStatus(err, http.StatusConflict) {
		return err
	}
	p := b.nsPath("networkpolicies") + "/" + url.PathEscape(name)
	var cur struct {
		Metadata kubeObjectMeta `json:"metadata"`
	}
	if err := b.do(ctx, http.MethodGet, p, nil, &cur); err != nil {
		return err
	}
	if !owned(cur.Metadata, hash) {
		return fmt.Errorf("existing network policy %s is not managed by the runner for this task (refusing to replace it)", name)
	}
	meta["resourceVersion"] = cur.Metadata.ResourceVersion
	return b.do(ctx, http.MethodPut, p, obj, nil)
}

// waitPodReady polls until every container of the pod is ready. It fails fast on
// image pull and container creation errors, crash loops and exited containers.
func (b *KubernetesBackend) waitPodReady(ctx context.Context, name string) error {
	ctx, cancel := context.WithTimeout(ctx, b.cfg.PodReadyTimeout)
	defer cancel()
	for {
		p, err := b.getPod(ctx, name)
		if err != nil && !isKubeStatus(err, http.StatusNotFound) {
			return err
		}
		if p != nil {
			if p.Status.Phase == "Failed" || p.Status.Phase == "Succeeded" {
				return fmt.Errorf("pod %s ended in phase %s", name, p.Status.Phase)
			}
			ready := p.Status.Phase == "Running" && len(p.Status.ContainerStatuses) > 0
			for _, cs := range p.Status.ContainerStatuses {
				if w := cs.State.Waiting; w != nil {
					switch w.Reason {
					case "ErrImagePull", "ImagePullBackOff", "InvalidImageName", "CreateContainerConfigError", "CreateContainerError", "CrashLoopBackOff":
						log.Printf("[runner] pod %s: %s: %.512s", name, w.Reason, w.Message)
						return fmt.Errorf("pod %s: %s", name, w.Reason)
					}
				}
				if t := cs.State.Terminated; t != nil {
					return fmt.Errorf("pod %s: container exited (%.64s)", name, t.Reason)
				}
				if !cs.Ready {
					ready = false
				}
			}
			if ready {
				return nil
			}
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("pod %s not ready after %s: %w", name, b.cfg.PodReadyTimeout, ctx.Err())
		case <-time.After(500 * time.Millisecond):
		}
	}
}

// podAlive reports whether the pod is running and ready and, when uid is set, is
// still the exact pod the runner created. Any other API error (a cancelled
// request too) is returned: it says nothing about the pod.
func (b *KubernetesBackend) podAlive(ctx context.Context, name, uid string) (bool, error) {
	if name == "" {
		return false, nil
	}
	p, err := b.getPod(ctx, name)
	if err != nil || p.Metadata.Deletion != nil || (uid != "" && p.Metadata.UID != uid) || p.Status.Phase != "Running" {
		if isKubeStatus(err, http.StatusNotFound) {
			err = nil
		}
		return false, err
	}
	for _, cs := range p.Status.ContainerStatuses {
		if !cs.Ready {
			return false, nil
		}
	}
	return true, nil
}

// deletePodAndWait removes a pod immediately and waits until it is gone, so its
// processes are stopped and a pod with the same name can be created again. With
// uid set, a different pod reusing the name is left alone.
func (b *KubernetesBackend) deletePodAndWait(ctx context.Context, name, uid string) (bool, error) {
	found, err := b.deleteObj(ctx, "pods", name, uid)
	if err != nil || !found {
		return found, err
	}
	wctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	for {
		p, err := b.getPod(wctx, name)
		if isKubeStatus(err, http.StatusNotFound) || (err == nil && uid != "" && p.Metadata.UID != uid) {
			return true, nil
		}
		select {
		case <-wctx.Done():
			return true, fmt.Errorf("pod %s still present after delete: %w", name, wctx.Err())
		case <-time.After(300 * time.Millisecond):
		}
	}
}

// lockTask takes the per-task lock and returns its unlock function, and whether
// a Delete completed while this caller waited.
func (b *KubernetesBackend) lockTask(taskID string) (func(), bool) {
	b.mu.Lock()
	l := b.locks[taskID]
	if l == nil {
		l = &kubeTaskLock{}
		b.locks[taskID] = l
	}
	l.refs++
	gen := l.deletes
	b.mu.Unlock()
	l.Lock()
	b.mu.Lock()
	deleted := l.deletes != gen
	b.mu.Unlock()
	return func() {
		l.Unlock()
		b.mu.Lock()
		if l.refs--; l.refs == 0 {
			delete(b.locks, taskID)
		}
		b.mu.Unlock()
	}, deleted
}

func (b *KubernetesBackend) getTask(taskID string) *kubeTask {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.tasks[taskID]
}

func (b *KubernetesBackend) setTask(taskID string, kt *kubeTask) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if kt == nil {
		delete(b.tasks, taskID)
	} else {
		kt.generation = workerGeneration("kube", kt.workerUID)
		b.tasks[taskID] = kt
	}
}

// cleanupTask deletes every object labelled for the task: pods first, waiting
// until they are gone, then the service and, last, the network policies. When a
// pod cannot be removed the policies stay so it never runs without isolation.
// found reports whether anything existed. Must be called with the task lock.
func (b *KubernetesBackend) cleanupTask(ctx context.Context, hash string) (found bool, err error) {
	for _, kind := range []string{"pods", "services", "networkpolicies"} {
		var list struct {
			Items []struct {
				Metadata kubeObjectMeta `json:"metadata"`
			} `json:"items"`
		}
		if err := b.do(ctx, http.MethodGet, b.nsPath(kind)+taskSelector(hash), nil, &list); err != nil {
			return found, err
		}
		var errs []error
		for _, it := range list.Items {
			var ok bool
			var err error
			if kind == "pods" {
				ok, err = b.deletePodAndWait(ctx, it.Metadata.Name, it.Metadata.UID)
			} else {
				ok, err = b.deleteObj(ctx, kind, it.Metadata.Name, it.Metadata.UID)
			}
			found = found || ok
			errs = append(errs, err)
		}
		if err := errors.Join(errs...); err != nil {
			return found, fmt.Errorf("delete task %s: %w", kind, err)
		}
	}
	return found, nil
}

func (b *KubernetesBackend) ensureTask(ctx context.Context, taskID string, scopeDomains, scopeCIDRs []string, denyRules []DenyRule) (*kubeTask, error) {
	return b.ensureTaskCapture(ctx, taskID, scopeDomains, scopeCIDRs, denyRules, nil)
}

func (b *KubernetesBackend) ensureTaskCapture(ctx context.Context, taskID string, scopeDomains, scopeCIDRs []string, denyRules []DenyRule, capture *captureRequest) (*kubeTask, error) {
	unlock, deleted := b.lockTask(taskID)
	defer unlock()
	if deleted {
		return nil, fmt.Errorf("%w: task %s was deleted", ErrNotFound, taskID)
	}

	kt := &kubeTask{taskID: taskID, hash: kubeTaskHash(taskID)}
	if cur := b.getTask(taskID); cur != nil {
		cp := *cur
		kt = &cp
	}
	captureOn := kt.capture
	captureToken := kt.captureToken
	if capture != nil {
		captureOn = capture.on && b.cfg.CaptureUpstream != ""
		if captureOn {
			captureToken = capture.token
		} else {
			captureToken = ""
		}
	}
	rawScope := scopeFingerprint(scopeDomains, scopeCIDRs, denyRules)
	if captureOn {
		rawScope += "|capture=" + b.cfg.CaptureUpstream + "|" + captureToken
	}
	// Pods of another level lose the shared volume. Only a set level is added,
	// so the pods of installations without one keep their hash.
	if b.cfg.SELinuxLevel != "" {
		rawScope += "|selinux=" + b.cfg.SELinuxLevel
	}
	sh := sha256Hex(rawScope)
	proxyOK, err := b.podAlive(ctx, kt.proxyPod, kt.proxyUID)
	workerOK := false
	if err == nil {
		workerOK, err = b.podAlive(ctx, kt.workerPod, kt.workerUID)
	}
	if err != nil {
		return nil, err // the pods may be fine: fail this exec only
	}
	captureMountOK := !captureOn || kt.workerCapture
	if kt.verified && kt.scopeHash == sh && kt.proxyIP != "" && proxyOK && workerOK && kt.workerLandlock == b.LandlockMode() && captureMountOK {
		return kt, nil
	}
	kt.verified = false
	kt.capture = captureOn
	kt.captureToken = captureToken
	// A scope, capture or SELinux level change replaces both pods, so the probes
	// run in a worker no command has touched (a hostile process in a used worker
	// could fake them).
	keep := kt.scopeHash == sh && !kt.selinuxStale
	keepWorker := keep && workerOK && kt.workerLandlock == b.LandlockMode() && captureMountOK
	if keep && !keepWorker && workerOK {
		// The policy mode and capture CA mount are part of the worker pod's
		// contract: a pod created under another mode or without the capture CA
		// mount must be replaced; /workspace is the volume and survives.
		log.Printf("[runner] task %s: replacing worker pod %s (landlock=%q/%q capture_ca=%t/%t)", taskID, kt.workerPod, kt.workerLandlock, b.LandlockMode(), kt.workerCapture, captureOn)
	}
	if err := b.setupTask(ctx, kt, sh, keep && proxyOK, keepWorker, scopeDomains, scopeCIDRs, denyRules); err != nil {
		// Leave nothing half-built behind, even when ctx was cancelled.
		cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Minute)
		defer cancel()
		if _, cerr := b.cleanupTask(cctx, kt.hash); cerr != nil {
			log.Printf("[runner] cleanup after failed setup of task %s: %v", taskID, cerr)
			// Report both, but do not let a policy refusal hide the outage: the
			// refusal only becomes a command result (exit 126) when the setup
			// failed for that reason alone, so the cleanup error is the one that
			// keeps its identity for the runner-availability classification.
			err = fmt.Errorf("worker setup failed: %v; cleanup failed: %w", err, cerr)
		}
		b.setTask(taskID, nil)
		return nil, err
	}
	kt.verified = true
	kt.selinuxStale = false
	kt.workerLandlock = b.LandlockMode()
	if !keepWorker {
		kt.workerCapture = b.cfg.CaptureUpstream != ""
	}
	b.setTask(taskID, kt)
	return kt, nil
}

func (b *KubernetesBackend) setupTask(ctx context.Context, kt *kubeTask, sh string, keepProxy, keepWorker bool, scopeDomains, scopeCIDRs []string, denyRules []DenyRule) error {
	b.prepareDirs(kt.taskID)
	name := func(prefix string) string { return prefix + kt.hash }

	// Policies first: a pod must never run before its isolation exists.
	if err := b.applyPolicy(ctx, b.workerPolicyObj(name("artex-w-"), kt)); err != nil {
		return fmt.Errorf("worker network policy: %w", err)
	}
	if err := b.applyPolicy(ctx, b.proxyPolicyObj(name("artex-p-"), kt, scopeCIDRs)); err != nil {
		return fmt.Errorf("proxy network policy: %w", err)
	}

	if kt.proxyIP == "" {
		svcName := name("artex-p-")
		err := b.create(ctx, "services", b.proxyServiceObj(svcName, kt), nil)
		if err != nil && !isKubeStatus(err, http.StatusConflict) {
			return fmt.Errorf("proxy service: %w", err)
		}
		var svc struct {
			Metadata kubeObjectMeta `json:"metadata"`
			Spec     struct {
				ClusterIP string `json:"clusterIP"`
			} `json:"spec"`
		}
		if err := b.do(ctx, http.MethodGet, b.nsPath("services")+"/"+url.PathEscape(svcName), nil, &svc); err != nil {
			return fmt.Errorf("proxy service: %w", err)
		}
		if !owned(svc.Metadata, kt.hash) {
			return fmt.Errorf("existing service %s has untrusted labels (refusing to route worker through it)", svcName)
		}
		if ip := net.ParseIP(svc.Spec.ClusterIP); ip == nil {
			return fmt.Errorf("proxy service %s has no ClusterIP", svcName)
		}
		kt.proxyIP = svc.Spec.ClusterIP
		kt.proxyCreated = svc.Metadata.createdNano()
	}

	// Every task pod except the kept ones goes first (found by label, deleted
	// by UID), so the Service and the policies only ever match current pods.
	var pods struct {
		Items []kubePod `json:"items"`
	}
	if err := b.do(ctx, http.MethodGet, b.nsPath("pods")+taskSelector(kt.hash), nil, &pods); err != nil {
		return err
	}
	for _, p := range pods.Items {
		m := p.Metadata
		if !(keepProxy && m.Name == kt.proxyPod) && !(keepWorker && m.Name == kt.workerPod) {
			if _, err := b.deletePodAndWait(ctx, m.Name, m.UID); err != nil {
				return err
			}
		}
	}
	var created kubePod
	if !keepProxy {
		kt.scopeHash = sh
		n := kubePodName("artex-p-", kt.hash, kt.proxyPod)
		obj, err := b.proxyPodObj(n, kt, scopeDomains, scopeCIDRs, denyRules)
		if err != nil {
			return err
		}
		if err := b.create(ctx, "pods", obj, &created); err != nil {
			return fmt.Errorf("create proxy pod: %w", err)
		}
		kt.proxyPod, kt.proxyUID = n, created.Metadata.UID
	}
	if !keepWorker {
		n := kubePodName("artex-w-", kt.hash, kt.workerPod)
		if err := b.create(ctx, "pods", b.workerPodObj(n, kt), &created); err != nil {
			return fmt.Errorf("create worker pod: %w", err)
		}
		kt.workerPod, kt.workerUID = n, created.Metadata.UID
	}
	if err := b.waitPodReady(ctx, kt.proxyPod); err != nil {
		return err
	}
	if err := b.waitPodReady(ctx, kt.workerPod); err != nil {
		return err
	}
	return b.waitNetworkReady(ctx, kt)
}

// waitNetworkReady blocks until the task's NetworkPolicies are in effect for its
// current pods. A pod becomes Ready before the CNI has programmed policy for its
// new IP (seconds on k3s/kube-router), and until then the worker cannot reach its
// proxy and the proxy cannot reach DNS, while the denies may not hold yet. So
// probe both allowed paths, then prove the worker reaches neither the API server
// nor a public address directly, and the proxy cannot reach the API server
// (a never-reachable range). A deny probe passes only when every connection
// timed out or was refused or unroutable; it prints a token per outcome, and an
// error (no timeout binary, failed fork, ...) fails setup. The worker probes are
// trustworthy in a fresh worker (new task, dead worker, scope change); in an
// adopted one they only re-check. The proxy probe is out of the worker's reach.
func (b *KubernetesBackend) waitNetworkReady(ctx context.Context, kt *kubeTask) error {
	ctx, cancel := context.WithTimeout(ctx, b.cfg.PodReadyTimeout)
	defer cancel()
	wrap := []string{"/usr/local/bin/artex-exec-wrap", landlockExecFlag(b.LandlockMode()), "8000", "--", "bash", "-c"}
	workerProbe := append(slices.Clone(wrap), fmt.Sprintf("exec 3<>/dev/tcp/%s/%d", kt.proxyIP, DefaultProxyPort))
	proxyProbe := []string{"getent", "hosts", "kubernetes.default.svc"}
	deny := func(targets string) string {
		return `[ -n "$KUBERNETES_SERVICE_HOST" ] || { echo artex-probe:noenv; exit; }
for t in "$KUBERNETES_SERVICE_HOST/$KUBERNETES_SERVICE_PORT" ` + targets + `; do e=$(timeout 2 bash -c "exec 3<>/dev/tcp/$t" 2>&1); case $?:$e in
124:*|1:*"Connection refused"*|1:*"No route to host"*|1:*"Network is unreachable"*) ;; 0:*) echo artex-probe:open; exit;; *) echo artex-probe:error; exit;;
esac; done; echo ` + kubeProbeBlocked
	}
	for _, p := range []struct {
		pod, container string
		argv           []string
		what           string
	}{
		{kt.workerPod, kubeWorkerName, workerProbe, "worker to proxy"},
		{kt.proxyPod, kubeProxyName, proxyProbe, "proxy to cluster DNS"},
		{kt.workerPod, kubeWorkerName, append(slices.Clone(wrap), deny(kubeProbePublicAddr)), "worker egress deny"},
		{kt.proxyPod, kubeProxyName, []string{"bash", "-c", deny("")}, "proxy deny of the API server"},
	} {
		isDeny := strings.Contains(p.what, "deny")
		isWorkerProbe := len(p.argv) > 0 && p.argv[0] == "/usr/local/bin/artex-exec-wrap"
		for {
			pctx, pcancel := context.WithTimeout(ctx, 10*time.Second)
			out, serr, _, code, err := b.containerExec(pctx, p.pod, p.container, p.argv, 4096)
			pcancel()
			out = strings.TrimSpace(out)
			if err == nil && code == 0 && (!isDeny || out == kubeProbeBlocked) {
				break
			}
			// A wrapper that refuses to start never becomes ready: report the
			// real cause now instead of calling it a network-policy failure
			// after the full readiness timeout.
			if isWorkerProbe && code != 0 {
				if ferr := wrapperStartFailure(code, serr); ferr != nil {
					log.Printf("[runner] task %s probe %s: exit %d: %v", kt.taskID, p.what, code, ferr)
					return ferr
				}
			}
			last := fmt.Sprintf("task %s probe %s: exit %d err %v out %.64q stderr %.256q", kt.taskID, p.what, code, err, out, serr)
			if isDeny && err == nil && out != "artex-probe:open" {
				log.Printf("[runner] %s", last)
				return fmt.Errorf("network probe %s failed (see runner log)", p.what) // details stay out of the panel
			}
			select {
			case <-ctx.Done():
				log.Printf("[runner] %s", last)
				return fmt.Errorf("network path %s not in effect after %s (network policy not applied?)", p.what, b.cfg.PodReadyTimeout)
			case <-time.After(500 * time.Millisecond):
			}
		}
	}
	return nil
}

// wrapperStartFailure classifies a probe result for a worker probe that can
// never become ready: the wrapper refused to run the command (required mode on a
// host that cannot enforce the policy) or the image cannot run it at all. It
// returns nil for a transient failure, which the caller keeps retrying.
//
// Only the worker probe's stderr is inspected, and only for the wrapper's own
// diagnostics: on a host that cannot enforce the policy every degraded command
// mentions artex-exec-wrap, and an unrelated later failure must not be blamed on
// an incompatible image.
func wrapperStartFailure(code int, stderr string) error {
	if code != 1 && code != 2 && code != 126 && code != 127 {
		return nil
	}
	line := strings.TrimSpace(stderr)
	if i := strings.IndexByte(line, '\n'); i >= 0 {
		line = line[:i]
	}
	hasWrapper := strings.Contains(stderr, "artex-exec-wrap")
	switch {
	case (code == 126 || code == 1) && hasWrapper && strings.Contains(stderr, landlock.RefusedNotice):
		return fmt.Errorf("%w: %s", ErrWorkerPolicy, line)
	case (code == 126 || code == 1) && hasWrapper && strings.Contains(stderr, "cannot enforce the filesystem policy"):
		return fmt.Errorf("%w: %s", ErrWorkerPolicy, line)
	case code == 2 && strings.Contains(stderr, "usage: artex-exec-wrap"):
		return fmt.Errorf("the worker image's artex-exec-wrap does not accept the policy flag (%s); rebuild artex-worker from this release", line)
	case code == 127 && hasWrapper && !strings.Contains(stderr, "resource temporarily unavailable") &&
		(strings.Contains(stderr, "no such file") || strings.Contains(stderr, "not found")):
		// "resource temporarily unavailable" is a transient fork failure, not a
		// missing binary: it stays retryable.
		return fmt.Errorf("the worker image has no artex-exec-wrap (%s); rebuild artex-worker from this release", line)
	case code == 127 && missingTaskShell(stderr):
		return fmt.Errorf("the worker image cannot run the task shell (%s); rebuild artex-worker from this release", line)
	}
	return nil
}

// missingTaskShell reports the container runtime's diagnostics for a probe shell
// that is not in the image at all.
func missingTaskShell(stderr string) bool {
	for _, name := range []string{"bash", "timeout"} {
		if strings.Contains(stderr, name+": not found") ||
			strings.Contains(stderr, name+": command not found") ||
			strings.Contains(stderr, "exec: \""+name+"\": executable file not found") ||
			strings.Contains(stderr, "exec: \""+name+"\": stat ") {
			return true
		}
	}
	return false
}

// kubeExecArgv builds the exec argv. Kubernetes exec has no working-directory or
// environment options, so env(1) applies both before handing off to
// artex-exec-wrap. It starts from an empty environment (-i): kubelet injects
// KUBERNETES_SERVICE_* into every container whatever enableServiceLinks says, and
// the command must see exactly what DockerBackend gives it: the request's
// variables plus the worker base env. The policy mode is a command-line flag
// because env -i discards the pod environment. The base env comes last so it wins
// even if a reserved name ever got past ValidateEnv. Env names are validated by
// ValidateEnv (no '='), workdir by ValidateExecRequest (inside /workspace), and
// nothing passes through a shell.
func kubeExecArgv(req ExecRequest, proxyIP, landlockMode string) []string {
	envList := make([]string, 0, len(req.Env))
	for k, v := range req.Env {
		envList = append(envList, k+"="+v)
	}
	sort.Strings(envList)
	workdir := req.Workdir
	if workdir == "" {
		workdir = "/workspace"
	}
	out := append([]string{"/usr/bin/env", "-i", "-C", workdir}, envList...)
	callToken := ""
	if req.Capture != nil {
		callToken = req.Capture.CallToken
	}
	for _, kv := range workerBaseEnvWithCallToken(proxyIP, callToken) {
		out = append(out, kv[0]+"="+kv[1])
	}
	out = append(out, "/usr/local/bin/artex-exec-wrap", landlockExecFlag(landlockMode))
	out = append(out, pathGrantArgs(req.PathGrants)...)
	if req.ExecID != "" {
		out = append(out, "--exec-id="+req.ExecID)
	}
	out = append(out, strconv.Itoa(req.TimeoutMS), "--")
	return append(out, req.Argv...)
}

// Exec runs req.Argv inside the task's worker pod through artex-exec-wrap.
func (b *KubernetesBackend) Exec(ctx context.Context, taskID string, req ExecRequest) (ExecResponse, error) {
	if err := kubeTaskID(taskID); err != nil {
		return ExecResponse{}, err
	}
	if err := ValidateExecRequest(&req); err != nil {
		return ExecResponse{}, err
	}
	req.ScopeCIDRs = b.scopeForCluster(req.ScopeCIDRs)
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
	start := time.Now()
	kt, err := b.ensureTaskCapture(ctx, taskID, req.ScopeDomains, req.ScopeCIDRs, req.DenyRules, state)
	if err != nil {
		if errors.Is(err, ErrWorkerPolicy) {
			// The wrapper refused to start the command because the node cannot
			// enforce the policy in required mode. That is the same contract as
			// the Docker backend's exit 126: a failed command the agent can act
			// on, not a runner outage that pauses the task.
			return ExecResponse{ExitCode: 126, Stderr: err.Error(), DurationMS: time.Since(start).Milliseconds()}, nil
		}
		return ExecResponse{}, err
	}
	req.Env = captureExecEnv(req.Env, capture, chained, kt.workerCapture, "", "")
	if !chained {
		req.Capture = nil
	}
	timeout := time.Duration(req.TimeoutMS) * time.Millisecond
	execCtx, cancel := context.WithTimeout(ctx, timeout+12*time.Second)
	defer cancel()
	execStart := time.Now()
	stdout, stderr, truncated, code, err := b.podExec(execCtx, kt.workerPod, kubeExecArgv(req, kt.proxyIP, b.LandlockMode()), MaxOutputBytes)
	if err != nil {
		// The command may still run (cancelled, stream broken, read limit hit).
		return ExecResponse{}, errors.Join(err, b.killWorker(context.WithoutCancel(ctx), taskID, kt.workerUID))
	}
	// Same rule as DockerBackend: artex-exec-wrap exits 124 when it enforces
	// timeout_ms, but the command can exit 124 itself. Only the wrapper's timeout
	// takes timeout_ms or longer. Its process-group kill misses setsid and
	// double-fork descendants, so kill every worker-uid process (or the pod).
	timedOut := code == 124 && time.Since(execStart) >= timeout
	if timedOut {
		if err := b.killWorker(context.WithoutCancel(ctx), taskID, kt.workerUID); err != nil {
			return ExecResponse{}, err
		}
	}
	return ApplyLandlockHint(ExecResponse{
		ExitCode:      code,
		Stdout:        stdout,
		Stderr:        stderr,
		Truncated:     truncated,
		TimedOut:      timedOut,
		DurationMS:    time.Since(start).Milliseconds(),
		ProxyHosts:    []string{kt.proxyIP},
		ProxyRevision: kt.proxyCreated,
	}, b.LandlockMode()), nil
}

// CancelExec stops only the single command matching execID inside the task's
// existing worker pod without calling --kill-uid or deleting the pod.
func (b *KubernetesBackend) CancelExec(ctx context.Context, taskID, execID string) error {
	if err := kubeTaskID(taskID); err != nil {
		return err
	}
	if err := ValidateExecID(execID); err != nil {
		return err
	}
	kt := b.getTask(taskID)
	if kt == nil || kt.workerPod == "" {
		return fmt.Errorf("%w: task %s", ErrNotFound, taskID)
	}
	kctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	_, stderr, _, code, err := b.podExec(kctx, kt.workerPod, []string{"/usr/local/bin/artex-exec-wrap", "--kill-exec", execID}, 4096)
	if err != nil {
		return err
	}
	if code != 0 {
		return fmt.Errorf("kill-exec exited %d: %s", code, strings.TrimSpace(stderr))
	}
	return nil
}

// Kill terminates every worker-uid process in the task's worker pod (PID 1 excluded)
// with artex-exec-wrap --kill-uid. If that fails, the worker pod is deleted so no
// process survives; /workspace stays on the volume for the next exec.
func (b *KubernetesBackend) Kill(ctx context.Context, taskID string) error {
	if err := kubeTaskID(taskID); err != nil {
		return err
	}
	return b.killWorker(ctx, taskID, "")
}

// killWorker kills the task's current worker under the task lock. A non-empty
// uid limits it to that exact pod: when the worker was replaced meanwhile (an
// exec cancelled while another exec recreated the pod), it does nothing.
func (b *KubernetesBackend) killWorker(ctx context.Context, taskID, uid string) error {
	unlock, _ := b.lockTask(taskID)
	defer unlock()
	kt := b.getTask(taskID)
	if kt == nil || kt.workerPod == "" {
		if uid != "" {
			return nil
		}
		return fmt.Errorf("%w: task %s", ErrNotFound, taskID)
	}
	if uid != "" && kt.workerUID != uid {
		return nil
	}
	kctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	_, _, _, code, err := b.podExec(kctx, kt.workerPod, []string{"/usr/local/bin/artex-exec-wrap", "--kill-uid", strconv.Itoa(WorkerUID)}, 4096)
	if err == nil && code == 0 {
		return nil
	}
	log.Printf("[runner] kill-uid for task %s failed (code=%d err=%v); deleting worker pod", taskID, code, err)
	dctx, dcancel := context.WithTimeout(context.WithoutCancel(ctx), 90*time.Second)
	defer dcancel()
	if _, derr := b.deletePodAndWait(dctx, kt.workerPod, kt.workerUID); derr != nil && !isKubeStatus(derr, http.StatusConflict) {
		return derr
	}
	cp := *kt
	cp.workerPod, cp.workerUID = "", ""
	b.setTask(taskID, &cp)
	return nil
}

// Delete removes the task's pods, proxy service and network policies, keeping the
// workspace directory on the volume. Objects are found by label, so a task this
// process does not track (failed setup, lost state) is still cleaned up. Policies
// go only after the pods are gone; on failure everything else stays for a retry.
func (b *KubernetesBackend) Delete(ctx context.Context, taskID string) error {
	return b.deleteTask(ctx, taskID, "")
}

func (b *KubernetesBackend) deleteTask(ctx context.Context, taskID, generation string) error {
	if err := kubeTaskID(taskID); err != nil {
		return err
	}
	unlock, _ := b.lockTask(taskID)
	defer unlock()
	tracked := b.getTask(taskID)
	// Label-based cleanup would otherwise include a replacement's objects.
	if generation != "" && (tracked == nil || tracked.generation != generation) {
		return ErrNotFound
	}
	found, err := b.cleanupTask(ctx, kubeTaskHash(taskID))
	if err != nil {
		return err
	}
	// The capture CA is a public certificate; nothing else lives there.
	_ = os.RemoveAll(b.localCaptureDir(taskID))
	b.setTask(taskID, nil)
	b.mu.Lock()
	b.locks[taskID].deletes++ // this call holds a reference: the entry exists
	b.mu.Unlock()
	if !found && tracked == nil {
		return fmt.Errorf("%w: task %s", ErrNotFound, taskID)
	}
	return nil
}
