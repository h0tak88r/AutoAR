package sandbox

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/Autumn-27/artex/landlock"
)

// Pinned environment variables, defaults, limits, and labels from CONTRACT.md.
const (
	ModeRequired = "required"
	ModeOff      = "off"

	// EnvDockerMemoryObserve enables the read-only configured-memory health
	// snapshot on the Docker backend. Default false.
	EnvDockerMemoryObserve = "ARTEX_DOCKER_MEMORY_OBSERVE"

	EnvSandboxMode   = "ARTEX_SANDBOX"
	EnvRunnerURL     = "ARTEX_RUNNER_URL"
	EnvRunnerToken   = "ARTEX_RUNNER_TOKEN"
	EnvWorkerImage   = "ARTEX_WORKER_IMAGE"
	EnvProxyImage    = "ARTEX_EGRESS_PROXY_IMAGE"
	EnvWorkspaceRoot = "ARTEX_WORKSPACE_ROOT"
	EnvAuditRoot     = "ARTEX_AUDIT_ROOT"
	EnvKeysRoot      = "ARTEX_KEYS_ROOT"
	EnvTaskNetPrefix = "ARTEX_TASK_NET_PREFIX"
	EnvEgressNet     = "ARTEX_EGRESS_NET"
	EnvRunnerBackend = "ARTEX_RUNNER_BACKEND"
	// EnvLandlockMode selects the worker filesystem policy: "enforce" (default,
	// degrades with a warning where the kernel or runtime cannot enforce it),
	// "required" (fails such an exec closed) or "off". See docs/SANDBOX.md.
	EnvLandlockMode = "ARTEX_LANDLOCK"
	// EnvAllowUnisolatedPodmanBridge explicitly opts in to creating or reusing
	// Podman task bridges without Docker Engine 28+ isolated gateway options.
	EnvAllowUnisolatedPodmanBridge = "ARTEX_ALLOW_UNISOLATED_PODMAN_BRIDGE"

	// Worker memory limits, in MiB.
	EnvWorkerMemoryMiB      = "ARTEX_WORKER_MEMORY_MIB"
	EnvWorkerHeavyMemoryMiB = "ARTEX_WORKER_HEAVY_MEMORY_MIB"
	DefaultWorkerMemoryMiB  = 2048
	MinWorkerMemoryMiB      = 512
	MaxWorkerMemoryMiB      = 32768

	BackendDocker     = "docker"
	BackendKubernetes = "kubernetes"

	DefaultRunnerURL     = "http://artex-runner:8789"
	DefaultRunnerAddr    = ":8789"
	DefaultWorkerImage   = "artex-worker:local"
	DefaultProxyImage    = "artex-egress-proxy:local"
	DefaultWorkspaceRoot = "/app/data/tasks"
	DefaultAuditRoot     = "/app/data/egress-audit"
	DefaultKeysRoot      = "/app/keys"
	DefaultTaskNetPrefix = "artex-task-"
	DefaultEgressNet     = "egress-net"

	DefaultProxyPort = 3128
	DefaultSocksPort = 1080

	// Traffic capture through the egress proxy (docs/SANDBOX.md). The runner
	// chains a task's egress proxy to the recording proxy at
	// EnvCaptureUpstream (host:port on the capture network) while capture is
	// on. The capture network (EnvCaptureNet) is internal and holds only the
	// panel and the chained task proxies: the panel is not on the egress
	// network, where every task proxy and any container an operator attaches
	// could reach its ports.
	EnvCaptureUpstream = "ARTEX_CAPTURE_UPSTREAM"
	EnvCaptureNet      = "ARTEX_CAPTURE_NET"
	DefaultCaptureNet  = "capture-net"
	// EnvCaptureToken carries the recording proxy's capture token to a
	// chained egress proxy (ExecCapture.Token).
	EnvCaptureToken = "ARTEX_CAPTURE_TOKEN"
	// DefaultCaptureDirectPort is the egress proxy's direct leg: the recording
	// proxy sends a chained connection back here, and it is checked, pinned
	// and dialled like any other connection of the proxy.
	DefaultCaptureDirectPort = 3129
	// CaptureMarkerUser is the Proxy-Authorization user the egress proxy sends
	// to the recording proxy; the password is "<direct leg port>:<token>[:<task id>[:<call token>]]".
	CaptureMarkerUser = "artex-capture"
	// HostOverrideUser is the Proxy-Authorization user the recording proxy sends
	// to the direct leg with a plain-HTTP request whose Host is not the host of
	// its URL (traffic.HostOverrideUser). The password is that Host.
	HostOverrideUser = "artex-host"
	// CallTokenUser is the Proxy-Authorization user injected into per-exec
	// worker HTTP(S)_PROXY URLs so the egress proxy can forward a per-Bash-call
	// attribution token to the recording proxy.
	CallTokenUser = "artex-call"
	// WorkerCaptureDir holds the recording proxy CA in the worker (read-only).
	WorkerCaptureDir = "/etc/artex-capture"
	// MaxCaptureCAPEMBytes bounds ExecCapture.CACertPEM.
	MaxCaptureCAPEMBytes = 16 << 10
	// MaxCaptureTokenBytes bounds ExecCapture.Token.
	MaxCaptureTokenBytes = 128

	// Panel-to-egress-proxy raw-TCP CONNECT channel (docs/SANDBOX.md).
	// Panel-executed target dialers open authenticated raw TCP CONNECT tunnels
	// through artex-egress-<id> on DefaultPanelDialPort instead of dialling
	// target hosts directly from the panel network namespace.
	EnvPanelDialPort        = "ARTEX_PANEL_DIAL_PORT"
	EnvPanelDialToken       = "ARTEX_PANEL_DIAL_TOKEN"
	DefaultPanelDialPort    = 3130
	PanelDialUser           = "panel"
	PanelDialToolHeader     = "X-Artex-Tool"
	PanelDialPinnedIPHeader = "X-Artex-Pinned-IP"
	PanelDialAuthErrHeader  = "X-Artex-Auth-Error"
	MinPanelDialTokenLen    = 32
	MaxPanelDialTokenLen    = 128

	DefaultTimeoutMS = 600000
	MaxTimeoutMS     = 3600000
	MaxOutputBytes   = 1 << 20 // 1 MiB per stream
	MaxEnvValueBytes = 8192
	// MaxDenyRules bounds the block rules a panel run may hand the runner; the
	// list is serialized into the proxy environment.
	MaxDenyRules        = 4096
	MaxDenyPatternBytes = 512
	// MaxDenyKindBytes bounds a rule kind. A kind is one of the fixed names the
	// policy understands, so anything long is malformed input.
	MaxDenyKindBytes = 32
	// MaxDenyEnvBytes bounds the whole ARTEX_DENY_RULES environment entry,
	// including the variable name. Linux rejects an entry above MAX_ARG_STRLEN
	// (128 KiB) with E2BIG, which would keep the proxy from starting.
	MaxDenyEnvBytes = 120 << 10

	LabelTask      = "artex.task"
	LabelComponent = "artex.component"
	LabelManagedBy = "artex.managed_by"
	// LabelLandlock records the filesystem policy mode a worker was created
	// with, so a runner started with a different mode replaces the worker (and
	// the interactive sessions it holds) instead of reusing a weaker one.
	LabelLandlock = "artex.landlock"
	// LabelWorkerMemoryProfile records the task-selected worker memory profile
	// so recovery and reuse verify the same contract.
	LabelWorkerMemoryProfile = "artex.worker_memory_profile"

	ComponentWorker = "worker"
	ComponentProxy  = "egress-proxy"
	ManagedByRunner = "artex-runner"

	WorkerUID = 10001
	WorkerGID = 10001

	// WorkerSkillsDir is the panel image's default skill dir, the path the
	// Skill tool names to the agent.
	WorkerSkillsDir = "/app/skills"

	// WorkerPycachePrefix is prebuilt by Dockerfile.worker on the read-only rootfs.
	WorkerPycachePrefix = "/usr/local/lib/artex-pycache"

	// WorkerExtraBindRoot is the dedicated, root-owned, read-only container
	// prefix under which operator-configured extra bind mounts may land. Keeping
	// extra binds strictly outside /workspace prevents unprivileged workers and
	// MCP containers (which can write to /workspace) from planting symlinks on
	// mount targets across worker restarts or concurrent container launches.
	WorkerExtraBindRoot = "/mnt/extra"
)

// ProxyName is the Docker container name of a task's egress proxy. The worker
// reaches it by that name through HTTP_PROXY and ALL_PROXY.
func ProxyName(taskID string) string { return "artex-egress-" + taskID }

// Typed client / runner errors.
var (
	ErrRunnerUnavailable = errors.New("sandbox runner unavailable")
	ErrUnauthorized      = errors.New("sandbox runner unauthorized")
	ErrBadRequest        = errors.New("sandbox runner invalid request")
	ErrNotFound          = errors.New("sandbox task not found")
	ErrDockerUnavailable = errors.New("sandbox runner cannot reach docker")
	// ErrRunnerCanceled marks a runner call that ended because its own context
	// ended: the run deadline expired or the task was canceled. The runner may
	// be healthy, so IsUnavailable is false for it (#1295); the caller sees the
	// context error too, through errors.Is(err, context.DeadlineExceeded) or
	// context.Canceled.
	ErrRunnerCanceled = errors.New("sandbox runner request canceled")
	// ErrWorkerReplaced marks a command that ended because the worker container
	// of its task was removed under it: another command of the task timed out or
	// was canceled, and that removes the worker with everything running in it.
	// The runner is healthy and the next command gets a new worker, so
	// IsUnavailable is false for it: the caller sees a failed command, and the
	// task is not paused as for a runner outage.
	ErrWorkerReplaced = errors.New("sandbox worker was replaced while the command ran")
	// ErrWorkerPolicy marks a worker command that cannot start under the
	// configured policy (required mode on a host that cannot enforce it). The
	// Docker backend reports the same situation as an ordinary exit-126 result,
	// so the Kubernetes backend surfaces it the same way instead of as a runner
	// outage.
	ErrWorkerPolicy = errors.New("sandbox worker cannot enforce the filesystem policy")
	// ErrMissingSandboxContext marks a call that never reached the runner: the
	// context carries no task sandbox run info (e.g. a standalone chat agent,
	// #805). It is deliberately not runner-unavailable: the runner may be
	// healthy, and IsUnavailable must not send operators debugging it.
	ErrMissingSandboxContext = errors.New("missing sandbox execution context")
)

// PathGrant is one operator-approved extra directory for a task's worker
// filesystem policy. The runner forwards it to artex-exec-wrap, which merges it
// into landlock.WorkerPolicy(); it can only add the rights it names.
type PathGrant struct {
	Path   string `json:"path"`
	Access string `json:"access"` // read | write
}

// Path grant access modes.
const (
	PathGrantRead  = "read"
	PathGrantWrite = "write"
)

// MaxPathGrants bounds one exec request.
const MaxPathGrants = 16

// LandlockRule converts a validated grant into a Landlock rule. It re-validates
// so a caller that skipped ValidateExecRequest cannot smuggle a refused path.
func (g PathGrant) LandlockRule() (landlock.Rule, error) {
	clean, err := landlock.ValidateGrantPath(g.Path)
	if err != nil {
		return landlock.Rule{}, err
	}
	switch g.Access {
	case PathGrantRead:
		return landlock.Rule{Path: clean, Access: landlock.Read}, nil
	case PathGrantWrite:
		return landlock.Rule{Path: clean, Access: landlock.Write}, nil
	}
	return landlock.Rule{}, fmt.Errorf("invalid path grant access %q (want read or write)", g.Access)
}

// WorkerMemoryProfile selects the memory limit for a task's worker container.
type WorkerMemoryProfile string

const (
	WorkerMemoryProfileStandard WorkerMemoryProfile = "standard"
	WorkerMemoryProfileHeavy    WorkerMemoryProfile = "heavy"
)

// NormalizeWorkerMemoryProfile validates a profile name; empty means standard.
func NormalizeWorkerMemoryProfile(raw string) (WorkerMemoryProfile, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", string(WorkerMemoryProfileStandard):
		return WorkerMemoryProfileStandard, nil
	case string(WorkerMemoryProfileHeavy):
		return WorkerMemoryProfileHeavy, nil
	default:
		return "", fmt.Errorf("%w: invalid worker memory profile %q (want standard or heavy)", ErrBadRequest, raw)
	}
}

// WireWorkerMemoryProfile omits the default profile on the wire so old runners
// remain compatible when standard tasks execute.
func WireWorkerMemoryProfile(p WorkerMemoryProfile) WorkerMemoryProfile {
	if p == WorkerMemoryProfileStandard {
		return ""
	}
	return p
}

// ExecRequest is the request body for POST /v1/tasks/{id}/exec.
type ExecRequest struct {
	Argv []string `json:"argv"`
	// ExecID optionally identifies this exec call so CancelExec can stop only
	// this command's process tree inside the shared worker container/pod.
	ExecID string `json:"exec_id,omitempty"`
	// PathGrants are the operator-approved extra directories for this task. They
	// come from the panel, never from the agent's command or environment.
	PathGrants   []PathGrant       `json:"path_grants,omitempty"`
	Workdir      string            `json:"workdir,omitempty"`
	TimeoutMS    int               `json:"timeout_ms,omitempty"`
	Env          map[string]string `json:"env,omitempty"`
	ScopeDomains []string          `json:"scope_domains,omitempty"`
	ScopeCIDRs   []string          `json:"scope_cidrs,omitempty"`
	DenyRules    []DenyRule        `json:"deny_rules,omitempty"`
	// Capture is set while traffic capture is on. A runner configured with a
	// capture upstream then records the task's proxied HTTP(S) traffic and the
	// worker trusts the recording CA; otherwise it only drops the panel's CA
	// variables, whose paths do not exist in the worker.
	Capture *ExecCapture `json:"capture,omitempty"`
	// Tunnels replaces the tunnels of the task once the command has ended, an empty
	// list removes them. Without it, or when the call fails, they stay as they are.
	Tunnels *[]Tunnel `json:"tunnels,omitempty"`
	// WorkerMemoryProfile selects the task's worker memory profile; empty means
	// standard. Heavy is only accepted when configured on the runner.
	WorkerMemoryProfile WorkerMemoryProfile `json:"worker_memory_profile,omitempty"`

	// droppedScope holds the scope entries ValidateExecRequest dropped as
	// invalid, for the runner's log.
	droppedScope []string
}

// ExecCapture is the traffic capture state of an exec request.
type ExecCapture struct {
	// CACertPEM is the recording proxy's CA certificate (PEM, certificates
	// only; ValidateExecRequest refuses anything else).
	CACertPEM string `json:"ca_cert_pem"`
	// Token is the recording proxy's capture token. The task's egress proxy
	// presents it in its capture marker; the recording proxy opens the
	// capture chain for no other client.
	Token string `json:"token"`
	// CallToken optionally attributes this exec's HTTP(S) traffic to one active
	// Bash call at the recording proxy (16 to 64 lowercase hex characters).
	CallToken string `json:"call_token,omitempty"`
}

// ExecResponse is the response body for POST /v1/tasks/{id}/exec.
type ExecResponse struct {
	ExitCode   int    `json:"exit_code"`
	Stdout     string `json:"stdout"`
	Stderr     string `json:"stderr"`
	Truncated  bool   `json:"truncated"`
	TimedOut   bool   `json:"timed_out"`
	DurationMS int64  `json:"duration_ms"`
	// ProxyHosts are the name and address the task's egress proxy answers on
	// inside the task network: platform infrastructure, never a target.
	ProxyHosts []string `json:"proxy_hosts,omitempty"`
	// ProxyRevision orders ProxyHosts across responses: the proxy's start time
	// in Unix nanoseconds (Docker container start, Kubernetes Service creation),
	// which grows whenever its address can change. 0 (an older runner) means
	// unknown.
	ProxyRevision int64 `json:"proxy_revision,omitempty"`
	// TunnelsRouted confirms that the egress proxy uses the Tunnels of the request.
	// An older runner and the Kubernetes backend do not set it.
	TunnelsRouted bool `json:"tunnels_routed,omitempty"`
}

// KillResponse is the response body for POST /v1/tasks/{id}/kill.
type KillResponse struct {
	Killed bool `json:"killed"`
}

// CancelExecResponse is the response body for POST /v1/tasks/{id}/exec/{exec_id}/cancel.
type CancelExecResponse struct {
	Canceled bool `json:"canceled"`
}

// DeleteResponse is the response body for DELETE /v1/tasks/{id}.
type DeleteResponse struct {
	Deleted bool `json:"deleted"`
}

// EgressDialRequest is the request body for POST /v1/tasks/{id}/egress-dial.
// It reconciles the task's egress proxy with the latest scope, deny rules, and
// capture state so panel-executed target tools traverse the exact same
// per-task egress proxy as worker commands.
type EgressDialRequest struct {
	ScopeDomains []string     `json:"scope_domains,omitempty"`
	ScopeCIDRs   []string     `json:"scope_cidrs,omitempty"`
	DenyRules    []DenyRule   `json:"deny_rules,omitempty"`
	Capture      *ExecCapture `json:"capture,omitempty"`
}

// EgressDialResponse is the response body for POST /v1/tasks/{id}/egress-dial.
// Addr is the host:port of the task's egress proxy panel-dial listener
// reachable from the panel, and Token is the per-task secret required in
// Proxy-Authorization: Basic base64("panel:<token>").
type EgressDialResponse struct {
	Addr  string `json:"addr"`
	Token string `json:"token"`
}

// EgressDialRunner is an optional Backend extension implemented by backends
// that support panel-to-egress-proxy raw TCP CONNECT tunnels.
type EgressDialRunner interface {
	EnsureEgressDial(ctx context.Context, taskID string, req EgressDialRequest) (EgressDialResponse, error)
}

// A worker keeps its opaque identity when a new runner adopts it. An entry
// with only residual resources still needs a unique conditional delete token,
// but it cannot prove that a replacement worker exists.
func workerGeneration(backend, id string) string {
	if id == "" {
		return rand.Text()
	}
	return "worker-" + sha256Hex(backend + ":" + id)[:32]
}

// IsWorkerGeneration reports whether the inventory identifies a concrete worker.
func IsWorkerGeneration(generation string) bool {
	return strings.HasPrefix(generation, "worker-")
}

// An older runner omits inventory_status. A healthy ping alone cannot
// confirm that all resources from a previous process have been recovered.
const (
	InventoryComplete   = "complete"
	InventoryIncomplete = "incomplete"
)

// WorkerMemoryProfilesHealth reports the runner's configured worker memory profiles.
type WorkerMemoryProfilesHealth struct {
	StandardMiB  int64 `json:"standard_mib"`
	HeavyMiB     int64 `json:"heavy_mib,omitempty"`
	HeavyEnabled bool  `json:"heavy_enabled"`
}

// HealthResponse is the response body for GET /v1/health.
type HealthResponse struct {
	// Memory is the optional read-only Docker memory observation. It is
	// omitted unless ARTEX_DOCKER_MEMORY_OBSERVE is enabled.
	Memory *DockerMemorySnapshot `json:"memory,omitempty"`
	// Configured mode only. An empty value means the backend did not report it.
	LandlockMode string `json:"landlock_mode"`

	OK      bool     `json:"ok"`
	Docker  bool     `json:"docker"`
	Workers int      `json:"workers"`
	TaskIDs []string `json:"task_ids,omitempty"`
	// Opaque identities for conditional idle cleanup.
	TaskGenerations map[string]string `json:"task_generations,omitempty"`
	InventoryStatus string            `json:"inventory_status,omitempty"`
	Version         string            `json:"version"`
	// LandlockABI is the ABI visible to this runner. A worker may run on
	// a different node or under a different runtime.
	LandlockABI int `json:"landlock_abi"`
	// LandlockPaths lists base grants including inherited policy rights.
	// Neither this table nor the ABI probe confirms per-worker enforcement.
	LandlockPaths []PolicyPath `json:"landlock_paths,omitempty"`
	// EgressUpstreamProxyConfigured reports whether ARTEX_EGRESS_UPSTREAM_PROXY
	// is configured on the runner without exposing the proxy URL or credentials.
	EgressUpstreamProxyConfigured bool `json:"egress_upstream_proxy_configured,omitempty"`
	// NeverCIDRs reports infrastructure hard-deny CIDRs known to this runner
	// (common hard-deny list plus backend cluster/bridge subnets and gateways)
	// so panel-side egress policies can enforce the same floor.
	NeverCIDRs []string `json:"never_cidrs,omitempty"`
	// NeverCIDRsUnavailable reports that this runner failed to discover
	// infrastructure hard-deny CIDRs (for example, Docker network listing
	// errored or timed out), distinguishing discovery failure from a
	// successful empty NeverCIDRs list.
	NeverCIDRsUnavailable bool `json:"never_cidrs_unavailable,omitempty"`
	// WorkerMemoryProfiles reports worker memory profiles when supported.
	WorkerMemoryProfiles *WorkerMemoryProfilesHealth `json:"worker_memory_profiles,omitempty"`
}

// PolicyPath is one row of the admin-visible filesystem manifest.
type PolicyPath struct {
	Path      string `json:"path"`
	Explicit  string `json:"explicit"`
	Effective string `json:"effective"`
}

// PanelConfig holds panel-side sandbox configuration parsed from env.
type PanelConfig struct {
	Mode        string
	RunnerURL   string
	RunnerToken string
}

// ModeFromEnv reads ARTEX_SANDBOX. Unset/empty defaults to "required".
func ModeFromEnv() (string, error) {
	raw := strings.ToLower(strings.TrimSpace(os.Getenv(EnvSandboxMode)))
	switch raw {
	case "", ModeRequired:
		return ModeRequired, nil
	case ModeOff:
		return ModeOff, nil
	default:
		return "", fmt.Errorf("invalid %s=%q (want %q or %q)", EnvSandboxMode, raw, ModeRequired, ModeOff)
	}
}

// CheckRunnerToken refuses a runner token that nothing expanded. A file that
// runs no command, such as a Compose .env, hands over $(openssl rand -hex 32)
// as written: those characters would be the token of every installation that
// copied the line. The error never holds the token.
func CheckRunnerToken(token string) error {
	if strings.Contains(token, "$(") || strings.Contains(token, "${") {
		return errors.New(EnvRunnerToken + " holds an unexpanded $( or ${: set it to what the command prints, not to the command")
	}
	return nil
}

// PanelConfigFromEnv parses panel sandbox env vars (ARTEX_SANDBOX, ARTEX_RUNNER_URL, ARTEX_RUNNER_TOKEN).
func PanelConfigFromEnv() (PanelConfig, error) {
	mode, err := ModeFromEnv()
	if err != nil {
		return PanelConfig{}, err
	}
	u := strings.TrimSpace(os.Getenv(EnvRunnerURL))
	if u == "" {
		u = DefaultRunnerURL
	}
	token := strings.TrimSpace(os.Getenv(EnvRunnerToken))
	if err := CheckRunnerToken(token); err != nil {
		return PanelConfig{}, err
	}
	return PanelConfig{
		Mode:        mode,
		RunnerURL:   strings.TrimRight(u, "/"),
		RunnerToken: token,
	}, nil
}

// IsUnavailable reports whether err indicates the sandbox runner or Docker cannot be reached.
func IsUnavailable(err error) bool {
	return errors.Is(err, ErrRunnerUnavailable) || errors.Is(err, ErrDockerUnavailable)
}
