package sandbox

import (
	"errors"
	"fmt"
	"os"
	"strings"
)

// Pinned environment variables, defaults, limits, and labels from CONTRACT.md.
const (
	ModeRequired = "required"
	ModeOff      = "off"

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

	// Docker worker memory limits, in MiB.
	EnvWorkerMemoryMiB     = "ARTEX_WORKER_MEMORY_MIB"
	DefaultWorkerMemoryMiB = 2048
	MinWorkerMemoryMiB     = 512
	MaxWorkerMemoryMiB     = 32768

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
	// to the recording proxy; the password is "<direct leg port>:<token>".
	CaptureMarkerUser = "artex-capture"
	// WorkerCaptureDir holds the recording proxy CA in the worker (read-only).
	WorkerCaptureDir = "/etc/artex-capture"
	// MaxCaptureCAPEMBytes bounds ExecCapture.CACertPEM.
	MaxCaptureCAPEMBytes = 16 << 10
	// MaxCaptureTokenBytes bounds ExecCapture.Token.
	MaxCaptureTokenBytes = 128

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

	ComponentWorker = "worker"
	ComponentProxy  = "egress-proxy"
	ManagedByRunner = "artex-runner"

	WorkerUID = 10001
	WorkerGID = 10001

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
	// ErrMissingSandboxContext marks a call that never reached the runner: the
	// context carries no task sandbox run info (e.g. a standalone chat agent,
	// #805). It is deliberately not runner-unavailable: the runner may be
	// healthy, and IsUnavailable must not send operators debugging it.
	ErrMissingSandboxContext = errors.New("missing sandbox execution context")
)

// ExecRequest is the request body for POST /v1/tasks/{id}/exec.
type ExecRequest struct {
	Argv         []string          `json:"argv"`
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
}

// KillResponse is the response body for POST /v1/tasks/{id}/kill.
type KillResponse struct {
	Killed bool `json:"killed"`
}

// DeleteResponse is the response body for DELETE /v1/tasks/{id}.
type DeleteResponse struct {
	Deleted bool `json:"deleted"`
}

// HealthResponse is the response body for GET /v1/health.
type HealthResponse struct {
	OK      bool     `json:"ok"`
	Docker  bool     `json:"docker"`
	Workers int      `json:"workers"`
	TaskIDs []string `json:"task_ids,omitempty"`
	Version string   `json:"version"`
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
	return PanelConfig{
		Mode:        mode,
		RunnerURL:   strings.TrimRight(u, "/"),
		RunnerToken: strings.TrimSpace(os.Getenv(EnvRunnerToken)),
	}, nil
}

// IsUnavailable reports whether err indicates the sandbox runner or Docker cannot be reached.
func IsUnavailable(err error) bool {
	return errors.Is(err, ErrRunnerUnavailable) || errors.Is(err, ErrDockerUnavailable)
}
