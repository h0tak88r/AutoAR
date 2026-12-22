package main

import (
	"context"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode"

	"github.com/Autumn-27/artex/sandbox"
)

var version = "dev"

func envOr(k, def string) string {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		return v
	}
	return def
}

// parseWorkerMemoryMiB returns zero to use the Docker default when the
// setting is empty or invalid. Only invalid values produce a warning.
func parseWorkerMemoryMiB(v string) int64 {
	v = strings.TrimSpace(v)
	if v == "" {
		return 0
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil {
		log.Printf("[runner] %s: ignoring %q (want an integer MiB value)", sandbox.EnvWorkerMemoryMiB, v)
		return 0
	}
	if n < sandbox.MinWorkerMemoryMiB || n > sandbox.MaxWorkerMemoryMiB {
		log.Printf("[runner] %s: %d MiB is out of range %d..%d MiB", sandbox.EnvWorkerMemoryMiB, n, sandbox.MinWorkerMemoryMiB, sandbox.MaxWorkerMemoryMiB)
		return 0
	}
	return n
}

// parseDNSList splits ARTEX_TASK_DNS (comma, space, tab or newline separated
// IPv4/IPv6 addresses) into the DockerConfig.TaskDNS slice. Invalid entries
// are dropped with a warning rather than failing the runner: DNS placement
// is a performance tuning knob, not a security control.
func parseDNSList(v string) []string {
	var out []string
	for _, f := range strings.FieldsFunc(v, func(r rune) bool { return r == ',' || unicode.IsSpace(r) }) {
		f = strings.TrimSpace(f)
		if f == "" {
			continue
		}
		if net.ParseIP(f) == nil {
			log.Printf("[runner] ARTEX_TASK_DNS: ignoring invalid address %q", f)
			continue
		}
		out = append(out, f)
	}
	return out
}

// envBool reads a boolean env var: 1, true, on or yes (any case) is true.
func envBool(k string) bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(k))) {
	case "1", "true", "on", "yes":
		return true
	}
	return false
}

// envInt reads an integer env var, 0 when unset or invalid.
func envInt(k string) int {
	n, err := strconv.Atoi(strings.TrimSpace(os.Getenv(k)))
	if err != nil || n < 0 {
		return 0
	}
	return n
}

// buildBackend selects the container backend from ARTEX_RUNNER_BACKEND
// ("docker", the default, or "kubernetes").
func buildBackend() (sandbox.Backend, error) {
	wsRoot := envOr(sandbox.EnvWorkspaceRoot, sandbox.DefaultWorkspaceRoot)
	auditRoot := envOr(sandbox.EnvAuditRoot, sandbox.DefaultAuditRoot)
	keysRoot := envOr(sandbox.EnvKeysRoot, sandbox.DefaultKeysRoot)
	workerImage := envOr(sandbox.EnvWorkerImage, sandbox.DefaultWorkerImage)
	proxyImage := envOr(sandbox.EnvProxyImage, sandbox.DefaultProxyImage)

	switch kind := strings.ToLower(envOr(sandbox.EnvRunnerBackend, sandbox.BackendDocker)); kind {
	case sandbox.BackendDocker:
		profiles, err := sandbox.LoadMCPProfiles(os.Getenv("ARTEX_MCP_PROFILES_FILE"))
		if err != nil {
			return nil, fmt.Errorf("load MCP profiles: %w", err)
		}
		sock := envOr("DOCKER_SOCK", "/var/run/docker.sock")
		if dh := strings.TrimSpace(os.Getenv("DOCKER_HOST")); strings.HasPrefix(dh, "unix://") {
			sock = strings.TrimPrefix(dh, "unix://")
		}
		log.Printf("[runner] backend=docker socket=%s", sock)
		return sandbox.NewDockerBackend(sandbox.DockerConfig{
			SocketPath:        sock,
			MCPProfiles:       profiles,
			WorkerImage:       workerImage,
			ProxyImage:        proxyImage,
			WorkspaceRoot:     wsRoot,
			HostWorkspaceRoot: envOr("ARTEX_HOST_WORKSPACE_ROOT", wsRoot),
			AuditRoot:         auditRoot,
			HostAuditRoot:     envOr("ARTEX_HOST_AUDIT_ROOT", auditRoot),
			KeysRoot:          keysRoot,
			HostKeysRoot:      envOr("ARTEX_HOST_KEYS_ROOT", keysRoot),
			TaskNetPrefix:     envOr(sandbox.EnvTaskNetPrefix, sandbox.DefaultTaskNetPrefix),
			EgressNet:         envOr(sandbox.EnvEgressNet, sandbox.DefaultEgressNet),
			TaskDNS:           parseDNSList(os.Getenv("ARTEX_TASK_DNS")),
			WorkerKVM:         envBool("ARTEX_WORKER_KVM"),
			WorkerKVMGID:      envInt("ARTEX_WORKER_KVM_GID"),
			CaptureUpstream:   strings.TrimSpace(os.Getenv(sandbox.EnvCaptureUpstream)),
			CaptureNet:        envOr(sandbox.EnvCaptureNet, sandbox.DefaultCaptureNet),
			WorkerMemoryMiB:   parseWorkerMemoryMiB(os.Getenv(sandbox.EnvWorkerMemoryMiB)),
		}), nil
	case sandbox.BackendKubernetes:
		cfg, err := sandbox.KubeConfigFromEnv()
		if err != nil {
			return nil, err
		}
		cfg.WorkerImage, cfg.ProxyImage = workerImage, proxyImage
		cfg.WorkspaceRoot, cfg.AuditRoot = wsRoot, auditRoot
		b, err := sandbox.NewKubernetesBackend(cfg)
		if err != nil {
			return nil, err
		}
		log.Printf("[runner] backend=kubernetes namespace=%s claim=%s", b.Namespace(), cfg.DataClaim)
		return b, nil
	default:
		return nil, fmt.Errorf("invalid %s=%q (want %q or %q)", sandbox.EnvRunnerBackend, kind, sandbox.BackendDocker, sandbox.BackendKubernetes)
	}
}

func main() {
	token := strings.TrimSpace(os.Getenv(sandbox.EnvRunnerToken))
	if token == "" {
		log.Fatalf("[runner] %s is required (refusing to start unauthenticated)", sandbox.EnvRunnerToken)
	}
	addr := envOr("ARTEX_RUNNER_ADDR", sandbox.DefaultRunnerAddr)
	backend, err := buildBackend()
	if err != nil {
		log.Fatalf("[runner] %v", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if n, err := backend.Recover(ctx); err != nil {
		log.Printf("[runner] startup container recovery warning: %v", err)
	} else {
		log.Printf("[runner] recovered %d managed task container(s) by label", n)
	}

	rs, err := sandbox.NewRunnerServer(token, version, backend)
	if err != nil {
		log.Fatalf("[runner] init failed: %v", err)
	}
	srv := &http.Server{
		Addr:              addr,
		Handler:           rs.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() {
		log.Printf("[runner] listening on %s (version=%s)", addr, version)
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("[runner] serve failed: %v", err)
		}
	}()

	<-ctx.Done()
	log.Printf("[runner] shutting down")
	sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = srv.Shutdown(sctx)
}
