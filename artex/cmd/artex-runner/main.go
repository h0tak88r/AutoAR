package main

import (
	"context"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode"

	"github.com/Autumn-27/artex/landlock"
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

// parseWorkerHeavyMemoryMiB parses the opt-in heavy profile limit. Empty
// disables heavy. A configured value must be a valid worker limit strictly
// larger than the effective standard worker limit.
func parseWorkerHeavyMemoryMiB(raw string, standardMiB int64) (int64, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0, nil
	}
	n, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || n < sandbox.MinWorkerMemoryMiB || n > sandbox.MaxWorkerMemoryMiB {
		return 0, fmt.Errorf("invalid %s=%q (want an integer MiB value %d..%d)", sandbox.EnvWorkerHeavyMemoryMiB, raw, sandbox.MinWorkerMemoryMiB, sandbox.MaxWorkerMemoryMiB)
	}
	if standardMiB <= 0 {
		standardMiB = sandbox.DefaultWorkerMemoryMiB
	}
	if n <= standardMiB {
		return 0, fmt.Errorf("%s=%d must be greater than the standard worker limit %d MiB", sandbox.EnvWorkerHeavyMemoryMiB, n, standardMiB)
	}
	return n, nil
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

func validExtraHostName(host string) bool {
	if host == "" || len(host) > 253 || net.ParseIP(host) != nil {
		return false
	}
	lower := strings.ToLower(host)
	if lower == "artex" || lower == "artex-runner" || lower == "localhost" || strings.HasSuffix(lower, ".localhost") ||
		strings.HasPrefix(lower, "artex-proxy-") || strings.HasPrefix(lower, "artex-egress-") ||
		strings.HasPrefix(lower, "artex-worker-") || strings.HasPrefix(lower, "artex-mcp-") {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '-' {
				return false
			}
		}
	}
	return true
}

func validExtraHostAddress(address string) bool {
	if address == "host-gateway" {
		return true
	}
	addr, err := netip.ParseAddr(address)
	return err == nil && addr.Zone() == "" && !sandbox.IsNeverAllowedIP(addr)
}

func parseExtraHosts(v, captureUpstream string) []string {
	captureHost := ""
	if host, _, err := net.SplitHostPort(strings.TrimSpace(captureUpstream)); err == nil {
		captureHost = strings.TrimSuffix(host, ".")
	}
	var out []string
	seen := map[string]struct{}{}
	for _, f := range strings.FieldsFunc(v, func(r rune) bool { return r == ',' || unicode.IsSpace(r) }) {
		host, address, ok := strings.Cut(f, ":")
		if !ok || !validExtraHostName(host) || strings.EqualFold(host, captureHost) || !validExtraHostAddress(address) {
			log.Printf("[runner] ARTEX_TASK_EXTRA_HOSTS: ignoring invalid or reserved entry %q", f)
			continue
		}
		key := strings.ToLower(host)
		if _, exists := seen[key]; exists {
			log.Printf("[runner] ARTEX_TASK_EXTRA_HOSTS: ignoring duplicate hostname entry %q", f)
			continue
		}
		seen[key] = struct{}{}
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

// logLandlockState reports the configured mode and runner ABI at startup.
// Workers may use a different kernel or runtime. Only the worker's wrapper
// can confirm whether the complete policy was applied.
func logLandlockState(mode string) {
	abi := landlock.ABI()
	log.Printf("[runner] %s=%s configured for worker commands; this runner host reports Landlock ABI %d", sandbox.EnvLandlockMode, mode, abi)
	if abi >= 1 || mode == sandbox.LandlockOff {
		return
	}
	if mode == sandbox.LandlockRequired {
		log.Printf("[runner] required mode refuses to run a command it cannot confine (exit 126); whether that happens depends on each worker's own kernel or runtime")
		return
	}
	log.Printf("[runner] with ABI 0 on this host, a worker that cannot enforce the policy runs the command unconfined and warns on stderr; set %s=required to fail closed instead", sandbox.EnvLandlockMode)
}

// buildBackend selects the container backend from ARTEX_RUNNER_BACKEND
// ("docker", the default, or "kubernetes").
func buildBackend() (sandbox.Backend, error) {
	landlockMode, err := sandbox.ParseLandlockMode(os.Getenv(sandbox.EnvLandlockMode))
	if err != nil {
		return nil, err
	}
	logLandlockState(landlockMode)
	wsRoot := envOr(sandbox.EnvWorkspaceRoot, sandbox.DefaultWorkspaceRoot)
	auditRoot := envOr(sandbox.EnvAuditRoot, sandbox.DefaultAuditRoot)
	keysRoot := envOr(sandbox.EnvKeysRoot, sandbox.DefaultKeysRoot)
	workerImage := envOr(sandbox.EnvWorkerImage, sandbox.DefaultWorkerImage)
	proxyImage := envOr(sandbox.EnvProxyImage, sandbox.DefaultProxyImage)
	upstreamProxy := strings.TrimSpace(os.Getenv(sandbox.EnvEgressUpstreamProxy))
	if upstreamProxy != "" {
		if _, err := sandbox.ParseUpstreamProxy(upstreamProxy); err != nil {
			return nil, err
		}
	}

	switch kind := strings.ToLower(envOr(sandbox.EnvRunnerBackend, sandbox.BackendDocker)); kind {
	case sandbox.BackendDocker:
		profiles, err := sandbox.LoadMCPProfiles(os.Getenv("ARTEX_MCP_PROFILES_FILE"))
		if err != nil {
			return nil, fmt.Errorf("load MCP profiles: %w", err)
		}
		budget, err := strconv.ParseInt(envOr("ARTEX_MCP_MEMORY_BUDGET_MIB", "0"), 10, 32)
		if err != nil || budget < 0 || (budget > 0 && budget < 128) {
			return nil, fmt.Errorf("ARTEX_MCP_MEMORY_BUDGET_MIB must be zero or at least 128 MiB")
		}
		for name, p := range profiles {
			if budget > 0 && max(p.MemoryMiB, p.HeavyMemoryMiB) > budget {
				return nil, fmt.Errorf("MCP profile %s exceeds ARTEX_MCP_MEMORY_BUDGET_MIB", name)
			}
		}
		sock := envOr("DOCKER_SOCK", "/var/run/docker.sock")
		if dh := strings.TrimSpace(os.Getenv("DOCKER_HOST")); strings.HasPrefix(dh, "unix://") {
			sock = strings.TrimPrefix(dh, "unix://")
		}
		adbEndpoints, droppedADB := sandbox.ParseADBAllowEndpoints(os.Getenv("ARTEX_ADB_ENDPOINTS"))
		if len(droppedADB) > 0 {
			log.Printf("[runner] ignoring invalid ARTEX_ADB_ENDPOINTS entries: %s", strings.Join(droppedADB, ","))
		}
		adbSerial := strings.TrimSpace(os.Getenv(sandbox.EnvADBSerial))
		if adbSerial != "" && !sandbox.ValidADBSerial(adbSerial) {
			log.Printf("[runner] ignoring invalid %s: expected one device serial", sandbox.EnvADBSerial)
			adbSerial = ""
		}
		if len(adbEndpoints) > 0 && adbSerial == "" {
			log.Printf("[runner] %s is not set; ADB protocol traffic on configured endpoints will be refused", sandbox.EnvADBSerial)
		}
		observeDockerMemory := envBool(sandbox.EnvDockerMemoryObserve)
		if observeDockerMemory {
			log.Print("[runner] Docker memory observation enabled")
		}
		captureUpstream := strings.TrimSpace(os.Getenv(sandbox.EnvCaptureUpstream))
		allowUnisolatedPodman := envBool(sandbox.EnvAllowUnisolatedPodmanBridge)
		if allowUnisolatedPodman {
			log.Printf("[runner] WARNING: %s=1 enabled; Podman task bridges lack Docker isolated gateway modes, so workers may reach host services on bridge gateways (use rootless Podman or host firewall rules dropping bridge-to-host traffic)", sandbox.EnvAllowUnisolatedPodmanBridge)
		}
		workerMemoryMiB := parseWorkerMemoryMiB(os.Getenv(sandbox.EnvWorkerMemoryMiB))
		standardWorkerMiB := workerMemoryMiB
		if standardWorkerMiB == 0 {
			standardWorkerMiB = sandbox.DefaultWorkerMemoryMiB
		}
		heavyWorkerMiB, heavyErr := parseWorkerHeavyMemoryMiB(os.Getenv(sandbox.EnvWorkerHeavyMemoryMiB), standardWorkerMiB)
		if heavyErr != nil {
			return nil, heavyErr
		}
		log.Printf("[runner] backend=docker socket=%s adb_endpoints=%d adb_serial=%t upstream_proxy=%t worker_memory_mib=%d heavy_memory_mib=%d", sock, len(adbEndpoints), adbSerial != "", upstreamProxy != "", standardWorkerMiB, heavyWorkerMiB)
		return sandbox.NewDockerBackend(sandbox.DockerConfig{
			Landlock:             landlockMode,
			SocketPath:           sock,
			MCPProfiles:          profiles,
			MCPMemoryBudgetMiB:   budget,
			WorkerImage:          workerImage,
			ProxyImage:           proxyImage,
			WorkspaceRoot:        wsRoot,
			HostWorkspaceRoot:    envOr("ARTEX_HOST_WORKSPACE_ROOT", wsRoot),
			AuditRoot:            auditRoot,
			HostAuditRoot:        envOr("ARTEX_HOST_AUDIT_ROOT", auditRoot),
			KeysRoot:             keysRoot,
			HostKeysRoot:         envOr("ARTEX_HOST_KEYS_ROOT", keysRoot),
			TaskNetPrefix:        envOr(sandbox.EnvTaskNetPrefix, sandbox.DefaultTaskNetPrefix),
			EgressNet:            envOr(sandbox.EnvEgressNet, sandbox.DefaultEgressNet),
			TaskDNS:              parseDNSList(os.Getenv("ARTEX_TASK_DNS")),
			TaskExtraHosts:       parseExtraHosts(os.Getenv("ARTEX_TASK_EXTRA_HOSTS"), captureUpstream),
			WorkerKVM:            envBool("ARTEX_WORKER_KVM"),
			WorkerKVMGID:         envInt("ARTEX_WORKER_KVM_GID"),
			CaptureUpstream:      captureUpstream,
			CaptureNet:           envOr(sandbox.EnvCaptureNet, sandbox.DefaultCaptureNet),
			WorkerMemoryMiB:      workerMemoryMiB,
			WorkerHeavyMemoryMiB: heavyWorkerMiB,
			ADBAllowEndpoints:    adbEndpoints,
			ADBSerial:            adbSerial,

			ObserveDockerMemory:         observeDockerMemory,
			EgressUpstreamProxy:         upstreamProxy,
			AllowUnisolatedPodmanBridge: allowUnisolatedPodman,
		}), nil
	case sandbox.BackendKubernetes:
		if upstreamProxy != "" {
			return nil, fmt.Errorf("%s is not supported by the Kubernetes backend: refusing to start, because task pods would connect to targets directly", sandbox.EnvEgressUpstreamProxy)
		}
		cfg, err := sandbox.KubeConfigFromEnv()
		if err != nil {
			return nil, err
		}
		cfg.WorkerImage, cfg.ProxyImage = workerImage, proxyImage
		cfg.WorkspaceRoot, cfg.AuditRoot = wsRoot, auditRoot
		cfg.Landlock = landlockMode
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

// runnerToken reads ARTEX_RUNNER_TOKEN. The runner does not start without a
// token, nor with one that nothing expanded (sandbox.CheckRunnerToken).
func runnerToken() (string, error) {
	token := strings.TrimSpace(os.Getenv(sandbox.EnvRunnerToken))
	if token == "" {
		return "", fmt.Errorf("%s is required (refusing to start unauthenticated)", sandbox.EnvRunnerToken)
	}
	if err := sandbox.CheckRunnerToken(token); err != nil {
		return "", err
	}
	return token, nil
}

func main() {
	token, err := runnerToken()
	if err != nil {
		log.Fatalf("[runner] %v", err)
	}
	addr := envOr("ARTEX_RUNNER_ADDR", sandbox.DefaultRunnerAddr)
	backend, err := buildBackend()
	if err != nil {
		log.Fatalf("[runner] %v", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if n, err := backend.Recover(ctx); err != nil {
		if strings.TrimSpace(os.Getenv(sandbox.EnvEgressUpstreamProxy)) != "" {
			log.Fatalf("[runner] startup container recovery failed: %v; refusing to start with %s, because an old egress proxy could still connect to targets directly", err, sandbox.EnvEgressUpstreamProxy)
		}
		log.Printf("[runner] startup container recovery warning: %v", err)
	} else {
		log.Printf("[runner] recovered %d managed task container(s) by label", n)
	}

	rs, err := sandbox.NewRunnerServer(token, version, backend)
	if err != nil {
		log.Fatalf("[runner] init failed: %v", err)
	}
	if docker, ok := backend.(*sandbox.DockerBackend); ok {
		docker.StartMemoryObservation(ctx)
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
