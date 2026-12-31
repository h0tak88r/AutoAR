package sandbox

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const capturePlaywrightConfigFile = "playwright-mcp.json"

type mcpContainer struct {
	id, fingerprint string
	admitted        bool          // verified Docker limits and passed admission
	gate            chan struct{} // one in-flight call per stateful MCP session
}

// isPlaywrightMCPProfile reports whether an administrator MCP profile launches
// Playwright MCP, whose Chromium ignores Node's NODE_EXTRA_CA_CERTS and needs
// the recording CA SPKI pin in its launch options.
func isPlaywrightMCPProfile(p MCPProfile) bool {
	line := p.Command + " " + strings.Join(p.Args, " ")
	return strings.Contains(line, "playwright-mcp") || strings.Contains(line, "@playwright/mcp")
}

func captureCASPki(certPEM []byte) (string, error) {
	block, _ := pem.Decode(certPEM)
	if block == nil || block.Type != "CERTIFICATE" {
		return "", errors.New("no certificate PEM block")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	return base64.StdEncoding.EncodeToString(sum[:]), nil
}

func playwrightCaptureConfig(spki string) ([]byte, error) {
	return json.Marshal(map[string]any{
		"browser": map[string]any{
			"launchOptions": map[string]any{
				"args": []string{"--ignore-certificate-errors-spki-list=" + spki},
			},
		},
	})
}

// writeCapturePlaywrightConfig writes Playwright MCP's config for the task's
// capture CA next to the mounted CA. Chromium trusts only the recording CA's
// SPKI pin (--ignore-certificate-errors-spki-list), not NODE_EXTRA_CA_CERTS.
func (b *DockerBackend) writeCapturePlaywrightConfig(taskID string, certPEM []byte) error {
	spki, err := captureCASPki(certPEM)
	if err != nil {
		return fmt.Errorf("parse capture CA: %w", err)
	}
	data, err := playwrightCaptureConfig(spki)
	if err != nil {
		return err
	}
	return b.writeCaptureFile(taskID, capturePlaywrightConfigFile, ".playwright-capture-*.json", data)
}

func (b *DockerBackend) MCP(ctx context.Context, taskID string, req MCPRequest) (out MCPResponse, err error) {
	worker, err := b.validateWorkerMemoryProfile(req.WorkerMemoryProfile)
	if err != nil {
		return out, err
	}
	profile, ok := b.cfg.MCPProfiles[req.Server]
	if !ok {
		return out, fmt.Errorf("%w: stdio MCP %q has no administrator runtime profile", ErrBadRequest, req.Server)
	}
	// Only the effective limit belongs in the fingerprint and bridge payload.
	if worker == WorkerMemoryProfileHeavy && profile.HeavyMemoryMiB > 0 {
		profile.MemoryMiB = profile.HeavyMemoryMiB
	}
	profile.HeavyMemoryMiB = 0
	// Bound setup and queueing as well as execution. A queued timeout must not
	// reset the session currently owned by another request.
	ctx, cancel := context.WithTimeout(ctx, time.Duration(req.TimeoutMS)*time.Millisecond)
	defer cancel()
	defer func() {
		if err != nil && ctx.Err() != nil {
			err = errors.Join(ctx.Err(), err)
		}
	}()
	tc, epoch, err := b.taskForSetup(taskID)
	if err != nil {
		return out, err
	}
	// The request's block rules and capture state are part of the proxy policy,
	// as for Exec: a call without them would replace the task's proxy by one
	// with no rule or no recording chain.
	capture := req.Capture != nil
	capReq := &captureRequest{}
	if capture {
		capReq.on = true
		capReq.token = req.Capture.Token
		capReq.caPEM = req.Capture.CACertPEM
	}
	var admitted taskAdmission
	tc, err = b.ensureTaskStateCaptureAdmitted(ctx, tc, req.ScopeDomains, req.ScopeCIDRs, req.DenyRules, &epoch, capReq, req.WorkerMemoryProfile, &admitted)
	if err != nil {
		return out, err
	}
	// The rules are the proxy's; the bridge in the MCP container has no use
	// for them.
	req.DenyRules = nil
	if err := tc.lockSetup(ctx); err != nil {
		return out, err
	}
	if tc.mcps == nil {
		tc.mcps = make(map[string]*mcpContainer)
	}
	m := tc.mcps[req.Server]
	if m == nil {
		m = &mcpContainer{}
		tc.mcps[req.Server] = m
	}
	if m.gate == nil {
		m.gate = make(chan struct{}, 1)
	}
	tc.cleanupMu.Unlock()
	select {
	case m.gate <- struct{}{}:
	case <-ctx.Done():
		return out, ctx.Err()
	}
	defer func() { <-m.gate }()
	id, err := b.ensureMCP(ctx, tc, req.Server, m, profile, admitted)
	if err != nil {
		return out, err
	}
	// Capture state configured the container/proxy above; it must not travel
	// further into the MCP bridge payload or child-process arguments.
	req.Capture = nil
	req.WorkerMemoryProfile = "" // Runner-only metadata must not enlarge the bridge request.
	cleanup := func(ctx context.Context) error {
		tc.cleanupMu.Lock()
		defer tc.cleanupMu.Unlock()
		return b.removeMCP(ctx, m, id)
	}
	raw, _ := json.Marshal(req)
	// No policy mode: MCP containers are administrator-supplied images with
	// their own mounts, and an older bridge image carries a wrapper that would
	// reject the flag. They keep the argv they were built for.
	res, err := b.execContainer(ctx, id, ExecRequest{
		Argv:    append([]string{MCPBridge, "--call"}, mcpPayloadArgs(raw)...),
		Workdir: "/workspace", TimeoutMS: req.TimeoutMS + 10000,
	}, cleanup, "", nil)
	if err != nil {
		cleanupErr := cleanup(ctx)
		out.Reset = cleanupErr == nil
		return out, errors.Join(err, cleanupErr)
	}
	if res.ExitCode != 0 || res.TimedOut || res.Truncated || len(res.Stdout) > MCPMaxBytes || json.Unmarshal([]byte(res.Stdout), &out) != nil {
		out = MCPResponse{Error: fmt.Sprintf("MCP session failed (exit=%d, timeout=%v, truncated=%v); session was reset", res.ExitCode, res.TimedOut, res.Truncated), Reset: true}
	}
	if out.Reset {
		if err := cleanup(ctx); err != nil {
			return MCPResponse{}, err
		}
	}
	return out, nil
}

// mcpContainerEnv is the environment of a task's MCP container. The egress
// proxy is exported as HTTP(S)_PROXY only: ALL_PROXY is curl's spelling of a
// SOCKS5 default (socks5h), and a client that reads it for every scheme breaks
// on it. Chromium takes all_proxy in preference to HTTP_PROXY and cannot parse
// the `socks5h` scheme, so every navigation in the shared browser failed with
// net::ERR_EMPTY_RESPONSE. An MCP server that needs SOCKS sets it in its
// administrator profile.
func mcpContainerEnv(proxy string) []string {
	env := []string{
		"HOME=/home/exec", "LANG=C.UTF-8", "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
		"PYTHONPYCACHEPREFIX=" + WorkerPycachePrefix, "PYTHONDONTWRITEBYTECODE=1", "PYTHONNOUSERSITE=1",
	}
	for _, key := range []string{"HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"} {
		env = append(env, key+"=http://"+proxy+":3128")
	}
	return append(env, "NO_PROXY=localhost,127.0.0.1", "no_proxy=localhost,127.0.0.1")
}

func (b *DockerBackend) ensureMCP(ctx context.Context, tc *taskContainers, name string, m *mcpContainer, p MCPProfile, admitted taskAdmission) (string, error) {
	if err := tc.lockSetup(ctx); err != nil {
		return "", err
	}
	locked := true
	defer func() {
		if locked {
			tc.cleanupMu.Unlock()
		}
	}()
	current := func() bool {
		b.mu.Lock()
		defer b.mu.Unlock()
		return b.tasks[tc.taskID] == tc && tc.mcps[name] == m && tc.admissionSnapshot() == admitted
	}
	if !current() {
		return "", fmt.Errorf("%w: MCP task changed while waiting for the session", ErrNotFound)
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	// The session uses the egress proxy of the worker, and its call can be the first
	// after the worker got another address.
	if err := b.syncTunnels(ctx, tc, admitted.workerID, nil); err != nil {
		return "", err
	}
	// Resolve before the inventory check so the session cannot be
	// blocked by its own reservation after a lost create response.
	if err := b.resolvePendingMCP(ctx, tc.taskID, name, m); err != nil {
		return "", err
	}
	// Never reuse an unverified create. A failed cleanup with no effective
	// limit would otherwise block its own retry in the inventory check.
	if m.id != "" && m.fingerprint == "" {
		if err := b.removeMCP(ctx, m, m.id); err != nil {
			return "", err
		}
	}
	config, _ := json.Marshal(p)
	captureMounted := tc.capture && b.cfg.CaptureUpstream != ""
	playwrightCapture := captureMounted && isPlaywrightMCPProfile(p)
	fingerprintSeed := append([]byte(nil), config...)
	if captureMounted {
		fingerprintSeed = append(fingerprintSeed, []byte("|capture=true")...)
		if playwrightCapture {
			caPEM, err := os.ReadFile(filepath.Join(b.localCaptureDir(tc.taskID), captureCAFile))
			if err != nil {
				return "", fmt.Errorf("read capture CA for Playwright config: %w", err)
			}
			if err := b.writeCapturePlaywrightConfig(tc.taskID, caPEM); err != nil {
				return "", fmt.Errorf("write Playwright capture config: %w", err)
			}
			cfgRaw, err := os.ReadFile(filepath.Join(b.localCaptureDir(tc.taskID), capturePlaywrightConfigFile))
			if err != nil {
				return "", fmt.Errorf("read Playwright capture config: %w", err)
			}
			fingerprintSeed = append(fingerprintSeed, []byte("|playwright-capture=")...)
			fingerprintSeed = append(fingerprintSeed, cfgRaw...)
		}
	}
	fingerprint := fmt.Sprintf("%x", sha256.Sum256(fingerprintSeed))
	if m.id != "" && m.fingerprint == fingerprint && m.admitted {
		if b.startContainer(ctx, m.id) == nil {
			return m.id, nil
		}
		if err := ctx.Err(); err != nil {
			return "", err
		}
	}
	labels := map[string]string{LabelManagedBy: ManagedByRunner, LabelTask: tc.taskID, LabelComponent: componentMCP, labelMCPName: name, labelMCPConfig: fingerprint}
	reuse := true
	if b.cfg.MCPMemoryBudgetMiB > 0 {
		id := m.id
		tc.cleanupMu.Unlock()
		locked = false
		var err error
		reuse, err = b.waitMCPMemory(ctx, tc, admitted.epoch, id, p.MemoryMiB)
		if err != nil {
			return "", err
		}
		locked = true
		defer func() { <-b.mcpStarting }()
		if !current() || m.id != id {
			return "", fmt.Errorf("%w: MCP task changed while waiting for memory", ErrNotFound)
		}
		if err := ctx.Err(); err != nil {
			return "", err
		}
	}
	// Verify recovered sessions even when the aggregate budget is disabled.
	if reuse && !m.admitted && m.id != "" && m.fingerprint == fingerprint {
		if err := b.verifyMCP(ctx, m.id, labels, p.MemoryMiB<<20); err != nil {
			if !errors.Is(err, ErrNotFound) {
				return "", err
			}
		} else if b.startContainer(ctx, m.id) == nil {
			m.admitted = true
			return m.id, nil
		}
	}
	if m.id != "" {
		if err := b.removeContainer(ctx, m.id); err != nil {
			return "", err
		}
		m.id = ""
		b.notifyMCPChange()
	}
	m.admitted = false
	proxy := ProxyName(tc.taskID)
	env := mcpContainerEnv(proxy)
	binds := []string{b.hostTaskDir(ctx, tc.taskID) + ":/workspace:rw"}
	if captureMounted {
		caPath := WorkerCaptureDir + "/" + captureCAFile
		for _, k := range captureEnvNames {
			env = append(env, k+"="+caPath)
		}
		if playwrightCapture {
			env = append(env, "PLAYWRIGHT_MCP_CONFIG="+WorkerCaptureDir+"/"+capturePlaywrightConfigFile)
		}
		binds = append(binds, b.hostCaptureDir(ctx, tc.taskID)+":"+WorkerCaptureDir+":ro")
	}
	if len(b.cfg.ADBAllowEndpoints) > 0 {
		socksURL := fmt.Sprintf("socks5h://%s:%d", proxy, DefaultSocksPort)
		env = append(env, adbClientEnv(b.cfg.ADBAllowEndpoints[0], socksURL, b.cfg.ADBSerial)...)
	}
	// The bridge applies only the administrator's explicit process environment.
	containerName := mcpContainerName(tc.taskID, name)
	if err := ctx.Err(); err != nil {
		return "", err
	}
	id, err := b.createContainer(ctx, containerName, map[string]any{
		"Image": p.Image, "User": "10001:10001", "WorkingDir": "/workspace", "Env": env,
		"Entrypoint": []string{MCPBridge}, "Cmd": append([]string{"--serve", name}, mcpPayloadArgs(config)...),
		"Labels": labels,
		"HostConfig": map[string]any{
			"Init":           true, // reap orphaned MCP children; Docker owns container teardown
			"ReadonlyRootfs": true, "CapDrop": []string{"ALL"}, "SecurityOpt": []string{"no-new-privileges:true"},
			"PidsLimit": int64(256), "Memory": p.MemoryMiB << 20, "MemorySwap": p.MemoryMiB << 20, "NanoCpus": int64(2_000_000_000),
			"NetworkMode": tc.netName, "Binds": binds,
			"Tmpfs": map[string]string{"/tmp": "rw,noexec,nosuid,size=128m", "/home/exec": "rw,noexec,nosuid,size=128m,uid=10001,gid=10001,mode=0700"},
		},
	})
	if err != nil || len(id) != 64 || !isValidHexToken(id) {
		// A canceled POST or incomplete reply can leave a creation in
		// flight at Docker. Reserve its limit before releasing admission.
		// Skip detached inspection once the caller has gone.
		var pending pendingMCPCreate
		if err == nil || ctx.Err() != nil || errors.Is(err, ErrDockerUnavailable) ||
			errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			pending.bytes = p.MemoryMiB << 20
			pending.until = time.Now().Add(cleanupTimeout)
		}
		if err == nil {
			err = errors.New("invalid MCP container ID")
		}
		b.mu.Lock()
		b.mcpPending[containerName] = pending
		b.mu.Unlock()
		if ctx.Err() != nil {
			return "", err
		}
		return "", errors.Join(err, b.resolvePendingMCP(ctx, tc.taskID, name, m))
	}
	m.id, m.fingerprint = id, "" // retain failed removals for lifecycle cleanup
	if err := b.verifyMCP(ctx, id, labels, p.MemoryMiB<<20); err != nil {
		return "", errors.Join(err, b.removeMCP(ctx, m, id))
	}
	if err := b.startContainer(ctx, id); err != nil {
		return "", errors.Join(err, b.removeMCP(ctx, m, id))
	}
	m.fingerprint, m.admitted = fingerprint, true
	return id, nil
}

// Linux limits each exec argument to 128 KiB, independently of ARG_MAX.
func mcpPayloadArgs(raw []byte) []string {
	encoded := base64.RawURLEncoding.EncodeToString(raw)
	var args []string
	for len(encoded) > 0 {
		n := min(len(encoded), 48<<10)
		args = append(args, encoded[:n])
		encoded = encoded[n:]
	}
	return args
}

// Caller holds cleanupMu. Detach cleanup from the canceled call and retain failed removals.
func (b *DockerBackend) removeMCP(ctx context.Context, m *mcpContainer, id string) error {
	cctx, cancel := cleanupContext(ctx)
	defer cancel()
	if err := b.removeContainer(cctx, id); err != nil {
		return err
	}
	if m.id == id {
		m.id = ""
		b.notifyMCPChange()
	}
	return nil
}

// Docker may have committed a create before its response was lost.
// Recover only an ID for removal. Matching labels do not verify the
// runtime settings needed to adopt the session. Caller holds cleanupMu.
func (b *DockerBackend) resolvePendingMCP(ctx context.Context, taskID, name string, m *mcpContainer) error {
	key := mcpContainerName(taskID, name)
	b.mu.Lock()
	pending, ok := b.mcpPending[key]
	b.mu.Unlock()
	if !ok {
		return nil
	}
	var info struct {
		ID     string
		Config struct{ Labels map[string]string }
	}
	status, err := b.mcpInventoryGET(ctx, "/containers/"+key+"/json", &info)
	if status == http.StatusNotFound {
		if time.Now().Before(pending.until) {
			return errors.New("MCP container creation is still unconfirmed")
		}
	} else {
		if err != nil {
			return err
		}
		labels := info.Config.Labels
		if len(info.ID) != 64 || !isValidHexToken(info.ID) || labels == nil {
			return errors.New("cannot verify pending MCP container ownership")
		}
		if labels[LabelManagedBy] == ManagedByRunner && labels[LabelTask] == taskID &&
			labels[LabelComponent] == componentMCP && labels[labelMCPName] == name {
			m.id, m.fingerprint = info.ID, ""
		}
	}
	b.mu.Lock()
	delete(b.mcpPending, key)
	b.mu.Unlock()
	b.notifyMCPChange()
	return nil
}

// Caller holds cleanupMu. Never forget a container whose removal failed.
func (b *DockerBackend) removeMCPs(ctx context.Context, tc *taskContainers) error {
	if len(tc.mcps) != 0 {
		defer b.notifyMCPChange()
	}
	cctx, cancel := cleanupContext(ctx)
	defer cancel()
	var errs []error
	for name, m := range tc.mcps {
		if err := b.resolvePendingMCP(cctx, tc.taskID, name, m); err != nil {
			errs = append(errs, err)
			continue
		}
		if err := b.removeContainer(cctx, m.id); err != nil {
			errs = append(errs, err)
		} else {
			delete(tc.mcps, name)
		}
	}
	return errors.Join(errs...)
}

func mcpContainerName(taskID, name string) string {
	raw, _ := json.Marshal([]string{taskID, name})
	sum := sha256.Sum256(raw)
	return fmt.Sprintf("artex-mcp-%x", sum[:16])
}
