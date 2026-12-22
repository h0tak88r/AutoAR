package sandbox

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"time"
)

type mcpContainer struct {
	id, fingerprint string
	gate            chan struct{} // one in-flight call per stateful MCP session
}

func (b *DockerBackend) MCP(ctx context.Context, taskID string, req MCPRequest) (out MCPResponse, err error) {
	profile, ok := b.cfg.MCPProfiles[req.Server]
	if !ok {
		return out, fmt.Errorf("%w: stdio MCP %q has no administrator runtime profile", ErrBadRequest, req.Server)
	}
	// Bound setup and queueing as well as execution. A queued timeout must not
	// reset the session currently owned by another request.
	ctx, cancel := context.WithTimeout(ctx, time.Duration(req.TimeoutMS)*time.Millisecond)
	defer cancel()
	defer func() {
		if err != nil && ctx.Err() != nil {
			err = errors.Join(ctx.Err(), err)
		}
	}()
	// Capture the lifecycle before setup. A pause between ensureTask and
	// session registration must also invalidate this call.
	b.mu.Lock()
	tc := b.tasks[taskID]
	if tc == nil {
		tc = &taskContainers{taskID: taskID}
		b.tasks[taskID] = tc
	}
	epoch := tc.mcpEpoch
	b.mu.Unlock()
	// The request's block rules are part of the proxy policy, as for Exec: a
	// call without them would replace the task's proxy by one with no rule.
	if _, err := b.ensureTaskState(ctx, tc, req.ScopeDomains, req.ScopeCIDRs, req.DenyRules, &epoch); err != nil {
		return out, err
	}
	// The rules are the proxy's; the bridge in the MCP container has no use
	// for them.
	req.DenyRules = nil
	tc.cleanupMu.Lock()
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
	id, err := b.ensureMCP(ctx, tc, req.Server, m, profile, epoch)
	if err != nil {
		return out, err
	}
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
	}, cleanup, "")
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
func (b *DockerBackend) ensureMCP(ctx context.Context, tc *taskContainers, name string, m *mcpContainer, p MCPProfile, epoch uint64) (string, error) {
	tc.cleanupMu.Lock()
	defer tc.cleanupMu.Unlock()
	b.mu.Lock()
	current := b.tasks[tc.taskID] == tc && tc.mcpEpoch == epoch
	b.mu.Unlock()
	if !current || tc.mcps[name] != m {
		return "", fmt.Errorf("%w: MCP task was stopped or deleted", ErrNotFound)
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	config, _ := json.Marshal(p)
	fingerprint := fmt.Sprintf("%x", sha256.Sum256(config))
	if m.id != "" {
		if m.fingerprint == fingerprint && b.startContainer(ctx, m.id) == nil {
			return m.id, nil
		}
		if err := b.removeContainer(ctx, m.id); err != nil {
			return "", err
		}
		m.id = ""
	}
	proxy := ProxyName(tc.taskID)
	env := mcpContainerEnv(proxy)
	if len(b.cfg.ADBAllowEndpoints) > 0 {
		socksURL := fmt.Sprintf("socks5h://%s:%d", proxy, DefaultSocksPort)
		env = append(env, adbClientEnv(b.cfg.ADBAllowEndpoints[0], socksURL, b.cfg.ADBSerial)...)
	}
	// The bridge applies only the administrator's explicit process environment.
	containerName := mcpContainerName(tc.taskID, name)
	id, err := b.createContainer(ctx, containerName, map[string]any{
		"Image": p.Image, "User": "10001:10001", "WorkingDir": "/workspace", "Env": env,
		"Entrypoint": []string{MCPBridge}, "Cmd": append([]string{"--serve", name}, mcpPayloadArgs(config)...),
		"Labels": map[string]string{LabelManagedBy: ManagedByRunner, LabelTask: tc.taskID, LabelComponent: componentMCP, labelMCPName: name, labelMCPConfig: fingerprint},
		"HostConfig": map[string]any{
			"Init":           true, // reap orphaned MCP children; Docker owns container teardown
			"ReadonlyRootfs": true, "CapDrop": []string{"ALL"}, "SecurityOpt": []string{"no-new-privileges:true"},
			"PidsLimit": int64(256), "Memory": p.MemoryMiB << 20, "MemorySwap": p.MemoryMiB << 20, "NanoCpus": int64(2_000_000_000),
			"NetworkMode": tc.netName, "Binds": []string{b.hostTaskDir(ctx, tc.taskID) + ":/workspace:rw"},
			"Tmpfs": map[string]string{"/tmp": "rw,noexec,nosuid,size=128m", "/home/exec": "rw,noexec,nosuid,size=128m,uid=10001,gid=10001,mode=0700"},
		},
	})
	if err != nil {
		// Docker may have created the container before the response was lost.
		// Retain only a label-verified ID for retry/cleanup, never a bare name
		// which might belong to an unrelated administrator container.
		cctx, cancel := cleanupContext(ctx)
		defer cancel()
		resp, inspectErr := b.dockerDo(cctx, http.MethodGet, "/containers/"+url.PathEscape(containerName)+"/json", nil)
		if inspectErr == nil {
			defer resp.Body.Close()
			var info struct {
				ID     string                             `json:"Id"`
				Config struct{ Labels map[string]string } `json:"Config"`
			}
			if resp.StatusCode == 200 && json.NewDecoder(resp.Body).Decode(&info) == nil && info.Config.Labels[LabelManagedBy] == ManagedByRunner && info.Config.Labels[LabelTask] == tc.taskID && info.Config.Labels[LabelComponent] == componentMCP && info.Config.Labels[labelMCPName] == name {
				m.id, m.fingerprint = info.ID, info.Config.Labels[labelMCPConfig]
			}
		}
		return "", err
	}
	m.id, m.fingerprint = id, fingerprint // retain failed starts for lifecycle cleanup
	if err := b.startContainer(ctx, id); err != nil {
		return "", errors.Join(err, b.removeMCP(ctx, m, id))
	}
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
	}
	return nil
}

// Caller holds cleanupMu. Never forget a container whose removal failed.
func (b *DockerBackend) removeMCPs(ctx context.Context, tc *taskContainers) error {
	cctx, cancel := cleanupContext(ctx)
	defer cancel()
	var errs []error
	for name, m := range tc.mcps {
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
