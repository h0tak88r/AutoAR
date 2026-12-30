package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/Autumn-27/artex/sandbox"
)

func envInt(name string, def int) int {
	if v := strings.TrimSpace(os.Getenv(name)); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			return n
		}
	}
	return def
}

func main() {
	taskID := strings.TrimSpace(os.Getenv("ARTEX_TASK_ID"))
	domains := sandbox.ParseCSV(os.Getenv("ARTEX_SCOPE_DOMAINS"))
	cidrs := sandbox.ParseCSV(os.Getenv("ARTEX_SCOPE_CIDRS"))
	needsUpstream := slices.Contains(cidrs, sandbox.EgressNeedsUpstream)
	cidrs = slices.DeleteFunc(cidrs, func(c string) bool { return c == sandbox.EgressNeedsUpstream })
	httpPort := envInt("ARTEX_PROXY_PORT", sandbox.DefaultProxyPort)
	socksPort := envInt("ARTEX_SOCKS_PORT", sandbox.DefaultSocksPort)
	logPath := strings.TrimSpace(os.Getenv("ARTEX_EGRESS_LOG_PATH"))
	if logPath == "" && taskID != "" {
		logPath = fmt.Sprintf("/app/data/tasks/%s/egress.jsonl", taskID)
	}

	logger := sandbox.NewEgressLogger(taskID, logPath, os.Stdout)
	defer logger.Close()

	policy, err := sandbox.NewEgressPolicy(taskID, domains, cidrs, logger)
	if err != nil {
		log.Fatalf("[egress-proxy] invalid scope policy: %v", err)
	}
	// Ranges no scope may open, set by both backends (loopback, link-local,
	// metadata; cluster ranges, or the Docker networks and bridge gateways).
	for _, c := range sandbox.ParseCSV(os.Getenv("ARTEX_NEVER_CIDRS")) {
		pfx, err := netip.ParsePrefix(c)
		if err != nil {
			log.Fatalf("[egress-proxy] invalid ARTEX_NEVER_CIDRS entry %q: %v", c, err)
		}
		policy.Never = append(policy.Never, pfx.Masked())
	}
	if adbEndpoints, dropped := sandbox.ParseADBAllowEndpoints(os.Getenv(sandbox.EnvADBAllowEndpoints)); len(adbEndpoints) > 0 || len(dropped) > 0 {
		if len(dropped) > 0 {
			log.Printf("[egress-proxy] ignoring invalid %s entries: %s", sandbox.EnvADBAllowEndpoints, strings.Join(dropped, ","))
		}
		policy.ADBEndpoints = adbEndpoints
	}
	if serial := strings.TrimSpace(os.Getenv(sandbox.EnvADBSerial)); serial != "" {
		if !sandbox.ValidADBSerial(serial) {
			log.Fatalf("[egress-proxy] invalid %s %q: expected one device serial", sandbox.EnvADBSerial, serial)
		}
		policy.ADBSerial = serial
	} else if len(policy.ADBEndpoints) > 0 {
		log.Printf("[egress-proxy] %s is not set; ADB protocol streams on configured endpoints will be refused", sandbox.EnvADBSerial)
	}
	var deny []sandbox.DenyRule
	if raw := strings.TrimSpace(os.Getenv("ARTEX_DENY_RULES")); raw != "" {
		if err := json.Unmarshal([]byte(raw), &deny); err != nil {
			log.Fatalf("[egress-proxy] invalid ARTEX_DENY_RULES: %v", err)
		}
	}
	if err := policy.SetDeny(deny); err != nil {
		log.Fatalf("[egress-proxy] invalid deny policy: %v", err)
	}
	// Going on without the operator's proxy would send the task's traffic from
	// the address of this host, so a value that cannot be used ends the process.
	upstreamProxy := strings.TrimSpace(os.Getenv(sandbox.EnvEgressUpstreamProxy))
	if needsUpstream && upstreamProxy == "" {
		log.Fatalf("[egress-proxy] ARTEX_SCOPE_CIDRS has the entry %q, but %s is empty", sandbox.EgressNeedsUpstream, sandbox.EnvEgressUpstreamProxy)
	}
	if upstreamProxy != "" {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		err := policy.UseUpstreamProxy(ctx, upstreamProxy)
		cancel()
		if err != nil {
			log.Fatalf("[egress-proxy] %v", err)
		}
	}
	// Only next to the log that the runner names: the default above is inside the task
	// directory, where the worker could write a list of its own.
	if named := strings.TrimSpace(os.Getenv("ARTEX_EGRESS_LOG_PATH")); named != "" {
		policy.TunnelsPath = filepath.Join(filepath.Dir(named), sandbox.TunnelsFile)
	}
	proxy := sandbox.NewEgressProxy(policy)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// Traffic capture: the HTTP proxy hands allowed requests to the recording
	// proxy, which sends them back through the direct leg. The direct leg is
	// the same policy without the chain (sandbox.CaptureChain).
	if upstream := strings.TrimSpace(os.Getenv(sandbox.EnvCaptureUpstream)); upstream != "" {
		directPort := envInt("ARTEX_CAPTURE_DIRECT_PORT", sandbox.DefaultCaptureDirectPort)
		// The recording proxy opens the chain only for its capture token:
		// without one every allowed request would be refused there.
		token := strings.TrimSpace(os.Getenv(sandbox.EnvCaptureToken))
		if token == "" {
			log.Fatalf("[egress-proxy] %s is set without %s", sandbox.EnvCaptureUpstream, sandbox.EnvCaptureToken)
		}
		proxy.Capture = &sandbox.CaptureChain{Upstream: upstream, DirectPort: directPort, Token: token, TaskID: taskID}
		direct := sandbox.NewEgressProxy(policy)
		direct.LogPrefix = "capture-"
		direct.FromRecorder = true
		// Every request the recording proxy sends to the direct leg carries this
		// token; the direct leg refuses one without it, so a worker that opens the
		// direct-leg port itself gets no egress past it.
		direct.CaptureDirectToken = token
		directAddr := fmt.Sprintf(":%d", directPort)
		go func() {
			if err := direct.ListenAndServe(ctx, directAddr, ""); err != nil {
				log.Fatalf("[egress-proxy] capture direct leg failed: %v", err)
			}
		}()
		log.Printf("[egress-proxy] task=%s traffic capture via %s, direct leg %s", taskID, upstream, directAddr)
	}

	panelDialToken := strings.TrimSpace(os.Getenv(sandbox.EnvPanelDialToken))
	panelDialPortRaw := strings.TrimSpace(os.Getenv(sandbox.EnvPanelDialPort))
	if panelDialToken != "" || panelDialPortRaw != "" {
		panelDialPort := envInt(sandbox.EnvPanelDialPort, sandbox.DefaultPanelDialPort)
		panelProxy, err := sandbox.NewPanelDialProxy(policy, panelDialToken)
		if err != nil {
			log.Fatalf("[egress-proxy] %v", err)
		}
		panelAddr := fmt.Sprintf(":%d", panelDialPort)
		go func() {
			if err := panelProxy.ListenAndServe(ctx, panelAddr, ""); err != nil {
				log.Fatalf("[egress-proxy] panel dial listener failed: %v", err)
			}
		}()
		log.Printf("[egress-proxy] task=%s panel-dial=%s", taskID, panelAddr)
	}

	httpAddr := fmt.Sprintf(":%d", httpPort)
	socksAddr := fmt.Sprintf(":%d", socksPort)
	log.Printf("[egress-proxy] task=%s http=%s socks5=%s domains=%d cidrs=%d never=%d deny=%d adb=%d adb_serial=%t upstream_proxy=%t", taskID, httpAddr, socksAddr, len(domains), len(cidrs), len(policy.Never), len(deny), len(policy.ADBEndpoints), policy.ADBSerial != "", upstreamProxy != "")
	if err := proxy.ListenAndServe(ctx, httpAddr, socksAddr); err != nil {
		log.Fatalf("[egress-proxy] failed: %v", err)
	}
}
