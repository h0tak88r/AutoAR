package agent

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"sync"
	"time"
)

// toolAvailabilityHeader starts the code-owned runtime-tools block. The block is
// advisory, carries no target data, and is omitted when no recognized tool
// resolves so prompts without tools stay byte-for-byte unchanged.
const toolAvailabilityHeader = "[Runtime tools: checked in this environment, not a target fact.]"

// recognizedTools are the external security tools a worker may reach for. The
// order is the order the block lists them in, so output stays deterministic.
var recognizedTools = []string{
	"nmap", "nuclei", "httpx", "subfinder", "katana", "bbot",
	"ffuf", "dalfox", "sqlmap",
	"hydra", "ncrack", "john", "hashcat", "sshpass", "ssh-audit",
	"whois", "dig", "arp-scan", "netdiscover", "fping",
	"nikto", "gobuster", "feroxbuster", "dirb", "wfuzz",
	"wpscan", "masscan", "amass", "medusa", "dnsrecon",
	"nbtscan", "msfconsole", "searchsploit",
}

// toolSubstitutes maps a missing tool to installed tools that cover the same
// ground, in preference order. Only an installed substitute is suggested.
var toolSubstitutes = map[string][]string{
	"nikto":       {"nuclei", "httpx"},
	"gobuster":    {"ffuf"},
	"feroxbuster": {"ffuf"},
	"dirb":        {"ffuf"},
	"wfuzz":       {"ffuf"},
	"wpscan":      {"nuclei"},
	"masscan":     {"nmap"},
	"amass":       {"subfinder"},
	"medusa":      {"hydra", "ncrack"},
	"dnsrecon":    {"dig", "bbot"},
}

// toolAvailabilityProbeTimeoutMS is the runner-side timeout for the probe
// command. toolAvailabilityProbeGraceMS lets the runner answer after the probe
// itself times out; the caller applies the sum as a context deadline because the
// runner client has no HTTP timeout of its own and a stalled runner would
// otherwise block worker prompt construction indefinitely.
const (
	toolAvailabilityProbeTimeoutMS = 5000
	toolAvailabilityProbeGraceMS   = 1000
)

// toolAvailabilityCacheMaxTasks bounds the per-task sandbox probe cache. Worker
// starts are the only readers, so the oldest entry is evicted first once the
// cache is full and the map cannot grow with the number of tasks a long-lived
// server has seen.
const toolAvailabilityCacheMaxTasks = 128

type toolAvailabilityEntry struct {
	block    string
	cachedAt uint64
}

// toolAvailabilityCache holds the local probe result for the life of the
// process and the successful sandbox probes per task ID. A failed sandbox probe
// (including a context deadline) is not cached so a transient runner failure
// can retry on the next worker start.
var toolAvailabilityCache = struct {
	sync.Mutex
	sandbox   map[string]toolAvailabilityEntry
	nextStamp uint64
	localOK   bool
	local     string
}{sandbox: map[string]toolAvailabilityEntry{}}

// toolAvailabilityBlock returns the worker-prompt block for the task's actual
// executor: the worker container through the runner in required sandbox mode,
// otherwise the local PATH. In sandbox mode a missing sandbox context returns ""
// instead of probing the panel's PATH.
func toolAvailabilityBlock(ctx context.Context) string {
	if !SandboxRequired() {
		return localToolAvailability()
	}
	info, ok := SandboxRunInfoFromContext(ctx)
	if !ok {
		return ""
	}
	toolAvailabilityCache.Lock()
	entry, cached := toolAvailabilityCache.sandbox[info.TaskID]
	toolAvailabilityCache.Unlock()
	if cached {
		return entry.block
	}
	// Probe without holding the cache lock: a slow runner must not serialize
	// prompt construction for other tasks. Concurrent probes for the same task
	// may repeat; only a successful probe is cached.
	present, err := probeSandboxTools(ctx)
	if err != nil {
		return ""
	}
	block := renderToolAvailability(present)
	cacheSandboxToolAvailability(info.TaskID, block)
	return block
}

// cacheSandboxToolAvailability stores a successful probe result, evicting the
// oldest task entry when the cache is already at its bound.
func cacheSandboxToolAvailability(taskID, block string) {
	toolAvailabilityCache.Lock()
	defer toolAvailabilityCache.Unlock()
	if _, cached := toolAvailabilityCache.sandbox[taskID]; !cached && len(toolAvailabilityCache.sandbox) >= toolAvailabilityCacheMaxTasks {
		oldestID := ""
		var oldestStamp uint64
		for id, entry := range toolAvailabilityCache.sandbox {
			if oldestID == "" || entry.cachedAt < oldestStamp {
				oldestID, oldestStamp = id, entry.cachedAt
			}
		}
		delete(toolAvailabilityCache.sandbox, oldestID)
	}
	toolAvailabilityCache.nextStamp++
	toolAvailabilityCache.sandbox[taskID] = toolAvailabilityEntry{
		block:    block,
		cachedAt: toolAvailabilityCache.nextStamp,
	}
}

func localToolAvailability() string {
	toolAvailabilityCache.Lock()
	defer toolAvailabilityCache.Unlock()
	if !toolAvailabilityCache.localOK {
		toolAvailabilityCache.local = renderToolAvailability(probeTools(exec.LookPath))
		toolAvailabilityCache.localOK = true
	}
	return toolAvailabilityCache.local
}

func probeSandboxTools(ctx context.Context) (map[string]bool, error) {
	probeCtx, cancel := context.WithTimeout(ctx, time.Duration(toolAvailabilityProbeTimeoutMS+toolAvailabilityProbeGraceMS)*time.Millisecond)
	defer cancel()
	argv := []string{"sh", "-c", toolAvailabilityProbeCommand()}
	resp, err := execInSandbox(probeCtx, argv, "", toolAvailabilityProbeTimeoutMS, nil, false)
	if err != nil {
		return nil, err
	}
	if resp.TimedOut {
		return nil, errors.New("tool availability probe timed out")
	}
	if resp.ExitCode != 0 {
		return nil, fmt.Errorf("tool availability probe exited with code %d", resp.ExitCode)
	}
	reported := make(map[string]bool)
	for _, line := range strings.Split(resp.Stdout, "\n") {
		if name := strings.TrimSpace(line); name != "" {
			reported[name] = true
		}
	}
	present := make(map[string]bool, len(recognizedTools))
	for _, name := range recognizedTools {
		if reported[name] {
			present[name] = true
		}
	}
	return present, nil
}

func toolAvailabilityProbeCommand() string {
	return `for t in ` + strings.Join(recognizedTools, " ") + `; do command -v "$t" >/dev/null 2>&1 && printf '%s\n' "$t"; done; exit 0`
}

// probeTools reports which recognized tools exist for a lookup function.
func probeTools(lookPath func(string) (string, error)) map[string]bool {
	present := make(map[string]bool, len(recognizedTools))
	for _, name := range recognizedTools {
		if _, err := lookPath(name); err == nil {
			present[name] = true
		}
	}
	return present
}

// renderToolAvailability renders the block from a presence map. It is pure so
// tests cover every environment without probing a host or runner.
func renderToolAvailability(present map[string]bool) string {
	var have, missing []string
	for _, name := range recognizedTools {
		if present[name] {
			have = append(have, name)
			continue
		}
		entry := name
		for _, alt := range toolSubstitutes[name] {
			if present[alt] {
				entry += " (use " + alt + ")"
				break
			}
		}
		missing = append(missing, entry)
	}
	if len(have) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("\n\n")
	b.WriteString(toolAvailabilityHeader)
	b.WriteString("\nInstalled here: ")
	b.WriteString(strings.Join(have, ", "))
	b.WriteString(".\n")
	if len(missing) > 0 {
		b.WriteString("Not installed: ")
		b.WriteString(strings.Join(missing, ", "))
		b.WriteString(". Do not run these; use the installed equivalent or report the missing dependency.\n")
	}
	b.WriteString("Custom shell commands stay available for anything else.")
	return b.String()
}
