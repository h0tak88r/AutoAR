package agent

import (
	"net/netip"
	"strconv"
	"sync"

	"github.com/Autumn-27/artex/intercept"
)

type sandboxProxyEntry struct {
	name     string
	addrs    map[string]bool
	revision int64
}

var (
	sandboxProxyMu sync.RWMutex
	// sandboxProxies maps a task ID to its sandbox egress proxy identity: its
	// stable name and the latest addresses reported by the runner.
	sandboxProxies = map[string]*sandboxProxyEntry{}
)

// recordSandboxProxyName records the stable name of a task's sandbox egress
// proxy without disturbing its currently reported addresses.
func recordSandboxProxyName(taskID, name string) {
	if _, err := strconv.ParseInt(taskID, 10, 64); err != nil {
		return
	}
	key, ok := sandboxProxyKey(name)
	if !ok {
		return
	}
	sandboxProxyMu.Lock()
	defer sandboxProxyMu.Unlock()
	entry := sandboxProxies[taskID]
	if entry == nil {
		entry = &sandboxProxyEntry{}
		sandboxProxies[taskID] = entry
	}
	entry.name = key
}

// recordSandboxProxy replaces the runner-reported addresses of a task's
// sandbox egress proxy, keeping its stable name intact so a proxy rotation
// stops treating the retired IP as infrastructure. Only a numeric task ID is
// recorded: a retest sandbox ID never names one.
//
// Responses can arrive out of order, so a report with a lower revision than
// the one recorded is dropped: it would bring back a retired address. An equal
// revision replaces the addresses, since it describes the same proxy instance
// and may carry an address an earlier inspect missed. Revision 0 comes from an
// older runner. It cannot be ordered against a numbered report, so it is dropped
// once the task has one; until then such reports are applied in the order they
// arrive.
func recordSandboxProxy(taskID string, revision int64, hosts ...string) {
	if _, err := strconv.ParseInt(taskID, 10, 64); err != nil {
		return
	}
	if len(hosts) == 0 {
		return
	}
	addrs := make(map[string]bool, len(hosts))
	for _, h := range hosts {
		if key, ok := sandboxProxyKey(h); ok {
			addrs[key] = true
		}
	}
	sandboxProxyMu.Lock()
	defer sandboxProxyMu.Unlock()
	entry := sandboxProxies[taskID]
	if entry == nil {
		entry = &sandboxProxyEntry{}
		sandboxProxies[taskID] = entry
	}
	if revision < entry.revision {
		return
	}
	entry.revision = revision
	entry.addrs = addrs
}

// isSandboxProxy reports whether raw (a host, host:port, URL, IP literal or
// single-address CIDR) is the task's own sandbox egress proxy.
func isSandboxProxy(taskID int64, raw string) bool {
	key, ok := sandboxProxyKey(raw)
	if !ok {
		return false
	}
	sandboxProxyMu.RLock()
	defer sandboxProxyMu.RUnlock()
	entry := sandboxProxies[strconv.FormatInt(taskID, 10)]
	if entry == nil {
		return false
	}
	return key == entry.name || entry.addrs[key]
}

func isADBEndpoint(v string) bool {
	return intercept.IsADBEndpoint(v)
}

// sandboxProxyHosts returns the addresses the runner last reported for a task's
// sandbox egress proxy. A retired address is dropped once a response reports
// the new one, since another container on the task network may then hold it;
// a command is checked against what was reported before it runs.
func sandboxProxyHosts(taskID int64) []string {
	sandboxProxyMu.RLock()
	defer sandboxProxyMu.RUnlock()
	entry := sandboxProxies[strconv.FormatInt(taskID, 10)]
	if entry == nil {
		return nil
	}
	hosts := make([]string, 0, len(entry.addrs))
	for h := range entry.addrs {
		hosts = append(hosts, h)
	}
	return hosts
}

func notSandboxProxy(taskID int64, v string) string {
	if isSandboxProxy(taskID, v) || isADBEndpoint(v) {
		return ""
	}
	return v
}

func sandboxProxyKey(raw string) (string, bool) {
	t, ok := intercept.NormalizeTarget(raw)
	if !ok {
		return "", false
	}
	if p, err := netip.ParsePrefix(t.Host); err == nil && p.IsSingleIP() {
		return p.Addr().String(), true
	}
	return t.Host, true
}
