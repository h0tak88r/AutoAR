package naabu

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/projectdiscovery/goflags"
	naaburesult "github.com/projectdiscovery/naabu/v2/pkg/result"
	"github.com/projectdiscovery/naabu/v2/pkg/runner"
)

// HostScanOptions tunes ScanHosts. Zero values take the polite defaults
// below, which suit a scheduled monitor rather than a one-off corpus sweep.
type HostScanOptions struct {
	TopPorts string        // "100" (default) or "1000"
	Rate     int           // probes per second across the whole scan
	Threads  int           // connect workers
	Timeout  time.Duration // per-probe connect timeout
}

const (
	defaultHostScanRate    = 300
	defaultHostScanThreads = 25
	defaultHostScanTimeout = 2 * time.Second
)

// HostScanResult is what one ScanHosts call found: every open port, and the
// port list that was probed on each host (so a caller can tell "closed" from
// "not probed").
type HostScanResult struct {
	Open  []PortOpen
	Ports []int
}

// NormalizeTopPorts maps "" to naabu's default top-100 list and refuses
// anything but the two lists a monitor offers.
func NormalizeTopPorts(top string) (string, error) {
	switch strings.TrimSpace(top) {
	case "", "100":
		return "100", nil
	case "1000":
		return "1000", nil
	}
	return "", fmt.Errorf("top ports must be 100 or 1000, not %q", top)
}

// TopPortList returns the ports naabu probes for a top-ports setting.
func TopPortList(top string) ([]int, error) {
	top, err := NormalizeTopPorts(top)
	if err != nil {
		return nil, err
	}
	parsed, err := runner.ParsePorts(&runner.Options{TopPorts: top})
	if err != nil {
		return nil, err
	}
	out := make([]int, 0, len(parsed))
	seen := make(map[int]bool, len(parsed))
	for _, p := range parsed {
		if p == nil || seen[p.Port] {
			continue
		}
		seen[p.Port] = true
		out = append(out, p.Port)
	}
	sort.Ints(out)
	return out, nil
}

// ScanHosts runs one naabu connect scan (the same library ScanFromFile uses)
// over hosts and returns every open port, web ports included. Unlike
// ScanFromFile it takes a context, so a scan that hits its deadline returns an
// error instead of a partial result that would look like closed ports.
func ScanHosts(ctx context.Context, hosts []string, opt HostScanOptions) (*HostScanResult, error) {
	top, err := NormalizeTopPorts(opt.TopPorts)
	if err != nil {
		return nil, err
	}
	ports, err := TopPortList(top)
	if err != nil {
		return nil, err
	}
	clean := make([]string, 0, len(hosts))
	seenHost := make(map[string]bool, len(hosts))
	for _, h := range hosts {
		h = bareHost(h)
		if h == "" || seenHost[h] {
			continue
		}
		seenHost[h] = true
		clean = append(clean, h)
	}
	if len(clean) == 0 {
		return nil, fmt.Errorf("no hosts to scan")
	}
	if opt.Rate <= 0 {
		opt.Rate = defaultHostScanRate
	}
	if opt.Threads <= 0 {
		opt.Threads = defaultHostScanThreads
	}
	if opt.Timeout <= 0 {
		opt.Timeout = defaultHostScanTimeout
	}

	var mu sync.Mutex
	found := make(map[string]PortOpen)
	addresses := map[string][]string{}
	onResult := func(hr *naaburesult.HostResult) {
		if hr == nil {
			return
		}
		host := bareHost(hr.Host)
		if host == "" {
			host = bareHost(hr.IP)
		}
		if host == "" {
			return
		}
		mu.Lock()
		defer mu.Unlock()
		addresses[host] = append(addresses[host], hr.IP)
		for _, p := range hr.Ports {
			if p == nil || p.Port <= 0 || p.Port > 65535 {
				continue
			}
			key := fmt.Sprintf("%s:%d", host, p.Port)
			found[key] = PortOpen{Host: host, Port: p.Port, Protocol: "tcp"}
		}
	}

	options := &runner.Options{
		Host:               goflags.StringSlice(clean),
		ScanType:           "c", // connect scan: no raw-socket privileges needed
		TopPorts:           top,
		Rate:               opt.Rate,
		Threads:            opt.Threads,
		Timeout:            opt.Timeout,
		Retries:            1,
		Silent:             true,
		DisableStdout:      true,
		DisableUpdateCheck: true,
		OnResult:           onResult,
	}
	r, err := runner.NewRunner(options)
	if err != nil {
		return nil, fmt.Errorf("failed to create naabu runner: %w", err)
	}
	defer r.Close()

	runErr := r.RunEnumeration(ctx)
	db.KeepAddresses(addresses)
	if ctx.Err() != nil {
		return nil, fmt.Errorf("naabu scan stopped: %w", ctx.Err())
	}
	if runErr != nil {
		return nil, fmt.Errorf("naabu scan failed: %w", runErr)
	}

	out := &HostScanResult{Ports: ports, Open: make([]PortOpen, 0, len(found))}
	for _, p := range found {
		out.Open = append(out.Open, p)
	}
	sort.Slice(out.Open, func(i, j int) bool {
		if out.Open[i].Host != out.Open[j].Host {
			return out.Open[i].Host < out.Open[j].Host
		}
		return out.Open[i].Port < out.Open[j].Port
	})
	return out, nil
}

// bareHost strips a scheme, path and port from a host or URL, lower-cased.
// A bare IPv6 address is left as it is.
func bareHost(s string) string {
	h := strings.ToLower(strings.TrimSpace(s))
	h = strings.TrimPrefix(strings.TrimPrefix(h, "https://"), "http://")
	if i := strings.IndexAny(h, "/?#"); i >= 0 {
		h = h[:i]
	}
	if strings.HasPrefix(h, "[") {
		if i := strings.Index(h, "]"); i > 0 {
			return h[1:i]
		}
	}
	if strings.Count(h, ":") == 1 {
		h = h[:strings.Index(h, ":")]
	}
	return strings.TrimSuffix(h, ".")
}
