// Package portmonitor watches the open ports of a domain, host or IP on a
// schedule. A domain covers itself plus the live subdomains AutoAR already
// knows (no new enumeration), capped at HostCap hosts. Each run is one naabu
// connect scan of the top ports at a polite rate (the same naabu library the
// Port Surface corpus scan uses), and at most one port-monitor scan runs at a
// time. The first successful run of a target only records a baseline; later
// runs record every opened or closed port in monitor_changes and send one bell
// notification and one Discord message per run.
package portmonitor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"sort"
	"strings"
	"time"

	"github.com/h0tak88r/AutoAR/internal/db"
	naabutool "github.com/h0tak88r/AutoAR/internal/tools/naabu"
	"github.com/h0tak88r/AutoAR/internal/utils"
)

const (
	// HostCap is the most hosts one target scans per run.
	HostCap = 500
	// DefaultIntervalSeconds is the schedule a new target gets (12 hours).
	DefaultIntervalSeconds = 12 * 3600

	// A host that answered on no port at all is more often unreachable for a
	// moment (DNS, routing) than really closed: its ports count as closed only
	// after this many silent runs in a row. A host that still answers on some
	// port closes the others at once.
	silentRunsBeforeClose = 2

	// maxChangeRows caps the monitor_changes rows one run writes; the webhook
	// and the notification still carry the full counts.
	maxChangeRows = 200
	// maxAlertLines caps the ports listed per section of the Discord message.
	maxAlertLines = 20

	// scanRate / scanThreads keep the monitor polite: one target's scan is
	// spread over its hosts at this many probes per second.
	scanRate    = 300
	scanThreads = 25

	// retryAfterFailure is the longest wait after a failed run (a shorter
	// interval wins).
	retryAfterFailure = 30 * time.Minute
)

// AllowedIntervals are the schedules a target may use: 6, 12 or 24 hours.
var AllowedIntervals = []int{6 * 3600, 12 * 3600, 24 * 3600}

// ValidInterval reports whether seconds is one of AllowedIntervals.
func ValidInterval(seconds int) bool {
	for _, s := range AllowedIntervals {
		if s == seconds {
			return true
		}
	}
	return false
}

// Kinds of target.
const (
	KindDomain = "domain" // a registrable domain (example.com)
	KindHost   = "host"   // a subdomain (api.example.com)
	KindIP     = "ip"
)

// NormalizeTarget turns what a user typed (a domain, host, URL or IP) into the
// stored target and its kind. CIDR ranges and wildcards are refused: the
// monitor watches named hosts, not address blocks.
func NormalizeTarget(raw string) (string, string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", "", errors.New("enter a domain, host or IP")
	}
	if _, _, err := net.ParseCIDR(s); err == nil {
		return "", "", errors.New("address ranges are not supported; add a single host or IP")
	}
	if strings.Contains(s, "*") {
		return "", "", errors.New("wildcards are not supported; add the domain itself (its live subdomains are included)")
	}
	if ip := net.ParseIP(strings.Trim(s, "[]")); ip != nil {
		return ip.String(), KindIP, nil
	}
	h := utils.HostOf(s)
	if ip := net.ParseIP(h); ip != nil {
		return ip.String(), KindIP, nil
	}
	h = db.SanitizeHostname(h)
	if h == "" {
		return "", "", fmt.Errorf("%q is not a domain, host or IP", raw)
	}
	if utils.RootDomain(h) == h {
		return h, KindDomain, nil
	}
	return h, KindHost, nil
}

// SelectHosts is the scan list of a target: the target itself first, then
// (with includeSubs) every known host under it, shallow names first and then
// alphabetically, so the same hosts are picked each run. It returns at most
// limit hosts and the number there were before the cap.
func SelectHosts(target string, includeSubs bool, known []string, limit int) ([]string, int) {
	target = strings.ToLower(strings.TrimSpace(target))
	seen := map[string]bool{target: true}
	var subs []string
	if includeSubs && net.ParseIP(target) == nil {
		suffix := "." + target
		for _, k := range known {
			h := db.SanitizeHostname(k)
			if h == "" || seen[h] || strings.Contains(h, "*") || !strings.HasSuffix(h, suffix) {
				continue
			}
			seen[h] = true
			subs = append(subs, h)
		}
	}
	sort.Slice(subs, func(i, j int) bool {
		di, dj := strings.Count(subs[i], "."), strings.Count(subs[j], ".")
		if di != dj {
			return di < dj
		}
		return subs[i] < subs[j]
	})
	hosts := append([]string{target}, subs...)
	total := len(hosts)
	if limit > 0 && len(hosts) > limit {
		hosts = hosts[:limit]
	}
	return hosts, total
}

// DiffResult sorts a target's previously open ports against one scan.
type DiffResult struct {
	Opened []db.PortMonitorPort // open now, not open before
	Seen   []db.PortMonitorPort // open before and now
	Missed []db.PortMonitorPort // open before; the host answered nothing this run
	Closed []db.PortMonitorPort // open before, not now
}

// Diff compares the ports open before (prev; closed rows are ignored) with
// what one scan found. Only what the scan probed is judged: a port of a host
// that was not scanned this run (dropped by the cap or no longer live), or a
// port outside the probed list, stays as it was.
func Diff(prev, current []db.PortMonitorPort, scannedHosts map[string]bool, scannedPorts map[int]bool) DiffResult {
	type key struct {
		host string
		port int
	}
	cur := make(map[key]db.PortMonitorPort, len(current))
	answered := make(map[string]bool)
	for _, c := range current {
		if !scannedHosts[c.Host] {
			continue
		}
		cur[key{c.Host, c.Port}] = c
		answered[c.Host] = true
	}
	var r DiffResult
	wasOpen := make(map[key]bool, len(prev))
	for _, p := range prev {
		if p.ClosedAt != 0 {
			continue
		}
		k := key{p.Host, p.Port}
		wasOpen[k] = true
		if !scannedHosts[p.Host] || (len(scannedPorts) > 0 && !scannedPorts[p.Port]) {
			continue
		}
		switch {
		case hasKey(cur, k):
			r.Seen = append(r.Seen, p)
		case answered[p.Host] || p.Misses+1 >= silentRunsBeforeClose:
			r.Closed = append(r.Closed, p)
		default:
			r.Missed = append(r.Missed, p)
		}
	}
	for k, c := range cur {
		if !wasOpen[k] {
			r.Opened = append(r.Opened, c)
		}
	}
	for _, list := range [][]db.PortMonitorPort{r.Opened, r.Seen, r.Missed, r.Closed} {
		sortPorts(list)
	}
	return r
}

func hasKey[K comparable, V any](m map[K]V, k K) bool {
	_, ok := m[k]
	return ok
}

func sortPorts(ps []db.PortMonitorPort) {
	sort.Slice(ps, func(i, j int) bool {
		if ps[i].Host != ps[j].Host {
			return ps[i].Host < ps[j].Host
		}
		return ps[i].Port < ps[j].Port
	})
}

// Hooks, swapped in tests.
var (
	scanFunc       = naabuScan
	liveHostsFunc  = knownLiveHosts
	webhookFunc    = func(msg string) error { return utils.DiscordText("monitor_ports", msg) }
	nowFunc        = time.Now
	corpusPortFunc = db.UpsertHostPort
)

// naabuScan probes hosts with the naabu library and reports the open ports and
// the port list it probed.
func naabuScan(ctx context.Context, hosts []string, topPorts string) ([]db.PortMonitorPort, []int, error) {
	res, err := naabutool.ScanHosts(ctx, hosts, naabutool.HostScanOptions{
		TopPorts: topPorts, Rate: scanRate, Threads: scanThreads,
	})
	if err != nil {
		return nil, nil, err
	}
	out := make([]db.PortMonitorPort, 0, len(res.Open))
	for _, p := range res.Open {
		out = append(out, db.PortMonitorPort{Host: p.Host, Port: p.Port, Protocol: p.Protocol})
	}
	return out, res.Ports, nil
}

// knownLiveHosts lists the live subdomains AutoAR has stored under target's
// registrable domain (and under target itself when it was scanned as a root).
func knownLiveHosts(target string) []string {
	roots := []string{target}
	if r := utils.RootDomain(target); r != "" && r != target {
		roots = append(roots, r)
	}
	var out []string
	for _, r := range roots {
		subs, err := db.ListLiveSubdomains(r)
		if err != nil {
			continue
		}
		for _, s := range subs {
			out = append(out, s.Subdomain)
		}
	}
	return out
}

// scanDeadline bounds one run: three times the time the probes need at the
// polite rate, plus five minutes, at most three hours.
func scanDeadline(hosts int, topPorts string) time.Duration {
	ports := 100
	if topPorts == "1000" {
		ports = 1000
	}
	d := time.Duration(hosts*ports/scanRate)*3*time.Second + 5*time.Minute
	if d > 3*time.Hour {
		d = 3 * time.Hour
	}
	return d
}

// RunSummary is what one run did.
type RunSummary struct {
	Hosts    int
	Total    int
	Baseline bool
	Diff     DiffResult
}

// webPorts are left out of the Port Surface corpus (host_ports), which the
// corpus scan fills with non-web ports only; the monitor itself keeps them.
var webPorts = map[int]bool{80: true, 443: true, 8080: true, 8443: true}

// runTarget scans one target and records the outcome. A failed run changes
// no ports: it notes the error and schedules a retry, so the target's next
// run time always moves forward.
func runTarget(ctx context.Context, t *db.PortMonitorTarget, onHosts func(int)) (*RunSummary, error) {
	sum, err := scanAndRecord(ctx, t, onHosts)
	if err != nil {
		interval := time.Duration(t.IntervalSeconds) * time.Second
		retry := retryAfterFailure
		if interval > 0 && interval < retry {
			retry = interval
		}
		at := nowFunc()
		if rerr := db.RecordPortMonitorFailure(t.ID, err.Error(), at.Unix(), at.Add(retry).Unix()); rerr != nil {
			log.Printf("[port-monitor] %s: could not record failure: %v", t.Target, rerr)
		}
		return nil, err
	}
	return sum, nil
}

func scanAndRecord(ctx context.Context, t *db.PortMonitorTarget, onHosts func(int)) (*RunSummary, error) {
	start := nowFunc()
	includeSubs := t.Kind != KindIP && t.IncludeSubdomains
	var known []string
	if includeSubs {
		known = liveHostsFunc(t.Target)
	}
	hosts, total := SelectHosts(t.Target, includeSubs, known, HostCap)
	if onHosts != nil {
		onHosts(len(hosts))
	}
	sctx, cancel := context.WithTimeout(ctx, scanDeadline(len(hosts), t.TopPorts))
	defer cancel()
	current, probed, err := scanFunc(sctx, hosts, t.TopPorts)
	if err != nil {
		return nil, err
	}
	prev, err := db.PortMonitorOpenPorts(t.ID)
	if err != nil {
		return nil, err
	}
	scannedHosts := make(map[string]bool, len(hosts))
	for _, h := range hosts {
		scannedHosts[h] = true
	}
	scannedPorts := make(map[int]bool, len(probed))
	for _, p := range probed {
		scannedPorts[p] = true
	}
	for i := range current {
		current[i].Host = strings.ToLower(strings.TrimSpace(current[i].Host))
	}
	d := Diff(prev, current, scannedHosts, scannedPorts)
	end := nowFunc()
	interval := t.IntervalSeconds
	if interval <= 0 {
		interval = DefaultIntervalSeconds
	}
	baseline := t.Runs == 0
	run := db.PortMonitorRun{
		At:           end.Unix(),
		DurationSec:  int(end.Sub(start).Seconds()),
		NextRunAt:    end.Add(time.Duration(interval) * time.Second).Unix(),
		HostsTotal:   total,
		HostsScanned: len(hosts),
		HostCapHit:   total > len(hosts),
		Baseline:     baseline,
		Opened:       d.Opened,
		Seen:         d.Seen,
		Missed:       d.Missed,
		Closed:       d.Closed,
	}
	if err := db.SavePortMonitorRun(t.ID, run); err != nil {
		return nil, err
	}
	// Feed the Port Surface corpus as well, so monitored hosts show up there.
	for _, p := range current {
		if scannedHosts[p.Host] && !webPorts[p.Port] {
			_ = corpusPortFunc(p.Host, p.Port, "tcp", run.At)
		}
	}
	if !baseline && len(d.Opened)+len(d.Closed) > 0 {
		alert(t, d, len(hosts))
	}
	return &RunSummary{Hosts: len(hosts), Total: total, Baseline: baseline, Diff: d}, nil
}

// alert records the changes of one run: a monitor_changes row per port (up to
// maxChangeRows), one Discord message and one bell notification.
func alert(t *db.PortMonitorTarget, d DiffResult, hostsScanned int) {
	openNow := -1
	if cur, err := db.GetPortMonitorTarget(t.ID); err == nil {
		openNow = cur.OpenPorts
	}
	err := webhookFunc(webhookMessage(t.Target, d, hostsScanned, openNow))
	if err != nil {
		log.Printf("[port-monitor] %s: webhook: %v", t.Target, err)
	}
	notified := err == nil
	rows := 0
	record := func(kind string, ps []db.PortMonitorPort) {
		for _, p := range ps {
			if rows >= maxChangeRows {
				return
			}
			detail, _ := json.Marshal(map[string]any{
				"target": t.Target, "host": p.Host, "port": p.Port, "service": db.ServiceName(p.Port),
			})
			if err := db.InsertMonitorChange(&db.MonitorChange{
				TargetType: "ports", TargetID: int(t.ID), Domain: p.Host,
				ChangeType: kind, Detail: string(detail), Notified: notified,
			}); err != nil {
				log.Printf("[port-monitor] %s: record change: %v", t.Target, err)
				return
			}
			rows++
		}
	}
	record("port_opened", d.Opened)
	record("port_closed", d.Closed)
	if err := db.CreateNotification(db.Notification{
		Kind:  "port_monitor",
		Title: "Ports changed on " + t.Target,
		Body:  notificationBody(d),
		Link:  "/monitor",
	}); err != nil {
		log.Printf("[port-monitor] %s: notification: %v", t.Target, err)
	}
}

func portLabel(p db.PortMonitorPort) string {
	s := fmt.Sprintf("%s:%d", p.Host, p.Port)
	if svc := db.ServiceName(p.Port); svc != "" {
		s += " (" + svc + ")"
	}
	return s
}

func webhookMessage(target string, d DiffResult, hostsScanned, openNow int) string {
	var b strings.Builder
	fmt.Fprintf(&b, "[PORTS] **Port monitor** — `%s`: %d opened, %d closed\n", target, len(d.Opened), len(d.Closed))
	section := func(label string, ps []db.PortMonitorPort) {
		if len(ps) == 0 {
			return
		}
		fmt.Fprintf(&b, "**%s (%d):**\n", label, len(ps))
		for i, p := range ps {
			if i == maxAlertLines {
				fmt.Fprintf(&b, "… +%d more\n", len(ps)-i)
				break
			}
			fmt.Fprintf(&b, "- `%s`\n", portLabel(p))
		}
	}
	section("Opened", d.Opened)
	section("Closed", d.Closed)
	if openNow >= 0 {
		fmt.Fprintf(&b, "Hosts scanned: %d · open ports now: %d", hostsScanned, openNow)
	} else {
		fmt.Fprintf(&b, "Hosts scanned: %d", hostsScanned)
	}
	return b.String()
}

func notificationBody(d DiffResult) string {
	var parts []string
	for _, p := range d.Opened {
		parts = append(parts, "+"+portLabel(p))
	}
	for _, p := range d.Closed {
		parts = append(parts, "-"+portLabel(p))
	}
	more := ""
	if len(parts) > 6 {
		more = fmt.Sprintf(" … +%d more", len(parts)-6)
		parts = parts[:6]
	}
	return fmt.Sprintf("%d opened, %d closed: %s%s", len(d.Opened), len(d.Closed), strings.Join(parts, ", "), more)
}
