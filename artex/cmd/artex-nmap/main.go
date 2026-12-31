// Command artex-nmap is installed as /usr/local/bin/nmap in the task worker
// image (Dockerfile.worker), ahead of the stock /usr/bin/nmap on the worker
// PATH. The worker has no default route: its only way out is the task egress
// proxy, which applies the task scope, the never-list and the audit log. Stock
// nmap ignores ALL_PROXY, so its connect scan fails with net-unreach and an
// open port reads "filtered" (#1060).
//
// This command runs the TCP connect scan itself, one SOCKS5 CONNECT through
// the task proxy named by ALL_PROXY per target and port, so the proxy still
// decides every connection. The proxy answers with distinct RFC 1928 reply
// codes, and the scan reports what each one proves: 0x00 (connection made)
// is open, 0x05 (the target refused the connection) is closed, and every
// other code is inconclusive, never closed or filtered. That includes 0x02
// (not allowed by ruleset: out of scope or denylisted), so a denied target
// cannot be told from a filtered one and neither is reported as closed.
// Raw SYN, UDP, ICMP and other raw-packet modes are refused: the worker
// cannot send raw packets. A run is bounded in connections, in flight, per
// probe and in total.
//
// The engine image has it too (/app/guard-bin/nmap) for commands behind the scope
// guard, where a direct connection always succeeds up to the guard.
package main

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	maxProbes       = 1024 // connections through the proxy per run
	defaultInFlight = 16
	defaultTopPorts = 1000
	listThreshold   = 25 // non-open ports listed one by one up to this count
	stateOpen       = "open"
	stateClosed     = "closed"
	stateUnknown    = "inconclusive"

	// Reasons of the ports that have no answer because the run reached
	// scanBudget or was stopped: never probed, or cut off during the probe.
	reasonNotScanned = "not-scanned"
	reasonTimeLimit  = "time-limit"
)

// Test seams.
var (
	probeTimeout = 10 * time.Second
	scanBudget   = 5 * time.Minute
	servicesPath = "/usr/share/nmap/nmap-services"
)

const supportedHelp = "Supported: -sT -Pn -n -6 -p <ports> -oN <file> -oX <file> --open --reason -v -d -T<0-5> --max-rate <n> --max-retries <n> --unprivileged, and IP address or host name targets."

const bypassNote = "Do not run /usr/bin/nmap instead: its connections cannot leave directly either, so the port states it prints are not evidence."

// rawModes are the nmap options that need raw packets or ICMP.
var rawModes = map[string]string{
	"-sS": "raw TCP SYN scan", "-sU": "UDP scan", "-sA": "TCP ACK scan", "-sW": "TCP window scan",
	"-sM": "TCP Maimon scan", "-sN": "TCP null scan", "-sF": "TCP FIN scan", "-sX": "TCP Xmas scan",
	"-sY": "SCTP INIT scan", "-sZ": "SCTP COOKIE-ECHO scan", "-sO": "IP protocol scan", "-sI": "idle scan",
	"-sn": "ping scan (ICMP/ARP)", "-sP": "ping scan (ICMP/ARP)",
	"-PE": "ICMP echo ping", "-PP": "ICMP timestamp ping", "-PM": "ICMP netmask ping", "-PO": "IP protocol ping",
	"-PU": "UDP ping", "-PY": "SCTP ping", "-PS": "TCP SYN ping", "-PA": "TCP ACK ping", "-PR": "ARP ping",
	"-O": "OS detection", "-A": "aggressive scan (OS detection, traceroute)", "--traceroute": "traceroute",
	"--privileged": "raw-socket mode", "--send-eth": "raw ethernet frames", "--send-ip": "raw IP packets",
}

type options struct {
	args       []string
	ports      []int
	targets    []string
	xmlPath    string
	normalPath string
	openOnly   bool
	inFlight   int
	maxRate    float64
	cutOff     string // what ended a run that has unscanned ports
}

type result struct {
	target string
	port   int
	state  string
	reason string
	proxy  bool // a TCP connection to the proxy was made
}

func main() {
	// The runner ends a call that is over its timeout with SIGTERM and kills it 5
	// seconds later. The default timeout of a Bash call is shorter than
	// scanBudget, so the scan stops on the signal and still prints its report.
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()
	os.Exit(run(ctx, os.Args[1:], os.Getenv, os.Stdout, os.Stderr))
}

func run(ctx context.Context, args []string, getenv func(string) string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "-V" || args[0] == "--version" {
		fmt.Fprintf(stdout, "nmap (ARTEX task-proxy TCP connect scan)\nRuns TCP connect scans through the task egress proxy (ALL_PROXY).\n%s\n%s\n", supportedHelp, bypassNote)
		return 0
	}
	services, top := loadServices(servicesPath)
	opts, err := parseArgs(args, top)
	if err != nil {
		fmt.Fprintf(stderr, "nmap (ARTEX task-proxy scan): %v\nNothing was scanned.\n", err)
		return 1
	}
	proxy, err := proxyAddr(getenv)
	if err != nil {
		msg := fmt.Sprintf("no task proxy path: %v. No target was reached, so this scan is INCONCLUSIVE: it is not evidence that any port is closed or filtered or that no port is open. %s", err, bypassNote)
		fmt.Fprintf(stdout, "nmap (ARTEX task-proxy scan): %s\n", msg)
		return 1
	}

	start := time.Now()
	results := scan(ctx, proxy, opts)
	opts.cutOff = fmt.Sprintf("reached its time limit of %s", scanBudget)
	if ctx.Err() != nil {
		opts.cutOff = "was stopped from outside, for example by the timeout of the call,"
	}
	reachedProxy := false
	for _, r := range results {
		reachedProxy = reachedProxy || r.proxy
	}
	normal := renderNormal(proxy, opts, results, services, time.Since(start), reachedProxy)
	if opts.xmlPath != "-" {
		_, _ = io.WriteString(stdout, normal)
	}
	if opts.normalPath != "" && opts.normalPath != "-" {
		if err := os.WriteFile(opts.normalPath, []byte(normal), 0o644); err != nil {
			fmt.Fprintf(stderr, "nmap (ARTEX task-proxy scan): write %s: %v\n", opts.normalPath, err)
		}
	}
	if opts.xmlPath != "" {
		raw := renderXML(opts, results, services)
		if opts.xmlPath == "-" {
			_, _ = stdout.Write(raw)
		} else if err := os.WriteFile(opts.xmlPath, raw, 0o644); err != nil {
			fmt.Fprintf(stderr, "nmap (ARTEX task-proxy scan): write %s: %v\n", opts.xmlPath, err)
		}
	}
	if opts.xmlPath == "-" {
		for _, t := range opts.targets {
			_, _ = io.WriteString(stderr, unscannedNote(opts.cutOff, t, results))
		}
	}
	if !reachedProxy {
		if opts.xmlPath == "-" {
			fmt.Fprintf(stderr, "nmap (ARTEX task-proxy scan): the task proxy %s was not reached; the result is INCONCLUSIVE.\n", proxy)
		}
		return 1
	}
	return 0
}

func unsupported(opt string) error {
	what, ok := rawModes[opt]
	if !ok && len(opt) > 3 && (strings.HasPrefix(opt, "-P") || strings.HasPrefix(opt, "-s")) {
		what, ok = rawModes[opt[:3]]
	}
	if ok {
		return fmt.Errorf("%s (%s) is unsupported in the task worker: it needs raw packets or ICMP, and the worker has no raw-socket capability and no direct route. Raw SYN, UDP, ICMP and other raw-packet scans are unsupported; a TCP connect scan (-sT) runs through the task proxy. %s", opt, what, bypassNote)
	}
	return fmt.Errorf("option %s is not supported by the task-proxy scan. %s %s", opt, supportedHelp, bypassNote)
}

func parseArgs(args []string, top []int) (*options, error) {
	o := &options{args: args, inFlight: defaultInFlight}
	portsSet := false
	value := func(i *int, opt, attached string) (string, error) {
		if attached != "" {
			return attached, nil
		}
		if *i+1 >= len(args) {
			return "", fmt.Errorf("option %s needs a value", opt)
		}
		*i++
		return args[*i], nil
	}
	for i := 0; i < len(args); i++ {
		a := args[i]
		if !strings.HasPrefix(a, "-") || a == "-" {
			if err := checkTarget(a); err != nil {
				return nil, err
			}
			o.targets = append(o.targets, a)
			continue
		}
		name, attached, _ := strings.Cut(a, "=")
		if !strings.HasPrefix(a, "--") {
			name, attached = a, ""
		}
		switch {
		case name == "-sT" || name == "-Pn" || name == "-n" || name == "--open" || name == "--reason" ||
			name == "--unprivileged" || name == "-6" || strings.Trim(name, "-v") == "" || strings.Trim(name, "-d") == "":
			o.openOnly = o.openOnly || name == "--open"
		case name == "--max-retries":
			v, err := value(&i, name, attached)
			if err != nil {
				return nil, err
			}
			if n, err := strconv.Atoi(v); err != nil || n < 0 {
				return nil, fmt.Errorf("invalid --max-retries %q", v)
			}
		case name == "--max-rate":
			v, err := value(&i, name, attached)
			if err != nil {
				return nil, err
			}
			r, err := strconv.ParseFloat(v, 64)
			if err != nil || math.IsNaN(r) || math.IsInf(r, 0) || r <= 0 || r > 1e6 {
				return nil, fmt.Errorf("invalid --max-rate %q", v)
			}
			o.maxRate = r
		case strings.HasPrefix(name, "-T"):
			v, err := value(&i, "-T", strings.TrimPrefix(name, "-T"))
			if err != nil {
				return nil, err
			}
			level := map[string]int{"0": 0, "1": 1, "2": 2, "3": 3, "4": 4, "5": 5, "paranoid": 0, "sneaky": 1,
				"polite": 2, "normal": 3, "aggressive": 4, "insane": 5}
			n, ok := level[strings.ToLower(v)]
			if !ok {
				return nil, fmt.Errorf("invalid timing template -T%s", v)
			}
			o.inFlight = defaultInFlight
			if n <= 2 {
				o.inFlight = 1
			}
		case strings.HasPrefix(name, "-p"):
			v, err := value(&i, "-p", strings.TrimPrefix(name, "-p"))
			if err != nil {
				return nil, err
			}
			if o.ports, err = parsePorts(v); err != nil {
				return nil, err
			}
			portsSet = true
		case strings.HasPrefix(name, "-oX") || strings.HasPrefix(name, "-oN"):
			v, err := value(&i, name[:3], name[3:])
			if err != nil {
				return nil, err
			}
			if name[:3] == "-oX" {
				o.xmlPath = v
			} else {
				o.normalPath = v
			}
		default:
			return nil, unsupported(name)
		}
	}
	if len(o.targets) == 0 {
		return nil, errors.New("no target given")
	}
	if !portsSet {
		if len(top) == 0 {
			return nil, fmt.Errorf("no port list: give the ports with -p (at most %d connections per run)", maxProbes)
		}
		o.ports = append([]int(nil), top...)
		sort.Ints(o.ports)
	}
	o.targets = dedupe(o.targets)
	if n := len(o.targets) * len(o.ports); n > maxProbes {
		return nil, fmt.Errorf("the scan would open %d connections through the task proxy; the limit is %d per run: scan fewer ports or targets per run", n, maxProbes)
	}
	return o, nil
}

func dedupe(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

// checkTarget accepts one IP address or host name. Ranges, CIDR blocks and
// wildcards are refused rather than guessed.
func checkTarget(t string) error {
	if _, err := netip.ParseAddr(t); err == nil && !strings.Contains(t, "%") {
		return nil
	}
	letter := false
	for _, c := range t {
		switch {
		case c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z':
			letter = true
		case c >= '0' && c <= '9' || c == '.' || c == '-' || c == '_':
		default:
			return fmt.Errorf("target %q is not supported by the task-proxy scan: give single IP addresses or host names, not ranges, CIDR blocks or wildcards", t)
		}
	}
	if !letter || len(t) > 253 || strings.HasPrefix(t, "-") {
		return fmt.Errorf("target %q is not supported by the task-proxy scan: give single IP addresses or host names, not ranges, CIDR blocks or wildcards", t)
	}
	return nil
}

func parsePorts(spec string) ([]int, error) {
	seen := map[int]bool{}
	var out []int
	for _, part := range strings.Split(spec, ",") {
		part = strings.TrimSpace(part)
		if p, ok := strings.CutPrefix(part, "T:"); ok {
			part = p
		} else if len(part) > 1 && part[1] == ':' {
			return nil, fmt.Errorf("port spec %q is unsupported in the task worker: only TCP ports scan through the task proxy (UDP and SCTP need raw packets)", part)
		}
		lo, hi, isRange := strings.Cut(part, "-")
		if !isRange {
			hi = lo
		}
		if isRange && lo == "" {
			lo = "1"
		}
		if isRange && hi == "" {
			hi = "65535"
		}
		a, err1 := strconv.Atoi(lo)
		b, err2 := strconv.Atoi(hi)
		if err1 != nil || err2 != nil || a < 1 || b > 65535 || a > b {
			return nil, fmt.Errorf("invalid port spec %q: use numbers and ranges such as 22,80,8000-8100", part)
		}
		if b-a >= maxProbes {
			return nil, fmt.Errorf("port range %q is more than %d ports; the limit is %d connections per run", part, maxProbes, maxProbes)
		}
		for p := a; p <= b; p++ {
			if !seen[p] {
				seen[p] = true
				out = append(out, p)
			}
		}
	}
	sort.Ints(out)
	return out, nil
}

// loadServices reads tcp service names and the most frequent tcp ports from
// nmap's own services file, when the image has it.
func loadServices(path string) (map[int]string, []int) {
	f, err := os.Open(path)
	if err != nil {
		return nil, nil
	}
	defer f.Close()
	type entry struct {
		port int
		freq float64
	}
	names := map[int]string{}
	var all []entry
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 3 || strings.HasPrefix(fields[0], "#") {
			continue
		}
		ps, ok := strings.CutSuffix(fields[1], "/tcp")
		port, err := strconv.Atoi(ps)
		if !ok || err != nil || port < 1 || port > 65535 {
			continue
		}
		freq, _ := strconv.ParseFloat(fields[2], 64)
		if _, dup := names[port]; !dup {
			names[port] = fields[0]
			all = append(all, entry{port, freq})
		}
	}
	sort.SliceStable(all, func(i, j int) bool { return all[i].freq > all[j].freq })
	var top []int
	for i := 0; i < len(all) && i < defaultTopPorts; i++ {
		top = append(top, all[i].port)
	}
	return names, top
}

func proxyAddr(getenv func(string) string) (string, error) {
	// The hunt engine without worker containers: its scope guard speaks SOCKS5 on
	// the address of the recording proxy, which ALL_PROXY names as an HTTP proxy.
	raw := strings.TrimSpace(getenv("ARTEX_SCAN_PROXY"))
	if raw == "" {
		raw = strings.TrimSpace(getenv("ALL_PROXY"))
	}
	if raw == "" {
		raw = strings.TrimSpace(getenv("all_proxy"))
	}
	if raw == "" {
		return "", errors.New("ALL_PROXY is not set")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" {
		return "", errors.New("ALL_PROXY is not a socks5h://host:port address")
	}
	if s := strings.ToLower(u.Scheme); s != "socks5h" && s != "socks5" {
		return "", fmt.Errorf("ALL_PROXY scheme %q is not socks5h", u.Scheme)
	}
	port := u.Port()
	if port == "" {
		port = "1080"
	}
	return net.JoinHostPort(u.Hostname(), port), nil
}

func scan(parent context.Context, proxy string, o *options) []result {
	var jobs []result
	for _, t := range o.targets {
		for _, p := range o.ports {
			jobs = append(jobs, result{target: t, port: p, state: stateUnknown, reason: reasonNotScanned})
		}
	}
	ctx, cancel := context.WithTimeout(parent, scanBudget)
	defer cancel()
	var interval time.Duration
	if o.maxRate > 0 {
		interval = time.Duration(float64(time.Second) / o.maxRate)
	}
	sem := make(chan struct{}, o.inFlight)
	var wg sync.WaitGroup
	next := time.Now()
	for i := range jobs {
		if interval > 0 {
			if d := time.Until(next); d > 0 {
				select {
				case <-time.After(d):
				case <-ctx.Done():
				}
			}
			next = time.Now().Add(interval)
		}
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
		}
		if timeUp(ctx) {
			break
		}
		wg.Add(1)
		go func(r *result) {
			defer wg.Done()
			defer func() { <-sem }()
			r.state, r.reason, r.proxy = probe(ctx, proxy, r.target, r.port)
		}(&jobs[i])
	}
	wg.Wait()
	return jobs
}

// timeUp reports whether the run is over: out of time or stopped. It compares the clock too:
// a connection has the same deadline, and its timeout can come just before
// ctx.Err reports the end.
func timeUp(ctx context.Context) bool {
	end, ok := ctx.Deadline()
	return ctx.Err() != nil || ok && !time.Now().Before(end)
}

// replyState maps a SOCKS5 CONNECT reply code (RFC 1928) to the port state
// it proves. Only 0x00 means the target port accepted and only 0x05 means
// the target refused, so only those read open and closed. A ruleset denial
// (0x02: out of scope or denylisted) and every other code (unreachable,
// timeout, general failure) prove nothing about the port and stay
// inconclusive.
func replyState(code byte) (state, reason string) {
	switch code {
	case 0x00:
		return stateOpen, "proxy-connect"
	case 0x02:
		return stateUnknown, "proxy-denied"
	case 0x03:
		return stateUnknown, "net-unreach"
	case 0x04:
		return stateUnknown, "host-unreach"
	case 0x05:
		return stateClosed, "conn-refused"
	case 0x06:
		return stateUnknown, "proxy-timeout"
	}
	return stateUnknown, "proxy-error"
}

// probe makes one SOCKS5 CONNECT through the proxy (RFC 1928, no
// authentication) and reports the state its reply code proves.
func probe(ctx context.Context, proxy, target string, port int) (state, reason string, reached bool) {
	pctx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	var d net.Dialer
	c, err := d.DialContext(pctx, "tcp", proxy)
	if err != nil {
		if timeUp(ctx) {
			return stateUnknown, reasonTimeLimit, false
		}
		if pctx.Err() != nil {
			return stateUnknown, "proxy-timeout", false
		}
		return stateUnknown, "proxy-unreachable", false
	}
	defer c.Close()
	if dl, ok := pctx.Deadline(); ok {
		_ = c.SetDeadline(dl)
	}
	// End a read that waits for the proxy as soon as the run is stopped.
	defer context.AfterFunc(ctx, func() { _ = c.SetDeadline(time.Unix(1, 0)) })()
	fail := func(err error) (string, string, bool) {
		var ne net.Error
		switch {
		case timeUp(ctx):
			return stateUnknown, reasonTimeLimit, true
		case errors.As(err, &ne) && ne.Timeout():
			return stateUnknown, "proxy-timeout", true
		}
		return stateUnknown, "proxy-error", true
	}
	req := []byte{0x05, 0x01, 0x00}
	if a, err := netip.ParseAddr(target); err == nil && a.Is4() {
		b := a.As4()
		req = append(req, 0x01)
		req = append(req, b[:]...)
	} else if err == nil {
		b := a.As16()
		req = append(req, 0x04)
		req = append(req, b[:]...)
	} else {
		req = append(req, 0x03, byte(len(target)))
		req = append(req, target...)
	}
	req = binary.BigEndian.AppendUint16(req, uint16(port))
	buf := make([]byte, 4)
	if _, err := c.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		return fail(err)
	}
	if _, err := io.ReadFull(c, buf[:2]); err != nil {
		return fail(err)
	}
	if buf[0] != 0x05 || buf[1] != 0x00 {
		return stateUnknown, "proxy-error", true
	}
	if _, err := c.Write(req); err != nil {
		return fail(err)
	}
	if _, err := io.ReadFull(c, buf); err != nil {
		return fail(err)
	}
	if buf[0] != 0x05 {
		return stateUnknown, "proxy-error", true
	}
	state, reason = replyState(buf[1])
	return state, reason, true
}

func serviceName(services map[int]string, port int) string {
	if s := services[port]; s != "" {
		return s
	}
	return "unknown"
}

// unscannedNote names the ports of target that were cut off when the run ended,
// as a -p list for the next run. It is "" when every port was probed.
func unscannedNote(cutOff, target string, results []result) string {
	var ports []int
	for _, r := range results {
		if r.target == target && (r.reason == reasonNotScanned || r.reason == reasonTimeLimit) {
			ports = append(ports, r.port)
		}
	}
	if len(ports) == 0 {
		return ""
	}
	return fmt.Sprintf("NOT SCANNED: %d port(s) of %s. The run %s before it had an answer for them, so nothing is known about them. Scan them in another run: -p %s\n",
		len(ports), target, cutOff, portSpec(ports))
}

// portSpec writes sorted ports in the form that -p takes, such as 22,80,8000-8100.
func portSpec(ports []int) string {
	var parts []string
	for i := 0; i < len(ports); {
		j := i
		for j+1 < len(ports) && ports[j+1] == ports[j]+1 {
			j++
		}
		part := strconv.Itoa(ports[i])
		if j > i {
			part += "-" + strconv.Itoa(ports[j])
		}
		parts = append(parts, part)
		i = j + 1
	}
	return strings.Join(parts, ",")
}

const inconclusiveNote = "INCONCLUSIVE: these ports got no connection through the task proxy and no refusal from the target. The proxy denies an out-of-scope or denylisted address and cannot reach a filtered or unreachable host, so they are unknown, not closed or filtered."

func renderNormal(proxy string, o *options, results []result, services map[int]string, took time.Duration, reachedProxy bool) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Starting nmap (ARTEX task-proxy TCP connect scan) through the task proxy %s\n", proxy)
	hostsOpen, unscanned := 0, false
	for _, t := range o.targets {
		var open, closed, unknown []result
		probedUnknown := 0
		for _, r := range results {
			if r.target != t {
				continue
			}
			switch r.state {
			case stateOpen:
				open = append(open, r)
			case stateClosed:
				closed = append(closed, r)
			default:
				unknown = append(unknown, r)
				if r.reason != reasonNotScanned && r.reason != reasonTimeLimit {
					probedUnknown++
				}
			}
		}
		fmt.Fprintf(&b, "Nmap scan report for %s\n", t)
		listed := open
		if !o.openOnly && len(closed)+len(unknown) <= listThreshold {
			listed = results[:0:0]
			for _, r := range results {
				if r.target == t {
					listed = append(listed, r)
				}
			}
		}
		if len(listed) < len(open)+len(closed)+len(unknown) {
			for _, group := range []struct {
				state string
				ports []result
			}{{stateClosed, closed}, {stateUnknown, unknown}} {
				if len(group.ports) == 0 {
					continue
				}
				counts := map[string]int{}
				for _, r := range group.ports {
					counts[r.reason]++
				}
				var parts []string
				for reason, n := range counts {
					parts = append(parts, fmt.Sprintf("%d %s", n, reason))
				}
				sort.Strings(parts)
				fmt.Fprintf(&b, "Not shown: %d %s tcp ports (%s)\n", len(group.ports), group.state, strings.Join(parts, ", "))
			}
		}
		if len(listed) > 0 {
			fmt.Fprintf(&b, "%-9s %-12s %-15s %s\n", "PORT", "STATE", "SERVICE", "REASON")
			for _, r := range listed {
				fmt.Fprintf(&b, "%-9s %-12s %-15s %s\n", strconv.Itoa(r.port)+"/tcp", r.state, serviceName(services, r.port), r.reason)
			}
		}
		if probedUnknown > 0 {
			fmt.Fprintf(&b, "%d port(s) %s\n", probedUnknown, inconclusiveNote)
		}
		if note := unscannedNote(o.cutOff, t, results); note != "" {
			unscanned = true
			b.WriteString(note)
		}
		switch {
		case len(open) > 0:
			hostsOpen++
		case len(closed) > 0 && len(unknown) == 0:
			fmt.Fprintf(&b, "No scanned port of %s was open: the host was reached through the task proxy and refused every scanned port, so those ports are closed.\n", t)
		case len(closed) > 0:
			fmt.Fprintf(&b, "No scanned port of %s was open: the host was reached through the task proxy and refused %d scanned port(s), so those ports are closed; the rest stay inconclusive.\n", t, len(closed))
		default:
			fmt.Fprintf(&b, "No port of %s was reached as open through the task proxy. This scan is INCONCLUSIVE for %s: it is not evidence that the host is down or that its ports are closed or filtered.\n", t, t)
		}
		b.WriteString("\n")
	}
	if !reachedProxy {
		fmt.Fprintf(&b, "The task proxy %s was not reached: no target was reached and the whole scan is INCONCLUSIVE. %s\n", proxy, bypassNote)
	}
	end := "Scan done"
	if unscanned {
		end = "Scan INCOMPLETE"
	}
	fmt.Fprintf(&b, "%s: %d address(es), %d with an open port, %d port(s) each, in %.2f seconds\n", end, len(o.targets), hostsOpen, len(o.ports), took.Seconds())
	return b.String()
}

type xState struct {
	State  string `xml:"state,attr"`
	Reason string `xml:"reason,attr"`
}

type xPort struct {
	Protocol string `xml:"protocol,attr"`
	PortID   int    `xml:"portid,attr"`
	State    xState `xml:"state"`
	Service  struct {
		Name   string `xml:"name,attr"`
		Method string `xml:"method,attr"`
	} `xml:"service"`
}

type xAddr struct {
	Addr     string `xml:"addr,attr"`
	AddrType string `xml:"addrtype,attr"`
}

type xHostname struct {
	Name string `xml:"name,attr"`
	Type string `xml:"type,attr"`
}

type xHost struct {
	Status    xState      `xml:"status"`
	Address   *xAddr      `xml:"address,omitempty"`
	Hostnames []xHostname `xml:"hostnames>hostname"`
	Ports     []xPort     `xml:"ports>port"`
}

type xRun struct {
	XMLName  xml.Name `xml:"nmaprun"`
	Scanner  string   `xml:"scanner,attr"`
	Args     string   `xml:"args,attr"`
	Version  string   `xml:"version,attr"`
	ScanInfo struct {
		Type     string `xml:"type,attr"`
		Protocol string `xml:"protocol,attr"`
	} `xml:"scaninfo"`
	Hosts []xHost `xml:"host"`
}

// renderXML writes nmap-style XML that ingest_scan_output reads. A host is
// "up" when one of its ports was reached as open or refused as closed: a
// refusal proves the host answered, so a closed-only host still ingests
// with its closed-port evidence. A host with only inconclusive ports
// carries status "unknown", so ingestion records no "0 open ports" fact
// for it. A host name target has no address: the proxy resolved it.
func renderXML(o *options, results []result, services map[int]string) []byte {
	run := xRun{Scanner: "artex-nmap", Args: strings.Join(append([]string{"nmap"}, o.args...), " "), Version: "task-proxy-connect"}
	run.ScanInfo.Type, run.ScanInfo.Protocol = "connect", "tcp"
	for _, t := range o.targets {
		h := xHost{Status: xState{State: "unknown", Reason: "no-port-reached"}}
		if a, err := netip.ParseAddr(t); err == nil {
			typ := "ipv4"
			if a.Is6() {
				typ = "ipv6"
			}
			h.Address = &xAddr{Addr: a.String(), AddrType: typ}
		} else {
			h.Hostnames = []xHostname{{Name: t, Type: "user"}}
		}
		for _, r := range results {
			if r.target != t {
				continue
			}
			p := xPort{Protocol: "tcp", PortID: r.port, State: xState{State: r.state, Reason: r.reason}}
			p.Service.Name, p.Service.Method = serviceName(services, r.port), "table"
			if r.state == stateOpen {
				h.Status = xState{State: "up", Reason: "proxy-connect"}
			} else if r.state == stateClosed && h.Status.State != "up" {
				h.Status = xState{State: "up", Reason: "conn-refused"}
			}
			h.Ports = append(h.Ports, p)
		}
		run.Hosts = append(run.Hosts, h)
	}
	raw, _ := xml.MarshalIndent(run, "", " ")
	return append(append([]byte(xml.Header), raw...), '\n')
}
