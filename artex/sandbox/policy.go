package sandbox

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/artex/internal/managementnet"
	"golang.org/x/net/idna"
)

// Metadata and reserved private prefixes denied by default unless explicitly
// listed in ARTEX_SCOPE_CIDRS (CONTRACT.md §§1, 5).
var defaultDeniedPrefixes = mustParsePrefixes([]string{
	"0.0.0.0/8",
	"10.0.0.0/8",
	"100.64.0.0/10",
	"100.100.100.200/32", // Alibaba Cloud metadata
	"127.0.0.0/8",
	"168.63.129.16/32", // Azure wireserver / metadata
	"169.254.0.0/16",   // AWS/GCP/Azure link-local & 169.254.169.254 metadata
	"172.16.0.0/12",
	"192.0.0.192/32", // Oracle Cloud metadata
	"192.168.0.0/16",
	"224.0.0.0/4",
	"240.0.0.0/4",
	"::/128",
	"::1/128",
	"fc00::/7",
	"fe80::/10",
	"fd00:ec2::254/128", // AWS IPv6 IMDS
	"ff00::/8",
	"2001::/23",     // IETF Protocol Assignments (Teredo 2001::/32, Benchmarking, ORCHID)
	"2001:db8::/32", // IPv6 documentation (RFC 3849)
	"3fff::/20",     // IPv6 documentation (RFC 9637)
	"2002::/16",     // 6to4 (RFC 3056, embeds arbitrary IPv4)
})

var ipv6GlobalUnicast = netip.MustParsePrefix("2000::/3")

func mustParsePrefixes(raw []string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(raw))
	for _, s := range raw {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}

// EgressLogEntry is one JSON line logged per connection per CONTRACT.md §5.
type EgressLogEntry struct {
	TaskID     string `json:"task_id"`
	TS         string `json:"ts"`
	Host       string `json:"host"`
	Port       int    `json:"port"`
	ResolvedIP string `json:"resolved_ip"`
	Protocol   string `json:"protocol"`
	Decision   string `json:"decision"`
	Bytes      int64  `json:"bytes"`
}

// EgressLogger writes JSONL connection records to stdout and optionally a per-task file.
type EgressLogger struct {
	mu             sync.Mutex
	stdout         io.Writer
	file           *os.File
	logPath        string
	appendPerWrite bool
	taskID         string
}

// NewEgressLogger creates a logger writing to stdout (or w) and optionally logPath.
func NewEgressLogger(taskID, logPath string, stdout io.Writer) *EgressLogger {
	if stdout == nil {
		stdout = os.Stdout
	}
	l := &EgressLogger{taskID: taskID, stdout: stdout}
	if strings.TrimSpace(logPath) != "" {
		_ = os.MkdirAll(filepath.Dir(logPath), 0o755)
		if f, err := os.OpenFile(logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644); err == nil {
			l.file = f
		}
	}
	return l
}

// NewAppendEgressLogger creates a logger that lazily opens logPath with
// O_CREATE|O_APPEND|O_WRONLY on each Log call and closes it immediately after
// writing. It holds zero file descriptors at rest, avoids creating empty audit
// files until a decision is actually recorded, refuses symlinks at the target
// path, and best-effort chowns newly created directories/files to WorkerUID:WorkerGID
// when running as root so a task's egress proxy container can append to the
// same file.
func NewAppendEgressLogger(taskID, logPath string, stdout io.Writer) *EgressLogger {
	if stdout == nil {
		stdout = io.Discard
	}
	return &EgressLogger{
		taskID:         taskID,
		stdout:         stdout,
		logPath:        strings.TrimSpace(logPath),
		appendPerWrite: true,
	}
}

func chownAuditIfRoot(path string) {
	if os.Geteuid() == 0 {
		_ = os.Chown(path, WorkerUID, WorkerGID)
	}
}

// Close closes the underlying log file if open.
func (l *EgressLogger) Close() {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.file != nil {
		_ = l.file.Close()
		l.file = nil
	}
}

// Log emits one JSONL line to both stdout and the per-task egress.jsonl file.
func (l *EgressLogger) Log(e EgressLogEntry) {
	if l == nil {
		return
	}
	if e.TaskID == "" {
		e.TaskID = l.taskID
	}
	if e.TS == "" {
		e.TS = time.Now().UTC().Format(time.RFC3339Nano)
	}
	raw, err := json.Marshal(e)
	if err != nil {
		return
	}
	raw = append(raw, '\n')
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.stdout != nil {
		_, _ = l.stdout.Write(raw)
	}
	if l.appendPerWrite {
		if l.logPath == "" {
			return
		}
		dir := filepath.Dir(l.logPath)
		if fi, err := os.Lstat(dir); err != nil {
			if err := os.MkdirAll(dir, 0o775); err != nil {
				return
			}
			chownAuditIfRoot(dir)
		} else if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
			return
		}
		if fi, err := os.Lstat(l.logPath); err == nil {
			if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
				return
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return
		}
		f, err := os.OpenFile(l.logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
		if err != nil {
			return
		}
		if fi, err := f.Stat(); err == nil && fi.Mode().IsRegular() {
			chownAuditIfRoot(l.logPath)
			_, _ = f.Write(raw)
		}
		_ = f.Close()
		return
	}
	if l.file != nil {
		_, _ = l.file.Write(raw)
	}
}

// EgressPolicy enforces per-task domain/CIDR allowlists with DNS pinning.

// egressScopeHint makes sandbox egress denials non-silent regarding target-gate approvals.
const egressScopeHint = " (approve target in Task Scope; target-gate approval only clears the tool gate and does not widen worker egress)"

var errManagementNetwork = &egressDeniedError{msg: "egress denied: protected management network; task scope cannot allow this destination"}

type EgressPolicy struct {
	TaskID   string
	Domains  []string
	CIDRs    []netip.Prefix
	Resolver func(ctx context.Context, host string) ([]netip.Addr, error)
	Dialer   func(ctx context.Context, network, addr string) (net.Conn, error)
	Logger   *EgressLogger
	// Never lists prefixes denied even when a scope CIDR covers them (the
	// Kubernetes backend passes cluster and metadata ranges here).
	Never []netip.Prefix
	// ADBEndpoints are exact ip:port platform endpoints (a worker-only ADB
	// broker or device). A SOCKS5 CONNECT to one of these exact endpoints is
	// allowed without a task scope CIDR even when the address is private or
	// in Never; block rules still win, and HTTP CONNECT/plain HTTP never
	// take this exception.
	ADBEndpoints []netip.AddrPort
	// ADBSerial is the single device serial the egress proxy's ADB protocol
	// filter exposes for ADBEndpoints. Empty refuses all ADB protocol streams
	// on those endpoints.
	ADBSerial string

	domainSet    map[string]struct{}
	domainSetLen int
	// exactSet is hosts approved as that name only. A suffix entry in Domains
	// still allows its children; an exact entry does not.
	exactSet map[string]struct{}
	// Port-qualified allowlist entries (port in 1..65535). Portless entries
	// live in Domains / domainSet / exactSet / CIDRs and allow every valid port.
	domainPortSet map[string]map[int]struct{}
	exactPortSet  map[string]map[int]struct{}
	portCIDRs     []portPrefix
	// Reload is panel-owned. The container proxy receives an immutable policy.
	Reload func(context.Context) (*EgressPolicy, error)

	// denyDomains, denyIPs and denyCIDRs are block rules layered over the
	// allowlists: a match denies even when the same host or address is allowed.
	// They can only narrow egress, never widen it.
	denyDomains []denyDomainRule
	denyIPs     []netip.Addr
	denyCIDRs   []netip.Prefix

	// Set by the scope guard (package scopeguard), nil elsewhere.
	//
	// Approved are single hosts an operator let through for this run. They open
	// neither a blocked host nor a private address.
	Approved []HostPort
	// BlockedHost reports a block rule that is not a DenyRule kind (a URL rule).
	BlockedHost func(host string, port int) (reason string, blocked bool)
	// BlockedURL reports a block rule for one full address.
	BlockedURL func(rawURL string) (reason string, blocked bool)

	// upstream, when set, opens every connection to a target instead of Dialer
	// (UseUpstreamProxy).
	upstream *upstreamProxy

	// TunnelsPath names the list of the task's tunnels (TunnelsFile). A connection
	// that the policy allows goes through the tunnel that leads to its address,
	// before any other way out. The file decides which host is dialled, so it must
	// be one that the worker cannot write.
	TunnelsPath string

	// failClosedErr, when non-nil, causes every policy check to refuse the
	// destination before allow/scope matching (for example while runner
	// infrastructure NeverCIDRs have not yet been discovered).
	failClosedErr error
}

// SetFailClosed puts the policy into fail-closed mode, refusing every
// destination with an ErrEgressDenied error carrying reason. Passing an empty
// reason clears fail-closed mode. When Reload is set, the policy returned by
// Reload controls whether fail-closed mode remains active.
func (p *EgressPolicy) SetFailClosed(reason string) {
	if p == nil {
		return
	}
	reason = strings.TrimSpace(reason)
	if reason == "" {
		p.failClosedErr = nil
		return
	}
	p.failClosedErr = deniedf("%s", reason)
}

// HostPort is a host an operator approved; port 0 covers every port.
type HostPort struct {
	Host string
	Port int
}

// AnyPort asks about a host without naming a port, as a DNS lookup does.
const AnyPort = -1

func (p *EgressPolicy) approved(host string, port int) bool {
	h := toLowerFast(strings.TrimSuffix(strings.TrimSpace(host), "."))
	for _, a := range p.Approved {
		if a.Host == h && (a.Port == 0 || port == AnyPort || a.Port == port) {
			return true
		}
	}
	return false
}

func (p *EgressPolicy) blockedHost(host string, port int) error {
	if p.BlockedHost == nil {
		return nil
	}
	if reason, hit := p.BlockedHost(host, port); hit {
		return deniedf("%q is %s", host, reason)
	}
	return nil
}

// otherPortOK is err, or nil when err only says that the host is open on other
// ports. It is for a question that names no port.
func otherPortOK(err error) error {
	if EgressDenyDecision(err) == EgressDecisionDenyPort {
		return nil
	}
	return err
}

// CheckName decides on host:port without resolving a name. Port is AnyPort when
// it is not known: a host that is open on some ports only passes then.
func (p *EgressPolicy) CheckName(ctx context.Context, host string, port int) error {
	cur, err := p.current(ctx)
	if err != nil {
		return err
	}
	h := strings.TrimPrefix(strings.TrimSuffix(strings.TrimSpace(host), "]"), "[")
	if addr, bad := netip.ParseAddr(h); bad == nil {
		err = cur.checkLiteral(addr.Unmap(), port)
	} else {
		err = cur.checkDomain(h, port)
	}
	if port == AnyPort {
		return otherPortOK(err)
	}
	return err
}

// AddrAllowed reports whether an allowed name may be reached at addr: a public
// address, or one a scope CIDR names for port, that no block rule covers. Port is
// AnyPort when it is not known.
func (p *EgressPolicy) AddrAllowed(raw netip.Addr, port int) bool {
	addr := raw.Unmap()
	if managementnet.Contains(addr) || p.inNever(addr) {
		return false
	}
	if _, hit := p.deniedAddr(addr); hit {
		return false
	}
	inScope, otherPort := p.ipInScopeCIDRPort(addr, port)
	return (raw.Zone() == "" && (inScope || otherPort && port == AnyPort)) || !needsScopeCIDR(raw)
}

// PublicAddr reports whether addr is a public address that no block rule covers,
// whatever private network the scope names.
func (p *EgressPolicy) PublicAddr(raw netip.Addr) bool {
	addr := raw.Unmap()
	if managementnet.Contains(addr) || p.inNever(addr) || needsScopeCIDR(raw) {
		return false
	}
	_, hit := p.deniedAddr(addr)
	return !hit
}

// checkLiteral allows a literal address only when a scope CIDR names it or an
// operator approved it.
func (p *EgressPolicy) checkLiteral(addr netip.Addr, port int) error {
	if managementnet.Contains(addr) {
		return errManagementNetwork
	}
	if r, hit := p.deniedAddr(addr); hit {
		return deniedf("IP %s is %s", addr, denyReason(r))
	}
	if err := p.blockedHost(addr.String(), port); err != nil {
		return err
	}
	inScope, otherPort := p.ipInScopeCIDRPort(addr, port)
	if inScope || (p.approved(addr.String(), port) && !needsScopeCIDR(addr) && !p.inNever(addr)) {
		return nil
	}
	if otherPort && port > 0 {
		return deniedPortf("IP %s port %d is not in task scope (only specific port(s) are approved for this IP/CIDR)%s", addr, port, egressScopeHint)
	}
	if otherPort {
		return deniedPortf("IP %s is restricted to specific port(s) in task scope%s", addr, egressScopeHint)
	}
	return deniedf("IP %s is not in task scope CIDRs%s", addr, egressScopeHint)
}

// Excluded is the refusal of a name that a block rule covers, nil without one.
// It says nothing about names the scope merely does not list.
func (p *EgressPolicy) Excluded(h string, port int) error {
	if r, hit := p.deniedDomain(h); hit {
		return deniedf("domain %q is %s", h, denyReason(r))
	}
	return p.blockedHost(h, port)
}

// checkDomain checks a name: a block rule wins over any allowlist entry.
func (p *EgressPolicy) checkDomain(h string, port int) error {
	if err := p.Excluded(h, port); err != nil {
		return err
	}
	allowed, otherPort := p.domainMatchForPort(h, port)
	switch {
	case allowed || p.approved(h, port):
		return nil
	case otherPort && port > 0:
		return deniedPortf("domain %q port %d is not in task scope (only specific port(s) are approved for this host)%s", h, port, egressScopeHint)
	case otherPort:
		return deniedPortf("domain %q is restricted to specific port(s) in task scope%s", h, egressScopeHint)
	}
	return deniedf("domain %q is not in task scope%s", h, egressScopeHint)
}

// IsNeverAllowedIP checks the common runner hard denies without resolving a name.
// Runner-specific networks are checked by the runtime proxy.
func IsNeverAllowedIP(addr netip.Addr) bool {
	addr = addr.Unmap().WithZone("")
	if !addr.IsValid() {
		return false
	}
	if managementnet.IsLocalUseNAT64(addr) {
		return true
	}
	for _, pfx := range neverPrefixes {
		if pfx.Contains(addr) {
			return true
		}
	}
	if v4, ok := managementnet.TranslatedIPv4(addr); ok && addr.Is6() {
		return isDefaultDeniedAddr(v4) || IsNeverAllowedIP(v4)
	}
	return false
}

// IsNeverAllowedPrefix reports whether pfx overlaps any common runner hard-deny
// prefix (loopback, link-local, metadata, management overlays, RFC 8215
// local-use NAT64, or NAT64/6to4 forms of default-denied IPv4 ranges).
// Automatic scope promotion refuses any prefix that matches here so Turbo mode
// can never widen egress into hard-denied space.
func IsNeverAllowedPrefix(pfx netip.Prefix) bool {
	if !pfx.IsValid() {
		return true
	}
	pfx = unmapDenyPrefix(netip.PrefixFrom(pfx.Addr().WithZone(""), pfx.Bits())).Masked()
	if pfx.Overlaps(managementnet.LocalUseNAT64Prefix) {
		return true
	}
	for _, neverPfx := range neverPrefixes {
		if pfx.Overlaps(neverPfx) {
			return true
		}
	}
	if pfx.Overlaps(nat64WKP) {
		if pfx.Bits() < 96 {
			return true
		}
		b := pfx.Addr().As16()
		v4 := netip.PrefixFrom(netip.AddrFrom4([4]byte(b[12:])), pfx.Bits()-96).Masked()
		if ipv4PrefixIsDefaultDeniedOrNever(v4) {
			return true
		}
	}
	if pfx.Overlaps(sixToFourBase) {
		if pfx.Bits() < 16 {
			return true
		}
		b := pfx.Addr().As16()
		v4Bits := min(pfx.Bits()-16, 32)
		v4 := netip.PrefixFrom(netip.AddrFrom4([4]byte(b[2:6])), v4Bits).Masked()
		if ipv4PrefixIsDefaultDeniedOrNever(v4) {
			return true
		}
	}
	return false
}

func ipv4PrefixIsDefaultDeniedOrNever(v4 netip.Prefix) bool {
	for _, d := range defaultDeniedPrefixes {
		if d.Addr().Is4() && v4.Overlaps(d) {
			return true
		}
	}
	for _, n := range neverPrefixes {
		if n.Addr().Is4() && v4.Overlaps(n) {
			return true
		}
	}
	return false
}

// ExactHosts are the names allowed without their sub-domains, sorted.
func (p *EgressPolicy) ExactHosts() []string { return slices.Sorted(maps.Keys(p.exactSet)) }

// PortHosts are the names allowed on some ports only, sorted: those that cover their
// sub-domains, and those alone.
func (p *EgressPolicy) PortHosts() (below, alone []string) {
	return slices.Sorted(maps.Keys(p.domainPortSet)), slices.Sorted(maps.Keys(p.exactPortSet))
}

type portPrefix struct {
	prefix netip.Prefix
	port   int
}

func parseScopePort(raw string) (int, error) {
	if raw == "" {
		return 0, fmt.Errorf("invalid port %q: must be 1..65535", raw)
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] < '0' || raw[i] > '9' {
			return 0, fmt.Errorf("invalid port %q: must be 1..65535", raw)
		}
	}
	p, err := strconv.Atoi(raw)
	if err != nil || p < 1 || p > 65535 {
		return 0, fmt.Errorf("invalid port %q: must be 1..65535", raw)
	}
	return p, nil
}

// parseScopeDomainEntry parses one ARTEX_SCOPE_DOMAINS entry:
//   - "example.com" / "*.example.com" -> suffix, port 0
//   - "example.com:8443"              -> suffix, port 8443
//   - "=api.example.com"              -> exact host, port 0
//   - "=api.example.com:8443"         -> exact host, port 8443
//
// Invalid port suffixes (":0", ":65536", ":-1", ":abc", ":") return an error.
func parseScopeDomainEntry(raw string) (host string, exact bool, port int, skip bool, err error) {
	d := strings.ToLower(strings.TrimSpace(raw))
	if d == "" {
		return "", false, 0, true, nil
	}
	if strings.HasPrefix(d, "=") {
		exact = true
		d = strings.TrimPrefix(d, "=")
	}
	if idx := strings.IndexByte(d, ':'); idx >= 0 {
		if strings.IndexByte(d[idx+1:], ':') >= 0 {
			return "", false, 0, false, fmt.Errorf("invalid scope domain %q: unexpected ':'", raw)
		}
		p, perr := parseScopePort(d[idx+1:])
		if perr != nil {
			return "", false, 0, false, fmt.Errorf("invalid scope domain %q: %w", raw, perr)
		}
		port = p
		d = d[:idx]
		if d == "" {
			return "", false, 0, false, fmt.Errorf("invalid scope domain %q: missing host", raw)
		}
	}
	if exact {
		if d == "" || strings.Contains(d, "=") || strings.HasPrefix(d, "*.") || strings.HasPrefix(d, ".") {
			if port > 0 {
				return "", false, 0, false, fmt.Errorf("invalid exact scope domain %q", raw)
			}
			return "", false, 0, true, nil
		}
	}
	d = strings.TrimPrefix(d, "*.")
	d = strings.TrimPrefix(d, ".")
	d = strings.TrimSuffix(d, ".")
	if d == "" {
		if port > 0 {
			return "", false, 0, false, fmt.Errorf("invalid scope domain %q: missing host", raw)
		}
		return "", false, 0, true, nil
	}
	return d, exact, port, false, nil
}

// parseScopeCIDREntry parses one ARTEX_SCOPE_CIDRS entry with an optional :port:
//   - "10.0.0.2", "10.0.0.2/32", "10.0.0.0/24", "2001:db8::1", "2001:db8::/32" (port 0)
//   - "10.0.0.2:19321", "10.0.0.2/32:19321", "10.0.0.0/24:8080"
//   - "[2001:db8::1]:8443", "[2001:db8::1]/128:8443", "[2001:db8::]/32:8443",
//     "[2001:db8::/32]:8443", "2001:db8::/32:8443"
//
// IPv4-mapped IPv6 prefixes with bits >= 96 and mapped addresses are unmapped
// to IPv4. Invalid ports or addresses return an error naming raw.
func parseScopeCIDREntry(raw string) (pfx netip.Prefix, port int, wasBareIP bool, err error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return netip.Prefix{}, 0, false, fmt.Errorf("invalid scope CIDR %q: empty", raw)
	}
	unmapPfx := func(p netip.Prefix) netip.Prefix {
		if p.Addr().Is4In6() && p.Bits() >= 96 {
			p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
		}
		return p.Masked()
	}

	// Bracketed forms: [ipv6]/len:port, [ipv6]/len, [ipv6/len]:port, [ipv6/len], [ipv6]:port, [ipv6]
	if strings.HasPrefix(s, "[") {
		closeIdx := strings.IndexByte(s, ']')
		if closeIdx <= 1 {
			return netip.Prefix{}, 0, false, fmt.Errorf("invalid scope CIDR %q: malformed brackets", raw)
		}
		inside := s[1:closeIdx]
		rest := s[closeIdx+1:]
		switch {
		case strings.HasPrefix(rest, "/"):
			afterSlash := rest[1:]
			prefixPart := afterSlash
			if colon := strings.IndexByte(afterSlash, ':'); colon >= 0 {
				p, perr := parseScopePort(afterSlash[colon+1:])
				if perr != nil {
					return netip.Prefix{}, 0, false, fmt.Errorf("invalid scope CIDR %q: %w", raw, perr)
				}
				port = p
				prefixPart = afterSlash[:colon]
			}
			p, perr := netip.ParsePrefix(inside + "/" + prefixPart)
			if perr != nil {
				return netip.Prefix{}, 0, false, fmt.Errorf("invalid scope CIDR %q: %w", raw, perr)
			}
			return unmapPfx(p), port, false, nil
		case strings.Contains(inside, "/"):
			if rest != "" {
				if !strings.HasPrefix(rest, ":") {
					return netip.Prefix{}, 0, false, fmt.Errorf("invalid scope CIDR %q", raw)
				}
				p, perr := parseScopePort(rest[1:])
				if perr != nil {
					return netip.Prefix{}, 0, false, fmt.Errorf("invalid scope CIDR %q: %w", raw, perr)
				}
				port = p
			}
			p, perr := netip.ParsePrefix(inside)
			if perr != nil {
				return netip.Prefix{}, 0, false, fmt.Errorf("invalid scope CIDR %q: %w", raw, perr)
			}
			return unmapPfx(p), port, false, nil
		default:
			if rest != "" {
				if !strings.HasPrefix(rest, ":") {
					return netip.Prefix{}, 0, false, fmt.Errorf("invalid scope IP %q", raw)
				}
				p, perr := parseScopePort(rest[1:])
				if perr != nil {
					return netip.Prefix{}, 0, false, fmt.Errorf("invalid scope IP %q: %w", raw, perr)
				}
				port = p
			}
			addr, aerr := netip.ParseAddr(inside)
			if aerr != nil || addr.Zone() != "" {
				return netip.Prefix{}, 0, false, fmt.Errorf("invalid scope IP %q", raw)
			}
			addr = addr.Unmap()
			return netip.PrefixFrom(addr, addr.BitLen()), port, port == 0, nil
		}
	}

	// Unbracketed CIDR (with optional :port after the prefix length).
	if slash := strings.IndexByte(s, '/'); slash >= 0 {
		before, after := s[:slash], s[slash+1:]
		cidrStr := s
		if colon := strings.IndexByte(after, ':'); colon >= 0 {
			p, perr := parseScopePort(after[colon+1:])
			if perr != nil {
				return netip.Prefix{}, 0, false, fmt.Errorf("invalid scope CIDR %q: %w", raw, perr)
			}
			port = p
			cidrStr = before + "/" + after[:colon]
		}
		p, perr := netip.ParsePrefix(cidrStr)
		if perr != nil {
			return netip.Prefix{}, 0, false, fmt.Errorf("invalid scope CIDR %q: %w", raw, perr)
		}
		return unmapPfx(p), port, false, nil
	}

	// Bare IP (IPv4 or IPv6 without port).
	if addr, aerr := netip.ParseAddr(s); aerr == nil {
		if addr.Zone() != "" {
			return netip.Prefix{}, 0, false, fmt.Errorf("invalid scope IP %q: zone not allowed", raw)
		}
		addr = addr.Unmap()
		return netip.PrefixFrom(addr, addr.BitLen()), 0, true, nil
	}

	// Unbracketed IPv4:port (e.g. "10.0.0.2:19321").
	if strings.Contains(s, ":") {
		host, portStr, serr := net.SplitHostPort(s)
		if serr != nil {
			return netip.Prefix{}, 0, false, fmt.Errorf("invalid scope IP %q: %w", raw, serr)
		}
		p, perr := parseScopePort(portStr)
		if perr != nil {
			return netip.Prefix{}, 0, false, fmt.Errorf("invalid scope IP %q: %w", raw, perr)
		}
		addr, aerr := netip.ParseAddr(host)
		if aerr != nil || addr.Zone() != "" {
			return netip.Prefix{}, 0, false, fmt.Errorf("invalid scope IP %q", raw)
		}
		addr = addr.Unmap()
		return netip.PrefixFrom(addr, addr.BitLen()), p, false, nil
	}

	return netip.Prefix{}, 0, false, fmt.Errorf("invalid scope IP %q", raw)
}

// HostInScope checks a host-wide (all-ports) declaration without DNS. Runtime
// address checks still apply. Entries restricted to a specific port do not
// satisfy an all-ports host check; use HostPortInScope or HostInAnyPortScope
// when checking a specific port or any-port membership.
func (p *EgressPolicy) HostInScope(host string) bool {
	if p.Reload != nil {
		current, err := p.current(context.Background())
		if err != nil {
			return false
		}
		return current.HostInScope(host)
	}
	if p.failClosedErr != nil {
		return false
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		return p.checkLiteral(addr.Unmap(), AnyPort) == nil
	}
	return p.checkDomain(host, AnyPort) == nil
}

// HostInAnyPortScope reports whether host is covered by any scope entry
// (portless or port-restricted) and not blocked by a deny rule.
func (p *EgressPolicy) HostInAnyPortScope(host string) bool {
	if p.Reload != nil {
		current, err := p.current(context.Background())
		if err != nil {
			return false
		}
		return current.HostInAnyPortScope(host)
	}
	if p.failClosedErr != nil {
		return false
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		if _, hit := p.deniedAddr(addr); hit {
			return false
		}
		ok, otherPort := p.ipInScopeCIDRPort(addr, 0)
		return ok || otherPort
	}
	if _, hit := p.deniedDomain(host); hit {
		return false
	}
	ok, otherPort := p.domainMatchForPort(host, 0)
	return ok || otherPort
}

// HostPortInScope checks a (host, port) declaration without DNS. Runtime
// address checks still apply.
func (p *EgressPolicy) HostPortInScope(host string, port int) bool {
	if p.Reload != nil {
		current, err := p.current(context.Background())
		if err != nil {
			return false
		}
		return current.HostPortInScope(host, port)
	}
	if p.failClosedErr != nil || port <= 0 || port > 65535 {
		return false
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		if _, hit := p.deniedAddr(addr); hit {
			return false
		}
		ok, _ := p.ipInScopeCIDRPort(addr, port)
		return ok
	}
	if _, hit := p.deniedDomain(host); hit {
		return false
	}
	ok, _ := p.domainMatchForPort(host, port)
	return ok
}

// DenyRule is one block rule carried into the sandbox egress policy. Kinds are
// the db.AssetInterceptRule kinds that can be expressed at the host/IP layer:
// exact_domain, domain_suffix, fuzzy_domain, exact_ip and cidr. URL kinds have
// no L3/L4 equivalent and are not accepted here.
type DenyRule struct {
	Kind    string `json:"kind"`
	Pattern string `json:"pattern"`
	Spares  string `json:"spares,omitempty"` // names a domain rule leaves alone (Spared)
}

// NewEgressPolicy parses domain suffixes, exact hosts (a leading "=") and
// IP/CIDR entries, each with an optional ":port" suffix (1..65535; omitted
// means all ports). Invalid port suffixes or malformed CIDRs/IPs fail closed.
func NewEgressPolicy(taskID string, domains, cidrs []string, logger *EgressLogger) (*EgressPolicy, error) {
	p := &EgressPolicy{
		TaskID: taskID,
		Logger: logger,
	}
	if len(domains) > 0 {
		p.Domains = make([]string, 0, len(domains))
		p.domainSet = make(map[string]struct{}, len(domains))
	}
	for _, raw := range domains {
		d, exact, port, skip, err := parseScopeDomainEntry(raw)
		if err != nil {
			return nil, err
		}
		if skip {
			continue
		}
		// A Unicode entry is kept as written and also in its ASCII spelling,
		// the one clients send.
		spellings := []string{d}
		if ascii := ScopeDomainASCII(d); ascii != d {
			spellings = append(spellings, ascii)
		}
		for _, s := range spellings {
			if port > 0 {
				if exact {
					if p.exactPortSet == nil {
						p.exactPortSet = map[string]map[int]struct{}{}
					}
					if p.exactPortSet[s] == nil {
						p.exactPortSet[s] = map[int]struct{}{}
					}
					p.exactPortSet[s][port] = struct{}{}
				} else {
					if p.domainPortSet == nil {
						p.domainPortSet = map[string]map[int]struct{}{}
					}
					if p.domainPortSet[s] == nil {
						p.domainPortSet[s] = map[int]struct{}{}
					}
					p.domainPortSet[s][port] = struct{}{}
				}
				continue
			}
			if exact {
				if p.exactSet == nil {
					p.exactSet = map[string]struct{}{}
				}
				p.exactSet[s] = struct{}{}
				continue
			}
			p.Domains = append(p.Domains, s)
			p.domainSet[s] = struct{}{}
		}
	}
	p.domainSetLen = len(p.Domains)
	if len(cidrs) > 0 {
		p.CIDRs = make([]netip.Prefix, 0, len(cidrs))
	}
	for _, raw := range cidrs {
		if strings.TrimSpace(raw) == "" {
			continue
		}
		pfx, port, _, err := parseScopeCIDREntry(raw)
		if err != nil {
			return nil, err
		}
		if port > 0 {
			p.portCIDRs = append(p.portCIDRs, portPrefix{prefix: pfx, port: port})
		} else {
			p.CIDRs = append(p.CIDRs, pfx)
		}
	}
	return p, nil
}

// ParseCSV splits a comma-separated environment value into trimmed non-empty items.
func ParseCSV(raw string) []string {
	var out []string
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part != "" {
			out = append(out, part)
		}
	}
	return out
}

func toLowerFast(s string) string {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' || c >= 0x80 {
			return strings.ToLower(s)
		}
	}
	return s
}

// parsedDenyRule is one validated block rule: the normalized kind and pattern
// plus the parsed value for the IP kinds.
type parsedDenyRule struct {
	kind    string
	pattern string
	spares  string
	addr    netip.Addr
	prefix  netip.Prefix
}

// parseDenyRule validates one block rule and returns its normalized form.
// SetDeny and ValidateExecRequest share it, so a request the runner accepts is
// exactly one the policy can build, and vice versa.
func parseDenyRule(r DenyRule) (parsedDenyRule, error) {
	if r.Kind == "" || len(r.Kind) > MaxDenyKindBytes {
		return parsedDenyRule{}, fmt.Errorf("deny rule kind must be 1-%d bytes, got %q", MaxDenyKindBytes, r.Kind)
	}
	pat := strings.TrimSpace(r.Pattern)
	if pat == "" {
		return parsedDenyRule{}, fmt.Errorf("deny rule %q has an empty pattern", r.Kind)
	}
	if len(pat) > MaxDenyPatternBytes {
		return parsedDenyRule{}, fmt.Errorf("deny rule %q pattern exceeds %d bytes", r.Kind, MaxDenyPatternBytes)
	}
	if strings.ContainsRune(pat, 0) {
		return parsedDenyRule{}, fmt.Errorf("deny rule %q pattern contains a NUL byte", r.Kind)
	}
	switch r.Kind {
	case "exact_domain", "domain_suffix", "fuzzy_domain":
		pat = canonicalDenyDomain(pat, r.Kind)
		if pat == "" {
			return parsedDenyRule{}, fmt.Errorf("deny rule %q has an empty domain pattern", r.Kind)
		}
		if err := checkDenyDomainPattern(pat, r.Kind); err != nil {
			return parsedDenyRule{}, err
		}
		return parsedDenyRule{kind: r.Kind, pattern: pat, spares: r.Spares}, nil
	case "exact_ip":
		addr, err := netip.ParseAddr(pat)
		if err != nil {
			return parsedDenyRule{}, fmt.Errorf("invalid deny IP %q: %w", pat, err)
		}
		addr = addr.Unmap().WithZone("")
		return parsedDenyRule{kind: r.Kind, pattern: addr.String(), addr: addr}, nil
	case "cidr":
		pfx, err := netip.ParsePrefix(pat)
		if err != nil {
			return parsedDenyRule{}, fmt.Errorf("invalid deny CIDR %q: %w", pat, err)
		}
		pfx = unmapDenyPrefix(pfx).Masked()
		return parsedDenyRule{kind: r.Kind, pattern: pfx.String(), prefix: pfx}, nil
	default:
		return parsedDenyRule{}, fmt.Errorf("unsupported deny rule kind %q", r.Kind)
	}
}

// CheckDenyRule reports whether the egress policy can enforce a block rule. One rule that
// it cannot enforce makes it refuse the whole policy, so check before a rule is stored.
func CheckDenyRule(r DenyRule) error {
	_, err := parseDenyRule(r)
	return err
}

// checkDenyDomainPattern rejects a host pattern that can never match a name: a
// block rule is a host or a host fragment, not a URL, a glob or a host:port.
func checkDenyDomainPattern(pat, kind string) error {
	for _, c := range pat {
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '-', c == '.', c == '_':
		case c > 0x7f: // Unicode input IDNA folded, or a fuzzy fragment
		default:
			return fmt.Errorf("deny rule %q pattern %q contains %q, which cannot appear in a host name", kind, pat, c)
		}
	}
	return nil
}

// unmapDenyPrefix rewrites an IPv4-mapped IPv6 prefix (::ffff:a.b.c.d/n) to the
// IPv4 prefix it covers. deniedAddr compares against unmapped addresses, so a
// mapped prefix would otherwise never match anything. A prefix that starts
// above the mapped range (bits < 96) keeps its form: it covers IPv6 space that
// the mapped addresses do not.
func unmapDenyPrefix(pfx netip.Prefix) netip.Prefix {
	addr := pfx.Addr()
	if addr.Is4In6() && pfx.Bits() >= 96 {
		return netip.PrefixFrom(addr.Unmap(), pfx.Bits()-96)
	}
	return pfx
}

// denyDomainRule pairs a validated domain DenyRule with its per-label IDNA
// canonical form used as a fallback when whole-name IDNA refuses a sibling label.
type denyDomainRule struct {
	rule            DenyRule
	patternPerLabel string
}

// SetDeny parses and stores block rules on top of the allowlists. An unknown
// kind or an invalid pattern is an error: callers must fail closed rather than
// silently drop a rule. The new set replaces the old one only after every rule
// validates, so a bad rule cannot leave the policy half-applied.
func (p *EgressPolicy) SetDeny(rules []DenyRule) error {
	domains := make([]denyDomainRule, 0, len(rules))
	var ips []netip.Addr
	var cidrs []netip.Prefix
	for _, r := range rules {
		parsed, err := parseDenyRule(r)
		if err != nil {
			return err
		}
		switch parsed.kind {
		case "exact_ip":
			ips = append(ips, parsed.addr)
		case "cidr":
			cidrs = append(cidrs, parsed.prefix)
		default:
			rule := DenyRule{Kind: parsed.kind, Pattern: parsed.pattern, Spares: parsed.spares}
			domains = append(domains, denyDomainRule{
				rule:            rule,
				patternPerLabel: canonicalDenyDomainPerLabel(parsed.pattern, parsed.kind),
			})
		}
	}
	p.denyDomains = domains
	p.denyIPs = ips
	p.denyCIDRs = cidrs
	return nil
}

// idnaDotReplacer normalizes Unicode IDNA label separators to ASCII ".".
var idnaDotReplacer = strings.NewReplacer("\u3002", ".", "\uff0e", ".", "\uff61", ".")

// canonicalDenyDomain normalizes one side of a domain comparison the same way
// db.CanonicalInterceptDomain does: trim, lower-case, drop one trailing dot,
// and map to IDNA ASCII. A fuzzy pattern IDNA cannot map is compared as written,
// matching the intercept layer. For a suffix rule one leading "*." or "." is
// dropped first.
func canonicalDenyDomain(pattern, kind string) string {
	d := strings.ToLower(strings.TrimSpace(pattern))
	if kind == "domain_suffix" {
		if rest, ok := strings.CutPrefix(d, "*."); ok {
			d = rest
		} else {
			d = strings.TrimPrefix(d, ".")
		}
	}
	d = strings.TrimSuffix(d, ".")
	if d == "" {
		return ""
	}
	return idnaASCII(d)
}

// canonicalDenyDomainPerLabel canonicalizes each DNS label independently
// through idna.Lookup.ToASCII after normalizing Unicode IDNA label separators,
// keeping only labels refused by IDNA (such as an underscore, leading hyphen,
// or invalid punycode label) lower-cased as written. Block-rule matching uses
// this as a fallback alongside whole-name canonicalDenyDomain so an IDN or
// ASCII block rule still matches hosts carrying a refused sibling label;
// allowlists keep whole-name matching only.
func canonicalDenyDomainPerLabel(pattern, kind string) string {
	d := strings.TrimSpace(pattern)
	if d == "" {
		return ""
	}
	d = idnaDotReplacer.Replace(strings.ToLower(d))
	if kind == "domain_suffix" {
		if rest, ok := strings.CutPrefix(d, "*."); ok {
			d = rest
		} else {
			d = strings.TrimPrefix(d, ".")
		}
	}
	d = strings.TrimSuffix(d, ".")
	if d == "" {
		return ""
	}
	labels := strings.Split(d, ".")
	for i, l := range labels {
		if l == "" {
			continue
		}
		if ascii, err := idna.Lookup.ToASCII(l); err == nil && ascii != "" {
			labels[i] = strings.TrimSuffix(strings.ToLower(ascii), ".")
		}
	}
	return strings.Join(labels, ".")
}

// idnaASCII maps a lower-cased name to IDNA ASCII. A name IDNA cannot map is
// returned as written. Allow entries and block rules share this profile.
func idnaASCII(d string) string {
	if ascii, err := idna.Lookup.ToASCII(d); err == nil && ascii != "" {
		return strings.TrimSuffix(strings.ToLower(ascii), ".")
	}
	return d
}

// ScopeDomainASCII returns the spelling under which a lower-cased scope or host
// name is also matched: its IDNA ASCII form. The name is returned unchanged if
// it is already ASCII, if IDNA cannot map it, or if the result is not a host
// name (empty, an empty label, an IP literal), so the mapping never adds a
// grant for something other than the same name.
func ScopeDomainASCII(d string) string {
	if strings.IndexFunc(d, func(r rune) bool { return r >= utf8.RuneSelf }) < 0 {
		return d
	}
	ascii := idnaASCII(d)
	if ascii == "" || strings.HasPrefix(ascii, ".") || strings.Contains(ascii, "..") {
		return d
	}
	if _, err := netip.ParseAddr(ascii); err == nil {
		return d
	}
	return ascii
}

func matchDenyDomain(kind, pattern, host string) bool {
	if pattern == "" || host == "" {
		return false
	}
	switch kind {
	case "exact_domain":
		return host == pattern
	case "domain_suffix":
		return host == pattern || strings.HasSuffix(host, "."+pattern)
	case "fuzzy_domain":
		return strings.Contains(host, pattern)
	default:
		return false
	}
}

// deniedDomain returns the first block rule matching a host name. Whole-name
// IDNA canonicalization is checked first, with per-label IDNA canonicalization
// as a fallback so a single IDNA-refused label cannot evade a domain deny rule.
func (p *EgressPolicy) deniedDomain(host string) (DenyRule, bool) {
	if len(p.denyDomains) == 0 {
		return DenyRule{}, false
	}
	h := canonicalDenyDomain(host, "exact_domain")
	hPL := canonicalDenyDomainPerLabel(host, "exact_domain")
	if h == "" && hPL == "" {
		return DenyRule{}, false
	}
	for _, d := range p.denyDomains {
		if Spared(d.rule.Spares, h) {
			continue
		}
		if matchDenyDomain(d.rule.Kind, d.rule.Pattern, h) {
			return d.rule, true
		}
		if (hPL != h || d.patternPerLabel != d.rule.Pattern) && matchDenyDomain(d.rule.Kind, d.patternPerLabel, hPL) {
			return d.rule, true
		}
	}
	return DenyRule{}, false
}

// deniedAddr returns the first block rule matching an address. IPv4-translating
// IPv6 forms (NAT64 64:ff9b::/96 and 6to4 2002::/16) are also matched through
// the IPv4 address they carry: a gateway or relay reaches that host, so a rule
// written as an IPv4 literal or CIDR must still win. The reverse does not hold
// — an IPv4 target is not reachable through those transition prefixes — so only
// the mapped form is decoded.
func (p *EgressPolicy) deniedAddr(addr netip.Addr) (DenyRule, bool) {
	addr = addr.Unmap().WithZone("")
	if r, hit := p.deniedAddrExact(addr); hit {
		return r, true
	}
	if v4, ok := managementnet.TranslatedIPv4(addr); ok && addr.Is6() {
		if r, hit := p.deniedAddrExact(v4); hit {
			return r, true
		}
	}
	return DenyRule{}, false
}

func (p *EgressPolicy) deniedAddrExact(addr netip.Addr) (DenyRule, bool) {
	for _, blocked := range p.denyIPs {
		if blocked == addr {
			return DenyRule{Kind: "exact_ip", Pattern: blocked.String()}, true
		}
	}
	for _, pfx := range p.denyCIDRs {
		if pfx.Contains(addr) {
			return DenyRule{Kind: "cidr", Pattern: pfx.String()}, true
		}
	}
	return DenyRule{}, false
}

func denyReason(r DenyRule) string {
	return fmt.Sprintf("blocked by %s rule %q", r.Kind, r.Pattern)
}

func (p *EgressPolicy) domainAllowed(host string) bool {
	if p.failClosedErr != nil {
		return false
	}
	h := toLowerFast(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if h == "" {
		return false
	}
	if p.scopeCovers(h) {
		return true
	}
	// An ASCII host is returned unchanged, without allocating.
	ascii := ScopeDomainASCII(h)
	return ascii != h && p.scopeCovers(ascii)
}

// scopeCovers matches one spelling of a normalized host against the allowlists.
func (p *EgressPolicy) scopeCovers(h string) bool {
	if _, ok := p.exactSet[h]; ok {
		return true
	}
	if p.domainSet != nil && len(p.Domains) == p.domainSetLen {
		for rem := h; ; {
			if _, ok := p.domainSet[rem]; ok {
				return true
			}
			dot := strings.IndexByte(rem, '.')
			if dot < 0 || dot+1 >= len(rem) {
				return false
			}
			rem = rem[dot+1:]
		}
	}
	for _, suffix := range p.Domains {
		if h == suffix || (len(h) > len(suffix) && h[len(h)-len(suffix)-1] == '.' && strings.HasSuffix(h, suffix)) {
			return true
		}
	}
	return false
}

func (p *EgressPolicy) domainMatchForPort(host string, port int) (allowed bool, otherPort bool) {
	if p.failClosedErr != nil {
		return false, false
	}
	h := toLowerFast(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if h == "" {
		return false, false
	}
	if p.scopeCovers(h) {
		return true, false
	}
	ascii := ScopeDomainASCII(h)
	if ascii != h && p.scopeCovers(ascii) {
		return true, false
	}
	if len(p.exactPortSet) == 0 && len(p.domainPortSet) == 0 {
		return false, false
	}
	checkSpelling := func(s string) (bool, bool) {
		matchedOther := false
		if ports := p.exactPortSet[s]; len(ports) > 0 {
			if port > 0 {
				if _, ok := ports[port]; ok {
					return true, false
				}
			}
			matchedOther = true
		}
		if len(p.domainPortSet) > 0 {
			for rem := s; ; {
				if ports := p.domainPortSet[rem]; len(ports) > 0 {
					if port > 0 {
						if _, ok := ports[port]; ok {
							return true, false
						}
					}
					matchedOther = true
				}
				dot := strings.IndexByte(rem, '.')
				if dot < 0 || dot+1 >= len(rem) {
					break
				}
				rem = rem[dot+1:]
			}
		}
		return false, matchedOther
	}
	if ok, other := checkSpelling(h); ok {
		return true, false
	} else if other {
		otherPort = true
	}
	if ascii != h {
		if ok, other := checkSpelling(ascii); ok {
			return true, false
		} else if other {
			otherPort = true
		}
	}
	return false, otherPort
}

// AllowsDomain reports whether host is in scope (on any port) and not covered
// by a block rule, the check ResolveAndCheck makes on a name before it
// resolves it. A block rule wins over the allowlist here as everywhere else:
// enrich calls this before it emits a panel-side DNS query, so it must not
// look up a blocked name. It resolves nothing.
func (p *EgressPolicy) AllowsDomain(host string) bool {
	current, err := p.current(context.Background())
	if err != nil {
		return false
	}
	if current.failClosedErr != nil {
		return false
	}
	return otherPortOK(current.checkDomain(host, AnyPort)) == nil
}

// AllowsDomainPort reports whether (host, port) is in domain scope and not
// covered by a block rule, without performing DNS resolution.
func (p *EgressPolicy) AllowsDomainPort(host string, port int) bool {
	if port <= 0 || port > 65535 {
		return false
	}
	current, err := p.current(context.Background())
	if err != nil {
		return false
	}
	if current.failClosedErr != nil {
		return false
	}
	return current.checkDomain(host, port) == nil
}

// Refresh only scope; preserve caller-owned transport and hard-deny constraints.
func (p *EgressPolicy) current(ctx context.Context) (*EgressPolicy, error) {
	if p.Reload == nil {
		return p, nil
	}
	fresh, err := p.Reload(ctx)
	if err != nil {
		return nil, err
	}
	if fresh == nil {
		return nil, errors.New("egress policy refresh returned no policy")
	}
	current := *fresh
	current.Reload = nil
	current.Never = append(append([]netip.Prefix{}, fresh.Never...), p.Never...)
	current.ADBEndpoints = append(append([]netip.AddrPort{}, fresh.ADBEndpoints...), p.ADBEndpoints...)
	if current.ADBSerial == "" {
		current.ADBSerial = p.ADBSerial
	}
	if p.Resolver != nil {
		current.Resolver = p.Resolver
	}
	if p.Dialer != nil {
		current.Dialer = p.Dialer
	}
	if p.upstream != nil {
		current.upstream = p.upstream
	}
	if p.TunnelsPath != "" {
		current.TunnelsPath = p.TunnelsPath
	}
	if p.Logger != nil {
		current.Logger = p.Logger
	}
	return &current, nil
}

var (
	ipv4Unspecified = netip.MustParsePrefix("0.0.0.0/8")
	ipv4Loopback    = netip.MustParsePrefix("127.0.0.0/8")
	ipv6Loopback    = netip.MustParsePrefix("::1/128")
)

func (p *EgressPolicy) inNever(addr netip.Addr) bool {
	// Apply to panel tools too, without a runner-supplied Never list. Scope and
	// service-specific endpoint allowances cannot open management networks,
	// cloud metadata, RFC 8215 local-use NAT64, unspecified addresses, or
	// link-local addresses.
	if managementnet.Contains(addr) || managementnet.IsMetadata(addr) || managementnet.IsLocalUseNAT64(addr) {
		return true
	}
	addr = addr.Unmap().WithZone("")
	if !addr.IsValid() {
		return true
	}
	if ipv4Unspecified.Contains(addr) || addr.IsUnspecified() || addr.IsLinkLocalUnicast() {
		return true
	}
	for _, pfx := range p.Never {
		if pfx.Contains(addr) {
			return true
		}
	}
	return false
}

// ipInScopeCIDR reports whether a scope CIDR opens addr. NAT64 (64:ff9b::/96)
// and 6to4 (2002::/16) reach the IPv4 address they carry, so no scope opens
// such an address when that IPv4 address is in Never or default-denied, and no
// scope ever opens RFC 8215 local-use NAT64 (64:ff9b:1::/48). Broad scopes
// (such as 0.0.0.0/0 or ::/0) never implicitly open loopback or local host
// interface addresses.
func (p *EgressPolicy) ipInScopeCIDR(addr netip.Addr) bool {
	ok, _ := p.ipInScopeCIDRPort(addr, 0)
	return ok
}

func (p *EgressPolicy) ipInScopeCIDRPort(addr netip.Addr, port int) (allowed bool, otherPort bool) {
	if p.failClosedErr != nil {
		return false, false
	}
	if !addr.IsValid() || addr.Zone() != "" {
		return false, false
	}
	addr = addr.Unmap()
	if p.inNever(addr) {
		return false, false
	}
	if v4, ok := managementnet.TranslatedIPv4(addr); ok && addr.Is6() {
		if p.inNever(v4) || needsScopeCIDR(v4) {
			return false, false
		}
	}
	loopback := addr.IsLoopback()
	localIface := !loopback && isLocalInterface(addr)
	for _, pfx := range p.CIDRs {
		if !pfx.Contains(addr) {
			continue
		}
		if loopback && !isExplicitLoopbackScope(pfx) {
			continue
		}
		if localIface && pfx.Bits() < 8 {
			continue
		}
		return true, false
	}
	for _, pp := range p.portCIDRs {
		if !pp.prefix.Contains(addr) {
			continue
		}
		if loopback && !isExplicitLoopbackScope(pp.prefix) {
			continue
		}
		if localIface && pp.prefix.Bits() < 8 {
			continue
		}
		if port > 0 && pp.port == port {
			return true, false
		}
		otherPort = true
	}
	return false, otherPort
}

func isExplicitLoopbackScope(pfx netip.Prefix) bool {
	pfx = pfx.Masked()
	if pfx.Addr().Is4() {
		return ipv4Loopback.Contains(pfx.Addr()) && pfx.Bits() >= ipv4Loopback.Bits()
	}
	return pfx == ipv6Loopback
}

func isDefaultDeniedAddr(addr netip.Addr) bool {
	if !addr.IsValid() || addr.Zone() != "" {
		return true
	}
	addr = addr.Unmap()
	// Only allow public global unicast IPv6 (2000::/3) minus special-use/transition
	// prefixes in defaultDeniedPrefixes; everything else requires ARTEX_SCOPE_CIDRS.
	if addr.Is6() {
		if !ipv6GlobalUnicast.Contains(addr) {
			return true
		}
		for _, pfx := range defaultDeniedPrefixes {
			if pfx.Contains(addr) {
				return true
			}
		}
		return false
	}
	if !addr.Is4() {
		return true
	}
	b := addr.As4()
	switch b[0] {
	case 0, 10, 127:
		return true // 0.0.0.0/8, 10.0.0.0/8, 127.0.0.0/8
	case 100:
		return (b[1] >= 64 && b[1] <= 127) || (b[1] == 100 && b[2] == 100 && b[3] == 200) // 100.64.0.0/10, 100.100.100.200/32
	case 168:
		return b[1] == 63 && b[2] == 129 && b[3] == 16 // 168.63.129.16/32
	case 169:
		return b[1] == 254 // 169.254.0.0/16
	case 172:
		return b[1] >= 16 && b[1] <= 31 // 172.16.0.0/12
	case 192:
		return b[1] == 168 || b == [4]byte{192, 0, 0, 192} // 192.168.0.0/16, 192.0.0.192/32
	default:
		return b[0] >= 224 // 224.0.0.0/4, 240.0.0.0/4
	}
}

// isLocalInterface is replaced in tests, which cannot choose their host's
// addresses.
var isLocalInterface = managementnet.IsLocalInterface

// needsScopeCIDR reports an address that a name in scope does not open: only a
// scope CIDR covering it does. Besides the default-denied ranges these are the
// addresses of this host, public ones included. A target's name can point at
// them, and a service bound to 0.0.0.0 answers there.
func needsScopeCIDR(addr netip.Addr) bool {
	return isDefaultDeniedAddr(addr) || isLocalInterface(addr)
}

type resolverCtxKey struct{}

// WithResolver returns ctx carrying fn: a policy without its own Resolver
// resolves names through fn for calls made with ctx (or a context derived from
// it). It is the seam tests use to answer lookups without the network, for the
// policies the panel tools build themselves; production code does not set it.
func WithResolver(ctx context.Context, fn func(ctx context.Context, host string) ([]netip.Addr, error)) context.Context {
	return context.WithValue(ctx, resolverCtxKey{}, fn)
}

// ErrEgressDNS marks an in-scope host whose name did not resolve to any
// address: the policy allowed it, but there is nothing to connect to. It is not
// a scope refusal, and the proxy reports it as such (decision resolve_failed, HTTP
// 502, SOCKS host unreachable), so an agent does not mistake a host without a
// public address for one waiting on operator approval, or the reverse.
var ErrEgressDNS = errors.New("dns lookup failed")

// ErrEgressUpstream marks an allowed, resolved destination the proxy could not
// connect to (refused, timed out, unreachable).
var ErrEgressUpstream = errors.New("upstream connection failed")

// ErrEgressDenied marks a refusal of the destination itself: out of scope, on a
// deny rule or the never list, a protected network, or a scheme, port or ADB
// request the sandbox does not allow. Only this proves the policy said no. Any
// other error is a failure to reach a decision or to connect, and a client that
// read it as a refusal would report a scope denial for a target the policy never
// evaluated.
var ErrEgressDenied = errors.New("egress denied")

// egressDeniedError carries ErrEgressDenied while keeping the message the
// operator and the client already see, so wrapping a refusal changes nothing but
// its classification.
type egressDeniedError struct {
	msg      string
	err      error
	decision string // optional audit log decision override (defaults to "deny")
}

func (e *egressDeniedError) Error() string { return e.msg }

func (e *egressDeniedError) Unwrap() error { return e.err }

func (e *egressDeniedError) Is(target error) bool { return target == ErrEgressDenied }

// deniedf builds a refusal of the destination. The message is rendered with
// fmt.Errorf so a %w renders the wrapped error rather than a formatting
// diagnostic, and the chain is kept so errors.As still finds it.
func deniedf(format string, args ...any) error {
	rendered := fmt.Errorf("egress denied: "+format, args...)
	return &egressDeniedError{msg: rendered.Error(), err: rendered}
}

func deniedPortf(format string, args ...any) error {
	rendered := fmt.Errorf("egress denied: "+format, args...)
	return &egressDeniedError{msg: rendered.Error(), err: rendered, decision: EgressDecisionDenyPort}
}

// EgressDenyDecision classifies a policy error into its egress.jsonl audit
// decision ("deny_port" for port mismatches on an otherwise in-scope host or
// CIDR, "resolve_failed" for ErrEgressDNS, or "deny" otherwise).
func EgressDenyDecision(err error) string {
	if errors.Is(err, ErrEgressDNS) {
		return EgressDecisionResolveFailed
	}
	var de *egressDeniedError
	if errors.As(err, &de) && de.decision != "" {
		return de.decision
	}
	return "deny"
}

// Egress audit decisions besides allow and deny.
const (
	// EgressDecisionDenyPort records a refusal strictly because the target port
	// is not permitted by any matching port-scoped rule for an otherwise
	// in-scope host or CIDR.
	EgressDecisionDenyPort      = "deny_port"
	EgressDecisionResolveFailed = "resolve_failed"
	EgressDecisionError         = "error"
	// EgressDecisionCancelled records a client-side cancellation/timeout of a
	// request or tunnel, not an upstream target failure. Target health ignores it.
	EgressDecisionCancelled = "cancelled"
	// EgressDecisionCaptureError records a failure of the recording-proxy capture
	// hop (dial or CONNECT handshake), not of the target behind it. The failure
	// stays visible in the audit log; target health ignores it.
	EgressDecisionCaptureError = "capture_error"
	// EgressDecisionUpstreamProxy records an allowed connection just before it is
	// asked of the operator's upstream proxy. The entry with its outcome follows.
	EgressDecisionUpstreamProxy = "upstream_proxy"
	// EgressDecisionUpstreamProxyError records a connection that the operator's
	// upstream proxy did not open, without saying that the target refused it.
	// Target health ignores it, for recorded traffic as well (failRecorder).
	EgressDecisionUpstreamProxyError = "upstream_proxy_error"
	// EgressDecisionTunnel records an allowed connection just before it is asked of
	// the tunnel of the task that leads there (Tunnel). The entry with its outcome
	// follows. What answers is a listener in the worker, not the network.
	EgressDecisionTunnel = "tunnel"
	// EgressDecisionTunnelError records a connection that the listener of a tunnel
	// did not open, without saying that the target refused it. Target health ignores
	// it like EgressDecisionUpstreamProxyError.
	EgressDecisionTunnelError = "tunnel_error"
	// EgressDecisionBusy records a tunnel refused because the proxy already
	// relays its maximum. It is neither a scope refusal nor a target failure.
	EgressDecisionBusy = "proxy_busy"
)

// resolve looks up the spelling DNS knows: Go's resolver does not map Unicode
// names. The final dot of an absolute name stays, so that it does not go through
// the search domains. That dot is looked for after the IDNA mapping too, which
// reads the Unicode full stops as dots and drops invisible characters.
func (p *EgressPolicy) resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	host = toLowerFast(host)
	mapped, _ := idna.Lookup.ToASCII(host)
	rooted := strings.HasSuffix(host, ".") || strings.HasSuffix(mapped, ".")
	host = ScopeDomainASCII(host)
	if rooted && !strings.HasSuffix(host, ".") {
		host += "."
	}
	if p.Resolver != nil {
		return p.Resolver(ctx, host)
	}
	if fn, ok := ctx.Value(resolverCtxKey{}).(func(ctx context.Context, host string) ([]netip.Addr, error)); ok && fn != nil {
		return fn(ctx, host)
	}
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, err
	}
	out := make([]netip.Addr, 0, len(ips))
	for _, ip := range ips {
		out = append(out, ip.Unmap())
	}
	return out, nil
}

// ResolveAndCheck validates host against the allowlist (requiring host-wide
// portless coverage when entries are port-restricted), resolves DNS once if
// host is a domain name, checks every resolved IP against default-deny /
// private / metadata / non-public rules, and returns the pinned IP address to
// dial directly (zero rebinding window). On dual-stack hosts it prefers an
// allowed IPv4 address over IPv6. Call ResolveAndCheckPort whenever the target
// port is known.
func (p *EgressPolicy) ResolveAndCheck(ctx context.Context, host string) (netip.Addr, error) {
	return p.resolveAndCheck(ctx, host, AnyPort)
}

// ResolveAndCheckPort is ResolveAndCheck enforcing port-level scope entries
// against port (1..65535).
func (p *EgressPolicy) ResolveAndCheckPort(ctx context.Context, host string, port int) (netip.Addr, error) {
	if port <= 0 || port > 65535 {
		return netip.Addr{}, deniedf("invalid port %d", port)
	}
	return p.resolveAndCheck(ctx, host, port)
}

// Lookup resolves host the way ResolveAndCheck does, without checking it.
func (p *EgressPolicy) Lookup(ctx context.Context, host string) ([]netip.Addr, error) {
	return p.resolve(ctx, host)
}

func (p *EgressPolicy) resolveAndCheck(ctx context.Context, host string, port int) (netip.Addr, error) {
	if p.Reload != nil {
		current, err := p.current(ctx)
		if err != nil {
			return netip.Addr{}, err
		}
		return current.resolveAndCheck(ctx, host, port)
	}
	if p.failClosedErr != nil {
		return netip.Addr{}, p.failClosedErr
	}
	h := strings.TrimSpace(host)
	h = strings.TrimPrefix(strings.TrimSuffix(h, "]"), "[")
	if h == "" {
		return netip.Addr{}, deniedf("empty host")
	}

	// Literal IP target: blocked by a deny rule, otherwise allowed ONLY if
	// explicitly in ARTEX_SCOPE_CIDRS (matching port when restricted).
	if addr, err := netip.ParseAddr(h); err == nil {
		addr = addr.Unmap()
		return addr, p.checkLiteral(addr, port)
	}

	if err := p.checkDomain(h, port); err != nil {
		return netip.Addr{}, err
	}

	addrs, err := p.resolve(ctx, h)
	if err != nil || len(addrs) == 0 {
		if err == nil {
			err = errors.New("no addresses")
		}
		return netip.Addr{}, fmt.Errorf("TARGET_RESOLVE_FAILED: %q is in task scope but %w (%v); the host has no address to connect to, which is not a scope refusal", h, ErrEgressDNS, err)
	}
	// Any resolved address covered by a block rule denies the whole name, the
	// same order the target gate applies to a resolved target.
	for _, addr := range addrs {
		if r, hit := p.deniedAddr(addr.Unmap()); hit {
			return addr.Unmap(), deniedf("%q resolves to %s, %s", h, addr.Unmap(), denyReason(r))
		}
	}

	// Prefer an allowed IPv4 address over IPv6 so dual-stack domains work on
	// IPv4-only Docker/Kubernetes egress networks where DialPinned dials once.
	var fallbackV6 netip.Addr
	var portBlockedAddr netip.Addr
	managementBlocked := false
	for _, rawAddr := range addrs {
		addr := rawAddr.Unmap()
		if managementnet.Contains(addr) {
			managementBlocked = true
			continue
		}
		cidrOK, cidrOtherPort := false, false
		if rawAddr.Zone() == "" {
			cidrOK, cidrOtherPort = p.ipInScopeCIDRPort(addr, port)
		}
		allowed := cidrOK || (!needsScopeCIDR(rawAddr) && !p.inNever(addr))
		if !allowed {
			if cidrOtherPort && !portBlockedAddr.IsValid() {
				portBlockedAddr = addr
			}
			continue
		}
		if addr.Is4() {
			return addr, nil
		}
		if !fallbackV6.IsValid() {
			fallbackV6 = addr
		}
	}
	if fallbackV6.IsValid() {
		return fallbackV6, nil
	}
	if managementBlocked {
		return netip.Addr{}, errManagementNetwork
	}
	if portBlockedAddr.IsValid() {
		if port > 0 {
			return portBlockedAddr, deniedPortf("%q resolves to %s, whose scope CIDR does not allow port %d%s", h, portBlockedAddr, port, egressScopeHint)
		}
		return portBlockedAddr, deniedPortf("%q resolves to %s, whose scope CIDR is restricted to specific port(s)%s", h, portBlockedAddr, egressScopeHint)
	}
	if first := addrs[0].Unmap(); !isDefaultDeniedAddr(first) && isLocalInterface(first) {
		return first, deniedf("%q resolves to %s, an address of the host ARTEX runs on; only a scope CIDR covering it opens it", h, first)
	}
	return addrs[0].Unmap(), deniedf("%q resolved only to disallowed/private/non-public address %s", h, addrs[0].Unmap())
}

// Check enforces the policy on host:port without dialling: it logs a denial or
// resolve failure as DialPinned does and returns the address DialPinned would dial.
func (p *EgressPolicy) Check(ctx context.Context, host string, port int, protocol string) (netip.Addr, error) {
	if port <= 0 || port > 65535 {
		p.logDecision(host, port, "", protocol, "deny", 0)
		return netip.Addr{}, deniedf("invalid port %d", port)
	}
	addr, err := p.checkTarget(ctx, host, port, protocol)
	if err != nil {
		ipStr := ""
		if addr.IsValid() {
			ipStr = addr.String()
		}
		p.logDecision(host, port, ipStr, protocol, EgressDenyDecision(err), 0)
		return addr, err
	}
	return addr, nil
}

// CheckPinned enforces the policy on host:port when the panel has already
// checked and pinned a specific resolved address (via X-Artex-Pinned-IP).
// It NEVER widens scope or bypasses Never/DenyRules/DNS verification:
//   - For literal IP hosts, pinned must equal the target IP and pass Check.
//   - For domain hosts, the domain must pass DenyRules and ScopeDomains,
//     pinned must pass management/deny/never/scope IP checks, and pinned must
//     appear in the proxy's own resolved address set for host (no resolved
//     address may match a DenyRule). If DNS drifted or pinned does not match,
//     it logs "deny_pinned_mismatch" and refuses with ErrEgressDenied.
func (p *EgressPolicy) CheckPinned(ctx context.Context, host string, port int, pinned netip.Addr, protocol string) (netip.Addr, error) {
	if p.Reload != nil {
		current, err := p.current(ctx)
		if err != nil {
			p.logDecision(host, port, "", protocol, EgressDecisionError, 0)
			return netip.Addr{}, err
		}
		return current.CheckPinned(ctx, host, port, pinned, protocol)
	}
	if port <= 0 || port > 65535 {
		p.logDecision(host, port, "", protocol, "deny", 0)
		return netip.Addr{}, deniedf("invalid port %d", port)
	}
	if p.failClosedErr != nil {
		p.logDecision(host, port, "", protocol, "deny", 0)
		return netip.Addr{}, p.failClosedErr
	}
	if !pinned.IsValid() || pinned.Zone() != "" {
		p.logDecision(host, port, "", protocol, "deny", 0)
		return netip.Addr{}, deniedf("invalid pinned address")
	}
	pinned = pinned.Unmap()

	h := strings.TrimSpace(host)
	h = strings.TrimPrefix(strings.TrimSuffix(h, "]"), "[")
	if h == "" {
		p.logDecision(host, port, pinned.String(), protocol, "deny", 0)
		return netip.Addr{}, deniedf("empty host")
	}

	// Literal IP host: pinned MUST match the literal IP, then run full Check.
	if hostAddr, err := netip.ParseAddr(h); err == nil {
		if hostAddr.Zone() != "" || hostAddr.Unmap() != pinned {
			p.logDecision(host, port, pinned.String(), protocol, "deny_pinned_mismatch", 0)
			return pinned, deniedf("pinned address %s does not match target %s", pinned, h)
		}
		return p.Check(ctx, host, port, protocol)
	}

	// Domain host: enforce block rules and allowlist before any lookup.
	if r, hit := p.deniedDomain(h); hit {
		p.logDecision(host, port, pinned.String(), protocol, "deny", 0)
		return pinned, deniedf("domain %q is %s", h, denyReason(r))
	}
	allowedDom, otherPortDom := p.domainMatchForPort(h, port)
	if !allowedDom {
		if otherPortDom {
			err := deniedPortf("domain %q port %d is not in task scope (only specific port(s) are approved for this host)%s", h, port, egressScopeHint)
			p.logDecision(host, port, pinned.String(), protocol, EgressDecisionDenyPort, 0)
			return pinned, err
		}
		p.logDecision(host, port, pinned.String(), protocol, "deny", 0)
		return pinned, deniedf("domain %q is not in task scope%s", h, egressScopeHint)
	}

	// Enforce IP-level safety rules on the requested pinned address.
	if managementnet.Contains(pinned) {
		p.logDecision(host, port, pinned.String(), protocol, "deny", 0)
		return pinned, errManagementNetwork
	}
	if r, hit := p.deniedAddr(pinned); hit {
		p.logDecision(host, port, pinned.String(), protocol, "deny", 0)
		return pinned, deniedf("%q pinned to %s, %s", h, pinned, denyReason(r))
	}
	cidrOK, cidrOtherPort := p.ipInScopeCIDRPort(pinned, port)
	pinnedAllowed := cidrOK || (!needsScopeCIDR(pinned) && !p.inNever(pinned))
	if !pinnedAllowed {
		if cidrOtherPort {
			err := deniedPortf("%q pinned to %s, whose scope CIDR does not allow port %d%s", h, pinned, port, egressScopeHint)
			p.logDecision(host, port, pinned.String(), protocol, EgressDecisionDenyPort, 0)
			return pinned, err
		}
		p.logDecision(host, port, pinned.String(), protocol, "deny", 0)
		if !isDefaultDeniedAddr(pinned) && isLocalInterface(pinned) {
			return pinned, deniedf("%q pinned to %s, an address of the host ARTEX runs on; only a scope CIDR covering it opens it", h, pinned)
		}
		return pinned, deniedf("%q pinned to disallowed/private/non-public address %s", h, pinned)
	}

	// Resolve host on the proxy too: never trust a client-supplied IP unless
	// the proxy's own DNS agrees that host resolves to it (and no resolved
	// address hits a block rule).
	addrs, err := p.resolve(ctx, h)
	if err != nil || len(addrs) == 0 {
		if err == nil {
			err = errors.New("no addresses")
		}
		p.logDecision(host, port, "", protocol, EgressDecisionResolveFailed, 0)
		return netip.Addr{}, fmt.Errorf("TARGET_RESOLVE_FAILED: %q is in task scope but %w (%v); the host has no address to connect to, which is not a scope refusal", h, ErrEgressDNS, err)
	}
	matched := false
	for _, rawAddr := range addrs {
		addr := rawAddr.Unmap()
		if r, hit := p.deniedAddr(addr); hit {
			p.logDecision(host, port, addr.String(), protocol, "deny", 0)
			return addr, deniedf("%q resolves to %s, %s", h, addr, denyReason(r))
		}
		if rawAddr.Zone() == "" && addr == pinned {
			matched = true
		}
	}
	if !matched {
		p.logDecision(host, port, pinned.String(), protocol, "deny_pinned_mismatch", 0)
		return pinned, deniedf("pinned address %s does not match resolved host %q", pinned, h)
	}
	return pinned, nil
}

// checkTarget adds the SOCKS5-only exact ADB endpoint allowance in front of
// ResolveAndCheck. Only a literal IP destination over SOCKS5 that matches a
// configured ip:port is exempted from the scope CIDR and never-list checks;
// block rules still win, and HTTP CONNECT/plain HTTP never take this path.
func (p *EgressPolicy) checkTarget(ctx context.Context, host string, port int, protocol string) (netip.Addr, error) {
	if p.Reload != nil {
		current, err := p.current(ctx)
		if err != nil {
			return netip.Addr{}, err
		}
		return current.checkTarget(ctx, host, port, protocol)
	}
	if p.failClosedErr != nil {
		return netip.Addr{}, p.failClosedErr
	}
	if strings.HasSuffix(protocol, "socks5") {
		h := strings.TrimSpace(host)
		h = strings.TrimPrefix(strings.TrimSuffix(h, "]"), "[")
		if rawAddr, err := netip.ParseAddr(h); err == nil && rawAddr.Zone() == "" {
			addr := rawAddr.Unmap()
			if managementnet.Contains(addr) {
				return addr, errManagementNetwork
			}
			if r, hit := p.deniedAddr(addr); hit {
				return addr, deniedf("IP %s is %s", addr, denyReason(r))
			}
			if p.IsADBEndpoint(addr, port) {
				if !ValidADBSerial(p.ADBSerial) {
					return addr, deniedf("ARTEX_ADB_SERIAL is not configured for this task")
				}
				return addr, nil
			}
		}
	}
	addr, err := p.resolveAndCheck(ctx, host, port)
	if err == nil && strings.HasSuffix(protocol, "socks5") && p.IsADBEndpoint(addr, port) && !ValidADBSerial(p.ADBSerial) {
		return addr, deniedf("ARTEX_ADB_SERIAL is not configured for this task")
	}
	return addr, err
}

// DialPinned enforces the policy, pins the resolved IP, and dials directly to that IP.
func (p *EgressPolicy) DialPinned(ctx context.Context, host string, port int, protocol string) (net.Conn, netip.Addr, error) {
	addr, err := p.Check(ctx, host, port, protocol)
	if err != nil {
		return nil, addr, err
	}
	conn, err := p.dialPinnedAddr(ctx, host, port, addr, protocol)
	if err != nil {
		return nil, addr, err
	}
	return conn, addr, nil
}

func (p *EgressPolicy) dialPinnedAddr(ctx context.Context, host string, port int, addr netip.Addr, protocol string) (net.Conn, error) {
	target := net.JoinHostPort(addr.String(), strconv.Itoa(port))
	dialFn := p.Dialer
	if dialFn == nil {
		d := &net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}
		dialFn = d.DialContext
	}
	// An ADB endpoint is the operator's device server, not a target: the
	// upstream proxy could not reach its local address.
	if !(strings.HasSuffix(protocol, "socks5") && p.IsADBEndpoint(addr, port)) {
		if tunnel := p.throughTunnel(addr, port); tunnel != nil {
			dialFn = tunnel
			p.logDecision(host, port, addr.String(), protocol, EgressDecisionTunnel, 0)
		} else if p.upstream != nil {
			dialFn = p.upstream.dial
			p.logDecision(host, port, addr.String(), protocol, EgressDecisionUpstreamProxy, 0)
		}
	}
	conn, err := dialFn(ctx, "tcp", target)
	if err != nil {
		decision := EgressDecisionError
		switch {
		case errors.Is(ctx.Err(), context.Canceled) || errors.Is(err, context.Canceled):
			decision = EgressDecisionCancelled
		case errors.Is(err, errUpstreamProxy):
			decision = EgressDecisionUpstreamProxyError
		case errors.Is(err, errTunnel):
			decision = EgressDecisionTunnelError
		}
		p.logDecision(host, port, addr.String(), protocol, decision, 0)
		return nil, fmt.Errorf("egress: %w to %s: %w", ErrEgressUpstream, target, err)
	}
	return conn, nil
}

// LogDecision writes one structured audit entry to the policy's EgressLogger,
// if configured. Panel dialers use this to record allow (with byte counts),
// deny, resolve_failed, and transport error decisions when running outside a
// per-task egress proxy container or when refusing a target before dialling.
func (p *EgressPolicy) LogDecision(host string, port int, ip, protocol, decision string, n int64) {
	if p == nil {
		return
	}
	p.logDecision(host, port, ip, protocol, decision, n)
}

func (p *EgressPolicy) logDecision(host string, port int, ip, protocol, decision string, n int64) {
	if p.Logger != nil {
		p.Logger.Log(EgressLogEntry{
			TaskID:     p.TaskID,
			Host:       host,
			Port:       port,
			ResolvedIP: ip,
			Protocol:   protocol,
			Decision:   decision,
			Bytes:      n,
		})
	}
}

func urlAuditHostPort(rawURL string) (string, int) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u == nil {
		return "", 0
	}
	host := strings.TrimSpace(u.Hostname())
	port := 0
	if ps := u.Port(); ps != "" {
		if n, err := strconv.Atoi(ps); err == nil && n > 0 && n <= 65535 {
			port = n
		}
	} else {
		switch strings.ToLower(strings.TrimSpace(u.Scheme)) {
		case "http", "ws":
			port = 80
		case "https", "wss":
			port = 443
		}
	}
	return host, port
}

// CheckURL validates a navigation/fetch URL against the task scope allowlist.
// Only http/https/ws/wss schemes are permitted. Literal IPs must match
// ScopeCIDRs (blocking IMDS, loopback, RFC1918, and arbitrary non-scope IPs).
// Domains must match ScopeDomains and must resolve, and every resolved address
// must be allowed: a lookup error or an empty answer is a denial, and so is a
// name answering a public address next to a private/IMDS/non-public one. CheckURL
// pins nothing, and the connection may be made by someone else (a proxy, the
// browser) that picks any of the answers.
func (p *EgressPolicy) CheckURL(ctx context.Context, rawURL string) error {
	return p.CheckURLProtocol(ctx, rawURL, "panel-url")
}

// CheckURLProtocol is CheckURL with an explicit audit protocol tag (e.g.
// "panel-rawhttp", "panel-webfetch") recorded when the check denies or fails
// DNS resolution. Only host and port (never credentials, paths, or queries)
// are written to the audit log.
func (p *EgressPolicy) CheckURLProtocol(ctx context.Context, rawURL, protocol string) error {
	return p.checkURLProtocol(ctx, rawURL, protocol, false)
}

// CheckURLDeferDNS is CheckURLProtocol for panel callers that will subsequently
// dial through the per-task egress proxy (artex-egress-<id>:3130). Syntax,
// scheme, literal IPs, block rules, domain allowlists, and panel-resolvable
// disallowed IPs are still refused and logged immediately, while ErrEgressDNS
// on an in-scope domain is deferred without logging so artex-egress-<id> can
// resolve names visible only via ARTEX_TASK_DNS, ARTEX_TASK_EXTRA_HOSTS, or
// egress-net container DNS and record the authoritative decision.
func (p *EgressPolicy) CheckURLDeferDNS(ctx context.Context, rawURL, protocol string) error {
	return p.checkURLProtocol(ctx, rawURL, protocol, true)
}

func urlEffectivePort(u *url.URL, scheme string) (int, error) {
	if u == nil {
		return 0, deniedf("empty URL")
	}
	if ps := u.Port(); ps != "" {
		p, err := parseScopePort(ps)
		if err != nil {
			return 0, deniedf("invalid port %q", ps)
		}
		return p, nil
	}
	switch scheme {
	case "http", "ws":
		return 80, nil
	case "https", "wss":
		return 443, nil
	default:
		return 0, deniedf("scheme %q is not allowed in sandbox mode", scheme)
	}
}

func (p *EgressPolicy) checkURLProtocol(ctx context.Context, rawURL, protocol string, deferDNS bool) error {
	if p.Reload != nil {
		current, err := p.current(ctx)
		if err != nil {
			host, port := urlAuditHostPort(rawURL)
			p.logDecision(host, port, "", protocol, EgressDecisionError, 0)
			return err
		}
		return current.checkURLProtocol(ctx, rawURL, protocol, deferDNS)
	}
	ipStr, err := p.checkURL(ctx, rawURL)
	if err != nil {
		if deferDNS && errors.Is(err, ErrEgressDNS) {
			return nil
		}
		host, port := urlAuditHostPort(rawURL)
		p.logDecision(host, port, ipStr, protocol, EgressDenyDecision(err), 0)
	}
	return err
}

func (p *EgressPolicy) checkURL(ctx context.Context, rawURL string) (string, error) {
	if p.failClosedErr != nil {
		return "", p.failClosedErr
	}
	rawURL = strings.TrimSpace(rawURL)
	if rawURL == "" {
		return "", deniedf("empty URL")
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		// deniedf formats with Sprintf, so the parse error has to be wrapped
		// here: "%w" inside deniedf's own format would print a diagnostic
		// instead of keeping the *url.Error.
		return "", fmt.Errorf("%w: %w", deniedf("invalid URL %q", rawURL), err)
	}
	scheme := strings.ToLower(strings.TrimSpace(u.Scheme))
	switch scheme {
	case "http", "https", "ws", "wss":
	default:
		return "", deniedf("scheme %q is not allowed in sandbox mode", scheme)
	}
	host := strings.TrimSpace(u.Hostname())
	if host == "" {
		return "", deniedf("URL %q has no host", rawURL)
	}
	port, err := urlEffectivePort(u, scheme)
	if err != nil {
		return "", err
	}
	if p.BlockedURL != nil {
		if why, hit := p.BlockedURL(rawURL); hit {
			return "", deniedf("the address %s is %s", u.Path, why)
		}
	}
	// Literal IP target: blocked by a deny rule, otherwise allowed ONLY if
	// explicitly in ScopeCIDRs (and permitting port when port-restricted).
	if addr, err := netip.ParseAddr(host); err == nil {
		return addr.Unmap().String(), p.checkLiteral(addr.Unmap(), port)
	}
	if err := p.checkDomain(host, port); err != nil {
		return "", err
	}
	addrs, err := p.resolve(ctx, host)
	if err != nil || len(addrs) == 0 {
		if err == nil {
			err = errors.New("no addresses")
		}
		// A resolver failure is not a policy refusal: the name is in scope, it
		// just has no address to connect to. ResolveAndCheck classifies it the
		// same way, and a caller that reports a proxy failure instead of a
		// denial depends on the two being different.
		return "", fmt.Errorf("TARGET_RESOLVE_FAILED: %q is in task scope but %w (%v); the host has no address to connect to, which is not a scope refusal", host, ErrEgressDNS, err)
	}
	for _, rawAddr := range addrs {
		addr := rawAddr.Unmap()
		if managementnet.Contains(addr) {
			return addr.String(), errManagementNetwork
		}
		if r, hit := p.deniedAddr(addr); hit {
			return addr.String(), deniedf("%q resolves to %s, %s", host, addr, denyReason(r))
		}
		cidrOK, cidrOtherPort := false, false
		if rawAddr.Zone() == "" {
			cidrOK, cidrOtherPort = p.ipInScopeCIDRPort(addr, port)
		}
		if !cidrOK && (needsScopeCIDR(rawAddr) || p.inNever(addr)) {
			if cidrOtherPort {
				return addr.String(), deniedPortf("%q resolved to %s, whose scope CIDR does not allow port %d%s", host, addr, port, egressScopeHint)
			}
			return addr.String(), deniedf("%q resolved to disallowed/private/non-public address %s", host, addr)
		}
	}
	return "", nil
}

// CheckURLPinned validates rawURL together with the concrete IP address
// already selected/dialed for that destination against the current policy,
// without relying on a fresh DNS lookup that could return a different address.
func (p *EgressPolicy) CheckURLPinned(ctx context.Context, rawURL string, pinned netip.Addr) error {
	if p.Reload != nil {
		current, err := p.current(ctx)
		if err != nil {
			return err
		}
		return current.CheckURLPinned(ctx, rawURL, pinned)
	}
	if p.failClosedErr != nil {
		return p.failClosedErr
	}
	rawURL = strings.TrimSpace(rawURL)
	if rawURL == "" {
		return deniedf("empty URL")
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return fmt.Errorf("%w: %w", deniedf("invalid URL %q", rawURL), err)
	}
	scheme := strings.ToLower(strings.TrimSpace(u.Scheme))
	switch scheme {
	case "http", "https", "ws", "wss":
	default:
		return deniedf("scheme %q is not allowed in sandbox mode", scheme)
	}
	host := strings.TrimSpace(u.Hostname())
	if host == "" {
		return deniedf("URL %q has no host", rawURL)
	}
	port, err := urlEffectivePort(u, scheme)
	if err != nil {
		return err
	}
	if p.BlockedURL != nil {
		if why, hit := p.BlockedURL(rawURL); hit {
			return deniedf("the address %s is %s", u.Path, why)
		}
	}
	if !pinned.IsValid() || pinned.Zone() != "" {
		return deniedf("invalid pinned IP %q", pinned)
	}
	addr := pinned.Unmap()
	if managementnet.Contains(addr) {
		return errManagementNetwork
	}
	if r, hit := p.deniedAddr(addr); hit {
		return deniedf("IP %s is %s", addr, denyReason(r))
	}
	if hostAddr, err := netip.ParseAddr(host); err == nil {
		hostAddr = hostAddr.Unmap()
		if addr != hostAddr {
			return deniedf("pinned IP %s does not match URL host %s", addr, hostAddr)
		}
		return p.checkLiteral(addr, port)
	}
	if err := p.checkDomain(host, port); err != nil {
		return err
	}
	cidrOK, cidrOtherPort := p.ipInScopeCIDRPort(addr, port)
	if !cidrOK && (needsScopeCIDR(addr) || p.inNever(addr)) {
		if cidrOtherPort {
			return deniedPortf("%q pinned to %s, whose scope CIDR does not allow port %d%s", host, addr, port, egressScopeHint)
		}
		return deniedf("%q pinned to disallowed/private/non-public address %s", host, addr)
	}
	return nil
}
