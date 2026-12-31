package sandbox

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// Tunnel is a listener in the task's worker container that leads to addresses without
// a direct route, such as the SOCKS5 port of an "ssh -D" that runs there. The egress
// proxy opens a connection to such an address through the listener. The policy has
// decided before: a tunnel opens nothing that scope, block rules and the never list
// refuse, and the address is pinned and logged as for any other target.
type Tunnel struct {
	Type  string   `json:"type"`            // one of TunnelTypes
	Port  int      `json:"port"`            // where the listener is in the worker container
	CIDRs []string `json:"cidrs,omitempty"` // socks5, http: the networks behind it
	To    string   `json:"to,omitempty"`    // forward: the one address:port behind it
}

const (
	TunnelSOCKS5  = "socks5"
	TunnelHTTP    = "http"    // an HTTP proxy that takes CONNECT
	TunnelForward = "forward" // a plain TCP port that leads to one address:port
)

var TunnelTypes = []string{TunnelSOCKS5, TunnelHTTP, TunnelForward}

const (
	MaxTunnels     = 16 // of one task
	MaxTunnelCIDRs = 16 // of one tunnel
)

// ValidateTunnels returns the canonical form of a task's tunnels.
func ValidateTunnels(list []Tunnel) ([]Tunnel, error) {
	if len(list) > MaxTunnels {
		return nil, fmt.Errorf("%w: more than %d tunnels", ErrBadRequest, MaxTunnels)
	}
	out := make([]Tunnel, 0, len(list))
	for _, t := range list {
		t, err := t.canonical()
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrBadRequest, err)
		}
		if slices.ContainsFunc(out, func(o Tunnel) bool { return o.Port == t.Port }) {
			return nil, fmt.Errorf("%w: two tunnels on port %d", ErrBadRequest, t.Port)
		}
		out = append(out, t)
	}
	return out, nil
}

func (t Tunnel) canonical() (Tunnel, error) {
	if t.Port < 1 || t.Port > 65535 {
		return t, errors.New("the port of a tunnel must be 1 to 65535")
	}
	switch t.Type {
	case TunnelForward:
		to, err := netip.ParseAddrPort(strings.TrimSpace(t.To))
		if err != nil || to.Port() == 0 || to.Addr().Zone() != "" || len(t.CIDRs) != 0 {
			return t, errors.New("a forward tunnel leads to one address:port (to), such as 10.20.0.5:443, and takes no cidrs")
		}
		t.To = netip.AddrPortFrom(to.Addr().Unmap(), to.Port()).String()
	case TunnelSOCKS5, TunnelHTTP:
		if t.To != "" || len(t.CIDRs) == 0 || len(t.CIDRs) > MaxTunnelCIDRs {
			return t, fmt.Errorf("a %s tunnel needs 1 to %d cidrs and takes no to", t.Type, MaxTunnelCIDRs)
		}
		var nets []string
		for _, c := range t.CIDRs {
			c, ok := canonScopeCIDR(strings.TrimSpace(c))
			// The policy compares the port of a connection with the scope.
			if _, port, _, _ := parseScopeCIDREntry(c); !ok || port != 0 {
				return t, errors.New("the cidrs of a tunnel are IP addresses or CIDR ranges, without a port")
			}
			if !slices.Contains(nets, c) {
				nets = append(nets, c)
			}
		}
		t.CIDRs = nets
	default:
		return t, errors.New("the type of a tunnel is one of " + strings.Join(TunnelTypes, ", "))
	}
	return t, nil
}

// leadsTo returns how exactly the tunnel names addr and port, 0 when it does not lead there.
func (t Tunnel) leadsTo(addr netip.Addr, port int) int {
	if t.Type == TunnelForward {
		if t.To == netip.AddrPortFrom(addr, uint16(port)).String() {
			return addr.BitLen() + 2
		}
		return 0
	}
	best := 0
	for _, pfx := range scopePrefixes(t.CIDRs) {
		if pfx.Contains(addr) {
			best = max(best, pfx.Bits()+1)
		}
	}
	return best
}

// RangesCover reports whether a single one of the ranges holds all of r. Both are entries
// of a scope: addresses or CIDR ranges, each with an optional port. A range for one port
// holds an r that names this port or none.
func RangesCover(ranges []string, r string) bool {
	in, port, _, err := parseScopeCIDREntry(r)
	return err == nil && slices.ContainsFunc(ranges, func(s string) bool {
		p, only, _, err := parseScopeCIDREntry(s)
		return err == nil && (only == 0 || port == 0 || only == port) && p.Bits() <= in.Bits() && p.Contains(in.Addr())
	})
}

// TunnelsFile is the list of the task's tunnels. The runner writes it next to the
// audit log, in a directory that the egress proxy mounts and the worker does not.
const TunnelsFile = "tunnels.json"

const maxTunnelsFileBytes = 64 << 10

// tunnelList is the content of TunnelsFile, a file that a task without tunnels does not have.
type tunnelList struct {
	Worker  netip.Addr `json:"worker"` // from the Docker API, never from the agent; empty when no worker runs
	Tunnels []Tunnel   `json:"tunnels"`
}

// readTunnels returns no tunnels when there is no file.
func readTunnels(path string) (tunnelList, error) {
	// The runner writes a regular file. A link that leads nowhere would read as no
	// tunnels, and opening a pipe would hang.
	if info, err := os.Lstat(path); err == nil && !info.Mode().IsRegular() {
		return tunnelList{}, errors.New(TunnelsFile + " is not a regular file")
	}
	f, err := os.Open(path)
	if errors.Is(err, fs.ErrNotExist) {
		return tunnelList{}, nil
	}
	if err != nil {
		return tunnelList{}, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxTunnelsFileBytes+1))
	if err != nil {
		return tunnelList{}, err
	}
	var list tunnelList
	if len(raw) > maxTunnelsFileBytes || json.Unmarshal(raw, &list) != nil || len(list.Tunnels) == 0 {
		return tunnelList{}, errors.New(TunnelsFile + " is not a list of tunnels")
	}
	list.Tunnels, err = ValidateTunnels(list.Tunnels)
	return list, err
}

// syncTunnels keeps TunnelsFile of the task current. A request with a list replaces
// it. Any other request only updates the address of the worker, which changes when its
// container is replaced or restarted. Without a workerID the list has no address.
func (b *DockerBackend) syncTunnels(ctx context.Context, tc *taskContainers, workerID string, list *[]Tunnel) error {
	if err := lockUntil(ctx, &tc.tunnelMu); err != nil {
		return err
	}
	defer tc.tunnelMu.Unlock()
	dir := b.localAuditDir(tc.taskID)
	path := filepath.Join(dir, TunnelsFile)
	cur, err := readTunnels(path)
	if list != nil {
		cur, err = tunnelList{Tunnels: *list}, nil
	}
	if err != nil {
		// The egress proxy refuses every connection until a new list comes. An error here
		// would fail each command as an outage of the runner, and that pauses the task.
		log.Printf("[runner] read the tunnels of task %s: %v", tc.taskID, err)
		return nil
	}
	if len(cur.Tunnels) == 0 {
		if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("remove the tunnels of task %s: %w", tc.taskID, err)
		}
		return nil
	}
	cur.Worker = netip.Addr{}
	if workerID != "" {
		addr, _ := b.containerAddr(ctx, workerID, b.cfg.TaskNetPrefix+tc.taskID)
		if cur.Worker, err = netip.ParseAddr(addr); err != nil {
			return fmt.Errorf("read the worker's address for the tunnels of task %s", tc.taskID)
		}
	}
	raw, err := json.Marshal(cur)
	if err != nil {
		return err
	}
	if err := writeCaptureFileIn(dir, TunnelsFile, ".tunnels-*", raw); err != nil {
		return fmt.Errorf("write the tunnels of task %s: %w", tc.taskID, err)
	}
	return nil
}

// errTunnel marks a failure of a tunnel's listener, which says nothing about the target.
var errTunnel = errors.New("task tunnel")

// TunnelFailed reports whether err, an error of DialPanelProxyPinned, says that the
// listener of a tunnel failed. The answer of the egress proxy has it as text only.
func TunnelFailed(err error) bool {
	return strings.Contains(err.Error(), errTunnel.Error()+": ")
}

// throughTunnel returns what opens connections to addr and port when a tunnel of the
// task leads there, and nil otherwise. The most exact entry wins, and of equal ones the
// first in the list. A list that cannot be read leads everywhere and opens nothing: a
// direct connection could reach another host with the same private address.
func (p *EgressPolicy) throughTunnel(addr netip.Addr, port int) func(ctx context.Context, network, addr string) (net.Conn, error) {
	if p.TunnelsPath == "" {
		return nil
	}
	list, err := readTunnels(p.TunnelsPath)
	if err != nil {
		return func(context.Context, string, string) (net.Conn, error) {
			return nil, fmt.Errorf("%w: the list of tunnels cannot be read", errTunnel)
		}
	}
	best, tunnel := 0, Tunnel{}
	for _, t := range list.Tunnels {
		if n := t.leadsTo(addr, port); n > best {
			best, tunnel = n, t
		}
	}
	if best == 0 {
		return nil
	}
	return func(ctx context.Context, _, target string) (net.Conn, error) {
		return tunnel.dial(ctx, list.Worker, target)
	}
}

// dial opens a connection to the pinned target through the listener. Its failure is the
// end: there is no way back to a direct connection.
func (t Tunnel) dial(ctx context.Context, worker netip.Addr, target string) (net.Conn, error) {
	if !worker.IsValid() {
		return nil, fmt.Errorf("%w: no worker container runs, so there is no %s listener on port %d", errTunnel, t.Type, t.Port)
	}
	listener := netip.AddrPortFrom(worker, uint16(t.Port))
	if t.Type == TunnelForward {
		d := &net.Dialer{Timeout: upstreamProxyTimeout, KeepAlive: 30 * time.Second}
		conn, err := d.DialContext(ctx, "tcp", listener.String())
		if err != nil {
			return nil, fmt.Errorf("%w: the forward on port %d of the worker cannot be reached", errTunnel, t.Port)
		}
		return conn, nil
	}
	hop := &upstreamProxy{scheme: t.Type, addr: listener, timeout: upstreamProxyTimeout}
	conn, err := hop.dial(ctx, "tcp", target)
	if errors.Is(err, errUpstreamProxy) {
		// This client speaks of the operator's proxy, which is another one.
		what := strings.TrimPrefix(err.Error(), errUpstreamProxy.Error())
		return nil, fmt.Errorf("%w: the %s listener on port %d of the worker%s", errTunnel, t.Type, t.Port, what)
	}
	return conn, err
}
