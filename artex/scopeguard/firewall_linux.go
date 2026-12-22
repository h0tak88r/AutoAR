package scopeguard

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// ruleset is the whole table, replaced in one transaction. It matches the uid of
// the sending socket, that of a hunt or the one of agents without a hunt, so nothing else in the container is affected, and accepts
// by name only: what no rule accepts is rejected, whatever the protocol.
//
// The nat chain runs before Docker's own rules for its DNS server (priority
// -100). A process whose group is no slot gets no redirect, and the filter chain
// then rejects it. An agent's own servers on loopback stay reachable; the ports
// of the engine, the slots and Docker's DNS server do not, nor do the servers of
// other slots, which could pass a connection on into another scope. The mark of a
// connection is the slot that opened it, and only processes of that slot answer.
// The client learns it from its next attempt, a second later (set foreign).
//
// Older kernels do not know the owner of a Multipath TCP connection, so a new
// connection that belongs to nobody is rejected.
//
// With zones, DNS lookups of agents are tracked apart from all others. The kernel
// remembers for 30 seconds where it redirected a source port, and a lookup of the
// engine that got the same port would follow it into the hunt and be refused.
func ruleset(cfg Config, zones bool) string {
	var slots, same strings.Builder
	for p := firstSlot; p <= lastSlot; p++ {
		if p > firstSlot {
			slots.WriteString(", ")
			same.WriteString(", ")
		}
		fmt.Fprintf(&slots, "%d : %d", p, p)
		fmt.Fprintf(&same, "%d . %d", p, p)
	}
	engine := []string{fmt.Sprintf("%d-%d", firstSlot, lastSlot)}
	for _, p := range append([]uint16{cfg.ProxyAddr.Port()}, cfg.Ports...) {
		if p != 0 && (p < firstSlot || p > lastSlot) && !slices.Contains(engine, fmt.Sprint(p)) {
			engine = append(engine, fmt.Sprint(p))
		}
	}
	apart := ""
	if zones {
		apart = `
	chain raw_output {
		type filter hook output priority -300; policy accept;
		meta skuid { $UIDS } udp dport 53 ct zone set 1
		meta skuid != { $UIDS } udp sport $RANGE ct zone set 1
	}`
	}
	return strings.NewReplacer("$UIDS", fmt.Sprintf("%d, %d-%d", cfg.UID, firstUID, lastUID), "$SLOTS", slots.String(), "$SAME", same.String(),
		"$RANGE", engine[0], "$ENGINE", strings.Join(engine, ", ")).Replace(`
add table inet artex_scope
delete table inet artex_scope
table inet artex_scope {` + apart + `
	map slots {
		type gid : inet_service
		elements = { $SLOTS }
	}
	map marks {
		type gid : mark
		elements = { $SLOTS }
	}
	set same {
		type gid . mark
		elements = { $SAME }
	}
	set foreign {
		type mark . inet_service
		flags dynamic,timeout
		timeout 3s
	}
	chain nat_agents {
		udp dport 53 redirect to :meta skgid map @slots
		meta l4proto udp return
		oifname "lo" meta nfproto ipv4 ip daddr != 127.0.0.11 tcp dport != { $ENGINE } return
		oifname "lo" meta nfproto ipv6 tcp dport != { $ENGINE } return
		meta l4proto tcp redirect to :meta skgid map @slots
	}
	chain nat_output {
		type nat hook output priority -110; policy accept;
		meta skuid { $UIDS } jump nat_agents
	}
	chain filter_agents {
		ct direction reply ct mark != 0 meta skgid . ct mark != @same add @foreign { ct mark . tcp sport } reject with tcp reset
		ct direction original ct mark . tcp dport @foreign reject with tcp reset
		ct state new ct mark set meta skgid map @marks
		ct status dnat ip daddr 127.0.0.1 meta l4proto { tcp, udp } th dport $RANGE accept
		ct status dnat ip6 daddr ::1 meta l4proto { tcp, udp } th dport $RANGE accept
		oifname "lo" meta nfproto ipv4 ip daddr != 127.0.0.11 tcp dport != { $ENGINE } accept
		oifname "lo" meta nfproto ipv6 tcp dport != { $ENGINE } accept
		oifname "lo" ct direction reply accept
		reject with icmpx admin-prohibited
	}
	chain filter_output {
		type filter hook output priority 10; policy accept;
		meta skuid { $UIDS } jump filter_agents
		meta skuid != { $UIDS } accept
		meta l4proto { tcp, udp } ct direction original ct state new reject with icmpx admin-prohibited
	}
}
`)
}

func installFirewall(cfg Config) error {
	nft, err := exec.LookPath("nft")
	if err != nil {
		return errors.New("the nft program is missing (package nftables)")
	}
	first, err := loadRules(nft, ruleset(cfg, true))
	if err == nil {
		return nil
	}
	if strings.Contains(first, "Operation not permitted") {
		return errors.New("the container may not set its own firewall rules: it needs the capability NET_ADMIN (cap_add in docker-compose.yml)")
	}
	// A kernel may be built without zones (CONFIG_NF_CONNTRACK_ZONES).
	if first, err = loadRules(nft, ruleset(cfg, false)); err != nil {
		return fmt.Errorf("nft refused the firewall rules (Linux 5.2 or newer with nftables is needed): %s", clip(first, 300))
	}
	log.Printf("[scopeguard] this kernel has no connection tracking zones: while a hunt makes many DNS lookups, some of the engine's own can fail")
	return nil
}

// loadRules replaces the table in one transaction. When nft refuses it, it returns
// the first line of the reason.
func loadRules(nft, rules string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	c := exec.CommandContext(ctx, nft, "-f", "-")
	c.Stdin = strings.NewReader(rules)
	out, err := c.CombinedOutput()
	first, _, _ := strings.Cut(strings.TrimSpace(string(out)), "\n")
	return first, err
}

// linkSlots lets two slots of the same hunt reach each other's servers.
func linkSlots(a, b int) error {
	out, err := exec.Command("nft", "add", "element", "inet", "artex_scope", "same", fmt.Sprintf("{ %d . %d, %d . %d }", a, b, b, a)).CombinedOutput()
	if err != nil {
		return fmt.Errorf("nft: %s", clip(strings.TrimSpace(string(out)), 300))
	}
	return nil
}

func clip(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// killLeftovers ends agent processes that outlived an engine that crashed: their
// slots are about to be given to other hunts.
func killLeftovers(uid uint32) error {
	for range 20 {
		found := 0
		dirs, err := os.ReadDir("/proc")
		if err != nil {
			return err
		}
		for _, d := range dirs {
			pid, err := strconv.Atoi(d.Name())
			if err != nil {
				continue
			}
			status, err := os.ReadFile("/proc/" + d.Name() + "/status")
			if err != nil {
				continue // it has ended
			}
			if u, g, dead := processIDs(string(status)); !dead && (IsOwnerUID(u) || u == int(uid) && g >= firstSlot && g <= lastSlot) {
				found++
				_ = syscall.Kill(pid, syscall.SIGKILL)
			}
		}
		if found == 0 {
			return nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	return errors.New("commands of an earlier run could not be stopped; restart the container")
}

// processIDs reads the real uid and gid from a /proc/<pid>/status file. dead is
// a process that only waits for its parent.
func processIDs(status string) (uid, gid int, dead bool) {
	uid, gid = -1, -1
	for line := range strings.Lines(status) {
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		switch f[0] {
		case "State:":
			dead = f[1] == "Z" || f[1] == "X"
		case "Uid:":
			uid, _ = strconv.Atoi(f[1])
		case "Gid:":
			gid, _ = strconv.Atoi(f[1])
		}
	}
	return uid, gid, dead
}

// probeArg starts the binary as the self-test's stand-in for an agent process.
const probeArg = "__artex-scope-probe"

// RunProbeIfRequested makes the process the self-test probe when it was started
// as one: it connects to each address given, once with plain TCP and once with
// Multipath TCP where the kernel has it, and prints what happened.
func RunProbeIfRequested(argv []string) {
	if len(argv) < 2 || argv[1] != probeArg {
		return
	}
	for i, n := 0, len(argv)-2; i < 2*n; i++ {
		d := net.Dialer{Timeout: 1500 * time.Millisecond}
		d.SetMultipathTCP(i >= n)
		c, err := d.Dial("tcp", argv[2+i%n])
		switch {
		case err == nil:
			_ = c.SetReadDeadline(time.Now().Add(1500 * time.Millisecond))
			b := make([]byte, 64)
			n, _ := c.Read(b)
			_ = c.Close()
			fmt.Printf("connected %s\n", b[:n])
		case errors.Is(err, unix.ENETUNREACH):
			fmt.Println("refused") // no route at all
		case os.IsTimeout(err):
			fmt.Println("timeout")
		default:
			fmt.Println("refused")
		}
	}
	os.Exit(0)
}

// verify starts processes as an agent would run: one in a slot must end up at
// that slot wherever it connects, one outside every slot must reach nothing.
func (g *Guard) verify() error {
	ln, err := listenTCP(net.JoinHostPort("127.0.0.1", fmt.Sprint(lastSlot)))
	if err != nil {
		return err
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			dst, err := originalDst(c)
			if err != nil {
				dst = netip.AddrPort{}
			}
			_, _ = fmt.Fprint(c, dst)
			_ = c.Close()
		}
	}()
	proxy := g.cfg.ProxyAddr.String()
	// TEST-NET-1 belongs to nobody. Where there is a route at all, a packet to
	// it leaves the container unless a rule stops it.
	const elsewhere = "192.0.2.1:9"
	in, err := g.probe(lastSlot, proxy, elsewhere)
	if err != nil {
		return err
	}
	if in[0] != "connected "+proxy {
		return fmt.Errorf("a connection of an agent process was not redirected (%s)", in[0])
	}
	for i, r := range in[1:] {
		if r != "connected "+[]string{elsewhere, proxy, elsewhere}[i] && r != "refused" {
			return fmt.Errorf("a connection of an agent process to another host was not redirected (%s)", r)
		}
	}
	out, err := g.probe(int(g.cfg.GID), proxy, elsewhere)
	if err != nil {
		return err
	}
	for _, r := range out {
		if r != "refused" {
			return fmt.Errorf("a process outside every hunt was not stopped (%s)", r)
		}
	}
	return nil
}

// probe returns what happened to each address with plain TCP, then to each with
// Multipath TCP.
func (g *Guard) probe(gid int, addrs ...string) ([]string, error) {
	self, err := os.Executable()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	c := exec.CommandContext(ctx, self, append([]string{probeArg}, addrs...)...)
	c.Dir, c.Env = "/", []string{}
	uid := g.cfg.UID
	if gid != int(g.cfg.GID) {
		uid = lastUID
	}
	c.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uid, Gid: uint32(gid), Groups: []uint32{g.cfg.GID}}}
	out, err := c.Output()
	if err != nil {
		return nil, fmt.Errorf("the self-test process did not run: %w", err)
	}
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	if len(lines) != 2*len(addrs) {
		return nil, fmt.Errorf("the self-test process answered %q", clip(string(out), 200))
	}
	return lines, nil
}

// originalDst is where the client of a redirected connection wanted to go.
func originalDst(c net.Conn) (netip.AddrPort, error) {
	tc, ok := c.(*net.TCPConn)
	if !ok {
		return netip.AddrPort{}, errors.New("not a TCP connection")
	}
	raw, err := tc.SyscallConn()
	if err != nil {
		return netip.AddrPort{}, err
	}
	local, _ := netip.ParseAddrPort(c.LocalAddr().String())
	var dst netip.AddrPort
	var serr error
	err = raw.Control(func(fd uintptr) {
		if local.Addr().Unmap().Is4() {
			// struct sockaddr_in in the 16 bytes of an ipv6_mreq.
			m, err := unix.GetsockoptIPv6Mreq(int(fd), unix.IPPROTO_IP, unix.SO_ORIGINAL_DST)
			if err != nil {
				serr = err
				return
			}
			b := m.Multiaddr
			dst = netip.AddrPortFrom(netip.AddrFrom4([4]byte(b[4:8])), uint16(b[2])<<8|uint16(b[3]))
			return
		}
		m, err := unix.GetsockoptIPv6MTUInfo(int(fd), unix.IPPROTO_IPV6, unix.SO_ORIGINAL_DST)
		if err != nil {
			serr = err
			return
		}
		var port [2]byte // the kernel fills it in network byte order
		binary.NativeEndian.PutUint16(port[:], m.Addr.Port)
		dst = netip.AddrPortFrom(netip.AddrFrom16(m.Addr.Addr), binary.BigEndian.Uint16(port[:]))
	})
	return dst, errors.Join(err, serr)
}
