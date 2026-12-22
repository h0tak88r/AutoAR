// Package scopeguard keeps every process an agent starts inside the scope of its
// hunt, whatever program it runs and however it connects.
//
// Each hunt (and each chat) has a user id of its own (Owner.UID) and gets a group
// id, its slot, that a process cannot change. Firewall rules in the container's
// own network namespace (firewall_linux.go) send every TCP connection and DNS
// query of these users to the slot's port in this process and
// reject everything else, so there is no way around this package: not with
// --noproxy, a raw socket, an IP address, IPv6 or a process that outlives its
// hunt. The slot decides by the hunt's scope as it is at that moment. An allowed
// HTTP or TLS connection goes on through the recording proxy, which checks and
// paces every request in it; other protocols are connected directly.
package scopeguard

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"sync"
	"time"

	"github.com/Autumn-27/artex/sandbox"
	"github.com/Autumn-27/artex/traffic"
)

// Slots are both the group ids of agent processes and the loopback ports their
// connections arrive on. They lie below the kernel's range for outgoing ports.
// A slot is never given to a second hunt while the engine runs.
const (
	firstSlot = 20000
	lastSlot  = 28191
)

// Owner is the hunt or the chat an agent process works for. Its browsers, which
// the engine starts, have a slot of their own (parts.go).
type Owner struct {
	TaskID         int64
	ConversationID int64
	Browser        bool
}

// The user ids of agent processes. Unlike a slot, the one of a hunt or a chat
// stays the same for good, so its files remain its own after a restart, and no
// other hunt can open them or signal its processes.
const (
	firstUID = 1 << 28
	lastUID  = 1<<29 - 1
)

// UID is the user id of the processes of o; ok is false when there is none.
func (o Owner) UID() (uid uint32, ok bool) {
	id, kind := o.TaskID, int64(0)
	if o.ConversationID > 0 {
		id, kind = o.ConversationID, 2
	}
	if o.Browser {
		kind++
	}
	if !o.valid() || id > (lastUID-firstUID)/4 {
		return 0, false
	}
	return uint32(firstUID + 4*id + kind), true
}

// IsOwnerUID reports whether uid belongs to a hunt or a chat.
func IsOwnerUID(uid int) bool { return uid >= firstUID && uid <= lastUID }

func (o Owner) valid() bool { return (o.TaskID > 0) != (o.ConversationID > 0) }

// ID names the owner in the audit log: the task id, or conv-<id>.
func (o Owner) ID() string {
	if o.ConversationID > 0 {
		return "conv-" + strconv.FormatInt(o.ConversationID, 10)
	}
	return strconv.FormatInt(o.TaskID, 10)
}

// Recorder is the recording proxy (traffic.Traffic).
type Recorder interface {
	PinTask(ctx context.Context, local net.Addr, taskID, auth string, dial traffic.PinDial, gate traffic.RequestGate) (release func(), err error)
	PinParts(ctx context.Context, local net.Addr, dial traffic.PinDial, gate traffic.PartGate) (release func(), err error)
	CheckRequest(taskID, method string, u *url.URL, h http.Header, body []byte) string
}

// Refusal is one destination an agent process was not let through to.
type Refusal struct {
	Time   time.Time
	Host   string
	Port   int
	Reason string
	// Background is a request a page made by itself, not one the agent opened.
	Background bool
	// Unchecked says that the hunt is paused or over, or that its scope could not be
	// read: the host may well be in scope.
	Unchecked bool
	// Unreached is no refusal: the host is in scope and gave no answer. No connection to
	// it came about, or it took one and stayed silent.
	Unreached bool
}

// Hooks connect the guard to the engine. All are set before the first slot.
type Hooks struct {
	// Policy is the owner's scope now. An error refuses everything.
	Policy func(Owner) (*sandbox.EgressPolicy, error)
	// Recorder is nil while traffic capture is off.
	Recorder func() Recorder
	// Dial opens addr, which was checked, the way traffic leaves this host.
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)
	// Pace waits for the next turn to send to host. An error means: do not send.
	Pace func(ctx context.Context, host string) error
	// Hunt is the hunt the owner's requests are recorded for, 0 for none. For a
	// retest it is the one that found the bug: what that hunt made may be deleted.
	Hunt func(Owner) int64
	// Part may add headers to a request for a part of a page that is let through.
	Part func(*http.Request)
	// AuditPath is the owner's audit log file, "" for none.
	AuditPath func(Owner) string
	// Refused is called once per owner and host, and once more when a host refused
	// in the background only is then opened. Not called for one that is Unchecked.
	Refused func(Owner, Refusal)
}

// Config is what the guard needs before the engine is up.
type Config struct {
	UID       uint32         // the uid of agent processes without a hunt or chat
	GID       uint32         // their group outside a slot; it reaches nothing
	ProxyAddr netip.AddrPort // the recording proxy, named in the agents' proxy variables
	Ports     []uint16       // other ports of the engine that agents may not reach
	Resolver  string         // host:port of the DNS server allowed names are asked at
}

// Guard hands out slots and serves them.
type Guard struct {
	cfg Config

	mu    sync.Mutex
	hooks Hooks
	slots map[Owner]*slot
	next  int
}

// Start installs the firewall rules and checks with real processes that they
// hold. The error says in plain words what is missing.
func Start(cfg Config) (*Guard, error) {
	if cfg.UID == 0 || cfg.GID == 0 {
		return nil, errors.New("agent processes do not run as a user of their own")
	}
	if cfg.Resolver == "" {
		cfg.Resolver = systemResolver()
	}
	if err := installFirewall(cfg); err != nil {
		return nil, err
	}
	if err := killLeftovers(cfg.UID); err != nil {
		return nil, err
	}
	g := &Guard{cfg: cfg, slots: map[Owner]*slot{}, next: firstSlot}
	if err := g.verify(); err != nil {
		return nil, fmt.Errorf("the firewall rules do not hold: %w", err)
	}
	return g, nil
}

// ProxyAddr is where the proxy variables of agent processes point.
func (g *Guard) ProxyAddr() netip.AddrPort { return g.cfg.ProxyAddr }

// SetHooks connects the guard to the engine.
func (g *Guard) SetHooks(h Hooks) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.hooks = h
}

// GID is the group id for the processes of o. On an error the caller must start
// none, or start them with the plain executor group, which reaches nothing.
func (g *Guard) GID(o Owner) (uint32, error) {
	if _, ok := o.UID(); !ok {
		return 0, errors.New("no hunt or chat to work for")
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if s := g.slots[o]; s != nil {
		return uint32(s.port), nil
	}
	if g.hooks.Policy == nil {
		return 0, errors.New("the scope guard is not ready")
	}
	for g.next <= lastSlot {
		port := g.next
		g.next++
		s, err := g.listen(o, port)
		if err != nil {
			// The port is taken, most likely by a server an agent started.
			log.Printf("[scope] port %d is not free, trying the next one: %v", port, err)
			continue
		}
		for other, t := range g.slots {
			if other.ID() == o.ID() { // the browser of a hunt has a slot of its own
				if err := linkSlots(port, t.port); err != nil {
					log.Printf("[scope] %s: its slots cannot reach each other's servers: %v", o.ID(), err)
				}
			}
		}
		g.slots[o] = s
		return uint32(port), nil
	}
	return 0, errors.New("no free slot is left; restart the hunt engine")
}

// Refusals are the hosts refused to o since t, one entry per host and port.
func (g *Guard) Refusals(o Owner, t time.Time) []Refusal {
	g.mu.Lock()
	s := g.slots[o]
	g.mu.Unlock()
	if s == nil {
		return nil
	}
	return s.refusalsSince(t)
}

// Never are the addresses no scope opens: loopback, link-local with the cloud
// metadata services, and the given ones of the engine's own surroundings.
func Never(own ...netip.Addr) []netip.Prefix {
	out := []netip.Prefix{
		netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("169.254.0.0/16"),
		netip.MustParsePrefix("::/127"), netip.MustParsePrefix("fe80::/10"), netip.MustParsePrefix("fd00:ec2::254/128"),
		netip.MustParsePrefix("100.100.100.200/32"), netip.MustParsePrefix("168.63.129.16/32"),
	}
	for _, a := range own {
		if a = a.Unmap().WithZone(""); a.IsValid() {
			out = append(out, netip.PrefixFrom(a, a.BitLen()))
		}
	}
	return out
}
