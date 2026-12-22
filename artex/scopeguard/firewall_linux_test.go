package scopeguard

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"
)

const (
	serveArg = "__artex-test-serve"
	askArg   = "__artex-test-ask"
)

func TestMain(m *testing.M) {
	RunProbeIfRequested(os.Args)
	if len(os.Args) == 3 && os.Args[1] == serveArg {
		ln, err := net.Listen("tcp", os.Args[2])
		fmt.Println(err)
		for err == nil {
			var c net.Conn
			if c, err = ln.Accept(); err == nil {
				_, _ = io.WriteString(c, "hi")
				_ = c.Close()
			}
		}
		os.Exit(0)
	}
	if len(os.Args) == 4 && os.Args[1] == askArg {
		fmt.Println(ask(os.Args[2], os.Args[3]))
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// ask sends one packet from the address src and returns what came back.
func ask(src, dst string) string {
	from, to := net.UDPAddrFromAddrPort(netip.MustParseAddrPort(src)), net.UDPAddrFromAddrPort(netip.MustParseAddrPort(dst))
	c, err := net.DialUDP("udp", from, to)
	if err != nil {
		return err.Error()
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(time.Second))
	b := make([]byte, 64)
	if _, err = c.Write([]byte("?")); err != nil {
		return "refused"
	}
	n, err := c.Read(b)
	if err != nil {
		return "refused"
	}
	return string(b[:n])
}

// A lookup of the engine goes to the real DNS server and one of a hunt to the
// guard's, also when one gets the source port the other had a moment ago.
func TestLookupsOfAHuntAndOfTheEngineStayApart(t *testing.T) {
	if _, err := exec.LookPath("nft"); err != nil || os.Getuid() != 0 {
		t.Skip("needs root and nft")
	}
	cfg := Config{UID: 10001, GID: 10001, ProxyAddr: netip.MustParseAddrPort("127.0.0.1:8788")}
	if err := installFirewall(cfg); err != nil {
		t.Skip(err)
	}
	const dns = "127.0.0.9:53"
	for addr, answer := range map[string]string{dns: "real", fmt.Sprintf("127.0.0.1:%d", firstSlot): "guard"} {
		srv, err := net.ListenPacket("udp", addr)
		if err != nil {
			t.Fatal(err)
		}
		defer srv.Close()
		go func() {
			b := make([]byte, 64)
			for {
				_, from, err := srv.ReadFrom(b)
				if err != nil {
					return
				}
				_, _ = srv.WriteTo([]byte(answer), from)
			}
		}()
	}
	self, _ := os.Executable()
	hunt := func(src string) string {
		t.Helper()
		c := exec.Command(self, askArg, src, dns)
		c.Dir = "/"
		c.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: lastUID, Gid: firstSlot, Groups: []uint32{10001}}}
		out, err := c.Output()
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(string(out))
	}
	for i, order := range []string{"hunt first", "engine first"} {
		src := fmt.Sprintf("127.0.0.1:%d", 31001+i)
		for turn := range 4 {
			if (turn+i)%2 == 0 {
				if r := hunt(src); r != "guard" {
					t.Errorf("%s, turn %d: the hunt's lookup got %q", order, turn, r)
				}
			} else if r := ask(src, dns); r != "real" {
				t.Errorf("%s, turn %d: the engine's lookup got %q", order, turn, r)
			}
		}
	}
	// Without zones the same rules still load, for a kernel that has none.
	if first, err := loadRules("nft", ruleset(cfg, false)); err != nil {
		t.Errorf("the rules without zones: %s", first)
	}
}

// A server that a command of one hunt starts on loopback answers that hunt and
// the engine, no other hunt: it could pass connections on into its own scope.
func TestLoopbackStaysInsideASlot(t *testing.T) {
	if _, err := exec.LookPath("nft"); err != nil || os.Getuid() != 0 {
		t.Skip("needs root and nft")
	}
	cfg := Config{UID: 10001, GID: 10001, ProxyAddr: netip.MustParseAddrPort("127.0.0.1:8788")}
	if err := installFirewall(cfg); err != nil {
		t.Skip(err)
	}
	g := &Guard{cfg: cfg}
	if err := g.verify(); err != nil {
		t.Errorf("the self-test at start: %v", err)
	}
	const a, b = firstSlot, firstSlot + 1
	for _, addr := range []string{"127.0.0.1:7001", "[::1]:7002"} {
		self, _ := os.Executable()
		srv := exec.Command(self, serveArg, addr)
		srv.Dir = "/"
		srv.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 10001, Gid: a, Groups: []uint32{10001}}}
		out, err := srv.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := srv.Start(); err != nil {
			t.Fatal(err)
		}
		defer func() { _ = srv.Process.Kill(); _ = srv.Wait() }()
		if line, _ := bufio.NewReader(out).ReadString('\n'); line != "<nil>\n" {
			t.Fatalf("listen on %s: %s", addr, line)
		}
		from := func(gid int) string {
			t.Helper()
			r, err := g.probe(gid, addr)
			if err != nil {
				t.Fatal(err)
			}
			return strings.TrimSpace(r[0])
		}
		if r := from(a); r != "connected hi" {
			t.Errorf("%s from the same slot: %s", addr, r)
		}
		if r := from(b); r != "refused" {
			t.Errorf("%s from another slot: %s", addr, r)
		}
		if c, err := net.DialTimeout("tcp", addr, time.Second); err != nil {
			t.Errorf("%s from the engine: %v", addr, err)
		} else {
			c.Close()
		}
		if r := from(a); r != "connected hi" {
			t.Errorf("%s from the same slot, after the refusal: %s", addr, r)
		}
	}
	// What is no agent's keeps its connections, whatever protocol it asks for.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	for _, multipath := range []bool{false, true} {
		d := net.Dialer{Timeout: time.Second}
		d.SetMultipathTCP(multipath)
		c, err := d.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Errorf("the engine to itself, multipath %v: %v", multipath, err)
			continue
		}
		c.Close()
	}
	if err := linkSlots(a, b); err != nil {
		t.Fatal(err)
	}
	time.Sleep(3 * time.Second) // the refusal is forgotten
	if r, err := g.probe(b, "127.0.0.1:7001"); err != nil || r[0] != "connected hi" {
		t.Errorf("from a linked slot: %v, %v", r, err)
	}
}
