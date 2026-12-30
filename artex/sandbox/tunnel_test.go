package sandbox

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

var loopback = netip.MustParseAddr("127.0.0.1")

// throughTunnels gives pol the tunnels of a worker at 127.0.0.1 and fails the test
// on any connection that pol opens to a target itself. It returns the file with the
// list.
func throughTunnels(t *testing.T, pol *EgressPolicy, list ...Tunnel) string {
	t.Helper()
	raw, err := json.Marshal(tunnelList{Worker: loopback, Tunnels: list})
	if err != nil {
		t.Fatal(err)
	}
	pol.TunnelsPath = filepath.Join(t.TempDir(), TunnelsFile)
	if err := os.WriteFile(pol.TunnelsPath, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	pol.Dialer = func(_ context.Context, _, addr string) (net.Conn, error) {
		t.Errorf("direct connection to %s", addr)
		return nil, errors.New("direct connection")
	}
	return pol.TunnelsPath
}

// decisions returns the protocol and the decision of each audit entry, in order.
func decisions(t *testing.T, logFile string) []string {
	t.Helper()
	var out []string
	for _, e := range auditEntries(t, logFile) {
		out = append(out, e.Protocol+" "+e.Decision)
	}
	return out
}

func TestValidateTunnels(t *testing.T) {
	ranges := func(n int) []string {
		var out []string
		for i := range n {
			out = append(out, fmt.Sprintf("10.%d.0.0/16", i))
		}
		return out
	}
	socks := func(cidrs ...string) []Tunnel { return []Tunnel{{Type: "socks5", Port: 1080, CIDRs: cidrs}} }
	forward := func(to string) []Tunnel { return []Tunnel{{Type: "forward", Port: 8443, To: to}} }
	for _, c := range []struct{ in, want []Tunnel }{
		{nil, []Tunnel{}},
		{[]Tunnel{{Type: "http", Port: 1, CIDRs: []string{"10.0.0.0/8"}}, {Type: "socks5", Port: 65535, CIDRs: []string{"10.0.0.0/8"}}},
			[]Tunnel{{Type: "http", Port: 1, CIDRs: []string{"10.0.0.0/8"}}, {Type: "socks5", Port: 65535, CIDRs: []string{"10.0.0.0/8"}}}},
		// Host bits go, an IPv4-mapped range is the IPv4 range, a repeated one is
		// dropped, and the others keep their order.
		{socks(" 10.20.3.4/16", "2001:DB8::1/32", "10.20.0.0/16", "::ffff:10.30.0.9/112", "::ffff:10.0.0.7", "10.0.0.7"),
			socks("10.20.0.0/16", "2001:db8::/32", "10.30.0.0/16", "10.0.0.7")},
		{socks(ranges(MaxTunnelCIDRs)...), socks(ranges(MaxTunnelCIDRs)...)},
		{forward(" 10.20.0.5:443 "), forward("10.20.0.5:443")},
		{forward("[::ffff:10.20.0.5]:443"), forward("10.20.0.5:443")},
		{forward("[2001:DB8::5]:22"), forward("[2001:db8::5]:22")},
	} {
		got, err := ValidateTunnels(c.in)
		if err != nil || fmt.Sprint(got) != fmt.Sprint(c.want) {
			t.Errorf("%+v: %+v, %v, want %+v", c.in, got, err, c.want)
		}
		// The proxy checks again what the runner wrote.
		if again, err := ValidateTunnels(got); err != nil || fmt.Sprint(again) != fmt.Sprint(got) {
			t.Errorf("a second time: %+v, %v, want %+v", again, err, got)
		}
	}

	many := func(n int) []Tunnel {
		var out []Tunnel
		for i := range n {
			out = append(out, Tunnel{Type: "socks5", Port: 1080 + i, CIDRs: []string{"10.0.0.0/8"}})
		}
		return out
	}
	if got, err := ValidateTunnels(many(MaxTunnels)); err != nil || len(got) != MaxTunnels {
		t.Errorf("%d tunnels: %d, %v", MaxTunnels, len(got), err)
	}
	for name, bad := range map[string][]Tunnel{
		"too many tunnels":     many(MaxTunnels + 1),
		"no type":              {{Port: 1080, CIDRs: []string{"10.0.0.0/8"}}},
		"unknown type":         {{Type: "https", Port: 1080, CIDRs: []string{"10.0.0.0/8"}}},
		"type in capitals":     {{Type: "SOCKS5", Port: 1080, CIDRs: []string{"10.0.0.0/8"}}},
		"port 0":               {{Type: "socks5", CIDRs: []string{"10.0.0.0/8"}}},
		"negative port":        {{Type: "socks5", Port: -1, CIDRs: []string{"10.0.0.0/8"}}},
		"port 65536":           {{Type: "socks5", Port: 65536, CIDRs: []string{"10.0.0.0/8"}}},
		"two on one port":      {{Type: "socks5", Port: 1080, CIDRs: []string{"10.0.0.0/8"}}, {Type: "forward", Port: 1080, To: "10.0.0.5:22"}},
		"no range":             socks(),
		"too many ranges":      socks(ranges(MaxTunnelCIDRs + 1)...),
		"a name":               socks("host.example"),
		"an empty range":       socks(""),
		"a zone":               socks("fe80::1%eth0"),
		"a range with a port":  socks("10.0.0.0/8:443"),
		"an IP with a port":    socks("10.0.0.7:443"),
		"an IPv6 with a port":  socks("[2001:db8::1]:443"),
		"a bad prefix length":  socks("10.0.0.0/33"),
		"one bad range of two": socks("10.0.0.0/8", "10.0.0"),
		"socks5 with to":       {{Type: "socks5", Port: 1080, CIDRs: []string{"10.0.0.0/8"}, To: "10.0.0.5:22"}},
		"http without range":   {{Type: "http", Port: 1080}},
		"forward without to":   forward(""),
		"forward to a name":    forward("host.example:443"),
		"forward without port": forward("10.20.0.5"),
		"forward to port 0":    forward("10.20.0.5:0"),
		"forward to a zone":    forward("[fe80::1%eth0]:443"),
		"forward with ranges":  {{Type: "forward", Port: 8443, To: "10.0.0.5:22", CIDRs: []string{"10.0.0.0/8"}}},
	} {
		if got, err := ValidateTunnels(bad); !errors.Is(err, ErrBadRequest) || got != nil {
			t.Errorf("%s: %+v, %v, want ErrBadRequest", name, got, err)
		}
	}
}

// The runner answers a bad list with 400 before it touches Docker or a file, and
// hands a good one on in canonical form.
func TestExecRequestWithTunnels(t *testing.T) {
	root := t.TempDir()
	var calls atomic.Int32
	b := newFakeDockerBackendWithConfig(t, DockerConfig{WorkspaceRoot: root, AuditRoot: root}, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	rs, err := NewRunnerServer("tok-tunnels", "test", b)
	if err != nil {
		t.Fatal(err)
	}
	body := `{"argv":["true"],"timeout_ms":1000,"tunnels":[{"type":"socks5","port":1080,"cidrs":["10.0.0.0/8"]},{"type":"socks5","port":0,"cidrs":["10.0.0.0/8"]}]}`
	req := httptest.NewRequest(http.MethodPost, "/v1/tasks/n1/exec", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer tok-tunnels")
	rec := httptest.NewRecorder()
	rs.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "port of a tunnel") {
		t.Errorf("status %d %s, want 400 naming the port", rec.Code, rec.Body)
	}
	if files, _ := os.ReadDir(root); len(files) != 0 || calls.Load() != 0 {
		t.Errorf("%d files and %d Docker calls for a refused request", len(files), calls.Load())
	}

	good := ExecRequest{Argv: []string{"true"}, TimeoutMS: 1000, Tunnels: &[]Tunnel{{Type: "http", Port: 3128, CIDRs: []string{"10.20.3.4/16"}}}}
	if err := ValidateExecRequest(&good); err != nil || (*good.Tunnels)[0].CIDRs[0] != "10.20.0.0/16" {
		t.Errorf("%+v, %v, want the canonical range", good.Tunnels, err)
	}
	// An empty list removes the tunnels, no list leaves them: both have to
	// survive the way to the runner.
	for raw, want := range map[string]bool{`{"argv":["true"],"tunnels":[]}`: true, `{"argv":["true"]}`: false} {
		var r ExecRequest
		if err := json.Unmarshal([]byte(raw), &r); err != nil {
			t.Fatal(err)
		}
		r.TimeoutMS = 1000
		if err := ValidateExecRequest(&r); err != nil || (r.Tunnels != nil) != want {
			t.Errorf("%s: list %v, %v", raw, r.Tunnels, err)
		}
		if sent, _ := json.Marshal(r); strings.Contains(string(sent), `"tunnels":[]`) != want {
			t.Errorf("%s is sent as %s", raw, sent)
		}
	}
}

// The most exact entry takes an address, a forward only its own address and port,
// and of equal ones the first in the list.
func TestTunnelForAnAddress(t *testing.T) {
	list := []Tunnel{
		0: {Type: "socks5", CIDRs: []string{"10.0.0.0/8"}},
		1: {Type: "http", CIDRs: []string{"10.20.0.0/16"}},
		2: {Type: "socks5", CIDRs: []string{"10.20.0.0/16"}},
		3: {Type: "socks5", CIDRs: []string{"10.20.0.5"}},
		4: {Type: "forward", To: "10.20.0.5:443"},
		5: {Type: "http", CIDRs: []string{"2001:db8::/32"}},
		6: {Type: "socks5", CIDRs: []string{"172.16.0.0/12", "10.20.7.0/24", "10.0.0.0/7"}},
		7: {Type: "forward", To: "[2001:db8::5]:22"},
	}
	got := make(chan int, 1)
	for i := range list {
		list[i].Port = int(serveProxy(t, func(net.Conn) { got <- i }).Port())
	}
	pol, _ := captureTestPolicy(t)
	throughTunnels(t, pol, list...)
	for _, c := range []struct {
		addr string
		port int
		want int // -1: none
	}{
		{"10.1.1.1", 80, 0},
		{"10.20.1.1", 80, 1},
		{"10.20.0.5", 80, 3},
		{"10.20.0.5", 443, 4},
		{"10.20.7.9", 443, 6},
		{"11.1.1.1", 443, 6},
		{"172.31.255.255", 443, 6},
		{"2001:db8::1", 443, 5},
		{"2001:db8::5", 443, 5},
		{"2001:db8::5", 22, 7},
		{"192.0.2.1", 443, -1},
		{"2001:db9::1", 443, -1},
		{"::a14:5", 443, -1}, // the bits of 10.20.0.5 in another family
	} {
		addr := netip.MustParseAddr(c.addr)
		dial := pol.throughTunnel(addr, c.port)
		if (dial == nil) != (c.want < 0) {
			t.Errorf("%s:%d: tunnel %t, want %d", c.addr, c.port, dial != nil, c.want)
		}
		if dial == nil {
			continue
		}
		if conn, err := dial(context.Background(), "tcp", netip.AddrPortFrom(addr, uint16(c.port)).String()); err == nil {
			conn.Close() // a forward is open as soon as its listener accepts
		}
		if n := <-got; n != c.want {
			t.Errorf("%s:%d goes into tunnel %d, want %d", c.addr, c.port, n, c.want)
		}
	}
}

func TestRangesCover(t *testing.T) {
	for _, c := range []struct {
		ranges []string
		r      string
		want   bool
	}{
		{[]string{"10.20.0.0/16"}, "10.20.0.0/16", true},
		{[]string{"192.0.2.0/24", "10.20.0.0/16"}, "10.20.7.0/24", true},
		{[]string{"10.20.0.0/16"}, "10.20.0.5", true},
		{[]string{"10.20.0.5"}, "10.20.0.5/32", true},
		{[]string{"10.20.0.0/16"}, "::ffff:10.20.0.5", true},
		{[]string{"2001:db8::/32"}, "2001:db8:7::/48", true},
		{[]string{"10.20.0.0/16"}, "10.0.0.0/8", false},
		{[]string{"10.20.0.5"}, "10.20.0.0/16", false},
		{[]string{"10.20.0.0/16"}, "10.21.0.0/24", false},
		// Together they hold it, but no single one does.
		{[]string{"10.20.0.0/17", "10.20.128.0/17"}, "10.20.0.0/16", false},
		{[]string{"0.0.0.0/0"}, "2001:db8::1", false},
		{[]string{"::/0"}, "10.20.0.5", false},
		{nil, "10.20.0.5", false},
		{[]string{"10.20.0.0/16"}, "", false},
		{[]string{"10.20.0.0/16"}, "host.example", false},
		{[]string{"host.example", "10.20.0.0/33"}, "10.20.0.5", false},
		// A range for one port: a tunnel may lead there, a forward to another port not.
		{[]string{"10.20.0.0/16:443"}, "10.20.7.0/24", true},
		{[]string{"10.20.0.0/16:443"}, "10.20.0.5:443", true},
		{[]string{"10.20.0.0/16:443"}, "10.20.0.5:22", false},
		{[]string{"10.20.0.0/16:443", "10.20.0.5/32:22"}, "10.20.0.5:22", true},
		{[]string{"10.20.0.0/16"}, "10.20.0.5:22", true},
		{[]string{"10.20.0.5/32:443"}, "10.20.0.6:443", false},
		{[]string{"[2001:db8::]/32:8443"}, "[2001:db8::5]:8443", true},
		{[]string{"[2001:db8::]/32:8443"}, "[2001:db8::5]:443", false},
	} {
		if got := RangesCover(c.ranges, c.r); got != c.want {
			t.Errorf("RangesCover(%v, %q) = %t, want %t", c.ranges, c.r, got, c.want)
		}
	}
}

// Plain HTTP, CONNECT and SOCKS5 reach the target through a listener of each type,
// which is asked for the pinned address and not for the name. The log names each
// connection before it goes into the tunnel, and then its outcome.
func TestTunnelCarriesEveryConnection(t *testing.T) {
	for _, kind := range TunnelTypes {
		t.Run(kind, func(t *testing.T) {
			pol, logFile := captureTestPolicy(t)
			origin, seen := wireOrigin(t)
			_, port, _ := net.SplitHostPort(origin)
			var listener *operatorProxy
			var tunnel Tunnel
			if kind == TunnelForward {
				tunnel = Tunnel{Type: kind, To: origin, Port: int(serveProxy(t, func(c net.Conn) {
					if up, err := net.Dial("tcp", origin); err == nil {
						defer up.Close()
						relayBidirectional(c, c, up)
					}
				}).Port())}
			} else {
				listener = newOperatorProxy(t, kind, false)
				tunnel = Tunnel{Type: kind, Port: int(listener.addr.Port()), CIDRs: []string{"127.0.0.0/8"}}
			}
			throughTunnels(t, pol, tunnel)
			p := NewEgressProxy(pol)
			addr := serveWire(t, p)

			if code, body := wireStatus(t, addr, "GET http://allowed.example:"+port+"/a HTTP/1.1\r\nHost: v.example\r\n\r\n"); code != 200 || body != "ok" {
				t.Errorf("plain HTTP: %d %q", code, body)
			} else if got := <-seen; got != "GET /a host=v.example body=0" {
				t.Errorf("the target got %q", got)
			}
			conn, br, resp := connect(t, addr, "allowed.example:"+port)
			if resp.StatusCode != 200 {
				t.Fatalf("CONNECT: %s", resp.Status)
			}
			sconn, code := socksConnect(t, serveSOCKS(t, p), origin)
			if code != 0 {
				t.Fatalf("SOCKS5: reply %d", code)
			}
			for _, c := range []struct {
				net.Conn
				r io.Reader
			}{{conn, br}, {sconn, sconn}} {
				_, _ = io.WriteString(c, "GET /b HTTP/1.1\r\nHost: b.example\r\n\r\n")
				_ = c.Conn.(*net.TCPConn).CloseWrite()
				if got, err := io.ReadAll(c.r); err != nil || !strings.HasSuffix(string(got), "\r\n\r\nok") {
					t.Errorf("answer %q, %v", got, err)
				}
				if got := <-seen; got != "GET /b host=b.example body=0" {
					t.Errorf("the target got %q", got)
				}
			}

			if listener != nil {
				if n, got := listener.asked(); n != 3 || !slices.Equal(got, []string{origin, origin, origin}) {
					t.Errorf("the listener got %d connections for %v, want 3 for %s", n, got, origin)
				}
			}
			waitOpen(t, p, 0) // the outcome of a tunnel is logged when it ends
			for i, e := range auditEntries(t, logFile) {
				if e.ResolvedIP != "127.0.0.1" || fmt.Sprint(e.Port) != port || (e.Decision == EgressDecisionTunnel) != (e.Bytes == 0) {
					t.Errorf("audit entry %d: %+v", i, e)
				}
			}
			got := decisions(t, logFile)
			slices.Sort(got)
			if want := []string{"http allow", "http tunnel", "https-connect allow", "https-connect tunnel", "socks5 allow", "socks5 tunnel"}; !slices.Equal(got, want) {
				t.Errorf("audit %v, want %v", got, want)
			}
		})
	}
}

// A tunnel changes the way to an address and not whether it is allowed. Each target
// is refused as it is without the tunnel that leads there, and no listener hears of it.
func TestTunnelOpensNothingThatThePolicyRefuses(t *testing.T) {
	var contacts atomic.Int32
	port := func() int { return int(serveProxy(t, func(net.Conn) { contacts.Add(1) }).Port()) }
	refusal := func(tunnels bool, host string, targetPort int, protocol string) (string, []EgressLogEntry) {
		logFile := filepath.Join(t.TempDir(), "egress.jsonl")
		logger := NewEgressLogger("t", logFile, io.Discard)
		defer logger.Close()
		pol, err := NewEgressPolicy("t", []string{"allowed.example"}, []string{"10.20.0.0/16", "127.0.0.0/8", "169.254.0.0/16", "172.18.0.0/16", "100.64.0.0/10", "::/0"}, logger)
		if err != nil {
			t.Fatal(err)
		}
		// As cmd/artex-egress-proxy gets it: 172.18.0.0/16 is the network of the proxy.
		pol.Never = mustParsePrefixes(append(slices.Clone(neverCIDRs), "172.18.0.0/16"))
		if err := pol.SetDeny([]DenyRule{{Kind: "cidr", Pattern: "10.20.9.0/24"}, {Kind: "exact_domain", Pattern: "admin.allowed.example"}}); err != nil {
			t.Fatal(err)
		}
		pol.Resolver = func(_ context.Context, name string) ([]netip.Addr, error) {
			if addr, ok := map[string]string{"upstream.example": "10.20.0.77", "outside.allowed.example": "10.21.0.1", "meta.allowed.example": "169.254.169.254", "blocked.allowed.example": "10.20.9.1", "admin.allowed.example": "10.20.0.8"}[name]; ok {
				return []netip.Addr{netip.MustParseAddr(addr)}, nil
			}
			return nil, errors.New("nxdomain")
		}
		if err := pol.UseUpstreamProxy(context.Background(), "http://upstream.example:3128"); err != nil {
			t.Fatal(err)
		}
		pol.upstream.addr = netip.AddrPortFrom(loopback, uint16(port()))
		if tunnels {
			list := []Tunnel{{Type: "socks5", Port: port(), CIDRs: []string{"0.0.0.0/0", "::/0"}}}
			if addr, err := netip.ParseAddr(host); err == nil {
				list = append(list, Tunnel{Type: "forward", Port: port(), To: netip.AddrPortFrom(addr, uint16(targetPort)).String()},
					Tunnel{Type: "http", Port: port(), CIDRs: []string{addr.String()}})
			}
			throughTunnels(t, pol, list...)
		}
		conn, _, err := pol.DialPinned(context.Background(), host, targetPort, protocol)
		if err == nil {
			conn.Close()
			return "", nil
		}
		log := auditEntries(t, logFile)
		for i := range log {
			log[i].TS = ""
		}
		return err.Error(), log
	}
	for _, host := range []string{
		"10.21.0.1", "192.0.2.1", "other.example", "outside.allowed.example", // outside of the scope
		"10.20.9.7", "blocked.allowed.example", "admin.allowed.example", // block rules
		"127.0.0.1", "::1", "169.254.169.254", "fd00:ec2::254", "meta.allowed.example", "0.0.0.0", "fe80::1",
		"100.64.0.9", "::ffff:169.254.169.254", "64:ff9b::a9fe:a9fe",
		"172.18.0.3",              // a proxy, on its own network
		"10.20.0.77",              // the operator's proxy
		"nowhere.allowed.example", // no address at all
	} {
		for _, protocol := range []string{"http", "https-connect", "socks5"} {
			want, wantLog := refusal(false, host, 443, protocol)
			got, gotLog := refusal(true, host, 443, protocol)
			if want == "" || got != want {
				t.Errorf("%s %s: %q with a tunnel, %q without", protocol, host, got, want)
			}
			if len(wantLog) != 1 || !slices.Equal(gotLog, wantLog) {
				t.Errorf("%s %s: audit %+v with a tunnel, %+v without", protocol, host, gotLog, wantLog)
			}
		}
	}
	if n := contacts.Load(); n != 0 {
		t.Errorf("%d connections for refused targets", n)
	}
	// The same policy does send an allowed address into the tunnel.
	if got, _ := refusal(true, "10.20.0.5", 443, "http"); got != "" {
		t.Errorf("allowed address: %q", got)
	}
}

// The operator's ADB server is no target. It stays direct on the SOCKS5 path that
// filters its protocol, and closed everywhere else.
func TestTunnelLeavesTheADBEndpointDirect(t *testing.T) {
	pol, logFile := captureTestPolicy(t)
	var contacts atomic.Int32
	listener := serveProxy(t, func(net.Conn) { contacts.Add(1) })
	throughTunnels(t, pol, Tunnel{Type: "socks5", Port: int(listener.Port()), CIDRs: []string{"127.0.0.0/8"}})
	pol.ADBEndpoints, pol.ADBSerial = []netip.AddrPort{netip.MustParseAddrPort("127.0.0.1:5037")}, "emulator-5554"
	direct := 0
	pol.Dialer = func(context.Context, string, string) (net.Conn, error) {
		direct++
		return nil, errors.New("closed")
	}
	_, _, _ = pol.DialPinned(context.Background(), "127.0.0.1", 5037, "socks5")
	if _, _, resp := connect(t, serveWire(t, NewEgressProxy(pol)), "127.0.0.1:5037"); resp.StatusCode != http.StatusForbidden {
		t.Errorf("CONNECT to the ADB endpoint: %s", resp.Status)
	}
	if direct != 1 || contacts.Load() != 0 {
		t.Errorf("%d direct connections and %d into the tunnel, want 1 and 0", direct, contacts.Load())
	}
	if got, want := decisions(t, logFile), []string{"socks5 error", "https-connect deny_adb"}; !slices.Equal(got, want) {
		t.Errorf("audit %v, want %v", got, want)
	}
}

// A list that the proxy cannot read leads everywhere and opens nothing.
func TestUnreadableTunnelListRefusesConnections(t *testing.T) {
	const good = `{"worker":"127.0.0.1","tunnels":[{"type":"socks5","port":1080,"cidrs":["10.0.0.0/8"]}]}`
	file := func(content string) func(string) error {
		return func(path string) error { return os.WriteFile(path, []byte(content), 0o644) }
	}
	for name, write := range map[string]func(path string) error{
		"empty":              file(""),
		"cut off":            file(good[:len(good)-2]),
		"another type":       file(`[]`),
		"null":               file(`null`),
		"nothing":            file(`{}`),
		"no tunnel":          file(`{"worker":"127.0.0.1","tunnels":[]}`),
		"worker is no IP":    file(strings.Replace(good, "127.0.0.1", "worker", 1)),
		"unknown type":       file(strings.Replace(good, "socks5", "quic", 1)),
		"one bad range":      file(strings.Replace(good, "10.0.0.0/8", "10.0.0.0/33", 1)),
		"too large":          file(good + strings.Repeat(" ", maxTunnelsFileBytes)),
		"a directory":        func(path string) error { return os.Mkdir(path, 0o755) },
		"a link":             func(path string) error { _ = file(good)(path + ".x"); return os.Symlink(path+".x", path) },
		"a link to nowhere":  func(path string) error { return os.Symlink(path+".x", path) },
		"not below a folder": func(path string) error { return file("")(filepath.Dir(path)) },
	} {
		t.Run(name, func(t *testing.T) {
			pol, logFile := captureTestPolicy(t)
			throughTunnels(t, pol)
			pol.TunnelsPath = filepath.Join(t.TempDir(), "audit", TunnelsFile)
			if name != "not below a folder" {
				if err := os.Mkdir(filepath.Dir(pol.TunnelsPath), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			if err := write(pol.TunnelsPath); err != nil {
				t.Fatal(err)
			}
			p := NewEgressProxy(pol)
			addr := serveWire(t, p)
			// None of the lists names 127.0.0.1.
			for _, request := range []string{
				"GET http://allowed.example/ HTTP/1.1\r\nHost: allowed.example\r\n\r\n",
				"CONNECT allowed.example:443 HTTP/1.1\r\nHost: allowed.example:443\r\n\r\n",
			} {
				if code, body := wireStatus(t, addr, request); code != http.StatusBadGateway || !strings.Contains(body, "the list of tunnels cannot be read") {
					t.Errorf("%.20q: %d %q", request, code, body)
				}
			}
			if _, code := socksConnect(t, serveSOCKS(t, p), "127.0.0.1:80"); code != 1 {
				t.Errorf("SOCKS5: reply %d, want 1", code)
			}
			want := []string{"http tunnel", "http tunnel_error", "https-connect tunnel", "https-connect tunnel_error", "socks5 tunnel", "socks5 tunnel_error"}
			if got := decisions(t, logFile); !slices.Equal(got, want) {
				t.Errorf("audit %v, want %v", got, want)
			}
		})
	}
}

// Without a worker the tunnels lead to the same addresses as before and open nothing,
// and every other address is reached directly.
func TestTunnelWithoutAWorker(t *testing.T) {
	for _, kind := range TunnelTypes {
		pol, logFile := captureTestPolicy(t)
		target := serveProxy(t, func(c net.Conn) { _, _ = io.Copy(c, c) })
		behind := serveProxy(t, func(net.Conn) { t.Errorf("%s: a direct connection to an address behind the tunnel", kind) })
		tunnel := Tunnel{Type: kind, Port: 1080, To: behind.String()}
		if kind != TunnelForward {
			tunnel.To, tunnel.CIDRs = "", []string{"127.0.0.2"}
			behind = netip.AddrPortFrom(netip.MustParseAddr("127.0.0.2"), behind.Port())
			pol.CIDRs = append(pol.CIDRs, netip.MustParsePrefix("127.0.0.2/32"))
		}
		throughTunnels(t, pol, tunnel)
		pol.Dialer = nil
		raw, err := json.Marshal(tunnelList{Tunnels: []Tunnel{tunnel}})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(pol.TunnelsPath, raw, 0o644); err != nil {
			t.Fatal(err)
		}
		addr := serveSOCKS(t, NewEgressProxy(pol))
		if _, code := socksConnect(t, addr, behind.String()); code != 1 {
			t.Errorf("%s: reply %d behind the tunnel, want 1", kind, code)
		}
		conn, code := socksConnect(t, addr, target.String())
		if code != 0 {
			t.Fatalf("%s: reply %d for another address", kind, code)
		}
		echoes(t, conn, conn)
		conn.Close()
		if got := decisions(t, logFile); !slices.Equal(got[:2], []string{"socks5 tunnel", "socks5 tunnel_error"}) || slices.Contains(got[2:], "socks5 tunnel") {
			t.Errorf("%s: audit %v", kind, got)
		}
		if _, _, err := pol.DialPinned(context.Background(), behind.Addr().String(), int(behind.Port()), "http"); err == nil || !strings.Contains(err.Error(), "no worker container runs") {
			t.Errorf("%s: %v", kind, err)
		}
	}
}

// The list counts for the next connection, without a restart of the proxy. With no
// file, or none that leads to the address, the connection is direct as before.
func TestTunnelListIsReadForEachConnection(t *testing.T) {
	pol, logFile := captureTestPolicy(t)
	path := throughTunnels(t, pol)
	pol.Dialer = nil
	target := serveProxy(t, func(c net.Conn) { _, _ = io.Copy(c, c) }).String()
	listener := newOperatorProxy(t, "socks5", false)
	addr := serveSOCKS(t, NewEgressProxy(pol))
	write := func(cidr string) {
		raw, _ := json.Marshal(tunnelList{Worker: loopback, Tunnels: []Tunnel{{Type: "socks5", Port: int(listener.addr.Port()), CIDRs: []string{cidr}}}})
		if err := writeCaptureFileIn(filepath.Dir(path), TunnelsFile, ".tunnels-*", raw); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	for _, step := range []struct {
		change func()
		want   int // connections of the listener so far
	}{
		{func() {}, 0},
		{func() { write("127.0.0.1") }, 1},
		{func() { write("10.0.0.0/8") }, 1},
		{func() { write("127.0.0.0/8") }, 2},
		{func() { _ = os.Remove(path) }, 2},
	} {
		step.change()
		conn, code := socksConnect(t, addr, target)
		if code != 0 {
			t.Fatalf("reply %d", code)
		}
		echoes(t, conn, conn)
		conn.Close()
		if n, _ := listener.asked(); n != step.want {
			t.Errorf("the listener got %d connections, want %d", n, step.want)
		}
	}
	hops := 0
	for _, e := range auditEntries(t, logFile) {
		if e.Decision == EgressDecisionTunnel {
			hops++
		}
	}
	if hops != 2 {
		t.Errorf("%d entries %s, want 2", hops, EgressDecisionTunnel)
	}
}

// Whatever a listener does, its failure is its own: not one of the target, not one
// of the operator's upstream proxy, and no reason to take another way.
func TestTunnelFailsClosed(t *testing.T) {
	scripted := func(answers ...string) func(net.Conn) {
		return func(c net.Conn) {
			for _, a := range answers {
				if _, err := c.Read(make([]byte, 4096)); err != nil {
					return
				}
				_, _ = io.WriteString(c, a)
			}
		}
	}
	hang := func(c net.Conn) { _, _ = io.Copy(io.Discard, c) }
	for _, c := range []struct {
		name, kind string
		handle     func(net.Conn)
		says       string
	}{
		{"nothing listens", "forward", nil, "the forward on port 1 of the worker cannot be reached"},
		{"nothing listens", "socks5", nil, "the socks5 listener on port 1 of the worker cannot be reached"},
		{"nothing listens", "http", nil, "the http listener on port 1 of the worker cannot be reached"},
		{"closes at once", "socks5", scripted(), ""}, // on the write or on the read
		{"closes at once", "http", scripted(), ""},
		{"closes after the greeting", "socks5", scripted("\x05\x00"), "closed the connection without an answer"},
		{"says nothing", "socks5", hang, "gave no answer in time"},
		{"says nothing", "http", hang, "gave no answer in time"},
		{"another protocol", "socks5", scripted("SSH-2.0-x\r\n"), "does not answer as a SOCKS5 proxy"},
		{"another protocol", "http", scripted("SSH-2.0-x\r\n"), "does not answer as an HTTP proxy"},
		{"asks for a login", "socks5", scripted("\x05\x02"), "asks for another authentication"},
		{"asks for a login", "http", scripted("HTTP/1.1 407 x\r\n\r\n"), "answered CONNECT with status 407"},
		{"general failure", "socks5", scripted("\x05\x00", "\x05\x01\x00\x01\x00\x00\x00\x00\x00\x00"), "answered with SOCKS5 reply 1"},
	} {
		t.Run(c.kind+" "+c.name, func(t *testing.T) {
			t.Parallel()
			pol, logFile := captureTestPolicy(t)
			upstream := newOperatorProxy(t, "http", true)
			throughUpstream(t, pol, "http", upstream.addr, true)
			tunnel := Tunnel{Type: c.kind, Port: 1}
			if c.handle != nil {
				tunnel.Port = int(serveProxy(t, c.handle).Port())
			}
			if c.kind == TunnelForward {
				tunnel.To = "127.0.0.1:443"
			} else {
				tunnel.CIDRs = []string{"127.0.0.1"}
			}
			throughTunnels(t, pol, tunnel)
			// The time of the caller counts as well as the 12 seconds of the hop.
			wait := 10 * time.Second
			if c.says == "gave no answer in time" {
				wait = 200 * time.Millisecond
			}
			ctx, cancel := context.WithTimeout(context.Background(), wait)
			defer cancel()
			start := time.Now()
			_, _, err := pol.DialPinned(ctx, "allowed.example", 443, "https-connect")
			if err == nil {
				t.Fatal("connected")
			}
			if took := time.Since(start); took > 5*time.Second {
				t.Errorf("failed after %v", took)
			}
			if msg := err.Error(); !errors.Is(err, errTunnel) || !strings.Contains(msg, c.says) || !strings.Contains(msg, "of the worker ") ||
				errors.Is(err, errUpstreamProxy) || strings.Contains(msg, EnvEgressUpstreamProxy) || strings.Contains(msg, "upstream proxy") {
				t.Errorf("error %q, want the listener and %q, and nothing of the upstream proxy", err, c.says)
			}
			// Not 5: nmap would report the port of the target as closed.
			if code, reply := egressErrorStatus(err), socksReplyCode(err); code != http.StatusBadGateway || reply != 1 {
				t.Errorf("status %d and SOCKS5 reply %d, want 502 and 1", code, reply)
			}
			if got, want := decisions(t, logFile), []string{"https-connect tunnel", "https-connect tunnel_error"}; !slices.Equal(got, want) {
				t.Errorf("audit %v, want %v", got, want)
			}
			if n, _ := upstream.asked(); n != 0 {
				t.Errorf("the operator's proxy got %d connections", n)
			}
		})
	}
}

// A SOCKS5 reply that speaks of the target reads as it does without a tunnel, so
// that a port scan still tells a closed port from an unreachable host.
func TestTunnelKeepsTheAnswerOfTheTarget(t *testing.T) {
	for _, reply := range []byte{3, 4, 5, 6} {
		pol, logFile := captureTestPolicy(t)
		listener := serveProxy(t, func(c net.Conn) {
			b := make([]byte, 64)
			_, _ = c.Read(b)
			_, _ = c.Write([]byte{5, 0})
			_, _ = c.Read(b)
			_, _ = c.Write([]byte{5, reply, 0, 1, 0, 0, 0, 0, 0, 0})
		})
		throughTunnels(t, pol, Tunnel{Type: "socks5", Port: int(listener.Port()), CIDRs: []string{"127.0.0.1"}})
		if _, code := socksConnect(t, serveSOCKS(t, NewEgressProxy(pol)), "127.0.0.1:81"); code != reply {
			t.Errorf("reply %d reaches the client as %d", reply, code)
		}
		if got, want := decisions(t, logFile), []string{"socks5 tunnel", "socks5 error"}; !slices.Equal(got, want) {
			t.Errorf("reply %d: audit %v, want %v", reply, got, want)
		}
	}
}

// The addresses behind a tunnel do not reach the operator's upstream proxy, and all
// others still go only there. A reloaded policy keeps both.
func TestTunnelComesBeforeTheUpstreamProxy(t *testing.T) {
	pol, logFile := captureTestPolicy(t)
	upstream := newOperatorProxy(t, "http", true)
	fresh := *pol
	throughUpstream(t, pol, "http", upstream.addr, true)
	echo := func(c net.Conn) { _, _ = io.Copy(c, c) }
	behind, other := serveProxy(t, echo).String(), serveProxy(t, echo).String()
	var contacts atomic.Int32
	forward := serveProxy(t, func(c net.Conn) {
		contacts.Add(1)
		if up, err := net.Dial("tcp", behind); err == nil {
			defer up.Close()
			relayBidirectional(c, c, up)
		}
	})
	throughTunnels(t, pol, Tunnel{Type: "forward", Port: int(forward.Port()), To: behind})
	pol.Reload = func(context.Context) (*EgressPolicy, error) { return &fresh, nil }
	addr := serveSOCKS(t, NewEgressProxy(pol))
	for _, target := range []string{behind, other} {
		conn, code := socksConnect(t, addr, target)
		if code != 0 {
			t.Fatalf("%s: reply %d", target, code)
		}
		echoes(t, conn, conn)
	}
	if n := contacts.Load(); n != 1 {
		t.Errorf("%d connections into the tunnel, want 1", n)
	}
	if _, got := upstream.asked(); !slices.Equal(got, []string{other}) {
		t.Errorf("through the upstream proxy: %v, want %s", got, other)
	}
	if got, want := decisions(t, logFile), []string{"socks5 tunnel", "socks5 upstream_proxy"}; !slices.Equal(got, want) {
		t.Errorf("audit %v, want %v", got, want)
	}
}

// Recorded traffic goes through the recording proxy first and then into the tunnel,
// from the direct leg only.
func TestTunnelCarriesRecordedTraffic(t *testing.T) {
	pol, logFile := captureTestPolicy(t)
	listener := newOperatorProxy(t, "socks5", false)
	throughTunnels(t, pol, Tunnel{Type: "socks5", Port: int(listener.addr.Port()), CIDRs: []string{"127.0.0.0/8"}})
	answer := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "target") })
	plain, secure := httptest.NewServer(answer), httptest.NewTLSServer(answer)
	defer plain.Close()
	defer secure.Close()
	client, rec, _ := captureChain(t, pol)
	var want []string
	for _, srv := range []*httptest.Server{plain, secure} {
		u, _ := url.Parse(srv.URL)
		want = append(want, u.Host)
		resp, err := client.Get(u.Scheme + "://allowed.example:" + u.Port() + "/")
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != 200 || string(body) != "target" {
			t.Errorf("%s recorded: %s %q", u.Scheme, resp.Status, body)
		}
	}
	if got, _ := rec.requests(); len(got) != 2 {
		t.Errorf("the recording proxy saw %v", got)
	}
	slices.Sort(want)
	if n, got := listener.asked(); n != 2 || !slices.Equal(got, want) {
		t.Errorf("the listener got %d connections for %v, want %v", n, got, want)
	}
	var hops []string
	for _, d := range decisions(t, logFile) {
		if strings.HasSuffix(d, " "+EgressDecisionTunnel) {
			hops = append(hops, d)
		}
	}
	if want := []string{"capture-http tunnel", "capture-https-connect tunnel"}; !slices.Equal(hops, want) {
		t.Errorf("audit %v, want %v", hops, want)
	}
}

// The recording proxy would report a 502 as a failure of the target. For a tunnel
// that failed it gets the line that it knows as a failed hop.
func TestTunnelFailureIsMarkedForTheRecorder(t *testing.T) {
	pol, logFile := captureTestPolicy(t)
	throughTunnels(t, pol, Tunnel{Type: "socks5", Port: 1, CIDRs: []string{"127.0.0.0/8"}})
	leg := NewEgressProxy(pol)
	leg.FromRecorder, leg.LogPrefix, leg.CaptureDirectToken = true, "capture-", testCaptureToken
	addr := serveWire(t, leg)
	for _, request := range []string{
		"GET http://allowed.example/ HTTP/1.1\r\nHost: allowed.example\r\n",
		"CONNECT allowed.example:443 HTTP/1.1\r\nHost: allowed.example:443\r\n",
	} {
		c := dialWire(t, addr)
		_, _ = io.WriteString(c, request+"Proxy-Authorization: "+directLegAuth("", testCaptureToken)+"\r\n\r\n")
		if got, err := io.ReadAll(c); err != nil || string(got) != EnvEgressUpstreamProxy+"\r\n\r\n" {
			t.Errorf("%.20q: answer %q, %v", request, got, err)
		}
	}
	want := []string{"capture-http tunnel", "capture-http tunnel_error", "capture-https-connect tunnel", "capture-https-connect tunnel_error"}
	if got := decisions(t, logFile); !slices.Equal(got, want) {
		t.Errorf("audit %v, want %v", got, want)
	}
}

// The tools of the panel use the tunnels as the worker does. A scope for one port holds
// for the addresses behind a tunnel too: the listener does not hear of another one.
func TestPanelDialThroughATunnel(t *testing.T) {
	pol, logFile := captureTestPolicy(t)
	target := serveProxy(t, func(c net.Conn) { _, _ = io.Copy(c, c) })
	other := serveProxy(t, func(net.Conn) { t.Error("a connection to a port outside of the scope") })
	closed := serveProxy(t, func(net.Conn) {})
	scoped, err := NewEgressPolicy("cap-1", nil, []string{fmt.Sprintf("127.0.0.1/32:%d", target.Port()), "127.0.0.2/32"}, pol.Logger)
	if err != nil {
		t.Fatal(err)
	}
	listener := newOperatorProxy(t, "socks5", false)
	tunnel := Tunnel{Type: "socks5", Port: int(listener.addr.Port()), CIDRs: []string{"127.0.0.0/8"}}
	throughTunnels(t, scoped, tunnel)
	token, err := newPanelDialToken()
	if err != nil {
		t.Fatal(err)
	}
	proxy, err := NewPanelDialProxy(scoped, token)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(proxy)
	defer srv.Close()
	dial := func(addr, pinned string) (net.Conn, error) {
		return DialPanelProxyPinned(t.Context(), srv.Listener.Addr().String(), token, "rawhttp", addr, pinned)
	}

	for _, pinned := range []string{"", "127.0.0.1"} {
		conn, err := dial(target.String(), pinned)
		if err != nil {
			t.Fatal(err)
		}
		echoes(t, conn, conn)
		conn.Close()
	}
	if _, err := dial(other.String(), "127.0.0.1"); !errors.Is(err, ErrEgressDenied) || TunnelFailed(err) {
		t.Errorf("another port: %v, want ErrEgressDenied", err)
	}
	if n, targets := listener.asked(); n != 2 || !slices.Equal(targets, []string{target.String(), target.String()}) {
		t.Errorf("the listener got %d connections for %v", n, targets)
	}

	// The listener is there, and the target behind it is not: its own failure.
	refused := serveProxy(t, func(c net.Conn) {
		_, _ = io.ReadFull(c, make([]byte, 3))
		_, _ = io.WriteString(c, "\x05\x00")
		_, _ = io.ReadFull(c, make([]byte, 10))
		_, _ = io.WriteString(c, "\x05\x05\x00\x01\x00\x00\x00\x00\x00\x00")
	})
	tunnel.Port = int(refused.Port())
	path := throughTunnels(t, scoped, tunnel)
	if _, err := dial("127.0.0.2:443", ""); !errors.Is(err, ErrEgressUpstream) || TunnelFailed(err) {
		t.Errorf("target behind the tunnel refuses: %v, want a failure of the target", err)
	}
	// Neither a broken listener nor a missing worker is one. Asking again does not help.
	tunnel.Port = int(closed.Port())
	throughTunnels(t, scoped, tunnel)
	_, broken := dial("127.0.0.2:443", "")
	raw, _ := json.Marshal(tunnelList{Tunnels: []Tunnel{tunnel}})
	if err := os.WriteFile(path, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	scoped.TunnelsPath = path
	_, missing := dial("127.0.0.2:443", "")
	for name, err := range map[string]error{"listener": broken, "worker": missing} {
		if !TunnelFailed(err) || errors.Is(err, ErrEgressDenied) || errors.Is(err, ErrPanelDialUnavailable) || IsUnavailable(err) {
			t.Errorf("no %s: %v, want a failed tunnel", name, err)
		}
	}
	waitOpen(t, proxy, 0) // the entry of a connection comes at its end
	got := decisions(t, logFile)
	slices.Sort(got)
	want := []string{"panel-rawhttp allow", "panel-rawhttp allow", "panel-rawhttp " + EgressDecisionDenyPort, "panel-rawhttp error",
		"panel-rawhttp tunnel", "panel-rawhttp tunnel", "panel-rawhttp tunnel", "panel-rawhttp tunnel", "panel-rawhttp tunnel", "panel-rawhttp tunnel_error", "panel-rawhttp tunnel_error"}
	if !slices.Equal(got, want) {
		t.Errorf("audit %v, want %v", got, want)
	}
}

// fakeWorkerAddr answers the inspect of the worker of task n1 before the fake
// Docker API sees it.
type fakeWorkerAddr struct {
	next http.RoundTripper

	mu   sync.Mutex
	addr string         // "": the inspect fails
	hook func(call int) // runs before the answer
	call int
}

func (f *fakeWorkerAddr) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Method != http.MethodGet || r.URL.Path != "/containers/worker-n1/json" {
		return f.next.RoundTrip(r)
	}
	f.mu.Lock()
	addr, hook := f.addr, f.hook
	f.call++
	call := f.call
	f.mu.Unlock()
	if hook != nil {
		hook(call)
	}
	w := httptest.NewRecorder()
	if addr == "" {
		w.WriteHeader(http.StatusInternalServerError)
	}
	fmt.Fprintf(w, `{"NetworkSettings":{"Networks":{"artex-task-n1":{"IPAddress":%q},"other":{"IPAddress":"192.0.2.99"}}}}`, addr)
	return w.Result(), nil
}

func (f *fakeWorkerAddr) set(addr string, hook func(int)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.addr, f.hook, f.call = addr, hook, 0
}

func newTunnelBackend(t *testing.T) (*DockerBackend, *fakeWorkerAddr, string) {
	b, _ := newFakeProxyDocker(t)
	f := &fakeWorkerAddr{next: b.http.Transport, addr: "172.25.0.7"}
	b.http.Transport = f
	return b, f, filepath.Join(b.localAuditDir("n1"), TunnelsFile)
}

func socksTunnel(port int) Tunnel {
	return Tunnel{Type: "socks5", Port: port, CIDRs: []string{"10.20.0.0/16"}}
}

func routes(t *testing.T, path string) string {
	t.Helper()
	list, err := readTunnels(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(list.Tunnels) == 0 {
		return ""
	}
	out := list.Worker.String()
	for _, tun := range list.Tunnels {
		out += fmt.Sprintf(" %s:%d", tun.Type, tun.Port)
	}
	return out
}

// The list of an exec request is in the audit directory of the task when the request
// ends. A request without one keeps it and refreshes the address.
func TestExecWritesTheTunnelList(t *testing.T) {
	t.Setenv("KUBERNETES_SERVICE_HOST", "")
	b, f, path := newTunnelBackend(t)
	exec := func(list *[]Tunnel) (ExecResponse, error) {
		return b.Exec(context.Background(), "n1", ExecRequest{Argv: []string{"true"}, TimeoutMS: 1000, Tunnels: list})
	}
	for _, step := range []struct {
		name string
		list *[]Tunnel
		addr string
		want string
	}{
		{"no list yet", nil, "172.25.0.7", ""},
		{"the first list", &[]Tunnel{socksTunnel(1080)}, "172.25.0.7", "172.25.0.7 socks5:1080"},
		{"no list", nil, "172.25.0.7", "172.25.0.7 socks5:1080"},
		{"no list after a restart of the worker", nil, "172.25.0.9", "172.25.0.9 socks5:1080"},
		{"another list", &[]Tunnel{socksTunnel(1081), {Type: "forward", Port: 8443, To: "10.20.0.5:443"}}, "172.25.0.9", "172.25.0.9 socks5:1081 forward:8443"},
		{"a new worker container", nil, "172.25.0.12", "172.25.0.12 socks5:1081 forward:8443"},
		{"an empty list", &[]Tunnel{}, "172.25.0.12", ""},
		{"an empty list again", &[]Tunnel{}, "172.25.0.12", ""},
	} {
		f.set(step.addr, nil)
		if step.name == "a new worker container" {
			b.clearWorkerID(b.tasks["n1"], "worker-n1")
		}
		resp, err := exec(step.list)
		if err != nil || resp.TunnelsRouted != (step.list != nil) {
			t.Errorf("%s: routed %t, %v", step.name, resp.TunnelsRouted, err)
		}
		if got := routes(t, path); got != step.want {
			t.Errorf("%s: %q, want %q", step.name, got, step.want)
		}
		if _, err := os.Lstat(path); (err == nil) != (step.want != "") {
			t.Errorf("%s: file %v", step.name, err)
		}
	}
	// Without a tunnel an exec asks Docker for nothing more than before.
	f.set("", nil)
	if _, err := exec(nil); err != nil || f.call != 0 {
		t.Errorf("%v after %d inspects of the worker", err, f.call)
	}
}

// A task that is paused or stopped before the command ends keeps its list, as the ledger of
// the panel does: the runner takes no list any more then, not even the old one.
func TestExecCutOffKeepsTheTunnelList(t *testing.T) {
	t.Setenv("KUBERNETES_SERVICE_HOST", "")
	b, f, path := newTunnelBackend(t)
	exec := func(ctx context.Context, list ...Tunnel) error {
		_, err := b.Exec(ctx, "n1", ExecRequest{Argv: []string{"true"}, TimeoutMS: 1000, Tunnels: &list})
		return err
	}
	if err := exec(t.Context(), socksTunnel(1080)); err != nil {
		t.Fatal(err)
	}
	stopped := func() {
		tc := b.tasks["n1"]
		tc.cleanupMu.Lock()
		tc.mcpEpoch++
		tc.cleanupMu.Unlock()
	}
	for name, list := range map[string][]Tunnel{"another list": {socksTunnel(1081)}, "an empty list": {}} {
		ctx, cancel := context.WithCancel(t.Context())
		f.set("172.25.0.7", func(int) { cancel(); stopped() })
		if err := exec(ctx, list...); err == nil {
			t.Errorf("%s: the request of a stopped task succeeds", name)
		}
		if got := routes(t, path); got != "172.25.0.7 socks5:1080" {
			t.Errorf("%s: the list is %q", name, got)
		}
	}
}

// atExecEnd runs hook once, after the command has ended and before the runner knows it.
type atExecEnd struct {
	next http.RoundTripper
	hook atomic.Pointer[func()]
}

func (a *atExecEnd) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Method == http.MethodGet && r.URL.Path == "/exec/exec-1/json" {
		if hook := a.hook.Swap(nil); hook != nil {
			(*hook)()
		}
	}
	return a.next.RoundTrip(r)
}

// A stop, or a new worker, that comes between the end of the command and the change of the list:
// the call fails, so the list stays the one of the panel.
func TestExecStoppedBeforeTheTunnelListIsWritten(t *testing.T) {
	t.Setenv("KUBERNETES_SERVICE_HOST", "")
	b, _, path := newTunnelBackend(t)
	end := &atExecEnd{next: b.http.Transport}
	b.http.Transport = end
	exec := func(ctx context.Context, list ...Tunnel) (ExecResponse, error) {
		return b.Exec(ctx, "n1", ExecRequest{Argv: []string{"true"}, TimeoutMS: 1000, Tunnels: &list})
	}
	if _, err := exec(t.Context(), socksTunnel(1080)); err != nil {
		t.Fatal(err)
	}
	for _, list := range [][]Tunnel{{socksTunnel(1081)}, {}} {
		for name, stop := range map[string]func(cancel func()) error{
			"pause":      func(func()) error { return b.Kill(t.Context(), "n1") },
			"new worker": func(func()) error { b.clearWorkerID(b.tasks["n1"], "worker-n1"); return nil },
			"cancelled":  func(cancel func()) error { cancel(); return nil },
		} {
			ctx, cancel := context.WithCancel(t.Context())
			hook := func() {
				if err := stop(cancel); err != nil {
					t.Error(err)
				}
			}
			end.hook.Store(&hook)
			resp, err := exec(ctx, list...)
			cancel()
			if want := map[bool]error{true: context.Canceled, false: ErrNotFound}[name == "cancelled"]; !errors.Is(err, want) || resp.TunnelsRouted {
				t.Errorf("%s, %d tunnels: routed %t, %v, want %v", name, len(list), resp.TunnelsRouted, err, want)
			}
			if got := routes(t, path); got != "172.25.0.7 socks5:1080" {
				t.Errorf("%s, %d tunnels: the list is %q", name, len(list), got)
			}
			// The panel gives the old list again, which a stopped task takes with its next command.
			if resp, err := exec(t.Context(), socksTunnel(1080)); err != nil || !resp.TunnelsRouted {
				t.Fatalf("%s: the next command: routed %t, %v", name, resp.TunnelsRouted, err)
			}
		}
	}
}

// A stop that comes while the list is written waits for it, so the panel gets the answer that is true.
// Another command can set up its worker and start meanwhile.
func TestStopWaitsForTheTunnelList(t *testing.T) {
	t.Setenv("KUBERNETES_SERVICE_HOST", "")
	b, f, path := newTunnelBackend(t)
	exec := func(list ...Tunnel) (ExecResponse, error) {
		return b.Exec(t.Context(), "n1", ExecRequest{Argv: []string{"true"}, TimeoutMS: 1000, Tunnels: &list})
	}
	if _, err := exec(socksTunnel(1080)); err != nil {
		t.Fatal(err)
	}
	tc, stopped, writes := b.tasks["n1"], make(chan error, 1), 0
	f.set("172.25.0.7", func(call int) {
		writes = call
		if tc.admitMu.TryLock() {
			tc.admitMu.Unlock()
			t.Errorf("write %d: a stop does not wait", call)
		}
		if !tc.cleanupMu.TryLock() {
			t.Errorf("write %d: another command cannot set up its worker", call)
		} else {
			tc.cleanupMu.Unlock()
		}
		if !tc.admitMu.TryRLock() {
			t.Errorf("write %d: another command cannot start", call)
		} else {
			tc.admitMu.RUnlock()
		}
		if call == 2 && !t.Failed() { // after the command
			go func() { stopped <- b.Kill(context.Background(), "n1") }()
			for tc.admitMu.TryRLock() { // until the stop waits
				tc.admitMu.RUnlock()
				runtime.Gosched()
			}
		}
	})
	resp, err := exec(socksTunnel(1081))
	if err != nil || !resp.TunnelsRouted || writes != 2 || routes(t, path) != "172.25.0.7 socks5:1081" {
		t.Errorf("routed %t, %v, %d writes, the list is %q", resp.TunnelsRouted, err, writes, routes(t, path))
	}
	if t.Failed() {
		return
	}
	if err := <-stopped; err != nil {
		t.Error(err)
	}
}

// silentWorkerAddr is a Docker API that does not answer when it is asked for the address of the
// worker, from the call on that is named.
type silentWorkerAddr struct {
	next  http.RoundTripper
	from  int32
	calls atomic.Int32
	asked chan struct{}
}

func (s *silentWorkerAddr) RoundTrip(r *http.Request) (*http.Response, error) {
	if err := r.Context().Err(); err != nil {
		return nil, err // as a real connection does
	}
	if r.URL.Path != "/containers/worker-n1/json" || s.calls.Add(1) < s.from {
		return s.next.RoundTrip(r)
	}
	s.asked <- struct{}{}
	<-r.Context().Done()
	return nil, r.Context().Err()
}

// The question for the address of the worker has no time limit of its own. A stop ends it instead of
// waiting for Docker, before the command and after it, and the list stays the one of the panel.
func TestStopEndsTheQuestionForTheWorkerAddress(t *testing.T) {
	t.Setenv("KUBERNETES_SERVICE_HOST", "")
	for name, tt := range map[string]struct {
		from     int32
		commands int
		stop     func(*DockerBackend, context.Context, string) error
	}{
		"pause before the command":         {1, 1, (*DockerBackend).Kill},
		"pause after the command":          {2, 1, (*DockerBackend).Kill},
		"pause with commands in the queue": {1, 4, (*DockerBackend).Kill},
		"delete":                           {2, 1, (*DockerBackend).Delete},
		"cleanup of the idle worker": {2, 1, func(b *DockerBackend, ctx context.Context, id string) error {
			return b.deleteTask(ctx, id, workerGeneration("docker", "worker-n1"))
		}},
		// The command is one of the worker before, and holds up the cleanup all the same.
		"cleanup of the next worker": {2, 1, func(b *DockerBackend, ctx context.Context, id string) error {
			next := workerGeneration("docker", "worker-n2")
			b.mu.Lock()
			b.tasks[id].workerID, b.tasks[id].generation = "worker-n2", next
			b.mu.Unlock()
			return b.deleteTask(ctx, id, next)
		}},
	} {
		t.Run(name, func(t *testing.T) {
			b, _, path := newTunnelBackend(t)
			exec := func(ctx context.Context, port int) (ExecResponse, error) {
				return b.Exec(ctx, "n1", ExecRequest{Argv: []string{"true"}, TimeoutMS: 1000, Tunnels: &[]Tunnel{socksTunnel(port)}})
			}
			if _, err := exec(t.Context(), 1080); err != nil {
				t.Fatal(err)
			}
			tc := b.tasks["n1"]
			silent := &silentWorkerAddr{next: b.http.Transport, from: tt.from, asked: make(chan struct{}, tt.commands)}
			b.http.Transport = silent
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			ended := make(chan error, tt.commands)
			for range tt.commands {
				go func() {
					resp, err := exec(ctx, 1081)
					if resp.TunnelsRouted {
						err = errors.New("the list counts as taken")
					}
					ended <- err
				}()
			}
			<-silent.asked
			queued := func() int {
				tc.listMu.Lock()
				defer tc.listMu.Unlock()
				return len(tc.listWrites)
			}
			for queued() < tt.commands {
				runtime.Gosched()
			}
			// The cleanup of an earlier worker is no stop.
			if err := b.deleteTask(t.Context(), "n1", "earlier"); !errors.Is(err, ErrNotFound) {
				t.Errorf("the cleanup of an earlier worker: %v", err)
			}
			select {
			case err := <-ended:
				t.Fatalf("the cleanup of an earlier worker ends a command: %v", err)
			default:
			}
			stopped := make(chan error, 1)
			go func() { stopped <- tt.stop(b, t.Context(), "n1") }()
			select {
			case err := <-stopped:
				if err != nil {
					t.Error(err)
				}
			case <-time.After(20 * time.Second):
				t.Error("the stop waits for an answer of Docker")
				cancel()
				<-stopped
			}
			for range tt.commands {
				if err := <-ended; !errors.Is(err, ErrNotFound) {
					t.Errorf("the command: %v, want %v", err, ErrNotFound)
				}
			}
			if got := routes(t, path); got != "172.25.0.7 socks5:1080" || queued() != 0 {
				t.Errorf("the list is %q, %d writes go on", got, queued())
			}
			silent.from = 1 << 30
			if resp, err := exec(t.Context(), 1081); err != nil || !resp.TunnelsRouted || routes(t, path) != "172.25.0.7 socks5:1081" {
				t.Errorf("the next command: routed %t, %v, the list is %q", resp.TunnelsRouted, err, routes(t, path))
			}
		})
	}
}

// A write that begins while a stop waits already ends at once.
func TestStopEndsALateWriteOfTheTunnelList(t *testing.T) {
	tc := &taskContainers{}
	tc.admitMu.RLock()
	locked := make(chan struct{})
	go func() {
		tc.endWrites("")
		tc.lockAdmission("")
		tc.admitMu.Unlock()
		close(locked)
	}()
	for tc.admitMu.TryRLock() { // until the stop waits
		tc.admitMu.RUnlock()
		runtime.Gosched()
	}
	write, done := tc.untilStop(t.Context(), "worker")
	if write.Err() == nil {
		t.Error("the write goes on")
	}
	done()
	tc.admitMu.RUnlock()
	<-locked
}

// The cleanup of an idle worker can pass its first check just before another worker takes the place
// of that one. It ends then with the second check, and nothing that the new worker does ends with it.
func TestCleanupOfAnEarlierWorkerEndsNoWriteOfTheNext(t *testing.T) {
	const first, earlier, next = "worker-first", "worker-earlier", "worker-next"
	for name, tt := range map[string]struct {
		generation string          // that the cleanup is for
		during     map[string]bool // the workers with a write that begins meanwhile, and whether it ends
	}{
		"the earlier worker": {earlier, map[string]bool{earlier: true, next: false}},
		"any worker":         {"", map[string]bool{earlier: true, next: true}},
	} {
		tc := &taskContainers{generation: earlier}
		b := &DockerBackend{tasks: map[string]*taskContainers{"n1": tc}}
		tc.admitMu.RLock() // as every write does
		begin := func(generation string) context.Context {
			write, done := tc.untilStop(t.Context(), generation)
			t.Cleanup(done)
			return write
		}
		before := []context.Context{begin(first), begin(earlier)}
		tc.listMu.Lock() // the cleanup stops here, after its first check
		ended := make(chan error, 1)
		go func() { ended <- b.deleteTask(t.Context(), "n1", tt.generation) }()
		held := 0
		for until := time.Now().Add(5 * time.Second); held < 100 && time.Now().Before(until); runtime.Gosched() {
			if held++; b.mu.TryLock() {
				b.mu.Unlock()
				held = 0
			}
		}
		if held < 100 {
			t.Errorf("%s: another worker can come between the check and the end of the writes", name)
		}
		tc.listMu.Unlock()
		for tc.admitMu.TryRLock() { // until the cleanup waits
			tc.admitMu.RUnlock()
			runtime.Gosched()
		}
		b.mu.Lock()
		tc.generation = next
		if tt.generation == "" {
			delete(b.tasks, "n1") // this one would go on and ask Docker
		}
		b.mu.Unlock()
		for i, write := range before {
			if write.Err() == nil {
				t.Errorf("%s: write %d from before the cleanup goes on", name, i)
			}
		}
		for generation, want := range tt.during {
			if got := begin(generation).Err() != nil; got != want {
				t.Errorf("%s: a write for %s during the cleanup has ended: %v, want %v", name, generation, got, want)
			}
		}
		tc.admitMu.RUnlock()
		if err := <-ended; !errors.Is(err, ErrNotFound) {
			t.Errorf("%s: %v", name, err)
		}
		if begin(earlier).Err() != nil {
			t.Errorf("%s: a write after the cleanup has ended", name)
		}
	}
}

// A cleanup knows of a write before the check that its worker is the one of the task. When another
// worker comes after the check, the cleanup of that one finds the write and ends it.
func TestTunnelListWriteIsKnownBeforeTheWorkerIsChecked(t *testing.T) {
	t.Setenv("KUBERNETES_SERVICE_HOST", "")
	b, _, _ := newTunnelBackend(t)
	end := &atExecEnd{next: b.http.Transport}
	b.http.Transport = end
	locked := make(chan *taskContainers, 1)
	hook := func() { // the check waits, as for the setup of another command
		tc := b.tasks["n1"]
		tc.cleanupMu.Lock()
		locked <- tc
	}
	end.hook.Store(&hook)
	ended := make(chan error, 1)
	go func() {
		_, err := b.Exec(t.Context(), "n1", ExecRequest{Argv: []string{"true"}, TimeoutMS: 1000, Tunnels: &[]Tunnel{socksTunnel(1080)}})
		ended <- err
	}()
	tc := <-locked
	known := func() bool {
		tc.listMu.Lock()
		defer tc.listMu.Unlock()
		return len(tc.listWrites) == 1
	}
	for until := time.Now().Add(5 * time.Second); !known(); runtime.Gosched() {
		if time.Now().After(until) {
			t.Error("the write waits for the check and no cleanup knows of it")
			break
		}
	}
	tc.cleanupMu.Unlock()
	if err := <-ended; err != nil {
		t.Error(err)
	}
}

// The write of a command is one of the worker that the inventory names to the cleanup.
func TestCommandEndsWithTheCleanupOfItsWorker(t *testing.T) {
	t.Setenv("KUBERNETES_SERVICE_HOST", "")
	b, _, _ := newTunnelBackend(t)
	b.http.Transport = &silentWorkerAddr{next: b.http.Transport, from: 1 << 30} // refuses an ended context
	exec := func() error {
		_, err := b.Exec(t.Context(), "n1", ExecRequest{Argv: []string{"true"}, TimeoutMS: 1000, Tunnels: &[]Tunnel{socksTunnel(1080)}})
		return err
	}
	if err := exec(); err != nil {
		t.Fatal(err)
	}
	_, generations, _ := b.taskInventory()
	for generation, want := range map[string]error{generations["n1"]: ErrNotFound, "earlier": nil} {
		b.tasks["n1"].stops = map[string]int{generation: 1} // a cleanup that waits
		if err := exec(); !errors.Is(err, want) {
			t.Errorf("the cleanup of %q waits: %v, want %v", generation, err, want)
		}
	}
}

// A call that waits for the write of another one ends with its own context. An MCP call holds up the
// setup of every command meanwhile.
func TestCallsWaitForTheTunnelListWithTheirContext(t *testing.T) {
	t.Setenv("KUBERNETES_SERVICE_HOST", "")
	b, _, _ := newTunnelBackend(t)
	b.cfg.MCPProfiles = map[string]MCPProfile{"browser": {Image: "mcp:test", MemoryMiB: 256}}
	exec := func(ctx context.Context) error {
		_, err := b.Exec(ctx, "n1", ExecRequest{Argv: []string{"true"}, TimeoutMS: 1000, Tunnels: &[]Tunnel{socksTunnel(1080)}})
		return err
	}
	if err := exec(t.Context()); err != nil {
		t.Fatal(err)
	}
	silent := &silentWorkerAddr{next: b.http.Transport, from: 1, asked: make(chan struct{}, 3)}
	b.http.Transport = silent
	first, cancel := context.WithCancel(t.Context())
	defer cancel()
	ended := make(chan error, 1)
	go func() { ended <- exec(first) }()
	<-silent.asked
	for name, call := range map[string]func(context.Context) error{
		"a command": exec,
		"an MCP call": func(ctx context.Context) error {
			_, err := b.MCP(ctx, "n1", MCPRequest{Server: "browser", Method: "list", TimeoutMS: 60000})
			return err
		},
	} {
		ctx, stop := context.WithTimeout(t.Context(), 100*time.Millisecond)
		defer stop()
		got := make(chan error, 1)
		go func() { got <- call(ctx) }()
		select {
		case err := <-got:
			if err == nil {
				t.Errorf("%s succeeds without the address", name)
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("%s waits on after the end of its context", name)
		}
	}
	cancel()
	if err := <-ended; !errors.Is(err, context.Canceled) {
		t.Errorf("the first command: %v", err)
	}
}

// The browser of an MCP session uses the same proxy. Its call can be the first one after
// the worker got another address, and creates a new worker itself.
func TestMCPRefreshesTheTunnelList(t *testing.T) {
	t.Setenv("KUBERNETES_SERVICE_HOST", "")
	b, f, path := newTunnelBackend(t)
	b.cfg.MCPProfiles = map[string]MCPProfile{"browser": {Image: "mcp:test", MemoryMiB: 256}}
	if _, err := b.Exec(t.Context(), "n1", ExecRequest{Argv: []string{"true"}, TimeoutMS: 1000, Tunnels: &[]Tunnel{socksTunnel(1080)}}); err != nil {
		t.Fatal(err)
	}
	b.clearWorkerID(b.tasks["n1"], "worker-n1")
	f.set("172.25.0.9", nil)
	// The session itself does not start here.
	_, _ = b.MCP(t.Context(), "n1", MCPRequest{Server: "browser", Method: "list", TimeoutMS: 5000})
	if got := routes(t, path); got != "172.25.0.9 socks5:1080" {
		t.Errorf("%q, want the new address", got)
	}

	f.set("", nil)
	if _, err := b.MCP(t.Context(), "n1", MCPRequest{Server: "browser", Method: "list", TimeoutMS: 5000}); err == nil || !strings.Contains(err.Error(), "address") {
		t.Errorf("no address: %v, want an error that names it", err)
	}
}

// A panel dial starts no worker. It refreshes the address of one that runs, and without
// one the list has no address.
func TestPanelDialRefreshesTheTunnelList(t *testing.T) {
	b, _ := newCaptureBackend(t, &panelDialDockerFake{}, "")
	f := &fakeWorkerAddr{next: b.http.Transport}
	b.http.Transport = f
	path := filepath.Join(b.localAuditDir("n1"), TunnelsFile)
	ensure := func(ctx context.Context) error {
		_, err := b.EnsureEgressDial(ctx, "n1", EgressDialRequest{ScopeCIDRs: []string{"10.20.0.0/16"}})
		return err
	}
	if err := ensure(t.Context()); err != nil {
		t.Fatal(err)
	}
	tc := b.tasks["n1"]
	tc.workerID = "worker-n1"
	if err := ensure(t.Context()); err != nil || f.call != 0 {
		t.Fatalf("without a tunnel: %v after %d inspects of the worker", err, f.call)
	}
	f.set("172.25.0.7", nil)
	if err := b.syncTunnels(t.Context(), tc, "worker-n1", &[]Tunnel{socksTunnel(1080)}); err != nil {
		t.Fatal(err)
	}
	const none = "invalid IP socks5:1080"
	for _, step := range []struct{ name, worker, addr, want string }{
		{"another address", "worker-n1", "172.25.0.9", "172.25.0.9 socks5:1080"},
		{"a stopped worker", "worker-n1", "", none},
		{"a new start", "worker-n1", "172.25.0.7", "172.25.0.7 socks5:1080"},
		{"no worker", "", "172.25.0.7", none},
		{"still none", "", "172.25.0.7", none},
		{"a new worker", "worker-n1", "172.25.0.12", "172.25.0.12 socks5:1080"},
	} {
		tc.workerID = step.worker
		f.set(step.addr, nil)
		if err := ensure(t.Context()); err != nil || routes(t, path) != step.want {
			t.Errorf("%s: %q, %v, want %q", step.name, routes(t, path), err, step.want)
		}
	}

	// A call that is cancelled knows nothing about the worker. Commands that run keep
	// their tunnels.
	ctx, cancel := context.WithCancel(t.Context())
	f.set("", func(int) { cancel() })
	if err := ensure(ctx); err == nil || routes(t, path) != "172.25.0.12 socks5:1080" {
		t.Errorf("cancelled: %v, %q", err, routes(t, path))
	}

	f.set("172.25.0.12", nil)
	if err := os.WriteFile(path, []byte("{"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := ensure(t.Context()); err != nil {
		t.Errorf("a list that cannot be read: %v", err)
	}
}

// When the address of the worker or the file cannot be had, the command does not
// start, and the list stays the one before.
func TestExecTunnelErrors(t *testing.T) {
	t.Setenv("KUBERNETES_SERVICE_HOST", "")
	b, f, path := newTunnelBackend(t)
	exec := func(list *[]Tunnel) error {
		resp, err := b.Exec(context.Background(), "n1", ExecRequest{Argv: []string{"true"}, TimeoutMS: 1000, Tunnels: list})
		if err != nil && resp.TunnelsRouted {
			t.Error("a failed request says that its list is routed")
		}
		return err
	}
	if err := exec(&[]Tunnel{socksTunnel(1080)}); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(path)
	for _, addr := range []string{"", "invalid IP"} {
		f.set(addr, nil)
		for _, list := range []*[]Tunnel{nil, {socksTunnel(1081)}} {
			if err := exec(list); err == nil || errors.Is(err, ErrNotFound) || !strings.Contains(err.Error(), "address") {
				t.Errorf("address %q: %v, want an error that names it", addr, err)
			}
			if got, _ := os.ReadFile(path); string(got) != string(before) {
				t.Errorf("address %q: the list is now %s", addr, got)
			}
		}
	}

	// Another command timed out and its cleanup removed the worker: this is no
	// outage of the runner, on which the panel would pause the task.
	f.set("", func(int) { b.clearWorkerID(b.tasks["n1"], "worker-n1") })
	if err := exec(nil); !errors.Is(err, ErrNotFound) {
		t.Errorf("removed worker: %v, want ErrNotFound", err)
	}

	// A list that cannot be read stays: the egress proxy refuses every connection, and the
	// command starts. An error would be an outage of the runner, on which the panel would
	// pause the task before a worker can hand over a new list.
	f.set("172.25.0.7", nil)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(t.TempDir(), "nowhere"), path); err != nil {
		t.Fatal(err)
	}
	if err := exec(nil); err != nil {
		t.Errorf("link: %v", err)
	}
	if _, err := readTunnels(path); err == nil {
		t.Error("link: the proxy can read a list now")
	}
	if err := exec(&[]Tunnel{socksTunnel(1082)}); err != nil || routes(t, path) != "172.25.0.7 socks5:1082" {
		t.Errorf("a list over a link: %v, %q", err, routes(t, path))
	}

	// Neither the list nor a part of it is left when it cannot be written.
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(path, "x"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, list := range []*[]Tunnel{{socksTunnel(1083)}, {}} {
		if err := exec(list); err == nil {
			t.Errorf("%d tunnels over a directory: no error", len(*list))
		}
	}
	if files, _ := filepath.Glob(filepath.Join(filepath.Dir(path), ".tunnels-*")); len(files) != 0 {
		t.Errorf("left over: %v", files)
	}
}

// A refresh that read the old list before a new one came must not write it back, and
// a reader sees one whole list or the other.
func TestTunnelListChangesOneAfterTheOther(t *testing.T) {
	b, f, path := newTunnelBackend(t)
	ctx, tc := context.Background(), seedTask(b, "n1", "worker-n1", "", "")
	if err := b.syncTunnels(ctx, tc, "worker-n1", &[]Tunnel{socksTunnel(1080)}); err != nil {
		t.Fatal(err)
	}
	inside, replaced := make(chan struct{}), make(chan struct{})
	f.set("172.25.0.8", func(call int) {
		if call == 1 { // the refresh has read the list and waits for the address
			close(inside)
			select {
			case <-replaced: // only when nothing holds the other call back
			case <-time.After(200 * time.Millisecond):
			}
		}
	})
	refreshed := make(chan error, 1)
	go func() { refreshed <- b.syncTunnels(ctx, tc, "worker-n1", nil) }()
	<-inside
	if err := b.syncTunnels(ctx, tc, "worker-n1", &[]Tunnel{socksTunnel(1081)}); err != nil {
		t.Error(err)
	}
	close(replaced)
	if err := <-refreshed; err != nil {
		t.Error(err)
	}
	if got := routes(t, path); got != "172.25.0.8 socks5:1081" {
		t.Errorf("%q, want the new list", got)
	}

	f.set("172.25.0.8", nil)
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Go(func() {
			var list []Tunnel
			for n := range i + 1 {
				list = append(list, socksTunnel(1000*(i+1)+n))
			}
			for range 10 {
				if err := b.syncTunnels(ctx, tc, "worker-n1", &list); err != nil {
					t.Error(err)
				}
				got, err := readTunnels(path)
				if err != nil || len(got.Tunnels) == 0 || len(got.Tunnels) != got.Tunnels[0].Port/1000 {
					t.Errorf("read %+v, %v", got, err)
				}
			}
		})
	}
	wg.Wait()
	if files, _ := os.ReadDir(filepath.Dir(path)); len(files) != 1 {
		t.Errorf("%d files, want the list only", len(files))
	}
}

// The longest list that a request may carry fits the file that the proxy reads.
func TestTunnelListOfTheLargestSizeIsRead(t *testing.T) {
	b, _, path := newTunnelBackend(t)
	var list []Tunnel
	for i := range MaxTunnels {
		tun := Tunnel{Type: "socks5", Port: 60000 + i}
		for n := range MaxTunnelCIDRs {
			tun.CIDRs = append(tun.CIDRs, fmt.Sprintf("2001:db8:aaaa:bbbb:cccc:dddd:%x:%x/128", 0xe000+i, 0xf000+n))
		}
		list = append(list, tun)
	}
	if err := b.syncTunnels(context.Background(), seedTask(b, "n1", "worker-n1", "", ""), "worker-n1", &list); err != nil {
		t.Fatal(err)
	}
	if got, err := readTunnels(path); err != nil || fmt.Sprint(got.Tunnels) != fmt.Sprint(list) {
		t.Errorf("%d tunnels, %v", len(got.Tunnels), err)
	}
}
