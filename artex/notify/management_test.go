package notify

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/internal/managementnet"
	"github.com/miekg/dns"
)

func TestManagementNetworkDefaultRefusal(t *testing.T) {
	t.Setenv("ARTEX_NOTIFY_PRIVATE_ENDPOINTS", "")
	t.Setenv("ARTEX_LLM_PRIVATE_ENDPOINTS", "100.64.0.42:443")
	for _, local := range []string{"", "1"} {
		t.Setenv(AllowLocalTargetsEnv, local)
		for _, host := range []string{"100.64.0.42", "fd7a:115c:a1e0::42", "::ffff:100.64.0.42", "64:ff9b::6440:2a", "2002:6440:2a::1"} {
			if err := validateHTTPURL("https://" + net.JoinHostPort(host, "443") + "/hook"); err == nil {
				t.Errorf("local=%q allowed protected URL %s", local, host)
			}
			if err := blockInternalDial("tcp", net.JoinHostPort(host, "443"), nil); err == nil {
				t.Errorf("local=%q allowed protected dial %s", local, host)
			}
		}
	}
}

func TestManagementNetworkDialExceptions(t *testing.T) {
	t.Setenv(AllowLocalTargetsEnv, "")
	t.Setenv(PrivateEndpointsEnv, " Relay.Example:0443, [fd7a:115c:a1e0::42]:8443,*.example:443,relay.example:*,https://bad.example:443,100.64.0.42,relay.example:0 ")
	for _, tc := range []struct {
		endpoint, resolved string
		allowed            bool
	}{
		{"relay.example:443", "100.64.0.42:443", true},
		{"RELAY.EXAMPLE:443", "[fd7a:115c:a1e0::42]:443", true},
		{"relay.example:443", "[::ffff:100.64.0.42]:443", true},
		{"relay.example:443", "[64:ff9b::6440:2a]:443", true},
		{"relay.example:443", "[2002:6440:2a::1]:443", true},
		{"other.example:443", "100.64.0.42:443", false},
		{"sub.relay.example:443", "100.64.0.42:443", false},
		{"relay.example:8443", "100.64.0.42:8443", false},
		{"100.64.0.42:443", "100.64.0.42:443", false},
		{"relay.example:443", "127.0.0.1:443", false},
		{"relay.example:443", "169.254.169.254:443", false},
		{"relay.example:443", "100.100.100.200:443", false},
		{"relay.example:443", "[64:ff9b::6464:64c8]:443", false},
		{"relay.example:443", "[2002:6464:64c8::1]:443", false},
		{"[fd7a:115c:a1e0::42]:8443", "[fd7a:115c:a1e0::42]:8443", true},
		{"unlisted.example:443", "203.0.113.42:443", true},
	} {
		err := deliveryDialer(tc.endpoint, time.Second).Control("tcp", tc.resolved, nil)
		if (err == nil) != tc.allowed {
			t.Errorf("%s -> %s = %v, want allowed %v", tc.endpoint, tc.resolved, err, tc.allowed)
		}
	}
	// Each new connection uses the current configuration, not a cached grant.
	d := deliveryDialer("relay.example:443", time.Second)
	t.Setenv(PrivateEndpointsEnv, "")
	if err := d.Control("tcp", "100.64.0.42:443", nil); err == nil {
		t.Fatal("revoked exception still allowed a new connection")
	}
}

func TestManagementNetworkDNSNameExceptions(t *testing.T) {
	t.Setenv(AllowLocalTargetsEnv, "1")
	for _, tc := range []struct {
		entry, endpoint string
		allowed         bool
	}{
		{" Relay.Example.:0443 ", "relay.example.:443", true},
		{"relay.example.:443", "relay.example:443", false},
		{" Relay.Example:0443 ", "relay.example:443", true},
		{"relay.example:443", "relay.example.:443", false},
		{"relay.:443", "relay:443", false},
		{"relay:443", "relay.:443", false},
		{"relay.example:443", "RELAY.EXAMPLE:443", true},
		{"relay.example:443", "ＲＥＬＡＹ.example:443", false},
		{"k.example:443", "K.example:443", false},
		{"xn--bcher-kva.example:443", "bücher.example:443", false},
		{"bücher.example:443", "xn--bcher-kva.example:443", false},
		{"xn--bcher-kva.example:443", "xn--bcher-kva.example:443", true},
		{"mx--relay.example:443", "MX--RELAY.EXAMPLE:443", true},
		{"mx--relay.example.:443", "mx--relay.example.:443", true},
		{"mx--relay.example:443", "mx-relay.example:443", false},
		{"-relay.example:443", "-relay.example:443", false},
		{"relay-.example:443", "relay-.example:443", false},
		{"relay..example:443", "relay..example:443", false},
		{"relay.example..:443", "relay.example..:443", false},
		{"relay_name.example:443", "relay_name.example:443", false},
		{strings.Repeat("a", 63) + ".example:443", strings.Repeat("a", 63) + ".example:443", true},
		{strings.Repeat("a", 64) + ".example:443", strings.Repeat("a", 64) + ".example:443", false},
		{strings.Repeat("a.", 126) + "a.:443", strings.Repeat("a.", 126) + "a.:443", true},
		{strings.Repeat("a.", 126) + "aa:443", strings.Repeat("a.", 126) + "aa:443", false},
	} {
		t.Setenv(PrivateEndpointsEnv, tc.entry)
		err := deliveryDialer(tc.endpoint, time.Second).Control("tcp", "100.64.0.42:443", nil)
		if (err == nil) != tc.allowed {
			t.Errorf("entry=%q endpoint=%q: %v, want allowed %v", tc.entry, tc.endpoint, err, tc.allowed)
		}
	}
}

func TestManagementNetworkEndpointValidation(t *testing.T) {
	t.Setenv(AllowLocalTargetsEnv, "")
	t.Setenv("ARTEX_NOTIFY_PRIVATE_ENDPOINTS", "100.64.0.42:443,[fd7a:115c:a1e0::42]:8443,100.100.100.200:443,127.0.0.1:443,169.254.169.254:443")
	for _, raw := range []string{"https://100.64.0.42/hook", "https://[::ffff:100.64.0.42]:443/hook", "https://[fd7a:115c:a1e0::42]:8443/hook"} {
		if err := validateHTTPURL(raw); err != nil {
			t.Errorf("explicit endpoint %s refused: %v", raw, err)
		}
	}
	for _, raw := range []string{"http://100.64.0.42/hook", "https://100.64.0.42:8443/hook", "https://100.64.0.43/hook", "https://[fd7a:115c:a1e0::42]/hook", "https://100.100.100.200/hook", "https://127.0.0.1/hook", "https://169.254.169.254/hook"} {
		if err := validateHTTPURL(raw); err == nil {
			t.Errorf("endpoint %s unexpectedly allowed", raw)
		}
	}
	for _, raw := range []string{"https://10.1.2.3/hook", "https://[fd00:1::42]/hook", "https://203.0.113.42/hook"} {
		if err := validateHTTPURL(raw); err != nil {
			t.Errorf("unrelated endpoint refused: %v", err)
		}
	}
	t.Setenv("ARTEX_NOTIFY_PRIVATE_ENDPOINTS", "100.64.0.42:443")
	if err := validateHTTPURL("https://100.64.0.43/hook?token=fixture-secret"); err == nil || strings.Contains(err.Error(), "fixture-secret") {
		t.Fatalf("refusal should not expose credentials: %v", err)
	}
}

func TestManagementNetworkZonedDial(t *testing.T) {
	t.Setenv(PrivateEndpointsEnv, "")
	for _, local := range []string{"", "1"} {
		t.Setenv(AllowLocalTargetsEnv, local)
		for _, tc := range []struct {
			host    string
			allowed bool
		}{
			{"fe80::42%eth0", local == "1"},
			{"::1%lo", local == "1"},
			{"fd00:1::42%eth0", true},
			{"fd7a:115c:a1e0::42%eth0", false},
			{"::ffff:100.64.0.42%eth0", false},
			{"64:ff9b::6440:2a%eth0", false},
			{"2002:6440:2a::1%eth0", false},
		} {
			endpoint := net.JoinHostPort(tc.host, "25")
			if err := deliveryDialer(endpoint, time.Second).Control("tcp6", endpoint, nil); (err == nil) != tc.allowed {
				t.Errorf("local=%q host=%s: %v, want allowed %v", local, tc.host, err, tc.allowed)
			}
			// URL validation must classify the same literal before delivery.
			raw := "http://[" + strings.ReplaceAll(tc.host, "%", "%25") + "]:25/"
			if err := validateHTTPURL(raw); (err == nil) != tc.allowed {
				t.Errorf("local=%q URL=%s: %v, want allowed %v", local, raw, err, tc.allowed)
			}
		}
	}
}

func TestManagementNetworkZonedExceptions(t *testing.T) {
	t.Setenv(AllowLocalTargetsEnv, "1")
	for _, tc := range []struct {
		entry, host string
		allowed     bool
	}{
		{"[fd7a:115c:a1e0::42%eth0]:443", "fd7a:115c:a1e0::42%eth0", true},
		{"[FD7A:115C:A1E0:0:0:0:0:42%eth0]:0443", "fd7a:115c:a1e0::42%eth0", true},
		{"[fd7a:115c:a1e0::42%eth0]:443", "fd7a:115c:a1e0::42%ETH0", false},
		{"[fd7a:115c:a1e0::42%eth0]:443", "fd7a:115c:a1e0::42%eth1", false},
		{"[fd7a:115c:a1e0::42%eth0]:443", "fd7a:115c:a1e0::42", false},
		{"[fd7a:115c:a1e0::42]:443", "fd7a:115c:a1e0::42%eth0", false},
		{"[fd7a:115c:a1e0::42%eth0]:8443", "fd7a:115c:a1e0::42%eth0", false},
		{"[::ffff:100.64.0.42%eth0]:443", "::ffff:100.64.0.42%eth0", true},
		{"[::ffff:100.64.0.42%eth0]:443", "100.64.0.42", false},
		{"100.64.0.42:443", "::ffff:100.64.0.42%eth0", false},
		{"[::ffff:100.100.100.200%eth0]:443", "::ffff:100.100.100.200%eth0", false},
	} {
		t.Setenv(PrivateEndpointsEnv, tc.entry)
		endpoint := net.JoinHostPort(tc.host, "443")
		if err := checkDeliveryDial(endpoint, endpoint); (err == nil) != tc.allowed {
			t.Errorf("exception %q, endpoint %q: %v, want allowed %v", tc.entry, endpoint, err, tc.allowed)
		}
		raw := "https://" + strings.ReplaceAll(endpoint, "%", "%25") + "/hook"
		if err := validateHTTPURL(raw); (err == nil) != tc.allowed {
			t.Errorf("exception %q, URL %q: %v, want allowed %v", tc.entry, raw, err, tc.allowed)
		}
	}
}

// Run only in disposable Linux network and mount namespaces with 100.64.0.42/32,
// 203.0.113.42/32, fd7a:115c:a1e0::42/128 and fe80::42/64 assigned to lo.
// The fixtures are local to that namespace, never real overlay-network peers.
// Build with `go test -race -c -o notify.test ./notify`, then enter
// `sudo unshare --net --mount --propagation private -- sh`, keeping the PID
// namespace and /proc unchanged. Inside that shell, isolate resolver files:
//
//	fixture=$(mktemp -d)
//	trap 'rm -rf "$fixture"' EXIT
//	printf '127.0.0.1 localhost\n::1 localhost\n' > "$fixture/hosts"
//	printf 'hosts: files dns\n' > "$fixture/nsswitch.conf"
//	printf 'nameserver 127.0.0.1\nsearch fixture.invalid\noptions ndots:5\n' > "$fixture/resolv.conf"
//	for name in hosts nsswitch.conf resolv.conf; do
//	    mount --bind "$fixture/$name" "/etc/$name" || exit 1
//	done
//
// Bring lo up and add the addresses above with `ip addr add` (use
// `ip -6 addr add ... nodad` for IPv6), then run in that shell:
// `ARTEX_MANAGEMENT_NET_TEST=1 ./notify.test -test.run '^TestManagementNetworkIsolatedDelivery$'`.
func TestManagementNetworkIsolatedDelivery(t *testing.T) {
	if os.Getenv("ARTEX_MANAGEMENT_NET_TEST") != "1" {
		t.Skip("requires isolated Linux network fixtures")
	}
	if runtime.GOOS != "linux" {
		t.Fatal("requires Linux")
	}
	self, err := os.Readlink("/proc/self/ns/net")
	if err != nil {
		t.Fatal(err)
	}
	init, err := os.Readlink("/proc/1/ns/net")
	if err != nil || self == init {
		t.Fatal("must run in a disposable network namespace")
	}
	self, err = os.Readlink("/proc/self/ns/mnt")
	if err != nil {
		t.Fatal(err)
	}
	init, err = os.Readlink("/proc/1/ns/mnt")
	if err != nil || self == init {
		t.Fatal("must run in a private mount namespace with isolated resolver files")
	}
	t.Setenv(AllowLocalTargetsEnv, "1") // Fixture HTTP is plaintext; protection still applies.
	t.Setenv(PrivateEndpointsEnv, "")

	var privateAnswer atomic.Bool
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	dnsServer := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		for _, q := range r.Question {
			if q.Name != "relay.example." && q.Name != "changing.example." && q.Name != "mx--relay.example." {
				m.Rcode = dns.RcodeNameError
				m.Answer = nil
				break
			}
			if q.Qtype == dns.TypeA {
				ip := "203.0.113.42"
				if privateAnswer.Load() || q.Name != "changing.example." {
					ip = "100.64.0.42"
				}
				m.Answer = append(m.Answer, &dns.A{Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET}, A: net.ParseIP(ip)})
			}
		}
		_ = w.WriteMsg(m)
	})}
	go func() { _ = dnsServer.ActivateAndServe() }()
	t.Cleanup(func() { _ = dnsServer.Shutdown(); _ = pc.Close() })
	oldResolver := net.DefaultResolver
	net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "udp", pc.LocalAddr().String())
	}}
	t.Cleanup(func() { net.DefaultResolver = oldResolver })

	var hits atomic.Int32
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.URL.Path == "/redirect" {
			privateAnswer.Store(true)
			http.Redirect(w, r, "/destination", http.StatusFound)
			return
		}
		_, _ = io.WriteString(w, "fixture-ok")
	})
	server := httptest.NewUnstartedServer(handler)
	_ = server.Listener.Close()
	server.Listener, err = net.Listen("tcp4", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	server.Start()
	defer server.Close()
	_, port, _ := net.SplitHostPort(server.Listener.Addr().String())
	transport := notifyTransport.Clone()
	transport.DisableKeepAlives = true // Each request exercises a new dial/DNS answer.
	defer transport.CloseIdleConnections()
	client := NewGuardedClient(3 * time.Second)
	client.Transport = transport
	get := func(host, path string, allowed bool) {
		t.Helper()
		before := hits.Load()
		resp, err := client.Get("http://" + net.JoinHostPort(host, port) + path)
		if resp != nil {
			defer resp.Body.Close()
		}
		if allowed {
			if err != nil {
				t.Fatalf("fixture request failed: %v", err)
			}
			body, _ := io.ReadAll(resp.Body)
			if resp.StatusCode != 200 || string(body) != "fixture-ok" {
				t.Fatalf("response = %d %q", resp.StatusCode, body)
			}
		} else {
			if err == nil || !strings.Contains(err.Error(), "protected management network") {
				t.Fatalf("expected management refusal, got %v", err)
			}
			if path != "/redirect" && hits.Load() != before {
				t.Fatal("refused request reached fixture")
			}
		}
	}
	get("100.64.0.42", "/", false)
	get("relay.example", "/", false)
	t.Setenv(PrivateEndpointsEnv, "relay.example:"+port)
	get("relay.example", "/", true)
	get("relay.example.", "/", false)
	t.Setenv(PrivateEndpointsEnv, "relay.example.:"+port)
	get("relay.example.", "/", true)
	get("relay.example", "/", false)
	get("100.64.0.42", "/", false) // A hostname exception is not an IP grant.
	t.Setenv(PrivateEndpointsEnv, "100.64.0.42:"+port)
	get("relay.example", "/", false)
	get("100.64.0.42", "/", true)
	t.Setenv(PrivateEndpointsEnv, "")
	get("changing.example", "/", true)
	privateAnswer.Store(true)
	get("changing.example", "/", false)
	privateAnswer.Store(false)
	before := hits.Load()
	get("changing.example", "/redirect", false)
	if hits.Load() != before+1 {
		t.Fatal("redirect reached the protected destination")
	}

	v6 := httptest.NewUnstartedServer(handler)
	_ = v6.Listener.Close()
	v6.Listener, err = net.Listen("tcp6", "[fd7a:115c:a1e0::42]:0")
	if err != nil {
		t.Fatal(err)
	}
	v6.Start()
	defer v6.Close()
	_, port, _ = net.SplitHostPort(v6.Listener.Addr().String())
	get("fd7a:115c:a1e0::42", "/", false)
	t.Setenv(PrivateEndpointsEnv, v6.Listener.Addr().String())
	get("fd7a:115c:a1e0::42", "/", true)
	t.Setenv(PrivateEndpointsEnv, "")
	get("fd7a:115c:a1e0::42%25lo", "/", false)
	t.Setenv(PrivateEndpointsEnv, net.JoinHostPort("fd7a:115c:a1e0::42%lo", port))
	get("fd7a:115c:a1e0::42%25lo", "/", true)
	get("fd7a:115c:a1e0::42", "/", false)
	t.Setenv(PrivateEndpointsEnv, "")

	// SMTP uses the same endpoint-bound control hook, including its real dial.
	ln, err := net.Listen("tcp4", "100.64.0.42:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var smtpHits atomic.Int32
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		smtpHits.Add(1)
		_ = c.SetDeadline(time.Now().Add(3 * time.Second))
		_, _ = io.WriteString(c, "220 fixture ESMTP\r\n")
		reader := bufio.NewReader(c)
		for {
			line, err := reader.ReadString('\n')
			if err != nil {
				return
			}
			if strings.HasPrefix(line, "QUIT") {
				_, _ = io.WriteString(c, "221 bye\r\n")
				return
			}
			_, _ = io.WriteString(c, "250 fixture\r\n")
		}
	}()
	if _, closeSession, err := emailDial(context.Background(), ln.Addr().String(), "100.64.0.42", false); err == nil {
		closeSession()
		t.Fatal("SMTP reached protected fixture without an exception")
	} else if !strings.Contains(err.Error(), "protected management network") {
		t.Fatalf("unexpected SMTP failure: %v", err)
	}
	if smtpHits.Load() != 0 {
		t.Fatal("refused SMTP dial reached fixture")
	}
	t.Setenv(PrivateEndpointsEnv, ln.Addr().String())
	c, closeSession, err := emailDial(context.Background(), ln.Addr().String(), "100.64.0.42", false)
	if err != nil {
		t.Fatal(err)
	}
	defer closeSession()
	_ = c.Quit()
	if smtpHits.Load() != 1 {
		t.Fatal("explicit SMTP exception did not reach fixture")
	}

	t.Run("ASCII hostname SMTP relay", func(t *testing.T) {
		ln, err := net.Listen("tcp4", "100.64.0.42:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		f := &fakeSMTP{ln: ln, rcptReply: "250 OK", mailReply: "250 OK"}
		go f.serve()
		cfg := emailCfg(t, f, map[string]any{"host": "mx--relay.example"})
		t.Setenv(PrivateEndpointsEnv, "")
		if _, err := (emailChannel{}).Send(context.Background(), cfg, singleMsg()); err == nil || !strings.Contains(err.Error(), "protected management network") {
			t.Fatalf("relay must require its own exception: %v", err)
		}
		_, port, _ := net.SplitHostPort(ln.Addr().String())
		t.Setenv(PrivateEndpointsEnv, net.JoinHostPort("MX--RELAY.EXAMPLE", port))
		if _, err := (emailChannel{}).Send(context.Background(), cfg, singleMsg()); err != nil {
			t.Fatal(err)
		}
		if !f.sawCommand("DATA") || !f.sawCommand("QUIT") {
			t.Fatal("relay did not receive the SMTP transaction")
		}
	})

	t.Run("zoned SMTP relay", func(t *testing.T) {
		ln, err := net.Listen("tcp6", "[fe80::42%lo]:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		f := &fakeSMTP{ln: ln, rcptReply: "250 OK", mailReply: "250 OK"}
		go f.serve()
		cfg := emailCfg(t, f, map[string]any{"host": "fe80::42%lo"})
		t.Setenv(PrivateEndpointsEnv, "")
		t.Setenv(AllowLocalTargetsEnv, "")
		if _, err := (emailChannel{}).Send(context.Background(), cfg, singleMsg()); err == nil || !strings.Contains(err.Error(), AllowLocalTargetsEnv) {
			t.Fatalf("zoned link-local relay must require the local opt-in: %v", err)
		}
		t.Setenv(AllowLocalTargetsEnv, "1")
		if _, err := (emailChannel{}).Send(context.Background(), cfg, singleMsg()); err != nil {
			t.Fatal(err)
		}
		if !f.sawCommand("DATA") || !f.sawCommand("QUIT") {
			t.Fatal("zoned relay did not receive the SMTP transaction")
		}
	})
}

func TestProtectedAddressBoundaries(t *testing.T) {
	for _, raw := range []string{
		"100.64.0.0", "100.127.255.255", "fd7a:115c:a1e0::", "fd7a:115c:a1e0:ffff:ffff:ffff:ffff:ffff",
		"::ffff:100.64.0.42", "fd7a:115c:a1e0::42%eth0", "64:ff9b::6440:2a", "64:ff9b::647f:ffff", "2002:6440:2a::1", "2002:647f:ffff::1",
	} {
		if !managementnet.Contains(netip.MustParseAddr(raw)) {
			t.Errorf("%s not protected", raw)
		}
	}
	for _, raw := range []string{
		"100.63.255.255", "100.128.0.0", "10.1.2.3", "fd7a:115c:a1df:ffff:ffff:ffff:ffff:ffff", "fd7a:115c:a1e1::",
		"64:ff9b::643f:ffff", "64:ff9b::6480:0", "2002:643f:ffff::1", "2002:6480::1", "203.0.113.42", "2001:db8::42",
	} {
		if managementnet.Contains(netip.MustParseAddr(raw)) {
			t.Errorf("unrelated address %s protected", raw)
		}
	}
	if managementnet.Contains(netip.Addr{}) {
		t.Fatal("invalid address classified as a management address")
	}
	copy := managementnet.Prefixes()
	copy[0] = netip.MustParsePrefix("203.0.113.0/24")
	if !managementnet.Contains(netip.MustParseAddr("100.64.0.42")) || managementnet.Contains(netip.MustParseAddr("203.0.113.42")) {
		t.Fatal("caller mutated the policy")
	}
}

func TestMetadataCannotBecomeAnIntegration(t *testing.T) {
	t.Setenv(AllowLocalTargetsEnv, "1")
	for _, raw := range []string{"100.100.100.200", "::ffff:100.100.100.200", "64:ff9b::6464:64c8", "2002:6464:64c8::1", "fd20:ce::254", "fd00:ec2::23"} {
		if !managementnet.IsMetadata(netip.MustParseAddr(raw)) {
			t.Errorf("%s not classified as metadata", raw)
		}
		endpoint := net.JoinHostPort(raw, "443")
		t.Setenv(PrivateEndpointsEnv, endpoint)
		if err := checkDeliveryDial(endpoint, endpoint); err == nil || err.Error() != "refusing delivery to a protected metadata address" {
			t.Errorf("metadata refusal must not suggest an exception: %v", err)
		}
	}
	if err := checkDeliveryDial("", "100.64.0.42:443"); err == nil || !strings.Contains(err.Error(), "ARTEX_NOTIFY_PRIVATE_ENDPOINTS") {
		t.Errorf("eligible relay refusal must explain the opt-in: %v", err)
	}
	for _, raw := range []string{"100.100.100.199", "100.100.100.201", "fd7a:115c:a1e0::42", "fd20:ce::253", "fd00:ec3::24", "fd00::23"} {
		if managementnet.IsMetadata(netip.MustParseAddr(raw)) {
			t.Errorf("%s classified as metadata", raw)
		}
	}
}
