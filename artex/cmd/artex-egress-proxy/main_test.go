package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/sandbox"
)

// With runMainEnv set, the test binary is the egress proxy.
const runMainEnv = "ARTEX_EGRESS_PROXY_TEST_RUN_MAIN"

func TestMain(m *testing.M) {
	if os.Getenv(runMainEnv) != "" {
		main()
		return
	}
	os.Exit(m.Run())
}

// proxyCommand is an egress proxy for one task whose scope is 127.0.0.1.
func proxyCommand(t *testing.T, env ...string) (cmd *exec.Cmd, addr string) {
	t.Helper()
	ports := make([]string, 2)
	for i := range ports {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		_, ports[i], _ = net.SplitHostPort(ln.Addr().String())
		ln.Close()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	cmd = exec.CommandContext(ctx, os.Args[0])
	cmd.Env = append(os.Environ(), runMainEnv+"=1", "ARTEX_TASK_ID=t1", "ARTEX_SCOPE_CIDRS=127.0.0.1/32",
		"ARTEX_PROXY_PORT="+ports[0], "ARTEX_SOCKS_PORT="+ports[1],
		"ARTEX_EGRESS_LOG_PATH="+filepath.Join(t.TempDir(), "egress.jsonl"))
	cmd.Env = append(cmd.Env, env...)
	return cmd, "127.0.0.1:" + ports[0]
}

// A value that cannot be used ends the process: a proxy that went on without it
// would connect from the address of the host. The reason names the setting only.
func TestUnusableUpstreamProxyEndsTheProcess(t *testing.T) {
	for _, value := range []string{
		"http://op:s3cr3t@127.0.0.1:3128",
		"https://op:s3cr3t@proxy.example:3128",
		"socks5://op:s3cr3t@name..invalid:1080", // refused without a DNS query
	} {
		cmd, _ := proxyCommand(t, sandbox.EnvEgressUpstreamProxy+"="+value)
		out, err := cmd.CombinedOutput()
		if cmd.ProcessState.ExitCode() != 1 {
			t.Errorf("%s: %v, want exit status 1", value, err)
		}
		if s := string(out); !strings.Contains(s, sandbox.EnvEgressUpstreamProxy) || strings.Contains(s, "s3cr3t") {
			t.Errorf("%s: output %q", value, s)
		}
	}
}

// The entry that keeps an older image from connecting directly asks for an
// upstream proxy, so the process does not go on without one.
func TestMissingUpstreamProxyEndsTheProcess(t *testing.T) {
	cmd, _ := proxyCommand(t, "ARTEX_SCOPE_CIDRS=127.0.0.1/32,"+sandbox.EgressNeedsUpstream, sandbox.EnvEgressUpstreamProxy+"= ")
	out, err := cmd.CombinedOutput()
	if cmd.ProcessState.ExitCode() != 1 || !strings.Contains(string(out), sandbox.EnvEgressUpstreamProxy+" is empty") {
		t.Errorf("%v, output %q, want exit status 1 naming the setting", err, out)
	}
}

// The process sends the traffic of the task through the operator's proxy, and
// sends none once that proxy is gone.
func TestEgressProxyProcessUsesTheUpstreamProxy(t *testing.T) {
	// Loopback is refused as the address of an upstream proxy.
	var own string
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if p, err := netip.ParsePrefix(a.String()); err == nil && p.Addr().Is4() && !sandbox.IsNeverAllowedIP(p.Addr()) {
			own = p.Addr().String()
		}
	}
	if own == "" {
		t.Skip("this host has no address besides loopback")
	}
	upstream, err := net.Listen("tcp", net.JoinHostPort(own, "0"))
	if err != nil {
		t.Skipf("no listener on %s: %v", own, err)
	}
	defer upstream.Close()
	asked := make(chan string, 8)
	go func() {
		for {
			c, err := upstream.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				br := bufio.NewReader(c)
				r, err := http.ReadRequest(br)
				if err != nil {
					return
				}
				asked <- r.Method + " " + r.RequestURI
				_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\n\r\n")
				if _, err := http.ReadRequest(br); err == nil {
					_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: close\r\n\r\nthrough")
				}
			}()
		}
	}()
	var direct atomic.Int32
	target, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	go func() {
		for {
			c, err := target.Accept()
			if err != nil {
				return
			}
			direct.Add(1)
			c.Close()
		}
	}()

	cmd, addr := proxyCommand(t, fmt.Sprintf("%s=http://op:s3cr3t@%s", sandbox.EnvEgressUpstreamProxy, upstream.Addr()),
		"ARTEX_SCOPE_CIDRS=127.0.0.1/32,"+sandbox.EgressNeedsUpstream)
	var out strings.Builder
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	get := func() (int, string) {
		t.Helper()
		var c net.Conn
		for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(20 * time.Millisecond) {
			if c, err = net.Dial("tcp", addr); err == nil {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("the egress proxy does not listen: %v", err)
			}
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(20 * time.Second))
		fmt.Fprintf(c, "GET http://%s/ HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", target.Addr(), target.Addr())
		resp, err := http.ReadResponse(bufio.NewReader(c), nil)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(body)
	}
	if code, body := get(); code != 200 || body != "through" {
		t.Errorf("with the upstream proxy: %d %q", code, body)
	}
	if got, want := <-asked, "CONNECT "+target.Addr().String(); got != want {
		t.Errorf("the upstream proxy was asked for %q, want %q", got, want)
	}
	upstream.Close()
	if code, body := get(); code != http.StatusBadGateway || !strings.Contains(body, sandbox.EnvEgressUpstreamProxy) {
		t.Errorf("without the upstream proxy: %d %q, want 502 naming the setting", code, body)
	}
	if n := direct.Load(); n != 0 {
		t.Errorf("%d direct connections to the target", n)
	}
	_ = cmd.Process.Kill()
	_ = cmd.Wait()
	if s := out.String(); !strings.Contains(s, "upstream_proxy=true") || strings.Contains(s, "s3cr3t") || strings.Contains(s, upstream.Addr().String()) {
		t.Errorf("output of the process:\n%s", s)
	}
}

func TestInvalidPanelDialTokenEndsTheProcess(t *testing.T) {
	for _, env := range [][]string{
		{sandbox.EnvPanelDialPort + "=3130", sandbox.EnvPanelDialToken + "="},
		{sandbox.EnvPanelDialPort + "=3130", sandbox.EnvPanelDialToken + "=too-short"},
		{sandbox.EnvPanelDialToken + "=NOTHEX012345678901234567890123456789"},
	} {
		cmd, _ := proxyCommand(t, env...)
		out, err := cmd.CombinedOutput()
		if cmd.ProcessState.ExitCode() != 1 {
			t.Errorf("%v: %v, want exit status 1 (out=%q)", env, err, string(out))
		}
	}
}

func TestEgressProxyProcessServesAuthenticatedPanelDial(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, panelPort, _ := net.SplitHostPort(ln.Addr().String())
	_ = ln.Close()

	target, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	go func() {
		for {
			c, err := target.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 256)
				_, _ = conn.Read(buf)
				_, _ = io.WriteString(conn, "PANEL-DIAL-BINARY-OK")
			}(c)
		}
	}()

	logPath := filepath.Join(t.TempDir(), "egress.jsonl")
	token := strings.Repeat("0123456789abcdef", 4)
	wrong := strings.Repeat("fedcba9876543210", 4)
	cmd, _ := proxyCommand(t,
		"ARTEX_EGRESS_LOG_PATH="+logPath,
		sandbox.EnvPanelDialPort+"="+panelPort,
		sandbox.EnvPanelDialToken+"="+token,
	)
	var out strings.Builder
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})

	panelAddr := "127.0.0.1:" + panelPort
	deadline := time.Now().Add(20 * time.Second)
	for {
		c, derr := net.DialTimeout("tcp", panelAddr, 500*time.Millisecond)
		if derr == nil {
			_ = c.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("panel dial listener %s did not start: %v\noutput:\n%s", panelAddr, derr, out.String())
		}
		time.Sleep(25 * time.Millisecond)
	}

	if _, err := sandbox.DialPanelProxy(context.Background(), panelAddr, wrong, "rawhttp", target.Addr().String()); !errors.Is(err, sandbox.ErrPanelDialAuth) {
		t.Fatalf("wrong token err = %v, want ErrPanelDialAuth", err)
	}
	conn, err := sandbox.DialPanelProxy(context.Background(), panelAddr, token, "rawhttp", target.Addr().String())
	if err != nil {
		t.Fatalf("DialPanelProxy: %v", err)
	}
	_, _ = io.WriteString(conn, "HELLO")
	got, err := io.ReadAll(conn)
	_ = conn.Close()
	if err != nil || string(got) != "PANEL-DIAL-BINARY-OK" {
		t.Fatalf("reply = %q, err = %v, want PANEL-DIAL-BINARY-OK", string(got), err)
	}

	logDeadline := time.Now().Add(3 * time.Second)
	for {
		raw, _ := os.ReadFile(logPath)
		if strings.Contains(string(raw), `"protocol":"panel-rawhttp"`) && strings.Contains(string(raw), `"decision":"allow"`) {
			break
		}
		if time.Now().After(logDeadline) {
			t.Fatalf("egress.jsonl missing panel-rawhttp allow entry: %s", string(raw))
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// The list of tunnels is read next to the audit log that the runner names. Without
// that name the log is inside the task directory, and a list there would be one that
// the worker wrote.
func TestEgressProxyProcessReadsTunnelsNextToTheNamedLog(t *testing.T) {
	answer := func(text string) *httptest.Server {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, text) }))
		t.Cleanup(srv.Close)
		return srv
	}
	target, listener := answer("direct"), answer("tunnel")
	_, port, _ := net.SplitHostPort(listener.Listener.Addr().String())
	list := fmt.Sprintf(`{"worker":"127.0.0.1","tunnels":[{"type":"forward","port":%s,"to":%q}]}`, port, target.Listener.Addr())
	for _, named := range []bool{true, false} {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, sandbox.TunnelsFile), []byte(list), 0o644); err != nil {
			t.Fatal(err)
		}
		// A task ID that makes dir the task directory of the default path.
		env, want := []string{"ARTEX_EGRESS_LOG_PATH= ", "ARTEX_TASK_ID=../../.." + dir}, "direct"
		if named {
			env, want = []string{"ARTEX_EGRESS_LOG_PATH=" + filepath.Join(dir, "egress.jsonl")}, "tunnel"
		}
		cmd, addr := proxyCommand(t, env...)
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
			Proxy: http.ProxyURL(&url.URL{Scheme: "http", Host: addr}), DisableKeepAlives: true,
		}}
		var resp *http.Response
		var err error
		for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
			if resp, err = client.Get(target.URL); err == nil {
				break
			}
		}
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if string(body) != want {
			t.Errorf("log named %t: %s %q, want %q", named, resp.Status, body, want)
		}
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	}
}
