package main

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/sandbox"
)

type testADBServer struct {
	ln net.Listener

	failTransport  string
	failWaitFirst  string
	failWaitSecond string
	waitDelay      time.Duration

	mu       sync.Mutex
	reqs     []string
	trailing []byte
}

func startTestADBServer(t *testing.T) *testADBServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &testADBServer{ln: ln}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go s.serveConn(c)
		}
	}()
	t.Cleanup(func() { _ = ln.Close() })
	return s
}

func (s *testADBServer) record(req string) {
	s.mu.Lock()
	s.reqs = append(s.reqs, req)
	s.mu.Unlock()
}

func (s *testADBServer) snapshot() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.reqs...)
}

func (s *testADBServer) trailingSnapshot() []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]byte(nil), s.trailing...)
}

func (s *testADBServer) captureTrailing(c net.Conn) {
	_ = c.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	extra, _ := io.ReadAll(c)
	if len(extra) > 0 {
		s.mu.Lock()
		s.trailing = append(s.trailing, extra...)
		s.mu.Unlock()
	}
}

func (s *testADBServer) serveConn(c net.Conn) {
	defer c.Close()
	req, err := sandbox.ADBReadRequest(c)
	if err != nil {
		return
	}
	s.record(string(req))
	switch {
	case string(req) == "host:version":
		_ = sandbox.ADBWriteOK(c, []byte("0029"))
		s.captureTrailing(c)
	case strings.HasPrefix(string(req), "host-serial:") && strings.Contains(string(req), ":wait-for-"):
		if s.failWaitFirst != "" {
			_ = sandbox.ADBWriteFail(c, s.failWaitFirst)
			s.captureTrailing(c)
			return
		}
		_, _ = c.Write([]byte("OKAY"))
		if s.waitDelay > 0 {
			time.Sleep(s.waitDelay)
		}
		if s.failWaitSecond != "" {
			_ = sandbox.ADBWriteFail(c, s.failWaitSecond)
		} else {
			_, _ = c.Write([]byte("OKAY"))
		}
		s.captureTrailing(c)
	case string(req) == "host:features" || strings.HasPrefix(string(req), "host-serial:"):
		_ = sandbox.ADBWriteOK(c, []byte("shell_v2,cmd"))
		s.captureTrailing(c)
	case string(req) == "host:devices" || string(req) == "host:devices-l":
		_ = sandbox.ADBWriteOK(c, []byte("dev-1\tdevice product:a model:a\nother\tdevice product:b model:b\n"))
	case strings.HasPrefix(string(req), "host:tport:serial:"):
		if s.failTransport != "" {
			_ = sandbox.ADBWriteFail(c, s.failTransport)
			s.captureTrailing(c)
			return
		}
		_, _ = c.Write([]byte("OKAY"))
		_, _ = c.Write([]byte{1, 0, 0, 0, 0, 0, 0, 0})
		s.serveNext(c)
	case strings.HasPrefix(string(req), "host:transport:"):
		if s.failTransport != "" {
			_ = sandbox.ADBWriteFail(c, s.failTransport)
			s.captureTrailing(c)
			return
		}
		_, _ = c.Write([]byte("OKAY"))
		s.serveNext(c)
	default:
		_ = sandbox.ADBWriteFail(c, "fake: unexpected "+string(req))
	}
}

func (s *testADBServer) serveNext(c net.Conn) {
	req, err := sandbox.ADBReadRequest(c)
	if err != nil {
		return
	}
	s.record(string(req))
	switch {
	case string(req) == "host:features":
		_ = sandbox.ADBWriteOK(c, []byte("shell_v2,cmd"))
		s.captureTrailing(c)
	case strings.HasPrefix(string(req), "shell"):
		_, _ = c.Write([]byte("OKAYuid=0\n"))
	case strings.HasPrefix(string(req), "exec:"):
		_, _ = c.Write([]byte("OKAYPNG"))
	case strings.HasPrefix(string(req), "tcp:") || strings.HasPrefix(string(req), "localabstract:"):
		_, _ = c.Write([]byte("OKAY"))
		_, _ = io.Copy(c, c)
	default:
		_, _ = c.Write([]byte("FAIL000efake: service denied"))
	}
}

type testSocksProxy struct {
	ln net.Listener

	mu      sync.Mutex
	targets []string
}

func (p *testSocksProxy) targetSnapshot() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string(nil), p.targets...)
}

func startTestSocks(t *testing.T) *testSocksProxy {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &testSocksProxy{ln: ln}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go p.handle(c)
		}
	}()
	t.Cleanup(func() { _ = ln.Close() })
	return p
}

func (p *testSocksProxy) handle(c net.Conn) {
	defer c.Close()
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(c, hdr); err != nil || hdr[0] != 0x05 {
		return
	}
	methods := make([]byte, int(hdr[1]))
	if _, err := io.ReadFull(c, methods); err != nil {
		return
	}
	_, _ = c.Write([]byte{0x05, 0x00})
	req := make([]byte, 4)
	if _, err := io.ReadFull(c, req); err != nil || req[0] != 0x05 || req[1] != 0x01 {
		return
	}
	var host string
	switch req[3] {
	case 0x01:
		b := make([]byte, 4)
		if _, err := io.ReadFull(c, b); err != nil {
			return
		}
		host = net.IP(b).String()
	case 0x04:
		b := make([]byte, 16)
		if _, err := io.ReadFull(c, b); err != nil {
			return
		}
		host = net.IP(b).String()
	default:
		return
	}
	portBuf := make([]byte, 2)
	if _, err := io.ReadFull(c, portBuf); err != nil {
		return
	}
	port := int(binary.BigEndian.Uint16(portBuf))
	target := net.JoinHostPort(host, strconv.Itoa(port))
	p.mu.Lock()
	p.targets = append(p.targets, target)
	p.mu.Unlock()
	up, err := net.DialTimeout("tcp", target, 2*time.Second)
	if err != nil {
		_, _ = c.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	defer up.Close()
	_, _ = c.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(up, c)
		if tc, ok := up.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(c, up)
		if tc, ok := c.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		done <- struct{}{}
	}()
	<-done
	<-done
}

func startTestBroker(t *testing.T) (adb *testADBServer, socks *testSocksProxy, addr string, b *broker) {
	t.Helper()
	adb = startTestADBServer(t)
	socks = startTestSocks(t)
	ep := adb.ln.Addr().(*net.TCPAddr)
	endpoint := netip.MustParseAddrPort(net.JoinHostPort(ep.IP.String(), strconv.Itoa(ep.Port)))
	b = &broker{
		endpoint:  endpoint,
		proxyAddr: socks.ln.Addr().String(),
		serial:    "dev-1",
		forwards:  map[int]*forward{},
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go b.serve(ln)
	return adb, socks, ln.Addr().String(), b
}

func dialBroker(t *testing.T, addr string) net.Conn {
	t.Helper()
	c, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func brokerSend(t *testing.T, c net.Conn, req string) {
	t.Helper()
	if err := sandbox.ADBWriteRequest(c, []byte(req)); err != nil {
		t.Fatal(err)
	}
}

func brokerReadStatus(t *testing.T, c net.Conn) string {
	t.Helper()
	var st [4]byte
	if _, err := io.ReadFull(c, st[:]); err != nil {
		t.Fatal(err)
	}
	return string(st[:])
}

func brokerReadFail(t *testing.T, c net.Conn) string {
	t.Helper()
	payload, err := sandbox.ADBReadLengthPayload(c)
	if err != nil {
		t.Fatal(err)
	}
	return string(payload)
}

func TestBrokerRejectsDangerousHostAndDeviceCommands(t *testing.T) {
	adb, socks, addr, _ := startTestBroker(t)

	c := dialBroker(t, addr)
	brokerSend(t, c, "host:kill")
	if st := brokerReadStatus(t, c); st != "FAIL" {
		t.Fatalf("host:kill status = %q", st)
	}
	_ = brokerReadFail(t, c)
	if got := adb.snapshot(); len(got) != 0 {
		t.Fatalf("host:kill reached the ADB server: %v", got)
	}
	if got := socks.targetSnapshot(); len(got) != 0 {
		t.Fatalf("host:kill dialed the proxy: %v", got)
	}

	c2 := dialBroker(t, addr)
	brokerSend(t, c2, "host:tport:serial:other")
	if st := brokerReadStatus(t, c2); st != "FAIL" {
		t.Fatalf("other-device status = %q", st)
	}
	_ = brokerReadFail(t, c2)
	if got := adb.snapshot(); len(got) != 0 {
		t.Fatalf("another device transport reached the ADB server: %v", got)
	}

	c3 := dialBroker(t, addr)
	brokerSend(t, c3, "host:tport:serial:dev-1")
	ack := make([]byte, 12)
	if _, err := io.ReadFull(c3, ack); err != nil || string(ack[:4]) != "OKAY" {
		t.Fatalf("tport ack = %q, %v", ack, err)
	}
	brokerSend(t, c3, "tcpip:5555")
	if st := brokerReadStatus(t, c3); st != "FAIL" {
		t.Fatalf("tcpip status = %q", st)
	}
	_ = brokerReadFail(t, c3)
	for _, req := range adb.snapshot() {
		if req == "tcpip:5555" {
			t.Fatal("tcpip reached the ADB server")
		}
	}

	c4 := dialBroker(t, addr)
	brokerSend(t, c4, "host:tport:serial:dev-1")
	if _, err := io.ReadFull(c4, ack); err != nil {
		t.Fatal(err)
	}
	brokerSend(t, c4, "reboot:")
	if st := brokerReadStatus(t, c4); st != "FAIL" {
		t.Fatalf("reboot status = %q", st)
	}
	_ = brokerReadFail(t, c4)
}

func TestBrokerFiltersDevicesAndAllowsShell(t *testing.T) {
	adb, _, addr, _ := startTestBroker(t)

	c := dialBroker(t, addr)
	brokerSend(t, c, "host:devices-l")
	if st := brokerReadStatus(t, c); st != "OKAY" {
		t.Fatalf("devices status = %q", st)
	}
	payload, err := sandbox.ADBReadLengthPayload(c)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(payload), "dev-1") || strings.Contains(string(payload), "other") {
		t.Fatalf("devices payload = %q", payload)
	}

	c2 := dialBroker(t, addr)
	brokerSend(t, c2, "host:tport:serial:dev-1")
	if _, err := io.ReadFull(c2, make([]byte, 12)); err != nil {
		t.Fatal(err)
	}
	brokerSend(t, c2, "shell,id")
	if st := brokerReadStatus(t, c2); st != "OKAY" {
		t.Fatalf("shell status = %q", st)
	}
	out := make([]byte, len("uid=0\n"))
	if _, err := io.ReadFull(c2, out); err != nil {
		t.Fatal(err)
	}
	if string(out) != "uid=0\n" {
		t.Fatalf("shell output = %q", out)
	}
	_ = adb
}

func TestBrokerLocalForwardThroughSOCKS5(t *testing.T) {
	adb, socks, addr, _ := startTestBroker(t)

	c := dialBroker(t, addr)
	brokerSend(t, c, "host:tport:serial:dev-1")
	if _, err := io.ReadFull(c, make([]byte, 12)); err != nil {
		t.Fatal(err)
	}
	brokerSend(t, c, "host:forward:tcp:0;tcp:27042")
	if st := brokerReadStatus(t, c); st != "OKAY" {
		t.Fatalf("forward ack = %q", st)
	}
	if st := brokerReadStatus(t, c); st != "OKAY" {
		t.Fatalf("forward reply = %q", st)
	}
	payload, err := sandbox.ADBReadLengthPayload(c)
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(string(payload))
	if err != nil || port <= 0 || port > 65535 {
		t.Fatalf("forward port = %q", payload)
	}

	conn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), 2*time.Second)
	if err != nil {
		t.Fatalf("dial local forward: %v", err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	echo := make([]byte, 4)
	if _, err := io.ReadFull(conn, echo); err != nil {
		t.Fatalf("read forward echo: %v", err)
	}
	if string(echo) != "ping" {
		t.Fatalf("forward echo = %q", echo)
	}

	// Every upstream connection must go to the exact configured ADB endpoint
	// through SOCKS5, never directly.
	wantTarget := adb.ln.Addr().String()
	seenTarget := false
	for _, target := range socks.targetSnapshot() {
		if target != wantTarget {
			t.Fatalf("SOCKS5 CONNECT target = %q, want %q", target, wantTarget)
		}
		seenTarget = true
	}
	if !seenTarget {
		t.Fatal("forward tunnel did not use the SOCKS5 proxy")
	}

	lc := dialBroker(t, addr)
	brokerSend(t, lc, "host:list-forward")
	if st := brokerReadStatus(t, lc); st != "OKAY" {
		t.Fatalf("list-forward status = %q", st)
	}
	list, err := sandbox.ADBReadLengthPayload(lc)
	if err != nil {
		t.Fatal(err)
	}
	want := "dev-1 tcp:" + strconv.Itoa(port) + " tcp:27042\n"
	if string(list) != want {
		t.Fatalf("list-forward = %q, want %q", list, want)
	}

	kc := dialBroker(t, addr)
	brokerSend(t, kc, "host:tport:serial:dev-1")
	if _, err := io.ReadFull(kc, make([]byte, 12)); err != nil {
		t.Fatal(err)
	}
	brokerSend(t, kc, "host:killforward:tcp:"+strconv.Itoa(port))
	killAck := make([]byte, 8)
	if _, err := io.ReadFull(kc, killAck); err != nil {
		t.Fatal(err)
	}
	if string(killAck) != "OKAYOKAY" {
		t.Fatalf("killforward ack = %q", killAck)
	}
	if conn2, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), 300*time.Millisecond); err == nil {
		_ = conn2.Close()
		t.Fatal("forward listener still accepts after killforward")
	}
}

func TestBrokerTopLevelForwardNorebindAndWrongSerial(t *testing.T) {
	adb, socks, addr, _ := startTestBroker(t)

	// Top-level host-serial:<serial>:forward without transport switch (real AOSP adb).
	c := dialBroker(t, addr)
	brokerSend(t, c, "host-serial:dev-1:forward:tcp:0;tcp:27042")
	if st := brokerReadStatus(t, c); st != "OKAY" {
		t.Fatalf("forward ack = %q", st)
	}
	if st := brokerReadStatus(t, c); st != "OKAY" {
		t.Fatalf("forward reply = %q", st)
	}
	payload, err := sandbox.ADBReadLengthPayload(c)
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(string(payload))
	if err != nil || port <= 0 {
		t.Fatalf("forward port = %q", payload)
	}

	// Tunnel works through SOCKS5.
	conn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), 2*time.Second)
	if err != nil {
		t.Fatalf("dial top-level forward: %v", err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	echo := make([]byte, 4)
	if _, err := io.ReadFull(conn, echo); err != nil || string(echo) != "ping" {
		t.Fatalf("forward echo = %q, %v", echo, err)
	}

	// host-serial:<serial>:list-forward lists it.
	lc := dialBroker(t, addr)
	brokerSend(t, lc, "host-serial:dev-1:list-forward")
	if st := brokerReadStatus(t, lc); st != "OKAY" {
		t.Fatalf("list-forward status = %q", st)
	}
	list, err := sandbox.ADBReadLengthPayload(lc)
	if err != nil {
		t.Fatal(err)
	}
	want := "dev-1 tcp:" + strconv.Itoa(port) + " tcp:27042\n"
	if string(list) != want {
		t.Fatalf("list-forward = %q, want %q", list, want)
	}

	// norebind: must FAIL when port is already bound.
	nr := dialBroker(t, addr)
	brokerSend(t, nr, "host-serial:dev-1:forward:norebind:tcp:"+strconv.Itoa(port)+";tcp:27043")
	if st := brokerReadStatus(t, nr); st != "FAIL" {
		t.Fatalf("norebind status = %q, want FAIL", st)
	}
	_ = brokerReadFail(t, nr)

	// Without norebind:, rebinding cleanly replaces the forward target.
	rb := dialBroker(t, addr)
	brokerSend(t, rb, "host-serial:dev-1:forward:tcp:"+strconv.Itoa(port)+";tcp:27043")
	if st := brokerReadStatus(t, rb); st != "OKAY" {
		t.Fatalf("rebind ack = %q", st)
	}
	if st := brokerReadStatus(t, rb); st != "OKAY" {
		t.Fatalf("rebind reply = %q", st)
	}
	if gotPort, err := sandbox.ADBReadLengthPayload(rb); err != nil || string(gotPort) != strconv.Itoa(port) {
		t.Fatalf("rebind port = %q, %v", gotPort, err)
	}
	lc2 := dialBroker(t, addr)
	brokerSend(t, lc2, "host-serial:dev-1:list-forward")
	if st := brokerReadStatus(t, lc2); st != "OKAY" {
		t.Fatalf("list-forward after rebind status = %q", st)
	}
	list2, err := sandbox.ADBReadLengthPayload(lc2)
	if err != nil {
		t.Fatal(err)
	}
	want2 := "dev-1 tcp:" + strconv.Itoa(port) + " tcp:27043\n"
	if string(list2) != want2 {
		t.Fatalf("list-forward after rebind = %q, want %q", list2, want2)
	}

	// Wrong serial host-serial:<other>:* must be strictly denied.
	for _, badReq := range []string{
		"host-serial:other:forward:tcp:0;tcp:27042",
		"host-serial:other:list-forward",
		"host-serial:other:killforward:tcp:" + strconv.Itoa(port),
		"host-serial:other:killforward-all",
	} {
		bc := dialBroker(t, addr)
		brokerSend(t, bc, badReq)
		if st := brokerReadStatus(t, bc); st != "FAIL" {
			t.Fatalf("%q status = %q, want FAIL", badReq, st)
		}
		_ = brokerReadFail(t, bc)
	}

	// Top-level host-serial:<serial>:killforward removes listener.
	kc := dialBroker(t, addr)
	brokerSend(t, kc, "host-serial:dev-1:killforward:tcp:"+strconv.Itoa(port))
	killAck := make([]byte, 8)
	if _, err := io.ReadFull(kc, killAck); err != nil || string(killAck) != "OKAYOKAY" {
		t.Fatalf("killforward ack = %q, %v", killAck, err)
	}
	if conn2, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), 300*time.Millisecond); err == nil {
		_ = conn2.Close()
		t.Fatal("forward listener still accepts after top-level killforward")
	}

	// Top-level host:forward and host:killforward-all also work without transport switch.
	hf := dialBroker(t, addr)
	brokerSend(t, hf, "host:forward:tcp:0;tcp:27044")
	if st := brokerReadStatus(t, hf); st != "OKAY" {
		t.Fatalf("host:forward ack = %q", st)
	}
	if st := brokerReadStatus(t, hf); st != "OKAY" {
		t.Fatalf("host:forward reply = %q", st)
	}
	port2Raw, err := sandbox.ADBReadLengthPayload(hf)
	if err != nil {
		t.Fatal(err)
	}
	ka := dialBroker(t, addr)
	brokerSend(t, ka, "host:killforward-all")
	if _, err := io.ReadFull(ka, killAck); err != nil || string(killAck) != "OKAYOKAY" {
		t.Fatalf("host:killforward-all ack = %q, %v", killAck, err)
	}
	if conn3, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", string(port2Raw)), 300*time.Millisecond); err == nil {
		_ = conn3.Close()
		t.Fatal("forward listener still accepts after host:killforward-all")
	}

	for _, req := range adb.snapshot() {
		if strings.Contains(req, "forward") {
			t.Fatalf("forward command reached upstream ADB server: %v", adb.snapshot())
		}
	}
	_ = socks
}

func TestBrokerStopsOnUpstreamTransportFail(t *testing.T) {
	adb, _, addr, _ := startTestBroker(t)
	adb.failTransport = "device not found"

	c := dialBroker(t, addr)
	var buf bytes.Buffer
	_ = sandbox.ADBWriteRequest(&buf, []byte("host:tport:serial:dev-1"))
	_ = sandbox.ADBWriteRequest(&buf, []byte("host:forward:tcp:0;tcp:27042"))
	if _, err := c.Write(buf.Bytes()); err != nil {
		t.Fatal(err)
	}
	if st := brokerReadStatus(t, c); st != "FAIL" {
		t.Fatalf("transport fail status = %q", st)
	}
	if msg := brokerReadFail(t, c); msg != "device not found" {
		t.Fatalf("transport fail msg = %q", msg)
	}
	var b [1]byte
	if _, err := c.Read(b[:]); err == nil {
		t.Fatal("expected broker to close connection after upstream transport FAIL")
	}
	// Verify the pipelined forward did NOT register.
	lc := dialBroker(t, addr)
	brokerSend(t, lc, "host:list-forward")
	if st := brokerReadStatus(t, lc); st != "OKAY" {
		t.Fatalf("list-forward status = %q", st)
	}
	if list, err := sandbox.ADBReadLengthPayload(lc); err != nil || len(list) != 0 {
		t.Fatalf("unexpected forwards registered after transport FAIL: %q, %v", list, err)
	}
}

func TestBrokerSingleShotDoesNotForwardTrailingBytes(t *testing.T) {
	adb, _, addr, _ := startTestBroker(t)

	c := dialBroker(t, addr)
	var buf bytes.Buffer
	_ = sandbox.ADBWriteRequest(&buf, []byte("host:version"))
	_ = sandbox.ADBWriteRequest(&buf, []byte("host:kill"))
	if _, err := c.Write(buf.Bytes()); err != nil {
		t.Fatal(err)
	}
	if st := brokerReadStatus(t, c); st != "OKAY" {
		t.Fatalf("version status = %q", st)
	}
	if payload, err := sandbox.ADBReadLengthPayload(c); err != nil || string(payload) != "0029" {
		t.Fatalf("version = %q, %v", payload, err)
	}
	var b [1]byte
	if _, err := c.Read(b[:]); err == nil {
		t.Fatal("expected broker to close after single-shot host:version")
	}
	time.Sleep(250 * time.Millisecond)
	if extra := adb.trailingSnapshot(); len(extra) != 0 {
		t.Fatalf("pipelined bytes after host:version reached upstream: %q", extra)
	}
}

func TestBrokerDeniesReverseService(t *testing.T) {
	adb, _, addr, _ := startTestBroker(t)

	c := dialBroker(t, addr)
	brokerSend(t, c, "host:tport:serial:dev-1")
	if _, err := io.ReadFull(c, make([]byte, 12)); err != nil {
		t.Fatal(err)
	}
	brokerSend(t, c, "reverse:forward:tcp:9000;tcp:5037")
	if st := brokerReadStatus(t, c); st != "FAIL" {
		t.Fatalf("reverse status = %q, want FAIL", st)
	}
	_ = brokerReadFail(t, c)
	for _, req := range adb.snapshot() {
		if strings.HasPrefix(req, "reverse:") {
			t.Fatalf("reverse command reached upstream ADB server: %v", adb.snapshot())
		}
	}
}

func TestBrokerWaitForDevicePinsSerialAndBlocksPipelining(t *testing.T) {
	adb, _, addr, _ := startTestBroker(t)
	adb.waitDelay = 15 * time.Millisecond

	cases := []struct {
		clientReq string
		wantUp    string
	}{
		{"host-serial:dev-1:wait-for-any-device", "host-serial:dev-1:wait-for-any-device"},
		{"host-serial:dev-1:wait-for-device", "host-serial:dev-1:wait-for-device"},
		{"host-serial:dev-1:wait-for-usb-device", "host-serial:dev-1:wait-for-usb-device"},
		{"host-serial:dev-1:wait-for-local-device", "host-serial:dev-1:wait-for-local-device"},
		{"host:wait-for-any-device", "host-serial:dev-1:wait-for-any-device"},
		{"host:wait-for-device", "host-serial:dev-1:wait-for-device"},
		{"host:wait-for-usb-device", "host-serial:dev-1:wait-for-usb-device"},
		{"host:wait-for-local-device", "host-serial:dev-1:wait-for-local-device"},
	}

	for _, tc := range cases {
		t.Run(tc.clientReq, func(t *testing.T) {
			before := len(adb.snapshot())
			c := dialBroker(t, addr)
			var buf bytes.Buffer
			_ = sandbox.ADBWriteRequest(&buf, []byte(tc.clientReq))
			_ = sandbox.ADBWriteRequest(&buf, []byte("host:kill"))
			if _, err := c.Write(buf.Bytes()); err != nil {
				t.Fatal(err)
			}
			if st := brokerReadStatus(t, c); st != "OKAY" {
				t.Fatalf("first status = %q, want OKAY", st)
			}
			if st := brokerReadStatus(t, c); st != "OKAY" {
				t.Fatalf("second status = %q, want OKAY", st)
			}
			var b [1]byte
			if _, err := c.Read(b[:]); err == nil {
				t.Fatal("expected broker to close after second OKAY")
			}
			reqs := adb.snapshot()[before:]
			if len(reqs) != 1 || reqs[0] != tc.wantUp {
				t.Fatalf("upstream reqs = %v, want [%s]", reqs, tc.wantUp)
			}
		})
	}
	time.Sleep(250 * time.Millisecond)
	if extra := adb.trailingSnapshot(); len(extra) != 0 {
		t.Fatalf("pipelined bytes after wait-for-device reached upstream: %q", extra)
	}

	// Wrong serial and unsupported wait-for targets must be denied without
	// reaching upstream.
	beforeDenied := len(adb.snapshot())
	for _, bad := range []string{
		"host-serial:other:wait-for-any-device",
		"host-serial:other:wait-for-device",
		"host:wait-for-any-bootloader",
		"host-serial:dev-1:wait-for-any-recovery",
	} {
		c := dialBroker(t, addr)
		brokerSend(t, c, bad)
		if st := brokerReadStatus(t, c); st != "FAIL" {
			t.Fatalf("%s status = %q, want FAIL", bad, st)
		}
		_ = brokerReadFail(t, c)
	}
	if got := adb.snapshot()[beforeDenied:]; len(got) != 0 {
		t.Fatalf("denied wait-for requests reached upstream: %v", got)
	}

	// Upstream second-phase FAIL is relayed to client.
	adb.failWaitSecond = "emulator offline"
	c := dialBroker(t, addr)
	brokerSend(t, c, "host:wait-for-any-device")
	if st := brokerReadStatus(t, c); st != "OKAY" {
		t.Fatalf("first status = %q, want OKAY", st)
	}
	if st := brokerReadStatus(t, c); st != "FAIL" {
		t.Fatalf("second status = %q, want FAIL", st)
	}
	if msg := brokerReadFail(t, c); msg != "emulator offline" {
		t.Fatalf("fail msg = %q, want emulator offline", msg)
	}
}
