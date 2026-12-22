package main

import (
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"
)

func TestValidateListen(t *testing.T) {
	for _, ok := range []string{"127.0.0.1:5037", "[::1]:5037"} {
		if err := validateListen(ok); err != nil {
			t.Errorf("validateListen(%q) = %v", ok, err)
		}
	}
	for _, bad := range []string{"0.0.0.0:5037", "172.22.1.1:5037", "localhost:5037", "127.0.0.1"} {
		if err := validateListen(bad); err == nil {
			t.Errorf("validateListen(%q) = nil, want error", bad)
		}
	}
}

func TestParseEndpoint(t *testing.T) {
	ep, err := parseEndpoint("10.0.0.5:5555")
	if err != nil || ep.String() != "10.0.0.5:5555" {
		t.Fatalf("parseEndpoint = %v, %v", ep, err)
	}
	for _, bad := range []string{"", "10.0.0.5", "emulator.local:5555", "10.0.0.5:0", "10.0.0.5:http", "10.0.0.5:70000"} {
		if _, err := parseEndpoint(bad); err == nil {
			t.Errorf("parseEndpoint(%q) = nil error", bad)
		}
	}
}

func TestResolveProxy(t *testing.T) {
	get := func(k string) string {
		if k == "ALL_PROXY" {
			return "socks5h://artex-egress-1:1080"
		}
		return ""
	}
	got, err := resolveProxy("", get)
	if err != nil || got != "artex-egress-1:1080" {
		t.Fatalf("resolveProxy = %q, %v", got, err)
	}
	badGet := func(string) string { return "http://proxy:8080" }
	if _, err := resolveProxy("", badGet); err == nil {
		t.Fatal("http ALL_PROXY must be rejected")
	}
}

func TestRelayThroughSOCKS5(t *testing.T) {
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}(c)
		}
	}()

	type dst struct {
		host string
		port int
	}
	seen := make(chan dst, 4)
	socksLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer socksLn.Close()
	go func() {
		for {
			c, err := socksLn.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				hdr := make([]byte, 2)
				if _, err := io.ReadFull(c, hdr); err != nil {
					return
				}
				if _, err := io.ReadFull(c, make([]byte, int(hdr[1]))); err != nil {
					return
				}
				if _, err := c.Write([]byte{0x05, 0x00}); err != nil {
					return
				}
				req := make([]byte, 4)
				if _, err := io.ReadFull(c, req); err != nil {
					return
				}
				if req[0] != 0x05 || req[1] != 0x01 {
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
				pb := make([]byte, 2)
				if _, err := io.ReadFull(c, pb); err != nil {
					return
				}
				seen <- dst{host: host, port: int(binary.BigEndian.Uint16(pb))}
				up, err := net.Dial("tcp", echoLn.Addr().String())
				if err != nil {
					return
				}
				defer up.Close()
				_, _ = c.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
				go io.Copy(up, c)
				_, _ = io.Copy(c, up)
			}(c)
		}
	}()

	relayLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer relayLn.Close()
	endpoint := netip.MustParseAddrPort("10.11.12.13:5555")
	go acceptLoop(relayLn, endpoint, socksLn.Addr().String())

	c, err := net.DialTimeout("tcp", relayLn.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.Write([]byte("hello-adb")); err != nil {
		t.Fatal(err)
	}
	_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, len("hello-adb"))
	if _, err := io.ReadFull(c, buf); err != nil {
		t.Fatalf("read echo: %v", err)
	}
	if string(buf) != "hello-adb" {
		t.Fatalf("echo = %q", buf)
	}
	select {
	case d := <-seen:
		if d.host != "10.11.12.13" || d.port != 5555 {
			t.Fatalf("relay asked proxy for %s:%d, want 10.11.12.13:5555", d.host, d.port)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("fake proxy saw no CONNECT")
	}
}
