// Command artex-adb-relay is the worker-side TCP relay for Android Debug
// Bridge traffic. It listens on a loopback address inside the task worker and,
// for every accepted connection, opens one SOCKS5 CONNECT through the task
// egress proxy (ALL_PROXY) to a single configured ADB endpoint (ip:port). An
// adb client in the worker then uses 127.0.0.1:<listen port> as its ADB server
// socket (ADB_SERVER_SOCKET=tcp:127.0.0.1:<port>), so every ADB byte passes
// the task egress policy and its audit log while the worker keeps no direct
// route to the endpoint.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/Autumn-27/artex/sandbox"
)

const (
	dialTimeout = 10 * time.Second
)

func main() {
	listen := flag.String("listen", "127.0.0.1:5037", "loopback address to listen on")
	endpointArg := flag.String("endpoint", os.Getenv("ARTEX_ADB_ENDPOINT"), "ADB endpoint ip:port to tunnel to")
	proxyArg := flag.String("proxy", "", "SOCKS5 proxy URL (default: ALL_PROXY)")
	flag.Parse()

	if err := validateListen(*listen); err != nil {
		fmt.Fprintln(os.Stderr, "artex-adb-relay:", err)
		os.Exit(2)
	}
	endpoint, err := parseEndpoint(*endpointArg)
	if err != nil {
		fmt.Fprintln(os.Stderr, "artex-adb-relay:", err)
		os.Exit(2)
	}
	proxyAddr, err := resolveProxy(*proxyArg, os.Getenv)
	if err != nil {
		fmt.Fprintln(os.Stderr, "artex-adb-relay:", err)
		os.Exit(2)
	}
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		fmt.Fprintln(os.Stderr, "artex-adb-relay: listen:", err)
		os.Exit(1)
	}
	defer ln.Close()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
	fmt.Fprintf(os.Stderr, "artex-adb-relay: listening on %s -> %s via %s\n", ln.Addr(), endpoint, proxyAddr)
	acceptLoop(ln, endpoint, proxyAddr)
}

func validateListen(addr string) error {
	host, _, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		return fmt.Errorf("invalid listen address %q: %w", addr, err)
	}
	ip, err := netip.ParseAddr(strings.Trim(host, "[]"))
	if err != nil || !ip.IsLoopback() {
		return fmt.Errorf("listen address %q must be a loopback IP (127.0.0.1 or ::1)", addr)
	}
	return nil
}

func parseEndpoint(raw string) (netip.AddrPort, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return netip.AddrPort{}, errors.New("no ADB endpoint: set -endpoint or ARTEX_ADB_ENDPOINT to ip:port")
	}
	host, portStr, err := net.SplitHostPort(s)
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("ADB endpoint %q is not ip:port", s)
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("ADB endpoint %q must be an IP literal (no hostname)", s)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		return netip.AddrPort{}, fmt.Errorf("ADB endpoint %q has an invalid port", s)
	}
	return netip.AddrPortFrom(addr.Unmap().WithZone(""), uint16(port)), nil
}

func resolveProxy(flagValue string, getenv func(string) string) (string, error) {
	raw := strings.TrimSpace(flagValue)
	if raw == "" {
		raw = strings.TrimSpace(getenv("ALL_PROXY"))
	}
	if raw == "" {
		raw = strings.TrimSpace(getenv("all_proxy"))
	}
	if raw == "" {
		return "", errors.New("ALL_PROXY is not set")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" {
		return "", errors.New("ALL_PROXY is not a socks5h://host:port address")
	}
	if s := strings.ToLower(u.Scheme); s != "socks5h" && s != "socks5" {
		return "", fmt.Errorf("ALL_PROXY scheme %q is not socks5h", u.Scheme)
	}
	port := u.Port()
	if port == "" {
		port = "1080"
	}
	return net.JoinHostPort(u.Hostname(), port), nil
}

func acceptLoop(ln net.Listener, endpoint netip.AddrPort, proxyAddr string) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		go handleConn(conn, endpoint, proxyAddr)
	}
}

func handleConn(client net.Conn, endpoint netip.AddrPort, proxyAddr string) {
	defer client.Close()
	up, err := sandbox.ADBDialSOCKS5(proxyAddr, endpoint, dialTimeout)
	if err != nil {
		fmt.Fprintf(os.Stderr, "artex-adb-relay: connect %s via %s: %v\n", endpoint, proxyAddr, err)
		return
	}
	defer up.Close()
	relayBidirectional(client, up)
}

func relayBidirectional(client, upstream net.Conn) {
	done := make(chan struct{}, 2)
	copyFn := func(dst, src net.Conn) {
		_, _ = io.Copy(dst, src)
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
		done <- struct{}{}
	}
	go copyFn(upstream, client)
	go copyFn(client, upstream)
	<-done
	<-done
}
