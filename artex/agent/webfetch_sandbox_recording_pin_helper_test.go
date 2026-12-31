package agent

import (
	"net"
	"testing"

	"github.com/Autumn-27/artex/internal/testnet"
	"github.com/Autumn-27/artex/traffic"
)

// registerRealRecordingProxy starts a recording proxy and registers it as the
// panel does at startup (server.NewManager).
func registerRealRecordingProxy(t *testing.T) *traffic.Traffic {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	tr, err := openTestTraffic(t, t.TempDir(), addr)
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = tr.Start() }()
	t.Cleanup(func() { _ = tr.Close() })
	testnet.WaitListening(t, addr)
	SetSandboxRecordingProxy(tr.ProxyAddr(), tr.PinUpstream)
	SetRecordingProxyTaskURL(tr.TaskProxyURL)
	SetRecordingProxyPanelURL(tr.PanelProxyURL)
	t.Cleanup(func() { SetSandboxRecordingProxy("", nil) })
	return tr
}
