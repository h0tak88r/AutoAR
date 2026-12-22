package server

import (
	"context"
	"net"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

// gateListener reports each accepted connection on started and holds it until
// release is closed.
func gateListener(t *testing.T) (addr string, started <-chan struct{}, release chan struct{}) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	st, rel := make(chan struct{}, 8), make(chan struct{})
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			st <- struct{}{}
			go func() { <-rel; c.Close() }()
		}
	}()
	return ln.Addr().String(), st, rel
}

// POST /api/proxy-pool/{id}/check probes a stored entry and stores the
// result; the echo URL comes from Settings, masked there, never from the
// request; no response carries the address.
func TestProxyPoolCheckAPI(t *testing.T) {
	s, _, request := trafficEvidenceServer(t)
	pg := s.m.PG()
	clean := func() {
		pg.Exec(`DELETE FROM proxy_pool WHERE label LIKE 't-ppchk-%'`)
		pg.Exec(`DELETE FROM settings WHERE key=$1`, settingProxyCheckURL)
	}
	clean()
	t.Cleanup(clean)
	serverTLS, pool := testTLS(t)
	trustTestTLS(t, pool)
	const echoToken = "echo-token-0002"
	path := func(id int64) string { return "/api/proxy-pool/" + strconv.FormatInt(id, 10) + "/check" }
	create := func(label, addr string) proxyPoolDTO {
		t.Helper()
		resp := request("POST", "/api/proxy-pool", `{"label":"`+label+`","address":"`+addr+`"}`)
		if resp.Code != 200 {
			t.Fatalf("create %s: HTTP %d %s", label, resp.Code, resp.Body.String())
		}
		return decodeProxyPoolDTO(t, resp.Body.Bytes())
	}
	leaks := func(body string) bool {
		return strings.Contains(body, checkSecret) || strings.Contains(body, "127.0.0.1") || strings.Contains(body, echoToken)
	}
	check := func(id int64, want int) proxyPoolDTO {
		t.Helper()
		resp := request("POST", path(id), "")
		if resp.Code != want || leaks(resp.Body.String()) {
			t.Fatalf("check %d: HTTP %d (want %d), or the address returned: %s", id, resp.Code, want, resp.Body.String())
		}
		if want != 200 {
			return proxyPoolDTO{}
		}
		return decodeProxyPoolDTO(t, resp.Body.Bytes())
	}

	// No echo URL: a reachability check, credentials verified by SOCKS5.
	socks := create("t-ppchk-socks", "socks5://u:"+checkSecret+"@"+newFakeSOCKS5(t, 0x02, "u", checkSecret, nil, echoReply{}).addr)
	got := check(socks.ID, 200)
	if got.Check == nil || !got.Check.OK || got.Check.Mode != proxyCheckReachability || got.Check.Handshake != handshakeSOCKS5Auth ||
		got.LastCheckOK == nil || !*got.LastCheckOK || got.LastCheckAt == nil || got.EgressIP != nil {
		t.Fatalf("reachability check: %+v %+v", got, got.Check)
	}
	if e, _ := pg.GetProxyPoolEntry(socks.ID); e.LastCheckOK == nil || !*e.LastCheckOK {
		t.Fatalf("the result was not stored: %+v", e)
	}

	// The echo URL is a secret setting: validated before anything is
	// written, masked when read back, kept when the mask is echoed.
	pg.Exec(`DELETE FROM settings WHERE key=$1`, settingNoiseProfile)
	t.Cleanup(func() { pg.Exec(`DELETE FROM settings WHERE key=$1`, settingNoiseProfile) })
	if resp := request("PUT", "/api/settings", `{"proxy_check_url":"https://u:pw@echo.invalid/","noise_profile":"quiet"}`); resp.Code != 400 {
		t.Fatalf("an echo URL with credentials: HTTP %d", resp.Code)
	}
	if _, ok, _ := pg.GetSetting(settingNoiseProfile); ok {
		t.Fatal("a rejected echo URL let another field of the same request be written")
	}
	echoURL := "https://example.com/ip?token=" + echoToken
	if resp := request("PUT", "/api/settings", `{"proxy_check_url":"`+echoURL+`"}`); resp.Code != 200 {
		t.Fatalf("set the echo URL: HTTP %d %s", resp.Code, resp.Body.String())
	}
	settings := request("GET", "/api/settings", "").Body.String()
	if leaks(settings) || !strings.Contains(settings, `"proxy_check_url_set":true`) {
		t.Fatalf("GET /api/settings does not mask the echo URL: %s", settings)
	}
	if resp := request("PUT", "/api/settings", `{"proxy_check_url":"__masked__"}`); resp.Code != 200 {
		t.Fatalf("echo the mask: HTTP %d", resp.Code)
	}
	if v, _, _ := pg.GetSetting(settingProxyCheckURL); v != echoURL {
		t.Fatal("echoing the mask changed the echo URL")
	}

	// An echo check reads the exit IP through the proxy, over CONNECT and TLS.
	p := newFakeHTTPProxy(t, nil, serverTLS, 200, ipReply("198.51.100.23"))
	echo := create("t-ppchk-echo", "http://u:"+checkSecret+"@"+p.addr)
	got = check(echo.ID, 200)
	if got.Check == nil || !got.Check.OK || got.Check.Mode != proxyCheckEcho || got.EgressIP == nil || *got.EgressIP != "198.51.100.23" {
		t.Fatalf("echo check: %+v %+v", got, got.Check)
	}
	if lines, _ := p.seen(); len(lines) != 1 || lines[0] != "CONNECT example.com:443" {
		t.Fatalf("the proxy saw %q", lines)
	}

	// A failed check is stored as failed and clears the exit IP.
	dead := create("t-ppchk-dead", "http://u:"+checkSecret+"@"+unusedAddr)
	got = check(dead.ID, 200)
	if got.Check == nil || got.Check.OK || got.Check.Error != msgProxyCheckConnect || got.LastCheckOK == nil || *got.LastCheckOK || got.EgressIP != nil {
		t.Fatalf("failed check: %+v %+v", got, got.Check)
	}

	// Clearing the echo URL goes back to reachability, and clears the exit IP.
	if resp := request("PUT", "/api/settings", `{"proxy_check_url":""}`); resp.Code != 200 {
		t.Fatalf("clear the echo URL: HTTP %d", resp.Code)
	}
	if got = check(echo.ID, 200); got.Check == nil || got.Check.Mode != proxyCheckReachability || got.EgressIP != nil {
		t.Fatalf("after clearing the echo URL: %+v %+v", got, got.Check)
	}

	// Stored ids only: an unknown or malformed id, and a body is ignored.
	check(1<<62, 404)
	if resp := request("POST", "/api/proxy-pool/abc/check", ""); resp.Code != 400 {
		t.Fatalf("malformed id: HTTP %d", resp.Code)
	}
	resp := request("POST", path(dead.ID), `{"address":"http://elsewhere.invalid:1"}`)
	if resp.Code != 200 || decodeProxyPoolDTO(t, resp.Body.Bytes()).Check.Error != msgProxyCheckConnect {
		t.Fatalf("a body address was used: HTTP %d %s", resp.Code, resp.Body.String())
	}

	// One check per entry at a time: a second request while the first is
	// connected gets 409, and the entry is free again afterwards.
	gate, started, release := gateListener(t)
	slowSOCKS := create("t-ppchk-slow-socks", "socks5://"+gate)
	first := make(chan int, 1)
	go func() { first <- request("POST", path(slowSOCKS.ID), "").Code }()
	select {
	case <-started:
	case <-time.After(10 * time.Second):
		t.Fatal("the first check never connected")
	}
	check(slowSOCKS.ID, 409)
	close(release)
	if code := <-first; code != 200 {
		t.Fatalf("the first check: HTTP %d", code)
	}
	// Released: the same entry can be checked again.
	if got := check(slowSOCKS.ID, 200); got.Check == nil || got.LastCheckAt == nil {
		t.Fatalf("the entry stayed busy after its check: %+v", got)
	}

	// A client that goes away mid-check leaves the last healthy result.
	cgate, cstarted, crelease := gateListener(t)
	t.Cleanup(func() { close(crelease) })
	kept := create("t-ppchk-cancel", "socks5://"+cgate)
	ke, err := pg.GetProxyPoolEntry(kept.ID)
	if err != nil {
		t.Fatal(err)
	}
	keptIP := "198.51.100.7"
	if _, err := pg.RecordProxyPoolCheck(ke.ID, ke.Address, ke.UpdatedAt, true, &keptIP); err != nil {
		t.Fatal(err)
	}
	before, _ := pg.GetProxyPoolEntry(kept.ID)
	ctx, cancelReq := context.WithCancel(context.Background())
	cr := httptest.NewRequest("POST", path(kept.ID), nil).WithContext(ctx)
	cr.SetPathValue("id", strconv.FormatInt(kept.ID, 10))
	cw := httptest.NewRecorder()
	done := make(chan struct{})
	go func() { s.proxyPoolCheck(cw, cr); close(done) }()
	select {
	case <-cstarted:
	case <-time.After(10 * time.Second):
		t.Fatal("the cancelled check never connected")
	}
	cancelReq()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("the check did not end when its client went away")
	}
	after, _ := pg.GetProxyPoolEntry(kept.ID)
	if after.LastCheckOK == nil || !*after.LastCheckOK || after.EgressIP == nil || *after.EgressIP != keptIP ||
		after.LastCheckAt == nil || !after.LastCheckAt.Equal(*before.LastCheckAt) {
		t.Fatalf("a cancelled check overwrote the last healthy result: %+v", after)
	}

	// A result for an entry edited during the check is discarded.
	if e, _ := pg.GetProxyPoolEntry(socks.ID); e.ID == socks.ID {
		if _, err := pg.RecordProxyPoolCheck(e.ID, e.Address, e.UpdatedAt.Add(-time.Second), true, nil); err == nil {
			t.Fatal("a result for an older version was stored")
		}
	}
}
