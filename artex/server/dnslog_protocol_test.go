package server

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"github.com/miekg/dns"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

type dnslogFixture struct {
	mu                sync.Mutex
	pub               *rsa.PublicKey
	id, secret, label string
	requests          int
	status            int
	bad               string
}

func dnslogTestProvider(t *testing.T) (*dnslogFixture, dnslogConfigValue) {
	t.Setenv("ARTEX_DNSLOG_ALLOW_LOCAL", "1")
	t.Helper()
	f := &dnslogFixture{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.requests++
		if r.Header.Get("Authorization") != "private-token" {
			t.Error("missing auth token")
			w.WriteHeader(401)
			return
		}
		if f.status != 0 {
			w.Header().Set("Location", "http://"+r.Host+"/unexpected-redirect")
			w.WriteHeader(f.status)
			fmt.Fprint(w, "private-token")
			return
		}
		if f.bad != "" {
			fmt.Fprint(w, f.bad)
			return
		}
		switch r.URL.Path {
		case "/base/register":
			var req map[string]string
			if json.NewDecoder(r.Body).Decode(&req) != nil {
				t.Error("bad registration")
				return
			}
			f.id, f.secret = req["correlation-id"], req["secret-key"]
			if len(f.id) != 20 || len(f.secret) < 20 {
				t.Error("bad correlation or secret length")
			}
			b, err := base64.StdEncoding.DecodeString(req["public-key"])
			if err != nil {
				t.Error(err)
				return
			}
			block, _ := pem.Decode(b)
			if block == nil {
				t.Error("no public PEM")
				return
			}
			key, err := x509.ParsePKIXPublicKey(block.Bytes)
			if err != nil {
				t.Error(err)
				return
			}
			f.pub = key.(*rsa.PublicKey)
			fmt.Fprint(w, `{"message":"registration successful"}`)
		case "/base/poll":
			if r.URL.Query().Get("id") != f.id || r.URL.Query().Get("secret") != f.secret {
				t.Error("incorrect poll credentials")
				w.WriteHeader(401)
				return
			}
			if f.label == "" {
				fmt.Fprint(w, `{"data":[]}`)
				return
			}
			key := make([]byte, 32)
			rand.Read(key)
			encryptedKey, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, f.pub, key, nil)
			if err != nil {
				t.Error(err)
				return
			}
			block, _ := aes.NewCipher(key)
			encrypt := func(label string) string {
				plain, _ := json.Marshal(map[string]string{"protocol": "dns", "unique-id": label, "raw-request": "untrusted callback text"})
				b := make([]byte, aes.BlockSize+len(plain))
				rand.Read(b[:aes.BlockSize])
				cipher.NewCTR(block, b[:aes.BlockSize]).XORKeyStream(b[aes.BlockSize:], plain)
				return base64.StdEncoding.EncodeToString(b)
			}
			json.NewEncoder(w).Encode(map[string]any{"aes_key": base64.StdEncoding.EncodeToString(encryptedKey), "data": []string{encrypt(f.label), encrypt("another-allocation")}, "extra": []string{`{"private":"other user's data"}`}, "tlddata": []string{`{"private":"root domain data"}`}})
		case "/base/deregister":
			var req map[string]string
			json.NewDecoder(r.Body).Decode(&req)
			if req["correlation-id"] != f.id || req["secret-key"] != f.secret {
				t.Error("incorrect deregistration credentials")
			}
			fmt.Fprint(w, `{"message":"success"}`)
		default:
			t.Errorf("unexpected request %s", r.URL.Path)
			w.WriteHeader(404)
		}
	}))
	t.Cleanup(srv.Close)
	return f, dnslogConfigValue{Enabled: true, Server: srv.URL + "/base", Domain: "callbacks.example", Token: "private-token"}
}

func TestDNSLogProtocolRegisterPollClosePrivateProvider(t *testing.T) {
	t.Setenv("ARTEX_DNSLOG_ALLOW_LOCAL", "1")
	f, cfg := dnslogTestProvider(t)
	var service dnslogService
	x, err := service.Create(context.Background(), "task:1", cfg)
	if err != nil {
		t.Fatal(err)
	}
	label := strings.TrimSuffix(x.Domain, ".callbacks.example")
	if len(label) != 33 || !strings.HasPrefix(label, x.ID) {
		t.Fatalf("invalid allocation %+v", x)
	}
	if strings.Trim(label[:20], "0123456789abcdefghijklmnopqrstuv") != "" || strings.Trim(label[20:], "ybndrfg8ejkmcpqxot1uwisza345h769") != "" {
		t.Fatalf("callback label rejected by Interactsh's correlation detector: %q", label)
	}
	empty, err := service.Poll(context.Background(), "task:1", x.ID, cfg)
	if err != nil || len(empty) != 0 {
		t.Fatalf("empty poll: %s %v", empty, err)
	}
	f.mu.Lock()
	f.label = label
	f.mu.Unlock()
	rows, err := service.Poll(context.Background(), "task:1", x.ID, cfg)
	if err != nil || len(rows) != 1 || !strings.Contains(string(rows[0]), label) {
		t.Fatalf("poll: %s %v", rows, err)
	}
	if strings.Contains(string(rows[0]), "private-token") {
		t.Fatal("credential leaked")
	}
	if err := service.Close(context.Background(), "task:1", x.ID, cfg); err != nil {
		t.Fatal(err)
	}
	if _, err := service.Poll(context.Background(), "task:1", x.ID, cfg); err == nil {
		t.Fatal("closed allocation accepted")
	}
}

func TestDNSLogProtocolConfigValidation(t *testing.T) {
	t.Setenv("ARTEX_DNSLOG_ALLOW_LOCAL", "1")
	for _, server := range []string{"", "file:///etc/passwd", "https://user:secret@dns.example", "https://dns.example?secret=x", "https://dns.example?", "https://dns.example#", "https://dns.example#x", "https://one.example,two.example"} {
		c := dnslogConfigValue{Enabled: true, Server: server}
		if c.Validate() == nil {
			t.Errorf("accepted server %q", server)
		}
	}
	for _, domain := range []string{"*.example", "bad..example", "bad-.example", "127.0.0.1", "x.example/path", strings.Repeat("a", 64) + ".example"} {
		c := dnslogConfigValue{Enabled: true, Server: "https://dns.example", Domain: domain}
		if c.Validate() == nil {
			t.Errorf("accepted domain %q", domain)
		}
	}
	c := dnslogConfigValue{Enabled: true, Server: " https://dns.example/ "}
	if err := c.Validate(); err != nil || c.Domain != "dns.example" || c.Server != "https://dns.example" {
		t.Fatalf("normalize %+v %v", c, err)
	}
	c.Token = "secret\r\nheader"
	if c.Validate() == nil {
		t.Fatal("accepted header injection")
	}
	if err := new(dnslogConfigValue).Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestDNSLogProtocolIsolationAndConfigurationChangesDoNotSend(t *testing.T) {
	t.Setenv("ARTEX_DNSLOG_ALLOW_LOCAL", "1")
	f, cfg := dnslogTestProvider(t)
	var service dnslogService
	ctx := context.Background()
	x, err := service.Create(ctx, "task:1", cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, owner := range []string{"", "task:2", "chat:1"} {
		if _, err := service.Poll(ctx, owner, x.ID, cfg); err == nil {
			t.Errorf("accepted owner %q", owner)
		}
		if err := service.Close(ctx, owner, x.ID, cfg); err == nil {
			t.Errorf("close accepted owner %q", owner)
		}
	}
	for _, mutate := range []func(*dnslogConfigValue){func(c *dnslogConfigValue) { c.Enabled = false }, func(c *dnslogConfigValue) { c.Token = "new" }, func(c *dnslogConfigValue) { c.Server = "https://other.example" }, func(c *dnslogConfigValue) { c.Domain = "other.example" }} {
		changed := cfg
		mutate(&changed)
		if _, err := service.Poll(ctx, "task:1", x.ID, changed); err == nil {
			t.Fatal("accepted changed config")
		}
	}
	if _, err := service.Create(ctx, "", cfg); err == nil {
		t.Fatal("accepted missing context")
	}
	disabled := cfg
	disabled.Enabled = false
	if _, err := service.Create(ctx, "task:1", disabled); err == nil {
		t.Fatal("accepted disabled service")
	}
	service.sessions[x.ID].expires = time.Now().Add(-time.Second)
	if _, err := service.Poll(ctx, "task:1", x.ID, cfg); err == nil {
		t.Fatal("accepted expired dnslogSession")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.requests != 1 {
		t.Fatalf("unexpected outbound requests: %d", f.requests)
	}
}

func TestDNSLogProtocolErrorsNeverFallbackOrExposeCredentials(t *testing.T) {
	t.Setenv("ARTEX_DNSLOG_ALLOW_LOCAL", "1")
	for _, status := range []int{302, 401, 500} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			f, cfg := dnslogTestProvider(t)
			f.status = status
			var service dnslogService
			_, err := service.Create(context.Background(), "task:1", cfg)
			if err == nil || strings.Contains(err.Error(), cfg.Token) {
				t.Fatalf("unsafe error %v", err)
			}
			if len(service.sessions) != 0 {
				t.Fatal("failed allocation retained")
			}
			f.mu.Lock()
			defer f.mu.Unlock()
			if f.requests != 1 {
				t.Fatalf("retries or fallback: %d", f.requests)
			}
		})
	}
	for _, bad := range []string{`not json`, `{"message":"no"}`, strings.Repeat("x", dnslogMaxResponse+1)} {
		t.Run(fmt.Sprint(len(bad)), func(t *testing.T) {
			f, cfg := dnslogTestProvider(t)
			f.bad = bad
			var service dnslogService
			if _, err := service.Create(context.Background(), "task:1", cfg); err == nil {
				t.Fatal("accepted invalid registration response")
			}
		})
	}
}

func TestDNSLogProtocolCancellationTLSAndBoundedAllocations(t *testing.T) {
	t.Setenv("ARTEX_DNSLOG_ALLOW_LOCAL", "1")
	f, cfg := dnslogTestProvider(t)
	var service dnslogService
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := service.Create(ctx, "task:1", cfg); err == nil {
		t.Fatal("ignored cancellation")
	}
	f.mu.Lock()
	if f.requests != 0 {
		t.Error("canceled request sent")
	}
	f.mu.Unlock()
	tlsServer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { t.Error("untrusted TLS accepted") }))
	defer tlsServer.Close()
	cfg.Server = tlsServer.URL
	if _, err := service.Create(context.Background(), "task:1", cfg); err == nil {
		t.Fatal("untrusted TLS accepted")
	}
	for i := 0; i < dnslogMaxSessions; i++ {
		service.sessions[fmt.Sprint(i)] = &dnslogSession{expires: time.Now().Add(time.Hour)}
	}
	if _, err := service.Create(context.Background(), "task:1", cfg); err == nil {
		t.Fatal("allocation cap ignored")
	}
}

func TestDNSLogProtocolParallelAllocations(t *testing.T) {
	t.Setenv("ARTEX_DNSLOG_ALLOW_LOCAL", "1")
	// Separate providers let each independent dnslogFixture assert its registration.
	var service dnslogService
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		_, cfg := dnslogTestProvider(t)
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := service.Create(context.Background(), "task:1", cfg); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if len(service.sessions) != 4 {
		t.Fatal("lost concurrent allocation")
	}
}

func TestDNSLogProtocolMalformedPollResponses(t *testing.T) {
	t.Setenv("ARTEX_DNSLOG_ALLOW_LOCAL", "1")
	f, cfg := dnslogTestProvider(t)
	var service dnslogService
	x, err := service.Create(context.Background(), "task:1", cfg)
	if err != nil {
		t.Fatal(err)
	}
	key, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, f.pub, make([]byte, 32), nil)
	if err != nil {
		t.Fatal(err)
	}
	short, _ := json.Marshal(map[string]any{"aes_key": base64.StdEncoding.EncodeToString(key), "data": []string{"AA=="}})
	for _, bad := range []string{`not-json`, `{"aes_key":"!","data":["AA=="]}`, `{"aes_key":"AA==","data":["AA=="]}`, string(short)} {
		f.mu.Lock()
		f.bad = bad
		f.mu.Unlock()
		if _, err := service.Poll(context.Background(), "task:1", x.ID, cfg); err == nil {
			t.Fatalf("accepted malformed poll: %s", bad)
		}
	}
}

func TestDNSLogDialGuardMatrixAndRebinding(t *testing.T) {
	for _, local := range []string{"", "1"} {
		t.Setenv("ARTEX_DNSLOG_ALLOW_LOCAL", local)
		for _, ip := range []string{"169.254.169.254", "169.254.1.1", "100.100.100.200", "168.63.129.16", "fd00:ec2::254", "fd20:ce::254", "64:ff9b::a9fe:a9fe", "64:ff9b::808:808", "64:ff9b:1::1", "0.0.0.0", "::", "224.0.0.1", "ff02::1", "fe80::1", "::ffff:169.254.169.254", "::1%lo"} {
			if dnslogDialControl("tcp", net.JoinHostPort(ip, "80"), nil) == nil {
				t.Errorf("allowed %s (local=%s)", ip, local)
			}
		}
		for _, ip := range []string{"127.0.0.1", "::1", "::ffff:127.0.0.1"} {
			if (dnslogDialControl("tcp", net.JoinHostPort(ip, "80"), nil) == nil) != (local == "1") {
				t.Errorf("loopback opt-out %s", ip)
			}
		}
	}
	t.Setenv("ARTEX_DNSLOG_ALLOW_LOCAL", "")
	for _, ip := range []string{"10.2.3.4", "192.168.1.2", "fd00::1", "8.8.8.8"} {
		if err := dnslogDialControl("tcp", net.JoinHostPort(ip, "80"), nil); err != nil {
			t.Errorf("private/public service %s blocked", ip)
		}
	}
	var rebound atomic.Bool
	packet, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	dnsServer := &dns.Server{PacketConn: packet, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		reply := new(dns.Msg)
		reply.SetReply(r)
		for _, q := range r.Question {
			if q.Qtype == dns.TypeA {
				ip := "10.2.3.4"
				if rebound.Load() {
					ip = "127.0.0.1"
				}
				rr, _ := dns.NewRR(q.Name + " 0 IN A " + ip)
				reply.Answer = append(reply.Answer, rr)
			}
		}
		_ = w.WriteMsg(reply)
	})}
	go dnsServer.ActivateAndServe()
	defer dnsServer.Shutdown()
	for _, rebind := range []bool{false, true} {
		rebound.Store(rebind)
		var blocked atomic.Bool
		var checked atomic.Int32
		dialer := net.Dialer{Timeout: time.Second, Resolver: &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "udp", packet.LocalAddr().String())
		}}, Control: func(network, address string, c syscall.RawConn) error {
			checked.Add(1)
			blocked.Store(dnslogDialControl(network, address, c) != nil)
			return errors.New("fixture: stop before connect")
		}}
		_, _ = dialer.DialContext(t.Context(), "tcp4", "rebind.example:80")
		if checked.Load() == 0 || blocked.Load() != rebind {
			t.Fatalf("DNS rebinding guard: checked=%d blocked=%v", checked.Load(), blocked.Load())
		}
	}
	var hits atomic.Int32
	provider := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	defer provider.Close()
	var service dnslogService
	if _, err := service.Create(t.Context(), "task", dnslogConfigValue{Enabled: true, Server: provider.URL, Domain: "callback.example"}); err == nil || hits.Load() != 0 {
		t.Fatal("request bypassed dial guard")
	}
}

func TestDNSLogOwnerQuotaAndBoundedOutput(t *testing.T) {
	_, cfg := dnslogTestProvider(t)
	var service dnslogService
	for i := 0; i < dnslogMaxOwnerSessions; i++ {
		if _, err := service.Create(t.Context(), "task:1", cfg); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := service.Create(t.Context(), "task:1", cfg); err == nil {
		t.Fatal("owner exceeded quota")
	}
	if _, err := service.Create(t.Context(), "task:2", cfg); err != nil {
		t.Fatal("one owner exhausted another owner's quota", err)
	}
	raw, _ := json.Marshal(map[string]string{"protocol": "http", "raw-request": strings.Repeat("x", 1<<20)})
	events := make([]json.RawMessage, 32)
	for i := range events {
		events[i] = raw
	}
	summary := dnslogPollSummary(events)
	encoded, _ := json.Marshal(summary)
	if len(encoded) > 25<<10 || summary["truncated"] != true || summary["observed"] != 32 || summary["omitted"].(int) == 0 {
		t.Fatal("poll output not bounded or omissions hidden")
	}
	c := dnslogConfigValue{Enabled: true, Server: "HTTPS://DNS.EXAMPLE./base"}
	if err := c.Validate(); err != nil || c.Server != "https://dns.example/base" || c.Domain != "dns.example" {
		t.Fatalf("server normalization: %+v %v", c, err)
	}
}

func TestDNSLogQueuedRequestsHonorCancellation(t *testing.T) {
	_, cfg := dnslogTestProvider(t)
	var service dnslogService
	allocation, err := service.Create(t.Context(), "task:1", cfg)
	if err != nil {
		t.Fatal(err)
	}
	entered, release := make(chan struct{}), make(chan struct{})
	var calls atomic.Int32
	service.Transport = dnslogCleanupTransport(func(r *http.Request) (*http.Response, error) {
		if calls.Add(1) == 1 {
			close(entered)
		}
		<-release
		return nil, errors.New("fixture released")
	})
	first := make(chan struct{})
	go func() { defer close(first); _, _ = service.Poll(t.Context(), "task:1", allocation.ID, cfg) }()
	defer func() { close(release); <-first }()
	<-entered
	for _, action := range []string{"poll", "close"} {
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		done := make(chan error, 1)
		go func() {
			if action == "close" {
				done <- service.Close(ctx, "task:1", allocation.ID, cfg)
				return
			}
			_, err := service.Poll(ctx, "task:1", allocation.ID, cfg)
			done <- err
		}()
		select {
		case err := <-done:
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("%s: %v", action, err)
			}
		case <-time.After(time.Second):
			t.Fatalf("canceled %s waited for another provider request", action)
		}
	}
	if calls.Load() != 1 {
		t.Fatal("canceled waiter contacted the provider")
	}
}
