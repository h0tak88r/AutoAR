package scopeguard

import (
	"context"
	"crypto/tls"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/egress"
)

// A race test needs its requests to arrive at the same moment. Ten parallel
// requests of a command, through the guard and the recording proxy at the pace
// AutoAR sets, reach the target together; the eleventh waits for its turn.
func TestRaceBurstArrivesTogether(t *testing.T) {
	if out, err := exec.Command("curl", "--version").Output(); err != nil || !strings.Contains(string(out), "HTTP2") {
		t.Skip("needs curl with HTTP/2")
	}
	s, w := newSlot(t, true)
	var mu sync.Mutex
	var at []time.Time
	protos := map[string]int{}
	h := http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		mu.Lock()
		at = append(at, time.Now())
		protos[r.Proto]++
		mu.Unlock()
		time.Sleep(50 * time.Millisecond) // a target far away
		_, _ = io.WriteString(rw, "ok")
	})
	plain, secure := httptest.NewServer(h), httptest.NewUnstartedServer(h)
	secure.EnableHTTP2 = true
	secure.Config.ErrorLog = log.New(io.Discard, "", 0)
	secure.StartTLS()
	defer plain.Close()
	defer secure.Close()
	w.mu.Lock()
	w.listen["203.0.113.10:80"], w.listen["203.0.113.10:443"] = plain.Listener.Addr().String(), secure.Listener.Addr().String()
	w.mu.Unlock()
	front, err := net.Listen("tcp", "127.0.0.1:0") // the firewall's part: a command's proxy connections
	if err != nil {
		t.Fatal(err)
	}
	defer front.Close()
	go func() {
		for {
			c, err := front.Accept()
			if err != nil {
				return
			}
			go s.serveTo(c, s.g.cfg.ProxyAddr)
		}
	}()

	// report takes the arrivals since the last report, first at 0.
	report := func(name, proto string, want int) (ms []int64) {
		mu.Lock()
		defer mu.Unlock()
		slices.SortFunc(at, time.Time.Compare)
		for _, a := range at {
			ms = append(ms, a.Sub(at[0]).Milliseconds())
		}
		t.Logf("%s: arrivals in ms %v, %v", name, ms, protos)
		if len(at) != want || protos[proto] != want {
			t.Fatalf("%s: %d requests arrived, %v", name, len(at), protos)
		}
		at, protos = nil, map[string]int{}
		return ms
	}
	together := func(name string, ms []int64) {
		if ms[9] > 150 {
			t.Errorf("%s: the ten requests arrived %d ms apart", name, ms[9])
		}
	}
	for _, c := range []struct {
		name, url, proto string
		args             []string
	}{
		{"HTTP", "http://shop.test/", "HTTP/1.1", []string{"--parallel-immediate"}},
		{"HTTPS", "https://shop.test/", "HTTP/1.1", []string{"--http1.1", "--parallel-immediate"}},
		{"one HTTP/2 connection", "https://shop.test/", "HTTP/2.0", []string{"--http2"}},
	} {
		egress.SetProfile(egress.Profiles["balanced"])
		s.hooks.Pace = func(ctx context.Context, host string) error {
			return egress.WaitWithin(ctx, host, 30*time.Second)
		}
		args := append([]string{"-sk", "-o", "/dev/null", "--proxy", "http://" + front.Addr().String(), "--parallel", "--parallel-max", "20"}, c.args...)
		if out, err := exec.Command("curl", append(args, c.url+"?n=[1-12]")...).CombinedOutput(); err != nil {
			t.Fatalf("%s: %v %s", c.name, err, out)
		}
		ms := report(c.name, c.proto, 12)
		if ms[10] < 150 || ms[11] < 300 {
			t.Errorf("%s: more than ten at once: %v", c.name, ms)
		}
		if c.name != "HTTPS" { // there curl sends each request as soon as its own handshake is done
			together(c.name, ms)
		}
	}

	// What a race tool does over HTTP/1.1: connect first, then send at once.
	egress.SetProfile(egress.Profiles["balanced"])
	var ready, sent sync.WaitGroup
	start := make(chan struct{})
	for range 10 {
		ready.Add(1)
		sent.Go(func() {
			c, err := net.Dial("tcp", front.Addr().String())
			if err != nil {
				t.Error(err)
				ready.Done()
				return
			}
			defer c.Close()
			_, _ = io.WriteString(c, "CONNECT shop.test:443 HTTP/1.1\r\nHost: shop.test:443\r\n\r\n")
			_, _ = c.Read(make([]byte, 1024))
			tc := tls.Client(c, &tls.Config{InsecureSkipVerify: true})
			err = tc.Handshake()
			ready.Done()
			if err != nil {
				t.Error(err)
				return
			}
			<-start
			_ = get(tc, "shop.test", "/")
		})
	}
	ready.Wait()
	close(start)
	sent.Wait()
	together("open connections", report("ten open HTTPS connections", "HTTP/1.1", 10))
}
