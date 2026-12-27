package egress

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
)

// pacedHosts is the most hosts the governor may keep state for
// (governorHostsMax), written as a literal so this test states the bound it
// holds the governor to instead of restating the constant it is checking.
const pacedHosts = 4096

// sweepWindow is two sweeps of the governor's map (pruneEvery), written as a
// literal so this test compiles against the code it holds to a bound.
const sweepWindow = 128

func governorHostCount(g *Governor) int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return len(g.hosts)
}

func pacedGET(t *testing.T, tr http.RoundTripper, host string) {
	t.Helper()
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://"+host+"/", nil)
	if err != nil {
		t.Fatalf("request for %s: %v", host, err)
	}
	resp, err := tr.RoundTrip(req)
	if err != nil {
		t.Fatalf("request for %s: %v", host, err)
	}
	resp.Body.Close()
}

// TestGovernorDoesNotKeepEveryHostItPaced is the bound: one governor serves
// every task of the process, so a host it paced once must not stay in its map
// for the life of the process.
func TestGovernorDoesNotKeepEveryHostItPaced(t *testing.T) {
	g := New(open)
	tr := g.Transport("test", checkpointTestTransport(func(r *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader("")), Header: http.Header{}, Request: r}, nil
	}))
	for n := 0; n < 2*pacedHosts; n++ {
		pacedGET(t, tr, fmt.Sprintf("h%d.example", n))
	}
	// The minute report takes the counters of the hosts it reports, which is
	// what lets the governor forget them once they are idle.
	g.report()
	for n := 0; n < sweepWindow; n++ {
		pacedGET(t, tr, fmt.Sprintf("new%d.example", n))
	}
	if got := governorHostCount(g); got > pacedHosts {
		t.Fatalf("the governor kept %d hosts, more than the %d it may keep", got, pacedHosts)
	}
}

// TestGovernorKeepsTheStateItIsUsing: the bound must never drop a state a
// request still holds. A request in flight keeps its host in the map while the
// rest of the map is filled past the bound.
func TestGovernorKeepsTheStateItIsUsing(t *testing.T) {
	g := New(open)
	held := make(chan struct{})
	entered := make(chan struct{})
	var once bool
	tr := g.Transport("test", checkpointTestTransport(func(r *http.Request) (*http.Response, error) {
		if r.URL.Hostname() == "held.example" && !once {
			once = true
			close(entered)
			<-held
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader("")), Header: http.Header{}, Request: r}, nil
	}))
	done := make(chan struct{})
	go func() {
		defer close(done)
		pacedGET(t, tr, "held.example")
	}()
	<-entered
	for n := 0; n < 2*pacedHosts; n++ {
		pacedGET(t, tr, fmt.Sprintf("h%d.example", n))
	}
	g.mu.Lock()
	h, kept := g.hosts["held.example"]
	slots := 0
	if kept {
		slots = len(h.slots)
	}
	g.mu.Unlock()
	if !kept || slots == 0 {
		t.Fatalf("the governor dropped the state of a host with a request in flight (kept=%v slots=%d)", kept, slots)
	}
	close(held)
	<-done
}

// TestGovernorReclaimsSettledHostsAfterTheReport: hosts that finished inside one
// reporting interval keep their counters, which keeps them from being dropped.
// The minute report takes those counters, and must then bring the map back under
// the bound on its own, with no new host to trigger a sweep.
func TestGovernorReclaimsSettledHostsAfterTheReport(t *testing.T) {
	g := New(open)
	tr := g.Transport("test", checkpointTestTransport(func(r *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader("")), Header: http.Header{}, Request: r}, nil
	}))
	for n := 0; n < 2*pacedHosts; n++ {
		pacedGET(t, tr, fmt.Sprintf("h%d.example", n))
	}
	g.report()
	if got := governorHostCount(g); got > pacedHosts {
		t.Fatalf("the governor kept %d hosts after the report, more than the %d it may keep", got, pacedHosts)
	}
}
