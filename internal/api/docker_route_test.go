package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/scanner/dockerhunt"
)

func askOver(t *testing.T, route *dockerhunt.Route, url string) (string, error) {
	t.Helper()
	tr := &http.Transport{DialContext: route.Dial}
	defer tr.CloseIdleConnections()
	resp, err := (&http.Client{Transport: tr, Timeout: 5 * time.Second}).Get(url)
	if err != nil {
		return "", err
	}
	resp.Body.Close()
	return resp.Header.Get("X-Seen"), nil
}

// What goes to targets leaves from a node that forwards connections, and from nowhere else.
func TestNodeRoute(t *testing.T) {
	withTestNodes(t)
	oldWaits, oldWait := routeWaits, routeWait
	routeWaits, routeWait = 2, 10*time.Millisecond
	t.Cleanup(func() { routeWaits, routeWait = oldWaits, oldWait })
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Header().Set("X-Seen", r.Host) }))
	t.Cleanup(srv.Close)

	// No node: from here, as every scan then.
	r := &nodeRoute{scanID: "s"}
	route, err := r.get(context.Background())
	if err != nil || route.Dial != nil {
		t.Fatalf("without nodes: %+v %v", route, err)
	}

	shut, good := startTestNode(t), startTestNode(t)
	good.web = srv.Listener.Addr().String()
	shutID := shut.add(t, "shut")
	good.add(t, "good")
	if err := db.SetScanNodeFullScans(shutID, 4); err != nil { // the biggest is asked first
		t.Fatal(err)
	}
	here := false // the scan itself does not go to a node, whose memory nuclei needs
	if err := onScanNode(&ScanInfo{ScanType: dockerScanType}, false, func() error { here = true; return nil })(); err != nil || !here {
		t.Fatalf("a docker scan ran here: %v %v", here, err)
	}
	t.Cleanup(r.close)
	route, err = r.get(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := askOver(t, route, "http://app.acme.example/"); err == nil || !route.Lost() {
		t.Fatalf("a node that forwards nothing: %v, lost %v", err, route.Lost())
	}
	if route, err = r.get(context.Background()); err != nil {
		t.Fatal(err)
	}
	if seen, err := askOver(t, route, "http://app.acme.example/"); err != nil || seen != "app.acme.example" || route.Lost() {
		t.Fatalf("over the other: %q %v", seen, err)
	}
	good.mu.Lock()
	asked := slices.Clone(good.asked)
	good.mu.Unlock()
	if !slices.Equal(asked, []string{"app.acme.example:80"}) { // the node looks the name up
		t.Errorf("the node was asked for %q", asked)
	}

	// The connection breaks, and the next domain gets a new one.
	r.client.Close()
	waitFor(t, "the route to notice", route.Lost)
	if route, err = r.get(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := askOver(t, route, "http://app.acme.example/"); err != nil {
		t.Errorf("after it broke: %v", err)
	}

	// Only the one that forwards nothing is left: an error, never this server.
	nodes, _ := enabledScanNodes()
	for _, n := range nodes {
		if n.Label == "good" {
			if err := db.SetScanNodeEnabled(n.ID, false); err != nil {
				t.Fatal(err)
			}
		}
	}
	r.client.Close()
	waitFor(t, "the route to notice", route.Lost)
	if route, err := r.get(context.Background()); err == nil || !strings.Contains(err.Error(), "AllowTcpForwarding") {
		t.Errorf("no usable node: %+v %v", route, err)
	}
}
