package api

// A docker scan runs on this server, where there is memory for TruffleHog, but this server
// must not send requests to targets while scan nodes are on. They leave from a node, through
// its SSH connection (the -L of ssh): nothing runs on the node for it.

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/scanner/dockerhunt"
	"github.com/h0tak88r/AutoAR/internal/scannode"
)

// Waiting for a node: a restart of it must not leave domains out. Seams for tests.
var (
	routeWaits = 20
	routeWait  = 30 * time.Second
)

// nodeRoute is the connection of one scan to a node. The zero value with a scan id is ready.
type nodeRoute struct {
	scanID string

	mu      sync.Mutex
	client  *ssh.Client
	lost    *atomic.Bool   // of client
	no      map[int64]bool // nodes that forward nothing
	refused func()         // the node of client is one of them
	down    time.Time      // no node worked until then
}

// get is dockerhunt.Options.Route: through a node, or from here when there are none.
func (r *nodeRoute) get(ctx context.Context) (*dockerhunt.Route, error) {
	nodes, err := enabledScanNodes()
	if err != nil {
		return nil, err
	}
	if len(nodes) == 0 {
		return &dockerhunt.Route{Lost: func() bool { return false }}, nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.client != nil && !r.lost.Load() {
		return r.route(), nil
	}
	r.drop()
	if time.Now().Before(r.down) {
		return nil, errors.New("no scan node can be reached")
	}
	var last error
	for try := range routeWaits {
		if try > 0 {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(routeWait):
			}
			if nodes, err = enabledScanNodes(); err != nil {
				return nil, err
			}
		}
		slices.SortStableFunc(nodes, func(a, b db.ScanNode) int { return cmp.Compare(b.FullScans, a.FullScans) }) // the biggest first
		for i := range nodes {
			n := &nodes[i]
			if r.no[n.ID] {
				last = cmp.Or(last, fmt.Errorf("%s: its SSH server forwards no connections (AllowTcpForwarding)", n.Label))
				continue
			}
			client, err := scannode.Dial(ctx, n)
			if err != nil {
				last = fmt.Errorf("%s: %w", n.Label, err)
				continue
			}
			r.use(n, client)
			return r.route(), nil
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if try == 0 {
			nodeSay(r.scanID, "[WARN] No scan node can be reached: waiting for one (%v)", last)
		}
	}
	r.down = time.Now().Add(routeWait * 10)
	return nil, fmt.Errorf("no scan node can be reached (%w)", last)
}

func (r *nodeRoute) use(n *db.ScanNode, client *ssh.Client) {
	lost := new(atomic.Bool)
	r.client, r.lost = client, lost
	go func() {
		_ = client.Wait()
		lost.Store(true)
	}()
	id := n.ID
	r.refused = func() {
		r.mu.Lock()
		defer r.mu.Unlock()
		if r.no == nil {
			r.no = map[int64]bool{}
		}
		r.no[id] = true
		lost.Store(true)
	}
	nodeSay(r.scanID, "[INFO] Requests to targets leave from scan node %s", n.Label)
}

func (r *nodeRoute) route() *dockerhunt.Route {
	client, lost, refused := r.client, r.lost, r.refused
	return &dockerhunt.Route{Lost: lost.Load, Dial: func(ctx context.Context, _, addr string) (net.Conn, error) {
		c, err := client.DialContext(ctx, "tcp", addr) // the node looks up the name
		var open *ssh.OpenChannelError
		if errors.As(err, &open) && open.Reason == ssh.Prohibited {
			refused()
		}
		return c, err
	}}
}

// drop closes the connection. The caller holds the lock.
func (r *nodeRoute) drop() {
	if r.client != nil {
		r.client.Close()
		r.client = nil
	}
}

func (r *nodeRoute) close() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.drop()
}
