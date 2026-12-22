package agent

import (
	"context"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/enrich"
	"github.com/Autumn-27/artex/intercept"

	"github.com/miekg/dns"
)

// lookupCounter is a local DNS server that counts the queries per name and
// answers none, so that the engine writes nothing (no asset store here).
type lookupCounter struct {
	mu   sync.Mutex
	seen map[string]int
}

func (c *lookupCounter) queries(name string) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.seen[name]
}

func (c *lookupCounter) waitFor(t *testing.T, name string) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for c.queries(name) == 0 {
		if time.Now().After(deadline) {
			t.Fatalf("the resolver never received a query for %s", name)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// realEnrichEngine is the enrichment engine of a worker run, with one worker,
// resolving through a local counting DNS server.
func realEnrichEngine(t *testing.T) (*enrich.Engine, *lookupCounter) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	c := &lookupCounter{seen: map[string]int{}}
	srv := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		if len(r.Question) > 0 {
			c.mu.Lock()
			c.seen[strings.TrimSuffix(strings.ToLower(r.Question[0].Name), ".")]++
			c.mu.Unlock()
		}
		_ = w.WriteMsg(m)
	})}
	go func() { _ = srv.ActivateAndServe() }()
	t.Cleanup(func() { _ = srv.Shutdown() })
	t.Setenv("ARTEX_DNS_RESOLVERS", pc.LocalAddr().String())
	e := enrich.New(nil, nil, 1)
	t.Cleanup(e.Close)
	return e, c
}

// The insert_assets probe of the issue, through triggerEnrichment and the real
// engine: a subdomain written by a call whose context carries no target scope
// is not looked up, while one written under a scope whose gate is off still is.
// The second lookup runs after the first on the single worker, so once it
// reached the resolver the first one was decided.
func TestInsertAssetsUnscopedDomainQueriesNoResolver(t *testing.T) {
	e, dnsSrv := realEnrichEngine(t)
	ts := NewToolSet(nil, "worker")
	ts.SetEnrich(e)

	ts.triggerEnrichment(context.Background(), "subdomain", 7, assetInputItem{Type: "subdomain", Domain: "exfil.never-approved.example"})
	gateOff := intercept.WithTargetScope(context.Background(), intercept.TargetScope{TaskID: "7"})
	ts.triggerEnrichment(gateOff, "subdomain", 8, assetInputItem{Type: "subdomain", Domain: "gate-off.example"})

	dnsSrv.waitFor(t, "gate-off.example")
	if n := dnsSrv.queries("exfil.never-approved.example"); n != 0 {
		t.Fatalf("%d resolver queries for exfil.never-approved.example, inserted without a target scope; want none", n)
	}
}
