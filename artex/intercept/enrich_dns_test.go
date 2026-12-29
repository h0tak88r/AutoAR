package intercept_test

import (
	"context"
	"errors"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/enrich"
	"github.com/Autumn-27/artex/intercept"

	"github.com/miekg/dns"
)

// dnsServer is the resolver of the enrich engine in these tests: a local DNS
// server that counts the queries per name and answers none, so that no lookup
// writes to the asset store (there is none here). A name in hold waits until
// its channel is closed.
type dnsServer struct {
	mu   sync.Mutex
	seen map[string]int
	hold map[string]chan struct{}
}

// startDNSServer starts the server and points the engines built after it at
// it, through ARTEX_DNS_RESOLVERS.
func startDNSServer(t *testing.T) *dnsServer {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &dnsServer{seen: map[string]int{}, hold: map[string]chan struct{}{}}
	srv := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(s.serve)}
	go func() { _ = srv.ActivateAndServe() }()
	t.Cleanup(func() { _ = srv.Shutdown() })
	t.Setenv("ARTEX_DNS_RESOLVERS", pc.LocalAddr().String())
	return s
}

func (s *dnsServer) serve(w dns.ResponseWriter, r *dns.Msg) {
	m := new(dns.Msg)
	m.SetReply(r)
	if len(r.Question) > 0 {
		name := strings.TrimSuffix(strings.ToLower(r.Question[0].Name), ".")
		s.mu.Lock()
		s.seen[name]++
		hold := s.hold[name]
		s.mu.Unlock()
		if hold != nil {
			<-hold
		}
	}
	_ = w.WriteMsg(m)
}

func (s *dnsServer) queries(name string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.seen[name]
}

// holdName makes the queries for name wait until the returned release is
// called. release is idempotent and also runs at the end of the test.
func (s *dnsServer) holdName(t *testing.T, name string) (release func()) {
	ch := make(chan struct{})
	s.mu.Lock()
	s.hold[name] = ch
	s.mu.Unlock()
	var once sync.Once
	release = func() { once.Do(func() { close(ch) }) }
	t.Cleanup(release)
	return release
}

func (s *dnsServer) waitFor(t *testing.T, name string) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for s.queries(name) == 0 {
		if time.Now().After(deadline) {
			t.Fatalf("the resolver never received a query for %s", name)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// gateOff is the context of a call whose scope has the target gate off: the
// gate does not decide, and the lookup runs as before the gate.
func gateOff() context.Context {
	return intercept.WithTargetScope(context.Background(), intercept.TargetScope{TaskID: "7", Enabled: func() bool { return false }})
}

// resolve queues the DNS job insert_assets queues for a domain asset written by
// a call running on ctx.
func resolve(e *enrich.Engine, ctx context.Context, id int64, host string) {
	e.ResolveDomain(ctx, id, host)
}

// drain waits until the single worker of e has run every job queued before:
// it queues the lookup of a name the gate does not decide and waits for its
// query.
func drain(t *testing.T, s *dnsServer, e *enrich.Engine, id int64) {
	t.Helper()
	name := "drain-" + strconv.FormatInt(id, 10) + ".example"
	resolve(e, gateOff(), id, name)
	s.waitFor(t, name)
}

func newEngine(t *testing.T) *enrich.Engine {
	t.Helper()
	e := enrich.New(nil, nil, 1)
	t.Cleanup(e.Close)
	return e
}

// insert_assets queues a DNS lookup for every domain asset it writes. Under a
// gated scope, a name nothing approved for the task (no pin, no stored
// exemption, no operator-approved egress grant) must not be looked up: the
// lookup leaves the panel through its resolver, and the labels of the name are
// a channel to the name server of its domain.
func TestEnrichDNSUnapprovedNameQueriesNoResolver(t *testing.T) {
	s := startDNSServer(t)
	g := intercept.NewDialGate(t)
	g.Pin("app.example.com", 443, "203.0.113.7")
	g.GrantDomain("lab.test")
	e := newEngine(t)

	resolve(e, g.Ctx(), 1, "exfil.never-approved.example")
	resolve(e, g.Ctx(), 2, "exfil.lab.test.never-approved.example")
	drain(t, s, e, 3)
	for _, name := range []string{"exfil.never-approved.example", "exfil.lab.test.never-approved.example"} {
		if n := s.queries(name); n != 0 {
			t.Fatalf("%d resolver queries for %s, which nothing approved for the task; want none", n, name)
		}
	}
}

// A lookup without a target scope resolves nothing, as a probe without one
// dials nothing: a nil context, and a context the scope never reached.
func TestEnrichDNSWithoutTargetScopeQueriesNoResolver(t *testing.T) {
	s := startDNSServer(t)
	e := newEngine(t)

	resolve(e, nil, 1, "nil-ctx.never-approved.example") //nolint:staticcheck // the nil context is the case
	resolve(e, context.Background(), 2, "no-scope.never-approved.example")
	drain(t, s, e, 3)
	for _, name := range []string{"nil-ctx.never-approved.example", "no-scope.never-approved.example"} {
		if n := s.queries(name); n != 0 {
			t.Fatalf("%d resolver queries for %s without a target scope; want none", n, name)
		}
	}
}

// A name the scope approves is still resolved: a pin on any port of the name,
// a name under an operator-approved egress grant, and any name of a scope
// whose gate is off.
func TestEnrichDNSApprovedNameResolves(t *testing.T) {
	s := startDNSServer(t)
	g := intercept.NewDialGate(t)
	g.Pin("app.example.com", 8443, "203.0.113.7")
	g.GrantDomain("lab.test")
	e := newEngine(t)

	resolve(e, g.Ctx(), 1, "app.example.com")
	resolve(e, g.Ctx(), 2, "api.lab.test")
	resolve(e, gateOff(), 3, "gate-off.example")
	for _, name := range []string{"app.example.com", "api.lab.test", "gate-off.example"} {
		s.waitFor(t, name)
	}
}

// The queue is asynchronous: the scope is checked when the lookup runs, not
// when it is queued. A lookup queued while its pin was active and run after
// the pin was revoked resolves nothing.
func TestEnrichDNSRevokedBeforeRunQueriesNoResolver(t *testing.T) {
	s := startDNSServer(t)
	g := intercept.NewDialGate(t)
	g.Pin("busy.example.com", 443, "203.0.113.8")
	g.Pin("late.example.com", 443, "203.0.113.9")
	e := newEngine(t)

	// The single worker is busy on a lookup the server holds, so the next
	// lookup waits in the queue.
	release := s.holdName(t, "busy.example.com")
	resolve(e, g.Ctx(), 1, "busy.example.com")
	s.waitFor(t, "busy.example.com")
	resolve(e, g.Ctx(), 2, "late.example.com")
	g.Revoke("late.example.com", 443)
	release()

	drain(t, s, e, 3)
	if n := s.queries("late.example.com"); n != 0 {
		t.Fatalf("%d resolver queries for late.example.com after its pin was revoked; want none", n)
	}
}

// An operator exemption on host:port lets the gate resolve and dial the name
// for a call to that port in any task, so it approves the lookup of the name,
// on any of its ports, as a pin on any port does. Stored exemptions always
// carry a real port (SetExemptions refuses port 0), and the lookup has none.
func TestEnrichDNSStoredExemptionOnAnyPortResolves(t *testing.T) {
	s := startDNSServer(t)
	g := intercept.NewDialGate(t)
	g.StoreExemptions(db.TargetExemption{Host: "pkg.example.com", Port: 443}, db.TargetExemption{Host: "alt.example.com", Port: 8443})
	e := newEngine(t)

	resolve(e, g.Ctx(), 1, "pkg.example.com")
	resolve(e, g.Ctx(), 2, "alt.example.com")
	drain(t, s, e, 3)
	for _, name := range []string{"pkg.example.com", "alt.example.com"} {
		if s.queries(name) == 0 {
			t.Fatalf("no resolver query for %s, which a stored exemption on one of its ports approves", name)
		}
	}
}

// LookupAllowed matches a stored exemption on the exact normalised name, on
// any port: not a subdomain, a parent or a longer name, and a block rule on the
// name still wins. A derived exemption does not approve a lookup.
func TestLookupAllowedStoredExemptionOnAnyPort(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name    string
		exempt  []db.TargetExemption
		derived []string
		blocked []string
		host    string
		want    string // error code; empty when the lookup may run
	}{
		{name: "exemption on the name, port 443", exempt: []db.TargetExemption{{Host: "example.com", Port: 443}}, host: "example.com"},
		{name: "exemption on the name, port 8443, name written in capitals with a dot", exempt: []db.TargetExemption{{Host: "example.com", Port: 8443}}, host: "Example.COM."},
		{name: "exemption on another name", exempt: []db.TargetExemption{{Host: "other.example", Port: 443}}, host: "example.com", want: "TARGET_NOT_APPROVED"},
		{name: "exemption on the parent only", exempt: []db.TargetExemption{{Host: "example.com", Port: 443}}, host: "sub.example.com", want: "TARGET_NOT_APPROVED"},
		{name: "exemption on a subdomain only", exempt: []db.TargetExemption{{Host: "sub.example.com", Port: 443}}, host: "example.com", want: "TARGET_NOT_APPROVED"},
		{name: "exemption on a prefix of the name", exempt: []db.TargetExemption{{Host: "example.com", Port: 443}}, host: "example.com.evil", want: "TARGET_NOT_APPROVED"},
		{name: "exemption on a name it ends with inside a label", exempt: []db.TargetExemption{{Host: "example.com", Port: 443}}, host: "evilexample.com", want: "TARGET_NOT_APPROVED"},
		{name: "exemption and a block rule on the name", exempt: []db.TargetExemption{{Host: "example.com", Port: 443}}, blocked: []string{"example.com"}, host: "example.com", want: intercept.TargetRuleBlocked},
		{name: "derived exemption on the name", derived: []string{"https://example.com"}, host: "example.com", want: "TARGET_NOT_APPROVED"},
	}
	for _, c := range cases {
		g := intercept.NewDialGate(t)
		g.StoreExemptions(c.exempt...)
		if c.derived != nil {
			g.Exempt(c.derived...)
		}
		g.BlockDomain(c.blocked...)
		err := intercept.LookupAllowed(g.Ctx(), c.host)
		switch {
		case c.want == "" && err != nil:
			t.Errorf("%s: LookupAllowed(%q) = %v, want the lookup to run", c.name, c.host, err)
		case c.want != "" && (err == nil || !strings.HasPrefix(err.Error(), c.want+":")):
			t.Errorf("%s: LookupAllowed(%q) = %v, want %s", c.name, c.host, err, c.want)
		}
	}
}

// The same rows through the enrich engine: a stored exemption on another name,
// on the parent domain only, or on the name with a block rule on it resolves
// nothing.
func TestEnrichDNSStoredExemptionOvermatchQueriesNoResolver(t *testing.T) {
	s := startDNSServer(t)
	g := intercept.NewDialGate(t)
	g.StoreExemptions(db.TargetExemption{Host: "other.example", Port: 443}, db.TargetExemption{Host: "pkg.example.com", Port: 443},
		db.TargetExemption{Host: "blocked.example.com", Port: 443})
	g.BlockDomain("blocked.example.com")
	e := newEngine(t)

	names := []string{"unexempt.example", "sub.pkg.example.com", "pkg.example.com.evil", "blocked.example.com"}
	for n, name := range names {
		resolve(e, g.Ctx(), int64(n+1), name)
	}
	drain(t, s, e, int64(len(names)+1))
	for _, name := range names {
		if n := s.queries(name); n != 0 {
			t.Fatalf("%d resolver queries for %s, which no stored exemption approves; want none", n, name)
		}
	}
}

// The exemption list refuses port 0, so no stored exemption carries the port of
// a lookup: that is why the lookup takes an exemption on any port of the name.
func TestSetExemptionsRefusesPortZero(t *testing.T) {
	t.Parallel()
	ic := intercept.New(nil) // refused before anything is stored
	if _, _, err := ic.SetExemptions([]db.TargetExemption{{Host: "pkg.example.com", Port: 0}}, "test"); !errors.Is(err, intercept.ErrInvalidExemption) {
		t.Fatalf("SetExemptions(pkg.example.com:0) = %v, want it refused", err)
	}
}

// The exemption is read when the lookup runs: one removed after the lookup was
// queued and before the worker runs it resolves nothing.
func TestEnrichDNSExemptionRemovedBeforeRunQueriesNoResolver(t *testing.T) {
	s := startDNSServer(t)
	g := intercept.NewDialGate(t)
	g.Pin("busy.example.com", 443, "203.0.113.8")
	g.StoreExemptions(db.TargetExemption{Host: "late.example.com", Port: 443})
	e := newEngine(t)

	release := s.holdName(t, "busy.example.com")
	resolve(e, g.Ctx(), 1, "busy.example.com")
	s.waitFor(t, "busy.example.com")
	resolve(e, g.Ctx(), 2, "late.example.com")
	g.StoreExemptions()
	release()

	drain(t, s, e, 3)
	if n := s.queries("late.example.com"); n != 0 {
		t.Fatalf("%d resolver queries for late.example.com after its exemption was removed; want none", n)
	}
}
