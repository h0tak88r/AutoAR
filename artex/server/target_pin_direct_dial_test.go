package server

import (
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
)

// The target fingerprint and asset enrichment dial the target themselves,
// through the pinned dialer, without a proxy. Whatever makes other traffic go
// through a proxy (traffic capture with no global proxy, a global proxy, or a
// pin approved while capture was on and capture turned off since), their
// connection goes only to the addresses the pin holds: a name that rebinds to
// another address after the approval is not reached.

type directDialMode struct {
	name string
	// proxyOn puts a proxy in the path before the approval; proxyOffAfter, when
	// set, removes it after the approval.
	proxyOn, proxyOffAfter func(t *testing.T, g *gateServer)
	withRecorder           bool
}

func directDialModes() []directDialMode {
	capture := func(on bool) func(t *testing.T, g *gateServer) {
		return func(t *testing.T, g *gateServer) {
			t.Helper()
			if _, err := g.m.SetTrafficEnabled(on); err != nil {
				t.Fatal(err)
			}
		}
	}
	return []directDialMode{
		{name: "capture on, no global proxy", proxyOn: capture(true), withRecorder: true},
		{name: "global proxy", proxyOn: func(t *testing.T, g *gateServer) {
			t.Helper()
			if err := g.m.SetGlobalProxy("http://127.0.0.1:3128"); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = g.m.SetGlobalProxy("") })
		}},
		{name: "capture off after a name-only approval", proxyOn: capture(true), proxyOffAfter: capture(false), withRecorder: true},
	}
}

// directDialGate is a gated task whose goal host app.example.com:<port> is
// approved while the mode's proxy is in the path, at the decoy 203.0.113.7.
// The name then answers 10.0.0.5, the victim. A dial by name would reach the
// victim too, as a system dialer that resolves the name again would.
func directDialGate(t *testing.T, mode directDialMode) (g *gateServer, task *Task, dialer *routeDialer, goal, key string, decoyHits, victimHits *atomic.Int64) {
	t.Helper()
	if mode.withRecorder {
		g = newGateServerWithProxy(t, recordingProxyTestAddr(t))
		wasOn := g.m.TrafficEnabled()
		t.Cleanup(func() { _, _ = g.m.SetTrafficEnabled(wasOn) })
	} else {
		g = newGateServer(t)
	}
	t.Cleanup(g.m.Enrich().Close)
	on := true
	task = g.newTask(t, db.TaskCreateOptions{TargetGate: &on})
	decoy, dh, _, port := countingServer(t)
	victim, vh, _, _ := countingServer(t)
	res := &countingResolver{answers: map[string][]string{"app.example.com": {"203.0.113.7"}}}
	g.m.interceptor.SetResolver(res)
	dialer = newRouteDialer(g)
	dialer.route("203.0.113.7:"+port, decoy.Listener.Addr().String())
	dialer.route("10.0.0.5:"+port, victim.Listener.Addr().String())
	dialer.route("app.example.com:"+port, victim.Listener.Addr().String())
	key = "app.example.com:" + port
	goal = "http://" + key + "/"

	mode.proxyOn(t, g)
	if g.m.ProxyAddr() == "" {
		t.Fatal("no proxy in the path")
	}
	if r := intercept.GateRenderedURL(gatedCtx(task, 0), "target_fingerprint", goal); r.Code != intercept.TargetApprovalPending {
		t.Fatalf("goal before the approval: %+v", r)
	}
	id, _, _, ok := openTargetRequest(t, g.m.pg, task.ID, key)
	if !ok {
		t.Fatalf("no request on %s", key)
	}
	decide(t, g, id, "allowed")
	pins, err := g.m.pg.ListTargetPins(taskRef(t, task))
	if err != nil || len(pins) != 1 || !pins[0].NameOnlyEffective {
		t.Fatalf("pins = %+v, %v; want one pin approved name-only", pins, err)
	}
	if mode.proxyOffAfter != nil {
		mode.proxyOffAfter(t, g)
		if g.m.ProxyAddr() != "" {
			t.Fatal("the proxy is still in the path")
		}
	}
	res.set("app.example.com", "10.0.0.5")
	failDefaultTransportDials(t)
	return g, task, dialer, goal, key, dh, vh
}

func TestFingerprintDialIgnoresProxyNameOnly(t *testing.T) {
	for _, mode := range directDialModes() {
		t.Run(mode.name, func(t *testing.T) {
			g, task, dialer, goal, _, decoyHits, victimHits := directDialGate(t, mode)
			fp, _, err := g.s.FingerprintTarget(t.Context(), task, goal)
			if err == nil || fp != nil || !strings.Contains(err.Error(), intercept.TargetApprovalPending+": the connection to") {
				t.Fatalf("rebound target: fp=%+v err=%v, want a refusal at the dial", fp, err)
			}
			if victimHits.Load() != 0 || decoyHits.Load() != 0 {
				t.Fatalf("victim hits %d, decoy hits %d; want none", victimHits.Load(), decoyHits.Load())
			}
			if got := dialer.calls(); len(got) != 0 {
				t.Fatalf("dialled %v, want nothing", got)
			}
		})
	}
}

func TestEnrichDialIgnoresProxyNameOnly(t *testing.T) {
	for _, mode := range directDialModes() {
		t.Run(mode.name, func(t *testing.T) {
			g, task, dialer, goal, key, decoyHits, victimHits := directDialGate(t, mode)
			g.m.Enrich().ProbeSite(gatedCtx(task, 0), 1, goal)
			// The probe runs in the background: it ends either at the victim or
			// with the refused dial's address request on the key.
			waitUntil(t, "the probe", func() bool {
				_, _, _, refused := openTargetRequest(t, g.m.pg, task.ID, key)
				return victimHits.Load() > 0 || refused
			})
			if victimHits.Load() != 0 || decoyHits.Load() != 0 {
				t.Fatalf("victim hits %d, decoy hits %d; want none", victimHits.Load(), decoyHits.Load())
			}
			if got := dialer.calls(); len(got) != 0 {
				t.Fatalf("dialled %v, want nothing", got)
			}
		})
	}
}
