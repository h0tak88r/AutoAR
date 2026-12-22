package traffic

import (
	"fmt"
	"testing"
	"time"
)

func transportSample(task, host, source, id string, at time.Time) TargetHealthSample {
	return TargetHealthSample{
		TaskID: task, Host: host, Method: "GET", StatusCode: 502,
		ExchangeID: id, Transport: true, Source: source, At: at,
	}
}

func TestTargetHealthTransportWarnsAfterHealthyBaseline(t *testing.T) {
	tr := NewTargetHealthTracker()
	now := time.Unix(1_000, 0)
	tr.now = func() time.Time { return now }
	const host = "10.250.3.33:43300"

	if _, warn := tr.Observe(TargetHealthSample{TaskID: "396", Host: host, StatusCode: 200, At: now}); warn {
		t.Fatal("healthy response warned")
	}
	for i := 0; i < 4; i++ {
		now = now.Add(time.Second)
		if _, warn := tr.ObserveTransport(transportSample("396", host, "proxy", fmt.Sprintf("p%d", i), now)); warn {
			t.Fatalf("warned early at failure %d", i+1)
		}
	}
	now = now.Add(time.Second)
	ev, warn := tr.ObserveTransport(transportSample("396", host, "proxy", "p4", now))
	if !warn {
		t.Fatal("expected transport warning at 5 failures after healthy baseline")
	}
	if !ev.Transport || ev.Unreachable || ev.Host != host || ev.Consecutive != 5 {
		t.Fatalf("event = %+v", ev)
	}
}

func TestTargetHealthTransportIgnoresFailuresWithoutHealthyBaseline(t *testing.T) {
	tr := NewTargetHealthTracker()
	now := time.Unix(2_000, 0)
	tr.now = func() time.Time { return now }
	const host = "10.250.3.33:43300"

	for i := 0; i < 100; i++ {
		now = now.Add(time.Second)
		if _, warn := tr.ObserveTransport(transportSample("396", host, "audit:socks5", fmt.Sprintf("scan-%d", i), now)); warn {
			t.Fatalf("warned on scan failure %d without healthy baseline", i+1)
		}
	}
	if _, warn := tr.Observe(TargetHealthSample{TaskID: "396", Host: host, StatusCode: 200, At: now}); warn {
		t.Fatal("healthy response warned")
	}
	for i := 0; i < 5; i++ {
		now = now.Add(time.Second)
		_, warn := tr.ObserveTransport(transportSample("396", host, "audit:socks5", fmt.Sprintf("post-%d", i), now))
		if i == 4 && !warn {
			t.Fatal("transport warning did not fire after a healthy baseline")
		}
		if i < 4 && warn {
			t.Fatalf("warned early at %d", i+1)
		}
	}
}

func TestTargetHealthTransportKeyedByTaskAndHostPort(t *testing.T) {
	tr := NewTargetHealthTracker()
	now := time.Unix(3_000, 0)
	tr.now = func() time.Time { return now }
	for _, h := range []string{"app.example.test:80", "app.example.test:443", "other.example.test:80"} {
		tr.Observe(TargetHealthSample{TaskID: "7", Host: h, StatusCode: 200, At: now})
	}
	tr.Observe(TargetHealthSample{TaskID: "8", Host: "app.example.test:80", StatusCode: 200, At: now})

	for i := 0; i < 4; i++ {
		now = now.Add(time.Second)
		tr.ObserveTransport(transportSample("7", "app.example.test:80", "proxy", fmt.Sprintf("a%d", i), now))
		tr.ObserveTransport(transportSample("7", "app.example.test:443", "proxy", fmt.Sprintf("b%d", i), now))
		tr.ObserveTransport(transportSample("7", "other.example.test:80", "proxy", fmt.Sprintf("c%d", i), now))
		tr.ObserveTransport(transportSample("8", "app.example.test:80", "proxy", fmt.Sprintf("d%d", i), now))
	}
	now = now.Add(time.Second)
	ev, warn := tr.ObserveTransport(transportSample("7", "APP.EXAMPLE.TEST:80", "proxy", "a4", now))
	if !warn || ev.Host != "app.example.test:80" || ev.TaskID != "7" {
		t.Fatalf("fifth failure on task 7 / port 80 = warn=%v ev=%+v", warn, ev)
	}
	for i := 0; i < 20; i++ {
		now = now.Add(time.Second)
		if _, warn := tr.ObserveTransport(transportSample("7", "app.example.test", "proxy", fmt.Sprintf("bare-%d", i), now)); warn {
			t.Fatal("bare hostname transport failure was counted")
		}
	}
}

func TestTargetHealthTransportNormalizesExplicitPorts(t *testing.T) {
	tr := NewTargetHealthTracker()
	now := time.Unix(3_500, 0)
	tr.now = func() time.Time { return now }
	// The server supplies the canonical host:port; the tracker normalizes an
	// explicit numeric port with leading zeroes to the same endpoint key.
	tr.Observe(TargetHealthSample{TaskID: "7", Host: "app.example.test:00443", StatusCode: 200, At: now})
	for i := 0; i < 4; i++ {
		now = now.Add(time.Second)
		if _, warn := tr.ObserveTransport(transportSample("7", "app.example.test:443", "proxy", fmt.Sprintf("n%d", i), now)); warn {
			t.Fatalf("warned early at %d", i+1)
		}
	}
	now = now.Add(time.Second)
	ev, warn := tr.ObserveTransport(transportSample("7", "APP.EXAMPLE.TEST:0443", "proxy", "n4", now))
	if !warn || ev.Host != "app.example.test:443" {
		t.Fatalf("normalized port warning = warn=%v ev=%+v", warn, ev)
	}
}

func TestTargetHealthTransportDeduplicatesSourcesAndResets(t *testing.T) {
	tr := NewTargetHealthTracker()
	now := time.Unix(4_000, 0)
	tr.now = func() time.Time { return now }
	const host = "app.example.test:443"
	tr.Observe(TargetHealthSample{TaskID: "9", Host: host, StatusCode: 200, At: now})

	base := now
	if _, warn := tr.ObserveTransport(transportSample("9", host, "proxy", "flow-0", base)); warn {
		t.Fatal("warned at first failure")
	}
	if _, warn := tr.ObserveTransport(transportSample("9", host, "audit:capture-https-connect", "audit-0", base)); warn {
		t.Fatal("duplicate cross-source failure warned")
	}
	if _, warn := tr.ObserveTransport(transportSample("9", host, "proxy", "flow-0", base.Add(time.Second))); warn {
		t.Fatal("exact duplicate warned")
	}
	for i := 1; i < 4; i++ {
		at := base.Add(time.Duration(i) * 2 * time.Second)
		if _, warn := tr.ObserveTransport(transportSample("9", host, "proxy", fmt.Sprintf("flow-%d", i), at)); warn {
			t.Fatalf("warned early on proxy %d", i+1)
		}
		if _, warn := tr.ObserveTransport(transportSample("9", host, "audit:capture-https-connect", fmt.Sprintf("audit-%d", i), at)); warn {
			t.Fatalf("warned early on duplicate audit %d", i+1)
		}
	}
	at := base.Add(8 * time.Second)
	if _, warn := tr.ObserveTransport(transportSample("9", host, "proxy", "flow-4", at)); !warn {
		t.Fatal("expected warning on fifth distinct failure")
	}
	tr.Observe(TargetHealthSample{TaskID: "9", Host: host, StatusCode: 404, At: at.Add(time.Second)})
	for i := 0; i < 4; i++ {
		at = at.Add(time.Second)
		if _, warn := tr.ObserveTransport(transportSample("9", host, "proxy", fmt.Sprintf("r%d", i), at)); warn {
			t.Fatalf("warned early after recovery at %d", i+1)
		}
	}
	at = at.Add(time.Second)
	if _, warn := tr.ObserveTransport(transportSample("9", host, "proxy", "r4", at)); !warn {
		t.Fatal("warning did not re-arm after healthy recovery")
	}

	tr.Observe(TargetHealthSample{TaskID: "9", Host: host, StatusCode: 200, At: at.Add(time.Second)})
	at = at.Add(2 * time.Second)
	for i := 0; i < 3; i++ {
		at = at.Add(time.Second)
		tr.ObserveTransport(transportSample("9", host, "proxy", fmt.Sprintf("five-%d", i), at))
	}
	tr.Observe(TargetHealthSample{TaskID: "9", Host: host, StatusCode: 500, At: at})
	at = at.Add(time.Second)
	if _, warn := tr.ObserveTransport(transportSample("9", host, "proxy", "five-3", at)); warn {
		t.Fatal("warned before fifth failure after 500")
	}
	at = at.Add(time.Second)
	if _, warn := tr.ObserveTransport(transportSample("9", host, "proxy", "five-4", at)); !warn {
		t.Fatal("500 reset the transport streak")
	}
}

func TestTargetHealthTransportPairsOneToOneAndKeepsIndependentSOCKS5(t *testing.T) {
	tr := NewTargetHealthTracker()
	now := time.Unix(4_500, 0)
	tr.now = func() time.Time { return now }
	const host = "app.example.test:443"
	tr.Observe(TargetHealthSample{TaskID: "9", Host: host, StatusCode: 200, At: now})
	base := now
	tr.ObserveTransport(transportSample("9", host, "proxy", "p0", base))
	// Same attempt from the capture leg: paired and skipped.
	tr.ObserveTransport(transportSample("9", host, "audit:capture-https-connect", "a0", base))
	tr.ObserveTransport(transportSample("9", host, "proxy", "p1", base.Add(100*time.Millisecond)))
	tr.ObserveTransport(transportSample("9", host, "audit:capture-https-connect", "a1", base.Add(100*time.Millisecond)))
	tr.ObserveTransport(transportSample("9", host, "proxy", "p2", base.Add(200*time.Millisecond)))
	tr.ObserveTransport(transportSample("9", host, "proxy", "p3", base.Add(300*time.Millisecond)))
	// A SOCKS5 failure is an independent attempt: it must count as the fifth.
	ev, warn := tr.ObserveTransport(transportSample("9", host, "audit:socks5", "s0", base.Add(300*time.Millisecond)))
	if !warn || ev.Consecutive != 5 {
		t.Fatalf("SOCKS5 failure not counted as fifth: warn=%v ev=%+v", warn, ev)
	}
}

func TestTargetHealthTransportEscalatesOnlyAfterFifteenSeconds(t *testing.T) {
	tr := NewTargetHealthTracker()
	base := time.Unix(5_000, 0)
	tr.now = func() time.Time { return base }
	const host = "10.250.3.33:43300"
	tr.Observe(TargetHealthSample{TaskID: "396", Host: host, StatusCode: 200, At: base})

	var warnEvent TargetHealthEvent
	for i := 0; i < 5; i++ {
		at := base.Add(time.Duration(i) * time.Second)
		ev, warn := tr.ObserveTransport(transportSample("396", host, "proxy", fmt.Sprintf("w%d", i), at))
		if i == 4 {
			if !warn {
				t.Fatal("missing warning at 5 failures")
			}
			warnEvent = ev
		}
	}
	warnedAt := base.Add(4 * time.Second)
	// A single concurrent burst (here 25 failures in one second) must not
	// escalate, even though it exceeds 10 additional failures.
	for i := 0; i < 25; i++ {
		ev, warn := tr.ObserveTransport(transportSample("396", host, "proxy", fmt.Sprintf("burst-%d", i), warnedAt.Add(500*time.Millisecond)))
		if warn || ev.Unreachable {
			t.Fatalf("burst escalated early: %+v", ev)
		}
	}
	// Still too early: 14s after the warning.
	for i := 0; i < 10; i++ {
		ev, warn := tr.ObserveTransport(transportSample("396", host, "proxy", fmt.Sprintf("early-%d", i), warnedAt.Add(14*time.Second)))
		if warn || ev.Unreachable {
			t.Fatalf("escalated before 15s: %+v", ev)
		}
	}
	// After 15s real clock, 10 failures in a 15s window escalate; the first one
	// carries the event, and the prior burst/early failures do not count.
	var escalate TargetHealthEvent
	for i := 0; i < 10; i++ {
		at := warnedAt.Add(16*time.Second + time.Duration(i)*100*time.Millisecond)
		ev, warn := tr.ObserveTransport(transportSample("396", host, "proxy", fmt.Sprintf("e%d", i), at))
		if i < 9 && warn {
			t.Fatalf("escalated early at post-15s failure %d", i+1)
		}
		if i == 9 {
			if !warn || !ev.Unreachable || !ev.Transport || ev.Outage != warnEvent.Outage || ev.Consecutive != 10 {
				t.Fatalf("escalation event = warn=%v ev=%+v warning=%+v", warn, ev, warnEvent)
			}
			escalate = ev
		}
	}
	if _, warn := tr.ObserveTransport(transportSample("396", host, "proxy", "e10", warnedAt.Add(18*time.Second))); warn {
		t.Fatal("escalated twice for the same outage")
	}
	if !tr.EventCurrent(escalate) {
		t.Fatal("unreachable event did not stay current before recovery")
	}
	// Re-arm after a failed pause: escalation can be emitted again on the next
	// qualifying failure, while the warning remains current.
	if !tr.ResetEscalation("396", host, escalate.Outage) {
		t.Fatal("ResetEscalation did not find the outage")
	}
	if _, warn := tr.ObserveTransport(transportSample("396", host, "proxy", "retry-0", warnedAt.Add(19*time.Second))); warn {
		t.Fatal("escalation repeated without 10 failures")
	}
	for i := 1; i < 10; i++ {
		at := warnedAt.Add(19*time.Second + time.Duration(i)*100*time.Millisecond)
		ev, warn := tr.ObserveTransport(transportSample("396", host, "proxy", fmt.Sprintf("retry-%d", i), at))
		if i == 9 && (!warn || !ev.Unreachable) {
			t.Fatalf("ResetEscalation did not re-arm: warn=%v ev=%+v", warn, ev)
		}
	}
	tr.Observe(TargetHealthSample{TaskID: "396", Host: host, StatusCode: 200, At: warnedAt.Add(22 * time.Second)})
	if tr.EventCurrent(escalate) {
		t.Fatal("event stayed current after healthy recovery")
	}
}

func TestTargetHealthTransportRejectsRecordsBeforeHealthyResponse(t *testing.T) {
	tr := NewTargetHealthTracker()
	base := time.Unix(5_500, 0)
	tr.now = func() time.Time { return base }
	const host = "app.example.test:443"
	tr.Observe(TargetHealthSample{TaskID: "7", Host: host, StatusCode: 200, At: base})
	for i := 0; i < 5; i++ {
		at := base.Add(-time.Duration(5-i) * time.Second)
		if _, warn := tr.ObserveTransport(transportSample("7", host, "audit:capture-https-connect", fmt.Sprintf("old-%d", i), at)); warn {
			t.Fatal("pre-baseline record warned")
		}
	}
	for i := 0; i < 5; i++ {
		if _, warn := tr.ObserveTransport(transportSample("7", host, "proxy", fmt.Sprintf("new-%d", i), base.Add(time.Duration(i+1)*time.Second))); i == 4 && !warn {
			t.Fatal("post-baseline failures did not warn")
		}
	}
	// Later recovery at T+10s invalidates older audit records still being read.
	tr.Observe(TargetHealthSample{TaskID: "7", Host: host, StatusCode: 200, At: base.Add(10 * time.Second)})
	if _, warn := tr.ObserveTransport(transportSample("7", host, "audit:capture-https-connect", "stale-5", base.Add(6*time.Second))); warn {
		t.Fatal("post-recovery stale record warned")
	}
	for i := 0; i < 4; i++ {
		if _, warn := tr.ObserveTransport(transportSample("7", host, "proxy", fmt.Sprintf("after-%d", i), base.Add(time.Duration(11+i)*time.Second))); warn {
			t.Fatal("post-recovery failures warned early")
		}
	}
	if _, warn := tr.ObserveTransport(transportSample("7", host, "audit:capture-https-connect", "stale-6", base.Add(7*time.Second))); warn {
		t.Fatal("stale record counted toward new outage")
	}
	if _, warn := tr.ObserveTransport(transportSample("7", host, "proxy", "after-4", base.Add(15*time.Second))); !warn {
		t.Fatal("fifth post-recovery failure did not warn")
	}
}

func TestTargetHealthTransportWindowPrunesOldFailures(t *testing.T) {
	tr := NewTargetHealthTracker()
	now := time.Unix(6_000, 0)
	tr.now = func() time.Time { return now }
	const host = "app.example.test:443"
	tr.Observe(TargetHealthSample{TaskID: "7", Host: host, StatusCode: 200, At: now})
	for i := 0; i < 5; i++ {
		now = now.Add(8 * time.Second)
		if _, warn := tr.ObserveTransport(transportSample("7", host, "proxy", fmt.Sprintf("old%d", i), now)); warn {
			t.Fatalf("warning fired across a >30s span at failure %d", i+1)
		}
	}
}

func TestTargetHealthTransportTrimsTrailingDNSDots(t *testing.T) {
	tr := NewTargetHealthTracker()
	now := time.Unix(6_500, 0)
	tr.now = func() time.Time { return now }
	tr.Observe(TargetHealthSample{TaskID: "7", Host: "app.example.test:443", StatusCode: 200, Scheme: "https", At: now})
	for i := 0; i < 4; i++ {
		now = now.Add(time.Second)
		if _, warn := tr.ObserveTransport(transportSample("7", "APP.EXAMPLE.TEST.:0443", "proxy", fmt.Sprintf("d%d", i), now)); warn {
			t.Fatalf("warned early at %d", i+1)
		}
	}
	now = now.Add(time.Second)
	ev, warn := tr.ObserveTransport(transportSample("7", "app.example.test.:443", "proxy", "d4", now))
	if !warn || ev.Host != "app.example.test:443" || ev.Scheme != "https" {
		t.Fatalf("trailing-dot lookup = warn=%v ev=%+v", warn, ev)
	}
}

func TestTargetHealthTransportEscalationAnchorsWindowAtNewestEvent(t *testing.T) {
	tr := NewTargetHealthTracker()
	base := time.Unix(8_000, 0)
	tr.now = func() time.Time { return base }
	const host = "app.example.test:443"
	tr.Observe(TargetHealthSample{TaskID: "7", Host: host, StatusCode: 200, Scheme: "https", At: base})
	for i := 0; i < 5; i++ {
		at := base.Add(time.Duration(i) * time.Second)
		if _, warn := tr.ObserveTransport(transportSample("7", host, "proxy", fmt.Sprintf("w%d", i), at)); i == 4 && !warn {
			t.Fatal("missing warning at 5 failures")
		}
	}
	// One live failure at T+40 is already in the future relative to a late audit
	// record. Nine late failures at T+21..T+29 span 19s together with T+40, so
	// they must not escalate: only the failures within 15s of T+40 count.
	if _, warn := tr.ObserveTransport(transportSample("7", host, "proxy", "live", base.Add(40*time.Second))); warn {
		t.Fatal("single live failure escalated")
	}
	for i := 0; i < 9; i++ {
		at := base.Add(time.Duration(21+i) * time.Second)
		if ev, warn := tr.ObserveTransport(transportSample("7", host, "audit:capture-https-connect", fmt.Sprintf("late-%d", i), at)); warn || ev.Unreachable {
			t.Fatalf("late failures spanning >15s escalated: ev=%+v", ev)
		}
	}
}

func TestTargetHealthTransportDelayedOldFailureCannotCompleteNewBurst(t *testing.T) {
	tr := NewTargetHealthTracker()
	base := time.Unix(8_500, 0)
	tr.now = func() time.Time { return base }
	const host = "app.example.test:443"
	tr.Observe(TargetHealthSample{TaskID: "7", Host: host, StatusCode: 200, Scheme: "https", At: base})
	for i := 0; i < 4; i++ {
		at := base.Add(time.Duration(40+i) * time.Second)
		if _, warn := tr.ObserveTransport(transportSample("7", host, "proxy", fmt.Sprintf("live-%d", i), at)); warn {
			t.Fatalf("warned early at %d", i+1)
		}
	}
	// A delayed audit failure older than the 30s window of the live burst must
	// be pruned against the newest event, not appended as the fifth failure.
	if ev, warn := tr.ObserveTransport(transportSample("7", host, "audit:capture-https-connect", "old", base.Add(5*time.Second))); warn || ev.Unreachable {
		t.Fatalf("delayed old failure completed the burst: ev=%+v", ev)
	}
}

func TestTargetHealthTransportWarningTimeUsesNewestFailure(t *testing.T) {
	tr := NewTargetHealthTracker()
	base := time.Unix(9_000, 0)
	tr.now = func() time.Time { return base }
	const host = "app.example.test:443"
	tr.Observe(TargetHealthSample{TaskID: "7", Host: host, StatusCode: 200, Scheme: "https", At: base})
	for i := 0; i < 4; i++ {
		at := base.Add(time.Duration(40+i) * time.Second)
		if _, warn := tr.ObserveTransport(transportSample("7", host, "proxy", fmt.Sprintf("live-%d", i), at)); warn {
			t.Fatalf("warned early at %d", i+1)
		}
	}
	// The delayed record at T+20 completes the warning, but the newest
	// warning-forming failure is at T+43, so the 15s escalation delay anchors there.
	if _, warn := tr.ObserveTransport(transportSample("7", host, "audit:capture-https-connect", "late", base.Add(20*time.Second))); !warn {
		t.Fatal("delayed record did not complete the warning")
	}
	for i := 0; i < 10; i++ {
		at := base.Add(44 * time.Second)
		if ev, warn := tr.ObserveTransport(transportSample("7", host, "proxy", fmt.Sprintf("burst-%d", i), at)); warn || ev.Unreachable {
			t.Fatalf("escalated %ds after newest warning failure: ev=%+v", 1, ev)
		}
	}
	var escalate TargetHealthEvent
	for i := 0; i < 10; i++ {
		at := base.Add(58*time.Second + time.Duration(i)*100*time.Millisecond)
		ev, warn := tr.ObserveTransport(transportSample("7", host, "proxy", fmt.Sprintf("after-%d", i), at))
		if i == 9 {
			if !warn || !ev.Unreachable {
				t.Fatalf("no escalation 15s after newest warning failure: warn=%v ev=%+v", warn, ev)
			}
			escalate = ev
		}
	}
	if escalate.Outage == 0 {
		t.Fatal("missing escalation event")
	}
}

func TestTargetHealthOutageCurrentKeepsBareApplicationHost(t *testing.T) {
	tr := NewTargetHealthTracker()
	base := time.Unix(9_500, 0)
	tr.now = func() time.Time { return base }
	const host = "app.example.test"
	tr.Observe(TargetHealthSample{TaskID: "7", Host: host, StatusCode: 200, At: base})
	var ev TargetHealthEvent
	for i := 0; i < 15; i++ {
		template := "/a"
		if i%2 == 1 {
			template = "/b"
		}
		var warn bool
		ev, warn = tr.Observe(TargetHealthSample{TaskID: "7", Host: host, Method: "GET", Template: template, StatusCode: 502, At: base.Add(time.Duration(i+1) * time.Second)})
		if i == 14 && !warn {
			t.Fatal("missing gateway warning on bare host")
		}
	}
	if !tr.EventCurrent(ev) {
		t.Fatal("active gateway warning on bare host was not current")
	}
}

func TestTargetHealthTransportRecoverAndOtherHealthy(t *testing.T) {
	tr := NewTargetHealthTracker()
	base := time.Unix(7_000, 0)
	tr.now = func() time.Time { return base }
	const a, b = "app.example.test:443", "other.example.test:443"
	tr.Observe(TargetHealthSample{TaskID: "7", Host: a, StatusCode: 200, At: base})
	tr.Observe(TargetHealthSample{TaskID: "7", Host: b, StatusCode: 200, At: base})
	var ev TargetHealthEvent
	for i := 0; i < 5; i++ {
		ev, _ = tr.ObserveTransport(transportSample("7", a, "proxy", fmt.Sprintf("r%d", i), base.Add(time.Duration(i+1)*time.Second)))
	}
	if !tr.OtherHealthyTarget("7", a) {
		t.Fatal("healthy sibling host was not detected")
	}
	if tr.OtherHealthyTarget("7", b) {
		t.Fatal("only the warned host should be excluded")
	}
	if !tr.RecoverTransport("7", a, ev.Outage) {
		t.Fatal("RecoverTransport did not clear current outage")
	}
	if tr.EventCurrent(ev) {
		t.Fatal("event stayed current after RecoverTransport")
	}
	if !tr.OtherHealthyTarget("7", b) {
		t.Fatal("recovered host was not counted healthy")
	}
}
