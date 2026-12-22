package traffic

import "testing"

func TestTargetHealthWarnsOnGatewayStormAcrossRoutes(t *testing.T) {
	tr := NewTargetHealthTracker()
	base := TargetHealthSample{TaskID: "7", Host: "10.0.0.5:8080", Template: "/login", Method: "GET"}
	// No warning before the host has ever answered normally.
	for i := 0; i < 20; i++ {
		base.StatusCode = 502
		if _, warn := tr.Observe(base); warn {
			t.Fatal("warned before any healthy response")
		}
	}
	healthy := base
	healthy.StatusCode = 200
	if _, warn := tr.Observe(healthy); warn {
		t.Fatal("healthy response warned")
	}
	// 15 consecutive failures on one route are not enough: requires 2 routes.
	for i := 0; i < 14; i++ {
		base.StatusCode = 502
		if _, warn := tr.Observe(base); warn {
			t.Fatalf("warned early at failure %d", i+1)
		}
	}
	other := base
	other.Template = "/dashboard"
	other.Method = "POST"
	other.StatusCode = 503
	ev, warn := tr.Observe(other)
	if !warn {
		t.Fatal("expected target-health warning at 15 consecutive failures over 2 routes")
	}
	if ev.Consecutive != 15 || len(ev.Routes) != 2 || ev.Host != "10.0.0.5:8080" || ev.LastStatusCode != 503 {
		t.Fatalf("event = %+v", ev)
	}
	// The same outage warns only once.
	base.StatusCode = 502
	if _, warn := tr.Observe(base); warn {
		t.Fatal("warned twice for the same outage")
	}
	// A healthy response re-arms the detector for a later outage.
	if _, warn := tr.Observe(healthy); warn {
		t.Fatal("healthy response warned")
	}
	for i := 0; i < 15; i++ {
		s := base
		if i%2 == 1 {
			s.Template = "/dashboard"
		}
		s.StatusCode = 502
		if _, warn := tr.Observe(s); warn && i != 14 {
			t.Fatalf("warned early after recovery at failure %d", i+1)
		}
	}
}

func TestTargetHealthNonFailureResetsStreak(t *testing.T) {
	tr := NewTargetHealthTracker()
	healthy := TargetHealthSample{TaskID: "7", Host: "app.example.test", Template: "/a", Method: "GET", StatusCode: 200}
	if _, warn := tr.Observe(healthy); warn {
		t.Fatal("healthy warned")
	}
	for i := 0; i < 14; i++ {
		s := healthy
		s.StatusCode = 502
		if _, warn := tr.Observe(s); warn {
			t.Fatalf("early warn at %d", i+1)
		}
	}
	// A 500 is not a gateway failure; it resets the consecutive run.
	reset := healthy
	reset.StatusCode = 500
	if _, warn := tr.Observe(reset); warn {
		t.Fatal("500 warned")
	}
	for i := 0; i < 14; i++ {
		s := healthy
		s.StatusCode = 504
		s.Template = "/b"
		if _, warn := tr.Observe(s); warn {
			t.Fatalf("early warn after reset at %d", i+1)
		}
	}
}

func TestTargetHealthEventCurrentTracksOutageGeneration(t *testing.T) {
	tr := NewTargetHealthTracker()
	healthy := TargetHealthSample{TaskID: "7", Host: "app.example.test:80", Template: "/a", Method: "GET", StatusCode: 200}
	tr.Observe(healthy)
	var ev TargetHealthEvent
	var warn bool
	for i := 0; i < 15; i++ {
		s := healthy
		s.StatusCode = 502
		if i%2 == 1 {
			s.Template = "/b"
		}
		ev, warn = tr.Observe(s)
	}
	if !warn || !tr.EventCurrent(ev) {
		t.Fatalf("current outage event not current: warn=%v ev=%+v", warn, ev)
	}
	// Recovery makes the queued event stale.
	tr.Observe(healthy)
	if tr.EventCurrent(ev) {
		t.Fatal("event stayed current after recovery")
	}
	// A later outage is a new generation and the old event stays stale.
	var ev2 TargetHealthEvent
	for i := 0; i < 15; i++ {
		s := healthy
		s.StatusCode = 503
		if i%2 == 1 {
			s.Template = "/b"
		}
		ev2, warn = tr.Observe(s)
	}
	if !warn || ev2.Outage == ev.Outage || !tr.EventCurrent(ev2) || tr.EventCurrent(ev) {
		t.Fatalf("outage generations wrong: ev=%+v ev2=%+v warn=%v", ev, ev2, warn)
	}
}

func TestTargetHealthQueuedEventSurvives500(t *testing.T) {
	tr := NewTargetHealthTracker()
	healthy := TargetHealthSample{TaskID: "7", Host: "app.example.test:80", Template: "/a", Method: "GET", StatusCode: 200}
	tr.Observe(healthy)
	var ev TargetHealthEvent
	var warn bool
	for i := 0; i < 15; i++ {
		s := healthy
		s.StatusCode = 502
		if i%2 == 1 {
			s.Template = "/b"
		}
		ev, warn = tr.Observe(s)
	}
	if !warn || !tr.EventCurrent(ev) {
		t.Fatalf("warning not current: warn=%v ev=%+v", warn, ev)
	}
	reset := healthy
	reset.StatusCode = 500
	tr.Observe(reset)
	if !tr.EventCurrent(ev) {
		t.Fatal("queued warning became stale after a 500 before publication")
	}
	tr.Observe(healthy)
	if tr.EventCurrent(ev) {
		t.Fatal("queued warning stayed current after healthy recovery")
	}
}

func TestTargetHealthDoesNotRearmWarningOn500(t *testing.T) {
	tr := NewTargetHealthTracker()
	healthy := TargetHealthSample{TaskID: "7", Host: "app.example.test:80", Template: "/a", Method: "GET", StatusCode: 200}
	tr.Observe(healthy)
	var warned bool
	for i := 0; i < 15; i++ {
		s := healthy
		s.StatusCode = 502
		if i%2 == 1 {
			s.Template = "/b"
		}
		_, warned = tr.Observe(s)
	}
	if !warned {
		t.Fatal("expected initial warning")
	}
	reset := healthy
	reset.StatusCode = 500
	if _, warn := tr.Observe(reset); warn {
		t.Fatal("500 warned")
	}
	for i := 0; i < 15; i++ {
		s := healthy
		s.StatusCode = 503
		if i%2 == 1 {
			s.Template = "/b"
		}
		if _, warn := tr.Observe(s); warn {
			t.Fatalf("warned again after 500 without healthy recovery on failure %d", i+1)
		}
	}
	if _, warn := tr.Observe(healthy); warn {
		t.Fatal("healthy warned")
	}
	for i := 0; i < 15; i++ {
		s := healthy
		s.StatusCode = 502
		if i%2 == 1 {
			s.Template = "/b"
		}
		_, warned = tr.Observe(s)
		if i == 14 && !warned {
			t.Fatal("warning did not re-arm after healthy recovery")
		}
	}
}

func TestTrafficObserveTransportErrorNotifiesObserver(t *testing.T) {
	var tr Traffic
	var got []Observed
	tr.AddTransportObserver(func(o Observed) { got = append(got, o) })
	tr.ObserveTransportError("7", "GET", "http://app.example.test:8080/api/items/7?x=1")
	if len(got) != 1 {
		t.Fatalf("observed %d transport errors, want 1", len(got))
	}
	if got[0].TaskID != "7" || got[0].Host != "app.example.test:8080" || got[0].Status != 0 || got[0].Template != "/api/items/{id}" {
		t.Fatalf("observed transport error = %+v", got[0])
	}
}
