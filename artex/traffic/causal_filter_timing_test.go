package traffic

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
)

func TestCausalCandidateVhostsFilterPublicHTMLAndCDN(t *testing.T) {
	a := NewCausalAnalyzer()
	body := strings.Join([]string{
		`<html xmlns="http://www.w3.org/1999/xhtml">`,
		`<head>`,
		`<link rel="stylesheet" href="https://getbootstrap.com/docs/5.3/dist/css/bootstrap.min.css">`,
		`<script src="https://code.jquery.com/jquery-3.7.1.min.js"></script>`,
		`</head><body>`,
		`<a href="https://github.com/example/repo">source</a>`,
		`<a href="https://www.w3.org/TR/html5/">spec</a>`,
		`Host: internal.router`,
		`ServerName https://backend.example.net:8443`,
		`Server at 172.16.9.9 Port 9090`,
		`<a href="http://192.168.0.5:8001/status">internal service</a>`,
		`<a href="http://100.64.0.42:8080/overlay">overlay</a>`,
		`<a href="http://198.18.0.42:8080/fake-ip">fake ip</a>`,
		`<a href="http://8.8.8.8/public">public</a>`,
		`</body></html>`,
	}, "\n")
	obs := causalSample("404", "vhost-noise", "GET", "10.250.3.50:45000", "/", 200, body, http.Header{"Content-Type": {"text/html"}}, "sid=x", 10)
	obs.ReqHost = "10.250.3.50:45000"
	a.Observe(obs)

	stacks := a.ProxyStacksForTask("404")
	if len(stacks) != 1 {
		t.Fatalf("stacks = %+v", stacks)
	}
	joined := strings.Join(stacks[0].CandidateVhosts, " ")
	for _, want := range []string{"internal.router", "backend.example.net:8443", "172.16.9.9:9090", "192.168.0.5:8001", "100.64.0.42:8080", "198.18.0.42:8080"} {
		if !strings.Contains(joined, want) {
			t.Errorf("candidate vhosts missing %q: %v", want, stacks[0].CandidateVhosts)
		}
	}
	for _, unwanted := range []string{"getbootstrap.com", "code.jquery.com", "github.com", "www.w3.org", "8.8.8.8"} {
		if strings.Contains(joined, unwanted) {
			t.Errorf("public HTML/CDN reference %q leaked into candidate vhosts: %v", unwanted, stacks[0].CandidateVhosts)
		}
	}

	b := NewCausalAnalyzer()
	scopeBody := `<script src="https://cdn.other.com/app.js"></script><a href="https://api.example.com/x">api</a><a href="https://cdn.other.com/x">cdn</a>`
	b.Observe(causalSample("405", "scope-vhost", "GET", "app.example.com", "/", 200, scopeBody, http.Header{"Content-Type": {"text/html"}}, "sid=x", 10))
	scopeJoined := ""
	for _, stack := range b.ProxyStacksForTask("405") {
		scopeJoined += " " + strings.Join(stack.CandidateVhosts, " ")
	}
	if !strings.Contains(scopeJoined, "api.example.com") {
		t.Fatalf("target subdomain missing from candidate vhosts: %q", scopeJoined)
	}
	if strings.Contains(scopeJoined, "cdn.other.com") {
		t.Fatalf("out-of-scope CDN host leaked into candidate vhosts: %q", scopeJoined)
	}
}

func TestCausalTimingAnomalyJitterFloorAndConfirmation(t *testing.T) {
	host, tmpl := "app.example.test", "/slow"
	warm := func(a *CausalAnalyzer, ms int64) {
		for i := 0; i < causalTimingWarmup; i++ {
			a.Observe(causalSample("3", fmt.Sprintf("warm-%d", i), "GET", host, tmpl, 200, `{"ok":true}`, nil, "sid=x", ms))
		}
	}
	timingSignals := func(a *CausalAnalyzer, task string) []PassiveSignal {
		var out []PassiveSignal
		for _, sig := range a.SignalsForTask(task) {
			if sig.Kind == "TIMING_ANOMALY" {
				out = append(out, sig)
			}
		}
		return out
	}

	t.Run("single sub-750ms jitter is suppressed until confirmed", func(t *testing.T) {
		a := NewCausalAnalyzer()
		warm(a, 5)
		a.Observe(causalSample("3", "jitter-1", "GET", host, tmpl, 200, `{"ok":true}`, nil, "sid=x", 488))
		if got := timingSignals(a, "3"); len(got) != 0 {
			t.Fatalf("first 488ms jitter emitted a signal: %+v", got)
		}
		a.Observe(causalSample("3", "jitter-2", "GET", host, tmpl, 200, `{"ok":true}`, nil, "sid=x", 488))
		got := timingSignals(a, "3")
		if len(got) != 1 {
			t.Fatalf("second 488ms exceedance did not emit one signal: %+v", got)
		}
		if got[0].Severity != "high" || got[0].SampleID != "jitter-2" ||
			!strings.Contains(got[0].Detail, "duration_ms=488") ||
			!strings.Contains(got[0].Detail, "effective_mad_ms=20") ||
			!strings.Contains(got[0].Detail, "threshold_ms=125") {
			t.Fatalf("timing signal = %+v", got[0])
		}
	})

	t.Run("single large delta emits on first exceedance", func(t *testing.T) {
		a := NewCausalAnalyzer()
		warm(a, 5)
		a.Observe(causalSample("3", "large", "GET", host, tmpl, 200, `{"ok":true}`, nil, "sid=x", 850))
		got := timingSignals(a, "3")
		if len(got) != 1 || got[0].SampleID != "large" || got[0].Severity != "high" {
			t.Fatalf("large timing delta = %+v", got)
		}
	})

	threshold, effectiveMAD := causalTimingThreshold(4, 1)
	if effectiveMAD != causalTimingMinMAD || threshold != 124 {
		t.Fatalf("timing threshold(4,1) = (%d,%d), want (124,20)", threshold, effectiveMAD)
	}
}
