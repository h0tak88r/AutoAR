package agent

import (
	"strings"
	"testing"
)

func TestRenderEgressDenialsApprovedFirstAndFramed(t *testing.T) {
	t.Parallel()
	env := newDataEnvelope()
	out := renderEgressDenials([]EgressDeniedHost{
		{Host: "dns.google", LastDeny: "2026-12-11T02:12:00Z"},
		{Host: "www.example.co.th", LastDeny: "2026-12-11T02:11:00Z", Approved: true},
	}, env)
	for _, want := range []string{"approved_now www.example.co.th", "not_approved dns.google", "not evidence that the host is down", "SERVFAIL", "field=" + egressDenialsField, env.nonce} {
		if !strings.Contains(out, want) {
			t.Fatalf("block misses %q:\n%s", want, out)
		}
	}
	if strings.Index(out, "approved_now") > strings.Index(out, "not_approved dns.google") {
		t.Fatalf("approved hosts must come first:\n%s", out)
	}
	if !strings.Contains(out, "dispatch work that connects to them again") {
		t.Fatalf("approved hosts need the retry instruction:\n%s", out)
	}
}

func TestRenderEgressDenialsEmptyAndCapped(t *testing.T) {
	t.Parallel()
	env := newDataEnvelope()
	if got := renderEgressDenials(nil, env); got != "" {
		t.Fatalf("no denials must render nothing, got %q", got)
	}
	var many []EgressDeniedHost
	for i := 0; i < plannerMaxEgressDenials+3; i++ {
		many = append(many, EgressDeniedHost{Host: strings.Repeat("a", i+1) + ".example", LastDeny: "t"})
	}
	out := renderEgressDenials(many, env)
	if !strings.Contains(out, "(+3 more)") {
		t.Fatalf("expected the overflow line:\n%s", out)
	}
	if strings.Contains(out, "dispatch work that connects to them again") {
		t.Fatalf("no approved host, no retry instruction:\n%s", out)
	}
}

func TestPlannerEgressDenialsBlockOffWithoutSource(t *testing.T) {
	t.Parallel()
	p := &Planner{}
	if got := p.egressDenialsBlock(41, newDataEnvelope()); got != "" {
		t.Fatalf("nil source must render nothing, got %q", got)
	}
	p.SetEgressDenials(func(id int64) []EgressDeniedHost {
		if id != 41 {
			t.Fatalf("task id %d", id)
		}
		return []EgressDeniedHost{{Host: "x.example", LastDeny: "t", Approved: true}}
	})
	if got := p.egressDenialsBlock(41, newDataEnvelope()); !strings.Contains(got, "approved_now x.example") {
		t.Fatalf("block = %q", got)
	}
}
