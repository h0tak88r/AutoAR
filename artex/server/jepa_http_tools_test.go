package server

import (
	"context"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/jepa"
)

// The calibrated hold applies to WebFetch only. RawHTTP and RaceHTTP are never
// held before execution, even when the model would predict a sequential no-op.
func TestJepaAdviceHoldsWebFetchOnlyNeverWireTools(t *testing.T) {
	t.Parallel()
	svc := &fakeWorldModel{score: jepa.Score{Shift: 0.02, Uncertainty: 0.1, PNoop: 0.96}}
	l := testJepaLink(t, svc)
	l.remember(7, "app.example.test:443", 42)
	ctx := context.Background()

	msg, hold := l.advise(ctx, 7, "WebFetch", []byte(`{"url":"https://app.example.test/api/me"}`))
	if !hold || !strings.Contains(msg, jepa.CodePredictedNoop) {
		t.Fatalf("WebFetch advise hold=%v msg=%q", hold, msg)
	}
	hits := svc.hits.Load()
	for name, c := range map[string]struct {
		task        int64
		tool, input string
	}{
		"RawHTTP":               {7, "RawHTTP", `{"method":"GET","url":"https://app.example.test/api/raw"}`},
		"RawHTTP raw_wire":      {7, "RawHTTP", `{"url":"https://app.example.test/ignored","raw_wire":"GET /raw HTTP/1.1\r\nHost: app.example.test\r\n\r\n"}`},
		"RawHTTP sequence":      {7, "RawHTTP", `{"requests":[{"method":"GET","url":"https://app.example.test/a"},{"method":"GET","url":"https://app.example.test/b"}]}`},
		"RaceHTTP requests":     {7, "RaceHTTP", `{"requests":[{"method":"GET","url":"https://app.example.test/admin"},{"method":"POST","url":"https://app.example.test/login","body":"u=x"}]}`},
		"RaceHTTP single":       {7, "RaceHTTP", `{"single":{"method":"POST","url":"https://app.example.test/login"},"count":8}`},
		"Bash":                  {7, "Bash", `{"command":"curl https://app.example.test/api/raw"}`},
		"unknown host WebFetch": {7, "WebFetch", `{"url":"https://unknown.example.test/api"}`},
	} {
		if msg, hold := l.advise(ctx, c.task, c.tool, []byte(c.input)); hold || msg != "" {
			t.Errorf("%s was held: %q", name, msg)
		}
	}
	if svc.hits.Load() != hits {
		t.Fatalf("RawHTTP/RaceHTTP/Bash reached the world model: hits %d -> %d", hits, svc.hits.Load())
	}
	// The calibrated rule still applies on WebFetch: a low PNoop is not held.
	svc2 := &fakeWorldModel{score: jepa.Score{Shift: 0.01, Uncertainty: 0.2, PNoop: 0.94}}
	l2 := testJepaLink(t, svc2)
	l2.remember(7, "app.example.test:443", 42)
	if msg, hold := l2.advise(ctx, 7, "WebFetch", []byte(`{"url":"https://app.example.test/api/next"}`)); hold || msg != "" {
		t.Fatalf("sub-threshold WebFetch was held: %q", msg)
	}
}
