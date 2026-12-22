package egress

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// With a fallback, the engine's HTTP tools and the scope guard share one limit
// even while the noise profile is off, and the setting still reads off.
func TestFallbackLimitsWhileOff(t *testing.T) {
	before := current.Load()
	t.Cleanup(func() { SetFallback(Profile{}); current.Store(before) })
	SetProfile(Profiles["off"])
	SetFallback(Profile{Name: "limit", RPS: 20, Burst: 1, MaxPerHost: 4, MaxGlobal: 8})
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer srv.Close()
	c := http.Client{Transport: Dynamic("test", http.DefaultTransport)}
	send := func() time.Duration {
		start := time.Now()
		for range 5 {
			req, _ := http.NewRequest(http.MethodPost, srv.URL, nil)
			resp, err := c.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if err := WaitWithin(context.Background(), HostKey(req.URL), time.Minute); err != nil {
				t.Fatal(err)
			}
		}
		return time.Since(start)
	}
	if d := send(); d < 400*time.Millisecond {
		t.Errorf("ten turns at 20 a second took %s", d)
	}
	if p := ConfiguredProfile(); p.RPS != 0 {
		t.Errorf("the setting reads %q", p.Name)
	}
	SetProfile(Profile{Name: "set", RPS: 1000, Burst: 100, MaxPerHost: 4, MaxGlobal: 8})
	if CurrentProfile().Name != "set" {
		t.Error("the fallback replaces a profile that is set")
	}
	SetProfile(Profiles["off"])
	SetFallback(Profile{})
	if d := send(); d > 300*time.Millisecond {
		t.Errorf("without a fallback ten turns took %s", d)
	}
}
