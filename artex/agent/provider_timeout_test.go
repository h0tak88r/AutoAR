package agent

import (
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestProfileResponseTimeouts(t *testing.T) {
	t.Setenv("ARTEX_LLM_RESPONSE_HEADER_TIMEOUT", "45s")
	t.Setenv("ARTEX_LLM_STREAM_IDLE_TIMEOUT", "90s")
	for _, tc := range []struct {
		profile, header, idle time.Duration
	}{
		{0, 45 * time.Second, 90 * time.Second},
		{10 * time.Minute, 600 * time.Second, 600 * time.Second},
		{time.Second, time.Second, time.Second},
		{-1, 0, 0},
	} {
		cfg := Config{RequestTimeout: tc.profile}
		c, err := cfg.quotaAwareHTTPClient("")
		if err != nil {
			t.Fatal(err)
		}
		if c.Timeout != 0 {
			t.Fatalf("unexpected whole-request limit %v", c.Timeout)
		}
		base := c.Transport.(quotaAwareTransport).base
		if timed, ok := base.(*llmTimeoutTransport); ok {
			if tc.profile < 0 || timed.headerTimeout != tc.header || timed.streamIdleTimeout != tc.idle {
				t.Fatalf("profile %v: header %v, idle %v", tc.profile, timed.headerTimeout, timed.streamIdleTimeout)
			}
			base = timed.base
		} else if tc.profile >= 0 {
			t.Fatalf("profile %v did not install the timeout transport", tc.profile)
		}
		if got := base.(*http.Transport).ResponseHeaderTimeout; got != tc.header {
			t.Fatalf("profile %v: native header timeout = %v, want %v", tc.profile, got, tc.header)
		}
	}
}

// The profile may be more generous than both server limits. A leftover
// default timer in either the native or wrapped transport cuts this reply short.
func TestProfileTimeoutOverridesBothServerLimits(t *testing.T) {
	t.Setenv("ARTEX_LLM_RESPONSE_HEADER_TIMEOUT", "25ms")
	t.Setenv("ARTEX_LLM_STREAM_IDLE_TIMEOUT", "25ms")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(75 * time.Millisecond)
		_, _ = io.WriteString(w, "a")
		w.(http.Flusher).Flush()
		time.Sleep(75 * time.Millisecond)
		_, _ = io.WriteString(w, "b")
	}))
	defer srv.Close()

	for _, cfg := range []Config{
		{RequestTimeout: time.Second},
		{RequestTimeout: time.Second, HTTPTransport: srv.Client().Transport},
	} {
		c, err := cfg.quotaAwareHTTPClient("")
		if err != nil {
			t.Fatal(err)
		}
		resp, err := c.Get(srv.URL)
		if err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil || string(data) != "ab" {
			t.Fatalf("body = %q, err = %v", data, err)
		}
	}
}
