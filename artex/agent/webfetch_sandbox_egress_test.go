package agent

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// Without a configured proxy, WebFetch still needs a current task grant at
// both the URL check and the dial. A previous grant cannot cover a failed read.
func TestSandboxWebFetchWithoutProxyRequiresCurrentGrant(t *testing.T) {
	requireSandboxForTest(t)
	pinNoiseOff(t)
	pair := newRedirectPair(t)

	checkDenied := func(t *testing.T, ctx context.Context, want string) {
		t.Helper()
		body, failed := callWebFetch(t, ctx, "", pair.start)
		if !failed || !strings.Contains(body, "sandbox WebFetch blocked") || !strings.Contains(body, want) {
			t.Fatalf("WebFetch error=%v body=%q, want sandbox denial containing %q", failed, body, want)
		}
		if first, last := pair.startHits.Load(), pair.finalHits.Load(); first != 0 || last != 0 {
			t.Fatalf("denied fetch sent requests: origin=%d redirect=%d", first, last)
		}
	}

	t.Run("no task", func(t *testing.T) {
		checkDenied(t, t.Context(), "not in task scope")
	})
	t.Run("scope unavailable", func(t *testing.T) {
		ctx := WithSandboxRunInfo(t.Context(), SandboxRunInfo{
			TaskID:     "unavailable",
			ScopeCIDRs: []string{"127.0.0.1/32"},
			RefreshScope: func(context.Context) ([]string, []string, error) {
				return nil, nil, errors.New("scope store offline")
			},
		})
		checkDenied(t, ctx, "NETWORK_POLICY_UNAVAILABLE")
	})
	t.Run("grant withdrawn before dial", func(t *testing.T) {
		var reads atomic.Int32
		ctx := WithSandboxRunInfo(t.Context(), SandboxRunInfo{
			TaskID: "revoked",
			RefreshScope: func(context.Context) ([]string, []string, error) {
				if reads.Add(1) == 1 {
					return nil, []string{"127.0.0.1/32"}, nil
				}
				return nil, nil, nil
			},
		})
		checkDenied(t, ctx, "not in task scope")
		if reads.Load() < 2 {
			t.Fatal("the dial did not refresh the initial grant")
		}
	})
}

// The first request through a recorder can fail before it records a response.
// The target is in scope, so a direct retry would actually reach the canary.
func TestSandboxWebFetchRecordingFailureNeverRetriesDirectly(t *testing.T) {
	requireSandboxForTest(t)
	pinNoiseOff(t)
	pair := newRedirectPair(t)
	proxy := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		panic(http.ErrAbortHandler)
	}))
	t.Cleanup(proxy.Close)
	pinned := registerRecordingProxy(t, proxy.URL)
	body, failed := callWebFetch(t, sandboxRedirectCtx(), proxy.URL, pair.start)
	if !failed || pinned() == 0 {
		t.Fatalf("want failure through the recorder, got error=%v body=%q pins=%d", failed, body, pinned())
	}
	if first, last := pair.startHits.Load(), pair.finalHits.Load(); first != 0 || last != 0 {
		t.Fatalf("direct retry reached origin=%d redirect=%d", first, last)
	}
}
