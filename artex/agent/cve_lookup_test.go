package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/intercept"
)

const lookupRecord = `{"dataType":"CVE_RECORD","cveMetadata":{"cveId":"CVE-2025-23296","state":"PUBLISHED"},"containers":{"adp":[{"title":"CISA ADP Vulnrichment"}]}}`

func TestNormalizeCVELookupID(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		input, id, path string
	}{
		{" cve-2025-23296 ", "CVE-2025-23296", "2025/23xxx/CVE-2025-23296.json"},
		{"CVE-2025-0938", "CVE-2025-0938", "2025/0xxx/CVE-2025-0938.json"},
	} {
		id, path, err := normalizeCVELookupID(tc.input)
		if err != nil || id != tc.id || path != tc.path {
			t.Fatalf("normalizeCVELookupID(%q) = %q, %q, %v", tc.input, id, path, err)
		}
	}
	for _, input := range []string{"", "CVE-2025-12", "CVE-2025-0000", "CVE-2025-00023296", "CVE-1998-1234", "https://example.test/CVE-2025-1234"} {
		if _, _, err := normalizeCVELookupID(input); err == nil {
			t.Errorf("normalizeCVELookupID(%q) unexpectedly succeeded", input)
		}
	}
}

func TestCVELookupDoesNotFollowRedirects(t *testing.T) {
	t.Parallel()
	var redirected atomic.Bool
	destination := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		redirected.Store(true)
		_, _ = w.Write([]byte(lookupRecord))
	}))
	defer destination.Close()
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Location", destination.URL)
		w.WriteHeader(http.StatusFound)
	}))
	defer origin.Close()

	client := newCVELookupClient(nil, origin.URL, 1024, time.Minute)
	if _, err := client.lookup(context.Background(), "CVE-2025-23296"); err == nil || !strings.Contains(err.Error(), "HTTP 302") {
		t.Fatalf("lookup() error = %v, want rejected redirect", err)
	}
	if redirected.Load() {
		t.Fatal("CVE lookup followed a redirect to another destination")
	}
}

func TestCVELookupIsSeededForPlannerAndWorker(t *testing.T) {
	t.Parallel()
	for _, seed := range BuiltinToolSeeds() {
		if seed.Key != "cve_lookup" {
			continue
		}
		if len(seed.Agents) != 2 || seed.Agents[0] != "planner" || seed.Agents[1] != "worker" {
			t.Fatalf("cve_lookup bindings = %#v, want planner and worker", seed.Agents)
		}
		return
	}
	t.Fatal("cve_lookup is missing from the built-in tool catalog")
}

func TestCVELookupFetchesOnlyRequestedRecordAndCaches(t *testing.T) {
	t.Parallel()
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.Method != http.MethodGet || r.URL.Path != "/2025/23xxx/CVE-2025-23296.json" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(lookupRecord))
	}))
	defer server.Close()
	client := newCVELookupClient(server.Client(), server.URL, 1024, time.Minute)

	for i := 0; i < 2; i++ {
		got, err := client.lookup(context.Background(), "cve-2025-23296")
		if err != nil || got != lookupRecord {
			t.Fatalf("lookup() = %q, %v", got, err)
		}
	}
	if got := requests.Load(); got != 1 {
		t.Fatalf("upstream requests = %d, want cached second lookup", got)
	}
}

func TestCVELookupNotFoundOfflineAndByteCap(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name       string
		handler    http.HandlerFunc
		maxBytes   int64
		wantSubstr string
	}{
		{"not found", func(w http.ResponseWriter, _ *http.Request) { http.NotFound(w, nil) }, 1024, "was not found in CISA Vulnrichment"},
		{"oversized", func(w http.ResponseWriter, _ *http.Request) { _, _ = fmt.Fprint(w, lookupRecord) }, 12, "exceeded the 12 byte limit"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(tc.handler)
			defer server.Close()
			client := newCVELookupClient(server.Client(), server.URL, tc.maxBytes, time.Minute)
			if _, err := client.lookup(context.Background(), "CVE-2025-23296"); err == nil || !strings.Contains(err.Error(), tc.wantSubstr) {
				t.Fatalf("lookup() error = %v, want %q", err, tc.wantSubstr)
			}
		})
	}

	offline := newCVELookupClient(&http.Client{Timeout: 100 * time.Millisecond}, "http://127.0.0.1:1", 1024, time.Minute)
	if _, err := offline.lookup(context.Background(), "CVE-2025-23296"); err == nil || !strings.Contains(err.Error(), "offline or upstream error") {
		t.Fatalf("offline lookup() error = %v", err)
	}
}

func TestCVELookupHonorsTaskTargetPolicyBeforeFetching(t *testing.T) {
	t.Parallel()
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		_, _ = w.Write([]byte(lookupRecord))
	}))
	defer server.Close()
	client := newCVELookupClient(server.Client(), server.URL, 1024, time.Minute)
	ctx := intercept.WithTargetScope(context.Background(), intercept.TargetScope{Enabled: func() bool { return true }})
	if _, err := client.lookup(ctx, "CVE-2025-23296"); err == nil || !strings.Contains(err.Error(), "task target policy") {
		t.Fatalf("lookup() error = %v, want task target policy refusal", err)
	}
	if requests.Load() != 0 {
		t.Fatal("CVE record was fetched before the task target policy allowed the origin")
	}
}

func TestCVELookupRechecksTargetPolicyBeforeReturningWarmCache(t *testing.T) {
	t.Parallel()
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		_, _ = w.Write([]byte(lookupRecord))
	}))
	defer server.Close()
	client := newCVELookupClient(server.Client(), server.URL, 1024, time.Minute)
	if _, err := client.lookup(context.Background(), "CVE-2025-23296"); err != nil {
		t.Fatalf("initial lookup() error = %v", err)
	}
	ctx := intercept.WithTargetScope(context.Background(), intercept.TargetScope{Enabled: func() bool { return true }})
	if _, err := client.lookup(ctx, "CVE-2025-23296"); err == nil || !strings.Contains(err.Error(), "task target policy") {
		t.Fatalf("warm-cache lookup() error = %v, want task target policy refusal", err)
	}
	if requests.Load() != 1 {
		t.Fatalf("upstream requests = %d, want only initial allowed fetch", requests.Load())
	}
}

func TestCVELookupUsesConfiguredEgressProxy(t *testing.T) {
	t.Parallel()
	var proxyRequests atomic.Int32
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxyRequests.Add(1)
		if r.Method != http.MethodConnect || r.Host != "raw.githubusercontent.com:443" {
			t.Errorf("proxy request = %s %s, want CONNECT to fixed CVE origin", r.Method, r.Host)
		}
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer proxy.Close()
	client := newCVELookupClient(nil, cveLookupBaseURL, 1024, time.Minute)
	if _, err := client.lookupVia(context.Background(), "CVE-2025-23296", proxy.URL, ""); err == nil {
		t.Fatal("lookupVia() unexpectedly succeeded through a proxy that returned 502")
	}
	if proxyRequests.Load() != 1 {
		t.Fatalf("configured proxy requests = %d, want 1", proxyRequests.Load())
	}
}

func TestCVELookupToolFramesUntrustedRecord(t *testing.T) {
	t.Parallel()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(lookupRecord)) }))
	defer server.Close()
	client := newCVELookupClient(server.Client(), server.URL, 1024, time.Minute)
	tool := cveLookupTool(client)
	result, err := tool.Call(context.Background(), json.RawMessage(`{"cve_id":"CVE-2025-23296"}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	text := result.Flatten()
	if !strings.Contains(text, "field=cve_lookup") || !strings.Contains(text, lookupRecord) || !strings.Contains(text, "[[END_ARTEX_DATA nonce=") {
		t.Fatalf("CVE data is not fully framed: %q", text)
	}
}

func TestCVELookupToolKeepsEnvelopeWhenRecordIsLarge(t *testing.T) {
	t.Parallel()
	largeRecord := `{"cveMetadata":{"cveId":"CVE-2025-23296"},"description":"` + strings.Repeat("x", cveLookupMaxToolRecordBytes+1) + `"}`
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(largeRecord)) }))
	defer server.Close()
	client := newCVELookupClient(server.Client(), server.URL, int64(len(largeRecord)+1), time.Minute)
	result, err := cveLookupTool(client).Call(context.Background(), json.RawMessage(`{"cve_id":"CVE-2025-23296"}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	text := result.Flatten()
	if !strings.Contains(text, `"record_included":false`) || !strings.Contains(text, "[[END_ARTEX_DATA nonce=") {
		t.Fatalf("large-result envelope was lost: %q", text)
	}
}

func TestCVELookupToolCapsRenderedEnvelopeAfterNeutralization(t *testing.T) {
	t.Parallel()
	record := `{"cveMetadata":{"cveId":"CVE-2025-23296"},"description":"` + strings.Repeat("ARTEX_DATA ", 1300) + `"}`
	if len(record) >= cveLookupMaxToolRecordBytes {
		t.Fatalf("fixture raw record is too large: %d bytes", len(record))
	}
	text := cveLookupResult(dataEnvelope{nonce: "fixed"}, "CVE-2025-23296", record).Flatten()
	if !strings.Contains(text, `"record_included":false`) || !strings.Contains(text, "[[END_ARTEX_DATA nonce=fixed]]") {
		t.Fatalf("rendered-result cap lost the complete envelope: %q", text)
	}
}
