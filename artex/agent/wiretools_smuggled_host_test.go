package agent

import (
	"encoding/json"
	"strings"
	"testing"

	actool "github.com/Autumn-27/norma/tool"
)

func TestRawHTTPDesyncProbeSmuggledHostForcesOnlySmuggledHeader(t *testing.T) {
	t.Parallel()
	addr, got, closeFn := desyncTestServer(t, 2, func(n int) string {
		base := "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 4\r\n\r\nbase"
		if n == 0 {
			return "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbase"
		}
		return base + base
	})
	defer closeFn()
	rec := &fakeWireRecorder{}
	ctx := wireTestContext("77", []string{"127.0.0.1/32"}, rec)
	input, _ := json.Marshal(map[string]any{
		"desync_probe": map[string]any{
			"carrier":       map[string]any{"method": "POST", "url": "http://" + addr + "/car", "body": "x"},
			"smuggled":      map[string]any{"method": "GET", "url": "/admin"},
			"follower":      map[string]any{"method": "GET", "url": "/witness"},
			"smuggled_host": "internal.router",
			"variants":      []string{"cl_te"},
		},
	})
	res, err := NewToolSet(nil, "worker").rawHTTPTool().Call(ctx, input, &actool.ToolContext{})
	if err != nil || res.IsError {
		t.Fatalf("desync probe failed: err=%v res=%s", err, res.Flatten())
	}
	first, second := <-got, <-got
	variantWire := first
	baselineWire := second
	if strings.Contains(second, "POST /car") {
		variantWire, baselineWire = second, first
	}
	if !strings.Contains(variantWire, "POST /car") {
		t.Fatalf("variant wire not found: first=%q second=%q", first, second)
	}
	if strings.Contains(baselineWire, "Host: internal.router") {
		t.Fatalf("baseline follower received forced Host: %q", baselineWire)
	}
	// The variant carries Host internal.router on smuggled only; carrier and
	// follower retain the pinned target Host.
	if n := strings.Count(variantWire, "Host: internal.router\r\n"); n != 1 {
		t.Fatalf("Host: internal.router appears %d times in variant wire, want 1: %q", n, variantWire)
	}
	if n := strings.Count(variantWire, "Host: "+addr+"\r\n"); n != 2 {
		t.Fatalf("pinned Host appears %d times in variant wire, want 2: %q", n, variantWire)
	}
	rec.mu.Lock()
	defer rec.mu.Unlock()
	if len(rec.exchanges) != 3 {
		t.Fatalf("recorded exchanges = %d, want 3", len(rec.exchanges))
	}
	sawForced := false
	for _, ex := range rec.exchanges {
		if !strings.HasPrefix(ex.URL, "http://"+addr+"/") {
			t.Fatalf("exchange URL = %q, want pinned carrier host", ex.URL)
		}
		raw := string(ex.RequestHead) + string(ex.RequestBody)
		if strings.Contains(raw, "Host: internal.router\r\n") {
			sawForced = true
			if !strings.Contains(ex.URL, "/car") {
				t.Fatalf("forced Host recorded on non-carrier exchange: url=%q raw=%q", ex.URL, raw)
			}
		}
	}
	if !sawForced {
		t.Fatalf("recorded exchanges lost forced smuggled Host: %+v", rec.exchanges)
	}
}

func TestDesyncProbeSchemaHasSmuggledHost(t *testing.T) {
	t.Parallel()
	schema := desyncProbeSchema()
	props := schema["properties"].(map[string]any)
	if _, ok := props["smuggled_host"]; !ok {
		t.Fatal("desync_probe schema missing smuggled_host")
	}
}
