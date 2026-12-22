package agent

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/sandbox"
	actool "github.com/Autumn-27/norma/tool"
)

// TestSandboxWebFetchBlocksNonScopeIP verifies that in ARTEX_SANDBOX=required
// mode WebFetch blocks requests to non-scope IPs (IMDS, arbitrary public IP,
// and un-scoped loopback servers) while allowing explicitly scoped targets.
func TestSandboxWebFetchBlocksNonScopeIP(t *testing.T) {
	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired})
	t.Cleanup(func() { SetSandboxExecutor(nil) })

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("LOCAL_CANARY_BODY"))
	}))
	t.Cleanup(srv.Close)

	host, _, err := net.SplitHostPort(strings.TrimPrefix(srv.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}

	// Empty-scope task: IMDS, 1.1.1.1, and local loopback server must ALL be blocked.
	ctxUnscoped := WithSandboxRunInfo(context.Background(), SandboxRunInfo{
		TaskID:       "wf-block",
		ScopeDomains: []string{"allowed.example.com"},
	})
	tools := withWebFetch(ctxUnscoped, nil, "", "")
	wf := tools[len(tools)-1]

	for _, target := range []string{
		"http://169.254.169.254/latest/meta-data/",
		"http://1.1.1.1/",
		srv.URL + "/secret",
	} {
		raw, _ := json.Marshal(map[string]any{"url": target})
		res, callErr := wf.Call(ctxUnscoped, raw, &actool.ToolContext{})
		if callErr != nil {
			t.Fatalf("WebFetch(%s) unexpected error: %v", target, callErr)
		}
		if !res.IsError || !strings.Contains(res.Flatten(), "sandbox WebFetch blocked") {
			t.Fatalf("WebFetch(%s) should have been blocked, got isError=%v text=%q", target, res.IsError, res.Flatten())
		}
	}

	// Explicitly scoped to srv's IP/32: allowed.
	ctxScoped := WithSandboxRunInfo(context.Background(), SandboxRunInfo{
		TaskID:     "wf-allow",
		ScopeCIDRs: []string{host + "/32"},
	})
	toolsAllowed := withWebFetch(ctxScoped, nil, "", "")
	wfAllowed := toolsAllowed[len(toolsAllowed)-1]
	rawOK, _ := json.Marshal(map[string]any{"url": srv.URL + "/ok"})
	resOK, err := wfAllowed.Call(ctxScoped, rawOK, &actool.ToolContext{})
	if err != nil {
		t.Fatalf("scoped WebFetch error: %v", err)
	}
	if resOK.IsError || !strings.Contains(resOK.Flatten(), "LOCAL_CANARY_BODY") {
		t.Fatalf("expected scoped WebFetch to succeed, got isError=%v text=%q", resOK.IsError, resOK.Flatten())
	}
}
