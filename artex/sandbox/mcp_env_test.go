package sandbox

import (
	"strings"
	"testing"
)

// The MCP container must not export ALL_PROXY: Chromium reads all_proxy in
// preference to HTTP_PROXY and cannot parse the socks5h scheme, so a browser
// MCP server inside the container fails every http(s) navigation with
// net::ERR_EMPTY_RESPONSE while about:blank keeps working.
func TestMCPContainerEnvHasNoAllProxy(t *testing.T) {
	env := mcpContainerEnv("artex-egress-t1")
	for _, kv := range env {
		if strings.HasPrefix(kv, "ALL_PROXY=") || strings.HasPrefix(kv, "all_proxy=") {
			t.Fatalf("MCP container env sets %q", kv)
		}
	}
	for _, want := range []string{
		"HTTP_PROXY=http://artex-egress-t1:3128",
		"HTTPS_PROXY=http://artex-egress-t1:3128",
		"http_proxy=http://artex-egress-t1:3128",
		"https_proxy=http://artex-egress-t1:3128",
	} {
		found := false
		for _, kv := range env {
			if kv == want {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("MCP container env is missing %q: %v", want, env)
		}
	}
}
