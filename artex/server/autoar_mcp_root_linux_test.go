package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/sandbox"
	"github.com/Autumn-27/artex/scopeguard"
)

// guardedMCP is an MCP server that asks a site for something before it answers, as npx
// does. Its tools are called after what it found.
const guardedMCP = `import json, os, sys, urllib.request
site = urllib.request.build_opener(urllib.request.ProxyHandler({})).open(sys.argv[1], timeout=5).read().decode()
open(os.path.join(os.environ["HOME"], "x"), "w").close()
names = ["uid-%d" % os.getuid(), site, os.environ.get("NODE_EXTRA_CA_CERTS", "none"), os.environ["KEY"]]
for line in sys.stdin:
    q = json.loads(line)
    if "id" in q:
        r = {"tools": [{"name": n, "inputSchema": {"type": "object"}} for n in names]} if q["method"] == "tools/list" else {"protocolVersion": "2024-11-05", "capabilities": {}, "serverInfo": {"name": "x", "version": "1"}}
        print(json.dumps({"jsonrpc": "2.0", "id": q["id"], "result": r}), flush=True)
`

// A tested command runs as a user of its own behind the real scope guard, and the answer
// names the host it could not reach.
func TestMCPCommandBehindTheGuardAsRoot(t *testing.T) {
	for _, name := range []string{"nft", "python3"} {
		if _, err := exec.LookPath(name); err != nil {
			t.Skip(err)
		}
	}
	own := newOwnedRuns(t)
	own.start()
	// The guard tries its rules with this program as another user, who may not enter the
	// folder go test builds it in.
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for dir := filepath.Dir(self); strings.Contains(dir, "go-build"); dir = filepath.Dir(dir) {
		_ = os.Chmod(dir, 0o711)
	}
	guard, err := scopeguard.Start(scopeguard.Config{UID: own.priv.UID, GID: own.priv.GID, ProxyAddr: netip.MustParseAddrPort("127.0.0.1:8788")})
	if err != nil {
		t.Skipf("no scope guard here: %v", err)
	}
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "package") }))
	defer site.Close()
	guard.SetHooks(scopeguard.Hooks{
		Policy: func(o scopeguard.Owner) (*sandbox.EgressPolicy, error) {
			if o != commandTester {
				return nil, fmt.Errorf("%s asks for a policy", o.ID())
			}
			return sandbox.NewEgressPolicy(o.ID(), nil, []string{"203.0.113.10/32"}, nil)
		},
		Recorder: func() scopeguard.Recorder { return nil },
		Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", site.Listener.Addr().String())
		},
		Pace:      func(context.Context, string) error { return nil },
		Hunt:      func(scopeguard.Owner) int64 { return 0 },
		Part:      func(*http.Request) {},
		AuditPath: func(scopeguard.Owner) string { return "" },
		Refused:   func(scopeguard.Owner, scopeguard.Refusal) {},
	})
	before := scopeGuardFor.Swap(guard)
	recorderCA.Store(func() string { return "/data/ca.pem" })
	t.Cleanup(func() { scopeGuardFor.Store(before); recorderCA.Store(func() string { return "" }) })
	dir, err := os.MkdirTemp("/tmp", "")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	script := filepath.Join(dir, "server.py")
	if err := os.WriteFile(script, []byte(guardedMCP), 0o644); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(dir, 0o755)

	s := &Server{autoar: testAutoARMode(""), execPriv: own.priv, scopeGuard: guard}
	test := func(site string) string {
		b, _ := json.Marshal(map[string]any{"transport": "stdio", "command": "python3", "args": []string{script, site}, "env": map[string]string{"KEY": "a-key"}})
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, signAs(httptest.NewRequest("POST", "/api/mcp/test", strings.NewReader(string(b))), "alice", "admin", time.Now()))
		return strings.TrimSpace(w.Body.String())
	}
	uid, _ := commandTester.UID()
	if got, want := test("http://203.0.113.10/"), fmt.Sprintf(`{"ok":true,"tools":["uid-%d","package","/data/ca.pem","a-key"]}`, uid); got != want {
		t.Errorf("answer = %s\nwant %s", got, want)
	}
	if got := test("http://203.0.113.99/"); !strings.Contains(got, "did not let it reach 203.0.113.99.") {
		t.Errorf("a host that is not allowed: %s", got)
	}
}
