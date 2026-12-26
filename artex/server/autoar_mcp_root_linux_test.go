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

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sandbox"
	"github.com/Autumn-27/artex/scopeguard"
	actool "github.com/Autumn-27/norma/tool"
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

// guardedSite starts the real scope guard for own. It lets o alone reach 203.0.113.10, where a
// site answers "package".
func guardedSite(t *testing.T, own *ownedRuns, o scopeguard.Owner) *scopeguard.Guard {
	t.Helper()
	for _, name := range []string{"nft", "python3"} {
		if _, err := exec.LookPath(name); err != nil {
			t.Skip(err)
		}
	}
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
	t.Cleanup(site.Close)
	guard.SetHooks(scopeguard.Hooks{
		Policy: func(asks scopeguard.Owner) (*sandbox.EgressPolicy, error) {
			if asks != o {
				return nil, fmt.Errorf("%s asks for a policy", asks.ID())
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
	t.Cleanup(func() { scopeGuardFor.Store(before) })
	return guard
}

// The Python session of a hunt runs as the user of the hunt behind the real scope guard, like its
// shell: with the shared user it would have no network and could not enter the hunt's folders.
func TestPyExecBehindTheGuardAsRoot(t *testing.T) {
	own := newOwnedRuns(t)
	own.start()
	hunt := scopeguard.Owner{TaskID: 1}
	guardedSite(t, own, hunt)
	s := &Server{m: &Manager{pg: openToolsPG(t)}, execPriv: own.priv}
	agent.SetPyExecCommand(s.pyExecCommand)
	life, end := context.WithCancel(t.Context())
	defer end()
	ctx := agent.WithRunInfo(agent.WithTaskLifetime(life, life), agent.RunInfo{TaskID: hunt.TaskID, IntentID: 1})
	t.Cleanup(func() { agent.ClosePyExecSessions(hunt.ID()) })
	in, _ := json.Marshal(map[string]string{"code": `import os
direct = urllib.request.build_opener(urllib.request.ProxyHandler({}))
open("note.txt", "w").close()
print(os.getuid(), os.environ["HOME"], direct.open("http://203.0.113.10/", timeout=5).read().decode())
try:
    print("reached", direct.open("http://203.0.113.99/", timeout=5).status)
except OSError:
    print("refused")`})
	home := runHome(hunt)
	res, err := names(agent.NewToolSet(nil, "").WorkerTools())["py_exec"].Call(ctx, in, &actool.ToolContext{
		WorkingDir: agent.EnsureRunDir(own.data, hunt.TaskID, 1), Env: []string{envExecHome + "=" + home}})
	if err != nil {
		t.Fatal(err)
	}
	uid, _ := hunt.UID()
	if want := fmt.Sprintf("%d %s package\nrefused\n", uid, home); !strings.HasPrefix(res.Flatten(), want) {
		t.Errorf("answer = %s\nwant %s", res.Flatten(), want)
	}
}

// A tested command runs as a user of its own behind the real scope guard, and the answer
// names the host it could not reach.
func TestMCPCommandBehindTheGuardAsRoot(t *testing.T) {
	own := newOwnedRuns(t)
	own.start()
	guard := guardedSite(t, own, commandTester)
	recorderCA.Store(func() string { return "/data/ca.pem" })
	t.Cleanup(func() { recorderCA.Store(func() string { return "" }) })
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
		args, _ := json.Marshal([]string{script, site})
		return tryMCP(t, s, &db.MCPServer{Name: "test", Transport: "stdio", Command: "python3", Args: args, Env: []byte(`{"KEY":"a-key"}`)})
	}
	uid, _ := commandTester.UID()
	if got, want := test("http://203.0.113.10/"), fmt.Sprintf("tools: uid-%d package /data/ca.pem a-key", uid); got != want {
		t.Errorf("answer = %s\nwant %s", got, want)
	}
	if got := test("http://203.0.113.99/"); !strings.Contains(got, "did not let it reach 203.0.113.99.") {
		t.Errorf("a host that is not allowed: %s", got)
	}
}
