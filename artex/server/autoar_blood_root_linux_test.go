package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sandbox"
	"github.com/Autumn-27/artex/scopeguard"
	actool "github.com/Autumn-27/norma/tool"
)

// Blood Browser is an MCP server like any other command: behind the scope guard, with the
// certificates of the recording proxy, and gone with its run.
func TestRealBloodBrowserBehindTheGuard(t *testing.T) {
	if _, err := exec.LookPath("blood-browser-mcp"); err != nil {
		t.Skip("needs the hunt engine's image: " + err.Error())
	}
	r := newRealBrowsers(t)
	// Its certificate is one no system knows, like those of the recording proxy.
	site := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `<title>Shop</title><h1>loading</h1><script>document.querySelector("h1").textContent = "made by script"</script>`)
	}))
	t.Cleanup(site.Close)
	scopeGuardFor.Load().SetHooks(scopeguard.Hooks{
		Policy: func(o scopeguard.Owner) (*sandbox.EgressPolicy, error) {
			return sandbox.NewEgressPolicy(o.ID(), []string{"example.com"}, []string{"203.0.113.10/32"}, nil)
		},
		Recorder: func() scopeguard.Recorder { return nil },
		Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", site.Listener.Addr().String())
		},
		Pace:      func(context.Context, string) error { return nil },
		Hunt:      func(o scopeguard.Owner) int64 { return o.TaskID },
		Part:      func(*http.Request) {},
		AuditPath: func(scopeguard.Owner) string { return "" },
		Refused:   func(scopeguard.Owner, scopeguard.Refusal) {},
	})
	recorderCA.Store(func() string { return "/data/ca.pem" })
	t.Cleanup(func() { recorderCA.Store(func() string { return "" }) })

	hunt := scopeguard.Owner{TaskID: 1}
	ctx := agent.WithRunInfo(t.Context(), agent.RunInfo{TaskID: hunt.TaskID, IntentID: 1})
	// The home of a run has a long path in a test only.
	env, _ := json.Marshal(map[string]string{"PWTEST_SOCKETS_DIR": filepath.Join(os.TempDir(), "pw")})
	cl, err := connectMCPInTime(ctx, &db.MCPServer{Name: "blood", Transport: "stdio", Command: "blood-browser-mcp", Env: env}, r.priv)
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Close()
	list, err := cl.Tools(ctx)
	if err != nil {
		t.Fatal(err)
	}
	tools := names(list)
	if len(tools) < 20 || tools["mcp__blood__"+runBrowserWithheld] != nil {
		t.Errorf("%d tools, among them one that is withheld: %v", len(tools), tools["mcp__blood__"+runBrowserWithheld] != nil)
	}
	use := func(tool string, in map[string]any) string {
		raw := []byte("{}")
		if in != nil {
			raw, _ = json.Marshal(in)
		}
		res, err := tools["mcp__blood__browser_"+tool].Call(ctx, raw, &actool.ToolContext{})
		if err != nil {
			t.Fatalf("%s: %v", tool, err)
		}
		return res.Flatten()
	}
	use("navigate", map[string]any{"url": "https://203.0.113.10/"})
	if out := use("snapshot", nil); !strings.Contains(out, "made by script") {
		t.Errorf("the page in scope: %s", out)
	}
	for _, host := range []string{outsideHost, "example.org"} {
		if out := use("navigate", map[string]any{"url": "https://" + host + "/"}); !strings.Contains(out, "Error") || strings.Contains(out, "Shop") {
			t.Errorf("a page out of scope: %s", out)
		}
	}
	if _, err := net.LookupHost("example.com"); err != nil {
		t.Log("a host by its name is not tried: ", err)
	} else if out := use("navigate", map[string]any{"url": "https://example.com/"}); !strings.Contains(out, "Shop") {
		t.Errorf("a host by its name: %s", out)
	}
	out := use("take_screenshot", nil)
	if shots, _ := filepath.Glob(filepath.Join(runHome(hunt), "blood-browser", "*.png")); len(shots) != 1 || !strings.Contains(out, shots[0]) {
		t.Errorf("the pictures %v are not in the home of the hunt, or not named: %.300s", shots, out)
	}

	uid, _ := hunt.UID()
	running := func() string {
		var out []string
		procs, _ := filepath.Glob("/proc/[0-9]*")
		for _, p := range procs {
			if st, err := os.Stat(p); err == nil && st.Sys().(*syscall.Stat_t).Uid == uid {
				about, _ := os.ReadFile(filepath.Join(p, "stat")) // 12 (node) S 1 …
				if f := strings.Fields(string(about)); len(f) > 3 && f[2] != "Z" {
					out = append(out, strings.Join(f[1:4], " "))
				}
			}
		}
		return strings.Join(out, " ")
	}
	if p := running(); !strings.Contains(p, "blood-browser") {
		t.Errorf("the hunt's user runs %q", p)
	}
	cl.Close()
	defer func() {
		if t.Failed() {
			t.Logf("still running: %s", running())
		}
	}()
	eventually(t, "nothing of it is left", func() bool { return running() == "" })
	if left, _ := filepath.Glob(filepath.Join(runHome(hunt), homeTmpDir, "tmp.*")); len(left) != 0 {
		t.Errorf("left behind: %v", left)
	}
}
