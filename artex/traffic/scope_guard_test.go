package traffic

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/egress"
	"github.com/Autumn-27/artex/traffic/rewrite"
)

// Rewrite rules and tamper hooks change a request after the scope guard let it
// through. What comes out of them is held to the scope and to the delete guard too.
func TestRulesAndHooksStayWithinTheGuards(t *testing.T) {
	app := &deletingApp{}
	srv := httptest.NewServer(app)
	defer srv.Close()
	tr, _, proxyURL := startProxy(t)
	proxyURL = tr.PanelProxyURL()
	client := proxyClient(t, tr, proxyURL)
	client.Transport.(*http.Transport).DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		conn, err := (&net.Dialer{}).DialContext(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		release, err := tr.PinTask(ctx, conn.LocalAddr(), "7", "", func(ctx context.Context, network, _ string, open DialFunc) (net.Conn, error) {
			return open(ctx, network, strings.TrimPrefix(srv.URL, "http://"))
		}, func(_ context.Context, u *url.URL, _ http.Header) (int, string) {
			if strings.HasPrefix(u.Path, "/excluded") {
				return http.StatusForbidden, "REFUSED: the address is out of scope for this program"
			}
			return 0, ""
		})
		if err != nil {
			conn.Close()
			return nil, err
		}
		return &releasingConn{Conn: conn, release: release}, nil
	}

	// WebFetch opens no connection of the guard: its hunt is asked about what came out.
	fetch := proxyClient(t, tr, egress.OwnerProxyURL(proxyURL, "7", 0))
	tool := proxyClient(t, tr, tr.TaskProxyURL(proxyURL, "7", false)) // an HTTP tool with use_recording_proxy
	tr.SetOwnerCheck(func(_ context.Context, owner, method string, u *url.URL, _ http.Header, _ []byte) error {
		if owner != "task-7" || method != http.MethodGet || strings.HasPrefix(u.Path, "/excluded") {
			return errors.New("REFUSED: " + owner + ": " + method + " " + u.Path)
		}
		return nil
	})

	const hook = "package hook\nfunc OnRequest(req *Request) error {\n\t"
	for _, c := range []struct {
		name, path string
		set        func()
		want       string // what the target sees, "" for nothing
	}{
		{"a rule to an excluded address", "/rule", func() {
			tr.SetRewriteRules(rules(t, nil, nil, rewrite.Rule{ID: 1, Phase: rewrite.PhaseRequest,
				Actions: []rewrite.Action{{Type: rewrite.ActionSetPathQuery, Value: "/excluded?a=1"}}}))
		}, ""},
		{"a rule to another address", "/rule", func() {
			tr.SetRewriteRules(rules(t, nil, nil, rewrite.Rule{ID: 1, Phase: rewrite.PhaseRequest,
				Actions: []rewrite.Action{{Type: rewrite.ActionSetPathQuery, Value: "/open?a=1"}}}))
		}, "GET /open?a=1"},
		{"a hook to an excluded address", "/hook", func() { setHook(t, tr, hook+"req.Path = \"/excluded/x\"\n\treturn nil\n}") }, ""},
		{"a hook that deletes the own account", "/api/users/me", func() { setHook(t, tr, hook+"req.Method = \"DELETE\"\n\treturn nil\n}") }, ""},
		{"a hook that signs", "/hook", func() { setHook(t, tr, hook+"req.SetHeader(\"X-Signed\", \"1\")\n\treturn nil\n}") }, "GET /hook"},
	} {
		tr.SetRewriteRules(nil)
		tr.SetTamperHooks(nil)
		c.set()
		for who, by := range map[string]struct {
			client *http.Client
			target string
		}{"a command": {client, "http://app.example"}, "WebFetch": {fetch, srv.URL}, "an HTTP tool": {tool, srv.URL}} {
			app.mu.Lock()
			app.reached = nil
			app.mu.Unlock()
			resp, err := by.client.Get(by.target + c.path)
			if err != nil {
				t.Fatal(err)
			}
			body, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			app.mu.Lock()
			reached := slices.Clone(app.reached)
			app.mu.Unlock()
			refused := resp.StatusCode == http.StatusForbidden && resp.Header.Get("X-Artex-Refused") == "1" && strings.HasPrefix(string(body), "REFUSED")
			if strings.Join(reached, ", ") != c.want || refused != (c.want == "") {
				t.Errorf("%s of %s: the target saw %q, want %q (%d %s)", c.name, who, reached, c.want, resp.StatusCode, body)
			}
		}
	}
}

func setHook(t *testing.T, tr *Traffic, source string) {
	t.Helper()
	hs, errs := CompileHooks([]HookDef{{ID: 1, Name: "hook", Enabled: true, Phase: rewrite.PhaseRequest, Source: source}}, nil)
	if len(errs) != 0 {
		t.Fatal(errs)
	}
	tr.SetTamperHooks(hs)
}
