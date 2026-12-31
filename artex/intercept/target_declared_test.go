package intercept

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// The declared forms of a call decide first: the URL block rules on the URLs
// the call writes, then the block rules on every name, IP literal and range as
// written. Nothing is resolved before that, so a hit costs no lookup.

func TestExtractDeclaredURLs(t *testing.T) {
	t.Parallel()
	raw := func(v any) []byte {
		b, _ := json.Marshal(v)
		return b
	}
	for _, c := range []struct {
		name  string
		tool  string
		input []byte
		want  []string
	}{
		{"WebFetch", "WebFetch", raw(map[string]string{"url": " https://app.example.com/admin?x=1 "}), []string{"https://app.example.com/admin?x=1"}},
		{"WebFetch without a target", "WebFetch", raw(map[string]string{"url": "http:///path"}), nil},
		{"Bash, query kept", "Bash", raw(command("curl -s 'https://a.example.com/admin?x=1'")), []string{"https://a.example.com/admin?x=1"}},
		{"Bash, two URLs", "Bash", raw(command("curl http://a.example.com/x && curl https://b.example.com:8443/y")),
			[]string{"http://a.example.com/x", "https://b.example.com:8443/y"}},
		{"shell_send", "shell_send", raw(map[string]string{"text": "curl http://a.example.com/x\n"}), []string{"http://a.example.com/x"}},
		{"shell_send paste", "shell_send", raw(map[string]string{"paste": "curl http://p.example.com/y\n"}), []string{"http://p.example.com/y"}},
		{"shell_send hex", "shell_send", raw(map[string]any{"hex": []string{"0x63", "0x75", "0x72", "0x6c", "0x20", "0x68", "0x74", "0x74", "0x70", "0x3a", "0x2f", "0x2f", "0x68", "0x2e", "0x65", "0x78", "0x61", "0x6d", "0x70", "0x6c", "0x65", "0x2e", "0x63", "0x6f", "0x6d", "0x2f"}}), []string{"http://h.example.com/"}},
		{"Monitor", "Monitor", raw(command("watch curl http://198.51.100.9:8080/status")), []string{"http://198.51.100.9:8080/status"}},
		{"MCP string leaves", "mcp__scan__run", []byte(`{"target":"http://a.example.com/p","opts":{"list":["https://b.example.com/q"]}}`),
			[]string{"http://a.example.com/p", "https://b.example.com/q"}},
		{"ExecuteExtraTool unwrap", executeExtraTool, raw(map[string]any{"tool_name": "WebFetch", "params": map[string]string{"url": "https://a.example.com/z"}}),
			[]string{"https://a.example.com/z"}},
		{"tool without a target", "web_search", raw(map[string]string{"query": "https://a.example.com/admin"}), nil},
		{"wrapped tool without a target", executeExtraTool, raw(map[string]any{"tool_name": "web_search", "params": map[string]string{"query": "https://a.example.com/admin"}}), nil},
		{"authority that names no host", "Bash", raw(command("curl http://$HOST/x https://${H}:8443/admin")), nil},
	} {
		d := extractDeclared(c.tool, c.input)
		if !slices.Equal(d.urls, c.want) {
			t.Errorf("%s: urls = %q, want %q", c.name, d.urls, c.want)
		}
		// The targets are those ExtractTargets returns.
		if !slices.Equal(d.targets, ExtractTargets(c.tool, c.input)) {
			t.Errorf("%s: targets differ from ExtractTargets", c.name)
		}
		if len(d.urls) > 0 && len(d.targets) == 0 {
			t.Errorf("%s: a URL without a target", c.name)
		}
	}
}

// A name that a name rule blocks is blocked on the name as written: no lookup
// is made for it, nor for another name of the same call that no rule blocks.
func TestBlockRuleOnDeclaredNameNeedsNoLookup(t *testing.T) {
	t.Parallel()
	for _, rule := range []db.AssetInterceptRule{
		{Enabled: true, Kind: "exact_domain", Pattern: "blocked.example.com"},
		{Enabled: true, Kind: "fuzzy_domain", Pattern: "blocked.example"},
	} {
		g := newGate(t)
		g.res.set("ok.example.com", "203.0.113.7")
		g.res.set("blocked.example.com", "203.0.113.8")
		g.store.rules = []db.AssetInterceptRule{rule}
		for name, v := range map[string]verdict{
			"WebFetch": g.fetch("https://blocked.example.com/"),
			// The unblocked name comes first in the call.
			"two names": g.check("Bash", `{"command":"curl https://ok.example.com/ https://blocked.example.com/"}`),
		} {
			res := g.blocked(rule.Kind+", "+name, TargetRuleBlocked, v)
			if res.Host != "blocked.example.com" || !strings.Contains(res.Reason, rule.Pattern) {
				t.Fatalf("%s, %s: result = %+v", rule.Kind, name, res)
			}
		}
		if n := g.res.total(); n != 0 {
			t.Fatalf("%s: %d lookups, want none", rule.Kind, n)
		}
		for _, row := range g.store.logged {
			if a := row.Audit.Targets[0]; a.Outcome != "rule_blocked" || len(a.ResolvedIPs) != 0 {
				t.Fatalf("%s: logged target = %+v, want rule_blocked with no address", rule.Kind, a)
			}
		}
	}
}

// URL rules apply at dispatch, on the URLs the call declares, before anything
// is resolved. A hit blocks with the code of every block rule, opens no
// request, and wins over a pin and an exemption.
func TestURLBlockRuleAtDispatch(t *testing.T) {
	t.Parallel()
	g := newGate(t)
	g.res.set("app.example.com", "203.0.113.7")
	g.res.set("pypi.org", "151.101.0.223")
	g.store.exempt = []db.TargetExemption{{Host: "pypi.org", Port: 443}}
	g.store.approve(TargetRequest{Host: "app.example.com", Port: 443, ResolvedIPs: []string{"203.0.113.7"}})
	g.passes("pinned", g.fetch("https://app.example.com/admin"))
	g.passes("exempt", g.fetch("https://pypi.org/admin"))

	rule := func(kind, pattern string, enabled bool) []db.AssetInterceptRule {
		return []db.AssetInterceptRule{{Enabled: enabled, Kind: kind, Pattern: pattern}}
	}
	// A disabled URL rule blocks nothing.
	g.store.rules = rule("exact_url", "https://app.example.com/admin", false)
	g.passes("disabled rule", g.fetch("https://app.example.com/admin"))

	lookups, rows := g.res.total(), len(g.store.logged)
	for _, c := range []struct {
		name       string
		rules      []db.AssetInterceptRule
		v          func() verdict
		host       string
		port       int
		matchedURL string
	}{
		{"exact_url, WebFetch of a pinned host", rule("exact_url", "https://app.example.com/admin", true),
			func() verdict { return g.fetch("https://app.example.com/admin") }, "app.example.com", 443, "https://app.example.com/admin"},
		{"fuzzy_url, exempt host", rule("fuzzy_url", "/admin", true),
			func() verdict { return g.fetch("https://pypi.org/admin") }, "pypi.org", 443, "https://pypi.org/admin"},
		{"fuzzy_url, Bash with a query", rule("fuzzy_url", "/admin", true),
			func() verdict { return g.check("Bash", `{"command":"curl -s 'https://app.example.com/admin?x=1'"}`) }, "app.example.com", 443, "https://app.example.com/admin?x=1"},
		{"fuzzy_url, second URL of the call", rule("fuzzy_url", "/admin", true),
			func() verdict {
				return g.check("Bash", `{"command":"curl https://app.example.com/ && curl http://198.51.100.9:8080/admin"}`)
			}, "198.51.100.9", 8080, "http://198.51.100.9:8080/admin"},
		{"fuzzy_url, MCP input", rule("fuzzy_url", "/ADMIN", true),
			func() verdict { return g.check("mcp__scan__run", `{"target":"https://app.example.com/admin/users"}`) }, "app.example.com", 443, "https://app.example.com/admin/users"},
		{"exact_url, wrapped WebFetch", rule("exact_url", "https://app.example.com/admin", true),
			func() verdict {
				return g.check(executeExtraTool, `{"tool_name":"WebFetch","params":{"url":"https://app.example.com/admin"}}`)
			}, "app.example.com", 443, "https://app.example.com/admin"},
	} {
		g.store.rules = c.rules
		g.res.set("app.example.com", "198.51.100.200") // a lookup would make a pinned host ask
		res := g.blocked(c.name, TargetRuleBlocked, c.v())
		if res.Host != c.host || res.Port != c.port || !strings.Contains(res.Reason, c.matchedURL+" is blocked by an asset rule") ||
			!strings.Contains(res.Reason, c.rules[0].Pattern) {
			t.Errorf("%s: result = %+v", c.name, res)
		}
	}
	if n := g.res.total() - lookups; n != 0 {
		t.Fatalf("%d lookups for calls a URL rule blocks, want none", n)
	}
	if got := g.store.outcomes()[rows:]; len(got) != 6 || slices.ContainsFunc(got, func(o string) bool { return o != "denied/rule_blocked" }) {
		t.Fatalf("logged rows = %v, want 6 rule_blocked rows", got)
	}

	// The rendered URL of a custom http tool and the URLs of a rendered command
	// meet the same rules, with no lookup.
	g.store.rules = rule("exact_url", "https://app.example.com/admin", true)
	if res := GateRenderedURL(g.ctx(), "probe_http", "https://app.example.com/admin"); res.Code != TargetRuleBlocked || res.Host != "app.example.com" {
		t.Fatalf("rendered URL: %+v", res)
	}
	g.store.rules = rule("fuzzy_url", "/admin", true)
	if res := GateRenderedCommand(g.ctx(), "probe_cmd", "curl 'https://app.example.com/admin'"); res.Code != TargetRuleBlocked {
		t.Fatalf("rendered command: %+v", res)
	}
	if n := g.res.total() - lookups; n != 0 {
		t.Fatalf("%d lookups for rendered calls a URL rule blocks, want none", n)
	}
}

// Documents the known limit of URL rules: they match the URL as the call
// writes it. Another spelling of the same URL is not blocked. For a host, a
// domain, IP or CIDR rule is the one to write.
func TestExactURLRuleMatchesOnlyAsWritten(t *testing.T) {
	t.Parallel()
	g := newGate(t)
	g.res.set("app.example.com", "203.0.113.7")
	g.store.approve(TargetRequest{Host: "app.example.com", Port: 443, ResolvedIPs: []string{"203.0.113.7"}})

	g.store.rules = []db.AssetInterceptRule{{Enabled: true, Kind: "exact_url", Pattern: "https://app.example.com/admin"}}
	g.blocked("as written", TargetRuleBlocked, g.fetch("https://app.example.com/admin"))
	for _, u := range []string{
		"https://APP.example.com/admin",     // case of the host
		"https://app.example.com/Admin",     // case of the path
		"https://app.example.com/admin/",    // trailing slash
		"https://app.example.com/admin?x=1", // added query
		"https://app.example.com/%61dmin",   // percent-encoding
		"https://app.example.com/./admin",   // dot segment
		"https://app.example.com:443/admin", // default port written out
	} {
		g.passes("exact_url, "+u, g.fetch(u))
	}

	g.store.rules = []db.AssetInterceptRule{{Enabled: true, Kind: "fuzzy_url", Pattern: "/admin"}}
	g.blocked("fuzzy, as written", TargetRuleBlocked, g.fetch("https://app.example.com/x/admin"))
	for _, u := range []string{"https://app.example.com/%61dmin", "https://app.example.com/adm%69n", "https://app.example.com//%2fadmin"} {
		if strings.Contains(strings.ToLower(u), "/admin") {
			t.Fatalf("%s contains the pattern; the case documents an encoded form", u)
		}
		g.passes("fuzzy_url, "+u, g.fetch(u))
	}
}

func TestDecodeShellHex(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		in   []string
		want string
	}{
		{nil, ""},
		{[]string{"0x69", "0X64", " 0a "}, "id\n"},
		{[]string{"0x1b", "zz", "0x5b", "", "0x41"}, "\x1b[A"},
	} {
		if got := DecodeShellHex(c.in); got != c.want {
			t.Fatalf("DecodeShellHex(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

// End-to-end CheckTargets regression coverage for exact_ip block rules against
// compound-grouped pipes, Docker/Podman/nerdctl container commands, executable
// operands (find -exec, awk system), and numeric URL paths in embedded shells.
func TestCheckTargetsBlocksCompoundDockerExecAndEmbeddedForms(t *testing.T) {
	t.Parallel()
	g := newGate(t)
	g.store.rules = []db.AssetInterceptRule{
		{Enabled: true, Kind: "exact_ip", Pattern: "0.0.0.0"},
		{Enabled: true, Kind: "exact_ip", Pattern: "127.0.0.1"},
	}
	bashJSON := func(cmd string) string {
		b, _ := json.Marshal(map[string]string{"command": cmd})
		return string(b)
	}
	blockedCases := []struct {
		name string
		cmd  string
		host string
	}{
		{"grouped echo pipe sh", `{ echo 'curl 0:8787/api/health'; } | sh`, "0.0.0.0"},
		{"subshell echo pipe sh", `( echo 'curl 0:8787/api/health' ) | sh`, "0.0.0.0"},
		{"conditional inside cmd subst", `sh -c "$(if true; then echo 'curl 0:8787/api/health'; fi)"`, "0.0.0.0"},
		{"docker run container curl -v", `docker run --network host img curl -v 127.1/api/health`, "127.0.0.1"},
		{"docker run container curl -p", `docker run --network host img curl -p 0:8787/api/health`, "0.0.0.0"},
		{"podman run container curl -v", `podman run --network host img curl -v 127.1/api/health`, "127.0.0.1"},
		{"nerdctl run container curl -p", `nerdctl run --network host img curl -p 0:8787/api/health`, "0.0.0.0"},
		{"find -exec curl", `find . -maxdepth 0 -exec curl 0:8787/api/health \;`, "0.0.0.0"},
		{"awk system curl", `awk 'BEGIN {system("curl 0:8787/api/health")}'`, "0.0.0.0"},
		{"echo pipe sh numeric path", `echo 'curl 127.1/255' | sh`, "127.0.0.1"},
		{"bash here-string numeric path", `bash <<< 'curl 127.1/255'`, "127.0.0.1"},
		{"bash -c numeric path", `bash -c 'curl 127.1/255'`, "127.0.0.1"},
		{"printf split 127.%s with 1/255", `printf 'curl 127.%s\n' 1/255 | sh`, "127.0.0.1"},
		{"printf split 127.%s with 0.1/255", `printf 'curl 127.%s\n' 0.1/255 | sh`, "127.0.0.1"},
		{"quadratic printf bomb plus curl 0:8787", "printf '" + strings.Repeat("A", 2000) + "%s'" + strings.Repeat(" x", 2000) + " | cat; curl 0:8787/api/health", "0.0.0.0"},
		{"quadratic printf bomb hiding numeric path", "printf '" + strings.Repeat("A", 2000) + "%s'" + strings.Repeat(" x", 2000) + " 'curl 127.1/255' | sh", "127.0.0.1"},
	}
	for _, tc := range blockedCases {
		res := g.blocked(tc.name, TargetRuleBlocked, g.check("Bash", bashJSON(tc.cmd)))
		if res.Host != tc.host {
			t.Errorf("%s: blocked host = %q, want %q", tc.name, res.Host, tc.host)
		}
	}

	// Verify printf 'curl 127.%s\n' 1/255 | sh is blocked across Bash, Monitor,
	// shell_open, and shell_send (text, paste, and hex).
	splitLoopCmd := `printf 'curl 127.%s\n' 1/255 | sh`
	hexOf := func(s string) []string {
		out := make([]string, len(s))
		for i := 0; i < len(s); i++ {
			out[i] = fmt.Sprintf("0x%02x", s[i])
		}
		return out
	}
	mustJSON := func(v any) string {
		b, _ := json.Marshal(v)
		return string(b)
	}
	for _, tc := range []struct {
		name  string
		tool  string
		input string
	}{
		{"Monitor", "Monitor", bashJSON(splitLoopCmd)},
		{"shell_open", "shell_open", bashJSON(splitLoopCmd)},
		{"shell_send text", "shell_send", mustJSON(map[string]any{"session_id": "s1", "text": splitLoopCmd + "\n"})},
		{"shell_send paste", "shell_send", mustJSON(map[string]any{"session_id": "s1", "paste": splitLoopCmd + "\n"})},
		{"shell_send hex", "shell_send", mustJSON(map[string]any{"session_id": "s1", "hex": hexOf(splitLoopCmd + "\n")})},
	} {
		res := g.blocked("split 127.%s 1/255 "+tc.name, TargetRuleBlocked, g.check(tc.tool, tc.input))
		if res.Host != "127.0.0.1" {
			t.Errorf("%s: blocked host = %q, want 127.0.0.1", tc.name, res.Host)
		}
	}

	for _, cmd := range []string{
		`python3 -c 'print(1.0/255)'`,
		`python3 -c 'print(1/255)'`,
		`echo $((1/255))`,
		`awk '{print 1/255}'`,
		`bash -c 'echo $((1/255))'`,
		`bash -c 'python3 -c "print(1.0/255)"'`,
		`date -d 'today 0:30'`,
		`docker run -p 0:80 -v 1.2.3/data:/data img`,
		`find 1.2.3/src -name '*.go'`,
	} {
		g.passes("benign "+cmd, g.check("Bash", bashJSON(cmd)))
	}
}

// Budget exhaustion or embedded scan truncation must fail closed with
// TargetGateUnavailable instead of allowing a command whose later producer
// constructs a blocked destination from a pinned operand.
func TestCheckTargetsBudgetExhaustionFailsClosed(t *testing.T) {
	t.Parallel()
	g := newGate(t)
	g.store.rules = []db.AssetInterceptRule{
		{Enabled: true, Kind: "exact_ip", Pattern: "10.192.0.1"},
		{Enabled: true, Kind: "exact_ip", Pattern: "127.0.0.1"},
	}
	g.store.approve(TargetRequest{Host: "192.0.0.1", Kind: TargetIP, ResolvedIPs: []string{"192.0.0.1"}})

	mustJSON := func(v any) string {
		b, _ := json.Marshal(v)
		return string(b)
	}
	hexOf := func(s string) []string {
		out := make([]string, len(s))
		for i := 0; i < len(s); i++ {
			out[i] = fmt.Sprintf("0x%02x", s[i])
		}
		return out
	}

	// Normal non-exhausted command extracts 10.192.0.1 and blocks via TargetRuleBlocked.
	normalCmd := `printf 'curl 10.%s\n' 192.1/255 | sh`
	res := g.blocked("normal split printf 10.192.0.1", TargetRuleBlocked, g.check("Bash", mustJSON(map[string]string{"command": normalCmd})))
	if res.Host != "10.192.0.1" {
		t.Fatalf("normal split printf blocked host = %q, want 10.192.0.1", res.Host)
	}

	// Prefix bomb exhausts the shared budget so the second producer is skipped:
	// even though raw operand 192.1/255 normalizes to pinned 192.0.0.1,
	// CheckTargets must fail closed with TargetGateUnavailable.
	prefixBomb := "printf '" + strings.Repeat("A", 2000) + "%s'" + strings.Repeat(" x", 40) + " | cat; "
	exhaustedCmd := prefixBomb + normalCmd
	res = g.blocked("prefix bomb + split printf with pinned operand", TargetGateUnavailable, g.check("Bash", mustJSON(map[string]string{"command": exhaustedCmd})))
	if res.Reason == "" {
		t.Fatalf("expected non-empty fail-closed reason, got %+v", res)
	}

	// Prefix bomb followed by a 0.0.0.0/8 fragment (1/255 -> no raw targets kept)
	// must also fail closed with TargetGateUnavailable instead of allowing.
	zeroFragCmd := prefixBomb + `printf 'curl 127.%s\n' 1/255 | sh`
	g.blocked("prefix bomb + 1/255 producer", TargetGateUnavailable, g.check("Bash", mustJSON(map[string]string{"command": zeroFragCmd})))

	// Multi-field shell_send sharing the budget: earlier field exhausts budget
	// (either alone or cumulatively), later field contains the split producer.
	halfBomb := "printf '" + strings.Repeat("A", 2000) + "%s'" + strings.Repeat(" x", 20) + " | cat; "
	for _, tc := range []struct {
		name  string
		input string
	}{
		{
			name: "shell_send text exhausts budget before paste producer",
			input: mustJSON(map[string]any{
				"session_id": "s1",
				"text":       prefixBomb + "echo 1/255\n",
				"paste":      normalCmd + "\n",
			}),
		},
		{
			name: "shell_send text+paste cumulatively exhaust budget before producer",
			input: mustJSON(map[string]any{
				"session_id": "s1",
				"text":       halfBomb + "echo 1/255\n",
				"paste":      halfBomb + normalCmd + "\n",
			}),
		},
		{
			name: "shell_send text exhausts budget before hex producer",
			input: mustJSON(map[string]any{
				"session_id": "s1",
				"text":       prefixBomb + "echo 192.1/255\n",
				"hex":        hexOf(normalCmd + "\n"),
			}),
		},
	} {
		g.blocked(tc.name, TargetGateUnavailable, g.check("shell_send", tc.input))
	}

	// Embedded command depth cap exhaustion must also fail closed instead of
	// allowing through a pinned raw operand.
	deepCmd := normalCmd
	for d := 0; d < maxEmbeddedCmdDepth+1; d++ {
		deepCmd = fmt.Sprintf("bash -c %q", deepCmd)
	}
	g.blocked("embedded depth exceeded", TargetGateUnavailable, g.check("Bash", mustJSON(map[string]string{"command": deepCmd})))

	// CheckTargets with an Interceptor that has no backing store (New(nil)) must
	// still fail closed with TargetGateUnavailable without panicking.
	noStore := New(nil)
	noStoreScope := TargetScope{TaskID: "7", Enabled: func() bool { return true }, Interceptor: noStore}
	reqs, noStoreRes := noStore.CheckTargets(context.Background(), noStoreScope, "Bash", []byte(mustJSON(map[string]string{"command": exhaustedCmd})))
	if len(reqs) != 0 || noStoreRes.Code != TargetGateUnavailable {
		t.Fatalf("New(nil).CheckTargets on exhausted command: reqs=%+v res=%+v, want %s", reqs, noStoreRes, TargetGateUnavailable)
	}
}
